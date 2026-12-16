// Copyright (C) 2024-2026 PDG Global Limited (Hong Kong)
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This file is part of rVPN.
//
// rVPN is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// rVPN is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with rVPN.  If not, see <https://www.gnu.org/licenses/>.

//! Simplified Brook-style connection handler
//! One WebSocket = One SOCKS5 connection (1:1 mapping)
//! Uses X3DH handshake + Double Ratchet encryption

use crate::admission::{AdmissionDecision, ADMISSION_REFUSAL_CODE, ADMISSION_REFUSAL_MESSAGE};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::lookup_host;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinSet;
use tokio::time::{timeout, timeout_at};
use tokio_tungstenite::{accept_async, tungstenite::protocol::Message};
use tracing::{debug, error, info, trace, warn};

use crate::config::{ServerConfig, TunNetworkConfig};
use crate::egress::{
    client_destination_permitted, in_tun_pool, is_blocked_egress, is_blocked_special_address,
};
use crate::TunWriter;
use rvpn_core::crypto::ratchet::RatchetMessage;
use rvpn_core::crypto::{DoubleRatchet, X3DHPublicBundle, X3DHResponder};
use rvpn_core::protocol::multiplex::{ControlMessage, FlowSendCredits, FLOW_CREDIT_STALL_TIMEOUT};
use rvpn_core::protocol::HandshakeMessage;
use rvpn_core::protocol::{AuthMethod, PayloadType, ProtocolVersion};

fn server_hello(bundle: &X3DHPublicBundle) -> HandshakeMessage {
    HandshakeMessage::ServerHello {
        ephemeral_key: Vec::new(),
        signed_prekey: bundle.signed_prekey.to_vec(),
        prekey_signature: bundle.prekey_signature.to_vec(),
        identity_key: bundle.identity_key.to_vec(),
        identity_x25519_key: Some(bundle.identity_x25519_key.to_vec()),
        identity_x25519_signature: bundle.identity_x25519_signature.map(|sig| sig.to_vec()),
        capabilities: Some(bundle.capabilities),
    }
}

/// Connect to the first available address in parallel (Happy Eyeballs-style).
///
/// Spawns a task per address with a 5-second timeout. Returns the first
/// successful `TcpStream`. Prevents a single blackholed address from stalling
/// the entire flow for 10 seconds.
async fn connect_fastest(addrs: Vec<SocketAddr>, target: &str) -> Result<TcpStream> {
    let mut join_set = JoinSet::new();
    let mut blocked_count = 0;

    for addr in addrs {
        if is_blocked_egress(addr.ip()) {
            blocked_count += 1;
            continue;
        }
        join_set.spawn(async move {
            match timeout(Duration::from_secs(5), TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => Ok(stream),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "Connection timeout",
                )),
            }
        });
    }

    let mut last_error = None;
    while let Some(result) = join_set.join_next().await {
        match result {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last_error = Some(e),
            Err(_) => {}
        }
    }

    if blocked_count > 0 && last_error.is_none() {
        return Err(anyhow::anyhow!("All addresses blocked for {}", target));
    }

    Err(anyhow::anyhow!(
        "Failed to connect to {}: {:?}",
        target,
        last_error
    ))
}

fn select_udp_target(addrs: Vec<SocketAddr>) -> Option<SocketAddr> {
    addrs.into_iter().find(|addr| !is_blocked_egress(addr.ip()))
}

/// Filter resolved answers by the CLIENT uplink policy, not the relay's
/// own egress rules (public #66 follow-up): an answer inside an operator
/// range opened with `allowed_internal_ranges` is useful — the client can
/// route to it — so it is kept. The load-bearing order inside
/// `client_destination_permitted` (host-address denial before every
/// exemption) still removes the relay's own addresses in every case, and
/// loopback/link-local/metadata can never enter an allowed range (config
/// validation refuses them), so they stay removed too.
fn permitted_dns_addresses(
    addrs: impl IntoIterator<Item = SocketAddr>,
) -> (Vec<std::net::Ipv4Addr>, Vec<std::net::Ipv6Addr>) {
    let mut ipv4_addrs = Vec::new();
    let mut ipv6_addrs = Vec::new();
    for addr in addrs {
        if !client_destination_permitted(addr.ip()) {
            continue;
        }
        match addr.ip() {
            IpAddr::V4(addr) => ipv4_addrs.push(addr),
            IpAddr::V6(addr) => ipv6_addrs.push(addr),
        }
    }
    (ipv4_addrs, ipv6_addrs)
}

/// The subset of pushed resolvers advertised as internal (public #66
/// follow-up): special-use entries (private/CGNAT) that are reachable only
/// because the operator opened their range with `allowed_internal_ranges`.
/// The load-bearing order inside `client_destination_permitted` means a
/// relay host address is never listed even when a listed range contains
/// it, and loopback/link-local/metadata can never be in an allowed range
/// (config validation refuses them).
fn internal_dns_advertisement(dns_servers: &[IpAddr]) -> Vec<IpAddr> {
    dns_servers
        .iter()
        .filter(|ip| {
            is_blocked_special_address(**ip)
                && client_destination_permitted(**ip)
                && !in_tun_pool(**ip)
        })
        .copied()
        .collect()
}

/// Protocol type for target connection
#[derive(Debug, Clone, Copy, PartialEq)]
enum ProtocolType {
    Tcp,
    Udp,
}

/// Target address specification from client
#[derive(Debug, Clone)]
struct TargetAddress {
    host: String,
    port: u16,
    protocol: ProtocolType,
}

/// DNS cache entry with TTL
struct DnsEntry {
    addrs: Vec<SocketAddr>,
    cached_at: Instant,
    #[allow(dead_code)]
    ttl: Duration,
}

/// DNS resolver with caching
type DnsCache = std::sync::Arc<tokio::sync::Mutex<std::collections::HashMap<String, DnsEntry>>>;

/// Hard cap on DNS cache size. Without this, an attacker could flood the server
/// with unique hostnames to grow the map unboundedly. Entries are TTL-based
/// (5-minute default), so a legitimate workload rarely approaches this.
const DNS_CACHE_MAX_ENTRIES: usize = 10_000;

/// Prune expired DNS entries and cap the map size. Called before every insert
/// so the cache never grows past MAX_ENTRIES. Cheap: single HashMap scan on
/// DNS-miss path only (cache hits skip this).
fn prune_dns_cache(cache: &mut std::collections::HashMap<String, DnsEntry>) {
    cache.retain(|_, entry| entry.cached_at.elapsed() < entry.ttl);
    if cache.len() >= DNS_CACHE_MAX_ENTRIES {
        // Evict oldest to make room. Rare path; scanning all keys is fine.
        if let Some(oldest_key) = cache
            .iter()
            .min_by_key(|(_, e)| e.cached_at)
            .map(|(k, _)| k.clone())
        {
            cache.remove(&oldest_key);
        }
    }
}

/// What a completed handshake yields: the ratchet plus the admission
/// session registration. The registration's receiver fires with `Ok(())`
/// when a later allow-list reload revokes the key — the session must then
/// be dropped — and its Drop unregisters the session by id (B3).
pub(crate) struct HandshakeResult {
    ratchet: DoubleRatchet,
    registration: Option<crate::admission::SessionRegistration>,
}

/// Simplified VPN handler - Brook-style architecture with X3DH + Double Ratchet
pub struct VpnHandler {
    #[allow(dead_code)]
    config: ServerConfig,
    rate_limiter: RwLock<RateLimiter>,
    dns_cache: DnsCache,
    x3dh_responder: Option<X3DHResponder>,
    admission: crate::admission::Admission,
    /// Upstream resolvers for relay target hostnames (host fallback when unset)
    upstream: DnsUpstream,
}

impl VpnHandler {
    pub fn new(
        config: ServerConfig,
        admission: crate::admission::Admission,
        upstream: DnsUpstream,
    ) -> Result<Self> {
        let x3dh_responder = Some(crate::private_files::load_responder(&config)?);

        // Read rate limit values before moving config into the struct
        let max_connections_per_ip = config.rate_limit.max_connections_per_ip;
        let max_handshakes_per_minute = config.rate_limit.max_handshakes_per_minute;

        Ok(Self {
            config,
            rate_limiter: RwLock::new(RateLimiter::new(
                max_connections_per_ip,
                max_handshakes_per_minute,
            )),
            dns_cache: std::sync::Arc::new(tokio::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            x3dh_responder,
            admission,
            upstream,
        })
    }

    /// Handle incoming WebSocket connection (Brook-style 1:1)
    #[allow(dead_code)]
    pub async fn handle_connection(&self, stream: TcpStream, peer_addr: SocketAddr) -> Result<()> {
        debug!("New connection from {}", peer_addr);

        // Rate limit check
        {
            let mut limiter = self.rate_limiter.write().await;
            if !limiter.check_and_record(&peer_addr.ip()) {
                debug!("Rate limited: {}", peer_addr);
                return Ok(());
            }
        }

        // Perform WebSocket handshake
        let ws_stream = accept_async(stream)
            .await
            .context("WebSocket handshake failed")?;

        self.handle_websocket(ws_stream, peer_addr).await
    }

    /// Handle an already-established WebSocket connection (used with TLS)
    pub async fn handle_ws_connection<S>(
        &self,
        ws_stream: tokio_tungstenite::WebSocketStream<S>,
        peer_addr: SocketAddr,
    ) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        debug!("New WebSocket connection from {}", peer_addr);

        // Rate limit check
        {
            let mut limiter = self.rate_limiter.write().await;
            if !limiter.check_and_record(&peer_addr.ip()) {
                debug!("Rate limited: {}", peer_addr);
                return Ok(());
            }
        }

        self.handle_websocket(ws_stream, peer_addr).await
    }

    /// Main WebSocket handler - Brook-style simplified flow
    async fn handle_websocket<S>(
        &self,
        ws_stream: tokio_tungstenite::WebSocketStream<S>,
        peer_addr: SocketAddr,
    ) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut ws_write, mut ws_read) = ws_stream.split();

        // 1. Perform X3DH handshake
        let hs = match self
            .perform_handshake(&mut ws_write, &mut ws_read, peer_addr)
            .await?
        {
            Some(r) => r,
            None => return Ok(()), // Handshake failed or rejected
        };
        let HandshakeResult {
            mut ratchet,
            mut registration,
        } = hs;

        // The session body, revocation-aware: when a reload revokes this
        // client key the receiver fires and the session is dropped (#32).
        let session = async {
            // 2. Read first encrypted frame (contains target address)
            let target_addr = match self.read_target_address(&mut ws_read, &mut ratchet).await? {
                Some(addr) => addr,
                None => {
                    debug!("No target address received from {}", peer_addr);
                    return Ok(());
                }
            };

            debug!(
                "Connecting to target {}:{} ({:?}) for {}",
                target_addr.host, target_addr.port, target_addr.protocol, peer_addr
            );

            // 3. Connect to target based on protocol
            match target_addr.protocol {
                ProtocolType::Tcp => {
                    let target = match self.connect_to_target(&target_addr).await {
                        Ok(stream) => stream,
                        Err(e) => {
                            debug!(
                                "Failed to connect to {}:{}: {}",
                                target_addr.host, target_addr.port, e
                            );
                            return Ok(());
                        }
                    };

                    debug!(
                        "Connected to {}:{} for {}",
                        target_addr.host, target_addr.port, peer_addr
                    );

                    // 4. Relay bidirectionally for TCP
                    match self
                        .relay_tcp(
                            ws_write,
                            ws_read,
                            target,
                            ratchet,
                            Self::LEGACY_TCP_IDLE_TIMEOUT,
                        )
                        .await
                    {
                        Ok(_) => debug!("Relay completed for {}", peer_addr),
                        Err(e) => debug!("Relay ended for {}: {}", peer_addr, e),
                    }
                }
                ProtocolType::Udp => {
                    // For UDP, use UDP relay
                    match self
                        .relay_udp(ws_write, ws_read, &target_addr, ratchet)
                        .await
                    {
                        Ok(_) => debug!("UDP Relay completed for {}", peer_addr),
                        Err(e) => debug!("UDP Relay ended for {}: {}", peer_addr, e),
                    }
                }
            }

            Ok(())
        };

        // Only `Ok(())` means "revoked" (B3): `Err(Closed)` says the
        // registration is already stale — that session is NOT revoked and
        // must keep running.
        let outcome: Result<()> = match registration.as_mut().and_then(|r| r.revoke_rx.as_mut()) {
            Some(rx) => match futures_util::future::select(Box::pin(session), rx).await {
                futures_util::future::Either::Left((res, _rx)) => res,
                futures_util::future::Either::Right((Ok(()), _session)) => {
                    debug!(
                        "session dropped: client key revoked (admission) for {}",
                        peer_addr
                    );
                    Ok(())
                }
                futures_util::future::Either::Right((Err(_), session)) => session.await,
            },
            None => session.await,
        };
        // The registration's Drop unregisters this session by id (B3).
        outcome
    }

    /// Perform X3DH handshake with client
    async fn perform_handshake<W, R, E>(
        &self,
        ws_write: &mut W,
        ws_read: &mut R,
        peer_addr: SocketAddr,
    ) -> Result<Option<HandshakeResult>>
    where
        W: SinkExt<Message, Error = E> + Unpin,
        R: StreamExt<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
            + Unpin,
        E: std::fmt::Debug,
    {
        // Wait for Hello message
        let msg = timeout(Duration::from_secs(5), ws_read.next()).await;
        let msg = match msg {
            Ok(Some(Ok(m))) => m,
            Ok(Some(Err(e))) => {
                debug!("WebSocket error from {}: {}", peer_addr, e);
                return Ok(None);
            }
            Ok(None) => {
                debug!("Connection closed by {} before handshake", peer_addr);
                return Ok(None);
            }
            Err(_) => {
                debug!("Handshake timeout from {}", peer_addr);
                return Ok(None);
            }
        };

        // Parse Hello
        let hello: HandshakeMessage = match serde_json::from_slice(&msg.into_data()) {
            Ok(h) => h,
            Err(e) => {
                debug!("Failed to parse Hello message from {}: {}", peer_addr, e);
                return Ok(None);
            }
        };

        match hello {
            HandshakeMessage::Hello {
                version,
                auth_method,
                ephemeral_key,
                identity_key,
                capabilities,
                ..
            } => {
                // Protocol version detection and compatibility check
                debug!(
                    "Client protocol version from {}: {} (server: {})",
                    peer_addr,
                    version,
                    ProtocolVersion::CURRENT
                );

                // Check protocol version compatibility
                // V2 clients (1.x) use oneshot synchronization
                // V1 clients (legacy) may have race conditions
                if !version.is_compatible_with(&ProtocolVersion::CURRENT) {
                    debug!(
                        "Protocol version mismatch from {}: {} (expected {})",
                        peer_addr,
                        version,
                        ProtocolVersion::CURRENT
                    );
                    let error_response = HandshakeMessage::Error {
                        code: 1,
                        message: "Protocol version mismatch".to_string(),
                    };
                    let _ = ws_write
                        .send(Message::Binary(serde_json::to_vec(&error_response)?))
                        .await;
                    return Ok(None);
                }

                // Log client type for debugging
                if version.minor >= 1 {
                    debug!(
                        "V2 client detected from {} (enhanced synchronization)",
                        peer_addr
                    );
                } else {
                    debug!("V1 client detected from {} (legacy mode)", peer_addr);
                }

                // Check authentication method
                if auth_method != AuthMethod::X3DH {
                    debug!(
                        "Unsupported auth method from {}: {:?}",
                        peer_addr, auth_method
                    );
                    let error_response = HandshakeMessage::Error {
                        code: 2,
                        message: "Unsupported authentication method".to_string(),
                    };
                    let _ = ws_write
                        .send(Message::Binary(serde_json::to_vec(&error_response)?))
                        .await;
                    return Ok(None);
                }

                // Get X3DH responder
                let responder = match self.x3dh_responder.as_ref() {
                    Some(r) => r,
                    None => {
                        error!("X3DH not configured on server");
                        let error_response = HandshakeMessage::Error {
                            code: 3,
                            message: "X3DH not available".to_string(),
                        };
                        let _ = ws_write
                            .send(Message::Binary(serde_json::to_vec(&error_response)?))
                            .await;
                        return Ok(None);
                    }
                };

                // Extract keys from Hello message
                let client_ephemeral = match ephemeral_key {
                    Some(key) if key.len() == 32 => {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&key);
                        arr
                    }
                    _ => {
                        debug!("Invalid or missing ephemeral key from {}", peer_addr);
                        return Ok(None);
                    }
                };

                let client_identity = match identity_key {
                    Some(key) if key.len() == 32 => {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&key);
                        arr
                    }
                    _ => {
                        debug!("Invalid or missing identity key from {}", peer_addr);
                        return Ok(None);
                    }
                };

                // Perform X3DH agreement
                let (shared_secret, ratchet_version) = match responder.agree(
                    &client_identity,
                    &client_ephemeral,
                    false,
                    capabilities.unwrap_or(0),
                ) {
                    Ok(pair) => pair,
                    Err(e) => {
                        debug!("X3DH agreement failed from {}: {}", peer_addr, e);
                        return Ok(None);
                    }
                };

                debug!("X3DH handshake successful from {}", peer_addr);

                // Initialize Double Ratchet as Bob (responder)
                let ratchet = DoubleRatchet::init_bob(shared_secret, ratchet_version);

                // Send ServerHello response
                // Note: Server doesn't generate an ephemeral key in X3DH - only the client does.
                // The ephemeral_key field is kept for protocol compatibility but is empty.
                let public_bundle = responder.get_public_bundle();
                let response = server_hello(&public_bundle);

                ws_write
                    .send(Message::Binary(serde_json::to_vec(&response)?))
                    .await
                    .map_err(|e| anyhow::anyhow!("Failed to send ServerHello: {:?}", e))?;

                // Admission: after proof of possession (S1). Legacy
                // clients (no v2 capability) keep the old flow — admitted
                // in learn mode but NOT recorded. v2-capable clients get a
                // third flight: ClientAuth carries a MAC over the full
                // transcript (Hello + ServerHello), keyed from the X3DH
                // shared secret.
                let client_caps = capabilities.unwrap_or(0);
                let proven = if client_caps & rvpn_core::crypto::x3dh::CAP_RATCHET_V2 != 0 {
                    let kc = rvpn_core::crypto::admission::derive_confirm_key(&shared_secret);
                    let transcript = rvpn_core::crypto::admission::transcript(
                        &client_identity,
                        &client_ephemeral,
                        &None,
                        client_caps,
                        &public_bundle.identity_key,
                        &public_bundle.identity_x25519_key,
                        &[],
                        &public_bundle.signed_prekey,
                        &public_bundle.prekey_signature,
                        public_bundle.capabilities,
                    );
                    let admission_on = self.admission.is_enabled();
                    // Ping-tolerant wait (nit): control frames inside the
                    // deadline never count as the flight and never kill it.
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                    let flight = loop {
                        match tokio::time::timeout_at(deadline, ws_read.next()).await {
                            Ok(Some(Ok(Message::Ping(_)))) | Ok(Some(Ok(Message::Pong(_)))) => {
                                continue;
                            }
                            Ok(Some(Ok(Message::Binary(data)))) => break Some(data),
                            _ => break None,
                        }
                    };
                    match flight {
                        Some(data) => match serde_json::from_slice::<HandshakeMessage>(&data) {
                            Ok(HandshakeMessage::ClientAuth { admission_mac, .. }) => {
                                match admission_mac
                                    .as_deref()
                                    .and_then(|m| <[u8; 32]>::try_from(m).ok())
                                {
                                    Some(mac)
                                        if rvpn_core::crypto::admission::verify_mac(
                                            &kc,
                                            &transcript,
                                            &mac,
                                        ) =>
                                    {
                                        true
                                    }
                                    // A wrong or missing MAC is a protocol
                                    // failure, never an admission refusal
                                    // (S1) — but only when admission is
                                    // deciding. Disabled: fall through as
                                    // an ordinary unproven client.
                                    _ if admission_on => {
                                        debug!("invalid ClientAuth MAC from {}", peer_addr);
                                        let _ = ws_write.send(Message::Close(None)).await;
                                        return Ok(None);
                                    }
                                    _ => false,
                                }
                            }
                            _ if admission_on => {
                                debug!("expected ClientAuth from v2 client {}", peer_addr);
                                let _ = ws_write.send(Message::Close(None)).await;
                                return Ok(None);
                            }
                            _ => false,
                        },
                        // Timeout / close / garbage. Admission on: the
                        // handshake dies. Admission off: proceed as a
                        // legacy client (the iOS FFI path sends no
                        // ClientAuth yet — it must not hang here).
                        None if admission_on => {
                            debug!("ClientAuth deadline exceeded from {}", peer_addr);
                            return Ok(None);
                        }
                        None => {
                            debug!(
                                "no ClientAuth from v2 client {} (admission disabled); continuing as legacy",
                                peer_addr
                            );
                            false
                        }
                    }
                } else {
                    false
                };

                // Only a proven client gets an admission answer; the
                // refusal for unknown and revoked keys is ONE identical
                // code (S1).
                let (decision, registration) = self.admission.check(&client_identity, proven).await;
                if decision == AdmissionDecision::Refuse {
                    let refusal = HandshakeMessage::Error {
                        code: ADMISSION_REFUSAL_CODE,
                        message: ADMISSION_REFUSAL_MESSAGE.to_string(),
                    };
                    let _ = ws_write
                        .send(Message::Binary(serde_json::to_vec(&refusal)?))
                        .await;
                    return Ok(None);
                }

                // ServerAccept closes the flight for v2 clients; legacy
                // clients never wait for it, so nothing is sent to them.
                if proven {
                    let accept = HandshakeMessage::ServerAccept {
                        session_id: rvpn_core::protocol::SessionId::generate(),
                        session_token: vec![0u8; 32],
                        server_time: std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs(),
                    };
                    if ws_write
                        .send(Message::Binary(serde_json::to_vec(&accept)?))
                        .await
                        .is_err()
                    {
                        return Ok(None);
                    }
                }

                debug!("X3DH handshake completed with {}", peer_addr);

                Ok(Some(HandshakeResult {
                    ratchet,
                    registration,
                }))
            }
            _ => {
                debug!(
                    "Unexpected message type from {} during handshake",
                    peer_addr
                );
                Ok(None)
            }
        }
    }

    /// Read target address from first encrypted frame
    ///
    /// # Protocol Version Support
    /// - V2 clients: Use oneshot synchronization, target address sent immediately after handshake
    /// - V1 clients (legacy): May have timing issues, require longer timeout
    ///
    /// Timeout: 5 seconds (reduced from 30s for faster failure detection)
    async fn read_target_address<R>(
        &self,
        ws_read: &mut R,
        ratchet: &mut DoubleRatchet,
    ) -> Result<Option<TargetAddress>>
    where
        R: StreamExt<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
            + Unpin,
    {
        // Wait for first encrypted frame with 5 second timeout
        // This timeout is critical for detecting dead/hung connections quickly
        let data = loop {
            let msg = timeout(Duration::from_secs(5), ws_read.next()).await;

            match msg {
                Ok(Some(Ok(Message::Binary(data)))) => break data,
                Ok(Some(Ok(Message::Close(_)))) | Ok(None) => {
                    debug!("Connection closed before target address received");
                    return Ok(None);
                }
                Ok(Some(Ok(Message::Ping(_)))) => {
                    // Ignore ping frames and continue waiting
                    debug!("Received ping while waiting for target address, continuing...");
                    continue;
                }
                Ok(Some(Ok(_))) => {
                    // Ignore other non-binary messages and continue
                    debug!(
                        "Received non-binary message while waiting for target address, continuing..."
                    );
                    continue;
                }
                Ok(Some(Err(e))) => {
                    return Err(anyhow::anyhow!(
                        "WebSocket error waiting for target address: {}",
                        e
                    ));
                }
                Err(_) => {
                    return Err(anyhow::anyhow!(
                        "Timeout (5s) waiting for target address - client may be stuck or sending data out of order"
                    ));
                }
            }
        };

        // Decrypt the frame using Double Ratchet
        let decrypted = Self::decrypt_frame(&data, ratchet)?;
        // Strip 1KB boundary padding (client always pads before encryption)
        let plaintext = rvpn_core::protocol::padding::unpad_packet(&decrypted)
            .map_err(|e| anyhow::anyhow!("Failed to unpad target address frame: {}", e))?;

        // Debug: Log the decrypted plaintext
        tracing::debug!(
            "Received target address frame ({} bytes): {:?}",
            plaintext.len(),
            plaintext
        );
        if !plaintext.is_empty() {
            let host_len = plaintext[0] as usize;
            tracing::debug!(
                "Host length byte: {}, plaintext length: {}",
                host_len,
                plaintext.len()
            );
        }

        // Try parsing as target address format first: [host_len: u8][host_bytes][port: u16]
        // If that fails, try parsing as raw IP packet (for iOS multiplexed mode)
        let target_addr = if let Some(addr) = Self::parse_target_format(&plaintext) {
            Some(addr)
        } else if let Some((host, port, protocol)) =
            Self::parse_ip_packet_for_destination(&plaintext)
        {
            tracing::debug!(
                "Falling back to IP packet parsing for target: {}:{} ({:?})",
                host,
                port,
                protocol
            );
            Some(TargetAddress {
                host,
                port,
                protocol,
            })
        } else {
            tracing::error!("Failed to parse target address in any known format");
            return Err(anyhow::anyhow!("Invalid target address format"));
        };

        Ok(target_addr)
    }

    /// Parse target address: [host_len: u8][host_bytes][port: u16]
    fn parse_target_format(plaintext: &[u8]) -> Option<TargetAddress> {
        if plaintext.len() < 3 {
            return None;
        }

        let host_len = plaintext[0] as usize;

        // Validate hostname is not empty
        if host_len == 0 {
            return None;
        }

        // Validate hostname length per DNS spec (max 253 bytes total)
        const MAX_HOSTNAME_LEN: usize = 253;
        if host_len > MAX_HOSTNAME_LEN {
            debug!(
                "Rejecting target: hostname too long ({} bytes, max {})",
                host_len, MAX_HOSTNAME_LEN
            );
            return None;
        }

        if plaintext.len() < 1 + host_len + 2 {
            return None;
        }

        let host = String::from_utf8(plaintext[1..1 + host_len].to_vec()).ok()?;
        let port = u16::from_be_bytes([plaintext[1 + host_len], plaintext[1 + host_len + 1]]);

        Some(TargetAddress {
            host,
            port,
            protocol: ProtocolType::Tcp,
        })
    }

    /// Parse IP packet to extract destination (fallback for iOS multiplexed mode)
    fn parse_ip_packet_for_destination(plaintext: &[u8]) -> Option<(String, u16, ProtocolType)> {
        if plaintext.len() < 20 {
            return None;
        }

        let version = plaintext[0] >> 4;

        if version == 4 && plaintext.len() >= 20 {
            let ihl = (plaintext[0] & 0x0F) as usize;
            if ihl < 5 || plaintext.len() < ihl * 4 + 4 {
                return None;
            }
            let protocol = plaintext[9]; // IP protocol field
            let dst_ip = format!(
                "{}.{}.{}.{}",
                plaintext[16], plaintext[17], plaintext[18], plaintext[19]
            );
            let dst_port = u16::from_be_bytes([plaintext[ihl * 4 + 2], plaintext[ihl * 4 + 3]]);
            let proto_type = if protocol == 17 {
                ProtocolType::Udp
            } else {
                ProtocolType::Tcp
            };
            Some((dst_ip, dst_port, proto_type))
        } else if version == 6 && plaintext.len() >= 40 {
            let next_header = plaintext[6]; // Next header field
            let dst_ip = format!(
                "{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
                plaintext[24],
                plaintext[25],
                plaintext[26],
                plaintext[27],
                plaintext[28],
                plaintext[29],
                plaintext[30],
                plaintext[31],
                plaintext[32],
                plaintext[33],
                plaintext[34],
                plaintext[35],
                plaintext[36],
                plaintext[37],
                plaintext[38],
                plaintext[39]
            );
            let dst_port = u16::from_be_bytes([plaintext[42], plaintext[43]]);
            let proto_type = if next_header == 17 {
                ProtocolType::Udp
            } else {
                ProtocolType::Tcp
            };
            Some((dst_ip, dst_port, proto_type))
        } else {
            None
        }
    }

    /// Connect to target server
    async fn connect_to_target(&self, target: &TargetAddress) -> Result<TcpStream> {
        let cache_key = format!("{}:{}", target.host, target.port);

        // Check DNS cache
        let addrs: Vec<SocketAddr> = {
            let cache = self.dns_cache.lock().await;
            if let Some(entry) = cache.get(&cache_key) {
                if entry.cached_at.elapsed() < Duration::from_secs(300) {
                    debug!("DNS cache hit for {}", target.host);
                    entry.addrs.clone()
                } else {
                    drop(cache);
                    self.resolve_and_cache(&target.host, target.port).await?
                }
            } else {
                drop(cache);
                self.resolve_and_cache(&target.host, target.port).await?
            }
        };

        // Connect to the first available address in parallel
        connect_fastest(addrs, &target.host).await
    }

    /// Resolve hostname and cache results
    async fn resolve_and_cache(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        debug!("DNS lookup for {}:{}", host, port);

        let mut addrs: Vec<SocketAddr> = self
            .upstream
            .lookup(host)
            .await?
            .into_iter()
            .map(|a| SocketAddr::new(a.ip(), port))
            .collect();

        if addrs.is_empty() {
            return Err(anyhow::anyhow!("No addresses found for {}:{}", host, port));
        }

        // Prefer IPv4 over IPv6 for faster connections on most networks
        addrs.sort_by_key(|a| match a.ip() {
            std::net::IpAddr::V4(_) => 0,
            std::net::IpAddr::V6(_) => 1,
        });

        let entry = DnsEntry {
            addrs: addrs.clone(),
            cached_at: Instant::now(),
            ttl: Duration::from_secs(300),
        };

        let mut cache = self.dns_cache.lock().await;
        prune_dns_cache(&mut cache);
        cache.insert(format!("{}:{}", host, port), entry);

        Ok(addrs)
    }

    /// Idle timeout for the legacy (one-WebSocket-per-flow) TCP relay.
    ///
    /// Only real data frames count as activity — WebSocket pings do NOT.
    /// The client's ping task keeps sending pings even after the client-side
    /// relay has exited on an error path (local RST etc.); counting pings
    /// here would let such zombie flows pin this relay and its target
    /// connection forever.
    const LEGACY_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

    /// Relay data bidirectionally between WebSocket and TCP target
    pub(crate) async fn relay_tcp<S>(
        &self,
        ws_write: futures_util::stream::SplitSink<tokio_tungstenite::WebSocketStream<S>, Message>,
        mut ws_read: futures_util::stream::SplitStream<tokio_tungstenite::WebSocketStream<S>>,
        target: TcpStream,
        ratchet: DoubleRatchet,
        idle_timeout: Duration,
    ) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut target_read, mut target_write) = target.into_split();

        // Share ratchet between tasks using Arc<Mutex>
        let ratchet = std::sync::Arc::new(tokio::sync::Mutex::new(ratchet));

        // Share the sink between task 3 and the post-race Close send below
        let ws_write = std::sync::Arc::new(tokio::sync::Mutex::new(ws_write));

        // Channel for target -> WebSocket direction
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(100);

        // Use JoinSet so ALL tasks are aborted when any one completes
        let mut tasks: JoinSet<Result<()>> = JoinSet::new();

        // Clone ratchet for the spawned tasks
        let ratchet_for_ws = ratchet.clone();
        let ratchet_for_send = ratchet.clone();
        let ws_write_for_send = ws_write.clone();
        // Poll the idle deadline at most every 60s, but faster when the
        // timeout itself is shorter (tests).
        let idle_check_interval = idle_timeout.min(Duration::from_secs(60));

        // Task 1: WebSocket -> Target (decrypt and forward)
        tasks.spawn(async move {
            let mut last_activity = Instant::now();
            // Interval (not a per-loop sleep) so frequent messages — e.g. a
            // zombie client's ping stream — cannot keep resetting the check.
            let mut idle_check = tokio::time::interval(idle_check_interval);
            idle_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    msg = ws_read.next() => {
                        match msg {
                            Some(Ok(Message::Binary(data))) => {
                                last_activity = Instant::now();

                                // Decrypt frame using Double Ratchet
                                let decrypted = {
                                    let mut ratchet_guard = ratchet_for_ws.lock().await;
                                    match Self::decrypt_frame(&data, &mut ratchet_guard) {
                                        Ok(data) => data,
                                        Err(e) => {
                                            error!("Decryption error: {}", e);
                                            break;
                                        }
                                    }
                                };

                                // Strip padding
                                let plaintext = match rvpn_core::protocol::padding::unpad_packet(&decrypted) {
                                    Ok(data) => data,
                                    Err(e) => {
                                        error!("Unpad error: {}", e);
                                        break;
                                    }
                                };

                                // Write to target
                                if let Err(e) = target_write.write_all(&plaintext).await {
                                    error!("Write to target failed: {}", e);
                                    break;
                                }
                            }
                            Some(Ok(Message::Ping(_))) => {
                                // Pong handled by tungstenite automatically.
                                //
                                // Deliberately NOT counted as activity: the
                                // client's ping task keeps pinging even after
                                // its relay exited on an error path, and
                                // counting pings would pin zombie flows here
                                // forever (see LEGACY_TCP_IDLE_TIMEOUT).
                            }
                            Some(Ok(Message::Close(_))) | None => {
                                break;
                            }
                            Some(Ok(_)) => {
                                // Ignore other message types
                            }
                            Some(Err(e)) => {
                                debug!("WebSocket read error: {}", e);
                                break;
                            }
                        }
                    }
                    _ = idle_check.tick() => {
                        if last_activity.elapsed() > idle_timeout {
                            debug!("Idle timeout, closing connection");
                            break;
                        }
                    }
                }
            }
            Ok(())
        });

        // Task 2: Target -> Channel (read and send to channel)
        tasks.spawn(async move {
            // 8190, not 8192 — pad_packet reserves 2 bytes for padding-length field
            let mut buf = [0u8; 8190];

            loop {
                match target_read.read(&mut buf).await {
                    Ok(0) => {
                        // Connection closed
                        break;
                    }
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        error!("Read from target failed: {}", e);
                        break;
                    }
                }
            }
            Ok(())
        });

        // Task 3: Channel -> WebSocket (encrypt and send)
        tasks.spawn(async move {
            while let Some(data) = rx.recv().await {
                let encrypted = {
                    let mut ratchet_guard = ratchet_for_send.lock().await;
                    Self::encrypt_frame(&data, &mut ratchet_guard)
                };
                let encrypted = match encrypted {
                    Ok(e) => e,
                    Err(e) => {
                        error!("Encryption error: {}", e);
                        break;
                    }
                };
                let mut sink = ws_write_for_send.lock().await;
                if let Err(e) = sink.send(Message::Binary(encrypted)).await {
                    error!("WebSocket send error: {}", e);
                    break;
                }
            }
            Ok(())
        });

        // Wait for the first task to complete; all remaining tasks are then aborted.
        if let Some(result) = tasks.join_next().await {
            match result {
                Ok(Ok(())) => {
                    debug!("Relay sub-task completed normally");
                }
                Ok(Err(e)) => {
                    debug!("Relay sub-task error: {}", e);
                }
                Err(je) => {
                    // Task was aborted — this is normal during shutdown
                    debug!("Relay sub-task aborted: {:?}", je);
                }
            }
            tasks.abort_all();
        }

        // Best-effort notify the client on EVERY exit path — most importantly
        // the target-EOF path, which previously dropped the socket without a
        // WebSocket Close (clients saw Protocol(ResetWithoutClosingHandshake)).
        {
            let mut sink = ws_write.lock().await;
            let _ = sink.send(Message::Close(None)).await;
        }

        // Graceful shutdown: give TLS time to send close_notify
        tokio::time::sleep(Duration::from_millis(50)).await;

        Ok(())
    }

    /// Relay data bidirectionally between WebSocket and UDP target
    async fn relay_udp<S>(
        &self,
        mut ws_write: futures_util::stream::SplitSink<
            tokio_tungstenite::WebSocketStream<S>,
            Message,
        >,
        mut ws_read: futures_util::stream::SplitStream<tokio_tungstenite::WebSocketStream<S>>,
        target_addr: &TargetAddress,
        ratchet: DoubleRatchet,
    ) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        use tokio::net::UdpSocket;

        // Bind a local UDP socket
        let local_addr = SocketAddr::from(([0, 0, 0, 0], 0));
        let udp_socket = UdpSocket::bind(local_addr).await?;

        // Resolve and select only an address allowed by the shared egress policy.
        let target_socket_addr = match self
            .resolve_and_cache(&target_addr.host, target_addr.port)
            .await
        {
            Ok(addrs) => select_udp_target(addrs).ok_or_else(|| {
                anyhow::anyhow!(
                    "No permitted addresses resolved for {}:{}",
                    target_addr.host,
                    target_addr.port
                )
            })?,
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "Failed to resolve {}:{}: {}",
                    target_addr.host,
                    target_addr.port,
                    e
                ));
            }
        };

        debug!("UDP relay to {} ({})", target_socket_addr, target_addr.host);

        // Share ratchet between tasks using Arc<Mutex>
        let ratchet = std::sync::Arc::new(tokio::sync::Mutex::new(ratchet));

        // Clone ratchet for the spawned tasks
        let ratchet_for_ws = ratchet.clone();
        let ratchet_for_send = ratchet.clone();
        let udp_socket = std::sync::Arc::new(udp_socket);
        let udp_socket_for_recv = udp_socket.clone();

        // Channel for UDP -> WebSocket direction
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(100);

        // Use JoinSet so ALL tasks are aborted when any one completes
        let mut tasks: JoinSet<Result<()>> = JoinSet::new();

        // Task 1: WebSocket -> UDP (decrypt and forward)
        tasks.spawn(async move {
            let mut last_activity = Instant::now();
            let timeout = Duration::from_secs(60); // 1 minute idle timeout for UDP
            // Interval (not a per-loop sleep) so frequent messages cannot
            // keep resetting the idle check.
            let mut idle_check = tokio::time::interval(Duration::from_secs(10));
            idle_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    msg = ws_read.next() => {
                        match msg {
                            Some(Ok(Message::Binary(data))) => {
                                last_activity = Instant::now();

                                // Decrypt frame using Double Ratchet
                                let decrypted = {
                                    let mut ratchet_guard = ratchet_for_ws.lock().await;
                                    match Self::decrypt_frame(&data, &mut ratchet_guard) {
                                        Ok(data) => data,
                                        Err(e) => {
                                            error!("Decryption error: {}", e);
                                            continue;
                                        }
                                    }
                                };

                                // Strip padding
                                let plaintext = match rvpn_core::protocol::padding::unpad_packet(&decrypted) {
                                    Ok(data) => data,
                                    Err(e) => {
                                        error!("Unpad error: {}", e);
                                        continue;
                                    }
                                };

                                // Send to UDP target
                                if let Err(e) = udp_socket.send_to(&plaintext, target_socket_addr).await {
                                    error!("UDP send failed: {}", e);
                                    break;
                                }
                            }
                            Some(Ok(Message::Ping(_))) => {
                                // Not counted as activity — see relay_tcp's
                                // Ping arm (zombie-flow prevention).
                            }
                            Some(Ok(Message::Close(_))) | None => {
                                break;
                            }
                            Some(Ok(_)) => {}
                            Some(Err(e)) => {
                                debug!("WebSocket read error: {}", e);
                                break;
                            }
                        }
                    }
                    _ = idle_check.tick() => {
                        if last_activity.elapsed() > timeout {
                            debug!("UDP idle timeout, closing connection");
                            break;
                        }
                    }
                }
            }
            Ok(())
        });

        // Task 2: UDP -> Channel (receive and send to channel)
        tasks.spawn(async move {
            // 8190, not 8192 — pad_packet reserves 2 bytes for padding-length field
            let mut buf = [0u8; 8190];

            loop {
                match udp_socket_for_recv.recv_from(&mut buf).await {
                    Ok((n, _from)) => {
                        if tx.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        error!("UDP recv failed: {}", e);
                        break;
                    }
                }
            }
            Ok(())
        });

        // Task 3: Channel -> WebSocket (encrypt and send)
        tasks.spawn(async move {
            while let Some(data) = rx.recv().await {
                let mut ratchet_guard = ratchet_for_send.lock().await;
                match Self::encrypt_frame(&data, &mut ratchet_guard) {
                    Ok(encrypted) => {
                        if let Err(e) = ws_write.send(Message::Binary(encrypted)).await {
                            error!("WebSocket send error: {}", e);
                            break;
                        }
                    }
                    Err(e) => {
                        error!("Encryption error: {}", e);
                        break;
                    }
                }
            }
            Ok(())
        });

        // Wait for the first task to complete; all remaining tasks are then aborted.
        if let Some(result) = tasks.join_next().await {
            match result {
                Ok(Ok(())) => {
                    debug!("UDP relay sub-task completed normally");
                }
                Ok(Err(e)) => {
                    debug!("UDP relay sub-task error: {}", e);
                }
                Err(je) => {
                    debug!("UDP relay sub-task aborted: {:?}", je);
                }
            }
            tasks.abort_all();
        }

        Ok(())
    }

    /// Encrypt a frame using Double Ratchet
    /// Format: [serialized RatchetMessage]
    fn encrypt_frame(data: &[u8], ratchet: &mut DoubleRatchet) -> Result<Vec<u8>> {
        // Pad to 1KB boundary before encryption
        let padded = rvpn_core::protocol::padding::pad_packet(data)
            .map_err(|e| anyhow::anyhow!("Padding failed: {}", e))?;

        // Encrypt with Double Ratchet
        let message = ratchet
            .encrypt(&padded, &[0x01]) // 0x01 = ProxyData payload type
            .map_err(|e| anyhow::anyhow!("Double Ratchet encryption failed: {}", e))?;

        // Serialize the RatchetMessage
        let serialized = message
            .to_bytes()
            .map_err(|e| anyhow::anyhow!("Failed to serialize RatchetMessage: {}", e))?;

        Ok(serialized)
    }

    /// Decrypt a frame using Double Ratchet
    fn decrypt_frame(data: &[u8], ratchet: &mut DoubleRatchet) -> Result<Vec<u8>> {
        tracing::trace!("Decrypting frame: {} bytes", data.len());

        // Deserialize the RatchetMessage
        let message = RatchetMessage::from_bytes(data).map_err(|e| {
            tracing::error!(
                "Failed to deserialize RatchetMessage: {}. Raw data (first 100 bytes): {:?}",
                e,
                &data[..data.len().min(100)]
            );
            anyhow::anyhow!("Failed to deserialize RatchetMessage: {}", e)
        })?;

        tracing::trace!(
            "Deserialized RatchetMessage: header.message_number={}, payload_type={}",
            message.header.message_number,
            message.header.payload_type
        );

        // Use appropriate AAD based on payload_type from header
        // Must match client's AAD logic for successful decryption
        // 0x00 = Desktop protocol (V1 legacy), 0x01+ = Multiplexed protocol (V2)
        let aad: &[u8] = match message.header.payload_type {
            0x00 => &[0x00], // Desktop protocol (V1 legacy) - raw packet mode
            0x01 => &[0x01], // Data
            0x02 => &[0x02], // Admin
            0x03 => &[0x03], // KeepAlive
            0x04 => &[0x04], // Padding
            0x05 => &[0x05], // ProxyConnect
            0x06 => &[0x06], // ProxyResponse
            0x07 => &[0x07], // ProxyData
            0x08 => &[0x08], // DnsQuery
            0x09 => &[0x09], // DnsResponse
            0x0A => &[0x0A], // ProxyDataBatch
            0x0B => &[0x0B], // UdpInit
            0x0C => &[0x0C], // UdpData
            _ => {
                error!(
                    "[SERVER] Unknown payload type: {}",
                    message.header.payload_type
                );
                return Err(anyhow::anyhow!(
                    "Unknown payload type: {}",
                    message.header.payload_type
                ));
            }
        };

        // Decrypt with Double Ratchet
        let plaintext = ratchet.decrypt(&message, aad).map_err(|e| {
            tracing::error!("Double Ratchet decryption failed (AAD={:?}): {:?}", aad, e);
            anyhow::anyhow!("Double Ratchet decryption failed: {}", e)
        })?;

        tracing::trace!("Decrypted plaintext: {} bytes", plaintext.len());
        Ok(plaintext)
    }
}

/// Simple rate limiter
#[derive(Debug)]
pub struct RateLimiter {
    max_per_minute: u32,
    max_connections: u32,
    requests: std::collections::HashMap<std::net::IpAddr, (u32, Instant)>,
}

impl RateLimiter {
    pub fn new(max_connections_per_ip: u32, max_handshakes_per_minute: u32) -> Self {
        Self {
            max_per_minute: max_handshakes_per_minute,
            max_connections: max_connections_per_ip,
            requests: std::collections::HashMap::new(),
        }
    }

    pub fn check(&self, ip: &std::net::IpAddr) -> bool {
        let now = Instant::now();

        if let Some((count, start)) = self.requests.get(ip) {
            let elapsed = now.duration_since(*start);
            if elapsed.as_secs() < 60 {
                return *count < self.max_per_minute && *count < self.max_connections;
            }
        }

        true
    }

    /// Atomically check rate limit and record the request if allowed.
    /// Performs lazy cleanup of stale entries (older than 60 seconds).
    pub fn check_and_record(&mut self, ip: &std::net::IpAddr) -> bool {
        let now = Instant::now();

        // Lazy cleanup: remove stale entries older than 60 seconds
        self.requests
            .retain(|_, (_, start)| now.duration_since(*start).as_secs() < 60);

        if let Some((count, start)) = self.requests.get(ip) {
            let elapsed = now.duration_since(*start);
            if elapsed.as_secs() < 60 {
                if *count >= self.max_per_minute || *count >= self.max_connections {
                    return false;
                }
                self.requests.insert(*ip, (count + 1, now));
                return true;
            }
        }

        // New entry or expired window
        self.requests.insert(*ip, (1, now));
        true
    }

    pub fn record(&mut self, ip: std::net::IpAddr) {
        let now = Instant::now();

        if let Some((count, start)) = self.requests.get_mut(&ip) {
            let elapsed = now.duration_since(*start);
            if elapsed.as_secs() < 60 {
                *count += 1;
                return;
            }
        }

        self.requests.insert(ip, (1, now));
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(5, 10)
    }
}

/// Multiplexed VPN handler - One WebSocket = Multiple TCP connections
/// Uses X3DH handshake + Double Ratchet encryption
/// Frame format: [flow_id: u32 (BE)][payload_len: u16 (BE)][payload: bytes]
pub struct MultiplexerHandler {
    /// Upstream resolvers for CONNECT target hostnames (host fallback when unset)
    upstream: DnsUpstream,
    #[allow(dead_code)]
    config: ServerConfig,
    x3dh_responder: Option<Arc<X3DHResponder>>,
    dns_cache: DnsCache,
    admission: crate::admission::Admission,
}

impl MultiplexerHandler {
    pub fn new(
        config: ServerConfig,
        admission: crate::admission::Admission,
        upstream: DnsUpstream,
    ) -> Result<Self> {
        let x3dh_responder = Some(Arc::new(crate::private_files::load_responder(&config)?));

        Ok(Self {
            config,
            x3dh_responder,
            dns_cache: std::sync::Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            admission,
            upstream,
        })
    }

    /// Handle multiplexed WebSocket connection
    pub async fn handle_connection<S>(
        &self,
        ws_stream: tokio_tungstenite::WebSocketStream<S>,
        peer_addr: SocketAddr,
        tun_server: Option<Arc<dyn TunWriter>>,
        tun_config: TunNetworkConfig,
    ) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        debug!("MUX: New multiplexed connection from {}", peer_addr);

        // Create and run the session handler
        let session = MultiplexerSession::new(
            ws_stream,
            self.x3dh_responder.clone(),
            self.dns_cache.clone(),
            peer_addr,
            tun_server,
            tun_config,
            self.admission.clone(),
            self.upstream.clone(),
        );

        session.run().await
    }
}

pub struct TunHandler {
    inner: MultiplexerHandler,
    tun_server: Option<Arc<dyn TunWriter>>,
    tun_config: TunNetworkConfig,
}

impl TunHandler {
    pub fn new(
        config: ServerConfig,
        tun_server: Option<Arc<dyn TunWriter>>,
        admission: crate::admission::Admission,
        upstream: DnsUpstream,
    ) -> Result<Self> {
        Ok(Self {
            inner: MultiplexerHandler::new(config.clone(), admission, upstream)?,
            tun_server,
            tun_config: config.tun,
        })
    }

    pub async fn handle_connection<S>(
        &self,
        ws_stream: tokio_tungstenite::WebSocketStream<S>,
        peer_addr: SocketAddr,
    ) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        self.inner
            .handle_connection(
                ws_stream,
                peer_addr,
                self.tun_server.clone(),
                self.tun_config.clone(),
            )
            .await
    }
}

/// Message for sending data back to the WebSocket
pub(crate) enum MuxMessage {
    Data { flow_id: u32, data: Vec<u8> },
    Control(ControlMessage),
}

/// Capacity of the per-flow uplink (client → target) write queue.
///
/// Bounded on purpose: with credit-based flow control a well-behaved client
/// has at most INITIAL_FLOW_WINDOW bytes in flight, so 64 messages (~512 KB
/// of 8 KB frames) can only fill when the client is over-sending beyond its
/// credits. A full queue closes the flow instead of blocking the WebSocket
/// receive loop (head-of-line blocking of every other flow).
const FLOW_UPLINK_QUEUE_CAP: usize = 64;

/// Capacity of the session-wide control channel. Control frames (FlowCreated,
/// CloseFlow, WindowUpdate, Pong) are small and latency-critical; they are
/// drained ahead of data frames by the WebSocket sender.
const CONTROL_CHANNEL_CAP: usize = 256;

/// Server-side state for one multiplexed flow.
pub(crate) struct ServerFlow {
    /// Uplink (client → target) write queue. Drained by the per-flow writer
    /// task (`spawn_flow_writer`), which owns the target socket's write half
    /// and grants WindowUpdate credits to the client after each write.
    pub(crate) to_target_tx: tokio::sync::mpsc::Sender<Bytes>,
    /// Downlink (target → client) send credits. Granted by client
    /// WindowUpdate control messages; consumed one byte per payload byte the
    /// flow's read relay (`spawn_flow_relay`) sends to the client.
    pub(crate) send_credits: Arc<FlowSendCredits>,
    /// Abort handle for the flow's read relay task. Aborted whenever the
    /// flow is removed from the map so a relay parked at zero credits in
    /// `wait_for_credit_or_stall` dies with its flow instead of lingering
    /// (and holding the target connection open) until the stall valve fires.
    pub(crate) relay_task: tokio::task::AbortHandle,
    /// Abort handle for the flow's uplink writer task (see `relay_task`).
    pub(crate) writer_task: tokio::task::AbortHandle,
}

pub(crate) type FlowMap = Arc<Mutex<HashMap<u32, Arc<ServerFlow>>>>;

/// Remove a flow from the map and abort its relay and writer tasks.
///
/// Every flow-removal path goes through here so the flow's spawned tasks
/// die with the flow: without the abort, a relay parked at zero credits in
/// `wait_for_credit_or_stall` would linger (and hold the target socket open)
/// until the 60s stall valve fired, then log a stall warning for a flow the
/// client had already closed cleanly.
///
/// The two exceptions are the internal removals inside the relay and writer
/// tasks themselves: those abort only the SIBLING task, because aborting the
/// currently executing task would cancel its own remaining cleanup (the
/// CloseFlow notification) at the next await point.
pub(crate) async fn remove_flow(flows: &FlowMap, flow_id: u32) -> Option<Arc<ServerFlow>> {
    let flow = flows.lock().await.remove(&flow_id);
    if let Some(flow) = &flow {
        flow.relay_task.abort();
        flow.writer_task.abort();
    }
    flow
}

/// Pending per-flow data buffered before a flow is established.
/// Maps flow ID to a queue of (payload, sequence_number, age).
type PendingFlows =
    tokio::sync::Mutex<std::collections::HashMap<u32, Vec<(Vec<u8>, u64, Duration)>>>;

/// Pre-created TCP connections ready for immediate use.
/// Key: "target:port", Value: queue of (insertion time, TcpStream).
/// Avoids repeated DNS resolution + TCP connect to the same CDN hosts.
type TcpPool = Arc<Mutex<HashMap<String, VecDeque<(std::time::Instant, tokio::net::TcpStream)>>>>;

/// Maximum time a pooled connection may sit idle before it is considered
/// dead. Servers and middleboxes drop idle TCP aggressively (CDN idle
/// timeouts are typically 30–120s, NATs often less), so entries older than
/// this are never handed to a new flow.
const TCP_POOL_MAX_IDLE: Duration = Duration::from_secs(30);

/// Check whether a pooled connection is still usable without consuming data.
///
/// A closed connection is readable at EOF (`try_read` → `Ok(0)`). A live but
/// idle one returns `WouldBlock`. Any data actually arriving on a pooled
/// pre-connection would be a protocol surprise (we never wrote to it), so
/// `Ok(n > 0)` is treated as unusable rather than risking byte loss.
fn tcp_pool_entry_usable(inserted: std::time::Instant, stream: &tokio::net::TcpStream) -> bool {
    if inserted.elapsed() > TCP_POOL_MAX_IDLE {
        return false;
    }
    let mut probe = [0u8; 1];
    match stream.try_read(&mut probe) {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => true,
        _ => false,
    }
}

/// Individual multiplexed session handler
#[allow(dead_code)]
pub struct MultiplexerSession<S> {
    /// Upstream resolvers for CONNECT target hostnames (host fallback when unset)
    upstream: DnsUpstream,
    ws: tokio_tungstenite::WebSocketStream<S>,
    ratchet: Option<DoubleRatchet>,
    flows: FlowMap,
    x3dh_responder: Option<Arc<X3DHResponder>>,
    dns_cache: DnsCache,
    peer_addr: SocketAddr,
    tx: tokio::sync::mpsc::Sender<MuxMessage>,
    rx: Option<tokio::sync::mpsc::Receiver<MuxMessage>>,
    /// Separate channel for control frames so the WebSocket sender can
    /// prioritize them over queued bulk data.
    control_tx: tokio::sync::mpsc::Sender<ControlMessage>,
    control_rx: Option<tokio::sync::mpsc::Receiver<ControlMessage>>,
    /// Channel for sending TO TUN (write path)
    /// process_incoming_frame_static sends to this, TUN device receives via tun_write_rx
    tun_write_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    tun_write_rx: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    tun_server: Option<Arc<dyn TunWriter>>,
    tun_config: TunNetworkConfig,
    tcp_pool: TcpPool,
    /// Client's X25519 identity key from the X3DH handshake. Used as the
    /// stable TUN IP-pool lease key: peer_addr changes on every reconnect,
    /// so keying leases by identity lets a reconnecting client reclaim its
    /// previous tunnel IP (its utun interface keeps that address across a
    /// lightweight reconnect).
    client_identity: Option<[u8; 32]>,
    /// Client admission controller (#32).
    admission: crate::admission::Admission,
    /// Live admission registration: its receiver fires with `Ok(())` when
    /// a reload revokes this key; its Drop unregisters by id (B3).
    registration: Option<crate::admission::SessionRegistration>,
    /// Fires when a newer session on the same identity takes this
    /// session's tunnel address over (newest-wins); the select arm
    /// then ends this session.
    takeover_kill_rx: Option<tokio::sync::oneshot::Receiver<()>>,
}

impl<S> MultiplexerSession<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    #[allow(clippy::too_many_arguments)]
    fn new(
        ws: tokio_tungstenite::WebSocketStream<S>,
        x3dh_responder: Option<Arc<X3DHResponder>>,
        dns_cache: DnsCache,
        peer_addr: SocketAddr,
        tun_server: Option<Arc<dyn TunWriter>>,
        tun_config: TunNetworkConfig,
        admission: crate::admission::Admission,
        upstream: DnsUpstream,
    ) -> Self {
        let (tx, rx) = tokio::sync::mpsc::channel(2000);
        let (control_tx, control_rx) = tokio::sync::mpsc::channel(CONTROL_CHANNEL_CAP);
        // TUN write channel: process_incoming_frame_static sends to this, TUN device receives
        let (tun_write_tx, tun_write_rx) = tokio::sync::mpsc::channel(2000);
        Self {
            ws,
            ratchet: None,
            flows: Arc::new(Mutex::new(HashMap::new())),
            x3dh_responder,
            dns_cache,
            peer_addr,
            tx,
            rx: Some(rx),
            control_tx,
            control_rx: Some(control_rx),
            tun_write_tx,
            tun_write_rx: Some(tun_write_rx),
            tun_server,
            tun_config,
            tcp_pool: Arc::new(Mutex::new(HashMap::new())),
            upstream,
            client_identity: None,
            admission,
            registration: None,
            takeover_kill_rx: None,
        }
    }

    /// Stable identifier for TUN IP-pool leases: the client's X25519
    /// identity key from the X3DH handshake. peer_addr changes on every
    /// reconnect, so keying by peer_addr never lets the sticky-lease logic
    /// stick — every reconnect used to burn a fresh pool IP and silently
    /// blackhole the client's downlink (the utun interface keeps the first
    /// assigned address across a lightweight reconnect). Falls back to
    /// peer_addr if the handshake never completed (defensive; TUN
    /// allocation only runs after a successful handshake).
    fn tun_client_id(&self) -> String {
        match self.client_identity {
            Some(ik) => {
                let hex: String = ik.iter().map(|b| format!("{:02x}", b)).collect();
                format!("ik:{}", hex)
            }
            None => self.peer_addr.to_string(),
        }
    }

    async fn run(mut self) -> Result<()> {
        // 1. Perform X3DH handshake
        let mut ratchet = match self.perform_handshake().await? {
            Some(r) => r,
            None => {
                debug!("Handshake failed or rejected for {}", self.peer_addr);
                return Ok(());
            }
        };

        debug!("Multiplexed session established for {}", self.peer_addr);

        debug!(
            "MultiplexerSession: peer={}, tun_enabled={}, tun_server_some={}, dns_count={}, mtu={}",
            self.peer_addr,
            self.tun_config.enabled,
            self.tun_server.is_some(),
            self.tun_config.dns_servers.len(),
            self.tun_config.mtu
        );

        // 2. In TUN mode: allocate IP and send VirtualIp after X3DH
        //    Do this BEFORE splitting the WebSocket so we can send directly
        let mut allocated_ip_for_tun: Option<std::net::IpAddr> = None;
        // Random per-session tag for the INFO-level lifecycle lines
        // (up/down + reason). Random each session: unlinkable across
        // sessions, and it is not a client identifier under the log-privacy
        // suite (peer/tunnel IPs and identity stay at debug).
        let mut tun_session_tag: Option<String> = None;
        if self.tun_config.enabled {
            debug!(
                "TUN_MODE: tun_config.enabled=true for client {}",
                self.peer_addr
            );
            if let Some(ref tun_server) = self.tun_server {
                debug!(
                    "TUN_MODE: tun_server is Some, proceeding with allocation for {}",
                    self.peer_addr
                );
                // Allocate IP from pool, keyed by client identity so a
                // reconnecting client reclaims its previous tunnel IP
                let client_id = self.tun_client_id();
                match tun_server.allocate_ip(client_id).await {
                    Ok(allocated_ip) => {
                        debug!(
                            "Allocated IP {} for client {}",
                            allocated_ip, self.peer_addr
                        );
                        allocated_ip_for_tun = Some(allocated_ip);

                        // Build VirtualIp message
                        // Parse gateway IP from tun_ip (e.g., "10.200.0.1/24" -> "10.200.0.1")
                        let gateway_ip: Option<std::net::Ipv4Addr> = self
                            .tun_config
                            .tun_ip
                            .split('/')
                            .next()
                            .and_then(|ip| ip.parse().ok());

                        let internal_dns_servers = self.tun_config.internal_dns_servers.clone();

                        let virtual_ip = rvpn_core::protocol::VirtualIp {
                            ipv4: if let std::net::IpAddr::V4(v4) = allocated_ip {
                                Some(v4)
                            } else {
                                None
                            },
                            ipv6: None,
                            gateway_ip,
                            dns_servers: self.tun_config.dns_servers.clone(),
                            internal_dns_servers,
                            mtu: self.tun_config.mtu,
                        };

                        // Serialize VirtualIp as JSON
                        let virtual_ip_bytes = serde_json::to_vec(&virtual_ip)
                            .context("Failed to serialize VirtualIp")?;

                        // Use PayloadType::VirtualIp (0x0D) for IP assignment messages
                        let padded = rvpn_core::protocol::padding::pad_packet(&virtual_ip_bytes)
                            .map_err(|e| anyhow::anyhow!("Padding failed: {}", e))?;
                        let encrypted = ratchet
                            .encrypt(&padded, &[PayloadType::VirtualIp as u8])
                            .context("Failed to encrypt VirtualIp")?;
                        let serialized = encrypted
                            .to_bytes()
                            .context("Failed to serialize VirtualIp RatchetMessage")?;

                        // Send VirtualIp to client (before splitting WebSocket)
                        if let Err(e) = self.ws.send(Message::Binary(serialized)).await {
                            error!("Failed to send VirtualIp: {}", e);
                        } else {
                            debug!(
                                "Sent VirtualIp {} to client {}",
                                allocated_ip, self.peer_addr
                            );
                        }
                    }
                    Err(e) => {
                        error!("Failed to allocate a tunnel IP for a client: {}", e);
                        debug!("Tunnel IP allocation failed for {}: {}", self.peer_addr, e);
                    }
                }
            }
        }

        // Store ratchet in self for later use
        self.ratchet = Some(ratchet);

        // 3. Run WebSocket reader and writer concurrently
        let flows = self.flows.clone();
        let pending_flows: Arc<PendingFlows> =
            Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
        let peer_addr = self.peer_addr;
        let tx = self.tx.clone();
        let control_tx = self.control_tx.clone();
        let dns_cache = self.dns_cache.clone();
        let tun_server = self.tun_server.clone();
        let tun_config = self.tun_config.clone();
        let tun_write_tx = self.tun_write_tx.clone();
        // Captured before self.ws is moved by split(); used by the TUN
        // cleanup at the end of this function.
        let tun_client_id = self.tun_client_id();
        let (ws_write, mut ws_read) = self.ws.split();
        let rx = self.rx.take().expect("rx should be present");
        let control_rx = self
            .control_rx
            .take()
            .expect("control_rx should be present");
        let mut tun_write_rx = self
            .tun_write_rx
            .take()
            .expect("tun_write_rx should be present");

        // Wrap ws_write in Arc<Mutex> for sharing between tasks
        let ws_write = Arc::new(Mutex::new(ws_write));
        let ws_write_for_sender = ws_write.clone();
        let ws_write_for_tun = ws_write.clone();
        let ws_write_for_ping = ws_write.clone();

        // Wrap ratchet in Arc<Mutex> for sharing between tasks
        let ratchet = Arc::new(Mutex::new(self.ratchet.take().unwrap()));
        let ratchet_for_sender = ratchet.clone();
        let ratchet_for_tun = ratchet.clone();

        // Send-order serializer: the Double Ratchet assigns message numbers
        // at encrypt time, so wire order MUST match encrypt order. Both
        // run_ws_sender (mux data + control) and run_tun_response_loop
        // (TUN downlink batches) encrypt with this session ratchet and send
        // via ws_write; without serialization a later-encrypted frame from
        // one task can overtake an earlier-encrypted frame from the other,
        // and the client's ratchet drops it ("Message too old"). Hold the
        // send lock across encrypt→enqueue, but never hold the ratchet lock
        // across the send await.
        let send_lock = Arc::new(tokio::sync::Mutex::new(()));
        let send_lock_for_sender = send_lock.clone();
        let send_lock_for_tun = send_lock.clone();

        // Create channel for TUN response packets
        // TunServer sends raw packets here, we encrypt and send via WebSocket
        let (tun_response_tx, tun_response_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(100);

        // Register client with TunServer for TUN response routing
        if let Some(allocated_ip) = allocated_ip_for_tun {
            debug!("About to register client {} with TUN server", allocated_ip);
            if let Some(ref ts) = tun_server {
                debug!(
                    "tun_server is Some, calling register_session for {}",
                    allocated_ip
                );
                let (takeover_kill_tx, takeover_kill_rx) = tokio::sync::oneshot::channel::<()>();
                self.takeover_kill_rx = Some(takeover_kill_rx);
                match ts
                    .register_session(
                        allocated_ip,
                        tun_client_id.clone(),
                        tun_response_tx.clone(),
                        takeover_kill_tx,
                    )
                    .await
                {
                    Ok(()) => {
                        debug!(
                            "Successfully registered client {} with TUN server",
                            allocated_ip
                        );
                        // Tag from a fresh SessionId's first 4 bytes (the
                        // server's own RNG idiom — no new dependency).
                        let tag = rvpn_core::protocol::SessionId::generate().0[..4]
                            .iter()
                            .map(|b| format!("{:02x}", b))
                            .collect::<String>();
                        info!("TUN session up [{}]", tag);
                        tun_session_tag = Some(tag);
                    }
                    Err(e) => {
                        error!("Failed to register a client with the TUN server: {}", e);
                        debug!("TUN registration failed for {}: {}", allocated_ip, e);
                    }
                }
            } else {
                debug!(
                    "Cannot register client {} - tun_server is None!",
                    allocated_ip
                );
            }
        } else {
            warn!("Cannot register client - allocated_ip_for_tun is None!");
        }

        // Task to receive TUN response packets, batch, encrypt, and send via
        // WebSocket. See run_tun_response_loop for batching rationale and the
        // ratchet-lock/ws_write-lock discipline.
        let tun_response_task = Self::run_tun_response_loop(
            ratchet_for_tun,
            tun_response_rx,
            ws_write_for_tun,
            send_lock_for_tun,
        );

        // Task to receive from flows and send to WebSocket.
        // Locks are held briefly: ratchet only during encrypt, ws_write only
        // during send. This prevents a slow WebSocket write from blocking
        // other tasks that need the ratchet (like the receive path).
        // Control frames are drained ahead of queued data frames so a bulk
        // flow's backlog cannot delay flow lifecycle and WindowUpdate frames.
        // NOTE on ordering safety: encryption happens HERE, in this single
        // sender task, after dequeue — so the biased select can never put a
        // later-encrypted frame ahead of an earlier-encrypted one (message
        // numbers are assigned in dequeue order). The send_lock is only
        // needed to serialize against the OTHER encrypting task
        // (run_tun_response_loop).
        let ws_sender = Self::run_ws_sender(
            rx,
            control_rx,
            ratchet_for_sender,
            ws_write_for_sender,
            send_lock_for_sender,
        );

        // Task to consume packets from tun_write_rx and write to TUN device
        // process_incoming_frame_static sends to tun_write_tx, we forward to tun_server
        let tun_server_for_write = tun_server.clone();
        let tun_write_task = async move {
            while let Some(packet) = tun_write_rx.recv().await {
                if let Some(ref ts) = tun_server_for_write {
                    if let Err(e) = ts.write_to_tun(&packet).await {
                        error!("Failed to write to TUN device: {}", e);
                        break;
                    }
                } else {
                    error!("tun_server not available for TUN write");
                    break;
                }
            }
        };

        // Track last time we received any traffic from the client. TUN clients
        // send keepalives every 15s; if we see nothing for 90s the client is
        // likely dead (suspended process, dropped NAT mapping, etc.).
        let last_activity = Arc::new(std::sync::Mutex::new(Instant::now()));
        let last_activity_for_receiver = last_activity.clone();
        let last_activity_for_ping = last_activity.clone();

        // Task to receive from WebSocket and process.
        // The ratchet lock is held only during decrypt (fast), then released
        // before dispatching to flows. This prevents a slow target TCP write
        // from blocking the entire receive path.
        let ws_receiver = {
            let tx = tx.clone();
            let control_tx = control_tx.clone();
            let flows = flows.clone();
            let ratchet = ratchet.clone();
            let tun_server_for_receiver = tun_server.clone();
            let tcp_pool = self.tcp_pool.clone();
            // The session's assigned tunnel IP: the uplink source check in
            // dispatch_decrypted_frame compares every packet against it.
            let tun_assigned_ip = allocated_ip_for_tun;
            // Session tag for the mismatch debug lines (attributes a drop
            // to a session's up/down lifecycle lines).
            let tun_session_tag = tun_session_tag.clone();
            let session_start = Instant::now();
            let frame_counter = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let frame_counter_clone = frame_counter.clone();
            let last_activity = last_activity_for_receiver;

            async move {
                let idle_timeout = Duration::from_secs(90);
                loop {
                    let remaining =
                        idle_timeout.saturating_sub(last_activity.lock().unwrap().elapsed());
                    if remaining.is_zero() {
                        debug!(
                            "TUN client {} idle timeout (no traffic for {}s), closing",
                            peer_addr,
                            idle_timeout.as_secs()
                        );
                        break format!(
                            "idle timeout (no client traffic for {}s)",
                            idle_timeout.as_secs()
                        );
                    }
                    let msg = tokio::time::timeout(remaining, ws_read.next()).await;
                    match msg {
                        Ok(Some(Ok(Message::Binary(data)))) => {
                            *last_activity.lock().unwrap() = Instant::now();
                            let frame_num = frame_counter_clone
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                                + 1;
                            let elapsed = session_start.elapsed();

                            // Step 1: Decrypt — hold ratchet lock only during this fast operation
                            let decrypt_result = {
                                let mut ratchet_guard = ratchet.lock().await;
                                Self::decrypt_and_parse_frame(
                                    &data,
                                    &mut ratchet_guard,
                                    frame_num,
                                    peer_addr,
                                    elapsed,
                                )
                            };
                            // ratchet_guard dropped here — ws_sender / tun_response can encrypt

                            // Step 2: Dispatch — may block on TCP write, but doesn't block ratchet
                            match decrypt_result {
                                Ok(frames) => {
                                    let batch_size = frames.len();
                                    for (idx, (flow_id, payload, aad_type)) in
                                        frames.into_iter().enumerate()
                                    {
                                        if let Err(e) = Self::dispatch_decrypted_frame(
                                            flow_id,
                                            &payload,
                                            aad_type,
                                            &flows,
                                            &tx,
                                            &control_tx,
                                            &tun_write_tx,
                                            peer_addr,
                                            &dns_cache,
                                            tun_server_for_receiver.as_ref(),
                                            &tun_config,
                                            tun_assigned_ip,
                                            &pending_flows,
                                            &tcp_pool,
                                            &self.upstream,
                                            frame_num,
                                            elapsed,
                                            tun_session_tag.as_deref().unwrap_or("-"),
                                        )
                                        .await
                                        {
                                            error!(
                                                "FRAME: [#{:05}] dispatch {}/{} failed: {}",
                                                frame_num,
                                                idx + 1,
                                                batch_size,
                                                e
                                            );
                                        }
                                    }
                                }
                                Err(e) => {
                                    error!("Frame decrypt error: {}", e);
                                }
                            }
                        }
                        Ok(Some(Ok(Message::Ping(_)))) => {
                            // Deliberately NOT counted as activity: a zombie
                            // client (relay exited, ping task still running)
                            // keeps pinging, and counting pings would pin the
                            // session forever. Real clients always send
                            // app-level keepalives as Binary frames.
                        }
                        Ok(Some(Ok(Message::Pong(_)))) => {
                            // Not activity either: the zombie's tungstenite
                            // layer auto-pongs our pings even though nobody
                            // is reading the flow on the client side.
                        }
                        Ok(Some(Ok(Message::Close(_)))) | Ok(None) => {
                            break "connection closed by peer".to_string();
                        }
                        Ok(Some(Err(_))) => {
                            break "websocket read error".to_string();
                        }
                        Ok(Some(Ok(_))) => {
                            // Text and any other control frames: ignore,
                            // do not count as activity.
                        }
                        Err(_) => {
                            // Timeout already checked at the top of the loop;
                            // this arm handles timeout while waiting for a frame.
                            break format!(
                                "idle timeout (no client traffic for {}s)",
                                idle_timeout.as_secs()
                            );
                        }
                    }
                }
            }
        };

        // Ping task — sends WebSocket-level pings to keep connection alive
        // and detect asymmetric path failures (client can still send but
        // cannot receive). Returns the down-reason for the lifecycle line.
        // Note the idle-skip break (75s) usually fires BEFORE the receiver's
        // 90s timeout, so it — not the receiver — reports most idle teardowns;
        // its reason names the shared root cause (client silent).
        let ping_task = async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            loop {
                interval.tick().await;
                // If the client has been idle for most of the timeout, skip the
                // ping and let the receiver time out cleanly instead of sending
                // on a potentially dead socket.
                let idle = last_activity_for_ping.lock().unwrap().elapsed();
                if idle > Duration::from_secs(75) {
                    debug!("Skipping ping for {}: client idle too long", peer_addr);
                    break format!("idle timeout (no client traffic for {}s+)", idle.as_secs());
                }
                let mut guard = ws_write_for_ping.lock().await;
                if let Err(e) = guard.send(Message::Ping(vec![])).await {
                    trace!("Ping send failed for {}: {}", peer_addr, e);
                    break "ping send failed".to_string();
                }
                trace!("Sent WebSocket ping to {}", peer_addr);
            }
        };

        // Revocation watcher (#32): fires when a reload revokes this key.
        // Only `Ok(())` is a revocation (B3): `Err(Closed)` means the
        // registration went stale — the session keeps running. The
        // registration is held for the life of this future so its Drop
        // unregisters the session when the session ends.
        let mut registration = self.registration.take();
        let revocation = async move {
            let rx = registration.as_mut().and_then(|r| r.revoke_rx.take());
            match rx {
                Some(mut rx) => match (&mut rx).await {
                    Ok(()) => {}
                    Err(_) => std::future::pending::<()>().await,
                },
                None => std::future::pending::<()>().await,
            }
            drop(registration);
        };

        // Newest-wins takeover: fires when a second session on this
        // identity registered for the same tunnel IP.
        let mut takeover_kill = self.takeover_kill_rx.take();
        let takeover = async move {
            match takeover_kill.as_mut() {
                Some(rx) => {
                    let _ = (&mut *rx).await;
                }
                None => std::future::pending::<()>().await,
            }
        };

        // Run all tasks concurrently. The first task to end tears the
        // session down; which task (and, for the receiver, why) becomes the
        // reason on the INFO lifecycle line below.
        let down_reason: String = tokio::select! {
            _ = ws_sender => {
                debug!("WebSocket sender task ended for {}", peer_addr);
                "websocket sender ended".to_string()
            }
            reason = ws_receiver => {
                debug!("WebSocket receiver task ended for {}", peer_addr);
                reason
            }
            _ = tun_write_task => {
                debug!("TUN write task ended for {}", peer_addr);
                "TUN writer failed".to_string()
            }
            _ = tun_response_task => {
                debug!("TUN response task ended for {}", peer_addr);
                "TUN response loop ended".to_string()
            }
            reason = ping_task => {
                debug!("Ping task ended for {}", peer_addr);
                reason
            }
            _ = revocation => {
                debug!(
                    "Session dropped: client key revoked (admission) for {}",
                    peer_addr
                );
                "client key revoked".to_string()
            }
            _ = takeover => {
                info!("Session replaced by a newer connection on the same identity");
                debug!("Session replaced (peer {})", peer_addr);
                "replaced by a newer connection".to_string()
            }
        };
        if let Some(tag) = &tun_session_tag {
            info!("TUN session down [{}]: {}", tag, down_reason);
        }

        // Clean up flows: abort every flow's relay/writer tasks (a relay
        // parked at zero credits would otherwise outlive the session until
        // the stall valve fired), then drop the map entries.
        let mut flows_guard = flows.lock().await;
        let count = flows_guard.len();
        for flow in flows_guard.values() {
            flow.relay_task.abort();
            flow.writer_task.abort();
        }
        flows_guard.clear();
        if count > 0 {
            debug!("Cleaned up {} flows for {}", count, peer_addr);
        }

        // Clean up connection pool
        self.tcp_pool.lock().await.clear();

        // Unregister client from TUN server. The lease itself is kept
        // (sticky per client identity) so a fast reconnect reclaims the same
        // tunnel IP; the sender check inside unregister_client ensures this
        // stale teardown cannot evict a newer connection's registration.
        if let Some(ref ts) = tun_server {
            if let Some(client_ip) = allocated_ip_for_tun {
                if let Err(e) = ts
                    .unregister_client(client_ip, &tun_client_id, tun_response_tx)
                    .await
                {
                    debug!(
                        "Failed to unregister client {} from TUN server: {}",
                        client_ip, e
                    );
                }
            }
        }

        Ok(())
    }

    /// Drain flow data and control frames to the WebSocket.
    ///
    /// Control frames are drained FIRST (biased select): with credit-based
    /// flow control the shared data queue is bounded per flow, but a bulk
    /// flow can still have its full window queued — priority for control
    /// frames keeps flow lifecycle (CreateFlow/CloseFlow) and WindowUpdate
    /// credit grants from queueing behind bulk data.
    pub(crate) async fn run_ws_sender(
        mut rx: tokio::sync::mpsc::Receiver<MuxMessage>,
        mut control_rx: tokio::sync::mpsc::Receiver<ControlMessage>,
        ratchet: std::sync::Arc<tokio::sync::Mutex<DoubleRatchet>>,
        ws_write: std::sync::Arc<
            tokio::sync::Mutex<
                futures_util::stream::SplitSink<tokio_tungstenite::WebSocketStream<S>, Message>,
            >,
        >,
        send_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
    ) {
        let mut control_open = true;
        loop {
            // Biased select: control frames are drained FIRST. With
            // credit-based flow control the shared data queue is bounded per
            // flow, but a bulk flow can still have its full window queued —
            // priority for control frames keeps flow lifecycle
            // (CreateFlow/CloseFlow) and WindowUpdate credit grants from
            // queueing behind bulk data.
            let msg = if control_open {
                tokio::select! {
                    biased;
                    control = control_rx.recv() => match control {
                        Some(c) => Some(MuxMessage::Control(c)),
                        // Control senders all dropped: keep draining data.
                        None => {
                            control_open = false;
                            continue;
                        }
                    },
                    data = rx.recv() => data,
                }
            } else {
                rx.recv().await
            };
            let Some(msg) = msg else { break };

            // Step 1: Build plaintext frame (no locks needed)
            let (plaintext, aad) = match &msg {
                MuxMessage::Data { flow_id, data } => {
                    let mut pt = Vec::with_capacity(6 + data.len());
                    pt.extend_from_slice(&flow_id.to_be_bytes());
                    pt.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    pt.extend_from_slice(data);
                    (pt, vec![0x01u8])
                }
                MuxMessage::Control(control) => {
                    let frame = match rvpn_core::protocol::MultiplexedFrame::new_control(control) {
                        Ok(f) => f,
                        Err(e) => {
                            error!("Failed to create control frame: {}", e);
                            break;
                        }
                    };
                    let encoded = match frame.encode() {
                        Ok(e) => e,
                        Err(e) => {
                            error!("Failed to encode control frame: {}", e);
                            break;
                        }
                    };
                    (encoded.to_vec(), vec![0x02u8])
                }
            };

            // Step 2: Pad (no locks needed)
            let padded = match rvpn_core::protocol::padding::pad_packet(&plaintext) {
                Ok(p) => p,
                Err(e) => {
                    error!("Padding failed: {}", e);
                    break;
                }
            };

            // Serialize encrypt→enqueue against the other ratchet-encrypting
            // task (run_tun_response_loop): the ratchet assigns message
            // numbers at encrypt time, so wire order must match encrypt
            // order or the client drops a frame ("Message too old").
            let _send_guard = send_lock.lock().await;

            // Step 3: Encrypt — hold ratchet lock only during this fast operation
            let serialized = {
                let mut ratchet_guard = ratchet.lock().await;
                match ratchet_guard.encrypt(&padded, &aad) {
                    Ok(message) => match message.to_bytes() {
                        Ok(bytes) => bytes,
                        Err(e) => {
                            error!("Serialization failed: {}", e);
                            break;
                        }
                    },
                    Err(e) => {
                        error!("Encryption failed: {}", e);
                        break;
                    }
                }
            };
            // ratchet_guard dropped here — other tasks can decrypt now

            // Step 4: Send — hold ws_write lock only during this async send
            {
                let mut ws_write_guard = ws_write.lock().await;
                if let Err(e) = ws_write_guard.send(Message::Binary(serialized)).await {
                    error!("WebSocket send failed: {:?}", e);
                    break;
                }
            }
            // ws_write_guard dropped here — tun_response_task / ping_task can send now
            drop(_send_guard);
        }
    }

    #[allow(dead_code)]
    async fn send_data_frame(
        ws_write: &mut futures_util::stream::SplitSink<
            tokio_tungstenite::WebSocketStream<S>,
            Message,
        >,
        ratchet: &mut DoubleRatchet,
        flow_id: u32,
        data: &[u8],
    ) -> Result<()> {
        // Build plaintext frame
        let mut plaintext = Vec::with_capacity(6 + data.len());
        plaintext.extend_from_slice(&flow_id.to_be_bytes());
        plaintext.extend_from_slice(&(data.len() as u16).to_be_bytes());
        plaintext.extend_from_slice(data);

        // Pad to 1KB boundary before encryption
        let padded = rvpn_core::protocol::padding::pad_packet(&plaintext)
            .map_err(|e| anyhow::anyhow!("Padding failed: {}", e))?;

        // Encrypt
        let message = ratchet
            .encrypt(&padded, &[0x01])
            .map_err(|e| anyhow::anyhow!("Encryption failed: {}", e))?;

        let serialized = message
            .to_bytes()
            .map_err(|e| anyhow::anyhow!("Serialization failed: {}", e))?;

        ws_write
            .send(Message::Binary(serialized))
            .await
            .map_err(|e| anyhow::anyhow!("WebSocket send failed: {:?}", e))?;

        Ok(())
    }

    #[allow(dead_code)]
    async fn send_control_frame(
        ws_write: &mut futures_util::stream::SplitSink<
            tokio_tungstenite::WebSocketStream<S>,
            Message,
        >,
        ratchet: &mut DoubleRatchet,
        control: &ControlMessage,
    ) -> Result<()> {
        let data = bincode::serialize(control)
            .map_err(|e| anyhow::anyhow!("Control serialization failed: {}", e))?;

        // Build plaintext frame for flow_id = 0
        let mut plaintext = Vec::with_capacity(6 + data.len());
        plaintext.extend_from_slice(&0u32.to_be_bytes());
        plaintext.extend_from_slice(&(data.len() as u16).to_be_bytes());
        plaintext.extend_from_slice(&data);

        // Pad to 1KB boundary before encryption
        let padded = rvpn_core::protocol::padding::pad_packet(&plaintext)
            .map_err(|e| anyhow::anyhow!("Padding failed: {}", e))?;

        // Encrypt
        let message = ratchet
            .encrypt(&padded, &[0x01])
            .map_err(|e| anyhow::anyhow!("Encryption failed: {}", e))?;

        let serialized = message
            .to_bytes()
            .map_err(|e| anyhow::anyhow!("Serialization failed: {}", e))?;

        ws_write
            .send(Message::Binary(serialized))
            .await
            .map_err(|e| anyhow::anyhow!("WebSocket send failed: {:?}", e))?;

        Ok(())
    }

    /// Flow ID for TUN data frames (control messages use flow_id 0).
    const TUN_DATA_FLOW_ID: u32 = 1;
    /// Max frames / plaintext bytes per downlink batch — mirrors the
    /// client's uplink batch caps.
    const TUN_BATCH_MAX_FRAMES: usize = 16;
    const TUN_BATCH_MAX_BYTES: usize = 14 * 1024;

    /// Receive TUN response packets, batch them, encrypt, and send over the
    /// WebSocket.
    ///
    /// Batching mirrors the client's uplink path: multiple MultiplexedFrames
    /// are concatenated, padded ONCE to the 1 KB boundary and encrypted ONCE.
    /// The previous per-packet framing padded every packet individually,
    /// inflating a full-MTU segment by ~46 % and a small ACK ~17x on the
    /// download direction.
    ///
    /// Lock discipline: hold the ratchet lock only while encrypting, release
    /// it, then take the ws_write lock to send. If the send blocks (TCP
    /// backpressure from the client) the ratchet lock must NOT be held, or
    /// ws_receiver can no longer decrypt incoming packets and the whole
    /// session freezes.
    pub(crate) async fn run_tun_response_loop(
        ratchet: std::sync::Arc<tokio::sync::Mutex<DoubleRatchet>>,
        mut tun_response_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
        ws_write: std::sync::Arc<
            tokio::sync::Mutex<
                futures_util::stream::SplitSink<tokio_tungstenite::WebSocketStream<S>, Message>,
            >,
        >,
        send_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
    ) {
        // Reused across batches: capacity is retained after clear(), so this
        // allocates once at steady state instead of per batch.
        let mut plaintext: Vec<u8> = Vec::with_capacity(Self::TUN_BATCH_MAX_BYTES + 64);
        // Packet that didn't fit in the current batch (carried to the next).
        let mut pending: Option<Vec<u8>> = None;

        loop {
            // First packet of the batch: wait for one if nothing is pending.
            let first = match pending {
                Some(p) => {
                    pending = None;
                    Some(p)
                }
                None => tun_response_rx.recv().await,
            };
            let Some(first) = first else { break };

            plaintext.clear();
            Self::append_tun_frame(&mut plaintext, &first);
            let mut frame_count = 1usize;
            let mut byte_count = 6 + first.len();
            let mut disconnected = false;

            // Drain packets that are already queued without blocking.
            while frame_count < Self::TUN_BATCH_MAX_FRAMES && byte_count < Self::TUN_BATCH_MAX_BYTES
            {
                match tun_response_rx.try_recv() {
                    Ok(packet) => {
                        if byte_count + 6 + packet.len() > Self::TUN_BATCH_MAX_BYTES {
                            pending = Some(packet);
                            break;
                        }
                        Self::append_tun_frame(&mut plaintext, &packet);
                        frame_count += 1;
                        byte_count += 6 + packet.len();
                    }
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                    Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }

            // Hold send_lock across encrypt+send so wire order matches ratchet
            // message-number order against run_ws_sender (see run_ws_sender).
            let _send_guard = send_lock.lock().await;

            // Step 1: Encrypt — hold the ratchet lock only during this fast
            // operation.
            let encrypted = {
                let mut ratchet_guard = ratchet.lock().await;
                match Self::encrypt_data_batch(&mut ratchet_guard, &plaintext) {
                    Ok(enc) => enc,
                    Err(e) => {
                        error!("Failed to encrypt TUN response batch: {}", e);
                        break;
                    }
                }
            };
            // ratchet_guard dropped here — ws_receiver / ws_sender can encrypt/decrypt

            // Step 2: Send — hold the ws_write lock only.
            {
                let mut ws_write_guard = ws_write.lock().await;
                if let Err(e) = ws_write_guard.send(Message::Binary(encrypted)).await {
                    error!("Failed to send TUN response via WebSocket: {}", e);
                    break;
                }
                debug!(
                    "Sent TUN response batch ({} frames, {} bytes plaintext)",
                    frame_count, byte_count
                );
            }
            drop(_send_guard);

            if disconnected {
                break;
            }
        }
        debug!("TUN response task ended");
    }

    /// Append one TUN data frame (flow_id 1) to a batch plaintext buffer.
    /// Wire format matches MultiplexedFrame::encode: [flow_id u32 BE][len u16 BE][payload].
    pub(crate) fn append_tun_frame(buf: &mut Vec<u8>, packet: &[u8]) {
        buf.extend_from_slice(&Self::TUN_DATA_FLOW_ID.to_be_bytes());
        buf.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        buf.extend_from_slice(packet);
    }

    /// Encrypt a batch of concatenated TUN frames: pad once, encrypt once.
    fn encrypt_data_batch(ratchet: &mut DoubleRatchet, plaintext: &[u8]) -> Result<Vec<u8>> {
        let padded = rvpn_core::protocol::padding::pad_packet(plaintext)
            .map_err(|e| anyhow::anyhow!("Padding failed: {}", e))?;

        let message = ratchet
            .encrypt(&padded, &[0x01]) // 0x01 = Data payload type
            .map_err(|e| anyhow::anyhow!("Double Ratchet encryption failed: {}", e))?;

        message
            .to_bytes()
            .context("Failed to serialize RatchetMessage")
    }

    /// Process incoming encrypted frame from WebSocket
    /// This is called for EVERY frame received from the client
    /// Added frame_number and elapsed parameters for ordering verification
    #[allow(dead_code)]
    #[allow(clippy::too_many_arguments)]
    async fn process_incoming_frame_static(
        data: &[u8],
        flows: &FlowMap,
        tx: &tokio::sync::mpsc::Sender<MuxMessage>,
        _tun_tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
        peer_addr: SocketAddr,
        ratchet: &mut DoubleRatchet,
        dns_cache: &DnsCache,
        tun_server: Option<&Arc<dyn TunWriter>>,
        tun_config: &TunNetworkConfig,
        tun_assigned_ip: Option<std::net::IpAddr>,
        pending_flows: &PendingFlows,
        upstream: &DnsUpstream,
        frame_number: u64,
        elapsed: Duration,
    ) -> Result<()> {
        // Debug: Log raw frame info
        tracing::trace!(
            "FRAME: [#{:05}] Raw frame received from {} after {:.3}s ({} bytes)",
            frame_number,
            peer_addr,
            elapsed.as_secs_f64(),
            data.len()
        );

        // Deserialize the RatchetMessage to check payload_type
        let message = RatchetMessage::from_bytes(data)
            .map_err(|e| anyhow::anyhow!("Failed to deserialize RatchetMessage: {}", e))?;

        // Log the payload_type from the RatchetMessage header
        tracing::trace!(
            "FRAME: [#{:05}] RatchetMessage header: message_number={}, payload_type={}",
            frame_number,
            message.header.message_number,
            message.header.payload_type
        );

        // Use appropriate AAD based on payload_type from header
        // Must match client's AAD logic for successful decryption
        // 0x00 = Desktop protocol (V1 legacy), 0x01+ = Multiplexed protocol (V2)
        let aad: &[u8] = match message.header.payload_type {
            0x00 => &[0x00], // Desktop protocol (V1 legacy) - raw packet mode
            0x01 => &[0x01], // Data
            0x02 => &[0x02], // Admin
            0x03 => &[0x03], // KeepAlive
            0x04 => &[0x04], // Padding
            0x05 => &[0x05], // ProxyConnect
            0x06 => &[0x06], // ProxyResponse
            0x07 => &[0x07], // ProxyData
            0x08 => &[0x08], // DnsQuery
            0x09 => &[0x09], // DnsResponse
            0x0A => &[0x0A], // ProxyDataBatch
            0x0B => &[0x0B], // UdpInit
            0x0C => &[0x0C], // UdpData
            _ => {
                error!(
                    "[SERVER] Unknown payload type: {}",
                    message.header.payload_type
                );
                return Err(anyhow::anyhow!(
                    "Unknown payload type: {}",
                    message.header.payload_type
                ));
            }
        };

        trace!("Decrypting frame with AAD: {:?}", aad);

        let decrypted = ratchet
            .decrypt(&message, aad)
            .map_err(|e| anyhow::anyhow!("Decryption failed (AAD={:?}): {}", aad, e))?;

        // Strip 1KB boundary padding
        let plaintext = rvpn_core::protocol::padding::unpad_packet(&decrypted)
            .map_err(|e| anyhow::anyhow!("Unpad failed: {}", e))?;

        // Parse multiplexed frame: [flow_id: u32][payload_len: u16][payload]
        if plaintext.len() < 6 {
            warn!("Frame too short: {} bytes (min 6)", plaintext.len());
            return Ok(());
        }

        let flow_id = u32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]);
        let payload_len = u16::from_be_bytes([plaintext[4], plaintext[5]]) as usize;

        // Log the parsed flow_id and classification decision
        let is_control = flow_id == 0;
        tracing::trace!(
            "FRAME: [#{:05}] CLASSIFICATION: flow_id={} -> {} (payload_type in header was {})",
            frame_number,
            flow_id,
            if is_control { "CONTROL" } else { "DATA" },
            message.header.payload_type
        );

        if plaintext.len() < 6 + payload_len {
            warn!(
                "Frame payload truncated: expected {} bytes, got {}",
                payload_len,
                plaintext.len() - 6
            );
            return Ok(());
        }

        let payload = &plaintext[6..6 + payload_len];

        // Detailed frame reception logging with timing information
        if flow_id == 0 {
            // Control message
            trace!(
                "FRAME: [#{:05}] RECEIVED CONTROL frame from {} after {:.3}s (msg_num: {}, payload_type: {})",
                frame_number,
                peer_addr,
                elapsed.as_secs_f64(),
                message.header.message_number,
                message.header.payload_type
            );
            // Dead code path — pass empty pool (this function is #[allow(dead_code)])
            let dummy_pool: TcpPool = Arc::new(Mutex::new(HashMap::new()));
            let (dummy_control_tx, _dummy_control_rx) = tokio::sync::mpsc::channel(1);
            Self::handle_control(
                payload,
                flows,
                tx,
                &dummy_control_tx,
                peer_addr,
                dns_cache,
                tun_config,
                upstream,
                pending_flows,
                &dummy_pool,
            )
            .await
        } else {
            // Data for existing flow
            trace!(
                "FRAME: [#{:05}] RECEIVED DATA frame for flow_id {} from {} after {:.3}s ({} bytes, msg_num: {}, payload_type: {})",
                frame_number,
                flow_id,
                peer_addr,
                elapsed.as_secs_f64(),
                payload.len(),
                message.header.message_number,
                message.header.payload_type
            );

            // Check if flow exists before handling data
            let flows_guard = flows.lock().await;
            let flow_exists = flows_guard.contains_key(&flow_id);
            drop(flows_guard);

            trace!(
                "FRAME: [#{:05}] flow_exists={}, tun_enabled={}, tun_server={}",
                frame_number,
                flow_exists,
                tun_config.enabled,
                tun_server.is_some()
            );

            if flow_exists {
                let (dummy_control_tx, _dummy_control_rx) = tokio::sync::mpsc::channel(1);
                Self::handle_flow_data(flow_id, payload, flows, &dummy_control_tx).await
            } else if tun_config.enabled {
                // TUN mode: write packet directly to TUN interface instead of creating TCP flow
                // Extract source IP from packet to identify the client for response routing
                trace!(
                    "FRAME: [#{:05}] TUN mode: attempting to route {} bytes (tun_server is {})",
                    frame_number,
                    payload.len(),
                    if tun_server.is_some() { "Some" } else { "None" }
                );

                // First check if tun_server is available
                let ts = match tun_server {
                    Some(ts) => ts,
                    None => {
                        warn!(
                            "FRAME: [#{:05}] TUN mode: tun_server is None - cannot route packet",
                            frame_number
                        );
                        return Err(anyhow::anyhow!("TUN mode: tun_server not available"));
                    }
                };

                // Now try to extract source IP
                let client_ip_str = match Self::extract_source_ip(payload) {
                    Some(ip) => ip,
                    None => {
                        // Log first bytes of payload for debugging
                        let preview: String = payload
                            .iter()
                            .take(20)
                            .map(|b| format!("{:02x}", b))
                            .collect::<Vec<_>>()
                            .join(" ");
                        warn!(
                            "FRAME: [#{:05}] TUN mode: failed to extract source IP from packet (first 20 bytes: {})",
                            frame_number, preview
                        );
                        return Err(anyhow::anyhow!(
                            "TUN mode: cannot extract source IP from packet"
                        ));
                    }
                };

                trace!(
                    "FRAME: [#{:05}] TUN mode: writing {} bytes to TUN (client IP: {})",
                    frame_number,
                    payload.len(),
                    client_ip_str
                );

                if !Self::tun_source_permitted(payload, tun_assigned_ip) {
                    Self::log_spoofed_tun_source(frame_number);
                    return Err(anyhow::anyhow!(
                        "TUN mode: packet source does not match the session's assigned tunnel IP"
                    ));
                }

                if let Err(e) = ts.write_to_tun(payload).await {
                    error!(
                        "FRAME: [#{:05}] Failed to write to TUN: {}",
                        frame_number, e
                    );
                    return Err(e);
                }
                trace!(
                    "FRAME: [#{:05}] Successfully wrote packet to TUN",
                    frame_number
                );
                // NOTE: Do NOT unregister client here - session stays alive for bidirectional TUN traffic
                Ok(())
            } else {
                // TCP mode: try to auto-create flow from the packet data
                // This supports mobile clients that send data without explicit CreateFlow
                if let Some((target, port)) = Self::parse_packet_for_destination(payload) {
                    debug!(
                        "FRAME: [#{:05}] Auto-creating flow {} for {}:{} (client sent data without CreateFlow)",
                        frame_number, flow_id, target, port
                    );
                    tx.send(MuxMessage::Control(ControlMessage::CreateFlow {
                        flow_id,
                        target,
                        port,
                    }))
                    .await
                    .map_err(|e| anyhow::anyhow!("Failed to queue auto-CreateFlow: {}", e))?;
                    Ok(())
                } else if let Some((target, port)) = Self::parse_legacy_connect_payload(payload) {
                    // Fallback to legacy CONNECT format parsing
                    debug!(
                        "FRAME: [#{:05}] Legacy CONNECT payload detected for unknown flow_id {} from {} -> {}:{}",
                        frame_number, flow_id, peer_addr, target, port
                    );
                    tx.send(MuxMessage::Control(ControlMessage::CreateFlow {
                        flow_id,
                        target,
                        port,
                    }))
                    .await
                    .map_err(|e| anyhow::anyhow!("Failed to queue legacy CreateFlow: {}", e))?;
                    Ok(())
                } else {
                    // Data arrived before CreateFlow was processed — buffer it.
                    // This is a normal ordering issue with multiplexed SOCKS5 clients
                    // that send data immediately after CreateFlow.
                    debug!(
                        "FRAME: [#{:05}] DATA frame for pending flow_id {} from {} — buffering for later",
                        frame_number, flow_id, peer_addr
                    );
                    let mut pending = pending_flows.lock().await;
                    pending.entry(flow_id).or_default().push((
                        payload.to_vec(),
                        frame_number,
                        elapsed,
                    ));
                    // Cap buffer at 100 frames per flow to prevent memory exhaustion
                    if pending.get(&flow_id).map_or(0, |v| v.len()) > 100 {
                        pending.remove(&flow_id);
                        warn!(
                            "FRAME: [#{:05}] Buffer overflow for flow {} — dropping {} pending frames",
                            frame_number, flow_id, 100
                        );
                    }
                    Ok(())
                }
            }
        }
    }

    /// Parse IP packet to extract destination address and port
    /// Supports IPv4 and IPv6 UDP/TCP packets
    #[allow(dead_code)]
    fn parse_packet_for_destination(payload: &[u8]) -> Option<(String, u16)> {
        if payload.len() < 20 {
            return None;
        }

        // Check IP version
        let version = payload[0] >> 4;

        if version == 4 {
            // IPv4: minimum header is 20 bytes
            if payload.len() < 20 {
                return None;
            }

            let ihl = (payload[0] & 0x0F) as usize;
            if ihl < 5 {
                return None;
            }

            let _protocol = payload[9];
            let dst_ip = format!(
                "{}.{}.{}.{}",
                payload[16], payload[17], payload[18], payload[19]
            );

            // For UDP (17) and TCP (6), extract destination port
            if payload.len() >= ihl * 4 + 4 {
                let dst_port = u16::from_be_bytes([payload[ihl * 4 + 2], payload[ihl * 4 + 3]]);
                return Some((dst_ip, dst_port));
            }
            None
        } else if version == 6 {
            // IPv6: minimum header is 40 bytes
            if payload.len() < 40 {
                return None;
            }

            let _next_header = payload[6];
            let dst_ip = format!(
                "{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
                payload[24],
                payload[25],
                payload[26],
                payload[27],
                payload[28],
                payload[29],
                payload[30],
                payload[31],
                payload[32],
                payload[33],
                payload[34],
                payload[35],
                payload[36],
                payload[37],
                payload[38],
                payload[39]
            );

            // For UDP (17) and TCP (6), extract destination port
            if payload.len() >= 44 {
                let dst_port = u16::from_be_bytes([payload[42], payload[43]]);
                return Some((dst_ip, dst_port));
            }
            None
        } else {
            None
        }
    }

    #[allow(dead_code)]
    fn parse_legacy_connect_payload(payload: &[u8]) -> Option<(String, u16)> {
        if payload.len() < 4 {
            return None;
        }
        let host_len = payload[0] as usize;
        if host_len == 0 || payload.len() != 1 + host_len + 2 {
            return None;
        }
        let host_bytes = &payload[1..1 + host_len];
        let host = std::str::from_utf8(host_bytes).ok()?.to_string();
        let port_idx = 1 + host_len;
        let port = u16::from_be_bytes([payload[port_idx], payload[port_idx + 1]]);
        Some((host, port))
    }

    /// Extract source IP from IP packet payload (for TUN mode client identification)
    #[allow(dead_code)]
    fn extract_source_ip(payload: &[u8]) -> Option<String> {
        if payload.len() < 20 {
            return None;
        }

        let version = payload[0] >> 4;
        if version == 4 {
            // IPv4: source IP at bytes 12-15
            let src_ip = format!(
                "{}.{}.{}.{}",
                payload[12], payload[13], payload[14], payload[15]
            );
            Some(src_ip)
        } else if version == 6 && payload.len() >= 40 {
            // IPv6: source IP at bytes 8-23
            let src_ip = format!(
                "{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
                payload[8],
                payload[9],
                payload[10],
                payload[11],
                payload[12],
                payload[13],
                payload[14],
                payload[15],
                payload[16],
                payload[17],
                payload[18],
                payload[19],
                payload[20],
                payload[21],
                payload[22],
                payload[23]
            );
            Some(src_ip)
        } else {
            None
        }
    }

    /// Log a spoofed-source TUN drop WITHOUT any client identifier (the
    /// assigned tunnel IP is one — log-privacy rule). A malicious client can
    /// send one bad packet per frame, so the WARN is rate-limited to one per
    /// minute process-wide; the rest go to debug. The drop itself is always
    /// enforced regardless of logging.
    fn log_spoofed_tun_source(frame_number: u64) {
        use std::sync::atomic::Ordering;
        static LAST_WARN_SECS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let last = LAST_WARN_SECS.load(Ordering::Relaxed);
        let due = now.saturating_sub(last) >= 60
            && LAST_WARN_SECS
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok();
        if due {
            warn!(
                "FRAME: [#{:05}] TUN mode: dropping packet — source is not the session's assigned tunnel IP (rate-limited; further drops at debug level)",
                frame_number
            );
        } else {
            debug!(
                "FRAME: [#{:05}] TUN mode: dropping packet — source is not the session's assigned tunnel IP",
                frame_number
            );
        }
    }

    /// Extract the IPv4 source address from a raw packet (None when the
    /// packet is too short or not IPv4). Mirrors the extraction in
    /// [`Self::tun_source_permitted`]; used for mismatch attribution.
    fn tun_packet_source(payload: &[u8]) -> Option<std::net::IpAddr> {
        if payload.len() < 20 || payload[0] >> 4 != 4 {
            return None;
        }
        Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            payload[12],
            payload[13],
            payload[14],
            payload[15],
        )))
    }

    /// C24 review fix: a TUN session may only send packets whose source is
    /// exactly its own assigned tunnel address. Without this check a client
    /// can spoof another client's pool address — steering internet replies
    /// into that client's tunnel (pre-existing on main), or impersonating
    /// them when client-to-client is enabled. No assigned lease means no
    /// uplink at all (fail closed). IPv6 has no pool and no lease, so a v6
    /// source can never match.
    fn tun_source_permitted(payload: &[u8], assigned: Option<std::net::IpAddr>) -> bool {
        let Some(assigned) = assigned else {
            return false;
        };
        if payload.len() < 20 || payload[0] >> 4 != 4 {
            return false;
        }
        let source = std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            payload[12],
            payload[13],
            payload[14],
            payload[15],
        ));
        source == assigned
    }

    /// Parse a target string as an IP literal SocketAddr.
    /// Handles IPv4 ("1.2.3.4:80") and bracketed IPv6 ("[::1]:80").
    /// Returns None for hostnames that require DNS resolution.
    fn parse_socket_addr_literal(target: &str) -> Option<SocketAddr> {
        // Try direct parse first (covers IPv4)
        if let Ok(addr) = target.parse() {
            return Some(addr);
        }

        // Handle bracketed IPv6 like "[2001:db8::1]:80"
        let (host, port_str) = target.rsplit_once(':')?;
        let port: u16 = port_str.parse().ok()?;
        let host = host.strip_prefix('[')?.strip_suffix(']')?;
        let ip: std::net::IpAddr = host.parse().ok()?;
        Some(SocketAddr::new(ip, port))
    }

    /// Connect to target with DNS caching
    async fn connect_with_dns_cache(
        target: &str,
        dns_cache: &DnsCache,
        upstream: &DnsUpstream,
        _tun_config: &TunNetworkConfig,
    ) -> Result<TcpStream> {
        // If target is an IP literal, use it directly without DNS resolution
        let addrs: Vec<SocketAddr> = if let Some(addr) = Self::parse_socket_addr_literal(target) {
            vec![addr]
        } else {
            let cache_key = target.to_string();
            let cache = dns_cache.lock().await;
            if let Some(entry) = cache.get(&cache_key) {
                if entry.cached_at.elapsed() < Duration::from_secs(300) {
                    debug!("DNS cache hit for {}", target);
                    entry.addrs.clone()
                } else {
                    drop(cache);
                    Self::resolve_and_cache(target, dns_cache, upstream).await?
                }
            } else {
                drop(cache);
                Self::resolve_and_cache(target, dns_cache, upstream).await?
            }
        };

        // Connect to the first available address in parallel
        connect_fastest(addrs, target).await
    }

    /// Resolve hostname and cache results
    async fn resolve_and_cache(
        target: &str,
        dns_cache: &DnsCache,
        upstream: &DnsUpstream,
    ) -> Result<Vec<SocketAddr>> {
        debug!("DNS lookup for {}", target);

        let (host, port) = target
            .rsplit_once(':')
            .and_then(|(h, p)| p.parse::<u16>().ok().map(|p| (h, p)))
            .ok_or_else(|| anyhow::anyhow!("target has no port: {}", target))?;
        let mut addrs: Vec<SocketAddr> = upstream
            .lookup(host)
            .await?
            .into_iter()
            .map(|a| SocketAddr::new(a.ip(), port))
            .collect();

        if addrs.is_empty() {
            return Err(anyhow::anyhow!("No addresses found for {}", target));
        }

        // Prefer IPv4 over IPv6 for faster connections on most networks,
        // but keep IPv6 addresses for servers that do have IPv6 connectivity.
        addrs.sort_by_key(|a| match a.ip() {
            std::net::IpAddr::V4(_) => 0,
            std::net::IpAddr::V6(_) => 1,
        });

        let entry = DnsEntry {
            addrs: addrs.clone(),
            cached_at: Instant::now(),
            ttl: Duration::from_secs(300),
        };

        let mut cache = dns_cache.lock().await;
        prune_dns_cache(&mut cache);
        cache.insert(target.to_string(), entry);

        Ok(addrs)
    }

    /// Perform X3DH handshake with client
    async fn perform_handshake(&mut self) -> Result<Option<DoubleRatchet>> {
        // Wait for Hello message.
        //
        // 15 s (was 5 s): clients now preconnect the transport during
        // reconnect backoff and may hold the upgraded WebSocket briefly
        // before sending Hello; 5 s was also tight for real phones
        // reconnecting mid-handover. Connections that never send a Hello
        // are still cleaned up — just with a longer grace period.
        let msg = timeout(Duration::from_secs(15), self.ws.next()).await;
        let msg = match msg {
            Ok(Some(Ok(m))) => m,
            Ok(Some(Err(e))) => {
                debug!(
                    "WebSocket error during handshake from {}: {}",
                    self.peer_addr, e
                );
                return Ok(None);
            }
            Ok(None) => {
                debug!("Connection closed by {} before handshake", self.peer_addr);
                return Ok(None);
            }
            Err(_) => {
                debug!("Handshake timeout from {}", self.peer_addr);
                return Ok(None);
            }
        };

        // Parse Hello
        let hello: HandshakeMessage = match serde_json::from_slice(&msg.into_data()) {
            Ok(h) => h,
            Err(e) => {
                debug!(
                    "Failed to parse Hello message from {}: {}",
                    self.peer_addr, e
                );
                return Ok(None);
            }
        };

        match hello {
            HandshakeMessage::Hello {
                version,
                auth_method,
                ephemeral_key,
                identity_key,
                capabilities,
                ..
            } => {
                debug!(
                    "Client protocol version from {}: {} (server: {})",
                    self.peer_addr,
                    version,
                    ProtocolVersion::CURRENT
                );

                // Check protocol version compatibility
                if !version.is_compatible_with(&ProtocolVersion::CURRENT) {
                    debug!(
                        "Protocol version mismatch from {}: {} (expected {})",
                        self.peer_addr,
                        version,
                        ProtocolVersion::CURRENT
                    );
                    let error_response = HandshakeMessage::Error {
                        code: 1,
                        message: "Protocol version mismatch".to_string(),
                    };
                    let _ = self
                        .ws
                        .send(Message::Binary(serde_json::to_vec(&error_response)?))
                        .await;
                    return Ok(None);
                }

                // Check authentication method
                if auth_method != AuthMethod::X3DH {
                    debug!(
                        "Unsupported auth method from {}: {:?}",
                        self.peer_addr, auth_method
                    );
                    let error_response = HandshakeMessage::Error {
                        code: 2,
                        message: "Unsupported authentication method".to_string(),
                    };
                    let _ = self
                        .ws
                        .send(Message::Binary(serde_json::to_vec(&error_response)?))
                        .await;
                    return Ok(None);
                }

                // Get X3DH responder
                let responder = match self.x3dh_responder.as_ref() {
                    Some(r) => r,
                    None => {
                        error!("X3DH not configured on server");
                        let error_response = HandshakeMessage::Error {
                            code: 3,
                            message: "X3DH not available".to_string(),
                        };
                        let _ = self
                            .ws
                            .send(Message::Binary(serde_json::to_vec(&error_response)?))
                            .await;
                        return Ok(None);
                    }
                };

                // Extract keys from Hello message
                let client_ephemeral = match ephemeral_key {
                    Some(key) if key.len() == 32 => {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&key);
                        arr
                    }
                    _ => {
                        debug!("Invalid or missing ephemeral key from {}", self.peer_addr);
                        return Ok(None);
                    }
                };

                let client_identity = match identity_key {
                    Some(key) if key.len() == 32 => {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&key);
                        arr
                    }
                    _ => {
                        debug!("Invalid or missing identity key from {}", self.peer_addr);
                        return Ok(None);
                    }
                };

                // Remember the client identity for TUN IP-pool lease keying
                self.client_identity = Some(client_identity);

                // Perform X3DH agreement
                let (shared_secret, ratchet_version) = match responder.agree(
                    &client_identity,
                    &client_ephemeral,
                    false,
                    capabilities.unwrap_or(0),
                ) {
                    Ok(pair) => pair,
                    Err(e) => {
                        debug!("X3DH agreement failed from {}: {}", self.peer_addr, e);
                        return Ok(None);
                    }
                };

                debug!("X3DH handshake successful from {}", self.peer_addr);

                // Initialize Double Ratchet as Bob (responder)
                debug!("Initializing DoubleRatchet as Bob for {}", self.peer_addr);
                let ratchet = DoubleRatchet::init_bob(shared_secret, ratchet_version);

                // Send ServerHello response
                debug!("Preparing ServerHello for {}", self.peer_addr);
                let public_bundle = responder.get_public_bundle();
                let response = server_hello(&public_bundle);

                debug!(
                    "Serializing ServerHello for {} (signed_prekey={} bytes, sig={} bytes, identity={} bytes)",
                    self.peer_addr,
                    public_bundle.signed_prekey.len(),
                    public_bundle.prekey_signature.len(),
                    public_bundle.identity_key.len()
                );

                let response_bytes = match serde_json::to_vec(&response) {
                    Ok(b) => b,
                    Err(e) => {
                        debug!(
                            "Failed to serialize ServerHello for {}: {}",
                            self.peer_addr, e
                        );
                        return Ok(None);
                    }
                };

                debug!(
                    "ServerHello serialized ({} bytes), sending to {}",
                    response_bytes.len(),
                    self.peer_addr
                );

                if let Err(e) = self.ws.send(Message::Binary(response_bytes)).await {
                    debug!("Failed to send ServerHello to {}: {:?}", self.peer_addr, e);
                    return Ok(None);
                }

                debug!("ServerHello sent to {}", self.peer_addr);

                // Third flight (S1): v2-capable clients must prove key
                // possession with a ClientAuth MAC over the full transcript
                // before admission is answered. See site 1.
                let client_caps = capabilities.unwrap_or(0);
                let proven = if client_caps & rvpn_core::crypto::x3dh::CAP_RATCHET_V2 != 0 {
                    let kc = rvpn_core::crypto::admission::derive_confirm_key(&shared_secret);
                    let transcript = rvpn_core::crypto::admission::transcript(
                        &client_identity,
                        &client_ephemeral,
                        &None,
                        client_caps,
                        &public_bundle.identity_key,
                        &public_bundle.identity_x25519_key,
                        &[],
                        &public_bundle.signed_prekey,
                        &public_bundle.prekey_signature,
                        public_bundle.capabilities,
                    );
                    let admission_on = self.admission.is_enabled();
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                    let flight = loop {
                        match timeout_at(deadline, self.ws.next()).await {
                            Ok(Some(Ok(Message::Ping(_)))) | Ok(Some(Ok(Message::Pong(_)))) => {
                                continue;
                            }
                            Ok(Some(Ok(Message::Binary(data)))) => break Some(data),
                            _ => break None,
                        }
                    };
                    match flight {
                        Some(data) => match serde_json::from_slice::<HandshakeMessage>(&data) {
                            Ok(HandshakeMessage::ClientAuth { admission_mac, .. }) => {
                                match admission_mac
                                    .as_deref()
                                    .and_then(|m| <[u8; 32]>::try_from(m).ok())
                                {
                                    Some(mac)
                                        if rvpn_core::crypto::admission::verify_mac(
                                            &kc,
                                            &transcript,
                                            &mac,
                                        ) =>
                                    {
                                        true
                                    }
                                    _ if admission_on => {
                                        debug!("invalid ClientAuth MAC from {}", self.peer_addr);
                                        let _ = self.ws.send(Message::Close(None)).await;
                                        return Ok(None);
                                    }
                                    _ => false,
                                }
                            }
                            _ if admission_on => {
                                debug!("expected ClientAuth from v2 client {}", self.peer_addr);
                                let _ = self.ws.send(Message::Close(None)).await;
                                return Ok(None);
                            }
                            _ => false,
                        },
                        None if admission_on => {
                            debug!("ClientAuth deadline exceeded from {}", self.peer_addr);
                            return Ok(None);
                        }
                        None => {
                            debug!(
                                "no ClientAuth from v2 client {} (admission disabled); continuing as legacy",
                                self.peer_addr
                            );
                            false
                        }
                    }
                } else {
                    false
                };

                // Admission answered only after proof (S1); unknown and
                // revoked keys get ONE identical refusal.
                let (decision, registration) = self.admission.check(&client_identity, proven).await;
                if decision == AdmissionDecision::Refuse {
                    let refusal = HandshakeMessage::Error {
                        code: ADMISSION_REFUSAL_CODE,
                        message: ADMISSION_REFUSAL_MESSAGE.to_string(),
                    };
                    let _ = self
                        .ws
                        .send(Message::Binary(serde_json::to_vec(&refusal)?))
                        .await;
                    return Ok(None);
                }
                self.registration = registration;

                // ServerAccept closes the flight for v2 clients; legacy
                // clients never wait for it, so nothing is sent to them.
                if proven {
                    let accept = HandshakeMessage::ServerAccept {
                        session_id: rvpn_core::protocol::SessionId::generate(),
                        session_token: vec![0u8; 32],
                        server_time: std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs(),
                    };
                    if self
                        .ws
                        .send(Message::Binary(serde_json::to_vec(&accept)?))
                        .await
                        .is_err()
                    {
                        return Ok(None);
                    }
                }

                debug!("X3DH handshake completed with {}", self.peer_addr);

                Ok(Some(ratchet))
            }
            _ => {
                debug!(
                    "Unexpected message type from {} during handshake",
                    self.peer_addr
                );
                Ok(None)
            }
        }
    }

    /// Handle control message (flow_id = 0)
    #[allow(clippy::too_many_arguments)]
    async fn handle_control(
        data: &[u8],
        flows: &FlowMap,
        tx: &tokio::sync::mpsc::Sender<MuxMessage>,
        control_tx: &tokio::sync::mpsc::Sender<ControlMessage>,
        peer_addr: SocketAddr,
        dns_cache: &DnsCache,
        tun_config: &TunNetworkConfig,
        upstream: &DnsUpstream,
        // Buffer for data frames that arrived before their CreateFlow was processed.
        // Keyed by flow_id, value is a list of (data, frame_number, elapsed) tuples.
        pending_flows: &PendingFlows,
        tcp_pool: &TcpPool,
    ) -> Result<()> {
        let message: ControlMessage = bincode::deserialize(data)
            .map_err(|e| anyhow::anyhow!("Failed to parse control message: {}", e))?;

        // Log what type of control message was received
        let msg_type = match &message {
            ControlMessage::CreateFlow { flow_id, .. } => {
                format!("CreateFlow(flow_id={})", flow_id)
            }
            ControlMessage::CloseFlow { flow_id } => format!("CloseFlow(flow_id={})", flow_id),
            ControlMessage::FlowCreated { flow_id, .. } => {
                format!("FlowCreated(flow_id={})", flow_id)
            }
            ControlMessage::FlowFailed { flow_id, .. } => {
                format!("FlowFailed(flow_id={})", flow_id)
            }
            ControlMessage::Ping { timestamp } => format!("Ping(ts={})", timestamp),
            ControlMessage::Pong { timestamp } => format!("Pong(ts={})", timestamp),
            ControlMessage::WindowUpdate { flow_id, .. } => {
                format!("WindowUpdate(flow_id={})", flow_id)
            }
        };

        tracing::debug!("CONTROL: Received {} from {}", msg_type, peer_addr);

        match message {
            ControlMessage::CreateFlow {
                flow_id,
                target,
                port,
            } => {
                // Enforce per-connection flow limit to prevent resource exhaustion
                const MAX_FLOWS_PER_SESSION: usize = 2000;
                let flow_count = {
                    let guard = flows.lock().await;
                    guard.len()
                };
                if flow_count >= MAX_FLOWS_PER_SESSION {
                    debug!(
                        "CONTROL: [CreateFlow] Rejecting flow_id={} from {} — too many flows ({} active, limit {})",
                        flow_id, peer_addr, flow_count, MAX_FLOWS_PER_SESSION
                    );
                    // Send FlowFailed back to client
                    let _ = control_tx
                        .send(ControlMessage::FlowFailed {
                            flow_id,
                            error: format!(
                                "Too many flows: {} (limit {})",
                                flow_count, MAX_FLOWS_PER_SESSION
                            ),
                        })
                        .await;
                    return Ok(());
                }

                debug!(
                    "CONTROL: [CreateFlow] Received flow_id={} -> {}:{} from {}",
                    flow_id, target, port, peer_addr
                );

                // Use DNS cache to resolve and connect
                let connect_target = format!("{}:{}", target, port);

                // Check connection pool first — avoids DNS + TCP connect overhead
                // for repeated connections to the same CDN host (e.g. Instagram, YouTube)
                let stream = {
                    let mut pool = tcp_pool.lock().await;
                    if let Some(queue) = pool.get_mut(&connect_target) {
                        // Pop until we find a live connection; discard corpses
                        // (idle-timeout kills, RSTs) instead of handing a dead
                        // socket to the new flow.
                        let mut found = None;
                        while let Some((inserted, s)) = queue.pop_front() {
                            if tcp_pool_entry_usable(inserted, &s) {
                                found = Some(s);
                                break;
                            }
                            debug!(
                                "CONTROL: [CreateFlow] Discarding stale pooled connection for {}",
                                connect_target
                            );
                        }
                        found
                    } else {
                        None
                    }
                };

                let stream = match stream {
                    Some(s) => {
                        debug!(
                            "CONTROL: [CreateFlow] TCP pool hit for {} (flow_id={})",
                            connect_target, flow_id
                        );
                        s
                    }
                    None => {
                        debug!(
                            "CONTROL: [CreateFlow] Starting DNS resolution and TCP connection for {}",
                            connect_target
                        );
                        Self::connect_with_dns_cache(
                            &connect_target,
                            dns_cache,
                            upstream,
                            tun_config,
                        )
                        .await?
                    }
                };

                // Pre-connect: start creating one more connection to the same target
                // in the background, so the next CreateFlow can use it immediately.
                {
                    let pool_clone = tcp_pool.clone();
                    let target_clone = connect_target.clone();
                    let dns_clone = dns_cache.clone();
                    let tun_clone = tun_config.clone();
                    let upstream_clone = upstream.clone();
                    tokio::spawn(async move {
                        // Cap pool size to prevent resource exhaustion
                        const MAX_POOL_PER_TARGET: usize = 5;
                        let pool_size = {
                            let pool = pool_clone.lock().await;
                            pool.get(&target_clone).map_or(0, |q| q.len())
                        };
                        if pool_size < MAX_POOL_PER_TARGET {
                            match Self::connect_with_dns_cache(
                                &target_clone,
                                &dns_clone,
                                &upstream_clone,
                                &tun_clone,
                            )
                            .await
                            {
                                Ok(s) => {
                                    let mut pool = pool_clone.lock().await;
                                    pool.entry(target_clone)
                                        .or_default()
                                        .push_back((std::time::Instant::now(), s));
                                }
                                Err(e) => {
                                    debug!("Pre-connect failed for {}: {}", target_clone, e);
                                }
                            }
                        }
                    });
                }

                match Ok::<_, anyhow::Error>(stream) {
                    Ok(stream) => {
                        info!(
                            "CONTROL: [CreateFlow] TCP connection established for flow_id={}",
                            flow_id
                        );
                        let (read_half, write_half) = stream.into_split();

                        // Uplink (client → target) goes through a bounded
                        // per-flow queue drained by a dedicated writer task,
                        // so a slow target can never head-of-line-block the
                        // WebSocket receive loop. The writer grants the
                        // client WindowUpdate credits after each write.
                        let (to_target_tx, to_target_rx) =
                            tokio::sync::mpsc::channel::<Bytes>(FLOW_UPLINK_QUEUE_CAP);
                        let send_credits = Arc::new(FlowSendCredits::new());

                        // Spawn the flow's tasks FIRST so their abort handles
                        // can be stored in the ServerFlow: every removal path
                        // (CloseFlow, over-send, teardown) aborts them with
                        // the flow via remove_flow.
                        let writer_task = Self::spawn_flow_writer(
                            flow_id,
                            write_half,
                            to_target_rx,
                            flows.clone(),
                            control_tx.clone(),
                            peer_addr,
                        );
                        let relay_task = Self::spawn_flow_relay(
                            flow_id,
                            read_half,
                            flows.clone(),
                            tx.clone(),
                            control_tx.clone(),
                            Arc::clone(&send_credits),
                            peer_addr,
                        );

                        // Store the flow
                        let flow = Arc::new(ServerFlow {
                            to_target_tx,
                            send_credits,
                            relay_task: relay_task.abort_handle(),
                            writer_task: writer_task.abort_handle(),
                        });
                        let mut flows_guard = flows.lock().await;
                        flows_guard.insert(flow_id, Arc::clone(&flow));
                        let flow_count = flows_guard.len();
                        drop(flows_guard);

                        info!(
                            "CONTROL: [CreateFlow] Flow {} stored in map (total flows: {})",
                            flow_id, flow_count
                        );

                        // Send FlowCreated ACK
                        if let Err(e) = control_tx
                            .send(ControlMessage::FlowCreated {
                                flow_id,
                                local_port: None,
                            })
                            .await
                        {
                            error!(
                                "CONTROL: [CreateFlow] Failed to send FlowCreated for flow_id={}: {}",
                                flow_id, e
                            );
                        }

                        debug!(
                            "CONTROL: [CreateFlow] Flow {} created successfully for {}",
                            flow_id, peer_addr
                        );

                        // Flush any pending data that arrived before CreateFlow.
                        // Only flush the first few frames to avoid blocking the receiver.
                        // Remaining buffered frames will be dropped — TCP will retransmit if needed.
                        const MAX_FLUSH_FRAMES: usize = 5;
                        let pending_data = {
                            let mut pending = pending_flows.lock().await;
                            pending.remove(&flow_id)
                        };
                        if let Some(pending) = pending_data {
                            let flushed = pending.len().min(MAX_FLUSH_FRAMES);
                            if pending.len() > MAX_FLUSH_FRAMES {
                                debug!(
                                    "CONTROL: [CreateFlow] Dropping {} excess buffered frames for flow {}",
                                    pending.len() - MAX_FLUSH_FRAMES,
                                    flow_id
                                );
                            }
                            for (data, _frame_num, _elapsed) in
                                pending.into_iter().take(MAX_FLUSH_FRAMES)
                            {
                                if let Err(e) =
                                    Self::handle_flow_data(flow_id, &data, flows, control_tx).await
                                {
                                    debug!(
                                        "Failed to flush pending data for flow {}: {}",
                                        flow_id, e
                                    );
                                }
                            }
                            if flushed > 0 {
                                info!(
                                    "CONTROL: [CreateFlow] Flushed {} pending data frames for flow {}",
                                    flushed, flow_id
                                );
                            }
                        }
                    }
                    Err(e) => {
                        debug!(
                            "CONTROL: [CreateFlow] Connection failed for flow_id={} to {}:{}: {}",
                            flow_id, target, port, e
                        );
                        let err = ControlMessage::FlowFailed {
                            flow_id,
                            error: e.to_string(),
                        };
                        let _ = control_tx.send(err).await;
                        error!(
                            "CONTROL: [CreateFlow] FlowFailed sent for flow_id={}",
                            flow_id
                        );
                    }
                }
            }
            ControlMessage::CloseFlow { flow_id } => {
                debug!("Closing flow {} for {}", flow_id, peer_addr);
                // remove_flow aborts the flow's relay/writer tasks, so a
                // relay parked at zero credits dies now instead of lingering
                // until the stall valve fires.
                if remove_flow(flows, flow_id).await.is_some() {
                    debug!("Flow {} closed for {}", flow_id, peer_addr);
                }
            }
            ControlMessage::FlowCreated { flow_id, .. } => {
                // Client should not send this, but handle gracefully
                debug!(
                    "Received unexpected FlowCreated for flow {} from {}",
                    flow_id, peer_addr
                );
            }
            ControlMessage::FlowFailed { flow_id, error } => {
                debug!(
                    "Received unexpected FlowFailed for flow {} from {}: {}",
                    flow_id, peer_addr, error
                );
            }
            ControlMessage::Ping { timestamp } => {
                trace!(
                    "Received ping from {}: {}, sending pong",
                    peer_addr,
                    timestamp
                );
                let _ = control_tx.send(ControlMessage::Pong { timestamp }).await;
            }
            ControlMessage::Pong { timestamp } => {
                trace!("Received pong from {}: {}", peer_addr, timestamp);
            }
            ControlMessage::WindowUpdate {
                flow_id,
                window_size,
            } => {
                // Client consumed `window_size` bytes of this flow's downlink
                // data — grant the credits back to the flow's read relay.
                let flow = {
                    let flows_guard = flows.lock().await;
                    flows_guard.get(&flow_id).cloned()
                };
                if let Some(flow) = flow {
                    trace!(
                        "WindowUpdate for flow {} from {}: +{} credits",
                        flow_id,
                        peer_addr,
                        window_size
                    );
                    flow.send_credits.grant(window_size as u64);
                } else {
                    trace!(
                        "WindowUpdate for unknown flow {} from {}",
                        flow_id,
                        peer_addr
                    );
                }
            }
        }

        Ok(())
    }

    /// Handle data for an existing flow
    ///
    /// Enqueues the payload into the flow's bounded uplink queue; the
    /// per-flow writer task (`spawn_flow_writer`) performs the actual target
    /// socket write and grants WindowUpdate credits back to the client.
    /// Never blocks the WebSocket receive loop: a full queue means the
    /// client is over-sending beyond its credits, so the flow is closed.
    pub(crate) async fn handle_flow_data(
        flow_id: u32,
        data: &[u8],
        flows: &FlowMap,
        control_tx: &tokio::sync::mpsc::Sender<ControlMessage>,
    ) -> Result<()> {
        let flow = {
            let flows_guard = flows.lock().await;
            flows_guard.get(&flow_id).cloned()
        };

        if let Some(flow) = flow {
            trace!("DATA: Queuing {} bytes for flow {}", data.len(), flow_id);
            match flow.to_target_tx.try_send(Bytes::copy_from_slice(data)) {
                Ok(()) => Ok(()),
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    // The queue is bounded well above the credit window, so a
                    // full queue means the client is sending beyond its
                    // credits. Close the flow rather than blocking the
                    // receive loop (which would stall every other flow).
                    warn!(
                        "Flow {} uplink queue full — client over-sending beyond credits, closing flow",
                        flow_id
                    );
                    remove_flow(flows, flow_id).await;
                    let _ = control_tx.send(ControlMessage::CloseFlow { flow_id }).await;
                    Err(anyhow::anyhow!("Flow {} uplink queue full", flow_id))
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    Err(anyhow::anyhow!("Flow {} writer task gone", flow_id))
                }
            }
        } else {
            // This should be handled in process_incoming_frame with detailed logging
            // But we keep this as a fallback
            error!(
                "DATA: Received data for unknown flow {} (this shouldn't happen with proper ordering checks)",
                flow_id
            );
            Err(anyhow::anyhow!("Unknown flow ID: {}", flow_id))
        }
    }

    /// Spawn the per-flow uplink writer task.
    ///
    /// Owns the target socket's write half: drains the flow's bounded uplink
    /// queue with `write_all`, then grants the client `WindowUpdate` credits
    /// for each consumed byte so the client-side send loop can continue.
    /// Moving target writes out of the WebSocket receive loop removes the
    /// head-of-line blocking where one slow target stalled every flow.
    pub(crate) fn spawn_flow_writer(
        flow_id: u32,
        mut write_half: OwnedWriteHalf,
        mut to_target_rx: tokio::sync::mpsc::Receiver<Bytes>,
        flows: FlowMap,
        control_tx: tokio::sync::mpsc::Sender<ControlMessage>,
        peer_addr: SocketAddr,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut write_failed = false;
            while let Some(data) = to_target_rx.recv().await {
                let n = data.len();
                if let Err(e) = write_half.write_all(&data).await {
                    debug!(
                        "Target write failed for flow {} ({}): {}",
                        flow_id, peer_addr, e
                    );
                    write_failed = true;
                    break;
                }
                // Grant the client credits for the bytes just consumed.
                if control_tx
                    .send(ControlMessage::WindowUpdate {
                        flow_id,
                        window_size: n as u32,
                    })
                    .await
                    .is_err()
                {
                    // Session is gone — nothing left to do.
                    return;
                }
            }

            if write_failed {
                // Detach the flow so new uplink data stops queuing, then tell
                // the client. Dropping the write half half-closes the target
                // socket; the read relay exits on the ensuing EOF/error.
                //
                // Abort the SIBLING relay task (a relay parked at zero
                // credits would otherwise linger until the stall valve), but
                // NOT this writer: self-abort would cancel the CloseFlow
                // send below at its await point.
                let removed = {
                    let flow = flows.lock().await.remove(&flow_id);
                    if let Some(flow) = &flow {
                        flow.relay_task.abort();
                    }
                    flow.is_some()
                };
                if removed {
                    debug!(
                        "Flow {} closed after target write failure for {}",
                        flow_id, peer_addr
                    );
                    let _ = control_tx.send(ControlMessage::CloseFlow { flow_id }).await;
                }
            }
        })
    }

    /// Decrypt and parse an incoming WebSocket message.
    ///
    /// The decrypted plaintext may contain multiple concatenated
    /// [`MultiplexedFrame`]s (client-side batching). Returns a vector of
    /// `(flow_id, payload, aad_type)` for each parsed frame.
    /// Called from ws_receiver with the ratchet lock held.
    fn decrypt_and_parse_frame(
        data: &[u8],
        ratchet: &mut DoubleRatchet,
        frame_number: u64,
        peer_addr: SocketAddr,
        _elapsed: Duration,
    ) -> Result<Vec<(u32, Bytes, u8)>> {
        let message = RatchetMessage::from_bytes(data)
            .map_err(|e| anyhow::anyhow!("Failed to deserialize RatchetMessage: {}", e))?;

        let aad_byte = message.header.payload_type;
        let aad: &[u8] = match aad_byte {
            0x00 => &[0x00],
            0x01 => &[0x01],
            0x02 => &[0x02],
            0x03 => &[0x03],
            0x04 => &[0x04],
            0x05 => &[0x05],
            0x06 => &[0x06],
            0x07 => &[0x07],
            0x08 => &[0x08],
            0x09 => &[0x09],
            0x0A => &[0x0A],
            0x0B => &[0x0B],
            0x0C => &[0x0C],
            _ => return Err(anyhow::anyhow!("Unknown payload type: {}", aad_byte)),
        };

        let decrypted = ratchet
            .decrypt(&message, aad)
            .map_err(|e| anyhow::anyhow!("Decryption failed: {}", e))?;

        let plaintext = rvpn_core::protocol::padding::unpad_packet(&decrypted)
            .map_err(|e| anyhow::anyhow!("Unpad failed: {}", e))?;

        if plaintext.is_empty() {
            return Err(anyhow::anyhow!("Decrypted plaintext is empty"));
        }

        let (frames, consumed) = rvpn_core::protocol::multiplex::parse_frames(&plaintext);
        if frames.is_empty() {
            return Err(anyhow::anyhow!("No valid frames in decrypted plaintext"));
        }
        if consumed != plaintext.len() {
            tracing::warn!(
                "FRAME: [#{:05}] Parsed {} bytes out of {} ({} frames); trailing data ignored",
                frame_number,
                consumed,
                plaintext.len(),
                frames.len()
            );
        }

        // Reuse each frame's Bytes buffer directly instead of copying its
        // contents into a fresh Vec. `MultiplexedFrame::payload` is already
        // Bytes, and downstream consumers only need &[u8], which Bytes
        // provides via Deref.
        let parsed: Vec<(u32, Bytes, u8)> = frames
            .into_iter()
            .map(|f| (f.flow_id, f.payload, aad_byte))
            .collect();

        tracing::trace!(
            "FRAME: [#{:05}] Decrypted {} frame(s) from {} ({} bytes)",
            frame_number,
            parsed.len(),
            peer_addr,
            consumed
        );

        Ok(parsed)
    }

    /// Dispatch a decrypted frame to the appropriate handler.
    /// Data frames are enqueued to the flow's uplink writer task (never
    /// blocking on a target TCP write); the ratchet lock is NOT held.
    #[allow(clippy::too_many_arguments)]
    async fn dispatch_decrypted_frame(
        flow_id: u32,
        payload: &[u8],
        _aad_type: u8,
        flows: &FlowMap,
        tx: &tokio::sync::mpsc::Sender<MuxMessage>,
        control_tx: &tokio::sync::mpsc::Sender<ControlMessage>,
        _tun_tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
        peer_addr: SocketAddr,
        dns_cache: &DnsCache,
        _tun_server: Option<&Arc<dyn TunWriter>>,
        tun_config: &TunNetworkConfig,
        tun_assigned_ip: Option<std::net::IpAddr>,
        pending_flows: &PendingFlows,
        tcp_pool: &TcpPool,
        upstream: &DnsUpstream,
        frame_number: u64,
        elapsed: Duration,
        tun_session_tag: &str,
    ) -> Result<()> {
        if flow_id == 0 {
            // Control message
            trace!(
                "FRAME: [#{:05}] RECEIVED CONTROL frame from {} after {:.3}s",
                frame_number,
                peer_addr,
                elapsed.as_secs_f64()
            );
            Self::handle_control(
                payload,
                flows,
                tx,
                control_tx,
                peer_addr,
                dns_cache,
                tun_config,
                upstream,
                pending_flows,
                tcp_pool,
            )
            .await
        } else {
            // Data for existing flow
            trace!(
                "FRAME: [#{:05}] RECEIVED DATA frame for flow_id {} from {} after {:.3}s ({} bytes)",
                frame_number,
                flow_id,
                peer_addr,
                elapsed.as_secs_f64(),
                payload.len()
            );

            let flow_exists = {
                let guard = flows.lock().await;
                guard.contains_key(&flow_id)
            };

            if flow_exists {
                Self::handle_flow_data(flow_id, payload, flows, control_tx).await?;
            } else if tun_config.enabled {
                // TUN mode: write packet directly to TUN interface
                trace!(
                    "FRAME: [#{:05}] TUN mode: attempting to route {} bytes (tun_server is {})",
                    frame_number,
                    payload.len(),
                    if _tun_server.is_some() {
                        "Some"
                    } else {
                        "None"
                    }
                );

                let ts = match _tun_server {
                    Some(ts) => ts,
                    None => {
                        warn!(
                            "FRAME: [#{:05}] TUN mode: tun_server is None - cannot route packet",
                            frame_number
                        );
                        return Err(anyhow::anyhow!("TUN mode: tun_server not available"));
                    }
                };

                let client_ip_str = match Self::extract_source_ip(payload) {
                    Some(ip) => ip,
                    None => {
                        let preview: String = payload
                            .iter()
                            .take(20)
                            .map(|b| format!("{:02x}", b))
                            .collect::<Vec<_>>()
                            .join(" ");
                        warn!(
                            "FRAME: [#{:05}] TUN mode: failed to extract source IP from packet (first 20 bytes: {})",
                            frame_number, preview
                        );
                        return Err(anyhow::anyhow!(
                            "TUN mode: cannot extract source IP from packet"
                        ));
                    }
                };

                trace!(
                    "FRAME: [#{:05}] TUN mode: writing {} bytes to TUN (client IP: {})",
                    frame_number,
                    payload.len(),
                    client_ip_str
                );

                if !Self::tun_source_permitted(payload, tun_assigned_ip) {
                    Self::log_spoofed_tun_source(frame_number);
                    // Attribution for -v runs: the packet's actual source and
                    // the session's assigned IP, keyed by the session tag
                    // from the INFO lifecycle lines. Both IPs are client
                    // identifiers, so this stays at debug (log-privacy).
                    debug!(
                        "TUN source mismatch [{}]: packet source {:?}, session assigned {:?}",
                        tun_session_tag,
                        Self::tun_packet_source(payload),
                        tun_assigned_ip
                    );
                    return Err(anyhow::anyhow!(
                        "TUN mode: packet source does not match the session's assigned tunnel IP"
                    ));
                }

                if let Err(e) = ts.write_to_tun(payload).await {
                    error!(
                        "FRAME: [#{:05}] Failed to write to TUN: {}",
                        frame_number, e
                    );
                    return Err(e);
                }
                trace!(
                    "FRAME: [#{:05}] Successfully wrote packet to TUN",
                    frame_number
                );
            } else {
                // Unknown flow — may be data that arrived before CreateFlow was processed
                // (0-RTT optimization). Buffer it for later.
                debug!(
                    "FRAME: [#{:05}] DATA frame for unknown flow {} — buffering",
                    frame_number, flow_id
                );
                let mut pending = pending_flows.lock().await;
                pending
                    .entry(flow_id)
                    .or_default()
                    .push((payload.to_vec(), frame_number, elapsed));
            }
            Ok(())
        }
    }

    /// Spawn a task to relay data from target back to client.
    /// Returns a JoinHandle so the caller can abort it on session end.
    ///
    /// Flow control: the relay may only read from the target socket while it
    /// holds downlink credits (granted by client WindowUpdate messages as the
    /// client's local consumer drains the flow). At zero credits the read
    /// stops and kernel TCP backpressure throttles the target. If credits
    /// stay at zero for FLOW_CREDIT_STALL_TIMEOUT the flow is closed — a
    /// safety valve for peers built before flow control that never send
    /// WindowUpdate (client and server are deployed together, so this is
    /// purely defensive).
    pub(crate) fn spawn_flow_relay(
        flow_id: u32,
        mut read_half: OwnedReadHalf,
        flows: FlowMap,
        tx: tokio::sync::mpsc::Sender<MuxMessage>,
        control_tx: tokio::sync::mpsc::Sender<ControlMessage>,
        send_credits: Arc<FlowSendCredits>,
        peer_addr: SocketAddr,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            // 8190, not 8192 — pad_packet reserves 2 bytes for padding-length field
            let mut buf = [0u8; 8190];

            loop {
                // Credit gate: stop reading the target when the client's
                // receive window is exhausted.
                if send_credits.available() == 0 {
                    match send_credits
                        .wait_for_credit_or_stall(FLOW_CREDIT_STALL_TIMEOUT)
                        .await
                    {
                        rvpn_core::protocol::multiplex::CreditWait::Granted => {}
                        // Unreachable today (server never closes gates — flow
                        // tasks are aborted on removal instead), but if a
                        // close signal ever lands here it is normal teardown,
                        // not a stall.
                        rvpn_core::protocol::multiplex::CreditWait::Closed => {
                            debug!("Flow {} closed while parked at zero credits", flow_id);
                            break;
                        }
                        rvpn_core::protocol::multiplex::CreditWait::Stalled => {
                            warn!(
                                "Flow {} downlink stalled at zero credits for {:?} — closing (peer may not implement flow control)",
                                flow_id, FLOW_CREDIT_STALL_TIMEOUT
                            );
                            // Abort the SIBLING writer task, NOT this relay:
                            // self-abort would cancel the CloseFlow send below at
                            // its await point.
                            if let Some(flow) = flows.lock().await.remove(&flow_id) {
                                flow.writer_task.abort();
                            }
                            let _ = control_tx.send(ControlMessage::CloseFlow { flow_id }).await;
                            break;
                        }
                    }
                }
                // Cap the read at the remaining window. This task is the
                // gate's only consumer and grants only add, so `available`
                // cannot shrink between this check and the read.
                let cap = (send_credits.available() as usize).min(buf.len());

                let read_result = match read_half.read(&mut buf[..cap]).await {
                    Ok(0) => {
                        // Abort the sibling writer, not this relay (see the
                        // stall-valve path above).
                        if let Some(flow) = flows.lock().await.remove(&flow_id) {
                            flow.writer_task.abort();
                        }
                        debug!("Flow {} closed by remote for {}", flow_id, peer_addr);
                        None
                    }
                    Ok(n) => Some(n),
                    Err(e) => {
                        debug!("Read error on flow {} for {}: {}", flow_id, peer_addr, e);
                        if let Some(flow) = flows.lock().await.remove(&flow_id) {
                            flow.writer_task.abort();
                        }
                        None
                    }
                };

                let bytes_read = if let Some(n) = read_result {
                    n
                } else {
                    let _ = control_tx.send(ControlMessage::CloseFlow { flow_id }).await;
                    break;
                };

                // Consume credits for the bytes actually read and sent.
                send_credits.try_consume(bytes_read as u64);

                // Send data back to client via channel
                let data = buf[..bytes_read].to_vec();
                if tx.send(MuxMessage::Data { flow_id, data }).await.is_err() {
                    error!(
                        "Failed to send data to WebSocket channel for flow {}",
                        flow_id
                    );
                    break;
                }
            }
        })
    }
}

// ============================================================================
// DNS Handler - Handles DNS-over-WebSocket connections on /connect/dns
// ============================================================================

use rvpn_core::protocol::message::{DnsQuery as ProtoDnsQuery, DnsResponse as ProtoDnsResponse};

/// Handler for DNS-over-WebSocket connections
/// Upstream resolvers for the /dns handler (Jeremy's product call on
/// public #66): the server's configured dns_servers are tried in order
/// with a per-resolver timeout; the host resolver is used only when no
/// list is configured — a configured resolver that fails NEVER silently
/// falls back to the host resolver (no leak). The server resolves for
/// ITSELF here, so loopback is legitimate (e.g. a local unbound); only
/// unspecified and multicast are refused. This filter is intentionally
/// looser than the one for lists pushed to clients (see
/// config::advertised_dns_servers).
#[derive(Clone)]
pub struct DnsUpstream {
    servers: Vec<std::net::IpAddr>,
    /// Per-server ports (53 in production; tests use high ports).
    ports: Vec<u16>,
    /// Dead-server memory: a server that failed (timeout/transport) is
    /// tried LAST rather than first, so dead servers ahead of a live
    /// one don't burn the lookup budget. A mark NEVER expires on its
    /// own — a marked server recovers only by answering: it is probed
    /// in the background (single-flight, at most once per
    /// `probe_interval`), and any success clears the mark. Shared
    /// across clones (all handlers see the same memory).
    fail_marks: std::sync::Arc<std::sync::Mutex<Vec<Option<std::time::Instant>>>>,
    /// Minimum interval between background re-probes (60s; tests
    /// shorten it).
    probe_interval: Duration,
    /// When the last background probe started.
    last_probe: std::sync::Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    /// Single-flight guard for the background probe.
    probe_in_flight: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl DnsUpstream {
    /// Resolve the upstream list from config: [server.tun].dns_servers
    /// wins; the legacy [server.network].dns_servers feeds it when unset
    /// (deprecated); empty = use the host resolver. Returns the upstream
    /// and a label for the startup log.
    pub fn from_config(tun_dns: &[std::net::IpAddr], legacy_dns: &[String]) -> (Self, String) {
        fn usable(ip: &std::net::IpAddr) -> bool {
            match ip {
                std::net::IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_multicast(),
                std::net::IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast(),
            }
        }
        fn dedupe_cap(list: impl IntoIterator<Item = std::net::IpAddr>) -> Vec<std::net::IpAddr> {
            let mut out: Vec<std::net::IpAddr> = Vec::new();
            for ip in list {
                if !out.contains(&ip) {
                    out.push(ip); // dedupe before the cap
                }
                if out.len() >= 4 {
                    break;
                }
            }
            out
        }
        let from = |servers: Vec<std::net::IpAddr>| Self {
            fail_marks: std::sync::Arc::new(std::sync::Mutex::new(vec![None; servers.len()])),
            probe_interval: Duration::from_secs(60),
            last_probe: std::sync::Arc::new(std::sync::Mutex::new(None)),
            probe_in_flight: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            ports: vec![53; servers.len()],
            servers,
        };
        if !tun_dns.is_empty() {
            let servers = dedupe_cap(tun_dns.iter().copied().filter(usable));
            if !servers.is_empty() {
                return (
                    from(servers),
                    "configured [server.tun].dns_servers".to_string(),
                );
            }
        }
        let legacy = dedupe_cap(
            legacy_dns
                .iter()
                .filter_map(|s| s.parse().ok())
                .filter(usable),
        );
        if !legacy.is_empty() {
            return (
                from(legacy),
                "legacy [server.network].dns_servers (deprecated for advertisement)".to_string(),
            );
        }
        (from(Vec::new()), "host resolver".to_string())
    }

    /// One shot per server (Maya's X3: no retries — attempts 0 caps a
    /// try at the per-server timeout); /etc/hosts is never consulted
    /// when a list is configured (the host fallback path covers it).
    fn build_resolver(
        server: std::net::IpAddr,
        port: u16,
        per_timeout: Duration,
    ) -> hickory_resolver::Resolver<hickory_resolver::net::runtime::TokioRuntimeProvider> {
        use hickory_resolver::config::{
            NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts,
        };
        use hickory_resolver::net::runtime::TokioRuntimeProvider;
        use hickory_resolver::Resolver;

        let mut ns = NameServerConfig::udp_and_tcp(server);
        for conn in &mut ns.connections {
            conn.port = port;
        }
        let config = ResolverConfig::from_parts(None, vec![], vec![ns]);
        // ResolverOpts is #[non_exhaustive]: mutate a Default.
        let mut opts = ResolverOpts::default();
        opts.timeout = per_timeout;
        opts.attempts = 0; // no retries against a failing resolver
        opts.cache_size = 0; // the handler caches; caching here wastes memory
        opts.use_hosts_file = ResolveHosts::Never;
        Resolver::builder_with_config(config, TokioRuntimeProvider::default())
            .with_options(opts)
            .build()
            .expect("resolver build")
    }

    /// Test constructor: a resolver against high-port mocks.
    #[cfg(test)]
    fn for_test(servers: Vec<std::net::IpAddr>, port: u16) -> Self {
        Self {
            fail_marks: std::sync::Arc::new(std::sync::Mutex::new(vec![None; servers.len()])),
            probe_interval: Duration::from_secs(60),
            last_probe: std::sync::Arc::new(std::sync::Mutex::new(None)),
            probe_in_flight: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            ports: vec![port; servers.len()],
            servers,
        }
    }

    /// Test constructor with per-server ports (the X1 two-mock probes).
    #[cfg(test)]
    fn for_test_pairs(pairs: Vec<(std::net::IpAddr, u16)>) -> Self {
        Self {
            servers: pairs.iter().map(|p| p.0).collect(),
            ports: pairs.iter().map(|p| p.1).collect(),
            fail_marks: std::sync::Arc::new(std::sync::Mutex::new(vec![None; pairs.len()])),
            probe_interval: Duration::from_secs(60),
            last_probe: std::sync::Arc::new(std::sync::Mutex::new(None)),
            probe_in_flight: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// The configured servers, for the startup log.
    pub fn servers(&self) -> &[std::net::IpAddr] {
        &self.servers
    }

    /// Shorten the dead-mark window (tests).
    #[cfg(test)]
    fn set_probe_interval(&mut self, d: Duration) {
        self.probe_interval = d;
    }

    /// Resolve `domain` for BOTH families (relay/CONNECT). Each family
    /// runs its own in-order server walk; a family that fails entirely
    /// is dropped, not fatal — a lost AAAA never throws away the A
    /// answer (Maya's M1/X2). Only when BOTH families fail is the
    /// lookup an error.
    pub async fn lookup(&self, domain: &str) -> anyhow::Result<Vec<SocketAddr>> {
        if self.servers.is_empty() {
            let addrs = lookup_host((domain, 0)).await?;
            return Ok(addrs.collect());
        }
        let (a, aaaa) = tokio::join!(
            self.lookup_family(domain, hickory_proto::rr::RecordType::A),
            self.lookup_family(domain, hickory_proto::rr::RecordType::AAAA)
        );
        match (a, aaaa) {
            (Ok(mut v4), Ok(v6)) => {
                v4.extend(v6);
                Ok(v4)
            }
            (Ok(v4), Err(_)) => Ok(v4),
            (Err(_), Ok(v6)) => Ok(v6),
            (Err(e), Err(_)) => Err(e),
        }
    }

    /// Background re-probe of the first marked server, at most one per
    /// `probe_interval`, single-flight. Never blocks or delays the
    /// caller's lookup: the probe runs as a detached task. A success
    /// clears the mark (the server returns to the front of the walk);
    /// a failure re-stamps it.
    fn maybe_spawn_probe(&self, domain: &str) {
        let idx = {
            let marks = self.fail_marks.lock().unwrap_or_else(|e| e.into_inner());
            let Some(first) = marks.iter().position(|m| m.is_some()) else {
                return;
            };
            {
                let mut lp = self.last_probe.lock().unwrap_or_else(|e| e.into_inner());
                if lp
                    .map(|t| t.elapsed() < self.probe_interval)
                    .unwrap_or(false)
                {
                    return;
                }
                *lp = Some(std::time::Instant::now());
            }
            if self
                .probe_in_flight
                .swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                return;
            }
            first
        };
        let (server, port) = (
            self.servers[idx],
            self.ports.get(idx).copied().unwrap_or(53),
        );
        let marks = self.fail_marks.clone();
        let in_flight = self.probe_in_flight.clone();
        let domain = domain.to_string();
        tokio::spawn(async move {
            // A bare A lookup, 1s: recovery means "answers real queries".
            let resolver = Self::build_resolver(server, port, Duration::from_secs(1));
            let ok = resolver
                .lookup(domain.as_str(), hickory_proto::rr::RecordType::A)
                .await
                .map(|l| !l.answers().is_empty())
                .unwrap_or(false);
            marks.lock().unwrap_or_else(|e| e.into_inner())[idx] = if ok {
                None
            } else {
                Some(std::time::Instant::now())
            };
            in_flight.store(false, std::sync::atomic::Ordering::SeqCst);
        });
    }

    /// Resolve `domain` for ONE record family (the /dns path, Maya's
    /// X2: a query asks for exactly one type). Servers are tried IN
    /// LIST ORDER, one shot each, 2s per server, under 2.5s total.
    /// SERVFAIL/REFUSED/transport errors move to the next server (X1);
    /// only NXDOMAIN and NOERROR/NODATA are definitive answers. All-fail
    /// returns Err — never a silent host fallback.
    pub async fn lookup_family(
        &self,
        domain: &str,
        family: hickory_proto::rr::RecordType,
    ) -> anyhow::Result<Vec<SocketAddr>> {
        use hickory_resolver::net::{DnsError, NetError};

        if self.servers.is_empty() {
            let addrs = lookup_host((domain, 0)).await?;
            let want_v4 = family == hickory_proto::rr::RecordType::A;
            return Ok(addrs.filter(|a| a.is_ipv4() == want_v4).collect());
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(2_500);
        // Dead-server memory: only a timeout/transport failure marks a
        // server (a REFUSED/SERVFAIL is a status the server SENT — it
        // answered that name, so it stays eligible). Marked servers are
        // tried LAST (stable order within each class) rather than
        // skipped: a recovered server answers on its own, an all-marked
        // list is still walked, and any success clears the mark.
        let order: Vec<usize> = {
            let marks = self.fail_marks.lock().unwrap_or_else(|e| e.into_inner());
            let is_marked = |i: usize| marks.get(i).and_then(|m| *m).is_some();
            (0..self.servers.len())
                .filter(|i| !is_marked(*i))
                .chain((0..self.servers.len()).filter(|i| is_marked(*i)))
                .collect()
        };
        self.maybe_spawn_probe(domain);
        for i in order {
            let (server, port) = (&self.servers[i], &self.ports[i]);
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining < Duration::from_millis(50) {
                break;
            }
            let per = remaining.min(Duration::from_secs(2));
            let resolver = Self::build_resolver(*server, *port, per);
            // The outer timeout adds a small grace over hickory's own,
            // so a stuck transport can never exceed the budget.
            let result = tokio::time::timeout(
                per + Duration::from_millis(200),
                resolver.lookup(domain, family),
            )
            .await;
            // A timeout/transport failure marks the server dead (tried
            // last until a background re-probe clears it); a server-sent
            // status (REFUSED/SERVFAIL) never does.
            let mark_dead = |m: bool| {
                if let Ok(mut marks) = self.fail_marks.lock().map_err(|e| e.into_inner()) {
                    marks[i] = if m {
                        Some(std::time::Instant::now())
                    } else {
                        None
                    };
                }
            };
            match result {
                Ok(Ok(lookup)) => {
                    mark_dead(false);
                    return Ok(Self::chain_filter(domain, lookup.answers()));
                }
                Ok(Err(e)) => {
                    let definitive = matches!(
                        &e,
                        NetError::Dns(DnsError::NoRecordsFound(no_records))
                            if matches!(
                                no_records.response_code,
                                hickory_proto::op::ResponseCode::NoError
                                    | hickory_proto::op::ResponseCode::NXDomain
                            )
                    );
                    if definitive {
                        mark_dead(false);
                        return Ok(Vec::new());
                    }
                    // A ResponseCode (REFUSED/SERVFAIL) is a status the
                    // server SENT — it answered; don't mark it dead.
                    // Anything else is a transport/timeout failure.
                    mark_dead(!matches!(&e, NetError::Dns(DnsError::ResponseCode(_))));
                }
                Err(_) => mark_dead(true), // per-server timeout
            }
        }
        Err(anyhow::anyhow!(
            "all {} configured resolvers failed for {}",
            self.servers.len(),
            domain
        ))
    }

    /// Maya's X4: keep only A/AAAA records whose owner is the queried
    /// name or on its CNAME chain — a stray record for an unrelated
    /// name in the answer section is not an answer.
    fn chain_filter(domain: &str, answers: &[hickory_proto::rr::Record]) -> Vec<SocketAddr> {
        use hickory_proto::rr::{Name, RData};

        // Records carry absolute names; make the queried name FQDN too.
        let fqdn = if domain.ends_with('.') {
            domain.to_string()
        } else {
            format!("{domain}.")
        };
        let Ok(queried) = Name::from_ascii(fqdn) else {
            return Vec::new();
        };
        let mut allowed: Vec<Name> = vec![queried];
        loop {
            let mut grew = false;
            for rec in answers {
                if !allowed.iter().any(|n| n == &rec.name) {
                    continue;
                }
                if let RData::CNAME(cname) = &rec.data {
                    if !allowed.contains(&cname.0) {
                        allowed.push(cname.0.clone());
                        grew = true;
                    }
                }
            }
            if !grew {
                break;
            }
        }
        answers
            .iter()
            .filter(|r| allowed.contains(&r.name))
            .filter_map(|r| match &r.data {
                RData::A(a) => Some(SocketAddr::new(std::net::IpAddr::V4(a.0), 0)),
                RData::AAAA(aaaa) => Some(SocketAddr::new(std::net::IpAddr::V6(aaaa.0), 0)),
                _ => None,
            })
            .collect()
    }

    pub fn is_host_fallback(&self) -> bool {
        self.servers.is_empty()
    }
}

/// True when an operator configured a DNS list but the advertised list
/// fell back to the builtin pair (every configured entry was refused) —
/// the setup warns then, and this predicate is the pinned decision.
fn builtin_advertised_for_configured(
    operator_configured: bool,
    advertised: &[std::net::IpAddr],
) -> bool {
    operator_configured && advertised == [crate::config::BUILTIN_DNS]
}

/// Maya's B1: the server-side upstream must be built from the RAW config
/// BEFORE the advertised (client-filtered) list is injected into
/// config.tun.dns_servers — otherwise loopback, private and v6 resolvers
/// are dropped and the host-fallback branch is unreachable. main() runs
/// exactly this sequence.
pub fn server_dns_setup(config: &mut ServerConfig) -> (DnsUpstream, String, bool) {
    let operator_configured =
        !config.tun.dns_servers.is_empty() || !config.network.dns_servers.is_empty();
    let (upstream, source) =
        DnsUpstream::from_config(&config.tun.dns_servers, &config.network.dns_servers);
    let (advertised, legacy_used) =
        crate::config::advertised_dns_servers(&config.tun.dns_servers, &config.network.dns_servers);
    // Public #66 follow-up: the internal-resolver advertisement must be
    // computed from the RAW advertised source — `advertised_dns_servers`
    // drops every private entry, so computing it after the replacement
    // below would always yield an empty list (Thomas's review high). Runs
    // after the egress policy and host addresses are initialized (main()
    // order), so `client_destination_permitted` sees the real policy.
    // Same source selection as the advertisement: the tun list when
    // configured, otherwise the legacy [server.network] list. Computed
    // once at startup: the host-address set refreshes every 60 s, but a
    // stale advertisement only fails closed — the uplink filter re-checks
    // the live policy per packet and still denies a fresh host address.
    let tun_raw: Vec<std::net::IpAddr> = config.tun.dns_servers.clone();
    let raw_source_for_push: Vec<std::net::IpAddr> = if !tun_raw.is_empty() {
        tun_raw.clone()
    } else {
        config
            .network
            .dns_servers
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect()
    };
    config.tun.internal_dns_servers = internal_dns_advertisement(&raw_source_for_push);
    // The push keeps internal entries too (Thomas's round-2 high): the
    // client only exempts private entries it finds in the push, so
    // advertising one without pushing it makes the feature inert. Rebuild
    // from the raw source in raw order — `usable` OR internal — deduped
    // and capped; the builtin fallback (nothing usable at all) is
    // unchanged.
    let advertised = if config.tun.internal_dns_servers.is_empty() {
        advertised
    } else {
        let mut merged: Vec<std::net::IpAddr> = Vec::new();
        for ip in &raw_source_for_push {
            let keep = advertised.contains(ip) || config.tun.internal_dns_servers.contains(ip);
            if keep && !merged.contains(ip) {
                merged.push(*ip);
            }
            if merged.len() >= crate::config::MAX_ADVERTISED_DNS {
                break;
            }
        }
        if merged.is_empty() {
            advertised
        } else {
            merged
        }
    };
    // Maya's low: a loopback/LAN/v6-only advertised list is dropped and
    // the builtin pair is advertised instead — that must not be silent.
    if builtin_advertised_for_configured(operator_configured, &advertised) {
        tracing::warn!(
            "configured advertised DNS list was loopback/LAN/v6-only; advertising the builtin resolvers {:?} instead",
            advertised
        );
    }
    // #76 review L1 (Maya's placement): the tun list was set, but no
    // entry reached the final push (all filtered as private with no
    // opened range, or unusable) — name what is pushed instead. Fires
    // once at startup, and NOT for the setup #74 exists for (a private
    // entry inside an opened range reaches the push via the merge).
    if tun_push_came_from_nowhere(&tun_raw, &advertised) {
        // Name what was actually pushed (Maya's round-3 note): the
        // legacy list can itself filter down to the builtin.
        let pushed = if advertised == [crate::config::BUILTIN_DNS] {
            "the built-in resolver"
        } else {
            "the [server.network].dns_servers list"
        };
        tracing::warn!(
            "[server.tun].dns_servers is set but no entry reached the push \
             (every entry was filtered out as private or unusable); pushing {pushed} instead"
        );
    }
    config.tun.dns_servers = advertised;
    (upstream, source, legacy_used)
}

/// The L1 warning condition as a pure predicate (tests): the tun list
/// is set but no entry survived into the final push.
fn tun_push_came_from_nowhere(
    tun_raw: &[std::net::IpAddr],
    advertised: &[std::net::IpAddr],
) -> bool {
    !tun_raw.is_empty() && !advertised.iter().any(|ip| tun_raw.contains(ip))
}

pub struct DnsHandler {
    x3dh_responder: Option<X3DHResponder>,
    rate_limiter: RwLock<RateLimiter>,
    admission: crate::admission::Admission,
    /// Upstream resolvers for tunneled DNS (host fallback when unset)
    upstream: DnsUpstream,
}

impl DnsHandler {
    pub fn new(
        config: ServerConfig,
        admission: crate::admission::Admission,
        upstream: DnsUpstream,
    ) -> Result<Self> {
        let x3dh_responder = Some(crate::private_files::load_responder(&config)?);

        Ok(Self {
            x3dh_responder,
            rate_limiter: RwLock::new(RateLimiter::new(
                config.rate_limit.max_connections_per_ip,
                config.rate_limit.max_handshakes_per_minute,
            )),
            admission,
            upstream,
        })
    }

    pub async fn handle_connection<S>(
        &self,
        ws_stream: tokio_tungstenite::WebSocketStream<S>,
        peer_addr: SocketAddr,
    ) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        debug!("DNS WebSocket connection from {}", peer_addr);

        // Rate limit check
        {
            let limiter = self.rate_limiter.read().await;
            if !limiter.check(&peer_addr.ip()) {
                debug!("DNS handler: rate limited {}", peer_addr);
                return Ok(());
            }
        }

        let (mut ws_write, mut ws_read) = ws_stream.split();

        // Perform X3DH handshake (same as VpnHandler)
        let hs = match self
            .perform_handshake(&mut ws_write, &mut ws_read, peer_addr)
            .await?
        {
            Some(r) => r,
            None => return Ok(()),
        };
        let HandshakeResult {
            ratchet,
            mut registration,
        } = hs;

        debug!("DNS handler: handshake complete for {}", peer_addr);

        // The DNS loop runs revocation-aware: a reload that revokes this key
        // drops the session (#32), the same as the VpnHandler path.
        let session = async {
            // DNS query/response loop.
            //
            // Queries are resolved CONCURRENTLY. The previous implementation
            // resolved inline in the read loop: one stalled system-DNS lookup
            // (no timeout was possible to hang indefinitely) head-of-line blocked
            // every other query on the connection, and from the client's side the
            // server simply stopped answering — a silent DNS blackhole until the
            // client's 60s watchdog forced a reconnect. Now:
            //   - decryption stays sequential on the read side (ratchet order);
            //   - each query resolves in its own task bounded by a 5s timeout;
            //   - encryption is serialized through a mutex (ratchet send chain);
            //   - outbound frames funnel through a single writer task;
            //   - in-flight tasks are capped by a semaphore (flood protection).
            const MAX_IN_FLIGHT_DNS_QUERIES: usize = 64;
            let ratchet = Arc::new(Mutex::new(ratchet));
            let in_flight = Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT_DNS_QUERIES));
            let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Message>(256);

            // Serialize encrypt→enqueue across the per-query tasks: the ratchet
            // assigns message numbers at encrypt time, so wire order MUST match
            // encrypt order — a response encrypted later that overtakes an
            // earlier one into `out_tx` is dropped by the client's ratchet
            // ("Message too old"), which then stalls until its 10s pending-query
            // watchdog tears down the connection.
            let send_lock = Arc::new(Mutex::new(()));

            let writer_task = tokio::spawn(async move {
                while let Some(msg) = out_rx.recv().await {
                    if let Err(e) = ws_write.send(msg).await {
                        debug!("DNS handler: writer send error: {}", e);
                        break;
                    }
                }
            });

            while let Some(msg) = ws_read.next().await {
                match msg {
                    Ok(Message::Binary(data)) => {
                        // Decrypt the DNS query
                        let ratchet_msg =
                            match rvpn_core::crypto::ratchet::RatchetMessage::from_bytes(&data) {
                                Ok(m) => m,
                                Err(e) => {
                                    warn!("DNS handler: failed to parse ratchet message: {}", e);
                                    continue;
                                }
                            };

                        let plaintext = {
                            let mut guard = ratchet.lock().await;
                            match guard.decrypt(&ratchet_msg, &[0x08]) {
                                Ok(p) => p,
                                Err(e) => {
                                    warn!("DNS handler: decryption failed: {}", e);
                                    continue;
                                }
                            }
                        };

                        let query: ProtoDnsQuery = match serde_json::from_slice(&plaintext) {
                            Ok(q) => q,
                            Err(e) => {
                                warn!("DNS handler: failed to parse DnsQuery: {}", e);
                                continue;
                            }
                        };

                        debug!(
                            "DNS query from {}: {} (type={})",
                            peer_addr, query.domain, query.query_type
                        );

                        // Bound concurrency; if saturated, answer with a fast
                        // failure rather than dropping the query silently — a
                        // dropped query sits in the client's pending map until
                        // its watchdog tears down the whole connection.
                        let permit = in_flight.clone().try_acquire_owned().ok();
                        if permit.is_none() {
                            debug!(
                                "DNS handler: too many in-flight queries, failing fast: {}",
                                query.domain
                            );
                        }

                        let ratchet_clone = Arc::clone(&ratchet);
                        let upstream_clone = self.upstream.clone();
                        let out_tx_clone = out_tx.clone();
                        let send_lock_clone = Arc::clone(&send_lock);
                        tokio::spawn(async move {
                            let permit = permit; // held until the response is sent

                            let response = if permit.is_some() {
                                match timeout(
                                    Duration::from_secs(5),
                                    Self::resolve_domain(&upstream_clone, &query),
                                )
                                .await
                                {
                                    Ok(r) => r,
                                    Err(_) => {
                                        debug!(
                                            "DNS handler: resolution timeout for {}",
                                            query.domain
                                        );
                                        ProtoDnsResponse {
                                            query_id: query.query_id,
                                            success: false,
                                            ipv4_addrs: vec![],
                                            ipv6_addrs: vec![],
                                            ttl: 0,
                                            error: Some("resolution timeout".to_string()),
                                        }
                                    }
                                }
                            } else {
                                ProtoDnsResponse {
                                    query_id: query.query_id,
                                    success: false,
                                    ipv4_addrs: vec![],
                                    ipv6_addrs: vec![],
                                    ttl: 0,
                                    error: Some("server busy".to_string()),
                                }
                            };

                            // Encrypt and send response
                            let response_bytes = match serde_json::to_vec(&response) {
                                Ok(b) => b,
                                Err(e) => {
                                    error!("DNS handler: failed to serialize response: {}", e);
                                    return;
                                }
                            };

                            if let Err(e) = Self::send_encrypted_response(
                                &ratchet_clone,
                                &send_lock_clone,
                                &out_tx_clone,
                                &response_bytes,
                            )
                            .await
                            {
                                debug!(
                                    "DNS handler: failed to send response for {}: {}",
                                    query.domain, e
                                );
                            }
                        });
                    }
                    Ok(Message::Ping(payload)) => {
                        // Explicit pong so an idle connection still answers client
                        // keepalives even when no DNS responses are flowing.
                        if out_tx.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Ok(Message::Close(_)) | Err(_) => break,
                    _ => {}
                }
            }

            writer_task.abort();
            debug!("DNS handler: connection closed for {}", peer_addr);
            Ok(())
        };

        // Only `Ok(())` means "revoked" (B3): `Err(Closed)` says the
        // registration is already stale — that session is NOT revoked and
        // must keep running.
        let outcome: Result<()> = match registration.as_mut().and_then(|r| r.revoke_rx.as_mut()) {
            Some(rx) => match futures_util::future::select(Box::pin(session), rx).await {
                futures_util::future::Either::Left((res, _rx)) => res,
                futures_util::future::Either::Right((Ok(()), _session)) => {
                    debug!(
                        "DNS handler: session dropped: client key revoked (admission) for {}",
                        peer_addr
                    );
                    Ok(())
                }
                futures_util::future::Either::Right((Err(_), session)) => session.await,
            },
            None => session.await,
        };
        // The registration's Drop unregisters this session by id (B3).
        outcome
    }

    /// Encrypt a DNS response and enqueue it on the outbound writer channel.
    ///
    /// Holds `send_lock` across encrypt→enqueue: the ratchet assigns message
    /// numbers at encrypt time, so between the concurrent per-query tasks the
    /// wire order MUST match encrypt order — otherwise the client's ratchet
    /// drops the overtaken frame ("Message too old") and the client's
    /// pending-query watchdog tears down the whole DNS connection.
    pub(crate) async fn send_encrypted_response(
        ratchet: &Mutex<DoubleRatchet>,
        send_lock: &Mutex<()>,
        out_tx: &tokio::sync::mpsc::Sender<Message>,
        response_bytes: &[u8],
    ) -> Result<()> {
        let _send_guard = send_lock.lock().await;
        let encrypted = {
            let mut guard = ratchet.lock().await;
            guard
                .encrypt(response_bytes, &[0x09])
                .map_err(|e| anyhow::anyhow!("encryption failed: {}", e))?
        };
        // Ratchet lock released before the channel send await.
        let serialized = encrypted
            .to_bytes()
            .context("failed to serialize encrypted response")?;
        out_tx
            .send(Message::Binary(serialized))
            .await
            .map_err(|_| anyhow::anyhow!("writer channel closed"))
    }

    async fn resolve_domain(upstream: &DnsUpstream, query: &ProtoDnsQuery) -> ProtoDnsResponse {
        // Maya's X2: look up ONLY the requested record type — a failed
        // AAAA must never mask a good A answer (and vice versa).
        let result = match query.query_type {
            1 => {
                upstream
                    .lookup_family(&query.domain, hickory_proto::rr::RecordType::A)
                    .await
            }
            28 => {
                upstream
                    .lookup_family(&query.domain, hickory_proto::rr::RecordType::AAAA)
                    .await
            }
            _ => Ok(Vec::new()),
        };
        match result {
            Ok(addrs) => {
                // Special-use answers are removed before qtype filtering. If no
                // permitted answers remain, the successful empty response is NODATA.
                let (mut ipv4_addrs, mut ipv6_addrs) = permitted_dns_addresses(addrs);

                // Filter based on query type: 1=A (IPv4), 28=AAAA (IPv6).
                // Any other qtype (NS/TXT/MX/HTTPS/...) is not representable
                // in this protocol — return empty lists so the client emits a
                // proper NODATA instead of A records that don't match the
                // question type.
                if query.query_type == 28 {
                    ipv4_addrs.clear();
                } else if query.query_type == 1 {
                    ipv6_addrs.clear();
                } else {
                    ipv4_addrs.clear();
                    ipv6_addrs.clear();
                }

                debug!(
                    "DNS resolved {} (type={}): ipv4={}, ipv6={}",
                    query.domain,
                    query.query_type,
                    ipv4_addrs.len(),
                    ipv6_addrs.len()
                );

                ProtoDnsResponse {
                    query_id: query.query_id,
                    success: true,
                    ipv4_addrs,
                    ipv6_addrs,
                    // getaddrinfo does not expose real TTLs; 900s is a
                    // conservative stand-in that cuts tunnel round-trips and
                    // lengthens outage survival without meaningful staleness
                    // risk (answers carry multiple A records and clients retry
                    // alternate IPs on connect failure).
                    ttl: 900,
                    error: None,
                }
            }
            Err(e) => {
                debug!("DNS resolution failed for {}: {}", query.domain, e);
                ProtoDnsResponse {
                    query_id: query.query_id,
                    success: false,
                    ipv4_addrs: vec![],
                    ipv6_addrs: vec![],
                    ttl: 0,
                    error: Some(e.to_string()),
                }
            }
        }
    }

    /// Perform X3DH handshake (matches VpnHandler's implementation)
    async fn perform_handshake<W, R, E>(
        &self,
        ws_write: &mut W,
        ws_read: &mut R,
        peer_addr: SocketAddr,
    ) -> Result<Option<HandshakeResult>>
    where
        W: SinkExt<Message, Error = E> + Unpin,
        R: StreamExt<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
            + Unpin,
        E: std::fmt::Debug,
    {
        let msg = timeout(Duration::from_secs(10), ws_read.next()).await;
        let msg = match msg {
            Ok(Some(Ok(m))) => m,
            Ok(Some(Err(e))) => {
                debug!("DNS handler: WebSocket error from {}: {}", peer_addr, e);
                return Ok(None);
            }
            Ok(None) => {
                debug!(
                    "DNS handler: connection closed by {} before handshake",
                    peer_addr
                );
                return Ok(None);
            }
            Err(_) => {
                debug!("DNS handler: handshake timeout from {}", peer_addr);
                return Ok(None);
            }
        };

        let hello: HandshakeMessage = match serde_json::from_slice(&msg.into_data()) {
            Ok(h) => h,
            Err(e) => {
                debug!(
                    "DNS handler: failed to parse Hello from {}: {}",
                    peer_addr, e
                );
                return Ok(None);
            }
        };

        match hello {
            HandshakeMessage::Hello {
                version,
                auth_method,
                ephemeral_key,
                identity_key,
                capabilities,
                ..
            } => {
                if !version.is_compatible_with(&ProtocolVersion::CURRENT) {
                    debug!("DNS handler: protocol version mismatch from {}", peer_addr);
                    return Ok(None);
                }

                if auth_method != AuthMethod::X3DH {
                    debug!("DNS handler: unsupported auth method from {}", peer_addr);
                    return Ok(None);
                }

                let responder = match self.x3dh_responder.as_ref() {
                    Some(r) => r,
                    None => {
                        error!("DNS handler: X3DH not configured");
                        return Ok(None);
                    }
                };

                let client_ephemeral: [u8; 32] = match ephemeral_key {
                    Some(key) if key.len() == 32 => {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&key);
                        arr
                    }
                    _ => {
                        debug!("DNS handler: invalid ephemeral key from {}", peer_addr);
                        return Ok(None);
                    }
                };

                let client_identity: [u8; 32] = match identity_key {
                    Some(key) if key.len() == 32 => {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&key);
                        arr
                    }
                    _ => {
                        debug!("DNS handler: invalid identity key from {}", peer_addr);
                        return Ok(None);
                    }
                };

                let (shared_secret, ratchet_version) = match responder.agree(
                    &client_identity,
                    &client_ephemeral,
                    false,
                    capabilities.unwrap_or(0),
                ) {
                    Ok(pair) => pair,
                    Err(e) => {
                        debug!(
                            "DNS handler: X3DH agreement failed for {}: {}",
                            peer_addr, e
                        );
                        return Ok(None);
                    }
                };

                let ratchet = DoubleRatchet::init_bob(shared_secret, ratchet_version);

                let public_bundle = responder.get_public_bundle();
                let server_hello = server_hello(&public_bundle);

                let hello_bytes = serde_json::to_vec(&server_hello)
                    .context("DNS handler: failed to serialize ServerHello")?;

                ws_write
                    .send(Message::Binary(hello_bytes))
                    .await
                    .map_err(|e| {
                        anyhow::anyhow!("DNS handler: failed to send ServerHello: {:?}", e)
                    })?;

                // Third flight (S1): v2-capable clients must prove key
                // possession with a ClientAuth MAC over the full transcript
                // before admission is answered. See site 1.
                let client_caps = capabilities.unwrap_or(0);
                let proven = if client_caps & rvpn_core::crypto::x3dh::CAP_RATCHET_V2 != 0 {
                    let kc = rvpn_core::crypto::admission::derive_confirm_key(&shared_secret);
                    let transcript = rvpn_core::crypto::admission::transcript(
                        &client_identity,
                        &client_ephemeral,
                        &None,
                        client_caps,
                        &public_bundle.identity_key,
                        &public_bundle.identity_x25519_key,
                        &[],
                        &public_bundle.signed_prekey,
                        &public_bundle.prekey_signature,
                        public_bundle.capabilities,
                    );
                    let admission_on = self.admission.is_enabled();
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                    let flight = loop {
                        match timeout_at(deadline, ws_read.next()).await {
                            Ok(Some(Ok(Message::Ping(_)))) | Ok(Some(Ok(Message::Pong(_)))) => {
                                continue;
                            }
                            Ok(Some(Ok(Message::Binary(data)))) => break Some(data),
                            _ => break None,
                        }
                    };
                    match flight {
                        Some(data) => match serde_json::from_slice::<HandshakeMessage>(&data) {
                            Ok(HandshakeMessage::ClientAuth { admission_mac, .. }) => {
                                match admission_mac
                                    .as_deref()
                                    .and_then(|m| <[u8; 32]>::try_from(m).ok())
                                {
                                    Some(mac)
                                        if rvpn_core::crypto::admission::verify_mac(
                                            &kc,
                                            &transcript,
                                            &mac,
                                        ) =>
                                    {
                                        true
                                    }
                                    _ if admission_on => {
                                        debug!(
                                            "DNS handler: invalid ClientAuth MAC from {}",
                                            peer_addr
                                        );
                                        let _ = ws_write.send(Message::Close(None)).await;
                                        return Ok(None);
                                    }
                                    _ => false,
                                }
                            }
                            _ if admission_on => {
                                debug!(
                                    "DNS handler: expected ClientAuth from v2 client {}",
                                    peer_addr
                                );
                                let _ = ws_write.send(Message::Close(None)).await;
                                return Ok(None);
                            }
                            _ => false,
                        },
                        None if admission_on => {
                            debug!(
                                "DNS handler: ClientAuth deadline exceeded from {}",
                                peer_addr
                            );
                            return Ok(None);
                        }
                        None => {
                            debug!(
                                "DNS handler: no ClientAuth from v2 client {} (admission disabled); continuing as legacy",
                                peer_addr
                            );
                            false
                        }
                    }
                } else {
                    false
                };

                // Admission answered only after proof (S1); unknown and
                // revoked keys get ONE identical refusal.
                let (decision, registration) = self.admission.check(&client_identity, proven).await;
                if decision == AdmissionDecision::Refuse {
                    let refusal = HandshakeMessage::Error {
                        code: ADMISSION_REFUSAL_CODE,
                        message: ADMISSION_REFUSAL_MESSAGE.to_string(),
                    };
                    let _ = ws_write
                        .send(Message::Binary(serde_json::to_vec(&refusal)?))
                        .await;
                    return Ok(None);
                }

                // ServerAccept closes the flight for v2 clients; legacy
                // clients never wait for it, so nothing is sent to them.
                if proven {
                    let accept = HandshakeMessage::ServerAccept {
                        session_id: rvpn_core::protocol::SessionId::generate(),
                        session_token: vec![0u8; 32],
                        server_time: std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs(),
                    };
                    if ws_write
                        .send(Message::Binary(serde_json::to_vec(&accept)?))
                        .await
                        .is_err()
                    {
                        return Ok(None);
                    }
                }

                debug!("DNS handler: X3DH handshake complete for {}", peer_addr);
                Ok(Some(HandshakeResult {
                    ratchet,
                    registration,
                }))
            }
            _ => {
                debug!("DNS handler: unexpected message type from {}", peer_addr);
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod server_hello_tests {
    use super::*;

    #[test]
    fn emits_signed_identity_x25519_proof() {
        let bundle = X3DHResponder::new().get_public_bundle();
        match server_hello(&bundle) {
            HandshakeMessage::ServerHello {
                identity_key,
                identity_x25519_key,
                identity_x25519_signature,
                ..
            } => {
                assert_eq!(identity_key, bundle.identity_key);
                assert_eq!(
                    identity_x25519_key.as_deref(),
                    Some(&bundle.identity_x25519_key[..])
                );
                assert_eq!(
                    identity_x25519_signature,
                    bundle
                        .identity_x25519_signature
                        .map(|signature| signature.to_vec())
                );
            }
            _ => panic!("wrong handshake variant"),
        }
    }
}

#[cfg(test)]
mod tcp_pool_tests {
    use super::*;

    async fn loopback_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn live_idle_connection_is_usable() {
        let (client, _server) = loopback_pair().await;
        assert!(tcp_pool_entry_usable(std::time::Instant::now(), &client));
    }

    #[tokio::test]
    async fn closed_connection_is_rejected() {
        let (client, server) = loopback_pair().await;
        drop(server); // sends FIN
                      // Wait until the FIN is delivered to the client's socket buffer
        for _ in 0..100 {
            if !tcp_pool_entry_usable(std::time::Instant::now(), &client) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("connection was never observed as closed");
    }

    #[tokio::test]
    async fn over_idle_ttl_is_rejected() {
        let (client, _server) = loopback_pair().await;
        let old = std::time::Instant::now()
            .checked_sub(TCP_POOL_MAX_IDLE + Duration::from_secs(1))
            .unwrap();
        assert!(!tcp_pool_entry_usable(old, &client));
    }
}

#[cfg(test)]
mod egress_policy_tests {
    use super::*;

    fn addr(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    #[tokio::test]
    async fn tcp_uses_shared_policy_without_connecting_to_denied_targets() {
        let _guard = crate::egress::host_policy_test_lock().lock().unwrap();
        crate::egress::set_host_policy_for_test(&[]);
        for target in ["127.0.0.1:80", "100.64.0.1:80", "[fd00::1]:80"] {
            let error = connect_fastest(vec![addr(target)], target)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("All addresses blocked"));
        }
    }

    #[tokio::test]
    async fn relays_deny_the_servers_own_interface_addresses() {
        // The firewall never sees server-originated relay connections, so the
        // userspace policy must deny the host's own addresses on every relay
        // path (TCP, UDP, DNS) and on raw TUN.
        let _guard = crate::egress::host_policy_test_lock().lock().unwrap();
        crate::egress::set_host_policy_for_test(&[
            "203.0.113.20".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
        ]);

        let error = connect_fastest(vec![addr("203.0.113.20:443")], "203.0.113.20:443")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("All addresses blocked"));

        // A mixed answer list skips the host's address, like any denied target.
        let mixed = vec![addr("203.0.113.20:53"), addr("8.8.8.8:53")];
        assert_eq!(select_udp_target(mixed), Some(addr("8.8.8.8:53")));
        assert_eq!(select_udp_target(vec![addr("203.0.113.20:53")]), None);

        let (ipv4, ipv6) = permitted_dns_addresses(vec![
            addr("203.0.113.20:0"),
            addr("8.8.8.8:0"),
            addr("[2606:4700:4700::1111]:0"),
            addr("[2606:4700:4700::2222]:0"),
        ]);
        assert_eq!(ipv4, vec!["8.8.8.8".parse::<std::net::Ipv4Addr>().unwrap()]);
        assert_eq!(
            ipv6,
            vec!["2606:4700:4700::2222"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()]
        );
    }

    #[test]
    fn udp_skips_denied_answers_and_denies_an_all_private_answer() {
        let _guard = crate::egress::host_policy_test_lock().lock().unwrap();
        crate::egress::set_host_policy_for_test(&[]);
        let mixed = vec![
            addr("10.0.0.1:53"),
            addr("100.64.0.1:53"),
            addr("8.8.8.8:53"),
        ];
        assert_eq!(select_udp_target(mixed), Some(addr("8.8.8.8:53")));
        assert_eq!(select_udp_target(vec![addr("127.0.0.1:53")]), None);
    }

    #[test]
    fn internal_advertisement_excludes_pool_addresses() {
        // Review low: with allow_client_to_client on, a pool address passes
        // the uplink exemption — but an in-pool resolver can never work
        // (no listener on the pool), so it is never advertised.
        let _guard = crate::egress::host_policy_test_lock().lock().unwrap();
        crate::egress::set_host_policy_for_test(&[]);
        crate::egress::set_client_policy_for_test(crate::egress::ClientEgressPolicy {
            allow_client_to_client: true,
            tun_subnet: Some(("10.200.0.0".parse().unwrap(), 24)),
            tun_gateway: Some("10.200.0.1".parse().unwrap()),
            allowed_ranges: vec![("10.0.0.0".parse().unwrap(), 8)],
        });
        let push: Vec<IpAddr> = vec![
            "10.200.0.5".parse().unwrap(), // pool: reachable via the flag, still never a resolver
            "10.0.0.5".parse().unwrap(),   // opened range: advertised
        ];
        assert_eq!(
            internal_dns_advertisement(&push),
            vec!["10.0.0.5".parse::<IpAddr>().unwrap()]
        );
    }

    /// #76 review L1: the fallback warning fires only when the tun
    /// list is set but no entry reached the final push.
    #[test]
    fn tun_push_fallback_warning_condition() {
        let v4 = |a: u8, b: u8, c: u8, d: u8| IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d));
        // Loopback-only tun list, legacy supplies the push: warns.
        assert!(tun_push_came_from_nowhere(
            &[v4(127, 0, 0, 1)],
            &[v4(8, 8, 8, 8)]
        ));
        // Private tun entry inside an opened range reaches the push via
        // the merge: no warning (the setup #74 exists for).
        assert!(!tun_push_came_from_nowhere(
            &[v4(10, 0, 0, 53)],
            &[v4(10, 0, 0, 53)]
        ));
        // Usable tun entry pushed directly: no warning.
        assert!(!tun_push_came_from_nowhere(
            &[v4(9, 9, 9, 9)],
            &[v4(9, 9, 9, 9)]
        ));
        // No tun list: never warns.
        assert!(!tun_push_came_from_nowhere(&[], &[v4(8, 8, 8, 8)]));
    }

    #[test]
    fn server_dns_setup_populates_internal_advertisement_from_raw_list() {
        // Thomas's review high: the advertised list replaces
        // config.tun.dns_servers and drops every private entry — the
        // internal advertisement must come from the RAW list inside
        // server_dns_setup, or it is always empty in production.
        let _guard = crate::egress::host_policy_test_lock().lock().unwrap();
        crate::egress::set_host_policy_for_test(&[]);
        crate::egress::set_client_policy_for_test(crate::egress::ClientEgressPolicy {
            allow_client_to_client: false,
            tun_subnet: Some(("10.200.0.0".parse().unwrap(), 24)),
            tun_gateway: Some("10.200.0.1".parse().unwrap()),
            allowed_ranges: vec![("10.0.0.0".parse().unwrap(), 8)],
        });

        let mut c = ServerConfig::default();
        c.tun.dns_servers = vec!["10.0.0.5".parse().unwrap(), "8.8.8.8".parse().unwrap()];
        c.network.dns_servers = Vec::new();
        let _ = server_dns_setup(&mut c);
        assert_eq!(
            c.tun.internal_dns_servers,
            vec!["10.0.0.5".parse::<IpAddr>().unwrap()],
            "raw private entry in an opened range is advertised as internal"
        );
        assert_eq!(
            c.tun.dns_servers,
            vec!["10.0.0.5".parse::<IpAddr>().unwrap(), "8.8.8.8".parse::<IpAddr>().unwrap()],
            "the push keeps the internal entry in raw order — the client only exempts what is pushed"
        );

        // With nothing open, the internal list is empty even though the
        // raw list has a private entry.
        crate::egress::set_client_policy_for_test(crate::egress::ClientEgressPolicy::default());
        let mut c2 = ServerConfig::default();
        c2.tun.dns_servers = vec!["10.0.0.5".parse().unwrap()];
        c2.network.dns_servers = Vec::new();
        let _ = server_dns_setup(&mut c2);
        assert!(c2.tun.internal_dns_servers.is_empty());
    }

    #[test]
    fn server_dns_setup_merge_dedupes_and_caps_in_raw_order() {
        // #74 review low: the push is rebuilt from the raw source —
        // usable or internal — deduped before the cap, in raw order.
        let _guard = crate::egress::host_policy_test_lock().lock().unwrap();
        crate::egress::set_host_policy_for_test(&[]);
        crate::egress::set_client_policy_for_test(crate::egress::ClientEgressPolicy {
            allow_client_to_client: false,
            tun_subnet: Some(("10.200.0.0".parse().unwrap(), 24)),
            tun_gateway: Some("10.200.0.1".parse().unwrap()),
            allowed_ranges: vec![("10.0.0.0".parse().unwrap(), 8)],
        });
        let mut c = ServerConfig::default();
        // Two internal entries, duplicates, and six usable entries — the
        // merged push keeps first occurrences in raw order and stops at
        // the cap.
        c.tun.dns_servers = vec![
            "10.0.0.5".parse().unwrap(),
            "9.9.9.9".parse().unwrap(),
            "9.9.9.9".parse().unwrap(),
            "10.0.0.6".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
            "1.1.1.1".parse().unwrap(),
            "1.0.0.1".parse().unwrap(),
            "8.8.4.4".parse().unwrap(),
        ];
        c.network.dns_servers = Vec::new();
        let _ = server_dns_setup(&mut c);
        let want: Vec<IpAddr> = vec![
            "10.0.0.5".parse().unwrap(),
            "9.9.9.9".parse().unwrap(),
            "10.0.0.6".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
        ];
        assert_eq!(
            c.tun.dns_servers,
            want,
            "raw order, duplicates removed before the cap of {}",
            crate::config::MAX_ADVERTISED_DNS
        );
        assert_eq!(
            c.tun.internal_dns_servers.len(),
            2,
            "both internal entries advertised (the internal list is not capped by the push cap)"
        );
    }

    #[test]
    fn internal_dns_advertisement_lists_only_opened_private_entries() {
        // #60: the advertisement lists a private resolver only when its
        // range is open, never a relay host address inside a listed range,
        // never a public entry (it needs no exemption), and is empty when
        // nothing is open.
        let _guard = crate::egress::host_policy_test_lock().lock().unwrap();
        crate::egress::set_host_policy_for_test(&["10.0.0.9".parse().unwrap()]);
        crate::egress::set_client_policy_for_test(crate::egress::ClientEgressPolicy {
            allow_client_to_client: false,
            tun_subnet: Some(("10.200.0.0".parse().unwrap(), 24)),
            tun_gateway: Some("10.200.0.1".parse().unwrap()),
            allowed_ranges: vec![("10.0.0.0".parse().unwrap(), 8)],
        });

        let push: Vec<IpAddr> = vec![
            "10.0.0.5".parse().unwrap(),    // private in an opened range: listed
            "10.0.0.9".parse().unwrap(),    // relay host inside the range: never
            "192.168.1.1".parse().unwrap(), // private outside the range: no
            "8.8.8.8".parse().unwrap(),     // public: needs no exemption
        ];
        assert_eq!(
            internal_dns_advertisement(&push),
            vec!["10.0.0.5".parse::<IpAddr>().unwrap()]
        );

        crate::egress::set_client_policy_for_test(crate::egress::ClientEgressPolicy::default());
        assert!(
            internal_dns_advertisement(&push).is_empty(),
            "nothing open: empty"
        );
    }

    #[test]
    fn dns_answers_in_opened_ranges_kept_host_addresses_still_dropped() {
        // #60: the answer filter follows the CLIENT uplink policy — an
        // answer inside an operator-opened range is kept; the relay's own
        // address inside a listed range is still removed (host denial
        // precedes exemptions); with no ranges open, the same private
        // answer is removed.
        let _guard = crate::egress::host_policy_test_lock().lock().unwrap();
        crate::egress::set_host_policy_for_test(&["10.0.0.9".parse().unwrap()]);
        crate::egress::set_client_policy_for_test(crate::egress::ClientEgressPolicy {
            allow_client_to_client: false,
            tun_subnet: Some(("10.200.0.0".parse().unwrap(), 24)),
            tun_gateway: Some("10.200.0.1".parse().unwrap()),
            allowed_ranges: vec![("10.0.0.0".parse().unwrap(), 8)],
        });

        let (ipv4, _) = permitted_dns_addresses(vec![
            addr("10.0.0.5:0"),    // private, inside the opened range: kept
            addr("10.0.0.9:0"),    // relay host address inside the range: removed
            addr("192.168.1.1:0"), // private, outside the range: removed
            addr("8.8.8.8:0"),     // public: kept
        ]);
        assert_eq!(
            ipv4,
            vec![
                "10.0.0.5".parse::<std::net::Ipv4Addr>().unwrap(),
                "8.8.8.8".parse::<std::net::Ipv4Addr>().unwrap(),
            ]
        );

        // No ranges open: the same private answer is removed.
        crate::egress::set_client_policy_for_test(crate::egress::ClientEgressPolicy::default());
        let (ipv4, _) = permitted_dns_addresses(vec![addr("10.0.0.5:0"), addr("8.8.8.8:0")]);
        assert_eq!(ipv4, vec!["8.8.8.8".parse::<std::net::Ipv4Addr>().unwrap()]);
    }

    #[test]
    fn dns_filters_mixed_and_all_private_answers_with_the_shared_policy() {
        let _guard = crate::egress::host_policy_test_lock().lock().unwrap();
        crate::egress::set_host_policy_for_test(&[]);
        let (ipv4, ipv6) = permitted_dns_addresses(vec![
            addr("10.0.0.1:0"),
            addr("8.8.8.8:0"),
            addr("[64:ff9b::7f00:1]:0"),
            addr("[2606:4700:4700::1111]:0"),
        ]);
        assert_eq!(ipv4, vec!["8.8.8.8".parse::<std::net::Ipv4Addr>().unwrap()]);
        assert_eq!(
            ipv6,
            vec!["2606:4700:4700::1111"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()]
        );

        let (ipv4, ipv6) = permitted_dns_addresses(vec![
            addr("127.0.0.1:0"),
            addr("100.64.0.1:0"),
            addr("[::ffff:10.0.0.1]:0"),
            addr("[fd00::1]:0"),
        ]);
        assert!(ipv4.is_empty());
        assert!(ipv6.is_empty());
    }
}

#[cfg(test)]
mod tun_source_tests {
    use super::*;

    /// Records every packet written through the TunWriter trait so the test
    /// can assert both halves of the contract: spoofed source dropped (no
    /// write), own source delivered (exact bytes written).
    #[derive(Default)]
    struct RecordingTun {
        packets: std::sync::Mutex<Vec<Vec<u8>>>,
    }

    impl TunWriter for RecordingTun {
        fn write_to_tun(
            &self,
            packet: &[u8],
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + '_>>
        {
            self.packets.lock().unwrap().push(packet.to_vec());
            Box::pin(async { Ok(()) })
        }
        fn register_session(
            &self,
            _client_ip: std::net::IpAddr,
            _client_id: String,
            _sender: tokio::sync::mpsc::Sender<Vec<u8>>,
            _kill: tokio::sync::oneshot::Sender<()>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + '_>>
        {
            Box::pin(async { Ok(()) })
        }
        fn unregister_client(
            &self,
            _client_ip: std::net::IpAddr,
            _client_id: &str,
            _sender: tokio::sync::mpsc::Sender<Vec<u8>>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + '_>>
        {
            Box::pin(async { Ok(()) })
        }
        fn allocate_ip(
            &self,
            _client_id: String,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = anyhow::Result<std::net::IpAddr>> + Send + '_>,
        > {
            Box::pin(async { Ok("10.200.0.5".parse().unwrap()) })
        }
    }

    fn packet(source: &str, destination: &str) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&source.parse::<std::net::Ipv4Addr>().unwrap().octets());
        p[16..20].copy_from_slice(&destination.parse::<std::net::Ipv4Addr>().unwrap().octets());
        p
    }

    async fn dispatch_tun_frame(
        writer: &Arc<dyn TunWriter>,
        payload: &[u8],
        assigned: Option<std::net::IpAddr>,
    ) -> anyhow::Result<()> {
        let flows: FlowMap = Arc::new(Mutex::new(HashMap::new()));
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let (control_tx, _control_rx) = tokio::sync::mpsc::channel(8);
        let (tun_tx, _tun_rx) = tokio::sync::mpsc::channel(8);
        let dns_cache: DnsCache = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let tcp_pool: TcpPool = Arc::new(Mutex::new(HashMap::new()));
        let pending_flows: PendingFlows = tokio::sync::Mutex::new(HashMap::new());
        let tun_config = TunNetworkConfig {
            enabled: true,
            ..Default::default()
        };
        MultiplexerSession::<tokio::net::TcpStream>::dispatch_decrypted_frame(
            1, // non-zero flow id with no established flow -> TUN branch
            payload,
            1,
            &flows,
            &tx,
            &control_tx,
            &tun_tx,
            "192.0.2.1:443".parse().unwrap(),
            &dns_cache,
            Some(writer),
            &tun_config,
            assigned,
            &pending_flows,
            &tcp_pool,
            &DnsUpstream::from_config(&[], &[]).0,
            1,
            Duration::ZERO,
            "test",
        )
        .await
    }

    #[tokio::test]
    async fn session_with_ip_5_spoofing_6_is_dropped_and_5_is_written() {
        let recorder = Arc::new(RecordingTun::default());
        let writer: Arc<dyn TunWriter> = recorder.clone();
        let assigned: Option<std::net::IpAddr> = Some("10.200.0.5".parse().unwrap());

        // Spoofed source (.6, another client's pool address): dropped, and
        // nothing reaches the TUN device.
        let spoofed = packet("10.200.0.6", "1.1.1.1");
        assert!(dispatch_tun_frame(&writer, &spoofed, assigned)
            .await
            .is_err());
        assert!(recorder.packets.lock().unwrap().is_empty());

        // A source outside the pool entirely is dropped too.
        let outside = packet("8.8.8.8", "1.1.1.1");
        assert!(dispatch_tun_frame(&writer, &outside, assigned)
            .await
            .is_err());
        assert!(recorder.packets.lock().unwrap().is_empty());

        // The session's own source: written byte-for-byte.
        let own = packet("10.200.0.5", "1.1.1.1");
        dispatch_tun_frame(&writer, &own, assigned).await.unwrap();
        assert_eq!(&*recorder.packets.lock().unwrap(), &[own]);
    }

    #[tokio::test]
    async fn no_assigned_lease_means_no_uplink() {
        let recorder = Arc::new(RecordingTun::default());
        let writer: Arc<dyn TunWriter> = recorder.clone();
        // Allocation failed (or TUN frames before assignment): fail closed.
        let own = packet("10.200.0.5", "1.1.1.1");
        assert!(dispatch_tun_frame(&writer, &own, None).await.is_err());
        assert!(recorder.packets.lock().unwrap().is_empty());
    }

    #[test]
    fn source_guard_rejects_malformed_and_ipv6_packets() {
        let assigned: Option<std::net::IpAddr> = Some("10.200.0.5".parse().unwrap());
        assert!(
            MultiplexerSession::<tokio::net::TcpStream>::tun_source_permitted(
                &packet("10.200.0.5", "1.1.1.1"),
                assigned
            )
        );
        assert!(
            !MultiplexerSession::<tokio::net::TcpStream>::tun_source_permitted(
                &packet("10.200.0.6", "1.1.1.1"),
                assigned
            )
        );
        // Truncated, non-IPv4, and v6 packets never match a v4 lease.
        assert!(
            !MultiplexerSession::<tokio::net::TcpStream>::tun_source_permitted(
                &[0x45; 19],
                assigned
            )
        );
        let mut v6 = vec![0x60; 40];
        v6[8..24].copy_from_slice(
            &"10.200.0.5".parse::<std::net::Ipv4Addr>().unwrap().octets()[..4].repeat(4),
        );
        assert!(!MultiplexerSession::<tokio::net::TcpStream>::tun_source_permitted(&v6, assigned));
        assert!(
            !MultiplexerSession::<tokio::net::TcpStream>::tun_source_permitted(
                &packet("10.200.0.5", "1.1.1.1"),
                None
            )
        );
    }
}
// ---------------------------------------------------------------------------
// ClientAuth admission-flight tests (S1, Thomas's four): driven end-to-end
// through VpnHandler::perform_handshake over a loopback WebSocket.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod flight_tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    use rvpn_core::crypto::admission as admission_proof;
    use rvpn_core::crypto::x3dh::{X3DHInitiator, X3DHPublicBundle, CAP_RATCHET_V2};
    use rvpn_core::crypto::IdentityKey;
    use std::path::PathBuf;
    use tokio_tungstenite::WebSocketStream;

    pub(super) struct Fixture {
        _dir: tempfile::TempDir,
        pub(super) handler: VpnHandler,
        allow_path: PathBuf,
        pending_path: PathBuf,
        audit_path: PathBuf,
    }

    async fn fixture(mode: crate::admission::AdmissionMode) -> Fixture {
        fixture_with_upstream(mode, DnsUpstream::from_config(&[], &[]).0).await
    }

    pub(super) async fn fixture_with_upstream(
        mode: crate::admission::AdmissionMode,
        upstream: DnsUpstream,
    ) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        // Server identity + signed prekey files (0600, as required).
        let identity = IdentityKey::generate();
        let id_path = dir.path().join("identity.key");
        identity.save(&id_path).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&id_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let spk_private = [42u8; 32];
        let bundle_path = dir.path().join("bundle.json");
        let private_path = dir.path().join("bundle.private.json");
        let private_json =
            String::from("{\"signed_prekey_private\":\"") + &BASE64.encode(spk_private) + "\"}";
        std::fs::write(&private_path, private_json).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&private_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let allow_path = dir.path().join("clients.json");
        let pending_path = dir.path().join("pending.json");
        let audit_path = dir.path().join("audit.log");
        let admission = crate::admission::Admission::new(
            true,
            mode,
            allow_path.clone(),
            pending_path.clone(),
            audit_path.clone(),
        );

        let config = ServerConfig {
            identity_key_file: id_path,
            prekey_bundle_file: Some(bundle_path),
            ..Default::default()
        };
        let handler = VpnHandler::new(config, admission, upstream).unwrap();
        Fixture {
            _dir: dir,
            handler,
            allow_path,
            pending_path,
            audit_path,
        }
    }

    type WsHalf = WebSocketStream<tokio::io::DuplexStream>;

    async fn ws_pair() -> (WsHalf, WsHalf) {
        let (a, b) = tokio::io::duplex(65536);
        let server = WebSocketStream::from_raw_socket(
            a,
            tokio_tungstenite::tungstenite::protocol::Role::Server,
            None,
        )
        .await;
        let client = WebSocketStream::from_raw_socket(
            b,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            None,
        )
        .await;
        (server, client)
    }

    /// The client side of the v2 flight: Hello (v2 caps) -> ServerHello ->
    /// ClientAuth with the MAC (or a tampered one) -> the server's answer.
    /// Returns the server's post-ClientAuth message (ServerAccept or
    /// Error), or None if the server closed without one.
    async fn client_v2_flight(
        client: &mut WsHalf,
        identity: std::sync::Arc<IdentityKey>,
        tamper_mac: bool,
    ) -> Option<HandshakeMessage> {
        use futures_util::{SinkExt, StreamExt};

        let initiator = X3DHInitiator::from_identity_key(identity);
        let identity_public = initiator.identity_key.x25519_public_key();
        let ephemeral_public = initiator.ephemeral_key.public_key.to_bytes();

        let hello = HandshakeMessage::Hello {
            version: rvpn_core::protocol::ProtocolVersion::CURRENT,
            auth_method: rvpn_core::protocol::AuthMethod::X3DH,
            ephemeral_key: Some(ephemeral_public.to_vec()),
            identity_key: Some(identity_public.to_vec()),
            session_token: None,
            connection_nonce: None,
            capabilities: Some(CAP_RATCHET_V2),
        };
        client
            .send(Message::Binary(serde_json::to_vec(&hello).unwrap()))
            .await
            .unwrap();

        // ServerHello
        let server_hello = match client.next().await {
            Some(Ok(Message::Binary(data))) => {
                serde_json::from_slice::<HandshakeMessage>(&data).unwrap()
            }
            other => panic!("expected ServerHello, got {:?}", other.is_some()),
        };
        let bundle = match server_hello {
            HandshakeMessage::ServerHello {
                identity_key,
                signed_prekey,
                prekey_signature,
                identity_x25519_key,
                capabilities,
                ..
            } => X3DHPublicBundle {
                identity_key: identity_key.as_slice().try_into().unwrap(),
                identity_x25519_key: identity_x25519_key.unwrap().as_slice().try_into().unwrap(),
                signed_prekey: signed_prekey.as_slice().try_into().unwrap(),
                prekey_signature: prekey_signature.as_slice().try_into().unwrap(),
                one_time_prekey: None,
                identity_key_version: 1,
                rotation_signature: None,
                identity_x25519_signature: None,
                capabilities: capabilities.unwrap_or(0),
            },
            other => panic!("expected ServerHello, got {:?}", other),
        };

        let (shared_secret, _, _) = initiator.agree(&bundle).unwrap();
        let kc = admission_proof::derive_confirm_key(&shared_secret);
        let transcript = admission_proof::transcript(
            &identity_public,
            &ephemeral_public,
            &None,
            CAP_RATCHET_V2,
            &bundle.identity_key,
            &bundle.identity_x25519_key,
            &[],
            &bundle.signed_prekey,
            &bundle.prekey_signature,
            bundle.capabilities,
        );
        let mut mac = admission_proof::compute_mac(&kc, &transcript);
        if tamper_mac {
            mac[0] ^= 1;
        }
        let client_auth = HandshakeMessage::ClientAuth {
            encrypted_data: Vec::new(),
            identity: None,
            admission_mac: Some(mac.to_vec()),
        };
        client
            .send(Message::Binary(serde_json::to_vec(&client_auth).unwrap()))
            .await
            .unwrap();

        match client.next().await {
            Some(Ok(Message::Binary(data))) => {
                Some(serde_json::from_slice::<HandshakeMessage>(&data).unwrap())
            }
            // A reset without a close frame is the server dropping the
            // connection with no answer - exactly what the generic failure
            // looks like on the wire.
            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => None,
            Some(Ok(other)) => panic!("unexpected message: {:?}", other),
        }
    }

    async fn run_server_handshake(fx: &Fixture, server: &mut WsHalf) -> bool {
        use futures_util::StreamExt;
        let (mut ws_write, mut ws_read) = server.split();
        fx.handler
            .perform_handshake(
                &mut ws_write,
                &mut ws_read,
                "127.0.0.1:43210".parse().unwrap(),
            )
            .await
            .unwrap()
            .is_some()
    }

    fn approve_key(fx: &Fixture, identity: &IdentityKey) {
        let fp = crate::admission::fingerprint_of(&identity.x25519_public_key());
        crate::admission::cmd_approve(
            &fx.allow_path,
            &fx.pending_path,
            &fx.audit_path,
            &fp,
            Some("flight test"),
        );
    }

    /// Thomas test 4: a valid MAC plus an UNKNOWN key gets the one
    /// pending_approval refusal.
    #[tokio::test]
    async fn valid_mac_unknown_key_gets_pending_approval() {
        let fx = std::sync::Arc::new(fixture(crate::admission::AdmissionMode::Enforce).await);
        let (mut server, mut client) = ws_pair().await;
        let server_task = {
            let fx = fx.clone();
            tokio::spawn(async move { run_server_handshake(&fx, &mut server).await })
        };
        let answer = client_v2_flight(
            &mut client,
            std::sync::Arc::new(IdentityKey::generate()),
            false,
        )
        .await;
        assert!(
            !server_task.await.unwrap(),
            "unknown key must not be admitted"
        );
        match answer {
            Some(HandshakeMessage::Error { code, message }) => {
                assert_eq!(code, crate::admission::ADMISSION_REFUSAL_CODE);
                assert_eq!(message, crate::admission::ADMISSION_REFUSAL_MESSAGE);
            }
            other => panic!("expected pending_approval refusal, got {:?}", other),
        }
    }

    /// The happy path: valid MAC + approved key -> ServerAccept and an
    /// admitted session.
    #[tokio::test]
    async fn valid_mac_approved_key_gets_server_accept() {
        let fx = std::sync::Arc::new(fixture(crate::admission::AdmissionMode::Enforce).await);
        let identity = IdentityKey::generate();
        approve_key(&fx, &identity);
        let (mut server, mut client) = ws_pair().await;
        let server_task = {
            let fx = fx.clone();
            tokio::spawn(async move { run_server_handshake(&fx, &mut server).await })
        };
        let answer = client_v2_flight(&mut client, std::sync::Arc::new(identity), false).await;
        assert!(server_task.await.unwrap(), "approved key must be admitted");
        match answer {
            Some(HandshakeMessage::ServerAccept {
                session_id: _,
                session_token,
                server_time,
            }) => {
                assert_eq!(session_token.len(), 32);
                assert!(server_time > 0);
            }
            other => panic!("expected ServerAccept, got {:?}", other),
        }
    }

    /// Thomas test 1+2: a tampered MAC (equally: a MAC from another
    /// session) gets the GENERIC failure - no pending_approval, no answer
    /// at all, and the handshake dies.
    #[tokio::test]
    async fn tampered_mac_gets_generic_failure_not_refusal() {
        let fx = std::sync::Arc::new(fixture(crate::admission::AdmissionMode::Enforce).await);
        let identity = IdentityKey::generate();
        approve_key(&fx, &identity);
        let (mut server, mut client) = ws_pair().await;
        let server_task = {
            let fx = fx.clone();
            tokio::spawn(async move { run_server_handshake(&fx, &mut server).await })
        };
        let answer = client_v2_flight(&mut client, std::sync::Arc::new(identity), true).await;
        assert!(
            !server_task.await.unwrap(),
            "tampered MAC must fail the handshake"
        );
        assert!(
            answer.is_none(),
            "tampered MAC must get NO admission answer (no oracle), got {:?}",
            answer
        );
    }

    /// Thomas test 3: a v2 client that never sends ClientAuth hits the
    /// deadline and dies, with no admission answer.
    #[tokio::test(start_paused = true)]
    async fn missing_client_auth_times_out() {
        use futures_util::{SinkExt, StreamExt};

        let fx = std::sync::Arc::new(fixture(crate::admission::AdmissionMode::Enforce).await);
        let (mut server, mut client) = ws_pair().await;
        let server_task = {
            let fx = fx.clone();
            tokio::spawn(async move { run_server_handshake(&fx, &mut server).await })
        };

        let identity = IdentityKey::generate();
        let hello = HandshakeMessage::Hello {
            version: rvpn_core::protocol::ProtocolVersion::CURRENT,
            auth_method: rvpn_core::protocol::AuthMethod::X3DH,
            ephemeral_key: Some([7u8; 32].to_vec()),
            identity_key: Some(identity.x25519_public_key().to_vec()),
            session_token: None,
            connection_nonce: None,
            capabilities: Some(CAP_RATCHET_V2),
        };
        client
            .send(Message::Binary(serde_json::to_vec(&hello).unwrap()))
            .await
            .unwrap();
        // Read the ServerHello, then go silent.
        match client.next().await {
            Some(Ok(Message::Binary(_))) => {}
            other => panic!("expected ServerHello, got {:?}", other.is_some()),
        }
        // Advance time past the 5s ClientAuth deadline.
        tokio::time::advance(Duration::from_secs(10)).await;
        let admitted = tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server handshake must finish after the deadline")
            .unwrap();
        assert!(!admitted, "missing ClientAuth must fail the handshake");
        // And nothing further was sent to the client (no oracle).
        match client.next().await {
            Some(Ok(Message::Close(_))) | None => {}
            Some(Ok(Message::Binary(data))) => {
                panic!("no admission answer expected, got {} bytes", data.len())
            }
            _ => {}
        }
    }

    /// Legacy client (no v2 capability): admitted in learn mode but NOT
    /// recorded (S1), and receives no extra message - the old read loop is
    /// untouched.
    #[tokio::test]
    async fn legacy_client_learn_mode_admitted_not_recorded() {
        use futures_util::{SinkExt, StreamExt};

        let fx = std::sync::Arc::new(fixture(crate::admission::AdmissionMode::Learn).await);
        let (mut server, mut client) = ws_pair().await;
        let server_task = {
            let fx = fx.clone();
            tokio::spawn(async move { run_server_handshake(&fx, &mut server).await })
        };

        let identity = IdentityKey::generate();
        let hello = HandshakeMessage::Hello {
            version: rvpn_core::protocol::ProtocolVersion::CURRENT,
            auth_method: rvpn_core::protocol::AuthMethod::X3DH,
            ephemeral_key: Some([8u8; 32].to_vec()),
            identity_key: Some(identity.x25519_public_key().to_vec()),
            session_token: None,
            connection_nonce: None,
            capabilities: None, // legacy: no capabilities field at all
        };
        client
            .send(Message::Binary(serde_json::to_vec(&hello).unwrap()))
            .await
            .unwrap();
        match client.next().await {
            Some(Ok(Message::Binary(data))) => {
                let msg = serde_json::from_slice::<HandshakeMessage>(&data).unwrap();
                assert!(matches!(msg, HandshakeMessage::ServerHello { .. }));
            }
            other => panic!("expected ServerHello, got {:?}", other.is_some()),
        }
        // The server handshake completes immediately (no ClientAuth wait).
        let admitted = tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("legacy handshake must not wait for ClientAuth")
            .unwrap();
        assert!(admitted, "legacy client is admitted in learn mode");
        // But NOT recorded: the allow-list stays empty (S1).
        tokio::time::sleep(Duration::from_millis(300)).await;
        let allow_raw = std::fs::read(&fx.allow_path)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        assert!(
            !allow_raw.contains(&crate::admission::fingerprint_of(
                &identity.x25519_public_key()
            )),
            "unproven legacy key must not be learned"
        );
        // And no third message ever arrives for the legacy client (a bare
        // connection drop is fine - that is the server finishing its side).
        match tokio::time::timeout(Duration::from_millis(200), client.next()).await {
            Err(_) => {}
            Ok(Some(Ok(Message::Binary(data)))) => {
                panic!(
                    "legacy client must get no third message, got {} bytes",
                    data.len()
                )
            }
            Ok(_) => {}
        }
    }
}

#[cfg(test)]
mod dns_upstream_tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use hickory_proto::serialize::binary::BinEncodable;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> std::net::IpAddr {
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn dns_upstream_filter_refuses_unspecified_and_multicast_only() {
        // Loopback is legitimate here (a local unbound); only unspecified
        // and multicast are refused. Thomas's review rule for the server
        // resolving for itself.
        let tun = vec![
            v4(127, 0, 0, 1),     // loopback: kept
            v4(0, 0, 0, 0),       // unspecified: refused
            v4(224, 0, 0, 251),   // multicast: refused
            v4(192, 168, 200, 1), // LAN: kept (the server's own network)
        ];
        let (up, source) = DnsUpstream::from_config(&tun, &[]);
        assert_eq!(up.servers, vec![v4(127, 0, 0, 1), v4(192, 168, 200, 1)]);
        assert!(source.contains("server.tun"));
        assert!(!up.is_host_fallback());
    }

    #[test]
    fn dns_upstream_precedence_and_host_fallback() {
        // tun wins over legacy
        let (up, _) = DnsUpstream::from_config(&[v4(9, 9, 9, 9)], &["8.8.8.8".to_string()]);
        assert_eq!(up.servers, vec![v4(9, 9, 9, 9)]);
        // legacy feeds when tun unset
        let (up2, src2) = DnsUpstream::from_config(&[], &["8.8.4.4".to_string()]);
        assert_eq!(up2.servers, vec![v4(8, 8, 4, 4)]);
        assert!(src2.contains("legacy"));
        // both unset -> host fallback
        let (up3, src3) = DnsUpstream::from_config(&[], &[]);
        assert!(up3.is_host_fallback());
        assert_eq!(src3, "host resolver");
        // tun set but all refused -> legacy feeds; legacy also bad -> host
        let (up4, _) = DnsUpstream::from_config(&[v4(0, 0, 0, 0)], &["garbage".to_string()]);
        assert!(up4.is_host_fallback());
        // duplicates occupy one slot
        let (up5, _) =
            DnsUpstream::from_config(&[v4(9, 9, 9, 9), v4(9, 9, 9, 9), v4(8, 8, 8, 8)], &[]);
        assert_eq!(up5.servers, vec![v4(9, 9, 9, 9), v4(8, 8, 8, 8)], "deduped");
        // a configured list keeps its servers; nothing configured is
        // the host fallback
        assert_eq!(up5.servers().len(), 2);
        let (up6, _) = DnsUpstream::from_config(&[], &[]);
        assert!(up6.is_host_fallback());
    }

    #[tokio::test]
    async fn host_fallback_upstream_uses_the_host_resolver() {
        // Nothing configured -> lookup goes through the host resolver.
        // localhost always resolves, no network needed.
        let (up, source) = DnsUpstream::from_config(&[], &[]);
        assert!(up.is_host_fallback());
        assert_eq!(source, "host resolver");
        let out = up.lookup("localhost").await.unwrap();
        assert!(!out.is_empty(), "localhost resolves via the host");
    }

    /// A mock UDP resolver that answers the two round trips a lookup
    /// makes (A and AAAA): an A record for example.com's A query,
    /// NODATA for anything else.
    /// Records the query names it receives when `seen` is given.
    async fn mock_resolver_recording(
        port: u16,
        answer: std::net::Ipv4Addr,
        seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .unwrap();
        let mut buf = [0u8; 4096];
        for _ in 0..2 {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            let req: Message =
                hickory_proto::serialize::binary::BinDecodable::from_bytes(&buf[..n]).unwrap();
            seen.lock().unwrap().push(req.queries[0].name().to_ascii());
            let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            resp.metadata.response_code = ResponseCode::NoError;
            resp.queries = req.queries.clone();
            let bytes = resp.to_bytes().unwrap();
            socket.send_to(&bytes, peer).await.unwrap();
        }
        let _ = answer;
    }
    /// A bound UDP socket that never answers — a hermetic "silent
    /// server" (no unroutable-address traffic leaves the test host).
    async fn silent_server() -> (tokio::net::UdpSocket, u16) {
        let sock = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let port = sock.local_addr().unwrap().port();
        (sock, port)
    }

    async fn mock_resolver(port: u16, answer: std::net::Ipv4Addr) {
        mock_resolver_n(port, answer, 2).await
    }

    async fn mock_resolver_n(port: u16, answer: std::net::Ipv4Addr, rounds: usize) {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .unwrap();
        let mut buf = [0u8; 4096];
        for _ in 0..rounds {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            let req: Message =
                hickory_proto::serialize::binary::BinDecodable::from_bytes(&buf[..n]).unwrap();
            let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            resp.metadata.response_code = ResponseCode::NoError;
            resp.queries = req.queries.clone();
            if req.queries[0].query_type() == RecordType::A
                && req.queries[0].name().to_ascii() == "example.com."
            {
                let rec = Record::from_rdata(
                    Name::from_ascii("example.com.").unwrap(),
                    60,
                    RData::A(answer.into()),
                );
                resp.answers.push(rec);
            }
            let bytes = resp.to_bytes().unwrap();
            socket.send_to(&bytes, peer).await.unwrap();
        }
    }

    #[tokio::test]
    async fn lookup_reads_the_answer_from_one_resolver() {
        let server = mock_resolver(53954, std::net::Ipv4Addr::new(198, 51, 100, 9));
        let client = async {
            let up = DnsUpstream::for_test(vec![v4(127, 0, 0, 1)], 53954);
            let out = up.lookup("example.com").await.unwrap();
            assert_eq!(out, vec![SocketAddr::new(v4(198, 51, 100, 9), 0)]);
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(server, client)
        })
        .await
        .expect("mocks must not hang");
    }

    #[tokio::test]
    async fn lookup_tries_next_on_timeout_and_never_falls_back() {
        // The first resolver is unroutable (10.255.255.1): send succeeds,
        // no reply ever arrives, the 2s timeout fires, and lookup moves
        // to the second (loopback mock on 53961).
        let server = mock_resolver(53961, std::net::Ipv4Addr::new(192, 0, 2, 44));
        let client = async {
            // Silent server: bound but never answering (no unroutable
            // traffic leaves the host).
            let (_silent, silent_port) = silent_server().await;
            let up = DnsUpstream::for_test_pairs(vec![
                (v4(127, 0, 0, 1), silent_port),
                (v4(127, 0, 0, 1), 53961),
            ]);
            let out = up.lookup("example.com").await.unwrap();
            assert_eq!(out, vec![SocketAddr::new(v4(192, 0, 2, 44), 0)]);
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(server, client)
        })
        .await
        .expect("mocks must not hang");
        // All-fail returns Err (never silently resolves via the host).
        let up = DnsUpstream::for_test(vec![v4(127, 0, 0, 1)], 53962);
        let err = up.lookup("example.com").await.unwrap_err();
        assert!(
            err.to_string().contains("configured resolvers failed"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn nodata_is_a_definitive_answer_no_fallthrough() {
        // The mock answers both A and AAAA with empty answers (no A
        // record for whatever.test). NODATA is definitive: Ok(empty),
        // never a fall-through to another resolver or the host.
        let server = mock_resolver(53963, std::net::Ipv4Addr::new(192, 0, 2, 99));
        let client = async {
            let up = DnsUpstream::for_test(vec![v4(127, 0, 0, 1)], 53963);
            let out = up.lookup("whatever.test").await.unwrap();
            assert!(out.is_empty(), "NODATA returns empty, no fall-through");
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(server, client)
        })
        .await
        .expect("mocks must not hang");
    }

    /// Thomas's rule 1: SERVFAIL is a resolver failure, never an answer.
    #[tokio::test]
    async fn servfail_is_never_treated_as_an_answer() {
        let server = async {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 53967))
                .await
                .unwrap();
            let mut buf = [0u8; 4096];
            // A and AAAA both get SERVFAIL.
            for _ in 0..2 {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let req: Message =
                    hickory_proto::serialize::binary::BinDecodable::from_bytes(&buf[..n]).unwrap();
                let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.response_code = ResponseCode::ServFail;
                resp.queries = req.queries.clone();
                let bytes = resp.to_bytes().unwrap();
                socket.send_to(&bytes, peer).await.unwrap();
            }
        };
        let client = async {
            let up = DnsUpstream::for_test(vec![v4(127, 0, 0, 1)], 53967);
            let err = up.lookup("example.com").await.unwrap_err();
            assert!(
                err.to_string().contains("configured resolvers failed"),
                "SERVFAIL is a failure, not an empty answer: {err}"
            );
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(server, client)
        })
        .await
        .expect("mocks must not hang");
    }

    /// X1 (Maya): REFUSED is a resolver failure — move to the next
    /// server. (A local unbound with an access list does exactly this.)
    #[tokio::test]
    async fn refused_moves_to_the_next_resolver() {
        let refused = async {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 53970))
                .await
                .unwrap();
            let mut buf = [0u8; 4096];
            for _ in 0..2 {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let req: Message =
                    hickory_proto::serialize::binary::BinDecodable::from_bytes(&buf[..n]).unwrap();
                let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.response_code = ResponseCode::Refused;
                resp.queries = req.queries.clone();
                let bytes = resp.to_bytes().unwrap();
                socket.send_to(&bytes, peer).await.unwrap();
            }
        };
        let good = mock_resolver(53971, std::net::Ipv4Addr::new(203, 0, 113, 7));
        let client = async {
            let up = DnsUpstream::for_test_pairs(vec![
                (v4(127, 0, 0, 1), 53970),
                (v4(127, 0, 0, 1), 53971),
            ]);
            let out = up.lookup("example.com").await.unwrap();
            assert_eq!(
                out,
                vec![SocketAddr::new(v4(203, 0, 113, 7), 0)],
                "REFUSED moved to the next resolver"
            );
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(refused, good, client)
        })
        .await
        .expect("mocks must not hang");
    }

    /// X4 (Maya): a stray record for an unrelated name in the answer
    /// section is not an answer.
    #[tokio::test]
    async fn stray_records_off_the_cname_chain_are_dropped() {
        let server = async {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 53972))
                .await
                .unwrap();
            let mut buf = [0u8; 4096];
            for _ in 0..2 {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let req: Message =
                    hickory_proto::serialize::binary::BinDecodable::from_bytes(&buf[..n]).unwrap();
                let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.response_code = ResponseCode::NoError;
                resp.queries = req.queries.clone();
                if req.queries[0].query_type() == RecordType::A {
                    resp.answers.push(Record::from_rdata(
                        Name::from_ascii("example.com.").unwrap(),
                        60,
                        RData::A(std::net::Ipv4Addr::new(198, 51, 100, 9).into()),
                    ));
                    resp.answers.push(Record::from_rdata(
                        Name::from_ascii("evil.example.").unwrap(),
                        60,
                        RData::A(std::net::Ipv4Addr::new(203, 0, 113, 66).into()),
                    ));
                }
                let bytes = resp.to_bytes().unwrap();
                socket.send_to(&bytes, peer).await.unwrap();
            }
        };
        let client = async {
            let up = DnsUpstream::for_test(vec![v4(127, 0, 0, 1)], 53972);
            let out = up.lookup("example.com").await.unwrap();
            assert_eq!(
                out,
                vec![SocketAddr::new(v4(198, 51, 100, 9), 0)],
                "the stray evil.example record is dropped"
            );
        };
        let _ = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(server, client)
        })
        .await
        .expect("mocks must not hang");
    }

    /// X3 (Maya): one shot per server (attempts 0) — a dead server
    /// costs the 2s per-server timeout once, never a 4s retry round.
    #[tokio::test]
    async fn one_dead_server_costs_one_timeout() {
        let (_silent, silent_port) = silent_server().await;
        let up = DnsUpstream::for_test_pairs(vec![(v4(127, 0, 0, 1), silent_port)]);
        let start = std::time::Instant::now();
        let err = up.lookup("example.com").await.unwrap_err();
        assert!(err.to_string().contains("configured resolvers failed"));
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(3_000),
            "one shot per server: {elapsed:?}, not a retry round"
        );
    }

    /// Low (Maya): a configured upstream never answers from /etc/hosts.
    /// (hickory's caching client answers the RFC 6761 localhost zone
    /// itself — that special case is correct, not a hosts-file read.)
    #[test]
    fn configured_upstream_never_reads_the_hosts_file() {
        use hickory_resolver::config::ResolveHosts;
        let resolver =
            DnsUpstream::build_resolver(v4(127, 0, 0, 1), 53974, std::time::Duration::from_secs(2));
        assert_eq!(
            resolver.options().use_hosts_file,
            ResolveHosts::Never,
            "a configured list never reads /etc/hosts"
        );
        assert_eq!(
            resolver.options().attempts,
            0,
            "X3: one shot per server, no retries"
        );
    }

    /// X2 (Maya): /dns asks the upstream ONLY for the requested record
    /// type — a failed AAAA never masks a good A answer.
    #[tokio::test]
    async fn dns_query_looks_up_only_the_requested_record_type() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let server = async {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 53975))
                .await
                .unwrap();
            let mut buf = [0u8; 4096];
            // Record every query that arrives; an A query must send
            // exactly ONE. Exit after 3s idle so the correct code (one
            // query) does not hang the mock.
            loop {
                let (n, peer) = match tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    socket.recv_from(&mut buf),
                )
                .await
                {
                    Ok(Ok(v)) => v,
                    _ => break,
                };
                let req: Message =
                    hickory_proto::serialize::binary::BinDecodable::from_bytes(&buf[..n]).unwrap();
                seen.lock().unwrap().push(req.queries[0].query_type());
                let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.response_code = ResponseCode::NoError;
                resp.queries = req.queries.clone();
                if req.queries[0].query_type() == RecordType::A {
                    resp.answers.push(Record::from_rdata(
                        Name::from_ascii("example.com.").unwrap(),
                        60,
                        RData::A(std::net::Ipv4Addr::new(93, 184, 216, 34).into()),
                    ));
                } else {
                    // AAAA fails — it must not touch the A answer.
                    resp.metadata.response_code = ResponseCode::ServFail;
                }
                let bytes = resp.to_bytes().unwrap();
                socket.send_to(&bytes, peer).await.unwrap();
            }
        };
        let client = async {
            // The deny set is uninitialised in tests (everything blocked);
            // mark it initialised with no host addresses.
            crate::egress::set_host_policy_for_test(&[]);
            let up = DnsUpstream::for_test(vec![v4(127, 0, 0, 1)], 53975);
            let query = ProtoDnsQuery {
                query_id: 1,
                domain: "example.com".to_string(),
                query_type: 1,
            };
            let resp = DnsHandler::resolve_domain(&up, &query).await;
            assert!(resp.success);
            assert_eq!(
                resp.ipv4_addrs,
                vec![std::net::Ipv4Addr::new(93, 184, 216, 34)]
            );
            assert!(resp.ipv6_addrs.is_empty());
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(server, client)
        })
        .await
        .expect("mocks must not hang");
        let types = seen.lock().unwrap();
        assert_eq!(
            types.len(),
            1,
            "an A query sends exactly one upstream query: {types:?}"
        );
        assert_eq!(types[0], RecordType::A, "no AAAA query was ever sent");
    }

    /// X3 (Maya): a dead server costs its 2s timeout, then the next
    /// server answers inside the total budget.
    #[tokio::test]
    async fn dead_server_then_live_answers_within_budget() {
        let server = mock_resolver(53976, std::net::Ipv4Addr::new(192, 0, 2, 42));
        let client = async {
            let (_silent, silent_port) = silent_server().await;
            let up = DnsUpstream::for_test_pairs(vec![
                (v4(127, 0, 0, 1), silent_port),
                (v4(127, 0, 0, 1), 53976),
            ]);
            let start = std::time::Instant::now();
            let out = up.lookup("example.com").await.unwrap();
            assert_eq!(out, vec![SocketAddr::new(v4(192, 0, 2, 42), 0)]);
            assert!(
                start.elapsed() < std::time::Duration::from_millis(3_000),
                "dead server + live answer stays under the app's 3s"
            );
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(server, client)
        })
        .await
        .expect("mocks must not hang");
    }

    /// Pin for Thomas's relay/CONNECT check: with a configured upstream,
    /// the relay resolves through IT — never the host resolver (the
    /// mutant that swaps this for lookup_host must fail here).
    #[tokio::test]
    async fn relay_resolves_through_the_configured_upstream() {
        let server = mock_resolver(53977, std::net::Ipv4Addr::new(192, 0, 2, 99));
        let client = async {
            let up = DnsUpstream::for_test(vec![v4(127, 0, 0, 1)], 53977);
            let fx = super::flight_tests::fixture_with_upstream(
                crate::admission::AdmissionMode::Learn,
                up,
            )
            .await;
            let addrs = fx
                .handler
                .resolve_and_cache("example.com", 443)
                .await
                .unwrap();
            assert_eq!(
                addrs,
                vec![SocketAddr::new(v4(192, 0, 2, 99), 443)],
                "relay resolves through the configured upstream"
            );
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(server, client)
        })
        .await
        .expect("mocks must not hang");
    }

    /// M1/X2: on the relay/CONNECT path (both families), a family that
    /// fails entirely is dropped — a lost AAAA never throws away the A
    /// answer. Only when BOTH fail is the lookup an error.
    #[tokio::test]
    async fn relay_keeps_the_a_answer_when_aaaa_fails() {
        let server = async {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 53978))
                .await
                .unwrap();
            let mut buf = [0u8; 4096];
            for _ in 0..2 {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let req: Message =
                    hickory_proto::serialize::binary::BinDecodable::from_bytes(&buf[..n]).unwrap();
                let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                resp.queries = req.queries.clone();
                if req.queries[0].query_type() == RecordType::A {
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.answers.push(Record::from_rdata(
                        Name::from_ascii("example.com.").unwrap(),
                        60,
                        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 55).into()),
                    ));
                } else {
                    resp.metadata.response_code = ResponseCode::ServFail;
                }
                let bytes = resp.to_bytes().unwrap();
                socket.send_to(&bytes, peer).await.unwrap();
            }
        };
        let client = async {
            let up = DnsUpstream::for_test(vec![v4(127, 0, 0, 1)], 53978);
            let out = up.lookup("example.com").await.unwrap();
            assert_eq!(
                out,
                vec![SocketAddr::new(v4(192, 0, 2, 55), 0)],
                "the A answer survives a failed AAAA"
            );
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(server, client)
        })
        .await
        .expect("mocks must not hang");
    }

    /// Maya's probe: with two dead servers ahead of a live one the first
    /// lookup spends the budget, but the dead pair is then skipped for
    /// 60s — the live server answers every later lookup fast.
    #[tokio::test]
    async fn dead_servers_are_tried_last_after_the_first_failure() {
        let server = mock_resolver(53979, std::net::Ipv4Addr::new(192, 0, 2, 77));
        let client = async {
            let (_s1, silent1) = silent_server().await;
            let (_s2, silent2) = silent_server().await;
            let up = DnsUpstream::for_test_pairs(vec![
                (v4(127, 0, 0, 1), silent1),
                (v4(127, 0, 0, 1), silent2),
                (v4(127, 0, 0, 1), 53979),
            ]);
            // First lookup: the dead pair burns the whole budget
            // (2s + 0.5s) — the live server is never reached (Maya's
            // exact scenario). The lookup fails in ~2.5s.
            let err = up.lookup("example.com").await.unwrap_err();
            assert!(err.to_string().contains("configured resolvers failed"));
            // Second lookup: the dead pair is marked — the live server
            // answers near-instantly.
            let start = std::time::Instant::now();
            let out = up.lookup("example.com").await.unwrap();
            assert_eq!(out, vec![SocketAddr::new(v4(192, 0, 2, 77), 0)]);
            assert!(
                start.elapsed() < std::time::Duration::from_millis(500),
                "dead servers are skipped: {:?}",
                start.elapsed()
            );
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(server, client)
        })
        .await
        .expect("mocks must not hang");
    }

    /// Thomas: REFUSED is an answer about one name — it must NOT mark the
    /// server dead. The next name still goes to that server FIRST.
    #[tokio::test]
    async fn refused_does_not_mark_a_server_dead() {
        // Server 1 refuses internal.example but answers example.com with
        // 192.0.2.88. Server 2 answers example.com with 192.0.2.99. If
        // REFUSED marked server 1 dead, the second lookup would come
        // from server 2.
        let server1 = async {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 53980))
                .await
                .unwrap();
            let mut buf = [0u8; 4096];
            for _ in 0..3 {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let req: Message =
                    hickory_proto::serialize::binary::BinDecodable::from_bytes(&buf[..n]).unwrap();
                let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                resp.queries = req.queries.clone();
                let name = req.queries[0].name().to_string();
                if name == "internal.example." {
                    // A local unbound refusing a name outside its access list.
                    resp.metadata.response_code = ResponseCode::Refused;
                } else if req.queries[0].query_type() == RecordType::A {
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.answers.push(Record::from_rdata(
                        Name::from_ascii("example.com.").unwrap(),
                        60,
                        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 88).into()),
                    ));
                } else {
                    resp.metadata.response_code = ResponseCode::NoError;
                }
                let bytes = resp.to_bytes().unwrap();
                socket.send_to(&bytes, peer).await.unwrap();
            }
        };
        // Server 2 counts its queries: under the M5 mutant (REFUSED
        // marks dead) server 2 goes FIRST and gets the example.com
        // query — the count and the elapsed time both expose it.
        let s2_queries = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let s2q = s2_queries.clone();
        let server2 = async move {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 53982))
                .await
                .unwrap();
            let mut buf = [0u8; 4096];
            for _ in 0..2 {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                s2q.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let req: Message =
                    hickory_proto::serialize::binary::BinDecodable::from_bytes(&buf[..n]).unwrap();
                let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.response_code = ResponseCode::NoError;
                resp.queries = req.queries.clone();
                if req.queries[0].query_type() == RecordType::A {
                    resp.answers.push(Record::from_rdata(
                        Name::from_ascii("example.com.").unwrap(),
                        60,
                        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 99).into()),
                    ));
                }
                let bytes = resp.to_bytes().unwrap();
                socket.send_to(&bytes, peer).await.unwrap();
            }
        };
        let client = async {
            let up = DnsUpstream::for_test_pairs(vec![
                (v4(127, 0, 0, 1), 53980),
                (v4(127, 0, 0, 1), 53982),
            ]);
            // REFUSED for this name: server 1 refuses, server 2 answers
            // (mock answers ANY name) — the lookup succeeds from server 2.
            let _ = up.lookup("internal.example").await;
            let s2_after_first = s2_queries.load(std::sync::atomic::Ordering::SeqCst);
            // The next name goes to server 1 again — it was NOT marked.
            let start = std::time::Instant::now();
            let out = up
                .lookup_family("example.com", hickory_proto::rr::RecordType::A)
                .await
                .unwrap();
            assert_eq!(
                out,
                vec![SocketAddr::new(v4(192, 0, 2, 88), 0)],
                "REFUSED must not mark the server dead — server 1 answers the next name"
            );
            assert!(
                start.elapsed() < Duration::from_millis(500),
                "server 1 answered immediately (not after a dead-walk): {:?}",
                start.elapsed()
            );
            assert_eq!(
                s2_queries.load(std::sync::atomic::Ordering::SeqCst),
                s2_after_first,
                "server 2 got no query for the second name — server 1 stayed first"
            );
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(server1, server2, client)
        })
        .await
        .expect("mocks must not hang");
    }

    /// Memory is an optimization, not a wall: when EVERY server is
    /// marked, the walk runs anyway.
    #[tokio::test]
    async fn all_marked_dead_still_walks_the_list() {
        let (_silent, silent_port) = silent_server().await;
        let up = DnsUpstream::for_test_pairs(vec![(v4(127, 0, 0, 1), silent_port)]);
        let err = up.lookup("example.com").await.unwrap_err();
        assert!(err.to_string().contains("configured resolvers failed"));
        // Marked now; the next lookup still tries (and pays the timeout).
        let start = std::time::Instant::now();
        let err = up.lookup("example.com").await.unwrap_err();
        assert!(err.to_string().contains("configured resolvers failed"));
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(1_500),
            "an all-marked list is still walked: {:?}",
            start.elapsed()
        );
    }

    /// P7: marks do NOT expire — a mark stamped 61s ago still orders
    /// that server last (kills the mutant that re-introduces expiry).
    #[tokio::test]
    async fn a_stale_dead_mark_still_orders_last() {
        let server = mock_resolver(53992, std::net::Ipv4Addr::new(192, 0, 2, 66));
        let client = async {
            let (_silent, silent_port) = silent_server().await;
            let mut up = DnsUpstream::for_test_pairs(vec![
                (v4(127, 0, 0, 1), silent_port),
                (v4(127, 0, 0, 1), 53992),
            ]);
            // A mark stamped 61s ago — long past the round-7 window.
            up.fail_marks.lock().unwrap()[0] =
                Some(std::time::Instant::now() - std::time::Duration::from_secs(61));
            // No probe may fire during the assertion.
            up.set_probe_interval(std::time::Duration::from_secs(3600));
            let t0 = std::time::Instant::now();
            let addrs = up.lookup("example.com").await.expect("live server answers");
            assert_eq!(addrs, vec!["192.0.2.66:0".parse().unwrap()]);
            assert!(
                t0.elapsed() < std::time::Duration::from_millis(500),
                "the stale-marked server was NOT tried first (no 2s timeout)"
            );
            assert!(up.fail_marks.lock().unwrap()[0].is_some(), "mark persists");
        };
        let _ = tokio::join!(server, client);
    }

    /// A dead mark NEVER expires on its own: the server stays last until
    /// a background re-probe (single-flight, interval-gated) clears it.
    #[tokio::test]
    async fn dead_server_recovers_via_background_probe() {
        let mut up =
            DnsUpstream::for_test_pairs(vec![(v4(127, 0, 0, 1), 53987), (v4(127, 0, 0, 1), 53988)]);
        up.set_probe_interval(Duration::from_millis(100));
        // Phase A: server 1 unbound (ICMP port-unreachable marks it);
        // server 2 live and answers 192.0.2.66.
        let mock2 = tokio::spawn(mock_resolver_n(
            53988,
            std::net::Ipv4Addr::new(192, 0, 2, 66),
            40,
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let out = up.lookup("example.com").await.unwrap();
        assert_eq!(out, vec![SocketAddr::new(v4(192, 0, 2, 66), 0)]);
        // The mark NEVER expires: well past the probe interval, with no
        // probe able to succeed (server 1 still unbound), server 1 is
        // still LAST — the live server keeps answering fast.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let start = std::time::Instant::now();
        let out = up.lookup("example.com").await.unwrap();
        assert_eq!(out, vec![SocketAddr::new(v4(192, 0, 2, 66), 0)]);
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "marked server stays last, no expiry: {:?}",
            start.elapsed()
        );
        // Phase B: server 1 comes up (answers 192.0.2.111). The next
        // lookup still goes to server 2 first (mark in place), but the
        // background probe it spawns clears the mark — the lookup AFTER
        // that puts server 1 first again.
        let _mock1 = tokio::spawn(mock_resolver_n(
            53987,
            std::net::Ipv4Addr::new(192, 0, 2, 111),
            40,
        ));
        tokio::time::sleep(Duration::from_millis(150)).await; // past probe interval
        let out = up.lookup("example.com").await.unwrap(); // spawns the probe
        assert_eq!(out, vec![SocketAddr::new(v4(192, 0, 2, 66), 0)]);
        // Give the probe task a moment to complete and clear the mark.
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let unmarked_first = {
                let marks = up.fail_marks.lock().unwrap_or_else(|e| e.into_inner());
                marks[0].is_none()
            };
            if unmarked_first {
                break;
            }
        }
        let out = up.lookup("example.com").await.unwrap();
        assert_eq!(
            out,
            vec![SocketAddr::new(v4(192, 0, 2, 111), 0)],
            "probe cleared the mark: server 1 first again"
        );
        mock2.abort();
    }

    /// Any success CLEARS the server's mark: after a recovery the next
    /// lookup tries it first again. (Deterministic phases: mocks bind on
    /// demand, answers differ per server so the walk order is visible.)
    #[tokio::test]
    async fn success_clears_the_dead_mark() {
        let answer = |port: u16, ip: std::net::Ipv4Addr, rounds: usize| async move {
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", port))
                .await
                .unwrap();
            let mut buf = [0u8; 4096];
            for _ in 0..rounds {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let req: Message =
                    hickory_proto::serialize::binary::BinDecodable::from_bytes(&buf[..n]).unwrap();
                let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.response_code = ResponseCode::NoError;
                resp.queries = req.queries.clone();
                if req.queries[0].query_type() == RecordType::A {
                    resp.answers.push(Record::from_rdata(
                        Name::from_ascii("example.com.").unwrap(),
                        60,
                        RData::A(ip.into()),
                    ));
                }
                let bytes = resp.to_bytes().unwrap();
                socket.send_to(&bytes, peer).await.unwrap();
            }
        };
        let client = async {
            let up = DnsUpstream::for_test_pairs(vec![
                (v4(127, 0, 0, 1), 53984),
                (v4(127, 0, 0, 1), 53985),
            ]);
            // Phase A: nothing listens — both fail, both marked dead.
            let _ = up
                .lookup_family("example.com", hickory_proto::rr::RecordType::A)
                .await
                .unwrap_err();
            // Phase B: server 2 comes up (answers 192.0.2.99). All-marked
            // walks the original order: server 1 times out, server 2
            // answers — clearing ITS mark.
            let mock2 = tokio::spawn(answer(53985, std::net::Ipv4Addr::new(192, 0, 2, 99), 2));
            tokio::time::sleep(Duration::from_millis(50)).await;
            let out = up
                .lookup_family("example.com", hickory_proto::rr::RecordType::A)
                .await
                .unwrap();
            assert_eq!(out, vec![SocketAddr::new(v4(192, 0, 2, 99), 0)]);
            // Phase C: server 1 comes up too (answers 192.0.2.111). Server
            // 2's mark is CLEARED, so it is tried first and answers 99.
            // (Had the mark stuck, server 1 would go first and answer 111.)
            let _mock1 = tokio::spawn(answer(53984, std::net::Ipv4Addr::new(192, 0, 2, 111), 1));
            tokio::time::sleep(Duration::from_millis(50)).await;
            let out = up
                .lookup_family("example.com", hickory_proto::rr::RecordType::A)
                .await
                .unwrap();
            assert_eq!(
                out,
                vec![SocketAddr::new(v4(192, 0, 2, 99), 0)],
                "success cleared server 2's mark — it is tried first"
            );
            mock2.abort();
        };
        tokio::time::timeout(std::time::Duration::from_secs(20), client)
            .await
            .expect("must not hang");
    }

    /// The CONNECT path (MultiplexerSession) resolves through the
    /// configured upstream too — the host-resolver mutant must fail.
    #[tokio::test]
    async fn connect_resolves_through_the_configured_upstream() {
        let server = mock_resolver(53986, std::net::Ipv4Addr::new(192, 0, 2, 77));
        let client = async {
            let up = DnsUpstream::for_test(vec![v4(127, 0, 0, 1)], 53986);
            let cache: DnsCache =
                std::sync::Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
            let addrs = MultiplexerSession::<tokio::io::DuplexStream>::resolve_and_cache(
                "example.com:443",
                &cache,
                &up,
            )
            .await
            .unwrap();
            assert_eq!(
                addrs,
                vec![SocketAddr::new(v4(192, 0, 2, 77), 443)],
                "CONNECT resolves through the configured upstream"
            );
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(server, client)
        })
        .await
        .expect("mocks must not hang");
    }

    /// The builtin-advertised-instead-of-configured warning fires exactly
    /// when an operator configured a list whose entries all fell out.
    #[test]
    fn builtin_advertised_warning_decision() {
        assert!(builtin_advertised_for_configured(
            true,
            &[crate::config::BUILTIN_DNS]
        ));
        assert!(!builtin_advertised_for_configured(
            false,
            &[crate::config::BUILTIN_DNS]
        ));
        assert!(!builtin_advertised_for_configured(true, &[v4(9, 9, 9, 9)]));
    }

    /// Thomas: no search domains — a bare name goes out as the bare FQDN,
    /// never with a host search suffix appended.
    #[tokio::test]
    async fn bare_name_is_queried_as_is() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let server =
            mock_resolver_recording(53966, std::net::Ipv4Addr::new(192, 0, 2, 1), seen.clone());
        let client = async {
            let up = DnsUpstream::for_test(vec![v4(127, 0, 0, 1)], 53966);
            let _ = up.lookup("intranet").await;
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(server, client)
        })
        .await
        .expect("mocks must not hang");
        let names = seen.lock().unwrap();
        assert!(!names.is_empty());
        for n in names.iter() {
            assert_eq!(n, "intranet.", "no search suffix appended");
        }
    }

    /// B1 (Maya): server_dns_setup is main's exact wiring order — the
    /// upstream is built from the RAW config before the advertised
    /// (client-filtered) list replaces tun.dns_servers.
    #[test]
    fn upstream_is_built_from_raw_config_before_advertisement_injection() {
        // nothing configured -> host resolver server-side, builtin to clients
        let mut c1 = ServerConfig::default();
        c1.tun.dns_servers = Vec::new();
        c1.network.dns_servers = Vec::new();
        let (up1, _, _) = server_dns_setup(&mut c1);
        assert!(up1.is_host_fallback(), "no config = host resolver");
        assert_eq!(
            c1.tun.dns_servers,
            vec![v4(8, 8, 8, 8)],
            "builtin advertised"
        );

        // loopback resolver (local unbound): the upstream keeps it,
        // the advertisement refuses it
        let mut c2 = ServerConfig::default();
        c2.tun.dns_servers = vec![v4(127, 0, 0, 1)];
        c2.network.dns_servers = Vec::new();
        let (up2, _, _) = server_dns_setup(&mut c2);
        assert_eq!(
            up2.servers,
            vec![v4(127, 0, 0, 1)],
            "upstream keeps loopback"
        );
        assert_eq!(
            c2.tun.dns_servers,
            vec![v4(8, 8, 8, 8)],
            "builtin advertised"
        );

        // LAN resolver: upstream keeps it, clients get builtin
        let mut c3 = ServerConfig::default();
        c3.tun.dns_servers = vec![v4(192, 168, 1, 1)];
        c3.network.dns_servers = Vec::new();
        let (up3, _, _) = server_dns_setup(&mut c3);
        assert_eq!(up3.servers, vec![v4(192, 168, 1, 1)], "upstream keeps LAN");
        assert_eq!(c3.tun.dns_servers, vec![v4(8, 8, 8, 8)]);

        // v6 resolver: upstream keeps it, clients get builtin
        let mut c4 = ServerConfig::default();
        c4.tun.dns_servers = vec![std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)];
        c4.network.dns_servers = Vec::new();
        let (up4, _, _) = server_dns_setup(&mut c4);
        assert_eq!(up4.servers.len(), 1, "upstream keeps v6");
        assert_eq!(c4.tun.dns_servers, vec![v4(8, 8, 8, 8)]);

        // tun loopback + legacy 9.9.9.9: upstream keeps loopback,
        // legacy feeds the advertisement — but WITHOUT the deprecation
        // flag: the tun field was set (to an unusable entry), so
        // "move it to [server.tun]" would mislead (#74 review low).
        let mut c5 = ServerConfig::default();
        c5.tun.dns_servers = vec![v4(127, 0, 0, 1)];
        c5.network.dns_servers = vec!["9.9.9.9".to_string()];
        let (up5, _, legacy5) = server_dns_setup(&mut c5);
        assert_eq!(up5.servers, vec![v4(127, 0, 0, 1)]);
        assert_eq!(c5.tun.dns_servers, vec![v4(9, 9, 9, 9)]);
        assert!(!legacy5);
    }
}
