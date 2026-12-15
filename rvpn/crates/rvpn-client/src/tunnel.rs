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

//! VPN Tunnel - Persistent WebSocket connection for TUN mode
//!
//! Unlike the Brook-style SOCKS5 mode where each connection creates its own WebSocket,
//! TUN mode uses a single persistent WebSocket connection that carries all IP packets.
//!
//! Protocol for /connect/v2 (multiplexed):
//! - Frame format: [flow_id: 4 bytes][payload_len: 2 bytes][encrypted_payload]
//! - flow_id = 0 for TUN data
//! - The entire frame (including header) is encrypted with Double Ratchet

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{Context as _, Result};
use tokio::sync::{Mutex, RwLock, mpsc};
use tracing::{debug, error, info, trace, warn};

use ed25519_dalek::Verifier;
use rvpn_core::crypto::x3dh::X3DHInitiator;
use rvpn_core::crypto::{DoubleRatchet, IdentityKey, X3DHPublicBundle};
use rvpn_core::protocol::{HandshakeMessage, MultiplexedFrame};

use crate::config::ServerIdentityConfig;
use crate::identity_verification::{
    mismatch_is_fatal, persist_known_hosts, verify_server_identity, KnownHosts, VerificationResult,
};
use crate::websocket::{
    connect_websocket, split_websocket_with_rtt, Message, WebSocketReader, WebSocketTaskHandle,
    WebSocketWriter,
};
use rvpn_tls::{ResumptionStore, TlsFingerprint};

/// VPN Tunnel for TUN mode
///
/// Manages a persistent WebSocket connection with X3DH + Double Ratchet encryption.
/// All IP packets are sent through this single connection.
pub struct VpnTunnel {
    /// WebSocket writer for sending data
    ws_writer: WebSocketWriter,
    /// Channel receiver for raw multiplexed frames. `Option` so the TUN
    /// downlink task can take ownership (see `take_frame_rx`) — after that,
    /// only `None` remains here.
    recv_mux_rx: Option<mpsc::UnboundedReceiver<MultiplexedFrame>>,
    /// Double Ratchet for encryption/decryption
    ratchet: Arc<Mutex<DoubleRatchet>>,
    /// Connection state - atomic so receive_loop can set false on exit
    connected: Arc<AtomicBool>,
    /// Server-assigned virtual IP (received via VirtualIp message)
    pub virtual_ip: Option<std::net::Ipv4Addr>,
    /// Server-assigned gateway IP (received via VirtualIp message)
    pub gateway_ip: Option<std::net::Ipv4Addr>,
    /// MTU from server
    pub mtu: u16,
    /// DNS servers advertised by the server via VirtualIp (raw, unfiltered)
    pub pushed_dns_servers: Option<Vec<std::net::IpAddr>>,
    /// Pushed resolvers the server validated as reachable through
    /// operator-opened internal ranges (public #66 follow-up): accepted
    /// even though private. Empty when the server is older or opens
    /// nothing.
    pub internal_dns_servers: Vec<std::net::IpAddr>,
    /// Holds the reader/writer/ping helper tasks' shutdown signal. When this
    /// tunnel is dropped, the handle's Drop signals the tasks to stop so the
    /// ping task cannot keep the dead tunnel's WebSocket alive forever.
    _ws_tasks: WebSocketTaskHandle,
    /// Ping/pong RTT samples for the health watchdog (watchdog.rs). Fresh
    /// per connection so a new session's windows never read the old one's
    /// samples.
    pub ping_rtt: std::sync::Arc<crate::watchdog::PingRttSlot>,
}

/// Some(hint) when `path` is not a TUN endpoint: in TUN mode the
/// server URL must end in `/tun` (one trailing slash tolerated; the
/// query string is ignored; the last segment must be exactly "tun").
fn tun_endpoint_hint(path: &str) -> Option<&'static str> {
    // Compare the path only: a query string is not part of it.
    let path = path.split(['?', '#']).next().unwrap_or(path);
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    // The last segment must be exactly "tun" — not a suffix of a
    // longer segment ("/api/v1/wstun" is not a TUN endpoint).
    let last = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if last == "tun" {
        None
    } else {
        Some("the server URL must end in /tun in TUN mode (e.g. …/api/v1/ws/tun)")
    }
}

fn warn_no_virtual_ip(path: &str, what: &str) {
    if let Some(hint) = tun_endpoint_hint(path) {
        warn!(
            "No VirtualIp assignment ({what}): endpoint '{path}' is not a TUN endpoint — {hint}."
        );
    } else {
        warn!("No VirtualIp assignment ({what}) from a TUN endpoint.");
    }
}

impl VpnTunnel {
    /// Connect to the VPN server and establish a persistent tunnel
    ///
    /// # Arguments
    /// * `host` - Server hostname
    /// * `port` - Server port
    /// * `path` - WebSocket path
    /// * `fingerprint` - TLS fingerprint to use
    /// * `sni_hostname` - Optional SNI hostname override
    /// * `identity_key_file` - Path to client's identity key file
    /// * `prekey_bundle_file` - Path to server's prekey bundle file
    /// * `server_identity_config` - Server identity verification config
    /// * `resumption` - TLS session resumption store held by the caller across
    ///   reconnects, so a reconnect resumes the cached TLS 1.3 ticket instead
    ///   of paying a full handshake
    /// * `dial_override` - when set, TCP connects to this pinned address
    ///   instead of resolving `host` (resolve-once: Windows reconnects dial
    ///   the server IP resolved at the first connect because DNS is blocked
    ///   off-tunnel between attempts). `host` is still used for SNI, the
    ///   WebSocket Host header and identity verification.
    ///
    /// # Returns
    /// Arc<RwLock<VpnTunnel>> which can be used to send/receive data
    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        host: &str,
        port: u16,
        path: &str,
        fingerprint: TlsFingerprint,
        sni_hostname: Option<&str>,
        identity_key_file: &Path,
        prekey_bundle_file: Option<&Path>,
        server_identity_config: &ServerIdentityConfig,
        resumption: Option<&ResumptionStore>,
        dial_override: Option<std::net::SocketAddr>,
    ) -> Result<Arc<RwLock<VpnTunnel>>> {
        info!("Connecting VPN tunnel to {}:{}{}", host, port, path);

        // Times the connect handshake; records handshake_fail on any early
        // error return, handshake_ok on success (dashboard no-ops when
        // disabled).
        let probe = crate::dashboard::HandshakeProbe::start();

        // Load identity key
        let identity_key = Arc::new(
            IdentityKey::load(identity_key_file)
                .map_err(|e| anyhow::anyhow!("Failed to load identity key: {}", e))?,
        );
        debug!("Loaded client identity key");

        // Load server prekey bundle
        let server_bundle = if let Some(bundle_path) = prekey_bundle_file {
            let bundle_json = tokio::fs::read_to_string(bundle_path)
                .await
                .with_context(|| format!("Failed to read prekey bundle file: {:?}", bundle_path))?;
            let bundle: X3DHPublicBundle = serde_json::from_str(&bundle_json)
                .with_context(|| format!("Failed to parse prekey bundle from {:?}", bundle_path))?;
            bundle
        } else {
            return Err(anyhow::anyhow!(
                "Prekey bundle file is required for X3DH authentication"
            ));
        };
        debug!("Loaded server prekey bundle");

        // Step 1: Establish WebSocket connection
        let ws_stream = connect_websocket(
            host,
            port,
            path,
            fingerprint,
            sni_hostname,
            resumption,
            dial_override,
        )
        .await
        .context("Failed to establish WebSocket connection")?;

        info!("WebSocket connection established");

        // Step 2: Split the WebSocket into reader and writer. This session
        // gets a fresh RTT slot: the ping task stamps its pings and the
        // reader records echo RTTs for the health watchdog.
        let ping_rtt = std::sync::Arc::new(crate::watchdog::PingRttSlot::default());
        let (mut ws_reader, ws_writer, ws_tasks) =
            split_websocket_with_rtt(ws_stream, Some(std::sync::Arc::clone(&ping_rtt)));

        // Step 3: Perform X3DH handshake and initialize Double Ratchet
        let ratchet = Self::perform_handshake(
            &mut ws_reader,
            &ws_writer,
            &identity_key,
            &server_bundle,
            host,
            port,
            server_identity_config,
        )
        .await?;

        info!("VPN tunnel X3DH handshake completed successfully");

        // Create channels for receiving data from tunnel
        let (recv_mux_tx, recv_mux_rx) = mpsc::unbounded_channel::<MultiplexedFrame>();
        // Channel to receive VirtualIp assignment from receive_loop
        let (virtual_ip_tx, mut virtual_ip_rx) = mpsc::channel::<rvpn_core::protocol::VirtualIp>(1);

        let ratchet = Arc::new(Mutex::new(ratchet));
        let connected = Arc::new(AtomicBool::new(true));

        // Spawn background task to handle incoming messages
        let ratchet_clone = Arc::clone(&ratchet);
        let connected_clone = Arc::clone(&connected);
        tokio::spawn(async move {
            if let Err(e) = Self::receive_loop(
                ws_reader,
                recv_mux_tx,
                ratchet_clone,
                virtual_ip_tx,
                connected_clone,
            )
            .await
            {
                error!("Tunnel receive loop error: {}", e);
            }
        });

        // Wait for VirtualIp assignment from server (with timeout)
        let virtual_ip_assignment =
            tokio::time::timeout(std::time::Duration::from_secs(5), virtual_ip_rx.recv()).await;

        let (virtual_ip, gateway_ip, pushed_dns, internal_dns, mtu) = match virtual_ip_assignment {
            Ok(Some(vip)) => {
                info!(
                    "Received VirtualIp assignment: ipv4={:?}, gateway={:?}, dns={:?}, mtu={}",
                    vip.ipv4, vip.gateway_ip, vip.dns_servers, vip.mtu
                );
                if !vip.internal_dns_servers.is_empty() {
                    info!(
                        "Server validated {} internal-range resolver(s): {:?}",
                        vip.internal_dns_servers.len(),
                        vip.internal_dns_servers
                    );
                }
                (
                    vip.ipv4,
                    vip.gateway_ip,
                    Some(vip.dns_servers),
                    vip.internal_dns_servers,
                    vip.mtu,
                )
            }
            Ok(None) => {
                warn_no_virtual_ip(path, "channel closed without an assignment");
                (None, None, None, Vec::new(), 1420) // Default MTU
            }
            Err(_) => {
                warn_no_virtual_ip(path, "timed out after 5s");
                (None, None, None, Vec::new(), 1420) // Default MTU
            }
        };

        let tunnel = VpnTunnel {
            ws_writer,
            recv_mux_rx: Some(recv_mux_rx),
            ratchet,
            connected,
            virtual_ip,
            gateway_ip,
            mtu,
            pushed_dns_servers: pushed_dns,
            internal_dns_servers: internal_dns,
            _ws_tasks: ws_tasks,
            ping_rtt,
        };

        probe.success();
        Ok(Arc::new(RwLock::new(tunnel)))
    }

    /// Perform X3DH handshake with server
    async fn perform_handshake(
        ws_reader: &mut WebSocketReader,
        ws_writer: &WebSocketWriter,
        identity_key: &Arc<IdentityKey>,
        server_bundle: &X3DHPublicBundle,
        host: &str,
        port: u16,
        server_identity_config: &ServerIdentityConfig,
    ) -> Result<DoubleRatchet> {
        // Create X3DH initiator (generates its own ephemeral key)
        let initiator = X3DHInitiator::from_identity_key(Arc::clone(identity_key));

        // Get the X25519 public key derived from the client's Ed25519 identity
        let identity_public = initiator.identity_key.x25519_public_key();

        // Get public key bytes for the handshake
        let ephemeral_public = initiator.ephemeral_key.public_key.to_bytes();

        // Send Hello message with X3DH parameters
        let hello = HandshakeMessage::Hello {
            version: rvpn_core::protocol::ProtocolVersion::CURRENT,
            auth_method: rvpn_core::protocol::AuthMethod::X3DH,
            ephemeral_key: Some(ephemeral_public.to_vec()),
            identity_key: Some(identity_public.to_vec()),
            session_token: None,
            connection_nonce: None,
            capabilities: Some(rvpn_core::crypto::x3dh::CAP_RATCHET_V2),
        };

        let hello_bytes =
            serde_json::to_vec(&hello).context("Failed to serialize Hello message")?;
        ws_writer
            .send(Message::Binary(hello_bytes))
            .await
            .context("Failed to send Hello message")?;

        debug!("Sent X3DH Hello message");

        // Receive ServerHello response
        let response = ws_reader
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("WebSocket closed during handshake"))?;

        match response {
            Message::Binary(data) => {
                let server_hello: HandshakeMessage =
                    serde_json::from_slice(&data).context("Failed to parse ServerHello message")?;

                match server_hello {
                    HandshakeMessage::ServerHello {
                        ephemeral_key: _server_ephemeral,
                        identity_key: server_identity_key,
                        signed_prekey: server_signed_prekey,
                        prekey_signature: server_prekey_signature,
                        identity_x25519_key: hello_x25519_key,
                        identity_x25519_signature: hello_x25519_signature,
                        capabilities: server_capabilities,
                        ..
                    } => {
                        debug!("Received ServerHello with ephemeral key");

                        // Build a bundle from the SERVER'S ACTUAL KEYS (not the pre-loaded bundle)
                        // The ServerHello sends identity_key (Ed25519, 32 bytes) and signed_prekey (X25519, 32 bytes)
                        let server_identity_key: [u8; 32] =
                            server_identity_key.as_slice().try_into().map_err(|_| {
                                anyhow::anyhow!("Server identity key has invalid length")
                            })?;
                        let server_signed_prekey: [u8; 32] =
                            server_signed_prekey.as_slice().try_into().map_err(|_| {
                                anyhow::anyhow!("Server signed prekey has invalid length")
                            })?;
                        let prekey_signature: [u8; 64] = server_prekey_signature
                            .as_slice()
                            .try_into()
                            .map_err(|_| anyhow::anyhow!("Prekey signature has invalid length"))?;

                        // Verify the Ed25519 signature on signed_prekey using the server's identity_key
                        let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(
                            &server_identity_key,
                        )
                        .map_err(|e| anyhow::anyhow!("Invalid server identity key: {}", e))?;
                        let signature = ed25519_dalek::Signature::from_bytes(&prekey_signature);
                        verifying_key
                            .verify(&server_signed_prekey, &signature)
                            .map_err(|e| anyhow::anyhow!("Invalid prekey signature: {}", e))?;
                        debug!("Server prekey signature verified");

                        // For the X3DH key agreement, we need the server's identity_x25519_key which is
                        // derived from the server's Ed25519 *private* key. We can't derive it from the
                        // Ed25519 *public* key sent in ServerHello — but the ServerHello can carry it
                        // with a signature binding it to that identity key. A verified wire key wins;
                        // the pre-loaded bundle's value is the legacy unsigned path.
                        let (server_identity_x25519_key, identity_x25519_sig) =
                            crate::identity_verification::resolve_identity_x25519(
                                &server_identity_key,
                                hello_x25519_key.as_deref(),
                                hello_x25519_signature.as_deref(),
                                server_bundle,
                            )?;

                        // Bundle for X3DH key agreement — the identity X25519 key from the signed
                        // proof when present, and the actual signed_prekey from the ServerHello
                        // (signature-verified above)
                        let server_bundle_from_hello = X3DHPublicBundle {
                            identity_key: server_identity_key,
                            identity_x25519_key: server_identity_x25519_key,
                            signed_prekey: server_signed_prekey,
                            prekey_signature,
                            one_time_prekey: None,
                            identity_key_version: 1,
                            rotation_signature: None,
                            identity_x25519_signature: identity_x25519_sig,
                            capabilities: server_capabilities.unwrap_or(0),
                        };

                        // Verify server identity if configured
                        let server_addr = format!("{}:{}", host, port);

                        // Load known hosts (mut — verify_server_identity
                        // now writes canonical pins on TOFU capture and
                        // migrates legacy hex entries in-place). A corrupt
                        // or unreadable file FAILS the connection here
                        // (A19): treating it as pin-less would TOFU-capture
                        // whatever answered and overwrite every stored pin
                        // on the save below.
                        let mut known_hosts =
                            KnownHosts::load(&server_identity_config.known_hosts_file)?;

                        // Bundle for identity verification — uses the Ed25519 key from ServerHello
                        // so the fingerprint matches what the operator sees
                        let received_bundle = X3DHPublicBundle {
                            identity_key: server_identity_key,
                            identity_x25519_key: server_bundle.identity_x25519_key,
                            signed_prekey: server_signed_prekey,
                            prekey_signature,
                            one_time_prekey: None,
                            identity_key_version: 1,
                            rotation_signature: None,
                            identity_x25519_signature: identity_x25519_sig,
                            capabilities: server_capabilities.unwrap_or(0),
                        };

                        // Verify the server identity
                        let (result, should_proceed) = verify_server_identity(
                            &server_addr,
                            &received_bundle,
                            &mut known_hosts,
                            server_identity_config.fingerprint.as_deref(),
                            server_identity_config.trust_on_first_use,
                            server_identity_config.reject_new_identity,
                        );

                        // Persist any mutations (TOFU capture, legacy
                        // pin migration, last_verified bump). A failed save
                        // after a fresh capture is fatal — otherwise the
                        // next session re-captures blindly.
                        persist_known_hosts(
                            &known_hosts,
                            &server_identity_config.known_hosts_file,
                            &result,
                            should_proceed,
                        )?;

                        match &result {
                            VerificationResult::Verified => {
                                info!("Server identity verified");
                            }
                            VerificationResult::New => {
                                if !should_proceed {
                                    // verify_server_identity refused the
                                    // capture: reject_new_identity is set,
                                    // or trust_on_first_use is disabled.
                                    return Err(anyhow::anyhow!(
                                        "Server identity verification failed: unknown server identity rejected"
                                    ));
                                }
                                info!("New server identity, accepting (TOFU mode)");
                            }
                            VerificationResult::Mismatch { expected, got, .. } => {
                                if mismatch_is_fatal(
                                    &result,
                                    server_identity_config.reject_mismatch,
                                ) {
                                    return Err(anyhow::anyhow!(
                                        "Server identity mismatch! Expected {}, got {}. Connection rejected.",
                                        expected,
                                        got
                                    ));
                                } else {
                                    warn!(
                                        "Server identity mismatch — continuing because reject_mismatch = false: identity pinning is OFF for this connection (explicit dev opt-in, not safe for production)"
                                    );
                                }
                            }
                        }

                        // Complete X3DH agreement using the SERVER'S ACTUAL bundle
                        let (shared_secret, _x3dh_material, ratchet_version) = initiator
                            .agree(&server_bundle_from_hello)
                            .context("X3DH key agreement failed")?;

                        debug!("X3DH shared secret derived successfully");

                        // Third flight (S1): send the ClientAuth admission
                        // proof — HMAC over the full handshake transcript,
                        // keyed from the X3DH shared secret — then wait for
                        // ServerAccept (or the pending_approval refusal).
                        let kc = rvpn_core::crypto::admission::derive_confirm_key(&shared_secret);
                        let transcript = rvpn_core::crypto::admission::transcript(
                            &identity_public,
                            &ephemeral_public,
                            &None,
                            rvpn_core::crypto::x3dh::CAP_RATCHET_V2,
                            &server_bundle_from_hello.identity_key,
                            &server_bundle_from_hello.identity_x25519_key,
                            &[],
                            &server_signed_prekey,
                            &server_prekey_signature,
                            server_capabilities.unwrap_or(0),
                        );
                        let mac = rvpn_core::crypto::admission::compute_mac(&kc, &transcript);
                        let client_auth = HandshakeMessage::ClientAuth {
                            encrypted_data: Vec::new(),
                            identity: None,
                            admission_mac: Some(mac.to_vec()),
                        };
                        ws_writer
                            .send(Message::Binary(
                                serde_json::to_vec(&client_auth)
                                    .context("Failed to serialize ClientAuth")?,
                            ))
                            .await
                            .context("Failed to send ClientAuth")?;

                        let accept = ws_reader.recv().await.ok_or_else(|| {
                            anyhow::anyhow!("WebSocket closed before ServerAccept")
                        })?;
                        match accept {
                            Message::Binary(data) => {
                                match serde_json::from_slice::<HandshakeMessage>(&data)
                                    .context("Failed to parse ServerAccept")?
                                {
                                    HandshakeMessage::ServerAccept { .. } => {}
                                    HandshakeMessage::Error { code, message }
                                        if code == rvpn_core::crypto::admission::REFUSAL_CODE =>
                                    {
                                        return Err(anyhow::anyhow!(
                                            "server refused this client key: {message}"
                                        ));
                                    }
                                    _ => {
                                        return Err(anyhow::anyhow!(
                                            "expected ServerAccept from server"
                                        ));
                                    }
                                }
                            }
                            _ => {
                                return Err(anyhow::anyhow!(
                                    "expected binary ServerAccept message"
                                ));
                            }
                        }

                        // Initialize Double Ratchet as Alice (initiator)
                        // In X3DH, the server (Bob) doesn't generate an ephemeral key.
                        // The server_ephemeral field is empty - init_alice doesn't use this parameter.
                        let ratchet =
                            DoubleRatchet::init_alice(shared_secret, [0u8; 32], ratchet_version);

                        info!("Double Ratchet initialized as Alice (initiator)");

                        Ok(ratchet)
                    }
                    _ => Err(anyhow::anyhow!(
                        "Unexpected handshake message type from server"
                    )),
                }
            }
            _ => Err(anyhow::anyhow!("Expected binary message during handshake")),
        }
    }

    /// Background loop to receive and decrypt messages from WebSocket
    ///
    /// Multiplexed protocol (/api/v1/ws/tun):
    /// - Parses MultiplexedFrame from decrypted plaintext
    /// - Sends frames to recv_mux_tx for consumption by TUN device
    async fn receive_loop(
        mut ws_reader: WebSocketReader,
        recv_mux_tx: mpsc::UnboundedSender<MultiplexedFrame>,
        ratchet: Arc<Mutex<DoubleRatchet>>,
        virtual_ip_tx: mpsc::Sender<rvpn_core::protocol::VirtualIp>,
        connected: Arc<AtomicBool>,
    ) -> Result<()> {
        use rvpn_core::crypto::ratchet::RatchetMessage;

        info!("Starting tunnel receive loop (multiplexed mode)");

        // Track if we've sent the VirtualIp (only need to send first one)
        let mut virtual_ip_sent = false;

        loop {
            match ws_reader.recv().await {
                Some(Message::Binary(data)) => {
                    // Deserialize RatchetMessage (server sends bincode format)
                    let message: RatchetMessage = match bincode::deserialize(&data) {
                        Ok(m) => m,
                        Err(e) => {
                            warn!("Failed to deserialize RatchetMessage: {}", e);
                            continue;
                        }
                    };

                    // Check payload_type to determine how to handle the message
                    let payload_type = message.header.payload_type;

                    // Determine AAD based on payload_type from header
                    let aad = match payload_type {
                        0x01 => [0x01], // Data
                        0x0D => [0x0D], // VirtualIp
                        _ => [0x01],    // Default to Data
                    };

                    // Decrypt with ratchet using payload-type-specific AAD
                    let plaintext = {
                        let mut ratchet_guard = ratchet.lock().await;
                        match ratchet_guard.decrypt(&message, &aad) {
                            Ok(pt) => pt,
                            Err(e) => {
                                warn!("Decryption failed: {:?}", e);
                                continue;
                            }
                        }
                    };

                    // Handle based on payload type
                    if payload_type == 0x0D {
                        // VirtualIp assignment message
                        // Server sends padded VirtualIp JSON, need to unpad first
                        match rvpn_core::protocol::padding::unpad_packet(&plaintext) {
                            Ok(unpadded) => {
                                match serde_json::from_slice::<rvpn_core::protocol::VirtualIp>(
                                    &unpadded,
                                ) {
                                    Ok(virtual_ip) => {
                                        info!(
                                            "Received VirtualIp assignment: ipv4={:?}, dns={:?}, mtu={}",
                                            virtual_ip.ipv4, virtual_ip.dns_servers, virtual_ip.mtu
                                        );
                                        // Send to the connect function via channel (only first time)
                                        if !virtual_ip_sent {
                                            if let Err(e) = virtual_ip_tx.send(virtual_ip).await {
                                                warn!("Failed to send VirtualIp to connect: {}", e);
                                            } else {
                                                virtual_ip_sent = true;
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        warn!("Failed to deserialize VirtualIp: {}", e);
                                    }
                                }
                            }
                            Err(e) => {
                                warn!("Failed to unpad VirtualIp frame: {}", e);
                            }
                        }
                        continue;
                    }

                    // Default: Data payload (0x01)
                    // Unpad the decrypted data
                    let data = match rvpn_core::protocol::padding::unpad_packet(&plaintext) {
                        Ok(data) => data,
                        Err(e) => {
                            warn!("Failed to unpad data frame: {}", e);
                            continue;
                        }
                    };

                    // Parse ALL multiplexed frames in the message. The server
                    // batches multiple TUN packets into one padded+encrypted
                    // message (the 1KB-boundary padding amortises over the
                    // whole batch instead of inflating every packet).
                    let (frames, consumed) = rvpn_core::protocol::multiplex::parse_frames(&data);
                    if frames.is_empty() {
                        warn!("Failed to decode multiplexed frames");
                        continue;
                    }
                    if consumed < data.len() {
                        warn!(
                            "Partially decoded multiplexed frames ({} of {} bytes)",
                            consumed,
                            data.len()
                        );
                    }

                    // Send frames to TUN device
                    let mut send_failed = false;
                    for frame in frames {
                        if let Err(e) = recv_mux_tx.send(frame) {
                            warn!("Failed to send frame to TUN device: {}", e);
                            send_failed = true;
                            break;
                        }
                    }
                    if send_failed {
                        break;
                    }
                }
                Some(Message::Close(_)) => {
                    info!("WebSocket closed by server");
                    connected.store(false, Ordering::SeqCst);
                    break;
                }
                None => {
                    // Channel closed - this happens when the websocket reader task exited
                    // (either due to error or because sender was dropped)
                    info!("WebSocket channel closed - receive loop ending");
                    connected.store(false, Ordering::SeqCst);
                    break;
                }
                _ => {
                    // Ignore other message types (Ping, Pong, Text, etc.)
                    continue;
                }
            }
        }

        info!("Tunnel receive loop ended");
        Ok(())
    }

    /// Send a raw multiplexed frame through the tunnel
    pub async fn send_multiplexed_frame(&mut self, frame: MultiplexedFrame) -> Result<()> {
        use rvpn_core::crypto::ratchet::RatchetMessage;

        trace!(
            "SEND_MUX: flow_id={}, payload_len={}",
            frame.flow_id,
            frame.payload.len()
        );

        let encoded = frame
            .encode()
            .map_err(|e| anyhow::anyhow!("Failed to encode multiplexed frame: {}", e))?;

        // Pad to 1KB boundary (must match server's unpad_packet)
        let padded = rvpn_core::protocol::padding::pad_packet(encoded.as_ref())
            .map_err(|e| anyhow::anyhow!("Padding failed: {}", e))?;

        let message: RatchetMessage = {
            let mut ratchet_guard = self.ratchet.lock().await;
            ratchet_guard
                .encrypt(padded.as_ref(), &[0x01])
                .map_err(|e| anyhow::anyhow!("Encryption failed: {:?}", e))?
        };

        let encrypted = message
            .to_bytes()
            .context("Failed to serialize RatchetMessage")?;

        self.ws_writer
            .send(Message::Binary(encrypted))
            .await
            .context("Failed to send through WebSocket")?;

        Ok(())
    }

    /// Receive the next raw multiplexed frame
    pub async fn recv_multiplexed_frame(&mut self) -> Result<MultiplexedFrame> {
        match self.recv_mux_rx.as_mut() {
            Some(rx) => match rx.recv().await {
                Some(frame) => Ok(frame),
                None => Err(anyhow::anyhow!("Multiplexed frame receiver closed")),
            },
            None => Err(anyhow::anyhow!(
                "Multiplexed frame receiver already taken (see take_frame_rx)"
            )),
        }
    }

    /// Take ownership of the downlink frame receiver.
    ///
    /// Used by the TUN run loop to move frame reception into a dedicated
    /// downlink task that needs no lock on the tunnel (decoupling RX from
    /// uplink backpressure). Can only be taken once.
    pub fn take_frame_rx(&mut self) -> Option<mpsc::UnboundedReceiver<MultiplexedFrame>> {
        self.recv_mux_rx.take()
    }

    /// Clone of the WebSocket writer handle (cheap — the channel sender).
    pub fn writer(&self) -> WebSocketWriter {
        self.ws_writer.clone()
    }

    /// Shared handle to the Double Ratchet. The uplink task locks it only
    /// around encrypt; the receive loop locks it around decrypt. Never hold
    /// it across a send await (see AGENTS.md "Wire order").
    pub fn ratchet(&self) -> Arc<Mutex<DoubleRatchet>> {
        Arc::clone(&self.ratchet)
    }

    /// Send a raw IP packet through the tunnel (for TUN mode)
    ///
    /// This method wraps the raw IP packet in a MultiplexedFrame with flow_id=1
    /// and sends it through the encrypted tunnel.
    #[allow(dead_code)]
    pub async fn send_raw_packet(&mut self, packet: &[u8]) -> Result<()> {
        let frame = MultiplexedFrame::new_data(1, packet.to_vec());
        self.send_multiplexed_frame(frame).await
    }

    /// Receive a raw IP packet from the tunnel (for TUN mode)
    ///
    /// This method receives a MultiplexedFrame and returns the raw payload.
    /// For TUN mode, expects flow_id=1 containing raw IP packets.
    #[allow(dead_code)]
    pub async fn recv_raw_packet(&mut self) -> Result<Vec<u8>> {
        let frame = self.recv_multiplexed_frame().await?;
        Ok(frame.payload.to_vec())
    }

    /// Check if tunnel is connected
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn tun_endpoint_hint_fires_only_off_tun_paths() {
        assert!(tun_endpoint_hint("/api/v1/ws").is_some());
        assert!(tun_endpoint_hint("/").is_some());
        assert!(tun_endpoint_hint("/api/v1/ws/tun").is_none());
        assert!(
            tun_endpoint_hint("/api/v1/ws/tun/").is_none(),
            "one trailing slash tolerated"
        );
        assert!(tun_endpoint_hint("/tun").is_none());
        assert!(tun_endpoint_hint("/api/v1/ws/tun/extra").is_some());
        assert!(
            tun_endpoint_hint("/api/v1/wstun").is_some(),
            "a longer segment is not a TUN endpoint"
        );
        assert!(
            tun_endpoint_hint("/api/v1/ws/tun?x=1").is_none(),
            "the query string is not part of the path"
        );
    }
    use super::*;

    /// Caller-level pin for A19: when `verify_server_identity` refuses a TOFU
    /// capture (`VerificationResult::New` with `should_proceed == false` —
    /// here `reject_new_identity = true`), the handshake must fail and the
    /// tunnel must never come up. Drives the real `perform_handshake` over
    /// in-memory channels standing in for the WebSocket; the mock "server"
    /// is an in-process `X3DHResponder` whose identity is unknown to the
    /// client's known_hosts.
    #[tokio::test]
    async fn refused_tofu_capture_fails_handshake() {
        use rvpn_core::crypto::X3DHResponder;

        let responder = X3DHResponder::new();
        let server_bundle = responder.get_public_bundle();
        let server_hello = HandshakeMessage::ServerHello {
            ephemeral_key: vec![0u8; 32],
            signed_prekey: server_bundle.signed_prekey.to_vec(),
            prekey_signature: server_bundle.prekey_signature.to_vec(),
            identity_key: server_bundle.identity_key.to_vec(),
            identity_x25519_key: None,
            identity_x25519_signature: None,
            capabilities: Some(server_bundle.capabilities),
        };

        let (reader_tx, mut ws_reader) = mpsc::channel::<Message>(4);
        let (writer_tx, _writer_rx) = mpsc::channel::<Message>(4);
        let ws_writer = WebSocketWriter::from_sender(writer_tx);
        reader_tx
            .send(Message::Binary(serde_json::to_vec(&server_hello).unwrap()))
            .await
            .unwrap();

        let dir = tempfile::TempDir::new().unwrap();
        let config = ServerIdentityConfig {
            known_hosts_file: dir.path().join("known_hosts.json"),
            reject_new_identity: true,
            ..Default::default()
        };
        let identity_key = Arc::new(IdentityKey::generate());

        let result = VpnTunnel::perform_handshake(
            &mut ws_reader,
            &ws_writer,
            &identity_key,
            &server_bundle,
            "127.0.0.1",
            443,
            &config,
        )
        .await;

        let err = match result {
            Err(e) => e,
            Ok(_) => panic!("refused TOFU capture must fail the handshake"),
        };
        assert!(
            err.to_string().contains("unknown server identity rejected"),
            "expected the refusal error, got: {err:#}"
        );

        // The refused capture must not have been pinned either.
        let hosts = KnownHosts::load(&config.known_hosts_file).unwrap();
        assert!(hosts.get_fingerprint("127.0.0.1:443").is_none());
    }
}
