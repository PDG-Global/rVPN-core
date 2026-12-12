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

//! Shared proxy routing logic used by both SOCKS5 and HTTP proxy modules.
//!
//! After protocol-specific handshake, both produce a target `host:port` and a `TcpStream`.
//! This module handles the downstream routing: split tunnel decision → bypass/tunnel/block.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};

use rvpn_core::crypto::{IdentityKey, X3DHPublicBundle};

use crate::config::{ServerIdentityConfig, Socks5Mode};
use crate::router::Router;
use crate::server_pool::ServerPool;
use crate::socks5_tunnel::{self, Socks5Tunnel};
use crate::split_tunnel::{RoutingDecision, SplitTunnel};
use crate::stream_relay::StreamRelay;
use crate::tunnel_pool::TunnelPools;
use rvpn_tls::TlsFingerprint;

/// Lightweight handle passed to each connection handler.
/// Contains everything needed to route traffic through the VPN tunnel.
pub struct ProxyHandle {
    pub server_host: String,
    pub server_port: u16,
    pub server_path: String,
    pub tls_fingerprint: TlsFingerprint,
    pub sni_hostname: Option<String>,
    pub identity_key: Arc<IdentityKey>,
    pub server_bundle: Arc<X3DHPublicBundle>,
    pub server_identity: ServerIdentityConfig,
    pub split_tunnel: Arc<SplitTunnel>,
    /// Tunnel mode: legacy per-flow, single multiplexed pipe, or pooled.
    pub mode: Socks5Mode,
    pub mux_path: String,
    pub mux_tunnel: Arc<Mutex<Option<Arc<Socks5Tunnel>>>>,
    /// Per-exit tunnel pools; only populated in pooled mode.
    pub tunnel_pools: Option<Arc<TunnelPools>>,
    /// Registry of all configured servers keyed by name. In legacy and
    /// pooled modes the router below picks which exit carries the flow.
    pub pool: Arc<ServerPool>,
    /// Domain/IP → server-name matcher. `choose(host)` returns `"default"`
    /// when nothing overrides.
    pub router: Arc<Router>,
}

/// Parse target address into host and port.
pub fn parse_target(target: &str) -> Result<(String, u16)> {
    let (host, port_str) = target
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("Invalid target format"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| anyhow::anyhow!("Invalid port"))?;
    Ok((host.to_string(), port))
}

/// Enable TCP keepalive on an accepted client socket.
///
/// LAN peers regularly die without sending FIN/RST — phones roaming between
/// Wi-Fi and cellular, upstream NAT rebinds, laptops sleeping mid-connection.
/// Without keepalive the kernel never notices, the socket stays ESTABLISHED
/// forever, and the flow built on top of it (including its WebSocket to the
/// server) is pinned forever. With keepalive the dead peer surfaces as a
/// read error within ~2 minutes and normal teardown runs.
pub fn enable_tcp_keepalive(stream: TcpStream) -> std::io::Result<TcpStream> {
    let std_stream = stream.into_std()?;
    let socket = socket2::Socket::from(std_stream);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(60))
        .with_interval(std::time::Duration::from_secs(10));
    socket.set_tcp_keepalive(&keepalive)?;
    let std_stream = std::net::TcpStream::from(socket);
    std_stream.set_nonblocking(true)?;
    TcpStream::from_std(std_stream)
}

/// Encode target address for server.
/// Format: [host_len: u8][host_bytes][port: u16_be]
pub fn encode_target_address(target: &str) -> Result<Vec<u8>> {
    let (host, port_str) = target
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("Invalid target address format, expected host:port"))?;

    let port: u16 = port_str
        .parse()
        .map_err(|_| anyhow::anyhow!("Invalid port number: {}", port_str))?;

    let host_bytes = host.as_bytes();
    if host_bytes.len() > 255 {
        return Err(anyhow::anyhow!("Hostname too long"));
    }

    let mut result = Vec::with_capacity(1 + host_bytes.len() + 2);
    result.push(host_bytes.len() as u8);
    result.extend_from_slice(host_bytes);
    result.extend_from_slice(&port.to_be_bytes());

    Ok(result)
}

/// Route a connection through the VPN tunnel or directly.
///
/// This is the shared routing logic after protocol-specific handshake is complete.
/// The `socket` should already have the protocol-specific success response sent
/// (SOCKS5 10-byte reply or HTTP "200 Connection Established").
pub async fn route_connection(
    socket: TcpStream,
    addr: SocketAddr,
    target_addr: &str,
    proxy: &ProxyHandle,
) -> Result<()> {
    crate::dashboard::record_conn_accepted();
    let (target_host, target_port) = parse_target(target_addr)?;

    // Split tunnel decision
    let decision = proxy.split_tunnel.decide_by_host(&target_host).await;

    let final_decision = match decision {
        RoutingDecision::Bypass => {
            debug!("Host {} matched bypass domain list", target_host);
            RoutingDecision::Bypass
        }
        RoutingDecision::Block => {
            debug!("Host {} matched ad/tracker list - blocking", target_host);
            RoutingDecision::Block
        }
        RoutingDecision::Tunnel => {
            match proxy.split_tunnel.resolve_host_to_ips(&target_host).await {
                Some(ips) => {
                    let ip_decision = proxy.split_tunnel.decide(&target_host, &ips).await;
                    if ip_decision == RoutingDecision::Bypass {
                        info!("Host {} resolved to bypass IPs, bypassing VPN", target_host);
                    }
                    ip_decision
                }
                None => {
                    error!("Failed to resolve {}, routing through VPN", target_host);
                    RoutingDecision::Tunnel
                }
            }
        }
    };

    match final_decision {
        RoutingDecision::Bypass => {
            info!("Bypassing VPN for {}:{}", target_host, target_port);
            crate::dashboard::record_conn_bypassed();
            let result = handle_direct_connection(socket, &target_host, target_port).await;
            crate::dashboard::record_conn_completed();
            result?;
        }
        RoutingDecision::Tunnel => {
            crate::dashboard::record_conn_tunneled();
            let result = match proxy.mode {
                Socks5Mode::Multiplex => {
                    handle_tunnel_multiplexed(socket, addr, target_addr, proxy).await
                }
                Socks5Mode::Pooled => handle_tunnel_pooled(socket, addr, target_addr, proxy).await,
                Socks5Mode::Legacy => handle_tunnel_legacy(socket, addr, target_addr, proxy).await,
            };
            crate::dashboard::record_conn_completed();
            result?;
        }
        RoutingDecision::Block => {
            info!("Blocking ad/tracker: {}:{}", target_host, target_port);
            crate::dashboard::record_conn_blocked();
            // Caller should handle sending an error response to the client before
            // calling route_connection, but if we get here the socket is just dropped.
        }
    }

    Ok(())
}

/// Handle direct connection (bypass VPN).
async fn handle_direct_connection(
    mut socket: TcpStream,
    target_host: &str,
    target_port: u16,
) -> Result<()> {
    let target_addr = format!("{}:{}", target_host, target_port);
    let mut target = tokio::net::TcpStream::connect(&target_addr)
        .await
        .with_context(|| format!("Failed to connect to {}", target_addr))?;

    info!("Direct connection established to {}", target_addr);

    // copy_bidirectional propagates shutdown: when either peer sends FIN,
    // the opposite write half is shut down so the surviving peer observes
    // EOF and closes. A try_join!(copy, copy) pair instead waits for BOTH
    // directions to see EOF, so a server-side close with a client holding
    // an idle keep-alive parked the task forever with the target socket
    // stuck in CLOSE-WAIT (observed as an FD/memory leak on long-running
    // clients).
    let (up, down) = tokio::io::copy_bidirectional(&mut socket, &mut target).await?;
    crate::dashboard::record_bytes_up(up);
    crate::dashboard::record_bytes_down(down);

    Ok(())
}

/// Handle tunnel connection — multiplexed mode (single shared WebSocket).
async fn handle_tunnel_multiplexed(
    socket: tokio::net::TcpStream,
    addr: std::net::SocketAddr,
    target_addr: &str,
    proxy: &ProxyHandle,
) -> Result<()> {
    let tunnel = {
        let mux_path = if proxy.mux_path.is_empty() {
            let base = proxy.server_path.trim_end_matches('/');
            if base.ends_with("/mux") {
                base.to_string()
            } else {
                format!("{}/mux", base)
            }
        } else {
            proxy.mux_path.clone()
        };
        debug!("MUX path derived: '{}'", mux_path);
        let mut guard = proxy.mux_tunnel.lock().await;

        if let Some(ref t) = *guard {
            if !t.is_alive() {
                warn!("Multiplexed tunnel receive loop is dead — reconnecting");
                *guard = None;
            }
        }

        if guard.is_none() {
            // Retry tunnel creation up to 3 times if it dies immediately
            // (e.g. server closes connection right after X3DH)
            const MAX_TUNNEL_RETRIES: u32 = 3;
            let mut last_err = None;
            // The multiplexed tunnel always dials the default exit; its
            // resumption store lets these retries (and later reconnects)
            // resume the TLS session instead of doing full handshakes.
            let default_server = proxy
                .pool
                .get_or_default(crate::server_pool::DEFAULT_SERVER_NAME);
            for attempt in 1..=MAX_TUNNEL_RETRIES {
                let t = match Socks5Tunnel::connect(
                    &proxy.server_host,
                    proxy.server_port,
                    &mux_path,
                    proxy.tls_fingerprint,
                    proxy.sni_hostname.as_deref(),
                    &proxy.identity_key,
                    &proxy.server_bundle,
                    Some(&proxy.server_identity),
                    Some(&default_server.resumption),
                )
                .await
                {
                    Ok(t) => t,
                    Err(e) => {
                        warn!(
                            "Tunnel creation attempt {}/{} failed: {}",
                            attempt, MAX_TUNNEL_RETRIES, e
                        );
                        last_err = Some(e);
                        if attempt < MAX_TUNNEL_RETRIES {
                            tokio::time::sleep(std::time::Duration::from_millis(
                                500 * attempt as u64,
                            ))
                            .await;
                        }
                        continue;
                    }
                };

                // Give the tunnel a moment to detect early death
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                if !t.is_alive() {
                    warn!(
                        "Tunnel died within 200ms of creation (attempt {}/{}), retrying",
                        attempt, MAX_TUNNEL_RETRIES
                    );
                    last_err = Some(anyhow::anyhow!("Tunnel died immediately after creation"));
                    if attempt < MAX_TUNNEL_RETRIES {
                        tokio::time::sleep(std::time::Duration::from_millis(500 * attempt as u64))
                            .await;
                    }
                    continue;
                }

                info!(
                    "Multiplexed tunnel connected to {}:{}{} (attempt {})",
                    proxy.server_host, proxy.server_port, mux_path, attempt
                );
                *guard = Some(t);
                last_err = None;
                break;
            }
            if guard.is_none() {
                return Err(last_err.unwrap_or_else(|| {
                    anyhow::anyhow!(
                        "Failed to create multiplexed tunnel after {} attempts",
                        MAX_TUNNEL_RETRIES
                    )
                }))
                .context(format!(
                    "Failed to create multiplexed tunnel (mux_path='{}')",
                    mux_path
                ));
            }
        }
        Arc::clone(guard.as_ref().unwrap())
    };

    socks5_tunnel::handle_multiplexed_connection(socket, addr, target_addr, &tunnel).await
}

/// Handle tunnel connection — pooled mode (per-exit pool of multiplexed
/// WebSockets). The router picks the exit; the exit's pool picks the tunnel
/// (least-loaded, with background pre-warm on failure).
async fn handle_tunnel_pooled(
    socket: tokio::net::TcpStream,
    addr: std::net::SocketAddr,
    target_addr: &str,
    proxy: &ProxyHandle,
) -> Result<()> {
    let (target_host, _) = parse_target(target_addr)?;
    let pools = proxy
        .tunnel_pools
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("pooled mode requires tunnel pools"))?;
    let exit_name = proxy.router.choose(&target_host);
    let tunnel = pools
        .get_or_default(exit_name)
        .pick_tunnel()
        .await
        .with_context(|| format!("Failed to pick pooled tunnel via exit '{}'", exit_name))?;

    if exit_name != crate::server_pool::DEFAULT_SERVER_NAME {
        debug!("Routing {} → exit '{}' (pooled)", target_host, exit_name);
    }

    socks5_tunnel::handle_multiplexed_connection(socket, addr, target_addr, &tunnel).await
}

/// Handle tunnel connection — legacy mode (one WebSocket per flow).
///
/// Consults `proxy.router` to pick which named server should handle this
/// flow. If the choice is anything other than the default, we log it so
/// operators can see routing decisions in `-vv` mode.
async fn handle_tunnel_legacy(
    socket: TcpStream,
    addr: SocketAddr,
    target_addr: &str,
    proxy: &ProxyHandle,
) -> Result<()> {
    let (target_host, _) = parse_target(target_addr)?;
    let server = proxy.pool.get_or_default(proxy.router.choose(&target_host));

    if server.name != crate::server_pool::DEFAULT_SERVER_NAME {
        debug!(
            "Routing {} → server '{}' ({}:{})",
            target_host, server.name, server.host, server.port
        );
    }

    let (mut relay, ws_reader, ws_writer, ws_tasks) = StreamRelay::connect(
        &server.host,
        server.port,
        &server.path,
        proxy.tls_fingerprint,
        server.sni_hostname.as_deref(),
        &proxy.identity_key,
        &server.bundle,
        Some(&server.identity_config),
        Some(&server.resumption),
    )
    .await
    .with_context(|| format!("Failed to connect StreamRelay to server '{}'", server.name))?;

    let target_bytes = encode_target_address(target_addr)?;
    relay
        .send_frame(&ws_writer, &target_bytes)
        .await
        .context("Failed to send target address")?;

    debug!("Sent target address to server: {}", target_addr);

    let result = relay.relay(socket, ws_reader, ws_writer).await;

    // Stop the reader/writer/ping helper tasks now that the relay has ended
    // (relay() sent a best-effort WS Close before returning). If the ping
    // task outlives the relay it keeps the socket alive forever — the server
    // counts pings as activity, so neither side's idle timeout ever fires
    // and the flow leaks.
    ws_tasks.shutdown().await;

    result?;

    debug!("Legacy tunnel connection closed for {}", addr);
    Ok(())
}
