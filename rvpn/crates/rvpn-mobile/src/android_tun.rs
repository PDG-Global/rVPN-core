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

//! Android Direct TUN Client - True TUN-to-TUN tunneling via WebSocket
//!
//! This module provides a client for Android Direct TUN mode where:
//! - Android connects to `/api/v1/ws/tun` endpoint
//! - Server assigns a tunnel IP via `VirtualIp` message after X3DH
//! - Raw IP packets flow bidirectionally through the WebSocket
//!
//! Architecture:
//! - Android TUN interface captures raw IP packets
//! - This client exchanges packets with Android via channels
//! - X3DH handshake establishes Double Ratchet
//! - Server sends VirtualIp with assigned IP
//! - Raw IP packets are encrypted and relayed
//!
//! State split: `AndroidTunClient` is the session manager — it holds only
//! the shared plumbing (runtime handle, config, identity key, downlink
//! channel to Kotlin, state callback) plus a `sessions` map with one
//! [`crate::android_server_session::AndroidServerSession`] per exit server
//! (`"default"` plus one per `TunConfig.extra_servers` entry). All
//! per-exit-server state and logic (connect, X3DH, packet relay, reconnect
//! loop) lives in `AndroidServerSession`. This mirrors the iOS/macOS
//! multi-server Direct TUN routing design — see the corresponding section in
//! AGENTS.md.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use anyhow::{Context as _, Result};
use tokio::sync::{mpsc, Mutex};

use rvpn_core::crypto::{IdentityKey, X3DHPublicBundle};
use rvpn_split_tunnel::{Router, DEFAULT_SERVER_NAME};
use rvpn_tls::TlsFingerprint;

use crate::android_server_session::{AndroidServerSession, AndroidSharedContext};
use crate::ffi::{MobileServerEntry, TunConfig};
use crate::route_map::RouteMap;
use crate::server_hello::ServerSecurity;

// Use logcat macros for Android logging
macro_rules! tun_log {
    ($($arg:tt)*) => {
        android_log("rvpn_mobile", &format!($($arg)*), 4);
    };
}
macro_rules! tun_log_error {
    ($($arg:tt)*) => {
        android_log("rvpn_mobile", &format!("ERROR: {}", format!($($arg)*)), 6);
    };
}

#[cfg(target_os = "android")]
extern "C" {
    fn __android_log_write(
        prio: i32,
        tag: *const std::ffi::c_char,
        msg: *const std::ffi::c_char,
    ) -> i32;
}

#[cfg(target_os = "android")]
pub fn android_log(tag: &str, msg: &str, prio: i32) {
    use std::ffi::CString;
    if let (Ok(tag_c), Ok(msg_c)) = (CString::new(tag), CString::new(msg)) {
        unsafe { __android_log_write(prio, tag_c.as_ptr(), msg_c.as_ptr()) };
    }
}

/// Non-Android fallback so the session/demux code (and its unit tests)
/// compiles and runs on desktop hosts — the JNI layer itself stays
/// Android-target-only.
#[cfg(not(target_os = "android"))]
pub fn android_log(tag: &str, msg: &str, _prio: i32) {
    eprintln!("[{}] {}", tag, msg);
}

/// Connection state
///
/// `Error` is transient — the reconnect loop is still running and will move
/// back to `Connecting` on its own (network switch, brief server outage).
/// `Terminal` means the reconnect loop has given up (server security failure,
/// max attempts, or reconnect disabled): the only way out is an explicit
/// stop/retry from the app. Kotlin's state poll tears the service down only
/// on `Terminal`, so a routine relay end must never strand the user.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TunClientState {
    Init = 0,
    Connecting = 1,
    IpAssigned = 2,
    Connected = 3,
    Error = 4,
    Terminal = 5,
}

impl From<i32> for TunClientState {
    fn from(v: i32) -> Self {
        match v {
            0 => TunClientState::Init,
            1 => TunClientState::Connecting,
            2 => TunClientState::IpAssigned,
            3 => TunClientState::Connected,
            4 => TunClientState::Error,
            _ => TunClientState::Terminal,
        }
    }
}

/// AndroidTunClient - Direct TUN mode client for Android
///
/// Connects to the VPN server's `/tun` endpoint, performs X3DH handshake,
/// receives a VirtualIp assignment, and relays raw IP packets bidirectionally.
///
/// # Channel Design
/// - Android sends packets to server via `from_swift_sender` (mpsc::Sender)
/// - Android receives packets from server via `to_swift_receiver` (mpsc::Receiver)
///
/// Both are exposed via getters for Android to use.
///
/// # State Split
/// All per-exit-server state lives in [`AndroidServerSession`]; this struct
/// holds only the shared plumbing (runtime handle, config, identity key,
/// downlink channel to Kotlin, state callback) plus the `sessions` map, and
/// delegates every per-session operation. With `extra_servers` configured it
/// additionally demultiplexes uplink packets across exits (see
/// [`choose_exit_name`]).
pub struct AndroidTunClient {
    /// Configuration (kept for debugging and future reconnection support)
    /// Note: fields are extracted on construction to avoid per-packet locking
    #[allow(dead_code)]
    config: TunConfig,
    /// Receiver for packets to Android
    pub to_swift_receiver: Arc<Mutex<mpsc::Receiver<Vec<u8>>>>,
    /// Shared context handed to every `AndroidServerSession`: tokio runtime
    /// handle (NEVER the Runtime itself — it is owned by
    /// `android_tun_ffi::TUN_RUNTIME`; see the runtime-ownership section in
    /// AGENTS.md), client identity key, downlink sender, state callback.
    shared: Arc<AndroidSharedContext>,
    /// The single default exit-server session. All per-server state and
    /// logic (connect, X3DH, packet relay, reconnect loop) lives here.
    pub(crate) default_session: Arc<AndroidServerSession>,
    /// All sessions keyed by exit name: `"default"` (the same Arc as
    /// `default_session`) plus one per `extra_servers` entry. Extra sessions
    /// are created eagerly (cheap — no sockets) but started lazily via
    /// `ensure_session_started`.
    sessions: HashMap<String, Arc<AndroidServerSession>>,
    /// Set on the first start; with `any_session_running` it tells a
    /// create whether the reused client ran a session before.
    ever_started: std::sync::atomic::AtomicBool,
    /// Compiled static routing rules (domain + CIDR). `None` when
    /// `extra_servers` is empty — the single-server fast path, where the
    /// uplink demux short-circuits before parsing anything.
    router: Option<Arc<Router>>,
    /// Dynamic per-IP exit routes learned from routed DNS answers, shared
    /// with the DNS layer (which inserts) and consulted by the uplink demux
    /// before the static table. `None` together with `router`.
    route_map: Option<Arc<std::sync::Mutex<RouteMap>>>,
    /// Stealth TLS fingerprint to use for the ClientHello (browser mimicry).
    /// Renamed from `tls_fingerprint` on the wire; kept at the client level
    /// because it drives the DNS proxy's FlowConnectorConfig (the tunnel
    /// transport itself is always rustls on Android).
    tls_fingerprint: TlsFingerprint,
}

impl AndroidTunClient {
    /// Create a new AndroidTunClient from configuration.
    ///
    /// `handle` must come from a `Runtime` owned by the FFI layer (see
    /// `android_tun_ffi::TUN_RUNTIME`). Storing only the Handle here prevents
    /// the Runtime from being transitively dropped inside a tokio worker,
    /// which would panic in `BlockingPool::shutdown`.
    pub fn new(config: &TunConfig, handle: tokio::runtime::Handle) -> Result<Self> {
        crate::ffi::ensure_tofu_allowed(
            config.server_identity_pin.as_deref(),
            config.trust_on_first_use,
        )?;
        // Parse server URL
        let (host, port, path) = Self::parse_server_url(&config.server_address)?;

        // Pre-resolve server hostname to IP to avoid DNS circular dependency during reconnect.
        // When the VPN is active, system DNS is redirected to our DNS proxy (127.0.0.1:5353).
        // If the TUN tunnel dies and tries to reconnect, resolving the server hostname would
        // go through our proxy → DoH client → dead connection → resolution fails forever.
        // By resolving here (before DNS is hijacked), we use the IP directly for all reconnects.
        let identity_key_path = std::path::PathBuf::from(&config.identity_key_path);
        let server_ip = if let Ok(ip) = host.parse::<IpAddr>() {
            ip
        } else {
            match std::net::ToSocketAddrs::to_socket_addrs(&format!("{}:{}", host, port))
                .ok()
                .and_then(|mut addrs| addrs.next().map(|a| a.ip()))
            {
                Some(ip) => {
                    // Persist the last good resolution: a
                    // restart with dead DNS re-seeds from it instead of
                    // failing startup outright.
                    crate::ffi::store_last_server_ip(&identity_key_path, &host, ip);
                    ip
                }
                None => match crate::ffi::load_last_server_ip(&identity_key_path, &host) {
                    Some(ip) => {
                        tun_log!(
                            "[AndroidTun] Failed to resolve {}; using the last good IP {}",
                            host,
                            ip
                        );
                        ip
                    }
                    None => {
                        return Err(anyhow::anyhow!(
                            "Failed to resolve server hostname: {} (no persisted last-good IP)",
                            host
                        ));
                    }
                },
            }
        };
        tun_log!("[AndroidTun] Server {} resolved to {}", host, server_ip);

        // Load identity key (blocking I/O)
        let identity_key =
            IdentityKey::load(&identity_key_path).context("Failed to load identity key")?;

        // Load prekey bundle and enforce the TOFU pin (if configured) for the
        // default server.
        let (server_bundle, _) = Self::load_bundle_and_pin(
            &config.prekey_bundle_path,
            config.server_identity_pin.as_deref(),
        )?;

        // Parse stealth ClientHello fingerprint (default to Chrome).
        let tls_fingerprint = config
            .stealth_fingerprint
            .as_deref()
            .and_then(rvpn_tls::fingerprint_from_str)
            .unwrap_or(TlsFingerprint::Chrome);

        // Create channels for Android TUN communication.
        // to_swift_receiver is used by Android to receive packets from server (via recv_packet_from_server)
        let (to_swift_sender, to_swift_receiver) = mpsc::channel::<Vec<u8>>(1000);

        // Uplink channel capacity per session.
        let chan_cap = 1000;

        // NOTE: Runtime is created by the FFI layer (see
        // `android_tun_ffi::create_tun_client_impl`) and passed in as
        // `handle`. Keeping the Runtime out of this struct (and out of
        // `AndroidSharedContext` / `AndroidServerSession`) prevents it from
        // being dropped on a tokio worker thread when the last Arc ref drops,
        // which would panic in `BlockingPool::shutdown`.
        let shared = Arc::new(AndroidSharedContext {
            handle,
            identity_key,
            to_swift_sender,
            primary_tunnel_ip: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(feature = "dns")]
            dns_demux: Arc::new(crate::tunnel_dns::DnsDemux::default()),
        });

        let default_session = Arc::new(AndroidServerSession::new(
            Arc::clone(&shared),
            host,
            server_ip,
            port,
            path,
            server_bundle.clone(),
            ServerSecurity::new(
                config.server_identity_pin.clone(),
                config.signed_x25519_seen,
                &server_bundle,
            )?,
            chan_cap,
            true, // is_default
        ));

        // --- Multi-server setup (no-op when extra_servers is empty) ---
        let mut sessions: HashMap<String, Arc<AndroidServerSession>> = HashMap::new();
        sessions.insert(
            DEFAULT_SERVER_NAME.to_string(),
            Arc::clone(&default_session),
        );

        let mut router: Option<Arc<Router>> = None;
        let mut route_map: Option<Arc<std::sync::Mutex<RouteMap>>> = None;
        if !config.extra_servers.is_empty() {
            Self::validate_extra_server_names(&config.extra_servers)?;

            let mut known: Vec<&str> = vec![DEFAULT_SERVER_NAME];
            for entry in &config.extra_servers {
                crate::ffi::ensure_tofu_allowed(
                    entry.server_identity_pin.as_deref(),
                    config.trust_on_first_use,
                )?;
                let (host, port, path) = Self::parse_server_url(&entry.address)
                    .with_context(|| format!("extraServers[{}]: invalid address", entry.name))?;
                // Pre-resolve to an IP for the same DNS-circularity reason as
                // the default server (see above). Blocking I/O is fine here —
                // this runs before the tunnel hijacks DNS.
                let server_ip = if let Ok(ip) = host.parse::<IpAddr>() {
                    ip
                } else {
                    let mut addrs =
                        std::net::ToSocketAddrs::to_socket_addrs(&format!("{}:{}", host, port))
                            .with_context(|| {
                                format!("extraServers[{}]: failed to resolve {}", entry.name, host)
                            })?;
                    addrs.next().map(|a| a.ip()).with_context(|| {
                        format!("extraServers[{}]: DNS returned no addresses", entry.name)
                    })?
                };
                tun_log!(
                    "[AndroidTun] Extra exit '{}' ({}): resolved to {}",
                    entry.name,
                    host,
                    server_ip
                );

                let (bundle, _) = Self::load_bundle_and_pin(
                    &entry.prekey_bundle_path,
                    entry.server_identity_pin.as_deref(),
                )
                .with_context(|| format!("extraServers[{}]", entry.name))?;

                let session = Arc::new(AndroidServerSession::new(
                    Arc::clone(&shared),
                    host,
                    server_ip,
                    port,
                    path,
                    bundle.clone(),
                    ServerSecurity::new(
                        entry.server_identity_pin.clone(),
                        entry.signed_x25519_seen,
                        &bundle,
                    )?,
                    chan_cap,
                    false, // is_default
                ));
                sessions.insert(entry.name.clone(), session);
                known.push(entry.name.as_str());
            }

            let built = Router::build(&known, &config.routing)
                .context("invalid multi-server routing rules")?;
            let (domain_rules, ip_rules) = built.rule_count();
            tun_log!(
                "[AndroidTun] Multi-server routing: {} extra exit(s), {} domain rule(s), {} IP rule(s)",
                config.extra_servers.len(),
                domain_rules,
                ip_rules
            );
            router = Some(Arc::new(built));
            route_map = Some(Arc::new(std::sync::Mutex::new(RouteMap::new())));
        } else if !config.routing.is_empty() {
            anyhow::bail!(
                "routing rules require extraServers entries; with a single server every flow already uses it"
            );
        }

        Ok(Self {
            config: config.clone(),
            to_swift_receiver: Arc::new(Mutex::new(to_swift_receiver)),
            shared,
            default_session,
            sessions,
            ever_started: std::sync::atomic::AtomicBool::new(false),
            router,
            route_map,
            tls_fingerprint,
        })
    }

    /// Load a server prekey bundle from disk and compute its canonical TOFU
    /// pin. If `expected_pin` is set, enforce equality before proceeding —
    /// after this point we start opening TCP + WebSocket connections to the
    /// server, so failing fast keeps a wrong-identity connection from ever
    /// going on the wire. The `Error::ServerIdentityMismatch` variant is what
    /// the FFI layer downcasts to produce the `IDENTITY_MISMATCH
    /// expected=... actual=...` prefix the app parses.
    fn load_bundle_and_pin(
        prekey_bundle_path: &str,
        expected_pin: Option<&str>,
    ) -> Result<(X3DHPublicBundle, String)> {
        let bundle_json =
            std::fs::read_to_string(prekey_bundle_path).context("Failed to read prekey bundle")?;
        let server_bundle: X3DHPublicBundle =
            serde_json::from_str(&bundle_json).context("Failed to parse prekey bundle JSON")?;

        let pin_actual = rvpn_core::identity_pin::encode_identity_pin(&server_bundle.identity_key)
            .context("Failed to encode server identity pin")?;
        if let Some(expected) = expected_pin {
            let matched =
                rvpn_core::identity_pin::pins_match(expected, &server_bundle.identity_key)
                    .context("Configured server_identity_pin is not a valid pin string")?;
            if !matched {
                return Err(anyhow::Error::from(
                    rvpn_core::Error::ServerIdentityMismatch {
                        expected: expected.to_string(),
                        actual: pin_actual,
                    },
                ));
            }
        }
        Ok((server_bundle, pin_actual))
    }

    /// Validate extra-server names: non-empty, unique, and not the reserved
    /// `"default"` (the top-level server_address already occupies that name).
    fn validate_extra_server_names(entries: &[MobileServerEntry]) -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        for entry in entries {
            if entry.name.is_empty() {
                anyhow::bail!("extraServers entry with empty name");
            }
            if entry.name == DEFAULT_SERVER_NAME {
                anyhow::bail!(
                    "extraServers name '{}' is reserved for the top-level server",
                    DEFAULT_SERVER_NAME
                );
            }
            if !seen.insert(entry.name.as_str()) {
                anyhow::bail!("duplicate extraServers name '{}'", entry.name);
            }
        }
        Ok(())
    }

    /// Parse server URL into (host, port, path) — no url crate dependency
    pub fn parse_server_url(server_address: &str) -> Result<(String, u16, String)> {
        let rest = server_address
            .strip_prefix("wss://")
            .or_else(|| server_address.strip_prefix("ws://"))
            .unwrap_or(server_address);
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let path = if path.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", path)
        };
        let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
            let port: u16 = p.parse().context("Invalid port in server_address")?;
            (h.to_string(), port)
        } else {
            (authority.to_string(), 443)
        };
        if host.is_empty() {
            anyhow::bail!("Missing host in server_address");
        }
        Ok((host, port, path))
    }

    /// Get the runtime handle for spawning tasks
    pub fn runtime_handle(&self) -> tokio::runtime::Handle {
        self.shared.handle.clone()
    }

    /// Get the assigned tunnel IP (default session)
    pub fn get_tunnel_ip(&self) -> Option<String> {
        self.default_session.get_tunnel_ip()
    }

    /// Get the DNS servers from VirtualIp (default session)
    pub fn get_dns_servers(&self) -> Vec<std::net::IpAddr> {
        self.default_session.get_dns_servers()
    }

    /// The TUN's internal DNS servers (self-loop guard input).
    #[cfg(feature = "dns")]
    pub fn get_internal_dns_servers(&self) -> Vec<std::net::IpAddr> {
        self.default_session.get_internal_dns_servers()
    }

    /// The physical network's DNS servers as reported by the app
    /// (raw strings; parsed by the DNS server). Option B (#79).
    #[cfg(feature = "dns")]
    pub fn config_physical_dns_servers(&self) -> &[String] {
        &self.config.physical_dns_servers
    }

    /// Effective DNS for the tunnel (public #66 Android parity): in
    /// server mode, the filtered server push (built-in fallback when
    /// the push is empty or unusable); in custom mode, the user's own
    /// validated list (built-in fallback when nothing usable remains).
    /// Returns the list plus whether custom mode was requested but fell
    /// back — the app surfaces that to the user instead of silently
    /// resolving through a resolver they didn't pick.
    ///
    /// BEFORE the default session has applied its VirtualIp this
    /// returns ([], false): "not connected yet" is distinguishable
    /// from "the server pushed nothing" — a pre-connect answer of the
    /// built-in defaults would let the app hand queries to a resolver
    /// the profile never chose. Callers read
    /// the list only after the connected callback.
    pub fn effective_dns_servers(&self) -> (Vec<std::net::IpAddr>, bool) {
        let mode = resolve_dns_mode(self.config.dns_mode.as_deref(), &self.config.dns_servers);
        // VirtualIp applied ⟺ tunnel_ip set — the session assigns the
        // DNS lists BEFORE tunnel_ip, so Some(ip) implies the push is
        // in place.
        let pushed: Option<Vec<std::net::IpAddr>> = self
            .default_session
            .get_tunnel_ip()
            .map(|_| self.default_session.get_dns_servers());
        let internal = self.default_session.get_internal_dns_servers();
        effective_dns_servers(&self.config.dns_servers, pushed.as_deref(), &internal, mode)
    }

    /// Whether the profile's custom DNS choice fell back to the
    /// built-in list (custom mode with no usable entries).
    pub fn dns_custom_fell_back(&self) -> bool {
        self.effective_dns_servers().1
    }

    /// Get the MTU from VirtualIp (default session)
    pub fn get_mtu(&self) -> u16 {
        self.default_session.get_mtu()
    }

    /// Get current state (default session — secondary exits are an internal
    /// routing detail and never perturb the app's view of the tunnel)
    pub fn get_state(&self) -> TunClientState {
        self.default_session.get_state()
    }

    /// Check if DNS proxy is enabled in config
    pub fn is_dns_proxy_enabled(&self) -> bool {
        self.config.enable_dns_proxy
    }

    /// Get DNS bind address from config
    pub fn get_dns_bind_addr(&self) -> &str {
        &self.config.dns_bind_addr
    }

    /// Check whether split tunnel routing is enabled for this profile.
    pub fn is_split_tunnel_enabled(&self) -> bool {
        self.config.split_tunnel_enabled
    }

    /// Shared demux for custom-mode DNS replies (empty unless custom).
    // Used by the android-target FFI only (host builds see it dead).
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    #[cfg(feature = "dns")]
    pub(crate) fn dns_demux(&self) -> Arc<crate::tunnel_dns::DnsDemux> {
        Arc::clone(&self.default_session.shared().dns_demux)
    }

    /// The shared cell carrying the assigned tunnel IPv4.
    // Used by the android-target FFI only (host builds see it dead).
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    #[cfg(feature = "dns")]
    pub(crate) fn primary_tunnel_ip(&self) -> Arc<std::sync::Mutex<Option<std::net::Ipv4Addr>>> {
        Arc::clone(&self.default_session.shared().primary_tunnel_ip)
    }

    /// The proxy plan, derived from the SAME source of truth as the FFI
    /// getter — `effective_dns_servers()` (the proxy must
    /// not re-parse raw config with its own rules). Legacy profiles (no
    /// dnsMode, non-empty list), mixed case and whitespace-padded
    /// entries therefore behave identically in the proxy, the FFI
    /// getter and the app notice.
    ///
    /// A custom mode whose list fell back (or that has not connected
    /// yet) plans `Server` — matching what `rvpnTunDnsCustomFellBack`
    /// reports to the app.
    #[cfg(feature = "dns")]
    pub fn dns_proxy_plan(&self) -> DnsProxyPlan {
        let pushed = self.current_pushed_dns();
        dns_proxy_plan_fn(
            self.config.dns_mode.as_deref(),
            &self.config.dns_servers,
            pushed.as_deref(),
        )
    }

    /// The server-pushed resolver list once the session has applied a
    /// VirtualIp (None before) — the same source `effective_dns_servers`
    /// reads.
    #[cfg(feature = "dns")]
    fn current_pushed_dns(&self) -> Option<Vec<std::net::IpAddr>> {
        self.default_session
            .get_tunnel_ip()
            .map(|_| self.default_session.get_dns_servers())
    }

    /// Get builtin bypass countries from config
    pub fn get_builtin_bypass_countries(&self) -> &[String] {
        &self.config.builtin_bypass_countries
    }

    /// Check if block ads is enabled in config
    pub fn is_block_ads_enabled(&self) -> bool {
        self.config.block_ads
    }

    /// Get bypass networks from config
    pub fn get_bypass_networks(&self) -> &[String] {
        &self.config.bypass_networks
    }

    /// Get identity key reference
    #[allow(dead_code)] // Used by the DNS proxy startup in android_tun_ffi.rs (dns feature)
    pub(crate) fn identity_key(&self) -> &IdentityKey {
        &self.shared.identity_key
    }

    /// Get server bundle reference (default session)
    #[allow(dead_code)] // Used by the DNS proxy startup in android_tun_ffi.rs (dns feature)
    pub(crate) fn server_bundle(&self) -> &X3DHPublicBundle {
        self.default_session.server_bundle()
    }

    /// Get server host (default session)
    pub fn server_host(&self) -> &str {
        self.default_session.server_host()
    }

    /// Get server port (default session)
    pub fn server_port(&self) -> u16 {
        self.default_session.server_port()
    }

    /// Get server path (default session)
    pub fn server_path(&self) -> &str {
        self.default_session.server_path()
    }

    /// Get TLS fingerprint
    pub fn tls_fingerprint(&self) -> TlsFingerprint {
        self.tls_fingerprint
    }

    /// Canonical `ik:1:<base32>` pin of the server this client was
    /// constructed against — read by the JNI wrapper for
    /// `rvpn_tun_get_server_identity()` after `Connected`.
    pub fn server_identity_pin(&self) -> String {
        self.default_session.server_identity_pin()
    }

    /// Canonical `ik:1:<base32>` pin of the named exit server, for per-exit
    /// TOFU pin capture. Returns `None` for unknown names.
    pub fn server_identity_pin_for(&self, name: &str) -> Option<String> {
        self.sessions.get(name).map(|s| s.server_identity_pin())
    }

    pub fn signed_x25519_seen_for(&self, name: &str) -> Option<bool> {
        self.sessions.get(name).map(|s| s.signed_x25519_seen())
    }

    #[allow(dead_code)] // Used by the DNS proxy startup in android_tun_ffi.rs (dns feature)
    pub(crate) fn default_security(&self) -> ServerSecurity {
        self.default_session.security()
    }

    /// The compiled multi-server router, if any (shared with the DNS layer).
    #[allow(dead_code)] // Used by the DNS proxy startup in android_tun_ffi.rs (dns feature)
    pub(crate) fn router(&self) -> Option<Arc<Router>> {
        self.router.clone()
    }

    /// The dynamic route map, if any (shared with the DNS layer).
    #[allow(dead_code)] // Used by the DNS proxy startup in android_tun_ffi.rs (dns feature)
    pub(crate) fn route_map(&self) -> Option<Arc<std::sync::Mutex<RouteMap>>> {
        self.route_map.clone()
    }

    /// Per-extra-exit connection and security info for the DNS layer's DoH pool.
    #[allow(dead_code)] // Used by the DNS proxy startup in android_tun_ffi.rs (dns feature)
    pub(crate) fn extra_session_dns_info(
        &self,
    ) -> Vec<(
        String,
        String,
        u16,
        String,
        X3DHPublicBundle,
        ServerSecurity,
    )> {
        self.sessions
            .iter()
            .filter(|(name, _)| name.as_str() != DEFAULT_SERVER_NAME)
            .map(|(name, s)| {
                (
                    name.clone(),
                    s.server_host().to_string(),
                    s.server_port(),
                    s.server_path().to_string(),
                    s.server_bundle().clone(),
                    s.security(),
                )
            })
            .collect()
    }

    /// Send a packet to the server (call this from Android)
    /// Android calls this to send packets to be relayed to the server
    pub async fn send_packet_to_server(&self, packet: Vec<u8>) -> Result<()> {
        match self.choose_exit(&packet) {
            None => self.default_session.send_packet_to_server(packet).await,
            Some(name) => {
                self.ensure_session_started(&name);
                match self.sessions.get(&name) {
                    Some(session) => session
                        .enqueue_uplink(packet)
                        .map_err(|e| anyhow::anyhow!("Failed to send packet: {}", e)),
                    None => self.default_session.send_packet_to_server(packet).await,
                }
            }
        }
    }

    /// DNS-uplink variant of send_packet_to_server: a custom-mode query
    /// must FAIL FAST (NotReady, which never marks the resolver) instead
    /// of stashing behind a session whose tunnel isn't up — a stashed
    /// query times out and demotes the resolver (gate low: the default
    /// uplink could stash when a resolver IP matched an exit IP rule).
    #[cfg(feature = "dns")]
    // Used by the android-target FFI only (host builds see it dead).
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    pub async fn send_dns_packet_to_server(&self, packet: Vec<u8>) -> Result<()> {
        let not_ready = || anyhow::Error::new(crate::tunnel_dns::QueryFailure::NotReady);
        match self.choose_exit(&packet) {
            None => {
                if self.default_session.get_tunnel_ip().is_none() {
                    return Err(not_ready());
                }
                self.default_session.send_packet_to_server(packet).await
            }
            Some(name) => {
                self.ensure_session_started(&name);
                match self.sessions.get(&name) {
                    Some(session) if session.get_tunnel_ip().is_some() => session
                        .enqueue_uplink(packet)
                        .map_err(|e| anyhow::anyhow!("Failed to send packet: {}", e)),
                    _ => Err(not_ready()),
                }
            }
        }
    }

    /// Non-blocking send for FFI hot path (avoids block_on deadlock)
    pub fn try_send_packet(
        &self,
        packet: Vec<u8>,
    ) -> Result<(), tokio::sync::mpsc::error::TrySendError<Vec<u8>>> {
        match self.choose_exit(&packet) {
            // Single-server fast path (router is None) and default-routed
            // packets take exactly today's path — no rewrite, no stash.
            None => self.default_session.try_send_packet(packet),
            Some(name) => {
                self.ensure_session_started(&name);
                match self.sessions.get(&name) {
                    Some(session) => session.enqueue_uplink(packet),
                    None => self.default_session.try_send_packet(packet),
                }
            }
        }
    }

    /// Decide which exit session an Android-originated packet should use.
    /// Returns `None` for the default exit (single-server configs, non-IPv4
    /// or unparseable packets, and anything no rule matches).
    fn choose_exit(&self, packet: &[u8]) -> Option<String> {
        choose_exit_name(self.router.as_deref(), self.route_map.as_deref(), packet)
    }

    /// The named (secondary) exit session, when configured. Custom-mode
    /// DNS uses it to resolve routed names through their own exit
    #[cfg(feature = "dns")]
    // Used by the android-target FFI only (host builds see it dead).
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    pub(crate) fn session_for_exit(&self, name: &str) -> Option<Arc<AndroidServerSession>> {
        self.sessions.get(name).cloned()
    }

    /// Start the named session's connect/reconnect loop if it isn't running
    /// yet (lazy start for secondary exits). Idempotent — `start()` guards
    /// with a compare-exchange; the early `is_started` check just avoids log
    /// noise. Called from the uplink demux on the first routed packet and
    /// from the DNS layer's pre-warm hook when a routed domain is resolved.
    pub fn ensure_session_started(&self, name: &str) {
        let Some(session) = self.sessions.get(name) else {
            return;
        };
        if session.is_started() {
            return;
        }
        tun_log!("[AndroidTun] Lazy-starting session for exit '{}'", name);
        session.set_reconnect_enabled(true);
        session.start();
    }

    /// Receive a packet from the server (call this from Android)
    /// Android calls this to receive packets that came from the server
    /// Non-blocking - returns None if no packet is available
    pub fn recv_packet_from_server(&self) -> Option<Vec<u8>> {
        let mut rx = self.to_swift_receiver.try_lock().ok()?;
        rx.try_recv().ok()
    }

    /// Any session still running: a stopped-but-not-destroyed client
    /// reports false, so a create reusing it gets a fresh runtime
    /// state.
    // Only referenced from android_tun_ffi (Android target); kept as
    // a public-in-crate API like its iOS sibling.
    #[allow(dead_code)]
    pub(crate) fn any_session_running(&self) -> bool {
        self.sessions.values().any(|s| s.is_started())
    }

    /// Consume the started-then-stopped state: true once per
    /// stop→start cycle, so the create path resets the runtime state
    /// exactly once and a report delivered after that reset survives
    /// the second create rvpnStart issues. A created-but-never-started
    /// client keeps any report delivered between create and start.
    // Only referenced from android_tun_ffi (Android target), like its
    // sibling above.
    #[allow(dead_code)]
    pub(crate) fn take_started_then_stopped(&self) -> bool {
        self.ever_started
            .swap(false, std::sync::atomic::Ordering::SeqCst)
            && !self.any_session_running()
    }

    /// Start the client (runs connect and relay in background).
    ///
    /// Starts the default session's reconnect loop; secondary sessions start
    /// lazily via `ensure_session_started` on the first routed packet.
    /// Idempotent — repeated calls are no-ops while the loop is running.
    pub fn start(self: &Arc<Self>) {
        self.default_session.start();
        // Only after the session's CAS won: a create landing between
        // the flag set and the loop actually running must not see
        // started-then-stopped.
        if self.default_session.is_started() {
            self.ever_started
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Stop the client (disables reconnection and tears down the relays).
    pub fn stop(&self) {
        // Fan out to every session: a lazy secondary loop must be silenced
        // too, not just the default.
        for session in self.sessions.values() {
            session.stop();
        }
    }

    /// Enable / disable the reconnect loop. FFI `rvpnTunStart` calls this with
    /// `true` before spawning `start()`.
    pub fn set_reconnect_enabled(&self, enabled: bool) {
        // Applies to every session: disabling on stop must silence lazy
        // secondary loops too; enabling on start is harmless for sessions
        // that haven't been started yet (the flag is only read by start()).
        for session in self.sessions.values() {
            session.set_reconnect_enabled(enabled);
        }
    }

    /// Check if reconnection is enabled
    pub fn is_reconnect_enabled(&self) -> bool {
        self.default_session.is_reconnect_enabled()
    }

    /// Set maximum reconnection attempts (0 = unlimited)
    #[allow(dead_code)] // JNI surface parity with iOS; no Kotlin caller yet.
    pub fn set_reconnect_max_attempts(&self, attempts: u32) {
        self.default_session.set_reconnect_max_attempts(attempts);
    }

    /// Set initial reconnection delay (ms)
    #[allow(dead_code)] // JNI surface parity with iOS; no Kotlin caller yet.
    pub fn set_reconnect_initial_delay_ms(&self, delay_ms: u64) {
        self.default_session
            .set_reconnect_initial_delay_ms(delay_ms);
    }

    /// Set maximum reconnection delay (ms)
    #[allow(dead_code)] // JNI surface parity with iOS; no Kotlin caller yet.
    pub fn set_reconnect_max_delay_ms(&self, delay_ms: u64) {
        self.default_session.set_reconnect_max_delay_ms(delay_ms);
    }

    /// Request a gentle reconnect without disabling the reconnect loop.
    ///
    /// Called from `rvpnNetworkChanged` when the Android NetworkCallback reports
    /// a network transition. A network change kills every open connection, so
    /// this nudges every session that has been started; each session has its
    /// own 5-second cooldown against reconnect storms from rapid
    /// NetworkCallback notifications during handoffs.
    pub fn request_reconnect(&self) {
        for session in self.sessions.values() {
            if session.is_started() {
                session.request_reconnect();
            }
        }
    }
}

/// Decide which named exit an Android-originated uplink packet should use.
///
/// Lookup order: (a) dynamic route map (unexpired DNS-learned entries),
/// (b) static CIDR rules via `router.choose_ip`, (c) `None` = default exit.
///
/// Returns `None` immediately when `router` is `None` (single-server config)
/// so the Play-Store-shipped fast path pays only one Option check — no packet
/// parsing at all. Non-IPv4 or unparseable packets also return `None`.
///
/// Free function (not a method) so the demux policy is unit-testable without
/// constructing an `AndroidTunClient` (which needs keys, bundles, and DNS).
/// Mirrors `choose_exit_name` in ios_tun.rs — keep the two in sync.
pub(crate) fn choose_exit_name(
    router: Option<&Router>,
    route_map: Option<&std::sync::Mutex<RouteMap>>,
    packet: &[u8],
) -> Option<String> {
    let router = router?;
    // IPv4 base header: version nibble + enough bytes for the dst address.
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let dst = IpAddr::V4(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ));

    // (a) Dynamic DNS-learned routes win over static CIDR rules: the exit
    // that resolved the domain knows the answer's addresses freshest.
    if let Some(route_map) = route_map {
        if let Some(name) = route_map.lock().unwrap().lookup(&dst) {
            return Some(name);
        }
    }

    // (b) Static CIDR rules.
    let chosen = router.choose_ip(dst);
    if chosen == DEFAULT_SERVER_NAME {
        None
    } else {
        Some(chosen.to_string())
    }
}

/// DNS choice per profile (public #66 Android parity, mirrors the
/// desktop client's resolve_dns_mode): "server" = the resolvers the
/// server advertises, "custom" = the user's own list. An explicit
/// unknown value falls back to "server" with a warning; a missing
/// value plus a non-empty list keeps the legacy custom behaviour.
/// What the DNS proxy should do (public #66): `Server` runs the DoH
/// /dns legs (default and per-exit); `Custom` answers Tunnel-decision
/// queries through the user's resolvers via the tunnel and never opens
/// /dns at all
#[cfg(feature = "dns")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsProxyPlan {
    Server,
    Custom(Vec<std::net::Ipv4Addr>),
}

/// The /dns legs a proxy plan starts : custom mode
/// starts NONE — not even per-exit — while server mode starts one per
/// secondary exit. Generic so the FFI passes its session-info tuples
/// through untouched.
// Used by android_tun_ffi (Android target only) and by unit tests; on a
// host android-direct-tun check nothing else references them.
#[cfg(all(feature = "dns", any(target_os = "android", test)))]
pub(crate) fn doh_legs_for_plan<T>(plan: &DnsProxyPlan, extra: Vec<T>) -> Vec<T> {
    match plan {
        DnsProxyPlan::Server => extra,
        DnsProxyPlan::Custom(_) => Vec::new(),
    }
}

/// The hostnames that must always resolve on the DIRECT path, in every
/// mode: the default server plus every secondary exit. A
/// reconnecting exit resolves its own hostname while its tunnel is
/// down; routing that through the tunnel deadlocks the reconnect.
// Used by android_tun_ffi (Android target only) and by unit tests.
#[cfg(all(feature = "dns", any(target_os = "android", test)))]
pub(crate) fn proxy_server_hostnames(server_host: &str, exit_hosts: Vec<String>) -> Vec<String> {
    let mut v = vec![server_host.to_string()];
    v.extend(exit_hosts);
    v
}

/// Plan computation (host-testable): the proxy consumes
/// `effective_dns_servers`, never raw config
#[cfg(feature = "dns")]
fn dns_proxy_plan_fn(
    dns_mode: Option<&str>,
    client_list: &[String],
    pushed: Option<&[std::net::IpAddr]>,
) -> DnsProxyPlan {
    let mode = resolve_dns_mode(dns_mode, client_list);
    if mode != DnsMode::Custom {
        return DnsProxyPlan::Server;
    }
    // `internal` only matters for the server-push filter; the custom
    // arm never consults it and a fell-back plan is Server either way.
    let (list, fell_back) = effective_dns_servers(client_list, pushed, &[], mode);
    if fell_back {
        return DnsProxyPlan::Server;
    }
    let resolvers: Vec<std::net::Ipv4Addr> = list
        .iter()
        .filter_map(|ip| match ip {
            std::net::IpAddr::V4(v4) => Some(*v4),
            std::net::IpAddr::V6(_) => None,
        })
        .collect();
    if resolvers.is_empty() {
        DnsProxyPlan::Server
    } else {
        DnsProxyPlan::Custom(resolvers)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnsMode {
    Server,
    Custom,
}

fn resolve_dns_mode(dns_mode: Option<&str>, client_list: &[String]) -> DnsMode {
    match dns_mode.map(str::to_ascii_lowercase) {
        Some(m) if m == "server" => DnsMode::Server,
        Some(m) if m == "custom" => DnsMode::Custom,
        Some(m) => {
            log::warn!("unknown dnsMode {:?}; using \"server\"", m);
            DnsMode::Server
        }
        None => {
            if client_list.is_empty() {
                DnsMode::Server
            } else {
                log::info!("dnsServers set without dnsMode; treating as dnsMode = \"custom\"");
                DnsMode::Custom
            }
        }
    }
}

/// At most this many resolvers are returned (desktop's cap).
const MAX_PUSHED_DNS: usize = 4;
/// Built-in fallback when neither the profile nor the push supplies a
/// resolver (the pre-#66 behaviour for an empty custom list).
const BUILTIN_DNS: [std::net::IpAddr; 2] = [
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
];

/// True when a v4 address is private (RFC1918) or CGNAT (100.64.0.0/10).
fn is_private_v4(v4: &std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 10
        || (o[0] == 172 && o[1] >= 16 && o[1] <= 31)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && o[1] >= 64 && o[1] <= 127)
}

/// Reserved v4 ranges a resolver can never live in (mirrors the desktop
/// client): broadcast, 240/4, 0/8, IETF protocol, benchmarking,
/// documentation.
fn is_reserved_v4(v4: &std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_broadcast()
        || o[0] >= 240
        || o[0] == 0
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (18..=19).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
}

/// Keep only usable pushed resolvers (mirrors the desktop client's
/// filter_pushed_dns): IP literals that are not loopback, link-local,
/// multicast, unspecified or reserved; private/CGNAT only when the
/// server validated the entry against an operator-opened internal range
/// and advertised it in `internal`. The tunnel is IPv4-only, so v6
/// entries are dropped. Deduped, capped at MAX_PUSHED_DNS.
fn filter_pushed_dns(
    pushed: &[std::net::IpAddr],
    internal: &[std::net::IpAddr],
) -> Vec<std::net::IpAddr> {
    let mut out: Vec<std::net::IpAddr> = Vec::new();
    for ip in pushed {
        let usable = match ip {
            std::net::IpAddr::V4(v4) => {
                if v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_unspecified()
                    || is_reserved_v4(v4)
                {
                    false
                } else {
                    !is_private_v4(v4) || internal.contains(ip)
                }
            }
            // v4-only tunnel: a v6 resolver is a dead address.
            std::net::IpAddr::V6(_) => false,
        };
        if usable && !out.contains(ip) {
            out.push(*ip); // dedupe before the cap (gate low, desktop parity)
        }
        if out.len() >= MAX_PUSHED_DNS {
            break;
        }
    }
    out
}

/// Effective DNS for the tunnel (mirrors the desktop client's
/// effective_dns_servers). Returns the list plus whether a requested
/// custom mode fell back to the built-in defaults.
///
/// `pushed` is None until the session has applied a VirtualIp: the
/// answer is then ([], false) so "not connected yet" never masquerades
/// as "server pushed nothing" and the app keeps waiting for the push
/// instead of setting built-in resolvers the profile did not choose
///
///
/// Custom mode note: a refused entry next to usable ones is DROPPED
/// silently here — the desktop client refuses to start instead, but
/// the app editor already refuses bad entries at save time (#179), so
/// this arm only re-derives a list the editor passed (
/// low).
fn effective_dns_servers(
    client: &[String],
    pushed: Option<&[std::net::IpAddr]>,
    internal: &[std::net::IpAddr],
    mode: DnsMode,
) -> (Vec<std::net::IpAddr>, bool) {
    match mode {
        DnsMode::Custom => {
            let client_parsed: Vec<std::net::IpAddr> = client
                .iter()
                .filter_map(|s| s.trim().parse().ok())
                .filter(|ip: &std::net::IpAddr| {
                    ip.is_ipv4() && custom_dns_entry_refused(ip).is_none()
                })
                .fold(Vec::new(), |mut acc, ip| {
                    if !acc.contains(&ip) && acc.len() < MAX_PUSHED_DNS {
                        acc.push(ip);
                    }
                    acc
                });
            if !client_parsed.is_empty() {
                log::info!("DNS source: custom list ({} servers)", client_parsed.len());
                return (client_parsed, false);
            }
            // Apple-consistent fallback : a custom list
            // with no usable entries falls back to the SERVER leg, and
            // the reported list is what the server advertised — not the
            // built-in defaults (the proxy's DoH path is what actually
            // serves DNS then; naming 1.1.1.1/8.8.8.8 would be a false
            // notice).
            log::warn!(
                "dnsMode = \"custom\" but dnsServers has no usable entries; using the server-advertised resolvers"
            );
            let Some(pushed) = pushed else {
                return (Vec::new(), false);
            };
            let filtered = filter_pushed_dns(pushed, internal);
            if filtered.is_empty() {
                // The push filtered to nothing: the server-mode answer
                // is the built-in defaults — say the same here so the
                // notice never reads "server DNS" with an empty list.
                return (BUILTIN_DNS.to_vec(), true);
            }
            (filtered, true)
        }
        DnsMode::Server => {
            let Some(pushed) = pushed else {
                // Not connected yet: wait for the push rather than
                // pretend the server supplied nothing.
                return (Vec::new(), false);
            };
            let filtered = filter_pushed_dns(pushed, internal);
            if !filtered.is_empty() {
                if filtered.len() != pushed.len() {
                    log::warn!(
                        "{} pushed DNS servers dropped (not usable literals, off-tunnel LAN, or over cap)",
                        pushed.len() - filtered.len()
                    );
                }
                log::info!("DNS source: server push ({} servers)", filtered.len());
                return (filtered, false);
            }
            log::info!("DNS source: built-in defaults (server push empty or unusable)");
            (BUILTIN_DNS.to_vec(), false)
        }
    }
}

/// A custom entry is refused (never used) when it is loopback,
/// link-local, multicast, unspecified, private/CGNAT or reserved —
/// such a resolver could only be reached off-tunnel, which the kill
/// switch forbids (desktop parity). Returns the refusal reason.
fn custom_dns_entry_refused(ip: &std::net::IpAddr) -> Option<&'static str> {
    match ip {
        std::net::IpAddr::V4(v4) => {
            if v4.is_loopback() {
                Some("a loopback address")
            } else if v4.is_link_local() {
                Some("a link-local address")
            } else if v4.is_multicast() {
                Some("a multicast address")
            } else if v4.is_unspecified() {
                Some("an unspecified address")
            } else if is_private_v4(v4) {
                Some("a private/LAN address")
            } else if is_reserved_v4(v4) {
                Some("a reserved address")
            } else {
                None
            }
        }
        std::net::IpAddr::V6(_) => None, // dropped as unusable by the caller
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tun_client_state_from_i32() {
        assert_eq!(TunClientState::from(0), TunClientState::Init);
        assert_eq!(TunClientState::from(1), TunClientState::Connecting);
        assert_eq!(TunClientState::from(2), TunClientState::IpAssigned);
        assert_eq!(TunClientState::from(3), TunClientState::Connected);
        assert_eq!(TunClientState::from(4), TunClientState::Error);
        assert_eq!(TunClientState::from(5), TunClientState::Terminal);
        // Unknown values must fail closed (Terminal), never collapse to a
        // retryable Error — Kotlin tears the service down only on Terminal.
        assert_eq!(TunClientState::from(99), TunClientState::Terminal);
        assert_eq!(TunClientState::from(-1), TunClientState::Terminal);
    }

    #[test]
    fn test_parse_server_url() {
        let (host, port, path) =
            AndroidTunClient::parse_server_url("wss://test.example.com:443/api/v1/ws").unwrap();
        assert_eq!(host, "test.example.com");
        assert_eq!(port, 443);
        assert_eq!(path, "/api/v1/ws");

        let (host, port, path) =
            AndroidTunClient::parse_server_url("wss://test.example.com:443/api/v1/ws/").unwrap();
        assert_eq!(host, "test.example.com");
        assert_eq!(port, 443);
        assert_eq!(path, "/api/v1/ws/");
    }

    fn extra_entry(name: &str) -> MobileServerEntry {
        MobileServerEntry {
            name: name.to_string(),
            address: "wss://127.0.0.1:443/connect".to_string(),
            prekey_bundle_path: "/nonexistent/bundle.json".to_string(),
            server_identity_pin: None,
            signed_x25519_seen: false,
            sni_hostname: None,
        }
    }

    #[test]
    fn test_validate_extra_server_names() {
        // Valid: distinct, non-reserved names.
        assert!(AndroidTunClient::validate_extra_server_names(&[
            extra_entry("sg"),
            extra_entry("us")
        ])
        .is_ok());

        // Reserved name rejected.
        let err = AndroidTunClient::validate_extra_server_names(&[extra_entry("default")])
            .unwrap_err()
            .to_string();
        assert!(err.contains("reserved"), "unexpected error: {}", err);

        // Duplicates rejected.
        let err =
            AndroidTunClient::validate_extra_server_names(&[extra_entry("sg"), extra_entry("sg")])
                .unwrap_err()
                .to_string();
        assert!(err.contains("duplicate"), "unexpected error: {}", err);

        // Empty name rejected.
        let err = AndroidTunClient::validate_extra_server_names(&[extra_entry("")])
            .unwrap_err()
            .to_string();
        assert!(err.contains("empty"), "unexpected error: {}", err);
    }

    /// Minimal IPv4 packet (header only) with the given dst address.
    fn v4_packet(dst: Ipv4Addr) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[16..20].copy_from_slice(&dst.octets());
        p
    }

    fn test_router() -> Router {
        let mut routing: HashMap<String, rvpn_split_tunnel::RoutingRule> = HashMap::new();
        routing.insert(
            "sg".to_string(),
            rvpn_split_tunnel::RoutingRule {
                domains: vec!["routed.example.com".to_string()],
                ips: vec!["8.8.8.0/24".to_string()],
            },
        );
        Router::build(&[DEFAULT_SERVER_NAME, "sg"], &routing).unwrap()
    }

    #[test]
    fn test_choose_exit_name_fast_path() {
        // No router (single-server): always default, even for a packet that
        // would match a rule — this is the zero-overhead Play Store path.
        let packet = v4_packet(Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(choose_exit_name(None, None, &packet), None);

        // Non-IPv4 and truncated packets go to default.
        let router = test_router();
        let route_map = std::sync::Mutex::new(RouteMap::new());
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        assert_eq!(choose_exit_name(Some(&router), Some(&route_map), &v6), None);
        assert_eq!(
            choose_exit_name(Some(&router), Some(&route_map), &packet[..10]),
            None
        );
    }

    #[test]
    fn test_choose_exit_name_static_rule() {
        let router = test_router();
        let route_map = std::sync::Mutex::new(RouteMap::new());
        // Static CIDR rule match.
        assert_eq!(
            choose_exit_name(
                Some(&router),
                Some(&route_map),
                &v4_packet(Ipv4Addr::new(8, 8, 8, 8))
            )
            .as_deref(),
            Some("sg")
        );
        // No match → default.
        assert_eq!(
            choose_exit_name(
                Some(&router),
                Some(&route_map),
                &v4_packet(Ipv4Addr::new(9, 9, 9, 9))
            ),
            None
        );
    }

    #[test]
    fn test_choose_exit_name_dynamic_overrides_static() {
        let router = test_router();
        let route_map = std::sync::Mutex::new(RouteMap::new());
        let dst = Ipv4Addr::new(8, 8, 8, 8);
        // A DNS-learned route to a different exit beats the static CIDR rule.
        route_map.lock().unwrap().insert(
            IpAddr::V4(dst),
            "hk",
            std::time::Duration::from_secs(300),
        );
        assert_eq!(
            choose_exit_name(Some(&router), Some(&route_map), &v4_packet(dst)).as_deref(),
            Some("hk")
        );
    }

    #[test]
    fn test_choose_exit_name_expired_dynamic_falls_through() {
        let router = test_router();
        let route_map = std::sync::Mutex::new(RouteMap::new());
        let dst = Ipv4Addr::new(8, 8, 8, 8);
        route_map
            .lock()
            .unwrap()
            .insert(IpAddr::V4(dst), "hk", std::time::Duration::from_secs(0));
        // Expired dynamic entry → static rule decides.
        assert_eq!(
            choose_exit_name(Some(&router), Some(&route_map), &v4_packet(dst)).as_deref(),
            Some("sg")
        );
        // And with no static match, an expired entry falls back to default.
        let other = Ipv4Addr::new(1, 2, 3, 4);
        route_map.lock().unwrap().insert(
            IpAddr::V4(other),
            "hk",
            std::time::Duration::from_secs(0),
        );
        assert_eq!(
            choose_exit_name(Some(&router), Some(&route_map), &v4_packet(other)),
            None
        );
    }

    #[test]
    fn resolve_dns_mode_explicit_and_legacy() {
        use super::{resolve_dns_mode, DnsMode};
        assert_eq!(resolve_dns_mode(Some("server"), &[]), DnsMode::Server);
        assert_eq!(resolve_dns_mode(Some("custom"), &[]), DnsMode::Custom);
        // Case-insensitive, desktop parity.
        assert_eq!(resolve_dns_mode(Some("Custom"), &[]), DnsMode::Custom);
        // Unknown explicit value warns and falls back to server.
        assert_eq!(
            resolve_dns_mode(Some("bogus"), &["9.9.9.9".to_string()]),
            DnsMode::Server
        );
        // Legacy: no mode + a list implies custom; no mode + no list is server.
        assert_eq!(
            resolve_dns_mode(None, &["9.9.9.9".to_string()]),
            DnsMode::Custom
        );
        assert_eq!(resolve_dns_mode(None, &[]), DnsMode::Server);
    }

    /// pins: the proxy plan derives from
    /// effective_dns_servers, so legacy profiles, mixed case and
    /// whitespace match the FFI getter and the app notice exactly.
    #[test]
    fn dns_proxy_plan_matches_effective_dns_servers() {
        use super::{dns_proxy_plan_fn, DnsProxyPlan};
        use std::net::{IpAddr, Ipv4Addr};
        let pushed: &[IpAddr] = &[
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 10)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)),
        ];
        // Server mode, explicit: DoH legs, whatever the list says.
        assert_eq!(
            dns_proxy_plan_fn(Some("server"), &["9.9.9.9".to_string()], Some(pushed)),
            DnsProxyPlan::Server
        );
        // Explicit custom with a usable list: the tunnel plan.
        assert_eq!(
            dns_proxy_plan_fn(Some("custom"), &["9.9.9.9".to_string()], Some(pushed)),
            DnsProxyPlan::Custom(vec![Ipv4Addr::new(9, 9, 9, 9)])
        );
        // Legacy profile (no mode, non-empty list):
        // the proxy must take the SAME list the app is told about.
        assert_eq!(
            dns_proxy_plan_fn(None, &["9.9.9.9".to_string()], Some(pushed)),
            DnsProxyPlan::Custom(vec![Ipv4Addr::new(9, 9, 9, 9)])
        );
        // Mixed case.
        assert_eq!(
            dns_proxy_plan_fn(Some("Custom"), &["9.9.9.9".to_string()], Some(pushed)),
            DnsProxyPlan::Custom(vec![Ipv4Addr::new(9, 9, 9, 9)])
        );
        // Whitespace-padded entry parses (the old arm didn't trim).
        assert_eq!(
            dns_proxy_plan_fn(Some("custom"), &["  9.9.9.9 ".to_string()], Some(pushed)),
            DnsProxyPlan::Custom(vec![Ipv4Addr::new(9, 9, 9, 9)])
        );
        // All-refused list: fell back, so the plan is Server (DoH) —
        // agreeing with rvpnTunDnsCustomFellBack.
        assert_eq!(
            dns_proxy_plan_fn(Some("custom"), &["10.0.0.1".to_string()], Some(pushed)),
            DnsProxyPlan::Server
        );
        // Not connected yet (no push): the custom arm doesn't need the
        // push — the user's own list stands on its own, so Custom (the
        // proxy only starts after VirtualIp anyway).
        assert_eq!(
            dns_proxy_plan_fn(Some("custom"), &["9.9.9.9".to_string()], None),
            DnsProxyPlan::Custom(vec![Ipv4Addr::new(9, 9, 9, 9)])
        );
    }

    /// custom mode starts NO /dns legs (default or
    /// per-exit), but the exit hostnames stay on the direct path in
    /// every mode — a reconnecting exit resolves its own name while its
    /// tunnel is down.
    #[test]
    fn custom_mode_starts_no_doh_legs_but_keeps_exit_hostnames() {
        use super::{doh_legs_for_plan, proxy_server_hostnames, DnsProxyPlan};
        use std::net::Ipv4Addr;
        let legs = vec!["sg".to_string(), "jp".to_string()];
        assert_eq!(
            doh_legs_for_plan(&DnsProxyPlan::Server, legs.clone()),
            legs,
            "server mode starts a /dns leg per exit"
        );
        assert!(
            doh_legs_for_plan(
                &DnsProxyPlan::Custom(vec![Ipv4Addr::new(9, 9, 9, 9)]),
                legs.clone()
            )
            .is_empty(),
            "custom mode starts no /dns legs at all"
        );
        assert_eq!(
            proxy_server_hostnames("s.example.com", vec!["sg.example.com".to_string()]),
            vec!["s.example.com".to_string(), "sg.example.com".to_string()],
            "exit hostnames bypass the tunnel in every mode"
        );
    }

    /// pins: a custom list with no usable entries falls
    /// back to the SERVER-ADVERTISED resolvers (Apple parity), flagged
    /// — not to the built-in defaults.
    #[test]
    fn custom_fallback_reports_server_advertised_not_builtin() {
        use super::{effective_dns_servers, DnsMode};
        use std::net::{IpAddr, Ipv4Addr};
        let pushed: &[IpAddr] = &[IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4))];
        let (list, fell_back) = effective_dns_servers(
            &["10.0.0.1".to_string()],
            Some(pushed),
            &[],
            DnsMode::Custom,
        );
        assert!(fell_back, "unusable custom list flags the fallback");
        assert_eq!(
            list,
            vec![IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4))],
            "the notice names the server-advertised resolvers, not 1.1.1.1/8.8.8.8"
        );
        // No push yet: not a fallback verdict, just "wait".
        let (list, fell_back) =
            effective_dns_servers(&["10.0.0.1".to_string()], None, &[], DnsMode::Custom);
        assert!(list.is_empty() && !fell_back);
        // fell back AND the push filters to nothing (all
        // private/off-tunnel) -> the server-mode answer (built-in
        // defaults), still flagged — never "server DNS" with an empty
        // list.
        let pushed_priv = ["10.200.0.53".parse().unwrap()];
        let (list, fell_back) = effective_dns_servers(
            &["10.0.0.1".to_string()],
            Some(&pushed_priv),
            &[],
            DnsMode::Custom,
        );
        assert!(fell_back);
        assert_eq!(list, BUILTIN_DNS.to_vec());
    }

    #[test]
    fn effective_dns_custom_falls_back_only_when_nothing_usable() {
        use super::{effective_dns_servers, DnsMode};
        let v4 = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        // Usable custom list: returned as-is, no fallback.
        let (got, fell) = effective_dns_servers(
            &["9.9.9.9".to_string(), "1.1.1.1".to_string()],
            None,
            &[],
            DnsMode::Custom,
        );
        assert_eq!(got, vec![v4("9.9.9.9"), v4("1.1.1.1")]);
        assert!(!fell);
        // Custom list with only refused entries (private, loopback):
        // the SERVER-ADVERTISED list and the fallback flag set
        // (Apple-consistent — not the built-in defaults).
        let pushed = [v4("8.8.4.4")];
        let (got, fell) = effective_dns_servers(
            &["192.168.1.1".to_string(), "127.0.0.1".to_string()],
            Some(&pushed),
            &[],
            DnsMode::Custom,
        );
        assert_eq!(got, vec![v4("8.8.4.4")]);
        assert!(fell);
        // Same shape but not connected yet: no verdict, no fallback
        // flag (the app keeps waiting for the push).
        let (got, fell) =
            effective_dns_servers(&["192.168.1.1".to_string()], None, &[], DnsMode::Custom);
        assert!(got.is_empty());
        assert!(!fell);
        // Unparseable and IPv6 entries are dropped as unusable; a refused
        // private entry must never leak into the result.
        let (got, fell) = effective_dns_servers(
            &[
                "junk".to_string(),
                "2001:4860:4860::8888".to_string(),
                "10.0.0.1".to_string(),
                "8.8.4.4".to_string(),
            ],
            None,
            &[],
            DnsMode::Custom,
        );
        assert_eq!(got, vec![v4("8.8.4.4")]);
        assert!(!fell);
    }

    #[test]
    fn effective_dns_server_mode_waits_for_the_push() {
        use super::{effective_dns_servers, DnsMode, BUILTIN_DNS};
        let v4 = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        // No VirtualIp yet (None push): empty answer, no fallback flag —
        // the app waits instead of building resolvers from the built-in
        // defaults
        let (got, fell) = effective_dns_servers(&[], None, &[], DnsMode::Server);
        assert!(got.is_empty());
        assert!(!fell);
        // Public pushed entries pass; a private entry passes ONLY when
        // the server advertised it as internal; loopback never passes.
        let pushed = vec![v4("1.0.0.1"), v4("10.0.0.5"), v4("127.0.0.1")];
        let internal = vec![v4("10.0.0.5")];
        let (got, fell) = effective_dns_servers(&[], Some(&pushed), &internal, DnsMode::Server);
        assert_eq!(got, vec![v4("1.0.0.1"), v4("10.0.0.5")]);
        assert!(!fell);
        // Empty / all-unusable push: built-in defaults WITHOUT the
        // custom-fallback flag (server-mode builtin is the norm).
        let (got, fell) = effective_dns_servers(&[], Some(&[]), &[], DnsMode::Server);
        assert_eq!(got, BUILTIN_DNS.to_vec());
        assert!(!fell);
        let (got, _) = effective_dns_servers(&[], Some(&[v4("192.168.1.1")]), &[], DnsMode::Server);
        assert_eq!(got, BUILTIN_DNS.to_vec());
    }

    #[test]
    fn filter_pushed_dns_dedupes_before_cap() {
        use super::{filter_pushed_dns, MAX_PUSHED_DNS};
        let v4 = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let pushed: Vec<std::net::IpAddr> = (0..MAX_PUSHED_DNS + 2)
            .map(|i| v4(&format!("8.8.{}.{}", i, i)))
            .collect();
        let dup = vec![v4("8.8.0.0")];
        let mut combined = dup.clone();
        combined.extend(pushed.iter().cloned());
        let out = filter_pushed_dns(&combined, &[]);
        // The duplicate is removed before the cap, so the first
        // MAX_PUSHED_DNS unique entries survive.
        assert_eq!(out.len(), MAX_PUSHED_DNS);
        assert_eq!(out[0], v4("8.8.0.0"));
        assert!(out.windows(2).all(|w| w[0] != w[1]));
    }
}
