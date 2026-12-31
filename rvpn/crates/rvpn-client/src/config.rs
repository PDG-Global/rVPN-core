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

//! Client configuration

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::Context as _;

use serde::{Deserialize, Serialize};

#[cfg(target_os = "android")]
use crate::tls_fingerprint_stub::TlsFingerprint;
#[cfg(not(target_os = "android"))]
use rvpn_tls::TlsFingerprint;

/// Main client configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    /// Server WebSocket address
    #[serde(default = "default_server_address")]
    pub server_address: String,

    /// TLS SNI hostname
    #[serde(default)]
    pub sni_hostname: Option<String>,

    /// Path to identity key file
    #[serde(default = "default_identity_key_file")]
    pub identity_key_file: PathBuf,

    /// Server public key for authentication
    #[serde(default)]
    pub server_public_key: Option<String>,

    /// Path to server prekey bundle JSON file
    #[serde(default)]
    pub prekey_bundle: Option<PathBuf>,

    /// SOCKS5 proxy configuration
    #[serde(default)]
    pub socks5: Socks5Config,

    /// TUN device configuration
    #[serde(default)]
    pub tun: TunConfig,

    /// Performance settings
    #[serde(default)]
    pub performance: PerformanceConfig,

    /// Split tunnel configuration
    #[serde(default)]
    pub split_tunnel: SplitTunnelConfig,

    /// Network configuration
    #[serde(default)]
    pub network: NetworkConfig,

    /// Server identity verification configuration
    #[serde(default)]
    pub server_identity: ServerIdentityConfig,

    /// HTTP/HTTPS proxy configuration
    #[serde(default)]
    pub http_proxy: HttpProxyConfig,

    /// DNS proxy configuration (for SOCKS5 mode — routes DNS through the tunnel)
    #[serde(default)]
    pub dns_proxy: DnsProxyConfig,

    /// Stats dashboard configuration (localhost HTTP listener)
    #[serde(default)]
    pub dashboard: DashboardConfig,

    /// Health watchdog: detects a connected-but-degraded tunnel and
    /// escalates (cold reconnect, then evidence capture + guardian-assisted
    /// restart). Default off; see watchdog.rs.
    #[serde(default)]
    pub watchdog: crate::watchdog::WatchdogConfig,

    /// TLS fingerprint configuration for DPI resistance
    /// Set to "chrome", "firefox", "safari", "ios", "android", "edge", or "none"
    #[serde(default = "default_tls_fingerprint")]
    pub tls_fingerprint: TlsFingerprint,

    /// Data directory for writable files (stats, known_hosts, etc.)
    /// Defaults to platform-specific data directory:
    /// - Linux: ~/.local/share/rvpn/
    /// - macOS: ~/Library/Application Support/rvpn/
    /// - Windows: %APPDATA%/rvpn/
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,

    /// Additional named servers for multi-server routing (SOCKS5 mode only).
    /// The top-level `server_address` + `prekey_bundle` form the implicit
    /// `"default"` server; entries here add more. Each `[[server]]` block
    /// becomes a routing target keyed by `name`.
    #[serde(default, rename = "server")]
    pub extra_servers: Vec<ServerEntry>,

    /// Per-server routing rules. Keyed by server `name`. Domains match the
    /// SOCKS5 request hostname (exact host, `*.parent`, or bare parent).
    /// IPs match either a literal IPv4/IPv6 target or a CIDR.
    /// If no rule matches, traffic goes to the default server.
    #[serde(default)]
    pub routing: HashMap<String, RoutingRule>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server_address: "wss://localhost:443/api/v1/ws".to_string(),
            sni_hostname: None,
            identity_key_file: PathBuf::from("identity.key"),
            server_public_key: None,
            prekey_bundle: None,
            socks5: Socks5Config::default(),
            tun: TunConfig::default(),
            performance: PerformanceConfig::default(),
            split_tunnel: SplitTunnelConfig::default(),
            network: NetworkConfig::default(),
            server_identity: ServerIdentityConfig::default(),
            http_proxy: HttpProxyConfig::default(),
            dns_proxy: DnsProxyConfig::default(),
            dashboard: DashboardConfig::default(),
            watchdog: crate::watchdog::WatchdogConfig::default(),
            tls_fingerprint: TlsFingerprint::default(),
            data_dir: default_data_dir(),
            extra_servers: Vec::new(),
            routing: HashMap::new(),
        }
    }
}

/// Additional server for multi-server routing.
///
/// The top-level `server_address` + `prekey_bundle` fields form the implicit
/// `"default"` server; every `[[server]]` block adds another routing target.
/// The client's `identity_key_file` is shared across all servers (SSH-model
/// — one client key, many hosts).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerEntry {
    /// Symbolic name used in `[routing.<name>]` sections.
    /// Must be unique and cannot be `"default"`.
    pub name: String,

    /// WebSocket address (e.g. `wss://sg.example.com`).
    pub address: String,

    /// TLS SNI hostname (optional; defaults to the URL host).
    #[serde(default)]
    pub sni_hostname: Option<String>,

    /// Path to this server's X3DH prekey bundle JSON.
    pub prekey_bundle: PathBuf,

    /// Optional pinned identity fingerprint (`ik:1:...`).
    /// If unset, this server uses the top-level `[server_identity]` settings
    /// (TOFU by default).
    #[serde(default)]
    pub fingerprint: Option<String>,
}

/// Routing rules that steer specific hostnames or IPs to a named server.
/// The type lives in `rvpn-split-tunnel` so the mobile crate shares it;
/// re-exported here to keep the CLI config API unchanged.
pub use rvpn_split_tunnel::RoutingRule;

impl ClientConfig {
    /// Load configuration from file.
    ///
    /// Relative file paths that the file itself sets are resolved beside the
    /// configuration file. Paths left to their serde defaults (for example
    /// `identity_key_file` and `server_identity.known_hosts_file`) are not
    /// rewritten and keep resolving against the working directory.
    ///
    /// Loading fails if a written relative path to existing state (identity
    /// key, data directory, known-hosts pin store) is missing beside the
    /// configuration file but present in the working directory, where
    /// earlier releases looked for it.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        Self::load_from(path, std::env::current_dir().ok().as_deref())
    }

    /// [`Self::load`] with the working directory passed in (`None` if it
    /// cannot be read, which skips the moved-file check).
    fn load_from(path: &Path, cwd: Option<&Path>) -> anyhow::Result<Self> {
        let path = std::path::absolute(path)?;
        let content = std::fs::read_to_string(&path)
            .with_context(|| format!("Failed to read client configuration: {}", path.display()))?;
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");

        let (mut config, document): (Self, serde_json::Value) = match ext {
            "toml" => (
                toml::from_str(&content)?,
                serde_json::to_value(toml::from_str::<toml::Value>(&content)?)?,
            ),
            "json" => (
                serde_json::from_str(&content)?,
                serde_json::from_str(&content)?,
            ),
            _ => anyhow::bail!("Unsupported config format: {}", ext),
        };
        let base = path
            .parent()
            .context("Configuration path has no parent directory")?;
        config.resolve_written_paths(&document, base, cwd)?;
        Ok(config)
    }

    /// Anchor the relative paths written in `document` to `base`.
    fn resolve_written_paths(
        &mut self,
        document: &serde_json::Value,
        base: &Path,
        cwd: Option<&Path>,
    ) -> anyhow::Result<()> {
        // These fields have non-empty serde defaults, so only rewrite them
        // when the key is present in the file. Moving a defaulted path would
        // relocate existing state on upgrade (a missing known-hosts file
        // silently re-pins the server on the next connection). All three
        // name existing state, so a written one is also checked for having
        // been left behind in the working directory.
        let defaulted: [(&[&str], &mut PathBuf); 3] = [
            (&["identity_key_file"], &mut self.identity_key_file),
            (&["data_dir"], &mut self.data_dir),
            (
                &["server_identity", "known_hosts_file"],
                &mut self.server_identity.known_hosts_file,
            ),
        ];
        for (keys, file) in defaulted {
            if is_written(document, keys) {
                refuse_state_left_in_cwd(&keys.join("."), file, base, cwd)?;
                resolve_in_place(file, base);
            }
        }
        // These default to unset (or are required), so a value can only
        // have come from the file.
        let split = &mut self.split_tunnel;
        for file in [
            self.prekey_bundle.as_mut(),
            split.bypass_networks_file.as_mut(),
            split.bypass_domains_file.as_mut(),
            split.tunnel_networks_file.as_mut(),
            split.tunnel_domains_file.as_mut(),
            split.ad_block_file.as_mut(),
            split.country_ips_file.as_mut(),
        ]
        .into_iter()
        .flatten()
        .chain(self.extra_servers.iter_mut().map(|s| &mut s.prekey_bundle))
        {
            resolve_in_place(file, base);
        }
        Ok(())
    }
}

/// Whether the parsed configuration document sets the nested key `keys`.
fn is_written(document: &serde_json::Value, keys: &[&str]) -> bool {
    keys.iter()
        .try_fold(document, |value, key| value.get(key))
        .is_some()
}

/// Refuse a written relative path to existing state that now resolves to a
/// missing file beside the configuration while the same relative path still
/// exists in the working directory (where earlier releases resolved it).
/// Loading anyway would start from empty state, which for the known-hosts
/// file means silently re-pinning the server.
fn refuse_state_left_in_cwd(
    key: &str,
    path: &Path,
    base: &Path,
    cwd: Option<&Path>,
) -> anyhow::Result<()> {
    let Some(cwd) = cwd else { return Ok(()) };
    if path.is_absolute() {
        return Ok(());
    }
    let beside = base.join(path);
    let old = cwd.join(path);
    if beside != old && !beside.exists() && old.exists() {
        anyhow::bail!(
            "`{key}` is the relative path {path:?}, which now resolves beside the \
             configuration file to {beside:?}. That does not exist, but {old:?} in \
             the working directory does. Move it to {beside:?} or write its absolute \
             path in the configuration."
        );
    }
    Ok(())
}

/// Join a relative path (including `./` and `../`) onto `base` without
/// requiring the destination to exist. Absolute paths are left unchanged.
fn resolve_in_place(path: &mut PathBuf, base: &Path) {
    if path.is_relative() {
        *path = base.join(&*path);
    }
}

fn default_server_address() -> String {
    "wss://localhost:443/api/v1/ws".to_string()
}

fn default_identity_key_file() -> PathBuf {
    PathBuf::from("identity.key")
}

/// SOCKS5 tunnel mode.
///
/// - `Legacy`: each SOCKS5 flow opens its own WebSocket + X3DH handshake
///   (`stream_relay.rs`). Many short-lived connections, mirrors Brook.
/// - `Multiplex`: all flows share a single WebSocket (`socks5_tunnel.rs`).
/// - `Pooled`: a per-exit pool of multiplexed WebSocket tunnels
///   (`tunnel_pool.rs`); flows are striped least-loaded across the pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Socks5Mode {
    /// Per-flow WebSocket connections (default).
    Legacy,
    /// Single shared multiplexed WebSocket.
    Multiplex,
    /// Per-exit pool of multiplexed WebSockets with least-loaded striping.
    Pooled,
}

/// SOCKS5 proxy configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Socks5Config {
    /// Listen address for SOCKS5 server
    #[serde(default = "default_socks5_listen")]
    pub listen_address: String,

    /// Enable UDP associate
    #[serde(default = "default_true")]
    pub udp_associate: bool,

    /// Authentication required
    #[serde(default)]
    pub auth_enabled: bool,

    /// Username for authentication
    #[serde(default)]
    pub auth_username: Option<String>,

    /// Password for authentication
    #[serde(default)]
    pub auth_password: Option<String>,

    /// Use multiplexed single-WebSocket connection.
    /// When true, all SOCKS5 flows share one WebSocket with one DoubleRatchet.
    /// When false, each SOCKS5 flow opens a separate WebSocket (default, recommended).
    ///
    /// Non-multiplexed mode (false) is recommended because multiplexed binary traffic
    /// over a single long-lived connection is a distinctive pattern that traffic
    /// classifiers can detect. Non-multiplexed mode mirrors the traffic pattern of
    /// standard tools like Brook — many short-lived WebSocket connections, each carrying
    /// a single request — which blends in with normal HTTPS browsing.
    ///
    /// Deprecated compat alias for `mode`: `multiplex = true` maps to
    /// `mode = "multiplex"` unless `mode` is explicitly set (mode wins).
    #[serde(default)]
    pub multiplex: bool,

    /// Tunnel mode: "legacy" | "multiplex" | "pooled".
    /// When unset, derived from the `multiplex` compat flag (default "legacy").
    #[serde(default)]
    pub mode: Option<Socks5Mode>,

    /// WebSocket path for multiplexed connections.
    /// When empty (default), derived from server URL as `{server_path}/mux`.
    #[serde(default)]
    pub mux_path: String,

    /// Target number of live multiplexed tunnels per exit server (pooled mode).
    #[serde(default = "default_pool_size")]
    pub pool_size: usize,

    /// Hard ceiling on live tunnels per exit under load (pooled mode).
    #[serde(default = "default_pool_max")]
    pub pool_max: usize,

    /// Soft cap on active flows per pooled tunnel. When all tunnels are at
    /// cap the pool grows toward `pool_max`; flows may briefly exceed the cap.
    #[serde(default = "default_max_flows_per_conn")]
    pub max_flows_per_conn: usize,

    /// Rotate (drain + replace) a pooled tunnel after this many seconds.
    /// Jittered ±`rotation_jitter` per tunnel at creation.
    #[serde(default = "default_rotate_after_secs")]
    pub rotate_after_secs: u64,

    /// Rotate a pooled tunnel after this many megabytes relayed (both
    /// directions). Jittered ±`rotation_jitter` per tunnel at creation.
    #[serde(default = "default_rotate_after_mb")]
    pub rotate_after_mb: u64,

    /// Rotation jitter fraction (0.0–0.5). A metronome rotation schedule is
    /// itself a traffic pattern, so thresholds are randomized per tunnel.
    #[serde(default = "default_rotation_jitter")]
    pub rotation_jitter: f64,
}

impl Socks5Config {
    /// Effective tunnel mode: explicit `mode` wins; otherwise the legacy
    /// `multiplex` bool maps to Multiplex/Legacy.
    pub fn effective_mode(&self) -> Socks5Mode {
        match (self.mode, self.multiplex) {
            (Some(m), _) => m,
            (None, true) => Socks5Mode::Multiplex,
            (None, false) => Socks5Mode::Legacy,
        }
    }

    /// Validate pooled-mode knobs. Returns a config error on inconsistent
    /// values rather than silently clamping.
    pub fn validate_pool(&self) -> anyhow::Result<()> {
        if self.pool_size == 0 {
            anyhow::bail!("socks5.pool_size must be at least 1");
        }
        if self.pool_max < self.pool_size {
            anyhow::bail!(
                "socks5.pool_max ({}) must be >= socks5.pool_size ({})",
                self.pool_max,
                self.pool_size
            );
        }
        if self.max_flows_per_conn == 0 {
            anyhow::bail!("socks5.max_flows_per_conn must be at least 1");
        }
        if self.rotate_after_secs < 60 {
            anyhow::bail!(
                "socks5.rotate_after_secs ({}) must be at least 60",
                self.rotate_after_secs
            );
        }
        if self.rotate_after_mb < 16 {
            anyhow::bail!(
                "socks5.rotate_after_mb ({}) must be at least 16",
                self.rotate_after_mb
            );
        }
        if !(0.0..=0.5).contains(&self.rotation_jitter) {
            anyhow::bail!(
                "socks5.rotation_jitter ({}) must be between 0.0 and 0.5",
                self.rotation_jitter
            );
        }
        Ok(())
    }
}

impl Default for Socks5Config {
    fn default() -> Self {
        Self {
            listen_address: "127.0.0.1:1080".to_string(),
            udp_associate: true,
            auth_enabled: false,
            auth_username: None,
            auth_password: None,
            multiplex: false,
            mode: None,
            mux_path: String::new(),
            pool_size: default_pool_size(),
            pool_max: default_pool_max(),
            max_flows_per_conn: default_max_flows_per_conn(),
            rotate_after_secs: default_rotate_after_secs(),
            rotate_after_mb: default_rotate_after_mb(),
            rotation_jitter: default_rotation_jitter(),
        }
    }
}

fn default_pool_size() -> usize {
    4
}

fn default_pool_max() -> usize {
    8
}

fn default_max_flows_per_conn() -> usize {
    64
}

fn default_rotate_after_secs() -> u64 {
    600
}

fn default_rotate_after_mb() -> u64 {
    256
}

fn default_rotation_jitter() -> f64 {
    0.2
}

fn default_socks5_listen() -> String {
    "127.0.0.1:1080".to_string()
}

fn default_true() -> bool {
    true
}

/// HTTP/HTTPS proxy configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpProxyConfig {
    /// Enable HTTP proxy
    #[serde(default)]
    pub enabled: bool,

    /// Listen address for HTTP proxy server
    #[serde(default = "default_http_proxy_listen")]
    pub listen_address: String,

    /// Basic auth required
    #[serde(default)]
    pub auth_enabled: bool,

    /// Username for Basic auth
    #[serde(default)]
    pub auth_username: Option<String>,

    /// Password for Basic auth
    #[serde(default)]
    pub auth_password: Option<String>,

    /// Use multiplexed single-WebSocket connection.
    /// Default is false — see Socks5Config::multiplex for rationale.
    #[serde(default)]
    pub multiplex: bool,

    /// WebSocket path for multiplexed connections.
    /// When empty (default), derived from server URL as `{server_path}/mux`.
    #[serde(default)]
    pub mux_path: String,
}

impl Default for HttpProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_address: "127.0.0.1:8118".to_string(),
            auth_enabled: false,
            auth_username: None,
            auth_password: None,
            multiplex: false,
            mux_path: String::new(),
        }
    }
}

fn default_http_proxy_listen() -> String {
    "127.0.0.1:8118".to_string()
}

/// Stats dashboard configuration
///
/// When enabled, the client serves a self-contained MRTG/RRD-style HTML+SVG
/// stats page (and a JSON API at `/api/stats.json`) from a small embedded
/// HTTP listener. There is no authentication; access is restricted by client
/// IP against `allow_cidrs` (localhost only by default).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardConfig {
    /// Enable the stats dashboard HTTP listener
    #[serde(default)]
    pub enabled: bool,

    /// Listen address for the dashboard (e.g. "127.0.0.1:9800")
    #[serde(default = "default_dashboard_listen")]
    pub listen_address: String,

    /// CIDRs allowed to view the dashboard; others get 403. Defaults to
    /// localhost only. To share on a LAN, bind `listen_address` to the LAN
    /// interface (or 0.0.0.0) and add e.g. "192.168.0.0/16" here.
    #[serde(default = "default_dashboard_allow_cidrs")]
    pub allow_cidrs: Vec<String>,
}

impl Default for DashboardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_address: default_dashboard_listen(),
            allow_cidrs: default_dashboard_allow_cidrs(),
        }
    }
}

fn default_dashboard_listen() -> String {
    "127.0.0.1:9800".to_string()
}

fn default_dashboard_allow_cidrs() -> Vec<String> {
    vec!["127.0.0.0/8".to_string(), "::1/128".to_string()]
}

/// TUN device configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunConfig {
    /// Enable TUN mode (full VPN)
    #[serde(default)]
    pub enabled: bool,

    /// Interface name (None = auto-assigned by OS)
    #[serde(default)]
    pub interface_name: Option<String>,

    /// IP address (CIDR notation) - DEPRECATED: Server now assigns IP dynamically
    /// This field is kept for backward compatibility but ignored in TUN mode
    #[serde(default)]
    pub ip_address: Option<String>,

    /// DNS mode (public #66): "server" uses the resolvers the server
    /// advertises in the VirtualIp assignment (built-in fallback when
    /// none arrive); "custom" uses dns_servers after startup
    /// validation (public IPv4 only, at most 4 entries), sent through
    /// the tunnel. Omitted: a non-empty dns_servers list
    /// implies "custom" so existing setups keep working; otherwise
    /// "server" (the recommended default for new installs).
    #[serde(default)]
    pub dns_mode: Option<String>,

    /// DNS servers, used only when dns_mode is "custom" (explicitly or
    /// implied by this list being non-empty). Entries must be public
    /// IPv4 addresses; private/CGNAT/loopback/link-local/multicast/
    /// reserved entries are refused at startup (fatal, named), while
    /// unparseable and IPv6 entries are dropped with a warning —
    /// existing setups keep working.
    #[serde(default)]
    pub dns_servers: Vec<String>,

    /// Routes (CIDR notation)
    #[serde(default)]
    pub routes: Vec<String>,

    /// MTU
    #[serde(default = "default_mtu")]
    pub mtu: u16,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interface_name: None, // Auto-assigned by OS
            ip_address: None,     // Server assigns IP dynamically
            // No explicit mode: an empty dns_servers resolves to
            // "server" — the advertised list with a built-in fallback
            // (public #66). A legacy non-empty list implies "custom".
            dns_mode: None,
            dns_servers: Vec::new(),
            routes: vec!["0.0.0.0/0".to_string()],
            mtu: 1420,
        }
    }
}

fn default_mtu() -> u16 {
    1420
}

/// Performance tuning configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceConfig {
    /// Number of worker threads
    #[serde(default = "default_worker_threads")]
    pub worker_threads: usize,

    /// Receive buffer size
    #[serde(default = "default_recv_buffer_size")]
    pub recv_buffer_size: usize,

    /// Send buffer size
    #[serde(default = "default_send_buffer_size")]
    pub send_buffer_size: usize,

    /// Number of crypto worker threads (for parallel encryption/decryption)
    /// Higher values improve throughput under high concurrent load
    /// Each connection is assigned to a specific worker to maintain ordering
    #[serde(default = "default_crypto_worker_count")]
    pub crypto_worker_count: usize,
}

impl Default for PerformanceConfig {
    fn default() -> Self {
        Self {
            worker_threads: 4,
            recv_buffer_size: 262144,
            send_buffer_size: 262144,
            crypto_worker_count: default_crypto_worker_count(),
        }
    }
}

fn default_worker_threads() -> usize {
    4
}

fn default_crypto_worker_count() -> usize {
    4
}

fn default_recv_buffer_size() -> usize {
    262144
}

fn default_send_buffer_size() -> usize {
    262144
}

/// Split tunnel configuration
pub use rvpn_split_tunnel::SplitTunnelConfig;

/// Network configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Enable IPv6 support
    #[serde(default = "default_true")]
    pub ipv6_enabled: bool,

    /// Prefer IPv4 over IPv6 (when both available)
    #[serde(default = "default_true")]
    pub prefer_ipv4: bool,

    /// Enable DNS caching
    #[serde(default = "default_true")]
    pub dns_cache_enabled: bool,

    /// DNS cache TTL in seconds
    #[serde(default = "default_dns_cache_ttl")]
    pub dns_cache_ttl: u64,

    /// Maximum DNS cache entries
    #[serde(default = "default_dns_cache_size")]
    pub dns_cache_size: usize,

    /// Custom DNS servers (overrides system default)
    #[serde(default)]
    pub dns_servers: Vec<String>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            ipv6_enabled: true,
            prefer_ipv4: true,
            dns_cache_enabled: true,
            dns_cache_ttl: 14400, // 4 hours — client-side cache can be aggressive since A-records rarely change
            dns_cache_size: 1000,
            dns_servers: vec![],
        }
    }
}

fn default_dns_cache_ttl() -> u64 {
    14400 // 4 hours
}

fn default_dns_cache_size() -> usize {
    1000
}

/// Server identity verification configuration
///
/// This provides protection against compromised servers by verifying
/// the server's X3DH identity key fingerprint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerIdentityConfig {
    /// Server's Ed25519 identity key fingerprint (hex encoded)
    /// If set, the client will verify the server's prekey bundle matches this fingerprint
    #[serde(default)]
    pub fingerprint: Option<String>,

    /// Trust on first use mode
    /// If true, the client will accept any server identity on first connection
    /// and store it for future verification
    #[serde(default = "default_true")]
    pub trust_on_first_use: bool,

    /// Path to store known server identities
    #[serde(default = "default_known_hosts_path")]
    pub known_hosts_file: PathBuf,

    /// Reject the connection when the server's identity does not match the
    /// stored or configured pin. Default true — a mismatch fails closed.
    /// Set to false ONLY as an explicit dev opt-in: the mismatch is logged
    /// and the connection proceeds with identity pinning OFF for it.
    /// The opt-in relaxes only known_hosts-stored pins — a mismatch against
    /// a config-pinned `fingerprint` is always rejected.
    ///
    /// Deprecated config-file alias: `strict`. serde's `alias` parses the
    /// old name silently — it exposes no hook to detect which name was
    /// used, so the deprecation cannot be logged at load time and is
    /// documented here instead. The alias will be removed in a future
    /// release; use `reject_mismatch`.
    #[serde(default = "default_true", alias = "strict")]
    pub reject_mismatch: bool,

    /// Reject unknown server identities on first use (no TOFU capture).
    /// If false (default), accept unknown servers on first connection
    /// (standard TOFU).
    ///
    /// Deprecated config-file alias: `strict_mode`. serde's `alias` parses
    /// the old name silently — it exposes no hook to detect which name was
    /// used, so the deprecation cannot be logged at load time and is
    /// documented here instead. The alias will be removed in a future
    /// release; use `reject_new_identity`.
    #[serde(default, alias = "strict_mode")]
    pub reject_new_identity: bool,
}

impl Default for ServerIdentityConfig {
    fn default() -> Self {
        Self {
            fingerprint: None,
            trust_on_first_use: true,
            known_hosts_file: default_known_hosts_path(),
            reject_mismatch: true,
            reject_new_identity: false,
        }
    }
}

fn default_known_hosts_path() -> PathBuf {
    PathBuf::from("known_hosts.json")
}

/// DNS proxy configuration
///
/// When enabled, the client listens for UDP DNS queries on `listen_address` and
/// resolves them through the VPN server's encrypted `/dns` WebSocket endpoint.
/// Point your system DNS (or per-app resolver) at this address so DNS queries
/// travel through the tunnel instead of leaking to the local network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsProxyConfig {
    /// Enable the local DNS proxy
    #[serde(default)]
    pub enabled: bool,

    /// UDP listen address (e.g. "127.0.0.1:15353")
    #[serde(default = "default_dns_proxy_listen")]
    pub listen_address: String,

    /// Public nameservers for bypass domain resolution (direct UDP).
    /// Defaults to AliDNS, CloudFlare, Google for global reliability.
    /// CN users may want to put local ISP DNS first for better latency.
    #[serde(default = "default_dns_proxy_nameservers")]
    pub nameservers: Vec<String>,
}

impl Default for DnsProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_address: default_dns_proxy_listen(),
            nameservers: default_dns_proxy_nameservers(),
        }
    }
}

fn default_dns_proxy_listen() -> String {
    // NOT 5353: mDNSResponder (macOS) and Avahi/systemd-resolved mDNS
    // (Linux) hold 5353. They bind with SO_REUSEPORT, so our plain bind
    // either fails outright or, worse, silently splits queries with the
    // mDNS listener. 15353 is unassigned.
    "127.0.0.1:15353".to_string()
}

fn default_dns_proxy_nameservers() -> Vec<String> {
    vec![
        "223.5.5.5:53".to_string(), // AliDNS (China — fastest for CN users)
        "1.1.1.1:53".to_string(),   // CloudFlare
        "8.8.8.8:53".to_string(),   // Google
    ]
}

fn default_data_dir() -> PathBuf {
    dirs::data_dir()
        .map(|d| d.join("rvpn"))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn default_tls_fingerprint() -> TlsFingerprint {
    TlsFingerprint::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths_and_dot_prefixes_load_beside_config_in_toml_and_json() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("config files 配置");
        std::fs::create_dir(&directory).unwrap();
        let identity = rvpn_core::crypto::IdentityKey::generate();
        identity.save(&directory.join("identity.key")).unwrap();
        std::fs::write(directory.join("prekey-bundle.json"), "{}").unwrap();
        let raw = r#"
identity_key_file = "./identity.key"
prekey_bundle = "./prekey-bundle.json"
data_dir = "./state"

[[server]]
name = "extra"
address = "wss://extra.example.com"
prekey_bundle = "./extra.json"

[server_identity]
known_hosts_file = "./known_hosts.json"

[split_tunnel]
bypass_networks_file = "./rules/bypass-ips.txt"
bypass_domains_file = "./rules/bypass-domains.txt"
tunnel_networks_file = "./rules/tunnel-ips.txt"
tunnel_domains_file = "./rules/tunnel-domains.txt"
ad_block_file = "./rules/ads.txt"
country_ips_file = "./rules/country-ips.json"
"#;
        let input: ClientConfig = toml::from_str(raw).unwrap();
        for ext in ["toml", "json"] {
            let path = directory.join(format!("client.{ext}"));
            let contents = if ext == "toml" {
                raw.to_string()
            } else {
                serde_json::to_string(&input).unwrap()
            };
            std::fs::write(&path, contents).unwrap();
            // No change to the process CWD: files must be found beside config.
            let config = ClientConfig::load(&path).unwrap();
            let loaded = rvpn_core::crypto::IdentityKey::load(&config.identity_key_file).unwrap();
            assert_eq!(loaded.verifying_key, identity.verifying_key);
            assert_eq!(
                std::fs::read_to_string(config.prekey_bundle.unwrap()).unwrap(),
                "{}"
            );
            assert_eq!(config.data_dir, directory.join("state"));
            assert_eq!(
                config.server_identity.known_hosts_file,
                directory.join("known_hosts.json")
            );
            assert_eq!(
                config.extra_servers[0].prekey_bundle,
                directory.join("extra.json")
            );
            let split = &config.split_tunnel;
            for file in [
                &split.bypass_networks_file,
                &split.bypass_domains_file,
                &split.tunnel_networks_file,
                &split.tunnel_domains_file,
                &split.ad_block_file,
                &split.country_ips_file,
            ] {
                assert!(file.as_ref().unwrap().is_absolute());
                assert!(file.as_ref().unwrap().starts_with(directory.join("rules")));
            }
        }
    }

    #[test]
    fn absolute_config_paths_are_preserved() {
        let temp = tempfile::tempdir().unwrap();
        let config = ClientConfig {
            identity_key_file: temp.path().join("absolute.key"),
            prekey_bundle: Some(temp.path().join("absolute.json")),
            data_dir: temp.path().join("state"),
            ..ClientConfig::default()
        };
        let path = temp.path().join("client.json");
        std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        let loaded = ClientConfig::load(&path).unwrap();
        assert_eq!(loaded.identity_key_file, config.identity_key_file);
        assert_eq!(loaded.prekey_bundle, config.prekey_bundle);
        assert_eq!(loaded.data_dir, config.data_dir);
    }

    #[test]
    fn defaulted_paths_are_not_moved_beside_config() {
        // A config that never mentions these keys must keep the serde
        // defaults verbatim (resolved against the working directory), so an
        // upgrade does not relocate an existing known-hosts pin store.
        let temp = tempfile::tempdir().unwrap();
        for (name, contents) in [
            (
                "client.toml",
                "server_address = \"wss://vpn.example.com\"\n",
            ),
            (
                "client.json",
                r#"{"server_address": "wss://vpn.example.com"}"#,
            ),
        ] {
            let path = temp.path().join(name);
            std::fs::write(&path, contents).unwrap();
            let config = ClientConfig::load(&path).unwrap();
            assert_eq!(
                config.server_identity.known_hosts_file,
                PathBuf::from("known_hosts.json"),
                "{name}"
            );
            assert_eq!(
                config.identity_key_file,
                PathBuf::from("identity.key"),
                "{name}"
            );
            assert_eq!(config.data_dir, default_data_dir(), "{name}");
        }
    }

    #[test]
    fn known_hosts_left_in_working_directory_refuses_to_load() {
        // An install that wrote a relative known_hosts_file and ran from
        // another directory kept its pins in the working directory. After
        // the upgrade the path resolves beside the config; loading an empty
        // store there would silently re-pin, so loading must fail instead.
        let temp = tempfile::tempdir().unwrap();
        let conf = temp.path().join("conf");
        let work = temp.path().join("work");
        std::fs::create_dir(&conf).unwrap();
        std::fs::create_dir(&work).unwrap();
        let path = conf.join("client.toml");
        std::fs::write(
            &path,
            "[server_identity]\nknown_hosts_file = \"known_hosts.json\"\n",
        )
        .unwrap();

        // Neither location exists: loads as before (fresh install).
        let config = ClientConfig::load_from(&path, Some(&work)).unwrap();
        assert_eq!(
            config.server_identity.known_hosts_file,
            conf.join("known_hosts.json")
        );

        // Only the old working-directory location exists: refuse.
        std::fs::write(work.join("known_hosts.json"), "{}").unwrap();
        let err = ClientConfig::load_from(&path, Some(&work)).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("known_hosts_file"), "{msg}");
        assert!(
            msg.contains(&format!("{:?}", conf.join("known_hosts.json"))),
            "{msg}"
        );
        assert!(
            msg.contains(&format!("{:?}", work.join("known_hosts.json"))),
            "{msg}"
        );

        // Running from the config directory is the same location: fine.
        assert!(ClientConfig::load_from(&path, Some(&conf)).is_ok());

        // The file has been moved beside the config: loads.
        std::fs::write(conf.join("known_hosts.json"), "{}").unwrap();
        let config = ClientConfig::load_from(&path, Some(&work)).unwrap();
        assert_eq!(
            config.server_identity.known_hosts_file,
            conf.join("known_hosts.json")
        );
    }

    #[test]
    fn defaulted_known_hosts_is_not_checked_against_working_directory() {
        // The guard only applies to written keys: an unwritten default keeps
        // resolving against the working directory, where the file is.
        let temp = tempfile::tempdir().unwrap();
        let conf = temp.path().join("conf");
        let work = temp.path().join("work");
        std::fs::create_dir(&conf).unwrap();
        std::fs::create_dir(&work).unwrap();
        std::fs::write(work.join("known_hosts.json"), "{}").unwrap();
        let path = conf.join("client.toml");
        std::fs::write(&path, "server_address = \"wss://vpn.example.com\"\n").unwrap();
        let config = ClientConfig::load_from(&path, Some(&work)).unwrap();
        assert_eq!(
            config.server_identity.known_hosts_file,
            PathBuf::from("known_hosts.json")
        );
    }

    #[test]
    fn written_relative_known_hosts_resolves_beside_config() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("conf");
        std::fs::create_dir(&directory).unwrap();
        for (name, contents) in [
            (
                "client.toml",
                "[server_identity]\nknown_hosts_file = \"pins/known_hosts.json\"\n",
            ),
            (
                "client.json",
                r#"{"server_identity": {"known_hosts_file": "pins/known_hosts.json"}}"#,
            ),
        ] {
            let path = directory.join(name);
            std::fs::write(&path, contents).unwrap();
            let config = ClientConfig::load(&path).unwrap();
            assert_eq!(
                config.server_identity.known_hosts_file,
                directory.join("pins/known_hosts.json"),
                "{name}"
            );
            // Only the key that was written moves.
            assert_eq!(
                config.identity_key_file,
                PathBuf::from("identity.key"),
                "{name}"
            );
        }
    }

    #[test]
    fn dns_proxy_default_port_is_not_mdns() {
        // 5353 is mDNS (mDNSResponder/Avahi bind it with SO_REUSEPORT —
        // silent query splitting). The default must stay off it.
        let d = DnsProxyConfig::default();
        assert_eq!(d.listen_address, "127.0.0.1:15353");
        assert!(!d.listen_address.ends_with(":5353"));
    }

    #[test]
    fn multi_server_toml_round_trips() {
        let raw = r#"
server_address    = "wss://hk.example.com"
identity_key_file = "identity.key"
prekey_bundle     = "hk.bundle.json"

[[server]]
name          = "sg"
address       = "wss://sg.example.com"
prekey_bundle = "sg.bundle.json"

[routing.sg]
domains = ["google.com", "*.google.com"]
ips     = ["8.8.8.8/32", "1.1.1.1"]
"#;

        let cfg: ClientConfig = toml::from_str(raw).expect("parse multi-server config");
        assert_eq!(cfg.server_address, "wss://hk.example.com");
        assert_eq!(cfg.extra_servers.len(), 1);
        assert_eq!(cfg.extra_servers[0].name, "sg");
        assert_eq!(cfg.extra_servers[0].address, "wss://sg.example.com");

        let sg = cfg.routing.get("sg").expect("routing.sg block present");
        assert_eq!(
            sg.domains,
            vec!["google.com".to_string(), "*.google.com".to_string()]
        );
        assert_eq!(
            sg.ips,
            vec!["8.8.8.8/32".to_string(), "1.1.1.1".to_string()]
        );
    }

    #[test]
    fn single_server_toml_still_parses_without_new_sections() {
        let raw = r#"
server_address    = "wss://hk.example.com"
identity_key_file = "identity.key"
prekey_bundle     = "hk.bundle.json"
"#;
        let cfg: ClientConfig = toml::from_str(raw).expect("parse legacy config");
        assert!(cfg.extra_servers.is_empty());
        assert!(cfg.routing.is_empty());
    }

    #[test]
    fn dashboard_config_toml_round_trips() {
        // Explicit section
        let raw = r#"
server_address = "wss://hk.example.com"

[dashboard]
enabled = true
listen_address = "127.0.0.1:9801"
"#;
        let cfg: ClientConfig = toml::from_str(raw).expect("parse dashboard config");
        assert!(cfg.dashboard.enabled);
        assert_eq!(cfg.dashboard.listen_address, "127.0.0.1:9801");

        // Serialize back out and re-parse
        let serialized = toml::to_string(&cfg).expect("serialize");
        let cfg2: ClientConfig = toml::from_str(&serialized).expect("re-parse");
        assert!(cfg2.dashboard.enabled);
        assert_eq!(cfg2.dashboard.listen_address, "127.0.0.1:9801");

        // Absent section: defaults to disabled on 127.0.0.1:9800
        let cfg3: ClientConfig = toml::from_str("server_address = \"wss://hk.example.com\"")
            .expect("parse without dashboard section");
        assert!(!cfg3.dashboard.enabled);
        assert_eq!(cfg3.dashboard.listen_address, "127.0.0.1:9800");
        assert_eq!(
            cfg3.dashboard.listen_address,
            DashboardConfig::default().listen_address
        );
    }

    #[test]
    fn server_identity_legacy_flag_names_parse_as_aliases() {
        // Old config files keep parsing: `strict` gates mismatch rejection,
        // `strict_mode` gates TOFU new-identity rejection.
        let cfg: ServerIdentityConfig =
            toml::from_str("strict = false\nstrict_mode = true").expect("parse legacy names");
        assert!(!cfg.reject_mismatch);
        assert!(cfg.reject_new_identity);

        let cfg: ServerIdentityConfig =
            toml::from_str("reject_mismatch = false\nreject_new_identity = true")
                .expect("parse new names");
        assert!(!cfg.reject_mismatch);
        assert!(cfg.reject_new_identity);

        let cfg = ServerIdentityConfig::default();
        assert!(cfg.reject_mismatch);
        assert!(!cfg.reject_new_identity);
    }

    #[test]
    fn socks5_mode_defaults_to_legacy() {
        let cfg = Socks5Config::default();
        assert_eq!(cfg.effective_mode(), Socks5Mode::Legacy);
        assert_eq!(cfg.pool_size, 4);
        assert_eq!(cfg.pool_max, 8);
        assert_eq!(cfg.max_flows_per_conn, 64);
        assert_eq!(cfg.rotate_after_secs, 600);
        assert_eq!(cfg.rotate_after_mb, 256);
        assert!((cfg.rotation_jitter - 0.2).abs() < f64::EPSILON);
    }

    #[test]
    fn socks5_multiplex_bool_is_compat_alias() {
        let cfg: Socks5Config = toml::from_str("multiplex = true").expect("parse");
        assert_eq!(cfg.effective_mode(), Socks5Mode::Multiplex);
    }

    #[test]
    fn socks5_explicit_mode_wins_over_multiplex_bool() {
        let cfg: Socks5Config =
            toml::from_str("multiplex = true\nmode = \"pooled\"").expect("parse");
        assert_eq!(cfg.effective_mode(), Socks5Mode::Pooled);

        let cfg: Socks5Config =
            toml::from_str("multiplex = true\nmode = \"legacy\"").expect("parse");
        assert_eq!(cfg.effective_mode(), Socks5Mode::Legacy);
    }

    #[test]
    fn socks5_mode_parses_all_variants() {
        for (raw, expected) in [
            ("legacy", Socks5Mode::Legacy),
            ("multiplex", Socks5Mode::Multiplex),
            ("pooled", Socks5Mode::Pooled),
        ] {
            let cfg: Socks5Config =
                toml::from_str(&format!("mode = \"{}\"", raw)).expect("parse mode");
            assert_eq!(cfg.effective_mode(), expected);
        }
    }

    #[test]
    fn socks5_mode_rejects_unknown_value() {
        let result = toml::from_str::<Socks5Config>("mode = \"banana\"");
        let err = result.expect_err("unknown mode must be rejected");
        assert!(
            err.to_string().contains("unknown variant"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn socks5_pool_validation() {
        let mut cfg = Socks5Config::default();
        assert!(cfg.validate_pool().is_ok());

        cfg.pool_size = 0;
        assert!(cfg.validate_pool().is_err());
        cfg.pool_size = 4;

        cfg.pool_max = 2;
        assert!(cfg.validate_pool().is_err());
        cfg.pool_max = 8;

        cfg.max_flows_per_conn = 0;
        assert!(cfg.validate_pool().is_err());
        cfg.max_flows_per_conn = 64;
    }

    #[test]
    fn socks5_rotation_validation() {
        let mut cfg = Socks5Config::default();
        assert!(cfg.validate_pool().is_ok());

        cfg.rotate_after_secs = 59;
        assert!(cfg.validate_pool().is_err());
        cfg.rotate_after_secs = 60;
        assert!(cfg.validate_pool().is_ok());

        cfg.rotate_after_mb = 15;
        assert!(cfg.validate_pool().is_err());
        cfg.rotate_after_mb = 16;
        assert!(cfg.validate_pool().is_ok());

        cfg.rotation_jitter = 0.51;
        assert!(cfg.validate_pool().is_err());
        cfg.rotation_jitter = -0.1;
        assert!(cfg.validate_pool().is_err());
        cfg.rotation_jitter = 0.0;
        assert!(cfg.validate_pool().is_ok());
        cfg.rotation_jitter = 0.5;
        assert!(cfg.validate_pool().is_ok());
    }
}

/// Get the configured number of crypto workers
/// Falls back to default if no config is loaded
#[allow(dead_code)]
pub fn get_crypto_worker_count() -> usize {
    // Try to read from environment variable first (for testing)
    if let Ok(val) = std::env::var("RVPN_CRYPTO_WORKERS") {
        if let Ok(count) = val.parse::<usize>() {
            return count.max(1);
        }
    }

    // Return default
    default_crypto_worker_count()
}
