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

//! Server configuration

use std::path::{Path, PathBuf};

use anyhow::Context as _;

use serde::{Deserialize, Serialize};

/// Config wrapper for [server] section format
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigWrapper {
    #[serde(default)]
    server: ServerConfig,
}

/// Main server configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Bind address
    #[serde(default = "default_bind_address")]
    pub bind_address: String,

    /// TLS certificate file
    #[serde(default = "default_tls_cert")]
    pub tls_cert_file: PathBuf,

    /// TLS private key file
    #[serde(default = "default_tls_key")]
    pub tls_key_file: PathBuf,

    /// Allow plaintext WebSocket only behind a trusted TLS-terminating proxy.
    #[serde(default)]
    pub allow_plaintext: bool,

    /// Identity key file
    #[serde(default = "default_identity_key")]
    pub identity_key_file: PathBuf,

    /// X3DH prekey rotation hours
    #[serde(default = "default_prekey_rotation")]
    pub prekey_rotation_hours: u32,

    /// Number of one-time prekeys
    #[serde(default = "default_otpk_count")]
    pub one_time_prekey_count: u32,

    /// Decoy website root
    #[serde(default)]
    pub decoy_root: Option<PathBuf>,

    /// WebSocket path
    #[serde(default = "default_ws_path")]
    pub websocket_path: String,

    /// HTTP port for ACME challenges and redirect (disabled by default)
    #[serde(default)]
    pub http_port: Option<u16>,

    /// Redirect HTTP to HTTPS
    #[serde(default = "default_redirect_http")]
    pub redirect_http_to_https: bool,

    /// Rate limiting
    #[serde(default)]
    pub rate_limit: RateLimitConfig,

    /// Network settings
    #[serde(default)]
    pub network: NetworkConfig,

    /// TUN interface settings
    #[serde(default)]
    pub tun: TunNetworkConfig,

    /// Prekey bundle file (if specified, server will use keys from bundle instead of generating new ones)
    #[serde(default)]
    pub prekey_bundle_file: Option<PathBuf>,

    /// Client admission control (deny-by-default allow-list). Disabled by
    /// default: pre-#32 behaviour, nothing changes until an operator turns
    /// it on. See `admission.rs` for the model.
    #[serde(default)]
    pub admission: AdmissionConfig,

    /// Automatic TLS certificates via Let's Encrypt (ACME TLS-ALPN-01).
    /// When enabled, the server obtains and renews certs itself — no proxy needed.
    #[serde(default)]
    pub acme: AcmeConfig,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_address: "0.0.0.0:443".to_string(),
            tls_cert_file: PathBuf::from("certs/cert.pem"),
            tls_key_file: PathBuf::from("certs/key.pem"),
            allow_plaintext: false,
            identity_key_file: PathBuf::from("server_identity.key"),
            prekey_rotation_hours: 168,
            one_time_prekey_count: 100,
            decoy_root: None,
            websocket_path: "/api/v1/ws".to_string(),
            http_port: None,
            redirect_http_to_https: true,
            rate_limit: RateLimitConfig::default(),
            network: NetworkConfig::default(),
            tun: TunNetworkConfig::default(),
            prekey_bundle_file: None,
            admission: AdmissionConfig::default(),
            acme: AcmeConfig::default(),
        }
    }
}

/// Automatic TLS via Let's Encrypt.
///
/// When enabled, `rustls-acme` obtains certificates using the TLS-ALPN-01
/// challenge on the same `:443` listener the server already uses. No
/// separate `:80` port is needed and renewal runs in the background.
///
/// Prerequisites:
/// - Each domain in `domains` must resolve (A/AAAA) to this server.
/// - Inbound `:443` must be reachable from Let's Encrypt's validators.
/// - `cache_dir` must be writable — the ACME account key and issued certs
///   are persisted there so restarts don't hit rate limits.
///
/// Cannot be combined with a static `tls_cert_file` — startup refuses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// Enable automatic ACME certificate issuance.
    #[serde(default)]
    pub enabled: bool,

    /// Fully-qualified hostnames to obtain certificates for. Must be non-empty
    /// when `enabled = true`. First entry is the primary CN; the rest ride
    /// along as SANs.
    #[serde(default)]
    pub domains: Vec<String>,

    /// Contact URIs for the ACME account (typically `mailto:ops@example.com`).
    /// Let's Encrypt uses this for expiry warnings if a renewal ever stalls.
    #[serde(default)]
    pub contacts: Vec<String>,

    /// Directory to persist the ACME account key and issued certificates.
    /// Defaults to `"acme-cache"` in the working directory. A relative path
    /// written in the configuration file resolves beside that file.
    #[serde(default = "default_acme_cache_dir")]
    pub cache_dir: PathBuf,

    /// Use the Let's Encrypt staging directory instead of production.
    /// Safe for testing — issues untrusted certs but doesn't count against
    /// production rate limits.
    #[serde(default)]
    pub staging: bool,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            domains: Vec::new(),
            contacts: Vec::new(),
            cache_dir: default_acme_cache_dir(),
            staging: false,
        }
    }
}

fn default_acme_cache_dir() -> PathBuf {
    PathBuf::from("acme-cache")
}

impl ServerConfig {
    /// Load configuration from file.
    ///
    /// Relative file paths that the file itself sets are resolved beside the
    /// configuration file. Paths left to their serde defaults (for example
    /// `certs/cert.pem` or `server_identity.key`) are not rewritten and keep
    /// resolving against the working directory.
    ///
    /// Loading fails if a written relative path to existing state
    /// (certificates, identity key, ACME cache, admission files) is missing
    /// beside the configuration file but present in the working directory,
    /// where earlier releases looked for it.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        Self::load_from(path, std::env::current_dir().ok().as_deref())
    }

    /// [`Self::load`] with the working directory passed in (`None` if it
    /// cannot be read, which skips the moved-file check).
    fn load_from(path: &Path, cwd: Option<&Path>) -> anyhow::Result<Self> {
        let path = std::path::absolute(path)?;
        let content = std::fs::read_to_string(&path)
            .with_context(|| format!("Failed to read server configuration: {}", path.display()))?;
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");

        let (mut config, document): (Self, serde_json::Value) = match ext {
            "toml" => {
                // Pick the format by inspection, not trial-and-error, so a
                // typo'd key reports the real offending key instead of the
                // failed first parse's artifact. The wrapper carries
                // deny_unknown_fields, so a root-level `[tun]` or a stray
                // top-level key is refused here rather than silently
                // dropped onto defaults.
                let value: toml::Value = toml::from_str(&content)?;
                if let Some(server) = value.get("server") {
                    (
                        toml::from_str::<ConfigWrapper>(&content)?.server,
                        serde_json::to_value(server)?,
                    )
                } else {
                    (toml::from_str(&content)?, serde_json::to_value(&value)?)
                }
            }
            "json" => (
                serde_json::from_str(&content)?,
                serde_json::from_str(&content)?,
            ),
            _ => anyhow::bail!("Unsupported config format: {}", ext),
        };
        config.resolve_written_paths(
            &document,
            path.parent()
                .context("Configuration has no parent directory")?,
            cwd,
        )?;
        Ok(config)
    }

    /// Anchor the relative paths written in `document` (the server table) to
    /// `base`.
    fn resolve_written_paths(
        &mut self,
        document: &serde_json::Value,
        base: &Path,
        cwd: Option<&Path>,
    ) -> anyhow::Result<()> {
        // These fields have serde defaults, so only rewrite them when the
        // key is present in the file. Moving a defaulted path would make an
        // existing deployment lose its certificates or identity key on
        // upgrade. All of them name existing state, so a written one is
        // also checked for having been left behind in the working directory.
        let defaulted: [(&[&str], &mut PathBuf); 7] = [
            (&["tls_cert_file"], &mut self.tls_cert_file),
            (&["tls_key_file"], &mut self.tls_key_file),
            (&["identity_key_file"], &mut self.identity_key_file),
            (&["acme", "cache_dir"], &mut self.acme.cache_dir),
            (&["admission", "allow_file"], &mut self.admission.allow_file),
            (
                &["admission", "pending_file"],
                &mut self.admission.pending_file,
            ),
            (&["admission", "audit_file"], &mut self.admission.audit_file),
        ];
        for (keys, path) in defaulted {
            if is_written(document, keys) {
                refuse_state_left_in_cwd(&keys.join("."), path, base, cwd)?;
                resolve_in_place(path, base);
            }
        }
        // These default to unset, so a value can only have come from the file.
        for path in [self.decoy_root.as_mut(), self.prekey_bundle_file.as_mut()]
            .into_iter()
            .flatten()
        {
            resolve_in_place(path, base);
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

fn default_bind_address() -> String {
    "0.0.0.0:443".to_string()
}

fn default_tls_cert() -> PathBuf {
    PathBuf::from("certs/cert.pem")
}

fn default_tls_key() -> PathBuf {
    PathBuf::from("certs/key.pem")
}

fn default_identity_key() -> PathBuf {
    PathBuf::from("server_identity.key")
}

fn default_prekey_rotation() -> u32 {
    168
}

fn default_otpk_count() -> u32 {
    100
}

fn default_ws_path() -> String {
    "/api/v1/ws".to_string()
}

fn default_redirect_http() -> bool {
    true
}

/// Rate limiting configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    /// Max concurrent connections per IP
    #[serde(default = "default_max_connections")]
    pub max_connections_per_ip: u32,

    /// Max handshake attempts per IP per minute
    #[serde(default = "default_max_handshakes")]
    pub max_handshakes_per_minute: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_connections_per_ip: 500,
            max_handshakes_per_minute: 2000,
        }
    }
}

fn default_max_connections() -> u32 {
    500
}

fn default_max_handshakes() -> u32 {
    2000
}

/// Network configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// Enable server-managed NAT; containment remains enabled when this is false.
    #[serde(default = "default_true")]
    pub nat_enabled: bool,

    /// Legacy compatibility field; allocation/filtering/NAT use tun.tun_ip instead.
    #[serde(default = "default_dhcp_range")]
    pub dhcp_range: String,

    /// DNS servers
    #[serde(default)]
    pub dns_servers: Vec<String>,

    /// Public addresses of this server that are not assigned to any local
    /// interface — typical for cloud VMs behind 1:1 NAT, where the interface
    /// carries only a private address. Client egress (raw TUN, TCP, UDP and
    /// DNS relays) to these addresses is denied so VPN clients cannot loop
    /// back into the server's own services through the external IP.
    #[serde(default)]
    pub public_addresses: Vec<std::net::IpAddr>,

    /// Permit client-to-client traffic within this server's own TUN pool
    /// (register C24). Default false: the strict containment introduced in
    /// v1.3.7 is preserved. When true, clients on the same server can reach
    /// each other's pool addresses — LAN games, file sharing, local services.
    /// The exemption is pool-specific; it never re-opens 10.0.0.0/8, and the
    /// server's own addresses stay denied. Applies to the raw TUN path
    /// (userspace filter, iptables FORWARD chain, pf anchor).
    #[serde(default)]
    pub allow_client_to_client: bool,

    /// Internal CIDRs TUN clients may reach in addition to public internet
    /// (e.g. ["192.168.1.0/24"] for a home LAN behind another router).
    /// Default empty. Entries are validated at startup and the server
    /// refuses to start on: a default route (0.0.0.0/0 or ::/0), loopback,
    /// link-local/metadata (169.254.0.0/16, fe80::/10), IPv6 ULA (fc00::/7,
    /// covering fd00::/8 and cloud metadata at fd00:ec2::254), or any range
    /// containing one of the server's own addresses. Host-address denial
    /// always wins over these exemptions, including addresses that appear
    /// after startup (refreshed every 60s).
    #[serde(default)]
    pub allowed_internal_ranges: Vec<String>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            nat_enabled: true,
            dhcp_range: "10.200.0.0/24".to_string(),
            // Empty means "unset": the advertisement falls back to the
            // built-in resolver (public #66 F1 — a default of 1.1.1.1 would
            // silently feed the legacy field into the advertisement).
            dns_servers: Vec::new(),
            public_addresses: Vec::new(),
            allow_client_to_client: false,
            allowed_internal_ranges: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_dhcp_range() -> String {
    "10.200.0.0/24".to_string()
}

/// TUN interface configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunNetworkConfig {
    /// Enable TUN interface (default: false for backward compatibility)
    #[serde(default)]
    pub enabled: bool,

    /// TUN interface IP address (CIDR notation)
    #[serde(default = "default_tun_ip")]
    pub tun_ip: String,

    /// TUN interface MTU
    #[serde(default = "default_tun_mtu")]
    pub mtu: u16,

    /// TUN interface name
    #[serde(default = "default_tun_name")]
    pub interface_name: String,

    /// DNS servers to advertise to clients via VirtualIp
    #[serde(default)]
    pub dns_servers: Vec<std::net::IpAddr>,

    /// Pushed resolvers validated at startup as reachable via
    /// operator-opened internal ranges (public #66 follow-up). Computed by
    /// `server_dns_setup` from the RAW configured list before the
    /// advertised filter replaces `dns_servers`; never user-configured.
    #[serde(skip)]
    pub internal_dns_servers: Vec<std::net::IpAddr>,

    /// Optional CAKE shaper bandwidth in kbit/s applied to the TUN interface
    /// (Linux only). Set this just below a known downstream bottleneck (e.g.
    /// a rate-limited transit link) so the queue forms in *our* fq/cake
    /// qdisc — with per-flow fairness — instead of in the bottleneck's own
    /// policer buffer. Absent = no shaper (kernel default qdisc).
    #[serde(default)]
    pub shaper_bandwidth_kbit: Option<u32>,
}

/// The max DNS servers advertised to a client (matches the client-side
/// cap from the public #66 fix).
pub(crate) const MAX_ADVERTISED_DNS: usize = 4;
/// Built-in fallback when neither `[server.tun].dns_servers` nor the
/// legacy `[server.network].dns_servers` supplies a resolver.
pub(crate) const BUILTIN_DNS: std::net::IpAddr =
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));

/// DNS servers advertised to clients in the VirtualIp assignment
/// (public #66): `[server.tun].dns_servers` when set; otherwise the
/// legacy `[server.network].dns_servers` (kept for backward
/// compatibility — that field used to be the only place to say this and
/// existing configs rely on it); otherwise the built-in fallback.
/// Resolvers must be usable IP literals — loopback, link-local,
/// multicast and unspecified are refused — and ALL private/LAN
/// addresses are rejected (F2, Maya's gate: there is no DNS listener
/// on the tun_ip and the uplink filter denies the gateway and the
/// pool, so an in-subnet private resolver can never work). IPv6 is
/// dropped: the lease is IPv4-only. The list is deduped and capped.
/// Returns the list and whether the legacy field supplied it.
pub fn advertised_dns_servers(
    tun_dns: &[std::net::IpAddr],
    legacy_dns: &[String],
) -> (Vec<std::net::IpAddr>, bool) {
    fn is_private_v4(v4: &std::net::Ipv4Addr) -> bool {
        let o = v4.octets();
        o[0] == 10
            || (o[0] == 172 && o[1] >= 16 && o[1] <= 31)
            || (o[0] == 192 && o[1] == 168)
            || (o[0] == 100 && o[1] >= 64 && o[1] <= 127)
    }
    fn usable(ip: &std::net::IpAddr) -> bool {
        match ip {
            std::net::IpAddr::V4(v4) => {
                !v4.is_loopback()
                    && !v4.is_link_local()
                    && !v4.is_multicast()
                    && !v4.is_unspecified()
                    && !is_private_v4(v4)
            }
            std::net::IpAddr::V6(_) => false, // IPv4-only lease: never advertise v6
        }
    }
    fn filter(list: impl IntoIterator<Item = std::net::IpAddr>) -> Vec<std::net::IpAddr> {
        let mut out: Vec<std::net::IpAddr> = Vec::new();
        for ip in list {
            if usable(&ip) && !out.contains(&ip) {
                out.push(ip); // dedupe before the cap (Maya's low)
            }
            if out.len() >= MAX_ADVERTISED_DNS {
                break;
            }
        }
        out
    }
    if !tun_dns.is_empty() {
        let out = filter(tun_dns.iter().copied());
        if !out.is_empty() {
            return (out, false);
        }
        // Everything was filtered out — fall through to the
        // legacy/builtin chain rather than advertising an empty list
        // silently (Maya's low), but do NOT report the legacy field as
        // used: the operator DID set [server.tun].dns_servers, and an
        // all-private list is legitimate now that those entries are
        // advertised via internal_dns_servers — the deprecation warning
        // would mislead (#74 review low). The fallback itself IS
        // visible (#76 review L1): server_dns_setup warns after the
        // merge when no tun entry reached the final push.
        let (out, _) = advertised_dns_servers(&[], legacy_dns);
        return (out, false);
    }
    let legacy = filter(legacy_dns.iter().filter_map(|s| s.parse().ok()));
    if !legacy.is_empty() {
        return (legacy, true);
    }
    (vec![BUILTIN_DNS], false)
}
impl Default for TunNetworkConfig {
    fn default() -> Self {
        Self {
            enabled: false, // Disabled by default to preserve existing behavior
            tun_ip: "10.200.0.1/24".to_string(),
            mtu: 1420,
            interface_name: "tun0".to_string(),
            internal_dns_servers: Vec::new(),
            // Empty means "unset": startup resolution picks the legacy
            // [server.network].dns_servers or the built-in fallback (public #66).
            dns_servers: Vec::new(),
            shaper_bandwidth_kbit: None,
        }
    }
}

fn default_tun_ip() -> String {
    "10.200.0.1/24".to_string()
}

fn default_tun_mtu() -> u16 {
    1420
}

fn default_tun_name() -> String {
    "tun0".to_string()
}

/// Client admission configuration. `enabled=false` (default) admits every
/// client key — the pre-#32 behaviour.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionConfig {
    /// Turn deny-by-default admission on.
    #[serde(default)]
    pub enabled: bool,

    /// Starting mode: "learn" (admit + record, rollout phase 1) or
    /// "enforce" (deny unknown keys). The allow-list file's own `mode`
    /// field wins over this once set, so operators can flip without a
    /// restart.
    #[serde(default = "default_admission_mode")]
    pub mode: String,

    /// Allow-list file (root 0600, written atomically).
    #[serde(default = "default_admission_allow_file")]
    pub allow_file: PathBuf,

    /// Pending-list file (refused keys: fingerprint + timestamps only).
    #[serde(default = "default_admission_pending_file")]
    pub pending_file: PathBuf,

    /// Audit log (append-only, root 0600): every approve/revoke/mode change.
    #[serde(default = "default_admission_audit_file")]
    pub audit_file: PathBuf,
}

impl Default for AdmissionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: default_admission_mode(),
            allow_file: default_admission_allow_file(),
            pending_file: default_admission_pending_file(),
            audit_file: default_admission_audit_file(),
        }
    }
}

fn default_admission_mode() -> String {
    "learn".to_string()
}

fn default_admission_allow_file() -> PathBuf {
    PathBuf::from("/usr/local/etc/rvpn/clients.json")
}

fn default_admission_pending_file() -> PathBuf {
    PathBuf::from("/usr/local/etc/rvpn/clients-pending.json")
}

fn default_admission_audit_file() -> PathBuf {
    PathBuf::from("/usr/local/etc/rvpn/clients-audit.log")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> std::net::IpAddr {
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn advertised_dns_tun_list_wins() {
        let tun = vec![v4(9, 9, 9, 9)];
        let legacy = vec!["8.8.8.8".to_string()];
        let (out, legacy_used) = advertised_dns_servers(&tun, &legacy);
        assert_eq!(out, tun);
        assert!(!legacy_used, "tun list wins, legacy not used");
    }

    #[test]
    fn advertised_dns_all_private_tun_list_is_not_legacy() {
        // #74 review low: an all-private tun list falls through to the
        // legacy/builtin chain, but the deprecation warning must not
        // fire — the private entries are advertised via
        // internal_dns_servers, so the tun field IS set and intentional.
        let tun = vec![v4(10, 0, 0, 5)];
        let legacy = vec!["8.8.8.8".to_string()];
        let (out, legacy_used) = advertised_dns_servers(&tun, &legacy);
        assert_eq!(out, vec![v4(8, 8, 8, 8)], "legacy still supplies the push");
        assert!(!legacy_used, "no legacy deprecation warning");
    }

    #[test]
    fn advertised_dns_legacy_feeds_when_tun_unset() {
        let legacy = vec!["8.8.8.8".to_string(), "8.8.4.4".to_string()];
        let (out, legacy_used) = advertised_dns_servers(&[], &legacy);
        assert_eq!(out, vec![v4(8, 8, 8, 8), v4(8, 8, 4, 4)]);
        assert!(legacy_used, "legacy field feeds the advertisement");
    }

    #[test]
    fn advertised_dns_fallback_when_both_unset() {
        let (out, legacy_used) = advertised_dns_servers(&[], &[]);
        assert_eq!(out, vec![BUILTIN_DNS]);
        assert!(!legacy_used);
    }

    #[test]
    fn advertised_dns_filters_unusable_and_caps() {
        let tun: Vec<_> = vec![
            v4(127, 0, 0, 53), // loopback: dropped
            v4(203, 0, 113, 1),
            v4(203, 0, 113, 2),
            v4(203, 0, 113, 3),
            v4(203, 0, 113, 4),
            v4(203, 0, 113, 5),
        ];
        let (out, _) = advertised_dns_servers(&tun, &[]);
        assert_eq!(out.len(), MAX_ADVERTISED_DNS, "capped");
        assert!(!out.contains(&v4(127, 0, 0, 53)), "loopback rejected");
        let legacy = vec!["127.0.0.53".to_string(), "not-an-ip".to_string()];
        let (out2, _) = advertised_dns_servers(&[], &legacy);
        assert_eq!(out2, vec![BUILTIN_DNS], "unusable legacy strings fall back");
    }

    #[test]
    fn advertised_dns_private_always_rejected() {
        // F2 (Maya's gate): ALL private/CGNAT/ULA addresses are rejected —
        // no DNS listener on the tun_ip and the uplink filter denies the
        // gateway and the pool, so an in-subnet resolver can never work.
        let tun = vec![
            v4(10, 200, 0, 2),  // inside the TUN subnet: still rejected
            v4(192, 168, 1, 1), // LAN: rejected
            v4(10, 0, 5, 1),    // RFC1918: rejected
            v4(100, 64, 0, 1),  // CGNAT: rejected
            v4(9, 9, 9, 9),     // public: kept
            std::net::IpAddr::V6("2001:4860:4860::8888".parse().unwrap()), // v6: dropped
        ];
        let (out, _) = advertised_dns_servers(&tun, &[]);
        assert_eq!(
            out,
            vec![v4(9, 9, 9, 9)],
            "all private resolvers rejected, v6 dropped"
        );
    }

    #[test]
    fn advertised_dns_empty_default_network_is_builtin_fallback() {
        // F1 (Maya's gate): with no [server.network] section the default
        // legacy list is empty, so the built-in fallback is advertised —
        // not a hardcoded 1.1.1.1.
        let network = NetworkConfig::default();
        assert!(network.dns_servers.is_empty(), "legacy default is empty");
        let (out, legacy_used) = advertised_dns_servers(&[], &network.dns_servers);
        assert_eq!(out, vec![BUILTIN_DNS]);
        assert!(!legacy_used);
    }

    #[test]
    fn advertised_dns_dedupes_before_cap_and_falls_back_without_legacy_flag() {
        // Dedupe: six copies of 9.9.9.9 occupy one slot.
        let tun = vec![
            v4(9, 9, 9, 9),
            v4(9, 9, 9, 9),
            v4(9, 9, 9, 9),
            v4(9, 9, 9, 9),
            v4(9, 9, 9, 9),
            v4(9, 9, 9, 9),
        ];
        let (out, _) = advertised_dns_servers(&tun, &[]);
        assert_eq!(out, vec![v4(9, 9, 9, 9)], "deduped before the cap");
        // Cap: the exact FIRST four usable literals survive, in order.
        let tun2 = vec![
            v4(203, 0, 113, 1),
            v4(203, 0, 113, 2),
            v4(203, 0, 113, 3),
            v4(203, 0, 113, 4),
            v4(203, 0, 113, 5),
            v4(203, 0, 113, 6),
        ];
        let (out2, _) = advertised_dns_servers(&tun2, &[]);
        assert_eq!(
            out2,
            vec![
                v4(203, 0, 113, 1),
                v4(203, 0, 113, 2),
                v4(203, 0, 113, 3),
                v4(203, 0, 113, 4)
            ],
            "exact first four survive, order kept"
        );
        // All-filtered tun list falls through to legacy, then builtin —
        // but the legacy DEPRECATION flag stays false: the tun field was
        // set, so "move it to [server.tun]" would be wrong (#74 review
        // low). The list itself still falls back.
        let bad = vec![v4(0, 0, 0, 0)];
        let (out3, legacy3) = advertised_dns_servers(&bad, &["8.8.4.4".to_string()]);
        assert_eq!(out3, vec![v4(8, 8, 4, 4)]);
        assert!(
            !legacy3,
            "all-filtered tun list falls back without the deprecation flag"
        );
        let (out4, legacy4) = advertised_dns_servers(&bad, &[]);
        assert_eq!(out4, vec![BUILTIN_DNS]);
        assert!(!legacy4, "then to builtin");
    }

    use super::ServerConfig;

    fn load_str(name: &str, content: &str) -> anyhow::Result<ServerConfig> {
        let path =
            std::env::temp_dir().join(format!("rvpn-cfg-test-{name}-{}.toml", std::process::id()));
        std::fs::write(&path, content).unwrap();
        let r = ServerConfig::load(&path);
        let _ = std::fs::remove_file(&path);
        r
    }

    #[test]
    fn valid_server_section_parses() {
        let cfg = load_str(
            "valid",
            "[server]\nbind_address = \"0.0.0.0:443\"\n\n[server.tun]\nenabled = true\n",
        )
        .unwrap();
        assert!(cfg.tun.enabled);
        assert_eq!(cfg.bind_address, "0.0.0.0:443");
    }

    #[test]
    fn flat_known_keys_still_parse() {
        let cfg = load_str("flat", "bind_address = \"127.0.0.1:9443\"\n").unwrap();
        assert_eq!(cfg.bind_address, "127.0.0.1:9443");
    }

    #[test]
    fn typo_key_in_server_section_refused() {
        // `bind_adress` must not fall back to the default bind.
        let err = load_str("typo", "[server]\nbind_adress = \"0.0.0.0:443\"\n").unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("bind_adress"),
            "error should name the key: {msg}"
        );
    }

    #[test]
    fn root_level_tun_section_refused() {
        // The pre-fix trap: `[tun]` at root was silently dropped and the
        // server ran with tun.enabled = false.
        let err = load_str("roottun", "[server]\n\n[tun]\nenabled = true\n").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("tun"), "error should name the section: {msg}");
    }

    #[test]
    fn misplaced_admission_section_refused() {
        // The security case: a root-level `[admission]` looked enabled but
        // the server ran pre-admission behaviour.
        let err = load_str("rootadm", "[server]\n\n[admission]\nenabled = true\n").unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("admission"),
            "error should name the section: {msg}"
        );
    }

    #[test]
    fn unknown_top_level_key_refused() {
        // A real top-level key comes BEFORE any section header; a key after
        // `[server]` belongs to `server` (covered by the typo test above).
        let err = load_str("topkey", "bogus_key = 1\n\n[server]\n").unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("bogus_key"),
            "error should name the key: {msg}"
        );
    }

    #[test]
    fn invalid_admission_mode_value_refused() {
        // The other half of the trap: a typo'd mode VALUE must fail the
        // startup parse, not map to a default. The loaded config feeds the
        // same parse_admission_mode call startup makes (main.rs).
        let cfg = load_str(
            "badmode",
            "[server]\n\n[server.admission]\nenabled = true\nmode = \"enfroce\"\n",
        )
        .unwrap();
        let err = crate::admission::parse_admission_mode(&cfg.admission.mode).unwrap_err();
        assert!(
            err.contains("enfroce"),
            "error should name the value: {err}"
        );
    }

    #[test]
    fn typo_in_nested_section_refused() {
        let err =
            load_str("nestedtypo", "[server]\n\n[server.tun]\nenabledd = true\n").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("enabledd"), "error should name the key: {msg}");
    }

    #[test]
    fn config_paths_resolve_beside_the_file_in_toml_and_json() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("server config 配置");
        std::fs::create_dir(&directory).unwrap();
        let identity = rvpn_core::crypto::IdentityKey::generate();
        identity.save(&directory.join("identity.key")).unwrap();
        let raw = r#"
bind_address = "127.0.0.1:19443"
tls_cert_file = "./certs/cert.pem"
tls_key_file = "./certs/key.pem"
identity_key_file = "./identity.key"
prekey_bundle_file = "./bundle.json"
decoy_root = "./website"
[acme]
cache_dir = "./cache/acme"
"#;
        let root: ServerConfig = toml::from_str(raw).unwrap();
        let wrapped_toml = format!("[server]\n{}", raw.replace("[acme]", "[server.acme]"));
        let root_json = serde_json::to_string(&root).unwrap();
        for (name, contents) in [
            ("root.toml", raw.to_string()),
            ("wrapped.toml", wrapped_toml),
            ("root.json", root_json),
        ] {
            let path = directory.join(name);
            std::fs::write(&path, contents).unwrap();
            let config = ServerConfig::load(&path).unwrap();
            assert_eq!(config.bind_address, "127.0.0.1:19443");
            assert_eq!(config.tls_cert_file, directory.join("certs/cert.pem"));
            assert_eq!(config.tls_key_file, directory.join("certs/key.pem"));
            assert_eq!(
                config.prekey_bundle_file,
                Some(directory.join("bundle.json"))
            );
            assert_eq!(config.decoy_root, Some(directory.join("website")));
            assert_eq!(config.acme.cache_dir, directory.join("cache/acme"));
            let loaded = rvpn_core::crypto::IdentityKey::load(&config.identity_key_file).unwrap();
            assert_eq!(loaded.verifying_key, identity.verifying_key);
        }
    }

    #[test]
    fn absolute_paths_are_preserved_and_missing_destinations_need_not_exist() {
        let temp = tempfile::tempdir().unwrap();
        let config = ServerConfig {
            tls_cert_file: temp.path().join("cert.pem"),
            tls_key_file: temp.path().join("key.pem"),
            identity_key_file: temp.path().join("identity.key"),
            prekey_bundle_file: Some(temp.path().join("bundle.json")),
            decoy_root: Some(temp.path().join("site")),
            acme: AcmeConfig {
                cache_dir: temp.path().join("cache"),
                ..AcmeConfig::default()
            },
            ..ServerConfig::default()
        };
        let path = temp.path().join("server.json");
        std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        let loaded = ServerConfig::load(&path).unwrap();
        assert_eq!(loaded.tls_cert_file, config.tls_cert_file);
        assert_eq!(loaded.tls_key_file, config.tls_key_file);
        assert_eq!(loaded.identity_key_file, config.identity_key_file);
        assert_eq!(loaded.prekey_bundle_file, config.prekey_bundle_file);
        assert_eq!(loaded.decoy_root, config.decoy_root);
        assert_eq!(loaded.acme.cache_dir, config.acme.cache_dir);
    }

    #[test]
    fn defaulted_paths_are_not_moved_beside_config() {
        // Keys the file never sets keep their serde defaults verbatim, so an
        // existing deployment that relies on the working directory keeps
        // finding its certificates, identity key and ACME cache.
        let temp = tempfile::tempdir().unwrap();
        for (name, contents) in [
            ("root.toml", "bind_address = \"127.0.0.1:19443\"\n"),
            (
                "wrapped.toml",
                "[server]\nbind_address = \"127.0.0.1:19443\"\n",
            ),
            ("root.json", r#"{"bind_address": "127.0.0.1:19443"}"#),
        ] {
            let path = temp.path().join(name);
            std::fs::write(&path, contents).unwrap();
            let config = ServerConfig::load(&path).unwrap();
            let defaults = ServerConfig::default();
            assert_eq!(config.tls_cert_file, defaults.tls_cert_file, "{name}");
            assert_eq!(config.tls_key_file, defaults.tls_key_file, "{name}");
            assert_eq!(
                config.identity_key_file, defaults.identity_key_file,
                "{name}"
            );
            assert_eq!(config.acme.cache_dir, defaults.acme.cache_dir, "{name}");
            assert!(config.tls_cert_file.is_relative(), "{name}");
            assert_eq!(
                config.admission.allow_file, defaults.admission.allow_file,
                "{name}"
            );
        }
    }

    #[test]
    fn state_left_in_working_directory_refuses_to_load() {
        let temp = tempfile::tempdir().unwrap();
        let conf = temp.path().join("conf");
        let work = temp.path().join("work");
        std::fs::create_dir(&conf).unwrap();
        std::fs::create_dir(&work).unwrap();
        let path = conf.join("server.toml");
        std::fs::write(
            &path,
            "[server]\nidentity_key_file = \"keys/server_identity.key\"\n\
             [server.admission]\nallow_file = \"clients.json\"\n",
        )
        .unwrap();

        // Neither location exists: loads as before.
        let config = ServerConfig::load_from(&path, Some(&work)).unwrap();
        assert_eq!(
            config.identity_key_file,
            conf.join("keys/server_identity.key")
        );

        // Only the old working-directory identity key exists: refuse.
        std::fs::create_dir(work.join("keys")).unwrap();
        std::fs::write(work.join("keys/server_identity.key"), "old").unwrap();
        let msg = format!(
            "{:#}",
            ServerConfig::load_from(&path, Some(&work)).unwrap_err()
        );
        assert!(msg.contains("identity_key_file"), "{msg}");
        assert!(
            msg.contains(&format!("{:?}", conf.join("keys/server_identity.key"))),
            "{msg}"
        );
        assert!(
            msg.contains(&format!("{:?}", work.join("keys/server_identity.key"))),
            "{msg}"
        );

        // The key has been moved beside the config: loads.
        std::fs::create_dir(conf.join("keys")).unwrap();
        std::fs::write(conf.join("keys/server_identity.key"), "new").unwrap();
        assert!(ServerConfig::load_from(&path, Some(&work)).is_ok());

        // Nested keys are checked too: an admission allow-list left behind.
        std::fs::write(work.join("clients.json"), "{}").unwrap();
        let msg = format!(
            "{:#}",
            ServerConfig::load_from(&path, Some(&work)).unwrap_err()
        );
        assert!(msg.contains("admission.allow_file"), "{msg}");
    }

    #[test]
    fn written_admission_paths_resolve_beside_config() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("etc");
        std::fs::create_dir(&directory).unwrap();
        let admission = "allow_file = \"./clients.json\"\n\
                         pending_file = \"state/pending.json\"\n\
                         audit_file = \"/var/log/rvpn-audit.log\"\n";
        for (name, contents) in [
            ("root.toml", format!("[admission]\n{admission}")),
            (
                "wrapped.toml",
                format!("[server]\n[server.admission]\n{admission}"),
            ),
            (
                "root.json",
                r#"{"admission": {"allow_file": "./clients.json",
                    "pending_file": "state/pending.json",
                    "audit_file": "/var/log/rvpn-audit.log"}}"#
                    .to_string(),
            ),
        ] {
            let path = directory.join(name);
            std::fs::write(&path, contents).unwrap();
            let config = ServerConfig::load(&path).unwrap();
            assert_eq!(
                config.admission.allow_file,
                directory.join("clients.json"),
                "{name}"
            );
            assert_eq!(
                config.admission.pending_file,
                directory.join("state/pending.json"),
                "{name}"
            );
            assert_eq!(
                config.admission.audit_file,
                PathBuf::from("/var/log/rvpn-audit.log"),
                "{name}"
            );
            // Unwritten siblings keep their defaults.
            assert_eq!(
                config.identity_key_file,
                ServerConfig::default().identity_key_file,
                "{name}"
            );
        }
    }
}
