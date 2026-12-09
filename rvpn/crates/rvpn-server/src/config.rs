//! Server configuration

use std::path::PathBuf;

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
    /// Defaults to `"acme-cache"` next to the server binary.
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
    /// Load configuration from file
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");

        match ext {
            "toml" => {
                // Pick the format by inspection, not trial-and-error, so a
                // typo'd key reports the real offending key instead of the
                // failed first parse's artifact. The wrapper carries
                // deny_unknown_fields, so a root-level `[tun]` or a stray
                // top-level key is refused here rather than silently
                // dropped onto defaults.
                let value: toml::Value = toml::from_str(&content)?;
                if value.get("server").is_some() {
                    Ok(toml::from_str::<ConfigWrapper>(&content)?.server)
                } else {
                    Ok(toml::from_str(&content)?)
                }
            }
            "json" => Ok(serde_json::from_str(&content)?),
            _ => anyhow::bail!("Unsupported config format: {}", ext),
        }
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
            dns_servers: vec!["1.1.1.1".to_string()],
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
const MAX_ADVERTISED_DNS: usize = 4;
/// Built-in fallback when neither `[server.tun].dns_servers` nor the
/// legacy `[server.network].dns_servers` supplies a resolver.
const BUILTIN_DNS: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));

/// DNS servers advertised to clients in the VirtualIp assignment
/// (public #66): `[server.tun].dns_servers` when set; otherwise the
/// legacy `[server.network].dns_servers` (kept for backward
/// compatibility — that field used to be the only place to say this and
/// existing configs rely on it); otherwise the built-in fallback.
/// Resolvers must be usable IP literals — loopback, link-local,
/// multicast and unspecified are rejected — and the list is capped.
/// Returns the list and whether the legacy field supplied it.
/// True when a v4 address is private (RFC1918) or CGNAT (100.64.0.0/10).
fn is_private_v4(v4: &std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 10
        || (o[0] == 172 && o[1] >= 16 && o[1] <= 31)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && o[1] >= 64 && o[1] <= 127)
}

/// True when `a` is inside the (network, prefix) subnet.
fn v4_in_subnet(a: &std::net::Ipv4Addr, net: &std::net::Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask: u32 = if prefix >= 32 {
        !0
    } else {
        !0u32 << (32 - prefix)
    };
    (u32::from(*a) & mask) == (u32::from(*net) & mask)
}

/// Parse "10.200.0.1/24" into (network, prefix); None on any parse error
/// (fail closed: no private resolvers are then advertised).
fn parse_tun_subnet(cidr: &str) -> Option<(std::net::Ipv4Addr, u8)> {
    let (ip_s, prefix_s) = cidr.split_once('/')?;
    let ip: std::net::Ipv4Addr = ip_s.parse().ok()?;
    let prefix: u8 = prefix_s.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask: u32 = if prefix == 0 {
        0
    } else if prefix >= 32 {
        !0
    } else {
        !0u32 << (32 - prefix)
    };
    let net = std::net::Ipv4Addr::from(u32::from(ip) & mask);
    Some((net, prefix))
}

/// DNS servers advertised to clients in the VirtualIp assignment
/// (public #66): `[server.tun].dns_servers` when set; otherwise the
/// legacy `[server.network].dns_servers` (kept for backward
/// compatibility — that field used to be the only place to say this and
/// existing configs rely on it); otherwise the built-in fallback.
/// Resolvers must be usable IP literals — loopback, link-local,
/// multicast and unspecified are rejected — and private/LAN addresses
/// (RFC1918, CGNAT, ULA) are accepted only inside the server's own TUN
/// subnet (the gateway/DNS proxy the client can actually reach through
/// the tunnel). IPv6 is dropped: the lease is IPv4-only. The list is
/// capped. Returns the list and whether the legacy field supplied it.
pub fn advertised_dns_servers(
    tun_dns: &[std::net::IpAddr],
    legacy_dns: &[String],
    tun_cidr: &str,
) -> (Vec<std::net::IpAddr>, bool) {
    let subnet = parse_tun_subnet(tun_cidr);
    fn usable(ip: &std::net::IpAddr, subnet: &Option<(std::net::Ipv4Addr, u8)>) -> bool {
        match ip {
            std::net::IpAddr::V4(v4) => {
                if v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_unspecified()
                {
                    return false;
                }
                if is_private_v4(v4) {
                    return match subnet {
                        Some((net, prefix)) => v4_in_subnet(v4, net, *prefix),
                        None => false,
                    };
                }
                true
            }
            std::net::IpAddr::V6(_) => false, // IPv4-only lease: never advertise v6
        }
    }
    if !tun_dns.is_empty() {
        let out: Vec<std::net::IpAddr> = tun_dns
            .iter()
            .copied()
            .filter(|ip| usable(ip, &subnet))
            .take(MAX_ADVERTISED_DNS)
            .collect();
        return (out, false);
    }
    let legacy: Vec<std::net::IpAddr> = legacy_dns
        .iter()
        .filter_map(|s| s.parse().ok())
        .filter(|ip| usable(ip, &subnet))
        .take(MAX_ADVERTISED_DNS)
        .collect();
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
        let (out, legacy_used) = advertised_dns_servers(&tun, &legacy, "10.200.0.1/24");
        assert_eq!(out, tun);
        assert!(!legacy_used, "tun list wins, legacy not used");
    }

    #[test]
    fn advertised_dns_legacy_feeds_when_tun_unset() {
        let legacy = vec!["8.8.8.8".to_string(), "8.8.4.4".to_string()];
        let (out, legacy_used) = advertised_dns_servers(&[], &legacy, "10.200.0.1/24");
        assert_eq!(out, vec![v4(8, 8, 8, 8), v4(8, 8, 4, 4)]);
        assert!(legacy_used, "legacy field feeds the advertisement");
    }

    #[test]
    fn advertised_dns_fallback_when_both_unset() {
        let (out, legacy_used) = advertised_dns_servers(&[], &[], "10.200.0.1/24");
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
        let (out, _) = advertised_dns_servers(&tun, &[], "10.200.0.1/24");
        assert_eq!(out.len(), MAX_ADVERTISED_DNS, "capped");
        assert!(!out.contains(&v4(127, 0, 0, 53)), "loopback rejected");
        let legacy = vec!["127.0.0.53".to_string(), "not-an-ip".to_string()];
        let (out2, _) = advertised_dns_servers(&[], &legacy, "10.200.0.1/24");
        assert_eq!(out2, vec![BUILTIN_DNS], "unusable legacy strings fall back");
    }

    #[test]
    fn advertised_dns_private_only_inside_tun_subnet() {
        let tun = vec![
            v4(10, 200, 0, 2),  // inside TUN subnet (10.200.0.0/24): allowed
            v4(192, 168, 1, 1), // LAN: rejected
            v4(10, 0, 5, 1),    // RFC1918 outside subnet: rejected
            v4(100, 64, 0, 1),  // CGNAT outside subnet: rejected
            v4(9, 9, 9, 9),     // public: allowed
            std::net::IpAddr::V6("2001:4860:4860::8888".parse().unwrap()), // v6: dropped (v4-only lease)
        ];
        let (out, _) = advertised_dns_servers(&tun, &[], "10.200.0.1/24");
        assert_eq!(
            out,
            vec![v4(10, 200, 0, 2), v4(9, 9, 9, 9)],
            "private allowed only inside the TUN subnet, v6 dropped"
        );
        // Unparsable TUN CIDR: fail closed — no private resolvers.
        let (out2, _) = advertised_dns_servers(&tun, &[], "garbage");
        assert_eq!(out2, vec![v4(9, 9, 9, 9)], "bad CIDR rejects all private");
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
}
