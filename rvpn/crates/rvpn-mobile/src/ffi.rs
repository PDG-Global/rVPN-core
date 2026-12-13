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

//! R-VPN Mobile FFI - Minimal TunConfig for iOS Direct TUN
//!
//! This file contains only TunConfig which is needed by ios_tun and ios_tun_ffi.
//! All legacy FFI code has been removed as iOS uses ios-direct-tun exclusively.

use serde::{Deserialize, Serialize};
use tracing::warn;

/// Configuration for TUN mode
/// Last-good server IP persistence: a restart re-seeds the dial
/// target from disk, so reconnect works even when DNS is dead at boot.
/// The file lives next to the identity key (the app-group container on
/// Apple, the app's files dir on Android) and holds one "host ip" line
/// per server hostname, so an extra exit's resolution never overwrites
/// the default server's entry.
pub fn last_server_ip_path(identity_key_path: &std::path::Path) -> std::path::PathBuf {
    identity_key_path.with_extension("last-server-ip")
}

/// Public Internet addresses only — a persisted private/loopback IP
/// would dial into the local network after a restart.
fn is_public_ip(ip: &std::net::IpAddr) -> bool {
    // Canonicalize first: a v4-mapped v6 literal (::ffff:192.168.1.1)
    // must be judged by its v4 classes.
    let ip = ip.to_canonical();
    match &ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // CGNAT 100.64/10
                || o[0] >= 224
                // Benchmark testing 198.18.0.0/15 (RFC 2544/5180)
                || (o[0] == 198 && (18..=19).contains(&o[1]))
                // 192.0.0.0/24 (IANA special-purpose) and
                // 192.0.2.0/24 (TEST-NET-1 documentation)
                || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
                // TEST-NET-2 / TEST-NET-3 (documentation)
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113))
        }
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // unique-local fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                // Documentation 2001:db8::/32
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)
                // Discard-only 100::/64 (RFC 6666)
                || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
                // Teredo 2001::/32
                || (seg[0] == 0x2001 && seg[1] == 0)
                // NAT64 (64:ff9b::/96) whose embedded v4 is not public
                || (seg[0] == 0x0064
                    && seg[1] == 0xff9b
                    && seg[2] == 0
                    && seg[3] == 0
                    && seg[4] == 0
                    && seg[5] == 0
                    && !is_public_ip(&std::net::IpAddr::V4(std::net::Ipv4Addr::from([
                        (seg[6] >> 8) as u8,
                        (seg[6] & 0xff) as u8,
                        (seg[7] >> 8) as u8,
                        (seg[7] & 0xff) as u8,
                    ]))))
                // 6to4 (2002::/16) whose embedded v4 is not public
                || (seg[0] == 0x2002
                    && !is_public_ip(&std::net::IpAddr::V4(std::net::Ipv4Addr::from([
                        (seg[1] >> 8) as u8,
                        (seg[1] & 0xff) as u8,
                        (seg[2] >> 8) as u8,
                        (seg[2] & 0xff) as u8,
                    ])))))
        }
    }
}

/// Read the persisted last-good IP for `host`; a missing/corrupt file
/// or an absent/mismatched host yields None (never a panic).
pub fn load_last_server_ip(
    identity_key_path: &std::path::Path,
    host: &str,
) -> Option<std::net::IpAddr> {
    let body = std::fs::read_to_string(last_server_ip_path(identity_key_path)).ok()?;
    for line in body.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(h), Some(ip)) = (parts.next(), parts.next()) {
            if h == host {
                return ip.parse::<std::net::IpAddr>().ok().filter(is_public_ip);
            }
        }
    }
    None
}

/// Persist the last-good IP for `host` (atomic tmp + rename, mode
/// 0600). Non-public addresses are never written.
pub fn store_last_server_ip(identity_key_path: &std::path::Path, host: &str, ip: std::net::IpAddr) {
    // One shared tmp path must never race: several sessions can
    // re-resolve after the same network change.
    static STORE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _hold = STORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !is_public_ip(&ip) {
        return;
    }
    let path = last_server_ip_path(identity_key_path);
    let mut lines: Vec<String> = std::fs::read_to_string(&path)
        .ok()
        .map(|body| {
            body.lines()
                .filter(|line| line.split_whitespace().next() != Some(host))
                .map(|line| line.to_string())
                .collect()
        })
        .unwrap_or_default();
    lines.push(format!("{host} {ip}"));
    let tmp = path.with_extension("last-server-ip.tmp");
    // 0600 at open time, not after the write (no world-readable
    // window), and no symlink following: the tmp path is inside the
    // sandbox, but O_NOFOLLOW closes the swap-race shape outright.
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let written = opts
        .open(&tmp)
        .and_then(|mut f| std::io::Write::write_all(&mut f, (lines.join("\n") + "\n").as_bytes()));
    if let Err(e) = written {
        warn!(
            "[Tun] failed to persist the server IP to {}: {}",
            tmp.display(),
            e
        );
        return;
    }
    // A leftover tmp file (after a crash) can exist with wider
    // permissions: the open-time mode only applies on CREATE.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = std::fs::rename(&tmp, &path) {
        warn!(
            "[Tun] failed to install the server IP file {}: {}",
            path.display(),
            e
        );
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunConfig {
    /// Server WebSocket address
    pub server_address: String,
    /// Path to identity key file
    pub identity_key_path: String,
    /// Path to server prekey bundle JSON file
    pub prekey_bundle_path: String,
    /// DNS servers (optional)
    #[serde(default)]
    pub dns_servers: Vec<String>,
    /// Explicit DNS choice per profile (public #66, Android parity with
    /// Mac/iPhone #178), compared case-insensitively: "server" = the
    /// resolvers the server advertises in the push, "custom" = the
    /// user's own `dns_servers` list. When absent, a non-empty
    /// `dns_servers` list implies "custom" on the CLI and Android
    /// (legacy profiles predate the mode key) but "server" on Apple —
    /// the app editor sets the mode explicitly, so Apple never infers
    /// it from a list. Unknown values fall back to "server".
    #[serde(default)]
    pub dns_mode: Option<String>,
    /// The physical network's own DNS servers (option B, #79), read by
    /// the app from the interface/DHCP (Android: the underlying
    /// network's link properties, never the VPN network's). In custom
    /// mode, bypass lookups go to exactly these over the physical
    /// interface; empty means "none found" and bypass lookups fail.
    #[serde(default)]
    pub physical_dns_servers: Vec<String>,
    /// Networks to bypass VPN (CIDR notation, optional)
    #[serde(default)]
    pub bypass_networks: Vec<String>,
    /// MTU setting (default: 1420)
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Split tunnel enabled (optional)
    #[serde(default)]
    pub split_tunnel_enabled: bool,
    /// Built-in bypass countries (optional)
    #[serde(default)]
    pub builtin_bypass_countries: Vec<String>,
    /// Bypass domains (optional)
    #[serde(default)]
    pub bypass_domains: Vec<String>,
    /// Tunnel domains (optional)
    #[serde(default)]
    pub tunnel_domains: Vec<String>,
    /// Block ads (optional)
    #[serde(default)]
    pub block_ads: bool,
    /// Local DNS server bind address (default: 127.0.0.1:53)
    #[serde(default = "default_dns_bind_addr")]
    pub dns_bind_addr: String,
    /// Enable local DNS proxy (default: false)
    #[serde(default)]
    pub enable_dns_proxy: bool,
    /// Stealth ClientHello mimicry: "chrome", "firefox", "safari", "none".
    /// This selects which browser's TLS handshake shape we imitate to blend
    /// in with normal HTTPS traffic and evade DPI classifiers.
    ///
    /// Renamed from `tls_fingerprint` to make room for `server_identity_pin`
    /// (below) — the old name was misleading because "fingerprint" already
    /// means "server identity hash" in TOFU-land. The `alias` keeps old
    /// on-disk configs deserialising.
    #[serde(default, alias = "tlsFingerprint")]
    pub stealth_fingerprint: Option<String>,
    /// TOFU pin of the server's X3DH Ed25519 identity key, canonical
    /// `ik:1:<base32>` (see `rvpn_core::identity_pin`).
    ///
    /// - `Some(_)` — enforce on handshake. Any mismatch returns
    ///   `Error::ServerIdentityMismatch { expected, actual }`.
    /// - `None`   — TOFU capture path. The app calls
    ///   `rvpn_tun_get_server_identity()` after `Connected` and writes the
    ///   returned pin into the profile.
    ///
    /// `serverFingerprint` alias covers the legacy Swift/Kotlin field name
    /// that older builds still use for the same slot.
    #[serde(default, alias = "serverFingerprint")]
    pub server_identity_pin: Option<String>,
    /// Whether this server has already proved signed X25519 support. Once true,
    /// unsigned ServerHello messages are rejected as a downgrade.
    #[serde(default)]
    pub signed_x25519_seen: bool,
    /// Allow capture when no identity pin is stored. Disable to fail closed.
    #[serde(default = "default_true")]
    pub trust_on_first_use: bool,
    /// Path to JSON file mapping country codes to CIDR arrays.
    /// Format: {"CN": ["1.0.1.0/24", ...]}
    /// Used instead of compiled-in builtin IPs.
    #[serde(default)]
    pub country_ips_file: Option<String>,
    /// Additional named exit servers for multi-server routing (optional).
    ///
    /// The top-level `server_address` + `prekey_bundle_path` form the
    /// implicit `"default"` exit; entries here add more, keyed by `name`.
    /// The client identity key is shared across all servers (SSH-model —
    /// one client key, many hosts). Traffic is steered by `routing` below:
    /// domain rules are learned via DNS interception, IP/CIDR rules match
    /// packet destinations directly. Routed exits never silently fall back
    /// to the default server.
    #[serde(default)]
    pub extra_servers: Vec<MobileServerEntry>,
    /// Per-exit routing rules, keyed by server `name` from `extra_servers`.
    /// Same semantics as the CLI's `[routing.<name>]` sections. Rules for
    /// `"default"` are rejected (unmatched traffic already goes there).
    #[serde(default)]
    pub routing: std::collections::HashMap<String, rvpn_split_tunnel::RoutingRule>,
}

/// An additional named exit server for multi-server Direct TUN routing.
///
/// Mirrors the CLI's `[[server]]` block (`ServerEntry` in rvpn-client) but
/// with mobile's camelCase JSON and file-path bundle reference.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileServerEntry {
    /// Symbolic name used as the key in `routing`. Must be unique and
    /// cannot be `"default"`.
    pub name: String,
    /// WebSocket address (e.g. `wss://sg.example.com:443/api/v1/ws`).
    pub address: String,
    /// Path to this server's X3DH prekey bundle JSON (app-group container).
    pub prekey_bundle_path: String,
    /// Optional pinned identity fingerprint (`ik:1:<base32>`). If unset,
    /// this exit uses TOFU like the default server.
    #[serde(default, alias = "serverFingerprint")]
    pub server_identity_pin: Option<String>,
    /// Whether a valid signed X25519 proof has been seen for this exit.
    #[serde(default)]
    pub signed_x25519_seen: bool,
    /// TLS SNI hostname (optional; defaults to the URL host).
    #[serde(default)]
    pub sni_hostname: Option<String>,
}

fn default_dns_bind_addr() -> String {
    "127.0.0.1:5353".to_string()
}

fn default_mtu() -> u16 {
    1420
}

fn default_true() -> bool {
    true
}

pub(crate) fn ensure_tofu_allowed(pin: Option<&str>, enabled: bool) -> anyhow::Result<()> {
    if !enabled && pin.map(str::trim).filter(|pin| !pin.is_empty()).is_none() {
        anyhow::bail!("server identity pin is required when trust on first use is disabled");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tofu_disabled_requires_a_pin() {
        assert!(ensure_tofu_allowed(None, false).is_err());
        assert!(ensure_tofu_allowed(Some(" "), false).is_err());
        assert!(ensure_tofu_allowed(None, true).is_ok());
        assert!(ensure_tofu_allowed(Some("ik:1:test"), false).is_ok());
    }

    #[test]
    fn tofu_setting_defaults_to_enabled_for_legacy_configs() {
        let config: TunConfig = serde_json::from_value(serde_json::json!({
            "serverAddress": "wss://example.com/connect",
            "identityKeyPath": "identity.key",
            "prekeyBundlePath": "bundle.json"
        }))
        .unwrap();
        assert!(config.trust_on_first_use);
    }

    /// Last-good server IP persistence: a restart re-seeds the dial
    /// target from disk, keyed by hostname; a corrupt file, a host
    /// mismatch or a non-public IP is ignored, never a panic.
    #[test]
    fn last_server_ip_persists_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("identity.key");
        let host = "vpn.example.com";
        assert_eq!(
            super::load_last_server_ip(&key, host),
            None,
            "no file -> None"
        );
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 4, 4));
        super::store_last_server_ip(&key, host, ip);
        assert_eq!(
            super::load_last_server_ip(&key, host),
            Some(ip),
            "a restart reads the persisted IP"
        );
        // A different host (an extra exit) neither reads nor overwrites it.
        assert_eq!(super::load_last_server_ip(&key, "exit.example.com"), None);
        let exit_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
        super::store_last_server_ip(&key, "exit.example.com", exit_ip);
        assert_eq!(super::load_last_server_ip(&key, host), Some(ip));
        assert_eq!(
            super::load_last_server_ip(&key, "exit.example.com"),
            Some(exit_ip)
        );
        // Non-public addresses are never written.
        super::store_last_server_ip(
            &key,
            "lan",
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        );
        assert_eq!(super::load_last_server_ip(&key, "lan"), None);
        std::fs::write(super::last_server_ip_path(&key), "junk").unwrap();
        assert_eq!(
            super::load_last_server_ip(&key, host),
            None,
            "corrupt file -> None"
        );
    }

    /// Non-public ranges are never persisted: private, loopback,
    /// CGNAT, documentation, benchmark, NAT64 and 6to4 embeddings of
    /// non-public v4s, and the v4-mapped-v6 forms of them.
    #[test]
    fn public_ip_filter_rejects_non_public_ranges() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let rejected: Vec<IpAddr> = vec![
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 0, 9)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            IpAddr::V6("100::1".parse().unwrap()),
            IpAddr::V6("2001::1".parse().unwrap()),
            // NAT64 / 6to4 wrapping a private or loopback v4.
            IpAddr::V6("64:ff9b::c0a8:101".parse().unwrap()),
            IpAddr::V6("2002:7f00:1::".parse().unwrap()),
            // v4-mapped v6 of a private v4.
            IpAddr::V6("::ffff:192.168.1.1".parse().unwrap()),
            IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
        ];
        for ip in &rejected {
            assert!(!super::is_public_ip(ip), "{ip} must not persist");
        }
        let accepted: Vec<IpAddr> = vec![
            IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
        ];
        for ip in &accepted {
            assert!(super::is_public_ip(ip), "{ip} must persist");
        }
    }

    /// Concurrent stores never lose entries: several sessions can
    /// re-resolve after the same network change.
    #[test]
    fn concurrent_saved_ip_stores_lose_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("identity.key");
        let hosts: Vec<String> = (0..8).map(|i| format!("host{i}.example.com")).collect();
        std::thread::scope(|scope| {
            for (i, host) in hosts.iter().enumerate() {
                let key = key.clone();
                scope.spawn(move || {
                    for _ in 0..5 {
                        super::store_last_server_ip(
                            &key,
                            host,
                            std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 4, (4 + i) as u8)),
                        );
                    }
                });
            }
        });
        for host in &hosts {
            assert!(
                super::load_last_server_ip(&key, host).is_some(),
                "{host} must survive concurrent stores"
            );
        }
    }

    /// The persisted file is 0600 from the start, and a leftover tmp
    /// file with wider permissions is tightened before the rename.
    #[cfg(unix)]
    #[test]
    fn saved_ip_file_is_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("identity.key");
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 4, 4));
        super::store_last_server_ip(&key, "vpn.example.com", ip);
        let path = super::last_server_ip_path(&key);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "persisted file mode is 0600, got {mode:o}");

        // A leftover 0644 tmp file must not survive the rename.
        let tmp = path.with_extension("last-server-ip.tmp");
        std::fs::write(
            &tmp,
            "leftover
",
        )
        .unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();
        super::store_last_server_ip(&key, "vpn.example.com", ip);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "leftover tmp is tightened to 0600, got {mode:o}"
        );
    }

    /// Maya's surviving-mutant pin: a symlink planted at the tmp path
    /// must NOT be followed (O_NOFOLLOW) — the victim stays untouched
    /// and the store is skipped.
    #[cfg(unix)]
    #[test]
    fn saved_ip_tmp_symlink_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("identity.key");
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, "untouched\n").unwrap();
        let path = super::last_server_ip_path(&key);
        let tmp = path.with_extension("last-server-ip.tmp");
        std::os::unix::fs::symlink(&victim, &tmp).unwrap();
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 4, 4));
        super::store_last_server_ip(&key, "vpn.example.com", ip);
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "untouched\n",
            "the symlink target is never written"
        );
        assert!(
            std::fs::symlink_metadata(&tmp).unwrap().file_type().is_symlink(),
            "the planted symlink is left in place"
        );
    }
}
