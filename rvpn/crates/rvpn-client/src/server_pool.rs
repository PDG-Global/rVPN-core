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

// Multi-server routing pool.

//! Registry of named servers referenced by the multi-server router.
//!
//! Each entry holds the pre-parsed URL, TLS knobs, and the pre-loaded X3DH
//! prekey bundle so that per-flow dispatch is a cheap `HashMap` lookup —
//! no disk I/O or JSON parsing on the hot path. The client's identity key
//! is shared across all servers (SSH-model: one key, many hosts).

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context as _, Result};

use rvpn_core::crypto::X3DHPublicBundle;
use rvpn_tls::ResumptionStore;

use crate::config::{ClientConfig, ServerEntry, ServerIdentityConfig};

/// The reserved name for the top-level (implicit) server.
/// Defined in `rvpn-split-tunnel` (shared with the mobile crate); re-exported
/// here to keep existing `server_pool::DEFAULT_SERVER_NAME` paths working.
pub use rvpn_split_tunnel::DEFAULT_SERVER_NAME;

/// A resolved server, ready to be handed to `StreamRelay::connect`.
///
/// The `identity_config` is per-server so a pinned `[[server]].fingerprint`
/// can override the top-level TOFU/reject_mismatch settings.
#[derive(Debug, Clone)]
pub struct ResolvedServer {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub sni_hostname: Option<String>,
    pub bundle: Arc<X3DHPublicBundle>,
    pub identity_config: ServerIdentityConfig,
    /// TLS session resumption store for this exit server. One store per exit,
    /// shared (via cheap `Clone`) by every connection this client makes to
    /// the server — pooled tunnel replacements, legacy per-flow relays,
    /// multiplexed reconnects — so reconnects resume the cached TLS 1.3
    /// ticket instead of paying a full handshake. Must outlive individual
    /// connections, which is why it lives here rather than per connection.
    pub resumption: ResumptionStore,
}

/// Registry of all servers keyed by name; `"default"` is always present.
#[derive(Debug, Clone)]
pub struct ServerPool {
    servers: HashMap<String, Arc<ResolvedServer>>,
    default_name: String,
}

impl ServerPool {
    /// Load and resolve every server declared in the config.
    ///
    /// The top-level `server_address` + `prekey_bundle` become the `"default"`
    /// entry; each `[[server]]` block adds another. Fails if any bundle can't
    /// be read, if names collide, or if a `[[server]]` uses the reserved
    /// name `"default"`.
    pub async fn from_config(config: &ClientConfig) -> Result<Self> {
        let mut servers: HashMap<String, Arc<ResolvedServer>> = HashMap::new();

        let default_bundle_path = config.prekey_bundle.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "Prekey bundle file is required for the default server (set `prekey_bundle` in config)"
            )
        })?;
        let default_bundle = load_bundle(default_bundle_path).await?;
        let (host, port, path) = parse_server_url(&config.server_address);
        servers.insert(
            DEFAULT_SERVER_NAME.to_string(),
            Arc::new(ResolvedServer {
                name: DEFAULT_SERVER_NAME.to_string(),
                host,
                port,
                path,
                sni_hostname: config.sni_hostname.clone(),
                bundle: Arc::new(default_bundle),
                identity_config: config.server_identity.clone(),
                resumption: ResumptionStore::new(),
            }),
        );

        for entry in &config.extra_servers {
            let name = entry.name.trim().to_string();
            if name.is_empty() {
                anyhow::bail!("[[server]] entry has empty name");
            }
            if name == DEFAULT_SERVER_NAME {
                anyhow::bail!(
                    "[[server]] name '{}' is reserved; use a different symbolic name",
                    DEFAULT_SERVER_NAME
                );
            }
            if servers.contains_key(&name) {
                anyhow::bail!("Duplicate server name '{}'", name);
            }

            let (host, port, path) = parse_server_url(&entry.address);
            let bundle = load_bundle(&entry.prekey_bundle).await?;
            let identity_config = resolve_identity(&config.server_identity, entry);

            servers.insert(
                name.clone(),
                Arc::new(ResolvedServer {
                    name,
                    host,
                    port,
                    path,
                    sni_hostname: entry.sni_hostname.clone(),
                    bundle: Arc::new(bundle),
                    identity_config,
                    resumption: ResumptionStore::new(),
                }),
            );
        }

        Ok(Self {
            servers,
            default_name: DEFAULT_SERVER_NAME.to_string(),
        })
    }

    /// Return the resolved server for `name`, falling back to the default
    /// entry if the name is unknown. In practice the router only ever emits
    /// names present in the pool, but the fallback keeps the caller total.
    pub fn get_or_default(&self, name: &str) -> Arc<ResolvedServer> {
        self.servers
            .get(name)
            .or_else(|| self.servers.get(&self.default_name))
            .cloned()
            .expect("ServerPool always contains the default entry")
    }

    /// Names of every configured server, including `"default"`.
    pub fn names(&self) -> Vec<&str> {
        self.servers.keys().map(|s| s.as_str()).collect()
    }

    /// Number of extra (non-default) servers.
    pub fn extra_count(&self) -> usize {
        self.servers.len().saturating_sub(1)
    }

    /// Iterate over all resolved servers, including `"default"`.
    pub fn iter(&self) -> impl Iterator<Item = &Arc<ResolvedServer>> {
        self.servers.values()
    }
}

async fn load_bundle(path: &std::path::Path) -> Result<X3DHPublicBundle> {
    let json = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("Failed to read prekey bundle: {:?}", path))?;
    serde_json::from_str(&json)
        .with_context(|| format!("Failed to parse prekey bundle: {:?}", path))
}

fn resolve_identity(base: &ServerIdentityConfig, entry: &ServerEntry) -> ServerIdentityConfig {
    let mut cfg = base.clone();
    if let Some(fp) = entry.fingerprint.clone() {
        cfg.fingerprint = Some(fp);
    }
    cfg
}

/// Parse a server URL into `(host, port, path)`. Mirrors the helper in
/// `main.rs` / `socks5.rs`; duplicated here to avoid pulling the caller
/// into this module's dependency graph.
fn parse_server_url(url: &str) -> (String, u16, String) {
    let url = url
        .strip_prefix("wss://")
        .or_else(|| url.strip_prefix("ws://"))
        .unwrap_or(url);

    let (host_port, path) = url
        .split_once('/')
        .map(|(hp, p)| (hp, format!("/{}", p)))
        .unwrap_or((url, "/".to_string()));

    if host_port.starts_with('[') {
        if let Some(bracket_end) = host_port.find(']') {
            let host = host_port[1..bracket_end].to_string();
            let port = if bracket_end + 1 < host_port.len()
                && host_port.as_bytes()[bracket_end + 1] == b':'
            {
                host_port[bracket_end + 2..].parse().unwrap_or(443)
            } else {
                443
            };
            return (host, port, path);
        }
    }

    let (host, port) = host_port
        .split_once(':')
        .map(|(h, p)| (h.to_string(), p.parse().unwrap_or(443)))
        .unwrap_or_else(|| (host_port.to_string(), 443));

    (host, port, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_server_url_wss_with_path() {
        let (host, port, path) = parse_server_url("wss://example.com/api/v1/ws");
        assert_eq!(host, "example.com");
        assert_eq!(port, 443);
        assert_eq!(path, "/api/v1/ws");
    }

    #[test]
    fn parse_server_url_ipv6() {
        let (host, port, path) = parse_server_url("wss://[2001:db8::1]:8443/ws");
        assert_eq!(host, "2001:db8::1");
        assert_eq!(port, 8443);
        assert_eq!(path, "/ws");
    }

    fn test_server(name: &str) -> ResolvedServer {
        ResolvedServer {
            name: name.to_string(),
            host: "exit.example.com".to_string(),
            port: 443,
            path: "/api/v1/ws".to_string(),
            sni_hostname: None,
            bundle: Arc::new(X3DHPublicBundle {
                identity_key: [0xab; 32],
                identity_x25519_key: [0xcd; 32],
                signed_prekey: [0xef; 32],
                prekey_signature: [0x12; 64],
                one_time_prekey: None,
                identity_key_version: 1,
                rotation_signature: None,
                identity_x25519_signature: None,
                capabilities: 0,
            }),
            identity_config: ServerIdentityConfig::default(),
            resumption: ResumptionStore::new(),
        }
    }

    /// The resumption store rides on `ResolvedServer` (one per exit) and is
    /// Arc-shared through every clone, so all connect calls a pool entry or
    /// relay makes against that exit — first connect, failure replacement,
    /// rotation replacement — see the same TLS session state. Distinct exits
    /// must never share tickets.
    #[test]
    fn resumption_store_shared_across_clones_independent_per_exit() {
        use rustls::pki_types::ServerName;

        let server = test_server("default");
        let other = test_server("hk");

        // Each connect call clones the entry's store; a write through one
        // clone must be visible to the next connect's clone.
        let first = server.resumption.rustls_session_store();
        let second = server.resumption.rustls_session_store();
        let name: ServerName<'static> = ServerName::try_from("exit.example.com").unwrap();
        first.set_kx_hint(name.clone(), rustls::NamedGroup::X25519);
        assert_eq!(
            second.kx_hint(&name),
            Some(rustls::NamedGroup::X25519),
            "clones of one exit's store must share session state"
        );
        assert_eq!(
            other.resumption.rustls_session_store().kx_hint(&name),
            None,
            "distinct exits must not share session state"
        );
    }
}
