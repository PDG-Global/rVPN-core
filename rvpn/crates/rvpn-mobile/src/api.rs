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

//! R-VPN Mobile API - Path 1 Architecture
//!
//! This module provides the high-level API for mobile platforms.
//! Architecture: Swift owns SOCKS5, Rust manages rvpn-client lifecycle only.

use serde::{Deserialize, Serialize};

/// Configuration for R-VPN connection (matches JSON from Swift)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileConfig {
    /// Server WebSocket URL (e.g., "wss://vpn.example.com:443/api/v1/ws")
    pub server_address: String,
    /// Path to identity key file
    pub identity_key_path: String,
    /// Path to server prekey bundle JSON file
    pub prekey_bundle_path: String,
    /// DNS servers to use
    #[serde(default)]
    pub dns_servers: Vec<String>,
    /// TLS fingerprint (chrome, firefox, safari, ios, android, edge, none)
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

impl Default for MobileConfig {
    fn default() -> Self {
        Self {
            server_address: "wss://localhost:443/api/v1/ws".to_string(),
            identity_key_path: "identity.key".to_string(),
            prekey_bundle_path: "prekey_bundle.json".to_string(),
            dns_servers: Vec::new(),
            tls_fingerprint: None,
        }
    }
}

/// Convert MobileConfig to JSON string for FFI
impl MobileConfig {
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

// Note: The legacy FFI functions (rvpn_start, rvpn_stop, etc.) have been removed.
// iOS uses ios-direct-tun mode with ios_tun_ffi.rs functions (rvpn_tun_*).
// If other platforms need legacy FFI, they should implement it separately.
