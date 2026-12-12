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

// Backend-independent TLS fingerprint enum.
//
// `TlsFingerprint` and `fingerprint_from_str` have no TLS-backend dependencies,
// so they live in this always-compiled module. This lets crates that only need
// the enum (e.g. rvpn-mobile on Android, config parsing on iOS with the rustls
// backend) consume it without forcing a particular backend.

/// TLS fingerprint types
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[derive(serde::Serialize, serde::Deserialize)]
pub enum TlsFingerprint {
    /// Chrome 120+ fingerprint (most common)
    #[default]
    Chrome,
    /// Firefox fingerprint
    Firefox,
    /// Safari fingerprint
    Safari,
    /// No fingerprinting
    None,
}

/// Parse fingerprint from string
pub fn fingerprint_from_str(s: &str) -> Option<TlsFingerprint> {
    match s.to_lowercase().as_str() {
        "chrome" | "chrome120" => Some(TlsFingerprint::Chrome),
        "firefox" | "firefox120" => Some(TlsFingerprint::Firefox),
        "safari" | "safari17" => Some(TlsFingerprint::Safari),
        "none" | "standard" => Some(TlsFingerprint::None),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fingerprint_parsing() {
        assert_eq!(fingerprint_from_str("chrome"), Some(TlsFingerprint::Chrome));
        assert_eq!(fingerprint_from_str("Chrome"), Some(TlsFingerprint::Chrome));
        assert_eq!(fingerprint_from_str("none"), Some(TlsFingerprint::None));
        assert_eq!(fingerprint_from_str("invalid"), None);
    }
}
