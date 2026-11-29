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

// R-VPN TLS facade. Three interchangeable backends selected by cargo features:
//
// * `boring` (default) — BoringSSL with Chrome ClientHello mimicry.
//   Used by desktop (`rvpn-client`) and macOS.
// * `rustls`           — plain rustls, all allocations via mimalloc.
//   Used by Android (inline in rvpn-mobile) and optionally iOS.
// * `native-tls`       — platform-native TLS (Security.framework on iOS/macOS).
//   Proof-of-concept for iOS: eliminates BoringSSL entirely.
//
// `TlsFingerprint` / `fingerprint_from_str` are backend-independent and always
// available.

pub mod tls_fingerprint;

#[cfg(any(
    feature = "rustls",
    all(feature = "boring", not(target_os = "android"))
))]
pub mod resumption;

#[cfg(feature = "boring")]
pub mod tls_boring;

#[cfg(all(feature = "boring", windows))]
mod chain_engine;

#[cfg(all(feature = "boring", windows))]
mod windows_roots;

#[cfg(feature = "rustls")]
pub mod tls_rustls;

#[cfg(feature = "native-tls")]
pub mod tls_native;

pub use tls_fingerprint::{fingerprint_from_str, TlsFingerprint};

#[cfg(any(
    feature = "rustls",
    all(feature = "boring", not(target_os = "android"))
))]
pub use resumption::ResumptionStore;

#[cfg(feature = "boring")]
pub use tls_boring::{connect_chrome_like, ChromeTlsStream};

#[cfg(all(feature = "boring", not(target_os = "android")))]
pub use tls_boring::connect_chrome_like_with_resumption;

#[cfg(feature = "rustls")]
pub use tls_rustls::{
    build_client_config_with_store, connect_rustls, connect_rustls_with_store, RustlsTlsStream,
};

#[cfg(feature = "native-tls")]
pub use tls_native::{connect_native, NativeTlsStream};
