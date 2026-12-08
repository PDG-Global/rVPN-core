//! R-VPN Client Library - Brook-style Architecture
//!
//! This library provides the core VPN client functionality for R-VPN.
//! Uses a Brook-style architecture where each SOCKS5 connection manages
//! its own WebSocket connection (no connection pooling or multiplexing).

pub mod config;
pub mod dashboard;
pub mod dns;

// These modules are temporarily unused in the Brook-style refactor
// but kept for potential future use (metrics, etc.)
#[allow(dead_code)]
pub mod identity_verification;
pub mod metrics;
#[allow(dead_code)]
pub mod stats;

// Desktop-only modules — not compiled on Android (BoringSSL not available).
#[cfg(not(target_os = "android"))]
pub mod socks5;
#[cfg(not(target_os = "android"))]
pub mod socks5_tunnel;
#[cfg(not(target_os = "android"))]
pub mod stream_relay;
// TLS: re-exported from rvpn-tls crate
#[cfg(not(target_os = "android"))]
pub mod http_proxy;
#[cfg(not(target_os = "android"))]
pub mod proxy_common;
#[cfg(not(target_os = "android"))]
pub mod router;
#[cfg(not(target_os = "android"))]
pub mod server_pool;
#[cfg(target_os = "android")]
pub mod tls_fingerprint_stub;
#[cfg(not(any(target_os = "ios", target_os = "android")))]
pub mod tun;
#[cfg(not(target_os = "android"))]
pub mod tunnel;
#[cfg(not(target_os = "android"))]
pub mod tunnel_pool;
#[cfg(unix)]
pub mod unix;
pub mod websocket;
#[cfg(windows)]
pub mod windows;

// Backwards compatibility re-exports from rvpn-split-tunnel
pub mod dns_cache;
pub mod split_tunnel;

// Re-export commonly used types
pub use config::{ClientConfig, ServerIdentityConfig};
pub use rvpn_tls::fingerprint_from_str;
#[cfg(not(target_os = "android"))]
pub use rvpn_tls::{connect_chrome_like, ChromeTlsStream, TlsFingerprint};
#[cfg(not(target_os = "android"))]
pub use socks5_tunnel::Socks5Tunnel;
#[cfg(target_os = "android")]
pub use tls_fingerprint_stub::{fingerprint_from_str, TlsFingerprint};
