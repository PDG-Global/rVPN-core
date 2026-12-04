//! R-VPN Core Library
//!
//! Core protocol definitions, cryptographic primitives, and shared types
//! for the R-VPN server and client.

#![warn(missing_docs)]
#![deny(unsafe_code)]

pub mod crypto;
pub mod error;
pub mod frame_padding;
pub mod identity_pin;
pub mod protocol;
pub mod routing;

pub use error::{Error, Result};

/// Version of the protocol
pub const PROTOCOL_VERSION: u8 = 1;

/// Version string for handshake
pub const PROTOCOL_VERSION_STRING: &str = "R-VPN-v1";

/// The Wintun "tunnel type" (arg 2 of `WintunCreateAdapter`). The shipped
/// wintun driver renders the adapter description as "{tunnel_type} Tunnel",
/// and tun-rs defaults the type to the adapter name — so rvpn-client pins
/// it to this constant on every DeviceBuilder, and rvpn-service's
/// TunnelPermit LUID check accepts exactly that rendering (built from this
/// const, never from a client-supplied adapter name) or, for older wintun
/// builds, any description containing "Wintun".
pub const WINTUN_TUNNEL_TYPE: &str = "rVPN";
