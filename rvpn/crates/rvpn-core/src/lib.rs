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
