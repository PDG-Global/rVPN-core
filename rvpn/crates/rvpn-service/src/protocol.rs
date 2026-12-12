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

//! Length-prefixed JSON control protocol between rvpn-client and this
//! service (LocalSystem). Target design: the client runs unelevated as the
//! signed-in user; today it still runs elevated (see main.rs).
//!
//! Each message on the pipe is a 4-byte little-endian length followed by
//! that many bytes of JSON. Serde renders unit variants as plain strings
//! (`"Ping"`) and struct variants as tagged objects
//! (`{"Connect": {...}}`).
//!
//! rvpn-client duplicates these enums (its `windows/service_pipe.rs`): the
//! two crates share no library, so any change here must be mirrored there.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// Largest accepted request payload; guards against a client advertising a
/// huge frame to exhaust memory.
pub const MAX_FRAME_LEN: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Request {
    Ping,
    Status,
    /// Install the session leak-protection blocks for a tunnel to
    /// `server_ip`:`server_port`, swapping out any previous session's
    /// filters without an unprotected window (see wfp.rs). `adapter_name`
    /// is the friendly name of the wintun adapter the client created for
    /// this session: TunnelPermit then accepts only a LUID whose adapter
    /// carries exactly this name (and a Wintun description), so permits
    /// can never be scoped to an adapter the session did not create.
    Connect {
        server_ip: Ipv4Addr,
        server_port: u16,
        adapter_name: String,
    },
    /// Install the per-attempt permits scoped to the tunnel adapter whose
    /// NET_LUID value is `tunnel_luid`, replacing the previous attempt's
    /// permits. Requires a Connect first (fail closed otherwise), and the
    /// LUID's adapter must match the session's Connect adapter name.
    TunnelPermit { tunnel_luid: u64 },
    /// Tear the session down: delete every rVPN WFP filter (permits and
    /// blocks), reopening the network.
    Disconnect,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Reply {
    Pong,
    Status {
        /// SCM state the service last reported, e.g. "running".
        service_state: String,
        /// Whether tunnel permits are currently installed (a tunnel
        /// attempt is live). Session blocks alone (between Connect and
        /// TunnelPermit, or across a reconnect) do not count: the kill
        /// switch is up but no tunnel is.
        tun_active: bool,
    },
    /// A verb (TunnelPermit) completed.
    Ok,
    /// Connect completed. `stale` counts the previous session's filters
    /// the install's sweep could NOT delete (0 = clean sweep): those
    /// filters — e.g. the old server's permit — stay installed until the
    /// next Connect, a Disconnect, or `--reset-filters`. The count is
    /// surfaced so the client can warn instead of the failure living only
    /// in the service log.
    Connected {
        stale: usize,
    },
    /// Disconnect completed; `deleted` is the number of rVPN filters the
    /// provider-enumeration wipe removed. The count is reported because a
    /// service restart within the same boot leaves filters installed while
    /// the in-memory state is empty — a Disconnect must prove it deleted
    /// them, not just its own guards.
    Disconnected {
        deleted: usize,
    },
    Error {
        message: String,
    },
}


#[cfg(test)]
mod tests {
    use super::*;

    /// The wire format must match the client's duplicated enums exactly
    /// (its windows/service_pipe.rs has the same assertions): serde
    /// renders unit variants as plain strings and struct variants as
    /// tagged objects.
    #[test]
    fn wire_format_matches_the_client() {
        assert_eq!(serde_json::to_string(&Request::Ping).unwrap(), "\"Ping\"");
        assert_eq!(
            serde_json::to_string(&Request::Disconnect).unwrap(),
            "\"Disconnect\""
        );
        assert_eq!(
            serde_json::to_string(&Request::Connect {
                server_ip: Ipv4Addr::new(203, 0, 113, 7),
                server_port: 443,
                adapter_name: "rvpn-test0".to_string(),
            })
            .unwrap(),
            "{\"Connect\":{\"server_ip\":\"203.0.113.7\",\"server_port\":443,\"adapter_name\":\"rvpn-test0\"}}"
        );
        assert_eq!(
            serde_json::to_string(&Request::TunnelPermit { tunnel_luid: 42 }).unwrap(),
            "{\"TunnelPermit\":{\"tunnel_luid\":42}}"
        );
        assert!(matches!(
            serde_json::from_str::<Reply>("\"Ok\"").unwrap(),
            Reply::Ok
        ));
        match serde_json::from_str::<Reply>("{\"Connected\":{\"stale\":3}}").unwrap() {
            Reply::Connected { stale } => assert_eq!(stale, 3),
            other => panic!("Connected reply expected, got {other:?}"),
        }
        match serde_json::from_str::<Reply>("{\"Disconnected\":{\"deleted\":7}}").unwrap() {
            Reply::Disconnected { deleted } => assert_eq!(deleted, 7),
            other => panic!("Disconnected reply expected, got {other:?}"),
        }
        match serde_json::from_str::<Reply>("{\"Error\":{\"message\":\"x\"}}").unwrap() {
            Reply::Error { message } => assert_eq!(message, "x"),
            other => panic!("Error reply expected, got {other:?}"),
        }
    }
}
