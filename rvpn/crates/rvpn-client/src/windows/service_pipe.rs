//! Client half of the rvpn-service control pipe (`\\.\pipe\rvpn-service`).
//!
//! The Request/Reply enums duplicate rvpn-service's protocol.rs — the two
//! crates share no library, so any change there must be mirrored here (the
//! wire-format test below pins the serde rendering both sides rely on).
//!
//! Fail closed: when the service is unreachable the caller gets an error
//! and NOTHING is done locally — there is deliberately no fallback to the
//! client-side WFP code, because silently reimplementing the privileged
//! path on failure would defeat the service split.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::Ipv4Addr;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

const PIPE_NAME: &str = r"\\.\pipe\rvpn-service";

/// Mirrors the service's protocol.rs.
const MAX_FRAME_LEN: usize = 64 * 1024;

/// Mirrors rvpn-service's `protocol::Request`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Request {
    Ping,
    Status,
    Connect { server_ip: Ipv4Addr, server_port: u16 },
    TunnelPermit { tunnel_luid: u64 },
    Disconnect,
}

/// Mirrors rvpn-service's `protocol::Reply`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Reply {
    Pong,
    Status {
        #[allow(dead_code)]
        service_state: String,
        #[allow(dead_code)]
        tun_active: bool,
    },
    Ok,
    /// Mirrors rvpn-service's `protocol::Reply::Disconnected`: the number
    /// of rVPN filters the provider-enumeration wipe removed.
    Disconnected {
        deleted: usize,
    },
    Error {
        message: String,
    },
}

/// Send one request to the service and return its reply. One pipe
/// connection per request; the service serves clients sequentially.
pub fn request(request: &Request) -> Result<Reply> {
    // The pipe ACL admits only SYSTEM and Administrators, so this open
    // also fails for an unelevated client — by design, until the
    // unelevated-client ACE lands.
    let mut pipe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(PIPE_NAME)
        .context(
            "cannot reach rvpn-service (is the service running, and this client elevated?); \
             refusing to proceed without it (fail closed: no local fallback)",
        )?;
    let payload = serde_json::to_vec(request)?;
    pipe.write_all(&(payload.len() as u32).to_le_bytes())
        .and_then(|_| pipe.write_all(&payload))
        .context("writing the request to rvpn-service")?;
    pipe.flush().context("flushing the request to rvpn-service")?;

    let mut len_buf = [0u8; 4];
    pipe.read_exact(&mut len_buf)
        .context("reading the reply length from rvpn-service")?;
    let reply_len = u32::from_le_bytes(len_buf) as usize;
    if reply_len == 0 || reply_len > MAX_FRAME_LEN {
        bail!("rvpn-service sent an invalid reply length {reply_len}");
    }
    let mut reply_buf = vec![0u8; reply_len];
    pipe.read_exact(&mut reply_buf)
        .context("reading the reply from rvpn-service")?;
    serde_json::from_slice::<Reply>(&reply_buf).context("decoding the rvpn-service reply")
}

/// `rvpn --disconnect`: ask the service to delete every rVPN WFP filter,
/// reopening the network after a crash left the kill switch installed.
/// Returns the number of filters the service's provider-enumeration wipe
/// reported deleted.
pub fn disconnect() -> Result<usize> {
    match request(&Request::Disconnect)? {
        Reply::Disconnected { deleted } => Ok(deleted),
        Reply::Error { message } => bail!("rvpn-service could not disconnect: {message}"),
        other => bail!("unexpected reply from rvpn-service: {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wire format must match the service's serde rendering exactly:
    /// the enums are duplicated across the two crates, and serde renders
    /// unit variants as plain strings and struct variants as tagged
    /// objects.
    #[test]
    fn wire_format_matches_the_service() {
        assert_eq!(
            serde_json::to_string(&Request::Ping).unwrap(),
            "\"Ping\""
        );
        assert_eq!(
            serde_json::to_string(&Request::Disconnect).unwrap(),
            "\"Disconnect\""
        );
        assert_eq!(
            serde_json::to_string(&Request::Connect {
                server_ip: Ipv4Addr::new(203, 0, 113, 7),
                server_port: 443,
            })
            .unwrap(),
            "{\"Connect\":{\"server_ip\":\"203.0.113.7\",\"server_port\":443}}"
        );
        assert_eq!(
            serde_json::to_string(&Request::TunnelPermit { tunnel_luid: 42 }).unwrap(),
            "{\"TunnelPermit\":{\"tunnel_luid\":42}}"
        );
        assert!(matches!(
            serde_json::from_str::<Reply>("\"Ok\"").unwrap(),
            Reply::Ok
        ));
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
