//! Client half of the rvpn-service control pipe (`\\.\pipe\rvpn-service`).
//!
//! The Request/Reply enums duplicate rvpn-service's protocol.rs — the two
//! crates share no library, so any change there must be mirrored here (the
//! wire-format test below pins the serde rendering both sides rely on).
//!
//! Every WFP filter is service-owned; the client keeps none of its own
//! (adapter creation aside). Fail closed: when the service is unreachable
//! the caller gets an error and NOTHING is done locally — there is no
//! client-side WFP code to fall back to, by design.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

const PIPE_NAME: &str = r"\\.\pipe\rvpn-service";

/// Mirrors the service's protocol.rs.
const MAX_FRAME_LEN: usize = 64 * 1024;

/// SECURITY_IDENTIFICATION quality-of-service flag for the pipe open: the
/// server may identify this client but never impersonate it. The server's
/// own identity is asserted explicitly in
/// [`verify_server_is_local_system`].
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

/// Mirrors rvpn-service's `protocol::Request`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Request {
    Ping,
    Status,
    /// `adapter_name` is the friendly name of the wintun adapter this
    /// session created; the service binds TunnelPermit's LUID check to it.
    Connect {
        server_ip: Ipv4Addr,
        server_port: u16,
        adapter_name: String,
    },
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
    /// Mirrors rvpn-service's `protocol::Reply::Connected`: the number of
    /// stale filters the Connect sweep could NOT remove (0 = clean).
    Connected {
        stale: usize,
    },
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
///
/// Framing note (message mode): the pipe is PIPE_TYPE_MESSAGE on both
/// ends, so each WriteFile is exactly one message. Header and payload are
/// therefore sent as TWO writes — the server reads them as two messages;
/// one combined message would make its 4-byte read FAIL with
/// ERROR_MORE_DATA (the remainder of the message is discarded), so the
/// mismatch surfaces loudly instead of parsing garbage. Byte mode would
/// make reads a plain stream instead; the two-message layout is kept
/// deliberately because it pins frame boundaries in the protocol.
pub fn request(request: &Request) -> Result<Reply> {
    let mut pipe = send_request(request)?;
    read_reply(&mut pipe)
}

/// Open the pipe, prove the server is the service, and write the request.
/// The returned pipe has the COMPLETE request on the wire; every failure
/// path here means the service did not receive one (a partial write
/// leaves the server waiting for a payload message that never completes,
/// and its session deadline ends the session without executing a verb).
fn send_request(request: &Request) -> Result<File> {
    // The pipe ACL admits only SYSTEM and Administrators, so this open
    // also fails for an unelevated client — by design, until the
    // unelevated-client ACE lands.
    let mut pipe = OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(PIPE_NAME)
        .context(
            "cannot reach rvpn-service (is the service running, and this client elevated?); \
             refusing to proceed without it (fail closed: no local fallback)",
        )?;
    // A local user could have created this pipe name while the service is
    // down; refuse to trust a server we cannot prove is the service.
    verify_server_is_local_system(&pipe)?;
    let payload = serde_json::to_vec(request)?;
    pipe.write_all(&(payload.len() as u32).to_le_bytes())
        .and_then(|_| pipe.write_all(&payload))
        .context("writing the request to rvpn-service")?;
    pipe.flush().context("flushing the request to rvpn-service")?;
    Ok(pipe)
}

/// Read and decode the reply to a request already written to `pipe`.
fn read_reply(pipe: &mut File) -> Result<Reply> {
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

/// The outcome of a Connect attempt. `sent` is true once the request was
/// fully written to the pipe: from that point the service MAY have armed
/// the kill switch even when `result` is Err (a lost reply leaves the
/// client unable to tell), and the caller must treat the blocks as held
/// — otherwise a give-up would exit without parking and without asking
/// the service to Disconnect, leaving the machine offline.
pub struct ConnectOutcome {
    pub sent: bool,
    pub result: Result<usize>,
}

/// Install the session leak-protection blocks via the service's Connect
/// verb: the kill switch for a tunnel to `server_ip`:`server_port`, bound
/// to the friendly name of the wintun adapter this session created. The
/// client owns adapter creation only; every filter is the service's. On
/// success `result` carries the number of stale filters the service's
/// sweep could not remove (0 = clean sweep) so the caller can warn.
pub fn connect(server_ip: Ipv4Addr, server_port: u16, adapter_name: &str) -> ConnectOutcome {
    let request = Request::Connect {
        server_ip,
        server_port,
        adapter_name: adapter_name.to_string(),
    };
    let mut pipe = match send_request(&request) {
        Ok(pipe) => pipe,
        Err(e) => {
            return ConnectOutcome {
                sent: false,
                result: Err(e),
            };
        }
    };
    let result = match read_reply(&mut pipe) {
        Ok(Reply::Connected { stale }) => Ok(stale),
        Ok(Reply::Error { message }) => Err(anyhow::anyhow!("rvpn-service could not connect: {message}")),
        Ok(other) => Err(anyhow::anyhow!("unexpected reply from rvpn-service: {other:?}")),
        Err(e) => Err(e.context("the Connect reply was lost; the filters may be armed")),
    };
    ConnectOutcome {
        sent: true,
        result,
    }
}

/// Install this attempt's LUID-scoped tunnel permits via the service's
/// TunnelPermit verb. The service validates the LUID against the session's
/// Connect adapter name, so this can only ever cover the adapter this
/// session created.
pub fn tunnel_permit(tunnel_luid: u64) -> Result<()> {
    match request(&Request::TunnelPermit { tunnel_luid })? {
        Reply::Ok => Ok(()),
        Reply::Error { message } => bail!("rvpn-service could not install the tunnel permits: {message}"),
        other => bail!("unexpected reply from rvpn-service: {other:?}"),
    }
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

/// RAII close for raw Win32 handles opened during the server check.
struct HandleGuard(windows::Win32::Foundation::HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

/// Prove the pipe server is rvpn-service: identify the process serving
/// the pipe, open its token and require the token's user SID to be
/// LocalSystem (S-1-5-18), then require the pipe object itself to be
/// owned by LocalSystem (the PID-reuse race the token check alone leaves,
/// see [`verify_pipe_owner_is_local_system`]). A local user squatting on
/// the pipe name while the service is down fails this check — without it,
/// a believed `Reply::Ok` could come from an attacker pipe. Fail closed:
/// any step that cannot be performed is an error, and the request is
/// never sent.
fn verify_server_is_local_system(pipe: &File) -> Result<()> {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::{
        CreateWellKnownSid, EqualSid, GetTokenInformation, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
        WinLocalSystemSid,
    };
    use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
    use windows::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut pid = 0u32;
    unsafe { GetNamedPipeServerProcessId(HANDLE(pipe.as_raw_handle() as _), &mut pid) }
        .context("cannot identify the pipe server process (fail closed)")?;
    // PROCESS_QUERY_LIMITED_INFORMATION is sufficient for OpenProcessToken
    // on Windows 8.1+ and grants less than PROCESS_QUERY_INFORMATION.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .context("cannot open the pipe server process (fail closed)")?;
    let _process_guard = HandleGuard(process);
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }
        .context("cannot open the pipe server token (fail closed)")?;
    let _token_guard = HandleGuard(token);

    // TOKEN_USER is a header pointing at variable-length SID data, so the
    // buffer must cover both: query the required size, then allocate.
    let mut ret_len = 0u32;
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut ret_len) };
    let mut user_buf = vec![0u8; ret_len as usize];
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(user_buf.as_mut_ptr() as *mut core::ffi::c_void),
            ret_len,
            &mut ret_len,
        )
    }
    .context("cannot read the pipe server token's user (fail closed)")?;
    // The byte buffer's alignment is not guaranteed to match TOKEN_USER's,
    // so read the header with read_unaligned instead of dereferencing.
    let token_user = unsafe { user_buf.as_ptr().cast::<TOKEN_USER>().read_unaligned() };
    let user_sid = token_user.User.Sid;

    // S-1-5-18 (NT AUTHORITY\SYSTEM) as a well-known SID; the buffer is
    // far larger than the 12 bytes it needs.
    let mut system_sid_buf = [0u8; 16];
    let mut system_sid_size = system_sid_buf.len() as u32;
    let system_sid = PSID(system_sid_buf.as_mut_ptr() as *mut core::ffi::c_void);
    unsafe { CreateWellKnownSid(WinLocalSystemSid, None, Some(system_sid), &mut system_sid_size) }
        .context("cannot build the LocalSystem SID (fail closed)")?;
    unsafe { EqualSid(user_sid, system_sid) }
        .context("the pipe server is not LocalSystem; refusing to trust it")?;
    verify_pipe_owner_is_local_system(pipe)
}

/// Second half of the server proof: the pipe OBJECT must be owned by
/// LocalSystem (S-1-5-18). The PID-token check alone has a PID-reuse
/// race — the service dies, its PID is recycled by a squatting process
/// that then serves the pipe — while an object's owner SID cannot be set
/// to SYSTEM by a non-admin. Fail closed like every step of the check.
fn verify_pipe_owner_is_local_system(pipe: &File) -> Result<()> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows::Win32::Security::{
        CreateWellKnownSid, EqualSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        WinLocalSystemSid,
    };

    let mut owner = PSID(std::ptr::null_mut());
    let mut descriptor = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    let err = unsafe {
        GetSecurityInfo(
            windows::Win32::Foundation::HANDLE(pipe.as_raw_handle() as _),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor),
        )
    };
    if err != ERROR_SUCCESS {
        bail!("cannot read the pipe's owner (fail closed): WIN32_ERROR({})", err.0);
    }
    // The owner SID points into the descriptor; keep it alive until the
    // comparison is done, then free it.
    let _descriptor_guard = super::sec::LocalFreeGuard(descriptor.0);
    if owner.0.is_null() {
        bail!("the pipe has no owner SID (fail closed)");
    }

    let mut system_sid_buf = [0u8; 16];
    let mut system_sid_size = system_sid_buf.len() as u32;
    let system_sid = PSID(system_sid_buf.as_mut_ptr() as *mut core::ffi::c_void);
    unsafe { CreateWellKnownSid(WinLocalSystemSid, None, Some(system_sid), &mut system_sid_size) }
        .context("cannot build the LocalSystem SID (fail closed)")?;
    unsafe { EqualSid(owner, system_sid) }
        .context("the pipe is not owned by LocalSystem; refusing to trust it")?;
    Ok(())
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

    /// Fail-closed proof: a pipe served by THIS process (never LocalSystem
    /// in a test run) must be rejected by the server check, so a user
    /// squatting on the pipe name while the service is down gets no
    /// believed reply.
    /// A freshly created in-process message-mode pipe with the client end
    /// connected, mirroring the real open (SECURITY_IDENTIFICATION QoS).
    /// Returns (server handle, client file); the caller closes the server.
    fn connected_test_pipe() -> (windows::Win32::Foundation::HANDLE, File) {
        use std::sync::atomic::{AtomicU32, Ordering};
        use windows::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows::Win32::System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_TYPE_MESSAGE, PIPE_WAIT,
        };

        static SEQ: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            r"\\.\pipe\rvpn-client-verify-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        );
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let server = unsafe {
            CreateNamedPipeW(
                windows::core::PCWSTR::from_raw(wide.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                1,
                4096,
                4096,
                0,
                None,
            )
        };
        assert_ne!(server, INVALID_HANDLE_VALUE);
        let client = OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(&name)
            .expect("client connect to test pipe");
        // Accept the client (ERROR_PIPE_CONNECTED means it beat us; but
        // the windows crate wraps the call: an Err here is fine as long as
        // the client is connected).
        let _ = unsafe { ConnectNamedPipe(server, None) };
        (server, client)
    }

    #[test]
    fn non_system_pipe_server_is_rejected() {
        let (server, client) = connected_test_pipe();
        let err = verify_server_is_local_system(&client)
            .expect_err("a non-LocalSystem server must be rejected");
        // Pins the EqualSid mismatch specifically: a bare "LocalSystem"
        // match would also pass on the unrelated "cannot build the
        // LocalSystem SID" failure path.
        assert!(
            format!("{err:#}").contains("not LocalSystem"),
            "the rejection is the identity mismatch, not a SID-build failure: {err:#}"
        );
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(server);
        }
        drop(client);
    }

    /// The owner half of the server proof: a pipe owned by THIS process's
    /// user (never LocalSystem in a test run) must fail the owner check —
    /// a squatting process that recycled a dead service's PID would pass
    /// the token check but cannot make SYSTEM own its pipe.
    #[test]
    fn pipe_not_owned_by_local_system_is_rejected() {
        let (server, client) = connected_test_pipe();
        let err = verify_pipe_owner_is_local_system(&client)
            .expect_err("a pipe owned by a plain user must be rejected");
        assert!(
            format!("{err:#}").contains("not owned by LocalSystem"),
            "the rejection is the owner mismatch specifically: {err:#}"
        );
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(server);
        }
        drop(client);
    }
}
