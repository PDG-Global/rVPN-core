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

//! The pipe verbs and the filter state they drive.
//!
//! Connect installs the session leak-protection blocks (a
//! snapshot-install-sweep swap, see wfp.rs); TunnelPermit validates the
//! client's tunnel-adapter LUID (adapter.rs) and installs the per-attempt
//! LUID-scoped permits; Disconnect deletes everything. The state lives in
//! [`ServiceFilters`], owned by the pipe serve loop, so it survives
//! individual client connections: a client that crashes mid-session leaves
//! its non-dynamic filters installed (fail closed — the machine stays
//! offline until a reconnect, a Disconnect, or `--reset-filters`), and the
//! next client connection inherits the state.

use std::net::Ipv4Addr;

use anyhow::Result;
use tracing::{info, warn};

use crate::protocol::{Reply, Request};
use crate::wfp::{self, FilterGuard, LeakBlocks};

/// The four per-attempt, tunnel-LUID-scoped plans, installed together by
/// the TunnelPermit verb and deleted together: by the next TunnelPermit
/// (BEFORE the new attempt's permits are installed — a recycled LUID
/// re-derives the same content-hashed keys, so install-then-delete would
/// fail open, see [`FilterGuard::delete`]) or by Disconnect.
pub struct TunnelPermits {
    dns: FilterGuard,
    dns_transport: FilterGuard,
    ipv4: FilterGuard,
    inbound: FilterGuard,
}

impl TunnelPermits {
    /// Best effort across the four plans: a failure on one does not skip
    /// the rest; the first error is reported after all were attempted.
    fn delete(&self) -> Result<()> {
        let mut first_err = None;
        for result in [
            self.dns.delete(),
            self.dns_transport.delete(),
            self.ipv4.delete(),
            self.inbound.delete(),
        ] {
            if let Err(e) = result {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// Everything the service currently has installed, behind the pipe verbs.
/// `blocks` and `adapter_name` are Some/None together (set by Connect,
/// cleared by Disconnect); `permits` is None again whenever no attempt is
/// live. While any of them is Some the machine is fail closed.
#[derive(Default)]
pub struct ServiceFilters {
    blocks: Option<LeakBlocks>,
    /// Friendly name of the tunnel adapter the session's Connect declared;
    /// TunnelPermit binds its LUID check to exactly this name (adapter.rs).
    adapter_name: Option<String>,
    permits: Option<TunnelPermits>,
}

/// Operations behind the verbs, injectable for tests (same seam style as
/// the wfp.rs engine ops) so unit tests never touch a real WFP engine or
/// the adapter list.
#[derive(Clone, Copy)]
pub struct VerbOps {
    /// Installs the session blocks; the usize is the number of stale
    /// filters the swap's sweep could NOT delete (surfaced in the
    /// Connected reply).
    install_leak_blocks: fn(Ipv4Addr, u16) -> Result<(LeakBlocks, usize)>,
    permit_dns: fn(u64) -> Result<FilterGuard>,
    permit_dns_transport: fn(u64) -> Result<FilterGuard>,
    permit_ipv4: fn(u64) -> Result<FilterGuard>,
    block_inbound: fn(u64) -> Result<FilterGuard>,
    /// The LUID exists, belongs to a Wintun adapter, and that adapter's
    /// friendly name is the session's Connect name (adapter.rs).
    validate_luid: fn(u64, &str) -> Result<()>,
    /// Delete EVERY filter carrying the rVPN provider key and return the
    /// count (wfp::wipe_all_rvpn_filters). Authoritative for Disconnect:
    /// it also removes filters whose guards were lost when the service
    /// restarted within the same boot.
    wipe: fn() -> Result<usize>,
}

/// Production operations: the wfp.rs installers and the GetAdaptersAddresses
/// LUID validation.
pub const WIN32_VERB_OPS: VerbOps = VerbOps {
    install_leak_blocks: wfp::install_leak_blocks,
    permit_dns: wfp::permit_tunnel_dns,
    permit_dns_transport: wfp::permit_tunnel_dns_transport,
    permit_ipv4: wfp::permit_tunnel_ipv4,
    block_inbound: wfp::block_tunnel_inbound,
    validate_luid: crate::adapter::validate_tunnel_luid,
    wipe: wfp::wipe_all_rvpn_filters,
};

impl ServiceFilters {
    pub fn new() -> Self {
        Self::default()
    }

    /// Handle one pipe request against the live filter state (production
    /// operations).
    pub fn handle(&mut self, request: &Request, service_state: &str) -> Reply {
        self.handle_with_ops(request, service_state, WIN32_VERB_OPS)
    }

    fn handle_with_ops(&mut self, request: &Request, service_state: &str, ops: VerbOps) -> Reply {
        match request {
            Request::Ping => Reply::Pong,
            Request::Status => Reply::Status {
                service_state: service_state.to_string(),
                // The tunnel counts as active only once an attempt's
                // permits exist; blocks alone are the kill switch with no
                // tunnel (mid-reconnect).
                tun_active: self.permits.is_some(),
            },
            Request::Connect {
                server_ip,
                server_port,
                adapter_name,
            } => self.connect(*server_ip, *server_port, adapter_name, ops),
            Request::TunnelPermit { tunnel_luid } => self.tunnel_permit(*tunnel_luid, ops),
            Request::Disconnect => self.disconnect(ops),
        }
    }

    fn connect(
        &mut self,
        server_ip: Ipv4Addr,
        server_port: u16,
        adapter_name: &str,
        ops: VerbOps,
    ) -> Reply {
        // An empty name could never match an adapter's friendly name, so
        // every later TunnelPermit would fail — refuse it up front.
        if adapter_name.is_empty() {
            return Reply::Error {
                message: "Connect refused: the tunnel adapter name is empty".to_string(),
            };
        }
        // install_leak_blocks is itself a swap: identical leftovers are
        // adopted, stale keys are swept only after the new filters are in
        // place, and a failed install leaves the previous session's
        // filters alone. Replacing the guard only on success keeps the old
        // session alive through a failed Connect; dropping the old guard
        // closes only engine handles, never the filters.
        match (ops.install_leak_blocks)(server_ip, server_port) {
            Ok((blocks, stale)) => {
                info!(
                    "Connect: leak blocks installed for {server_ip}:{server_port} ({} filters, adapter '{adapter_name}', {stale} unswept stale filter(s))",
                    blocks.filter_count()
                );
                self.blocks = Some(blocks);
                self.adapter_name = Some(adapter_name.to_string());
                // The install's sweep deleted the previous attempt's
                // permit filters (old − new), so the in-memory permit
                // guards are now stale; dropping them closes only engine
                // handles. Leaving Some would let Status report a tunnel
                // that no longer has permits.
                self.permits = None;
                Reply::Connected { stale }
            }
            Err(e) => Reply::Error {
                message: format!("Connect failed (previous session untouched): {e:#}"),
            },
        }
    }

    fn tunnel_permit(&mut self, tunnel_luid: u64, ops: VerbOps) -> Reply {
        // Permits without the session blocks are meaningless — and a
        // service that permits without blocking is fail-open, so refuse.
        if self.blocks.is_none() {
            return Reply::Error {
                message: "TunnelPermit before Connect: no session blocks installed".to_string(),
            };
        }
        let Some(adapter_name) = self.adapter_name.clone() else {
            // Unreachable by construction (Connect sets both), but a
            // missing binding must fail closed, not permit anything.
            return Reply::Error {
                message: "TunnelPermit rejected: no session adapter name (Connect again)"
                    .to_string(),
            };
        };
        // Never install permits scoped to an adapter that is not this
        // session's tunnel: a physical adapter's LUID would carve it out
        // of the kill switch, and another session's Wintun adapter is not
        // ours to permit. The check binds the LUID to the Connect name.
        if let Err(e) = (ops.validate_luid)(tunnel_luid, &adapter_name) {
            return Reply::Error {
                message: format!("TunnelPermit rejected: {e:#}"),
            };
        }
        // Delete the previous attempt's permits BEFORE installing the new
        // ones (see TunnelPermits): while no permit exists the session
        // blocks keep every interface closed — fail closed across the
        // swap.
        if let Some(old) = self.permits.take() {
            if let Err(e) = old.delete() {
                warn!("previous attempt's permits failed to delete cleanly: {e:#}");
            }
        }
        match install_permits(tunnel_luid, ops) {
            Ok(permits) => {
                info!("TunnelPermit: permits installed for tunnel LUID {tunnel_luid:#x}");
                self.permits = Some(permits);
                Reply::Ok
            }
            Err(e) => Reply::Error {
                message: format!(
                    "TunnelPermit failed (no permit installed; the blocks keep the machine fail closed): {e:#}"
                ),
            },
        }
    }

    fn disconnect(&mut self, ops: VerbOps) -> Reply {
        // The enumeration wipe runs FIRST and is authoritative: it deletes
        // every filter carrying the rVPN provider key, including filters
        // whose guards were lost when the service restarted within the same
        // boot (the boot marker exists, so the boot wipe did not run). A
        // guard-only Disconnect would report success while deleting nothing
        // in that state. If the wipe's ENUMERATION fails, fall through to
        // the guard deletes as best effort instead of giving up — but the
        // reply is then an Error, because only the wipe can prove nothing
        // is left behind.
        let wiped = match (ops.wipe)() {
            Ok(count) => Some(count),
            Err(e) => {
                warn!(
                    "Disconnect: the filter wipe failed ({e:#}); falling through to the in-memory guard deletes as best effort"
                );
                None
            }
        };
        // The guards' own deletes close out their bookkeeping (already-gone
        // is success on every key); their errors are reported, but the wipe
        // already removed the filters.
        let mut first_err = None;
        if let Some(permits) = self.permits.take() {
            if let Err(e) = permits.delete() {
                first_err = Some(e);
            }
        }
        if let Some(blocks) = self.blocks.take() {
            if let Err(e) = blocks.delete() {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        self.adapter_name = None;
        match first_err {
            Some(e) => Reply::Error {
                message: format!("Disconnect: some filters could not be deleted: {e:#}"),
            },
            None => match wiped {
                Some(wiped) => {
                    info!("Disconnect: deleted {wiped} rVPN WFP filter(s)");
                    Reply::Disconnected { deleted: wiped }
                }
                None => Reply::Error {
                    message: "Disconnect: the enumeration wipe failed, so orphaned filters may \
                              remain; the in-memory guards' filters were deleted. Re-run \
                              Disconnect or use --reset-filters to verify."
                        .to_string(),
                },
            },
        }
    }
}

/// Install the four per-attempt plans, rolling back what was installed on
/// a failure: a partial permit set must never stay behind.
fn install_permits(tunnel_luid: u64, ops: VerbOps) -> Result<TunnelPermits> {
    let dns = (ops.permit_dns)(tunnel_luid)?;
    let dns_transport = match (ops.permit_dns_transport)(tunnel_luid) {
        Ok(guard) => guard,
        Err(e) => {
            let _ = dns.delete();
            return Err(e);
        }
    };
    let ipv4 = match (ops.permit_ipv4)(tunnel_luid) {
        Ok(guard) => guard,
        Err(e) => {
            let _ = dns_transport.delete();
            let _ = dns.delete();
            return Err(e);
        }
    };
    let inbound = match (ops.block_inbound)(tunnel_luid) {
        Ok(guard) => guard,
        Err(e) => {
            let _ = ipv4.delete();
            let _ = dns_transport.delete();
            let _ = dns.delete();
            return Err(e);
        }
    };
    Ok(TunnelPermits {
        dns,
        dns_transport,
        ipv4,
        inbound,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use windows::Win32::Foundation::HANDLE;
    use windows::core::GUID;

    const SERVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
    const PORT: u16 = 443;
    const ADAPTER: &str = "rvpn-test0";
    const LUID_1: u64 = 0x1111_0001;
    const LUID_2: u64 = 0x2222_0002;

    // fn-pointer stubs cannot capture state, so the event log lives in a
    // static; tests serialize on TEST_LOCK (same style as wfp.rs).
    static TEST_LOCK: Mutex<()> = Mutex::new(());
    static EVENTS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    /// Count the wipe stub reports.
    static WIPE_COUNT: AtomicUsize = AtomicUsize::new(0);
    /// Unswept-stale count the connect stub reports in its tuple.
    static STALE_COUNT: AtomicUsize = AtomicUsize::new(0);

    fn recorded() -> Vec<String> {
        EVENTS.lock().unwrap().clone()
    }

    fn stub_connect_ok(_ip: Ipv4Addr, _port: u16) -> Result<(LeakBlocks, usize)> {
        EVENTS.lock().unwrap().push("connect".to_string());
        Ok((
            LeakBlocks::stub(stub_delete, stub_close),
            STALE_COUNT.load(Ordering::SeqCst),
        ))
    }

    fn stub_connect_fail(_ip: Ipv4Addr, _port: u16) -> Result<(LeakBlocks, usize)> {
        EVENTS.lock().unwrap().push("connect:fail".to_string());
        anyhow::bail!("injected WFP failure")
    }

    /// Every permit guard carries exactly one key derived from the LUID,
    /// so the delete events attribute a delete to its attempt.
    fn stub_permit_guard(luid: u64) -> FilterGuard {
        FilterGuard::stub(
            vec![GUID::from_u128(luid as u128)],
            stub_delete,
            stub_close,
        )
    }

    fn stub_permit_ok(luid: u64) -> Result<FilterGuard> {
        EVENTS.lock().unwrap().push(format!("permit:{luid:#x}"));
        Ok(stub_permit_guard(luid))
    }

    fn stub_permit_fail(_luid: u64) -> Result<FilterGuard> {
        anyhow::bail!("injected WFP failure")
    }

    fn stub_delete(_engine: HANDLE, key: GUID) -> Result<()> {
        EVENTS
            .lock()
            .unwrap()
            .push(format!("delete:{:#x}", key.to_u128()));
        Ok(())
    }

    fn stub_close(_engine: HANDLE) {}

    fn stub_validate_ok(luid: u64, name: &str) -> Result<()> {
        EVENTS
            .lock()
            .unwrap()
            .push(format!("validate:{luid:#x}:{name}"));
        Ok(())
    }

    fn stub_validate_fail(luid: u64, name: &str) -> Result<()> {
        EVENTS
            .lock()
            .unwrap()
            .push(format!("validate:{luid:#x}:{name}"));
        anyhow::bail!("not this session's Wintun tunnel adapter")
    }

    fn stub_wipe() -> Result<usize> {
        EVENTS.lock().unwrap().push("wipe".to_string());
        Ok(WIPE_COUNT.load(Ordering::SeqCst))
    }

    fn test_ops(
        connect: fn(Ipv4Addr, u16) -> Result<(LeakBlocks, usize)>,
        validate: fn(u64, &str) -> Result<()>,
    ) -> VerbOps {
        VerbOps {
            install_leak_blocks: connect,
            permit_dns: stub_permit_ok,
            permit_dns_transport: stub_permit_ok,
            permit_ipv4: stub_permit_ok,
            block_inbound: stub_permit_ok,
            validate_luid: validate,
            wipe: stub_wipe,
        }
    }

    fn connect_req() -> Request {
        Request::Connect {
            server_ip: SERVER,
            server_port: PORT,
            adapter_name: ADAPTER.to_string(),
        }
    }

    fn permit_req(luid: u64) -> Request {
        Request::TunnelPermit { tunnel_luid: luid }
    }

    /// Ping and Status stay pure; Status reports tun_active only once
    /// permits exist (blocks alone are the kill switch, not a tunnel).
    #[test]
    fn ping_and_status_track_state() {
        let _lock = TEST_LOCK.lock().unwrap();
        EVENTS.lock().unwrap().clear();
        let ops = test_ops(stub_connect_ok, stub_validate_ok);
        let mut filters = ServiceFilters::new();

        assert!(matches!(
            filters.handle_with_ops(&Request::Ping, "test", ops),
            Reply::Pong
        ));
        match filters.handle_with_ops(&Request::Status, "test", ops) {
            Reply::Status {
                service_state,
                tun_active,
            } => {
                assert_eq!(service_state, "test");
                assert!(!tun_active, "no Connect yet: no tunnel");
            }
            other => panic!("Status reply expected, got {other:?}"),
        }

        STALE_COUNT.store(0, Ordering::SeqCst);
        assert!(matches!(
            filters.handle_with_ops(&connect_req(), "test", ops),
            Reply::Connected { stale: 0 }
        ));
        match filters.handle_with_ops(&Request::Status, "test", ops) {
            Reply::Status { tun_active, .. } => {
                assert!(!tun_active, "blocks alone are not a live tunnel")
            }
            other => panic!("Status reply expected, got {other:?}"),
        }

        assert!(matches!(
            filters.handle_with_ops(&permit_req(LUID_1), "test", ops),
            Reply::Ok
        ));
        match filters.handle_with_ops(&Request::Status, "test", ops) {
            Reply::Status { tun_active, .. } => assert!(tun_active, "permits installed: tunnel up"),
            other => panic!("Status reply expected, got {other:?}"),
        }
    }

    /// TunnelPermit without a prior Connect is refused (permits without
    /// blocks would be fail-open), and nothing is installed or validated.
    #[test]
    fn permit_before_connect_is_refused() {
        let _lock = TEST_LOCK.lock().unwrap();
        EVENTS.lock().unwrap().clear();
        let ops = test_ops(stub_connect_ok, stub_validate_ok);
        let mut filters = ServiceFilters::new();

        match filters.handle_with_ops(&permit_req(LUID_1), "test", ops) {
            Reply::Error { message } => assert!(message.contains("before Connect")),
            other => panic!("Error reply expected, got {other:?}"),
        }
        assert!(
            recorded().is_empty(),
            "no validation, no install happened: {:?}",
            recorded()
        );
    }

    /// A LUID that fails validation is rejected before any permit install.
    #[test]
    fn permit_with_invalid_luid_is_rejected() {
        let _lock = TEST_LOCK.lock().unwrap();
        EVENTS.lock().unwrap().clear();
        let ops = test_ops(stub_connect_ok, stub_validate_fail);
        let mut filters = ServiceFilters::new();
        assert!(matches!(
            filters.handle_with_ops(&connect_req(), "test", ops),
            Reply::Connected { .. }
        ));
        EVENTS.lock().unwrap().clear();

        match filters.handle_with_ops(&permit_req(LUID_1), "test", ops) {
            Reply::Error { message } => assert!(message.contains("rejected")),
            other => panic!("Error reply expected, got {other:?}"),
        }
        assert_eq!(
            recorded(),
            vec![format!("validate:{LUID_1:#x}:{ADAPTER}")],
            "validated against the session's Connect name, then refused before any install"
        );
    }

    /// The LUID check is bound to THIS session's Connect adapter name: the
    /// name the service hands to validation is the one the client declared
    /// in Connect, so permits cannot be scoped to another session's
    /// adapter. (The name-vs-adapter comparison itself is adapter.rs's
    /// wintun_luid_with_a_different_name_is_rejected.)
    #[test]
    fn permit_validation_uses_the_connect_adapter_name() {
        let _lock = TEST_LOCK.lock().unwrap();
        EVENTS.lock().unwrap().clear();
        let ops = test_ops(stub_connect_ok, stub_validate_ok);
        let mut filters = ServiceFilters::new();
        filters.handle_with_ops(
            &Request::Connect {
                server_ip: SERVER,
                server_port: PORT,
                adapter_name: "session-alpha0".to_string(),
            },
            "test",
            ops,
        );
        EVENTS.lock().unwrap().clear();

        assert!(matches!(
            filters.handle_with_ops(&permit_req(LUID_1), "test", ops),
            Reply::Ok
        ));
        assert!(
            recorded()
                .iter()
                .any(|e| e == &format!("validate:{LUID_1:#x}:session-alpha0")),
            "the validator saw the session's own adapter name: {:?}",
            recorded()
        );
    }

    /// The Connected reply carries the sweep's unswept-stale count so the
    /// client can warn (N3's warn-and-succeed must not stay invisible).
    #[test]
    fn connect_reply_reports_the_unswept_stale_count() {
        let _lock = TEST_LOCK.lock().unwrap();
        EVENTS.lock().unwrap().clear();
        let ops = test_ops(stub_connect_ok, stub_validate_ok);
        let mut filters = ServiceFilters::new();

        STALE_COUNT.store(2, Ordering::SeqCst);
        match filters.handle_with_ops(&connect_req(), "test", ops) {
            Reply::Connected { stale } => assert_eq!(stale, 2, "the reply surfaces the count"),
            other => panic!("Connected reply expected, got {other:?}"),
        }
        STALE_COUNT.store(0, Ordering::SeqCst);
    }

    /// A Connect with an empty adapter name is refused: no TunnelPermit
    /// could ever match it, and nothing is installed.
    #[test]
    fn connect_with_an_empty_adapter_name_is_refused() {
        let _lock = TEST_LOCK.lock().unwrap();
        EVENTS.lock().unwrap().clear();
        let ops = test_ops(stub_connect_ok, stub_validate_ok);
        let mut filters = ServiceFilters::new();

        match filters.handle_with_ops(
            &Request::Connect {
                server_ip: SERVER,
                server_port: PORT,
                adapter_name: String::new(),
            },
            "test",
            ops,
        ) {
            Reply::Error { message } => assert!(message.contains("empty")),
            other => panic!("Error reply expected, got {other:?}"),
        }
        assert!(
            recorded().is_empty(),
            "nothing was installed: {:?}",
            recorded()
        );
    }

    /// The per-attempt swap deletes the previous attempt's permits BEFORE
    /// installing the new ones (a recycled LUID re-derives the same keys;
    /// install-then-delete would fail open).
    #[test]
    fn permit_swap_deletes_old_before_installing_new() {
        let _lock = TEST_LOCK.lock().unwrap();
        EVENTS.lock().unwrap().clear();
        let ops = test_ops(stub_connect_ok, stub_validate_ok);
        let mut filters = ServiceFilters::new();
        filters.handle_with_ops(&connect_req(), "test", ops);

        assert!(matches!(
            filters.handle_with_ops(&permit_req(LUID_1), "test", ops),
            Reply::Ok
        ));
        EVENTS.lock().unwrap().clear();

        assert!(matches!(
            filters.handle_with_ops(&permit_req(LUID_2), "test", ops),
            Reply::Ok
        ));
        let events = recorded();
        let old_key = format!("delete:{:#x}", LUID_1 as u128);
        let new_install = format!("permit:{LUID_2:#x}");
        let first_delete = events
            .iter()
            .position(|e| e == &old_key)
            .expect("the old attempt's permits were deleted");
        let first_install = events
            .iter()
            .position(|e| e == &new_install)
            .expect("the new attempt's permits were installed");
        assert!(
            first_delete < first_install,
            "every old-permit delete precedes the new install: {events:?}"
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| *e == &old_key)
                .count(),
            4,
            "all four old permit plans were deleted"
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| *e == &new_install)
                .count(),
            4,
            "all four new permit plans were installed"
        );
    }

    /// A permit install failure rolls back the partial install and leaves
    /// NO permits: fail closed (the blocks stay; tun_active goes false).
    #[test]
    fn failed_permit_install_leaves_no_permits() {
        let _lock = TEST_LOCK.lock().unwrap();
        EVENTS.lock().unwrap().clear();
        let ops = VerbOps {
            block_inbound: stub_permit_fail,
            ..test_ops(stub_connect_ok, stub_validate_ok)
        };
        let mut filters = ServiceFilters::new();
        filters.handle_with_ops(&connect_req(), "test", ops);
        EVENTS.lock().unwrap().clear();

        match filters.handle_with_ops(&permit_req(LUID_1), "test", ops) {
            Reply::Error { message } => assert!(message.contains("fail closed")),
            other => panic!("Error reply expected, got {other:?}"),
        }
        let events = recorded();
        assert_eq!(
            events
                .iter()
                .filter(|e| e.starts_with("permit:"))
                .count(),
            3,
            "three plans installed before the failure"
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| e.starts_with("delete:"))
                .count(),
            3,
            "the three installed plans were rolled back"
        );
        match filters.handle_with_ops(&Request::Status, "test", ops) {
            Reply::Status { tun_active, .. } => {
                assert!(!tun_active, "no permits remain: fail closed")
            }
            other => panic!("Status reply expected, got {other:?}"),
        }
    }

    /// A failed Connect leaves the previous session's blocks in place
    /// (fail closed with the old configuration).
    #[test]
    fn failed_connect_keeps_the_old_session() {
        let _lock = TEST_LOCK.lock().unwrap();
        EVENTS.lock().unwrap().clear();
        let mut filters = ServiceFilters::new();
        let ok_ops = test_ops(stub_connect_ok, stub_validate_ok);
        assert!(matches!(
            filters.handle_with_ops(&connect_req(), "test", ok_ops),
            Reply::Connected { .. }
        ));
        EVENTS.lock().unwrap().clear();

        let fail_ops = test_ops(stub_connect_fail, stub_validate_ok);
        match filters.handle_with_ops(&connect_req(), "test", fail_ops) {
            Reply::Error { message } => assert!(message.contains("untouched")),
            other => panic!("Error reply expected, got {other:?}"),
        }

        // Disconnect still finds and deletes the first session's blocks:
        // they were never replaced.
        let ops = test_ops(stub_connect_ok, stub_validate_ok);
        WIPE_COUNT.store(0, Ordering::SeqCst);
        assert!(matches!(
            filters.handle_with_ops(&Request::Disconnect, "test", ops),
            Reply::Disconnected { deleted: 0 }
        ));
        assert_eq!(
            recorded()
                .iter()
                .filter(|e| e.starts_with("delete:"))
                .count(),
            5,
            "the old session's five block plans were deleted"
        );
    }

    /// A Connect while a tunnel is up sweeps the previous attempt's permit
    /// filters (fail closed); the in-memory permits must be cleared with
    /// them, or Status would report tun_active with none installed.
    #[test]
    fn connect_while_up_clears_the_permits() {
        let _lock = TEST_LOCK.lock().unwrap();
        EVENTS.lock().unwrap().clear();
        let ops = test_ops(stub_connect_ok, stub_validate_ok);
        let mut filters = ServiceFilters::new();
        filters.handle_with_ops(&connect_req(), "test", ops);
        filters.handle_with_ops(&permit_req(LUID_1), "test", ops);
        match filters.handle_with_ops(&Request::Status, "test", ops) {
            Reply::Status { tun_active, .. } => assert!(tun_active, "permits installed"),
            other => panic!("Status reply expected, got {other:?}"),
        }

        assert!(matches!(
            filters.handle_with_ops(&connect_req(), "test", ops),
            Reply::Connected { .. }
        ));
        match filters.handle_with_ops(&Request::Status, "test", ops) {
            Reply::Status { tun_active, .. } => assert!(
                !tun_active,
                "the sweep removed the permits; Status must not report a tunnel"
            ),
            other => panic!("Status reply expected, got {other:?}"),
        }
    }

    /// Disconnect wipes by provider enumeration FIRST (covering orphaned
    /// filters whose guards are gone), then closes out the in-memory
    /// guards (permits before blocks) and clears the state. A second
    /// Disconnect on an empty state still runs the wipe — a restart within
    /// the boot may have orphaned filters — and reports its count.
    #[test]
    fn disconnect_tears_down_everything() {
        let _lock = TEST_LOCK.lock().unwrap();
        EVENTS.lock().unwrap().clear();
        let ops = test_ops(stub_connect_ok, stub_validate_ok);
        let mut filters = ServiceFilters::new();
        filters.handle_with_ops(&connect_req(), "test", ops);
        filters.handle_with_ops(&permit_req(LUID_1), "test", ops);
        EVENTS.lock().unwrap().clear();

        WIPE_COUNT.store(0, Ordering::SeqCst);
        assert!(matches!(
            filters.handle_with_ops(&Request::Disconnect, "test", ops),
            Reply::Disconnected { deleted: 0 }
        ));
        let events = recorded();
        assert_eq!(
            events.first().map(String::as_str),
            Some("wipe"),
            "the provider-enumeration wipe runs first: {events:?}"
        );
        assert_eq!(
            events.iter().filter(|e| e.starts_with("delete:")).count(),
            4 + 5,
            "four permit plans plus five block plans deleted"
        );
        let permit_key = format!("delete:{:#x}", LUID_1 as u128);
        let last_permit_delete = events
            .iter()
            .rposition(|e| e == &permit_key)
            .expect("permits deleted");
        let first_block_delete = events
            .iter()
            .position(|e| e.starts_with("delete:") && e != &permit_key)
            .expect("blocks deleted");
        assert!(
            last_permit_delete < first_block_delete,
            "permits are deleted before the blocks: {events:?}"
        );

        EVENTS.lock().unwrap().clear();
        assert!(matches!(
            filters.handle_with_ops(&Request::Disconnect, "test", ops),
            Reply::Disconnected { deleted: 0 }
        ));
        assert_eq!(
            recorded(),
            vec!["wipe".to_string()],
            "an empty state still runs the enumeration wipe"
        );
    }

    /// When the wipe's enumeration fails, Disconnect falls through to the
    /// in-memory guard deletes as best effort instead of giving up — but
    /// the reply is an Error, because only the enumeration can prove
    /// nothing is left behind (Disconnected would claim a verified count
    /// the service does not have).
    #[test]
    fn disconnect_wipe_failure_falls_through_to_guard_deletes() {
        let _lock = TEST_LOCK.lock().unwrap();
        EVENTS.lock().unwrap().clear();
        let mut filters = ServiceFilters::new();
        let ok_ops = test_ops(stub_connect_ok, stub_validate_ok);
        filters.handle_with_ops(&connect_req(), "test", ok_ops);
        filters.handle_with_ops(&permit_req(LUID_1), "test", ok_ops);
        EVENTS.lock().unwrap().clear();

        fn stub_wipe_fail() -> Result<usize> {
            EVENTS.lock().unwrap().push("wipe:fail".to_string());
            anyhow::bail!("injected enumeration failure")
        }
        let ops = VerbOps {
            wipe: stub_wipe_fail,
            ..test_ops(stub_connect_ok, stub_validate_ok)
        };
        match filters.handle_with_ops(&Request::Disconnect, "test", ops) {
            Reply::Error { message } => assert!(
                message.contains("enumeration wipe failed"),
                "the reply admits the unverified state: {message}"
            ),
            other => panic!("Error reply expected, got {other:?}"),
        }
        let events = recorded();
        assert_eq!(
            events.first().map(String::as_str),
            Some("wipe:fail"),
            "the wipe was attempted first: {events:?}"
        );
        assert_eq!(
            events.iter().filter(|e| e.starts_with("delete:")).count(),
            4 + 5,
            "the guard deletes still ran as best effort: {events:?}"
        );
    }

    /// The B1 case: a service restart within the same boot leaves the boot
    /// marker in place (no boot wipe), the in-memory state is EMPTY, and
    /// the previous service instance's non-dynamic filters are still
    /// installed. A guard-only Disconnect would report success while
    /// deleting nothing; the enumeration wipe must catch the orphans and
    /// the reply must report the count.
    #[test]
    fn disconnect_without_guards_still_wipes_orphaned_filters() {
        let _lock = TEST_LOCK.lock().unwrap();
        EVENTS.lock().unwrap().clear();
        let ops = test_ops(stub_connect_ok, stub_validate_ok);
        let mut filters = ServiceFilters::new();

        WIPE_COUNT.store(9, Ordering::SeqCst);
        match filters.handle_with_ops(&Request::Disconnect, "test", ops) {
            Reply::Disconnected { deleted } => assert_eq!(
                deleted, 9,
                "the reply reports the wiped orphaned filters"
            ),
            other => panic!("Disconnected reply expected, got {other:?}"),
        }
        assert_eq!(
            recorded(),
            vec!["wipe".to_string()],
            "no in-memory guards, yet the enumeration wipe ran"
        );
    }
}
