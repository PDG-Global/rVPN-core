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

//! Windows route and DNS management for TUN mode.
//!
//! On connect we (a) pin a host route for the VPN server through the
//! physical gateway, (b) cover IPv4 with two /1 routes and IPv6 with
//! ::/1 + 8000::/1 through the wintun adapter, (c) point the adapter's
//! DNS at the resolvers that work through the tunnel with a winning
//! interface metric, and (d) install an NRPT `.` catch-all rule pointing
//! at the same resolvers so the system resolver never uses the physical
//! adapter's DNS (see nrpt.rs). Every change is recorded in the state file *before* it
//! is applied, so a crash can never leave the machine with broken routing:
//! the next start restores from that file first, and a clean disconnect
//! tears down the same changes.
//!
//! All route, DNS and metric manipulation goes through the IP Helper API
//! directly (`CreateIpForwardEntry2`, `SetInterfaceDnsSettings`,
//! `SetIpInterfaceEntry`, ...). An earlier version shelled out to route.exe
//! and PowerShell; that was dropped because an elevated child process
//! inherits user-controllable state (PATH, SystemRoot, PSModulePath module
//! auto-load), which made it hijackable by malware running as the user.
//! The one exception is the NRPT rule (nrpt.rs): no documented API exists
//! for it, so it shells out to the DnsClient PowerShell module with a
//! hardened spawn (system-resolved powershell.exe, scrubbed environment)
//! — accepted for this prototype, see nrpt.rs.
//!
//! The state file lives at `%ProgramData%\rvpn\route_state.json` in a
//! directory created with a SYSTEM + Administrators-only ACL (ProgramData is
//! resolved via `SHGetKnownFolderPath`, never the user-controllable
//! environment). A pre-existing directory may have been planted by an
//! unprivileged user, who would own it — and an owner can always rewrite the
//! DACL — so it is taken over (ownership to Administrators, restricted DACL
//! reset) and its existing contents are deleted, or refused: taking over the
//! folder alone does not make files planted in it trustworthy. Before an
//! existing state file is trusted for restore
//! it is opened once with FILE_FLAG_OPEN_REPARSE_POINT and validated through
//! that same handle: it must be a plain file (no reparse point) owned by
//! SYSTEM or Administrators — anything else is refused, loudly.

use std::ffi::c_void;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::io::FromRawHandle as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};
use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND,
    ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, HANDLE, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, CreateIpForwardEntry2, DNS_INTERFACE_SETTINGS,
    DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER, DeleteIpForwardEntry2,
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    GAA_FLAG_SKIP_UNICAST, GET_ADAPTERS_ADDRESSES_FLAGS, GetAdaptersAddresses, GetBestRoute2,
    GetIfEntry2, GetIpInterfaceEntry, GetUnicastIpAddressEntry, IP_ADAPTER_ADDRESSES_LH,
    IP_ADDRESS_PREFIX, MIB_IF_ROW2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
    MIB_UNICASTIPADDRESS_ROW, SetInterfaceDnsSettings, SetIpInterfaceEntry,
    SetUnicastIpAddressEntry,
};
// Only the debug-build diagnostics (dump_covering_rows / MibTableGuard)
// use these.
#[cfg(debug_assertions)]
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2,
};
// Only the debug-build diagnostic probe (diagnose_set_failure) uses this.
#[cfg(debug_assertions)]
use windows::Win32::NetworkManagement::IpHelper::InitializeIpInterfaceEntry;
use windows::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0,
    IpDadStateDuplicate, IpDadStatePreferred, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_INET,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetNamedSecurityInfoW,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    WinBuiltinAdministratorsSid,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_MODE, FILE_SHARE_READ,
    GetFileInformationByHandle, OPEN_EXISTING,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{FOLDERID_ProgramData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::core::{BOOL, GUID, HRESULT, PCWSTR, PWSTR};

use super::nrpt;
use super::sec;
use super::sec::check;

/// Fail-closed covering routes. Two /1 routes per family cover the whole
/// address space without touching the physical default route. IPv6 is
/// covered even when the server assigns no v6 lease: v6 traffic must be
/// blocked, never sent directly over the physical adapter (the leak is
/// worse than the blackhole). The service-owned WFP IPv6 block makes that
/// blackhole fail fast.
pub(crate) const V4_COVERING: [(Ipv4Addr, Ipv4Addr); 2] = [
    (Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::new(128, 0, 0, 0)),
    (Ipv4Addr::new(128, 0, 0, 0), Ipv4Addr::new(128, 0, 0, 0)),
];
pub(crate) const V6_COVERING: [&str; 2] = ["::/1", "8000::/1"];

/// Gate for the SetIpInterfaceEntry failure probe: when set, a failed Set
/// dumps the Get-filled row and probes which row variants this interface
/// accepts before the error is reported. See diagnose_set_failure. Debug
/// builds only — the probe makes real SetIpInterfaceEntry calls, so it is
/// compiled out of release builds.
#[cfg(debug_assertions)]
const IFMETRIC_DEBUG_ENV: &str = "RVPN_IFMETRIC_DEBUG";

/// Gate for the route-leak diagnostics dump: when set, a failed
/// route-resolution check dumps the winning route, the adapter state, and
/// the longest-prefix candidates from the forward table. See
/// diagnose_route_leak. Read-only; never changes the fail-closed behavior.
/// Debug builds only — compiled out of release builds.
#[cfg(debug_assertions)]
const ROUTE_DEBUG_ENV: &str = "RVPN_ROUTE_DEBUG";

/// Representative probe addresses for the post-install leak check
/// (verify_routes_resolve_via_adapter). GetBestRoute2 is a pure route-table
/// lookup and sends no traffic, so well-known public resolver addresses are
/// safe targets that never touch the network.
const VERIFY_V4: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const VERIFY_V6: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

/// How often the connection watchdog re-verifies the adapter and routes
/// while connected. GetIfEntry2/GetBestRoute2 are cheap route-table reads,
/// so two seconds is responsive without churn.
const WATCHDOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

/// Everything needed to set up tunnel routing.
pub struct RouteConfig {
    /// IP of the VPN server we connect to (must stay routed via the
    /// physical gateway or the tunnel kills its own transport).
    pub server_ip: IpAddr,
    /// wintun adapter name (e.g. "rVPN").
    pub adapter_name: String,
    /// wintun adapter interface index.
    pub adapter_index: u32,
    /// DNS servers to set on the adapter (queried through the tunnel).
    pub dns_servers: Vec<IpAddr>,
}

/// Record of what we changed. The state file is the rollback plan for the
/// next start after a crash, so every entry is persisted *before* the
/// change it describes is applied.
#[derive(Serialize, Deserialize, Default, Debug, PartialEq)]
struct AppliedState {
    /// LUID (`NET_LUID.Value`) of the wintun adapter every change is scoped
    /// to. LUIDs (unlike interface indexes) are never reused after reboot,
    /// so rollback can never touch the wrong adapter.
    adapter_luid: Option<u64>,
    /// Adapter GUID (the "{...}" string from GetAdaptersAddresses), needed
    /// by SetInterfaceDnsSettings to undo the DNS change.
    adapter_guid: Option<String>,
    /// Host route pinning the VPN server via the physical gateway.
    server_route: Option<ServerRoute>,
    /// Covering routes added via the adapter, one entry per route.
    routes: Vec<CoveringRoute>,
    /// DNS servers set on the adapter; empty means DNS was never touched.
    dns_servers: Vec<IpAddr>,
    /// An NRPT `.` catch-all rule was installed pointing at dns_servers.
    /// Recorded so teardown and crash recovery remove the rule; without the
    /// removal a leftover rule would keep directing all name resolution at
    /// the (now dead) tunnel DNS. Defaults false so state files written
    /// before the NRPT change still parse.
    #[serde(default)]
    nrpt_dot_rule: bool,
    /// Previous per-family interface metric settings, restored on rollback.
    interface_metrics: Vec<InterfaceMetricState>,
}

impl AppliedState {
    /// True when nothing recorded remains on the system.
    fn is_empty(&self) -> bool {
        self.server_route.is_none()
            && self.routes.is_empty()
            && self.dns_servers.is_empty()
            && !self.nrpt_dot_rule
            && self.interface_metrics.is_empty()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct ServerRoute {
    server_ip: IpAddr,
    gateway: Ipv4Addr,
    /// LUID of the physical interface the gateway is reachable through;
    /// recorded so the delete is scoped to the same interface.
    interface_luid: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct CoveringRoute {
    prefix: IpAddr,
    prefix_len: u8,
    /// On-link routes record no next hop: the interface itself is the next
    /// hop. `Some` only appears in state files written before the on-link
    /// change (IPv4 routes used the adapter address as gateway); the
    /// recorded row is replayed verbatim, so rollback still deletes them.
    next_hop: Option<IpAddr>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct InterfaceMetricState {
    /// Address family (AF_INET / AF_INET6) the recorded row belongs to.
    family: u16,
    use_automatic_metric: bool,
    metric: u32,
}

/// Route-table operations for the covering routes. Production uses the
/// Win32 wrappers; tests substitute stubs so install-failure injection and
/// rollback can be exercised in-process without touching the real route
/// table.
#[derive(Clone, Copy)]
struct CoveringRouteOps {
    add: fn(&CoveringRoute, NET_LUID_LH) -> Result<()>,
    delete: fn(NET_LUID_LH, &CoveringRoute) -> Result<()>,
}

const WIN32_OPS: CoveringRouteOps = CoveringRouteOps {
    add: route_add,
    delete: delete_covering_route,
};

/// Operations the connection watchdog uses to verify the connection while
/// it is up. The Win32 wrappers are used in production; tests substitute
/// stubs to simulate a vanished adapter or a leaked route without touching
/// the system.
#[derive(Clone, Copy)]
pub struct WatchdogOps {
    /// Ok when the adapter exists and is up; Err when it is gone or down.
    adapter_up: fn(NET_LUID_LH) -> Result<()>,
    /// Interface the stack would pick for a destination, as an LUID.
    best_route: fn(IpAddr) -> Result<NET_LUID_LH>,
}

pub const WIN32_WATCHDOG_OPS: WatchdogOps = WatchdogOps {
    adapter_up: adapter_is_up,
    best_route: best_route_luid,
};

/// Handle returned by [`apply`]; dropping it reverses everything, using the
/// state file as the source of truth. A process that dies without dropping
/// leaves the state file behind, so the next start restores from it.
pub struct RouteGuard {
    state_path: PathBuf,
    cfg: RouteConfig,
    state: AppliedState,
    ops: CoveringRouteOps,
    nrpt: nrpt::NrptOps,
}

/// Apply the full routing setup. Every change is persisted to the state
/// file before it is applied; any failure rolls back what was applied and
/// the file is left describing exactly what remains on the system.
pub fn apply(cfg: RouteConfig, state_path: &PathBuf) -> Result<RouteGuard> {
    // Resolve the adapter identity up front: the LUID scopes every route,
    // DNS and metric change (and its rollback) to this adapter.
    let adapter_luid = interface_luid(cfg.adapter_index)?;
    let adapter_guid = adapter_guid_string(cfg.adapter_index)?;
    apply_with_ops(
        cfg,
        state_path,
        adapter_luid,
        adapter_guid,
        WIN32_OPS,
        nrpt::POWERSHELL_OPS,
    )
}

/// apply() with the covering-route operations injectable, so tests can
/// force install failures without touching the real route table.
fn apply_with_ops(
    cfg: RouteConfig,
    state_path: &PathBuf,
    adapter_luid: NET_LUID_LH,
    adapter_guid: String,
    ops: CoveringRouteOps,
    nrpt: nrpt::NrptOps,
) -> Result<RouteGuard> {
    let mut guard = RouteGuard {
        state_path: state_path.clone(),
        cfg,
        ops,
        nrpt,
        state: AppliedState {
            adapter_luid: Some(luid_value(adapter_luid)),
            adapter_guid: Some(adapter_guid),
            ..Default::default()
        },
    };
    guard.persist()?;
    if let Err(e) = guard.apply_all() {
        warn!("route setup failed ({e:#}); rolling back partial changes");
        guard.rollback_and_update_file();
        return Err(e);
    }
    Ok(guard)
}

/// Reverse every change recorded in the state file. Runs on clean
/// disconnect; on a crash the guard never drops and the next start calls
/// [`restore_from_state_file`] instead.
impl Drop for RouteGuard {
    fn drop(&mut self) {
        self.rollback_and_update_file();
    }
}

/// Crash recovery: if a state file exists from a previous run, undo whatever
/// it recorded. Entries that fail to roll back stay in the file so the next
/// start retries them; a fully restored file is deleted. Call this at client
/// start, before applying any new state.
pub fn restore_from_state_file(state_path: &Path) {
    // A leftover temp file from an interrupted previous persist would block
    // the CREATE_NEW temp write of every future persist. The directory is
    // secured before this runs (state_path ensured it, and a takeover wiped
    // its contents), so a leftover can only be our own; remove it.
    let tmp = state_path.with_extension("json.tmp");
    match std::fs::remove_file(&tmp) {
        Ok(()) => warn!("removed leftover state temp file {}", tmp.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => warn!(
            "could not remove leftover state temp file {}: {e}",
            tmp.display()
        ),
    }
    let contents = match read_trusted_state_file(state_path) {
        Ok(Some(contents)) => contents,
        Ok(None) => return, // no crash state: nothing to restore
        Err(e) => {
            // The file drives elevated restore operations, so it must be
            // exactly the file we wrote: no reparse point anywhere in the
            // path, and owned by SYSTEM or the Administrators group.
            // Anything else could have been planted by malware running as
            // the user and is refused (loudly) rather than restored.
            warn!(
                "refusing to restore from untrusted route state {}: {e:#}",
                state_path.display()
            );
            return;
        }
    };
    warn!(
        "found leftover route state at {}; restoring system routing",
        state_path.display()
    );
    let state = match serde_json::from_str::<AppliedState>(&contents) {
        Ok(state) => state,
        Err(e) => {
            // A state file we can't parse must not be silently ignored: it
            // may describe live changes we can no longer reverse.
            warn!("could not parse route state file ({e}); leaving it for manual inspection");
            return;
        }
    };
    finish_restore(
        state_path,
        rollback_state(&state, &WIN32_OPS, &nrpt::POWERSHELL_OPS),
    );
}

/// Read the crash-state file through a single validated handle. The file is
/// opened ONCE with FILE_FLAG_OPEN_REPARSE_POINT — a planted reparse point
/// is then opened as itself, never followed — validated through that handle
/// and read from the SAME handle, so there is no TOCTOU window between
/// validation and use. Ok(None) when no state file exists.
fn read_trusted_state_file(path: &Path) -> Result<Option<String>> {
    // The parent chain is checked BEFORE the open: every parent component
    // must be a real, inspectable directory with no reparse points, so a
    // planted junction cannot redirect the open. This runs even when the
    // state file itself is absent (first run): a missing or uninspectable
    // parent still refuses, and only ERROR_FILE_NOT_FOUND on the state
    // file itself under a clean parent chain means "nothing to restore".
    // The state file's own reparse/owner validation happens through the
    // opened handle below, so a present file still passes the full checks
    // before it is read.
    match path.parent() {
        Some(parent) => sec::check_no_reparse_points(parent)?,
        None => sec::check_no_reparse_points(path)?,
    }
    let wide = sec::wide_path(path);
    let handle = match unsafe {
        CreateFileW(
            PCWSTR::from_raw(wide.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    } {
        Ok(handle) => handle,
        Err(e) if e.code() == HRESULT::from_win32(ERROR_FILE_NOT_FOUND.0) => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| format!("Failed to open {}", path.display()));
        }
    };
    // SAFETY: `handle` is a valid, owned file handle returned above; the
    // File takes ownership and closes it on drop.
    let mut file = unsafe { std::fs::File::from_raw_handle(handle.0 as _) };
    validate_open_state_file(handle)?;
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    Ok(Some(contents))
}

/// Validate the state file through the open handle it will be read from.
fn validate_open_state_file(handle: HANDLE) -> Result<()> {
    // FILE_FLAG_OPEN_REPARSE_POINT opens a reparse point as itself rather
    // than following it, so one is detectable through the handle.
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(handle, &mut info) }
        .context("GetFileInformationByHandle failed")?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        bail!("file is a reparse point/junction");
    }
    if !sec::handle_owner_is_trusted(handle, &sec::trusted_system_sids()?)? {
        bail!("file owner is neither SYSTEM nor Administrators");
    }
    Ok(())
}

impl RouteGuard {
    fn persist(&self) -> Result<()> {
        persist_to(&self.state_path, &self.state)
    }

    /// Roll back everything recorded, then make the state file reflect what
    /// is actually left on the system: entries that failed to roll back stay
    /// recorded so the next start can finish the job; a fully rolled-back
    /// state deletes the file.
    fn rollback_and_update_file(&mut self) {
        let ops = self.ops;
        self.state = rollback_state(&self.state, &ops, &self.nrpt);
        if self.state.is_empty() {
            let _ = std::fs::remove_file(&self.state_path);
        } else {
            warn!(
                "route rollback incomplete; keeping {} so the next start can finish the restore",
                self.state_path.display()
            );
            if let Err(e) = self.persist() {
                warn!("failed to persist remaining route state: {e:#}");
            }
        }
    }

    fn adapter_luid(&self) -> NET_LUID_LH {
        luid_from_value(
            self.state
                .adapter_luid
                .expect("adapter LUID is resolved in apply"),
        )
    }

    fn adapter_guid(&self) -> Result<GUID> {
        let name = self
            .state
            .adapter_guid
            .as_deref()
            .context("adapter GUID missing")?;
        parse_adapter_guid(name)
    }

    /// LUID the connection watchdog monitors: the adapter every route, DNS
    /// and metric change (and its rollback) is scoped to.
    pub fn watchdog_luid(&self) -> NET_LUID_LH {
        self.adapter_luid()
    }

    /// The configured DNS server IPs, for the watchdog's re-probe: a LAN
    /// prefix that appears mid-session would beat the covering routes for
    /// a resolver that verified clean at connect (#74 review follow-up).
    pub fn watchdog_dns_servers(&self) -> Vec<IpAddr> {
        self.cfg.dns_servers.clone()
    }

    fn apply_all(&mut self) -> Result<()> {
        let luid = self.adapter_luid();

        // 1. Pin the VPN server through the physical gateway, so the tunnel
        //    transport never loops through the tunnel itself. Skip this when
        //    the server is on this machine: pointing a loopback address at a
        //    physical gateway wedges the Windows loopback stack until reboot
        //    (observed in the smoke test with a localhost test server).
        if !self.cfg.server_ip.is_loopback() {
            let (gateway, physical_luid) = physical_gateway()?;
            let record = ServerRoute {
                server_ip: self.cfg.server_ip,
                gateway,
                interface_luid: luid_value(physical_luid),
            };
            self.state.server_route = Some(record.clone());
            self.persist()?;
            route_add_host(&record)?;
        }

        // 2. IPv4: 0.0.0.0/1 + 128.0.0.0/1 via the adapter (covers the whole
        //    space without touching the physical default route). On-link like
        //    IPv6: a route whose gateway is the adapter's own address passes
        //    CreateIpForwardEntry2 but fails next-hop resolution on the
        //    no-ARP point-to-point wintun interface, so lookups skip it and
        //    fall through to the physical default route.
        for (net, mask) in V4_COVERING {
            let record = CoveringRoute {
                prefix: net.into(),
                prefix_len: u32::from(mask).count_ones() as u8,
                next_hop: None,
            };
            self.state.routes.push(record.clone());
            self.persist()?;
            (self.ops.add)(&record, luid)?;
        }

        // 3. IPv6: ::/1 + 8000::/1 via the adapter (on-link: the tunnel
        //    interface is the next hop, so no gateway address is set). If
        //    the adapter has no IPv6, block nothing here — the leak check in
        //    the smoke test must confirm no ::/0 traffic escapes on the
        //    physical NIC.
        for prefix in V6_COVERING {
            let (addr, len) = parse_prefix6(prefix)?;
            let record = CoveringRoute {
                prefix: addr.into(),
                prefix_len: len,
                next_hop: None,
            };
            self.state.routes.push(record.clone());
            self.persist()?;
            (self.ops.add)(&record, luid)?;
        }

        // 4. DNS on the adapter, then force a winning interface metric so
        //    Windows does not keep asking the physical adapter's DNS.
        if !self.cfg.dns_servers.is_empty() {
            self.state.dns_servers = self.cfg.dns_servers.clone();
            self.persist()?;
            set_adapter_dns(self.adapter_guid()?, &self.cfg.dns_servers)?;
        }
        for family in [AF_INET, AF_INET6] {
            let Some(row) = get_ip_interface(luid, family)? else {
                // e.g. a v4-only adapter has no IPv6 interface row; there is
                // nothing to force or restore for that family.
                continue;
            };
            let record = InterfaceMetricState {
                family: family.0,
                use_automatic_metric: row.UseAutomaticMetric,
                metric: row.Metric,
            };
            self.state.interface_metrics.push(record);
            self.persist()?;
            force_interface_metric(row)?;
        }

        // 5. NRPT catch-all rule pointing at the tunnel DNS. The resolver
        //    consults the Name Resolution Policy Table before per-interface
        //    DNS, so a "." rule keeps even smart multi-homed resolution (the
        //    per-interface path that bypasses route policy) inside the
        //    tunnel. Recorded before applying like every other change, so
        //    RouteGuard drop removes it on teardown and restore_from_state
        //    file removes it after a crash — a leftover "." rule would keep
        //    directing ALL name resolution at the dead tunnel DNS. See
        //    nrpt.rs for the mechanism (DnsClient PowerShell module) and its
        //    caveats. Skipped when no tunnel DNS was configured: there would
        //    be nothing to point the rule at.
        if !self.cfg.dns_servers.is_empty() {
            self.state.nrpt_dot_rule = true;
            self.persist()?;
            (self.nrpt.install)(&self.cfg.dns_servers)?;
        }

        // 6. Leak check (fail closed): the route lookups a host will do must
        //    resolve via this adapter for both families. If they do not,
        //    traffic would escape via the physical interface — tear down
        //    rather than stay up with a silent leak. The check is retried on
        //    THIS adapter for up to 10s: GetBestRoute2 keeps failing with
        //    ERROR_NETWORK_UNREACHABLE for the first few seconds after
        //    adapter creation (~3s observed, matching the DAD window even
        //    when the address row is forced Preferred early), and every
        //    client-level retry creates a FRESH adapter that restarts that
        //    window — so the wait must happen here, on the current adapter.
        verify_routes_resolve_via_adapter(luid, &self.cfg.dns_servers)?;

        info!(
            "tunnel routes active: {} covering routes via adapter '{}' (if {}), server {} {}",
            self.state.routes.len(),
            self.cfg.adapter_name,
            self.cfg.adapter_index,
            self.cfg.server_ip,
            self.state
                .server_route
                .as_ref()
                .map(|r| format!("pinned via {}", r.gateway))
                .unwrap_or_else(|| "(loopback, not pinned)".to_string())
        );
        Ok(())
    }
}

/// Persist after a crash-time restore: delete the file when nothing is left,
/// keep the remaining entries otherwise.
fn finish_restore(state_path: &Path, remaining: AppliedState) {
    if remaining.is_empty() {
        let _ = std::fs::remove_file(state_path);
    } else {
        warn!(
            "route restore incomplete; keeping {} for the next start",
            state_path.display()
        );
        if let Err(e) = persist_to(state_path, &remaining) {
            warn!("failed to persist remaining route state: {e:#}");
        }
    }
}

/// Write the state file atomically: create the temp file with CREATE_NEW —
/// never truncating or opening an existing file, so a temp name pre-made by
/// an attacker is refused — then rename it over the target (rename replaces
/// atomically on Windows), so a crash mid-persist can never leave a
/// truncated state file behind. The temp is opened with
/// FILE_FLAG_OPEN_REPARSE_POINT, the same flow as the trusted read, so a
/// planted reparse point at the temp name is opened as itself and never
/// followed.
fn persist_to(state_path: &Path, state: &AppliedState) -> Result<()> {
    let json = serde_json::to_string_pretty(state)?;
    let tmp = state_path.with_extension("json.tmp");
    let wide = sec::wide_path(&tmp);
    let handle = match unsafe {
        CreateFileW(
            PCWSTR::from_raw(wide.as_ptr()),
            GENERIC_WRITE.0,
            FILE_SHARE_MODE(0),
            None,
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    } {
        Ok(handle) => handle,
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "Refusing to write {}: CREATE_NEW never overwrites an existing file",
                    tmp.display()
                )
            });
        }
    };
    // SAFETY: `handle` is a valid, owned file handle returned above; the
    // File takes ownership and closes it on drop.
    let mut file = unsafe { std::fs::File::from_raw_handle(handle.0 as _) };
    file.write_all(json.as_bytes())
        .with_context(|| format!("Failed to write {}", tmp.display()))?;
    drop(file);
    std::fs::rename(&tmp, state_path).with_context(|| {
        format!(
            "Failed to rename {} over {}",
            tmp.display(),
            state_path.display()
        )
    })
}

// ---- state file location and trust -----------------------------------------

/// Path of the route state file: `%ProgramData%\rvpn\route_state.json`.
///
/// The state file drives elevated restore operations, so it must live where
/// unprivileged users cannot write: ProgramData is resolved through
/// SHGetKnownFolderPath (never the environment, which is user-controllable)
/// and the rvpn directory is created with a SYSTEM + Administrators-only
/// ACL. Creating that directory needs the elevation TUN mode already
/// requires, so a failure here is a hard error.
pub fn state_path() -> Result<PathBuf> {
    let dir = program_data()?.join("rvpn");
    ensure_state_dir(&dir)?;
    Ok(dir.join("route_state.json"))
}

/// Resolve FOLDERID_ProgramData via SHGetKnownFolderPath. The `ProgramData`
/// environment variable comes from the user environment and must not be
/// trusted by an elevated process.
fn program_data() -> Result<PathBuf> {
    let path = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DEFAULT, None) }
        .context("SHGetKnownFolderPath(FOLDERID_ProgramData) failed")?;
    // SAFETY: `path` is a valid NUL-terminated UTF-16 string allocated by
    // the shell call above; it is copied out and freed with CoTaskMemFree
    // immediately after.
    let resolved = unsafe { path.to_string() }.context("ProgramData path is not valid UTF-16")?;
    unsafe { CoTaskMemFree(Some(path.0 as *const c_void)) };
    Ok(PathBuf::from(resolved))
}

/// The SDDL of the restricted DACL on the state directory: full access to
/// SYSTEM and the Administrators group only, protected from inheriting
/// parent ACEs, inherited by everything created below (including
/// route_state.json). Non-admin users get nothing.
const STATE_DIR_SDDL: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";

/// Security descriptor from STATE_DIR_SDDL; caller frees it (LocalFreeGuard).
fn state_dir_descriptor() -> Result<PSECURITY_DESCRIPTOR> {
    let wide: Vec<u16> = STATE_DIR_SDDL
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut descriptor = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR::from_raw(wide.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
    }
    .context("failed to build security descriptor for the state directory")?;
    Ok(descriptor)
}

/// Create the state directory with the restricted DACL. Returns true when
/// the directory was created, false when it already existed.
fn create_state_dir(dir: &Path) -> Result<bool> {
    let descriptor = state_dir_descriptor()?;
    // Frees the descriptor on every exit path below.
    let _guard = sec::LocalFreeGuard(descriptor.0);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    };
    let wide = sec::wide_path(dir);
    match unsafe { CreateDirectoryW(PCWSTR::from_raw(wide.as_ptr()), Some(&attributes)) } {
        Ok(()) => Ok(true),
        Err(e) if e.code() == HRESULT::from_win32(ERROR_ALREADY_EXISTS.0) => Ok(false),
        Err(e) => Err(e).with_context(|| format!("Failed to create {}", dir.display())),
    }
}

/// Claim ownership of the state directory for the Administrators group. An
/// unprivileged user who pre-created the folder owns it, and an owner can
/// always rewrite the DACL — so ownership must move to a trusted principal
/// before the ACL can be trusted. Administrators is chosen over SYSTEM:
/// claiming ownership only requires SeTakeOwnershipPrivilege (admin tokens
/// carry it), while setting an arbitrary owner SID would additionally need
/// SeRestorePrivilege.
fn set_owner_administrators(dir: &Path) -> Result<()> {
    sec::enable_take_ownership_privilege()?;
    let admins = sec::well_known_sid(WinBuiltinAdministratorsSid)?;
    let wide = sec::wide_path(dir);
    let err = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR::from_raw(wide.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(PSID(admins.as_ptr() as *mut c_void)),
            None,
            None,
            None,
        )
    };
    check(err, "SetNamedSecurityInfoW(owner)")
}

/// Reset the state directory's DACL to the restricted set, protected from
/// parent inheritance. After [`set_owner_administrators`] the caller owns
/// the directory and has WRITE_DAC, so this cannot be blocked by the old
/// DACL; PROTECTED cuts inherited user-writable ACEs off.
fn set_restricted_dacl(dir: &Path) -> Result<()> {
    let descriptor = state_dir_descriptor()?;
    // Frees the descriptor on every exit path below.
    let _guard = sec::LocalFreeGuard(descriptor.0);
    let mut present = BOOL(0);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut defaulted = BOOL(0);
    unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) }
        .context("state directory security descriptor has no DACL")?;
    if !present.as_bool() || dacl.is_null() {
        bail!("state directory security descriptor has no DACL");
    }
    let wide = sec::wide_path(dir);
    let err = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR::from_raw(wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl),
            None,
        )
    };
    check(err, "SetNamedSecurityInfoW(DACL)")
}

/// Operations behind a seam so the takeover logic is testable without a
/// real directory (same style as CoveringRouteOps): production uses the
/// Win32 implementations; tests substitute stubs that simulate a
/// user-owned folder.
#[derive(Clone, Copy)]
struct StateDirOps {
    /// Creates the directory with the restricted DACL; returns true when it
    /// was created, false when it already existed.
    create: fn(&Path) -> Result<bool>,
    /// Refuses when any path component is a reparse point.
    check_no_reparse: fn(&Path) -> Result<()>,
    /// Owner is SYSTEM or Administrators.
    owner_is_trusted: fn(&Path, &[Vec<u8>]) -> Result<bool>,
    /// Owner trusted AND no untrusted write ACE (includes the owner check).
    check_write_acl: fn(&Path, &[Vec<u8>]) -> Result<()>,
    /// Claim ownership for Administrators.
    take_ownership: fn(&Path) -> Result<()>,
    /// Reset the restricted, inheritance-protected DACL.
    set_restricted_dacl: fn(&Path) -> Result<()>,
    /// Delete every existing entry in the directory; refuses when any
    /// entry cannot be deleted.
    wipe: fn(&Path) -> Result<()>,
}

const WIN32_STATE_DIR_OPS: StateDirOps = StateDirOps {
    create: create_state_dir,
    check_no_reparse: sec::check_no_reparse_points,
    owner_is_trusted: sec::owner_is_trusted,
    check_write_acl: sec::check_write_acl,
    take_ownership: set_owner_administrators,
    set_restricted_dacl: set_restricted_dacl,
    wipe: wipe_state_dir,
};

/// Delete every existing entry in the state directory. Taking over the
/// directory's ACL does not make its CONTENTS trustworthy: a user who
/// planted the folder could have left files in it — their own
/// route_state.json, a pre-made temp name, or a hard link where the
/// elevated temp write will land. After the takeover every leftover is
/// deleted, so only files the elevated client creates itself are ever
/// used; any entry that cannot be deleted refuses the directory (fail
/// closed).
fn wipe_state_dir(dir: &Path) -> Result<()> {
    let entries =
        std::fs::read_dir(dir).with_context(|| format!("Failed to enumerate {}", dir.display()))?;
    for entry in entries {
        let entry = entry.with_context(|| format!("Failed to enumerate {}", dir.display()))?;
        let path = entry.path();
        // file_type() comes from the directory entry and does NOT follow
        // reparse points (path.is_dir() would): a symlink/junction to a
        // directory is removed as the link itself, never traversed into.
        let file_type = entry
            .file_type()
            .with_context(|| format!("Failed to inspect leftover {}", path.display()))?;
        let result = if file_type.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        result.with_context(|| format!("Failed to delete leftover {}", path.display()))?;
    }
    Ok(())
}

/// Create the state directory with a SYSTEM + Administrators-only ACL.
/// If the directory already existed it may have been pre-created by an
/// unprivileged user, who would then own it — and an owner can always
/// rewrite the DACL, steering the elevated restore via route_state.json.
/// Such a directory is taken over (ownership moves to Administrators and
/// the restricted DACL is reset) and its existing contents are deleted;
/// when any of that cannot be done the directory is refused (fail closed)
/// rather than trusted.
fn ensure_state_dir(dir: &Path) -> Result<()> {
    ensure_state_dir_with_ops(dir, WIN32_STATE_DIR_OPS)
}

fn ensure_state_dir_with_ops(dir: &Path, ops: StateDirOps) -> Result<()> {
    if (ops.create)(dir)? {
        return Ok(());
    }
    // The directory already existed: no path component may be a reparse
    // point — a junction swap after this check would redirect the elevated
    // temp write + rename of the state file somewhere else.
    (ops.check_no_reparse)(dir)?;
    let trusted = sec::trusted_system_sids()?;
    if (ops.owner_is_trusted)(dir, &trusted)? && (ops.check_write_acl)(dir, &trusted).is_ok() {
        // Already owned by SYSTEM/Administrators with a restricted DACL.
        return Ok(());
    }
    // User-plantable or misconfigured: take it over or refuse. Every call
    // fails hard on error, so a directory we could not secure is never used.
    warn!(
        "state directory {} was not securely owned/configured; taking ownership, resetting its ACL and deleting its contents",
        dir.display()
    );
    (ops.take_ownership)(dir)?;
    (ops.set_restricted_dacl)(dir)?;
    // Taking over the folder does not make its existing contents
    // trustworthy (planted state file, pre-made temp name, hard link):
    // delete every leftover, so only files the elevated client creates
    // itself are ever used.
    (ops.wipe)(dir)?;
    Ok(())
}

/// Best-effort reversal of every recorded change, in reverse order of
/// application. Logs and continues on individual failures so one bad entry
/// cannot block the rest; returns the entries that could NOT be reversed
/// (an empty state means the system is fully restored).
fn rollback_state(
    state: &AppliedState,
    ops: &CoveringRouteOps,
    nrpt: &nrpt::NrptOps,
) -> AppliedState {
    let mut remaining = AppliedState::default();
    let luid = state.adapter_luid.map(luid_from_value);

    // Interface metrics first (reverse order of application): restore exactly
    // the recorded rows on exactly the recorded interface. If the adapter is
    // gone its metric died with it and there is nothing to restore.
    if let Some(luid) = luid {
        for record in &state.interface_metrics {
            if let Err(e) = restore_interface_metric(luid, record) {
                warn!("failed to restore interface metric: {e:#}");
                remaining.interface_metrics.push(record.clone());
            }
        }
    } else if !state.interface_metrics.is_empty() {
        warn!("no adapter LUID recorded; cannot restore interface metric");
        remaining.interface_metrics = state.interface_metrics.clone();
    }

    // NRPT rule removal comes before the adapter-DNS clear below: while the
    // rule lives it points all name resolution at the tunnel DNS, so the
    // rule must be gone before that DNS is handed back to DHCP. Removal is
    // narrow — only rules recognisably ours are touched (see nrpt.rs); the
    // recorded tunnel DNS doubles as the legacy-install recognition set.
    // (The service-owned WFP DNS block outlives this whole rollback, so
    // nothing leaks in between.)
    if state.nrpt_dot_rule {
        if let Err(e) = (nrpt.remove)(&state.dns_servers) {
            warn!("failed to remove NRPT catch-all rule: {e:#}");
            remaining.nrpt_dot_rule = true;
        }
    }

    if !state.dns_servers.is_empty() {
        match state
            .adapter_guid
            .as_deref()
            .and_then(|g| parse_adapter_guid(g).ok())
        {
            Some(guid) => {
                if let Err(e) = clear_adapter_dns(guid) {
                    warn!("failed to clear adapter DNS: {e:#}");
                    remaining.dns_servers = state.dns_servers.clone();
                }
            }
            None => {
                warn!("DNS was set but no adapter GUID recorded; cannot reset DNS");
                remaining.dns_servers = state.dns_servers.clone();
            }
        }
    }

    if let Some(luid) = luid {
        for record in state.routes.iter().rev() {
            if let Err(e) = (ops.delete)(luid, record) {
                warn!(
                    "failed to delete route {}/{}: {e:#}",
                    record.prefix, record.prefix_len
                );
                remaining.routes.push(record.clone());
            }
        }
    } else if !state.routes.is_empty() {
        warn!("no adapter LUID recorded; cannot delete covering routes");
        remaining.routes = state.routes.clone();
    }

    if let Some(record) = &state.server_route {
        let row = forward_row(
            luid_from_value(record.interface_luid),
            record.server_ip,
            32,
            Some(record.gateway.into()),
        );
        if let Err(e) = delete_route(&row) {
            warn!(
                "failed to delete server host route {}: {e:#}",
                record.server_ip
            );
            remaining.server_route = Some(record.clone());
        }
    }

    if !remaining.is_empty() {
        remaining.adapter_luid = state.adapter_luid;
        remaining.adapter_guid = state.adapter_guid.clone();
    }
    remaining
}

// ---- IP Helper wrappers ---------------------------------------------------

/// LUID of an interface index. The LUID is stable for the adapter's lifetime
/// and is never reused for a different adapter, unlike the index.
fn interface_luid(if_index: u32) -> Result<NET_LUID_LH> {
    let mut luid = NET_LUID_LH::default();
    let err = unsafe { ConvertInterfaceIndexToLuid(if_index, &mut luid) };
    check(err, "ConvertInterfaceIndexToLuid")?;
    Ok(luid)
}

fn luid_value(luid: NET_LUID_LH) -> u64 {
    // SAFETY: Value is the flat u64 view of the LUID union.
    unsafe { luid.Value }
}

/// Flat u64 LUID of an interface index, exposed for the TunnelPermit pipe
/// verb, whose LUID-scoped permits install BEFORE route setup and must
/// cover the tunnel adapter by LUID.
pub fn adapter_luid_value(if_index: u32) -> Result<u64> {
    Ok(luid_value(interface_luid(if_index)?))
}

fn luid_from_value(value: u64) -> NET_LUID_LH {
    NET_LUID_LH { Value: value }
}

/// Physical default gateway of the machine and the interface it is reached
/// through, found by asking the stack for the best route to a public IPv4
/// address (a lookup only — nothing is sent to that address).
fn physical_gateway() -> Result<(Ipv4Addr, NET_LUID_LH)> {
    let dest = sockaddr_inet(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let err = unsafe { GetBestRoute2(None, 0, None, &dest, 0, &mut route, &mut source) };
    check(err, "GetBestRoute2")?;
    // SAFETY: the lookup target is IPv4, so the best route's next hop is an
    // IPv4 address and the Ipv4 union member is the initialized one.
    let gateway = unsafe { Ipv4Addr::from(u32::from_be(route.NextHop.Ipv4.sin_addr.S_un.S_addr)) };
    if gateway.is_unspecified() {
        bail!("no physical default gateway found");
    }
    Ok((gateway, route.InterfaceLuid))
}

/// Interface the stack would pick for `dest`, as an LUID. GetBestRoute2 is
/// a pure route-table lookup: nothing is sent to the address.
fn best_route_luid(dest: IpAddr) -> Result<NET_LUID_LH> {
    let dest_sa = sockaddr_inet(dest);
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let err = unsafe { GetBestRoute2(None, 0, None, &dest_sa, 0, &mut route, &mut source) };
    check(err, "GetBestRoute2")?;
    Ok(route.InterfaceLuid)
}

/// Whether a best-route lookup returned the adapter interface, compared by
/// LUID: GetBestRoute2 output rows carry InterfaceLuid, and unlike the
/// interface index it is never reused for a different adapter.
fn luid_matches(best: NET_LUID_LH, expected: NET_LUID_LH) -> bool {
    luid_value(best) == luid_value(expected)
}

// ---- tunnel address DAD ---------------------------------------------------

/// Read/write access to a unicast-address row, injectable for tests.
#[derive(Clone, Copy)]
struct DadOps {
    get: fn(NET_LUID_LH, Ipv4Addr) -> Result<MIB_UNICASTIPADDRESS_ROW>,
    set: fn(&MIB_UNICASTIPADDRESS_ROW) -> Result<()>,
}

const WIN32_DAD_OPS: DadOps = DadOps {
    get: get_unicast_address_row,
    set: set_unicast_address_row,
};

/// Current unicast-address row for `addr` on the adapter identified by
/// `adapter_luid`. GetUnicastIpAddressEntry is keyed on the interface
/// (InterfaceLuid or InterfaceIndex) AND the address — both must be
/// initialized; a zeroed interface key never matches and the call always
/// fails with ERROR_FILE_NOT_FOUND.
fn get_unicast_address_row(
    adapter_luid: NET_LUID_LH,
    addr: Ipv4Addr,
) -> Result<MIB_UNICASTIPADDRESS_ROW> {
    let mut row = MIB_UNICASTIPADDRESS_ROW {
        InterfaceLuid: adapter_luid,
        ..Default::default()
    };
    row.Address = sockaddr_inet(IpAddr::V4(addr));
    let err = unsafe { GetUnicastIpAddressEntry(&mut row) };
    check(err, "GetUnicastIpAddressEntry")?;
    Ok(row)
}

fn set_unicast_address_row(row: &MIB_UNICASTIPADDRESS_ROW) -> Result<()> {
    let err = unsafe { SetUnicastIpAddressEntry(row) };
    check(err, "SetUnicastIpAddressEntry")
}

/// How long to wait between GetUnicastIpAddressEntry polls while the
/// netsh-assigned address row becomes queryable.
const ADDRESS_WAIT_POLL: Duration = Duration::from_millis(250);

/// Poll cadence and total budget for the post-install route verification.
/// GetBestRoute2 fails with ERROR_NETWORK_UNREACHABLE for the first few
/// seconds after adapter creation (probe-measured ~3s, matching the DAD
/// engine window even when the address row is already forced Preferred);
/// 10s covers that window with margin.
const ROUTE_VERIFY_POLL: Duration = Duration::from_millis(250);
const ROUTE_VERIFY_TIMEOUT: Duration = Duration::from_secs(10);

/// Poll access to the unicast row, injectable for tests (sleep is stubbed so
/// the timeout path does not take real time).
#[derive(Clone, Copy)]
struct AddressWaitOps {
    get: fn(NET_LUID_LH, Ipv4Addr) -> Result<MIB_UNICASTIPADDRESS_ROW>,
    sleep: fn(Duration),
}

const WIN32_ADDRESS_WAIT_OPS: AddressWaitOps = AddressWaitOps {
    get: get_unicast_address_row,
    sleep: std::thread::sleep,
};

/// Whether an error from GetUnicastIpAddressEntry means "the address row is
/// not queryable (yet)": ERROR_FILE_NOT_FOUND (2) before the netsh-assigned
/// row can be read back. Anything else is a real failure and must not be
/// retried.
fn is_address_row_absent(e: &anyhow::Error) -> bool {
    e.downcast_ref::<windows::core::Error>()
        .is_some_and(|e| e.code() == HRESULT::from_win32(ERROR_FILE_NOT_FOUND.0))
}

/// Wait until the tunnel address can be read back from the unicast-address
/// table on the given adapter.
///
/// tun-rs assigns the address by shelling out to `netsh interface ipv4 set
/// address` inside build_sync, and netsh returns before the row is reliably
/// queryable — checks right after adapter creation can see
/// ERROR_FILE_NOT_FOUND. Polls every ADDRESS_WAIT_POLL until the row is
/// present or `timeout` elapses. Only the not-found error is retried; any
/// other failure bails immediately. The returned row may still be
/// DAD-Tentative; that is what force_dad_preferred is for.
pub fn wait_for_unicast_address(
    adapter_index: u32,
    addr: Ipv4Addr,
    timeout: Duration,
) -> Result<MIB_UNICASTIPADDRESS_ROW> {
    let luid = interface_luid(adapter_index)?;
    let start = Instant::now();
    let row = wait_for_unicast_address_with_ops(luid, addr, timeout, &WIN32_ADDRESS_WAIT_OPS)?;
    info!(
        "tunnel address {addr} present in the unicast table after {:?}",
        start.elapsed()
    );
    Ok(row)
}

fn wait_for_unicast_address_with_ops(
    adapter_luid: NET_LUID_LH,
    addr: Ipv4Addr,
    timeout: Duration,
    ops: &AddressWaitOps,
) -> Result<MIB_UNICASTIPADDRESS_ROW> {
    let start = Instant::now();
    loop {
        match (ops.get)(adapter_luid, addr) {
            Ok(row) => return Ok(row),
            Err(e) if is_address_row_absent(&e) => {
                if start.elapsed() >= timeout {
                    return Err(e).with_context(|| {
                        format!(
                            "tunnel address {addr} did not appear in the unicast \
                             table within {}s",
                            timeout.as_secs()
                        )
                    });
                }
                (ops.sleep)(ADDRESS_WAIT_POLL);
            }
            Err(e) => return Err(e),
        }
    }
}

/// What force_dad_preferred did with the address's DAD state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DadForce {
    /// Already Preferred: nothing to change.
    AlreadyPreferred,
    /// Was mid-DAD (e.g. Tentative); forced to Preferred.
    Forced,
}

/// Force the tunnel address out of duplicate address detection into
/// Preferred. tun-rs assigns the address via netsh without touching
/// DadState, so once the row is queryable (see wait_for_unicast_address)
/// it can still be Tentative, and source-address selection skips Tentative
/// addresses: GetBestRoute2 then errors with ERROR_NETWORK_UNREACHABLE even
/// though the covering routes exist. DAD is meaningless on a point-to-point
/// tunnel interface (wireguard-windows sets IpDadStatePreferred when adding
/// the address for the same reason). A Duplicate report is a real address
/// conflict and fails closed instead of being papered over.
///
/// Callers must run wait_for_unicast_address first: this looks the row up
/// and fails with ERROR_FILE_NOT_FOUND while it is not yet queryable.
///
/// Deliberately NOT part of TunDevice::create_with_ip: the route_diag_probe
/// test calls create_with_ip and must observe the raw tun-rs DAD behavior.
pub fn force_dad_preferred(adapter_index: u32, addr: Ipv4Addr) -> Result<()> {
    let luid = interface_luid(adapter_index)?;
    match force_dad_preferred_with_ops(luid, addr, WIN32_DAD_OPS)? {
        DadForce::AlreadyPreferred => {
            info!("tunnel address {addr} already usable (DAD state Preferred)")
        }
        DadForce::Forced => info!(
            "tunnel address {addr} forced past duplicate address detection \
             (DAD is meaningless on the point-to-point tunnel interface)"
        ),
    }
    Ok(())
}

fn force_dad_preferred_with_ops(
    adapter_luid: NET_LUID_LH,
    addr: Ipv4Addr,
    ops: DadOps,
) -> Result<DadForce> {
    let mut row = (ops.get)(adapter_luid, addr)?;
    if !luid_matches(row.InterfaceLuid, adapter_luid) {
        bail!(
            "tunnel address {addr} lives on a different interface (luid {:#x}); \
             refusing to touch it",
            unsafe { row.InterfaceLuid.Value },
        );
    }
    if row.DadState == IpDadStatePreferred {
        return Ok(DadForce::AlreadyPreferred);
    }
    if row.DadState == IpDadStateDuplicate {
        error!("tunnel address {addr} conflicts with another host (DAD duplicate)");
        bail!("tunnel address {addr} is a DAD duplicate; refusing to connect");
    }
    row.DadState = IpDadStatePreferred;
    (ops.set)(&row)?;
    Ok(DadForce::Forced)
}

/// Route-verification operations, injectable for tests: the per-family
/// GetBestRoute2 lookup, the route-leak diagnostics dump (fired on the
/// final failed attempt only), and the sleep between retries (stubbed in
/// tests).
#[derive(Clone, Copy)]
struct RouteVerifyOps {
    best_route: fn(IpAddr) -> Result<NET_LUID_LH>,
    dump: fn(IpAddr, NET_LUID_LH),
    sleep: fn(Duration),
}

const WIN32_ROUTE_VERIFY_OPS: RouteVerifyOps = RouteVerifyOps {
    best_route: best_route_luid,
    dump: dump_route_leak,
    sleep: std::thread::sleep,
};

/// Development override for the route-verification retry budget, for
/// smoke-testing the timeout path deterministically (e.g. =1 forces an
/// immediate timeout on the first poll round, while the adapter's lookup
/// readiness window is still in effect). Debug builds only — compiled out
/// of release builds.
#[cfg(debug_assertions)]
const ROUTE_VERIFY_TIMEOUT_ENV: &str = "RVPN_ROUTE_VERIFY_TIMEOUT_MS";

/// Route-verification retry budget: ROUTE_VERIFY_TIMEOUT. Debug builds also
/// honor the RVPN_ROUTE_VERIFY_TIMEOUT_MS development override when set and
/// parseable; the override is compiled out of release builds, so a shipped
/// client always uses ROUTE_VERIFY_TIMEOUT.
fn route_verify_timeout() -> Duration {
    #[cfg(not(debug_assertions))]
    {
        ROUTE_VERIFY_TIMEOUT
    }
    #[cfg(debug_assertions)]
    {
        let Ok(raw) = std::env::var(ROUTE_VERIFY_TIMEOUT_ENV) else {
            return ROUTE_VERIFY_TIMEOUT;
        };
        match raw.parse::<u64>() {
            Ok(ms) => {
                warn!(
                    "{ROUTE_VERIFY_TIMEOUT_ENV} is set; route verification retries for \
                     {ms}ms (development override — never set this in production)"
                );
                Duration::from_millis(ms)
            }
            Err(_) => {
                warn!(
                    "{ROUTE_VERIFY_TIMEOUT_ENV} is set but not a valid millisecond count \
                     ('{raw}'); using the default {}s",
                    ROUTE_VERIFY_TIMEOUT.as_secs()
                );
                ROUTE_VERIFY_TIMEOUT
            }
        }
    }
}

/// Fail-closed leak check run after the covering routes are installed: the
/// route lookup for one representative address per family must resolve via
/// the wintun adapter. If Windows would actually use any other interface,
/// traffic escapes via the physical NIC — tear down and report not
/// connected instead of staying up with a silent leak.
///
/// The check is retried on the SAME adapter for up to the retry budget
/// (ROUTE_VERIFY_TIMEOUT; debug builds may override it via
/// RVPN_ROUTE_VERIFY_TIMEOUT_MS): GetBestRoute2 keeps failing with ERROR_NETWORK_UNREACHABLE for
/// the first few seconds after adapter creation (probe-measured ~3s,
/// matching the DAD engine window even when the address row is already
/// forced Preferred), so a single-shot check right after creation always
/// fails — and tearing down to retry creates a FRESH adapter that restarts
/// that window. The wait must happen here, on the current adapter. On
/// timeout the check runs once more with diagnostics; that result is
/// returned.
fn verify_routes_resolve_via_adapter(luid: NET_LUID_LH, dns_servers: &[IpAddr]) -> Result<()> {
    verify_retry_with_ops(luid, route_verify_timeout(), &WIN32_ROUTE_VERIFY_OPS, dns_servers)
}

/// Poll the quiet leak check every ROUTE_VERIFY_POLL until it passes or
/// `timeout` elapses; on timeout run the check once more with diagnostics
/// (its dumps and error are the final failure report).
fn verify_retry_with_ops(
    luid: NET_LUID_LH,
    timeout: Duration,
    ops: &RouteVerifyOps,
    dns_servers: &[IpAddr],
) -> Result<()> {
    let start = Instant::now();
    loop {
        if verify_quiet_with_ops(luid, ops, dns_servers).is_ok() {
            info!(
                "route lookups resolve via the tunnel adapter after {:?}",
                start.elapsed()
            );
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return verify_with_ops(luid, ops, dns_servers);
        }
        (ops.sleep)(ROUTE_VERIFY_POLL);
    }
}

/// One leak-check attempt with diagnostics: both families' lookups must
/// resolve via the adapter; on failure the dump explains why before the
/// error is returned. Used for the final attempt after a retry timeout.
fn verify_with_ops(luid: NET_LUID_LH, ops: &RouteVerifyOps, dns_servers: &[IpAddr]) -> Result<()> {
    verify_attempt(luid, ops, true, dns_servers)
}

/// One leak-check attempt without diagnostics; used for the polling rounds,
/// which are expected to fail while the adapter's lookups mature.
fn verify_quiet_with_ops(
    luid: NET_LUID_LH,
    ops: &RouteVerifyOps,
    dns_servers: &[IpAddr],
) -> Result<()> {
    verify_attempt(luid, ops, false, dns_servers)
}

fn verify_attempt(
    luid: NET_LUID_LH,
    ops: &RouteVerifyOps,
    dump_on_failure: bool,
    dns_servers: &[IpAddr],
) -> Result<()> {
    // Every DNS server IP is probed as well as the fixed addresses: a
    // resolver inside a local network's prefix resolves via the physical
    // adapter (the connected route beats the tunnel's), and queries would
    // go to the LAN resolver (public #66 follow-up, Thomas's review).
    let probes = [IpAddr::V4(VERIFY_V4), IpAddr::V6(VERIFY_V6)]
        .into_iter()
        .chain(dns_servers.iter().copied());
    for dest in probes {
        let best = match (ops.best_route)(dest) {
            Ok(best) => best,
            Err(err) => {
                // A lookup error (e.g. ERROR_NETWORK_UNREACHABLE when
                // next-hop resolution fails on the no-ARP interface) leaks
                // just as surely as a wrong LUID: dump before failing.
                if dump_on_failure {
                    (ops.dump)(dest, luid);
                }
                return Err(err).with_context(|| format!("route lookup for {dest} failed"));
            }
        };
        if !luid_matches(best, luid) {
            if dump_on_failure {
                (ops.dump)(dest, luid);
            }
            if dns_servers.contains(&dest) {
                bail!(
                    "DNS server {dest} does not resolve via the tunnel adapter — \
                     it likely sits inside a local network's prefix, whose connected \
                     route beats the tunnel's; refusing to connect. Move the resolver \
                     out of the local subnet or remove it from the DNS list"
                );
            }
            bail!(
                "route lookup for {dest} does not resolve via the tunnel adapter; \
                 refusing to connect with a leaking route table"
            );
        }
    }
    Ok(())
}

/// The adapter exists and is operationally up, checked by LUID
/// (GetIfEntry2), never by name — names can be reused by a replacement
/// adapter. A lookup failure means the adapter is gone.
fn adapter_is_up(luid: NET_LUID_LH) -> Result<()> {
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: luid,
        ..Default::default()
    };
    let err = unsafe { GetIfEntry2(&mut row) };
    check(err, "GetIfEntry2")?;
    if row.OperStatus != IfOperStatusUp {
        bail!("adapter is not up (OperStatus {})", row.OperStatus.0);
    }
    Ok(())
}

/// One watchdog iteration: the adapter must still be up and the route
/// lookups must still resolve via it — the two fixed probes plus every
/// configured DNS server IP, the same set `verify_attempt` checks at
/// connect (#74 review follow-up): a LAN prefix that appears mid-session
/// beats the covering routes for a resolver that verified clean at
/// connect, and queries would leak to the LAN. The error names exactly
/// which check failed (adapter gone or down / route leaked / resolver
/// leaked), so the caller can report loudly.
fn watchdog_check(luid: NET_LUID_LH, ops: &WatchdogOps, dns_servers: &[IpAddr]) -> Result<()> {
    (ops.adapter_up)(luid).context("wintun adapter check failed")?;
    let probes = [IpAddr::V4(VERIFY_V4), IpAddr::V6(VERIFY_V6)]
        .into_iter()
        .chain(dns_servers.iter().copied());
    for dest in probes {
        let best = match (ops.best_route)(dest) {
            Ok(best) => best,
            Err(err) => {
                // Same as the mismatch below: a lookup error means traffic
                // would not take the tunnel — dump before failing.
                dump_route_leak(dest, luid);
                return Err(err).with_context(|| format!("route lookup for {dest} failed"));
            }
        };
        if !luid_matches(best, luid) {
            dump_route_leak(dest, luid);
            if dns_servers.contains(&dest) {
                bail!(
                    "DNS server {dest} no longer resolves via the tunnel adapter — \
                     a local network's prefix (new since connect) beats the \
                     tunnel's covering routes; refusing to keep the session up \
                     with a resolver that would leak to the LAN"
                );
            }
            bail!("route lookup for {dest} no longer resolves via the tunnel adapter");
        }
    }
    Ok(())
}

/// Connection watchdog: every WATCHDOG_INTERVAL re-verify the adapter and
/// covering routes while connected. Never completes while the checks pass —
/// the caller cancels it during teardown, before the route guard rolls
/// anything back, so it cannot report spuriously. The first failed check is
/// logged and returned, never self-healed: the caller tears the session
/// down.
pub async fn watchdog(
    luid: NET_LUID_LH,
    ops: WatchdogOps,
    dns_servers: Vec<IpAddr>,
) -> Result<()> {
    let mut interval = tokio::time::interval(WATCHDOG_INTERVAL);
    loop {
        interval.tick().await;
        if let Err(e) = watchdog_check(luid, &ops, &dns_servers) {
            error!("connection watchdog: {e:#}; treating the connection as lost");
            return Err(e.context("connection watchdog"));
        }
    }
}

/// Dump route-leak diagnostics when RVPN_ROUTE_DEBUG=1; a no-op otherwise.
/// Called on the fail-closed verification path and the watchdog's
/// route-leak path, both when the lookup resolves via the wrong interface
/// and when the lookup itself errors (e.g. ERROR_NETWORK_UNREACHABLE); the
/// callers still bail and roll back, so the dump only explains the failure.
/// Debug builds only — compiled out of release builds, where the function
/// is a no-op and RVPN_ROUTE_DEBUG has no effect.
fn dump_route_leak(dest: IpAddr, expected_luid: NET_LUID_LH) {
    #[cfg(debug_assertions)]
    if std::env::var_os(ROUTE_DEBUG_ENV).is_some() {
        diagnose_route_leak(dest, expected_luid);
    }
    #[cfg(not(debug_assertions))]
    let _ = (dest, expected_luid);
}

/// Read-only diagnostics for a route leak: why the lookup for `dest` did
/// not resolve via the tunnel adapter. Dumps the winning route, the
/// adapter's interface state and per-family metrics, and every
/// forward-table row whose prefix contains the destination (the
/// longest-prefix candidates), which shows whether our /1 rows are present
/// and how they differ from what wins. Never mutates state. Debug builds
/// only (gated by dump_route_leak).
#[cfg(debug_assertions)]
fn diagnose_route_leak(dest: IpAddr, expected_luid: NET_LUID_LH) {
    let family = match dest {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };

    // The route Windows will actually use for the destination.
    let dest_sa = sockaddr_inet(dest);
    let mut best = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let err = unsafe { GetBestRoute2(None, 0, None, &dest_sa, 0, &mut best, &mut source) };
    if err == ERROR_SUCCESS {
        // The row carries the LUID; resolve the index's LUID too, to catch
        // an index/LUID mismatch on a recycled interface.
        let mut index_luid = NET_LUID_LH::default();
        let luid_err = unsafe { ConvertInterfaceIndexToLuid(best.InterfaceIndex, &mut index_luid) };
        warn!(
            "route debug: best route for {dest}: if_index={} luid={:#x} (index->luid {}{:#x}) \
             next_hop={} metric={} protocol={} valid_lifetime={} age={}",
            best.InterfaceIndex,
            unsafe { best.InterfaceLuid.Value },
            if luid_err == ERROR_SUCCESS {
                ""
            } else {
                "(failed) "
            },
            unsafe { index_luid.Value },
            sockaddr_display(&best.NextHop),
            best.Metric,
            best.Protocol.0,
            best.ValidLifetime,
            best.Age,
        );
    } else {
        warn!(
            "route debug: GetBestRoute2 for {dest} failed: Win32 error {}",
            err.0
        );
    }

    // Adapter state: up/down, type, media connection.
    let mut if_row = MIB_IF_ROW2 {
        InterfaceLuid: expected_luid,
        ..Default::default()
    };
    let err = unsafe { GetIfEntry2(&mut if_row) };
    if err == ERROR_SUCCESS {
        warn!(
            "route debug: adapter state: oper_status={} if_type={} media_connect_state={}",
            if_row.OperStatus.0, if_row.Type, if_row.MediaConnectState.0,
        );
    } else {
        warn!(
            "route debug: GetIfEntry2 for the adapter failed: Win32 error {}",
            err.0
        );
    }
    for fam in [AF_INET, AF_INET6] {
        match get_ip_interface(expected_luid, fam) {
            Ok(Some(row)) => warn!(
                "route debug: adapter ip-interface (family {}): metric={} automatic_metric={}",
                fam.0, row.Metric, row.UseAutomaticMetric
            ),
            Ok(None) => warn!(
                "route debug: adapter has no ip-interface row for family {}",
                fam.0
            ),
            Err(e) => warn!(
                "route debug: GetIpInterfaceEntry for family {} failed: {e:#}",
                fam.0
            ),
        }
    }

    dump_covering_rows(dest, family, expected_luid);
}

/// All forward-table rows whose destination prefix contains `dest` (the
/// longest-prefix candidates for it), longest first. Read-only. Debug
/// builds only (companion of diagnose_route_leak).
#[cfg(debug_assertions)]
fn dump_covering_rows(dest: IpAddr, family: ADDRESS_FAMILY, expected_luid: NET_LUID_LH) {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let err = unsafe { GetIpForwardTable2(family, &mut table) };
    if err != ERROR_SUCCESS {
        warn!(
            "route debug: GetIpForwardTable2 failed: Win32 error {}",
            err.0
        );
        return;
    }
    // Frees the table on every exit path.
    let _guard = MibTableGuard(table);
    // SAFETY: GetIpForwardTable2 returned a valid table of NumEntries
    // contiguous rows starting at Table.
    let rows = unsafe {
        let num = (*table).NumEntries as usize;
        std::slice::from_raw_parts((*table).Table.as_ptr(), num)
    };
    let mut candidates: Vec<&MIB_IPFORWARD_ROW2> = rows
        .iter()
        .filter(|row| prefix_contains(&row.DestinationPrefix, dest))
        .collect();
    candidates.sort_by_key(|row| std::cmp::Reverse(row.DestinationPrefix.PrefixLength));
    warn!(
        "route debug: {} forward-table row(s) contain {dest} (expected adapter luid {:#x}):",
        candidates.len(),
        unsafe { expected_luid.Value },
    );
    for row in candidates {
        warn!(
            "route debug:   {}/{} via {} luid={:#x} if_index={} metric={} protocol={} \
             valid_lifetime={} preferred_lifetime={} age={} loopback={} publish={} immortal={}",
            sockaddr_display(&row.DestinationPrefix.Prefix),
            row.DestinationPrefix.PrefixLength,
            sockaddr_display(&row.NextHop),
            unsafe { row.InterfaceLuid.Value },
            row.InterfaceIndex,
            row.Metric,
            row.Protocol.0,
            row.ValidLifetime,
            row.PreferredLifetime,
            row.Age,
            row.Loopback,
            row.Publish,
            row.Immortal,
        );
    }
}

/// Frees a MIB table allocated by GetIpForwardTable2 on every exit path.
/// Debug builds only (companion of dump_covering_rows).
#[cfg(debug_assertions)]
struct MibTableGuard(*mut MIB_IPFORWARD_TABLE2);

#[cfg(debug_assertions)]
impl Drop for MibTableGuard {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0 as *const std::ffi::c_void) };
    }
}

/// Human-readable rendering of a SOCKADDR_INET for diagnostics. Only the
/// debug-build diagnostics and the unit tests use it.
#[cfg(any(debug_assertions, test))]
fn sockaddr_display(sa: &SOCKADDR_INET) -> String {
    // SAFETY: the family field selects the initialized union member.
    let family = unsafe { sa.si_family };
    if family == AF_INET {
        // SAFETY: the family is IPv4, so the Ipv4 member is initialized.
        unsafe { Ipv4Addr::from(u32::from_be(sa.Ipv4.sin_addr.S_un.S_addr)).to_string() }
    } else if family == AF_INET6 {
        // SAFETY: the family is IPv6, so the Ipv6 member is initialized.
        unsafe { Ipv6Addr::from(sa.Ipv6.sin6_addr.u.Byte).to_string() }
    } else {
        format!("(family {})", family.0)
    }
}

/// Whether the forward-row prefix contains `dest` (making the row a
/// longest-prefix candidate for the destination). Only the debug-build
/// diagnostics and the unit tests use it.
#[cfg(any(debug_assertions, test))]
fn prefix_contains(prefix: &IP_ADDRESS_PREFIX, dest: IpAddr) -> bool {
    let len = prefix.PrefixLength as u32;
    // SAFETY: the family field selects the initialized union member; the
    // matching union member is read in each branch.
    let family = unsafe { prefix.Prefix.si_family };
    match (family, dest) {
        (AF_INET, IpAddr::V4(dest_v4)) => {
            if len > 32 {
                return false;
            }
            let prefix_bits = u32::from_be(unsafe { prefix.Prefix.Ipv4.sin_addr.S_un.S_addr });
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            (u32::from(dest_v4) & mask) == (prefix_bits & mask)
        }
        (AF_INET6, IpAddr::V6(dest_v6)) => {
            if len > 128 {
                return false;
            }
            let prefix_bytes = unsafe { prefix.Prefix.Ipv6.sin6_addr.u.Byte };
            let dest_bytes = dest_v6.octets();
            let full_bytes = (len / 8) as usize;
            if prefix_bytes[..full_bytes] != dest_bytes[..full_bytes] {
                return false;
            }
            let rem = len % 8;
            rem == 0
                || (prefix_bytes[full_bytes] >> (8 - rem)) == (dest_bytes[full_bytes] >> (8 - rem))
        }
        _ => false,
    }
}

/// Build the forward row identifying one of our routes. The interface LUID
/// is always set: creates AND deletes are scoped to the adapter we own, so a
/// rollback can never remove another VPN's covering routes.
fn forward_row(
    luid: NET_LUID_LH,
    prefix: IpAddr,
    prefix_len: u8,
    next_hop: Option<IpAddr>,
) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2 {
        InterfaceLuid: luid,
        DestinationPrefix: IP_ADDRESS_PREFIX {
            Prefix: sockaddr_inet(prefix),
            PrefixLength: prefix_len,
        },
        Metric: 1,
        Protocol: MIB_IPPROTO_NETMGMT,
        // Default::default() zeroes the lifetimes; a zero ValidLifetime
        // makes the route expire immediately, so lookups skip it and fall
        // through to the physical default route. netsh-created routes use
        // 0xffffffff = infinite.
        ValidLifetime: u32::MAX,
        PreferredLifetime: u32::MAX,
        ..Default::default()
    };
    match next_hop {
        Some(hop) => row.NextHop = sockaddr_inet(hop),
        None => {
            // On-link route: the next hop is the unspecified address of the
            // route's own family, meaning "the interface itself".
            row.NextHop = match prefix {
                IpAddr::V4(_) => sockaddr_inet(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                IpAddr::V6(_) => sockaddr_inet(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            };
        }
    }
    row
}

fn route_add_host(record: &ServerRoute) -> Result<()> {
    let row = forward_row(
        luid_from_value(record.interface_luid),
        record.server_ip,
        32,
        Some(record.gateway.into()),
    );
    create_route(&row)
}

fn route_add(record: &CoveringRoute, luid: NET_LUID_LH) -> Result<()> {
    create_route(&forward_row(
        luid,
        record.prefix,
        record.prefix_len,
        record.next_hop,
    ))
}

/// Delete one recorded covering route. The recorded next hop is replayed
/// verbatim: legacy state files (pre on-link change) recorded the adapter
/// address, and the delete must match the row that was created.
fn delete_covering_route(luid: NET_LUID_LH, record: &CoveringRoute) -> Result<()> {
    delete_route(&forward_row(
        luid,
        record.prefix,
        record.prefix_len,
        record.next_hop,
    ))
}

fn create_route(row: &MIB_IPFORWARD_ROW2) -> Result<()> {
    let err = unsafe { CreateIpForwardEntry2(row) };
    if err == ERROR_OBJECT_ALREADY_EXISTS {
        // Already there (e.g. replayed intent): the desired state holds.
        return Ok(());
    }
    check(err, "CreateIpForwardEntry2")
}

fn delete_route(row: &MIB_IPFORWARD_ROW2) -> Result<()> {
    let err = unsafe { DeleteIpForwardEntry2(row) };
    if err == ERROR_NOT_FOUND {
        // Never added (or already gone): deleting is a no-op, not an error.
        return Ok(());
    }
    check(err, "DeleteIpForwardEntry2")
}

/// Adapter GUID ("{...}" string) for an interface index, resolved through
/// GetAdaptersAddresses: SetInterfaceDnsSettings identifies interfaces by
/// GUID, not by LUID or index.
fn adapter_guid_string(if_index: u32) -> Result<String> {
    // Only IfIndex and AdapterName are needed; skip everything else.
    let flags = GET_ADAPTERS_ADDRESSES_FLAGS(
        GAA_FLAG_SKIP_UNICAST.0
            | GAA_FLAG_SKIP_ANYCAST.0
            | GAA_FLAG_SKIP_MULTICAST.0
            | GAA_FLAG_SKIP_DNS_SERVER.0,
    );
    // First call only sizes the buffer (expected to report BUFFER_OVERFLOW).
    let mut size: u32 = 0;
    let err = unsafe { GetAdaptersAddresses(0, flags, None, None, &mut size) };
    if err != ERROR_SUCCESS.0 && err != ERROR_BUFFER_OVERFLOW.0 {
        check(WIN32_ERROR(err), "GetAdaptersAddresses")?;
    }
    // Backed by u64 elements so the buffer is aligned for the struct cast
    // below; GetAdaptersAddresses fills exactly `size` bytes.
    let mut buf = vec![0u64; size as usize / 8 + 1];
    let err = unsafe {
        GetAdaptersAddresses(
            0,
            flags,
            None,
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut size,
        )
    };
    check(WIN32_ERROR(err), "GetAdaptersAddresses")?;

    let mut current = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    // SAFETY: `buf` holds the linked list of IP_ADAPTER_ADDRESSES_LH filled
    // by the call above; each node is valid until `Next` is null.
    while !current.is_null() {
        let adapter = unsafe { &*current };
        // SAFETY: the Length/IfIndex union member is always populated by
        // GetAdaptersAddresses.
        let adapter_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        if adapter_index == if_index {
            let name = unsafe { adapter.AdapterName.to_string() }
                .context("adapter name is not valid UTF-8")?;
            return Ok(name);
        }
        current = adapter.Next;
    }
    bail!("no adapter with interface index {if_index}")
}

/// Parse the "{...}" adapter name from GetAdaptersAddresses into a GUID.
fn parse_adapter_guid(name: &str) -> Result<GUID> {
    let trimmed = name
        .strip_prefix('{')
        .and_then(|n| n.strip_suffix('}'))
        .unwrap_or(name);
    GUID::try_from(trimmed).map_err(|e| anyhow::anyhow!("invalid adapter GUID '{name}': {e}"))
}

/// Point the adapter's DNS at the given resolvers (queried through the
/// tunnel). Takes the whole list in one call, mixed families included.
fn set_adapter_dns(guid: GUID, servers: &[IpAddr]) -> Result<()> {
    let joined = servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    set_adapter_dns_raw(guid, &joined, "SetInterfaceDnsSettings")
}

/// Clear DNS on exactly the interface we configured: an empty NameServer
/// list hands the interface back to DHCP.
fn clear_adapter_dns(guid: GUID) -> Result<()> {
    set_adapter_dns_raw(guid, "", "SetInterfaceDnsSettings (clear)")
}

fn set_adapter_dns_raw(guid: GUID, name_server: &str, op: &str) -> Result<()> {
    let name_server = wide(name_server);
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_NAMESERVER),
        NameServer: PWSTR::from_raw(name_server.as_ptr() as *mut u16),
        ..Default::default()
    };
    let err = unsafe { SetInterfaceDnsSettings(guid, &settings) };
    check(err, op)
}

/// Current interface row for one address family, or None when the adapter
/// has no such family (e.g. no IPv6 row on a v4-only adapter).
fn get_ip_interface(
    luid: NET_LUID_LH,
    family: ADDRESS_FAMILY,
) -> Result<Option<MIB_IPINTERFACE_ROW>> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceLuid: luid,
        ..Default::default()
    };
    let err = unsafe { GetIpInterfaceEntry(&mut row) };
    if err == ERROR_NOT_FOUND {
        return Ok(None);
    }
    check(err, "GetIpInterfaceEntry")?;
    Ok(Some(row))
}

/// Force metric 1 on the adapter row so wintun wins DNS. The row's previous
/// state must already have been recorded by the caller.
fn force_interface_metric(row: MIB_IPINTERFACE_ROW) -> Result<()> {
    // Only rewrite the row when it actually differs: fewer changes to roll
    // back, and no churn on adapters already configured this way.
    if !row.UseAutomaticMetric && row.Metric == 1 {
        return Ok(());
    }
    let mut set_row = row;
    // Get-filled NlMtu/SitePrefixLength read as change requests to
    // SetIpInterfaceEntry, and the wintun virtual NIC (IfType 53) rejects the
    // implied MTU update with ERROR_INVALID_PARAMETER. Zeroing both asks for
    // no change — wireguard-nt's example.c zeroes/controls the same fields.
    set_row.NlMtu = 0;
    set_row.SitePrefixLength = 0;
    set_row.UseAutomaticMetric = false;
    set_row.Metric = 1;
    set_ip_interface(set_row, &row)
}

/// Restore the recorded per-family metric state on exactly the recorded
/// interface (by LUID). Every other interface is left untouched.
fn restore_interface_metric(luid: NET_LUID_LH, record: &InterfaceMetricState) -> Result<()> {
    let Some(row) = get_ip_interface(luid, ADDRESS_FAMILY(record.family))? else {
        // The adapter (or the family on it) is gone; its metric died with it.
        return Ok(());
    };
    let mut set_row = row;
    // Same treatment as force_interface_metric: leave NlMtu/SitePrefixLength
    // alone or Set fails with ERROR_INVALID_PARAMETER on wintun.
    set_row.NlMtu = 0;
    set_row.SitePrefixLength = 0;
    set_row.UseAutomaticMetric = record.use_automatic_metric;
    set_row.Metric = record.metric;
    set_ip_interface(set_row, &row)
}

/// SetIpInterfaceEntry with failure diagnostics: in debug builds, when
/// RVPN_IFMETRIC_DEBUG is set, a failure dumps the Get-filled row and probes
/// which row variants this interface accepts before the error is reported.
/// Release builds skip the probe entirely (it makes real SetIpInterfaceEntry
/// calls) and go straight to the error.
fn set_ip_interface(mut set_row: MIB_IPINTERFACE_ROW, get_row: &MIB_IPINTERFACE_ROW) -> Result<()> {
    let err = unsafe { SetIpInterfaceEntry(&mut set_row) };
    diagnose_set_failure_gated(err, get_row);
    check(err, "SetIpInterfaceEntry")
}

/// Debug builds: run the probe on failure when RVPN_IFMETRIC_DEBUG is set.
/// Release builds: no-op — the probe calls the real SetIpInterfaceEntry, so
/// it is compiled out of release.
#[cfg(debug_assertions)]
fn diagnose_set_failure_gated(err: WIN32_ERROR, get_row: &MIB_IPINTERFACE_ROW) {
    if err != ERROR_SUCCESS && std::env::var_os(IFMETRIC_DEBUG_ENV).is_some() {
        diagnose_set_failure(get_row);
    }
}

#[cfg(not(debug_assertions))]
fn diagnose_set_failure_gated(_err: WIN32_ERROR, _get_row: &MIB_IPINTERFACE_ROW) {}

/// Diagnostic probe for SetIpInterfaceEntry failures (RVPN_IFMETRIC_DEBUG):
/// dump every field of the Get-filled row, then probe which row variants
/// SetIpInterfaceEntry accepts for this interface. Smoke-run evidence: even
/// the unmodified Get row fails with ERROR_INVALID_PARAMETER on wintun.
/// Debug builds only — the probes make real SetIpInterfaceEntry calls, so
/// this is compiled out of release builds.
#[cfg(debug_assertions)]
fn diagnose_set_failure(get_row: &MIB_IPINTERFACE_ROW) {
    warn!(
        "ifmetric debug: Get-filled MIB_IPINTERFACE_ROW fields: \
         Family={} InterfaceLuid={:#x} InterfaceIndex={} MaxReassemblySize={} \
         InterfaceIdentifier={} MinRouterAdvertisementInterval={} \
         MaxRouterAdvertisementInterval={} AdvertisingEnabled={} ForwardingEnabled={} \
         WeakHostSend={} WeakHostReceive={} UseAutomaticMetric={} \
         UseNeighborUnreachabilityDetection={} ManagedAddressConfigurationSupported={} \
         OtherStatefulConfigurationSupported={} AdvertiseDefaultRoute={} \
         RouterDiscoveryBehavior={} DadTransmits={} BaseReachableTime={} RetransmitTime={} \
         PathMtuDiscoveryTimeout={} LinkLocalAddressBehavior={} LinkLocalAddressTimeout={} \
         ZoneIndices={:?} SitePrefixLength={} Metric={} NlMtu={} Connected={} \
         SupportsWakeUpPatterns={} SupportsNeighborDiscovery={} SupportsRouterDiscovery={} \
         ReachableTime={} TransmitOffload={:#x} ReceiveOffload={:#x} DisableDefaultRoutes={}",
        get_row.Family.0,
        unsafe { get_row.InterfaceLuid.Value },
        get_row.InterfaceIndex,
        get_row.MaxReassemblySize,
        get_row.InterfaceIdentifier,
        get_row.MinRouterAdvertisementInterval,
        get_row.MaxRouterAdvertisementInterval,
        get_row.AdvertisingEnabled,
        get_row.ForwardingEnabled,
        get_row.WeakHostSend,
        get_row.WeakHostReceive,
        get_row.UseAutomaticMetric,
        get_row.UseNeighborUnreachabilityDetection,
        get_row.ManagedAddressConfigurationSupported,
        get_row.OtherStatefulConfigurationSupported,
        get_row.AdvertiseDefaultRoute,
        get_row.RouterDiscoveryBehavior.0,
        get_row.DadTransmits,
        get_row.BaseReachableTime,
        get_row.RetransmitTime,
        get_row.PathMtuDiscoveryTimeout,
        get_row.LinkLocalAddressBehavior.0,
        get_row.LinkLocalAddressTimeout,
        get_row.ZoneIndices,
        get_row.SitePrefixLength,
        get_row.Metric,
        get_row.NlMtu,
        get_row.Connected,
        get_row.SupportsWakeUpPatterns,
        get_row.SupportsNeighborDiscovery,
        get_row.SupportsRouterDiscovery,
        get_row.ReachableTime,
        get_row.TransmitOffload._bitfield,
        get_row.ReceiveOffload._bitfield,
        get_row.DisableDefaultRoutes,
    );

    probe_set("a) unmodified Get row", get_row);

    let mut no_mtu = *get_row;
    no_mtu.NlMtu = 0;
    probe_set("b) Get row with NlMtu=0", &no_mtu);

    let mut minimal = MIB_IPINTERFACE_ROW::default();
    unsafe { InitializeIpInterfaceEntry(&mut minimal) };
    minimal.Family = get_row.Family;
    minimal.InterfaceLuid = get_row.InterfaceLuid;
    minimal.UseAutomaticMetric = get_row.UseAutomaticMetric;
    minimal.Metric = get_row.Metric;
    probe_set("c) InitializeIpInterfaceEntry row", &minimal);

    let mut no_index = *get_row;
    no_index.InterfaceIndex = 0;
    probe_set("d) Get row with InterfaceIndex=0", &no_index);
}

/// Run one probe variant and log whether SetIpInterfaceEntry accepts it.
/// Debug builds only (companion of diagnose_set_failure).
#[cfg(debug_assertions)]
fn probe_set(label: &str, row: &MIB_IPINTERFACE_ROW) {
    let mut row = *row;
    let err = unsafe { SetIpInterfaceEntry(&mut row) };
    if err == ERROR_SUCCESS {
        warn!("ifmetric debug: probe {label}: SUCCESS");
    } else {
        warn!("ifmetric debug: probe {label}: Win32 error {}", err.0);
    }
}

fn sockaddr_inet(addr: IpAddr) -> SOCKADDR_INET {
    let mut sa = SOCKADDR_INET::default();
    match addr {
        IpAddr::V4(v4) => {
            sa.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    // S_addr is stored in network byte order; to_be converts
                    // the host-order bit pattern on little-endian Windows.
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from(v4).to_be(),
                    },
                },
                ..Default::default()
            };
        }
        IpAddr::V6(v6) => {
            sa.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v6.octets() },
                },
                ..Default::default()
            };
        }
    }
    sa
}

/// Parse a "addr/len" IPv6 prefix string (V6_COVERING entries).
fn parse_prefix6(prefix: &str) -> Result<(Ipv6Addr, u8)> {
    let (addr, len) = prefix
        .split_once('/')
        .with_context(|| format!("invalid prefix '{prefix}'"))?;
    let addr: Ipv6Addr = addr
        .parse()
        .with_context(|| format!("invalid prefix '{prefix}'"))?;
    let len: u8 = len
        .parse()
        .with_context(|| format!("invalid prefix '{prefix}'"))?;
    Ok((addr, len))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use windows::Win32::Networking::WinSock::{
        IpDadStateTentative, MIB_IPPROTO_NT_STATIC, NL_DAD_STATE,
    };

    /// Pin the fail-closed contract: both families are covered by exactly
    /// the two /1 routes, so no traffic — IPv6 included, lease or not — can
    /// take the physical default route while the tunnel is up.
    #[test]
    fn covering_routes_are_fail_closed() {
        assert_eq!(V4_COVERING.len(), 2);
        assert_eq!(V6_COVERING.len(), 2);
        let mut covered = V4_COVERING
            .iter()
            .map(|(net, mask)| (net, mask))
            .collect::<Vec<_>>();
        covered.sort();
        // The two /1 halves must be complementary and exhaustive.
        assert_eq!(covered[0].0, &Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(covered[1].0, &Ipv4Addr::new(128, 0, 0, 0));
        assert!(
            covered
                .iter()
                .all(|(_, m)| *m == &Ipv4Addr::new(128, 0, 0, 0))
        );
        assert!(V6_COVERING.contains(&"::/1"));
        assert!(V6_COVERING.contains(&"8000::/1"));
        // The V6_COVERING strings must parse into real prefixes.
        assert_eq!(parse_prefix6("::/1").unwrap(), (Ipv6Addr::UNSPECIFIED, 1));
        assert_eq!(parse_prefix6("8000::/1").unwrap().1, 1);
    }

    /// Covering routes are on-link: the next hop is the unspecified address
    /// of the route's own family, meaning "the interface itself". A gateway
    /// address (even the adapter's own IP) fails next-hop resolution on the
    /// no-ARP point-to-point wintun interface, and lookups fall through to
    /// the physical default route.
    #[test]
    fn forward_row_on_link_has_unspecified_next_hop() {
        let luid = NET_LUID_LH::default();
        let v4 = forward_row(luid, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1, None);
        assert_eq!(unsafe { v4.NextHop.Ipv4.sin_family }, AF_INET);
        assert_eq!(unsafe { v4.NextHop.Ipv4.sin_addr.S_un.S_addr }, 0);
        let v6 = forward_row(luid, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1, None);
        assert_eq!(unsafe { v6.NextHop.Ipv6.sin6_family }, AF_INET6);
        assert_eq!(unsafe { v6.NextHop.Ipv6.sin6_addr.u.Byte }, [0u8; 16]);
    }

    /// Routes must carry infinite lifetimes: a zero ValidLifetime makes the
    /// route expire immediately, so lookups skip it and fall through to the
    /// physical default route (netsh uses 0xffffffff).
    #[test]
    fn forward_row_has_infinite_lifetimes() {
        let row = forward_row(
            NET_LUID_LH::default(),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            1,
            None,
        );
        assert_eq!(row.ValidLifetime, u32::MAX);
        assert_eq!(row.PreferredLifetime, u32::MAX);
    }

    /// prefix_contains selects exactly the forward-table rows whose prefix
    /// covers the destination: both /1 halves, the /0 default, and never the
    /// other half or the other family.
    #[test]
    fn prefix_contains_selects_covering_rows() {
        let prefix = |addr: IpAddr, len: u8| IP_ADDRESS_PREFIX {
            Prefix: sockaddr_inet(addr),
            PrefixLength: len,
        };
        let v4 = |a: u8, b: u8, c: u8, d: u8| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
        let probe_v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        assert!(prefix_contains(&prefix(v4(0, 0, 0, 0), 1), v4(1, 1, 1, 1)));
        assert!(!prefix_contains(
            &prefix(v4(0, 0, 0, 0), 1),
            v4(200, 1, 1, 1)
        ));
        assert!(prefix_contains(
            &prefix(v4(128, 0, 0, 0), 1),
            v4(200, 1, 1, 1)
        ));
        assert!(!prefix_contains(
            &prefix(v4(128, 0, 0, 0), 1),
            v4(1, 1, 1, 1)
        ));
        // The default route covers everything; an unaligned prefix boundary
        // (a /10) is masked per byte.
        assert!(prefix_contains(&prefix(v4(0, 0, 0, 0), 0), v4(1, 1, 1, 1)));
        assert!(prefix_contains(
            &prefix(v4(10, 64, 0, 0), 10),
            v4(10, 100, 0, 1)
        ));
        assert!(!prefix_contains(
            &prefix(v4(10, 64, 0, 0), 10),
            v4(10, 200, 0, 1)
        ));
        // 2606:... starts with 0b0010_0110, so the ::/1 covering route
        // contains it; the other half (8000::/1) does not.
        assert!(prefix_contains(
            &prefix(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1),
            probe_v6
        ));
        assert!(!prefix_contains(
            &prefix("8000::".parse().unwrap(), 1),
            probe_v6
        ));
        // A family mismatch never matches.
        assert!(!prefix_contains(&prefix(v4(0, 0, 0, 0), 1), probe_v6));
    }

    /// Crash recovery replays exactly what the state file recorded: the
    /// schema must round-trip every field (adapter identity, per-route
    /// entries, DNS, metric rows) through JSON unchanged.
    #[test]
    fn applied_state_serde_roundtrip() {
        let state = AppliedState {
            adapter_luid: Some(0x1234_5678_9abc_def0),
            adapter_guid: Some("{12345678-1234-1234-1234-1234567890ab}".to_string()),
            server_route: Some(ServerRoute {
                server_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
                gateway: Ipv4Addr::new(192, 0, 2, 1),
                interface_luid: 42,
            }),
            routes: vec![
                // Legacy shape: state files written before the on-link
                // change recorded the adapter address as the IPv4 next hop;
                // the schema must keep round-tripping it so crash recovery
                // can still delete those routes.
                CoveringRoute {
                    prefix: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
                    prefix_len: 1,
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 7, 0, 1))),
                },
                CoveringRoute {
                    prefix: "::".parse().unwrap(),
                    prefix_len: 1,
                    next_hop: None,
                },
            ],
            dns_servers: vec![
                IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
                "::1".parse().unwrap(),
            ],
            nrpt_dot_rule: true,
            interface_metrics: vec![
                InterfaceMetricState {
                    family: AF_INET.0,
                    use_automatic_metric: true,
                    metric: 0,
                },
                InterfaceMetricState {
                    family: AF_INET6.0,
                    use_automatic_metric: false,
                    metric: 25,
                },
            ],
        };
        let json = serde_json::to_string(&state).unwrap();
        let restored: AppliedState = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, state);
        assert!(!restored.is_empty());
        assert!(AppliedState::default().is_empty());
    }

    /// The leak check accepts exactly the adapter's own LUID and rejects
    /// every other interface, so a lookup that would escape via the physical
    /// NIC fails verification.
    #[test]
    fn luid_matches_only_the_adapter() {
        let adapter = luid_from_value(0x1111_2222_3333_4444);
        let physical = luid_from_value(0x5555_6666_7777_8888);
        assert!(luid_matches(adapter, adapter));
        assert!(!luid_matches(physical, adapter));
    }

    // fn-pointer stubs cannot capture state, so the call log lives in
    // statics. Only apply_failure_rolls_back_partial_routes touches them.
    static STUB_ADD_CALLS: AtomicUsize = AtomicUsize::new(0);
    static STUB_DELETED: Mutex<Vec<(IpAddr, u8)>> = Mutex::new(Vec::new());

    /// Second install fails, as if the route table refused the route.
    fn stub_fail_on_second(_record: &CoveringRoute, _luid: NET_LUID_LH) -> Result<()> {
        if STUB_ADD_CALLS.fetch_add(1, Ordering::SeqCst) == 1 {
            bail!("injected install failure");
        }
        Ok(())
    }

    fn stub_record_delete(_luid: NET_LUID_LH, record: &CoveringRoute) -> Result<()> {
        STUB_DELETED
            .lock()
            .unwrap()
            .push((record.prefix, record.prefix_len));
        Ok(())
    }

    fn nrpt_noop_install(_servers: &[IpAddr]) -> Result<()> {
        Ok(())
    }

    fn nrpt_noop_remove(_servers: &[IpAddr]) -> Result<()> {
        Ok(())
    }

    static NRPT_REMOVED: AtomicUsize = AtomicUsize::new(0);
    /// Serializes the tests that share NRPT_REMOVED (fn-pointer stubs
    /// cannot capture, so the counter is a static).
    static NRPT_TEST_LOCK: Mutex<()> = Mutex::new(());

    // ---- state directory takeover ------------------------------------------

    /// Call log shared by the state-dir stubs (fn pointers cannot capture,
    /// so the log is a static; the tests serialize on STATE_DIR_TEST_LOCK).
    static STATE_DIR_CALLS: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    static STATE_DIR_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn stub_dir_create_existed(_dir: &Path) -> Result<bool> {
        STATE_DIR_CALLS.lock().unwrap().push("create");
        Ok(false)
    }

    fn stub_dir_create_created(_dir: &Path) -> Result<bool> {
        STATE_DIR_CALLS.lock().unwrap().push("create");
        Ok(true)
    }

    fn stub_dir_no_reparse(_dir: &Path) -> Result<()> {
        STATE_DIR_CALLS.lock().unwrap().push("check_no_reparse");
        Ok(())
    }

    fn stub_dir_reparse_fails(_dir: &Path) -> Result<()> {
        STATE_DIR_CALLS.lock().unwrap().push("check_no_reparse");
        bail!("injected junction in the path")
    }

    fn stub_dir_owner_trusted(_dir: &Path, _trusted: &[Vec<u8>]) -> Result<bool> {
        STATE_DIR_CALLS.lock().unwrap().push("owner_is_trusted");
        Ok(true)
    }

    /// Simulates the pre-created, user-owned folder: its owner is neither
    /// SYSTEM nor Administrators.
    fn stub_dir_owner_untrusted(_dir: &Path, _trusted: &[Vec<u8>]) -> Result<bool> {
        STATE_DIR_CALLS.lock().unwrap().push("owner_is_trusted");
        Ok(false)
    }

    fn stub_dir_acl_ok(_dir: &Path, _trusted: &[Vec<u8>]) -> Result<()> {
        STATE_DIR_CALLS.lock().unwrap().push("check_write_acl");
        Ok(())
    }

    fn stub_dir_acl_bad(_dir: &Path, _trusted: &[Vec<u8>]) -> Result<()> {
        STATE_DIR_CALLS.lock().unwrap().push("check_write_acl");
        bail!("user-writable ACE present")
    }

    fn stub_dir_take_ownership(_dir: &Path) -> Result<()> {
        STATE_DIR_CALLS.lock().unwrap().push("take_ownership");
        Ok(())
    }

    fn stub_dir_take_ownership_fails(_dir: &Path) -> Result<()> {
        STATE_DIR_CALLS.lock().unwrap().push("take_ownership");
        bail!("injected takeover failure")
    }

    fn stub_dir_set_dacl(_dir: &Path) -> Result<()> {
        STATE_DIR_CALLS.lock().unwrap().push("set_restricted_dacl");
        Ok(())
    }

    fn stub_dir_wipe(_dir: &Path) -> Result<()> {
        STATE_DIR_CALLS.lock().unwrap().push("wipe");
        Ok(())
    }

    fn stub_dir_wipe_fails(_dir: &Path) -> Result<()> {
        STATE_DIR_CALLS.lock().unwrap().push("wipe");
        bail!("injected leftover deletion failure")
    }

    fn state_dir_test_ops(
        create: fn(&Path) -> Result<bool>,
        check_no_reparse: fn(&Path) -> Result<()>,
        owner_is_trusted: fn(&Path, &[Vec<u8>]) -> Result<bool>,
        check_write_acl: fn(&Path, &[Vec<u8>]) -> Result<()>,
        take_ownership: fn(&Path) -> Result<()>,
        wipe: fn(&Path) -> Result<()>,
    ) -> StateDirOps {
        StateDirOps {
            create,
            check_no_reparse,
            owner_is_trusted,
            check_write_acl,
            take_ownership,
            set_restricted_dacl: stub_dir_set_dacl,
            wipe,
        }
    }

    fn state_dir_calls() -> Vec<&'static str> {
        STATE_DIR_CALLS.lock().unwrap().clone()
    }

    /// A pre-created, user-owned rvpn folder (owner neither SYSTEM nor
    /// Administrators) must be taken over: ownership is claimed for
    /// Administrators, the restricted DACL reset, and every existing entry
    /// deleted — a takeover alone does not make planted contents
    /// trustworthy (their own route_state.json, a pre-made temp name, or a
    /// hard link where the elevated temp write will land).
    #[test]
    fn user_owned_state_dir_is_taken_over() {
        let _lock = STATE_DIR_TEST_LOCK.lock().unwrap();
        STATE_DIR_CALLS.lock().unwrap().clear();
        let ops = state_dir_test_ops(
            stub_dir_create_existed,
            stub_dir_no_reparse,
            stub_dir_owner_untrusted,
            stub_dir_acl_ok,
            stub_dir_take_ownership,
            stub_dir_wipe,
        );
        ensure_state_dir_with_ops(Path::new(r"C:\ProgramData\rvpn"), ops).unwrap();
        let calls = state_dir_calls();
        let reparse = calls.iter().position(|c| *c == "check_no_reparse").unwrap();
        let take = calls.iter().position(|c| *c == "take_ownership").unwrap();
        let dacl = calls
            .iter()
            .position(|c| *c == "set_restricted_dacl")
            .unwrap();
        let wipe = calls.iter().position(|c| *c == "wipe").unwrap();
        assert!(reparse < take, "reparse check runs before the takeover");
        assert!(take < dacl, "ownership precedes the DACL reset");
        assert!(
            dacl < wipe,
            "leftover entries are deleted after the takeover"
        );
    }

    /// When the takeover itself fails the folder is refused (fail closed),
    /// never silently used.
    #[test]
    fn failed_takeover_refuses_the_directory() {
        let _lock = STATE_DIR_TEST_LOCK.lock().unwrap();
        STATE_DIR_CALLS.lock().unwrap().clear();
        let ops = state_dir_test_ops(
            stub_dir_create_existed,
            stub_dir_no_reparse,
            stub_dir_owner_untrusted,
            stub_dir_acl_ok,
            stub_dir_take_ownership_fails,
            stub_dir_wipe,
        );
        assert!(ensure_state_dir_with_ops(Path::new(r"C:\ProgramData\rvpn"), ops).is_err());
        assert!(!state_dir_calls().contains(&"set_restricted_dacl"));
        assert!(!state_dir_calls().contains(&"wipe"));
    }

    /// A leftover entry that cannot be deleted refuses the directory (fail
    /// closed): only files the elevated client creates itself may ever be
    /// used.
    #[test]
    fn failed_wipe_refuses_the_directory() {
        let _lock = STATE_DIR_TEST_LOCK.lock().unwrap();
        STATE_DIR_CALLS.lock().unwrap().clear();
        let ops = state_dir_test_ops(
            stub_dir_create_existed,
            stub_dir_no_reparse,
            stub_dir_owner_untrusted,
            stub_dir_acl_ok,
            stub_dir_take_ownership,
            stub_dir_wipe_fails,
        );
        assert!(ensure_state_dir_with_ops(Path::new(r"C:\ProgramData\rvpn"), ops).is_err());
    }

    /// A directory already owned by SYSTEM/Administrators with a restricted
    /// DACL is used as-is — in particular its contents (a leftover
    /// route_state.json waiting for crash recovery) are NOT wiped.
    #[test]
    fn trusted_state_dir_is_not_taken_over() {
        let _lock = STATE_DIR_TEST_LOCK.lock().unwrap();
        STATE_DIR_CALLS.lock().unwrap().clear();
        let ops = state_dir_test_ops(
            stub_dir_create_existed,
            stub_dir_no_reparse,
            stub_dir_owner_trusted,
            stub_dir_acl_ok,
            stub_dir_take_ownership,
            stub_dir_wipe,
        );
        ensure_state_dir_with_ops(Path::new(r"C:\ProgramData\rvpn"), ops).unwrap();
        let calls = state_dir_calls();
        assert!(!calls.contains(&"take_ownership"));
        assert!(!calls.contains(&"set_restricted_dacl"));
        assert!(!calls.contains(&"wipe"));
    }

    /// A trusted owner is not enough when the DACL grants a user write: the
    /// takeover repairs it.
    #[test]
    fn user_writable_acl_triggers_takeover() {
        let _lock = STATE_DIR_TEST_LOCK.lock().unwrap();
        STATE_DIR_CALLS.lock().unwrap().clear();
        let ops = state_dir_test_ops(
            stub_dir_create_existed,
            stub_dir_no_reparse,
            stub_dir_owner_trusted,
            stub_dir_acl_bad,
            stub_dir_take_ownership,
            stub_dir_wipe,
        );
        ensure_state_dir_with_ops(Path::new(r"C:\ProgramData\rvpn"), ops).unwrap();
        let calls = state_dir_calls();
        assert!(calls.contains(&"take_ownership"));
        assert!(calls.contains(&"set_restricted_dacl"));
    }

    /// A junction anywhere in the path refuses the directory BEFORE any
    /// takeover is attempted.
    #[test]
    fn reparse_component_refuses_before_takeover() {
        let _lock = STATE_DIR_TEST_LOCK.lock().unwrap();
        STATE_DIR_CALLS.lock().unwrap().clear();
        let ops = state_dir_test_ops(
            stub_dir_create_existed,
            stub_dir_reparse_fails,
            stub_dir_owner_untrusted,
            stub_dir_acl_ok,
            stub_dir_take_ownership,
            stub_dir_wipe,
        );
        assert!(ensure_state_dir_with_ops(Path::new(r"C:\ProgramData\rvpn"), ops).is_err());
        assert!(!state_dir_calls().contains(&"take_ownership"));
    }

    /// A freshly created directory already has the restricted DACL from
    /// CreateDirectoryW; nothing else is needed.
    #[test]
    fn freshly_created_dir_needs_no_takeover() {
        let _lock = STATE_DIR_TEST_LOCK.lock().unwrap();
        STATE_DIR_CALLS.lock().unwrap().clear();
        let ops = state_dir_test_ops(
            stub_dir_create_created,
            stub_dir_no_reparse,
            stub_dir_owner_untrusted,
            stub_dir_acl_ok,
            stub_dir_take_ownership,
            stub_dir_wipe,
        );
        ensure_state_dir_with_ops(Path::new(r"C:\ProgramData\rvpn"), ops).unwrap();
        assert_eq!(state_dir_calls(), vec!["create"]);
    }

    /// A temp name that already exists must be refused, never truncated or
    /// opened: CREATE_NEW is the only thing standing between the elevated
    /// persist and a pre-made file (e.g. a symlink where the attacker
    /// controls the target). The existing file must be left untouched.
    #[test]
    fn persist_refuses_pre_existing_temp_name() {
        let dir =
            std::env::temp_dir().join(format!("rvpn-persist-refuse-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("route_state.json");
        let tmp = state_path.with_extension("json.tmp");
        std::fs::write(&tmp, "planted").unwrap();
        assert!(persist_to(&state_path, &AppliedState::default()).is_err());
        assert_eq!(
            std::fs::read_to_string(&tmp).unwrap(),
            "planted",
            "CREATE_NEW must leave the existing file untouched"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The happy path: the temp file is created fresh, written, then renamed
    /// over the target. Persisting again replaces the target (rename
    /// replaces atomically on Windows), so repeated persists work.
    #[test]
    fn persist_uses_create_new_and_renames_over_target() {
        let dir =
            std::env::temp_dir().join(format!("rvpn-persist-rename-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("route_state.json");
        let tmp = state_path.with_extension("json.tmp");
        persist_to(&state_path, &AppliedState::default()).unwrap();
        assert!(state_path.exists());
        assert!(
            !tmp.exists(),
            "the temp file must be renamed over the target, not left behind"
        );
        persist_to(&state_path, &AppliedState::default())
            .expect("a second persist renames over the existing target");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn nrpt_recording_remove(_servers: &[IpAddr]) -> Result<()> {
        NRPT_REMOVED.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// First run: no state file under a clean, existing parent directory is
    /// "nothing to restore" (Ok(None)), not a security refusal.
    #[test]
    fn missing_state_file_is_nothing_to_restore() {
        let dir =
            std::env::temp_dir().join(format!("rvpn-restore-missing-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("route_state.json");
        let result = read_trusted_state_file(&state_path);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(matches!(result, Ok(None)));
    }

    /// A missing or uninspectable parent still refuses, even though the
    /// state file itself is absent: only ERROR_FILE_NOT_FOUND on the file
    /// under a clean parent chain means "nothing to restore".
    #[test]
    fn missing_parent_still_refuses() {
        let dir =
            std::env::temp_dir().join(format!("rvpn-restore-noparent-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state_path = dir.join("route_state.json");
        assert!(read_trusted_state_file(&state_path).is_err());
    }

    /// A state file that exists must still pass the reparse-point and
    /// owner checks before it is opened. CI runners are elevated, so a
    /// freshly created file is owned by BUILTIN\Administrators (a
    /// TRUSTED owner); the test therefore sets the owner to the current
    /// user's own SID first, asserts that the owner really is
    /// untrusted, and only then asserts the refusal.
    #[test]
    fn present_state_file_still_validated() {
        let dir = std::env::temp_dir().join(format!(
            "rvpn-restore-untrusted-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("route_state.json");
        std::fs::write(
            &state_path,
            r#"{
            "adapter_luid": 1234,
            "adapter_guid": null,
            "server_route": null,
            "routes": [],
            "dns_servers": [],
            "interface_metrics": []
        }"#,
        )
        .unwrap();
        // Owner := the current user (an individual account SID is never
        // in the trusted set, unlike the Administrators group).
        let whoami = std::process::Command::new("whoami")
            .output()
            .expect("whoami must run");
        assert!(whoami.status.success());
        let whoami = String::from_utf8(whoami.stdout).unwrap();
        let setowner = std::process::Command::new("icacls")
            .arg(&state_path)
            .args(["/setowner", whoami.trim()])
            .output()
            .expect("icacls must run");
        assert!(setowner.status.success());
        // The premise of this test: the file's owner is now untrusted.
        assert!(
            !sec::owner_is_trusted(&state_path, &sec::trusted_system_sids().unwrap()).unwrap(),
            "file owner should be the untrusted current user"
        );
        let result = read_trusted_state_file(&state_path);
        restore_from_state_file(&state_path);
        let still_there = state_path.exists();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(result.is_err());
        assert!(still_there);
    }

    /// Crash recovery of a pre-upgrade state file: files written before the
    /// NRPT change have no nrpt_dot_rule field; serde must default it to
    /// false so the file still parses and restores instead of being left
    /// for manual inspection.
    #[test]
    fn old_state_file_without_nrpt_field_parses() {
        let json = r#"{
            "adapter_luid": 1234,
            "adapter_guid": null,
            "server_route": null,
            "routes": [],
            "dns_servers": [],
            "interface_metrics": []
        }"#;
        let state: AppliedState = serde_json::from_str(json).unwrap();
        assert!(!state.nrpt_dot_rule);
        assert!(state.is_empty());
    }

    /// Rollback removes a recorded NRPT rule exactly once and leaves
    /// nothing behind. This is the logic both RouteGuard drop (clean
    /// teardown, incl. forced-timeout) and restore_from_state_file (crash
    /// recovery) funnel through, so both paths are covered by this test.
    #[test]
    fn rollback_removes_recorded_nrpt_rule() {
        let _lock = NRPT_TEST_LOCK.lock().unwrap();
        NRPT_REMOVED.store(0, Ordering::SeqCst);
        let state = AppliedState {
            nrpt_dot_rule: true,
            ..Default::default()
        };
        let ops = CoveringRouteOps {
            add: stub_fail_on_second, // never called: no routes recorded
            delete: stub_record_delete,
        };
        let remaining = rollback_state(
            &state,
            &ops,
            &nrpt::NrptOps {
                install: nrpt_noop_install,
                remove: nrpt_recording_remove,
            },
        );
        assert_eq!(NRPT_REMOVED.load(Ordering::SeqCst), 1);
        assert!(remaining.is_empty());
    }

    /// If the removal itself fails, the record must survive so the next
    /// start retries it — a leftover "." rule would otherwise keep pointing
    /// all name resolution at the dead tunnel DNS.
    #[test]
    fn rollback_keeps_nrpt_record_when_removal_fails() {
        fn failing_remove(_servers: &[IpAddr]) -> Result<()> {
            bail!("injected NRPT removal failure")
        }
        let state = AppliedState {
            nrpt_dot_rule: true,
            ..Default::default()
        };
        let ops = CoveringRouteOps {
            add: stub_fail_on_second,
            delete: stub_record_delete,
        };
        let remaining = rollback_state(
            &state,
            &ops,
            &nrpt::NrptOps {
                install: nrpt_noop_install,
                remove: failing_remove,
            },
        );
        assert!(remaining.nrpt_dot_rule);
        assert!(!remaining.is_empty());
    }

    /// Install intent is persisted BEFORE the rule is applied, and drop
    /// removes it: the same record-before-apply discipline as the routes.
    /// Uses a hand-built guard because apply_all's DNS step is not behind
    /// a seam; the mock ops never touch a real PowerShell.
    #[test]
    fn nrpt_install_records_then_drop_removes() {
        let _lock = NRPT_TEST_LOCK.lock().unwrap();
        NRPT_REMOVED.store(0, Ordering::SeqCst);
        let state_path = std::env::temp_dir().join(format!(
            "rvpn-nrpt-lifecycle-test-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&state_path);
        let mut guard = RouteGuard {
            state_path: state_path.clone(),
            cfg: RouteConfig {
                server_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                adapter_name: "test".to_string(),
                adapter_index: 0,
                dns_servers: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            },
            state: AppliedState::default(),
            ops: CoveringRouteOps {
                add: stub_fail_on_second,
                delete: stub_record_delete,
            },
            nrpt: nrpt::NrptOps {
                install: nrpt_noop_install,
                remove: nrpt_recording_remove,
            },
        };
        // Mirror apply_all's step 5: record, persist, then install.
        guard.state.nrpt_dot_rule = true;
        guard.persist().expect("persist intent");
        (guard.nrpt.install)(&guard.cfg.dns_servers).expect("mock install");
        let recorded: AppliedState =
            serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
        assert!(
            recorded.nrpt_dot_rule,
            "install intent must be persisted before the install"
        );
        drop(guard);
        assert_eq!(NRPT_REMOVED.load(Ordering::SeqCst), 1);
        assert!(
            !state_path.exists(),
            "fully rolled-back state deletes the file"
        );
    }

    /// Fail closed: when a covering-route install fails mid-apply, apply must
    /// fail and roll back the route that did install — the client must never
    /// stay up with partial routing.
    #[test]
    fn apply_failure_rolls_back_partial_routes() {
        STUB_ADD_CALLS.store(0, Ordering::SeqCst);
        STUB_DELETED.lock().unwrap().clear();
        let ops = CoveringRouteOps {
            add: stub_fail_on_second,
            delete: stub_record_delete,
        };
        let cfg = RouteConfig {
            // Loopback skips the server pin and empty DNS skips the DNS
            // step, so the injected failure on the second covering route is
            // the only failure point reached.
            server_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            adapter_name: "test".to_string(),
            adapter_index: 0,
            dns_servers: vec![],
        };
        let state_path = std::env::temp_dir().join(format!(
            "rvpn-route-state-failclosed-test-{}.json",
            std::process::id()
        ));
        let result = apply_with_ops(
            cfg,
            &state_path,
            luid_from_value(0xbeef_beef),
            "{11111111-1111-1111-1111-111111111111}".to_string(),
            ops,
            nrpt::NrptOps {
                install: nrpt_noop_install,
                remove: nrpt_noop_remove,
            },
        );
        assert!(result.is_err());
        // Two installs were attempted; the second failed.
        assert_eq!(STUB_ADD_CALLS.load(Ordering::SeqCst), 2);
        // Intent is recorded before each install, so rollback removes every
        // recorded route in reverse order — including the one whose install
        // failed (deleting a never-installed route is a harmless no-op
        // against the real route table, so nothing partial is left behind).
        let deleted = STUB_DELETED.lock().unwrap();
        assert_eq!(
            deleted.as_slice(),
            [
                (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1),
                (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1)
            ]
        );
        // Nothing remains, so the state file was removed.
        assert!(!state_path.exists());
    }

    const TEST_ADAPTER_LUID: u64 = 0xaaaa_aaaa;
    const TEST_PHYSICAL_LUID: u64 = 0xdead_dead;

    fn stub_adapter_ok(_luid: NET_LUID_LH) -> Result<()> {
        Ok(())
    }

    fn stub_adapter_gone(_luid: NET_LUID_LH) -> Result<()> {
        bail!("adapter gone")
    }

    fn stub_best_route_adapter(_dest: IpAddr) -> Result<NET_LUID_LH> {
        Ok(luid_from_value(TEST_ADAPTER_LUID))
    }

    fn stub_best_route_physical(_dest: IpAddr) -> Result<NET_LUID_LH> {
        Ok(luid_from_value(TEST_PHYSICAL_LUID))
    }

    /// Happy path: the adapter is up and both route lookups resolve via it,
    /// so the watchdog check passes and reports nothing.
    #[test]
    fn watchdog_check_passes_when_healthy() {
        let ops = WatchdogOps {
            adapter_up: stub_adapter_ok,
            best_route: stub_best_route_adapter,
        };
        assert!(watchdog_check(luid_from_value(TEST_ADAPTER_LUID), &ops, &[]).is_ok());
    }

    /// An adapter vanishing mid-connection must fail the watchdog check,
    /// naming the adapter as the failed check.
    #[test]
    fn watchdog_check_fails_when_adapter_disappears() {
        let ops = WatchdogOps {
            adapter_up: stub_adapter_gone,
            best_route: stub_best_route_adapter,
        };
        let e = watchdog_check(luid_from_value(TEST_ADAPTER_LUID), &ops, &[]).unwrap_err();
        assert!(format!("{e:#}").contains("adapter check failed"));
    }

    /// A route lookup resolving via the physical NIC instead of the adapter
    /// must fail the watchdog check, naming the leaked route.
    #[test]
    fn watchdog_check_fails_when_route_leaks() {
        let ops = WatchdogOps {
            adapter_up: stub_adapter_ok,
            best_route: stub_best_route_physical,
        };
        let e = watchdog_check(luid_from_value(TEST_ADAPTER_LUID), &ops, &[]).unwrap_err();
        let msg = format!("{e:#}");
        assert!(msg.contains("route lookup"));
        assert!(msg.contains("1.1.1.1"));
    }

    /// A configured DNS server IP whose route starts resolving via the
    /// physical NIC mid-session (a LAN prefix appeared after connect) must
    /// fail the watchdog check, naming the resolver — same set
    /// verify_attempt probes at connect (#74 review follow-up).
    #[test]
    fn watchdog_check_fails_when_dns_ip_leaks() {
        // Healthy for the fixed probes, physical for 192.168.1.1.
        fn best_route_split(dest: IpAddr) -> Result<NET_LUID_LH> {
            match dest {
                IpAddr::V4(a) if a == Ipv4Addr::new(192, 168, 1, 1) => {
                    stub_best_route_physical(dest)
                }
                _ => stub_best_route_adapter(dest),
            }
        }
        let ops = WatchdogOps {
            adapter_up: stub_adapter_ok,
            best_route: best_route_split,
        };
        let dns = [IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))];
        let e = watchdog_check(luid_from_value(TEST_ADAPTER_LUID), &ops, &dns).unwrap_err();
        let msg = format!("{e:#}");
        assert!(msg.contains("DNS server 192.168.1.1"), "{msg}");
        assert!(msg.contains("no longer resolves via the tunnel adapter"), "{msg}");
        // And with no DNS list the fixed probes alone stay healthy.
        assert!(watchdog_check(luid_from_value(TEST_ADAPTER_LUID), &ops, &[]).is_ok());
    }

    // ---- tunnel address DAD -------------------------------------------------

    fn dad_test_row(state: NL_DAD_STATE, luid: u64) -> MIB_UNICASTIPADDRESS_ROW {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        row.Address = sockaddr_inet(IpAddr::V4(Ipv4Addr::new(10, 200, 0, 3)));
        row.InterfaceLuid = luid_from_value(luid);
        row.DadState = state;
        row
    }

    static DAD_SET_STATES: Mutex<Vec<i32>> = Mutex::new(Vec::new());

    fn stub_dad_get_tentative(
        _luid: NET_LUID_LH,
        _addr: Ipv4Addr,
    ) -> Result<MIB_UNICASTIPADDRESS_ROW> {
        Ok(dad_test_row(IpDadStateTentative, TEST_ADAPTER_LUID))
    }

    fn stub_dad_get_preferred(
        _luid: NET_LUID_LH,
        _addr: Ipv4Addr,
    ) -> Result<MIB_UNICASTIPADDRESS_ROW> {
        Ok(dad_test_row(IpDadStatePreferred, TEST_ADAPTER_LUID))
    }

    fn stub_dad_get_duplicate(
        _luid: NET_LUID_LH,
        _addr: Ipv4Addr,
    ) -> Result<MIB_UNICASTIPADDRESS_ROW> {
        Ok(dad_test_row(IpDadStateDuplicate, TEST_ADAPTER_LUID))
    }

    fn stub_dad_get_wrong_interface(
        _luid: NET_LUID_LH,
        _addr: Ipv4Addr,
    ) -> Result<MIB_UNICASTIPADDRESS_ROW> {
        Ok(dad_test_row(IpDadStateTentative, TEST_PHYSICAL_LUID))
    }

    static DAD_GET_LUIDS: Mutex<Vec<u64>> = Mutex::new(Vec::new());

    fn stub_dad_get_record_luid(
        luid: NET_LUID_LH,
        _addr: Ipv4Addr,
    ) -> Result<MIB_UNICASTIPADDRESS_ROW> {
        DAD_GET_LUIDS.lock().unwrap().push(luid_value(luid));
        Ok(dad_test_row(IpDadStatePreferred, TEST_ADAPTER_LUID))
    }

    fn stub_dad_set_record(row: &MIB_UNICASTIPADDRESS_ROW) -> Result<()> {
        DAD_SET_STATES.lock().unwrap().push(row.DadState.0);
        Ok(())
    }

    fn stub_dad_set_fail(_row: &MIB_UNICASTIPADDRESS_ROW) -> Result<()> {
        bail!("SetUnicastIpAddressEntry must not be called")
    }

    /// A Tentative address (mid-DAD) is forced to Preferred: the row Windows
    /// handed back is written back with only DadState changed.
    #[test]
    fn dad_tentative_is_forced_to_preferred() {
        DAD_SET_STATES.lock().unwrap().clear();
        let ops = DadOps {
            get: stub_dad_get_tentative,
            set: stub_dad_set_record,
        };
        let result = force_dad_preferred_with_ops(
            luid_from_value(TEST_ADAPTER_LUID),
            Ipv4Addr::new(10, 200, 0, 3),
            ops,
        );
        assert_eq!(result.unwrap(), DadForce::Forced);
        assert_eq!(
            DAD_SET_STATES.lock().unwrap().as_slice(),
            [IpDadStatePreferred.0]
        );
    }

    /// An address already past DAD is left untouched (no Set call).
    #[test]
    fn dad_preferred_is_left_untouched() {
        let ops = DadOps {
            get: stub_dad_get_preferred,
            set: stub_dad_set_fail,
        };
        let result = force_dad_preferred_with_ops(
            luid_from_value(TEST_ADAPTER_LUID),
            Ipv4Addr::new(10, 200, 0, 3),
            ops,
        );
        assert_eq!(result.unwrap(), DadForce::AlreadyPreferred);
    }

    /// A DAD duplicate is a real address conflict: fail closed, never paper
    /// over it by forcing the state.
    #[test]
    fn dad_duplicate_fails_closed() {
        let ops = DadOps {
            get: stub_dad_get_duplicate,
            set: stub_dad_set_fail,
        };
        let e = force_dad_preferred_with_ops(
            luid_from_value(TEST_ADAPTER_LUID),
            Ipv4Addr::new(10, 200, 0, 3),
            ops,
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("duplicate"));
    }

    /// The address row must belong to our adapter; forcing the state of an
    /// address living on another interface is refused.
    #[test]
    fn dad_row_on_another_interface_is_refused() {
        let ops = DadOps {
            get: stub_dad_get_wrong_interface,
            set: stub_dad_set_fail,
        };
        let e = force_dad_preferred_with_ops(
            luid_from_value(TEST_ADAPTER_LUID),
            Ipv4Addr::new(10, 200, 0, 3),
            ops,
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("different interface"));
    }

    /// The row lookup is keyed by interface + address: the adapter LUID must
    /// be passed through to the get operation (GetUnicastIpAddressEntry never
    /// matches with a zeroed interface key).
    #[test]
    fn dad_get_receives_the_adapter_luid() {
        DAD_GET_LUIDS.lock().unwrap().clear();
        let ops = DadOps {
            get: stub_dad_get_record_luid,
            set: stub_dad_set_fail,
        };
        let result = force_dad_preferred_with_ops(
            luid_from_value(TEST_ADAPTER_LUID),
            Ipv4Addr::new(10, 200, 0, 3),
            ops,
        );
        assert_eq!(result.unwrap(), DadForce::AlreadyPreferred);
        assert_eq!(
            DAD_GET_LUIDS.lock().unwrap().as_slice(),
            [TEST_ADAPTER_LUID]
        );
    }

    // ---- unicast-address wait -----------------------------------------------

    /// Same error shape the production path sees while the netsh-assigned
    /// row has not materialized yet: ERROR_FILE_NOT_FOUND with context.
    fn address_not_found_error() -> anyhow::Error {
        anyhow::Error::new(windows::core::Error::from(HRESULT::from_win32(
            ERROR_FILE_NOT_FOUND.0,
        )))
        .context("GetUnicastIpAddressEntry failed (Win32 error 2)")
    }

    fn stub_wait_sleep_noop(_d: Duration) {}

    static WAIT_LATE_CALLS: AtomicUsize = AtomicUsize::new(0);
    static WAIT_LATE_LUIDS: Mutex<Vec<u64>> = Mutex::new(Vec::new());
    static WAIT_FATAL_CALLS: AtomicUsize = AtomicUsize::new(0);

    /// Row appears on the third poll; records the LUID it was keyed with.
    fn stub_wait_get_late(luid: NET_LUID_LH, _addr: Ipv4Addr) -> Result<MIB_UNICASTIPADDRESS_ROW> {
        WAIT_LATE_LUIDS.lock().unwrap().push(luid_value(luid));
        if WAIT_LATE_CALLS.fetch_add(1, Ordering::SeqCst) >= 2 {
            Ok(dad_test_row(IpDadStatePreferred, TEST_ADAPTER_LUID))
        } else {
            Err(address_not_found_error())
        }
    }

    fn stub_wait_get_never(
        _luid: NET_LUID_LH,
        _addr: Ipv4Addr,
    ) -> Result<MIB_UNICASTIPADDRESS_ROW> {
        Err(address_not_found_error())
    }

    fn stub_wait_get_fatal(
        _luid: NET_LUID_LH,
        _addr: Ipv4Addr,
    ) -> Result<MIB_UNICASTIPADDRESS_ROW> {
        WAIT_FATAL_CALLS.fetch_add(1, Ordering::SeqCst);
        Err(anyhow::anyhow!("access denied"))
    }

    /// The wait helper polls until the row appears, then returns it; every
    /// poll is keyed by the adapter LUID.
    #[test]
    fn wait_returns_row_once_address_appears() {
        WAIT_LATE_CALLS.store(0, Ordering::SeqCst);
        WAIT_LATE_LUIDS.lock().unwrap().clear();
        let ops = AddressWaitOps {
            get: stub_wait_get_late,
            sleep: stub_wait_sleep_noop,
        };
        let row = wait_for_unicast_address_with_ops(
            luid_from_value(TEST_ADAPTER_LUID),
            Ipv4Addr::new(10, 200, 0, 3),
            Duration::from_secs(5),
            &ops,
        )
        .unwrap();
        assert_eq!(WAIT_LATE_CALLS.load(Ordering::SeqCst), 3);
        assert!(row.DadState == IpDadStatePreferred);
        assert_eq!(
            WAIT_LATE_LUIDS.lock().unwrap().as_slice(),
            [TEST_ADAPTER_LUID; 3]
        );
    }

    /// Only the not-found error is retried; any other failure bails on the
    /// first call.
    #[test]
    fn wait_bails_immediately_on_non_retryable_error() {
        WAIT_FATAL_CALLS.store(0, Ordering::SeqCst);
        let ops = AddressWaitOps {
            get: stub_wait_get_fatal,
            sleep: stub_wait_sleep_noop,
        };
        let e = wait_for_unicast_address_with_ops(
            luid_from_value(TEST_ADAPTER_LUID),
            Ipv4Addr::new(10, 200, 0, 3),
            Duration::from_secs(5),
            &ops,
        )
        .err()
        .expect("non-retryable error must fail the wait");
        assert!(format!("{e:#}").contains("access denied"));
        assert_eq!(WAIT_FATAL_CALLS.load(Ordering::SeqCst), 1);
    }

    /// A row that never appears fails with a clear timeout error.
    #[test]
    fn wait_times_out_when_address_never_appears() {
        let ops = AddressWaitOps {
            get: stub_wait_get_never,
            sleep: stub_wait_sleep_noop,
        };
        let e = wait_for_unicast_address_with_ops(
            luid_from_value(TEST_ADAPTER_LUID),
            Ipv4Addr::new(10, 200, 0, 3),
            Duration::from_millis(20),
            &ops,
        )
        .err()
        .expect("an address that never appears must time out");
        assert!(format!("{e:#}").contains("did not appear"));
    }

    // ---- route verify retry -------------------------------------------------

    /// ERROR_NETWORK_UNREACHABLE (1232), shaped like the production error.
    fn network_unreachable_error() -> anyhow::Error {
        anyhow::Error::new(windows::core::Error::from(HRESULT::from_win32(1232)))
            .context("GetBestRoute2 failed (Win32 error 1232)")
    }

    static VERIFY_A_CALLS: AtomicUsize = AtomicUsize::new(0);
    static VERIFY_A_SLEEPS: AtomicUsize = AtomicUsize::new(0);
    static VERIFY_A_DUMPS: AtomicUsize = AtomicUsize::new(0);

    fn stub_verify_a_ok(_dest: IpAddr) -> Result<NET_LUID_LH> {
        VERIFY_A_CALLS.fetch_add(1, Ordering::SeqCst);
        Ok(luid_from_value(TEST_ADAPTER_LUID))
    }

    fn stub_sleep_a(_d: Duration) {
        VERIFY_A_SLEEPS.fetch_add(1, Ordering::SeqCst);
    }

    fn stub_dump_a(_dest: IpAddr, _luid: NET_LUID_LH) {
        VERIFY_A_DUMPS.fetch_add(1, Ordering::SeqCst);
    }

    /// Immediate success: one best_route call per family, no sleeps, no dumps.
    #[test]
    fn verify_succeeds_immediately_when_lookups_resolve() {
        VERIFY_A_CALLS.store(0, Ordering::SeqCst);
        VERIFY_A_SLEEPS.store(0, Ordering::SeqCst);
        VERIFY_A_DUMPS.store(0, Ordering::SeqCst);
        let ops = RouteVerifyOps {
            best_route: stub_verify_a_ok,
            dump: stub_dump_a,
            sleep: stub_sleep_a,
        };
        verify_retry_with_ops(
            luid_from_value(TEST_ADAPTER_LUID),
            Duration::from_secs(5),
            &ops,
            &[],
        )
        .unwrap();
        assert_eq!(VERIFY_A_CALLS.load(Ordering::SeqCst), 2);
        assert_eq!(VERIFY_A_SLEEPS.load(Ordering::SeqCst), 0);
        assert_eq!(VERIFY_A_DUMPS.load(Ordering::SeqCst), 0);
    }

    static VERIFY_B_CALLS: AtomicUsize = AtomicUsize::new(0);
    static VERIFY_B_SLEEPS: AtomicUsize = AtomicUsize::new(0);
    static VERIFY_B_DUMPS: AtomicUsize = AtomicUsize::new(0);

    /// 1232-style lookup failures for the first four polls, then success.
    fn stub_verify_b_flaky(_dest: IpAddr) -> Result<NET_LUID_LH> {
        let call = VERIFY_B_CALLS.fetch_add(1, Ordering::SeqCst);
        if call < 4 {
            Err(network_unreachable_error())
        } else {
            Ok(luid_from_value(TEST_ADAPTER_LUID))
        }
    }

    fn stub_sleep_b(_d: Duration) {
        VERIFY_B_SLEEPS.fetch_add(1, Ordering::SeqCst);
    }

    fn stub_dump_b(_dest: IpAddr, _luid: NET_LUID_LH) {
        VERIFY_B_DUMPS.fetch_add(1, Ordering::SeqCst);
    }

    /// Transient ERROR_NETWORK_UNREACHABLE failures are waited out on the
    /// same adapter: four failed polls (one call each — v4 fails first and
    /// the attempt bails), four sleeps, then the passing attempt costs one
    /// call per family. Diagnostics never fire.
    #[test]
    fn verify_waits_out_transient_unreachable_errors() {
        VERIFY_B_CALLS.store(0, Ordering::SeqCst);
        VERIFY_B_SLEEPS.store(0, Ordering::SeqCst);
        VERIFY_B_DUMPS.store(0, Ordering::SeqCst);
        let ops = RouteVerifyOps {
            best_route: stub_verify_b_flaky,
            dump: stub_dump_b,
            sleep: stub_sleep_b,
        };
        verify_retry_with_ops(
            luid_from_value(TEST_ADAPTER_LUID),
            Duration::from_secs(5),
            &ops,
            &[],
        )
        .unwrap();
        assert_eq!(VERIFY_B_CALLS.load(Ordering::SeqCst), 6);
        assert_eq!(VERIFY_B_SLEEPS.load(Ordering::SeqCst), 4);
        assert_eq!(VERIFY_B_DUMPS.load(Ordering::SeqCst), 0);
    }

    static VERIFY_C_CALLS: AtomicUsize = AtomicUsize::new(0);
    static VERIFY_C_DUMPS: Mutex<Vec<IpAddr>> = Mutex::new(Vec::new());

    fn stub_verify_c_fail(_dest: IpAddr) -> Result<NET_LUID_LH> {
        VERIFY_C_CALLS.fetch_add(1, Ordering::SeqCst);
        Err(network_unreachable_error())
    }

    fn stub_dump_c(dest: IpAddr, _luid: NET_LUID_LH) {
        VERIFY_C_DUMPS.lock().unwrap().push(dest);
    }

    /// Persistent failure: Err after the timeout, and the diagnostics dump
    /// fires only on the final attempt — once, for the first failing family
    /// check (v4).
    #[test]
    fn verify_times_out_and_dumps_only_on_the_final_attempt() {
        VERIFY_C_CALLS.store(0, Ordering::SeqCst);
        VERIFY_C_DUMPS.lock().unwrap().clear();
        let ops = RouteVerifyOps {
            best_route: stub_verify_c_fail,
            dump: stub_dump_c,
            sleep: stub_wait_sleep_noop,
        };
        let e = verify_retry_with_ops(
            luid_from_value(TEST_ADAPTER_LUID),
            Duration::from_millis(20),
            &ops,
            &[],
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("route lookup"));
        // The quiet rounds polled repeatedly within the window (the final
        // diagnostics attempt adds one more call).
        assert!(VERIFY_C_CALLS.load(Ordering::SeqCst) > 1);
        assert_eq!(
            VERIFY_C_DUMPS.lock().unwrap().as_slice(),
            [IpAddr::V4(VERIFY_V4)]
        );
    }

    static VERIFY_D_CALLS: AtomicUsize = AtomicUsize::new(0);
    static VERIFY_D_SLEEPS: AtomicUsize = AtomicUsize::new(0);
    static VERIFY_D_DUMPS: AtomicUsize = AtomicUsize::new(0);

    /// Lookups resolve via the physical NIC for the first two polls, then
    /// via our adapter.
    fn stub_verify_d_wrong_then_ok(_dest: IpAddr) -> Result<NET_LUID_LH> {
        let call = VERIFY_D_CALLS.fetch_add(1, Ordering::SeqCst);
        if call < 2 {
            Ok(luid_from_value(TEST_PHYSICAL_LUID))
        } else {
            Ok(luid_from_value(TEST_ADAPTER_LUID))
        }
    }

    fn stub_sleep_d(_d: Duration) {
        VERIFY_D_SLEEPS.fetch_add(1, Ordering::SeqCst);
    }

    fn stub_dump_d(_dest: IpAddr, _luid: NET_LUID_LH) {
        VERIFY_D_DUMPS.fetch_add(1, Ordering::SeqCst);
    }

    /// A wrong-LUID result (a leaking lookup) that later resolves via the
    /// adapter is also waited out; diagnostics never fire.
    #[test]
    fn verify_succeeds_after_wrong_luid_resolves() {
        VERIFY_D_CALLS.store(0, Ordering::SeqCst);
        VERIFY_D_SLEEPS.store(0, Ordering::SeqCst);
        VERIFY_D_DUMPS.store(0, Ordering::SeqCst);
        let ops = RouteVerifyOps {
            best_route: stub_verify_d_wrong_then_ok,
            dump: stub_dump_d,
            sleep: stub_sleep_d,
        };
        verify_retry_with_ops(
            luid_from_value(TEST_ADAPTER_LUID),
            Duration::from_secs(5),
            &ops,
            &[],
        )
        .unwrap();
        // Two failed polls (one call each: v4 mismatches and bails) plus the
        // passing attempt (one call per family).
        assert_eq!(VERIFY_D_CALLS.load(Ordering::SeqCst), 4);
        assert_eq!(VERIFY_D_SLEEPS.load(Ordering::SeqCst), 2);
        assert_eq!(VERIFY_D_DUMPS.load(Ordering::SeqCst), 0);
    }

    // ---- DNS-IP probes (public #66 follow-up) --------------------------------

    static VERIFY_E_CALLS: AtomicUsize = AtomicUsize::new(0);

    /// Fixed probes resolve via the tunnel; the DNS IP resolves via a
    /// different adapter (it sits inside a local network's prefix).
    fn stub_verify_e_dns_off_tunnel(dest: IpAddr) -> Result<NET_LUID_LH> {
        VERIFY_E_CALLS.fetch_add(1, Ordering::SeqCst);
        if dest == IpAddr::V4(Ipv4Addr::new(10, 0, 5, 1)) {
            Ok(luid_from_value(TEST_ADAPTER_LUID + 1))
        } else {
            Ok(luid_from_value(TEST_ADAPTER_LUID))
        }
    }

    fn stub_dump_noop(_dest: IpAddr, _luid: NET_LUID_LH) {}
    fn stub_sleep_noop(_d: Duration) {}

    #[test]
    fn verify_probes_dns_ips_and_names_the_resolver() {
        VERIFY_E_CALLS.store(0, Ordering::SeqCst);
        let ops = RouteVerifyOps {
            best_route: stub_verify_e_dns_off_tunnel,
            dump: stub_dump_noop,
            sleep: stub_sleep_noop,
        };
        let dns = [IpAddr::V4(Ipv4Addr::new(10, 0, 5, 1))];
        let e = verify_retry_with_ops(
            luid_from_value(TEST_ADAPTER_LUID),
            Duration::from_millis(1),
            &ops,
            &dns,
        )
        .unwrap_err();
        let msg = format!("{e:#}");
        assert!(
            msg.contains("DNS server 10.0.5.1 does not resolve via the tunnel adapter"),
            "the error names the resolver and the cause: {msg}"
        );
        assert!(
            msg.contains("local network's prefix"),
            "the error says what to fix: {msg}"
        );
    }

    // ---- elevated manual diagnostic probe -----------------------------------

    /// Name for one NL_DAD_STATE value in probe output.
    fn dad_state_name(state: NL_DAD_STATE) -> &'static str {
        if state == IpDadStateTentative {
            "Tentative"
        } else {
            match state.0 {
                0 => "Invalid",
                2 => "Duplicate",
                3 => "Deprecated",
                4 => "Preferred",
                _ => "Unknown",
            }
        }
    }

    /// Every route the probe installed, deleted newest-first on any exit path
    /// (including panics), so the machine is left clean even on failure.
    struct ProbeCleanup {
        rows: Vec<MIB_IPFORWARD_ROW2>,
    }

    impl ProbeCleanup {
        fn track(&mut self, row: MIB_IPFORWARD_ROW2) {
            self.rows.push(row);
        }

        /// Delete all tracked rows (used between variants and on drop).
        fn reset(&mut self) {
            let rows = std::mem::take(&mut self.rows);
            for row in rows.iter().rev() {
                let desc = format!(
                    "{}/{}",
                    sockaddr_display(&row.DestinationPrefix.Prefix),
                    row.DestinationPrefix.PrefixLength
                );
                match delete_route(row) {
                    Ok(()) => println!("probe cleanup: deleted route {desc}"),
                    Err(e) => println!("probe cleanup: FAILED to delete route {desc}: {e:#}"),
                }
            }
        }
    }

    impl Drop for ProbeCleanup {
        fn drop(&mut self) {
            self.reset();
        }
    }

    /// GetBestRoute2 with optional interface/source constraints, rendered as
    /// a one-line outcome for the results table.
    fn probe_lookup(
        dest: IpAddr,
        interface: Option<NET_LUID_LH>,
        source: Option<IpAddr>,
        adapter_luid: NET_LUID_LH,
    ) -> String {
        let dest_sa = sockaddr_inet(dest);
        let source_sa = source.map(sockaddr_inet);
        let mut row = MIB_IPFORWARD_ROW2::default();
        let mut best_source = SOCKADDR_INET::default();
        let err = unsafe {
            GetBestRoute2(
                interface.as_ref().map(|l| l as *const _),
                0,
                source_sa.as_ref().map(|sa| sa as *const _),
                &dest_sa,
                0,
                &mut row,
                &mut best_source,
            )
        };
        if err != ERROR_SUCCESS {
            return format!("FAIL: Win32 error {}", err.0);
        }
        format!(
            "ok: if_index={} luid={:#x} ({}) next_hop={} metric={} protocol={} source={}",
            row.InterfaceIndex,
            unsafe { row.InterfaceLuid.Value },
            if luid_matches(row.InterfaceLuid, adapter_luid) {
                "our adapter"
            } else {
                "NOT OUR ADAPTER"
            },
            sockaddr_display(&row.NextHop),
            row.Metric,
            row.Protocol.0,
            sockaddr_display(&best_source),
        )
    }

    /// Install the given routes, run the unconstrained target lookup, record
    /// the outcome and tear the routes down again.
    fn probe_scenario(
        cleanup: &mut ProbeCleanup,
        results: &mut Vec<(String, String)>,
        label: &str,
        rows: Vec<MIB_IPFORWARD_ROW2>,
        adapter_luid: NET_LUID_LH,
        target: IpAddr,
    ) {
        for row in &rows {
            match create_route(row) {
                Ok(()) => cleanup.track(*row),
                Err(e) => {
                    let outcome = format!("route install failed: {e:#}");
                    println!("probe: {label}: {outcome}");
                    results.push((label.to_string(), outcome));
                    cleanup.reset();
                    return;
                }
            }
        }
        let outcome = probe_lookup(target, None, None, adapter_luid);
        println!("probe: {label}: {outcome}");
        results.push((label.to_string(), outcome));
        cleanup.reset();
    }

    /// Elevated, read-only-apart-from-its-own-routes diagnostic probe for
    /// route-resolution failures on the wintun adapter (smoke-run failure:
    /// GetBestRoute2 for 1.1.1.1 fails with ERROR_NETWORK_UNREACHABLE even
    /// though the on-link /1 covering routes exist).
    ///
    /// Creates a throwaway adapter exactly the way the client does
    /// (TunDevice::create_with_ip), assigns 10.200.0.3/24 with MTU 1420,
    /// logs a timeline of the unicast row becoming queryable (netsh assigns
    /// the address synchronously inside build_sync but returns before the
    /// row is reliably queryable) with every DadState transition, dumps the
    /// adapter/address/interface state (DAD included), installs the
    /// production covering routes via forward_row/create_route, and reports
    /// how GetBestRoute2 behaves for the production rows and a series of
    /// variants — including variant g, which applies the production
    /// force_dad_preferred fix and re-runs the lookup to prove whether
    /// forcing the address past DAD fixes ERROR_NETWORK_UNREACHABLE. Every
    /// route is deleted and the adapter destroyed on exit.
    ///
    /// Diagnostics only: always passes unless adapter creation itself fails.
    /// Run manually from an elevated shell with a signed wintun.dll
    /// resolvable (RVPN_WINTUN_DLL):
    ///
    ///   cargo test -p rvpn-client --lib route_diag_probe -- --ignored --nocapture
    ///
    /// Windows-only like the whole module; #[ignore] keeps it out of CI.
    #[test]
    #[ignore = "elevated manual diagnostic: creates a real wintun adapter"]
    fn route_diag_probe() {
        use crate::config::TunConfig;
        use crate::tun::TunDevice;

        const PROBE_IP: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 3);
        const PROBE_GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);
        const PROBE_TARGET: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

        println!("=== rvpn route diagnostic probe ===");
        println!("probe: adapter rvpn-diag0, ip {PROBE_IP}/24, mtu 1420, target {PROBE_TARGET}");

        let config = TunConfig {
            interface_name: Some("rvpn-diag0".to_string()),
            dns_servers: Vec::new(),
            routes: Vec::new(),
            mtu: 1420,
            ..Default::default()
        };
        let device = match TunDevice::create_with_ip(&config, "10.200.0.3/24") {
            Ok(device) => device,
            Err(e) => panic!(
                "probe: adapter creation failed (run from an elevated shell with a \
                 signed wintun.dll resolvable, e.g. via RVPN_WINTUN_DLL): {e:#}"
            ),
        };
        // Declared after `device` so on scope exit the routes are deleted
        // first and the adapter destroyed second.
        let mut cleanup = ProbeCleanup { rows: Vec::new() };
        let mut results: Vec<(String, String)> = Vec::new();

        let if_index = match device.adapter_index() {
            Ok(index) => index,
            Err(e) => {
                println!("probe: could not resolve adapter index: {e:#}");
                return;
            }
        };
        let luid = match interface_luid(if_index) {
            Ok(luid) => luid,
            Err(e) => {
                println!("probe: could not resolve adapter LUID: {e:#}");
                return;
            }
        };
        println!(
            "probe: adapter '{}' if_index={} luid={:#x}",
            device.adapter_name().unwrap_or_else(|_| "?".to_string()),
            if_index,
            unsafe { luid.Value },
        );

        // --- address materialization timeline ---
        // tun-rs assigns the address via netsh inside build_sync, and netsh
        // returns before the row is reliably queryable. Poll and log every
        // transition so the timeline shows when the row appears and how
        // DadState evolves.
        println!("probe: t+0.00s: unicast row for {PROBE_IP}: not-found (polling up to 30s)");
        let timeline_start = std::time::Instant::now();
        let mut timeline_state = "not-found".to_string();
        while timeline_start.elapsed() < std::time::Duration::from_secs(30) {
            std::thread::sleep(std::time::Duration::from_millis(250));
            match get_unicast_address_row(luid, PROBE_IP) {
                Ok(row) => {
                    let state = format!("{} ({})", row.DadState.0, dad_state_name(row.DadState));
                    if state != timeline_state {
                        println!(
                            "probe: t+{:.2?}: unicast row present; dad_state={state}",
                            timeline_start.elapsed()
                        );
                        timeline_state = state;
                    }
                    if row.DadState == IpDadStatePreferred {
                        break;
                    }
                }
                Err(e) if is_address_row_absent(&e) => {}
                Err(e) => {
                    println!(
                        "probe: t+{:.2?}: GetUnicastIpAddressEntry failed: {e:#}",
                        timeline_start.elapsed()
                    );
                    break;
                }
            }
        }
        println!(
            "probe: timeline ends at t+{:.2?}: {timeline_state}",
            timeline_start.elapsed()
        );
        results.push((
            "address materialization".to_string(),
            format!("{timeline_state} after {:.2?}", timeline_start.elapsed()),
        ));

        // --- adapter state ---
        let mut if_row = MIB_IF_ROW2 {
            InterfaceLuid: luid,
            ..Default::default()
        };
        let err = unsafe { GetIfEntry2(&mut if_row) };
        if err == ERROR_SUCCESS {
            println!(
                "probe: GetIfEntry2: oper_status={} if_type={} media_connect_state={} \
                 access_type={} tunnel_type={} mtu={}",
                if_row.OperStatus.0,
                if_row.Type,
                if_row.MediaConnectState.0,
                if_row.AccessType.0,
                if_row.TunnelType.0,
                if_row.Mtu,
            );
        } else {
            println!("probe: GetIfEntry2 failed: Win32 error {}", err.0);
        }

        // --- address state + DAD watch ---
        match get_unicast_address_row(luid, PROBE_IP) {
            Ok(row) => {
                println!(
                    "probe: address {PROBE_IP}: dad_state={} ({}) prefix_origin={} \
                     suffix_origin={} valid_lifetime={} preferred_lifetime={} \
                     skip_as_source={} on_link_prefix_len={}",
                    row.DadState.0,
                    dad_state_name(row.DadState),
                    row.PrefixOrigin.0,
                    row.SuffixOrigin.0,
                    row.ValidLifetime,
                    row.PreferredLifetime,
                    row.SkipAsSource,
                    row.OnLinkPrefixLength,
                );
                results.push((
                    "initial DAD state".to_string(),
                    format!("{} ({})", row.DadState.0, dad_state_name(row.DadState)),
                ));
                if row.DadState == IpDadStateTentative {
                    println!("probe: DAD is Tentative; polling up to 10s for it to settle...");
                    let start = std::time::Instant::now();
                    let mut final_state = row.DadState;
                    while final_state == IpDadStateTentative
                        && start.elapsed() < std::time::Duration::from_secs(10)
                    {
                        std::thread::sleep(std::time::Duration::from_millis(250));
                        match get_unicast_address_row(luid, PROBE_IP) {
                            Ok(current) => final_state = current.DadState,
                            Err(e) => {
                                println!("probe: DAD poll failed: {e:#}");
                                break;
                            }
                        }
                    }
                    let completed = final_state != IpDadStateTentative;
                    println!(
                        "probe: DAD {} after {:?}: state={} ({})",
                        if completed {
                            "settled"
                        } else {
                            "still Tentative"
                        },
                        start.elapsed(),
                        final_state.0,
                        dad_state_name(final_state),
                    );
                    results.push((
                        "DAD after polling".to_string(),
                        format!(
                            "{} ({})",
                            dad_state_name(final_state),
                            if completed {
                                "left Tentative"
                            } else {
                                "STUCK Tentative after 10s"
                            }
                        ),
                    ));
                }
            }
            Err(e) => println!("probe: GetUnicastIpAddressEntry({PROBE_IP}) failed: {e:#}"),
        }

        // --- per-family interface rows ---
        for family in [AF_INET, AF_INET6] {
            match get_ip_interface(luid, family) {
                Ok(Some(row)) => println!(
                    "probe: ip-interface family={}: metric={} use_automatic_metric={} \
                     nl_mtu={} dad_transmits={} connected={}",
                    family.0,
                    row.Metric,
                    row.UseAutomaticMetric,
                    row.NlMtu,
                    row.DadTransmits,
                    row.Connected,
                ),
                Ok(None) => println!("probe: no ip-interface row for family {}", family.0),
                Err(e) => println!(
                    "probe: GetIpInterfaceEntry family={} failed: {e:#}",
                    family.0
                ),
            }
        }

        let base_rows = || {
            vec![
                forward_row(luid, IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 1, None),
                forward_row(luid, IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1, None),
            ]
        };
        let target = IpAddr::V4(PROBE_TARGET);

        // Baseline: the exact production covering routes.
        probe_scenario(
            &mut cleanup,
            &mut results,
            "baseline: /1 pair, metric 1, on-link, NETMGMT",
            base_rows(),
            luid,
            target,
        );

        // (a) Metric 0 instead of 1.
        let mut rows = base_rows();
        for row in &mut rows {
            row.Metric = 0;
        }
        probe_scenario(
            &mut cleanup,
            &mut results,
            "variant a: metric 0",
            rows,
            luid,
            target,
        );

        // (b) Next hop = the adapter's own address instead of on-link.
        let rows = vec![
            forward_row(
                luid,
                IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
                1,
                Some(IpAddr::V4(PROBE_IP)),
            ),
            forward_row(
                luid,
                IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)),
                1,
                Some(IpAddr::V4(PROBE_IP)),
            ),
        ];
        probe_scenario(
            &mut cleanup,
            &mut results,
            "variant b: next hop = own address 10.200.0.3",
            rows,
            luid,
            target,
        );

        // (c) Protocol NT_STATIC instead of NETMGMT.
        let mut rows = base_rows();
        for row in &mut rows {
            row.Protocol = MIB_IPPROTO_NT_STATIC;
        }
        probe_scenario(
            &mut cleanup,
            &mut results,
            "variant c: protocol NT_STATIC",
            rows,
            luid,
            target,
        );

        // (d) A single 0.0.0.0/0 instead of the /1 pair.
        probe_scenario(
            &mut cleanup,
            &mut results,
            "variant d: single 0.0.0.0/0",
            vec![forward_row(
                luid,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                0,
                None,
            )],
            luid,
            target,
        );

        // (e) + (f): constrained lookups and the gateway baseline, with the
        // production routes in place.
        let mut installed = true;
        for row in base_rows() {
            match create_route(&row) {
                Ok(()) => cleanup.track(row),
                Err(e) => {
                    println!("probe: variant e/f: route install failed: {e:#}");
                    results.push((
                        "variant e/f setup".to_string(),
                        format!("route install failed: {e:#}"),
                    ));
                    installed = false;
                    break;
                }
            }
        }
        if installed {
            let outcome = probe_lookup(target, None, Some(IpAddr::V4(PROBE_IP)), luid);
            println!("probe: variant e1 (source 10.200.0.3): {outcome}");
            results.push((
                "variant e1: explicit source 10.200.0.3".to_string(),
                outcome,
            ));

            let outcome = probe_lookup(target, Some(luid), None, luid);
            println!("probe: variant e2 (interface luid): {outcome}");
            results.push(("variant e2: explicit interface LUID".to_string(), outcome));

            let outcome = probe_lookup(target, Some(luid), Some(IpAddr::V4(PROBE_IP)), luid);
            println!("probe: variant e3 (source + interface): {outcome}");
            results.push(("variant e3: source + interface".to_string(), outcome));

            let outcome = probe_lookup(IpAddr::V4(PROBE_GATEWAY), None, None, luid);
            println!("probe: variant f (gateway {PROBE_GATEWAY}): {outcome}");
            results.push(("variant f: gateway 10.200.0.1 lookup".to_string(), outcome));
        }
        cleanup.reset();

        // (g) The client fix: force the address past DAD into Preferred
        // (force_dad_preferred, same as main.rs calls before route setup),
        // then re-install the production covering routes and re-run the
        // lookup — proof whether the DAD force fixes ERROR_NETWORK_UNREACHABLE.
        match force_dad_preferred(if_index, PROBE_IP) {
            Ok(()) => {
                match get_unicast_address_row(luid, PROBE_IP) {
                    Ok(row) => println!(
                        "probe: variant g: force_dad_preferred ok; dad_state={} ({})",
                        row.DadState.0,
                        dad_state_name(row.DadState)
                    ),
                    Err(e) => println!("probe: variant g: address re-read failed: {e:#}"),
                }
                probe_scenario(
                    &mut cleanup,
                    &mut results,
                    "variant g: DAD forced Preferred + production routes",
                    base_rows(),
                    luid,
                    target,
                );
            }
            Err(e) => {
                let outcome = format!("force_dad_preferred failed: {e:#}");
                println!("probe: variant g: {outcome}");
                results.push((
                    "variant g: DAD forced Preferred + production routes".to_string(),
                    outcome,
                ));
            }
        }

        println!("\n=== PROBE RESULTS ===");
        for (label, outcome) in &results {
            println!("  {label}: {outcome}");
        }
        println!("probe: routes deleted; adapter is destroyed when the device drops");
    }
}
