//! Fail-fast IPv6 blocking via Windows Filtering Platform (WFP).
//!
//! When the server assigns no IPv6 lease, the covering ::/1 + 8000::/1
//! routes in `routes.rs` already stop v6 from escaping through the physical
//! adapter — fail-closed, but as a blackhole: packets travel into the
//! tunnel and apps wait out long timeouts. The WFP block filters added
//! here make applications fail immediately instead, which is what users
//! and developers expect from a blocked protocol.
//!
//! The filters are non-persistent: they exist only while our engine handle
//! is open, and the OS closes that handle when this process exits or
//! crashes — so cleanup needs no state file, and a crash can never leave a
//! permanent v6 block behind. A loopback permit at higher weight keeps
//! ::1 working for local IPC while the block is active.
//!
//! The DNS block below (port 53 / DoT 853 on every interface except the
//! tunnel) uses the same dynamic-session machinery; see the DNS section.
//! The IPv4 kill switch below (all outbound IPv4 blocked except the
//! tunnel adapter, the VPN server's IP+port, loopback and DHCP) likewise;
//! see the IPv4 section.
//!
//! Lifetime: the BLOCK filters (the IPv6 block, the DNS / LAN
//! name-resolution blocks and the IPv4 kill switch) are installed once per
//! connection session and held across every reconnect attempt — dropping
//! them between attempts would open a leak window where traffic escapes
//! over the physical adapter unprotected — and removed only when the
//! session is torn down (explicit Disconnect); see [`LeakBlocks`]. "Held"
//! means until this process exits or crashes: the dynamic session (plus
//! panic=abort) means a crash drops the engine handle and reopens the
//! network, so true crash safety needs the service-owned persistent
//! filters planned for the service split (a follow-up). The tunnel-LUID
//! PERMITS are per-adapter instead: each retry creates a fresh wintun
//! adapter with a new LUID, so they are installed per attempt
//! ([`permit_tunnel_dns`], [`permit_tunnel_dns_transport`],
//! [`permit_tunnel_ipv4`]) and dropped with the
//! attempt. While no permit exists the blocks keep traffic off every
//! interface — fail closed across the reconnect.

use std::net::Ipv4Addr;
use std::ptr;

use anyhow::{Context, Result, bail};
use tracing::info;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_ACTION_TYPE, FWP_CONDITION_VALUE0,
    FWP_MATCH_FLAGS_ALL_SET, FWP_MATCH_EQUAL, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64,
    FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0,
    FWPM_ACTION0, FWPM_CONDITION_FLAGS,
    FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0, FWPM_FILTER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_LAYER_OUTBOUND_TRANSPORT_V6, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC,
    FWPM_SUBLAYER_UNIVERSAL, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0,
    FwpmFilterGetById0, FwpmFreeMemory0,
};
use windows::Win32::Networking::WinSock::{IPPROTO_TCP, IPPROTO_UDP};
use windows::Win32::System::Com::CoCreateGuid;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::GUID;

/// Permit loopback (::1) so local IPC keeps working; block everything else.
/// The permit must outweigh the block.
const PERMIT_WEIGHT: u64 = u64::MAX;
const BLOCK_WEIGHT: u64 = u64::MAX - 1;

/// Inbound-plan weights (RECV_ACCEPT_V4): the per-attempt tunnel-interface
/// block must outrank the LAN permits — inbound accepts arrive on the tunnel
/// adapter's LUID, and the LAN permits are not adapter-scoped, so without a
/// higher weight the LAN permit would let the server or any VPN peer (even
/// forwarded from a pool wider than the client's own prefix) open inbound
/// connections — and the permits must outrank the catch-all. Plan-local so
/// the shared constants above stay untouched for the other plans.
const INBOUND_TUNNEL_BLOCK_WEIGHT: u64 = u64::MAX;
const INBOUND_PERMIT_WEIGHT: u64 = u64::MAX - 1;
const INBOUND_BLOCK_WEIGHT: u64 = u64::MAX - 2;

/// Layers where a block returns an immediate error to the application:
/// outbound connect (TCP and first-packet UDP) and inbound accept.
const BLOCK_LAYERS: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

/// Guard holding the WFP engine handle. The engine was opened with a
/// `FWPM_SESSION_FLAG_DYNAMIC` session, so every filter we added is dynamic:
/// dropping the guard closes the handle and process death has the same
/// effect — the filters never outlive the client.
pub struct Ipv6BlockGuard {
    engine: HANDLE,
    ops: Ipv6BlockOps,
}

impl Drop for Ipv6BlockGuard {
    fn drop(&mut self) {
        (self.ops.close)(self.engine);
        info!("IPv6 block removed: WFP engine closed, dynamic filters gone");
    }
}

/// WFP engine operations for the IPv6 block. Production uses the Win32
/// wrappers; tests substitute stubs that record calls (same seam style as
/// FilterEngineOps and routes.rs's CoveringRouteOps) so no real WFP engine is
/// touched in unit tests.
#[derive(Clone, Copy)]
pub struct Ipv6BlockOps {
    open: fn() -> Result<HANDLE>,
    install: fn(HANDLE) -> Result<()>,
    close: fn(HANDLE),
}

/// Production operations: dynamic-session engine, the permit+block filter
/// plan, FwpmEngineClose0.
pub const WIN32_IPV6_OPS: Ipv6BlockOps = Ipv6BlockOps {
    open: open_ipv6_engine,
    install: install_filters,
    close: close_engine,
};

/// Install the IPv6 fail-fast block. Requires no special privileges beyond
/// what the client already runs with (WFP filter add needs admin).
pub fn block_ipv6() -> Result<Ipv6BlockGuard> {
    block_ipv6_with_ops(WIN32_IPV6_OPS)
}

fn block_ipv6_with_ops(ops: Ipv6BlockOps) -> Result<Ipv6BlockGuard> {
    let engine = (ops.open)()?;
    match (ops.install)(engine) {
        Ok(()) => Ok(Ipv6BlockGuard { engine, ops }),
        Err(e) => {
            // Partial install must not stay behind: closing the dynamic
            // session removes whatever was added.
            (ops.close)(engine);
            Err(e)
        }
    }
}

fn open_ipv6_engine() -> Result<HANDLE> {
    open_dynamic_session(
        "rVPN IPv6 block",
        "Dynamic session: IPv6 fail-fast filters die with the client process",
    )
}

/// Open a WFP engine handle on a dynamic session: every filter added through
/// the handle is removed when the handle closes or the process dies. Without
/// FWPM_SESSION_FLAG_DYNAMIC they would persist in the filter engine until
/// explicitly deleted or rebooted.
fn open_dynamic_session(name: &str, description: &str) -> Result<HANDLE> {
    let mut engine = HANDLE::default();
    let session_name = wide(name);
    let session_desc = wide(description);
    let session = FWPM_SESSION0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: windows::core::PWSTR(session_name.as_ptr() as *mut u16),
            description: windows::core::PWSTR(session_desc.as_ptr() as *mut u16),
        },
        flags: FWPM_SESSION_FLAG_DYNAMIC,
        ..Default::default()
    };
    let err = unsafe {
        FwpmEngineOpen0(
            None::<&windows::core::PCWSTR>,
            RPC_C_AUTHN_WINNT,
            None,
            Some(&session),
            &mut engine,
        )
    };
    check(err, "FwpmEngineOpen0")?;
    // Handle value logged so a later close can be matched to its open
    // (vanishing-filter investigation: which handle installed the six).
    info!("WFP engine session '{}' opened (handle {:?})", name, engine);
    Ok(engine)
}

fn install_filters(engine: HANDLE) -> Result<()> {
    // Permit loopback v6 at the top weight on both layers, then block the
    // rest just below it.
    for layer in BLOCK_LAYERS {
        let mut conditions = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_FLAGS,
            matchType: FWP_MATCH_FLAGS_ALL_SET,
            conditionValue: {
                let mut v = FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    ..Default::default()
                };
                v.Anonymous.uint32 = windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_FLAG_IS_LOOPBACK;
                v
            },
        }];
        add_filter(
            engine,
            layer,
            "rVPN IPv6 loopback permit",
            "Allow ::1 traffic while IPv6 is blocked (local IPC)",
            FWP_ACTION_PERMIT,
            PERMIT_WEIGHT,
            conditions.as_mut_ptr(),
            1,
        )?;

        // Inbound link-local permit (Thomas's inbound LAN-only rule): LAN
        // services reachable over fe80::/10 keep working while the rest of
        // inbound v6 is blocked below. The box keeps the condition value
        // alive until FwpmFilterAdd0 has copied it (synchronous call).
        // Note (Thomas): duplicate-address checks from other devices source
        // from :: (the unspecified address), not fe80::/10, so they hit the
        // block below. Harmless — our own DAD is outbound — but a capture
        // shows them blocked; don't read them as a leak.
        if layer == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 {
            let mut link_local = Box::new(FWP_V6_ADDR_AND_MASK {
                addr: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                prefixLength: 10,
            });
            let mut link_conditions = [FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: {
                    let mut v = FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        ..Default::default()
                    };
                    v.Anonymous.v6AddrMask = &mut *link_local;
                    v
                },
            }];
            add_filter(
                engine,
                layer,
                "rVPN IPv6 link-local inbound permit",
                "Allow inbound IPv6 from link-local sources while IPv6 is blocked (LAN services)",
                FWP_ACTION_PERMIT,
                PERMIT_WEIGHT,
                link_conditions.as_mut_ptr(),
                1,
            )?;
        }

        add_filter(
            engine,
            layer,
            "rVPN IPv6 block",
            "Fail-fast block: server assigned no IPv6 lease",
            FWP_ACTION_BLOCK,
            BLOCK_WEIGHT,
            ptr::null_mut(),
            0,
        )?;
    }
    Ok(())
}

fn add_filter(
    engine: HANDLE,
    layer: GUID,
    name: &str,
    description: &str,
    action_type: FWP_ACTION_TYPE,
    weight: u64,
    conditions: *mut FWPM_FILTER_CONDITION0,
    num_conditions: u32,
) -> Result<u64> {
    let name_w = wide(name);
    let desc_w = wide(description);
    let key = unsafe { CoCreateGuid() }.context("CoCreateGuid failed")?;

    let mut filter = FWPM_FILTER0 {
        filterKey: key,
        displayData: FWPM_DISPLAY_DATA0 {
            name: windows::core::PWSTR(name_w.as_ptr() as *mut u16),
            description: windows::core::PWSTR(desc_w.as_ptr() as *mut u16),
        },
        layerKey: layer,
        subLayerKey: FWPM_SUBLAYER_UNIVERSAL,
        weight: uint64_weight(weight),
        numFilterConditions: num_conditions,
        filterCondition: conditions,
        action: FWPM_ACTION0 {
            r#type: action_type,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut id = 0u64;
    let err = unsafe { FwpmFilterAdd0(engine, &mut filter, None, Some(&mut id)) };
    check(err, "FwpmFilterAdd0")?;
    // Key and handle logged (kept after the "(id N)" shape the smoke's id
    // parser matches): a delete-by-key or a close of this handle is what
    // could take the filter (vanishing-filter investigation).
    info!(
        "WFP filter '{}' installed (id {}) [key {:?}, engine {:?}]",
        name, id, key, engine
    );
    Ok(id)
}

// ---- DNS block (port 53 / DoT 853, all interfaces except the tunnel) ------
//
// Routes cannot contain DNS: the Windows resolver's smart multi-homed name
// resolution sends queries to the PHYSICAL adapter's DNS servers straight
// out of the physical interface with the physical source address, bypassing
// route policy (observed with pktmon while the covering /1 routes were
// active). The filters below block outbound UDP 53, TCP 53 and TCP 853
// (DNS over TLS) on every interface except the wintun tunnel adapter, which
// is permitted by LUID at a higher weight — the same permit-beats-block
// pattern as the IPv6 loopback permit. Loopback is permitted so local
// resolvers keep working. IPv6 DNS needs no extra coverage: the IPv6 block
// above already blocks all v6 off the loopback interface.
//
// The same plan blocks LAN name resolution — LLMNR (UDP 5355), mDNS
// (UDP 5353) and NetBIOS name service (UDP 137) — which leak names and
// captions to the physical LAN exactly like resolver queries do. Unlike
// DNS there is no on-tunnel resolver for these protocols, so they get no
// tunnel-LUID permit: the block applies on every interface and the shared
// loopback permit is their only carve-out.
//
// Like the IPv6 block, the filters are dynamic: they die with the engine
// handle, and the handle dies with the process.

/// One WFP condition in a form unit tests can inspect without the FFI
/// structs; converted to FWPM_FILTER_CONDITION0 at install time.
#[derive(Debug, Clone, PartialEq)]
enum Condition {
    /// FWP_CONDITION_FLAG_IS_LOOPBACK (match ALL_SET).
    Loopback,
    /// FWPM_CONDITION_IP_PROTOCOL == value (IPPROTO_TCP / IPPROTO_UDP).
    Protocol(u8),
    /// FWPM_CONDITION_IP_REMOTE_PORT == value.
    RemotePort(u16),
    /// FWPM_CONDITION_IP_LOCAL_PORT == value.
    LocalPort(u16),
    /// FWPM_CONDITION_IP_LOCAL_INTERFACE == the tunnel adapter's LUID.
    LocalInterface(u64),
    /// FWPM_CONDITION_IP_REMOTE_ADDRESS == the IPv4 address (host + /32
    /// mask; FWP_V4_ADDR_MASK).
    RemoteAddrV4(Ipv4Addr),
    /// FWPM_CONDITION_IP_REMOTE_ADDRESS within the IPv4 net (addr + prefix
    /// mask; FWP_V4_ADDR_MASK). Used by the inbound LAN-only permits.
    RemoteV4Net(Ipv4Addr, u8),
}

/// One filter of a block plan, inspectable by tests.
#[derive(Debug)]
struct FilterSpec {
    name: &'static str,
    description: &'static str,
    /// WFP layer the filter is installed on (ALE CONNECT_V4 / RECV_ACCEPT_V4
    /// for the ALE plans, OUTBOUND_TRANSPORT_V4/V6 for the per-packet
    /// transport plan).
    layer: GUID,
    action: FWP_ACTION_TYPE,
    weight: u64,
    conditions: Vec<Condition>,
}

/// WFP engine operations for a filter plan (DNS block, IPv4 kill switch,
/// per-attempt permits). Production uses the Win32 wrappers; tests
/// substitute stubs that record calls (same seam style as routes.rs's
/// CoveringRouteOps/WatchdogOps) so no real WFP engine is touched in unit
/// tests.
#[derive(Clone, Copy)]
pub struct FilterEngineOps {
    open: fn() -> Result<HANDLE>,
    /// Adds the filter and returns the id assigned by the filter engine
    /// (the ids feed the RVPN_WFP_WATCH_IDS diagnostic poll).
    add: fn(HANDLE, &FilterSpec) -> Result<u64>,
    close: fn(HANDLE),
}

/// Production operations: dynamic-session engine, FwpmFilterAdd0,
/// FwpmEngineClose0.
pub const WIN32_DNS_OPS: FilterEngineOps = FilterEngineOps {
    open: open_dns_engine,
    add: add_filter_from_spec,
    close: close_engine,
};

/// Guard holding a filter-engine handle (DNS block, IPv4 kill switch or a
/// per-attempt permit). Dropping closes the handle; because the session is
/// dynamic every filter of that plan is removed at that moment (and process
/// death has the same effect).
pub struct FilterGuard {
    engine: HANDLE,
    ops: FilterEngineOps,
    filter_count: usize,
    /// Ids the filter engine assigned to this plan's filters, in install
    /// order; the RVPN_WFP_WATCH_IDS diagnostic polls them.
    filter_ids: Vec<u64>,
}

impl Drop for FilterGuard {
    fn drop(&mut self) {
        (self.ops.close)(self.engine);
        info!(
            "WFP filter session closed, {} dynamic filters gone",
            self.filter_count
        );
    }
}

/// Install the DNS leak block. `tunnel_luid` is the wintun adapter's
/// NET_LUID value; DNS to port 53/853 through it is permitted while every
/// other interface is blocked. LAN name resolution (LLMNR/mDNS/NetBIOS)
/// is blocked on every interface except loopback.
///
/// This is the whole plan in one guard. The reconnect-safe split main.rs
/// uses is [`block_off_tunnel_dns`] (session-lifetime blocks) plus
/// [`permit_tunnel_dns`] (per-attempt permit for the current adapter's
/// LUID); see the module docs.
pub fn block_dns(tunnel_luid: u64) -> Result<FilterGuard> {
    block_dns_with_ops(tunnel_luid, WIN32_DNS_OPS)
}

fn block_dns_with_ops(tunnel_luid: u64, ops: FilterEngineOps) -> Result<FilterGuard> {
    install_plan(dns_filter_plan(tunnel_luid), ops)
}

/// Install the session-lifetime DNS leak blocks: the loopback permit, the
/// off-tunnel DNS blocks and the LAN name-resolution blocks — everything
/// that has no per-adapter LUID dependency. Held across reconnects; see
/// [`LeakBlocks`].
pub fn block_off_tunnel_dns() -> Result<FilterGuard> {
    block_off_tunnel_dns_with_ops(WIN32_DNS_OPS)
}

fn block_off_tunnel_dns_with_ops(ops: FilterEngineOps) -> Result<FilterGuard> {
    install_plan(dns_block_filter_plan(), ops)
}

/// Install the per-attempt tunnel permit: DNS to port 53/853 through the
/// wintun adapter identified by `tunnel_luid` is permitted at a weight
/// above the session blocks. Each retry creates a fresh adapter with a new
/// LUID, so this is installed per attempt and dropped with the attempt —
/// while no permit exists the session blocks keep DNS off every interface
/// (fail closed).
pub fn permit_tunnel_dns(tunnel_luid: u64) -> Result<FilterGuard> {
    permit_tunnel_dns_with_ops(tunnel_luid, WIN32_DNS_PERMIT_OPS)
}

fn permit_tunnel_dns_with_ops(tunnel_luid: u64, ops: FilterEngineOps) -> Result<FilterGuard> {
    install_plan(dns_tunnel_permit_plan(tunnel_luid), ops)
}

fn install_plan(plan: Vec<FilterSpec>, ops: FilterEngineOps) -> Result<FilterGuard> {
    let engine = (ops.open)()?;
    let filter_count = plan.len();
    let mut filter_ids = Vec::with_capacity(filter_count);
    for filter in &plan {
        match (ops.add)(engine, filter) {
            Ok(id) => filter_ids.push(id),
            Err(e) => {
                // Partial install must not stay behind: closing the dynamic
                // session removes whatever was added.
                (ops.close)(engine);
                return Err(e);
            }
        }
    }
    Ok(FilterGuard {
        engine,
        ops,
        filter_count,
        filter_ids,
    })
}

/// Session-lifetime leak-protection blocks: the IPv6 fail-fast block, the
/// off-tunnel DNS / LAN name-resolution blocks, the per-packet transport
/// DNS block, the IPv4 kill switch and the inbound LAN-only accepts, held
/// across every reconnect attempt of a connection session. Installed on
/// the first attempt that reaches network setup and removed only when the
/// session is torn down (explicit Disconnect); dropping them between
/// attempts would open a leak window where traffic escapes over the
/// physical adapter unprotected. The per-adapter permits are separate
/// ([`permit_tunnel_dns`], [`permit_tunnel_dns_transport`],
/// [`permit_tunnel_ipv4`]): each retry creates a fresh adapter with a new
/// LUID, so they are reinstalled per attempt and dropped with the attempt —
/// traffic fails closed while no tunnel exists.
pub struct LeakBlocks {
    _v6: Ipv6BlockGuard,
    _dns: FilterGuard,
    _dns_transport: FilterGuard,
    _v4: FilterGuard,
    _inbound: FilterGuard,
}

/// Operations behind the four block engines, injectable for tests (same
/// seam style as [`Ipv6BlockOps`]/[`FilterEngineOps`]).
#[derive(Clone, Copy)]
pub struct LeakBlockOps {
    pub v6: Ipv6BlockOps,
    pub dns: FilterEngineOps,
    pub dns_transport: FilterEngineOps,
    pub v4: FilterEngineOps,
    pub inbound: FilterEngineOps,
}

/// Production operations: the dynamic-session IPv6, DNS, transport DNS,
/// IPv4 block and inbound accept engines.
pub const WIN32_LEAK_OPS: LeakBlockOps = LeakBlockOps {
    v6: WIN32_IPV6_OPS,
    dns: WIN32_DNS_OPS,
    dns_transport: WIN32_DNS_TRANSPORT_OPS,
    v4: WIN32_IPV4_OPS,
    inbound: WIN32_INBOUND_V4_OPS,
};

/// Install the session-lifetime leak-protection blocks. `server_ip` and
/// `server_port` pin the IPv4 kill switch's server permit: exactly that
/// address+port stays reachable off-tunnel so the tunnel can (re)connect
/// while everything else is blocked. Requires no special privileges beyond
/// what the client already runs with (WFP filter add needs admin).
pub fn install_leak_blocks(server_ip: Ipv4Addr, server_port: u16) -> Result<LeakBlocks> {
    install_leak_blocks_with_ops(server_ip, server_port, WIN32_LEAK_OPS)
}

fn install_leak_blocks_with_ops(
    server_ip: Ipv4Addr,
    server_port: u16,
    ops: LeakBlockOps,
) -> Result<LeakBlocks> {
    // Install order: v6 first, then the DNS/LAN blocks, then the transport
    // DNS block, then the IPv4 kill switch, then the inbound LAN-only
    // accepts. On a failure the earlier guards drop, closing their engines
    // and removing their filters, so a partial install never stays behind.
    let v6 = block_ipv6_with_ops(ops.v6)?;
    let dns = block_off_tunnel_dns_with_ops(ops.dns)?;
    // Debug builds only: the wfp-watch diagnostic poll is compiled out of
    // release builds, like RVPN_ROUTE_DEBUG in routes.rs.
    #[cfg(debug_assertions)]
    if std::env::var_os(WFP_WATCH_IDS_ENV).is_some() {
        spawn_dns_filter_watch(&dns.filter_ids);
    }
    let dns_transport = block_off_tunnel_dns_transport_with_ops(ops.dns_transport)?;
    let v4 = block_ipv4_kill_switch_with_ops(server_ip, server_port, ops.v4)?;
    let inbound = install_plan(inbound_v4_filter_plan(), ops.inbound)?;
    Ok(LeakBlocks {
        _v6: v6,
        _dns: dns,
        _dns_transport: dns_transport,
        _v4: v4,
        _inbound: inbound,
    })
}

/// Gate for the wfp-watch diagnostic poll (see spawn_dns_filter_watch):
/// when set, the DNS session plan's filter ids are polled via
/// FwpmFilterGetById0 every 500 ms for 120 s. Debug builds only — the poll
/// opens its own WFP engine handle, so it is compiled out of release builds
/// (same pattern as RVPN_ROUTE_DEBUG in routes.rs).
#[cfg(debug_assertions)]
const WFP_WATCH_IDS_ENV: &str = "RVPN_WFP_WATCH_IDS";

/// Diagnostic for the vanishing-filter investigation (2026-11-29 smoke
/// evidence, RVPN_WFP_WATCH_IDS): poll FwpmFilterGetById0 for every id of
/// the DNS session plan every 500 ms for 120 s and log each
/// PRESENT/NOT-FOUND transition with millisecond timestamps. The six
/// conditioned blocks vanish from enumeration ~8 s after install under the
/// client while the identical plan survives standalone in
/// wfp_dns_block_probe; the transition timestamps discriminate
/// never-committed vs deleted-later vs present-but-unenumerable, and pin the
/// death to the client's own logged activity (adapter create, DAD, routes,
/// NRPT). The poll runs on its own dynamic session holding no filters; it
/// dies with the process. Temporary diagnostic for this investigation;
/// debug builds only (gated by [`WFP_WATCH_IDS_ENV`]).
#[cfg(debug_assertions)]
fn spawn_dns_filter_watch(ids: &[u64]) {
    let ids = ids.to_vec();
    info!("wfp-watch: polling ids {:?} every 500 ms for 120 s", ids);
    std::thread::spawn(move || {
        // Own, NON-dynamic engine handle (Thomas): the instrument must never
        // share or close the handle that installed the plan, and a dynamic
        // session would add another session-bound object to the system being
        // measured. A plain (session-less) open can query any filter by id.
        let mut engine = HANDLE::default();
        let err = unsafe {
            FwpmEngineOpen0(
                None::<&windows::core::PCWSTR>,
                RPC_C_AUTHN_WINNT,
                None,
                None,
                &mut engine,
            )
        };
        if err != 0 {
            info!("wfp-watch: engine open failed rc={err:#010x}");
            return;
        }
        info!("wfp-watch: polling on own non-dynamic handle {:?}", engine);
        let start = std::time::Instant::now();
        let mut previous: Vec<Option<bool>> = vec![None; ids.len()];
        for _ in 0..240 {
            let elapsed = start.elapsed().as_secs_f64();
            for (i, id) in ids.iter().enumerate() {
                let mut out: *mut FWPM_FILTER0 = std::ptr::null_mut();
                let err = unsafe { FwpmFilterGetById0(engine, *id, &mut out) };
                let present = err == 0;
                if present {
                    let mut mem: *mut core::ffi::c_void = out.cast();
                    unsafe { FwpmFreeMemory0(&mut mem) };
                }
                if previous[i] != Some(present) {
                    info!(
                        "wfp-watch: t+{:.3}s id {} {}",
                        elapsed,
                        id,
                        if present {
                            "PRESENT".to_string()
                        } else {
                            format!("NOT-FOUND err={err:#010x}")
                        },
                    );
                    previous[i] = Some(present);
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        info!("wfp-watch: 120 s elapsed, poll ends");
        // Own handle only; the installing handle is never touched here.
        close_engine(engine);
    });
}

/// The full DNS filter set: loopback and tunnel permits at PERMIT_WEIGHT,
/// the blocks one step below at BLOCK_WEIGHT. WFP evaluates filters at a
/// layer by descending weight and the first match with a terminating action
/// (PERMIT/BLOCK) decides, so the permits always win their traffic and
/// everything else to port 53/853 is blocked. The LAN name-resolution
/// blocks carry no LocalInterface condition, so they match on every
/// interface; off the tunnel only the loopback permit outranks them. On the
/// tunnel the blanket IPv4 tunnel permit (PERMIT_WEIGHT, any port — see
/// [`ipv4_tunnel_permit_plan`]) outranks them instead, so LLMNR/mDNS/
/// NetBIOS through the tunnel is permitted and dies at the server: there is
/// no on-tunnel resolver for them. This is the union of
/// [`dns_block_filter_plan`] and [`dns_tunnel_permit_plan`]; install order
/// between the two parts is irrelevant because WFP decides by weight, not
/// insertion order.
fn dns_filter_plan(tunnel_luid: u64) -> Vec<FilterSpec> {
    let mut plan = dns_block_filter_plan();
    plan.extend(dns_tunnel_permit_plan(tunnel_luid));
    plan
}

/// The session-lifetime part of the plan: the loopback permit and every
/// block (off-tunnel DNS and LAN name resolution). Nothing here depends on
/// the per-adapter LUID, so it can be installed once and held across
/// reconnects.
fn dns_block_filter_plan() -> Vec<FilterSpec> {
    let mut plan = vec![FilterSpec {
        name: "rVPN DNS loopback permit",
        description: "Allow loopback DNS while off-tunnel DNS is blocked (local resolvers)",
        layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        action: FWP_ACTION_PERMIT,
        weight: PERMIT_WEIGHT,
        conditions: vec![Condition::Loopback],
    }];
    for (proto, port) in dns_ports() {
        plan.push(FilterSpec {
            name: "rVPN DNS block",
            description:
                "Block DNS off the tunnel: per-interface resolver queries bypass route policy",
            layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            action: FWP_ACTION_BLOCK,
            weight: BLOCK_WEIGHT,
            conditions: vec![Condition::Protocol(proto), Condition::RemotePort(port)],
        });
    }
    for (proto, port) in lan_name_resolution_ports() {
        plan.push(FilterSpec {
            name: "rVPN LAN name-resolution block",
            description:
                "Block LAN name resolution everywhere except loopback: no on-tunnel resolver",
            layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            action: FWP_ACTION_BLOCK,
            weight: BLOCK_WEIGHT,
            conditions: vec![Condition::Protocol(proto), Condition::RemotePort(port)],
        });
    }
    plan
}

/// The per-attempt part of the plan: one tunnel-LUID permit per DNS
/// (protocol, port) pair, scoped to the adapter this attempt created. A
/// reconnect creates a fresh adapter with a new LUID, so this plan is
/// installed per attempt, never held across attempts.
fn dns_tunnel_permit_plan(tunnel_luid: u64) -> Vec<FilterSpec> {
    dns_ports()
        .into_iter()
        .map(|(proto, port)| FilterSpec {
            name: "rVPN DNS tunnel permit",
            description: "Allow DNS through the wintun tunnel adapter only",
            layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            action: FWP_ACTION_PERMIT,
            weight: PERMIT_WEIGHT,
            conditions: vec![
                Condition::LocalInterface(tunnel_luid),
                Condition::Protocol(proto),
                Condition::RemotePort(port),
            ],
        })
        .collect()
}

/// (protocol, remote port) pairs the block covers: plain DNS over UDP and
/// TCP, and DNS over TLS.
fn dns_ports() -> [(u8, u16); 3] {
    [
        (IPPROTO_UDP.0 as u8, 53),
        (IPPROTO_TCP.0 as u8, 53),
        (IPPROTO_TCP.0 as u8, 853),
    ]
}

/// (protocol, remote port) pairs for LAN name resolution, blocked off the
/// tunnel except loopback: LLMNR, mDNS and NetBIOS name service. Unlike DNS
/// there is no on-tunnel resolver for these, so they get no DNS-style tunnel
/// permit — on the tunnel the blanket IPv4 tunnel permit carries them (they
/// die at the server); off the tunnel the loopback permit above is their
/// only carve-out.
fn lan_name_resolution_ports() -> [(u8, u16); 3] {
    [
        (IPPROTO_UDP.0 as u8, 5355),
        (IPPROTO_UDP.0 as u8, 5353),
        (IPPROTO_UDP.0 as u8, 137),
    ]
}

fn open_dns_engine() -> Result<HANDLE> {
    open_dynamic_session(
        "rVPN DNS block",
        "Dynamic session: DNS leak filters die with the client process",
    )
}

fn open_dns_permit_engine() -> Result<HANDLE> {
    open_dynamic_session(
        "rVPN DNS tunnel permit",
        "Dynamic session: per-adapter DNS permit filters die with the connection attempt",
    )
}

/// Production operations for the per-attempt tunnel permit: a dynamic
/// session on its own engine handle, so closing the attempt's guard removes
/// the permit filters without touching the session blocks.
pub const WIN32_DNS_PERMIT_OPS: FilterEngineOps = FilterEngineOps {
    open: open_dns_permit_engine,
    add: add_filter_from_spec,
    close: close_engine,
};

// ---- Transport-layer DNS block (per-packet, OUTBOUND_TRANSPORT_V4/V6) ------
//
// The ALE connect layer authorizes FLOWS, not packets: once a flow is
// authorized it never consults ALE again, so when the wintun adapter
// vanishes mid-session (adapter loss at a reconnect) the resolver's
// already-established DNS flows to the tunnel DNS servers keep sending, and
// with the adapter gone the packets leave over the physical adapter —
// observed in the e743c42 smoke, where established queries escaped out
// Wi-Fi to the tunnel DNS servers milliseconds after adapter loss, answers
// included. The transport layer evaluates EVERY outbound packet regardless
// of flow state, so a block here closes the escape: UDP/TCP 53 is blocked
// per packet on every interface, with loopback permitted for local
// resolvers and the per-attempt tunnel-LUID permit above the block — the
// same permit-beats-block pattern as the ALE plan, one layer down.
//
// Scope is exactly DNS port 53: DoT 853 and the LAN name-resolution ports
// stay ALE-only (no established-flow escape of those has been observed;
// covering them here is a one-line extension of [`transport_dns_ports`]
// if that changes). IPv6 gets the same treatment as IPv4: the ALE v6
// blanket block has the identical established-flow gap.
//
// Like the ALE plans, the block half is session-lifetime (no LUID
// dependency, held across reconnects via [`LeakBlocks`]) and the permit
// half is per-attempt (pinned to the attempt's adapter LUID, dropped with
// the attempt — while no permit exists the blocks keep DNS packets off
// every interface, fail closed).

/// The transport layers the per-packet DNS block is installed on: v4 and
/// v6 outbound transport, where every packet is evaluated.
const TRANSPORT_DNS_LAYERS: [GUID; 2] = [
    FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
];

fn open_dns_transport_engine() -> Result<HANDLE> {
    open_dynamic_session(
        "rVPN DNS transport block",
        "Dynamic session: per-packet DNS leak filters die with the client process",
    )
}

fn open_dns_transport_permit_engine() -> Result<HANDLE> {
    open_dynamic_session(
        "rVPN DNS transport tunnel permit",
        "Dynamic session: per-adapter per-packet DNS permit filters die with the connection attempt",
    )
}

/// Production operations for the session-lifetime transport DNS block.
pub const WIN32_DNS_TRANSPORT_OPS: FilterEngineOps = FilterEngineOps {
    open: open_dns_transport_engine,
    add: add_filter_from_spec,
    close: close_engine,
};

/// Production operations for the per-attempt transport DNS tunnel permit
/// (mirrors [`WIN32_DNS_PERMIT_OPS`]).
pub const WIN32_DNS_TRANSPORT_PERMIT_OPS: FilterEngineOps = FilterEngineOps {
    open: open_dns_transport_permit_engine,
    add: add_filter_from_spec,
    close: close_engine,
};

/// Install the session-lifetime per-packet DNS block: outbound UDP/TCP 53
/// is blocked on every interface at the transport layer, with only the
/// loopback permit above it. Held across reconnects; see [`LeakBlocks`].
pub fn block_off_tunnel_dns_transport() -> Result<FilterGuard> {
    block_off_tunnel_dns_transport_with_ops(WIN32_DNS_TRANSPORT_OPS)
}

fn block_off_tunnel_dns_transport_with_ops(ops: FilterEngineOps) -> Result<FilterGuard> {
    install_plan(transport_dns_block_plan(), ops)
}

/// Install the per-attempt transport-layer tunnel permit: DNS packets
/// (UDP/TCP 53) through the wintun adapter identified by `tunnel_luid` are
/// permitted at a weight above the session transport block. Mirrors
/// [`permit_tunnel_dns`]: installed per attempt, dropped with it.
pub fn permit_tunnel_dns_transport(tunnel_luid: u64) -> Result<FilterGuard> {
    permit_tunnel_dns_transport_with_ops(tunnel_luid, WIN32_DNS_TRANSPORT_PERMIT_OPS)
}

fn permit_tunnel_dns_transport_with_ops(
    tunnel_luid: u64,
    ops: FilterEngineOps,
) -> Result<FilterGuard> {
    install_plan(transport_dns_permit_plan(tunnel_luid), ops)
}

/// (protocol, remote port) pairs the per-packet block covers: plain DNS
/// over UDP and TCP. DoT 853 is deliberately not here — see the section
/// comment.
fn transport_dns_ports() -> [(u8, u16); 2] {
    [(IPPROTO_UDP.0 as u8, 53), (IPPROTO_TCP.0 as u8, 53)]
}

/// The session-lifetime transport plan: on each transport layer, the
/// loopback permit at PERMIT_WEIGHT and one block per DNS (protocol, port)
/// pair at BLOCK_WEIGHT. No filter is adapter-scoped, so the plan can be
/// installed once and held across reconnects.
fn transport_dns_block_plan() -> Vec<FilterSpec> {
    let mut plan = Vec::new();
    for layer in TRANSPORT_DNS_LAYERS {
        plan.push(FilterSpec {
            name: "rVPN DNS transport loopback permit",
            description: "Allow loopback DNS packets while off-tunnel DNS is blocked per packet",
            layer,
            action: FWP_ACTION_PERMIT,
            weight: PERMIT_WEIGHT,
            conditions: vec![Condition::Loopback],
        });
        for (proto, port) in transport_dns_ports() {
            plan.push(FilterSpec {
                name: "rVPN DNS transport block",
                description:
                    "Block DNS packets off the tunnel per packet: ALE authorizes flows, so established resolver flows outlive the adapter",
                layer,
                action: FWP_ACTION_BLOCK,
                weight: BLOCK_WEIGHT,
                conditions: vec![Condition::Protocol(proto), Condition::RemotePort(port)],
            });
        }
    }
    plan
}

/// The per-attempt transport plan: on each transport layer, one tunnel-LUID
/// permit per DNS (protocol, port) pair, scoped to the adapter this attempt
/// created. Installed per attempt, never held across attempts.
fn transport_dns_permit_plan(tunnel_luid: u64) -> Vec<FilterSpec> {
    let mut plan = Vec::new();
    for layer in TRANSPORT_DNS_LAYERS {
        for (proto, port) in transport_dns_ports() {
            plan.push(FilterSpec {
                name: "rVPN DNS transport tunnel permit",
                description: "Allow DNS packets through the wintun tunnel adapter only (per packet)",
                layer,
                action: FWP_ACTION_PERMIT,
                weight: PERMIT_WEIGHT,
                conditions: vec![
                    Condition::LocalInterface(tunnel_luid),
                    Condition::Protocol(proto),
                    Condition::RemotePort(port),
                ],
            });
        }
    }
    plan
}

// ---- IPv4 kill switch (outbound IPv4 blocked except tunnel, server, -----
// ---- loopback and DHCP) --------------------------------------------------
//
// The covering /1 routes are rolled back between reconnect attempts, so
// without a block every ordinary IPv4 connection (web, apps) would leave
// over the physical adapter in the reconnect window. The kill switch is the
// fail-closed half of the session blocks: on the ALE connect layer it
// blocks ALL outbound IPv4, with exactly four permit classes above it:
//
//   (a) a per-attempt permit scoped to THIS attempt's wintun LUID
//       ([`permit_tunnel_ipv4`], mirroring [`permit_tunnel_dns`]) — each
//       retry creates a fresh adapter with a new LUID, so it is installed
//       per attempt and dropped with it; while no permit exists even
//       tunnel-bound traffic stays blocked;
//   (b) the VPN server's IP+port only, so the tunnel can (re)connect
//       through the physical adapter while nothing else can leave;
//   (c) loopback, so local services and the localhost smoke server keep
//       working;
//   (d) DHCP only in the client's own shape (UDP, local port 68, remote
//       port 67, remote broadcast or RFC1918), so the machine keeps its
//       leased address while nothing else can abuse the port pair
//       off-tunnel.
//
// LAN access (private ranges — printers, NAS, the LAN DNS server) is
// BLOCKED by default: there is deliberately no LAN permit here. "Allow
// local network" is a later, explicit product setting, not an omission —
// when it is added it belongs exactly here as a fifth permit class gated
// by config. Like every other plan, the filters are dynamic: they die
// with the engine handle, and the handle dies with the process.

/// Production operations: dynamic-session engine, FwpmFilterAdd0,
/// FwpmEngineClose0.
pub const WIN32_IPV4_OPS: FilterEngineOps = FilterEngineOps {
    open: open_ipv4_engine,
    add: add_filter_from_spec,
    close: close_engine,
};

/// Production operations for the per-attempt IPv4 tunnel permit (mirrors
/// [`WIN32_DNS_PERMIT_OPS`]).
pub const WIN32_IPV4_PERMIT_OPS: FilterEngineOps = FilterEngineOps {
    open: open_ipv4_permit_engine,
    add: add_filter_from_spec,
    close: close_engine,
};

fn open_ipv4_engine() -> Result<HANDLE> {
    open_dynamic_session(
        "rVPN IPv4 kill switch",
        "Dynamic session: IPv4 kill-switch filters die with the client process",
    )
}

fn open_ipv4_permit_engine() -> Result<HANDLE> {
    open_dynamic_session(
        "rVPN IPv4 tunnel permit",
        "Dynamic session: per-adapter IPv4 permit filters die with the connection attempt",
    )
}

/// Install the per-attempt IPv4 permit: ALL outbound IPv4 through the
/// wintun adapter identified by `tunnel_luid` is permitted at a weight
/// above the session kill switch. Each retry creates a fresh adapter with
/// a new LUID, so this is installed per attempt and dropped with the
/// attempt — while no permit exists the kill switch keeps IPv4 off every
/// interface (fail closed), including the tunnel's own, which at that
/// moment does not exist anyway.
pub fn permit_tunnel_ipv4(tunnel_luid: u64) -> Result<FilterGuard> {
    permit_tunnel_ipv4_with_ops(tunnel_luid, WIN32_IPV4_PERMIT_OPS)
}

fn permit_tunnel_ipv4_with_ops(tunnel_luid: u64, ops: FilterEngineOps) -> Result<FilterGuard> {
    install_plan(ipv4_tunnel_permit_plan(tunnel_luid), ops)
}

fn block_ipv4_kill_switch_with_ops(
    server_ip: Ipv4Addr,
    server_port: u16,
    ops: FilterEngineOps,
) -> Result<FilterGuard> {
    install_plan(ipv4_kill_switch_filter_plan(server_ip, server_port), ops)
}

/// (net, prefix) pairs the DHCP permit covers as the remote address: the
/// limited broadcast address (DHCPDISCOVER/REQUEST before the lease exists)
/// and the RFC1918 ranges (unicast renewal to the on-LAN DHCP server).
/// Anything beyond these is blocked by the kill switch.
fn dhcp_v4_nets() -> [(Ipv4Addr, u8); 4] {
    [
        (Ipv4Addr::new(255, 255, 255, 255), 32),
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
    ]
}

/// The session-lifetime IPv4 kill-switch plan: the loopback permit, the
/// DHCP permits, the server permit (exactly `server_ip`:`server_port` over
/// TCP) and the catch-all block. Nothing here depends on the per-adapter
/// LUID, so it is installed once and held across reconnects — see
/// [`LeakBlocks`]. LAN is deliberately NOT permitted (see the section
/// comment above): no private-range permit may be added here except
/// behind an explicit "allow local network" setting.
fn ipv4_kill_switch_filter_plan(server_ip: Ipv4Addr, server_port: u16) -> Vec<FilterSpec> {
    let mut plan = vec![FilterSpec {
        name: "rVPN IPv4 loopback permit",
        description: "Allow loopback IPv4 while the kill switch is active (local services)",
        layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        action: FWP_ACTION_PERMIT,
        weight: PERMIT_WEIGHT,
        conditions: vec![Condition::Loopback],
    }];
    // (d) DHCP: exactly the client's own shape — UDP, local port 68, remote
    // port 67, and only to the broadcast address or an on-LAN (RFC1918)
    // server. Anything narrower breaks lease renewal; anything wider (any
    // remote port 67/68 at any address) would let any unprivileged process
    // send UDP to `<internet host>:67` off-tunnel during a reconnect.
    for (net, prefix) in dhcp_v4_nets() {
        plan.push(FilterSpec {
            name: "rVPN DHCP permit",
            description:
                "Allow DHCP (local UDP 68 to remote 67) to broadcast/LAN only, so the machine keeps its lease",
            layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            action: FWP_ACTION_PERMIT,
            weight: PERMIT_WEIGHT,
            conditions: vec![
                Condition::Protocol(IPPROTO_UDP.0 as u8),
                Condition::LocalPort(68),
                Condition::RemotePort(67),
                Condition::RemoteV4Net(net, prefix),
            ],
        });
    }
    // (b) exactly the VPN server's IP+port, so the tunnel can (re)connect
    // through the physical adapter.
    plan.push(FilterSpec {
        name: "rVPN server permit",
        description: "Allow the VPN server's IP+port only, so the tunnel can reconnect",
        layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        action: FWP_ACTION_PERMIT,
        weight: PERMIT_WEIGHT,
        conditions: vec![
            Condition::RemoteAddrV4(server_ip),
            Condition::Protocol(IPPROTO_TCP.0 as u8),
            Condition::RemotePort(server_port),
        ],
    });
    // The catch-all: every other outbound IPv4 connection is blocked. No
    // conditions — it matches everything not already permitted above.
    plan.push(FilterSpec {
        name: "rVPN IPv4 kill switch",
        description: "Block all outbound IPv4 except tunnel, server, loopback and DHCP (LAN blocked by default)",
        layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        action: FWP_ACTION_BLOCK,
        weight: BLOCK_WEIGHT,
        conditions: vec![],
    });
    plan
}

/// The per-attempt part of the IPv4 plan (class (a)): one permit pinned to
/// the attempt's adapter LUID, at a weight above the kill switch. A
/// reconnect creates a fresh adapter with a new LUID, so this plan is
/// installed per attempt, never held across attempts.
fn ipv4_tunnel_permit_plan(tunnel_luid: u64) -> Vec<FilterSpec> {
    vec![FilterSpec {
        name: "rVPN IPv4 tunnel permit",
        description: "Allow all outbound IPv4 through the wintun tunnel adapter only",
        layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        action: FWP_ACTION_PERMIT,
        weight: PERMIT_WEIGHT,
        conditions: vec![Condition::LocalInterface(tunnel_luid)],
    }]
}

// ---- IPv4 inbound: LAN-only accepts (RECV_ACCEPT_V4) -----------------------
//
// The kill switch closes the outbound direction, but inbound accepts are a
// separate ALE layer: without filters there, any off-LAN host could open a
// connection to a listening app directly over the physical adapter while
// the tunnel is up, bypassing it (Thomas's beta item). This plan permits
// inbound only from LAN and link-local sources (RFC1918 + 169.254/16) and
// loopback, and blocks every other inbound accept. Jeremy's RDP session
// into the test box is LAN-local so it keeps working; DHCP offers come from
// the LAN router so lease renewal keeps working too. IPv6 inbound gets the
// same treatment inside the IPv6 block (a fe80::/10 permit above the block
// on RECV_ACCEPT_V6, see install_filters).
//
// Tunnel-interface exclusion (Thomas): the LAN permits are not adapter-scoped,
// and the tunnel address sits inside RFC1918 10/8 by default, so an inbound
// connection arriving OVER the tunnel from the server or a VPN peer would
// match the 10/8 LAN permit. Blocking the tunnel RANGE by address would
// depend on the client's assumed /24 and would miss peers forwarded from a
// wider pool, so instead inbound accepts arriving on the tunnel adapter
// itself are blocked by LUID at the top weight — see
// [`block_tunnel_inbound`]. The client accepts no inbound connections over
// the tunnel (its SOCKS5 listener is loopback-only), so blocking the
// interface costs nothing; return traffic of the client's own outbound
// flows is flow-established and never consults RECV_ACCEPT.
fn open_inbound_v4_engine() -> Result<HANDLE> {
    open_dynamic_session(
        "rVPN IPv4 inbound LAN-only",
        "Dynamic session: inbound accept filters die with the client process",
    )
}

/// Production operations for the inbound LAN-only plan: dynamic-session
/// engine, FwpmFilterAdd0, FwpmEngineClose0.
pub const WIN32_INBOUND_V4_OPS: FilterEngineOps = FilterEngineOps {
    open: open_inbound_v4_engine,
    add: add_filter_from_spec,
    close: close_engine,
};

/// (net, prefix) pairs whose inbound connections stay allowed while the
/// inbound block is up: RFC1918 and link-local (Thomas's list).
fn lan_v4_nets() -> [(Ipv4Addr, u8); 4] {
    [
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
    ]
}

/// The session-lifetime inbound plan: the loopback permit and the LAN /
/// link-local permits at INBOUND_PERMIT_WEIGHT, then the catch-all block
/// below them. Nothing here depends on the per-adapter LUID, so it is
/// installed once and held across reconnects, like the kill switch (see
/// [`LeakBlocks`]). The tunnel-interface exclusion above these permits is a
/// separate per-attempt plan ([`block_tunnel_inbound`]): it is pinned to the
/// attempt's adapter LUID, which is only known once the adapter exists.
fn inbound_v4_filter_plan() -> Vec<FilterSpec> {
    let mut plan = vec![FilterSpec {
        name: "rVPN IPv4 inbound loopback permit",
        description: "Allow loopback inbound while inbound IPv4 is blocked (local IPC)",
        layer: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        action: FWP_ACTION_PERMIT,
        weight: INBOUND_PERMIT_WEIGHT,
        conditions: vec![Condition::Loopback],
    }];
    for (net, prefix) in lan_v4_nets() {
        plan.push(FilterSpec {
            name: "rVPN IPv4 inbound LAN permit",
            description: "Allow inbound IPv4 from LAN and link-local sources only",
            layer: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            action: FWP_ACTION_PERMIT,
            weight: INBOUND_PERMIT_WEIGHT,
            conditions: vec![Condition::RemoteV4Net(net, prefix)],
        });
    }
    // The catch-all: every inbound accept from beyond the LAN is blocked.
    // No conditions — it matches everything not already permitted above.
    plan.push(FilterSpec {
        name: "rVPN IPv4 inbound block",
        description: "Block inbound IPv4 accepts from beyond the LAN while the tunnel is up",
        layer: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        action: FWP_ACTION_BLOCK,
        weight: INBOUND_BLOCK_WEIGHT,
        conditions: vec![],
    });
    plan
}

// ---- per-attempt inbound tunnel-interface block -----------------------------
//
// The tunnel address sits inside the 10/8 LAN permit above by default, so
// inbound accepts arriving over the tunnel from the server or other VPN
// peers would otherwise be permitted. This block outranks the LAN permits
// (INBOUND_TUNNEL_BLOCK_WEIGHT) and closes the tunnel interface itself to
// inbound accepts, conditioned on the adapter LUID — independent of the
// pool's address range, so a server or peer forwarded from a pool wider
// than the client's own prefix is covered too. It is installed per attempt
// (with the tunnel permits, because it is pinned to the attempt's adapter
// LUID) and dropped with the attempt — between attempts no tunnel adapter
// exists, so nothing can arrive over it and no hole opens.

fn open_inbound_tunnel_engine() -> Result<HANDLE> {
    open_dynamic_session(
        "rVPN IPv4 inbound tunnel block",
        "Dynamic session: per-attempt inbound tunnel-interface block dies with the connection attempt",
    )
}

/// Production operations for the per-attempt inbound tunnel-interface block
/// (mirrors [`WIN32_IPV4_PERMIT_OPS`]).
pub const WIN32_INBOUND_TUNNEL_OPS: FilterEngineOps = FilterEngineOps {
    open: open_inbound_tunnel_engine,
    add: add_filter_from_spec,
    close: close_engine,
};

/// Install the per-attempt inbound tunnel-interface block: inbound accepts
/// arriving on the wintun adapter identified by `tunnel_luid` are blocked at
/// a weight above the LAN permits. Installed per attempt and dropped with
/// it, mirroring [`permit_tunnel_ipv4`].
pub fn block_tunnel_inbound(tunnel_luid: u64) -> Result<FilterGuard> {
    block_tunnel_inbound_with_ops(tunnel_luid, WIN32_INBOUND_TUNNEL_OPS)
}

fn block_tunnel_inbound_with_ops(tunnel_luid: u64, ops: FilterEngineOps) -> Result<FilterGuard> {
    install_plan(inbound_tunnel_block_plan(tunnel_luid), ops)
}

/// The per-attempt plan: exactly one block at the top weight, conditioned on
/// the attempt's adapter LUID — every inbound accept arriving over the
/// tunnel interface, whatever its source address, is blocked.
fn inbound_tunnel_block_plan(tunnel_luid: u64) -> Vec<FilterSpec> {
    vec![FilterSpec {
        name: "rVPN IPv4 inbound tunnel block",
        description: "Block inbound accepts arriving over the tunnel: the LAN permits must not cover VPN peers",
        layer: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        action: FWP_ACTION_BLOCK,
        weight: INBOUND_TUNNEL_BLOCK_WEIGHT,
        conditions: vec![Condition::LocalInterface(tunnel_luid)],
    }]
}

/// Contiguous IPv4 prefix mask in host byte order (/0 -> 0, /32 -> MAX).
fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix.min(32))
    }
}

fn close_engine(engine: HANDLE) {
    // Logged with the handle value: if the six conditioned blocks die at the
    // moment an engine closes, the handle's dynamic session took them
    // (vanishing-filter investigation). This is the client's only call site
    // for FwpmEngineClose0; there are no FwpmFilterDelete* calls anywhere.
    info!("WFP engine close requested (handle {:?})", engine);
    unsafe {
        let _ = FwpmEngineClose0(engine);
    }
}

/// Convert a plan filter to FWPM_FILTER0 and add it. The keepers returned
/// by [`to_fwpm_conditions`] hold the values the condition pointers
/// reference (LUID boxes, addr+mask boxes) alive until FwpmFilterAdd0 has
/// copied them (FwpmFilterAdd0 is synchronous).
fn add_filter_from_spec(engine: HANDLE, filter: &FilterSpec) -> Result<u64> {
    let (mut conditions, _keepers) = to_fwpm_conditions(&filter.conditions);
    add_filter(
        engine,
        filter.layer,
        filter.name,
        filter.description,
        filter.action,
        filter.weight,
        conditions.as_mut_ptr(),
        conditions.len() as u32,
    )
}

/// Boxes backing pointer-typed condition values, kept alive until
/// FwpmFilterAdd0 has copied the filter.
struct ConditionKeepers {
    luid_boxes: Vec<Box<u64>>,
    addr_mask_boxes: Vec<Box<FWP_V4_ADDR_AND_MASK>>,
}

fn to_fwpm_conditions(conditions: &[Condition]) -> (Vec<FWPM_FILTER_CONDITION0>, ConditionKeepers) {
    let mut keepers = ConditionKeepers {
        luid_boxes: Vec::new(),
        addr_mask_boxes: Vec::new(),
    };
    let converted = conditions
        .iter()
        .map(|condition| match condition {
            Condition::Loopback => FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_FLAGS,
                matchType: FWP_MATCH_FLAGS_ALL_SET,
                conditionValue: {
                    let mut v = FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT32,
                        ..Default::default()
                    };
                    v.Anonymous.uint32 = windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_FLAG_IS_LOOPBACK;
                    v
                },
            },
            Condition::Protocol(proto) => FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: {
                    let mut v = FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        ..Default::default()
                    };
                    v.Anonymous.uint8 = *proto;
                    v
                },
            },
            Condition::RemotePort(port) => FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: {
                    let mut v = FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        ..Default::default()
                    };
                    v.Anonymous.uint16 = *port;
                    v
                },
            },
            Condition::LocalPort(port) => FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: {
                    let mut v = FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        ..Default::default()
                    };
                    v.Anonymous.uint16 = *port;
                    v
                },
            },
            Condition::RemoteAddrV4(ip) => {
                // FWP_V4_ADDR_AND_MASK takes the address in HOST byte
                // order (per the WFP documentation), which is the plain
                // big-endian reading of the dotted-quad octets.
                let mut boxed = Box::new(FWP_V4_ADDR_AND_MASK {
                    addr: u32::from_be_bytes(ip.octets()),
                    mask: u32::MAX,
                });
                let mut v = FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    ..Default::default()
                };
                v.Anonymous.v4AddrMask = &mut *boxed;
                keepers.addr_mask_boxes.push(boxed);
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: v,
                }
            }
            Condition::RemoteV4Net(net, prefix) => {
                // Same host-byte-order convention as RemoteAddrV4; the mask
                // is the contiguous prefix mask (e.g. /16 -> 0xFFFF0000).
                let mut boxed = Box::new(FWP_V4_ADDR_AND_MASK {
                    addr: u32::from_be_bytes(net.octets()),
                    mask: v4_mask(*prefix),
                });
                let mut v = FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    ..Default::default()
                };
                v.Anonymous.v4AddrMask = &mut *boxed;
                keepers.addr_mask_boxes.push(boxed);
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: v,
                }
            }
            Condition::LocalInterface(luid) => {
                let mut boxed = Box::new(*luid);
                let mut v = FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT64,
                    ..Default::default()
                };
                v.Anonymous.uint64 = &mut *boxed;
                keepers.luid_boxes.push(boxed);
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: v,
                }
            }
        })
        .collect();
    (converted, keepers)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn uint64_weight(v: u64) -> FWP_VALUE0 {
    // FWP_UINT64 weight values are passed by pointer; the pointer must
    // outlive FwpmFilterAdd0, so leak one small box per filter.
    let mut value = FWP_VALUE0 {
        r#type: FWP_UINT64,
        ..Default::default()
    };
    value.Anonymous.uint64 = Box::leak(Box::new(v));
    value
}

fn check(err: u32, op: &str) -> Result<()> {
    if err == 0 {
        Ok(())
    } else {
        bail!("{op} failed: {}", windows::core::Error::from_win32())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// Pin the fail-closed contract: with no server v6 lease the block must
    /// sit above nothing but the loopback permit.
    #[test]
    fn permit_outweighs_block() {
        assert!(PERMIT_WEIGHT > BLOCK_WEIGHT);
    }

    /// The block must cover both directions or inbound v6 could still reach
    /// listening apps directly.
    #[test]
    fn block_covers_both_directions() {
        assert_eq!(BLOCK_LAYERS.len(), 2);
        assert!(BLOCK_LAYERS.contains(&FWPM_LAYER_ALE_AUTH_CONNECT_V6));
        assert!(BLOCK_LAYERS.contains(&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6));
    }

    // ---- DNS block ---------------------------------------------------------

    const TEST_TUNNEL_LUID: u64 = 0x5eed_5eed_5eed_5eed;

    /// The block must cover every channel name resolution can escape on:
    /// plain DNS over UDP and TCP, DNS over TLS (853), and the LAN
    /// name-resolution protocols LLMNR (UDP 5355), mDNS (UDP 5353) and
    /// NetBIOS name service (UDP 137).
    #[test]
    fn blocks_cover_dns_and_lan_name_resolution_ports() {
        let plan = dns_filter_plan(TEST_TUNNEL_LUID);
        let blocks: Vec<&FilterSpec> = plan
            .iter()
            .filter(|f| f.action == FWP_ACTION_BLOCK)
            .collect();
        let mut covered: Vec<(u8, u16)> = blocks
            .iter()
            .map(|f| {
                let proto = f
                    .conditions
                    .iter()
                    .find_map(|c| match c {
                        Condition::Protocol(p) => Some(*p),
                        _ => None,
                    })
                    .expect("block has a protocol condition");
                let port = f
                    .conditions
                    .iter()
                    .find_map(|c| match c {
                        Condition::RemotePort(p) => Some(*p),
                        _ => None,
                    })
                    .expect("block has a remote-port condition");
                (proto, port)
            })
            .collect();
        covered.sort();
        assert_eq!(
            covered,
            vec![
                (6, 53),
                (6, 853),
                (17, 53),
                (17, 137),
                (17, 5353),
                (17, 5355)
            ],
            "blocks must cover TCP 53, TCP 853, UDP 53, UDP 137, UDP 5353 and UDP 5355"
        );
        // No block may be scoped to an interface: it must apply everywhere,
        // the tunnel being carved out by the higher-weight permit where one
        // exists (DNS only).
        for block in blocks {
            assert!(
                !block
                    .conditions
                    .iter()
                    .any(|c| matches!(c, Condition::LocalInterface(_))),
                "block must not be interface-scoped"
            );
        }
    }

    /// Unlike DNS, LAN name resolution gets no tunnel-LUID permit — there
    /// is no on-tunnel resolver — so each LAN port has exactly one block at
    /// BLOCK_WEIGHT and no port-scoped permit; the shared loopback permit
    /// is the only carve-out covering them.
    #[test]
    fn lan_name_blocks_have_no_tunnel_carveout() {
        let plan = dns_filter_plan(TEST_TUNNEL_LUID);
        let lan_ports: Vec<u16> = lan_name_resolution_ports()
            .iter()
            .map(|(_, port)| *port)
            .collect();
        for port in &lan_ports {
            let blocks: Vec<&FilterSpec> = plan
                .iter()
                .filter(|f| {
                    f.action == FWP_ACTION_BLOCK
                        && f.conditions.contains(&Condition::RemotePort(*port))
                })
                .collect();
            assert_eq!(blocks.len(), 1, "LAN port {port} has exactly one block");
            assert_eq!(blocks[0].weight, BLOCK_WEIGHT);
        }
        let lan_permits = plan.iter().filter(|f| {
            f.action == FWP_ACTION_PERMIT
                && f.conditions
                    .iter()
                    .any(|c| matches!(c, Condition::RemotePort(p) if lan_ports.contains(p)))
        });
        assert_eq!(lan_permits.count(), 0, "no permit may be LAN-port-scoped");
    }

    /// The tunnel permit must outrank the block so DNS through the wintun
    /// adapter keeps working; WFP decides by descending weight, first
    /// terminating match wins.
    #[test]
    fn dns_tunnel_permit_outranks_block() {
        let plan = dns_filter_plan(TEST_TUNNEL_LUID);
        let permit_weight = plan
            .iter()
            .filter(|f| {
                f.action == FWP_ACTION_PERMIT
                    && f.conditions
                        .iter()
                        .any(|c| matches!(c, Condition::LocalInterface(_)))
            })
            .map(|f| f.weight)
            .min()
            .expect("plan has tunnel permits");
        let block_weight = plan
            .iter()
            .filter(|f| f.action == FWP_ACTION_BLOCK)
            .map(|f| f.weight)
            .max()
            .expect("plan has blocks");
        assert!(permit_weight > block_weight);

        // One tunnel permit per (protocol, port), each pinned to the tunnel
        // LUID and its (proto, port) pair.
        let tunnel_permits: Vec<&FilterSpec> = plan
            .iter()
            .filter(|f| {
                f.action == FWP_ACTION_PERMIT
                    && f.conditions
                        .iter()
                        .any(|c| *c == Condition::LocalInterface(TEST_TUNNEL_LUID))
            })
            .collect();
        assert_eq!(tunnel_permits.len(), dns_ports().len());
    }

    /// Local resolvers listening on loopback must keep working while
    /// off-tunnel DNS is blocked.
    #[test]
    fn dns_loopback_permit_present() {
        let plan = dns_filter_plan(TEST_TUNNEL_LUID);
        let permit = plan
            .iter()
            .find(|f| f.action == FWP_ACTION_PERMIT && f.conditions.contains(&Condition::Loopback))
            .expect("plan has a loopback permit");
        assert!(permit.weight > BLOCK_WEIGHT);
    }

    // fn-pointer stubs cannot capture state, so the call log lives in
    // statics. The lifecycle tests serialize on TEST_LOCK.
    static DNS_ADDED: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static DNS_CLOSED: AtomicUsize = AtomicUsize::new(0);
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn stub_open() -> Result<HANDLE> {
        Ok(HANDLE(0xdead_beefusize as *mut core::ffi::c_void))
    }

    fn stub_add(_engine: HANDLE, filter: &FilterSpec) -> Result<u64> {
        let mut added = DNS_ADDED.lock().unwrap();
        added.push(filter.name.to_string());
        Ok(added.len() as u64)
    }

    fn stub_fail_on_third(_engine: HANDLE, filter: &FilterSpec) -> Result<u64> {
        let mut added = DNS_ADDED.lock().unwrap();
        if added.len() == 2 {
            bail!("injected WFP failure");
        }
        added.push(filter.name.to_string());
        Ok(added.len() as u64)
    }

    fn stub_close(_engine: HANDLE) {
        DNS_CLOSED.fetch_add(1, Ordering::SeqCst);
    }

    fn dns_test_ops(add: fn(HANDLE, &FilterSpec) -> Result<u64>) -> FilterEngineOps {
        FilterEngineOps {
            open: stub_open,
            add,
            close: stub_close,
        }
    }

    /// The whole plan installs through the seam and the guard's drop closes
    /// the engine exactly once — with a dynamic session that removes every
    /// DNS filter, so the filters can never outlive the client.
    #[test]
    fn dns_guard_drop_removes_all_filters() {
        let _lock = TEST_LOCK.lock().unwrap();
        DNS_ADDED.lock().unwrap().clear();
        DNS_CLOSED.store(0, Ordering::SeqCst);
        let expected = dns_filter_plan(TEST_TUNNEL_LUID).len();
        {
            let guard = block_dns_with_ops(TEST_TUNNEL_LUID, dns_test_ops(stub_add))
                .expect("dns block installs");
            let names = DNS_ADDED.lock().unwrap();
            assert_eq!(names.len(), expected);
            // The LAN name-resolution blocks install through the seam too,
            // one per LAN port.
            assert_eq!(
                names
                    .iter()
                    .filter(|n| n.as_str() == "rVPN LAN name-resolution block")
                    .count(),
                lan_name_resolution_ports().len()
            );
            drop(guard);
        }
        assert_eq!(DNS_CLOSED.load(Ordering::SeqCst), 1);
    }

    /// A failed filter add must leave nothing behind: the engine is closed
    /// (removing the filters that did install) and no guard is handed out.
    #[test]
    fn dns_install_failure_cleans_up() {
        let _lock = TEST_LOCK.lock().unwrap();
        DNS_ADDED.lock().unwrap().clear();
        DNS_CLOSED.store(0, Ordering::SeqCst);
        let result = block_dns_with_ops(TEST_TUNNEL_LUID, dns_test_ops(stub_fail_on_third));
        assert!(result.is_err());
        assert_eq!(DNS_CLOSED.load(Ordering::SeqCst), 1);
    }

    // ---- session blocks vs per-attempt permit (reconnect lifetime) ---------

    static SESSION_DNS_CLOSED: AtomicUsize = AtomicUsize::new(0);
    static PERMIT_DNS_CLOSED: AtomicUsize = AtomicUsize::new(0);

    fn stub_session_close(_engine: HANDLE) {
        SESSION_DNS_CLOSED.fetch_add(1, Ordering::SeqCst);
    }

    fn stub_permit_close(_engine: HANDLE) {
        PERMIT_DNS_CLOSED.fetch_add(1, Ordering::SeqCst);
    }

    fn dns_test_ops_with_close(
        add: fn(HANDLE, &FilterSpec) -> Result<u64>,
        close: fn(HANDLE),
    ) -> FilterEngineOps {
        FilterEngineOps {
            open: stub_open,
            add,
            close,
        }
    }

    /// The session block plan must carry no tunnel-LUID condition: it is
    /// installed once and held across reconnects, and each reconnect creates
    /// a fresh adapter with a new LUID, so an adapter-scoped filter in it
    /// would go stale. It still carries the loopback permit and every block.
    #[test]
    fn session_block_plan_has_no_tunnel_permit() {
        let plan = dns_block_filter_plan();
        assert!(
            plan.iter().all(|f| !f
                .conditions
                .iter()
                .any(|c| matches!(c, Condition::LocalInterface(_)))),
            "no session filter may be scoped to an adapter LUID"
        );
        assert_eq!(
            plan.iter()
                .filter(|f| f.action == FWP_ACTION_PERMIT
                    && f.conditions.contains(&Condition::Loopback))
                .count(),
            1,
            "exactly the loopback permit survives"
        );
        assert_eq!(
            plan.iter().filter(|f| f.action == FWP_ACTION_BLOCK).count(),
            dns_ports().len() + lan_name_resolution_ports().len(),
            "every DNS and LAN-name block is in the session plan"
        );
    }

    /// The per-attempt permit plan is exactly one tunnel permit per DNS
    /// (protocol, port) pair, pinned to the attempt's adapter LUID; the full
    /// plan is the union of the session blocks and the permit.
    #[test]
    fn tunnel_permit_plan_is_scoped_to_the_attempt_luid() {
        let permits = dns_tunnel_permit_plan(TEST_TUNNEL_LUID);
        assert_eq!(permits.len(), dns_ports().len());
        for permit in &permits {
            assert!(permit.action == FWP_ACTION_PERMIT);
            assert!(permit
                .conditions
                .contains(&Condition::LocalInterface(TEST_TUNNEL_LUID)));
        }
        assert_eq!(
            dns_filter_plan(TEST_TUNNEL_LUID).len(),
            dns_block_filter_plan().len() + permits.len(),
            "the full plan is the union of session blocks and the permit"
        );
    }

    // ---- transport-layer per-packet DNS block --------------------------------

    /// The transport block must sit on BOTH outbound transport layers (v4
    /// and v6): it is the per-packet backstop for established flows, which
    /// never re-hit the ALE layers.
    #[test]
    fn transport_block_covers_both_transport_layers() {
        let plan = transport_dns_block_plan();
        for layer in TRANSPORT_DNS_LAYERS {
            let blocks: Vec<&FilterSpec> = plan
                .iter()
                .filter(|f| f.action == FWP_ACTION_BLOCK && f.layer == layer)
                .collect();
            assert_eq!(
                blocks.len(),
                transport_dns_ports().len(),
                "one block per DNS (protocol, port) pair on each transport layer"
            );
            // Exactly {UDP 53, TCP 53}: a regression to UDP twice (or a
            // missing protocol condition) must fail here, not pass on a
            // port-only count.
            let mut covered: Vec<(u8, u16)> = blocks
                .iter()
                .map(|f| {
                    let proto = f
                        .conditions
                        .iter()
                        .find_map(|c| match c {
                            Condition::Protocol(p) => Some(*p),
                            _ => None,
                        })
                        .expect("transport block has a protocol condition");
                    let port = f
                        .conditions
                        .iter()
                        .find_map(|c| match c {
                            Condition::RemotePort(p) => Some(*p),
                            _ => None,
                        })
                        .expect("transport block has a remote-port condition");
                    (proto, port)
                })
                .collect();
            covered.sort();
            assert_eq!(
                covered,
                vec![(IPPROTO_TCP.0 as u8, 53), (IPPROTO_UDP.0 as u8, 53)],
                "transport blocks cover exactly TCP 53 and UDP 53"
            );
            for block in blocks {
                assert!(
                    !block
                        .conditions
                        .iter()
                        .any(|c| matches!(c, Condition::LocalInterface(_))),
                    "session transport block must not be adapter-scoped"
                );
                assert_eq!(block.weight, BLOCK_WEIGHT);
            }
            // Loopback stays permitted per packet on each layer, above the
            // blocks, so local resolvers keep working.
            let loopback = plan
                .iter()
                .find(|f| {
                    f.layer == layer
                        && f.action == FWP_ACTION_PERMIT
                        && f.conditions == vec![Condition::Loopback]
                })
                .expect("each transport layer has a loopback permit");
            assert!(loopback.weight > BLOCK_WEIGHT);
        }
    }

    /// The per-attempt transport permit mirrors the ALE permit: one permit
    /// per transport layer per DNS (protocol, port) pair, pinned to the
    /// attempt's adapter LUID, at a weight above the transport block.
    #[test]
    fn transport_permit_outranks_block_and_is_attempt_scoped() {
        let permits = transport_dns_permit_plan(TEST_TUNNEL_LUID);
        assert_eq!(
            permits.len(),
            TRANSPORT_DNS_LAYERS.len() * transport_dns_ports().len()
        );
        for permit in &permits {
            assert_eq!(permit.action, FWP_ACTION_PERMIT);
            assert!(permit.weight > BLOCK_WEIGHT);
            assert!(permit
                .conditions
                .contains(&Condition::LocalInterface(TEST_TUNNEL_LUID)));
            assert!(permit.conditions.contains(&Condition::RemotePort(53)));
        }
        // Every permit sits on a transport layer, never on an ALE layer:
        // the per-packet block can only be outranked at its own layer.
        for permit in &permits {
            assert!(TRANSPORT_DNS_LAYERS.contains(&permit.layer));
        }
    }

    /// The session transport block installs and drops through the seam like
    /// every other plan: all filters install on one engine, and the guard's
    /// drop closes it exactly once.
    #[test]
    fn transport_guard_drop_removes_all_filters() {
        let _lock = TEST_LOCK.lock().unwrap();
        DNS_ADDED.lock().unwrap().clear();
        DNS_CLOSED.store(0, Ordering::SeqCst);
        let expected = transport_dns_block_plan().len();
        {
            let guard = block_off_tunnel_dns_transport_with_ops(dns_test_ops(stub_add))
                .expect("transport dns block installs");
            assert_eq!(DNS_ADDED.lock().unwrap().len(), expected);
            drop(guard);
        }
        assert_eq!(DNS_CLOSED.load(Ordering::SeqCst), 1);
    }

    static SESSION_IPV4_CLOSED: AtomicUsize = AtomicUsize::new(0);
    static PERMIT_IPV4_CLOSED: AtomicUsize = AtomicUsize::new(0);
    static PERMIT_DNS_TRANSPORT_CLOSED: AtomicUsize = AtomicUsize::new(0);
    static INBOUND_CLOSED: AtomicUsize = AtomicUsize::new(0);

    fn stub_session_ipv4_close(_engine: HANDLE) {
        SESSION_IPV4_CLOSED.fetch_add(1, Ordering::SeqCst);
    }

    fn stub_permit_ipv4_close(_engine: HANDLE) {
        PERMIT_IPV4_CLOSED.fetch_add(1, Ordering::SeqCst);
    }

    fn stub_permit_dns_transport_close(_engine: HANDLE) {
        PERMIT_DNS_TRANSPORT_CLOSED.fetch_add(1, Ordering::SeqCst);
    }

    fn stub_inbound_close(_engine: HANDLE) {
        INBOUND_CLOSED.fetch_add(1, Ordering::SeqCst);
    }

    static SESSION_DNS_TRANSPORT_CLOSED: AtomicUsize = AtomicUsize::new(0);

    fn stub_session_dns_transport_close(_engine: HANDLE) {
        SESSION_DNS_TRANSPORT_CLOSED.fetch_add(1, Ordering::SeqCst);
    }

    const TEST_SERVER_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
    const TEST_SERVER_PORT: u16 = 443;

    /// Simulate a full reconnect cycle through the seams: the session blocks
    /// install exactly once and are never closed between attempts; each
    /// attempt's tunnel permits (DNS and IPv4, both pinned to that attempt's
    /// new LUID) install for the attempt and close with it; only the
    /// explicit disconnect (dropping the session blocks) closes the block
    /// engines — exactly once each.
    #[test]
    fn session_blocks_persist_across_reconnect_until_disconnect() {
        let _lock = TEST_LOCK.lock().unwrap();
        IPV6_INSTALLED.store(0, Ordering::SeqCst);
        IPV6_CLOSED.store(0, Ordering::SeqCst);
        SESSION_DNS_CLOSED.store(0, Ordering::SeqCst);
        SESSION_DNS_TRANSPORT_CLOSED.store(0, Ordering::SeqCst);
        PERMIT_DNS_CLOSED.store(0, Ordering::SeqCst);
        PERMIT_DNS_TRANSPORT_CLOSED.store(0, Ordering::SeqCst);
        SESSION_IPV4_CLOSED.store(0, Ordering::SeqCst);
        PERMIT_IPV4_CLOSED.store(0, Ordering::SeqCst);
        INBOUND_CLOSED.store(0, Ordering::SeqCst);
        DNS_ADDED.lock().unwrap().clear();

        let leak_ops = LeakBlockOps {
            v6: ipv6_test_ops(stub_ipv6_install_ok),
            dns: dns_test_ops_with_close(stub_add, stub_session_close),
            dns_transport: dns_test_ops_with_close(stub_add, stub_session_dns_transport_close),
            v4: dns_test_ops_with_close(stub_add, stub_session_ipv4_close),
            inbound: dns_test_ops_with_close(stub_add, stub_inbound_close),
        };
        let dns_permit_ops = dns_test_ops_with_close(stub_add, stub_permit_close);
        let dns_transport_permit_ops =
            dns_test_ops_with_close(stub_add, stub_permit_dns_transport_close);
        let ipv4_permit_ops = dns_test_ops_with_close(stub_add, stub_permit_ipv4_close);

        let blocks = install_leak_blocks_with_ops(TEST_SERVER_IP, TEST_SERVER_PORT, leak_ops)
            .expect("session blocks install");
        assert_eq!(
            IPV6_INSTALLED.load(Ordering::SeqCst),
            1,
            "the IPv6 block installs exactly once per session"
        );

        // Attempt 1: the permits cover this attempt's adapter; when the
        // attempt ends they are dropped with it...
        let dns_permit1 =
            permit_tunnel_dns_with_ops(0xaaaa_aaaa, dns_permit_ops).expect("attempt-1 DNS permit");
        let dns_transport_permit1 =
            permit_tunnel_dns_transport_with_ops(0xaaaa_aaaa, dns_transport_permit_ops)
                .expect("attempt-1 transport DNS permit");
        let ipv4_permit1 = permit_tunnel_ipv4_with_ops(0xaaaa_aaaa, ipv4_permit_ops)
            .expect("attempt-1 IPv4 permit");
        drop(ipv4_permit1);
        drop(dns_transport_permit1);
        drop(dns_permit1);
        assert_eq!(PERMIT_DNS_CLOSED.load(Ordering::SeqCst), 1);
        assert_eq!(PERMIT_DNS_TRANSPORT_CLOSED.load(Ordering::SeqCst), 1);
        assert_eq!(PERMIT_IPV4_CLOSED.load(Ordering::SeqCst), 1);
        // ...but the session blocks must be untouched across the reconnect.
        assert_eq!(IPV6_CLOSED.load(Ordering::SeqCst), 0);
        assert_eq!(SESSION_DNS_CLOSED.load(Ordering::SeqCst), 0);
        assert_eq!(SESSION_DNS_TRANSPORT_CLOSED.load(Ordering::SeqCst), 0);
        assert_eq!(SESSION_IPV4_CLOSED.load(Ordering::SeqCst), 0);

        // Attempt 2: a fresh adapter with a new LUID gets its own permits;
        // the session blocks are still not reinstalled or removed.
        let dns_permit2 =
            permit_tunnel_dns_with_ops(0xbbbb_bbbb, dns_permit_ops).expect("attempt-2 DNS permit");
        let dns_transport_permit2 =
            permit_tunnel_dns_transport_with_ops(0xbbbb_bbbb, dns_transport_permit_ops)
                .expect("attempt-2 transport DNS permit");
        let ipv4_permit2 = permit_tunnel_ipv4_with_ops(0xbbbb_bbbb, ipv4_permit_ops)
            .expect("attempt-2 IPv4 permit");
        drop(ipv4_permit2);
        drop(dns_transport_permit2);
        drop(dns_permit2);
        assert_eq!(PERMIT_DNS_CLOSED.load(Ordering::SeqCst), 2);
        assert_eq!(PERMIT_DNS_TRANSPORT_CLOSED.load(Ordering::SeqCst), 2);
        assert_eq!(PERMIT_IPV4_CLOSED.load(Ordering::SeqCst), 2);
        assert_eq!(IPV6_INSTALLED.load(Ordering::SeqCst), 1);
        assert_eq!(IPV6_CLOSED.load(Ordering::SeqCst), 0);
        assert_eq!(SESSION_DNS_CLOSED.load(Ordering::SeqCst), 0);
        assert_eq!(SESSION_DNS_TRANSPORT_CLOSED.load(Ordering::SeqCst), 0);
        assert_eq!(SESSION_IPV4_CLOSED.load(Ordering::SeqCst), 0);
        assert_eq!(INBOUND_CLOSED.load(Ordering::SeqCst), 0);

        // Explicit Disconnect tears the session down: each block engine is
        // closed exactly once.
        drop(blocks);
        assert_eq!(IPV6_CLOSED.load(Ordering::SeqCst), 1);
        assert_eq!(SESSION_DNS_CLOSED.load(Ordering::SeqCst), 1);
        assert_eq!(SESSION_DNS_TRANSPORT_CLOSED.load(Ordering::SeqCst), 1);
        assert_eq!(SESSION_IPV4_CLOSED.load(Ordering::SeqCst), 1);
        assert_eq!(INBOUND_CLOSED.load(Ordering::SeqCst), 1);
    }

    // ---- IPv4 kill switch ----------------------------------------------------

    /// The IPv4 kill switch blocks ALL outbound IPv4 (one catch-all block
    /// with no conditions) and permits exactly four classes: (a) the
    /// per-attempt tunnel LUID permit (a separate plan, tested below), (b)
    /// the VPN server's IP+port, (c) loopback, (d) DHCP in the client's own
    /// shape (local UDP 68 to remote 67 at broadcast/RFC1918). LAN is
    /// deliberately blocked: no permit may carry a private-range address
    /// beyond DHCP's on-LAN server — "allow local network" is a later,
    /// explicit setting.
    #[test]
    fn ipv4_plan_blocks_all_and_permits_exactly_four_classes() {
        let plan = ipv4_kill_switch_filter_plan(TEST_SERVER_IP, TEST_SERVER_PORT);

        let blocks: Vec<&FilterSpec> = plan
            .iter()
            .filter(|f| f.action == FWP_ACTION_BLOCK)
            .collect();
        assert_eq!(blocks.len(), 1, "exactly one catch-all block");
        assert!(blocks[0].conditions.is_empty(), "block matches everything");
        assert_eq!(blocks[0].weight, BLOCK_WEIGHT);

        let permits: Vec<&FilterSpec> = plan
            .iter()
            .filter(|f| f.action == FWP_ACTION_PERMIT)
            .collect();
        assert_eq!(
            permits.len(),
            6,
            "exactly loopback, one DHCP permit per remote net and the server permit"
        );
        for permit in &permits {
            assert_eq!(permit.weight, PERMIT_WEIGHT);
            // The session plan must not be adapter-scoped: it is held
            // across reconnects and each retry creates a new LUID.
            assert!(
                !permit
                    .conditions
                    .iter()
                    .any(|c| matches!(c, Condition::LocalInterface(_))),
                "no session filter may be scoped to an adapter LUID"
            );
        }

        // (c) loopback.
        assert_eq!(
            permits
                .iter()
                .filter(|f| f.conditions == vec![Condition::Loopback])
                .count(),
            1,
            "exactly one loopback permit"
        );

        // (d) DHCP: one permit per remote net, each pinned to the client's
        // own DHCP shape — UDP, local port 68, remote port 67, remote
        // broadcast/RFC1918 — so the port pair cannot be abused for
        // arbitrary off-tunnel UDP.
        let dhcp: Vec<&FilterSpec> = permits
            .iter()
            .filter(|f| {
                f.conditions
                    .contains(&Condition::Protocol(IPPROTO_UDP.0 as u8))
            })
            .copied()
            .collect();
        assert_eq!(
            dhcp.len(),
            dhcp_v4_nets().len(),
            "exactly one DHCP permit per remote net"
        );
        let mut dhcp_nets: Vec<(Ipv4Addr, u8)> = dhcp
            .iter()
            .map(|f| {
                assert!(
                    f.conditions.contains(&Condition::LocalPort(68)),
                    "DHCP permit pins local port 68"
                );
                assert!(
                    f.conditions.contains(&Condition::RemotePort(67)),
                    "DHCP permit pins remote port 67"
                );
                let nets: Vec<(Ipv4Addr, u8)> = f
                    .conditions
                    .iter()
                    .filter_map(|c| match c {
                        Condition::RemoteV4Net(net, prefix) => Some((*net, *prefix)),
                        _ => None,
                    })
                    .collect();
                assert_eq!(nets.len(), 1, "DHCP permit pins exactly one remote net");
                nets[0]
            })
            .collect();
        dhcp_nets.sort();
        let mut expected_nets = dhcp_v4_nets().to_vec();
        expected_nets.sort();
        assert_eq!(
            dhcp_nets, expected_nets,
            "DHCP permits cover exactly broadcast and the RFC1918 ranges"
        );

        // (b) the server permit pins exactly the server's IP and port over
        // TCP, and it is the ONLY host-scoped (RemoteAddrV4) permit: the
        // DHCP permits are net-scoped (RemoteV4Net) instead. No other
        // host-scoped permit may exist.
        let addr_permits: Vec<&FilterSpec> = permits
            .iter()
            .filter(|f| {
                f.conditions
                    .iter()
                    .any(|c| matches!(c, Condition::RemoteAddrV4(_)))
            })
            .copied()
            .collect();
        assert_eq!(
            addr_permits.len(),
            1,
            "the server permit is the only address permit"
        );
        let server_permit = addr_permits[0];
        assert!(server_permit
            .conditions
            .contains(&Condition::RemoteAddrV4(TEST_SERVER_IP)));
        assert!(server_permit
            .conditions
            .contains(&Condition::RemotePort(TEST_SERVER_PORT)));
        assert!(server_permit
            .conditions
            .contains(&Condition::Protocol(IPPROTO_TCP.0 as u8)));
    }

    /// The per-attempt IPv4 permit is exactly one permit pinned to the
    /// attempt's adapter LUID, at a weight above the catch-all block so
    /// tunnel traffic wins; mirroring the DNS tunnel permit, it is
    /// installed per attempt (each retry creates a fresh adapter).
    #[test]
    fn ipv4_tunnel_permit_plan_is_scoped_to_the_attempt_luid() {
        let permits = ipv4_tunnel_permit_plan(TEST_TUNNEL_LUID);
        assert_eq!(permits.len(), 1);
        let permit = &permits[0];
        assert!(permit.action == FWP_ACTION_PERMIT);
        assert!(permit.weight > BLOCK_WEIGHT);
        assert_eq!(
            permit.conditions,
            vec![Condition::LocalInterface(TEST_TUNNEL_LUID)],
            "the permit is scoped to exactly the attempt's LUID and nothing else"
        );
    }

    // ---- IPv4 inbound LAN-only accepts --------------------------------------

    /// The inbound LAN-only plan: every filter sits on RECV_ACCEPT_V4 (inbound
    /// accepts are a separate ALE layer from the outbound kill switch);
    /// exactly one catch-all BLOCK with no conditions at BLOCK_WEIGHT; the
    /// permits are exactly the loopback permit plus one per LAN net, all at
    /// PERMIT_WEIGHT and none adapter-scoped.
    #[test]
    fn inbound_plan_permits_lan_and_blocks_the_rest() {
        let plan = inbound_v4_filter_plan();
        for spec in &plan {
            assert_eq!(
                spec.layer, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                "every inbound filter must sit on the RECV_ACCEPT layer"
            );
        }
        let blocks: Vec<&FilterSpec> = plan
            .iter()
            .filter(|f| f.action == FWP_ACTION_BLOCK)
            .collect();
        assert_eq!(blocks.len(), 1, "exactly one catch-all inbound block");
        assert!(blocks[0].conditions.is_empty(), "block matches everything");
        assert_eq!(blocks[0].weight, INBOUND_BLOCK_WEIGHT);

        let permits: Vec<&FilterSpec> = plan
            .iter()
            .filter(|f| f.action == FWP_ACTION_PERMIT)
            .collect();
        assert_eq!(
            permits.len(),
            1 + lan_v4_nets().len(),
            "exactly loopback plus one permit per LAN net"
        );
        for permit in &permits {
            assert_eq!(permit.weight, INBOUND_PERMIT_WEIGHT);
            // The session plan must not be adapter-scoped: it is held across
            // reconnects and each retry creates a new LUID.
            assert!(
                !permit
                    .conditions
                    .iter()
                    .any(|c| matches!(c, Condition::LocalInterface(_))),
                "no inbound filter may be scoped to an adapter LUID"
            );
        }
        assert_eq!(
            permits
                .iter()
                .filter(|f| f.conditions == vec![Condition::Loopback])
                .count(),
            1,
            "exactly one loopback permit"
        );
        let nets: Vec<(Ipv4Addr, u8)> = permits
            .iter()
            .flat_map(|f| f.conditions.iter())
            .filter_map(|c| match c {
                Condition::RemoteV4Net(net, prefix) => Some((*net, *prefix)),
                _ => None,
            })
            .collect();
        assert_eq!(
            nets,
            lan_v4_nets().to_vec(),
            "one permit per LAN net, in the plan's order"
        );
    }

    /// The prefix mask is contiguous: /0 -> 0, /32 -> MAX, and the LAN
    /// prefixes (/8, /12, /16) land where expected.
    #[test]
    fn v4_mask_builds_contiguous_prefix_masks() {
        assert_eq!(v4_mask(0), 0);
        assert_eq!(v4_mask(8), 0xFF00_0000);
        assert_eq!(v4_mask(12), 0xFFF0_0000);
        assert_eq!(v4_mask(16), 0xFFFF_0000);
        assert_eq!(v4_mask(32), u32::MAX);
    }

    /// The per-attempt tunnel-interface block: exactly one block on
    /// RECV_ACCEPT_V4 at the top weight, conditioned only on the attempt's
    /// adapter LUID — every inbound accept arriving over the tunnel is
    /// blocked, whatever its source, so VPN peers (and peers forwarded from
    /// a pool wider than the client's own prefix) cannot reach the client
    /// through the LAN permits.
    #[test]
    fn tunnel_block_plan_blocks_the_tunnel_interface() {
        let plan = inbound_tunnel_block_plan(TEST_TUNNEL_LUID);
        assert_eq!(plan.len(), 1);
        let block = &plan[0];
        assert_eq!(block.layer, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4);
        assert_eq!(block.action, FWP_ACTION_BLOCK);
        assert_eq!(block.weight, INBOUND_TUNNEL_BLOCK_WEIGHT);
        assert_eq!(
            block.conditions,
            vec![Condition::LocalInterface(TEST_TUNNEL_LUID)],
            "the block is pinned to exactly the attempt's adapter LUID"
        );
        // Ordering: the tunnel block above the LAN permits, the permits
        // above the catch-all.
        assert!(INBOUND_TUNNEL_BLOCK_WEIGHT > INBOUND_PERMIT_WEIGHT);
        assert!(INBOUND_PERMIT_WEIGHT > INBOUND_BLOCK_WEIGHT);
    }

    /// The per-attempt guard installs the block once and closes its engine
    /// exactly once on drop (the dynamic session removes the filter),
    /// mirroring the tunnel permits' attempt lifetime.
    #[test]
    fn tunnel_block_guard_drop_closes_engine() {
        let _lock = TEST_LOCK.lock().unwrap();
        DNS_ADDED.lock().unwrap().clear();
        DNS_CLOSED.store(0, Ordering::SeqCst);
        {
            let guard = block_tunnel_inbound_with_ops(TEST_TUNNEL_LUID, dns_test_ops(stub_add))
                .expect("tunnel-interface block installs");
            assert_eq!(DNS_ADDED.lock().unwrap().len(), 1);
            drop(guard);
        }
        assert_eq!(DNS_CLOSED.load(Ordering::SeqCst), 1);
    }

    /// Byte-order pin: FWP_V4_ADDR_AND_MASK takes the address in HOST byte
    /// order — that is its documented contract ("the IPv4 address in host
    /// order" / "mask in host order") — so the integer is the plain
    /// big-endian reading of the dotted-quad octets on any host. A wrong
    /// conversion here would silently permit the wrong host while the
    /// server's connection is blocked.
    #[test]
    fn remote_addr_v4_condition_is_host_byte_order() {
        let (converted, keepers) = to_fwpm_conditions(&[Condition::RemoteAddrV4(TEST_SERVER_IP)]);
        assert_eq!(converted.len(), 1);
        assert_eq!(keepers.addr_mask_boxes.len(), 1);
        let addr_mask = &keepers.addr_mask_boxes[0];
        assert_eq!(addr_mask.addr, u32::from_be_bytes(TEST_SERVER_IP.octets()));
        assert_eq!(addr_mask.mask, u32::MAX);
    }

    // ---- IPv6 block lifecycle (same seam style as the DNS block) -----------

    static IPV6_INSTALLED: AtomicUsize = AtomicUsize::new(0);
    static IPV6_CLOSED: AtomicUsize = AtomicUsize::new(0);

    fn stub_ipv6_install_ok(_engine: HANDLE) -> Result<()> {
        IPV6_INSTALLED.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn stub_ipv6_install_fail(_engine: HANDLE) -> Result<()> {
        bail!("injected WFP failure")
    }

    fn stub_ipv6_close(_engine: HANDLE) {
        IPV6_CLOSED.fetch_add(1, Ordering::SeqCst);
    }

    fn ipv6_test_ops(install: fn(HANDLE) -> Result<()>) -> Ipv6BlockOps {
        Ipv6BlockOps {
            open: stub_open,
            install,
            close: stub_ipv6_close,
        }
    }

    /// The guard's drop closes the engine exactly once — with a dynamic
    /// session that removes every IPv6 filter, so the filters can never
    /// outlive the client.
    #[test]
    fn ipv6_guard_drop_removes_all_filters() {
        let _lock = TEST_LOCK.lock().unwrap();
        IPV6_CLOSED.store(0, Ordering::SeqCst);
        {
            let guard = block_ipv6_with_ops(ipv6_test_ops(stub_ipv6_install_ok))
                .expect("ipv6 block installs");
            drop(guard);
        }
        assert_eq!(IPV6_CLOSED.load(Ordering::SeqCst), 1);
    }

    /// A failed IPv6 block install must be an error — main.rs treats that
    /// error as fail-closed (tear down and retry, never reporting connected
    /// without the block) — and must leave nothing behind: the engine is
    /// closed, removing any partially installed filters, and no guard is
    /// handed out.
    #[test]
    fn ipv6_install_failure_is_fail_closed_and_cleans_up() {
        let _lock = TEST_LOCK.lock().unwrap();
        IPV6_CLOSED.store(0, Ordering::SeqCst);
        let result = block_ipv6_with_ops(ipv6_test_ops(stub_ipv6_install_fail));
        assert!(result.is_err());
        assert_eq!(IPV6_CLOSED.load(Ordering::SeqCst), 1);
    }

    /// API-level diagnostic for the vanishing-filter symptom seen in the
    /// smoke evidence run (2026-11-29): the three 'rVPN DNS block' and three
    /// 'rVPN LAN name-resolution block' filters (BLOCK with non-empty
    /// conditions) disappear from netsh enumeration within seconds of
    /// install, while every PERMIT and every unconditional BLOCK installed
    /// milliseconds apart in the same dynamic session survives. No delete
    /// path exists in the code and no close event is logged.
    ///
    /// This probe installs exactly [`dns_block_filter_plan`] on a real
    /// dynamic-session engine, captures each id returned by FwpmFilterAdd0,
    /// then calls FwpmFilterGetById0 for every id at t=0/1/2/3/5/10 seconds.
    /// That discriminates:
    ///   - dead at t=0: the add was never durably committed (async BFE
    ///     rejection) — GetById returns not-found from the start;
    ///   - alive at t=0 then dying: something deletes the filter seconds
    ///     later (the timestamp narrows the culprit);
    ///   - GetById reports present while netsh misses it: the filter exists
    ///     but is unenumerable, so the smoke's counting is wrong, not the
    ///     filter.
    ///
    /// Diagnostics only: always passes unless engine open or filter add
    /// itself fails. Run manually from an elevated shell:
    ///
    ///   cargo test -p rvpn-client --lib wfp_dns_block_probe -- --ignored --nocapture
    ///
    /// Windows-only like the whole module; #[ignore] keeps it out of CI. The
    /// dynamic session removes every probe filter when the engine closes.
    ///
    /// Safety (Thomas): the control filter is a BLOCK with no conditions, so
    /// while installed it blocks every new outbound IPv4 connection on the
    /// machine. The engine handle is held in a Drop guard (panic-safe
    /// cleanup) and a 60 s watchdog closes it on a hang, so a stuck probe
    /// can never leave the PC offline.
    #[test]
    #[ignore = "elevated manual diagnostic: installs real WFP filters"]
    fn wfp_dns_block_probe() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmFilterCreateEnumHandle0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0,
            FwpmFilterGetById0, FwpmFreeMemory0,
        };

        /// Closes the engine handle on drop, including during panic unwind,
        /// so the dynamic session (and every probe filter, including the
        /// unconditional control block) never outlives the probe.
        struct ProbeEngineGuard(HANDLE);
        impl Drop for ProbeEngineGuard {
            fn drop(&mut self) {
                println!("probe: guard closing engine; the dynamic session removes the filters");
                close_engine(self.0);
            }
        }

        println!("=== rvpn WFP DNS block probe ===");
        let engine = match open_dns_engine() {
            Ok(handle) => handle,
            Err(e) => panic!("probe: engine open failed (run from an elevated shell): {e:#}"),
        };
        let guard = ProbeEngineGuard(engine);
        // Hard timeout: if the probe hangs (a blocking FFI call, a wedged
        // thread), closing the engine handle removes the filters and unblocks
        // the machine without waiting for the process to be killed. HANDLE
        // wraps a raw pointer and is not Send, so cross the thread boundary
        // as a usize and rebuild the HANDLE inside the watchdog thread.
        let finished = Arc::new(AtomicBool::new(false));
        {
            let engine_bits = engine.0 as usize;
            let finished = Arc::clone(&finished);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(60));
                if !finished.load(Ordering::SeqCst) {
                    println!("probe: HARD TIMEOUT after 60 s -- closing engine handle (all filters removed)");
                    unsafe {
                        let _ = FwpmEngineClose0(HANDLE(engine_bits as *mut core::ffi::c_void));
                    }
                }
            });
        }
        let plan = dns_block_filter_plan();
        let mut installed: Vec<(&'static str, u64)> = Vec::new();
        let install_start = Instant::now();
        for spec in &plan {
            let (mut conditions, _keepers) = to_fwpm_conditions(&spec.conditions);
            // Dump everything that distinguishes these filters from the
            // surviving ones (Thomas): layer, sublayer, weight and the full
            // condition list. FWP_UINT64 weights are passed by pointer (see
            // uint64_weight) — here we report the u64 input value.
            println!(
                "probe: installing '{}' action={:?} weight={} layer={:?} sublayer={:?} numConditions={}",
                spec.name,
                spec.action,
                spec.weight,
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_SUBLAYER_UNIVERSAL,
                conditions.len(),
            );
            for cond in &conditions {
                println!(
                    "probe:   condition fieldKey={:?} matchType={:?} valueType={:?}",
                    cond.fieldKey, cond.matchType, cond.conditionValue.r#type,
                );
            }
            let id = probe_add_filter(engine, spec.name, spec.description, spec.action, spec.weight, conditions.as_mut_ptr(), conditions.len() as u32);
            installed.push((spec.name, id));
        }
        // Control case (Thomas): a DNS block with its conditions REMOVED on
        // the same layer, same action, same weight. If this copy survives
        // while the conditioned ones die, the conditions are what kills
        // them; if it also dies, the pattern is not condition-related.
        let control = FilterSpec {
            name: "rVPN DNS block probe control",
            description: "Probe control: DNS block with conditions removed (survival discriminates conditions)",
            layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            action: FWP_ACTION_BLOCK,
            weight: BLOCK_WEIGHT,
            conditions: vec![],
        };
        println!(
            "probe: installing CONTROL '{}' action={:?} weight={} layer={:?} sublayer={:?} numConditions=0",
            control.name, control.action, control.weight, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_SUBLAYER_UNIVERSAL,
        );
        let control_id = probe_add_filter(engine, control.name, control.description, control.action, control.weight, ptr::null_mut(), 0);
        installed.push((control.name, control_id));
        for seconds in [0u64, 1, 2, 3, 5, 10] {
            let target = install_start + Duration::from_secs(seconds);
            let now = Instant::now();
            if target > now {
                std::thread::sleep(target - now);
            }
            let elapsed = install_start.elapsed().as_secs_f64();
            for (name, id) in &installed {
                let mut out: *mut FWPM_FILTER0 = std::ptr::null_mut();
                let err = unsafe { FwpmFilterGetById0(engine, *id, &mut out) };
                if err == 0 {
                    // Copy the fields we report, then free the engine-allocated
                    // filter before it can leak.
                    let (num_conditions, weight) = unsafe {
                        let f = &*out;
                        let w = if f.weight.r#type == FWP_UINT64
                            && !f.weight.Anonymous.uint64.is_null()
                        {
                            *f.weight.Anonymous.uint64
                        } else {
                            0
                        };
                        (f.numFilterConditions, w)
                    };
                    let mut mem: *mut core::ffi::c_void = out.cast();
                    unsafe { FwpmFreeMemory0(&mut mem) };
                    println!(
                        "probe: t+{elapsed:.2}s id={id} '{name}': PRESENT (conditions={num_conditions}, weight={weight})"
                    );
                } else {
                    println!(
                        "probe: t+{elapsed:.2}s id={id} '{name}': NOT-FOUND err={err:#010x}"
                    );
                }
            }
        }
        // Enumeration pass (Thomas): does BFE's own enumeration
        // (FwpmFilterEnum0, the same API family netsh uses) return the
        // filters GetById just proved present? If BFE enumeration also
        // misses them, the blindness is in BFE's enum path or the dynamic
        // session scoping; if BFE sees them, netsh's renderer is the one
        // skipping them. No template = enumerate every filter.
        println!("probe: enumeration pass (FwpmFilterEnum0, no template)");
        let mut enum_handle = HANDLE::default();
        let create_rc =
            unsafe { FwpmFilterCreateEnumHandle0(engine, None, &mut enum_handle) };
        if create_rc != 0 {
            println!("probe: enum create failed rc={create_rc:#010x} -- enumeration inconclusive");
        } else {
            let mut enumerated: Vec<u64> = Vec::new();
            let mut enum_failed = false;
            loop {
                let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
                let mut num: u32 = 0;
                let rc = unsafe { FwpmFilterEnum0(engine, enum_handle, 256, &mut entries, &mut num) };
                if rc != 0 {
                    println!("probe: FwpmFilterEnum0 failed rc={rc:#010x}");
                    enum_failed = true;
                    break;
                }
                if num == 0 {
                    break;
                }
                for i in 0..num {
                    let entry = unsafe { *entries.offset(i as isize) };
                    enumerated.push(unsafe { (*entry).filterId });
                }
                let mut mem: *mut core::ffi::c_void = entries.cast();
                unsafe { FwpmFreeMemory0(&mut mem) };
            }
            let destroy_rc = unsafe { FwpmFilterDestroyEnumHandle0(engine, enum_handle) };
            println!(
                "probe: enumeration returned {} filters (destroy rc={destroy_rc:#010x})",
                enumerated.len()
            );
            if !enum_failed {
                for (name, id) in &installed {
                    let verdict = if enumerated.contains(id) { "ENUMERATED" } else { "NOT-ENUMERATED" };
                    println!("probe: enum id={id} '{name}': {verdict}");
                }
            }
        }
        println!("probe: done; marking finished so the watchdog stands down");
        finished.store(true, Ordering::SeqCst);
        drop(guard);
    }

    /// Probe-local add that logs the raw FwpmFilterAdd0 return code and the
    /// resulting id (Thomas: the rc of every add, not just the id). Panics
    /// on failure, so a nonzero rc is never silently dropped.
    fn probe_add_filter(
        engine: HANDLE,
        name: &str,
        description: &str,
        action: FWP_ACTION_TYPE,
        weight: u64,
        conditions: *mut FWPM_FILTER_CONDITION0,
        num_conditions: u32,
    ) -> u64 {
        let name_w = wide(name);
        let desc_w = wide(description);
        let key = unsafe { CoCreateGuid() }.expect("CoCreateGuid failed");
        let mut filter = FWPM_FILTER0 {
            filterKey: key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: windows::core::PWSTR(name_w.as_ptr() as *mut u16),
                description: windows::core::PWSTR(desc_w.as_ptr() as *mut u16),
            },
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey: FWPM_SUBLAYER_UNIVERSAL,
            weight: uint64_weight(weight),
            numFilterConditions: num_conditions,
            filterCondition: conditions,
            action: FWPM_ACTION0 {
                r#type: action,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut id = 0u64;
        let err = unsafe { FwpmFilterAdd0(engine, &mut filter, None, Some(&mut id)) };
        println!("probe: FwpmFilterAdd0 '{name}' rc={err} ({err:#010x}) id={id}");
        assert_eq!(err, 0, "probe: FwpmFilterAdd0 '{}' failed rc={:#010x}", name, err);
        id
    }
}
