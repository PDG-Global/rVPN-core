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

use std::ptr;

use anyhow::{Context, Result, bail};
use tracing::{debug, info};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_ACTION_TYPE, FWP_CONDITION_VALUE0,
    FWP_MATCH_FLAGS_ALL_SET, FWP_MATCH_EQUAL, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64,
    FWP_VALUE0, FWPM_ACTION0, FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_INTERFACE,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER_CONDITION0, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER_UNIVERSAL, FwpmEngineClose0, FwpmEngineOpen0,
    FwpmFilterAdd0,
};
use windows::Win32::Networking::WinSock::{IPPROTO_TCP, IPPROTO_UDP};
use windows::Win32::System::Com::CoCreateGuid;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::GUID;

/// Permit loopback (::1) so local IPC keeps working; block everything else.
/// The permit must outweigh the block.
const PERMIT_WEIGHT: u64 = u64::MAX;
const BLOCK_WEIGHT: u64 = u64::MAX - 1;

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
/// DnsBlockOps and routes.rs's CoveringRouteOps) so no real WFP engine is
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
) -> Result<()> {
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
    debug!("WFP filter '{}' installed (id {})", name, id);
    Ok(())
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
    /// FWPM_CONDITION_IP_LOCAL_INTERFACE == the tunnel adapter's LUID.
    LocalInterface(u64),
}

/// One filter of the DNS block plan, inspectable by tests.
#[derive(Debug)]
struct DnsFilter {
    name: &'static str,
    description: &'static str,
    action: FWP_ACTION_TYPE,
    weight: u64,
    conditions: Vec<Condition>,
}

/// WFP engine operations for the DNS block. Production uses the Win32
/// wrappers; tests substitute stubs that record calls (same seam style as
/// routes.rs's CoveringRouteOps/WatchdogOps) so no real WFP engine is
/// touched in unit tests.
#[derive(Clone, Copy)]
pub struct DnsBlockOps {
    open: fn() -> Result<HANDLE>,
    add: fn(HANDLE, &DnsFilter) -> Result<()>,
    close: fn(HANDLE),
}

/// Production operations: dynamic-session engine, FwpmFilterAdd0,
/// FwpmEngineClose0.
pub const WIN32_DNS_OPS: DnsBlockOps = DnsBlockOps {
    open: open_dns_engine,
    add: add_dns_filter,
    close: close_engine,
};

/// Guard holding the DNS-block engine handle. Dropping closes the handle;
/// because the session is dynamic every DNS filter is removed at that
/// moment (and process death has the same effect).
pub struct DnsBlockGuard {
    engine: HANDLE,
    ops: DnsBlockOps,
    filter_count: usize,
}

impl Drop for DnsBlockGuard {
    fn drop(&mut self) {
        (self.ops.close)(self.engine);
        info!(
            "DNS block removed: WFP engine closed, {} dynamic filters gone",
            self.filter_count
        );
    }
}

/// Install the DNS leak block. `tunnel_luid` is the wintun adapter's
/// NET_LUID value; DNS to port 53/853 through it is permitted while every
/// other interface is blocked. LAN name resolution (LLMNR/mDNS/NetBIOS)
/// is blocked on every interface except loopback.
pub fn block_dns(tunnel_luid: u64) -> Result<DnsBlockGuard> {
    block_dns_with_ops(tunnel_luid, WIN32_DNS_OPS)
}

fn block_dns_with_ops(tunnel_luid: u64, ops: DnsBlockOps) -> Result<DnsBlockGuard> {
    let engine = (ops.open)()?;
    let plan = dns_filter_plan(tunnel_luid);
    let filter_count = plan.len();
    for filter in &plan {
        if let Err(e) = (ops.add)(engine, filter) {
            // Partial install must not stay behind: closing the dynamic
            // session removes whatever was added.
            (ops.close)(engine);
            return Err(e);
        }
    }
    Ok(DnsBlockGuard {
        engine,
        ops,
        filter_count,
    })
}

/// The full DNS filter set: loopback and tunnel permits at PERMIT_WEIGHT,
/// the blocks one step below at BLOCK_WEIGHT. WFP evaluates filters at a
/// layer by descending weight and the first match with a terminating action
/// (PERMIT/BLOCK) decides, so the permits always win their traffic and
/// everything else to port 53/853 is blocked. The LAN name-resolution
/// blocks carry no LocalInterface condition, so they match on the tunnel
/// too — there is no on-tunnel resolver for them — and only the loopback
/// permit outranks them.
fn dns_filter_plan(tunnel_luid: u64) -> Vec<DnsFilter> {
    let mut plan = vec![DnsFilter {
        name: "rVPN DNS loopback permit",
        description: "Allow loopback DNS while off-tunnel DNS is blocked (local resolvers)",
        action: FWP_ACTION_PERMIT,
        weight: PERMIT_WEIGHT,
        conditions: vec![Condition::Loopback],
    }];
    for (proto, port) in dns_ports() {
        plan.push(DnsFilter {
            name: "rVPN DNS tunnel permit",
            description: "Allow DNS through the wintun tunnel adapter only",
            action: FWP_ACTION_PERMIT,
            weight: PERMIT_WEIGHT,
            conditions: vec![
                Condition::LocalInterface(tunnel_luid),
                Condition::Protocol(proto),
                Condition::RemotePort(port),
            ],
        });
    }
    for (proto, port) in dns_ports() {
        plan.push(DnsFilter {
            name: "rVPN DNS block",
            description:
                "Block DNS off the tunnel: per-interface resolver queries bypass route policy",
            action: FWP_ACTION_BLOCK,
            weight: BLOCK_WEIGHT,
            conditions: vec![Condition::Protocol(proto), Condition::RemotePort(port)],
        });
    }
    for (proto, port) in lan_name_resolution_ports() {
        plan.push(DnsFilter {
            name: "rVPN LAN name-resolution block",
            description:
                "Block LAN name resolution everywhere except loopback: no on-tunnel resolver",
            action: FWP_ACTION_BLOCK,
            weight: BLOCK_WEIGHT,
            conditions: vec![Condition::Protocol(proto), Condition::RemotePort(port)],
        });
    }
    plan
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

/// (protocol, remote port) pairs for LAN name resolution, blocked on every
/// interface except loopback: LLMNR, mDNS and NetBIOS name service. Unlike
/// DNS there is no on-tunnel resolver for these, so they get no tunnel
/// permit — the loopback permit above is their only carve-out.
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

fn close_engine(engine: HANDLE) {
    unsafe {
        let _ = FwpmEngineClose0(engine);
    }
}

/// Convert a plan filter to FWPM_FILTER0 and add it. Boxes returned by
/// [`to_fwpm_conditions`] keep the LUID values alive until FwpmFilterAdd0
/// has copied them (FwpmFilterAdd0 is synchronous).
fn add_dns_filter(engine: HANDLE, filter: &DnsFilter) -> Result<()> {
    let (mut conditions, _luid_boxes) = to_fwpm_conditions(&filter.conditions);
    add_filter(
        engine,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        filter.name,
        filter.description,
        filter.action,
        filter.weight,
        conditions.as_mut_ptr(),
        conditions.len() as u32,
    )
}

fn to_fwpm_conditions(conditions: &[Condition]) -> (Vec<FWPM_FILTER_CONDITION0>, Vec<Box<u64>>) {
    let mut luid_boxes = Vec::new();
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
            Condition::LocalInterface(luid) => {
                let mut boxed = Box::new(*luid);
                let mut v = FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT64,
                    ..Default::default()
                };
                v.Anonymous.uint64 = &mut *boxed;
                luid_boxes.push(boxed);
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: v,
                }
            }
        })
        .collect();
    (converted, luid_boxes)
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
        let blocks: Vec<&DnsFilter> = plan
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
            let blocks: Vec<&DnsFilter> = plan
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
        let tunnel_permits: Vec<&DnsFilter> = plan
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

    fn stub_add(_engine: HANDLE, filter: &DnsFilter) -> Result<()> {
        DNS_ADDED.lock().unwrap().push(filter.name.to_string());
        Ok(())
    }

    fn stub_fail_on_third(_engine: HANDLE, filter: &DnsFilter) -> Result<()> {
        let mut added = DNS_ADDED.lock().unwrap();
        if added.len() == 2 {
            bail!("injected WFP failure");
        }
        added.push(filter.name.to_string());
        Ok(())
    }

    fn stub_close(_engine: HANDLE) {
        DNS_CLOSED.fetch_add(1, Ordering::SeqCst);
    }

    fn dns_test_ops(add: fn(HANDLE, &DnsFilter) -> Result<()>) -> DnsBlockOps {
        DnsBlockOps {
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
}
