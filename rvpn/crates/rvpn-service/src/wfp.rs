//! WFP leak-protection filters owned by the rVPN service (slice 4 of the
//! service split: the filters moved here from rvpn-client).
//!
//! The service runs as SYSTEM and installs every filter as **persistent**
//! under rVPN's own WFP provider and sublayer: the filters survive the
//! client process, the service process, and any crash of either — that is
//! the point (fail closed: a crashed client no longer reopens the network,
//! which the old client-owned dynamic sessions did). Nothing is fail-open:
//! the blocks stay until an explicit `Disconnect` (delete by key) or a new
//! boot (the volatile-registry boot marker in `boot.rs` is gone, so the
//! service wipes every rVPN filter on its first start of the boot, before
//! serving — a reboot always starts with an open network).
//!
//! Recovery hatch for a wedged machine: `rvpn-service --reset-filters`
//! (admin) deletes every filter under the rVPN provider without touching
//! anything else.
//!
//! The rVPN provider and sublayer are ensured at install time (idempotent):
//! the sublayer sits at the top sublayer weight so no other product's
//! filters in the shared universal sublayer can outrank rVPN's blocks.
//!
//! Lifetime within a connection session: the BLOCK plans (the IPv6 block,
//! the DNS / LAN name-resolution blocks, the per-packet transport DNS
//! block, the IPv4 kill switch and the inbound LAN-only plan) are installed
//! once per `Connect` and held across every reconnect attempt — dropping
//! them between attempts would open a leak window where traffic escapes
//! over the physical adapter unprotected — and deleted only on
//! `Disconnect` (or the boot wipe). The tunnel-LUID PERMITS are per-adapter
//! instead: each retry creates a fresh wintun adapter with a new LUID, so
//! they are installed per attempt ([`permit_tunnel_dns`],
//! [`permit_tunnel_dns_transport`], [`permit_tunnel_ipv4`],
//! [`block_tunnel_inbound`]) and the previous attempt's permits are deleted
//! first (fail closed). While no permit exists the blocks keep traffic off
//! every interface — fail closed across the reconnect.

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
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER0,
    FWPM_FILTER_CONDITION0, FWPM_FILTER_ENUM_TEMPLATE0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
    FWPM_PROVIDER0, FWPM_SUBLAYER0,
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteByKey0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FwpmProviderAdd0, FwpmSubLayerAdd0,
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

/// rVPN's own WFP provider: every filter the service installs carries this
/// provider key, which is what the boot wipe and `--reset-filters` enumerate
/// by (and what keeps the set distinguishable from every other product's
/// filters). Randomly generated once, then fixed forever — changing it would
/// orphan the filters installed under the old one.
pub const RVPN_PROVIDER_KEY: GUID = GUID::from_u128(0x7a4c1d2e_9f3b_4c5a_8e6d_2b1a0f9e8d7c);

/// rVPN's own sublayer at the top sublayer weight, so no filter in the
/// shared universal sublayer (another security product's hard permit) can
/// outrank rVPN's blocks.
pub const RVPN_SUBLAYER_KEY: GUID = GUID::from_u128(0x3e5f8a1c_6b2d_4e7f_9a0c_1d3e5f7b9a2c);

/// Ensure the rVPN provider and sublayer exist (idempotent;
/// FWP_E_ALREADY_EXISTS is success). Called before any filter install.
fn ensure_provider_and_sublayer(engine: HANDLE) -> Result<()> {
    let provider_name = wide("rVPN");
    let provider_desc = wide("rVPN leak-protection filters (owned by the rvpn service)");
    let provider = FWPM_PROVIDER0 {
        providerKey: RVPN_PROVIDER_KEY,
        displayData: FWPM_DISPLAY_DATA0 {
            name: windows::core::PWSTR(provider_name.as_ptr() as *mut u16),
            description: windows::core::PWSTR(provider_desc.as_ptr() as *mut u16),
        },
        ..Default::default()
    };
    let err = unsafe { FwpmProviderAdd0(engine, &provider, None) };
    // FWP_E_ALREADY_EXISTS: the provider is already there — that is the
    // steady state, not a failure.
    if err != 0 && err != FWP_E_ALREADY_EXISTS {
        bail!("FwpmProviderAdd0 failed: {}", windows::core::Error::from_win32());
    }

    let sublayer_name = wide("rVPN blocks");
    let sublayer_desc =
        wide("rVPN leak-protection sublayer: top weight so no other product outranks these blocks");
    let mut provider_key = RVPN_PROVIDER_KEY;
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: RVPN_SUBLAYER_KEY,
        displayData: FWPM_DISPLAY_DATA0 {
            name: windows::core::PWSTR(sublayer_name.as_ptr() as *mut u16),
            description: windows::core::PWSTR(sublayer_desc.as_ptr() as *mut u16),
        },
        providerKey: &mut provider_key,
        weight: u16::MAX,
        ..Default::default()
    };
    let err = unsafe { FwpmSubLayerAdd0(engine, &sublayer, None) };
    if err != 0 && err != FWP_E_ALREADY_EXISTS {
        bail!("FwpmSubLayerAdd0 failed: {}", windows::core::Error::from_win32());
    }
    Ok(())
}

/// FWP_E_ALREADY_EXISTS (0x80320009): provider/sublayer already installed.
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
/// FWP_E_FILTER_NOT_FOUND (0x80320004): delete target already gone — the
/// steady state for a repeated delete, tolerated by [`delete_filter_by_key`].
const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0004;
/// FWP_E_PROVIDER_NOT_FOUND (0x80320005): the rVPN provider does not exist,
/// so there is nothing to enumerate — zero filters, not an error (tolerated
/// by the wipe path).
const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;

/// Guard holding the WFP engine handle a plan was installed through. The
/// filters are PERSISTENT: dropping the guard closes only the engine
/// handle — the filters stay until an explicit [`FilterGuard::delete`]
/// (Disconnect / attempt swap) or the boot wipe. Process death changes
/// nothing, which is exactly the crash-safety this module exists for.
pub struct Ipv6BlockGuard {
    engine: HANDLE,
    ops: Ipv6BlockOps,
    /// Keys of the installed filters, in install order; deletion is by key.
    filter_keys: Vec<GUID>,
}

impl Ipv6BlockGuard {
    /// Delete this plan's filters by key (tolerating already-gone), then
    /// close the engine. Called on Disconnect / boot wipe, never on drop.
    pub fn delete(&self) -> Result<()> {
        delete_keys_with_ops(self.engine, &self.filter_keys, self.ops.delete)
    }
}

impl Drop for Ipv6BlockGuard {
    fn drop(&mut self) {
        (self.ops.close)(self.engine);
        info!(
            "IPv6 block: engine handle closed; {} persistent filters remain until explicit delete",
            self.filter_keys.len()
        );
    }
}

/// WFP engine operations for the IPv6 block. Production uses the Win32
/// wrappers; tests substitute stubs that record calls (same seam style as
/// FilterEngineOps and routes.rs's CoveringRouteOps) so no real WFP engine is
/// touched in unit tests.
#[derive(Clone, Copy)]
pub struct Ipv6BlockOps {
    open: fn() -> Result<HANDLE>,
    install: fn(HANDLE) -> Result<Vec<GUID>>,
    delete: fn(HANDLE, GUID) -> Result<()>,
    close: fn(HANDLE),
}

/// Production operations: persistent-engine open, the permit+block filter
/// plan, delete-by-key, FwpmEngineClose0.
pub const WIN32_IPV6_OPS: Ipv6BlockOps = Ipv6BlockOps {
    open: open_ipv6_engine,
    install: install_filters,
    delete: delete_filter_by_key,
    close: close_engine,
};

/// Install the IPv6 fail-fast block. Runs as the service (SYSTEM).
pub fn block_ipv6() -> Result<Ipv6BlockGuard> {
    block_ipv6_with_ops(WIN32_IPV6_OPS)
}

fn block_ipv6_with_ops(ops: Ipv6BlockOps) -> Result<Ipv6BlockGuard> {
    let engine = (ops.open)()?;
    match (ops.install)(engine) {
        Ok(filter_keys) => Ok(Ipv6BlockGuard {
            engine,
            ops,
            filter_keys,
        }),
        Err(e) => {
            (ops.close)(engine);
            Err(e)
        }
    }
}

fn open_ipv6_engine() -> Result<HANDLE> {
    open_persistent_engine("rVPN IPv6 block")
}

/// Open a WFP engine handle with NO session (and in particular no
/// FWPM_SESSION_FLAG_DYNAMIC): filters added through it are persistent and
/// survive the handle, the process, and a crash of either the client or the
/// service. Deletion is explicit (by key, or by provider enumeration in the
/// boot wipe / `--reset-filters`).
fn open_persistent_engine(name: &str) -> Result<HANDLE> {
    let engine = open_raw_engine(name)?;
    // Every install handle needs the provider and sublayer to exist; once
    // per engine open, never per filter.
    if let Err(e) = ensure_provider_and_sublayer(engine) {
        close_engine(engine);
        return Err(e);
    }
    Ok(engine)
}

/// Plain session-less engine open (no provider/sublayer ensure): used by
/// the wipe path, which must tolerate the provider not existing at all.
fn open_raw_engine(name: &str) -> Result<HANDLE> {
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
    check(err, "FwpmEngineOpen0")?;
    info!(
        "WFP engine '{}' opened (handle {:?}); filters will be persistent",
        name, engine
    );
    Ok(engine)
}

fn install_filters(engine: HANDLE) -> Result<Vec<GUID>> {
    // Permit loopback v6 at the top weight on both layers, then block the
    // rest just below it. Returns the generated key of every installed
    // filter (persistent filters are deleted by key, never by engine close).
    let mut keys = Vec::new();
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
        keys.push(add_filter(
            engine,
            layer,
            "rVPN IPv6 loopback permit",
            "Allow ::1 traffic while IPv6 is blocked (local IPC)",
            FWP_ACTION_PERMIT,
            PERMIT_WEIGHT,
            conditions.as_mut_ptr(),
            1,
        )?);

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
            keys.push(add_filter(
                engine,
                layer,
                "rVPN IPv6 link-local inbound permit",
                "Allow inbound IPv6 from link-local sources while IPv6 is blocked (LAN services)",
                FWP_ACTION_PERMIT,
                PERMIT_WEIGHT,
                link_conditions.as_mut_ptr(),
                1,
            )?);
        }

        keys.push(add_filter(
            engine,
            layer,
            "rVPN IPv6 block",
            "Fail-fast block: server assigned no IPv6 lease",
            FWP_ACTION_BLOCK,
            BLOCK_WEIGHT,
            ptr::null_mut(),
            0,
        )?);
    }
    Ok(keys)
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
) -> Result<GUID> {
    let name_w = wide(name);
    let desc_w = wide(description);
    let key = unsafe { CoCreateGuid() }.context("CoCreateGuid failed")?;

    let filter = FWPM_FILTER0 {
        filterKey: key,
        displayData: FWPM_DISPLAY_DATA0 {
            name: windows::core::PWSTR(name_w.as_ptr() as *mut u16),
            description: windows::core::PWSTR(desc_w.as_ptr() as *mut u16),
        },
        // providerKey is passed by pointer; the pointer must outlive
        // FwpmFilterAdd0, so leak one small box per filter (same accepted
        // pattern as uint64_weight). The provider key is what the boot wipe
        // and --reset-filters enumerate by.
        providerKey: Box::leak(Box::new(RVPN_PROVIDER_KEY)),
        layerKey: layer,
        subLayerKey: RVPN_SUBLAYER_KEY,
        weight: uint64_weight(weight),
        numFilterConditions: num_conditions,
        filterCondition: conditions,
        action: FWPM_ACTION0 {
            r#type: action_type,
            ..Default::default()
        },
        ..Default::default()
    };
    // The runtime id is not requested: persistent filters are addressed by
    // their key.
    let err = unsafe { FwpmFilterAdd0(engine, &filter, None, None) };
    check(err, "FwpmFilterAdd0")?;
    info!(
        "WFP filter '{}' installed (key {:?}, engine {:?})",
        name, key, engine
    );
    Ok(key)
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
// Like every plan in this module, the filters are persistent: they survive
// the engine handle and the process, and are removed only by an explicit
// delete (by key on Disconnect, or by the boot wipe / --reset-filters).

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
    /// Adds the filter and returns its generated key (persistent filters
    /// are addressed by key; the runtime id is never used).
    add: fn(HANDLE, &FilterSpec) -> Result<GUID>,
    /// Deletes one filter by key; must tolerate the key being already gone.
    delete: fn(HANDLE, GUID) -> Result<()>,
    close: fn(HANDLE),
}

/// Production operations: persistent engine, FwpmFilterAdd0,
/// FwpmFilterDeleteByKey0, FwpmEngineClose0.
pub const WIN32_DNS_OPS: FilterEngineOps = FilterEngineOps {
    open: open_dns_engine,
    add: add_filter_from_spec,
    delete: delete_filter_by_key,
    close: close_engine,
};

/// Guard holding a filter-engine handle (DNS block, IPv4 kill switch or a
/// per-attempt permit) and the keys of the filters installed through it.
/// The filters are PERSISTENT: dropping the guard closes only the engine
/// handle — the filters stay until an explicit [`FilterGuard::delete`]
/// (Disconnect / attempt swap) or the boot wipe.
pub struct FilterGuard {
    engine: HANDLE,
    ops: FilterEngineOps,
    /// Keys of the installed filters, in install order; deletion is by key.
    filter_keys: Vec<GUID>,
}

impl FilterGuard {
    /// Delete this plan's filters by key (tolerating already-gone). Called
    /// on Disconnect / attempt swap, never on drop.
    pub fn delete(&self) -> Result<()> {
        delete_keys_with_ops(self.engine, &self.filter_keys, self.ops.delete)
    }
}

impl Drop for FilterGuard {
    fn drop(&mut self) {
        (self.ops.close)(self.engine);
        info!(
            "WFP engine handle closed; {} persistent filters remain until explicit delete",
            self.filter_keys.len()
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
/// LUID, so this is installed per attempt and deleted with it (dropping the
/// guard only closes the engine handle) — while no permit exists the
/// session blocks keep DNS off every interface (fail closed).
pub fn permit_tunnel_dns(tunnel_luid: u64) -> Result<FilterGuard> {
    permit_tunnel_dns_with_ops(tunnel_luid, WIN32_DNS_PERMIT_OPS)
}

fn permit_tunnel_dns_with_ops(tunnel_luid: u64, ops: FilterEngineOps) -> Result<FilterGuard> {
    install_plan(dns_tunnel_permit_plan(tunnel_luid), ops)
}

fn install_plan(plan: Vec<FilterSpec>, ops: FilterEngineOps) -> Result<FilterGuard> {
    let engine = (ops.open)()?;
    let mut filter_keys = Vec::with_capacity(plan.len());
    for filter in &plan {
        match (ops.add)(engine, filter) {
            Ok(key) => filter_keys.push(key),
            Err(e) => {
                // Partial install must not stay behind: the filters are
                // persistent (closing the engine removes nothing), so the
                // keys installed so far are deleted first, best effort.
                let _ = delete_keys_with_ops(engine, &filter_keys, ops.delete);
                (ops.close)(engine);
                return Err(e);
            }
        }
    }
    Ok(FilterGuard {
        engine,
        ops,
        filter_keys,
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
/// LUID, so they are reinstalled per attempt and deleted with the attempt —
/// traffic fails closed while no tunnel exists.
pub struct LeakBlocks {
    _v6: Ipv6BlockGuard,
    _dns: FilterGuard,
    _dns_transport: FilterGuard,
    _v4: FilterGuard,
    _inbound: FilterGuard,
}

impl LeakBlocks {
    /// Delete every session filter by key (Disconnect). Best effort across
    /// the five plans: a failure on one does not skip the rest; the first
    /// error is reported after all plans were attempted. The engines close
    /// when the guards drop.
    pub fn delete(&self) -> Result<()> {
        let mut first_err = None;
        for result in [
            self._v6.delete(),
            self._dns.delete(),
            self._dns_transport.delete(),
            self._v4.delete(),
            self._inbound.delete(),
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

/// Production operations: the persistent IPv6, DNS, transport DNS, IPv4
/// block and inbound accept engines.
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
/// while everything else is blocked. Runs as the service (SYSTEM), which is
/// the level WFP filter add requires.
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
    // accepts. On a failure the earlier plans' persistent filters are
    // deleted by key (dropping a guard only closes its engine), so a
    // partial install never stays behind.
    let v6 = block_ipv6_with_ops(ops.v6)?;
    let dns = match block_off_tunnel_dns_with_ops(ops.dns) {
        Ok(guard) => guard,
        Err(e) => {
            let _ = v6.delete();
            return Err(e);
        }
    };
    let dns_transport = match block_off_tunnel_dns_transport_with_ops(ops.dns_transport) {
        Ok(guard) => guard,
        Err(e) => {
            let _ = dns.delete();
            let _ = v6.delete();
            return Err(e);
        }
    };
    let v4 = match block_ipv4_kill_switch_with_ops(server_ip, server_port, ops.v4) {
        Ok(guard) => guard,
        Err(e) => {
            let _ = dns_transport.delete();
            let _ = dns.delete();
            let _ = v6.delete();
            return Err(e);
        }
    };
    let inbound = match install_plan(inbound_v4_filter_plan(), ops.inbound) {
        Ok(guard) => guard,
        Err(e) => {
            let _ = v4.delete();
            let _ = dns_transport.delete();
            let _ = dns.delete();
            let _ = v6.delete();
            return Err(e);
        }
    };
    Ok(LeakBlocks {
        _v6: v6,
        _dns: dns,
        _dns_transport: dns_transport,
        _v4: v4,
        _inbound: inbound,
    })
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
    open_persistent_engine("rVPN DNS block")
}

fn open_dns_permit_engine() -> Result<HANDLE> {
    open_persistent_engine("rVPN DNS tunnel permit")
}

/// Production operations for the per-attempt tunnel permit: its own engine
/// handle, so deleting the attempt's guard removes the permit filters
/// without touching the session blocks.
pub const WIN32_DNS_PERMIT_OPS: FilterEngineOps = FilterEngineOps {
    open: open_dns_permit_engine,
    add: add_filter_from_spec,
    delete: delete_filter_by_key,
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
// half is per-attempt (pinned to the attempt's adapter LUID, deleted with
// the attempt — while no permit exists the blocks keep DNS packets off
// every interface, fail closed).

/// The transport layers the per-packet DNS block is installed on: v4 and
/// v6 outbound transport, where every packet is evaluated.
const TRANSPORT_DNS_LAYERS: [GUID; 2] = [
    FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
];

fn open_dns_transport_engine() -> Result<HANDLE> {
    open_persistent_engine("rVPN DNS transport block")
}

fn open_dns_transport_permit_engine() -> Result<HANDLE> {
    open_persistent_engine("rVPN DNS transport tunnel permit")
}

/// Production operations for the session-lifetime transport DNS block.
pub const WIN32_DNS_TRANSPORT_OPS: FilterEngineOps = FilterEngineOps {
    open: open_dns_transport_engine,
    add: add_filter_from_spec,
    delete: delete_filter_by_key,
    close: close_engine,
};

/// Production operations for the per-attempt transport DNS tunnel permit
/// (mirrors [`WIN32_DNS_PERMIT_OPS`]).
pub const WIN32_DNS_TRANSPORT_PERMIT_OPS: FilterEngineOps = FilterEngineOps {
    open: open_dns_transport_permit_engine,
    add: add_filter_from_spec,
    delete: delete_filter_by_key,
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
/// [`permit_tunnel_dns`]: installed per attempt, deleted with it.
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
//       per attempt and deleted with it; while no permit exists even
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
// by config. Like every other plan, the filters are persistent: they
// survive the engine handle and the process, and are removed only by an
// explicit delete (by key on Disconnect, or by the boot wipe).

/// Production operations: persistent engine, FwpmFilterAdd0,
/// FwpmFilterDeleteByKey0, FwpmEngineClose0.
pub const WIN32_IPV4_OPS: FilterEngineOps = FilterEngineOps {
    open: open_ipv4_engine,
    add: add_filter_from_spec,
    delete: delete_filter_by_key,
    close: close_engine,
};

/// Production operations for the per-attempt IPv4 tunnel permit (mirrors
/// [`WIN32_DNS_PERMIT_OPS`]).
pub const WIN32_IPV4_PERMIT_OPS: FilterEngineOps = FilterEngineOps {
    open: open_ipv4_permit_engine,
    add: add_filter_from_spec,
    delete: delete_filter_by_key,
    close: close_engine,
};

fn open_ipv4_engine() -> Result<HANDLE> {
    open_persistent_engine("rVPN IPv4 kill switch")
}

fn open_ipv4_permit_engine() -> Result<HANDLE> {
    open_persistent_engine("rVPN IPv4 tunnel permit")
}

/// Install the per-attempt IPv4 permit: ALL outbound IPv4 through the
/// wintun adapter identified by `tunnel_luid` is permitted at a weight
/// above the session kill switch. Each retry creates a fresh adapter with
/// a new LUID, so this is installed per attempt and deleted with the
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
    open_persistent_engine("rVPN IPv4 inbound LAN-only")
}

/// Production operations for the inbound LAN-only plan: persistent engine,
/// FwpmFilterAdd0, FwpmFilterDeleteByKey0, FwpmEngineClose0.
pub const WIN32_INBOUND_V4_OPS: FilterEngineOps = FilterEngineOps {
    open: open_inbound_v4_engine,
    add: add_filter_from_spec,
    delete: delete_filter_by_key,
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
// LUID) and deleted with the attempt — between attempts no tunnel adapter
// exists, so nothing can arrive over it and no hole opens.

fn open_inbound_tunnel_engine() -> Result<HANDLE> {
    open_persistent_engine("rVPN IPv4 inbound tunnel block")
}

/// Production operations for the per-attempt inbound tunnel-interface block
/// (mirrors [`WIN32_IPV4_PERMIT_OPS`]).
pub const WIN32_INBOUND_TUNNEL_OPS: FilterEngineOps = FilterEngineOps {
    open: open_inbound_tunnel_engine,
    add: add_filter_from_spec,
    delete: delete_filter_by_key,
    close: close_engine,
};

/// Install the per-attempt inbound tunnel-interface block: inbound accepts
/// arriving on the wintun adapter identified by `tunnel_luid` are blocked at
/// a weight above the LAN permits. Installed per attempt and deleted with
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
    // Closing the handle removes NOTHING: every filter installed through it
    // is persistent. Deletion is explicit — delete_filter_by_key per plan,
    // or the provider enumeration in wipe_all_rvpn_filters.
    info!("WFP engine close requested (handle {:?})", engine);
    unsafe {
        let _ = FwpmEngineClose0(engine);
    }
}

/// Delete one persistent filter by key. FWP_E_FILTER_NOT_FOUND is success:
/// the filter being already gone (a repeated delete, the boot wipe racing a
/// Disconnect) is exactly the state the delete wanted.
fn delete_filter_by_key(engine: HANDLE, key: GUID) -> Result<()> {
    let err = unsafe { FwpmFilterDeleteByKey0(engine, &key) };
    if err == 0 || err == FWP_E_FILTER_NOT_FOUND {
        Ok(())
    } else {
        bail!(
            "FwpmFilterDeleteByKey0 failed: {}",
            windows::core::Error::from_win32()
        )
    }
}

/// Delete a plan's filter keys one by one. Best effort: a failure on one
/// key does not skip the rest; the first error is reported after all keys
/// were attempted. Used by both guard types' `delete()` and by the partial
/// install rollback in [`install_plan`].
fn delete_keys_with_ops(
    engine: HANDLE,
    keys: &[GUID],
    delete: fn(HANDLE, GUID) -> Result<()>,
) -> Result<()> {
    let mut first_err = None;
    for &key in keys {
        if let Err(e) = delete(engine, key) {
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

/// Delete EVERY filter under the rVPN provider and return how many were
/// deleted. Backs the boot wipe (first service start of a boot, see
/// boot.rs) and the `--reset-filters` admin recovery hatch. The provider
/// not existing (never connected, or right after a previous wipe) is zero
/// filters, not an error.
pub fn wipe_all_rvpn_filters() -> Result<usize> {
    let engine = open_raw_engine("rVPN filter wipe")?;
    let result = wipe_all_rvpn_filters_on(engine);
    close_engine(engine);
    result
}

fn wipe_all_rvpn_filters_on(engine: HANDLE) -> Result<usize> {
    let mut provider_key = RVPN_PROVIDER_KEY;
    let template = FWPM_FILTER_ENUM_TEMPLATE0 {
        providerKey: &mut provider_key,
        ..Default::default()
    };
    let mut enum_handle = HANDLE::default();
    let err = unsafe { FwpmFilterCreateEnumHandle0(engine, Some(&template), &mut enum_handle) };
    if err == FWP_E_PROVIDER_NOT_FOUND {
        return Ok(0);
    }
    check(err, "FwpmFilterCreateEnumHandle0")?;
    // Collect every key BEFORE deleting anything: deleting through an open
    // enum handle disturbs its pagination.
    let mut keys: Vec<GUID> = Vec::new();
    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = ptr::null_mut();
        let mut num: u32 = 0;
        let err = unsafe { FwpmFilterEnum0(engine, enum_handle, 256, &mut entries, &mut num) };
        if err == FWP_E_PROVIDER_NOT_FOUND {
            break;
        }
        check(err, "FwpmFilterEnum0")?;
        if num == 0 {
            break;
        }
        for i in 0..num as isize {
            let entry = unsafe { *entries.offset(i) };
            keys.push(unsafe { (*entry).filterKey });
        }
        let mut mem: *mut core::ffi::c_void = entries.cast();
        unsafe { FwpmFreeMemory0(&mut mem) };
    }
    unsafe {
        let _ = FwpmFilterDestroyEnumHandle0(engine, enum_handle);
    }
    let count = keys.len();
    delete_keys_with_ops(engine, &keys, delete_filter_by_key)?;
    info!("wiped {count} rVPN WFP filter(s)");
    Ok(count)
}

/// Convert a plan filter to FWPM_FILTER0 and add it. The keepers returned
/// by [`to_fwpm_conditions`] hold the values the condition pointers
/// reference (LUID boxes, addr+mask boxes) alive until FwpmFilterAdd0 has
/// copied them (FwpmFilterAdd0 is synchronous).
fn add_filter_from_spec(engine: HANDLE, filter: &FilterSpec) -> Result<GUID> {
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
    static DNS_DELETED: Mutex<Vec<GUID>> = Mutex::new(Vec::new());
    static DNS_CLOSED: AtomicUsize = AtomicUsize::new(0);
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn stub_open() -> Result<HANDLE> {
        Ok(HANDLE(0xdead_beefusize as *mut core::ffi::c_void))
    }

    fn stub_add(_engine: HANDLE, filter: &FilterSpec) -> Result<GUID> {
        let mut added = DNS_ADDED.lock().unwrap();
        added.push(filter.name.to_string());
        Ok(GUID::from_u128(added.len() as u128))
    }

    fn stub_fail_on_third(_engine: HANDLE, filter: &FilterSpec) -> Result<GUID> {
        let mut added = DNS_ADDED.lock().unwrap();
        if added.len() == 2 {
            bail!("injected WFP failure");
        }
        added.push(filter.name.to_string());
        Ok(GUID::from_u128(added.len() as u128))
    }

    fn stub_delete(_engine: HANDLE, key: GUID) -> Result<()> {
        DNS_DELETED.lock().unwrap().push(key);
        Ok(())
    }

    fn stub_close(_engine: HANDLE) {
        DNS_CLOSED.fetch_add(1, Ordering::SeqCst);
    }

    fn dns_test_ops(add: fn(HANDLE, &FilterSpec) -> Result<GUID>) -> FilterEngineOps {
        FilterEngineOps {
            open: stub_open,
            add,
            delete: stub_delete,
            close: stub_close,
        }
    }

    /// Persistent filters: the guard's drop closes ONLY the engine handle —
    /// the filters stay until an explicit `delete()` (Disconnect / attempt
    /// swap), which removes every installed key.
    #[test]
    fn dns_guard_delete_removes_all_filters_drop_only_closes_engine() {
        let _lock = TEST_LOCK.lock().unwrap();
        DNS_ADDED.lock().unwrap().clear();
        DNS_DELETED.lock().unwrap().clear();
        DNS_CLOSED.store(0, Ordering::SeqCst);
        let expected = dns_filter_plan(TEST_TUNNEL_LUID).len();

        // Drop without delete: the engine closes, nothing is removed.
        {
            let guard = block_dns_with_ops(TEST_TUNNEL_LUID, dns_test_ops(stub_add))
                .expect("dns block installs");
            {
                let names = DNS_ADDED.lock().unwrap();
                assert_eq!(names.len(), expected);
                // The LAN name-resolution blocks install through the seam
                // too, one per LAN port.
                assert_eq!(
                    names
                        .iter()
                        .filter(|n| n.as_str() == "rVPN LAN name-resolution block")
                        .count(),
                    lan_name_resolution_ports().len()
                );
            }
            drop(guard);
        }
        assert_eq!(DNS_CLOSED.load(Ordering::SeqCst), 1);
        assert!(
            DNS_DELETED.lock().unwrap().is_empty(),
            "dropping a guard never deletes its persistent filters"
        );

        // Explicit delete: every installed key is removed.
        {
            let guard = block_dns_with_ops(TEST_TUNNEL_LUID, dns_test_ops(stub_add))
                .expect("dns block installs");
            guard.delete().expect("delete succeeds");
            assert_eq!(
                DNS_DELETED.lock().unwrap().len(),
                expected,
                "delete removes every installed filter by key"
            );
            drop(guard);
        }
        assert_eq!(DNS_CLOSED.load(Ordering::SeqCst), 2);
    }

    /// A failed filter add must leave nothing behind: with persistent
    /// filters the engine close removes nothing, so the keys installed
    /// before the failure are deleted explicitly and no guard is handed out.
    #[test]
    fn dns_install_failure_cleans_up() {
        let _lock = TEST_LOCK.lock().unwrap();
        DNS_ADDED.lock().unwrap().clear();
        DNS_DELETED.lock().unwrap().clear();
        DNS_CLOSED.store(0, Ordering::SeqCst);
        let result = block_dns_with_ops(TEST_TUNNEL_LUID, dns_test_ops(stub_fail_on_third));
        assert!(result.is_err());
        assert_eq!(
            DNS_DELETED.lock().unwrap().len(),
            2,
            "the two filters installed before the failure are deleted by key"
        );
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
        add: fn(HANDLE, &FilterSpec) -> Result<GUID>,
        close: fn(HANDLE),
    ) -> FilterEngineOps {
        FilterEngineOps {
            open: stub_open,
            add,
            delete: stub_delete,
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

    /// The session transport block installs through the seam like every
    /// other plan: persistent filters are removed only by `delete()`; drop
    /// closes the engine exactly once.
    #[test]
    fn transport_guard_delete_removes_filters_drop_only_closes_engine() {
        let _lock = TEST_LOCK.lock().unwrap();
        DNS_ADDED.lock().unwrap().clear();
        DNS_DELETED.lock().unwrap().clear();
        DNS_CLOSED.store(0, Ordering::SeqCst);
        let expected = transport_dns_block_plan().len();
        {
            let guard = block_off_tunnel_dns_transport_with_ops(dns_test_ops(stub_add))
                .expect("transport dns block installs");
            assert_eq!(DNS_ADDED.lock().unwrap().len(), expected);
            guard.delete().expect("delete succeeds");
            assert_eq!(DNS_DELETED.lock().unwrap().len(), expected);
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
    /// install exactly once and are neither deleted nor closed between
    /// attempts; each attempt's tunnel permits (DNS and IPv4, both pinned to
    /// that attempt's new LUID) install for the attempt and are DELETED with
    /// it (dropping a guard only closes its engine); only the explicit
    /// Disconnect deletes the session blocks' keys, and the block engines
    /// close when the guards drop — exactly once each.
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
        DNS_DELETED.lock().unwrap().clear();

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
        // attempt ends their filters are deleted explicitly (fail closed),
        // then the guards drop, closing their engines...
        let dns_permit1 =
            permit_tunnel_dns_with_ops(0xaaaa_aaaa, dns_permit_ops).expect("attempt-1 DNS permit");
        let dns_transport_permit1 =
            permit_tunnel_dns_transport_with_ops(0xaaaa_aaaa, dns_transport_permit_ops)
                .expect("attempt-1 transport DNS permit");
        let ipv4_permit1 = permit_tunnel_ipv4_with_ops(0xaaaa_aaaa, ipv4_permit_ops)
            .expect("attempt-1 IPv4 permit");
        ipv4_permit1.delete().expect("attempt-1 IPv4 permit deleted");
        dns_transport_permit1
            .delete()
            .expect("attempt-1 transport DNS permit deleted");
        dns_permit1.delete().expect("attempt-1 DNS permit deleted");
        assert_eq!(
            DNS_DELETED.lock().unwrap().len(),
            ipv4_tunnel_permit_plan(0xaaaa_aaaa).len()
                + transport_dns_permit_plan(0xaaaa_aaaa).len()
                + dns_tunnel_permit_plan(0xaaaa_aaaa).len(),
            "the attempt swap deletes exactly the attempt's permit filters"
        );
        drop(ipv4_permit1);
        drop(dns_transport_permit1);
        drop(dns_permit1);
        assert_eq!(PERMIT_DNS_CLOSED.load(Ordering::SeqCst), 1);
        assert_eq!(PERMIT_DNS_TRANSPORT_CLOSED.load(Ordering::SeqCst), 1);
        assert_eq!(PERMIT_IPV4_CLOSED.load(Ordering::SeqCst), 1);
        // ...but the session blocks are untouched across the reconnect.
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
        assert_eq!(IPV6_INSTALLED.load(Ordering::SeqCst), 1);
        assert_eq!(IPV6_CLOSED.load(Ordering::SeqCst), 0);
        assert_eq!(SESSION_DNS_CLOSED.load(Ordering::SeqCst), 0);
        assert_eq!(SESSION_DNS_TRANSPORT_CLOSED.load(Ordering::SeqCst), 0);
        assert_eq!(SESSION_IPV4_CLOSED.load(Ordering::SeqCst), 0);
        assert_eq!(INBOUND_CLOSED.load(Ordering::SeqCst), 0);

        // Dropping the attempt-2 permits without delete closes only their
        // engines: persistent filters are never removed by drop.
        let deleted_before_drop = DNS_DELETED.lock().unwrap().len();
        drop(ipv4_permit2);
        drop(dns_transport_permit2);
        drop(dns_permit2);
        assert_eq!(PERMIT_DNS_CLOSED.load(Ordering::SeqCst), 2);
        assert_eq!(PERMIT_DNS_TRANSPORT_CLOSED.load(Ordering::SeqCst), 2);
        assert_eq!(PERMIT_IPV4_CLOSED.load(Ordering::SeqCst), 2);
        assert_eq!(
            DNS_DELETED.lock().unwrap().len(),
            deleted_before_drop,
            "dropping a guard never deletes persistent filters"
        );

        // Explicit Disconnect tears the session down: every session filter
        // is deleted by key, and each block engine closes exactly once when
        // the guards drop.
        let session_filter_count = STUB_IPV6_KEY_COUNT as usize
            + dns_block_filter_plan().len()
            + transport_dns_block_plan().len()
            + ipv4_kill_switch_filter_plan(TEST_SERVER_IP, TEST_SERVER_PORT).len()
            + inbound_v4_filter_plan().len();
        blocks.delete().expect("disconnect deletes the session blocks");
        assert_eq!(
            DNS_DELETED.lock().unwrap().len(),
            deleted_before_drop + session_filter_count,
            "disconnect deletes every session filter by key"
        );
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

    /// The per-attempt guard installs the block once; `delete()` removes its
    /// key (the attempt swap), and drop closes the engine exactly once,
    /// mirroring the tunnel permits' attempt lifetime.
    #[test]
    fn tunnel_block_guard_delete_then_drop() {
        let _lock = TEST_LOCK.lock().unwrap();
        DNS_ADDED.lock().unwrap().clear();
        DNS_DELETED.lock().unwrap().clear();
        DNS_CLOSED.store(0, Ordering::SeqCst);
        {
            let guard = block_tunnel_inbound_with_ops(TEST_TUNNEL_LUID, dns_test_ops(stub_add))
                .expect("tunnel-interface block installs");
            assert_eq!(DNS_ADDED.lock().unwrap().len(), 1);
            guard.delete().expect("delete succeeds");
            assert_eq!(DNS_DELETED.lock().unwrap().len(), 1);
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

    /// Dummy key count in the shape of the real IPv6 plan (permit + block
    /// per layer, plus the link-local inbound permit).
    const STUB_IPV6_KEY_COUNT: u128 = 5;

    fn stub_ipv6_install_ok(_engine: HANDLE) -> Result<Vec<GUID>> {
        IPV6_INSTALLED.fetch_add(1, Ordering::SeqCst);
        Ok((1..=STUB_IPV6_KEY_COUNT).map(GUID::from_u128).collect())
    }

    fn stub_ipv6_install_fail(_engine: HANDLE) -> Result<Vec<GUID>> {
        bail!("injected WFP failure")
    }

    fn stub_ipv6_close(_engine: HANDLE) {
        IPV6_CLOSED.fetch_add(1, Ordering::SeqCst);
    }

    fn ipv6_test_ops(install: fn(HANDLE) -> Result<Vec<GUID>>) -> Ipv6BlockOps {
        Ipv6BlockOps {
            open: stub_open,
            install,
            delete: stub_delete,
            close: stub_ipv6_close,
        }
    }

    /// Persistent filters: drop closes ONLY the engine handle; the keys are
    /// removed by the explicit `delete()` (Disconnect / boot wipe).
    #[test]
    fn ipv6_guard_delete_removes_filters_drop_only_closes_engine() {
        let _lock = TEST_LOCK.lock().unwrap();
        DNS_DELETED.lock().unwrap().clear();
        IPV6_CLOSED.store(0, Ordering::SeqCst);
        {
            let guard = block_ipv6_with_ops(ipv6_test_ops(stub_ipv6_install_ok))
                .expect("ipv6 block installs");
            guard.delete().expect("delete succeeds");
            assert_eq!(
                DNS_DELETED.lock().unwrap().len(),
                STUB_IPV6_KEY_COUNT as usize,
                "delete removes every installed key"
            );
            drop(guard);
        }
        assert_eq!(IPV6_CLOSED.load(Ordering::SeqCst), 1);
    }

    /// A failed IPv6 block install must be an error — the caller treats that
    /// error as fail-closed (tear down and retry, never reporting connected
    /// without the block) — and must hand out no guard: the engine is
    /// closed. (The seam's install returns no partial keys, so there is
    /// nothing to delete on this path.)
    #[test]
    fn ipv6_install_failure_is_fail_closed_and_cleans_up() {
        let _lock = TEST_LOCK.lock().unwrap();
        IPV6_CLOSED.store(0, Ordering::SeqCst);
        let result = block_ipv6_with_ops(ipv6_test_ops(stub_ipv6_install_fail));
        assert!(result.is_err());
        assert_eq!(IPV6_CLOSED.load(Ordering::SeqCst), 1);
    }
}
