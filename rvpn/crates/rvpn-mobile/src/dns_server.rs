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

//! Local DNS Server for Android VPN
//!
//! This module implements a local DNS server that:
//! 1. Binds to 127.0.0.1:53 (or configured port)
//! 2. Receives DNS queries from the system
//! 3. Routes queries based on split tunnel rules:
//!    - Local/bypass domains → System resolver
//!    - Remote domains → DoH through WebSocket tunnel
//!
//! Uses hickory-proto for DNS protocol handling.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{rdata, Name, RData, Record, RecordType};
use tokio::net::UdpSocket;
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

use crate::doh_client::DohClient;
use crate::route_map::RouteMap;
use rvpn_split_tunnel::DnsResolver;
use rvpn_split_tunnel::{Router, RoutingDecision as SplitTunnelRoutingDecision, SplitTunnel};

/// DNS query routing decision (matches rvpn-client RoutingDecision)
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RoutingDecision {
    /// Use local system resolver (bypass tunnel)
    Bypass,
    /// Use remote DoH through tunnel
    Tunnel,
    /// Block the connection
    Block,
}

impl From<SplitTunnelRoutingDecision> for RoutingDecision {
    fn from(decision: SplitTunnelRoutingDecision) -> Self {
        match decision {
            SplitTunnelRoutingDecision::Bypass => RoutingDecision::Bypass,
            SplitTunnelRoutingDecision::Tunnel => RoutingDecision::Tunnel,
            SplitTunnelRoutingDecision::Block => RoutingDecision::Block,
        }
    }
}

/// Local DNS Server
pub struct DnsServer {
    /// Split tunnel for routing decisions
    split_tunnel: Arc<RwLock<SplitTunnel>>,
    /// DoH client for tunneled queries (optional — if None, uses system DNS for all)
    doh_client: Option<Arc<DohClient>>,
    /// Bind address for the DNS server
    bind_addr: String,
    /// DNS resolver with caching
    dns_resolver: Arc<DnsResolver>,
    /// Public nameservers for bypass domain resolution (direct UDP, avoids loopback)
    nameservers: Vec<SocketAddr>,
    /// Whether to filter AAAA queries. Defaults to true because the upstream
    /// VPN servers are currently IPv4-only; returning empty AAAA responses
    /// prevents dual-stack apps from waiting on IPv6 timeouts.
    filter_aaaa: bool,
    /// Multi-server routing table. When set, `Tunnel` decisions are refined
    /// per domain: `router.choose(domain)` may name a secondary exit, whose
    /// DoH client (from `extra_doh_clients`) resolves the query instead of
    /// the default exit's. `None` = single-server, identical to before.
    router: Option<Arc<Router>>,
    /// Per-secondary-exit DoH clients, keyed by exit name. Each keeps its
    /// own persistent `/dns` WebSocket and its own cache.
    extra_doh_clients: HashMap<String, Arc<DohClient>>,
    /// Shared with the uplink demux: every A address in a secondary-exit
    /// answer is recorded here so packets to it take the same exit.
    route_map: Option<Arc<std::sync::Mutex<RouteMap>>>,
    /// Pre-warm hook: called with the exit name when a routed domain is
    /// resolved, so the exit's TUN session starts before its first packet
    /// arrives. Holds a `Weak<IosTunClient>` internally to avoid a
    /// client ↔ DNS server reference cycle.
    prewarm: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    /// Hostnames of the VPN exit servers themselves (default + secondary
    /// exits). These must NEVER resolve through the tunnel: the tunnel's
    /// own reconnect path depends on resolving them, so routing them via
    /// the DoH client is a circular dependency that deadlocks reconnection
    /// whenever the session is down (DoH fails → ServFail → connect fails →
    /// DoH still fails…). They always take the direct-UDP bypass path.
    server_hostnames: Vec<String>,
    /// Custom DNS mode (public #66): when set, Tunnel-decision queries
    /// go to the USER's resolvers through the tunnel itself — never the
    /// server's /dns. Bypass/server-host/block handling is unchanged.
    custom_dns: Option<Arc<crate::tunnel_dns::TunnelDnsClient>>,
    /// Per-exit uplink lookup for custom mode: a name
    /// routed to a secondary exit resolves through THAT exit's session,
    /// so the answer is geo-correct for the exit its traffic will take.
    /// Returns None for an unknown exit name (that query ServFails —
    /// silently resolving via the default exit would defeat the routing
    /// rules).
    #[allow(clippy::type_complexity)]
    custom_exit_uplink:
        Option<Arc<dyn Fn(&str) -> Option<crate::tunnel_dns::Uplink> + Send + Sync>>,
    /// The physical network's DNS servers, supplied by the platform
    /// (interface/DHCP; Android: the underlying network's link
    /// properties, never the VPN network's). Used for bypass lookups
    /// in custom mode (option B). None until the platform reports.
    /// Locked so the platform can update it at runtime (a Wi-Fi to
    /// cellular handover changes the physical DNS).
    physical_dns: std::sync::RwLock<Option<Vec<SocketAddr>>>,
    /// The self-loop-filtered form of the raw list, refreshed only
    /// when the list or the tunnel context changes — not per query.
    physical_dns_effective: std::sync::RwLock<Vec<SocketAddr>>,
    /// The address the proxy actually bound (port-fallback aware):
    /// the self-loop filter refuses local addresses on THIS port, so
    /// a fallback bind is guarded too.
    bound_addr: std::sync::RwLock<Option<SocketAddr>>,
    /// Option B stale list: on iOS a path change marks the physical
    /// list STALE — it must not be used (the old router's address can
    /// be a different host on the new network), but instead of failing
    /// closed, decision and bypass lookups go through the user's
    /// custom resolvers over the tunnel until the platform reports the
    /// new network's list. Cleared by set_physical_dns / an update.
    physical_stale: std::sync::atomic::AtomicBool,
}

/// Weak handle to the running DNS server, so the FFI's
/// network-change update reaches it without the platform holding a
/// reference (the server owns its own lifetime via run()).
static RUNNING_DNS_SERVER: std::sync::RwLock<Option<std::sync::Weak<DnsServer>>> =
    std::sync::RwLock::new(None);

/// The self-loop filter for the physical-DNS list, applied at every
/// use: drop the tunnel's own IP, the TUN's internal DNS servers (the
/// live context the session published), and our own listen socket —
/// for a wildcard bind, any LOCAL interface address on the bind port
/// (a query to it loops straight back into this proxy). Same host on
/// another port stays valid (a local dnsmasq is legitimate).
/// Limit: the local-interface set is read when this runs, so a
/// wildcard bind with a silent DHCP renewal (no network-change event)
/// keeps the old local-IP set until the next list or context change.
fn filter_physical_list(
    servers: &[SocketAddr],
    bind_addr: &str,
    bound_addr: Option<SocketAddr>,
) -> Vec<SocketAddr> {
    let ctx = TUN_DNS_CONTEXT
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let tunnel_ip = ctx.0.map(|ip| ip.to_canonical());
    let internal: Vec<IpAddr> = ctx.1.iter().map(|ip| ip.to_canonical()).collect();
    // The actual bound address (post port-fallback) wins when known.
    let bind = bound_addr.or_else(|| bind_addr.parse::<SocketAddr>().ok());
    let local_ips: Vec<IpAddr> = match &bind {
        Some(b) if b.ip().to_canonical().is_unspecified() => local_interface_ips(),
        Some(b) => vec![b.ip()],
        None => Vec::new(),
    };
    let bind_port = bind.map(|b| b.port());
    servers
        .iter()
        .copied()
        .filter(|addr| {
            let ip = addr.ip().to_canonical();
            if Some(ip) == tunnel_ip {
                warn!("physical DNS entry {addr} is the tunnel IP; ignoring it (self-loop guard)");
                return false;
            }
            if internal.contains(&ip) {
                warn!("physical DNS entry {addr} is a TUN internal DNS server; ignoring it (self-loop guard)");
                return false;
            }
            let is_our_socket = bind_port.is_some_and(|port| {
                addr.port() == port && local_ips.iter().any(|l| l.to_canonical() == ip)
            });
            if is_our_socket {
                warn!("physical DNS entry {addr} is our own proxy address; ignoring it (self-loop guard)");
                return false;
            }
            true
        })
        .collect()
}

/// This host's interface addresses (for the wildcard-bind self-loop
/// check). Errors yield an empty list — the check then degrades to the
/// exact-bind comparison, never to refusing everything.
#[cfg(unix)]
fn local_interface_ips() -> Vec<IpAddr> {
    let mut out = Vec::new();
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return out;
        }
        let mut cur = head;
        while !cur.is_null() {
            let addr = (*cur).ifa_addr;
            if !addr.is_null() {
                match (*addr).sa_family as i32 {
                    libc::AF_INET => {
                        let sa = addr as *const libc::sockaddr_in;
                        out.push(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(
                            (*sa).sin_addr.s_addr,
                        ))));
                    }
                    libc::AF_INET6 => {
                        let sa = addr as *const libc::sockaddr_in6;
                        out.push(IpAddr::V6(std::net::Ipv6Addr::from(
                            (*sa).sin6_addr.s6_addr,
                        )));
                    }
                    _ => {}
                }
            }
            cur = (*cur).ifa_next;
        }
        libc::freeifaddrs(head);
    }
    out
}

#[cfg(not(unix))]
fn local_interface_ips() -> Vec<IpAddr> {
    Vec::new()
}

/// The latest physical-DNS state: an update that arrives before the
/// server publishes, or while no server runs, is NOT lost — publish
/// applies it. Staleness is part of the state, so a publish can never
/// re-apply a list as fresh after a stale mark.
/// Every read-modify-apply holds this lock, so a concurrent clear
/// and update can never interleave.
enum PhysicalDnsState {
    /// No report (fresh session, or cleared with no list).
    None,
    /// A fresh physical-DNS list.
    Fresh(Vec<SocketAddr>),
    /// The reported list, but stale (the network changed): lookups
    /// ride the tunnel until a fresh report arrives.
    Stale(Vec<SocketAddr>),
}

static PHYSICAL_DNS_LATEST: std::sync::RwLock<PhysicalDnsState> =
    std::sync::RwLock::new(PhysicalDnsState::None);

/// Live tunnel addressing for the physical-DNS self-loop filter: the
/// session publishes its tunnel IP and internal DNS servers when the
/// server's push arrives; set_physical_dns refuses those addresses
/// (a physical entry pointing at the tunnel loops into our own proxy).
/// Published late in the session on purpose: filtering uses whatever
/// is live at set_physical_dns time.
static TUN_DNS_CONTEXT: std::sync::RwLock<(Option<IpAddr>, Vec<IpAddr>)> =
    std::sync::RwLock::new((None, Vec::new()));

/// Publish the live tunnel addressing (called by the session when the
/// server pushes the virtual IP).
pub fn set_tun_dns_context(tunnel_ip: Option<IpAddr>, internal_dns: Vec<IpAddr>) {
    {
        let mut ctx = TUN_DNS_CONTEXT
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *ctx = (tunnel_ip, internal_dns);
    }
    // The session-start list was filtered before the tunnel had an
    // address — re-filter now that the context is live.
    let server = RUNNING_DNS_SERVER
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .as_ref()
        .and_then(|weak| weak.upgrade());
    if let Some(server) = server {
        server.refresh_physical_filter();
    }
}

fn publish_dns_server(server: &Arc<DnsServer>) {
    {
        let mut slot = RUNNING_DNS_SERVER
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *slot = Some(Arc::downgrade(server));
    }
    // The lock is held across the read AND the apply: a concurrent
    // update/clear (which takes the write lock) cannot land between
    // them and get lost.
    let latest = PHYSICAL_DNS_LATEST
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // A report newer than the config value wins (the app's path
    // monitor may have run while the tunnel was down). Staleness comes
    // with the state: a publish never un-stales a newer stale mark.
    match &*latest {
        PhysicalDnsState::None => {}
        PhysicalDnsState::Fresh(servers) => server.set_physical_dns(servers.clone()),
        PhysicalDnsState::Stale(servers) => {
            server.set_physical_dns(servers.clone());
            server.mark_physical_dns_stale();
        }
    }
}

fn apply_physical_dns_to_running(servers: Vec<SocketAddr>) {
    let server = RUNNING_DNS_SERVER
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .as_ref()
        .and_then(|weak| weak.upgrade());
    if let Some(server) = server {
        server.set_physical_dns(servers);
    }
}

/// Update the physical network's DNS servers (option B): called from
/// the FFI when the platform reports them — at start via config, and
/// at runtime from the path monitor / onLinkPropertiesChanged of the
/// underlying network. Recorded even with no server running.
pub fn update_physical_dns_runtime(servers: Vec<SocketAddr>) {
    let mut latest = PHYSICAL_DNS_LATEST
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *latest = PhysicalDnsState::Fresh(servers.clone());
    info!("physical DNS updated at runtime: {servers:?}");
    // Applied under the write lock: a publish or another update cannot
    // interleave and overwrite this value with an older one.
    apply_physical_dns_to_running(servers);
}

/// The serialization point for every test that touches the process-
/// wide runtime statics.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn runtime_statics_mutex() -> &'static std::sync::Mutex<()> {
    static RUNTIME_STATICS_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());
    &RUNTIME_STATICS_MUTEX
}

/// Test-only seed of the runtime physical-DNS report.
// Used from the ios_tun_ffi tests, which are cfg'd off on some feature
// combos.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn set_physical_dns_latest_for_tests(servers: Vec<SocketAddr>) {
    *PHYSICAL_DNS_LATEST
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = PhysicalDnsState::Fresh(servers);
}

/// Test-only read of the runtime physical-DNS report.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn physical_dns_latest_for_tests() -> Option<Vec<SocketAddr>> {
    match &*PHYSICAL_DNS_LATEST
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
    {
        PhysicalDnsState::Fresh(list) | PhysicalDnsState::Stale(list) => Some(list.clone()),
        PhysicalDnsState::None => None,
    }
}

/// Forget any recorded physical-DNS report and the tunnel context.
/// Called when a new session is CREATED (not at start): the mobile-
/// process statics survive a stop/start, and a stale report must never
/// override the new session's config — while an update that arrives
/// between create and start (the path monitor firing on the new
/// session) must survive to publish.
pub fn reset_physical_dns_runtime() {
    {
        let mut latest = PHYSICAL_DNS_LATEST
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *latest = PhysicalDnsState::None;
    }
    let mut ctx = TUN_DNS_CONTEXT
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *ctx = (None, Vec::new());
}

/// Mark the physical list stale on the running server:
/// iOS calls this on a path change — bypass lookups fall back to the
/// tunnel client instead of failing closed.
pub fn mark_physical_dns_stale_runtime() {
    // The write guard is held across the apply: an update/clear
    // (which applies under the same guard) can never interleave and
    // leave the forward path on a new list while the decision path
    // stays stale, or vice versa.
    let mut latest = PHYSICAL_DNS_LATEST
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // Staleness is recorded under the lock too: a concurrent publish
    // can never re-apply the list as fresh after this.
    let current = std::mem::replace(&mut *latest, PhysicalDnsState::None);
    *latest = match current {
        PhysicalDnsState::Fresh(list) => PhysicalDnsState::Stale(list),
        other => other,
    };
    let server = RUNNING_DNS_SERVER
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .as_ref()
        .and_then(|weak| weak.upgrade());
    if let Some(server) = server {
        info!("physical DNS marked stale; bypass lookups ride the tunnel until the platform reports the new network");
        server.mark_physical_dns_stale();
    }
}

/// Clear the physical network's DNS servers on a network change (fail
/// closed): bypass lookups SERVFAIL until the platform reports the new
/// network's servers. A clear and an update are ordered by the lock,
/// never overrides an update that already landed for the new network.
pub fn clear_physical_dns_runtime() {
    let mut latest = PHYSICAL_DNS_LATEST
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *latest = PhysicalDnsState::Fresh(Vec::new());
    info!(
        "physical DNS cleared (network changed); bypass lookups fail closed until the platform reports"
    );
    apply_physical_dns_to_running(Vec::new());
}

impl DnsServer {
    /// Default public nameservers for bypass domain resolution.
    /// Using multiple providers for redundancy. In custom dnsMode the
    /// user's own resolvers REPLACE this list (see set_custom_dns) —
    /// #79: bypass lookups then go to the user's resolvers over the
    /// physical network, never to these public defaults.
    const DEFAULT_NAMESERVERS: &[&str] = &["8.8.8.8:53", "1.1.1.1:53", "223.5.5.5:53"];

    /// Create a new DNS server with SplitTunnel for routing decisions
    pub fn new(split_tunnel: SplitTunnel) -> Self {
        let dns_resolver = split_tunnel.dns_resolver();
        let nameservers = Self::parse_nameservers(Self::DEFAULT_NAMESERVERS);
        Self {
            split_tunnel: Arc::new(RwLock::new(split_tunnel)),
            doh_client: None,
            bind_addr: "127.0.0.1:53".to_string(),
            dns_resolver,
            nameservers,
            filter_aaaa: true,
            router: None,
            extra_doh_clients: HashMap::new(),
            route_map: None,
            prewarm: None,
            server_hostnames: Vec::new(),
            custom_dns: None,
            custom_exit_uplink: None,
            physical_dns: std::sync::RwLock::new(None),
            physical_dns_effective: std::sync::RwLock::new(Vec::new()),
            bound_addr: std::sync::RwLock::new(None),
            physical_stale: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Create a new DNS server with custom bind address
    pub fn with_bind_addr(split_tunnel: SplitTunnel, bind_addr: String) -> Self {
        let dns_resolver = split_tunnel.dns_resolver();
        let nameservers = Self::parse_nameservers(Self::DEFAULT_NAMESERVERS);
        Self {
            split_tunnel: Arc::new(RwLock::new(split_tunnel)),
            doh_client: None,
            bind_addr,
            dns_resolver,
            nameservers,
            filter_aaaa: true,
            router: None,
            extra_doh_clients: HashMap::new(),
            route_map: None,
            prewarm: None,
            server_hostnames: Vec::new(),
            custom_dns: None,
            custom_exit_uplink: None,
            physical_dns: std::sync::RwLock::new(None),
            physical_dns_effective: std::sync::RwLock::new(Vec::new()),
            bound_addr: std::sync::RwLock::new(None),
            physical_stale: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Create a new DNS server with a DoH client for tunnel routing
    pub fn with_doh(
        split_tunnel: SplitTunnel,
        doh_client: Arc<DohClient>,
        bind_addr: String,
    ) -> Self {
        Self::with_doh_option(split_tunnel, Some(doh_client), bind_addr)
    }

    /// Create a new DNS server with an optional DoH client. Custom
    /// dnsMode passes None: building a DohClient does a blocking system
    /// lookup of the server hostname, a resolver path custom mode must
    /// not use.
    pub fn with_doh_option(
        split_tunnel: SplitTunnel,
        doh_client: Option<Arc<DohClient>>,
        bind_addr: String,
    ) -> Self {
        let dns_resolver = split_tunnel.dns_resolver();
        let nameservers = Self::parse_nameservers(Self::DEFAULT_NAMESERVERS);
        Self {
            split_tunnel: Arc::new(RwLock::new(split_tunnel)),
            doh_client,
            bind_addr,
            dns_resolver,
            nameservers,
            filter_aaaa: true,
            router: None,
            extra_doh_clients: HashMap::new(),
            route_map: None,
            prewarm: None,
            server_hostnames: Vec::new(),
            custom_dns: None,
            custom_exit_uplink: None,
            physical_dns: std::sync::RwLock::new(None),
            physical_dns_effective: std::sync::RwLock::new(Vec::new()),
            bound_addr: std::sync::RwLock::new(None),
            physical_stale: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Enable multi-server exit routing. After this, `Tunnel` decisions are
    /// refined through `router`: domains matching a secondary exit's rules
    /// resolve via that exit's DoH client, their A answers are recorded in
    /// `route_map`, and `prewarm` starts the exit's TUN session.
    pub fn set_multi_exit(
        &mut self,
        router: Arc<Router>,
        extra_doh_clients: HashMap<String, Arc<DohClient>>,
        route_map: Arc<std::sync::Mutex<RouteMap>>,
        prewarm: Arc<dyn Fn(&str) + Send + Sync>,
    ) {
        self.router = Some(router);
        self.extra_doh_clients = extra_doh_clients;
        self.route_map = Some(route_map);
        self.prewarm = Some(prewarm);
    }

    /// Declare the VPN exit servers' own hostnames. Queries for these are
    /// always answered via the direct-UDP bypass path, never the tunnel —
    /// the tunnel's reconnect logic depends on resolving them, so letting
    /// them go through DoH is a circular dependency (dead session → DoH
    /// ServFail → reconnect can't resolve the server → still dead).
    pub fn set_server_hostnames(&mut self, hostnames: Vec<String>) {
        self.server_hostnames = hostnames
            .into_iter()
            .map(|h| h.trim_end_matches('.').to_lowercase())
            .collect();
    }

    /// Report the physical network's DNS servers (option B, #79).
    /// In custom mode the shared resolver is restricted to exactly
    /// them: bypass lookups then reach the local network's DNS over
    /// the physical interface, with no built-in or system fallback.
    /// An empty list means "none found" — bypass lookups then fail
    /// (the caller SERVFAILs). Server mode ignores this list.
    /// Runtime-updatable: takes &self behind the lock, so the FFI's
    /// network-change call (rvpn_tun_update_physical_dns) can replace
    /// the list while the server is running. The RAW list is stored;
    /// the self-loop filter (tunnel IP, TUN internal DNS, our own
    /// listen socket) is applied at every use, so a tunnel address
    /// that appears after this call still filters out.
    pub fn set_physical_dns(&self, servers: Vec<SocketAddr>) {
        // Raw and filtered forms plus the restricted resolver move
        // together under this lock, so a concurrent context publish
        // (refresh_physical_filter) can never slip between them — and
        // the filter itself is computed inside the guard, so a context
        // publish landing between the computation and the write can
        // never install a list filtered against the OLD context.
        {
            let mut physical = self
                .physical_dns
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let effective = filter_physical_list(&servers, self.bind_addr(), self.bound_addr());
            if self.custom_dns.is_some() {
                self.dns_resolver.restrict_to_dns_servers(effective.clone());
                self.dns_resolver.set_tunnel_fallback(None);
            }
            *self
                .physical_dns_effective
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = effective;
            *physical = Some(servers);
        }
        // The list is in place before the stale flag clears: a lookup
        // in between must never send a query to the old network's
        // resolver.
        self.physical_stale
            .store(false, std::sync::atomic::Ordering::SeqCst);
        // A new list must not inherit 30s-old negative answers.
        self.dns_resolver.clear_failures();
    }

    /// Re-apply the self-loop filter to the restricted resolver when
    /// the tunnel context (tunnel IP, internal DNS) is published or
    /// cleared: the session-start list was stored before the tunnel
    /// had an address.
    pub fn refresh_physical_filter(&self) {
        if self.custom_dns.is_none() {
            return;
        }
        // The WRITE guard is held across the stale check, read,
        // filter, restrict and the effective-list write: a concurrent
        // set_physical_dns (same lock) can never slip between them and
        // leave the resolver on an older network's filtered list.
        let physical = self
            .physical_dns
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // While stale the decision path rides the tunnel fallback; do
        // not repopulate the restricted list. Checked under the guard:
        // a mark landing mid-refresh must not leave stale=true with
        // the old list reinstalled.
        if self
            .physical_stale
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        if let Some(raw) = physical.as_ref() {
            let effective = filter_physical_list(raw, self.bind_addr(), self.bound_addr());
            self.dns_resolver.restrict_to_dns_servers(effective.clone());
            *self
                .physical_dns_effective
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = effective;
        }
    }

    /// Mark the physical list stale (iOS path change with
    /// no re-discovery API): decision and bypass lookups then go
    /// through the user's custom resolvers over the tunnel — nothing
    /// leaves the physical interface for DNS until a fresh list
    /// arrives. No-op outside custom mode.
    pub fn mark_physical_dns_stale(&self) {
        if self.custom_dns.is_none() {
            return;
        }
        // The flag store and the restrict run under the same write
        // guard refresh_physical_filter holds, so the mark and a
        // mid-flight refresh serialize instead of interleaving into
        // stale=true with the old list reinstalled.
        let _physical = self
            .physical_dns
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.physical_stale
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.dns_resolver.clear_failures();
        // The stale list must not be queried; the tunnel fallback
        // carries decision lookups.
        self.dns_resolver.restrict_to_dns_servers(Vec::new());
        if let Some(client) = &self.custom_dns {
            let client = Arc::clone(client);
            self.dns_resolver
                .set_tunnel_fallback(Some(Arc::new(move |name: &str| {
                    let client = Arc::clone(&client);
                    let name = name.to_string();
                    Box::pin(async move {
                        client
                            .lookup(&name, RecordType::A)
                            .await
                            .map(|answers| {
                                answers.into_iter().map(|(ip, _ttl)| ip).collect::<Vec<_>>()
                            })
                            .map_err(|e| e.to_string())
                    })
                        as std::pin::Pin<
                            Box<
                                dyn std::future::Future<Output = Result<Vec<IpAddr>, String>>
                                    + Send,
                            >,
                        >
                })));
        }
    }

    /// The nameserver list for the bypass forward path: the physical
    /// list in custom mode (empty when the platform reported none —
    /// every bypass lookup then fails and the caller SERVFAILs), the
    /// configured defaults in server mode.
    fn bypass_nameservers(&self) -> Vec<SocketAddr> {
        if self.custom_dns.is_some() {
            if self
                .physical_stale
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Vec::new(); // stale: never queried
            }
            return self
                .physical_dns_effective
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
        }
        self.nameservers.clone()
    }

    /// Parse physical-DNS entries from config: bare IPv4/IPv6 literals
    /// (port 53) or host:port. Private and loopback addresses are
    /// expected here — the local network's DNS is usually the router —
    /// so, unlike custom resolvers, these are NOT F2-filtered.
    #[allow(dead_code)] // used from the JNI FFI (target-gated), not the host android build
    pub(crate) fn parse_physical_dns_servers(raw: &[String]) -> Vec<SocketAddr> {
        let mut out: Vec<SocketAddr> = Vec::new();
        for entry in raw {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            // Self-loop guard: a physical "resolver" pointing back at
            // our own proxy re-enters the proxy (measured: thousands
            // of re-entries per second, each hop spawning a task). The
            // proxy binds loopback; connect() treats the unspecified
            // address as localhost; broadcast/multicast can never be a
            // DNS server. All refused here.
            let self_loop = |addr: &SocketAddr| {
                // to_canonical: an IPv4-mapped IPv6 literal
                // (::ffff:127.0.0.1) must not slip past the v4 checks.
                let ip = addr.ip().to_canonical();
                ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || ip == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
            };
            let parsed = if let Ok(addr) = entry.parse::<SocketAddr>() {
                // A scoped link-local literal (fe80::1%en0) does not
                // parse here — it is dropped with the warn below; v6
                // link-local without a scope cannot be reached anyway.
                Some(addr)
            } else {
                entry
                    .parse::<IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, 53))
            };
            match parsed {
                Some(addr) if addr.port() == 0 => {
                    warn!("physical DNS entry {entry:?} has port 0; ignoring it");
                }
                Some(addr) if self_loop(&addr) => {
                    warn!(
                        "physical DNS entry {entry:?} is loopback/unspecified/broadcast/multicast; ignoring it (self-loop guard)"
                    );
                }
                Some(addr) => {
                    if !out.contains(&addr) {
                        out.push(addr);
                    }
                }
                None => {
                    warn!("physical DNS entry {entry:?} is not an IP literal; ignoring it");
                }
            }
            if out.len() >= 4 {
                warn!("physical DNS list capped at 4 servers; ignoring the rest");
                break;
            }
        }
        out
    }

    /// Pick the exit for a tunneled domain: the router's choice, or `None`
    /// for the default exit / when no router is configured.
    fn choose_exit(&self, domain: &str) -> Option<String> {
        let router = self.router.as_ref()?;
        let chosen = router.choose(domain);
        if chosen == rvpn_split_tunnel::DEFAULT_SERVER_NAME {
            None
        } else {
            Some(chosen.to_string())
        }
    }

    /// Select the DoH client for an exit: `None`/default exit → the primary
    /// client; a named exit → its dedicated client (`None` if somehow
    /// missing — the caller answers ServFail rather than silently falling
    /// back to another exit).
    fn doh_client_for(&self, exit: Option<&str>) -> Option<&Arc<DohClient>> {
        match exit {
            Some(name) => self.extra_doh_clients.get(name),
            None => self.doh_client.as_ref(),
        }
    }

    /// The TTL handed to the app AND learned into the route map for a
    /// routed answer: one clamped value (30s..=3600s), so the route-map
    /// entry never dies while the app still holds the answer
    /// (An app TTL of hours with a 1 h route entry dropped
    /// routed traffic back to the default exit).
    fn clamped_route_ttl(ttl_secs: u32) -> u32 {
        ttl_secs.clamp(30, 3600)
    }

    /// Record a secondary-exit answer: every A address goes into the shared
    /// route map (so the uplink demux sends those flows via this exit), and
    /// the pre-warm hook starts the exit's session. Never called for the
    /// default exit — absence from the route map already means "default".
    fn note_routed_answer(&self, exit: &str, addrs: &[IpAddr], ttl_secs: u32) {
        if let Some(route_map) = &self.route_map {
            // Clamp 30s..=3600s: a resolver-handed TTL of
            // hours would pin a stale exit long past the route's truth.
            let ttl = Duration::from_secs(ttl_secs.clamp(30, 3600) as u64);
            let mut map = route_map.lock().unwrap();
            for addr in addrs {
                if let IpAddr::V4(v4) = addr {
                    map.insert(IpAddr::V4(*v4), exit, ttl);
                }
            }
        }
        if let Some(prewarm) = &self.prewarm {
            prewarm(exit);
        }
    }

    /// Enable or disable AAAA query filtering.
    pub fn set_filter_aaaa(&mut self, enabled: bool) {
        self.filter_aaaa = enabled;
    }

    /// Enable custom DNS mode: Tunnel-decision queries go to the user's
    /// own resolvers through the tunnel (public #66).
    pub fn set_custom_dns(&mut self, client: Arc<crate::tunnel_dns::TunnelDnsClient>) {
        // #79 option B: in custom dnsMode, Bypass-decision
        // lookups (server hostnames, bypass countries/networks, proxy
        // decisions) resolve via the PHYSICAL NETWORK's own DNS servers,
        // supplied by the platform through set_physical_dns — never the
        // built-in defaults, never the user's custom resolvers (F2:
        // those see tunnel names only), and never a getaddrinfo/system
        // lookup (while capture is live on Apple that loops back into
        // our own proxy). The restriction is applied here and again on
        // every set_physical_dns update, whichever order they arrive.
        let physical = self
            .physical_dns
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        // Fail closed until the platform reports: with no
        // list at all the shared resolver would keep its defaults,
        // which are exactly the built-in servers option B forbids.
        self.dns_resolver
            .restrict_to_dns_servers(physical.unwrap_or_default());
        self.custom_dns = Some(client);
    }

    /// Wire the per-exit uplink lookup for custom mode
    pub fn set_custom_exit_uplink(
        &mut self,
        hook: Arc<dyn Fn(&str) -> Option<crate::tunnel_dns::Uplink> + Send + Sync>,
    ) {
        self.custom_exit_uplink = Some(hook);
    }

    /// Set custom upstream nameservers for bypass domain resolution.
    /// Accepts strings like "8.8.8.8:53" or "1.1.1.1:53".
    pub fn set_nameservers(&mut self, addrs: &[String]) {
        let parsed: Vec<SocketAddr> = addrs.iter().filter_map(|s| s.parse().ok()).collect();
        if !parsed.is_empty() {
            self.nameservers = parsed;
        }
    }

    fn parse_nameservers(addrs: &[&str]) -> Vec<SocketAddr> {
        addrs.iter().filter_map(|s| s.parse().ok()).collect()
    }

    /// Get the actual bound address (for port fallback)
    pub fn bind_addr(&self) -> &str {
        &self.bind_addr
    }

    /// The address the proxy actually bound, after any port fallback.
    fn bound_addr(&self) -> Option<SocketAddr> {
        *self
            .bound_addr
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Resolve a raw DNS query packet and return the raw DNS response packet.
    ///
    /// This is the synchronous FFI entry point — the NEDNSProxyProvider extension
    /// calls this directly instead of going through a local UDP server.
    pub async fn resolve_raw(&self, query_bytes: &[u8]) -> Result<Vec<u8>> {
        let request = Message::from_vec(query_bytes).context("Failed to parse DNS query")?;

        // Check routing decision
        let queries: Vec<&Query> = request.queries.iter().collect();
        if queries.is_empty() {
            return Err(anyhow::anyhow!("No questions in query"));
        }

        let name = queries[0].name();
        let query_type = queries[0].query_type();
        let domain = name.to_ascii();
        let domain = domain.trim_end_matches('.');

        // Filter AAAA
        if self.filter_aaaa && query_type == RecordType::AAAA {
            let response = self.make_base_response(&request);
            return response
                .to_vec()
                .context("Failed to serialize AAAA filter response");
        }

        // Route decision
        let decision = {
            let split_tunnel = self.split_tunnel.read().await;
            split_tunnel.decide_by_host(domain).await
        };

        match decision {
            SplitTunnelRoutingDecision::Block => {
                let mut response = self.make_base_response(&request);
                response.metadata.response_code = ResponseCode::NXDomain;
                response
                    .to_vec()
                    .context("Failed to serialize block response")
            }
            SplitTunnelRoutingDecision::Bypass => {
                // Forward raw query bytes to upstream DNS and return raw response
                self.forward_raw_dns(query_bytes, request.metadata.id, queries.first().copied())
                    .await
            }
            SplitTunnelRoutingDecision::Tunnel => {
                if self.custom_dns.is_some() {
                    // Guard: this path (dns_proxy_ffi) is unused on
                    // Android today, but if Apple's DNS proxy provider
                    // ever takes custom mode it must honour it here too
                    // rather than silently falling to DoH.
                    let exit = self.choose_exit(domain);
                    let response = self
                        .resolve_custom(&request, name, query_type, exit.as_deref())
                        .await;
                    return response
                        .to_vec()
                        .context("Failed to serialize custom response");
                }
                // Multi-server: a router may steer this domain to a
                // secondary exit; resolve via that exit's DoH client.
                let exit = self.choose_exit(domain);
                // Resolve via DoH and build minimal response
                self.resolve_tunnel_minimal(&request, name, query_type, domain, exit.as_deref())
                    .await
            }
        }
    }

    /// Forward raw DNS query to upstream nameservers and return raw response.
    async fn forward_raw_dns(
        &self,
        query_bytes: &[u8],
        expected_id: u16,
        expected_query: Option<&Query>,
    ) -> Result<Vec<u8>> {
        let nameservers = self.bypass_nameservers();
        // A dead resolver costs 3x3s plus backoff (~9.6s measured) per
        // attempt chain — over the 5s connect budget and, with up to 4
        // servers, minutes in total. Custom mode therefore makes ONE
        // tightly-capped attempt per resolver (well under 5s for the
        // worst-case 4-server list); server mode keeps the
        // loss-tolerant 3x3s retries.
        let custom = self.custom_dns.is_some();
        let (retries, timeout) = if custom {
            (0, std::time::Duration::from_millis(1200))
        } else {
            (2, std::time::Duration::from_secs(3))
        };
        // Custom mode is latency-critical: the whole loop must fit in
        // 2.5s, and the last attempt only gets the remaining budget —
        // 4 dead resolvers then never exceed 2.5s in total.
        let custom_deadline =
            custom.then(|| std::time::Instant::now() + std::time::Duration::from_millis(2500));
        for (idx, ns) in nameservers.iter().enumerate() {
            let timeout = match custom_deadline {
                Some(d) => {
                    let remaining = d.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    // Reserve 300ms per LATER attempt, then floor this
                    // one at 300ms: a healthy resolver behind dead ones
                    // still gets a real chance while 4 dead resolvers
                    // never exceed 2.5s in total.
                    let reserve = std::time::Duration::from_millis(
                        300 * (nameservers.len() - idx - 1) as u64,
                    );
                    remaining
                        .saturating_sub(reserve)
                        .min(timeout)
                        .max(std::time::Duration::from_millis(300))
                }
                None => timeout,
            };
            let ns = *ns;
            match Self::query_nameserver_udp_raw(
                ns,
                query_bytes,
                expected_id,
                expected_query,
                retries,
                timeout,
            )
            .await
            {
                Ok(response_bytes) => return Ok(response_bytes),
                Err(_) => continue,
            }
        }
        Err(anyhow::anyhow!("All upstream DNS servers failed"))
    }

    /// Custom dns_mode (public #66): Tunnel-decision queries resolve
    /// through the USER's resolvers via the tunnel itself. NODATA and
    /// NXDOMAIN are definitive; a total failure is ServFail.
    async fn resolve_custom(
        &self,
        request: &Message,
        name: &Name,
        query_type: RecordType,
        exit: Option<&str>,
    ) -> Message {
        let Some(client) = &self.custom_dns else {
            let mut response = self.make_base_response(request);
            response.metadata.response_code = ResponseCode::ServFail;
            return response;
        };
        if !matches!(query_type, RecordType::A | RecordType::AAAA) {
            // Not representable from an address lookup — NODATA.
            return self.make_base_response(request);
        }
        let domain = name.to_ascii().trim_end_matches('.').to_lowercase();
        // A routed name resolves through its exit's tunnel, so the
        // answer is geo-correct for where the traffic will leave. An
        // unknown exit ServFails rather than silently resolving via the
        // default exit (which would also poison the route map).
        let looked_up = match exit {
            Some(exit_name) => match self.custom_exit_uplink.as_ref().and_then(|h| h(exit_name)) {
                Some(uplink) => client.lookup_via(&domain, query_type, &uplink).await,
                None => {
                    warn!(
                        "custom DNS: no session for routed exit {exit_name}; ServFail for {domain}"
                    );
                    let mut response = self.make_base_response(request);
                    response.metadata.response_code = ResponseCode::ServFail;
                    return response;
                }
            },
            None => client.lookup(&domain, query_type).await,
        };
        match looked_up {
            Ok(addrs) => {
                // Learn the answer into the route map with the ANSWER's
                // TTL (a fixed 60 s let long-lived flows
                // fall back to the default exit), so the traffic follows
                // the exit the name resolved through. ONE clamped
                // minimum feeds the route map AND every record handed
                // to the app, as the DoH paths already do: a raw minimum
                // for the route with per-record clamps for the app let
                // the route die while the app still held the answer
                // (the same clamp in a rarer shape).
                let ttl =
                    Self::clamped_route_ttl(addrs.iter().map(|(_, t)| *t).min().unwrap_or(60));
                if let Some(exit_name) = exit {
                    let plain: Vec<IpAddr> = addrs.iter().map(|(a, _)| *a).collect();
                    self.note_routed_answer(exit_name, &plain, ttl);
                }
                let mut response = self.make_base_response(request);
                response.metadata.response_code = ResponseCode::NoError;
                for (addr, _ttl) in addrs {
                    match addr {
                        IpAddr::V4(v4) if query_type == RecordType::A => {
                            response.add_answer(Record::from_rdata(
                                name.clone(),
                                ttl,
                                RData::A(rdata::A(v4)),
                            ));
                        }
                        IpAddr::V6(v6) if query_type == RecordType::AAAA => {
                            response.add_answer(Record::from_rdata(
                                name.clone(),
                                ttl,
                                RData::AAAA(rdata::AAAA(v6)),
                            ));
                        }
                        _ => {}
                    }
                }
                response
            }
            Err(e) => {
                warn!("custom DNS resolution failed for {}: {}", domain, e);
                let mut response = self.make_base_response(request);
                response.metadata.response_code = ResponseCode::ServFail;
                response
            }
        }
    }

    /// Resolve a tunnel domain via DoH, returning a minimal response.
    /// `exit` is the chosen secondary exit name (`None` = default exit).
    async fn resolve_tunnel_minimal(
        &self,
        request: &Message,
        name: &Name,
        query_type: RecordType,
        domain: &str,
        exit: Option<&str>,
    ) -> Result<Vec<u8>> {
        let qtype_num: u16 = match query_type {
            RecordType::A => 1,
            RecordType::AAAA => 28,
            _ => {
                let response = self.make_base_response(request);
                return response.to_vec().context("Failed to serialize response");
            }
        };

        let client = match self.doh_client_for(exit) {
            Some(c) => c,
            None => {
                if let Some(exit) = exit {
                    warn!("No DoH client for exit '{}' (domain {})", exit, domain);
                }
                let mut response = self.make_base_response(request);
                response.metadata.response_code = ResponseCode::ServFail;
                return response.to_vec().context("Failed to serialize ServFail");
            }
        };

        // Try cache first
        if let Some(cached) = client.lookup_cached(domain, qtype_num).await {
            let ttl = Self::clamped_route_ttl(
                client
                    .get_cached_ttl(domain, qtype_num)
                    .await
                    .unwrap_or(14400),
            );
            if let Some(exit) = exit {
                self.note_routed_answer(exit, &cached, ttl);
            }
            let mut response = self.make_base_response(request);
            response.metadata.response_code = ResponseCode::NoError;
            // First matching record only
            for addr in &cached {
                match addr {
                    IpAddr::V4(v4) if query_type == RecordType::A => {
                        response.add_answer(Record::from_rdata(
                            name.clone(),
                            ttl,
                            RData::A(rdata::A(*v4)),
                        ));
                        break;
                    }
                    IpAddr::V6(v6) if query_type == RecordType::AAAA => {
                        response.add_answer(Record::from_rdata(
                            name.clone(),
                            ttl,
                            RData::AAAA(rdata::AAAA(*v6)),
                        ));
                        break;
                    }
                    _ => {}
                }
            }
            return response
                .to_vec()
                .context("Failed to serialize cached response");
        }

        // Cache miss — resolve via DoH
        match client.resolve(domain, qtype_num).await {
            Ok(addrs) => {
                let ttl = Self::clamped_route_ttl(
                    client
                        .get_cached_ttl(domain, qtype_num)
                        .await
                        .unwrap_or(14400),
                );
                if let Some(exit) = exit {
                    self.note_routed_answer(exit, &addrs, ttl);
                }
                let mut response = self.make_base_response(request);
                response.metadata.response_code = ResponseCode::NoError;
                for addr in &addrs {
                    match addr {
                        IpAddr::V4(v4) if query_type == RecordType::A => {
                            response.add_answer(Record::from_rdata(
                                name.clone(),
                                ttl,
                                RData::A(rdata::A(*v4)),
                            ));
                            break;
                        }
                        IpAddr::V6(v6) if query_type == RecordType::AAAA => {
                            response.add_answer(Record::from_rdata(
                                name.clone(),
                                ttl,
                                RData::AAAA(rdata::AAAA(*v6)),
                            ));
                            break;
                        }
                        _ => {}
                    }
                }
                response
                    .to_vec()
                    .context("Failed to serialize DoH response")
            }
            Err(e) => {
                warn!("DoH resolution failed for {}: {}", domain, e);
                let mut response = self.make_base_response(request);
                response.metadata.response_code = ResponseCode::ServFail;
                response.to_vec().context("Failed to serialize ServFail")
            }
        }
    }

    /// Try to bind with fallback ports (5453, 5353, 1053, etc.). Port zero
    /// requests one OS-assigned port and never falls back to a fixed port.
    async fn try_bind_with_fallback(primary: SocketAddr) -> Result<UdpSocket> {
        if primary.port() == 0 {
            let socket = UdpSocket::bind(primary)
                .await
                .with_context(|| format!("Failed to bind DNS to {}", primary))?;
            info!("DNS server bound to {}", socket.local_addr()?);
            return Ok(socket);
        }

        let ports = [primary.port(), 5353, 1053, 15353, 1153];
        let ip = primary.ip();

        for port in ports {
            let addr = SocketAddr::new(ip, port);
            match UdpSocket::bind(addr).await {
                Ok(socket) => {
                    info!("DNS server bound to {}", addr);
                    return Ok(socket);
                }
                Err(e) => {
                    warn!("Failed to bind DNS to {}: {}", addr, e);
                }
            }
        }

        Err(anyhow::anyhow!("All fallback ports failed"))
    }

    /// Start the DNS server (runs indefinitely)
    pub async fn run(self: Arc<Self>) -> Result<()> {
        self.run_with_ready(|_| {}).await
    }

    /// Start the DNS server and report its actual bound address before serving.
    pub async fn run_with_ready<F>(self: Arc<Self>, ready: F) -> Result<()>
    where
        F: FnOnce(SocketAddr) + Send,
    {
        publish_dns_server(&self);
        let bind_addr: SocketAddr = self.bind_addr.parse().context("Invalid bind address")?;

        // Try to bind to the address - if primary port fails, try fallback ports
        let socket = Arc::new(
            Self::try_bind_with_fallback(bind_addr)
                .await
                .context("Failed to bind DNS UDP socket on any port")?,
        );
        // The wildcard self-loop guard filters against the ACTUAL
        // bound port, so a fallback-port bind is guarded too.
        if let Ok(actual) = socket.local_addr() {
            let previous = self
                .bound_addr
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .replace(actual);
            if previous.is_none() {
                // The stored list may now need re-filtering against
                // the real port.
                self.refresh_physical_filter();
            }
        }
        ready(
            socket
                .local_addr()
                .context("Failed to read DNS bound address")?,
        );

        // Use a larger buffer to handle EDNS/larger responses
        let mut buf = [0u8; 4096];

        loop {
            match socket.recv_from(&mut buf).await {
                Ok((len, client_addr)) => {
                    let data = buf[..len].to_vec();
                    let server = self.clone();
                    let sock = socket.clone();

                    tokio::spawn(async move {
                        match Message::from_vec(&data) {
                            Ok(request) => {
                                match server.handle_query(request, client_addr, &sock).await {
                                    Ok(_) => {}
                                    Err(e) => {
                                        warn!("Failed to handle DNS query: {}", e);
                                    }
                                }
                            }
                            Err(e) => {
                                warn!("Failed to parse DNS message: {}", e);
                            }
                        }
                    });
                }
                Err(e) => {
                    error!("UDP receive error: {}", e);
                }
            }
        }
    }

    /// Handle a single DNS query
    async fn handle_query(
        &self,
        request: Message,
        client_addr: SocketAddr,
        socket: &Arc<UdpSocket>,
    ) -> Result<()> {
        // Validate request
        if request.metadata.message_type != MessageType::Query {
            debug!("Ignoring non-query message");
            return Ok(());
        }

        if request.metadata.op_code != OpCode::Query {
            debug!("Ignoring query with non-standard opcode");
            return Ok(());
        }

        let queries: Vec<&Query> = request.queries.iter().collect();
        if queries.is_empty() {
            debug!("Ignoring query with no questions");
            return Ok(());
        }

        // Handle only the first query
        let query = &queries[0];
        let name = query.name().clone();
        let query_type = query.query_type();

        // Answer root-domain queries locally. The Android service discovers the
        // DNS proxy by probing with a root query and a short timeout — routing
        // it upstream would make discovery depend on DoH health.
        if name.is_root() {
            let response = self.make_base_response(&request);
            let response_bytes = response
                .to_vec()
                .context("Failed to serialize root probe response")?;
            socket
                .send_to(&response_bytes, client_addr)
                .await
                .context("Failed to send root probe response")?;
            return Ok(());
        }

        // Filter AAAA queries when the upstream VPN is IPv4-only. Returning an
        // empty NoError response lets apps fall back to IPv4 immediately instead
        // of waiting for IPv6 timeouts.
        if self.filter_aaaa && query_type == RecordType::AAAA {
            debug!("Filtering AAAA query for {} (IPv4-only upstream)", name);
            let response = self.make_base_response(&request);
            let response_bytes = response
                .to_vec()
                .context("Failed to serialize AAAA filter response")?;
            socket
                .send_to(&response_bytes, client_addr)
                .await
                .context("Failed to send AAAA filter response")?;
            return Ok(());
        }

        // Block DNS-over-HTTPS provider lookups to force apps to use system DNS.
        // When Chrome tries to establish DoH, it first resolves dns.google —
        // returning NXDOMAIN forces it to fall back to the system DNS resolver.
        let domain_lower = name.to_ascii().trim_end_matches('.').to_lowercase();
        const DOH_PROVIDERS: &[&str] = &[
            "dns.google",
            "dns.google.com",
            "cloudflare-dns.com",
            "one.one.one.one",
            "1.1.1.1",
            "dns.quad9.net",
            "doh.opendns.com",
            "mozilla.cloudflare-dns.com",
        ];
        if DOH_PROVIDERS
            .iter()
            .any(|d| domain_lower == *d || domain_lower.ends_with(&format!(".{}", d)))
        {
            info!(
                "Blocking DoH provider lookup for {} (forcing system DNS)",
                name
            );
            let response = self.make_error_response(&request, ResponseCode::NXDomain);
            let response_bytes = response
                .to_vec()
                .context("Failed to serialize DNS response")?;
            socket
                .send_to(&response_bytes, client_addr)
                .await
                .context("Failed to send DNS response")?;
            return Ok(());
        }

        // VPN exit server hostnames always resolve via the direct-UDP bypass
        // path — never through the tunnel. The reconnect logic resolves the
        // server hostname while the tunnel is down (and this proxy is the
        // system resolver); sending that query through DoH deadlocks
        // reconnection.
        if self.server_hostnames.contains(&domain_lower) {
            info!(
                "Routing {} to local resolver (VPN server hostname, never tunneled)",
                name
            );
            let response = self.resolve_local(&request, &name, query_type).await;
            let response_bytes = response
                .to_vec()
                .context("Failed to serialize DNS response")?;
            socket
                .send_to(&response_bytes, client_addr)
                .await
                .context("Failed to send DNS response")?;
            return Ok(());
        }

        // Make routing decision using SplitTunnel
        let decision = self.route_query(&name).await;
        // Multi-server: refine Tunnel decisions through the exit router.
        let exit = if decision == RoutingDecision::Tunnel {
            self.choose_exit(&domain_lower)
        } else {
            None
        };

        info!(
            "DNS query: {} {:?} from {} → {:?} (exit={:?})",
            name, query_type, client_addr, decision, exit
        );

        let response = match decision {
            RoutingDecision::Bypass => {
                info!("Routing {} to local resolver (bypass)", name);
                self.resolve_local(&request, &name, query_type).await
            }
            RoutingDecision::Tunnel => {
                if self.custom_dns.is_some() {
                    info!(
                        "Routing {} to the user's resolvers (custom dns_mode, exit={:?})",
                        name, exit
                    );
                    self.resolve_custom(&request, &name, query_type, exit.as_deref())
                        .await
                } else {
                    info!("Routing {} to remote DoH (tunnel, exit={:?})", name, exit);
                    self.resolve_remote(&request, &name, query_type, exit.as_deref())
                        .await
                }
            }
            RoutingDecision::Block => {
                info!("Blocking {} (ad/tracker)", name);
                self.make_error_response(&request, ResponseCode::NXDomain)
            }
        };

        // Send response back to client
        let response_bytes = response
            .to_vec()
            .context("Failed to serialize DNS response")?;

        let answer_count = response.answers.len();
        let rcode = response.metadata.response_code;
        if answer_count == 0 && decision == RoutingDecision::Tunnel {
            warn!(
                "DNS tunnel query for {} returned 0 answers (rcode={:?}), possible DoH issue",
                name, rcode
            );
        }
        info!(
            "DNS response: {} bytes, {} answers, rcode={:?} for {}",
            response_bytes.len(),
            answer_count,
            rcode,
            name
        );

        match socket.send_to(&response_bytes, client_addr).await {
            Ok(_) => {}
            Err(e) => {
                error!("Failed to send DNS response: {}", e);
            }
        }

        Ok(())
    }

    /// Resolve a domain via the DoH client (tunnel), with caching.
    /// `exit` names the secondary exit to resolve through (`None` = default).
    async fn resolve_remote(
        &self,
        request: &Message,
        name: &Name,
        query_type: RecordType,
        exit: Option<&str>,
    ) -> Message {
        let domain = name.to_ascii();
        // Strip trailing dot
        let domain = domain.trim_end_matches('.');

        let qtype_num = match query_type {
            RecordType::A => 1u16,
            RecordType::AAAA => 28u16,
            _ => {
                // For unsupported query types (HTTPS/SVCB, etc.), return an empty
                // NoError response instead of NOTIMPL. Chrome on Android sends
                // HTTPS (type 65) queries and treats NOTIMPL as a fatal error,
                // resulting in DNS_PROBE_FINISHED_BAD_CONFIG.
                debug!(
                    "Unsupported DNS query type {:?} for {} — returning empty NoError",
                    query_type, domain
                );
                return self.make_base_response(request);
            }
        };

        let doh_client = match self.doh_client_for(exit) {
            Some(c) => Some(c),
            None => {
                if let Some(exit) = exit {
                    // No DoH client for the named exit — configuration error,
                    // not a fallback. Never silently resolve a routed domain
                    // through the default exit.
                    warn!("No DoH client for exit '{}' (domain {})", exit, domain);
                    return self.make_error_response(request, ResponseCode::ServFail);
                }
                None
            }
        };

        // Check DoH client cache first (this is the authoritative cache for
        // tunnel-domain DNS results). The DnsResolver cache uses a different
        // key format and would always miss, so we skip it.
        if let Some(client) = doh_client {
            if let Some(cached) = client.lookup_cached(domain, qtype_num).await {
                debug!("DoH cache hit for tunnel domain {}", domain);
                let mut response = self.make_base_response(request);
                response.metadata.response_code = ResponseCode::NoError;
                // Use DoH client's TTL (capped to reasonable max)
                let ttl = Self::clamped_route_ttl(
                    client
                        .get_cached_ttl(domain, qtype_num)
                        .await
                        .unwrap_or(14400),
                );

                if let Some(exit) = exit {
                    // Refresh the route map from the cached answer — the map's
                    // entries may expire while the DoH cache entry lives on.
                    self.note_routed_answer(exit, &cached, ttl);
                }

                for addr in &cached {
                    match addr {
                        IpAddr::V4(v4) if query_type == RecordType::A => {
                            let rdata = RData::A(rdata::A(*v4));
                            let record = Record::from_rdata(name.clone(), ttl, rdata);
                            let _ = response.add_answer(record);
                        }
                        IpAddr::V6(v6) if query_type == RecordType::AAAA => {
                            let rdata = RData::AAAA(rdata::AAAA(*v6));
                            let record = Record::from_rdata(name.clone(), ttl, rdata);
                            let _ = response.add_answer(record);
                        }
                        _ => {}
                    }
                }

                if response.answers.is_empty() {
                    debug!("No records of requested type for {}", domain);
                    response.metadata.response_code = ResponseCode::NoError;
                }
                return response;
            }
        }

        match doh_client {
            Some(client) => {
                match client.resolve(domain, qtype_num).await {
                    Ok(addrs) => {
                        let mut response = self.make_base_response(request);
                        response.metadata.response_code = ResponseCode::NoError;
                        // Use the actual TTL from the DoH response (cached by the client)
                        let ttl = Self::clamped_route_ttl(
                            client
                                .get_cached_ttl(domain, qtype_num)
                                .await
                                .unwrap_or(14400),
                        );

                        if let Some(exit) = exit {
                            self.note_routed_answer(exit, &addrs, ttl);
                        }

                        for addr in &addrs {
                            match addr {
                                IpAddr::V4(v4) if query_type == RecordType::A => {
                                    let rdata = RData::A(rdata::A(*v4));
                                    let record = Record::from_rdata(name.clone(), ttl, rdata);
                                    let _ = response.add_answer(record);
                                }
                                IpAddr::V6(v6) if query_type == RecordType::AAAA => {
                                    let rdata = RData::AAAA(rdata::AAAA(*v6));
                                    let record = Record::from_rdata(name.clone(), ttl, rdata);
                                    let _ = response.add_answer(record);
                                }
                                _ => {}
                            }
                        }

                        if response.answers.is_empty() {
                            debug!("No records of requested type for {}", domain);
                            response.metadata.response_code = ResponseCode::NoError;
                        }

                        response
                    }
                    Err(e) => {
                        warn!("Remote DNS resolution failed for {}: {}", domain, e);
                        // Return ServFail instead of falling back to system DNS.
                        // Tunnel domains MUST be resolved through the tunnel.
                        // Falling back to system DNS would leak DNS queries outside the VPN.
                        self.make_error_response(request, ResponseCode::ServFail)
                    }
                }
            }
            None => {
                // No DoH client — this is a configuration error, not a fallback.
                // Tunnel domains require the DoH client to work.
                warn!("No DoH client configured for tunnel domain {}", domain);
                self.make_error_response(request, ResponseCode::ServFail)
            }
        }
    }

    /// Resolve a domain via direct UDP to public nameservers (bypass)
    ///
    /// On iOS, when the VPN is active, system DNS is redirected to our proxy (127.0.0.1:53).
    /// Using tokio::net::lookup_host() would loop back to ourselves. Instead, we send the
    /// raw DNS query directly to public nameservers via UDP.
    async fn resolve_local(
        &self,
        request: &Message,
        name: &Name,
        query_type: RecordType,
    ) -> Message {
        // Check the shared DNS resolver cache first. Bypass domains are resolved
        // via direct UDP, but if we already have a fresh answer we can skip the
        // network round-trip entirely.
        let domain = name.to_ascii();
        let domain = domain.trim_end_matches('.');
        if let Some(cached) = self.dns_resolver.lookup_cached(domain).await {
            if let Some(remaining_ttl) = self.dns_resolver.get_remaining_ttl(domain).await {
                let mut response = self.make_base_response(request);
                response.metadata.response_code = ResponseCode::NoError;
                for addr in cached {
                    match (addr, query_type) {
                        (IpAddr::V4(v4), RecordType::A) => {
                            let rdata = RData::A(rdata::A(v4));
                            let _ = response.add_answer(Record::from_rdata(
                                name.clone(),
                                remaining_ttl,
                                rdata,
                            ));
                        }
                        (IpAddr::V6(v6), RecordType::AAAA) => {
                            let rdata = RData::AAAA(rdata::AAAA(v6));
                            let _ = response.add_answer(Record::from_rdata(
                                name.clone(),
                                remaining_ttl,
                                rdata,
                            ));
                        }
                        _ => {}
                    }
                }
                if !response.answers.is_empty() {
                    debug!(
                        "DNS cache hit for bypass domain {} ({} answers)",
                        domain,
                        response.answers.len()
                    );
                    return response;
                }
            }
        }

        match self.resolve_via_udp_forward(request).await {
            Ok(response) => {
                // Cache successful bypass UDP responses
                let domain = name.to_ascii();
                let domain = domain.trim_end_matches('.');
                let mut ips = Vec::new();
                let mut min_ttl = u32::MAX;
                for record in &response.answers {
                    match &record.data {
                        RData::A(a) => {
                            ips.push(IpAddr::V4(a.0));
                            min_ttl = min_ttl.min(record.ttl);
                        }
                        RData::AAAA(aaaa) => {
                            ips.push(IpAddr::V6(aaaa.0));
                            min_ttl = min_ttl.min(record.ttl);
                        }
                        _ => {}
                    }
                }
                if !ips.is_empty() && min_ttl != u32::MAX {
                    let ttl = std::time::Duration::from_secs(min_ttl.min(14400) as u64);
                    self.dns_resolver.store_with_ttl(domain, ips, ttl).await;
                }
                response
            }
            Err(e) => {
                if self.custom_dns.is_some()
                    && self
                        .physical_stale
                        .load(std::sync::atomic::Ordering::SeqCst)
                {
                    // Stale physical list (iOS path
                    // change) — bypass lookups go through the tunnel
                    // client instead of SERVFAILing until the platform
                    // reports the new network's DNS.
                    return self.resolve_custom(request, name, query_type, None).await;
                }
                if self.custom_dns.is_some() {
                    // Option B: in custom mode the
                    // physical network's resolvers are the whole
                    // answer — a failure must surface as SERVFAIL,
                    // never silently substitute built-in or system
                    // resolvers.
                    warn!(
                        "UDP forward failed for bypass domain {} via the physical resolvers: {}; answering SERVFAIL",
                        name, e
                    );
                    self.make_error_response(request, ResponseCode::ServFail)
                } else {
                    warn!(
                        "UDP forward failed for bypass domain {}: {}, falling back to system resolver",
                        name, e
                    );
                    self.resolve_via_system(request, name, query_type).await
                }
            }
        }
    }

    /// Forward a raw DNS query to public nameservers via UDP.
    /// Returns the raw DNS response message.
    async fn resolve_via_udp_forward(&self, request: &Message) -> Result<Message> {
        let query_bytes = request
            .to_vec()
            .context("Failed to serialize DNS query for UDP forward")?;
        let expected_id = request.metadata.id;
        let expected_query = request.queries.first();

        // Try each nameserver in order
        let nameservers = self.bypass_nameservers();
        let custom = self.custom_dns.is_some();
        let (retries, timeout) = if custom {
            (0, std::time::Duration::from_millis(1200))
        } else {
            (2, std::time::Duration::from_secs(3))
        };
        // Custom mode is latency-critical (a bypass client's connect is
        // waiting): one capped attempt per resolver inside a 2.5s total.
        let custom_deadline =
            custom.then(|| std::time::Instant::now() + std::time::Duration::from_millis(2500));
        for (idx, ns) in nameservers.iter().enumerate() {
            let timeout = match custom_deadline {
                Some(d) => {
                    let remaining = d.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    // The last attempt gets only the remaining budget:
                    // 4 dead resolvers never exceed 2.5s in total.
                    // Reserve 300ms per LATER attempt, then floor this
                    // one at 300ms, so a healthy resolver behind dead
                    // ones still gets a real chance.
                    let reserve = std::time::Duration::from_millis(
                        300 * (nameservers.len() - idx - 1) as u64,
                    );
                    remaining
                        .saturating_sub(reserve)
                        .min(timeout)
                        .max(std::time::Duration::from_millis(300))
                }
                None => timeout,
            };
            let ns = *ns;
            match Self::query_nameserver_udp_raw(
                ns,
                &query_bytes,
                expected_id,
                expected_query,
                retries,
                timeout,
            )
            .await
            {
                Ok(response_bytes) => match Message::from_vec(&response_bytes) {
                    Ok(response) => {
                        debug!(
                            "UDP forward received {} answers from {} for {}",
                            response.answers.len(),
                            ns,
                            response
                                .queries
                                .first()
                                .map(|q| q.name().to_ascii())
                                .unwrap_or_default()
                        );
                        return Ok(response);
                    }
                    Err(e) => {
                        warn!("Failed to parse UDP DNS response from {}: {}", ns, e);
                    }
                },
                Err(e) => {
                    debug!("Nameserver {} query failed: {}", ns, e);
                }
            }
        }

        Err(anyhow::anyhow!(
            "All public nameservers failed for UDP forward"
        ))
    }

    /// Send a raw DNS query to a nameserver and return the raw response.
    /// Retries up to 2 times on timeout to handle brief packet loss on congested networks.
    ///
    /// The socket is connected() to the nameserver, so the kernel only delivers
    /// datagrams from that address, and a reply is accepted only if it parses as
    /// a DNS message whose transaction ID equals `expected_id` and whose first
    /// question matches `expected_query` (name — case-insensitive, per hickory's
    /// `Name` equality — and query type). Datagrams that fail these checks, e.g.
    /// a racing off-path spoof, are dropped and the wait continues within the
    /// same per-attempt timeout.
    /// One capped attempt against one nameserver (the retry loop in
    /// `query_nameserver_udp_raw` passes the per-attempt window).
    async fn query_nameserver_udp_once(
        nameserver: SocketAddr,
        query: &[u8],
        expected_id: u16,
        expected_query: Option<&Query>,
        timeout: std::time::Duration,
    ) -> Result<Vec<u8>> {
        // Bind per address family: a v6 server cannot be reached from
        // a v4-only socket (IPv6-only cellular has no v4 route at all).
        let bind_addr: SocketAddr = if nameserver.is_ipv6() {
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
        };
        let socket = UdpSocket::bind(bind_addr)
            .await
            .context("Failed to bind UDP socket for DNS forward")?;

        if let Err(e) = socket.connect(nameserver).await {
            return Err(anyhow::anyhow!("connect failed: {}", e));
        }

        if let Err(e) = socket.send(query).await {
            return Err(anyhow::anyhow!("send failed: {}", e));
        }

        let mut buf = [0u8; 4096];
        let recv = tokio::time::timeout(
                timeout,
                async {
                    loop {
                        let len = socket.recv(&mut buf).await?;
                        let datagram = &buf[..len];
                        match Message::from_vec(datagram) {
                            Ok(response) => {
                                if response.metadata.id != expected_id {
                                    debug!(
                                        "Dropping DNS reply from {} with mismatched TXID {:#06x} (expected {:#06x})",
                                        nameserver, response.metadata.id, expected_id
                                    );
                                    continue;
                                }
                                if let Some(expected) = expected_query {
                                    // Wire names carry the root label;
                                    // built names (from_ascii) may not.
                                    // Compare case-insensitively with
                                    // the trailing dot stripped, or a
                                    // well-formed reply to a built query
                                    // never matches.
                                    let question_matches = response.queries.first()
                                        .map(|q| {
                                            let got = q.name().to_ascii();
                                            let want = expected.name().to_ascii();
                                            got.trim_end_matches('.').eq_ignore_ascii_case(want.trim_end_matches('.'))
                                                && q.query_type() == expected.query_type()
                                        })
                                        .unwrap_or(false);
                                    if !question_matches {
                                        debug!(
                                            "Dropping DNS reply from {} with mismatched question",
                                            nameserver
                                        );
                                        continue;
                                    }
                                }
                                return Ok::<Vec<u8>, std::io::Error>(datagram.to_vec());
                            }
                            Err(e) => {
                                debug!("Dropping unparseable DNS datagram from {}: {}", nameserver, e);
                                continue;
                            }
                        }
                    }
                }
            ).await;
        match recv {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(e)) => Err(anyhow::anyhow!("recv error: {}", e)),
            Err(_) => Err(anyhow::anyhow!("timeout ({timeout:?})")),
        }
    }

    async fn query_nameserver_udp_raw(
        nameserver: SocketAddr,
        query: &[u8],
        expected_id: u16,
        expected_query: Option<&Query>,
        max_retries: usize,
        timeout: std::time::Duration,
    ) -> Result<Vec<u8>> {
        let mut last_error = None;
        for attempt in 0..=max_retries {
            if attempt > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(200 * attempt as u64)).await;
            }
            match Self::query_nameserver_udp_once(
                nameserver,
                query,
                expected_id,
                expected_query,
                timeout,
            )
            .await
            {
                Ok(bytes) => return Ok(bytes),
                Err(e) => last_error = Some(e.to_string()),
            }
        }

        Err(anyhow::anyhow!(
            "Nameserver {} failed after {} attempts — last: {}",
            nameserver,
            max_retries + 1,
            last_error.unwrap_or_else(|| "unknown".to_string())
        ))
    }

    /// Resolve via cached DNS resolver (falls back to system DNS on cache miss)
    async fn resolve_via_system(
        &self,
        request: &Message,
        name: &Name,
        query_type: RecordType,
    ) -> Message {
        let domain = name.to_ascii();
        let domain = domain.trim_end_matches('.');

        match self.dns_resolver.resolve(domain, 0).await {
            Ok(addrs) => {
                let mut response = self.make_base_response(request);
                response.metadata.response_code = ResponseCode::NoError;
                let ttl = self
                    .dns_resolver
                    .get_remaining_ttl(domain)
                    .await
                    .unwrap_or(14400);

                for addr in &addrs {
                    match addr.ip() {
                        IpAddr::V4(v4) if query_type == RecordType::A => {
                            let rdata = RData::A(rdata::A(v4));
                            let record = Record::from_rdata(name.clone(), ttl, rdata);
                            let _ = response.add_answer(record);
                        }
                        IpAddr::V6(v6) if query_type == RecordType::AAAA => {
                            let rdata = RData::AAAA(rdata::AAAA(v6));
                            let record = Record::from_rdata(name.clone(), ttl, rdata);
                            let _ = response.add_answer(record);
                        }
                        _ => {}
                    }
                }

                response
            }
            Err(e) => {
                warn!(
                    "System DNS resolution failed for bypass domain {}: {}",
                    domain, e
                );
                self.make_error_response(request, ResponseCode::ServFail)
            }
        }
    }

    /// Determine routing decision for a domain using SplitTunnel
    pub async fn route_query(&self, name: &Name) -> RoutingDecision {
        let domain = name.to_ascii().trim_end_matches('.').to_lowercase();

        // Use SplitTunnel's decide_by_host for routing decision
        let split_tunnel = self.split_tunnel.read().await;
        let decision = split_tunnel.decide_by_host(&domain).await;

        debug!("Domain {} -> {:?} (via SplitTunnel)", domain, decision);
        decision.into()
    }

    fn make_base_response(&self, request: &Message) -> Message {
        let mut response = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
        response.metadata.authoritative = false;
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.metadata.recursion_available = true;

        // Copy questions
        for q in &request.queries {
            response.add_query(q.clone());
        }

        response
    }

    fn make_error_response(&self, request: &Message, code: ResponseCode) -> Message {
        let mut response = self.make_base_response(request);
        response.metadata.response_code = code;
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal UDP nameserver for tests: answers A queries from a fixed map so
    /// the routing tests don't depend on live DNS. GeoDNS would otherwise make
    /// the builtin-bypass decision depend on where the test runs — a resolver
    /// outside China gets non-CN IPs back for CN domains, and the rebinding
    /// guard then (correctly) routes them through the tunnel.
    async fn spawn_fake_nameserver(
        answers: std::collections::HashMap<String, std::net::Ipv4Addr>,
    ) -> std::net::SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let q = &buf[..n];
                if n < 12 {
                    continue;
                }
                // Extract the QNAME from the query.
                let mut pos = 12;
                let mut name = String::new();
                while pos < n && q[pos] != 0 {
                    let len = q[pos] as usize;
                    pos += 1;
                    if pos + len > n {
                        break;
                    }
                    if !name.is_empty() {
                        name.push('.');
                    }
                    name.push_str(&String::from_utf8_lossy(&q[pos..pos + len]));
                    pos += len;
                }
                let mut resp = Vec::with_capacity(64);
                resp.extend_from_slice(&[q[0], q[1]]); // echo TXID
                resp.extend_from_slice(&[0x81, 0x80]); // QR|RD|RA, RCODE=0
                resp.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
                let ip = answers.get(&name);
                resp.extend_from_slice(&(ip.is_some() as u16).to_be_bytes()); // ANCOUNT
                resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NSCOUNT/ARCOUNT
                resp.extend_from_slice(&q[12..]); // echo question
                if let Some(ip) = ip {
                    resp.extend_from_slice(&[0xC0, 0x0C]); // name -> question
                    resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A, IN
                    resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
                    resp.extend_from_slice(&[0x00, 0x04]); // RDLENGTH
                    resp.extend_from_slice(&ip.octets());
                }
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn test_routing_decision_with_split_tunnel() {
        use rvpn_split_tunnel::SplitTunnelConfig;
        use std::collections::HashMap;

        // Create a SplitTunnel config with built-in China domains enabled
        let config = SplitTunnelConfig {
            enabled: true,
            builtin_bypass_countries: vec!["CN".to_string()],
            block_ads: false,
            ..Default::default()
        };

        // 223.5.5.5 (AliDNS) is inside the builtin CN CIDR set, 8.8.8.8 is
        // not. The bypass arm exercises the same CIDR lookup the bypass path
        // uses, so a list update that drops these fixtures fails loudly here
        // instead of silently changing what the test means.
        let cn_ip: std::net::Ipv4Addr = "223.5.5.5".parse().unwrap();
        let edge_ip: std::net::Ipv4Addr = "8.8.8.8".parse().unwrap();

        // Builtin China domain whose resolved IPs are in China: bypass.
        let ns = spawn_fake_nameserver(HashMap::from([("www.baidu.com".to_string(), cn_ip)])).await;
        let split_tunnel = SplitTunnel::new(
            config.clone(),
            std::sync::Arc::new(rvpn_split_tunnel::DnsResolver::new(
                true,
                14400,
                1000,
                false,
                true,
                vec![ns],
            )),
        )
        .await
        .unwrap();
        let server = DnsServer::new(split_tunnel);
        let name = Name::from_ascii("www.baidu.com").unwrap();
        assert_eq!(server.route_query(&name).await, RoutingDecision::Bypass);

        // DNS-rebinding guard: the same domain, but the resolved IPs are
        // outside China — it must go through the tunnel, not bypass.
        let ns =
            spawn_fake_nameserver(HashMap::from([("www.baidu.com".to_string(), edge_ip)])).await;
        let split_tunnel = SplitTunnel::new(
            config.clone(),
            std::sync::Arc::new(rvpn_split_tunnel::DnsResolver::new(
                true,
                14400,
                1000,
                false,
                true,
                vec![ns],
            )),
        )
        .await
        .unwrap();
        let server = DnsServer::new(split_tunnel);
        assert_eq!(server.route_query(&name).await, RoutingDecision::Tunnel);

        // Non-China domain stays in the tunnel.
        let ns = spawn_fake_nameserver(HashMap::new()).await;
        let split_tunnel = SplitTunnel::new(
            config,
            std::sync::Arc::new(rvpn_split_tunnel::DnsResolver::new(
                true,
                14400,
                1000,
                false,
                true,
                vec![ns],
            )),
        )
        .await
        .unwrap();
        let server = DnsServer::new(split_tunnel);
        let name = Name::from_ascii("www.google.com").unwrap();
        assert_eq!(server.route_query(&name).await, RoutingDecision::Tunnel);
    }

    #[tokio::test]
    async fn test_full_tunnel_never_uses_split_dns_bypass() {
        let config = rvpn_split_tunnel::SplitTunnelConfig {
            enabled: false,
            builtin_bypass_countries: vec!["CN".to_string()],
            block_ads: false,
            ..Default::default()
        };
        let split_tunnel = SplitTunnel::new(
            config,
            Arc::new(rvpn_split_tunnel::DnsResolver::new(
                true,
                14400,
                1000,
                false,
                true,
                vec![],
            )),
        )
        .await
        .unwrap();
        let server = DnsServer::new(split_tunnel);

        let name = Name::from_ascii("www.baidu.com").unwrap();
        assert_eq!(server.route_query(&name).await, RoutingDecision::Tunnel);
    }

    #[tokio::test]
    async fn test_zero_port_reports_os_assigned_ready_address() {
        let server = Arc::new(DnsServer::with_bind_addr(
            test_split_tunnel().await,
            "127.0.0.1:0".to_string(),
        ));
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            server
                .run_with_ready(move |addr| {
                    let _ = ready_tx.send(addr);
                })
                .await
        });

        let addr = tokio::time::timeout(Duration::from_secs(1), ready_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(addr.ip(), IpAddr::from([127, 0, 0, 1]));
        assert_ne!(addr.port(), 0);
        assert!(![5353, 1053, 15353, 1153].contains(&addr.port()));

        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn test_root_query_answered_locally() {
        use hickory_proto::op::{Message, MessageType, OpCode, Query};
        use rvpn_split_tunnel::SplitTunnelConfig;
        use std::time::Duration;

        let config = SplitTunnelConfig {
            enabled: true,
            builtin_bypass_countries: vec![],
            block_ads: false,
            ..Default::default()
        };

        let split_tunnel = SplitTunnel::new(
            config,
            std::sync::Arc::new(rvpn_split_tunnel::DnsResolver::new(
                true,
                14400,
                1000,
                false,
                true,
                vec![],
            )),
        )
        .await
        .unwrap();
        let server = Arc::new(DnsServer::new(split_tunnel));

        let server_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_socket.local_addr().unwrap();

        // Root queries are answered locally, never routed upstream.
        let mut request = Message::new(0x1234, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(Name::root(), RecordType::A));

        server
            .handle_query(request, client_addr, &server_socket)
            .await
            .unwrap();

        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(
            Duration::from_millis(500),
            client_socket.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        let response = Message::from_vec(&buf[..len]).unwrap();

        assert_eq!(response.metadata.id, 0x1234);
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    }

    #[tokio::test]
    async fn test_aaaa_filtering() {
        use hickory_proto::op::{Message, MessageType, OpCode, Query};
        use rvpn_split_tunnel::SplitTunnelConfig;
        use std::time::Duration;

        let config = SplitTunnelConfig {
            enabled: true,
            builtin_bypass_countries: vec![],
            block_ads: false,
            ..Default::default()
        };

        let split_tunnel = SplitTunnel::new(
            config,
            std::sync::Arc::new(rvpn_split_tunnel::DnsResolver::new(
                true,
                14400,
                1000,
                false,
                true,
                vec![],
            )),
        )
        .await
        .unwrap();
        let server = Arc::new(DnsServer::new(split_tunnel));

        // Bind a server-side socket and a client socket so handle_query can reply.
        let server_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_socket.local_addr().unwrap();

        let mut request = Message::new(0xabcd, MessageType::Query, OpCode::Query);
        let name = Name::from_ascii("www.google.com").unwrap();
        request.add_query(Query::query(name, RecordType::AAAA));

        server
            .handle_query(request, client_addr, &server_socket)
            .await
            .unwrap();

        let mut buf = [0u8; 4096];
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(1), client_socket.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        let response = Message::from_vec(&buf[..len]).unwrap();

        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(response.answers.is_empty());
    }

    async fn test_split_tunnel() -> SplitTunnel {
        use rvpn_split_tunnel::SplitTunnelConfig;
        let config = SplitTunnelConfig {
            enabled: true,
            builtin_bypass_countries: vec![],
            block_ads: false,
            ..Default::default()
        };
        SplitTunnel::new(
            config,
            std::sync::Arc::new(rvpn_split_tunnel::DnsResolver::new(
                true,
                14400,
                1000,
                false,
                true,
                vec![],
            )),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn test_choose_exit_without_router_is_default() {
        let server = DnsServer::new(test_split_tunnel().await);
        assert_eq!(server.choose_exit("anything.example.com"), None);
    }

    #[tokio::test]
    async fn test_choose_exit_with_router() {
        use rvpn_split_tunnel::{Router, RoutingRule, DEFAULT_SERVER_NAME};

        let mut routing: std::collections::HashMap<String, RoutingRule> =
            std::collections::HashMap::new();
        routing.insert(
            "sg".to_string(),
            RoutingRule {
                domains: vec!["routed.example.com".to_string()],
                ips: vec![],
            },
        );
        let router = Arc::new(Router::build(&[DEFAULT_SERVER_NAME, "sg"], &routing).unwrap());
        let route_map = Arc::new(std::sync::Mutex::new(crate::route_map::RouteMap::new()));
        let prewarm: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(|_| {});

        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_multi_exit(router, HashMap::new(), route_map, prewarm);

        assert_eq!(
            server.choose_exit("www.routed.example.com").as_deref(),
            Some("sg")
        );
        // Apex matches too (Suffix rule).
        assert_eq!(
            server.choose_exit("routed.example.com").as_deref(),
            Some("sg")
        );
        // Unmatched domains stay on the default exit.
        assert_eq!(server.choose_exit("other.example.org"), None);
    }

    /// in custom mode a name routed to a secondary exit
    /// resolves through THAT exit's tunnel uplink (geo-correct answer),
    /// the default-exit uplink is never touched, and the answer is
    /// learned into the route map so the traffic follows.
    #[allow(clippy::await_holding_lock)] // TEST_PORT_MUTEX serializes the fixed port across awaits
    #[tokio::test]
    async fn test_custom_mode_routed_name_resolves_via_its_exit() {
        // Serialise with the port-draw override tests in tunnel_dns:
        // every custom-client lookup draws from the shared queue.
        let _port_hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use crate::tunnel_dns::{DnsDemux, TunnelDnsClient};
        use rvpn_split_tunnel::{Router, RoutingRule, DEFAULT_SERVER_NAME};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex as StdMutex;

        let resolver = Ipv4Addr::new(9, 9, 9, 9);
        let tun_ip = Ipv4Addr::new(10, 200, 0, 5);
        let answer_default = Ipv4Addr::new(203, 0, 113, 10);
        let answer_sg = Ipv4Addr::new(203, 0, 113, 99);

        let demux = Arc::new(DnsDemux::default());
        let default_calls = Arc::new(AtomicUsize::new(0));
        let sg_calls = Arc::new(AtomicUsize::new(0));

        // Stub uplink factory: count the call, echo the query back as a
        // reply carrying this leg's answer, divert it. The reply is
        // addressed to the PRIMARY tunnel IP — the shape the demux sees
        // after the downlink's dst rewrite.
        let stub_uplink =
            |answer: Ipv4Addr, counter: Arc<AtomicUsize>| -> crate::tunnel_dns::Uplink {
                let demux = Arc::clone(&demux);
                Arc::new(move |packet: Vec<u8>| {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let demux = Arc::clone(&demux);
                    Box::pin(async move {
                        let (src, src_port, dst, _) =
                            crate::tunnel_dns::parse_udp4_tuple(&packet).unwrap();
                        assert_eq!(
                            src, tun_ip,
                            "the client builds the query from the primary IP"
                        );
                        assert_eq!(dst, resolver);
                        use hickory_proto::serialize::binary::BinDecodable;
                        let payload = crate::tunnel_dns::udp4_payload(&packet).unwrap().to_vec();
                        let query = Message::from_bytes(&payload).unwrap();
                        let mut reply =
                            Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                        for q in &query.queries {
                            reply.add_query(q.clone());
                        }
                        reply.add_answer(Record::from_rdata(
                            query.queries[0].name().clone(),
                            60,
                            RData::A(rdata::A(answer)),
                        ));
                        let reply_packet = crate::tunnel_dns::build_udp4_packet(
                            resolver,
                            tun_ip,
                            53,
                            src_port,
                            &reply.to_vec().unwrap(),
                        );
                        assert!(demux.try_divert(&reply_packet));
                        Ok(())
                    })
                })
            };

        let client = TunnelDnsClient::new(
            vec![resolver],
            Arc::new(StdMutex::new(Some(tun_ip))),
            Arc::clone(&demux),
            stub_uplink(answer_default, Arc::clone(&default_calls)),
        )
        .unwrap();

        // Router: routed.example.com -> exit "sg".
        let mut routing: std::collections::HashMap<String, RoutingRule> =
            std::collections::HashMap::new();
        routing.insert(
            "sg".to_string(),
            RoutingRule {
                domains: vec!["routed.example.com".to_string()],
                ips: vec![],
            },
        );
        let router = Arc::new(Router::build(&[DEFAULT_SERVER_NAME, "sg"], &routing).unwrap());
        let route_map = Arc::new(StdMutex::new(crate::route_map::RouteMap::new()));
        let prewarm: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(|_| {});

        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_multi_exit(router, HashMap::new(), Arc::clone(&route_map), prewarm);
        server.set_custom_dns(Arc::new(client));
        // The exit-uplink hook the FFI installs: name -> that exit's
        // uplink (here: the stub's "sg" leg).
        let sg_uplink = stub_uplink(answer_sg, Arc::clone(&sg_calls));
        server.set_custom_exit_uplink(Arc::new(move |exit: &str| {
            if exit == "sg" {
                Some(sg_uplink.clone())
            } else {
                None
            }
        }));
        let server = Arc::new(server);

        let server_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_socket.local_addr().unwrap();

        let mut request = Message::new(0x8888, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(
            Name::from_ascii("www.routed.example.com").unwrap(),
            RecordType::A,
        ));
        server
            .handle_query(request, client_addr, &server_socket)
            .await
            .unwrap();

        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client_socket.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        let response = Message::from_vec(&buf[..len]).unwrap();

        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        let ips: Vec<Ipv4Addr> = response
            .answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::A(a) => Some(a.0),
                _ => None,
            })
            .collect();
        assert_eq!(
            ips,
            vec![answer_sg],
            "the answer came from the exit the name is routed to"
        );
        assert_eq!(sg_calls.load(Ordering::SeqCst), 1, "the sg uplink was used");
        assert_eq!(
            default_calls.load(Ordering::SeqCst),
            0,
            "the default exit was never touched"
        );
        // Learned into the route map: the answer IP now routes to sg.
        let learned = route_map
            .lock()
            .unwrap()
            .lookup(&std::net::IpAddr::V4(answer_sg));
        assert_eq!(
            learned.as_deref(),
            Some("sg"),
            "the answer was learned for sg"
        );
    }

    #[tokio::test]
    async fn test_note_routed_answer_records_a_only_and_prewarms() {
        use rvpn_split_tunnel::{Router, RoutingRule, DEFAULT_SERVER_NAME};

        let mut routing: std::collections::HashMap<String, RoutingRule> =
            std::collections::HashMap::new();
        routing.insert("sg".to_string(), RoutingRule::default());
        let router = Arc::new(Router::build(&[DEFAULT_SERVER_NAME, "sg"], &routing).unwrap());
        let route_map = Arc::new(std::sync::Mutex::new(crate::route_map::RouteMap::new()));
        let prewarm_calls = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let calls = Arc::clone(&prewarm_calls);
        let prewarm: Arc<dyn Fn(&str) + Send + Sync> =
            Arc::new(move |exit: &str| calls.lock().unwrap().push(exit.to_string()));

        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_multi_exit(router, HashMap::new(), Arc::clone(&route_map), prewarm);

        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        server.note_routed_answer("sg", &[v4, v6], 300);

        // A address recorded with the exit; AAAA is not (the uplink demux is
        // IPv4-only). Absence = default, so default answers are never here.
        assert_eq!(route_map.lock().unwrap().lookup(&v4).as_deref(), Some("sg"));
        assert_eq!(route_map.lock().unwrap().lookup(&v6), None);
        assert_eq!(
            prewarm_calls.lock().unwrap().as_slice(),
            &["sg".to_string()]
        );
    }

    /// Fake nameserver for the spoof test: on each query it sends, in order,
    /// (1) a poisoned reply from a DIFFERENT socket (different source port —
    /// with a connected socket the kernel never delivers it), (2) a reply with
    /// the wrong TXID from the nameserver address, (3) a reply with the wrong
    /// question from the nameserver address, and finally (4) the genuine
    /// reply. Sends are spaced so the datagrams arrive in order.
    async fn spawn_spoofing_nameserver(
        genuine_ip: std::net::Ipv4Addr,
        poison_ip: std::net::Ipv4Addr,
        wrong_question: Name,
    ) -> std::net::SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let Ok(request) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                let id = request.metadata.id;
                let Some(query) = request.queries.first().cloned() else {
                    continue;
                };

                let make_reply = |txid: u16, q: &Query, ip: std::net::Ipv4Addr| {
                    let mut reply = Message::new(txid, MessageType::Response, OpCode::Query);
                    reply.metadata.recursion_available = true;
                    reply.add_query(q.clone());
                    reply.add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::A(rdata::A(ip)),
                    ));
                    reply.to_vec().unwrap()
                };

                // (1) Poisoned reply from a different source port.
                let spoofer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let _ = spoofer
                    .send_to(&make_reply(id, &query, poison_ip), peer)
                    .await;
                tokio::time::sleep(Duration::from_millis(50)).await;

                // (2) Wrong TXID from the real nameserver address.
                let _ = sock
                    .send_to(&make_reply(id.wrapping_add(1), &query, poison_ip), peer)
                    .await;
                tokio::time::sleep(Duration::from_millis(20)).await;

                // (3) Wrong question from the real nameserver address.
                let wrong_query = Query::query(wrong_question.clone(), RecordType::A);
                let _ = sock
                    .send_to(&make_reply(id, &wrong_query, poison_ip), peer)
                    .await;
                tokio::time::sleep(Duration::from_millis(20)).await;

                // (4) Genuine reply.
                let _ = sock
                    .send_to(&make_reply(id, &query, genuine_ip), peer)
                    .await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn test_udp_forward_rejects_spoofed_replies() {
        let genuine_ip: std::net::Ipv4Addr = "203.0.113.10".parse().unwrap();
        let poison_ip: std::net::Ipv4Addr = "203.0.113.99".parse().unwrap();
        let wrong_question = Name::from_ascii("other.example.com.").unwrap();
        let ns = spawn_spoofing_nameserver(genuine_ip, poison_ip, wrong_question).await;

        // Build the query, then re-parse the serialized bytes so the expected
        // question has the wire (FQDN) form — exactly as in production, where
        // the request is parsed from received bytes.
        let name = Name::from_ascii("www.example.com.").unwrap();
        let mut request = Message::new(0x4242, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(name, RecordType::A));
        let query_bytes = request.to_vec().unwrap();
        let parsed = Message::from_vec(&query_bytes).unwrap();
        let expected_query = parsed.queries[0].clone();

        let response_bytes = DnsServer::query_nameserver_udp_raw(
            ns,
            &query_bytes,
            0x4242,
            Some(&expected_query),
            2,
            std::time::Duration::from_secs(3),
        )
        .await
        .unwrap();
        let response = Message::from_vec(&response_bytes).unwrap();

        // The wrong-source-port, wrong-TXID, and wrong-question replies must
        // all be rejected; only the genuine answer is accepted.
        assert_eq!(response.metadata.id, 0x4242);
        assert_eq!(response.answers.len(), 1);
        match &response.answers[0].data {
            RData::A(a) => assert_eq!(a.0, genuine_ip, "accepted a spoofed reply"),
            other => panic!("expected A record, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_blocked_domain_returns_nxdomain() {
        use rvpn_split_tunnel::SplitTunnelConfig;

        // Custom ad-block list with one domain, so decide_by_host returns
        // Block for it (block_ads must be on for the list to apply).
        let block_file =
            std::env::temp_dir().join(format!("rvpn-dns-test-block-{}.txt", std::process::id()));
        std::fs::write(&block_file, "ads.example.com\n").unwrap();

        let config = SplitTunnelConfig {
            enabled: true,
            block_ads: true,
            ad_block_file: Some(block_file.clone()),
            ..Default::default()
        };
        let split_tunnel = SplitTunnel::new(
            config,
            Arc::new(rvpn_split_tunnel::DnsResolver::new(
                true,
                14400,
                1000,
                false,
                true,
                vec![],
            )),
        )
        .await
        .unwrap();
        let server = DnsServer::new(split_tunnel);

        let mut request = Message::new(0x7777, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(
            Name::from_ascii("ads.example.com").unwrap(),
            RecordType::A,
        ));
        let response_bytes = server
            .resolve_raw(&request.to_vec().unwrap())
            .await
            .unwrap();
        let response = Message::from_vec(&response_bytes).unwrap();

        assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(response.metadata.id, 0x7777);

        let _ = std::fs::remove_file(&block_file);
    }

    #[tokio::test]
    async fn test_doh_failure_returns_servfail() {
        use rvpn_core::crypto::{IdentityKey, X3DHResponder};

        // A DoH client whose connection task was never started: resolve()
        // fails immediately ("DNS client not started"), exercising the
        // DoH-failure → ServFail arm of the tunnel path.
        let server_bundle = X3DHResponder::new().get_public_bundle();
        let security =
            crate::server_hello::ServerSecurity::new(None, false, &server_bundle).unwrap();
        let flow_config = crate::flow_connector::FlowConnectorConfig {
            server_host: "127.0.0.1".to_string(),
            server_port: 1,
            server_path: "/dns".to_string(),
            tls_fingerprint: rvpn_tls::TlsFingerprint::Chrome,
            identity_key: Arc::new(IdentityKey::generate()),
            server_bundle,
            security,
            #[cfg(any(feature = "ios-direct-tun", feature = "macos-direct-tun"))]
            resumption: None,
        };
        let doh_client = Arc::new(DohClient::new(flow_config, "/dns".to_string()));

        let server = DnsServer::with_doh(
            test_split_tunnel().await,
            doh_client,
            "127.0.0.1:0".to_string(),
        );

        let name = Name::from_ascii("www.google.com").unwrap();
        let mut request = Message::new(0x4321, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(name.clone(), RecordType::A));

        let response = server
            .resolve_remote(&request, &name, RecordType::A, None)
            .await;
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(response.metadata.id, 0x4321);
    }

    /// dns_mode = custom (public #66): a Tunnel-decision
    /// query resolves through the USER's resolvers via the tunnel, and
    /// the DoH client — deliberately never started — is never touched.
    /// Without the custom path this exact setup is ServFail (the
    /// test_doh_failure arm), so a real answer proves the routing.
    #[allow(clippy::await_holding_lock)] // TEST_PORT_MUTEX serializes the fixed port across awaits
    #[tokio::test]
    async fn test_custom_mode_uses_tunnel_not_doh() {
        // Serialise with the port-draw override tests in tunnel_dns:
        // every custom-client lookup draws from the shared queue.
        let _port_hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use crate::tunnel_dns::{DnsDemux, TunnelDnsClient};
        use rvpn_core::crypto::{IdentityKey, X3DHResponder};
        use std::net::Ipv4Addr;

        // DoH client deliberately never started: any DoH reach fails
        // immediately ("DNS client not started").
        let server_bundle = X3DHResponder::new().get_public_bundle();
        let security =
            crate::server_hello::ServerSecurity::new(None, false, &server_bundle).unwrap();
        let flow_config = crate::flow_connector::FlowConnectorConfig {
            server_host: "127.0.0.1".to_string(),
            server_port: 1,
            server_path: "/dns".to_string(),
            tls_fingerprint: rvpn_tls::TlsFingerprint::Chrome,
            identity_key: Arc::new(IdentityKey::generate()),
            server_bundle,
            security,
            #[cfg(any(feature = "ios-direct-tun", feature = "macos-direct-tun"))]
            resumption: None,
        };
        let doh_client = Arc::new(DohClient::new(flow_config, "/dns".to_string()));

        let resolver = Ipv4Addr::new(9, 9, 9, 9);
        let tun_ip = Ipv4Addr::new(10, 200, 0, 5);
        let primary = Arc::new(std::sync::Mutex::new(Some(tun_ip)));
        let demux = Arc::new(DnsDemux::default());
        let answer = Ipv4Addr::new(203, 0, 113, 9);

        // Stub uplink: the "server forwards the packet" leg. Reads the
        // injected query, echoes it back as a reply carrying the stub
        // answer, and diverts it to the demux.
        let demux_stub = Arc::clone(&demux);
        let uplink: crate::tunnel_dns::Uplink = Arc::new(move |packet: Vec<u8>| {
            let demux = Arc::clone(&demux_stub);
            Box::pin(async move {
                let (src_ip, src_port, dst_ip, dst_port) =
                    crate::tunnel_dns::parse_udp4_tuple(&packet).expect("query packet is IPv4/UDP");
                assert_eq!(src_ip, tun_ip, "query leaves from the tunnel IP");
                assert_eq!(dst_ip, resolver, "query goes to the user's resolver");
                assert_eq!(dst_port, 53);
                let payload = crate::tunnel_dns::udp4_payload(&packet)
                    .expect("udp payload")
                    .to_vec();
                use hickory_proto::serialize::binary::BinDecodable;
                let query = Message::from_bytes(&payload).unwrap();
                let mut reply =
                    Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                reply.metadata.recursion_available = true;
                for q in &query.queries {
                    reply.add_query(q.clone());
                }
                reply.add_answer(Record::from_rdata(
                    query.queries[0].name().clone(),
                    60,
                    RData::A(rdata::A(answer)),
                ));
                let reply_packet = crate::tunnel_dns::build_udp4_packet(
                    resolver,
                    tun_ip,
                    53,
                    src_port,
                    &reply.to_vec().unwrap(),
                );
                assert!(
                    demux.try_divert(&reply_packet),
                    "demux claims the stub reply"
                );
                Ok(())
            })
        });

        let client = TunnelDnsClient::new(vec![resolver], primary, demux, uplink).unwrap();
        let mut server = DnsServer::with_doh(
            test_split_tunnel().await,
            doh_client,
            "127.0.0.1:0".to_string(),
        );
        server.set_custom_dns(Arc::new(client));
        let server = Arc::new(server);

        let server_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_socket.local_addr().unwrap();

        let mut request = Message::new(0x7777, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(
            Name::from_ascii("www.google.com").unwrap(),
            RecordType::A,
        ));

        server
            .handle_query(request, client_addr, &server_socket)
            .await
            .unwrap();

        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client_socket.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        let response = Message::from_vec(&buf[..len]).unwrap();

        assert_eq!(response.metadata.id, 0x7777);
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        let ips: Vec<Ipv4Addr> = response
            .answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::A(a) => Some(a.0),
                _ => None,
            })
            .collect();
        assert_eq!(
            ips,
            vec![answer],
            "the answer came from the stub resolver, not DoH"
        );
    }

    /// The server-hostname branch runs BEFORE the custom-mode dispatch:
    /// a VPN exit's own hostname resolves on the direct path even in
    /// custom mode (the reconnect path depends on it while the tunnel
    /// is down — the server-hostname rule + the gate row).
    #[allow(clippy::await_holding_lock)] // TEST_PORT_MUTEX serializes the fixed port across awaits
    #[tokio::test]
    async fn test_custom_mode_server_hostname_stays_direct() {
        // Serialise with the port-draw override tests in tunnel_dns:
        // every custom-client lookup draws from the shared queue.
        let _port_hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use crate::tunnel_dns::{DnsDemux, TunnelDnsClient};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex as StdMutex;

        // The custom client PANICS the test if it is ever consulted for
        // the server hostname: an uplink counter is enough (the lookup
        // would also hang 2.5s, which no assertion should wait on).
        let custom_calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&custom_calls);
        let uplink: crate::tunnel_dns::Uplink = Arc::new(move |_packet| {
            counter.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Ok(()) })
        });
        let client = TunnelDnsClient::new(
            vec![Ipv4Addr::new(9, 9, 9, 9)],
            Arc::new(StdMutex::new(Some(Ipv4Addr::new(10, 200, 0, 5)))),
            Arc::new(DnsDemux::default()),
            uplink,
        )
        .unwrap();

        // The direct path: a fake nameserver answers the server
        // hostname (the bypass path's upstream).
        let mut answers: std::collections::HashMap<String, Ipv4Addr> =
            std::collections::HashMap::new();
        answers.insert(
            "vpn.example.com".to_string(),
            Ipv4Addr::new(198, 51, 100, 7),
        );
        let ns = spawn_fake_nameserver(answers).await;

        // The direct path resolves through the split tunnel's resolver —
        // point it at the fake nameserver.
        let split_tunnel = SplitTunnel::new(
            rvpn_split_tunnel::SplitTunnelConfig {
                enabled: true,
                builtin_bypass_countries: vec![],
                block_ads: false,
                ..Default::default()
            },
            std::sync::Arc::new(rvpn_split_tunnel::DnsResolver::new(
                true,
                14400,
                1000,
                false,
                true,
                vec![ns],
            )),
        )
        .await
        .unwrap();
        let mut server = DnsServer::new(split_tunnel);
        server.set_custom_dns(Arc::new(client));
        server.set_server_hostnames(vec!["vpn.example.com".to_string()]);
        // Option B: the server hostname is a bypass
        // lookup — in custom mode it goes to the physical network's
        // DNS. The fake nameserver stands in for it (private/loopback
        // is exactly what a router address looks like).
        server.set_physical_dns(vec![ns]);
        let server = Arc::new(server);

        let server_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_socket.local_addr().unwrap();

        let mut request = Message::new(0x9100, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(
            Name::from_ascii("vpn.example.com").unwrap(),
            RecordType::A,
        ));
        server
            .handle_query(request, client_addr, &server_socket)
            .await
            .unwrap();

        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client_socket.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        let response = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(
            response
                .answers
                .iter()
                .any(|r| matches!(&r.data, RData::A(a) if a.0 == Ipv4Addr::new(198, 51, 100, 7))),
            "the direct path answered with the fake nameserver's address"
        );
        assert_eq!(
            custom_calls.load(Ordering::SeqCst),
            0,
            "the custom client was never consulted for a server hostname"
        );
    }

    /// Mutant i: resolve_raw must route a Tunnel-decision query through
    /// the custom client too (the dns_proxy_ffi path) — `if
    /// self.custom_dns.is_some()` flipped off must fail a test.
    #[allow(clippy::await_holding_lock)] // TEST_PORT_MUTEX serializes the fixed port across awaits
    #[tokio::test]
    async fn test_resolve_raw_honours_custom_mode() {
        use crate::tunnel_dns::{DnsDemux, TunnelDnsClient};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex as StdMutex;

        let resolver = Ipv4Addr::new(9, 9, 9, 9);
        let demux = Arc::new(DnsDemux::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let demux2 = Arc::clone(&demux);
        let calls2 = Arc::clone(&calls);
        let uplink: crate::tunnel_dns::Uplink = Arc::new(move |packet: Vec<u8>| {
            let demux = Arc::clone(&demux2);
            calls2.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let (src, src_port, dst, _) = crate::tunnel_dns::parse_udp4_tuple(&packet).unwrap();
                use hickory_proto::serialize::binary::BinDecodable;
                let payload = crate::tunnel_dns::udp4_payload(&packet).unwrap().to_vec();
                let query = Message::from_bytes(&payload).unwrap();
                let mut reply =
                    Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                for q in &query.queries {
                    reply.add_query(q.clone());
                }
                reply.add_answer(Record::from_rdata(
                    query.queries[0].name().clone(),
                    60,
                    RData::A(rdata::A(Ipv4Addr::new(203, 0, 113, 99))),
                ));
                let pkt = crate::tunnel_dns::build_udp4_packet(
                    dst,
                    src,
                    53,
                    src_port,
                    &reply.to_vec().unwrap(),
                );
                assert!(demux.try_divert(&pkt));
                Ok(())
            })
        });
        let client = TunnelDnsClient::new(
            vec![resolver],
            Arc::new(StdMutex::new(Some(Ipv4Addr::new(10, 200, 0, 5)))),
            demux,
            uplink,
        )
        .unwrap();
        let _port_hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(Arc::new(client));

        // A tunnel-routed name (the default routing in the test config).
        let mut request = Message::new(0x9200, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(
            Name::from_ascii("tunneled.example.com").unwrap(),
            RecordType::A,
        ));
        let response = server
            .resolve_raw(&request.to_vec().unwrap())
            .await
            .unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(
            response
                .answers
                .iter()
                .any(|r| matches!(&r.data, RData::A(a) if a.0 == Ipv4Addr::new(203, 0, 113, 99))),
            "the answer came through the custom client"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the tunnel uplink was used"
        );
    }

    /// Mutant x16: a name with NO exit (default route) must NOT be
    /// learned into the route map — absence already means default, and
    /// a learned default entry would pin flows to a name that never
    /// resolved through it.
    #[allow(clippy::await_holding_lock)] // TEST_PORT_MUTEX serializes the fixed port across awaits
    #[tokio::test]
    async fn test_custom_mode_default_exit_learns_nothing() {
        use crate::tunnel_dns::{DnsDemux, TunnelDnsClient};
        use rvpn_split_tunnel::{Router, RoutingRule, DEFAULT_SERVER_NAME};
        use std::net::Ipv4Addr;
        use std::sync::Mutex as StdMutex;

        let resolver = Ipv4Addr::new(9, 9, 9, 9);
        let demux = Arc::new(DnsDemux::default());
        let demux2 = Arc::clone(&demux);
        let uplink: crate::tunnel_dns::Uplink = Arc::new(move |packet: Vec<u8>| {
            let demux = Arc::clone(&demux2);
            Box::pin(async move {
                let (src, src_port, dst, _) = crate::tunnel_dns::parse_udp4_tuple(&packet).unwrap();
                use hickory_proto::serialize::binary::BinDecodable;
                let payload = crate::tunnel_dns::udp4_payload(&packet).unwrap().to_vec();
                let query = Message::from_bytes(&payload).unwrap();
                let mut reply =
                    Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                for q in &query.queries {
                    reply.add_query(q.clone());
                }
                reply.add_answer(Record::from_rdata(
                    query.queries[0].name().clone(),
                    60,
                    RData::A(rdata::A(Ipv4Addr::new(203, 0, 113, 42))),
                ));
                let pkt = crate::tunnel_dns::build_udp4_packet(
                    dst,
                    src,
                    53,
                    src_port,
                    &reply.to_vec().unwrap(),
                );
                assert!(demux.try_divert(&pkt));
                Ok(())
            })
        });
        let _port_hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let client = TunnelDnsClient::new(
            vec![resolver],
            Arc::new(StdMutex::new(Some(Ipv4Addr::new(10, 200, 0, 5)))),
            demux,
            uplink,
        )
        .unwrap();
        let mut routing: std::collections::HashMap<String, RoutingRule> =
            std::collections::HashMap::new();
        routing.insert(
            "sg".to_string(),
            RoutingRule {
                domains: vec!["routed.example.com".to_string()],
                ips: vec![],
            },
        );
        let router = Arc::new(Router::build(&[DEFAULT_SERVER_NAME, "sg"], &routing).unwrap());
        let route_map = Arc::new(StdMutex::new(crate::route_map::RouteMap::new()));
        let prewarm: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(|_| {});
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_multi_exit(router, HashMap::new(), Arc::clone(&route_map), prewarm);
        server.set_custom_dns(Arc::new(client));

        let name = Name::from_ascii("plain.example.com").unwrap();
        let mut request = Message::new(0x9201, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(name.clone(), RecordType::A));
        let response = server
            .resolve_custom(&request, &name, RecordType::A, None)
            .await;
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(
            route_map.lock().unwrap().len(),
            0,
            "a default-exit answer is never learned into the route map"
        );
    }

    /// The route map learns the ANSWER's TTL (min across
    /// the answers), clamped to 3600 — a fixed 60 s and a max-TTL bug
    /// both fail here.
    #[allow(clippy::await_holding_lock)] // TEST_PORT_MUTEX serializes the fixed port across awaits
    #[tokio::test]
    async fn test_custom_mode_learns_answer_ttl() {
        // Serialise with the port-draw override tests in tunnel_dns:
        // every custom-client lookup draws from the shared queue.
        let _port_hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use crate::tunnel_dns::{DnsDemux, TunnelDnsClient};
        use rvpn_split_tunnel::{Router, RoutingRule, DEFAULT_SERVER_NAME};
        use std::net::Ipv4Addr;
        use std::sync::Mutex as StdMutex;

        let resolver = Ipv4Addr::new(9, 9, 9, 9);
        let tun_ip = Ipv4Addr::new(10, 200, 0, 5);
        let demux = Arc::new(DnsDemux::default());

        // Stub: answer with TWO A records, TTLs 300 and 60.
        let mk_uplink = |ttls: Vec<u32>| -> crate::tunnel_dns::Uplink {
            let demux = Arc::clone(&demux);
            Arc::new(move |packet: Vec<u8>| {
                let demux = Arc::clone(&demux);
                let ttls = ttls.clone();
                Box::pin(async move {
                    let (src, src_port, _, _) =
                        crate::tunnel_dns::parse_udp4_tuple(&packet).unwrap();
                    use hickory_proto::serialize::binary::BinDecodable;
                    let payload = crate::tunnel_dns::udp4_payload(&packet).unwrap().to_vec();
                    let query = Message::from_bytes(&payload).unwrap();
                    let mut reply =
                        Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                    for q in &query.queries {
                        reply.add_query(q.clone());
                    }
                    for (i, ttl) in ttls.iter().enumerate() {
                        reply.add_answer(Record::from_rdata(
                            query.queries[0].name().clone(),
                            *ttl,
                            RData::A(rdata::A(Ipv4Addr::new(203, 0, 113, 10 + i as u8))),
                        ));
                    }
                    let reply_packet = crate::tunnel_dns::build_udp4_packet(
                        resolver,
                        src,
                        53,
                        src_port,
                        &reply.to_vec().unwrap(),
                    );
                    assert!(demux.try_divert(&reply_packet));
                    Ok(())
                })
            })
        };

        let mut routing: std::collections::HashMap<String, RoutingRule> =
            std::collections::HashMap::new();
        routing.insert(
            "sg".to_string(),
            RoutingRule {
                domains: vec!["routed.example.com".to_string()],
                ips: vec![],
            },
        );

        // Case 1: mixed TTLs 300/60 -> ONE clamped minimum (60) feeds
        // the route map AND every record handed to the app a raw
        // min for the route with per-record clamps for the app let the
        // route expire while the app still held the answer).
        let client = TunnelDnsClient::new(
            vec![resolver],
            Arc::new(StdMutex::new(Some(tun_ip))),
            Arc::clone(&demux),
            mk_uplink(vec![300, 60]),
        )
        .unwrap();
        let router = Arc::new(Router::build(&[DEFAULT_SERVER_NAME, "sg"], &routing).unwrap());
        let route_map = Arc::new(StdMutex::new(crate::route_map::RouteMap::new()));
        let prewarm: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(|_| {});
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_multi_exit(router, HashMap::new(), Arc::clone(&route_map), prewarm);
        server.set_custom_dns(Arc::new(client));
        let exit_uplink = mk_uplink(vec![300, 60]);
        server.set_custom_exit_uplink(Arc::new(move |exit: &str| {
            (exit == "sg").then(|| exit_uplink.clone())
        }));
        let server = Arc::new(server);

        let name = Name::from_ascii("www.routed.example.com").unwrap();
        let mut request = Message::new(0x9001, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(name.clone(), RecordType::A));
        let response = server
            .resolve_custom(&request, &name, RecordType::A, Some("sg"))
            .await;
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        // The response records carry the same clamped minimum the route
        // learned — never longer than the route's lifetime.
        let resp_ttls: Vec<u32> = response.answers.iter().map(|r| r.ttl).collect();
        assert_eq!(resp_ttls, vec![60, 60]);
        let ttl = route_map
            .lock()
            .unwrap()
            .expires_in(&std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)))
            .expect("learned");
        assert!(
            ttl <= std::time::Duration::from_secs(60) && ttl > std::time::Duration::from_secs(55),
            "learned with the min answer TTL, not a fixed one: {ttl:?}"
        );

        // Case 2: an answer TTL of 86400 is clamped to the 3600 cap.
        let client2 = TunnelDnsClient::new(
            vec![resolver],
            Arc::new(StdMutex::new(Some(tun_ip))),
            Arc::clone(&demux),
            mk_uplink(vec![86400]),
        )
        .unwrap();
        let router2 = Arc::new(Router::build(&[DEFAULT_SERVER_NAME, "sg"], &routing).unwrap());
        let route_map2 = Arc::new(StdMutex::new(crate::route_map::RouteMap::new()));
        let prewarm2: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(|_| {});
        let mut server2 = DnsServer::new(test_split_tunnel().await);
        server2.set_multi_exit(router2, HashMap::new(), Arc::clone(&route_map2), prewarm2);
        server2.set_custom_dns(Arc::new(client2));
        let exit_uplink2 = mk_uplink(vec![86400]);
        server2.set_custom_exit_uplink(Arc::new(move |exit: &str| {
            (exit == "sg").then(|| exit_uplink2.clone())
        }));
        let response = server2
            .resolve_custom(&request, &name, RecordType::A, Some("sg"))
            .await;
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        let ttl = route_map2
            .lock()
            .unwrap()
            .expires_in(&std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)))
            .expect("learned");
        assert!(
            ttl <= std::time::Duration::from_secs(3600)
                && ttl > std::time::Duration::from_secs(3590),
            "huge TTLs clamp to the 3600 cap: {ttl:?}"
        );
        // The APP is handed the same clamped value: response
        // record TTL 3600, not the answer's raw 86400.
        let resp_ttl = response.answers[0].ttl;
        assert_eq!(resp_ttl, 3600, "app-facing TTL matches the learned cap");

        // Case 3: a tiny TTL (5s) is floored to 30s — the floor
        // keeps a flap-prone resolver from churning the route map.
        let client3 = TunnelDnsClient::new(
            vec![resolver],
            Arc::new(StdMutex::new(Some(tun_ip))),
            Arc::clone(&demux),
            mk_uplink(vec![5]),
        )
        .unwrap();
        let router3 = Arc::new(Router::build(&[DEFAULT_SERVER_NAME, "sg"], &routing).unwrap());
        let route_map3 = Arc::new(StdMutex::new(crate::route_map::RouteMap::new()));
        let prewarm3: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(|_| {});
        let mut server3 = DnsServer::new(test_split_tunnel().await);
        server3.set_multi_exit(router3, HashMap::new(), Arc::clone(&route_map3), prewarm3);
        server3.set_custom_dns(Arc::new(client3));
        let exit_uplink3 = mk_uplink(vec![5]);
        server3.set_custom_exit_uplink(Arc::new(move |exit: &str| {
            (exit == "sg").then(|| exit_uplink3.clone())
        }));
        let response = server3
            .resolve_custom(&request, &name, RecordType::A, Some("sg"))
            .await;
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers[0].ttl, 30, "app-facing TTL floored too");
        let ttl = route_map3
            .lock()
            .unwrap()
            .expires_in(&std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)))
            .expect("learned");
        assert!(
            ttl <= std::time::Duration::from_secs(30) && ttl > std::time::Duration::from_secs(25),
            "tiny TTLs floor at 30s: {ttl:?}"
        );

        // Case 4 (#80 L2): the clamp applies on the DEFAULT exit too —
        // a TTL-0 name (no routing, exit None) is handed to the app at
        // the 30 s floor, not 0. Mutant t6 (clamp only on the routed
        // path) dies here.
        let client4 = TunnelDnsClient::new(
            vec![resolver],
            Arc::new(StdMutex::new(Some(tun_ip))),
            Arc::clone(&demux),
            mk_uplink(vec![0]),
        )
        .unwrap();
        let router4 = Arc::new(Router::build(&[DEFAULT_SERVER_NAME, "sg"], &routing).unwrap());
        let route_map4 = Arc::new(StdMutex::new(crate::route_map::RouteMap::new()));
        let prewarm4: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(|_| {});
        let mut server4 = DnsServer::new(test_split_tunnel().await);
        server4.set_multi_exit(router4, HashMap::new(), Arc::clone(&route_map4), prewarm4);
        server4.set_custom_dns(Arc::new(client4));
        let default_name = Name::from_ascii("www.unrouted.example.com").unwrap();
        let mut request4 = Message::new(0x9002, MessageType::Query, OpCode::Query);
        request4.add_query(Query::query(default_name.clone(), RecordType::A));
        let response = server4
            .resolve_custom(&request4, &default_name, RecordType::A, None)
            .await;
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(
            response.answers[0].ttl, 30,
            "default-exit TTL-0 answer is floored to 30 s for the app"
        );
    }

    /// gate unknown-exit pin: a routed name whose exit has no session
    /// ServFails and learns NOTHING — silently resolving via the default
    /// exit would poison the route map.
    #[allow(clippy::await_holding_lock)] // TEST_PORT_MUTEX serializes the fixed port across awaits
    #[tokio::test]
    async fn test_custom_mode_unknown_exit_servfails_without_learning() {
        // Serialise with the port-draw override tests in tunnel_dns:
        // every custom-client lookup draws from the shared queue.
        let _port_hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use crate::tunnel_dns::{DnsDemux, TunnelDnsClient};
        use rvpn_split_tunnel::{Router, RoutingRule, DEFAULT_SERVER_NAME};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex as StdMutex;

        let resolver = Ipv4Addr::new(9, 9, 9, 9);
        let tun_ip = Ipv4Addr::new(10, 200, 0, 5);
        let demux = Arc::new(DnsDemux::default());
        let default_calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&default_calls);
        let uplink: crate::tunnel_dns::Uplink = Arc::new(move |_packet| {
            counter.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Ok(()) })
        });
        let client = TunnelDnsClient::new(
            vec![resolver],
            Arc::new(StdMutex::new(Some(tun_ip))),
            demux,
            uplink,
        )
        .unwrap();

        let mut routing: std::collections::HashMap<String, RoutingRule> =
            std::collections::HashMap::new();
        routing.insert(
            "sg".to_string(),
            RoutingRule {
                domains: vec!["routed.example.com".to_string()],
                ips: vec![],
            },
        );
        let router = Arc::new(Router::build(&[DEFAULT_SERVER_NAME, "sg"], &routing).unwrap());
        let route_map = Arc::new(StdMutex::new(crate::route_map::RouteMap::new()));
        let prewarm: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(|_| {});
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_multi_exit(router, HashMap::new(), Arc::clone(&route_map), prewarm);
        server.set_custom_dns(Arc::new(client));
        // The hook knows no exits (sessions not started / unknown name).
        server.set_custom_exit_uplink(Arc::new(|_| None));

        let name = Name::from_ascii("www.routed.example.com").unwrap();
        let mut request = Message::new(0x9002, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(name.clone(), RecordType::A));
        let response = server
            .resolve_custom(&request, &name, RecordType::A, Some("sg"))
            .await;
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
        assert!(response.answers.is_empty());
        assert_eq!(
            default_calls.load(Ordering::SeqCst),
            0,
            "the default exit was never touched"
        );
        assert_eq!(
            route_map.lock().unwrap().len(),
            0,
            "nothing learned on the failure path"
        );
    }

    /// dns_mode = server (the default): no custom client is wired, so a
    /// Tunnel-decision query takes the DoH path — unchanged behaviour.
    /// With a never-started DoH client that is ServFail, proving the
    /// custom path did NOT sneak in.
    #[tokio::test]
    async fn test_server_mode_stays_on_doh() {
        use rvpn_core::crypto::{IdentityKey, X3DHResponder};

        let server_bundle = X3DHResponder::new().get_public_bundle();
        let security =
            crate::server_hello::ServerSecurity::new(None, false, &server_bundle).unwrap();
        let flow_config = crate::flow_connector::FlowConnectorConfig {
            server_host: "127.0.0.1".to_string(),
            server_port: 1,
            server_path: "/dns".to_string(),
            tls_fingerprint: rvpn_tls::TlsFingerprint::Chrome,
            identity_key: Arc::new(IdentityKey::generate()),
            server_bundle,
            security,
            #[cfg(any(feature = "ios-direct-tun", feature = "macos-direct-tun"))]
            resumption: None,
        };
        let doh_client = Arc::new(DohClient::new(flow_config, "/dns".to_string()));

        let server = Arc::new(DnsServer::with_doh(
            test_split_tunnel().await,
            doh_client,
            "127.0.0.1:0".to_string(),
        ));
        assert!(server.custom_dns.is_none());

        let server_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_socket.local_addr().unwrap();

        let mut request = Message::new(0x7778, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(
            Name::from_ascii("www.google.com").unwrap(),
            RecordType::A,
        ));

        server
            .handle_query(request, client_addr, &server_socket)
            .await
            .unwrap();

        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client_socket.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        let response = Message::from_vec(&buf[..len]).unwrap();

        assert_eq!(response.metadata.id, 0x7778);
        assert_eq!(
            response.metadata.response_code,
            ResponseCode::ServFail,
            "server mode still takes DoH; a dead DoH client is ServFail"
        );
        assert!(response.answers.is_empty());
    }
    use std::net::Ipv4Addr;
    use std::sync::Mutex as StdMutex;

    /// A minimal custom-mode DNS client carrying the given resolvers;
    /// the uplink never fires in these tests.
    fn test_client_with_resolvers(resolvers: Vec<Ipv4Addr>) -> crate::tunnel_dns::TunnelDnsClient {
        let uplink: crate::tunnel_dns::Uplink =
            std::sync::Arc::new(|_packet: Vec<u8>| Box::pin(async { Ok(()) }));
        crate::tunnel_dns::TunnelDnsClient::new(
            resolvers,
            std::sync::Arc::new(StdMutex::new(Some(Ipv4Addr::new(10, 200, 0, 5)))),
            std::sync::Arc::new(crate::tunnel_dns::DnsDemux::default()),
            uplink,
        )
        .unwrap()
    }

    fn default_nameservers() -> Vec<SocketAddr> {
        DnsServer::DEFAULT_NAMESERVERS
            .iter()
            .map(|s| s.parse().unwrap())
            .collect()
    }

    /// #79 option B: set_custom_dns installs the tunnel client ONLY —
    /// the bypass nameservers stay the built-in defaults until the
    /// platform reports the physical network's DNS, and the user's
    /// custom resolvers never carry a bypass name.
    #[tokio::test]
    async fn custom_dns_installs_client_without_touching_bypass_paths() {
        let resolvers = vec![Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(208, 67, 222, 222)];
        let client = test_client_with_resolvers(resolvers);
        let mut server = DnsServer::new(test_split_tunnel().await);
        assert_eq!(server.nameservers, default_nameservers());
        server.set_custom_dns(std::sync::Arc::new(client));
        assert!(server.custom_dns.is_some());
        assert_eq!(
            server.nameservers,
            default_nameservers(),
            "bypass raw forwarding must not adopt the user's resolvers"
        );
        let restricted = server.dns_resolver.nameservers();
        for ip in [Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(208, 67, 222, 222)] {
            assert!(
                !restricted.contains(&SocketAddr::new(std::net::IpAddr::V4(ip), 53)),
                "the user's resolvers never carry a bypass lookup"
            );
        }
    }

    /// Server dnsMode (and any fell-back plan that installs
    /// no client) keeps the built-in defaults — no client means no
    /// adoption.
    #[tokio::test]
    async fn server_dns_mode_keeps_default_nameservers() {
        let server = DnsServer::new(test_split_tunnel().await);
        assert_eq!(server.nameservers, default_nameservers());
        assert!(server.custom_dns.is_none());
    }

    /// #79: option B: in custom mode the shared DnsResolver
    /// (CN bypass-country checks, server hostnames, proxy decisions)
    /// carries EXACTLY the physical network's DNS servers — no
    /// last-resort entries, no system fallback, none of the user's
    /// custom resolvers — whichever order set_custom_dns and
    /// set_physical_dns arrive in.
    #[tokio::test]
    async fn custom_mode_restricts_shared_resolver_to_physical_dns() {
        let physical = vec![
            SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 53),
            SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 53),
        ];
        // Order A: physical first, then custom mode.
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_physical_dns(physical.clone());
        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        server.set_custom_dns(std::sync::Arc::new(client));
        assert_eq!(
            server.dns_resolver.nameservers(),
            physical,
            "the shared resolver must carry exactly the physical DNS servers"
        );
        assert!(server.dns_resolver.no_system_fallback());
        // Order B: custom mode first, then the platform's report.
        let mut server = DnsServer::new(test_split_tunnel().await);
        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        server.set_custom_dns(std::sync::Arc::new(client));
        server.set_physical_dns(physical.clone());
        assert_eq!(server.dns_resolver.nameservers(), physical);
        assert!(server.dns_resolver.no_system_fallback());
        // Server mode ignores the list.
        let server = DnsServer::new(test_split_tunnel().await);
        server.set_physical_dns(physical.clone());
        assert!(
            !server.dns_resolver.no_system_fallback(),
            "server mode keeps its fallback"
        );
    }

    /// #79: restricted, a dead resolver surfaces as failure
    /// fast — never a silent switch to the system resolver.
    #[tokio::test]
    async fn restricted_resolver_fails_fast_without_system_fallback() {
        let resolver = DnsResolver::new(
            true,
            300,
            1000,
            false,
            true,
            vec![SocketAddr::new(
                std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                53,
            )],
        );
        assert!(
            resolver.nameservers().contains(&SocketAddr::new(
                std::net::IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                53
            )),
            "server mode keeps the last-resort append"
        );
        // Custom mode: dead physical resolver, no fallback.
        resolver.restrict_to_dns_servers(vec![SocketAddr::new(
            std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
            1,
        )]);
        assert!(resolver.no_system_fallback());
        let t0 = std::time::Instant::now();
        let result = resolver.resolve("never-resolves.invalid", 53).await;
        let elapsed = t0.elapsed();
        assert!(result.is_err(), "a dead physical resolver must surface");
        assert!(
            elapsed < std::time::Duration::from_secs(20),
            "no fallback means failure is fast: {elapsed:?}"
        );
    }

    /// #79: in custom mode a bypass-decision lookup whose
    /// UDP forward fails answers SERVFAIL — never falls back to the
    /// system resolver.
    #[tokio::test]
    async fn custom_mode_bypass_failure_answers_servfail() {
        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        // Point the physical DNS list at a dead loopback endpoint: the
        // forward fails instantly and deterministically.
        server.set_physical_dns(vec![SocketAddr::new(
            std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
            1,
        )]);
        let name = Name::from_ascii("bypass-failure.invalid").unwrap();
        let mut request = Message::new(0x9301, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(name.clone(), RecordType::A));
        let response = server.resolve_local(&request, &name, RecordType::A).await;
        assert_eq!(
            response.metadata.response_code,
            ResponseCode::ServFail,
            "custom mode SERVFAILs instead of silently substituting resolvers"
        );
        assert!(response.answers.is_empty());
    }

    /// #79: (server mode unchanged): the built-in defaults
    /// include the last-resort entries on the shared resolver path.
    #[tokio::test]
    async fn server_mode_shared_resolver_keeps_last_resort_and_fallback() {
        let server = DnsServer::new(test_split_tunnel().await);
        assert!(server.custom_dns.is_none());
        assert!(!server.dns_resolver.no_system_fallback());
    }

    /// Counting variant of spawn_fake_nameserver: returns the bind
    /// address and a query counter.
    async fn spawn_counting_fake_nameserver(
        answers: std::collections::HashMap<String, std::net::Ipv4Addr>,
    ) -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let queries2 = Arc::clone(&queries);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                queries2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let q = &buf[..n];
                if n < 12 {
                    continue;
                }
                let mut pos = 12;
                let mut name = String::new();
                while pos < n && q[pos] != 0 {
                    let len = q[pos] as usize;
                    pos += 1;
                    if pos + len > n {
                        break;
                    }
                    if !name.is_empty() {
                        name.push('.');
                    }
                    name.push_str(&String::from_utf8_lossy(&q[pos..pos + len]));
                    pos += len;
                }
                let mut resp = Vec::with_capacity(64);
                resp.extend_from_slice(&[q[0], q[1]]);
                resp.extend_from_slice(&[0x81, 0x80]);
                resp.extend_from_slice(&[0x00, 0x01]);
                let ip = answers.get(&name);
                resp.extend_from_slice(&(ip.is_some() as u16).to_be_bytes());
                resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
                resp.extend_from_slice(&q[12..]);
                if let Some(ip) = ip {
                    resp.extend_from_slice(&[0xC0, 0x0C]);
                    resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&[0x00, 0x04]);
                    resp.extend_from_slice(&ip.octets());
                }
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        (addr, queries)
    }

    /// #79: option B: a Bypass-decision lookup
    /// (resolve_host_to_ips, the CN bypass-country check and proxy
    /// decision path) hits ONLY the physical network's DNS in custom
    /// mode — never the built-in last-resort entries, the system
    /// resolver, or the user's custom resolvers.
    #[tokio::test]
    async fn custom_mode_decision_lookup_hits_physical_dns() {
        use std::net::Ipv4Addr;
        let mut answers: std::collections::HashMap<String, Ipv4Addr> =
            std::collections::HashMap::new();
        answers.insert(
            "decision.example.com".to_string(),
            Ipv4Addr::new(198, 51, 100, 7),
        );
        let (ns, queries) = spawn_counting_fake_nameserver(answers).await;

        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        // The fake nameserver stands in for the physical network's DNS
        // (private/loopback is exactly what a router address looks like).
        server.set_physical_dns(vec![ns]);

        let ips = server
            .split_tunnel
            .read()
            .await
            .resolve_host_to_ips("decision.example.com")
            .await;
        assert_eq!(
            ips,
            Some(vec![std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))]),
            "the decision lookup got the physical resolver's answer"
        );
        assert_eq!(
            queries.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "exactly one query, to the physical resolver only"
        );
    }

    /// #79: option B: with the physical resolver dead, the
    /// decision lookup fails — it must NOT fall through to the
    /// last-resort entries or the system resolver (either would answer
    /// on a live network and turn this test green for the wrong
    /// reason).
    #[tokio::test]
    async fn custom_mode_decision_lookup_never_falls_back() {
        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        // A dead loopback endpoint fails instantly (connection refused).
        server.set_physical_dns(vec![SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            1,
        )]);
        let t0 = std::time::Instant::now();
        let ips = server
            .split_tunnel
            .read()
            .await
            .resolve_host_to_ips("never-decided.invalid")
            .await;
        let elapsed = t0.elapsed();
        assert!(ips.is_none(), "a dead physical resolver must surface");
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "no fallback means failure is fast: {elapsed:?}"
        );
    }

    /// #79: option B (reconnect): the VPN server's own name is a
    /// bypass lookup — it resolves via the physical network's DNS, and
    /// the shared cache serves it when the physical resolver is dead at
    /// reconnect time.
    #[tokio::test]
    async fn custom_mode_reconnect_resolves_server_via_physical_dns() {
        use std::net::Ipv4Addr;
        let mut answers: std::collections::HashMap<String, Ipv4Addr> =
            std::collections::HashMap::new();
        answers.insert(
            "vpn.example.com".to_string(),
            Ipv4Addr::new(198, 51, 100, 7),
        );
        let (ns, queries) = spawn_counting_fake_nameserver(answers).await;

        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        server.set_server_hostnames(vec!["vpn.example.com".to_string()]);
        server.set_physical_dns(vec![ns]);

        let name = Name::from_ascii("vpn.example.com").unwrap();
        let mut request = Message::new(0x9101, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(name.clone(), RecordType::A));
        let response = server.resolve_local(&request, &name, RecordType::A).await;
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(
            response
                .answers
                .iter()
                .any(|r| matches!(&r.data, RData::A(a) if a.0 == Ipv4Addr::new(198, 51, 100, 7))),
            "the server name resolves via the physical network's DNS"
        );

        // The physical resolver dies; the reconnect's resolution still
        // succeeds from the shared cache, with no new query.
        server.set_physical_dns(vec![SocketAddr::new(
            std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
            1,
        )]);
        let before = queries.load(std::sync::atomic::Ordering::SeqCst);
        let mut request2 = Message::new(0x9102, MessageType::Query, OpCode::Query);
        request2.add_query(Query::query(name.clone(), RecordType::A));
        let response = server.resolve_local(&request2, &name, RecordType::A).await;
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(
            response
                .answers
                .iter()
                .any(|r| matches!(&r.data, RData::A(a) if a.0 == Ipv4Addr::new(198, 51, 100, 7))),
            "the cached server IP answers the reconnect"
        );
        assert_eq!(
            queries.load(std::sync::atomic::Ordering::SeqCst),
            before,
            "the cached answer needs no new query"
        );
    }

    /// an empty physical list in custom mode must
    /// fail with NO system lookup — "none reported" is not a license
    /// for getaddrinfo (which loops back into our own proxy on Apple).
    #[tokio::test]
    async fn custom_mode_empty_physical_list_fails_fast() {
        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        server.set_physical_dns(vec![]);
        assert!(server.dns_resolver.no_system_fallback());
        assert!(server.dns_resolver.nameservers().is_empty());

        // Decision lookup on "localhost": getaddrinfo would RESOLVE it
        // ([127.0.0.1, ::1]), so a mutant that drops the no-fallback
        // guard turns this test red — a random name would fail through
        // getaddrinfo too and prove nothing.
        let t0 = std::time::Instant::now();
        let ips = server
            .split_tunnel
            .read()
            .await
            .resolve_host_to_ips("localhost")
            .await;
        assert!(
            ips.is_none(),
            "an empty physical list must fail, not reach getaddrinfo"
        );
        assert!(t0.elapsed() < std::time::Duration::from_secs(5));

        // Bypass-name query: SERVFAIL, no system fallback.
        let name = Name::from_ascii("decision.example.com").unwrap();
        let mut request = Message::new(0x9401, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(name.clone(), RecordType::A));
        let response = server.resolve_local(&request, &name, RecordType::A).await;
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
        assert!(response.answers.is_empty());
    }

    /// the physical list is replaceable at runtime —
    /// the next lookup uses the new server (a network handover must not
    /// need a VPN restart).
    #[tokio::test]
    async fn physical_dns_runtime_update_takes_effect() {
        let mut answers_a: std::collections::HashMap<String, Ipv4Addr> =
            std::collections::HashMap::new();
        answers_a.insert(
            "move-a.example.com".to_string(),
            Ipv4Addr::new(198, 51, 100, 7),
        );
        let (ns_a, queries_a) = spawn_counting_fake_nameserver(answers_a).await;
        let mut answers_b: std::collections::HashMap<String, Ipv4Addr> =
            std::collections::HashMap::new();
        answers_b.insert(
            "move-b.example.com".to_string(),
            Ipv4Addr::new(203, 0, 113, 9),
        );
        let (ns_b, queries_b) = spawn_counting_fake_nameserver(answers_b).await;

        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        server.set_physical_dns(vec![ns_a]);
        let ips = server
            .split_tunnel
            .read()
            .await
            .resolve_host_to_ips("move-a.example.com")
            .await;
        assert_eq!(
            ips,
            Some(vec![std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))])
        );

        // Handover: the list is replaced; the next lookup goes to the
        // new server only.
        server.set_physical_dns(vec![ns_b]);
        let before_a = queries_a.load(std::sync::atomic::Ordering::SeqCst);
        let ips = server
            .split_tunnel
            .read()
            .await
            .resolve_host_to_ips("move-b.example.com")
            .await;
        assert_eq!(
            ips,
            Some(vec![std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]),
            "the new physical server answers after the update"
        );
        assert_eq!(queries_b.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            queries_a.load(std::sync::atomic::Ordering::SeqCst),
            before_a,
            "the old server gets nothing after the update"
        );
    }

    /// a dead physical resolver must
    /// cost well under the 5s connect budget in custom mode — one
    /// tightly-capped attempt per resolver, no 3x3s retry chain.
    #[tokio::test]
    async fn custom_mode_dead_physical_resolver_fails_well_under_budget() {
        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        server.set_physical_dns(vec![
            SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 53),
            SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 53),
        ]);
        let name = Name::from_ascii("dead.example.com").unwrap();
        let mut request = Message::new(0x9402, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(name.clone(), RecordType::A));
        let t0 = std::time::Instant::now();
        let response = server.resolve_local(&request, &name, RecordType::A).await;
        let elapsed = t0.elapsed();
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
        assert!(
            elapsed < std::time::Duration::from_secs(4),
            "two dead resolvers must cost well under the connect budget: {elapsed:?}"
        );
    }

    /// #79: the physical-DNS parser refuses
    /// loopback (our own proxy), unspecified, broadcast, multicast,
    /// port 0 and garbage; it dedups and caps at 4.
    #[test]
    fn physical_dns_parser_refuses_self_loop_and_bad_entries() {
        let parsed = DnsServer::parse_physical_dns_servers(&[
            "127.0.0.1:15353".to_owned(), // our own proxy (iOS)
            "127.0.0.1".to_owned(),       // loopback
            "0.0.0.0".to_owned(),         // unspecified (connect treats as localhost)
            "255.255.255.255".to_owned(), // broadcast
            "224.0.0.251".to_owned(),     // multicast
            "::1".to_owned(),             // v6 loopback
            "192.168.1.1:0".to_owned(),   // port 0
            "not-an-ip".to_owned(),       // garbage
            "fe80::1%en0".to_owned(),     // scoped link-local (unparseable)
            "192.168.1.1".to_owned(),     // good
            "192.168.1.1".to_owned(),     // dupe
            "10.0.0.1".to_owned(),        // good
            "10.0.0.2".to_owned(),        // good
            "10.0.0.3".to_owned(),        // good (4th)
            "10.0.0.4".to_owned(),        // over the cap
        ]);
        assert_eq!(
            parsed,
            vec![
                SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 53),
                SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 53),
                SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 53),
                SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)), 53),
            ],
            "exactly the good entries, deduped, capped at 4"
        );
    }

    /// the decision path (shared resolver) is tight in custom
    /// mode too — a BLACK-HOLED physical resolver (timeouts, not the
    /// instant refusal of a dead loopback port) must fail well under
    /// the 5s connect budget.
    #[allow(clippy::await_holding_lock)] // TEST_PORT_MUTEX serializes the fixed port across awaits
    #[tokio::test]
    async fn custom_mode_blackholed_physical_resolver_fails_under_budget() {
        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        // A bound UDP socket that never replies: the query is sent and
        // the recv times out, exercising the timeout path — local, no
        // packets leave the host.
        let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let silent_addr = silent.local_addr().unwrap();
        server.set_physical_dns(vec![silent_addr]);
        let t0 = std::time::Instant::now();
        let ips = server
            .split_tunnel
            .read()
            .await
            .resolve_host_to_ips("blackhole.example.com")
            .await;
        let elapsed = t0.elapsed();
        assert!(ips.is_none());
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "a black-holed resolver must not cost the old ~9.6s: {elapsed:?}"
        );
    }

    /// #79 stale-list mode: with the physical list marked stale (iOS path
    /// change, no re-discovery), decision lookups go ONLY through the
    /// tunnel client — no packet to the stale physical resolver — until
    /// a fresh list arrives.
    #[allow(clippy::await_holding_lock)] // TEST_PORT_MUTEX serializes the fixed port across awaits
    #[tokio::test]
    async fn custom_mode_stale_physical_list_uses_tunnel_fallback() {
        use crate::tunnel_dns::{DnsDemux, TunnelDnsClient};
        use hickory_proto::serialize::binary::BinDecodable;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex as StdMutex;

        // The stale physical resolver (counting).
        let mut answers: std::collections::HashMap<String, Ipv4Addr> =
            std::collections::HashMap::new();
        answers.insert(
            "decision.example.com".to_string(),
            Ipv4Addr::new(198, 51, 100, 7),
        );
        let (ns, ns_queries) = spawn_counting_fake_nameserver(answers).await;

        // The tunnel client answers through its uplink.
        let demux = Arc::new(DnsDemux::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let demux2 = Arc::clone(&demux);
        let calls2 = Arc::clone(&calls);
        let uplink: crate::tunnel_dns::Uplink = Arc::new(move |packet: Vec<u8>| {
            let demux = Arc::clone(&demux2);
            calls2.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let (src, src_port, dst, _) = crate::tunnel_dns::parse_udp4_tuple(&packet).unwrap();
                let payload = crate::tunnel_dns::udp4_payload(&packet).unwrap().to_vec();
                let query = Message::from_bytes(&payload).unwrap();
                let mut reply =
                    Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                for q in &query.queries {
                    reply.add_query(q.clone());
                }
                reply.add_answer(Record::from_rdata(
                    query.queries[0].name().clone(),
                    60,
                    RData::A(rdata::A(Ipv4Addr::new(203, 0, 113, 55))),
                ));
                let pkt = crate::tunnel_dns::build_udp4_packet(
                    dst,
                    src,
                    53,
                    src_port,
                    &reply.to_vec().unwrap(),
                );
                assert!(demux.try_divert(&pkt));
                Ok(())
            })
        });
        let client = TunnelDnsClient::new(
            vec![Ipv4Addr::new(9, 9, 9, 9)],
            Arc::new(StdMutex::new(Some(Ipv4Addr::new(10, 200, 0, 5)))),
            demux,
            uplink,
        )
        .unwrap();
        let _port_hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(Arc::new(client));
        server.set_physical_dns(vec![ns]);
        server.mark_physical_dns_stale();

        let ips = server
            .split_tunnel
            .read()
            .await
            .resolve_host_to_ips("decision.example.com")
            .await;
        assert_eq!(
            ips,
            Some(vec![std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))]),
            "the decision lookup went through the tunnel client"
        );
        assert_eq!(
            ns_queries.load(Ordering::SeqCst),
            0,
            "no packet to the stale physical resolver"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the tunnel uplink answered"
        );

        // A bypass-name client query also rides the tunnel (not SERVFAIL).
        let name = Name::from_ascii("bypass-stale.example.com").unwrap();
        let mut request = Message::new(0x9501, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(name.clone(), RecordType::A));
        let response = server.resolve_local(&request, &name, RecordType::A).await;
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(
            response
                .answers
                .iter()
                .any(|r| matches!(&r.data, RData::A(a) if a.0 == Ipv4Addr::new(203, 0, 113, 55))),
            "the bypass name resolved through the tunnel"
        );

        // A fresh list clears the stale state: the next lookup hits the
        // physical resolver again.
        server.set_physical_dns(vec![ns]);
        let ips = server
            .split_tunnel
            .read()
            .await
            .resolve_host_to_ips("decision-fresh.example.com")
            .await;
        assert!(
            ips.is_none(),
            "the fresh fake resolver has no answer for this name"
        );
        assert!(
            ns_queries.load(Ordering::SeqCst) >= 1,
            "the physical resolver is queried again after the update"
        );
    }

    /// Custom mode with NO physical list reported fails closed — the
    /// built-in defaults must not answer (a mutant re-enabling them
    /// turns this red: the lookup would hang for seconds, not fail in
    /// microseconds).
    #[tokio::test]
    async fn custom_mode_without_physical_list_fails_closed() {
        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        let t0 = std::time::Instant::now();
        let ips = server
            .split_tunnel
            .read()
            .await
            .resolve_host_to_ips("no-list.example.com")
            .await;
        assert!(ips.is_none());
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(500),
            "an empty restricted list fails immediately, no built-in resolver is tried"
        );
    }

    /// A runtime update with no server running is applied when the
    /// server publishes; a reset at session start forgets it.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide runtime statics across awaits
    #[tokio::test]
    async fn publish_applies_recorded_latest_and_reset_forgets() {
        let _hold = runtime_statics_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reset_physical_dns_runtime();
        let ns = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)), 53);
        update_physical_dns_runtime(vec![ns]);
        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        let server = Arc::new(server);
        publish_dns_server(&server);
        assert_eq!(
            server.bypass_nameservers(),
            vec![ns],
            "the recorded update is applied at publish"
        );
        reset_physical_dns_runtime();
        let client2 = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server2 = DnsServer::new(test_split_tunnel().await);
        server2.set_custom_dns(std::sync::Arc::new(client2));
        let server2 = Arc::new(server2);
        publish_dns_server(&server2);
        assert!(
            server2.bypass_nameservers().is_empty(),
            "after a reset, publish applies nothing over the fresh config"
        );
        reset_physical_dns_runtime();
    }

    /// A runtime clear reaches the running server (fail closed).
    #[allow(clippy::await_holding_lock)] // serializes the process-wide runtime statics across awaits
    #[tokio::test]
    async fn runtime_clear_reaches_the_running_server() {
        let _hold = runtime_statics_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reset_physical_dns_runtime();
        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        let ns = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 56)), 53);
        server.set_physical_dns(vec![ns]);
        let server = Arc::new(server);
        publish_dns_server(&server);
        clear_physical_dns_runtime();
        assert!(
            server.bypass_nameservers().is_empty(),
            "the clear reached the running server"
        );
        reset_physical_dns_runtime();
    }

    /// The wildcard-bind guard: with the proxy bound to 0.0.0.0:P, any
    /// LOCAL interface address on port P is a self-loop and is refused;
    /// a remote address on the same port stays.
    #[tokio::test]
    async fn wildcard_bind_guard_refuses_local_addresses() {
        let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.bind_addr = format!("0.0.0.0:{port}");
        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        server.set_custom_dns(std::sync::Arc::new(client));
        let local = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let remote_same_port =
            SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 57)), port);
        let local_other_port = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), port + 1);
        server.set_physical_dns(vec![local, remote_same_port, local_other_port]);
        let kept = server.bypass_nameservers();
        assert!(
            !kept.contains(&local),
            "local address on the bind port is a self-loop"
        );
        assert!(
            kept.contains(&remote_same_port),
            "a remote resolver on the same port is fine"
        );
        assert!(
            kept.contains(&local_other_port),
            "same host on another port is fine (a local dnsmasq)"
        );
    }

    /// An IPv6 physical resolver gets an IPv6 socket (the v4-only bind
    /// used to make v6 servers unreachable).
    #[tokio::test]
    async fn v6_physical_resolver_is_queried_over_v6() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::UdpSocket;
        let listener = match UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, 0)).await {
            Ok(l) => l,
            Err(_) => return, // no v6 loopback on this host — nothing to test
        };
        let addr = listener.local_addr().unwrap();
        let answers: std::collections::HashMap<String, Ipv4Addr> = [(
            "v6.example.com".to_string(),
            Ipv4Addr::new(198, 51, 100, 44),
        )]
        .into_iter()
        .collect();
        let queries = Arc::new(AtomicUsize::new(0));
        let q2 = Arc::clone(&queries);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = listener.recv_from(&mut buf).await {
                q2.fetch_add(1, Ordering::SeqCst);
                if let Ok(query) = Message::from_vec(&buf[..n]) {
                    let qname = query
                        .queries
                        .first()
                        .map(|q| q.name().to_ascii().trim_end_matches('.').to_string())
                        .unwrap_or_default();
                    let mut reply =
                        Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                    for q in &query.queries {
                        reply.add_query(q.clone());
                    }
                    if let Some(ip) = answers.get(&qname) {
                        reply.add_answer(Record::from_rdata(
                            query.queries[0].name().clone(),
                            60,
                            RData::A(rdata::A(*ip)),
                        ));
                    }
                    let _ = listener.send_to(&reply.to_vec().unwrap(), peer).await;
                }
            }
        });
        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        server.set_physical_dns(vec![addr]);
        let ips = server
            .split_tunnel
            .read()
            .await
            .resolve_host_to_ips("v6.example.com")
            .await;
        assert_eq!(
            ips,
            Some(vec![std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44))]),
            "the v6 resolver answered the decision lookup"
        );
        assert!(queries.load(Ordering::SeqCst) >= 1);
    }

    /// A physical-DNS update flushes cached negative answers
    /// immediately (generation-gated): a bypass name that SERVFAILed
    /// against a dead resolver resolves at once against the new one.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide runtime statics across awaits
    #[tokio::test]
    async fn physical_dns_update_flushes_negative_cache() {
        let _hold = runtime_statics_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reset_physical_dns_runtime();
        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        let dead = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        server.set_physical_dns(vec![dead.local_addr().unwrap()]);
        let first = server
            .split_tunnel
            .read()
            .await
            .resolve_host_to_ips("flaky.example.com")
            .await;
        assert!(first.is_none(), "the dead resolver fails the lookup");

        let mut answers: std::collections::HashMap<String, Ipv4Addr> =
            std::collections::HashMap::new();
        answers.insert(
            "flaky.example.com".to_string(),
            Ipv4Addr::new(198, 51, 100, 99),
        );
        let (ns, _hits) = spawn_counting_fake_nameserver(answers).await;
        server.set_physical_dns(vec![ns]);
        let t0 = std::time::Instant::now();
        let second = server
            .split_tunnel
            .read()
            .await
            .resolve_host_to_ips("flaky.example.com")
            .await;
        assert_eq!(
            second,
            Some(vec![std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))]),
            "the new list answers immediately, no 30s negative-cache wait"
        );
        assert!(t0.elapsed() < std::time::Duration::from_secs(2));
        reset_physical_dns_runtime();
    }

    /// The self-loop filter applies when the tunnel context arrives
    /// AFTER the list: a session-start list containing the would-be
    /// tunnel IP stops reaching it once the session publishes its
    /// address.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide runtime statics across awaits
    #[tokio::test]
    async fn tunnel_context_publish_filters_session_start_list() {
        let _hold = runtime_statics_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reset_physical_dns_runtime();
        let tunnel_addr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 200, 0, 5)), 53);
        let mut answers: std::collections::HashMap<String, Ipv4Addr> =
            std::collections::HashMap::new();
        answers.insert(
            "ok.example.com".to_string(),
            Ipv4Addr::new(198, 51, 100, 12),
        );
        let (good_ns, _hits) = spawn_counting_fake_nameserver(answers).await;

        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        // Session-start list, stored while the tunnel has no address.
        server.set_physical_dns(vec![tunnel_addr, good_ns]);
        let server = Arc::new(server);
        publish_dns_server(&server);

        // The session connects and publishes its addressing.
        set_tun_dns_context(
            Some(std::net::IpAddr::V4(Ipv4Addr::new(10, 200, 0, 5))),
            vec![],
        );
        assert_eq!(
            server.bypass_nameservers(),
            vec![good_ns],
            "the tunnel IP is filtered from the live list"
        );
        assert_eq!(
            server.dns_resolver.nameservers(),
            vec![good_ns],
            "the tunnel IP is absent from the restricted resolver too"
        );
        // And BEFORE any further re-filter the list already excludes
        // it: the publish itself restricted the resolver.
        assert_eq!(
            server.dns_resolver.nameservers(),
            server.bypass_nameservers(),
            "resolver and bypass list agree right after the publish"
        );
        reset_physical_dns_runtime();
    }

    /// The restricted-mode budget is a TOTAL cap, not per attempt:
    /// four dead resolvers still finish inside it on the forward path.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide runtime statics across awaits
    #[tokio::test]
    async fn forward_raw_dns_total_cap_holds_with_dead_resolvers() {
        let _hold = runtime_statics_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reset_physical_dns_runtime();
        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        // Four dead physical resolvers (silent local sockets).
        let dead: Vec<_> = (0..4)
            .map(|_| {
                let sock = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                let addr = sock.local_addr().unwrap();
                std::mem::forget(sock);
                addr
            })
            .collect();
        server.set_physical_dns(dead);
        let t0 = std::time::Instant::now();
        let query = Message::new(
            1,
            hickory_proto::op::MessageType::Query,
            hickory_proto::op::OpCode::Query,
        );
        let _ = server
            .forward_raw_dns(&query.to_vec().unwrap(), 1, None)
            .await;
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(2600),
            "4 dead resolvers must fit the 2.5s total budget, took {:?}",
            t0.elapsed()
        );
        reset_physical_dns_runtime();
    }

    /// A publish after a stale mark keeps the new server stale: the
    /// forward path holds the list but the decision path rides the
    /// tunnel until a fresh report.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide runtime statics across awaits
    #[tokio::test]
    async fn publish_after_stale_mark_keeps_staleness() {
        let _hold = runtime_statics_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reset_physical_dns_runtime();
        let stale_ns = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 53);
        update_physical_dns_runtime(vec![stale_ns]);
        mark_physical_dns_stale_runtime();

        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        let server = Arc::new(server);
        publish_dns_server(&server);
        assert!(
            server.bypass_nameservers().is_empty(),
            "a publish of a stale state must not un-stale the new server"
        );
        // A fresh report on the new network clears it.
        update_physical_dns_runtime(vec![stale_ns]);
        assert_eq!(server.bypass_nameservers(), vec![stale_ns]);
        reset_physical_dns_runtime();
    }

    /// The create-time reset forgets the previous session's report:
    /// after reset, a publish applies nothing until a new report.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide runtime statics across awaits
    #[tokio::test]
    async fn create_reset_forgets_previous_report() {
        let _hold = runtime_statics_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reset_physical_dns_runtime();
        let ns = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8)), 53);
        update_physical_dns_runtime(vec![ns]);
        // Session ends, new session created.
        reset_physical_dns_runtime();

        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        let server = Arc::new(server);
        publish_dns_server(&server);
        assert!(
            server.bypass_nameservers().is_empty(),
            "the reset must forget the previous session's report"
        );
        update_physical_dns_runtime(vec![ns]);
        assert_eq!(server.bypass_nameservers(), vec![ns]);
        reset_physical_dns_runtime();
    }

    /// The wildcard self-loop guard refuses local addresses on the
    /// ACTUAL bound port (the port-fallback port), not just the
    /// configured one.
    #[test]
    fn wildcard_guard_uses_actual_bound_port() {
        let _hold = runtime_statics_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reset_physical_dns_runtime();
        let lan = local_interface_ips();
        if lan.is_empty() {
            return; // No interfaces to test against (sandboxed CI).
        }
        let fallback_port = 1053u16;
        let entry = SocketAddr::new(lan[0], fallback_port);
        let list = vec![entry];
        // Config says :53 but the proxy actually bound :1053.
        let filtered = filter_physical_list(
            &list,
            "0.0.0.0:53",
            Some(SocketAddr::new(
                std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                fallback_port,
            )),
        );
        assert!(
            filtered.is_empty(),
            "a local address on the actual bound port must be filtered"
        );
        // A different port stays.
        let other = SocketAddr::new(lan[0], 9999);
        let filtered = filter_physical_list(
            &[other],
            "0.0.0.0:53",
            Some(SocketAddr::new(
                std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                fallback_port,
            )),
        );
        assert_eq!(filtered, vec![other]);
        reset_physical_dns_runtime();
    }

    /// Refresh while stale repopulates nothing: the decision path
    /// rides the tunnel fallback until a fresh report.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide runtime statics across awaits
    #[tokio::test]
    async fn refresh_while_stale_repopulates_nothing() {
        let _hold = runtime_statics_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reset_physical_dns_runtime();
        let ns = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)), 53);
        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server = DnsServer::new(test_split_tunnel().await);
        server.set_custom_dns(std::sync::Arc::new(client));
        server.set_physical_dns(vec![ns]);
        server.mark_physical_dns_stale();
        // Publish the server into the process statics, then a context
        // publish arrives while stale: no re-filter, no
        // restricted-list repopulation.
        let server = Arc::new(server);
        publish_dns_server(&server);
        set_tun_dns_context(
            Some(std::net::IpAddr::V4(Ipv4Addr::new(10, 200, 0, 6))),
            vec![],
        );
        assert!(
            server.bypass_nameservers().is_empty(),
            "stale keeps the restricted list out of use"
        );
        assert!(
            server.dns_resolver.nameservers().is_empty(),
            "the resolver itself carries no stale list while stale"
        );
        reset_physical_dns_runtime();
    }

    /// The wildcard self-loop guard filters against the port the proxy
    /// ACTUALLY binds after fallback, end to end through run_with_ready.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide runtime statics across awaits
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_with_ready_fallback_port_filters_local_addresses() {
        let _hold = runtime_statics_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reset_physical_dns_runtime();
        // Occupy the primary port so the proxy falls back.
        let blocker = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let blocked_port = blocker.local_addr().unwrap().port();
        let client = test_client_with_resolvers(vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let mut server =
            DnsServer::with_bind_addr(test_split_tunnel().await, format!("0.0.0.0:{blocked_port}"));
        server.set_custom_dns(std::sync::Arc::new(client));
        let server = Arc::new(server);
        let (tx, rx) = tokio::sync::oneshot::channel::<SocketAddr>();
        let runner = server.clone();
        let task = tokio::spawn(async move {
            let _ = runner
                .run_with_ready(|addr| {
                    let _ = tx.send(addr);
                })
                .await;
        });
        let bound = tokio::time::timeout(std::time::Duration::from_secs(5), rx)
            .await
            .expect("the proxy reports its bound address")
            .expect("bound address delivered");
        assert_ne!(bound.port(), blocked_port, "fell back off the busy port");
        // A LAN address on the ACTUAL bound port is refused.
        let lan = local_interface_ips();
        if let Some(ip) = lan.first() {
            let entry = SocketAddr::new(*ip, bound.port());
            server.set_physical_dns(vec![entry]);
            assert!(
                server.bypass_nameservers().is_empty(),
                "a local address on the fallback port is filtered"
            );
        }
        task.abort();
        drop(blocker);
        reset_physical_dns_runtime();
    }
}
