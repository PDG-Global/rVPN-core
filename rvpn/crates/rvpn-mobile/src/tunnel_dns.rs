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

//! Custom-mode DNS over the tunnel itself (public #66, app side).
//!
//! In `dns_mode = "custom"` the user's own resolvers do the resolution.
//! The query is wrapped in a UDP packet (assigned tun IP → resolver :53),
//! injected into the encrypted tunnel via the session uplink, and the
//! reply is lifted off the inbound packet stream by the demux before it
//! reaches Swift. The server forwards an ordinary packet — it never
//! learns the resolver list and never resolves on the client's behalf.
//!
//! Client-side discipline (gate, same as the #67 server rework):
//! - random txid AND random ephemeral source port per query;
//! - a reply counts only when src IP:port is the resolver asked, the
//!   destination port is our ephemeral, QR=1, the txid matches and the
//!   question section echoes (name, type, class) — anything else is
//!   dropped and the lookup waits on;
//! - REFUSED/SERVFAIL/TC move to the next resolver (never an answer);
//!   only NXDOMAIN and NOERROR/NODATA are definitive;
//! - only records whose owner is the queried name or on its CNAME chain
//!   count (stray answers are dropped);
//! - resolvers are tried in list order, 2s each, under ~2.5s total;
//! - a timeout/transport failure marks a resolver dead. Marked
//!   resolvers are TRIED LAST (stable order), never skipped, and a mark
//!   never expires: any successful answer clears it. A server-sent
//!   REFUSED/SERVFAIL never marks: it is an answer about one name.
//!   (Same semantics as the server's round-8 rework: dead memory is an
//!   ordering hint, never a wall, never time-based.);
//! - private/LAN/loopback/reserved resolvers are REFUSED (the #67
//!   ruling): a non-public resolver would have to leave via the physical
//!   interface, which the kill switch forbids. A list that parses to
//!   nothing usable falls back to the server leg and the app warns.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use tokio::sync::mpsc;
use tracing::info;

/// Per-resolver timeout; a whole lookup stays under ~2.5s.
const PER_RESOLVER_TIMEOUT: Duration = Duration::from_millis(2_000);
const TOTAL_LOOKUP_BUDGET: Duration = Duration::from_millis(2_500);
/// Demux key: the full 4-tuple of an in-flight query —
/// (resolver IP, our tun IP, our ephemeral port). The remote port is
/// always 53. Review rule: a packet is diverted ONLY on an exact
/// in-flight match; everything else, including other replies from
/// port 53, passes through to Swift untouched.
type DemuxKey = (Ipv4Addr, Ipv4Addr, u16);

/// One outstanding query: its reply channel plus the expected reply
/// identity (txid, question). The inbound path checks the identity
/// BEFORE queueing, so spoofed packets can't fill the channel.
struct Registered {
    tx: mpsc::Sender<Vec<u8>>,
    txid: u16,
    fqdn: Name,
    qtype: RecordType,
}

/// Outstanding custom-mode DNS queries. Lives in the session's shared
/// context; the inbound packet path consults it before handing a packet
/// to Swift.
pub struct DnsDemux {
    inner: Mutex<HashMap<DemuxKey, Registered>>,
    /// Dead-resolver marks for the custom-mode client, indexed like its
    /// resolver list. Lives here (the shared context) so the marks are
    /// scoped to the tunnel session: every new VirtualIp assignment on
    /// the default session clears them (the reconnect pin).
    marks: Mutex<Vec<Option<Instant>>>,
}

impl Default for DnsDemux {
    fn default() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            marks: Mutex::new(Vec::new()),
        }
    }
}

impl DnsDemux {
    /// Atomic check-and-insert: false when the key is already taken.
    /// (The collision retry draws a fresh port instead of overwriting
    /// a live registration.)
    pub(crate) fn try_register(
        &self,
        key: DemuxKey,
        tx: mpsc::Sender<Vec<u8>>,
        txid: u16,
        fqdn: &Name,
        qtype: RecordType,
    ) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.contains_key(&key) {
            return false;
        }
        inner.insert(
            key,
            Registered {
                tx,
                txid,
                fqdn: fqdn.clone(),
                qtype,
            },
        );
        true
    }

    /// Size the marks vector to the resolver list (client build).
    pub(crate) fn init_marks(&self, len: usize) {
        *self.marks.lock().unwrap_or_else(|e| e.into_inner()) = vec![None; len];
    }

    /// Reconnect = a fresh session: all marks cleared (gate pin —
    /// the user's custom order is restored on every new VirtualIp).
    /// Whether any query is outstanding. The inbound hot path checks
    /// this before walking a batch (server mode never registers, so the
    /// walk must stay free there).
    pub fn is_idle(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    pub fn clear_marks(&self) {
        for m in self
            .marks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter_mut()
        {
            *m = None;
        }
    }

    #[cfg(test)]
    pub(crate) fn mark_for_test(&self, i: usize) {
        let mut marks = self.marks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = marks.get_mut(i) {
            *m = Some(std::time::Instant::now());
        }
    }

    #[cfg(test)]
    pub(crate) fn is_marked_for_test(&self, i: usize) -> bool {
        self.marks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(i)
            .and_then(|m| *m)
            .is_some()
    }

    fn deregister(&self, key: &DemuxKey) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }

    /// Try to divert one inbound IP packet to a waiting query.
    /// Returns true when the packet was claimed (caller must NOT forward
    /// it to the OS). Unmatched packets pass through untouched.
    pub fn try_divert(&self, packet: &[u8]) -> bool {
        let Some((src_ip, src_port, dst_ip, dst_port)) = parse_udp4_tuple(packet) else {
            return false;
        };
        if src_port != 53 {
            return false;
        }
        // Exact 4-tuple match (restored): both platforms'
        // downlinks rewrite the destination back to the PRIMARY tunnel
        // IP before this call, so an exit-routed reply already matches
        // the registration keyed on it. The dst check stays as defence
        // in depth on top of the txid/QR/question validation below.
        let reg = {
            self.inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&(src_ip, dst_ip, dst_port))
                .map(|r| (r.tx.clone(), r.txid, r.fqdn.clone(), r.qtype))
        };
        if let Some((tx, txid, fqdn, qtype)) = reg {
            // Identity check BEFORE queueing: a spoofed packet that hits
            // the port is junk for the waiting query — it flows to Swift
            // as an ordinary packet instead of filling the reply
            // channel (4 spoofed packets ahead of the real reply used to
            // time the query out and mark the resolver).
            let ok = udp4_payload(packet)
                .and_then(|payload| Message::from_bytes(payload).ok())
                .is_some_and(|msg| reply_pre_matches(&msg, txid, &fqdn, qtype));
            if !ok {
                return false;
            }
            // A full channel means the query already timed out — drop.
            let _ = tx.try_send(packet.to_vec());
            true
        } else {
            false
        }
    }
}

/// RAII deregistration: the demux entry lives exactly as long as the
/// query, however the query ends (incl. future cancellation).
struct RegistrationGuard<'a> {
    demux: &'a DnsDemux,
    key: DemuxKey,
}

impl Drop for RegistrationGuard<'_> {
    fn drop(&mut self) {
        self.demux.deregister(&self.key);
    }
}

/// Parse (src ip, src port, dst ip, dst port) from a raw IPv4 UDP packet.
pub(crate) fn parse_udp4_tuple(packet: &[u8]) -> Option<(Ipv4Addr, u16, Ipv4Addr, u16)> {
    if packet.len() < 28 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if ihl < 20 || packet.len() < ihl + 8 || packet[9] != 17 {
        return None;
    }
    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
    let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
    Some((src, src_port, dst, dst_port))
}

/// Build an IPv4+UDP packet carrying `payload` (UDP checksum 0 — legal
/// for IPv4; the DNS layer does its own validation).
pub(crate) fn build_udp4_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45; // version 4, IHL 5
    pkt[1] = 0; // DSCP/ECN
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    let id: u16 = rand::random();
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    // IPv4 header checksum
    let mut sum: u32 = 0;
    for i in (0..20).step_by(2) {
        sum += u16::from_be_bytes([pkt[i], pkt[i + 1]]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    pkt[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    // UDP header
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[26..28].copy_from_slice(&0u16.to_be_bytes()); // checksum 0
    pkt[28..].copy_from_slice(payload);
    pkt
}

/// Extract the UDP payload from a raw IPv4 UDP packet.
pub(crate) fn udp4_payload(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < 28 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if ihl < 20 || packet.len() < ihl + 8 || packet[9] != 17 {
        return None;
    }
    let udp_len = u16::from_be_bytes([packet[ihl + 4], packet[ihl + 5]]) as usize;
    if udp_len < 8 || packet.len() < ihl + udp_len {
        return None;
    }
    Some(&packet[ihl + 8..ihl + udp_len])
}

/// Custom-mode resolver entry check (public #66 ruling, same rule as the
/// CLI's `custom_dns_entry_error`): custom resolvers must be public IPv4
/// addresses reached through the tunnel. Private/CGNAT, loopback,
/// link-local, multicast, unspecified and reserved ranges are REFUSED —
/// a non-public resolver would have to leave via the physical interface,
/// which the kill switch forbids.
pub fn custom_dns_entry_error_v4(v4: &std::net::Ipv4Addr) -> Option<&'static str> {
    let o = v4.octets();
    let private = o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && (64..=127).contains(&o[1]));
    let reserved = v4.is_broadcast()
        || o[0] >= 240 // 240/4 reserved (incl. broadcast)
        || o[0] == 0 // "this network"
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0/24 IETF protocol
        || (o[0] == 198 && (18..=19).contains(&o[1])) // 198.18/15 benchmarking
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // documentation
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113);
    if v4.is_loopback() {
        Some("a loopback address")
    } else if v4.is_link_local() {
        Some("a link-local address")
    } else if v4.is_multicast() {
        Some("a multicast address")
    } else if v4.is_unspecified() {
        Some("an unspecified address")
    } else if private {
        Some("a private/LAN address")
    } else if reserved {
        Some("a reserved address")
    } else {
        None
    }
}

/// How a query packet leaves: the session uplink injects it into the
/// tunnel. A boxed-future closure so tests can drive the client without
/// a session.
pub type Uplink = Arc<
    dyn Fn(Vec<u8>) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>
        + Send
        + Sync,
>;

/// Custom-mode DNS client: the user's resolvers, through the tunnel.
pub struct TunnelDnsClient {
    /// The user's resolver list, in order (port 53 implied).
    resolvers: Vec<Ipv4Addr>,
    /// Assigned tunnel IPv4 (packet source). Shared with the session.
    tun_ip: Arc<Mutex<Option<Ipv4Addr>>>,
    /// Outstanding-query demux shared with the inbound packet path.
    demux: Arc<DnsDemux>,
    /// Tunnel injection (the default session's uplink).
    uplink: Uplink,
}

impl std::fmt::Debug for TunnelDnsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelDnsClient")
            .field("resolvers", &self.resolvers)
            .finish()
    }
}

impl TunnelDnsClient {
    /// Refuses a list containing a non-public resolver (the #67 ruling
    /// — the entry filter above is belt; this is braces, so the client
    /// can never send traffic at a LAN address even if a caller skips
    /// the filter). Returns the first refused entry's reason.
    pub fn new(
        resolvers: Vec<Ipv4Addr>,
        tun_ip: Arc<Mutex<Option<Ipv4Addr>>>,
        demux: Arc<DnsDemux>,
        uplink: Uplink,
    ) -> Result<Self, String> {
        for v4 in &resolvers {
            if let Some(why) = custom_dns_entry_error_v4(v4) {
                return Err(format!("{v4} is {why}"));
            }
        }
        demux.init_marks(resolvers.len());
        Ok(Self {
            resolvers,
            tun_ip,
            demux,
            uplink,
        })
    }

    /// The user's resolver list, in order (port 53 implied).
    pub fn resolvers(&self) -> &[Ipv4Addr] {
        &self.resolvers
    }

    /// Resolve `name` for `qtype`; Ok(vec![]) is a definitive
    /// NXDOMAIN/NODATA. Err means every resolver failed.
    pub async fn lookup(&self, name: &str, qtype: RecordType) -> Result<Vec<(IpAddr, u32)>> {
        self.lookup_via(name, qtype, &self.uplink.clone()).await
    }

    /// Same lookup, injected through a specific uplink — a name routed
    /// to a secondary exit resolves through THAT exit's session so the
    /// answer is geo-correct for the exit the traffic will take
    pub async fn lookup_via(
        &self,
        name: &str,
        qtype: RecordType,
        uplink: &Uplink,
    ) -> Result<Vec<(IpAddr, u32)>> {
        let lookup_start = Instant::now();
        let deadline = lookup_start + TOTAL_LOOKUP_BUDGET;
        // Dead-server memory = ordering hint only (round-8 parity):
        // unmarked first (stable), marked last (stable), never skipped,
        // marks never expire, any success clears the mark.
        let order = self.walk_order();
        let total = order.len();
        let mut failures = 0usize;
        let mut stats = FailureStats::default();
        let mut exhausted_budget = false;
        for (pos, i) in order.into_iter().enumerate() {
            let resolver = &self.resolvers[i];
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining < Duration::from_millis(50) {
                exhausted_budget = true;
                break;
            }
            // Split the remaining budget across the remaining resolvers
            // (Maya's floor-starvation low): a dead first resolver used to
            // eat the full per-resolver window, leaving a healthy resolver
            // behind two dead ones with nothing. Equal shares still cap any
            // single attempt at PER_RESOLVER_TIMEOUT, so a one-resolver
            // list behaves exactly as before.
            let share = remaining / (total - pos) as u32;
            let per = remaining.min(PER_RESOLVER_TIMEOUT).min(share);
            let attempt_start = Instant::now();
            match self.query_one(*resolver, name, qtype, per, uplink).await {
                Ok(ips) => {
                    self.mark(i, false);
                    return Ok(ips);
                }
                Err(e) => {
                    failures += 1;
                    let elapsed_ms = attempt_start.elapsed().as_millis();
                    let kind = e
                        .downcast_ref::<QueryFailure>()
                        .map(QueryFailure::kind)
                        .unwrap_or(FailureKind::Other);
                    stats.record(kind);
                    match e.downcast_ref::<QueryFailure>() {
                        // A server-sent status answered, or a LOCAL
                        // condition (port-draw exhaustion, uplink down,
                        // pre-connect): move on, no mark (a local failure is
                        // non-query failures must not demote a healthy
                        // resolver).
                        Some(QueryFailure::Refused)
                        | Some(QueryFailure::ServFail)
                        | Some(QueryFailure::Truncated)
                        | Some(QueryFailure::NoFreePort)
                        | Some(QueryFailure::Injection)
                        | Some(QueryFailure::NotReady) => {}
                        // Timeout (no answer, or only junk replies): mark
                        // dead (ordering hint; never expires — any
                        // success clears it).
                        Some(QueryFailure::Timeout) => self.mark(i, true),
                        // Any other transport error (demux channel
                        // closed, parse failure): local, no mark.
                        None => {}
                    }
                    // info level: device field logs capture info, and #183
                    // could not classify fast failures from debug-only lines.
                    info!(
                        "custom DNS resolver {} failed (qtype={:?}): kind={} elapsed_ms={} error={:#}",
                        resolver,
                        qtype,
                        kind.as_str(),
                        elapsed_ms,
                        e
                    );
                }
            }
        }
        info!(
            "custom DNS lookup failed (qtype={:?}): attempts={}/{} failures={} elapsed_ms={} budget_exhausted={} timeouts={} servfail={} refused={} truncated={} injection={} not_ready={} no_free_port={} other={}",
            qtype,
            stats.total(),
            total,
            failures,
            lookup_start.elapsed().as_millis(),
            exhausted_budget,
            stats.timeout,
            stats.servfail,
            stats.refused,
            stats.truncated,
            stats.injection,
            stats.not_ready,
            stats.no_free_port,
            stats.other,
        );
        Err(anyhow!(
            "all {} custom resolvers failed for {}",
            failures,
            name
        ))
    }

    /// Resolver walk order: unmarked first (stable), marked last
    /// (stable). Marks never skip and never expire.
    fn walk_order(&self) -> Vec<usize> {
        let marks = self.demux.marks.lock().unwrap_or_else(|e| e.into_inner());
        let is_marked = |i: usize| marks.get(i).and_then(|m| *m).is_some();
        (0..self.resolvers.len())
            .filter(|i| !is_marked(*i))
            .chain((0..self.resolvers.len()).filter(|i| is_marked(*i)))
            .collect()
    }

    fn mark(&self, i: usize, dead: bool) {
        let mut marks = self.demux.marks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = marks.get_mut(i) {
            *m = if dead { Some(Instant::now()) } else { None };
        }
    }

    async fn query_one(
        &self,
        resolver: Ipv4Addr,
        name: &str,
        qtype: RecordType,
        timeout_dur: Duration,
        uplink: &Uplink,
    ) -> Result<Vec<(IpAddr, u32)>> {
        // Random txid AND random ephemeral port per query (gate).
        let txid: u16 = rand::random();
        let mut query = Message::new(txid, MessageType::Query, OpCode::Query);
        let fqdn = Name::from_ascii(format!("{}.", name.trim_end_matches('.')))?;
        query.add_query(Query::query(fqdn.clone(), qtype));
        query.metadata.recursion_desired = true;
        let wire = query.to_bytes().context("serialize query")?;

        let response = self
            .tunnel_udp(resolver, &wire, timeout_dur, txid, &fqdn, qtype, uplink)
            .await?;

        self.validate_and_extract(&response, txid, &fqdn, qtype)
    }

    /// Inject the query into the tunnel and lift the reply off the demux.
    async fn tunnel_udp(
        &self,
        resolver: Ipv4Addr,
        wire: &[u8],
        timeout_dur: Duration,
        txid: u16,
        fqdn: &Name,
        qtype: RecordType,
        uplink: &Uplink,
    ) -> Result<Message> {
        let src_ip = (*self.tun_ip.lock().unwrap_or_else(|e| e.into_inner()))
            .ok_or(QueryFailure::NotReady)?;
        // The draw range overlaps the OS's own ephemeral handout range —
        // the exact 4-tuple registration is the guard, and a collision
        // (two queries drawing the same port) redraws instead of
        // overwriting the live registration.
        let (tx, mut rx) = mpsc::channel(4);
        let mut src_port: u16 = draw_src_port();
        let mut registered = false;
        for _ in 0..8 {
            let key = (resolver, src_ip, src_port);
            if self.demux.try_register(key, tx.clone(), txid, fqdn, qtype) {
                registered = true;
                break;
            }
            src_port = draw_src_port();
        }
        if !registered {
            // Every draw collided: refuse the query rather than
            // overwrite a live registration.
            // Local condition: refusing without marking — the
            // resolver may be perfectly healthy.
            return Err(QueryFailure::NoFreePort.into());
        }
        let key = (resolver, src_ip, src_port);
        // Deregister on EVERY exit — success, deadline, error AND
        // cancellation of this future — so a late reply flows to Swift
        // as an ordinary packet.
        let _guard = RegistrationGuard {
            demux: &self.demux,
            key,
        };
        let packet = build_udp4_packet(src_ip, resolver, src_port, 53, wire);
        // ONE deadline covers send AND receive (gate):
        // a stalled tunnel uplink (a full bounded channel) must not park
        // a query, and the send must not get a budget of its own on top
        // of the receive window. A send timeout is an Injection failure
        // (local condition, never marks the resolver).
        let deadline = Instant::now() + timeout_dur;
        let send_remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(send_remaining, (uplink)(packet)).await {
            Ok(Ok(())) => {}
            Ok(Err(cause)) => {
                return Err(
                    anyhow::Error::new(QueryFailure::Injection).context(format!("{cause:#}"))
                );
            }
            Err(_) => return Err(QueryFailure::Injection.into()),
        }
        let out = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break Err(QueryFailure::Timeout.into());
            }
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Some(packet)) => {
                    // Tuple already matched by the demux; validate the
                    // DNS layer here, not after the loop: a wrong txid,
                    // QR=0 or a wrong question is junk — keep waiting
                    // until the deadline instead of ending the attempt
                    // and demoting the resolver (#67 rule).
                    let Some(payload) = udp4_payload(&packet) else {
                        continue;
                    };
                    match Message::from_bytes(payload) {
                        Ok(msg) => {
                            if reply_pre_matches(&msg, txid, fqdn, qtype) {
                                break Ok(msg);
                            }
                            continue;
                        }
                        Err(_) => continue,
                    }
                }
                Ok(None) => break Err(anyhow!("demux channel closed")),
                Err(_) => break Err(QueryFailure::Timeout.into()),
            }
        };
        out
    }

    /// gate reply rules: QR=1, txid match, question echo match; then
    /// rcode handling; then the CNAME-chain owner filter.
    fn validate_and_extract(
        &self,
        msg: &Message,
        txid: u16,
        fqdn: &Name,
        qtype: RecordType,
    ) -> Result<Vec<(IpAddr, u32)>> {
        if msg.metadata.id != txid || msg.metadata.message_type != MessageType::Response {
            // A mismatched reply that slipped through: treat as transport
            // failure (the caller moves on / marks dead).
            return Err(QueryFailure::Timeout.into());
        }
        let echo_ok = msg.queries.first().is_some_and(|q| {
            q.name() == fqdn && q.query_type() == qtype && q.query_class() == DNSClass::IN
        });
        if !echo_ok {
            return Err(QueryFailure::Timeout.into());
        }
        match msg.metadata.response_code {
            ResponseCode::NoError => {}
            ResponseCode::NXDomain => return Ok(Vec::new()),
            ResponseCode::Refused => return Err(QueryFailure::Refused.into()),
            ResponseCode::ServFail => return Err(QueryFailure::ServFail.into()),
            _ => return Err(QueryFailure::ServFail.into()),
        }
        if msg.metadata.truncation {
            // TC: no TCP-over-tunnel in v1 — the resolver failed us.
            return Err(QueryFailure::Truncated.into());
        }
        Ok(chain_filter(fqdn, &msg.answers))
    }
}

/// One ephemeral source port draw. Tests can seed deterministic draws
/// to exercise the collision-retry path.
fn draw_src_port() -> u16 {
    #[cfg(test)]
    {
        let mut q = crate::tunnel_dns::TEST_PORT_DRAWS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(port) = q.pop_front() {
            return port;
        }
    }
    49152 + rand::random::<u16>() % 16383
}

/// Held for the whole body of a test that seeds TEST_PORT_DRAWS, so
/// such tests serialize against each other (draws pop the shared queue).
#[cfg(test)]
pub(crate) static TEST_PORT_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) static TEST_PORT_DRAWS: std::sync::Mutex<std::collections::VecDeque<u16>> =
    std::sync::Mutex::new(std::collections::VecDeque::new());

/// Cheap identity check inside the receive loop: txid, QR and the
/// question echo must match, or the packet is junk for this attempt
/// and the attempt keeps waiting (F1 — a mismatched packet must never
/// end the attempt as Timeout and demote the resolver).
fn reply_pre_matches(msg: &Message, txid: u16, fqdn: &Name, qtype: RecordType) -> bool {
    if msg.metadata.id != txid || msg.metadata.message_type != MessageType::Response {
        return false;
    }
    msg.queries.first().is_some_and(|q| {
        q.name() == fqdn && q.query_type() == qtype && q.query_class() == DNSClass::IN
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailureKind {
    Timeout,
    Refused,
    ServFail,
    Truncated,
    Injection,
    NotReady,
    NoFreePort,
    Other,
}

impl FailureKind {
    fn as_str(self) -> &'static str {
        match self {
            FailureKind::Timeout => "timeout",
            FailureKind::Refused => "refused",
            FailureKind::ServFail => "servfail",
            FailureKind::Truncated => "truncated",
            FailureKind::Injection => "injection",
            FailureKind::NotReady => "not_ready",
            FailureKind::NoFreePort => "no_free_port",
            FailureKind::Other => "other",
        }
    }
}

#[derive(Default)]
struct FailureStats {
    timeout: usize,
    servfail: usize,
    refused: usize,
    truncated: usize,
    injection: usize,
    not_ready: usize,
    no_free_port: usize,
    other: usize,
}

impl FailureStats {
    fn record(&mut self, kind: FailureKind) {
        match kind {
            FailureKind::Timeout => self.timeout += 1,
            FailureKind::ServFail => self.servfail += 1,
            FailureKind::Refused => self.refused += 1,
            FailureKind::Truncated => self.truncated += 1,
            FailureKind::Injection => self.injection += 1,
            FailureKind::NotReady => self.not_ready += 1,
            FailureKind::NoFreePort => self.no_free_port += 1,
            FailureKind::Other => self.other += 1,
        }
    }

    fn total(&self) -> usize {
        self.timeout
            + self.servfail
            + self.refused
            + self.truncated
            + self.injection
            + self.not_ready
            + self.no_free_port
            + self.other
    }
}

/// Server-sent failure kinds; anything else marks the resolver dead.
#[derive(Debug)]
pub enum QueryFailure {
    Timeout,
    Refused,
    ServFail,
    /// Uplink injection failed (tunnel down): a LOCAL condition, not a
    /// resolver verdict — never marks the resolver dead.
    Injection,
    /// No tunnel IP assigned yet: pre-connect, never marks.
    NotReady,
    Truncated,
    /// All source-port draws collided with live registrations: a LOCAL
    /// condition, not a resolver fault — never marks the resolver.
    NoFreePort,
}

impl std::fmt::Display for QueryFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QueryFailure::Timeout => write!(f, "timeout"),
            QueryFailure::Refused => write!(f, "refused"),
            QueryFailure::ServFail => write!(f, "servfail"),
            QueryFailure::Truncated => write!(f, "truncated"),
            QueryFailure::NoFreePort => write!(f, "no free source port after 8 draws"),
            QueryFailure::Injection => write!(f, "uplink injection failed"),
            QueryFailure::NotReady => write!(f, "tunnel IP not assigned yet"),
        }
    }
}
impl std::error::Error for QueryFailure {}

impl QueryFailure {
    fn kind(&self) -> FailureKind {
        match self {
            QueryFailure::Timeout => FailureKind::Timeout,
            QueryFailure::Refused => FailureKind::Refused,
            QueryFailure::ServFail => FailureKind::ServFail,
            QueryFailure::Truncated => FailureKind::Truncated,
            QueryFailure::Injection => FailureKind::Injection,
            QueryFailure::NotReady => FailureKind::NotReady,
            QueryFailure::NoFreePort => FailureKind::NoFreePort,
        }
    }
}

/// Only records whose owner is the queried name or on its CNAME chain
/// count (stray answers are not answers).
/// (address, its TTL) pairs; the caller learns the route map with the
/// ANSWER's TTL, not a fixed one.
fn chain_filter(queried: &Name, answers: &[hickory_proto::rr::Record]) -> Vec<(IpAddr, u32)> {
    let mut allowed: Vec<Name> = vec![queried.clone()];
    loop {
        let mut grew = false;
        for rec in answers {
            if !allowed.iter().any(|n| n == &rec.name) {
                continue;
            }
            if let RData::CNAME(cname) = &rec.data {
                if !allowed.contains(&cname.0) {
                    allowed.push(cname.0.clone());
                    grew = true;
                }
            }
        }
        if !grew {
            break;
        }
    }
    answers
        .iter()
        .filter(|r| allowed.contains(&r.name))
        .filter_map(|r| match &r.data {
            RData::A(a) => Some((IpAddr::V4(a.0), r.ttl)),
            RData::AAAA(aaaa) => Some((IpAddr::V6(aaaa.0), r.ttl)),
            _ => None,
        })
        .collect()
}

/// Uplink backed by the live session (production). Weak, so the proxy
/// task never keeps the client alive after destroy.
// ios_tun_ffi is compiled for both direct-tun features, so this uplink
// must exist for both too (macos-direct-tun builds failed with E0425).
/// Uplink backed by the live Android session (production). Same shape
/// as `session_uplink` — weak, so the proxy task never keeps the client
/// alive after destroy.
// The DNS fast-fail variant lives behind `dns`, so this uplink does too.
#[cfg(all(feature = "android-direct-tun", feature = "dns"))]
pub fn android_session_uplink(
    client: &Arc<crate::android_tun::AndroidTunClient>,
    handle: tokio::runtime::Handle,
) -> Uplink {
    let weak = Arc::downgrade(client);
    Arc::new(move |packet: Vec<u8>| {
        let weak = weak.clone();
        let handle = handle.clone();
        Box::pin(async move {
            let client = weak.upgrade().ok_or_else(|| anyhow!("tun client gone"))?;
            let (mut tx, rx) = tokio::sync::oneshot::channel();
            handle.spawn(async move {
                // The caller's deadline may have already elapsed: a closed
                // receiver means nobody is waiting — drop the packet
                // instead of emitting a stray late query, and cancel a
                // send still parked on the uplink when the caller stops
                // waiting mid-flight (gate low).
                if tx.is_closed() {
                    return;
                }
                let send = client.send_dns_packet_to_server(packet);
                tokio::pin!(send);
                let result = tokio::select! {
                    result = send => Some(result),
                    // Sender::closed() completes when the receiver is
                    // dropped (caller stopped waiting).
                    _ = tx.closed() => None,
                };
                if let Some(result) = result {
                    let _ = tx.send(result);
                }
            });
            rx.await
                .context("uplink task dropped")?
                .context("send_dns_packet_to_server")
        })
    })
}

#[cfg(any(feature = "ios-direct-tun", feature = "macos-direct-tun"))]
pub fn session_uplink(
    client: &Arc<crate::ios_tun::IosTunClient>,
    handle: tokio::runtime::Handle,
) -> Uplink {
    let weak = Arc::downgrade(client);
    Arc::new(move |packet: Vec<u8>| {
        let weak = weak.clone();
        let handle = handle.clone();
        Box::pin(async move {
            let client = weak.upgrade().ok_or_else(|| anyhow!("tun client gone"))?;
            let (mut tx, rx) = tokio::sync::oneshot::channel();
            handle.spawn(async move {
                // See android_session_uplink: skip a send nobody waits on,
                // and cancel one still in flight when the caller leaves.
                if tx.is_closed() {
                    return;
                }
                let send = client.send_packet_to_server(packet);
                tokio::pin!(send);
                let result = tokio::select! {
                    result = send => Some(result),
                    _ = tx.closed() => None,
                };
                if let Some(result) = result {
                    let _ = tx.send(result);
                }
            });
            rx.await
                .context("uplink task dropped")?
                .context("send_packet_to_server")
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{rdata, Record};

    const RESOLVER: Ipv4Addr = Ipv4Addr::new(9, 9, 9, 9);
    const TUN: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 5);
    const EPH: u16 = 54321;

    fn reply_packet(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> Vec<u8> {
        // Minimal IPv4/UDP packet (no checksum correctness needed here).
        build_udp4_packet(src, dst, 53, dst_port, b"\x00")
    }

    fn demux_with(key: DemuxKey) -> (DnsDemux, mpsc::Receiver<Vec<u8>>) {
        let d = DnsDemux::default();
        let (tx, rx) = mpsc::channel(4);
        let fqdn = Name::from_ascii("example.com.").unwrap();
        assert!(d.try_register(key, tx, 0, &fqdn, RecordType::A));
        (d, rx)
    }

    /// A well-formed DNS reply matching demux_with's registration
    /// (txid 0, example.com., A/IN) inside an IPv4/UDP packet.
    fn valid_reply(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> Vec<u8> {
        let mut m = Message::new(0, MessageType::Response, OpCode::Query);
        m.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        build_udp4_packet(src, dst, 53, dst_port, &m.to_bytes().unwrap())
    }

    /// 4-tuple rule: only the exact in-flight (resolver, tun_ip,
    /// ephemeral) match diverts; a packet from the same resolver:53 to a
    /// DIFFERENT destination (wrong tun IP or wrong port) passes through
    /// to Swift untouched. (The downlinks rewrite an exit-routed reply's
    /// dst back to the primary tunnel IP before this runs, so the exact
    /// match already covers the exit shape.)
    #[test]
    fn demux_diverts_only_the_exact_4_tuple() {
        let (d, mut rx) = demux_with((RESOLVER, TUN, EPH));
        // Exact match with a well-formed reply diverts.
        assert!(d.try_divert(&valid_reply(RESOLVER, TUN, EPH)));
        assert!(rx.try_recv().is_ok(), "diverted packet delivered");
        // Exact tuple but junk payload: NOT diverted — flows to Swift
        // instead of filling the reply channel
        assert!(!d.try_divert(&reply_packet(RESOLVER, TUN, EPH)));
        // Wrong destination IP: passes through. These use VALID reply
        // payloads: with junk payloads the identity check would do
        // the rejecting, so matching on port only, or dropping the :53
        // gate, would survive the suite.
        assert!(!d.try_divert(&valid_reply(RESOLVER, Ipv4Addr::new(10, 200, 0, 6), EPH)));
        // Wrong destination port: passes through.
        assert!(!d.try_divert(&valid_reply(RESOLVER, TUN, EPH + 1)));
        // A reply from a different resolver: passes through.
        assert!(!d.try_divert(&valid_reply(Ipv4Addr::new(1, 1, 1, 1), TUN, EPH)));
        // Not from port 53: passes through.
        let mut p = valid_reply(RESOLVER, TUN, EPH);
        let ihl = 20;
        p[ihl] = 0x13;
        p[ihl + 1] = 0x89; // src port 5001
        assert!(!d.try_divert(&p));
    }

    /// cleanup pin: once the registration is gone, a late reply
    /// is NOT diverted — it flows to Swift as an ordinary packet.
    #[test]
    fn late_reply_after_deregistration_flows_to_swift() {
        let (d, _rx) = demux_with((RESOLVER, TUN, EPH));
        assert!(d.try_divert(&valid_reply(RESOLVER, TUN, EPH)));
        d.deregister(&(RESOLVER, TUN, EPH));
        assert!(
            !d.try_divert(&valid_reply(RESOLVER, TUN, EPH)),
            "after the query ends the demux must not hold the reply"
        );
    }

    /// The RAII guard deregisters even when the query future is dropped
    /// (cancellation) — no stale entry can swallow later packets.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide port registry across awaits
    #[tokio::test]
    async fn guard_deregisters_on_drop() {
        let d = DnsDemux::default();
        {
            let (tx, _rx) = mpsc::channel(1);
            let fqdn = Name::from_ascii("example.com.").unwrap();
            assert!(d.try_register((RESOLVER, TUN, EPH), tx, 0, &fqdn, RecordType::A));
            let _g = RegistrationGuard {
                demux: &d,
                key: (RESOLVER, TUN, EPH),
            };
            assert!(d.try_divert(&valid_reply(RESOLVER, TUN, EPH)));
        } // guard dropped here
        assert!(!d.try_divert(&valid_reply(RESOLVER, TUN, EPH)));
    }

    fn client(resolvers: &[Ipv4Addr]) -> TunnelDnsClient {
        client_with_uplink(resolvers, Arc::new(|_packet| Box::pin(async { Ok(()) })))
    }

    fn client_with_uplink(resolvers: &[Ipv4Addr], uplink: Uplink) -> TunnelDnsClient {
        TunnelDnsClient::new(
            resolvers.to_vec(),
            Arc::new(Mutex::new(Some(TUN))),
            Arc::new(DnsDemux::default()),
            uplink,
        )
        .unwrap()
    }

    /// Round-8 parity: a marked resolver is tried LAST, never skipped,
    /// and the mark never expires.
    #[test]
    fn dead_mark_orders_last_and_never_expires() {
        let c = client(&[RESOLVER, Ipv4Addr::new(8, 8, 8, 8)]);
        // Mark resolver 0 dead, stamped an hour ago.
        c.demux.marks.lock().unwrap()[0] = Some(Instant::now() - Duration::from_secs(3600));
        assert_eq!(
            c.walk_order(),
            vec![1, 0],
            "marked tried last, never skipped, no expiry"
        );
    }

    /// A server-sent REFUSED never marks; a timeout does.
    #[test]
    fn refused_never_marks_timeout_marks() {
        let e: anyhow::Error = QueryFailure::Refused.into();
        let mark = !matches!(
            e.downcast_ref::<QueryFailure>(),
            Some(QueryFailure::Refused)
                | Some(QueryFailure::ServFail)
                | Some(QueryFailure::Truncated)
        );
        assert!(!mark, "REFUSED is a sent status — never a mark");
        let t: anyhow::Error = QueryFailure::Timeout.into();
        let mark_t = !matches!(
            t.downcast_ref::<QueryFailure>(),
            Some(QueryFailure::Refused)
                | Some(QueryFailure::ServFail)
                | Some(QueryFailure::Truncated)
        );
        assert!(mark_t, "timeout marks");
    }

    /// gate pin: a reconnect (new VirtualIp) clears the marks, so a
    /// resolver that recovered while the tunnel was down re-enters at
    /// the user's preferred position.
    #[test]
    fn reconnect_clears_marks() {
        let demux = Arc::new(DnsDemux::default());
        let c = TunnelDnsClient::new(
            vec![RESOLVER, Ipv4Addr::new(8, 8, 8, 8)],
            Arc::new(Mutex::new(Some(TUN))),
            Arc::clone(&demux),
            Arc::new(|_packet| Box::pin(async { Ok(()) })),
        )
        .unwrap();
        c.mark(0, true);
        assert_eq!(c.walk_order(), vec![1, 0], "marked tried last");
        demux.clear_marks(); // what the session does on every new VirtualIp
        assert_eq!(c.walk_order(), vec![0, 1], "session start restores order");
    }

    /// The production uplink-error path deregisters via the guard:
    /// after a failed injection the demux is empty, so a late reply
    /// flows to Swift instead of being swallowed.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide port registry across awaits
    #[tokio::test]
    async fn failed_injection_deregisters() {
        let demux = Arc::new(DnsDemux::default());
        let c = TunnelDnsClient::new(
            vec![RESOLVER],
            Arc::new(Mutex::new(Some(TUN))),
            Arc::clone(&demux),
            Arc::new(|_packet| Box::pin(async { Err(anyhow!("uplink down")) })),
        )
        .unwrap();
        let fqdn = Name::from_ascii("example.com.").unwrap();
        let err = c
            .tunnel_udp(
                RESOLVER,
                b"\x00",
                Duration::from_millis(50),
                0,
                &fqdn,
                RecordType::A,
                &c.uplink,
            )
            .await;
        assert!(err.is_err());
        assert!(
            demux.inner.lock().unwrap().is_empty(),
            "registration gone after the failed query"
        );
    }

    /// chain_filter keeps only the queried name and its CNAME chain.
    #[test]
    fn chain_filter_drops_stray_answers() {
        let q = Name::from_ascii("example.com.").unwrap();
        let good = Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            60,
            RData::A(rdata::A(Ipv4Addr::new(93, 184, 216, 34))),
        );
        let stray = Record::from_rdata(
            Name::from_ascii("evil.example.").unwrap(),
            60,
            RData::A(rdata::A(Ipv4Addr::new(6, 6, 6, 6))),
        );
        let out = chain_filter(&q, &[good, stray]);
        assert_eq!(out, vec![(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 60)]);
    }

    /// F2: the constructor refuses non-public resolvers even when a
    /// caller skipped the entry filter.
    #[test]
    fn new_refuses_non_public_resolver() {
        let err = TunnelDnsClient::new(
            vec![Ipv4Addr::new(192, 168, 1, 1)],
            Arc::new(Mutex::new(Some(TUN))),
            Arc::new(DnsDemux::default()),
            Arc::new(|_packet| Box::pin(async { Ok(()) })),
        )
        .unwrap_err();
        assert!(err.contains("private/LAN"), "{err}");
    }

    /// F1 pinning tests: a reply with a wrong txid, QR=0 or a wrong
    /// question echo must be ignored INSIDE the receive loop — the
    /// attempt keeps waiting and the resolver is not demoted. Removing
    /// the txid or question check makes this test fail.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide port registry across awaits
    #[tokio::test]
    async fn mismatched_replies_keep_waiting() {
        let demux = Arc::new(DnsDemux::default());
        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let cap2 = Arc::clone(&captured);
        let c = TunnelDnsClient::new(
            vec![RESOLVER],
            Arc::new(Mutex::new(Some(TUN))),
            Arc::clone(&demux),
            Arc::new(move |packet| {
                let cap = Arc::clone(&cap2);
                Box::pin(async move {
                    *cap.lock().unwrap() = packet;
                    Ok(())
                })
            }),
        )
        .unwrap();
        let handle = tokio::spawn(async move { c.lookup("example.com", RecordType::A).await });
        // Let the query register and the uplink capture it.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let pkt = captured.lock().unwrap().clone();
        assert!(!pkt.is_empty(), "query injected");
        let ihl = (pkt[0] & 0x0f) as usize * 4;
        let sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
        let query = Message::from_bytes(&pkt[ihl + 8..]).unwrap();
        let txid = query.metadata.id;

        let reply_wire = |id: u16,
                          msg_type: MessageType,
                          fqdn: &str,
                          qtype: RecordType,
                          qclass: DNSClass,
                          answer: Option<Ipv4Addr>|
         -> Vec<u8> {
            let mut m = Message::new(id, msg_type, OpCode::Query);
            m.add_query(Query::query(Name::from_ascii(fqdn).unwrap(), qtype));
            let mut q = m.queries.first().cloned().unwrap();
            q.set_query_class(qclass);
            m.queries = vec![q];
            m.metadata.recursion_desired = false;
            if let Some(ip) = answer {
                m.add_answer(hickory_proto::rr::Record::from_rdata(
                    Name::from_ascii(fqdn).unwrap(),
                    300,
                    RData::A(hickory_proto::rr::rdata::A(ip)),
                ));
            }
            build_udp4_packet(RESOLVER, TUN, 53, sport, &m.to_bytes().unwrap())
        };

        // Mismatches flow to Swift, never into the reply channel —
        // the attempt keeps waiting.
        // 1. wrong txid.
        let wrong_txid = reply_wire(
            txid ^ 0xffff,
            MessageType::Response,
            "example.com.",
            RecordType::A,
            DNSClass::IN,
            Some(Ipv4Addr::new(203, 0, 113, 7)),
        );
        assert!(!demux.try_divert(&wrong_txid), "wrong txid not diverted");
        // 2. QR=0 (a query, not a response).
        let qr0 = reply_wire(
            txid,
            MessageType::Query,
            "example.com.",
            RecordType::A,
            DNSClass::IN,
            None,
        );
        assert!(!demux.try_divert(&qr0), "QR=0 not diverted");
        // 3. wrong question name.
        let wrong_q = reply_wire(
            txid,
            MessageType::Response,
            "other.com.",
            RecordType::A,
            DNSClass::IN,
            Some(Ipv4Addr::new(203, 0, 113, 8)),
        );
        assert!(!demux.try_divert(&wrong_q), "wrong qname not diverted");
        // 4. wrong qtype.
        let wrong_t = reply_wire(
            txid,
            MessageType::Response,
            "example.com.",
            RecordType::AAAA,
            DNSClass::IN,
            Some(Ipv4Addr::new(203, 0, 113, 9)),
        );
        assert!(!demux.try_divert(&wrong_t), "wrong qtype not diverted");
        // 5. wrong qclass.
        let wrong_c = reply_wire(
            txid,
            MessageType::Response,
            "example.com.",
            RecordType::A,
            DNSClass::CH,
            Some(Ipv4Addr::new(203, 0, 113, 10)),
        );
        assert!(!demux.try_divert(&wrong_c), "wrong qclass not diverted");
        // 6. the real reply wins.
        let ok = reply_wire(
            txid,
            MessageType::Response,
            "example.com.",
            RecordType::A,
            DNSClass::IN,
            Some(Ipv4Addr::new(93, 184, 216, 34)),
        );
        assert!(demux.try_divert(&ok));

        let res = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("lookup hung")
            .unwrap();
        assert_eq!(
            res.unwrap(),
            vec![(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 300)],
            "the matching reply wins over the junk ones"
        );
    }

    /// R4: exhausting the port draws refuses the query as a LOCAL
    /// condition — the resolver is not marked, and the lookup fails
    /// without marking anything.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide port registry across awaits
    #[tokio::test]
    async fn port_draw_exhaustion_refuses_without_marking() {
        let _hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let c = client(&[RESOLVER]);
        // Occupy the one port the draw override hands out every time.
        let (tx, _rx) = mpsc::channel(1);
        let fqdn = Name::from_ascii("other.com.").unwrap();
        assert!(c
            .demux
            .try_register((RESOLVER, TUN, EPH), tx, 1, &fqdn, RecordType::A));
        crate::tunnel_dns::TEST_PORT_DRAWS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend([EPH; 8]);
        let err = c.lookup("example.com.", RecordType::A).await.unwrap_err();
        assert!(
            format!("{err}").contains("all 1 custom resolvers failed"),
            "exhaustion surfaces as a query failure: {err}"
        );
        assert!(
            c.demux.marks.lock().unwrap_or_else(|e| e.into_inner())[0].is_none(),
            "exhaustion must not mark the resolver"
        );
        crate::tunnel_dns::TEST_PORT_DRAWS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Gate MED2: a slow-but-successful send shares the receive
    /// deadline — one deadline covers BOTH legs, so a 1.9 s send inside
    /// a 2 s budget ends the attempt at ~2 s total, not ~3.9 s, and the
    /// receive-window timeout is what marks (the send itself succeeded,
    /// so it is not an Injection).
    #[allow(clippy::await_holding_lock)] // serializes the process-wide port registry across awaits
    #[tokio::test]
    async fn slow_send_shares_the_deadline() {
        let _hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let uplink: Uplink = Arc::new(|_packet| {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(1900)).await;
                Ok(())
            })
        });
        let c = TunnelDnsClient::new(
            vec![RESOLVER],
            Arc::new(Mutex::new(Some(TUN))),
            Arc::new(DnsDemux::default()),
            uplink,
        )
        .unwrap();
        let t0 = Instant::now();
        let err = c.lookup("example.com.", RecordType::A).await.unwrap_err();
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(2400),
            "one deadline covers send+receive: {elapsed:?} (was 3.9s with a fresh receive window)"
        );
        assert!(
            format!("{err:?}").contains("all 1 custom resolvers failed"),
            "the attempt ends as a lookup failure: {err}"
        );
    }

    /// The remaining budget is split equally across the remaining
    /// resolvers (Maya's floor-starvation low): a dead first resolver
    /// gets its share, not the whole window, so every resolver starts
    /// and the total stays inside the budget. With one resolver the
    /// behaviour is exactly the old full-window walk.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide port registry across awaits
    #[tokio::test]
    async fn budget_split_gives_every_resolver_a_share() {
        let _hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let r2 = Ipv4Addr::new(8, 8, 8, 8);
        let r3 = Ipv4Addr::new(1, 1, 1, 1);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls2 = Arc::clone(&calls);
        // Each send hangs past any share it could get; no replies.
        let uplink: Uplink = Arc::new(move |_packet| {
            calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(3000)).await;
                Ok(())
            })
        });
        let c = TunnelDnsClient::new(
            vec![RESOLVER, r2, r3],
            Arc::new(Mutex::new(Some(TUN))),
            Arc::new(DnsDemux::default()),
            uplink,
        )
        .unwrap();
        let t0 = Instant::now();
        let _ = c.lookup("example.com.", RecordType::A).await;
        let elapsed = t0.elapsed();
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            3,
            "every resolver gets a share"
        );
        assert!(
            elapsed < Duration::from_millis(2700),
            "the walk ends at the total budget: {elapsed:?}"
        );
        // All three timed out on the SEND inside their share — a send
        // timeout is an Injection failure: local, never marks.
        for i in 0..3 {
            assert!(
                !c.demux.is_marked_for_test(i),
                "a send timeout never marks resolver {i}"
            );
        }
    }

    /// Maya's floor-starvation cases: a healthy resolver ≥ 300 ms slow
    /// behind two or more dead ones used to starve (the first dead one
    /// ate the full window). With the budget split it answers.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide port registry across awaits
    #[tokio::test]
    async fn budget_split_saves_a_slow_healthy_resolver() {
        let _hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // (healthy latency, dead count) — Maya's failing cases.
        for (healthy_ms, dead) in [(400u64, 2usize), (700, 2), (300, 3)] {
            let healthy = Ipv4Addr::new(9, 9, 9, 9);
            let mut resolvers: Vec<Ipv4Addr> =
                (0..dead).map(|i| Ipv4Addr::new(8, 8, 8, i as u8)).collect();
            resolvers.push(healthy);
            let demux = Arc::new(DnsDemux::default());
            let demux2 = Arc::clone(&demux);
            let uplink: Uplink = Arc::new(move |packet: Vec<u8>| {
                let demux = Arc::clone(&demux2);
                Box::pin(async move {
                    let (src, src_port, dst, _) = parse_udp4_tuple(&packet).unwrap();
                    if dst == healthy {
                        // The healthy resolver answers after its latency.
                        tokio::time::sleep(Duration::from_millis(healthy_ms)).await;
                        let payload = udp4_payload(&packet).unwrap().to_vec();
                        let query = Message::from_bytes(&payload).unwrap();
                        let mut reply =
                            Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                        for q in &query.queries {
                            reply.add_query(q.clone());
                        }
                        reply.add_answer(Record::from_rdata(
                            query.queries[0].name().clone(),
                            60,
                            RData::A(rdata::A(Ipv4Addr::new(93, 184, 216, 34))),
                        ));
                        let pkt =
                            build_udp4_packet(dst, src, 53, src_port, &reply.to_vec().unwrap());
                        assert!(demux.try_divert(&pkt));
                    } else {
                        // Dead: hang past any share, never reply.
                        tokio::time::sleep(Duration::from_millis(3000)).await;
                    }
                    Ok(())
                })
            });
            let c = TunnelDnsClient::new(
                resolvers,
                Arc::new(Mutex::new(Some(TUN))),
                demux,
                uplink,
            )
            .unwrap();
            let t0 = Instant::now();
            let out = c.lookup("example.com.", RecordType::A).await;
            let elapsed = t0.elapsed();
            assert!(
                out.is_ok(),
                "healthy@{healthy_ms}ms behind {dead} dead answers: {out:?}"
            );
            assert!(
                elapsed < Duration::from_millis(2600),
                "inside the 2.5 s budget: {elapsed:?}"
            );
        }
    }

    /// #80 L1: a send parked on a full session uplink is CANCELLED when
    /// the caller stops waiting — it never reaches the channel. Kills
    /// the mutants that drop the `closed` select arm or the
    /// closed-receiver skip in the production uplinks.
    #[cfg(any(feature = "ios-direct-tun", feature = "macos-direct-tun"))]
    #[tokio::test]
    async fn parked_send_is_cancelled_when_the_caller_stops_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let ik = dir.path().join("identity.key");
        rvpn_core::crypto::IdentityKey::generate().save(&ik).unwrap();
        let bundle_path = dir.path().join("bundle.json");
        let bundle = rvpn_core::crypto::X3DHResponder::new().get_public_bundle();
        std::fs::write(&bundle_path, serde_json::to_string(&bundle).unwrap()).unwrap();
        let config: crate::ffi::TunConfig = serde_json::from_value(serde_json::json!({
            "serverAddress": "wss://127.0.0.1:443/tun",
            "identityKeyPath": ik.to_string_lossy(),
            "prekeyBundlePath": bundle_path.to_string_lossy(),
        }))
        .unwrap();
        let handle = tokio::runtime::Handle::current();
        let client = Arc::new(crate::ios_tun::IosTunClient::new(&config, handle.clone()).unwrap());
        let sender = &client.default_session.from_swift_sender;
        let cap = sender.max_capacity();
        for _ in 0..cap {
            sender.try_send(vec![1u8; 8]).unwrap();
        }
        assert_eq!(sender.capacity(), 0, "the uplink channel is full");

        // Mid-flight cancel: the send parks on the full channel, the
        // caller's deadline drops the receiver, and the parked send
        // must never land.
        let uplink = session_uplink(&client, handle.clone());
        let parked = tokio::spawn(async move { uplink(vec![9u8; 8]).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        parked.abort();
        let _ = parked.await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Drain one packet: the freed slot must stay free — the
        // cancelled send did not take it.
        client
            .default_session
            .from_swift_receiver
            .lock()
            .await
            .try_recv()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            sender.capacity(),
            1,
            "the cancelled parked send never reached the uplink"
        );

        // Closed-receiver skip: nobody is waiting from the start, so
        // nothing is sent at all.
        let uplink = session_uplink(&client, handle);
        let fut = uplink(vec![7u8; 8]);
        drop(fut);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            sender.capacity(),
            1,
            "a send nobody waits on is skipped entirely"
        );
    }

    /// Android twin of the parked-send cancel pin (#80 L1): same
    /// cancelled-wait-never-lands semantics through
    /// android_session_uplink + send_dns_packet_to_server.
    #[cfg(all(feature = "android-direct-tun", feature = "dns"))]
    #[tokio::test]
    async fn android_parked_send_is_cancelled_when_the_caller_stops_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let ik = dir.path().join("identity.key");
        rvpn_core::crypto::IdentityKey::generate().save(&ik).unwrap();
        let bundle_path = dir.path().join("bundle.json");
        let bundle = rvpn_core::crypto::X3DHResponder::new().get_public_bundle();
        std::fs::write(&bundle_path, serde_json::to_string(&bundle).unwrap()).unwrap();
        let config: crate::ffi::TunConfig = serde_json::from_value(serde_json::json!({
            "serverAddress": "wss://127.0.0.1:443/tun",
            "identityKeyPath": ik.to_string_lossy(),
            "prekeyBundlePath": bundle_path.to_string_lossy(),
        }))
        .unwrap();
        let handle = tokio::runtime::Handle::current();
        let client =
            Arc::new(crate::android_tun::AndroidTunClient::new(&config, handle.clone()).unwrap());
        // send_dns_packet_to_server fast-fails NotReady until the
        // session has a tunnel IP.
        client.default_session.on_default_virtual_ip("10.200.0.2");
        let sender = &client.default_session.from_swift_sender;
        let cap = sender.max_capacity();
        for _ in 0..cap {
            sender.try_send(vec![1u8; 8]).unwrap();
        }
        assert_eq!(sender.capacity(), 0, "the uplink channel is full");

        let uplink = android_session_uplink(&client, handle);
        let parked = tokio::spawn(async move { uplink(vec![9u8; 8]).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        parked.abort();
        let _ = parked.await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        client
            .default_session
            .from_swift_receiver
            .lock()
            .await
            .try_recv()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            sender.capacity(),
            1,
            "the cancelled parked send never reached the uplink"
        );
    }

    /// Marks are an ordering hint, not a wall: a successful answer
    /// CLEARS the dead mark (the resolver re-enters at its preferred
    /// position).
    #[allow(clippy::await_holding_lock)] // serializes the process-wide port registry across awaits
    #[tokio::test]
    async fn success_clears_the_mark() {
        // Serialise with the port-draw override tests: every lookup
        // draws from the shared TEST_PORT_DRAWS queue.
        let _hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let demux = Arc::new(DnsDemux::default());
        let demux2 = Arc::clone(&demux);
        let uplink: Uplink = Arc::new(move |packet: Vec<u8>| {
            let demux = Arc::clone(&demux2);
            Box::pin(async move {
                let (src, src_port, dst, _) = parse_udp4_tuple(&packet).unwrap();
                let payload = udp4_payload(&packet).unwrap().to_vec();
                let query = Message::from_bytes(&payload).unwrap();
                let mut reply =
                    Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                for q in &query.queries {
                    reply.add_query(q.clone());
                }
                reply.add_answer(Record::from_rdata(
                    query.queries[0].name().clone(),
                    60,
                    RData::A(rdata::A(Ipv4Addr::new(93, 184, 216, 34))),
                ));
                let pkt = build_udp4_packet(dst, src, 53, src_port, &reply.to_vec().unwrap());
                assert!(demux.try_divert(&pkt));
                Ok(())
            })
        });
        let c = TunnelDnsClient::new(
            vec![RESOLVER],
            Arc::new(Mutex::new(Some(TUN))),
            Arc::clone(&demux),
            uplink,
        )
        .unwrap();
        c.demux.mark_for_test(0);
        assert!(c.demux.is_marked_for_test(0));
        let out = c.lookup("example.com.", RecordType::A).await.unwrap();
        assert_eq!(out.len(), 1);
        assert!(
            !c.demux.is_marked_for_test(0),
            "a successful answer clears the mark"
        );
    }

    /// NXDOMAIN is a FINAL answer: Ok(empty), the next resolver is NOT
    /// tried, and nothing is marked.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide port registry across awaits
    #[tokio::test]
    async fn nxdomain_is_final() {
        // Serialise with the port-draw override tests: every lookup
        // draws from the shared TEST_PORT_DRAWS queue.
        let _hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let r2 = Ipv4Addr::new(8, 8, 8, 8);
        let demux = Arc::new(DnsDemux::default());
        let second_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let demux2 = Arc::clone(&demux);
        let called2 = Arc::clone(&second_called);
        let uplink: Uplink = Arc::new(move |packet: Vec<u8>| {
            let demux = Arc::clone(&demux2);
            let called2 = Arc::clone(&called2);
            Box::pin(async move {
                let (src, src_port, dst, _) = parse_udp4_tuple(&packet).unwrap();
                if dst == r2 {
                    called2.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                let payload = udp4_payload(&packet).unwrap().to_vec();
                let query = Message::from_bytes(&payload).unwrap();
                let mut reply =
                    Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                reply.metadata.response_code = ResponseCode::NXDomain;
                for q in &query.queries {
                    reply.add_query(q.clone());
                }
                let pkt = build_udp4_packet(dst, src, 53, src_port, &reply.to_vec().unwrap());
                assert!(demux.try_divert(&pkt));
                Ok(())
            })
        });
        let c = TunnelDnsClient::new(
            vec![RESOLVER, r2],
            Arc::new(Mutex::new(Some(TUN))),
            demux,
            uplink,
        )
        .unwrap();
        let out = c.lookup("nope.example.", RecordType::A).await.unwrap();
        assert!(out.is_empty(), "NXDOMAIN resolves to an empty answer");
        assert!(
            !second_called.load(std::sync::atomic::Ordering::SeqCst),
            "the second resolver is never tried after a definitive NXDOMAIN"
        );
        assert!(!c.demux.is_marked_for_test(0));
    }

    /// TC (truncated) is NOT an answer: the walk moves to the next
    /// resolver, which answers.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide port registry across awaits
    #[tokio::test]
    async fn truncated_advances_to_next_resolver() {
        // Serialise with the port-draw override tests: every lookup
        // draws from the shared TEST_PORT_DRAWS queue.
        let _hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let r2 = Ipv4Addr::new(8, 8, 8, 8);
        let demux = Arc::new(DnsDemux::default());
        let demux2 = Arc::clone(&demux);
        let uplink: Uplink = Arc::new(move |packet: Vec<u8>| {
            let demux = Arc::clone(&demux2);
            Box::pin(async move {
                let (src, src_port, dst, _) = parse_udp4_tuple(&packet).unwrap();
                let payload = udp4_payload(&packet).unwrap().to_vec();
                let query = Message::from_bytes(&payload).unwrap();
                let mut reply =
                    Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                for q in &query.queries {
                    reply.add_query(q.clone());
                }
                if dst == RESOLVER {
                    reply.metadata.truncation = true;
                } else {
                    reply.add_answer(Record::from_rdata(
                        query.queries[0].name().clone(),
                        60,
                        RData::A(rdata::A(Ipv4Addr::new(93, 184, 216, 34))),
                    ));
                }
                let pkt = build_udp4_packet(dst, src, 53, src_port, &reply.to_vec().unwrap());
                assert!(demux.try_divert(&pkt));
                Ok(())
            })
        });
        let c = TunnelDnsClient::new(
            vec![RESOLVER, r2],
            Arc::new(Mutex::new(Some(TUN))),
            demux,
            uplink,
        )
        .unwrap();
        let out = c.lookup("example.com.", RecordType::A).await.unwrap();
        assert_eq!(out.len(), 1, "the second resolver answered");
        assert!(
            !c.demux.is_marked_for_test(0),
            "a server-sent TC never marks"
        );
    }

    /// An uplink injection failure is a LOCAL condition —
    /// the lookup fails but the resolver is NOT marked dead, and the
    /// same holds before the tunnel IP is assigned.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide port registry across awaits
    #[tokio::test]
    async fn injection_failure_and_preconnect_do_not_mark() {
        // Serialise with the port-draw override tests: every lookup
        // draws from the shared TEST_PORT_DRAWS queue.
        let _hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Uplink always fails.
        let fail: Uplink = Arc::new(|_packet: Vec<u8>| {
            Box::pin(async move { Err(anyhow!("tunnel write failed")) })
        });
        let c = client_with_uplink(&[RESOLVER], fail);
        let err = c.lookup("example.com.", RecordType::A).await.unwrap_err();
        assert!(
            format!("{err}").contains("all 1 custom resolvers failed"),
            "injection failure surfaces as a lookup failure: {err}"
        );
        assert!(
            !c.demux.is_marked_for_test(0),
            "uplink failure must not demote the resolver"
        );
        // Pre-connect: no tunnel IP at all.
        let ok: Uplink = Arc::new(|_packet: Vec<u8>| Box::pin(async move { Ok(()) }));
        let demux = Arc::new(DnsDemux::default());
        let c2 = TunnelDnsClient::new(
            vec![RESOLVER],
            Arc::new(std::sync::Mutex::new(None)),
            demux.clone(),
            ok,
        )
        .unwrap();
        let err = c2.lookup("example.com.", RecordType::A).await.unwrap_err();
        assert!(format!("{err}").contains("all 1 custom resolvers failed"));
        assert!(
            !demux.is_marked_for_test(0),
            "pre-connect must not demote the resolver"
        );
    }

    /// F4: a port collision redraws instead of overwriting the live
    /// registration. Deterministic draws: two concurrent queries, the
    /// first three draws collide, the fourth lands a fresh port.
    #[allow(clippy::await_holding_lock)] // serializes the process-wide port registry across awaits
    #[tokio::test]
    async fn port_collision_redraws_without_overwrite() {
        let _hold = crate::tunnel_dns::TEST_PORT_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let demux = Arc::new(DnsDemux::default());
        let p1: u16 = 50000;
        let p2: u16 = 50001;
        // Seed the draws: q1 gets p1; q2 draws p1 twice (collision) then p2.
        crate::tunnel_dns::TEST_PORT_DRAWS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend([p1, p1, p1, p2]);
        let mk = |demux: &Arc<DnsDemux>| {
            TunnelDnsClient::new(
                vec![RESOLVER],
                Arc::new(Mutex::new(Some(TUN))),
                Arc::clone(demux),
                Arc::new(|_packet| Box::pin(async { Ok(()) })),
            )
            .unwrap()
        };
        let c1 = mk(&demux);
        let c2 = mk(&demux);
        let fqdn = Name::from_ascii("example.com.").unwrap();
        let fqdn2 = fqdn.clone();
        let h1 = tokio::spawn(async move {
            c1.tunnel_udp(
                RESOLVER,
                b"\x00",
                Duration::from_millis(400),
                1,
                &fqdn,
                RecordType::A,
                &c1.uplink,
            )
            .await
        });
        let d1 = Arc::clone(&demux);
        let h2 = tokio::spawn(async move {
            c2.tunnel_udp(
                RESOLVER,
                b"\x00",
                Duration::from_millis(400),
                2,
                &fqdn2,
                RecordType::A,
                &c2.uplink,
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let keys: Vec<DemuxKey> = d1.inner.lock().unwrap().keys().cloned().collect();
        assert_eq!(keys.len(), 2, "both queries registered, no overwrite");
        let ports: Vec<u16> = keys.iter().map(|k| k.2).collect();
        assert!(
            ports.contains(&p1) && ports.contains(&p2),
            "collision redrawn: {ports:?}"
        );
        h1.abort();
        h2.abort();
    }

    #[test]
    fn failure_kind_maps_all_query_failure_variants() {
        assert_eq!(QueryFailure::Timeout.kind(), FailureKind::Timeout);
        assert_eq!(QueryFailure::Refused.kind(), FailureKind::Refused);
        assert_eq!(QueryFailure::ServFail.kind(), FailureKind::ServFail);
        assert_eq!(QueryFailure::Truncated.kind(), FailureKind::Truncated);
        assert_eq!(QueryFailure::Injection.kind(), FailureKind::Injection);
        assert_eq!(QueryFailure::NotReady.kind(), FailureKind::NotReady);
        assert_eq!(QueryFailure::NoFreePort.kind(), FailureKind::NoFreePort);
        assert_eq!(FailureKind::Timeout.as_str(), "timeout");
        assert_eq!(FailureKind::Injection.as_str(), "injection");
        assert_eq!(FailureKind::NotReady.as_str(), "not_ready");
        assert_eq!(FailureKind::NoFreePort.as_str(), "no_free_port");
        assert_eq!(FailureKind::ServFail.as_str(), "servfail");
        assert_eq!(FailureKind::Refused.as_str(), "refused");
        assert_eq!(FailureKind::Truncated.as_str(), "truncated");
        assert_eq!(FailureKind::Other.as_str(), "other");
    }

    #[test]
    fn failure_stats_total_counts_each_class() {
        let mut st = FailureStats::default();
        for kind in [
            FailureKind::Timeout,
            FailureKind::ServFail,
            FailureKind::Refused,
            FailureKind::Truncated,
            FailureKind::Injection,
            FailureKind::NotReady,
            FailureKind::NoFreePort,
            FailureKind::Other,
        ] {
            st.record(kind);
        }
        st.record(FailureKind::Injection);
        assert_eq!(st.injection, 2);
        assert_eq!(st.other, 1);
        assert_eq!(st.total(), 9);
        assert_ne!(
            st.total(),
            2,
            "stats must aggregate across distinct classes"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fast_injection_failure_emits_info_class_and_summary_logs() {
        use std::sync::{Arc, Mutex as StdMutex};
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone, Default)]
        struct SharedBuf(Arc<StdMutex<Vec<u8>>>);
        struct BufWriter(Arc<StdMutex<Vec<u8>>>);
        impl std::io::Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> MakeWriter<'a> for SharedBuf {
            type Writer = BufWriter;
            fn make_writer(&'a self) -> Self::Writer {
                BufWriter(self.0.clone())
            }
        }

        let buf = SharedBuf::default();
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_target(false)
            .with_writer(move || writer.make_writer())
            .finish();
        let dispatch = tracing::Dispatch::new(subscriber);
        let _guard = tracing::dispatcher::set_default(&dispatch);

        let fail: Uplink = Arc::new(|_packet: Vec<u8>| {
            Box::pin(async move { Err(anyhow!("simulated uplink congestion")) })
        });
        let resolvers = [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
        ];
        let c = client_with_uplink(&resolvers, fail);
        let t0 = Instant::now();
        let err = c.lookup("example.com.", RecordType::A).await.unwrap_err();
        assert!(t0.elapsed() < Duration::from_millis(500));
        assert!(format!("{err}").contains("all 2 custom resolvers failed"));

        drop(_guard);
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("kind=injection"), "info log has class tag: {out}");
        assert!(out.contains("simulated uplink congestion"), "full cause chain logged: {out}");
        assert!(
            out.contains("custom DNS lookup failed (qtype=A):"),
            "summary logged without domain name: {out}"
        );
        assert!(
            !out.contains("example.com"),
            "info logs must not add plaintext domain names: {out}"
        );
        assert!(out.contains("injection=2"), "summary counts injection=2: {out}");
        assert!(out.contains("attempts=2/2"), "summary shows both resolvers tried: {out}");
        assert!(!c.demux.is_marked_for_test(0), "injection must not mark resolver 0");
    }

    #[test]
    fn context_wrapped_injection_downcasts_and_preserves_chain() {
        let inj_err = anyhow::Error::new(QueryFailure::Injection)
            .context("send_packet_to_server: channel full".to_string());
        let kind = inj_err
            .downcast_ref::<QueryFailure>()
            .map(QueryFailure::kind)
            .unwrap_or(FailureKind::Other);
        assert_eq!(kind, FailureKind::Injection);
        assert_ne!(
            kind,
            FailureKind::Other,
            "context layer must not hide QueryFailure"
        );
        assert!(format!("{inj_err:#}").contains("channel full"));
    }
}
