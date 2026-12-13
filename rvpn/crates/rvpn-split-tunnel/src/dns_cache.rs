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

//! DNS resolver with caching for R-VPN client
//!
//! This module provides DNS resolution with:
//! - Caching with TTL
//! - IPv6 filtering (when disabled)
//! - IPv4 preference ordering
//! - Optional custom nameservers (direct UDP, bypassing system resolver)

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

/// DNS cache entry
#[derive(Debug)]
struct DnsEntry {
    ips: Vec<IpAddr>,
    cached_at: Instant,
    ttl: Duration,
    /// If true, this is a negative cache entry (lookup failed).
    /// Kept for a short TTL to prevent retry storms during outages.
    failed: bool,
    /// The resolver-list generation when the entry was stored. A
    /// negative entry from an older generation never hits: a list
    /// change (physical-DNS update/clear/stale) flushes failures
    /// without taking the cache write lock.
    generation: u64,
}

/// DNS resolver with caching
/// Tunnel-backed decision lookup used while the physical list is
/// stale: resolves a name through the tunnel client.
type TunnelFallback = Arc<
    dyn Fn(
            &str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Vec<IpAddr>, String>> + Send>,
        > + Send
        + Sync,
>;

/// Serializes a list-change generation bump against the store-side
/// re-check + insert: the bump and the insert both happen under this
/// mutex, so an old-network answer can never slip between them.
static GENERATION_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub struct DnsResolver {
    cache: Arc<RwLock<HashMap<String, DnsEntry>>>,
    cache_enabled: bool,
    cache_ttl: Duration,
    cache_size: usize,
    ipv6_enabled: bool,
    prefer_ipv4: bool,
    /// Custom nameservers for direct UDP queries (bypasses system resolver)
    nameservers: std::sync::RwLock<Vec<SocketAddr>>,
    /// Custom dnsMode: no last-resort nameservers and no system
    /// fallback — bypass-decision lookups must use the user's own
    /// resolvers only, never silently substitute built-in ones.
    no_system_fallback: AtomicBool,
    /// Tunnel-backed decision lookup for the stale-physical-list state
    /// (stale physical list); None normally.
    tunnel_fallback: std::sync::RwLock<Option<TunnelFallback>>,
    /// Bumped whenever the restricted list or the tunnel fallback
    /// changes; negative cache entries from an older generation are
    /// treated as misses.
    list_generation: AtomicU64,
    /// Ensures only one cleanup task is spawned even if start_cleanup_task is called multiple times
    cleanup_started: AtomicBool,
}

impl std::fmt::Debug for DnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsResolver")
            .field("nameservers", &self.nameservers())
            .field("no_system_fallback", &self.no_system_fallback)
            .field(
                "tunnel_fallback",
                &self.tunnel_fallback.read().map(|g| g.is_some()),
            )
            .finish_non_exhaustive()
    }
}

/// Global atomic counter for DNS query transaction IDs
static DNS_TXID: AtomicU16 = AtomicU16::new(1);

/// Last-resort public resolvers, appended after the configured nameservers.
/// The commonly configured CN resolvers (223.6.6.6, 114.114.114.114)
/// occasionally drop UDP queries under congestion, and the system-resolver
/// fallback loops back into our own DNS proxy when rvpn is the system DNS —
/// both observed as sporadic resolution failures in the field. A slower
/// answer from a last-resort resolver beats SERVFAIL.
pub const LAST_RESORT_NAMESERVERS: &[SocketAddr] = &[
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 53),
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)), 53),
];

/// Append any last-resort resolvers not already present in `nameservers`.
pub fn with_last_resort_nameservers(nameservers: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut out = nameservers.to_vec();
    if !out.is_empty() {
        for &ns in LAST_RESORT_NAMESERVERS {
            if !out.contains(&ns) {
                out.push(ns);
            }
        }
    }
    out
}

impl DnsResolver {
    /// Create a new DNS resolver
    pub fn new(
        cache_enabled: bool,
        cache_ttl_secs: u64,
        cache_size: usize,
        ipv6_enabled: bool,
        prefer_ipv4: bool,
        nameservers: Vec<SocketAddr>,
    ) -> Self {
        if !nameservers.is_empty() {
            info!(
                "DnsResolver using custom nameservers: {:?}",
                nameservers
            );
        }
        Self {
            cache: Arc::new(RwLock::new(HashMap::new())),
            cache_enabled,
            cache_ttl: Duration::from_secs(cache_ttl_secs),
            cache_size,
            ipv6_enabled,
            prefer_ipv4,
            nameservers: std::sync::RwLock::new(with_last_resort_nameservers(&nameservers)),
            no_system_fallback: AtomicBool::new(false),
            tunnel_fallback: std::sync::RwLock::new(None),
            list_generation: AtomicU64::new(0),
            cleanup_started: AtomicBool::new(false),
        }
    }

    /// Drop cached negative answers: after the resolver list changes
    /// (a physical-DNS update, stale-marking or clear), a 30s-old
    /// failure must not outlive the new list.
    pub fn clear_failures(&self) {
        // Best-effort: if the cache is contended right now, the stale
        // negatives age out within the 30s failure TTL anyway.
        if let Ok(mut cache) = self.cache.try_write() {
            cache.retain(|_, entry| !entry.failed);
        }
    }

    /// A tunnel-backed lookup used in custom mode when the physical
    /// list is stale (option B stale-list mode: iOS path change with no
    /// re-discovery API). Set: decision lookups go through the tunnel
    /// instead of the stale physical list.
    pub fn set_tunnel_fallback(&self, fallback: Option<TunnelFallback>) {
        let mut slot = self
            .tunnel_fallback
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // The lock covers the WHOLE change: the list write and the
        // bump land atomically against the store-side re-check.
        let _gen = GENERATION_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *slot = fallback;
        self.list_generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Replace the resolver list with EXACTLY these servers and
    /// disable the system fallback (custom dnsMode, option B:
    /// bypass-decision lookups use the physical network's own DNS
    /// servers only — no last-resort entries, never silently
    /// substituting the built-in or system resolvers, never the
    /// user's custom resolvers, which see tunnel names only).
    pub fn restrict_to_dns_servers(&self, resolvers: Vec<SocketAddr>) {
        let mut nameservers = self
            .nameservers
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // The lock covers the WHOLE change: the list write and the
        // bump land atomically against the store-side re-check.
        let _gen = GENERATION_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *nameservers = resolvers;
        self.no_system_fallback
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.list_generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// The effective resolver list (tests and diagnostics).
    pub fn nameservers(&self) -> Vec<SocketAddr> {
        let nameservers = self
            .nameservers
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        nameservers.clone()
    }

    /// Whether the system-resolver fallback is disabled (custom mode).
    pub fn no_system_fallback(&self) -> bool {
        self.no_system_fallback
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Resolve a hostname to IP addresses.
    ///
    /// The internal cache is keyed by hostname only (port is not part of the key),
    /// so resolving the same host on different ports shares the same cached IPs.
    pub async fn resolve(&self, host: &str, port: u16) -> anyhow::Result<Vec<SocketAddr>> {
        // The resolver-list generation at lookup start: if the list
        // changes while this lookup runs (a network change), its
        // results must not be cached under the new generation.
        let lookup_generation = self
            .list_generation
            .load(std::sync::atomic::Ordering::SeqCst);
        // Check cache first (including negative entries)
        if self.cache_enabled {
            let cache = self.cache.read().await;
            if let Some(entry) = cache.get(host) {
                if entry.cached_at.elapsed() < entry.ttl {
                    if entry.failed {
                        // A list change (physical-DNS update/clear/
                        // stale) flushes failures: older-generation
                        // negatives fall through to a fresh lookup.
                        if entry.generation
                            == self
                                .list_generation
                                .load(std::sync::atomic::Ordering::SeqCst)
                        {
                            debug!("DNS negative cache hit for {} (recently failed)", host);
                            return Err(anyhow::anyhow!(
                                "DNS lookup failed for {}: cached failure (TTL {}s remaining)",
                                host,
                                entry.ttl.as_secs() - entry.cached_at.elapsed().as_secs()
                            ));
                        }
                    }
                    let addrs: Vec<SocketAddr> = entry
                        .ips
                        .iter()
                        .map(|ip| SocketAddr::new(*ip, port))
                        .collect();
                    if !addrs.is_empty() {
                        debug!(
                            "DNS cache hit for {} ({} addresses)",
                            host,
                            addrs.len()
                        );
                        return Ok(self.order_addresses(addrs));
                    }
                }
            }
        }

        // Try custom nameservers first (direct UDP, bypasses system resolver)
        let nameservers = self.nameservers();
        // the no-fallback guard must run even
        // with an EMPTY list — "no physical DNS reported" means fail,
        // not getaddrinfo (which loops back into our own proxy while
        // capture is live on Apple).
        if self.no_system_fallback() {
            let fallback = self
                .tunnel_fallback
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if let Some(fallback) = fallback {
                // Stale physical list (stale-list mode): the tunnel client
                // answers decision lookups.
                return match fallback(host).await {
                    Ok(ips) if !ips.is_empty() => {
                        let ttl = Duration::from_secs(60);
                        let addrs: Vec<SocketAddr> =
                            ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect();
                        self.store_ips_gen(host, ips, Some(ttl), lookup_generation)
                            .await;
                        Ok(self.order_addresses(addrs))
                    }
                    Ok(_) => {
                        self.store_failure_gen(host, lookup_generation).await;
                        Err(anyhow::anyhow!(
                            "DNS lookup failed for {}: tunnel fallback returned no addresses",
                            host
                        ))
                    }
                    Err(e) => {
                        self.store_failure_gen(host, lookup_generation).await;
                        Err(anyhow::anyhow!(
                            "DNS lookup failed for {}: tunnel fallback: {}",
                            host,
                            e
                        ))
                    }
                };
            }
            if nameservers.is_empty() {
                self.store_failure_gen(host, lookup_generation).await;
                return Err(anyhow::anyhow!(
                    "DNS lookup failed for {}: no DNS servers and no fallback allowed",
                    host
                ));
            }
        }
        if !nameservers.is_empty() {
            // Restricted (custom dnsMode) mode: one tightly-capped
            // attempt per resolver, inside a 2.5s TOTAL budget — a
            // decision lookup gates the connect path's 5s deadline, so
            // 4 resolvers x 1.2s would not fit.
            let (retries, timeout) = if self.no_system_fallback() {
                (0, Duration::from_millis(1200))
            } else {
                (2, Duration::from_secs(3))
            };
            let restricted_deadline = self
                .no_system_fallback()
                .then(|| std::time::Instant::now() + Duration::from_millis(2500));
            for (idx, ns) in nameservers.iter().enumerate() {
                let timeout = match restricted_deadline {
                    Some(d) => {
                        let remaining = d.saturating_duration_since(std::time::Instant::now());
                        if remaining.is_zero() {
                            debug!("restricted DNS budget exhausted for {} (2.5s total)", host);
                            break;
                        }
                        // Reserve 300ms per LATER attempt, then floor
                        // this attempt at 300ms: a healthy resolver
                        // behind dead ones still gets a real chance (a
                        // 150ms LAN resolver must not starve) while
                        // 4 dead resolvers never exceed 2.5s in total.
                        let reserve =
                            Duration::from_millis(300 * (nameservers.len() - idx - 1) as u64);
                        remaining
                            .saturating_sub(reserve)
                            .min(timeout)
                            .max(Duration::from_millis(300))
                    }
                    None => timeout,
                };
                let ns = *ns;
                match query_nameserver_udp(ns, host, retries, timeout).await {
                    Ok((mut ips, ttl_secs)) => {
                        if !self.ipv6_enabled {
                            let before = ips.len();
                            ips.retain(|ip| matches!(ip, IpAddr::V4(_)));
                            if before != ips.len() {
                                debug!(
                                    "Filtered {} IPv6 addresses for {}",
                                    before - ips.len(),
                                    host
                                );
                            }
                        }
                        if !ips.is_empty() {
                            debug!(
                                "DNS resolved {} via {} ({} addresses, TTL {}s)",
                                host,
                                ns,
                                ips.len(),
                                ttl_secs
                            );
                            let ttl = Duration::from_secs(ttl_secs as u64);
                            let addrs: Vec<SocketAddr> =
                                ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect();
                            self.store_ips_gen(host, ips, Some(ttl), lookup_generation)
                                .await;
                            return Ok(self.order_addresses(addrs));
                        }
                    }
                    Err(e) => {
                        debug!("Nameserver {} failed for {}: {}", ns, host, e);
                    }
                }
            }
            if self.no_system_fallback() {
                // Custom dnsMode: a dead restricted resolver must
                // surface as failure, never as a silent switch to
                // built-in or system resolvers.
                self.store_failure_gen(host, lookup_generation).await;
                return Err(anyhow::anyhow!(
                    "DNS lookup failed for {}: restricted resolvers down and no fallback allowed",
                    host
                ));
            }
            debug!(
                "All nameservers (including last-resort) failed for {}, falling back to system resolver",
                host
            );
        }

        // Fallback to system resolver
        debug!("DNS cache miss for {}, performing lookup", host);
        let lookup_result = tokio::net::lookup_host(format!("{}:{}", host, port)).await;

        match lookup_result {
            Ok(addrs) => {
                let addrs: Vec<SocketAddr> = addrs.collect();

                if addrs.is_empty() {
                    self.store_failure_gen(host, lookup_generation).await;
                    return Err(anyhow::anyhow!("No addresses found for {}", host));
                }

                let ips: Vec<IpAddr> = addrs.iter().map(|a| a.ip()).collect();
                self.store_ips_gen(host, ips, None, lookup_generation).await;
                Ok(self.order_addresses(addrs))
            }
            Err(e) => {
                warn!("DNS lookup failed for {}: {}", host, e);
                self.store_failure_gen(host, lookup_generation).await;
                Err(anyhow::anyhow!("DNS lookup failed for {}: {}", host, e))
            }
        }
    }

    /// Store IPs in cache keyed by hostname.
    /// `ttl` overrides the default cache TTL when provided (e.g. actual TTL from a DNS response).
    /// Store, with the generation captured when the lookup STARTED:
    /// a lookup still running when the list changed stores nothing —
    /// its results describe the old network's resolver, and a stale
    /// failure must not pin the new network for 30s.
    async fn store_ips_gen(
        &self,
        host: &str,
        ips: Vec<IpAddr>,
        ttl: Option<Duration>,
        lookup_generation: u64,
    ) {
        let generation = self
            .list_generation
            .load(std::sync::atomic::Ordering::SeqCst);
        if lookup_generation != generation {
            return;
        }
        if !self.cache_enabled {
            return;
        }
        let entry = DnsEntry {
            ips,
            cached_at: Instant::now(),
            ttl: ttl.unwrap_or(self.cache_ttl),
            failed: false,
            generation,
        };

        let mut cache = self.cache.write().await;
        self.evict_if_needed(&mut cache).await;
        // Re-check under the generation lock: the bump in the setters
        // runs under the same lock, so a list change cannot land
        // between this check and the insert.
        let _gen = GENERATION_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if lookup_generation
            != self
                .list_generation
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        cache.insert(host.to_string(), entry);
    }

    /// Store a negative cache entry (failed lookup) with short TTL to suppress retry storms.
    async fn store_failure_gen(&self, host: &str, lookup_generation: u64) {
        let generation = self
            .list_generation
            .load(std::sync::atomic::Ordering::SeqCst);
        if lookup_generation != generation {
            return;
        }
        if !self.cache_enabled {
            return;
        }
        const FAILURE_TTL_SECS: u64 = 30;
        let entry = DnsEntry {
            ips: vec![],
            cached_at: Instant::now(),
            ttl: Duration::from_secs(FAILURE_TTL_SECS),
            failed: true,
            generation,
        };

        let mut cache = self.cache.write().await;
        self.evict_if_needed(&mut cache).await;
        // Re-check under the generation lock: the bump in the setters
        // runs under the same lock, so a list change cannot land
        // between this check and the insert.
        let _gen = GENERATION_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if lookup_generation
            != self
                .list_generation
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        cache.insert(host.to_string(), entry);
    }

    /// Remove expired entries, and if still over limit, evict oldest by `cached_at`.
    async fn evict_if_needed(&self, cache: &mut HashMap<String, DnsEntry>) {
        if cache.len() < self.cache_size {
            return;
        }

        // Remove expired entries first
        let now = Instant::now();
        cache.retain(|_, e| now.duration_since(e.cached_at) < e.ttl);

        // If still too large, evict oldest entries
        if cache.len() >= self.cache_size {
            let mut entries: Vec<(String, Instant)> = cache
                .iter()
                .map(|(k, e)| (k.clone(), e.cached_at))
                .collect();
            entries.sort_by(|a, b| a.1.cmp(&b.1));
            let to_remove = cache.len().saturating_sub(self.cache_size - 1);
            for (key, _) in entries.into_iter().take(to_remove) {
                cache.remove(&key);
            }
        }
    }

    /// Look up cached IPs without performing a network query.
    /// Returns None if not in cache, expired, or entry is a negative cache (failed lookup).
    pub async fn lookup_cached(&self, host: &str) -> Option<Vec<IpAddr>> {
        if !self.cache_enabled {
            return None;
        }
        let cache = self.cache.read().await;
        if let Some(entry) = cache.get(host) {
            if entry.cached_at.elapsed() < entry.ttl {
                if entry.failed {
                    return None;
                }
                if !entry.ips.is_empty() {
                    debug!(
                        "DNS cache hit for {} ({} addresses)",
                        host,
                        entry.ips.len()
                    );
                    return Some(entry.ips.clone());
                }
            }
        }
        None
    }

    /// Get the remaining TTL (in seconds) for a cached entry.
    /// Returns None if not cached, expired, or negative entry.
    pub async fn get_remaining_ttl(&self, host: &str) -> Option<u32> {
        if !self.cache_enabled {
            return None;
        }
        let cache = self.cache.read().await;
        if let Some(entry) = cache.get(host) {
            if entry.failed {
                return None;
            }
            let remaining = entry.ttl.saturating_sub(entry.cached_at.elapsed());
            let secs = remaining.as_secs() as u32;
            if secs > 0 {
                return Some(secs);
            }
        }
        None
    }

    /// Store IPs in cache directly (used when DNS response arrives from server).
    /// Used by rvpn-mobile — kept as public API despite not being called within this crate.
    #[allow(dead_code)]
    pub async fn store(&self, host: &str, ips: Vec<IpAddr>) {
        self.store_with_ttl(host, ips, self.cache_ttl).await;
    }

    /// Store IPs with a specific TTL.
    pub async fn store_with_ttl(&self, host: &str, ips: Vec<IpAddr>, ttl: Duration) {
        let generation = self
            .list_generation
            .load(std::sync::atomic::Ordering::SeqCst);
        if !self.cache_enabled {
            return;
        }
        let entry = DnsEntry {
            ips,
            cached_at: Instant::now(),
            ttl,
            failed: false,
            generation,
        };

        let mut cache = self.cache.write().await;
        self.evict_if_needed(&mut cache).await;
        let _gen = GENERATION_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if generation
            != self
                .list_generation
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        cache.insert(host.to_string(), entry);
    }

    /// Start a background task that periodically cleans expired cache entries.
    /// Idempotent — calling multiple times only spawns one task.
    #[allow(dead_code)]
    pub fn start_cleanup_task(self: &Arc<Self>) {
        if self.cleanup_started.swap(true, Ordering::SeqCst) {
            return; // Already started
        }
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(300));
            loop {
                interval.tick().await;
                this.cleanup_cache().await;
            }
        });
    }

    /// Order addresses based on preferences (IPv4 first if preferred)
    fn order_addresses(&self, mut addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        if self.prefer_ipv4 {
            // Sort: IPv4 first, then IPv6
            addrs.sort_by(|a, b| match (a.ip(), b.ip()) {
                (IpAddr::V4(_), IpAddr::V6(_)) => std::cmp::Ordering::Less,
                (IpAddr::V6(_), IpAddr::V4(_)) => std::cmp::Ordering::Greater,
                _ => std::cmp::Ordering::Equal,
            });
        }
        addrs
    }

    /// Clear expired cache entries
    #[allow(dead_code)]
    pub async fn cleanup_cache(&self) {
        if !self.cache_enabled {
            return;
        }

        let mut cache = self.cache.write().await;
        let before = cache.len();
        let now = Instant::now();
        cache.retain(|_, entry| now.duration_since(entry.cached_at) < entry.ttl);
        let after = cache.len();

        if before != after {
            debug!("DNS cache cleanup: removed {} expired entries", before - after);
        }
    }

    /// Get cache statistics
    #[allow(dead_code)]
    pub async fn cache_stats(&self) -> (usize, usize) {
        let cache = self.cache.read().await;
        let total = cache.len();
        let expired = cache
            .values()
            .filter(|e| Instant::now().duration_since(e.cached_at) >= e.ttl)
            .count();
        (total, expired)
    }

    /// Clear the entire cache
    #[allow(dead_code)]
    pub async fn clear_cache(&self) {
        let mut cache = self.cache.write().await;
        cache.clear();
        debug!("DNS cache cleared");
    }
}

// ---------------------------------------------------------------------------
// Lightweight UDP DNS client (A-record only)
// ---------------------------------------------------------------------------

/// Does the reply's first question echo the asked name (case- and
/// root-dot-insensitive)?
fn response_question_matches(response: &[u8], domain: &str) -> bool {
    if response.len() < 12 {
        return false;
    }
    let qdcount = u16::from_be_bytes([response[4], response[5]]) as usize;
    if qdcount == 0 {
        return false;
    }
    let mut pos = 12usize;
    let mut name = String::new();
    while pos < response.len() && response[pos] != 0 {
        let len = response[pos] as usize;
        pos += 1;
        if len & 0xC0 == 0xC0 || pos + len > response.len() {
            return false; // a pointer or a truncated label is not a plain echo
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(&response[pos..pos + len]));
        pos += len;
    }
    name.eq_ignore_ascii_case(domain.trim_end_matches('.'))
}

/// Send a DNS A query via UDP to a specific nameserver and parse the response.
/// Returns the resolved IPv4 addresses and the minimum TTL from the A records.
/// Server mode passes (2 retries, 3s) to tolerate brief packet loss on
/// congested networks; restricted (custom dnsMode) mode passes
/// (0, 1.2s) — a dead physical resolver must cost well under the 5s
/// connect budget (3x3s plus backoff measured ~9.6s per dead
/// resolver, ~38s for a 4-server list).
async fn query_nameserver_udp(
    nameserver: SocketAddr,
    domain: &str,
    max_retries: usize,
    timeout: Duration,
) -> anyhow::Result<(Vec<IpAddr>, u32)> {
    let mut last_error = None;

    for attempt in 0..=max_retries {
        if attempt > 0 {
            // Brief backoff before retry: 200ms, then 500ms
            tokio::time::sleep(Duration::from_millis(200 * attempt as u64)).await;
        }

        // Bind per address family: a v6 server cannot be reached from a
        // v4-only socket (IPv6-only cellular has no v4 route at all).
        let bind_addr: SocketAddr = if nameserver.is_ipv6() {
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
        };
        let socket = match UdpSocket::bind(bind_addr).await {
            Ok(socket) => socket,
            Err(e) => {
                last_error = Some(format!("bind failed: {}", e));
                continue;
            }
        };
        // Connect, so the kernel pins the reply's source to the server
        // we asked — an unconnected socket would accept a datagram
        // from anywhere with a matching 16-bit TXID.
        if let Err(e) = socket.connect(nameserver).await {
            last_error = Some(format!("connect failed: {}", e));
            continue;
        }
        let txid = DNS_TXID.fetch_add(1, Ordering::Relaxed);
        let query = build_dns_query_packet(domain, txid);

        if let Err(e) = socket.send(&query).await {
            last_error = Some(format!("send failed: {}", e));
            continue;
        }

        let mut buf = [0u8; 512];
        match tokio::time::timeout(timeout, socket.recv(&mut buf)).await {
            Ok(Ok(len)) => {
                let response = &buf[..len];
                // The question must echo the name we asked — a stray or
                // spoofed reply with a matching TXID but a different
                // question is not an answer to our query.
                if !response_question_matches(response, domain) {
                    last_error = Some("reply question mismatch".to_string());
                    continue;
                }
                return parse_dns_a_response(response, txid);
            }
            Ok(Err(e)) => last_error = Some(format!("recv error: {}", e)),
            Err(_) => last_error = Some(format!("timeout ({:?})", timeout)),
        }
    }

    Err(anyhow::anyhow!(
        "Nameserver {} failed after {} attempts — last: {}",
        nameserver,
        max_retries + 1,
        last_error.unwrap_or_else(|| "unknown".to_string())
    ))
}

/// Build a minimal DNS A query packet in wire format.
fn build_dns_query_packet(domain: &str, txid: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(512);
    // Header
    packet.extend_from_slice(&txid.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00]); // Flags: standard query, recursion desired
    packet.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    packet.extend_from_slice(&[0x00, 0x00]); // ANCOUNT = 0
    packet.extend_from_slice(&[0x00, 0x00]); // NSCOUNT = 0
    packet.extend_from_slice(&[0x00, 0x00]); // ARCOUNT = 0

    // QNAME
    for label in domain.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0x00); // Null terminator

    // QTYPE = A (1)
    packet.extend_from_slice(&[0x00, 0x01]);
    // QCLASS = IN (1)
    packet.extend_from_slice(&[0x00, 0x01]);

    packet
}

/// Parse a DNS response and extract IPv4 addresses and the minimum TTL from A records.
pub fn parse_dns_a_response(data: &[u8], expected_txid: u16) -> anyhow::Result<(Vec<IpAddr>, u32)> {
    if data.len() < 12 {
        anyhow::bail!("DNS response too short ({} bytes)", data.len());
    }

    let txid = u16::from_be_bytes([data[0], data[1]]);
    if txid != expected_txid {
        anyhow::bail!("DNS TXID mismatch: expected {}, got {}", expected_txid, txid);
    }

    let flags = u16::from_be_bytes([data[2], data[3]]);
    let qr = (flags >> 15) & 1;
    if qr != 1 {
        anyhow::bail!("DNS response QR bit not set");
    }
    let rcode = flags & 0x0F;
    if rcode != 0 {
        anyhow::bail!("DNS response error: RCODE={}", rcode);
    }

    let qdcount = u16::from_be_bytes([data[4], data[5]]) as usize;
    let ancount = u16::from_be_bytes([data[6], data[7]]) as usize;

    let mut pos = 12usize;

    // Skip question section
    for _ in 0..qdcount {
        pos = skip_dns_name(data, pos)?;
        pos += 4; // QTYPE + QCLASS
    }

    // Parse answer records
    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;
    for _ in 0..ancount {
        pos = skip_dns_name(data, pos)?;
        if pos + 10 > data.len() {
            break;
        }
        let qtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        pos += 2; // QTYPE
        pos += 2; // QCLASS
        let ttl = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        pos += 4; // TTL
        let rdlength = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;

        if qtype == 1 && rdlength == 4 {
            // A record
            if pos + 4 <= data.len() {
                let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                    data[pos],
                    data[pos + 1],
                    data[pos + 2],
                    data[pos + 3],
                ));
                ips.push(ip);
                if ttl < min_ttl {
                    min_ttl = ttl;
                }
            }
        }
        pos += rdlength;
    }

    if ips.is_empty() {
        anyhow::bail!("No A records in DNS response");
    }

    // Cap TTL to a reasonable maximum (4 hours) to avoid stale data from misconfigured servers
    let ttl = min_ttl.min(14400);
    Ok((ips, ttl))
}

/// Skip a DNS name (labels or pointer compression) and return the position after it.
fn skip_dns_name(data: &[u8], mut pos: usize) -> anyhow::Result<usize> {
    loop {
        if pos >= data.len() {
            anyhow::bail!("Truncated DNS name");
        }
        let len = data[pos] as usize;
        if len == 0 {
            return Ok(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            // Pointer compression: 2-byte pointer
            return Ok(pos + 2);
        }
        pos += 1 + len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Maya's surviving-mutant pin (GENERATION_LOCK on either side):
    /// a store carrying a STALE lookup generation inserts nothing —
    /// on the success path and on the failure path.
    #[tokio::test]
    async fn stale_generation_store_inserts_nothing() {
        let resolver = DnsResolver::new(true, 300, 1000, true, true, vec![]);
        let gen0 = resolver
            .list_generation
            .load(std::sync::atomic::Ordering::SeqCst);
        // The list changes mid-lookup: generation bumps.
        resolver.restrict_to_dns_servers(vec!["9.9.9.9:53".parse().unwrap()]);
        let stale = gen0;
        resolver
            .store_ips_gen(
                "stale.example.com",
                vec![IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9))],
                None,
                stale,
            )
            .await;
        assert!(
            resolver.get_remaining_ttl("stale.example.com").await.is_none(),
            "a stale positive store is dropped"
        );
        resolver.store_failure_gen("stale.example.com", stale).await;
        assert!(
            resolver.get_remaining_ttl("stale.example.com").await.is_none(),
            "a stale failure store is dropped"
        );
        // Control: the current generation stores fine.
        let gen1 = resolver
            .list_generation
            .load(std::sync::atomic::Ordering::SeqCst);
        resolver
            .store_ips_gen(
                "fresh.example.com",
                vec![IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 10))],
                None,
                gen1,
            )
            .await;
        assert!(
            resolver.get_remaining_ttl("fresh.example.com").await.is_some(),
            "a current-generation store lands"
        );
    }

    #[tokio::test]
    async fn test_dns_resolution() {
        let resolver = DnsResolver::new(true, 300, 1000, true, true, vec![]);
        let addrs = resolver.resolve("cloudflare.com", 443).await;
        assert!(addrs.is_ok());
        assert!(!addrs.unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_ipv4_preference() {
        let resolver = DnsResolver::new(true, 300, 1000, true, true, vec![]);
        let addrs = resolver.resolve("cloudflare.com", 443).await.unwrap();

        // Check that IPv4 addresses come before IPv6
        let mut saw_ipv6 = false;
        for addr in &addrs {
            match addr.ip() {
                IpAddr::V4(_) => {
                    if saw_ipv6 {
                        panic!("IPv4 address found after IPv6 address");
                    }
                }
                IpAddr::V6(_) => {
                    saw_ipv6 = true;
                }
            }
        }
    }

    /// A lookup that starts before a list change must not cache its
    /// outcome under the new generation: the old network's resolver
    /// fails, the list changes mid-flight, and the finished lookup's
    /// failure is dropped — the new network gets a fresh attempt, not
    /// 30 s of SERVFAIL.
    #[tokio::test]
    async fn test_lookup_from_old_generation_stores_nothing() {
        // A resolver that takes 400ms to reply (mid-flight list change
        // is guaranteed).
        let delay_ns = {
            let listener = std::sync::Arc::new(
                tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                    .await
                    .unwrap(),
            );
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((len, from)) = listener.recv_from(&mut buf).await {
                    let req = buf[..len].to_vec();
                    let listener2 = listener.clone();
                    tokio::spawn(async move {
                        // Delay beyond the update window, then reply
                        // with a minimal SERVFAIL-shaped response.
                        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                        if len >= 2 {
                            let mut resp = req.clone();
                            resp[2] = 0x81; // QR | RD
                            resp[3] = 0x82; // RA | SERVFAIL
                            let _ = listener2.send_to(&resp, from).await;
                        }
                    });
                }
            });
            addr
        };
        let resolver = DnsResolver::new(true, 300, 1000, true, true, vec![]);
        resolver.restrict_to_dns_servers(vec![delay_ns]);
        let start_gen = resolver
            .list_generation
            .load(std::sync::atomic::Ordering::SeqCst);
        // Run the lookup concurrently with the mid-flight list change.
        let (lookup, _) = tokio::join!(resolver.resolve("midflight.example.com", 443), async {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            resolver.restrict_to_dns_servers(vec![delay_ns]);
        });
        let new_gen = resolver
            .list_generation
            .load(std::sync::atomic::Ordering::SeqCst);
        assert!(new_gen > start_gen, "the list change bumps the generation");
        let _ = lookup;
        // The old-generation store was dropped: the cache must not
        // hold this name.
        let cache = resolver.cache.read().await;
        assert!(
            cache.get("midflight.example.com").is_none(),
            "an old-generation lookup stores nothing under the new list"
        );
    }

    /// The restricted-mode budget is a TOTAL cap: each attempt only
    /// gets the remaining time, so 4 dead resolvers cannot exceed
    /// 2.5s in total.
    #[tokio::test]
    async fn test_restricted_total_cap_with_dead_resolvers() {
        let resolver = DnsResolver::new(true, 300, 1000, true, true, vec![]);
        // Four dead resolvers (silent local sockets kept alive).
        let dead: Vec<std::net::SocketAddr> = (0..4)
            .map(|_| {
                let sock = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
                let addr = sock.local_addr().unwrap();
                std::mem::forget(sock);
                addr
            })
            .collect();
        resolver.restrict_to_dns_servers(dead);
        let t0 = std::time::Instant::now();
        let result = resolver.resolve("deadcap.example.com", 443).await;
        assert!(result.is_err());
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(2600),
            "4 dead resolvers must fit the 2.5s total budget, took {:?}",
            t0.elapsed()
        );
    }

    /// A cached negative from the old list never suppresses a query
    /// after the list changes: fail against a dead resolver, swap to
    /// a live one, and the next resolve succeeds at once.
    #[tokio::test]
    async fn test_negative_cache_does_not_outlive_list_change() {
        let dead = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let dead_addr = dead.local_addr().unwrap();
        std::mem::forget(dead);
        let resolver = DnsResolver::new(true, 300, 1000, true, true, vec![]);
        resolver.restrict_to_dns_servers(vec![dead_addr]);
        assert!(resolver.resolve("swap.example.com", 443).await.is_err());

        // A live fake nameserver answers the next lookup.
        let live = std::sync::Arc::new(
            tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap(),
        );
        let live_addr = live.local_addr().unwrap();
        let responder = live.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, from)) = responder.recv_from(&mut buf).await {
                // Minimal valid A answer: copy the header, QR|RA, one
                // answer appended as a pointer name + fixed fields.
                let mut resp = buf[..len].to_vec();
                resp[2] = 0x81;
                resp[3] = 0x80;
                resp[6] = 0;
                resp[7] = 1;
                resp.extend_from_slice(&[
                    0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 7,
                ]);
                let _ = responder.send_to(&resp, from).await;
            }
        });
        resolver.restrict_to_dns_servers(vec![live_addr]);
        let t0 = std::time::Instant::now();
        let addrs = resolver.resolve("swap.example.com", 443).await;
        assert!(
            addrs.is_ok(),
            "the new list answers immediately, no negative-cache wait"
        );
        assert!(t0.elapsed() < std::time::Duration::from_secs(2));
    }

    /// A positive answer stored while a list change waits on the cache
    /// lock is dropped: the old network's answer must not enter the
    /// cache under the new generation.
    #[tokio::test]
    async fn test_old_generation_positive_store_dropped() {
        let resolver = DnsResolver::new(true, 300, 1000, true, true, vec![]);
        // Occupy the cache write lock so the store below waits.
        let hold = resolver.cache.write().await;
        let start_gen = resolver
            .list_generation
            .load(std::sync::atomic::Ordering::SeqCst);
        // The store waits on the lock while the list changes.
        let ((), ()) = tokio::join!(
            async {
                resolver
                    .store_ips_gen(
                        "late.example.com",
                        vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                            198, 51, 100, 77,
                        ))],
                        None,
                        start_gen,
                    )
                    .await;
            },
            async {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                resolver.restrict_to_dns_servers(vec![]);
                drop(hold);
            }
        );
        let cache = resolver.cache.read().await;
        assert!(
            cache.get("late.example.com").is_none(),
            "a store that waited across a list change is dropped"
        );
    }

    /// A healthy 150ms resolver behind two dead ones still answers,
    /// and the whole pass stays inside the 2.5s total budget.
    #[tokio::test]
    async fn test_healthy_resolver_behind_dead_ones_is_not_starved() {
        use std::net::Ipv4Addr;
        // Two dead endpoints (bound, then forgotten: black holes).
        let mut nameservers = Vec::new();
        for _ in 0..2 {
            let sock = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            nameservers.push(sock.local_addr().unwrap());
            std::mem::forget(sock);
        }
        // The third answers after 150ms.
        let live = std::sync::Arc::new(
            tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap(),
        );
        let live_addr = live.local_addr().unwrap();
        nameservers.push(live_addr);
        let responder = live.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, from)) = responder.recv_from(&mut buf).await {
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                let mut resp = buf[..len].to_vec();
                resp[2] = 0x81;
                resp[3] = 0x80;
                resp[6] = 0;
                resp[7] = 1;
                resp.extend_from_slice(&[
                    0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 9,
                ]);
                let _ = responder.send_to(&resp, from).await;
            }
        });
        let resolver = DnsResolver::new(true, 300, 1000, true, true, vec![]);
        resolver.restrict_to_dns_servers(nameservers);
        let t0 = std::time::Instant::now();
        let addrs = resolver.resolve("healthy.example.com", 443).await;
        assert!(
            addrs.is_ok(),
            "the healthy resolver answers within its floored budget"
        );
        assert!(
            t0.elapsed() <= std::time::Duration::from_millis(2600),
            "the total stays inside the 2.5s budget, took {:?}",
            t0.elapsed()
        );
    }

    /// A resolved name is cached: the second resolve is served from
    /// the cache and the nameserver sees exactly one query.
    #[tokio::test]
    async fn test_resolve_caches_positive_answer() {
        use std::sync::atomic::{AtomicUsize, Ordering as AOrd};
        let live = std::sync::Arc::new(
            tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap(),
        );
        let live_addr = live.local_addr().unwrap();
        let queries = std::sync::Arc::new(AtomicUsize::new(0));
        let responder = live.clone();
        let counter = queries.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, from)) = responder.recv_from(&mut buf).await {
                counter.fetch_add(1, AOrd::SeqCst);
                let mut resp = buf[..len].to_vec();
                resp[2] = 0x81;
                resp[3] = 0x80;
                resp[6] = 0;
                resp[7] = 1;
                resp.extend_from_slice(&[
                    0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 11,
                ]);
                let _ = responder.send_to(&resp, from).await;
            }
        });
        let resolver = DnsResolver::new(true, 300, 1000, true, true, vec![live_addr]);
        let first = resolver.resolve("cached.example.com", 443).await;
        assert!(first.is_ok());
        let second = resolver.resolve("cached.example.com", 443).await;
        assert!(second.is_ok());
        assert_eq!(
            queries.load(AOrd::SeqCst),
            1,
            "the second resolve is a cache hit"
        );
        let cache = resolver.cache.read().await;
        assert!(cache.get("cached.example.com").is_some());
    }
}
