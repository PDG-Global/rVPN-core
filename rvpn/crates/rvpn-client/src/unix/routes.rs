//! Fail-closed route + DNS setup for macOS and Linux TUN mode, with crash
//! recovery. See `unix/mod.rs` for the rules this implements.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

/// The two IPv4 covering routes: the whole v4 space without touching the
/// physical default route (so restoring is just "delete our routes").
pub const V4_COVERING: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
/// Same for IPv6. When the server assigns no v6 lease these still go in:
/// v6 traffic must blackhole, never leak direct.
pub const V6_COVERING: [&str; 2] = ["::/1", "8000::/1"];

/// Fixed probe addresses for the post-install leak verify and the watchdog
/// (a well-known v4 and v6 test address; they only need to ROUTE, not
/// answer).
pub const PROBE_V4: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
pub const PROBE_V6: IpAddr = IpAddr::V6(std::net::Ipv6Addr::new(
    0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111,
));

/// Everything needed to set up tunnel routing on unix.
pub struct RouteConfig {
    /// Every address the relay host resolves to (all A and AAAA records),
    /// plus failover/extra server addresses — each needs a host route via
    /// the original gateway, or a reconnect to a different IP loops into
    /// the tunnel.
    pub relay_addrs: Vec<IpAddr>,
    /// The tun device name (e.g. "utun5", "tun0").
    pub tun_name: String,
    /// DNS server addresses reachable inside the tunnel.
    pub dns_servers: Vec<IpAddr>,
    /// True when the server assigned an IPv6 lease. When false the v6
    /// covering routes still go in (blackhole, fail closed).
    pub has_v6_lease: bool,
}

/// Platform operations, so tests inject a mock instead of touching the
/// system. The real implementations shell out with argv lists.
pub trait NetOps {
    /// The current default gateway and its interface (for relay host routes).
    fn default_gateway(&self) -> Result<Gateway>;
    /// Add/remove a host route to `relay` via `gw`.
    fn add_host_route(&self, relay: IpAddr, gw: &Gateway) -> Result<()>;
    fn del_host_route(&self, relay: IpAddr) -> Result<()>;
    /// Add/remove the covering routes via the tun device. v6 routes are
    /// blackholed (rejected) when `v6_blackhole` is set.
    fn add_covering_route(&self, prefix: &str, tun_name: &str, v6_blackhole: bool) -> Result<()>;
    fn del_covering_route(&self, prefix: &str) -> Result<()>;
    /// Snapshot the current DNS configuration (per service/link), then point
    /// DNS at the tunnel servers. Fails (and aborts the connect) when DNS
    /// cannot be set — never run routes-in-DNS-leaking.
    fn capture_dns(&self) -> Result<DnsBackup>;
    fn set_dns(&self, servers: &[IpAddr]) -> Result<()>;
    /// Restore from the snapshot, but only where the current value is still
    /// the one we set; user changes meanwhile are left alone and logged.
    fn restore_dns(&self, backup: &DnsBackup, still_ours: &[IpAddr]) -> Result<()>;

    /// Post-install leak verify: true when `addr` resolves via `tun_name`.
    /// Used right after apply (test addresses must resolve via the tun, the
    /// relay addresses must NOT) and by the watchdog.
    fn resolves_via_tun(&self, addr: IpAddr, tun_name: &str) -> Result<bool>;

    /// True when the current DNS configuration is still exactly what we set
    /// (per service/link). A drifted value means macOS/Linux re-pointed DNS
    /// (e.g. network-service change) and the watchdog reapplies.
    fn dns_matches(&self, expected: &[IpAddr]) -> Result<bool>;
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Gateway {
    pub ip: IpAddr,
    pub iface: String,
}

/// Per-service/link DNS snapshot. `original == None` means "DHCP/empty" and
/// restores by clearing rather than writing a value back.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DnsEntry {
    /// macOS: the network service name. Linux: the link name.
    pub scope: String,
    pub original: Option<Vec<IpAddr>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DnsBackup {
    pub entries: Vec<DnsEntry>,
}

/// Persisted crash-recovery state. Strict parse; unknown fields are an
/// error (a tampered or future-version file must fail loudly, not half-
/// restore).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub version: u32,
    pub pid: u32,
    pub relay_addrs: Vec<IpAddr>,
    pub tun_name: String,
    pub gateway: Gateway,
    pub dns_backup: DnsBackup,
    /// The DNS servers we set — restore only where these are still current.
    pub dns_we_set: Vec<IpAddr>,
    /// Covering-route prefixes actually installed (a crash mid-apply
    /// restores only what got in).
    pub covering_installed: Vec<String>,
    /// Relay addresses whose host route was installed.
    pub host_routes_installed: Vec<IpAddr>,
    /// Whether the session has an IPv6 lease (v6 probes expect the tun only
    /// then; without it the v6 covering routes are blackholes).
    #[serde(default)]
    pub has_v6_lease: bool,
}

const STATE_VERSION: u32 = 1;

/// RAII guard: Drop restores routes and DNS from the recorded state.
pub struct RouteGuard<O: NetOps> {
    ops: O,
    state_path: PathBuf,
    state: State,
}

impl<O: NetOps> RouteGuard<O> {
    /// Restore everything we installed, best effort, then remove the state
    /// file. Logs and continues on individual failures — a partial restore
    /// beats a crash mid-Drop.
    fn restore(&mut self) {
        if let Err(e) = self
            .ops
            .restore_dns(&self.state.dns_backup, &self.state.dns_we_set)
        {
            tracing::warn!("DNS restore incomplete: {:#}", e);
        }
        for prefix in self.state.covering_installed.clone() {
            if let Err(e) = self.ops.del_covering_route(&prefix) {
                tracing::warn!("failed to delete covering route {}: {:#}", prefix, e);
            }
        }
        for relay in self.state.host_routes_installed.clone() {
            if let Err(e) = self.ops.del_host_route(relay) {
                tracing::warn!("failed to delete host route {}: {:#}", relay, e);
            }
        }
        let _ = std::fs::remove_file(&self.state_path);
    }

    /// The tun device name this guard holds (reconnect same-name fast
    /// path: if a reconnect comes up on the same interface, the routes are
    /// still correct and nothing is reapplied).
    pub fn tun_name(&self) -> &str {
        &self.state.tun_name
    }

    /// Fail-closed reconnect handoff: keep DNS pointed at the tunnel (a
    /// restore here would leak queries to the physical interface between
    /// attempts), remove the stale routes (they reference the old, now
    /// closed tun device) and the state file, and defuse the Drop. The
    /// caller immediately applies fresh routes + DNS for the new device,
    /// so there is no unprotected window for traffic either: the covering
    /// routes are gone only while the tun device itself is closed and
    /// nothing can flow.
    pub fn replace_for_reconnect(mut self) {
        for prefix in self.state.covering_installed.clone() {
            if let Err(e) = self.ops.del_covering_route(&prefix) {
                tracing::warn!(
                    "reconnect: failed to delete stale covering route {}: {:#}",
                    prefix,
                    e
                );
            }
        }
        for relay in self.state.host_routes_installed.clone() {
            if let Err(e) = self.ops.del_host_route(relay) {
                tracing::warn!(
                    "reconnect: failed to delete stale host route {}: {:#}",
                    relay,
                    e
                );
            }
        }
        let _ = std::fs::remove_file(&self.state_path);
        std::mem::forget(self);
    }
}

impl<O: NetOps> Drop for RouteGuard<O> {
    fn drop(&mut self) {
        self.restore();
    }
}

/// State file location: survives reboots because DNS settings do.
/// macOS: /var/db/rvpn/. Linux: /run is fine (resolvectl is runtime state).
pub fn state_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/var/db/rvpn/tun-state.json")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/run/rvpn/tun-state.json")
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        PathBuf::from("rvpn-tun-state.json")
    }
}

/// Write the state file safely: root-only directory, O_NOFOLLOW + O_EXCL
/// on a temp name, then rename into place.
fn write_state(path: &Path, state: &State) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("create state dir {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("chmod 0700 {}", dir.display()))?;
        }
    }
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(state)?;
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .with_context(|| format!("create state file {}", tmp.display()))?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
    }
    // Retry the rename target's temp file once if a stale one exists.
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("rename state file to {}", path.display()));
    }
    Ok(())
}

/// Read and strictly validate the state file. Refuses files not owned by
/// root or writable by group/other, and symlinks. `allow_non_root_owner`
/// exists for tests only (they run unprivileged).
fn read_state(path: &Path, allow_non_root_owner: bool) -> Result<State> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("stat state file {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("state file {} is a symlink — refusing", path.display());
    }
    if meta.uid() != 0 && !allow_non_root_owner {
        bail!(
            "state file {} is not owned by root (uid {}) — refusing",
            path.display(),
            meta.uid()
        );
    }
    if meta.mode() & 0o022 != 0 {
        bail!(
            "state file {} is group/other-writable ({:o}) — refusing",
            path.display(),
            meta.mode() & 0o777
        );
    }
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read state file {}", path.display()))?;
    let state: State = serde_json::from_str(&text)
        .with_context(|| format!("parse state file {} strictly", path.display()))?;
    if state.version != STATE_VERSION {
        bail!(
            "state file version {} != {} — refusing",
            state.version,
            STATE_VERSION
        );
    }
    Ok(state)
}

/// Crash recovery: if a state file exists, restore from it (best effort)
/// and remove it. Called on startup before applying fresh routes.
/// Crash-restore from the state file. `make_ops` builds the platform ops
/// from the persisted state (Linux needs the recorded tun name to revert
/// the per-link DNS; macOS ignores it).
pub fn restore_from_state_file<O: NetOps>(state_path: &Path, make_ops: impl Fn(&State) -> O) {
    restore_from_state_file_inner(state_path, make_ops, false)
}

fn restore_from_state_file_inner<O: NetOps>(
    state_path: &Path,
    make_ops: impl Fn(&State) -> O,
    test_mode: bool,
) {
    let state = match read_state(state_path, test_mode) {
        Ok(s) => s,
        Err(e) => {
            // A missing file is the common case (clean exit removed it).
            if state_path.exists() {
                tracing::warn!(
                    "refusing to restore from invalid state file {}: {:#}",
                    state_path.display(),
                    e
                );
            }
            return;
        }
    };
    let ops = make_ops(&state);
    tracing::info!(
        "restoring routes/DNS from a previous crashed session ({})",
        state_path.display()
    );
    if let Err(e) = ops.restore_dns(&state.dns_backup, &state.dns_we_set) {
        tracing::warn!("crash DNS restore incomplete: {:#}", e);
    }
    for prefix in &state.covering_installed {
        if let Err(e) = ops.del_covering_route(prefix) {
            tracing::warn!("crash restore: failed to delete {}: {:#}", prefix, e);
        }
    }
    for relay in &state.host_routes_installed {
        if let Err(e) = ops.del_host_route(*relay) {
            tracing::warn!(
                "crash restore: failed to delete host route {}: {:#}",
                relay,
                e
            );
        }
    }
    let _ = std::fs::remove_file(state_path);
}

/// Apply fail-closed routes + DNS. On any failure, everything already
/// installed is rolled back and the error propagates (no connect).
pub fn apply_with_ops<O: NetOps>(
    cfg: RouteConfig,
    state_path: &Path,
    ops: O,
) -> Result<RouteGuard<O>> {
    if cfg.relay_addrs.is_empty() {
        bail!("no relay addresses to route around the tunnel");
    }
    if cfg.dns_servers.is_empty() {
        bail!("no tunnel DNS servers — refusing to connect with DNS unset");
    }

    let gateway = ops.default_gateway().context("read default gateway")?;
    let mut state = State {
        version: STATE_VERSION,
        pid: std::process::id(),
        relay_addrs: cfg.relay_addrs.clone(),
        tun_name: cfg.tun_name.clone(),
        gateway: gateway.clone(),
        dns_backup: DnsBackup::default(),
        dns_we_set: cfg.dns_servers.clone(),
        covering_installed: Vec::new(),
        host_routes_installed: Vec::new(),
        has_v6_lease: cfg.has_v6_lease,
    };

    // Host routes first: the relay must escape the tunnel before the
    // covering routes go in.
    for relay in &cfg.relay_addrs {
        match ops.add_host_route(*relay, &gateway) {
            Ok(()) => state.host_routes_installed.push(*relay),
            Err(e) => {
                rollback(&ops, &state);
                return Err(e).with_context(|| format!("add host route to {}", relay));
            }
        }
    }

    for prefix in V4_COVERING.iter().chain(V6_COVERING.iter()) {
        let is_v6 = prefix.contains(':');
        let blackhole = is_v6 && !cfg.has_v6_lease;
        match ops.add_covering_route(prefix, &cfg.tun_name, blackhole) {
            Ok(()) => state.covering_installed.push(prefix.to_string()),
            Err(e) => {
                rollback(&ops, &state);
                return Err(e).with_context(|| format!("add covering route {}", prefix));
            }
        }
    }

    // DNS last: capture the previous config, then point at the tunnel.
    // Failing here refuses the connect (and rolls back the routes).
    match ops.capture_dns() {
        Ok(backup) => state.dns_backup = backup,
        Err(e) => {
            rollback(&ops, &state);
            return Err(e).context("capture DNS configuration");
        }
    }
    if let Err(e) = ops.set_dns(&cfg.dns_servers) {
        let _ = ops.restore_dns(&state.dns_backup, &state.dns_we_set);
        rollback(&ops, &state);
        return Err(e).context("set tunnel DNS — refusing to connect (fail closed)");
    }

    write_state(state_path, &state)?;

    // Post-install leak verify: the test addresses must resolve via the
    // tun, and every relay address must NOT (it must still escape via the
    // original gateway). A mismatch means the covering/host routes did not
    // land the way the state says — roll back and refuse the connect.
    let mut probes: Vec<(IpAddr, bool)> = vec![(PROBE_V4, true)];
    if cfg.has_v6_lease {
        probes.push((PROBE_V6, true));
    }
    for relay in &cfg.relay_addrs {
        probes.push((*relay, false));
    }
    for (addr, expect_tun) in probes {
        match ops.resolves_via_tun(addr, &cfg.tun_name) {
            Ok(via) if via == expect_tun => {}
            Ok(via) => {
                rollback(&ops, &state);
                let _ = std::fs::remove_file(state_path);
                bail!(
                    "leak verify failed: {} resolves via {}, expected {} — refusing to connect",
                    addr,
                    if via {
                        "the tunnel"
                    } else {
                        "the physical interface"
                    },
                    if expect_tun {
                        "the tunnel"
                    } else {
                        "the physical interface"
                    },
                );
            }
            Err(e) => {
                rollback(&ops, &state);
                let _ = std::fs::remove_file(state_path);
                return Err(e).with_context(|| format!("leak verify probe for {}", addr));
            }
        }
    }

    Ok(RouteGuard {
        ops,
        state_path: state_path.to_path_buf(),
        state,
    })
}

/// DNS watchdog state handed to the async watchdog loop (a copy — the guard
/// owns the ops; the watchdog gets its own ops instance).
#[derive(Debug, Clone)]
pub struct WatchdogSnapshot {
    pub tun_name: String,
    pub dns_we_set: Vec<IpAddr>,
    /// Relay addresses must keep resolving via the physical interface.
    pub relay_addrs: Vec<IpAddr>,
    pub has_v6_lease: bool,
}

impl<O: NetOps> RouteGuard<O> {
    /// Snapshot for the watchdog (DNS drift reapply + leak re-verify).
    pub fn watchdog_snapshot(&self) -> WatchdogSnapshot {
        WatchdogSnapshot {
            tun_name: self.state.tun_name.clone(),
            dns_we_set: self.state.dns_we_set.clone(),
            relay_addrs: self.state.relay_addrs.clone(),
            has_v6_lease: self.state.has_v6_lease,
        }
    }
}

/// Every 2s: if DNS drifted off our servers (macOS network-service change,
/// resolvectl overwrite), reapply. If a probe or relay address no longer
/// resolves as expected, report LOUDLY and keep polling — never end the
/// run: ending it would restore the original routes and DNS, and whatever
/// caused the drift (another VPN, a network change, something hostile)
/// would finish with the user's traffic leaving unprotected. Fail closed
/// instead: covering routes and tunnel DNS are HELD (blocking), and the
/// state is restored only when the user stops the VPN. The loop never
/// returns; the select! arm on it exists only for API symmetry with the
/// Windows watchdog. NOTE: the Windows watchdog's drift-to-disconnect
/// behaviour has this same fail-open gap — flagged for a follow-up.
pub async fn watchdog<O: NetOps>(snapshot: WatchdogSnapshot, ops: O) -> anyhow::Result<()> {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
    let mut drift_reported = false;
    loop {
        interval.tick().await;
        match ops.dns_matches(&snapshot.dns_we_set) {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!("DNS drifted off the tunnel servers; reapplying");
                if let Err(e) = ops.set_dns(&snapshot.dns_we_set) {
                    tracing::error!("watchdog DNS reapply failed: {:#}", e);
                }
            }
            Err(e) => {
                tracing::warn!("watchdog DNS check failed: {:#}", e);
            }
        }
        let mut probes: Vec<(IpAddr, bool)> = vec![(PROBE_V4, true)];
        if snapshot.has_v6_lease {
            probes.push((PROBE_V6, true));
        }
        for relay in &snapshot.relay_addrs {
            probes.push((*relay, false));
        }
        let mut drifted = false;
        for (addr, expect_tun) in probes {
            match ops.resolves_via_tun(addr, &snapshot.tun_name) {
                Ok(via) if via == expect_tun => {}
                Ok(_) => {
                    drifted = true;
                }
                Err(e) => {
                    tracing::warn!("watchdog probe for {} failed: {:#}", addr, e);
                }
            }
        }
        if drifted && !drift_reported {
            drift_reported = true;
            tracing::error!(
                "watchdog: route drift detected — a probe or relay address no longer \
                 resolves as expected. The covering routes and tunnel DNS are HELD in \
                 place (fail closed: traffic is blocked, not leaked). Restore happens \
                 only when the VPN is stopped."
            );
        }
        if !drifted {
            drift_reported = false;
        }
    }
}

fn rollback<O: NetOps>(ops: &O, state: &State) {
    // DNS first when it was captured: a refused connect must never leave
    // the system pointed at tunnel servers (that is a leak in the other
    // direction — and breaks resolution once the routes are gone).
    // An empty backup (failure before capture) makes restore a no-op.
    if !state.dns_backup.entries.is_empty() {
        let _ = ops.restore_dns(&state.dns_backup, &state.dns_we_set);
    }
    for prefix in &state.covering_installed {
        let _ = ops.del_covering_route(prefix);
    }
    for relay in &state.host_routes_installed {
        let _ = ops.del_host_route(*relay);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Records every op in order; can be armed to fail a specific op.
    #[derive(Clone)]
    struct MockOps {
        log: Arc<Mutex<Vec<String>>>,
        fail_on: Arc<Mutex<Option<String>>>,
        gateway: Gateway,
        /// When set, resolves_via_tun returns this for every address
        /// (drives the leak-verify failure tests).
        probe_via: Arc<Mutex<Option<bool>>>,
        dns_drifted: Arc<Mutex<bool>>,
    }

    impl MockOps {
        fn new() -> Self {
            Self {
                log: Arc::new(Mutex::new(Vec::new())),
                fail_on: Arc::new(Mutex::new(None)),
                probe_via: Arc::new(Mutex::new(None)),
                dns_drifted: Arc::new(Mutex::new(false)),
                gateway: Gateway {
                    ip: IpAddr::from([192, 168, 1, 1]),
                    iface: "en0".into(),
                },
            }
        }
        fn record(&self, entry: &str) -> Result<()> {
            self.log.lock().unwrap().push(entry.to_string());
            if self.fail_on.lock().unwrap().as_deref() == Some(entry.split(' ').next().unwrap()) {
                return Err(anyhow!("mock failure on {}", entry));
            }
            Ok(())
        }
        fn entries(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
        fn fail_next_op_named(&self, name: &str) {
            *self.fail_on.lock().unwrap() = Some(name.to_string());
        }
    }

    impl NetOps for MockOps {
        fn default_gateway(&self) -> Result<Gateway> {
            self.record("gateway")?;
            Ok(self.gateway.clone())
        }
        fn add_host_route(&self, relay: IpAddr, _: &Gateway) -> Result<()> {
            self.record(&format!("add_host {}", relay))
        }
        fn del_host_route(&self, relay: IpAddr) -> Result<()> {
            self.record(&format!("del_host {}", relay))
        }
        fn add_covering_route(&self, prefix: &str, _: &str, blackhole: bool) -> Result<()> {
            self.record(&format!(
                "add_cover {}{}",
                prefix,
                if blackhole { " blackhole" } else { "" }
            ))
        }
        fn del_covering_route(&self, prefix: &str) -> Result<()> {
            self.record(&format!("del_cover {}", prefix))
        }
        fn capture_dns(&self) -> Result<DnsBackup> {
            self.record("capture_dns")?;
            Ok(DnsBackup {
                entries: vec![DnsEntry {
                    scope: "Wi-Fi".into(),
                    original: None,
                }],
            })
        }
        fn set_dns(&self, servers: &[IpAddr]) -> Result<()> {
            self.record(&format!("set_dns {:?}", servers))
        }
        fn restore_dns(&self, _: &DnsBackup, _: &[IpAddr]) -> Result<()> {
            self.record("restore_dns")
        }
        fn resolves_via_tun(&self, addr: IpAddr, _tun_name: &str) -> Result<bool> {
            self.log.lock().unwrap().push(format!("probe {}", addr));
            if let Some(v) = *self.probe_via.lock().unwrap() {
                return Ok(v);
            }
            // Default: the fixed probe addresses resolve via the tun, relay
            // addresses do not.
            Ok(addr == PROBE_V4 || addr == PROBE_V6)
        }

        fn dns_matches(&self, _expected: &[IpAddr]) -> Result<bool> {
            Ok(!*self.dns_drifted.lock().unwrap())
        }
    }

    fn cfg() -> RouteConfig {
        RouteConfig {
            relay_addrs: vec![IpAddr::from([203, 0, 113, 7])],
            tun_name: "utun5".into(),
            dns_servers: vec![IpAddr::from([10, 200, 0, 1])],
            has_v6_lease: false,
        }
    }

    #[test]
    fn apply_installs_host_routes_then_covering_then_dns() {
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let guard = apply_with_ops(cfg(), &state, ops.clone()).expect("apply");
        let got = ops.entries();
        // Host route BEFORE any covering route; DNS captured before set.
        let host = got
            .iter()
            .position(|e| e == "add_host 203.0.113.7")
            .unwrap();
        let cover0 = got.iter().position(|e| e == "add_cover 0.0.0.0/1").unwrap();
        let capture = got.iter().position(|e| e == "capture_dns").unwrap();
        let set = got.iter().position(|e| e.starts_with("set_dns")).unwrap();
        assert!(host < cover0, "{:?}", got);
        assert!(capture < set, "{:?}", got);
        // No v6 lease: v6 covering routes are blackholed.
        assert!(
            got.contains(&"add_cover ::/1 blackhole".to_string()),
            "{:?}",
            got
        );
        assert!(
            got.contains(&"add_cover 8000::/1 blackhole".to_string()),
            "{:?}",
            got
        );
        assert!(state.exists(), "state file written");
        drop(guard);
        let got = ops.entries();
        assert!(got.contains(&"restore_dns".to_string()), "{:?}", got);
        assert!(
            got.contains(&"del_cover 0.0.0.0/1".to_string()),
            "{:?}",
            got
        );
        assert!(
            got.contains(&"del_host 203.0.113.7".to_string()),
            "{:?}",
            got
        );
        assert!(!state.exists(), "state file removed on clean restore");
    }

    #[test]
    fn replace_for_reconnect_keeps_dns_and_clears_routes() {
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let guard = apply_with_ops(cfg(), &state, ops.clone()).expect("apply");
        assert!(state.exists());
        guard.replace_for_reconnect();
        let got = ops.entries();
        // DNS untouched (fail closed between attempts)…
        assert!(
            !got.contains(&"restore_dns".to_string()),
            "DNS must not be restored between reconnects: {:?}",
            got
        );
        // …routes and the state file cleared so the fresh apply is clean.
        assert!(
            got.contains(&"del_cover 0.0.0.0/1".to_string()),
            "{:?}",
            got
        );
        assert!(
            got.contains(&"del_host 203.0.113.7".to_string()),
            "{:?}",
            got
        );
        assert!(!state.exists(), "state file removed for the fresh apply");
        // And no Drop restore afterwards (the guard was defused).
        let count = got.len();
        drop(got);
        assert_eq!(ops.entries().len(), count, "no post-handoff restore");
    }

    #[test]
    fn leak_verify_probe_mismatch_rolls_back() {
        let ops = MockOps::new();
        *ops.probe_via.lock().unwrap() = Some(false); // nothing resolves via the tun
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let err = match apply_with_ops(cfg(), &state, ops.clone()) {
            Ok(_) => panic!("apply must refuse"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("leak verify failed"), "{err}");
        // Rolled back: DNS restored, routes deleted.
        let got = ops.entries();
        assert!(got.contains(&"restore_dns".to_string()), "{:?}", got);
        assert!(
            got.contains(&"del_cover 0.0.0.0/1".to_string()),
            "{:?}",
            got
        );
        assert!(
            got.contains(&"del_host 203.0.113.7".to_string()),
            "{:?}",
            got
        );
        assert!(!state.exists(), "no state file left behind");
    }

    #[test]
    fn leak_verify_relay_via_tun_rolls_back() {
        let ops = MockOps::new();
        *ops.probe_via.lock().unwrap() = Some(true); // EVERYTHING resolves via the tun
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let err = match apply_with_ops(cfg(), &state, ops.clone()) {
            Ok(_) => panic!("apply must refuse"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("leak verify failed"), "{err}");
        let got = ops.entries();
        assert!(got.contains(&"restore_dns".to_string()), "{:?}", got);
    }

    #[test]
    fn crash_mid_apply_restores_on_next_start() {
        // Simulate a crash: apply half, write a state file describing the
        // half, drop nothing (process died), then run crash recovery.
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let crashed = State {
            version: STATE_VERSION,
            pid: 424242,
            relay_addrs: vec![IpAddr::from([203, 0, 113, 7])],
            tun_name: "utun5".into(),
            gateway: Gateway {
                ip: IpAddr::from([192, 168, 1, 1]),
                iface: "en0".into(),
            },
            dns_backup: DnsBackup {
                entries: vec![DnsEntry {
                    scope: "Wi-Fi".into(),
                    original: None,
                }],
            },
            dns_we_set: vec![IpAddr::from([10, 200, 0, 1])],
            covering_installed: vec!["0.0.0.0/1".into()],
            host_routes_installed: vec![IpAddr::from([203, 0, 113, 7])],
            has_v6_lease: false,
        };
        write_state(&state_path, &crashed).unwrap();
        restore_from_state_file_inner(&state_path, |_| ops.clone(), true);
        let got = ops.entries();
        assert!(got.contains(&"restore_dns".to_string()), "{:?}", got);
        assert!(
            got.contains(&"del_cover 0.0.0.0/1".to_string()),
            "{:?}",
            got
        );
        assert!(
            got.contains(&"del_host 203.0.113.7".to_string()),
            "{:?}",
            got
        );
        assert!(!state_path.exists());
    }

    #[test]
    fn tampered_state_file_is_refused() {
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        // Unknown field → strict parse failure.
        std::fs::write(&state_path, br#"{"version":1,"evil":true}"#).unwrap();
        // Make it root-owned-looking impossible here (tests run unprivileged),
        // so this test exercises the parse path only.
        restore_from_state_file_inner(&state_path, |_| ops.clone(), true);
        assert!(ops.entries().is_empty(), "no restores from a bad file");
        assert!(
            state_path.exists(),
            "bad file left in place (loud, not half-restored)"
        );
    }

    #[test]
    fn group_writable_state_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let crashed = State {
            version: STATE_VERSION,
            pid: 424242,
            relay_addrs: vec![],
            tun_name: "utun5".into(),
            gateway: Gateway {
                ip: IpAddr::from([192, 168, 1, 1]),
                iface: "en0".into(),
            },
            dns_backup: DnsBackup::default(),
            dns_we_set: vec![],
            covering_installed: vec![],
            host_routes_installed: vec![],
            has_v6_lease: false,
        };
        write_state(&state_path, &crashed).unwrap();
        std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o666)).unwrap();
        restore_from_state_file_inner(&state_path, |_| ops.clone(), true);
        assert!(ops.entries().is_empty(), "no restores from a 0666 file");
    }

    #[test]
    fn dns_failure_refuses_connect_and_rolls_back_routes() {
        let ops = MockOps::new();
        ops.fail_next_op_named("set_dns");
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let err = match apply_with_ops(cfg(), &state_path, ops.clone()) {
            Ok(_) => panic!("DNS failure must refuse the connect"),
            Err(e) => e,
        };
        assert!(format!("{:#}", err).contains("DNS"), "{:#}", err);
        let got = ops.entries();
        // Every installed route was rolled back.
        assert!(
            got.contains(&"del_cover 0.0.0.0/1".to_string()),
            "{:?}",
            got
        );
        assert!(got.contains(&"del_cover 8000::/1".to_string()), "{:?}", got);
        assert!(
            got.contains(&"del_host 203.0.113.7".to_string()),
            "{:?}",
            got
        );
        assert!(got.contains(&"restore_dns".to_string()), "{:?}", got);
        assert!(!state_path.exists());
    }

    #[test]
    fn empty_dns_servers_refuse_before_touching_anything() {
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let mut c = cfg();
        c.dns_servers = vec![];
        let err = match apply_with_ops(c, &state_path, ops.clone()) {
            Ok(_) => panic!("empty DNS list must refuse the connect"),
            Err(e) => e,
        };
        assert!(format!("{:#}", err).contains("DNS"), "{:#}", err);
        assert!(
            ops.entries().is_empty(),
            "nothing touched: {:?}",
            ops.entries()
        );
    }

    #[test]
    fn empty_relay_list_refuses() {
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let mut c = cfg();
        c.relay_addrs = vec![];
        assert!(apply_with_ops(c, &dir.path().join("s.json"), ops).is_err());
    }
}
