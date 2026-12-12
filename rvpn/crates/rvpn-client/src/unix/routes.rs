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

//! Fail-closed route + DNS setup for macOS and Linux TUN mode, with crash
//! recovery. See `unix/mod.rs` for the rules this implements.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[cfg(test)]
use anyhow::anyhow;
use anyhow::{bail, Context, Result};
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

/// Outcome of [`NetOps::add_covering_route`]: whether the caller records
/// the route in the state file (and so removes it at restore).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoveringAdd {
    /// We installed it: record it so restore removes it.
    Installed,
    /// An equivalent fail-closed route was already present (a v6 discard
    /// route left by a crashed older client, or another VPN's). It is left
    /// in place and logged at INFO — a route we did not install is never
    /// adopted and never removed at restore.
    AlreadyPresent,
}

/// Platform operations, so tests inject a mock instead of touching the
/// system. The real implementations shell out with argv lists.
pub trait NetOps {
    /// The current default gateway and its interface (for relay host routes).
    fn default_gateway(&self) -> Result<Gateway>;
    /// The IPv6 default gateway, or None when the host has no v6 default
    /// route. v6 relay addresses without a v6 gateway are skipped (logged),
    /// never routed via a v4 gateway.
    fn default_gateway6(&self) -> Result<Option<Gateway>>;
    /// Add/remove a host route to `relay` via `gw`.
    fn add_host_route(&self, relay: IpAddr, gw: &Gateway) -> Result<()>;
    fn del_host_route(&self, relay: IpAddr) -> Result<()>;
    /// Add/remove the covering routes via the tun device. v6 routes are
    /// blackholed (rejected) when `v6_blackhole` is set. The add reports
    /// whether it installed the route or found an equivalent fail-closed
    /// one already present (see [`CoveringAdd`]).
    fn add_covering_route(
        &self,
        prefix: &str,
        tun_name: &str,
        v6_blackhole: bool,
    ) -> Result<CoveringAdd>;
    /// Delete only if the route still belongs to OUR device: deleting by
    /// prefix alone would remove another VPN's identical /1 routes. When
    /// our tun is gone the kernel dropped the routes with it — skip.
    fn del_covering_route(&self, prefix: &str, tun_name: &str) -> Result<()>;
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

    /// The blocking floor: reject everything leaving the host except
    /// via the tun device, the relay addresses, and loopback. Installed
    /// BEFORE the routes, it survives the tun device going away — the gap
    /// between reconnect attempts is blocked, not leaking. pf anchor on
    /// macOS, an nft output chain on Linux.
    /// Returns a token identifying the pf enablement WE created (0 =
    /// platform has none or pf was already enabled by someone else); the
    /// token is persisted in the state file and released on restore.
    fn install_floor(&self, relays: &[IpAddr], tun_name: &str) -> Result<u64>;
    /// Install the floor BEFORE the relay connection opens (no tun
    /// device exists yet — its pass rules are omitted). pf normalizes a
    /// bare TCP pass rule to `flags S/SA keep state`, so a floor loaded
    /// after the WebSocket connects has no state for the established
    /// stream and its next packet hits `block return` — the first
    /// connect of every session died ~0.6 s in. The pre-floor makes the
    /// relay connection's own SYN create its pf state.
    fn install_floor_pre(&self, relays: &[IpAddr]) -> Result<u64>;
    /// Reload the floor's rules for a NEW tun device, atomically, into the
    /// same anchor/table, keeping the existing enable token (no new
    /// pfctl -E). Called when a carried floor meets a retry on a
    /// differently-named device: the old rules would pass only the dead
    /// device, blocking the tunnel itself. On failure the previous rules
    /// are restored best-effort (fail closed).
    fn reload_floor(&self, relays: &[IpAddr], old_tun: &str, new_tun: &str) -> Result<()>;
    fn remove_floor(&self) -> Result<()>;
    /// Release the enable token returned by install_floor (macOS pfctl -X).
    /// Default: platforms without a token concept do nothing.
    fn release_floor(&self, _token: u64) -> Result<()> {
        Ok(())
    }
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
    /// The IPv6 default gateway, when the host has one (v6 relay host
    /// routes go via it; v4 routes via `gateway`).
    #[serde(default)]
    pub gateway_v6: Option<Gateway>,
    /// The blocking floor was installed (restore removes it last, so the
    /// restore path itself stays blocked until the very end).
    /// serde(default): state files written by versions BEFORE the floor
    /// existed parse fine and simply bypass floor handling — an upgrade
    /// can never turn an old record into a phantom block.
    #[serde(default)]
    pub floor_installed: bool,
    /// pf enable token created when WE enabled pf (0 = none / pf was
    /// already enabled by someone else); released on restore with -X so pf
    /// does not stay enabled forever.
    #[serde(default)]
    pub floor_token: u64,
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
            if let Err(e) = self.ops.del_covering_route(&prefix, &self.state.tun_name) {
                tracing::warn!("failed to delete covering route {}: {:#}", prefix, e);
            }
        }
        for relay in self.state.host_routes_installed.clone() {
            if let Err(e) = self.ops.del_host_route(relay) {
                tracing::warn!("failed to delete host route {}: {:#}", relay, e);
            }
        }
        // The floor comes out LAST: until then, everything is still
        // blocked, so the restore sequence itself cannot leak. The state
        // file is removed only AFTER the floor is gone: a crash between
        // unlink and removal would leave the block installed with no
        // record and the user offline until reboot.
        if self.state.floor_installed {
            if let Err(e) = self.ops.remove_floor() {
                tracing::warn!("failed to remove the blocking floor: {:#}", e);
            }
            if self.state.floor_token != 0 {
                if let Err(e) = self.ops.release_floor(self.state.floor_token) {
                    tracing::warn!("failed to release the pf enable token: {:#}", e);
                }
            }
        }
        let _ = std::fs::remove_file(&self.state_path);
    }

    /// The tun device name this guard holds. Name equality is never
    /// trusted for re-verify: every reconnect attempt reinstalls and
    /// re-verifies regardless of the device name.
    pub fn tun_name(&self) -> &str {
        &self.state.tun_name
    }

    /// Fail-closed reconnect handoff: keep DNS pointed at the tunnel (a
    /// restore here would leak queries to the physical interface between
    /// attempts), remove the stale routes (they reference the old, now
    /// closed tun device) and the state file, and defuse the Drop. The
    /// caller immediately applies fresh routes + DNS for the new device.
    /// While the device is closed the blocking floor is what keeps traffic
    /// from leaking — the floor is installed before any route work and
    /// survives the device going away.
    /// Hand off for a reconnect onto a new tun device, WITHOUT losing the
    /// original DNS backup: the state file is rewritten FIRST (DNS
    /// only — the routes are about to go), then the stale routes are
    /// deleted, and the returned DnsCarried feeds the next apply. A crash
    /// mid-handoff restores DNS correctly; the next apply never re-captures
    /// the tunnel DNS as "original".
    pub fn replace_for_reconnect(self) -> DnsCarried {
        let carried = DnsCarried {
            backup: self.state.dns_backup.clone(),
            dns_we_set: self.state.dns_we_set.clone(),
            tun_name: self.state.tun_name.clone(),
            floor_token: self.state.floor_token,
        };
        let mut dns_only = self.state.clone();
        dns_only.covering_installed = Vec::new();
        dns_only.host_routes_installed = Vec::new();
        if let Err(e) = write_state(&self.state_path, &dns_only) {
            tracing::error!(
                "failed to rewrite the DNS-only handoff record {}: {:#} — a crash now would leave tunnel DNS with no record",
                self.state_path.display(),
                e
            );
        }
        for prefix in self.state.covering_installed.clone() {
            if let Err(e) = self.ops.del_covering_route(&prefix, &self.state.tun_name) {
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
        std::mem::forget(self);
        carried
    }
}

/// The DNS side carried across a reconnect device swap (the backup that
/// must survive to the final restore).
#[derive(Debug, Clone)]
pub struct DnsCarried {
    pub backup: DnsBackup,
    pub dns_we_set: Vec<IpAddr>,
    /// The tunnel interface name: the in-memory loop-exit restore builds
    /// LinuxOps from this record and can't read it from the state file
    /// when that restore is needed.
    pub tun_name: String,
    /// Carried so a reconnect does not lose "who enabled pf": the floor
    /// stays installed across the device swap and its token must survive
    /// to the final restore.
    pub floor_token: u64,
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
/// Install the blocking floor BEFORE the relay connection opens
/// (Thomas's fix for the first-connect drop): pf normalizes a bare TCP
/// pass rule to `flags S/SA keep state`, so a floor loaded after the
/// WebSocket connects has no state for the established stream and its
/// next packet hits `block return` — the first connect of every session
/// died ~0.6 s in. The pre-floor names no tun device (there is none);
/// apply's carried-floor path sees the empty device name and reloads
/// the rules for the real device.
///
/// The intent is persisted BEFORE the install and the token AFTER it,
/// exactly like apply's floor step, so a crash in either gap is
/// recorded and the next start restores. Returns the pf/nft token.
pub fn pre_install_floor<O: NetOps>(
    ops: &O,
    relays: &[IpAddr],
    state_path: &Path,
) -> Result<u64> {
    if relays.is_empty() {
        bail!("no relay addresses to pass through the floor");
    }
    let gateway = ops.default_gateway().context("read default gateway")?;
    let mut state = State {
        version: STATE_VERSION,
        pid: std::process::id(),
        relay_addrs: relays.to_vec(),
        tun_name: String::new(), // no device yet — the pre-connect floor
        gateway,
        gateway_v6: ops.default_gateway6().context("read IPv6 default gateway")?,
        dns_backup: DnsBackup::default(),
        dns_we_set: Vec::new(),
        covering_installed: Vec::new(),
        host_routes_installed: Vec::new(),
        has_v6_lease: false,
        floor_installed: true,
        floor_token: 0,
    };
    write_state(state_path, &state).context("persist floor intent — refusing to connect")?;
    match ops.install_floor_pre(relays) {
        Ok(token) => {
            state.floor_token = token;
            write_state(state_path, &state)
                .context("persist floor token — refusing to connect")?;
            Ok(token)
        }
        Err(e) => {
            // The state file says the floor is installed but it is not:
            // take the record back so the next start does not restore
            // (or release) a floor that never landed.
            state.floor_installed = false;
            let _ = write_state(state_path, &state);
            Err(e).context("install pre-connect blocking floor — refusing to connect")
        }
    }
}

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
        // A stale tmp from a crash mid-write would make create_new fail
        // forever: unlink it and retry once (it is ours: root-only dir).
        let open = || {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
        };
        let mut f = match open() {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                std::fs::remove_file(&tmp)
                    .with_context(|| format!("unlink stale state tmp {}", tmp.display()))?;
                open().with_context(|| format!("create state file {}", tmp.display()))?
            }
            Err(e) => {
                return Err(e).with_context(|| format!("create state file {}", tmp.display()));
            }
        };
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
pub fn restore_from_state_file<O: NetOps>(
    state_path: &Path,
    make_ops: impl Fn(&State) -> O,
) -> bool {
    restore_from_state_file_inner(state_path, make_ops, false)
}

/// After a FAILED apply attempt: when the attempt kept the blocking floor
/// (and possibly tunnel DNS) for the retry — rollback keeps both — the
/// caller needs the handoff record so the retry does not re-install the
/// floor (install_floor skips pfctl -E when pf is already Enabled and
/// would report token 0, overwriting the earlier attempt's real token —
/// pf then stays enabled after disconnect) or re-capture the tunnel DNS
/// as "original". Reads the state file the attempt left behind; None
/// when the file is missing/unreadable or holds nothing to keep (floor
/// never installed, no DNS backup).
pub fn carried_from_state_file(state_path: &Path) -> Option<DnsCarried> {
    carried_from_state_file_inner(state_path, false)
}

/// After a failed route-apply attempt: pick up the floor/DNS handoff the
/// attempt kept in the state file (rollback keeps both for the retry).
/// Falls back to the in-memory record when the file holds none (e.g. its
/// rewrite failed — logged at write time). Extracted so the wiring is
/// pinned by tests: deleting this pickup is how the first-connect retry
/// fail-open came back once already.
pub fn carried_after_failed_apply(
    in_memory: Option<DnsCarried>,
    state_path: &Path,
) -> Option<DnsCarried> {
    carried_after_failed_apply_inner(in_memory, state_path, false)
}

fn carried_after_failed_apply_inner(
    in_memory: Option<DnsCarried>,
    state_path: &Path,
    test_mode: bool,
) -> Option<DnsCarried> {
    carried_from_state_file_inner(state_path, test_mode).or(in_memory)
}

fn carried_from_state_file_inner(state_path: &Path, test_mode: bool) -> Option<DnsCarried> {
    // read_state enforces the same strict parse and root/0600 permission
    // checks as startup restore.
    let state = read_state(state_path, test_mode).ok()?;
    if !state.floor_installed && state.dns_backup.entries.is_empty() {
        return None;
    }
    Some(DnsCarried {
        backup: state.dns_backup,
        dns_we_set: state.dns_we_set,
        tun_name: state.tun_name,
        floor_token: state.floor_token,
    })
}

/// Instance lock: flock on `<state dir>/lock`, held for the whole process
/// life. A second instance cannot even START a crash-restore while a live
/// session holds it (the restore would tear the live session's routes and
/// DNS down). The pid is also recorded in the state file for operators.
pub fn acquire_state_lock(state_path: &Path) -> Result<std::fs::File> {
    // Root-only: a local user must not be able to hold the lock and stop
    // rvpn from starting. The dir is 0700 and the file 0600 (flock works
    // on a read-only fd, so permissive defaults would be a lock-out), and
    // the file opens with O_NOFOLLOW like the state file.
    unsafe {
        if libc::geteuid() != 0 {
            bail!("the instance lock requires root");
        }
    }
    let dir = state_path
        .parent()
        .with_context(|| format!("state path {} has no parent dir", state_path.display()))?;
    std::fs::create_dir_all(dir).with_context(|| format!("create state dir {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod 0700 {}", dir.display()))?;
    }
    let lock_path = dir.join("lock");
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let f = opts
        .open(&lock_path)
        .with_context(|| format!("open instance lock {}", lock_path.display()))?;
    #[cfg(unix)]
    unsafe {
        use std::os::unix::io::AsRawFd;
        if libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) != 0 {
            let err = std::io::Error::last_os_error();
            bail!(
                "another rvpn-client instance holds {} — refusing to start ({}).                  A crash-restore would tear the live session's routes and DNS down.",
                lock_path.display(),
                err
            );
        }
    }
    Ok(f)
}

/// Restore directly from an in-memory DNS-only record: the loop-exit
/// fallback when the state file can't be read (its rewrite failed — the
/// error is logged at write time), so a stranded exit never keeps the
/// block and tunnel DNS just because a best-effort write didn't land.
pub fn restore_from_carried<O: NetOps>(ops: &O, carried: &DnsCarried, state_path: &Path) {
    let mut removed_any = false;
    if !carried.dns_we_set.is_empty() {
        if let Err(e) = ops.restore_dns(&carried.backup, &carried.dns_we_set) {
            tracing::error!("loop-exit DNS restore failed: {:#}", e);
        } else {
            removed_any = true;
        }
    }
    if let Err(e) = ops.remove_floor() {
        tracing::debug!("no leftover blocking floor to remove: {:#}", e);
    } else {
        removed_any = true;
    }
    // Release the pf enable token too: both state-file paths do
    // (:543/:939), and skipping it here keeps pf enabled under our
    // reference until reboot when the in-memory fallback ran.
    if carried.floor_token != 0 {
        let _ = ops.release_floor(carried.floor_token);
    }
    if removed_any {
        if let Err(e) = std::fs::remove_file(state_path) {
            tracing::debug!(
                "could not remove {} after loop-exit restore: {:#}",
                state_path.display(),
                e
            );
        }
    }
}

/// Startup cleanup: ALWAYS remove our own blocking floor by name
/// (anchor/table), even when there is no state file — a crash in the
/// unlink gap of a previous run leaves the block installed with no
/// record, and without this the user is offline until reboot. Ops treat
/// "no such anchor/table" as success.
pub fn remove_leftover_floor<O: NetOps>(ops: &O) {
    if let Err(e) = ops.remove_floor() {
        tracing::debug!("no leftover blocking floor to remove: {:#}", e);
    }
}

fn restore_from_state_file_inner<O: NetOps>(
    state_path: &Path,
    make_ops: impl Fn(&State) -> O,
    test_mode: bool,
) -> bool {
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
            return false;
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
        if let Err(e) = ops.del_covering_route(prefix, &state.tun_name) {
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
    if state.floor_installed {
        if let Err(e) = ops.remove_floor() {
            tracing::warn!(
                "crash restore: failed to remove the blocking floor: {:#}",
                e
            );
        }
        if state.floor_token != 0 {
            let _ = ops.release_floor(state.floor_token);
        }
    }
    // The file goes away only AFTER the floor is gone: a crash in between
    // leaves the block installed with no record and the user offline until
    // reboot (startup removes leftovers by name, but DNS would still be
    // stale).
    let _ = std::fs::remove_file(state_path);
    // A valid state record was read and acted on: the caller can skip its
    // in-memory fallback.
    true
}

/// Apply fail-closed routes + DNS. On any failure, everything already
/// installed is rolled back and the error propagates (no connect).
pub fn apply_with_ops<O: NetOps>(
    cfg: RouteConfig,
    state_path: &Path,
    ops: O,
    carried: Option<DnsCarried>,
) -> Result<RouteGuard<O>> {
    if cfg.relay_addrs.is_empty() {
        bail!("no relay addresses to route around the tunnel");
    }
    if cfg.dns_servers.is_empty() {
        bail!("no tunnel DNS servers — refusing to connect with DNS unset");
    }

    let gateway = ops.default_gateway().context("read default gateway")?;
    let gateway_v6 = ops
        .default_gateway6()
        .context("read IPv6 default gateway")?;
    // Build the initial State from the carried handoff when reconnecting:
    // the DNS backup, floor ownership and the pf token must survive the
    // reconnect window, or a crash here loses them (the next capture would
    // record tunnel DNS as "original"; pf would stay enabled with no token
    // on disk). The first persist below already carries them.
    let (dns_backup, floor_installed, floor_token) = match &carried {
        Some(c) => (c.backup.clone(), true, c.floor_token),
        None => (DnsBackup::default(), false, 0),
    };
    let dns_we_set = match &carried {
        // The pre-connect floor carries an empty dns_we_set (nothing was
        // set yet): fall back to the config list, exactly like a fresh
        // apply, or the exit restore would skip DNS it did set.
        Some(c) if !c.dns_we_set.is_empty() => c.dns_we_set.clone(),
        _ => cfg.dns_servers.clone(),
    };
    let mut state = State {
        version: STATE_VERSION,
        pid: std::process::id(),
        relay_addrs: cfg.relay_addrs.clone(),
        tun_name: cfg.tun_name.clone(),
        gateway: gateway.clone(),
        dns_backup,
        dns_we_set,
        covering_installed: Vec::new(),
        host_routes_installed: Vec::new(),
        has_v6_lease: cfg.has_v6_lease,
        gateway_v6: gateway_v6.clone(),
        floor_installed,
        floor_token,
    };

    // Persist intent BEFORE the first change, then persist the result
    // after every step: a crash mid-apply leaves a state file describing
    // everything installed so far, and startup restore puts it back. A
    // failed persist rolls back and refuses the connect.
    let persist = |state: &State| -> Result<()> { write_state(state_path, state) };
    if let Err(e) = persist(&state) {
        return Err(e).context("persist initial state — refusing to connect");
    }

    // The blocking floor goes in FIRST: every later step of this apply —
    // and the gap between reconnect attempts — is already covered. On a
    // reconnect it is already installed (carried), so only a fresh session
    // installs it. floor_installed is persisted BEFORE the install, so a
    // crash in the gap is recorded, and again WITH the token afterwards.
    if state.floor_installed {
        // Carried floor: never re-enabled (the token survives in the state
        // file). But the rules name the tun device: a retry that landed on
        // a DIFFERENT device (another process took the freed unit
        // mid-handshake) would be blocked by its own floor while reporting
        // connected — leak verify and the watchdog check routes, not pf.
        // Reload the rules for the new device (atomic, same anchor, token
        // kept, no new enable); on failure the old rules stay or are put
        // back, and the attempt refuses (fail closed).
        let carried_tun = carried.as_ref().map(|c| c.tun_name.as_str());
        if carried_tun != Some(cfg.tun_name.as_str()) {
            let old_tun = carried_tun.unwrap_or(&cfg.tun_name).to_string();
            if let Err(e) = ops.reload_floor(&cfg.relay_addrs, &old_tun, &cfg.tun_name) {
                // The live floor still names the OLD device (reload
                // restores it best-effort). The state file must say so:
                // written with the new name, the next retry would see
                // "same device", skip the reload, and report connected
                // behind a floor that passes only the dead device.
                state.tun_name = old_tun;
                rollback(&ops, &state, state_path);
                return Err(e).context("reload blocking floor for the new tun device");
            }
        } else {
            tracing::debug!("blocking floor carried across reconnect — keeping it");
        }
    } else {
        state.floor_installed = true;
        if let Err(e) = persist(&state) {
            state.floor_installed = false;
            return Err(e).context("persist floor intent — refusing to connect");
        }
        match ops.install_floor(&cfg.relay_addrs, &cfg.tun_name) {
            Ok(token) => {
                state.floor_token = token;
                if let Err(e) = persist(&state) {
                    rollback(&ops, &state, state_path);
                    return Err(e).context("persist state after floor — refusing to connect");
                }
            }
            Err(e) => {
                state.floor_installed = false;
                state.floor_token = 0;
                rollback(&ops, &state, state_path);
                return Err(e).context("install blocking floor — refusing to connect");
            }
        }
    }

    // Host routes first: the relay must escape the tunnel before the
    // covering routes go in. Each address family routes via its own
    // default gateway; a v6 relay address without a v6 default route is
    // skipped (the dial pins the v4 address), never added via a v4
    // gateway.
    for relay in &cfg.relay_addrs {
        let gw = match relay {
            IpAddr::V4(_) => gateway.clone(),
            IpAddr::V6(_) => match &gateway_v6 {
                Some(g) => g.clone(),
                None => {
                    tracing::warn!(
                        "no IPv6 default gateway — skipping host route for v6 relay {}",
                        relay
                    );
                    continue;
                }
            },
        };
        match ops.add_host_route(*relay, &gw) {
            Ok(()) => {
                state.host_routes_installed.push(*relay);
                if let Err(e) = persist(&state) {
                    rollback(&ops, &state, state_path);
                    return Err(e).context("persist state after host route — refusing to connect");
                }
            }
            Err(e) => {
                rollback(&ops, &state, state_path);
                return Err(e).with_context(|| format!("add host route to {}", relay));
            }
        }
    }

    for prefix in V4_COVERING.iter().chain(V6_COVERING.iter()) {
        let is_v6 = prefix.contains(':');
        let blackhole = is_v6 && !cfg.has_v6_lease;
        match ops.add_covering_route(prefix, &cfg.tun_name, blackhole) {
            Ok(CoveringAdd::Installed) => {
                state.covering_installed.push(prefix.to_string());
                if let Err(e) = persist(&state) {
                    rollback(&ops, &state, state_path);
                    return Err(e)
                        .context("persist state after covering route — refusing to connect");
                }
            }
            Ok(CoveringAdd::AlreadyPresent) => {
                // Not recorded: a route we did not install is never adopted
                // and never removed at restore.
                tracing::info!(
                    "covering route {} is already present in a fail-closed form — leaving it in place (not ours)",
                    prefix
                );
            }
            Err(e) => {
                rollback(&ops, &state, state_path);
                return Err(e).with_context(|| format!("add covering route {}", prefix));
            }
        }
    }

    // DNS last: capture the previous config (persisted BEFORE set_dns), then
    // point at the tunnel. Failing here refuses the connect (the attempt's
    // routes roll back; the floor and DNS stay for the retry — see
    // rollback). Capture only when there is no backup yet: on a reconnect
    // the backup is CARRIED from the previous session, and a failed first
    // attempt hands its backup forward the same way (see
    // carried_from_state_file). Re-capturing while tunnel DNS is active
    // would record the tunnel DNS as "original" and leave macOS pointing
    // at the tunnel resolver on stop.
    if state.dns_backup.entries.is_empty() {
        match ops.capture_dns() {
            Ok(backup) => {
                state.dns_backup = backup;
                if let Err(e) = persist(&state) {
                    rollback(&ops, &state, state_path);
                    return Err(e).context("persist DNS backup — refusing to connect");
                }
            }
            Err(e) => {
                rollback(&ops, &state, state_path);
                return Err(e).context("capture DNS configuration");
            }
        }
    }
    if let Err(e) = ops.set_dns(&cfg.dns_servers) {
        let _ = ops.restore_dns(&state.dns_backup, &state.dns_we_set);
        rollback(&ops, &state, state_path);
        return Err(e).context("set tunnel DNS — refusing to connect (fail closed)");
    }
    // F3 (Maya's gate): after a reconnect with a CHANGED list, the
    // carried dns_we_set holds the OLD list and the watchdog would
    // reapply it every 2s. Record what we actually set, then persist.
    state.dns_we_set = cfg.dns_servers.clone();
    if let Err(e) = persist(&state) {
        rollback(&ops, &state, state_path);
        return Err(e).context("persist state after set DNS — refusing to connect");
    }

    // Post-install leak verify: the test addresses must resolve via the
    // tun, and every relay address must NOT (it must still escape via the
    // original gateway). A mismatch means the covering/host routes did not
    // land the way the state says — roll back and refuse the connect.
    let mut probes: Vec<(IpAddr, bool)> = vec![(PROBE_V4, true)];
    if cfg.has_v6_lease {
        probes.push((PROBE_V6, true));
    } else {
        // v6 without a lease is installed as a BLACKHOLE: the probe must
        // NOT resolve via the tun (a route there would mean the blackhole
        // never landed and v6 traffic escapes to the physical interface).
        probes.push((PROBE_V6, false));
    }
    // The tunnel DNS server IPs themselves must resolve via the tun — if
    // they escape to the physical interface, queries leak to the LAN
    // resolver even while the covering routes are correct.
    for dns in &cfg.dns_servers {
        probes.push((*dns, true));
    }
    for relay in &cfg.relay_addrs {
        probes.push((*relay, false));
    }
    for (addr, expect_tun) in probes {
        match ops.resolves_via_tun(addr, &cfg.tun_name) {
            Ok(via) if via == expect_tun => {}
            Ok(via) => {
                rollback(&ops, &state, state_path);
                // A DNS server expected via the tunnel that resolves via
                // the physical interface almost always sits inside a local
                // network's prefix — its connected route beats the covering
                // routes. Name the cause so the log says what to fix
                // (public #66 follow-up, Thomas's review).
                if expect_tun && cfg.dns_servers.contains(&addr) {
                    bail!(
                        "DNS server {} does not resolve via the tunnel — it likely sits inside a local network's prefix, whose connected route beats the tunnel's; refusing to connect. Move the resolver out of the local subnet or remove it from the DNS list",
                        addr,
                    );
                }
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
                rollback(&ops, &state, state_path);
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
pub async fn watchdog<O>(snapshot: WatchdogSnapshot, ops: O) -> anyhow::Result<()>
where
    O: NetOps + Clone + Send + 'static,
{
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
    let mut drift_reported = false;
    loop {
        interval.tick().await;
        // The ops run root-owned subprocesses; each tick's blocking work
        // goes on the blocking pool so the runtime thread is never stalled
        // behind a slow fork/exec.
        let ops2 = ops.clone();
        let snap = snapshot.clone();
        let drifted = match tokio::task::spawn_blocking(move || {
            match ops2.dns_matches(&snap.dns_we_set) {
                Ok(true) => {}
                Ok(false) => {
                    tracing::warn!("DNS drifted off the tunnel servers; reapplying");
                    if let Err(e) = ops2.set_dns(&snap.dns_we_set) {
                        tracing::error!("watchdog DNS reapply failed: {:#}", e);
                    }
                }
                Err(e) => {
                    tracing::warn!("watchdog DNS check failed: {:#}", e);
                }
            }
            let mut probes: Vec<(IpAddr, bool)> = vec![(PROBE_V4, true)];
            if snap.has_v6_lease {
                probes.push((PROBE_V6, true));
            } else {
                probes.push((PROBE_V6, false));
            }
            for dns in &snap.dns_we_set {
                probes.push((*dns, true));
            }
            for relay in &snap.relay_addrs {
                probes.push((*relay, false));
            }
            let mut drifted = false;
            for (addr, expect_tun) in probes {
                match ops2.resolves_via_tun(addr, &snap.tun_name) {
                    Ok(via) if via == expect_tun => {}
                    Ok(_) => {
                        drifted = true;
                    }
                    Err(e) => {
                        tracing::warn!("watchdog probe for {} failed: {:#}", addr, e);
                    }
                }
            }
            drifted
        })
        .await
        {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!("watchdog blocking task failed to join: {:#}", e);
                false
            }
        };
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

/// Undo a failed connect ATTEMPT (first connect or reconnect alike):
/// remove only this attempt's routes — they reference a tun device that is
/// about to close — but KEEP the blocking floor and the tunnel DNS. The
/// client sleeps and retries after every failure, and traffic between
/// retries must stay blocked, not leak (the 2026-12-09 device run leaked
/// DNS exactly through the first-connect retry gap, when a failed attempt
/// used to drop the floor). The floor and DNS come out only on stop,
/// give-up or signal — the loop-exit restore in main.rs — or via startup
/// restore after a crash; both go through the state file, so a failed
/// attempt rewrites it (routes-only cleared) and never deletes it.
fn rollback<O: NetOps>(ops: &O, state: &State, state_path: &Path) {
    for prefix in &state.covering_installed {
        let _ = ops.del_covering_route(prefix, &state.tun_name);
    }
    for relay in &state.host_routes_installed {
        let _ = ops.del_host_route(*relay);
    }
    let mut held = state.clone();
    held.covering_installed = Vec::new();
    held.host_routes_installed = Vec::new();
    if !held.floor_installed && held.dns_backup.entries.is_empty() {
        // Nothing is held (the floor never went in and no DNS backup was
        // captured): leave no record behind — there is nothing to restore.
        let _ = std::fs::remove_file(state_path);
        return;
    }
    if let Err(e) = write_state(state_path, &held) {
        tracing::error!(
            "failed to rewrite the DNS-only state record {}: {:#} — a crash now would leave tunnel DNS with no record",
            state_path.display(),
            e
        );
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
        gateway6: Arc<Mutex<Option<Gateway>>>,
        /// When true, v6 blackhole adds report AlreadyPresent (a leftover
        /// discard route is already there) instead of Installed.
        already_present_v6: Arc<Mutex<bool>>,
        /// The token install_floor returns (Maya's M5a: the token must
        /// survive into the state file and come back out on restore —
        /// with a mock that only returns 0 that mutant survives).
        floor_token: Arc<Mutex<u64>>,
        /// Addresses that resolve OFF the tunnel regardless of the other
        /// rules (drives the DNS-off-tunnel message test).
        probe_off_tun: Arc<Mutex<Vec<IpAddr>>>,
    }

    impl MockOps {
        fn new() -> Self {
            Self {
                log: Arc::new(Mutex::new(Vec::new())),
                fail_on: Arc::new(Mutex::new(None)),
                probe_via: Arc::new(Mutex::new(None)),
                dns_drifted: Arc::new(Mutex::new(false)),
                gateway6: Arc::new(Mutex::new(None)),
                gateway: Gateway {
                    ip: IpAddr::from([192, 168, 1, 1]),
                    iface: "en0".into(),
                },
                already_present_v6: Arc::new(Mutex::new(false)),
                floor_token: Arc::new(Mutex::new(0)),
                probe_off_tun: Arc::new(Mutex::new(Vec::new())),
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
        fn add_covering_route(
            &self,
            prefix: &str,
            _: &str,
            blackhole: bool,
        ) -> Result<CoveringAdd> {
            self.record(&format!(
                "add_cover {}{}",
                prefix,
                if blackhole { " blackhole" } else { "" }
            ))?;
            if blackhole && *self.already_present_v6.lock().unwrap() {
                return Ok(CoveringAdd::AlreadyPresent);
            }
            Ok(CoveringAdd::Installed)
        }
        fn del_covering_route(&self, prefix: &str, tun_name: &str) -> Result<()> {
            self.record(&format!("del_cover {} dev {}", prefix, tun_name))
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
        fn default_gateway6(&self) -> Result<Option<Gateway>> {
            Ok(self.gateway6.lock().unwrap().clone())
        }

        fn resolves_via_tun(&self, addr: IpAddr, _tun_name: &str) -> Result<bool> {
            self.log.lock().unwrap().push(format!("probe {}", addr));
            if self.probe_off_tun.lock().unwrap().contains(&addr) {
                return Ok(false);
            }
            if let Some(v) = *self.probe_via.lock().unwrap() {
                return Ok(v);
            }
            // Default: the fixed probe addresses and the tunnel DNS IPs
            // resolve via the tun; relay addresses do not. PROBE_V6 only
            // resolves via the tun when a v6 gateway exists (lease case);
            // without one the covering route is a blackhole and the probe
            // must not resolve via the tun.
            Ok(if addr == IpAddr::from([203, 0, 113, 7]) {
                false
            } else if addr == PROBE_V6 {
                self.gateway6.lock().unwrap().is_some()
            } else {
                true
            })
        }

        fn dns_matches(&self, _expected: &[IpAddr]) -> Result<bool> {
            Ok(!*self.dns_drifted.lock().unwrap())
        }

        fn install_floor_pre(&self, relays: &[IpAddr]) -> Result<u64> {
            if self.fail_on.lock().unwrap().as_deref() == Some("install_floor_pre") {
                anyhow::bail!("mock failure on install_floor_pre");
            }
            self.log.lock().unwrap().push(format!(
                "install_floor_pre {} relay(s)",
                relays.len()
            ));
            Ok(*self.floor_token.lock().unwrap())
        }

        fn install_floor(&self, relays: &[IpAddr], tun_name: &str) -> Result<u64> {
            if self.fail_on.lock().unwrap().as_deref() == Some("install_floor") {
                anyhow::bail!("mock failure on install_floor");
            }
            self.log.lock().unwrap().push(format!(
                "install_floor {} relay(s) {}",
                relays.len(),
                tun_name
            ));
            Ok(*self.floor_token.lock().unwrap())
        }

        fn reload_floor(&self, relays: &[IpAddr], old_tun: &str, new_tun: &str) -> Result<()> {
            if self.fail_on.lock().unwrap().as_deref() == Some("reload_floor") {
                anyhow::bail!("mock failure on reload_floor");
            }
            self.record(&format!(
                "reload_floor {} relay(s) {} -> {}",
                relays.len(),
                old_tun,
                new_tun
            ))
        }

        fn remove_floor(&self) -> Result<()> {
            self.log.lock().unwrap().push("remove_floor".to_string());
            Ok(())
        }
        fn release_floor(&self, token: u64) -> Result<()> {
            self.log
                .lock()
                .unwrap()
                .push(format!("release_floor {token}"));
            Ok(())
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

    /// MED-2 (Thomas's review): a tunnel DNS server that resolves via the
    /// physical interface gets a message naming the cause — it sits inside
    /// a local network's prefix — instead of the generic leak-verify text.
    #[test]
    fn dns_server_off_tunnel_names_the_local_prefix_cause() {
        let ops = MockOps::new();
        let dns = IpAddr::from([10, 0, 5, 1]);
        let mut c = cfg();
        c.dns_servers = vec![dns, IpAddr::from([1, 1, 1, 1])];
        ops.probe_off_tun.lock().unwrap().push(dns);
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let err = match apply_with_ops(c, &state, ops.clone(), None) {
            Ok(_) => panic!("apply must refuse"),
            Err(e) => e,
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains("DNS server 10.0.5.1 does not resolve via the tunnel"),
            "{msg}"
        );
        assert!(msg.contains("local network's prefix"), "{msg}");
    }

    /// #60 (Thomas's addition): an internal-range resolver accepted via
    /// the server advertisement is routed THROUGH the tunnel — it must
    /// never get a bypass host route via the physical gateway (those are
    /// for relay addresses only) and must land in the DNS set so the
    /// leak-check covers it. The covering routes carry its traffic.
    #[test]
    fn internal_resolver_gets_no_bypass_host_route() {
        let ops = MockOps::new();
        let internal = IpAddr::from([10, 0, 5, 1]);
        let mut c = cfg();
        c.dns_servers = vec![internal, IpAddr::from([1, 1, 1, 1])];
        let dir = std::env::temp_dir().join(format!("rvpn-route-internal-{}", std::process::id()));
        let path = dir.join("state.json");
        let _guard = apply_with_ops(c, &path, ops.clone(), None).expect("apply");
        let entries = ops.entries();
        let host_route_entries: Vec<&String> = entries
            .iter()
            .filter(|e| e.starts_with("add_host"))
            .collect();
        // Positive control: the relay DID get a bypass host route, so the
        // filter below is looking at a non-empty list.
        assert!(
            host_route_entries.iter().any(|e| e.contains("203.0.113.7")),
            "relay must have a bypass host route: {host_route_entries:?}"
        );
        assert!(
            host_route_entries.iter().all(|e| !e.contains("10.0.5.1")),
            "internal resolver must never be routed around the tunnel: {host_route_entries:?}"
        );
        let dns_set: Vec<&String> = entries
            .iter()
            .filter(|e| e.starts_with("set_dns"))
            .collect();
        assert!(
            dns_set.iter().any(|e| e.contains("10.0.5.1")),
            "internal resolver must be in the tunnel DNS set: {dns_set:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Thomas's edge 1: give-up before any apply (pre-floor only) —
    /// the exit restore removes the floor but touches no DNS (none was
    /// set; the carried record is empty).
    #[test]
    fn give_up_with_pre_floor_removes_floor_and_touches_no_dns() {
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let carried = DnsCarried {
            backup: DnsBackup::default(),
            dns_we_set: Vec::new(),
            tun_name: String::new(),
            floor_token: 7,
        };
        restore_from_carried(&ops, &carried, &state);
        let got = ops.entries();
        assert!(got.iter().any(|e| e == "remove_floor"), "{:?}", got);
        assert!(got.iter().any(|e| e == "release_floor 7"), "{:?}", got);
        assert!(
            !got.iter().any(|e| e.starts_with("restore_dns")),
            "no DNS was set pre-connect — nothing to restore: {:?}",
            got
        );
    }

    /// Thomas's edge 3: kill -9 between the pre-floor and apply — the
    /// state file has a floor with an empty device name, and startup
    /// restore clears it.
    #[test]
    fn crash_restore_clears_a_pre_connect_floor() {
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let st = State {
            version: STATE_VERSION,
            pid: std::process::id(),
            relay_addrs: vec![IpAddr::from([203, 0, 113, 7])],
            tun_name: String::new(),
            gateway: Gateway {
                ip: IpAddr::from([192, 0, 2, 1]),
                iface: "en1".into(),
            },
            gateway_v6: None,
            dns_backup: DnsBackup::default(),
            dns_we_set: Vec::new(),
            covering_installed: Vec::new(),
            host_routes_installed: Vec::new(),
            has_v6_lease: false,
            floor_installed: true,
            floor_token: 9,
        };
        write_state(&state, &st).unwrap();
        let acted = restore_from_state_file_inner(&state, |_| ops.clone(), true);
        assert!(acted);
        let got = ops.entries();
        assert!(got.iter().any(|e| e == "remove_floor"), "{:?}", got);
        assert!(got.iter().any(|e| e == "release_floor 9"), "{:?}", got);
        assert!(!state.exists(), "state file removed after restore");
    }

    /// Every DNS resolver rides the tunnel: the two /1 covering routes
    /// span the whole v4 space, so a resolver address can never match a
    /// more specific route than the tunnel's. (The desktop client is
    /// full-tunnel only — there is no split-route path; the #66 review
    /// pinned this invariant explicitly.)
    #[test]
    fn every_resolver_is_covered_by_the_tunnel_routes() {
        fn in_prefix(a: std::net::Ipv4Addr, net: std::net::Ipv4Addr, prefix: u8) -> bool {
            let mask: u32 = if prefix >= 32 {
                !0
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(net) & mask)
        }
        assert_eq!(
            V4_COVERING,
            ["0.0.0.0/1", "128.0.0.0/1"],
            "covering set spans the whole v4 space"
        );
        // Negative control: with a narrow prefix set the check MUST be
        // able to fail, or it proves nothing.
        let narrow = ["10.0.0.0/8"];
        assert!(
            !narrow.iter().any(|p| {
                let (net, prefix) = p.split_once('/').unwrap();
                in_prefix(
                    std::net::Ipv4Addr::new(9, 9, 9, 9),
                    net.parse().unwrap(),
                    prefix.parse().unwrap(),
                )
            }),
            "control: 9.9.9.9 is not covered by 10.0.0.0/8"
        );
        let c = cfg();
        assert!(!c.dns_servers.is_empty());
        for server in &c.dns_servers {
            if let std::net::IpAddr::V4(v4) = server {
                let covered = V4_COVERING.iter().any(|p| {
                    let (net, prefix) = p.split_once('/').unwrap();
                    in_prefix(*v4, net.parse().unwrap(), prefix.parse().unwrap())
                });
                assert!(covered, "resolver {server} is covered by the tunnel routes");
            }
        }
    }
    #[test]
    fn pre_floor_persists_intent_before_install_and_token_after() {
        let ops = MockOps::new();
        // A non-zero token on both sides: a lost token write must fail
        // this test, not pass by matching a default 0.
        *ops.floor_token.lock().unwrap() = 42;
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let token = pre_install_floor(&ops, &[IpAddr::from([203, 0, 113, 7])], &state)
            .expect("pre-floor installs");
        assert_eq!(token, *ops.floor_token.lock().unwrap());
        let got = ops.entries();
        assert!(
            got.iter().any(|e| e == "install_floor_pre 1 relay(s)"),
            "{:?}",
            got
        );
        let st = read_state(&state, true).expect("state file parses");
        assert!(st.floor_installed, "floor recorded as installed");
        assert_eq!(st.floor_token, token, "token persisted");
        assert!(st.tun_name.is_empty(), "no device yet");
    }

    #[test]
    fn pre_floor_failure_leaves_no_installed_record() {
        let ops = MockOps::new();
        ops.fail_on
            .lock()
            .unwrap()
            .replace("install_floor_pre".to_string());
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let r = pre_install_floor(&ops, &[IpAddr::from([203, 0, 113, 7])], &state);
        assert!(r.is_err(), "a failed pre-floor refuses the connect");
        let st = read_state(&state, true).expect("state file parses");
        assert!(
            !st.floor_installed,
            "a failed install must not be recorded as installed"
        );
    }

    /// The pre-floor's carried record has no device name: apply must
    /// RELOAD the carried floor's rules for the real device, not install
    /// a second floor, and must take the config's DNS list (the carried
    /// record has none — nothing was set yet).
    #[test]
    fn apply_after_pre_floor_reloads_for_the_device() {
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let carried = DnsCarried {
            backup: DnsBackup::default(),
            dns_we_set: Vec::new(),
            tun_name: String::new(),
            floor_token: 7,
        };
        let guard = apply_with_ops(cfg(), &state, ops.clone(), Some(carried)).expect("apply");
        let got = ops.entries();
        assert!(
            got.iter()
                .any(|e| e == "reload_floor 1 relay(s)  -> utun5"),
            "the pre-floor (no device) reloads for the real device: {:?}",
            got
        );
        assert!(
            !got.iter().any(|e| e.starts_with("install_floor ")),
            "no second floor install: {:?}",
            got
        );
        let st = read_state(&state, true).expect("state file parses");
        assert_eq!(
            st.dns_we_set,
            vec![IpAddr::from([10, 200, 0, 1])],
            "empty carried dns_we_set falls back to the config list"
        );
        drop(guard);
    }

    #[test]
    fn apply_installs_host_routes_then_covering_then_dns() {
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let guard = apply_with_ops(cfg(), &state, ops.clone(), None).expect("apply");
        let got = ops.entries();
        // Floor BEFORE any route; host route BEFORE any covering route;
        // DNS captured before set.
        let floor = got
            .iter()
            .position(|e| e == "install_floor 1 relay(s) utun5")
            .unwrap();
        let host = got
            .iter()
            .position(|e| e == "add_host 203.0.113.7")
            .unwrap();
        assert!(floor < host, "{:?}", got);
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
            got.contains(&"del_cover 0.0.0.0/1 dev utun5".to_string()),
            "{:?}",
            got
        );
        assert!(
            got.contains(&"del_host 203.0.113.7".to_string()),
            "{:?}",
            got
        );
        assert!(!state.exists(), "state file removed on clean restore");
        // The floor comes out LAST: the restore sequence itself is covered.
        let floor_out = got.iter().position(|e| e == "remove_floor").unwrap();
        let dns_restore = got.iter().position(|e| e == "restore_dns").unwrap();
        assert!(dns_restore < floor_out, "{:?}", got);
    }

    #[test]
    fn replace_for_reconnect_keeps_dns_and_clears_routes() {
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let guard = apply_with_ops(cfg(), &state, ops.clone(), None).expect("apply");
        assert!(state.exists());
        let guard_result = guard.replace_for_reconnect();
        let got = ops.entries();
        // DNS untouched (fail closed between attempts)…
        assert!(
            !got.contains(&"restore_dns".to_string()),
            "DNS must not be restored between reconnects: {:?}",
            got
        );
        // …routes cleared for the fresh apply. The FLOOR STAYS: it is the
        // whole point of the handoff — the gap between attempts is blocked.
        assert!(
            got.contains(&"del_cover 0.0.0.0/1 dev utun5".to_string()),
            "{:?}",
            got
        );
        assert!(
            got.contains(&"del_host 203.0.113.7".to_string()),
            "{:?}",
            got
        );
        assert!(
            !got.contains(&"remove_floor".to_string()),
            "floor must survive the handoff: {:?}",
            got
        );
        // The state file is rewritten DNS-only: the carried backup
        // survives, the route lists are empty, and a crash mid-handoff
        // restores DNS correctly.
        assert!(state.exists(), "DNS-only state rewritten");
        let persisted = read_state(&state, true).expect("state parses");
        assert!(persisted.covering_installed.is_empty());
        assert!(persisted.host_routes_installed.is_empty());
        assert!(!persisted.dns_backup.entries.is_empty());
        let carried = guard_result;
        assert!(!carried.backup.entries.is_empty(), "backup carried forward");
        // And no Drop restore afterwards (the guard was defused).
        let count = got.len();
        drop(got);
        assert_eq!(ops.entries().len(), count, "no post-handoff restore");
    }

    #[test]
    fn leak_verify_probe_mismatch_keeps_floor_and_dns() {
        // A failed FIRST attempt rolls back only the attempt's routes: the
        // floor and tunnel DNS stay up for the retry (fail closed), and the
        // state file survives so stop/give-up/crash restore can undo them.
        let ops = MockOps::new();
        *ops.probe_via.lock().unwrap() = Some(false); // nothing resolves via the tun
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let err = match apply_with_ops(cfg(), &state, ops.clone(), None) {
            Ok(_) => panic!("apply must refuse"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("leak verify failed"), "{err}");
        let got = ops.entries();
        // The attempt's routes are rolled back ...
        assert!(
            got.contains(&"del_cover 0.0.0.0/1 dev utun5".to_string()),
            "{:?}",
            got
        );
        assert!(
            got.contains(&"del_host 203.0.113.7".to_string()),
            "{:?}",
            got
        );
        // ... but the floor and DNS are KEPT for the retry.
        assert!(!got.contains(&"restore_dns".to_string()), "{:?}", got);
        assert!(!got.contains(&"remove_floor".to_string()), "{:?}", got);
        assert!(
            !got.iter().any(|c| c.starts_with("release_floor")),
            "{:?}",
            got
        );
        let st = read_state(&state, true).expect("state file kept for the retry");
        assert!(st.floor_installed);
        assert!(st.covering_installed.is_empty());
        assert_eq!(st.dns_backup.entries.len(), 1);
    }

    #[test]
    fn leak_verify_relay_via_tun_keeps_floor_and_dns() {
        let ops = MockOps::new();
        *ops.probe_via.lock().unwrap() = Some(true); // EVERYTHING resolves via the tun
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let err = match apply_with_ops(cfg(), &state, ops.clone(), None) {
            Ok(_) => panic!("apply must refuse"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("leak verify failed"), "{err}");
        let got = ops.entries();
        assert!(!got.contains(&"restore_dns".to_string()), "{:?}", got);
        assert!(!got.contains(&"remove_floor".to_string()), "{:?}", got);
        assert!(state.exists(), "state file kept for the retry");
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
            gateway_v6: None,
            floor_installed: false,
            floor_token: 0,
        };
        write_state(&state_path, &crashed).unwrap();
        restore_from_state_file_inner(&state_path, |_| ops.clone(), true);
        let got = ops.entries();
        assert!(got.contains(&"restore_dns".to_string()), "{:?}", got);
        assert!(
            got.contains(&"del_cover 0.0.0.0/1 dev utun5".to_string()),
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
            gateway_v6: None,
            floor_installed: false,
            floor_token: 0,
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
        let err = match apply_with_ops(cfg(), &state_path, ops.clone(), None) {
            Ok(_) => panic!("DNS failure must refuse the connect"),
            Err(e) => e,
        };
        assert!(format!("{:#}", err).contains("DNS"), "{:#}", err);
        let got = ops.entries();
        // Every installed route was rolled back.
        assert!(
            got.contains(&"del_cover 0.0.0.0/1 dev utun5".to_string()),
            "{:?}",
            got
        );
        assert!(
            got.contains(&"del_cover 8000::/1 dev utun5".to_string()),
            "{:?}",
            got
        );
        assert!(
            got.contains(&"del_host 203.0.113.7".to_string()),
            "{:?}",
            got
        );
        assert!(got.contains(&"restore_dns".to_string()), "{:?}", got);
        // The floor is KEPT for the retry: the state file survives with
        // floor_installed so stop/give-up/crash restore can undo it.
        assert!(!got.contains(&"remove_floor".to_string()), "{:?}", got);
        let st = read_state(&state_path, true).expect("state file kept");
        assert!(st.floor_installed);
        assert!(st.covering_installed.is_empty());
    }

    #[test]
    fn empty_dns_servers_refuse_before_touching_anything() {
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let mut c = cfg();
        c.dns_servers = vec![];
        let err = match apply_with_ops(c, &state_path, ops.clone(), None) {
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
        assert!(apply_with_ops(c, &dir.path().join("s.json"), ops, None).is_err());
    }
    #[test]
    fn failed_reconnect_attempt_keeps_floor_and_dns() {
        // A reconnect carries DNS+floor forward; if the attempt fails, the
        // rollback must undo ONLY this attempt's routes — the floor stays,
        // DNS stays (fail closed), and the DNS-only record is rewritten.
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let carried = DnsCarried {
            backup: DnsBackup {
                entries: vec![DnsEntry {
                    scope: "Wi-Fi".into(),
                    original: None,
                }],
            },
            dns_we_set: vec![IpAddr::from([10, 200, 0, 1])],
            tun_name: "utun9".to_string(),
            floor_token: 7,
        };
        // MockOps fail_on matches the RECORDED op string ("add_cover …").
        *ops.fail_on.lock().unwrap() = Some("add_cover".to_string());
        let res = apply_with_ops(cfg(), &state_path, ops.clone(), Some(carried));
        assert!(res.is_err());
        let log = ops.log.lock().unwrap();
        // No new floor install (carried), no DNS restore, no floor removal.
        assert!(
            !log.iter().any(|c| c.starts_with("install_floor")),
            "{:?}",
            *log
        );
        assert!(
            !log.iter().any(|c| c.starts_with("restore_dns")),
            "{:?}",
            *log
        );
        assert!(
            !log.iter().any(|c| c.starts_with("remove_floor")),
            "{:?}",
            *log
        );
        assert!(
            !log.iter().any(|c| c.starts_with("capture_dns")),
            "{:?}",
            *log
        );
        // The state file survives as a DNS-only record with the carried backup.
        let st = read_state(&state_path, true).expect("state file rewritten");
        assert_eq!(st.dns_backup.entries.len(), 1);
        assert!(st.covering_installed.is_empty());
        assert!(st.host_routes_installed.is_empty());
        assert!(st.floor_installed);
        assert_eq!(st.floor_token, 7);
    }

    #[test]
    fn carried_restore_releases_the_floor_token() {
        // The in-memory fallback path must release the pf enable token
        // like both state-file paths do — otherwise pf stays enabled
        // under our reference until reboot.
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let carried = DnsCarried {
            backup: DnsBackup {
                entries: vec![DnsEntry {
                    scope: "Wi-Fi".into(),
                    original: None,
                }],
            },
            dns_we_set: vec![IpAddr::from([10, 200, 0, 1])],
            tun_name: "utun9".to_string(),
            floor_token: 42,
        };
        restore_from_carried(&ops, &carried, &state_path);
        let log = ops.entries();
        assert!(log.iter().any(|c| c == "release_floor 42"), "{log:?}");

        let ops2 = MockOps::new();
        let carried_no_token = DnsCarried {
            backup: DnsBackup { entries: vec![] },
            dns_we_set: vec![],
            tun_name: "utun9".to_string(),
            floor_token: 0,
        };
        restore_from_carried(&ops2, &carried_no_token, &state_path);
        let log2 = ops2.entries();
        assert!(
            !log2.iter().any(|c| c.starts_with("release_floor")),
            "{log2:?}"
        );
    }

    #[test]
    fn reconnect_carried_skips_capture_and_floor_install() {
        // Successful reconnect: the backup and token come from the handoff,
        // capture_dns and install_floor are never called, and the final
        // state keeps the carried backup and token.
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let carried = DnsCarried {
            backup: DnsBackup {
                entries: vec![DnsEntry {
                    scope: "Wi-Fi".into(),
                    original: None,
                }],
            },
            dns_we_set: vec![IpAddr::from([10, 200, 0, 1])],
            tun_name: "utun9".to_string(),
            floor_token: 42,
        };
        let guard = apply_with_ops(cfg(), &state_path, ops.clone(), Some(carried)).expect("apply");
        {
            let log = ops.log.lock().unwrap();
            assert!(
                !log.iter().any(|c| c.starts_with("capture_dns")),
                "{:?}",
                *log
            );
            assert!(
                !log.iter().any(|c| c.starts_with("install_floor")),
                "{:?}",
                *log
            );
        } // release the mock's log mutex BEFORE dropping the guard — the
          // guard's restore logs through the same mutex and would deadlock.
        let st = read_state(&state_path, true).expect("state");
        assert_eq!(st.dns_backup.entries.len(), 1);
        assert_eq!(st.floor_token, 42);
        assert!(st.floor_installed);
        drop(guard);
    }

    #[test]
    fn first_connect_floor_failure_leaves_no_state() {
        // The floor itself never went in: nothing is held, so the failed
        // attempt leaves no state file and nothing to hand to a retry.
        let ops = MockOps::new();
        ops.fail_next_op_named("install_floor");
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        assert!(apply_with_ops(cfg(), &state_path, ops.clone(), None).is_err());
        let got = ops.entries();
        assert!(!got.contains(&"remove_floor".to_string()), "{:?}", got);
        assert!(!state_path.exists(), "nothing held — no state file");
        assert!(carried_from_state_file_inner(&state_path, true).is_none());
    }

    #[test]
    fn first_connect_failure_hands_floor_and_dns_to_the_retry() {
        // The device-run fail-open: a failed FIRST connect used to drop the
        // floor and DNS, so the retry slept with traffic in the clear (8 of
        // the device run's own probes leaked to the router there). Now the
        // failed attempt keeps both, the state file hands them to the
        // retry, and the retry neither re-installs the floor (a second
        // pfctl -E token would strand pf enabled) nor re-captures DNS.
        let ops = MockOps::new();
        *ops.probe_via.lock().unwrap() = Some(false);
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        assert!(apply_with_ops(cfg(), &state_path, ops.clone(), None).is_err());
        {
            let got = ops.entries();
            assert!(!got.contains(&"remove_floor".to_string()), "{:?}", got);
            assert!(!got.contains(&"restore_dns".to_string()), "{:?}", got);
        }

        let carried = carried_from_state_file_inner(&state_path, true)
            .expect("a failed attempt leaves a carried record for the retry");
        assert_eq!(carried.backup.entries.len(), 1);

        // The retry, with the carried record, succeeds without touching the
        // floor install or the DNS capture.
        *ops.probe_via.lock().unwrap() = None;
        let before = ops.entries().len();
        let guard =
            apply_with_ops(cfg(), &state_path, ops.clone(), Some(carried)).expect("retry applies");
        let delta = &ops.entries()[before..];
        assert!(
            !delta.iter().any(|c| c.starts_with("install_floor")),
            "{delta:?}"
        );
        assert!(
            !delta.iter().any(|c| c.starts_with("capture_dns")),
            "{delta:?}"
        );
        let st = read_state(&state_path, true).expect("state");
        assert!(st.floor_installed);

        // The final restore (stop) removes everything and the state file.
        drop(guard);
        let got = ops.entries();
        assert!(got.contains(&"remove_floor".to_string()), "{:?}", got);
        assert!(got.contains(&"restore_dns".to_string()), "{:?}", got);
        assert!(!state_path.exists());
    }

    #[test]
    fn retry_after_failure_before_capture_still_captures_dns() {
        // First attempt fails AFTER the floor install but BEFORE the DNS
        // capture: the retry gets a carried record with an EMPTY backup and
        // must still capture — skipping it (a `carried.is_none()` gate)
        // would set tunnel DNS with no backup to restore on stop.
        let ops = MockOps::new();
        ops.fail_next_op_named("add_cover");
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        assert!(apply_with_ops(cfg(), &state_path, ops.clone(), None).is_err());
        let carried = carried_from_state_file_inner(&state_path, true)
            .expect("the floor is held — a carried record exists");
        assert!(carried.backup.entries.is_empty(), "failed before capture");

        *ops.fail_on.lock().unwrap() = None; // disarm for the retry
        let before = ops.entries().len();
        let guard =
            apply_with_ops(cfg(), &state_path, ops.clone(), Some(carried)).expect("retry applies");
        let delta = &ops.entries()[before..];
        assert!(
            delta.iter().any(|c| c.starts_with("capture_dns")),
            "{delta:?}"
        );
        assert!(
            !delta.iter().any(|c| c.starts_with("install_floor")),
            "{delta:?}"
        );
        drop(guard);
    }

    #[test]
    fn v6_blackholes_recorded_and_removed_at_restore() {
        // No v6 lease: ::/1 and 8000::/1 go in as blackholes, are recorded
        // in the state file, and the final restore deletes them — the
        // #52-era builds left them behind on the test Mac, and the delete path
        // must cover the v6 pair like the v4 one.
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let guard = apply_with_ops(cfg(), &state_path, ops.clone(), None).expect("apply");
        let st = read_state(&state_path, true).expect("state");
        assert!(st.covering_installed.contains(&"::/1".to_string()));
        assert!(st.covering_installed.contains(&"8000::/1".to_string()));
        let before = ops.entries().len();
        drop(guard);
        let delta = &ops.entries()[before..];
        assert!(
            delta.contains(&"del_cover ::/1 dev utun5".to_string()),
            "{delta:?}"
        );
        assert!(
            delta.contains(&"del_cover 8000::/1 dev utun5".to_string()),
            "{delta:?}"
        );
    }

    #[test]
    fn already_present_v6_blackhole_not_recorded_not_removed() {
        // A leftover discard route (a crashed older client's) is used as
        // the fail-closed cover but NOT adopted: it is not recorded in the
        // state file and the final restore never deletes it.
        let ops = MockOps::new();
        *ops.already_present_v6.lock().unwrap() = true;
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let guard = apply_with_ops(cfg(), &state_path, ops.clone(), None).expect("apply");
        let st = read_state(&state_path, true).expect("state");
        assert_eq!(
            st.covering_installed,
            vec!["0.0.0.0/1".to_string(), "128.0.0.0/1".to_string()]
        );
        let before = ops.entries().len();
        drop(guard);
        let delta = &ops.entries()[before..];
        assert!(!delta.iter().any(|c| c.contains("::/1")), "{delta:?}");
    }

    #[test]
    fn floor_reloaded_when_retry_lands_on_a_new_tun() {
        // A carried floor names the OLD tun device in its pass rules. A
        // retry on a different utun must reload the rules atomically (same
        // anchor, token kept, no new enable) or the floor blocks the
        // tunnel itself while the client reports connected.
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let carried = DnsCarried {
            backup: DnsBackup {
                entries: vec![DnsEntry {
                    scope: "Wi-Fi".into(),
                    original: None,
                }],
            },
            dns_we_set: vec![IpAddr::from([10, 200, 0, 1])],
            tun_name: "utun9".to_string(),
            floor_token: 42,
        };
        let guard = apply_with_ops(cfg(), &state_path, ops.clone(), Some(carried)).expect("apply");
        {
            let log = ops.log.lock().unwrap();
            assert!(
                log.iter()
                    .any(|c| c == "reload_floor 1 relay(s) utun9 -> utun5"),
                "{:?}",
                *log
            );
            assert!(
                !log.iter().any(|c| c.starts_with("install_floor")),
                "no new enable/token on a carried floor: {:?}",
                *log
            );
        }
        let st = read_state(&state_path, true).expect("state");
        assert_eq!(st.floor_token, 42, "the carried token survives the reload");
        drop(guard);
    }

    #[test]
    fn floor_kept_without_reload_on_same_tun() {
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let carried = DnsCarried {
            backup: DnsBackup {
                entries: vec![DnsEntry {
                    scope: "Wi-Fi".into(),
                    original: None,
                }],
            },
            dns_we_set: vec![IpAddr::from([10, 200, 0, 1])],
            tun_name: "utun5".to_string(), // same as cfg()
            floor_token: 42,
        };
        let guard = apply_with_ops(cfg(), &state_path, ops.clone(), Some(carried)).expect("apply");
        {
            let log = ops.log.lock().unwrap();
            assert!(
                !log.iter().any(|c| c.starts_with("reload_floor")),
                "same device — no reload: {:?}",
                *log
            );
            assert!(
                !log.iter().any(|c| c.starts_with("install_floor")),
                "{:?}",
                *log
            );
        }
        drop(guard);
    }

    #[test]
    fn floor_token_flows_to_state_and_release() {
        // A mock that only returns token 0 lets "drop the token" survive
        // (Maya's M5a). With a non-zero token, the state file must carry it
        // and the final restore must release exactly it.
        let ops = MockOps::new();
        *ops.floor_token.lock().unwrap() = 42;
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let guard = apply_with_ops(cfg(), &state_path, ops.clone(), None).expect("apply");
        let st = read_state(&state_path, true).expect("state");
        assert_eq!(st.floor_token, 42);
        drop(guard);
        let got = ops.entries();
        assert!(got.contains(&"release_floor 42".to_string()), "{:?}", got);
    }

    #[test]
    fn floor_reload_failure_refuses_and_keeps_the_old_tun_in_state() {
        // Maya's round-8 medium: a failed reload must (a) refuse the
        // attempt and (b) leave the state file naming the OLD device —
        // the live floor's rules still do. Otherwise the next retry sees
        // "same tun", skips the reload, and reports connected behind a
        // floor that passes only the dead device.
        let ops = MockOps::new();
        *ops.fail_on.lock().unwrap() = Some("reload_floor".to_string());
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let carried = DnsCarried {
            tun_name: "utun9".to_string(),
            ..carried()
        };
        let err = apply_with_ops(cfg(), &state_path, ops.clone(), Some(carried))
            .err()
            .expect("reload failure must refuse the attempt");
        assert!(format!("{:#}", err).contains("reload blocking floor"), "{:#}", err);
        let st = read_state(&state_path, true).expect("state");
        assert_eq!(st.tun_name, "utun9", "the state names the rules' actual device");
        // The retry picks up the old name, so it reloads again — and with
        // the fault cleared, succeeds.
        *ops.fail_on.lock().unwrap() = None;
        let kept = carried_from_state_file_inner(&state_path, true).expect("handoff kept");
        assert_eq!(kept.tun_name, "utun9");
        let guard = apply_with_ops(cfg(), &state_path, ops.clone(), Some(kept)).expect("retry");
        let got = ops.entries();
        assert!(
            got.contains(&"reload_floor 1 relay(s) utun9 -> utun5".to_string()),
            "{:?}",
            got
        );
        drop(guard);
    }

    fn carried() -> DnsCarried {
        DnsCarried {
            backup: DnsBackup {
                entries: vec![DnsEntry {
                    scope: "Wi-Fi".into(),
                    original: None,
                }],
            },
            dns_we_set: vec![IpAddr::from([10, 200, 0, 1])],
            tun_name: "utun5".to_string(),
            floor_token: 7,
        }
    }

    #[test]
    fn carried_after_failed_apply_reads_the_kept_handoff() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        // No file: keep (or lack) the in-memory record.
        assert!(carried_after_failed_apply_inner(Some(carried()), &state_path, true).is_some());
        assert!(carried_after_failed_apply_inner(None, &state_path, true).is_none());
        // A held record in the file wins over the in-memory one.
        let state = State {
            version: STATE_VERSION,
            pid: std::process::id(),
            relay_addrs: vec![],
            tun_name: "utun9".to_string(),
            gateway: Gateway {
                ip: IpAddr::from([192, 0, 2, 1]),
                iface: "en0".into(),
            },
            dns_backup: DnsBackup {
                entries: vec![DnsEntry {
                    scope: "Wi-Fi".into(),
                    original: None,
                }],
            },
            dns_we_set: vec![IpAddr::from([10, 200, 0, 1])],
            covering_installed: vec![],
            host_routes_installed: vec![],
            has_v6_lease: false,
            gateway_v6: None,
            floor_installed: true,
            floor_token: 42,
        };
        write_state(&state_path, &state).unwrap();
        let got = carried_after_failed_apply_inner(Some(carried()), &state_path, true)
            .expect("held record");
        assert_eq!(got.floor_token, 42, "the file's record wins");
        assert_eq!(got.tun_name, "utun9");
        // Nothing held in the file: fall back to the in-memory record.
        let mut empty = state.clone();
        empty.dns_backup = DnsBackup::default();
        empty.floor_installed = false;
        empty.floor_token = 0;
        write_state(&state_path, &empty).unwrap();
        let got = carried_after_failed_apply_inner(Some(carried()), &state_path, true)
            .expect("in-memory fallback");
        assert_eq!(got.floor_token, 7);
    }

    /// F3 (Maya's gate): a reconnect with a CHANGED effective list must
    /// update and persist dns_we_set after set_dns — otherwise the
    /// watchdog reapplies the old carried list every 2s.
    #[test]
    fn reconnect_with_changed_list_persists_new_dns_we_set() {
        let ops = MockOps::new();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let carried = DnsCarried {
            backup: DnsBackup {
                entries: vec![DnsEntry {
                    scope: "Wi-Fi".into(),
                    original: None,
                }],
            },
            dns_we_set: vec![IpAddr::from([9, 9, 9, 9])], // the OLD list
            tun_name: "utun9".to_string(),
            floor_token: 42,
        };
        let guard = apply_with_ops(cfg(), &state_path, ops.clone(), Some(carried)).expect("apply");
        let st = read_state(&state_path, true).expect("state");
        assert_eq!(
            st.dns_we_set,
            cfg().dns_servers,
            "persisted dns_we_set is the list we actually set, not the carried one"
        );
        drop(guard);
    }
}
