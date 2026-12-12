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

//! macOS route + DNS operations: /sbin/route for routes, networksetup for
//! DNS (per network service, recording each prior value). All argv, no shell.
//! The process must be root; the caller refuses to start unprivileged.

use std::net::IpAddr;
use std::process::Command;

use anyhow::{bail, Context, Result};

use super::routes::{CoveringAdd, DnsBackup, DnsEntry, Gateway, NetOps};

/// argv for `route -n get`: macOS `route` refuses a bare IPv6 address
/// ("bad address") unless the family is given explicitly with -inet6 —
/// without it every v6 probe fails and route setup can never succeed
/// (the 2026-12-09 device run on the test Mac).
fn route_get_argv(addr_s: &str, is_v6: bool) -> Vec<&str> {
    let mut argv = vec!["/sbin/route", "-n", "get"];
    if is_v6 {
        argv.push("-inet6");
    }
    argv.push(addr_s);
    argv
}

/// What `route -n get -inet6 <prefix>` reported about an existing v6
/// route. macOS prints nothing on stdout — and even exits 0 — when the
/// route is not in the table, so presence is the `interface:` line.
struct V6RouteProbe {
    interface: String,
    /// RTF_BLACKHOLE or RTF_REJECT: v6 traffic is discarded, which is the
    /// fail-closed state the no-lease covering routes exist for.
    discards: bool,
}

fn parse_route_get_v6(out: &str) -> Option<V6RouteProbe> {
    let mut interface: Option<String> = None;
    let mut flags = String::new();
    for line in out.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("interface:") {
            interface = Some(v.trim().to_string());
        } else if let Some(v) = t.strip_prefix("flags:") {
            flags = v.trim().to_string();
        }
    }
    Some(V6RouteProbe {
        interface: interface?,
        discards: flags.contains("BLACKHOLE") || flags.contains("REJECT"),
    })
}

/// Whether a covering route reported by `route -n get` is ours to delete:
/// on our device, or (v6 only) a discard route — discard routes bind lo0,
/// so the device check alone never matches them (that is how stale ::/1
/// and 8000::/1 blackholes survived restores). `None` = the route is gone
/// (macOS prints nothing on stdout, and even exits 0, for a missing
/// route).
/// The interface the visible covering route sits on.
fn covering_route_interface(prefix: &str, get_out: &str) -> Option<String> {
    if prefix.contains(':') {
        parse_route_get_v6(get_out).map(|p| p.interface)
    } else {
        get_out
            .lines()
            .find_map(|l| l.trim().strip_prefix("interface:"))
            .map(|i| i.trim().to_string())
    }
}

fn covering_delete_owned(prefix: &str, tun_name: &str, get_out: Option<&str>) -> bool {
    match get_out {
        Some(out) if prefix.contains(':') => match parse_route_get_v6(out) {
            Some(p) => p.interface == tun_name || p.discards,
            None => false,
        },
        Some(out) => out
            .lines()
            .find_map(|l| l.trim().strip_prefix("interface:"))
            .map(|i| i.trim() == tun_name)
            .unwrap_or(false),
        None => false,
    }
}

#[derive(Clone)]
pub struct MacOsOps;

fn run(argv: &[&str]) -> Result<String> {
    let (bin, args) = argv.split_first().context("empty argv")?;
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("spawn {}", bin))?;
    if !out.status.success() {
        bail!(
            "{} failed ({}): {}",
            argv.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}
/// Output of a stdin-fed command.
struct RunStdinOut {
    stdout: String,
    stderr: String,
}

/// run() variant feeding `input` to stdin and returning BOTH streams:
/// pfctl's parse diagnostics go to stderr, its normalized rules to
/// stdout, and both matter.
fn run_stdin_both(argv: &[&str], input: &str) -> Result<RunStdinOut> {
    let (bin, args) = argv.split_first().context("empty argv")?;
    let mut child = Command::new(bin)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .with_context(|| format!("spawn {}", bin))?;
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().context("child stdin")?;
        stdin
            .write_all(input.as_bytes())
            .with_context(|| format!("write stdin for {}", bin))?;
    }
    let out = child
        .wait_with_output()
        .with_context(|| format!("wait for {}", bin))?;
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if !out.status.success() {
        bail!(
            "{} failed with status {}: {}",
            bin,
            out.status,
            stderr.trim()
        );
    }
    Ok(RunStdinOut {
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr,
    })
}

/// pfctl prints a fixed warning to stderr on EVERY `-f` use ("Use of -f
/// option, could result in flushing of rules"), even for a valid ruleset
/// — so non-empty stderr is NOT a failure signal by itself. Strip exactly
/// that known block and treat whatever remains (real parse errors look
/// like `stdin:1: unknown icmp6-type neighborsol`) as the failure.
fn filter_pfctl_stderr(stderr: &str) -> String {
    let mut kept = Vec::new();
    let mut warning_continuations_left = 0;
    for line in stderr.lines() {
        let trimmed = line.trim();
        if warning_continuations_left > 0 {
            // The warning's continuation lines, matched by their exact
            // TEXT: the real output has NO leading space on them
            // (recorded live with cat -e), so a starts-with-space rule
            // would keep them as leftovers and refuse every connect.
            if trimmed == "present in the main ruleset added by the system at startup."
                || trimmed == "See /etc/pf.conf for further details."
            {
                warning_continuations_left -= 1;
                continue;
            }
            warning_continuations_left = 0;
        }
        if trimmed == "pfctl: Use of -f option, could result in flushing of rules" {
            warning_continuations_left = 2;
            continue;
        }
        // Loading rules while pf is DISABLED always prints this pair
        // (no ALTQ in the XNU kernel): informational, not a failure —
        // recorded live on a pf-disabled Mac during the #67 device run.
        if trimmed == "No ALTQ support in kernel" || trimmed == "ALTQ related functions disabled" {
            continue;
        }
        if !trimmed.is_empty() {
            kept.push(trimmed);
        }
    }
    kept.join(
        "
",
    )
}

/// Rule lines from `pfctl -nvf -` output: only `pass`/`block` rule
/// statements count (verbose output may carry header lines). This is the
/// normalized form `-sr` shows after the load.
fn normalized_rule_lines(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("pass ") || l.starts_with("block "))
        .map(str::to_string)
        .collect()
}

/// run() variant returning STDERR: `pfctl -E` prints the enable token
/// on stderr, not stdout.
fn run_stderr(argv: &[&str]) -> Result<String> {
    let (bin, args) = argv.split_first().context("empty argv")?;
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("run {}", bin))?;
    if !out.status.success() {
        bail!(
            "{} failed with status {}: {}",
            bin,
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&out.stderr).to_string())
}

/// The blocking-floor ruleset. Pass rules come FIRST (quick), so the
/// block at the end only catches what is not already passed; DHCP
/// renewals and IPv6 neighbour discovery are passed, or a long session
/// loses its lease or its v6 gateway. All other LAN traffic is blocked
/// while connected (deliberate). Kept as a pure function so tests can
/// assert the exact generated text.
/// `tun_name` is `None` for the PRE-CONNECT floor (the device does not
/// exist yet): the floor then passes only loopback, DHCP, neighbour
/// discovery and the relay, and blocks everything else — the same
/// fail-closed posture, just without the tunnel's pass rules.
fn floor_rules(relays: &[IpAddr], tun_name: Option<&str>) -> String {
    let mut rules = String::new();
    rules.push_str("# rvpn blocking floor — managed by the client; do not edit.\n");
    rules.push_str("pass out quick on lo0 inet all\n");
    rules.push_str("pass out quick on lo0 inet6 all\n");
    if let Some(tun) = tun_name {
        rules.push_str(&format!("pass out quick on {} inet all\n", tun));
        rules.push_str(&format!("pass out quick on {} inet6 all\n", tun));
    }
    rules.push_str("pass out quick inet proto udp from any port 68 to any port 67\n");
    rules.push_str("pass out quick inet6 proto udp from any port 546 to any port 547\n");
    rules.push_str("pass out quick inet6 proto ipv6-icmp to fe80::/10\n");
    // pf's icmp6-type names are neighbrsol/neighbradv (NOT neighborsol/
    // neighboradv — those do not parse).
    rules.push_str(
        "pass out quick inet6 proto ipv6-icmp icmp6-type { routersol, routeradv, neighbrsol, neighbradv }\n",
    );
    for relay in relays {
        let family = if relay.is_ipv4() { "inet" } else { "inet6" };
        rules.push_str(&format!("pass out quick {} to {}\n", family, relay));
    }
    rules.push_str("block return out quick inet all\n");
    rules.push_str("block return out quick inet6 all\n");
    rules
}

impl MacOsOps {
    /// The MAIN ruleset must actually evaluate our anchor. A custom or
    /// flushed pf.conf without the com.apple/* wildcard reference leaves
    /// the floor silently inert while we report fail-closed — refuse.
    fn check_main_ruleset(&self) -> Result<()> {
        let main_rules = run(&["/sbin/pfctl", "-sr"])?;
        if !main_rules.contains("anchor \"com.apple/*\"") {
            bail!(
                "main pf ruleset does not evaluate anchor com.apple/* — refusing to load the floor"
            );
        }
        Ok(())
    }

    /// Normalize + load + verify the floor rules for `tun_name` in our
    /// anchor. Does NO cleanup on failure — the caller decides (first
    /// install flushes the anchor; a reload puts the old rules back).
    /// Returns the number of normalized rules verified.
    fn load_floor_rules(&self, relays: &[IpAddr], tun_name: Option<&str>) -> Result<usize> {
        let rules = floor_rules(relays, tun_name);
        // pf REWRITES rule text on parse (`from any` is added, port lists
        // become `port =`, flags/keep-state are appended, an icmp6-type
        // list expands to one rule per type), so comparing `-sr` to the
        // input text fails on every connect. Get the expected normalized
        // form from pf itself: `-nvf -` parses WITHOUT loading and prints
        // the same normalized text `-sr` will show.
        let norm = run_stdin_both(
            &["/sbin/pfctl", "-a", "com.apple/rvpn", "-nvf", "-"],
            &rules,
        )?;
        // stderr carries pfctl's fixed `-f` warning on every call —
        // strip exactly that known block; anything left (a real parse
        // error like `stdin:1: unknown icmp6-type neighborsol`) fails.
        let leftover = filter_pfctl_stderr(&norm.stderr);
        if !leftover.trim().is_empty() {
            bail!(
                "pfctl -nvf - reported errors on stderr — floor ruleset not loadable: {}",
                leftover.trim()
            );
        }
        let expected = normalized_rule_lines(&norm.stdout);
        if expected.is_empty() {
            bail!("pfctl -nvf - produced no rules from our floor ruleset");
        }
        // Load the ruleset atomically. `pfctl -f -` can print a parse
        // error to stderr and STILL exit 0 (verified with a bad
        // icmp6-type name) — non-empty stderr is a failure.
        let load_out = run_stdin_both(&["/sbin/pfctl", "-a", "com.apple/rvpn", "-f", "-"], &rules)?;
        let leftover = filter_pfctl_stderr(&load_out.stderr);
        if !leftover.trim().is_empty() {
            bail!(
                "pfctl -f - reported errors on stderr — floor ruleset not loaded: {}",
                leftover.trim()
            );
        }
        // Verify: every normalized rule we loaded must be present in
        // `-sr`. A partial parse (one bad line drops the rest) would
        // otherwise hide behind a single matching line.
        let shown = run(&["/sbin/pfctl", "-a", "com.apple/rvpn", "-sr"])?;
        for line in &expected {
            if !shown.contains(line) {
                bail!(
                    "pf floor verify failed: com.apple/rvpn is missing the rule `{}`",
                    line
                );
            }
        }
        Ok(expected.len())
    }
}

impl NetOps for MacOsOps {
    fn default_gateway(&self) -> Result<Gateway> {
        let out = run(&["/sbin/route", "-n", "get", "default"])?;
        let mut gw = None;
        let mut iface = None;
        for line in out.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix("gateway:") {
                gw = Some(v.trim().parse::<IpAddr>().context("parse gateway")?);
            } else if let Some(v) = line.strip_prefix("interface:") {
                iface = Some(v.trim().to_string());
            }
        }
        match (gw, iface) {
            (Some(ip), Some(iface)) => Ok(Gateway { ip, iface }),
            _ => bail!("no default route found"),
        }
    }

    fn default_gateway6(&self) -> Result<Option<Gateway>> {
        // Same parse as default_gateway, against the v6 table. No v6
        // default route is a normal case (v4-only network), so a failing
        // lookup maps to None — a parse error still propagates.
        let out = match run(&["/sbin/route", "-n", "get", "-inet6", "default"]) {
            Ok(o) => o,
            Err(_) => return Ok(None),
        };
        let mut gateway = None;
        let mut iface = None;
        for line in out.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix("gateway:") {
                gateway = v.trim().parse::<IpAddr>().ok();
            }
            if let Some(v) = line.strip_prefix("interface:") {
                iface = Some(v.trim().to_string());
            }
        }
        match (gateway, iface) {
            (Some(ip), Some(ifname)) => Ok(Some(Gateway { ip, iface: ifname })),
            _ => Ok(None),
        }
    }

    fn add_host_route(&self, relay: IpAddr, gw: &Gateway) -> Result<()> {
        let relay_s = relay.to_string();
        let gw_s = gw.ip.to_string();
        match relay {
            IpAddr::V4(_) => {
                run(&["/sbin/route", "-n", "add", "-host", &relay_s, &gw_s]).map(|_| ())
            }
            IpAddr::V6(_) => run(&[
                "/sbin/route",
                "-n",
                "add",
                "-inet6",
                "-host",
                &relay_s,
                &gw_s,
            ])
            .map(|_| ()),
        }
    }

    fn del_host_route(&self, relay: IpAddr) -> Result<()> {
        let relay_s = relay.to_string();
        match relay {
            IpAddr::V4(_) => run(&["/sbin/route", "-n", "delete", "-host", &relay_s]).map(|_| ()),
            IpAddr::V6(_) => {
                run(&["/sbin/route", "-n", "delete", "-inet6", "-host", &relay_s]).map(|_| ())
            }
        }
    }

    fn add_covering_route(
        &self,
        prefix: &str,
        tun_name: &str,
        v6_blackhole: bool,
    ) -> Result<CoveringAdd> {
        if prefix.contains(':') {
            if v6_blackhole {
                // A discard route may already be there (a crashed pre-fix
                // client left one, or another VPN installed its own). When
                // it discards, the fail-closed state we want is already in
                // place: leave it, and report AlreadyPresent so the caller
                // never records it — a route we did not install is never
                // adopted and never removed at restore. Any other owner (a
                // real interface, another VPN's tun) means v6 is NOT
                // covered: refuse.
                let probe = run(&["/sbin/route", "-n", "get", "-inet6", prefix]).ok();
                if let Some(p) = probe.as_deref().and_then(parse_route_get_v6) {
                    if p.discards {
                        return Ok(CoveringAdd::AlreadyPresent);
                    }
                    bail!(
                        "IPv6 covering route {} already exists via {} — refusing to connect",
                        prefix,
                        p.interface
                    );
                }
                run(&[
                    "/sbin/route",
                    "-n",
                    "add",
                    "-inet6",
                    "-net",
                    prefix,
                    "::1",
                    "-blackhole",
                ])
                .map(|_| CoveringAdd::Installed)
            } else {
                run(&[
                    "/sbin/route",
                    "-n",
                    "add",
                    "-inet6",
                    "-net",
                    prefix,
                    "-interface",
                    tun_name,
                ])
                .map(|_| CoveringAdd::Installed)
            }
        } else {
            run(&[
                "/sbin/route",
                "-n",
                "add",
                "-net",
                prefix,
                "-interface",
                tun_name,
            ])
            .map(|_| CoveringAdd::Installed)
        }
    }

    /// Delete only if the route still belongs to OUR device: deleting by
    /// prefix alone would remove another VPN's identical /1 routes. `route
    /// -n get` reports the interface; a mismatch (another VPN's route, or
    /// the kernel already dropped ours with the dead device) means SKIP,
    /// not delete.
    /// v6 exception: a discard route (blackhole/reject) always shows
    /// interface lo0, never our tun, so the device check alone would never
    /// match the no-lease covering routes — that is how stale ::/1 and
    /// 8000::/1 blackholes got left behind. Delete a v6 route when it is
    /// on our device OR when it discards; the caller only ever iterates
    /// routes WE recorded as installed, and an identical route cannot be
    /// added on top of ours while ours exists.
    fn del_covering_route(&self, prefix: &str, tun_name: &str) -> Result<()> {
        let get = if prefix.contains(':') {
            run(&["/sbin/route", "-n", "get", "-inet6", prefix])
        } else {
            run(&["/sbin/route", "-n", "get", prefix])
        };
        let owned = covering_delete_owned(prefix, tun_name, get.as_deref().ok());
        if owned {
            if prefix.contains(':') {
                let _ = run(&["/sbin/route", "-n", "delete", "-inet6", "-net", prefix])?;
            } else {
                let _ = run(&["/sbin/route", "-n", "delete", "-net", prefix])?;
            }
            return Ok(());
        }
        match get
            .as_deref()
            .ok()
            .and_then(|out| covering_route_interface(prefix, out))
        {
            // Another tunnel device owns the covering route (a second VPN
            // is connected) — leave it alone and say so.
            Some(iface) if iface.starts_with("utun") => {
                tracing::warn!(
                    "covering route {} is owned by another interface ({}) — leaving it alone",
                    prefix,
                    iface
                );
            }
            // `route get` fell through to the physical default: our /1
            // died with our device — not a conflict, not worth a warn.
            Some(_) | None => {
                tracing::debug!("covering route {} already gone with the device", prefix);
            }
        }
        Ok(())
    }

    fn capture_dns(&self) -> Result<DnsBackup> {
        let mut entries = Vec::new();
        for service in active_services()? {
            let original = get_dns_servers(&service)?;
            entries.push(DnsEntry {
                scope: service,
                original,
            });
        }
        if entries.is_empty() {
            bail!("no active network services — cannot set DNS (refusing to connect)");
        }
        Ok(DnsBackup { entries })
    }

    fn set_dns(&self, servers: &[IpAddr]) -> Result<()> {
        let args: Vec<String> = servers.iter().map(|s| s.to_string()).collect();
        for service in active_services()? {
            let mut argv = vec!["/usr/sbin/networksetup", "-setdnsservers", &service];
            argv.extend(args.iter().map(|s| s.as_str()));
            run(&argv)?;
        }
        Ok(())
    }

    fn restore_dns(&self, backup: &DnsBackup, still_ours: &[IpAddr]) -> Result<()> {
        // Continue per entry; only the aggregate failure propagates (the
        // caller keeps the state file when any entry failed, so a later
        // crash restore can retry the rest).
        let mut failed: Vec<String> = Vec::new();
        // A service that appeared mid-session has no backup entry but
        // carries our DNS; resetting it to Empty (DHCP) is the sensible
        // restore — otherwise it would stay pointed at the tunnel resolver
        // after stop.
        let known: Vec<&str> = backup.entries.iter().map(|e| e.scope.as_str()).collect();
        for service in active_services()? {
            if known.contains(&service.as_str()) {
                continue;
            }
            let current = get_dns_servers(&service)?;
            let ours: Vec<IpAddr> = still_ours.to_vec();
            match current {
                Some(cur) if cur == ours => {
                    tracing::info!(
                        "service {} appeared mid-session with our DNS — restoring to DHCP",
                        service
                    );
                    if let Err(e) = run(&[
                        "/usr/sbin/networksetup",
                        "-setdnsservers",
                        &service,
                        "Empty",
                    ]) {
                        failed.push(service.clone());
                        tracing::warn!(
                            "mid-session service restore for {} failed: {:#}",
                            service,
                            e
                        );
                    }
                }
                _ => {}
            }
        }
        for entry in &backup.entries {
            let current = match get_dns_servers(&entry.scope) {
                Ok(c) => c,
                Err(e) => {
                    failed.push(entry.scope.clone());
                    tracing::warn!("read current DNS for {} failed: {:#}", entry.scope, e);
                    continue;
                }
            };
            let ours: Vec<IpAddr> = still_ours.to_vec();
            // Restore only if the current value is still the one we set;
            // a user change meanwhile is left alone and logged.
            match &current {
                Some(cur) if *cur == ours => {}
                None if ours.is_empty() => {}
                other => {
                    tracing::info!(
                        "DNS for {} changed since we set it ({:?}) — leaving it",
                        entry.scope,
                        other
                    );
                    continue;
                }
            }
            let result = match &entry.original {
                Some(orig) => {
                    let args: Vec<String> = orig.iter().map(|s| s.to_string()).collect();
                    let mut argv = vec!["/usr/sbin/networksetup", "-setdnsservers", &entry.scope];
                    argv.extend(args.iter().map(|s| s.as_str()));
                    run(&argv).map(|_| ())
                }
                None => run(&[
                    "/usr/sbin/networksetup",
                    "-setdnsservers",
                    &entry.scope,
                    "Empty",
                ])
                .map(|_| ()),
            };
            if let Err(e) = result {
                failed.push(entry.scope.clone());
                tracing::warn!("restore DNS for {} failed: {:#}", entry.scope, e);
            }
        }
        if !failed.is_empty() {
            anyhow::bail!("DNS restore incomplete for: {}", failed.join(", "));
        }
        Ok(())
    }
    /// The blocking floor: an rvpn pf anchor. Everything leaving the host
    /// is rejected except loopback, the tun device, and the relay addresses
    /// — it survives the tun device going away, so the reconnect gap is
    /// blocked. The anchor namespaces our rules away from the user's
    /// own pf config; if pf is not enabled we enable it (tracked: restore
    /// disables it only when we enabled it).
    /// The blocking floor: rules in the com.apple/rvpn pf anchor (the stock
    /// /etc/pf.conf wildcard `anchor "com.apple/*"` evaluates it — a plain
    /// "rvpn" anchor is never consulted). Pass rules come FIRST (quick), so
    /// the block rule at the end can only catch what is not already passed;
    /// the block goes last. DHCP renewals and IPv6 neighbour discovery are
    /// passed, or a long session loses its lease/gateway. All LAN traffic
    /// IS blocked while connected (deliberate; printers/NAS go dark) —
    /// noted in the PR body. The ruleset is loaded atomically from stdin
    /// and verified afterwards.
    fn reload_floor(&self, relays: &[IpAddr], old_tun: &str, new_tun: &str) -> Result<()> {
        // No flush anywhere here: the OLD rules stay live until the new
        // ones verify, and go back in if the new ones fail — a reload
        // error must never open the floor mid-session.
        self.check_main_ruleset()?;
        match self.load_floor_rules(relays, Some(new_tun)) {
            Ok(n) => {
                tracing::info!(
                    "pf floor reloaded for the new tun device {} (was {}): {} rules verified",
                    new_tun,
                    old_tun,
                    n
                );
                Ok(())
            }
            Err(e) => {
                // An empty old_tun is the pre-connect floor: no device
                // rules to restore.
                let old = if old_tun.is_empty() { None } else { Some(old_tun) };
                let _ = self.load_floor_rules(relays, old);
                Err(e).context("reload pf floor for the new tun device (old rules restored)")
            }
        }
    }

    fn install_floor(&self, relays: &[IpAddr], tun_name: &str) -> Result<u64> {
        install_floor_inner(self, relays, Some(tun_name))
    }

    fn install_floor_pre(&self, relays: &[IpAddr]) -> Result<u64> {
        install_floor_inner(self, relays, None)
    }

    /// Release the pf enable token captured when WE enabled pf.
    fn release_floor(&self, token: u64) -> Result<()> {
        run(&["/sbin/pfctl", "-X", &token.to_string()])?;
        tracing::info!("pf enable token {} released", token);
        Ok(())
    }

    fn remove_floor(&self) -> Result<()> {
        // Flush ONLY the rules of our anchor: "-F all" would also drop the
        // global state table and kill every established flow system-wide.
        run(&["/sbin/pfctl", "-a", "com.apple/rvpn", "-F", "rules"])?;
        tracing::info!("pf floor removed (anchor com.apple/rvpn rules flushed)");
        Ok(())
    }

    fn resolves_via_tun(&self, addr: IpAddr, tun_name: &str) -> Result<bool> {
        let addr_s = addr.to_string();
        let out = run(&route_get_argv(&addr_s, addr.is_ipv6()))?;
        for line in out.lines() {
            if let Some(iface) = line.trim().strip_prefix("interface:") {
                return Ok(iface.trim() == tun_name);
            }
        }
        bail!("route -n get {} printed no interface line", addr)
    }

    fn dns_matches(&self, expected: &[IpAddr]) -> Result<bool> {
        for service in active_services()? {
            let current = get_dns_servers(&service)?.unwrap_or_default();
            if current != expected {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Active network services (skips disabled, marked with `*`).
fn active_services() -> Result<Vec<String>> {
    let out = run(&["/usr/sbin/networksetup", "-listallnetworkservices"])?;
    Ok(out
        .lines()
        .skip(1) // header line
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .map(str::to_string)
        .collect())
}

/// Current DNS servers for a service. `None` = DHCP ("There aren't any...").
fn get_dns_servers(service: &str) -> Result<Option<Vec<IpAddr>>> {
    let out = run(&["/usr/sbin/networksetup", "-getdnsservers", service])?;
    if out.contains("aren't any DNS Servers") {
        return Ok(None);
    }
    let mut ips = Vec::new();
    for line in out.lines() {
        let ip: IpAddr = line
            .trim()
            .parse()
            .with_context(|| format!("parse DNS server {:?} for {}", line, service))?;
        ips.push(ip);
    }
    if ips.is_empty() {
        return Ok(None);
    }
    Ok(Some(ips))
}

fn install_floor_inner(ops: &MacOsOps, relays: &[IpAddr], tun_name: Option<&str>) -> Result<u64> {
    // First install: on any failure the anchor is flushed, so a
    // refused connect never leaves an unrecorded (or stale) block.
    if let Err(e) = ops.check_main_ruleset() {
        let _ = run(&["/sbin/pfctl", "-a", "com.apple/rvpn", "-F", "rules"]);
        return Err(e);
    }
    let n = match ops.load_floor_rules(relays, tun_name) {
        Ok(n) => n,
        Err(e) => {
            let _ = run(&["/sbin/pfctl", "-a", "com.apple/rvpn", "-F", "rules"]);
            return Err(e);
        }
    };
    tracing::info!(
        "pf floor installed: {} rules loaded into anchor com.apple/rvpn and verified",
        n
    );
    // Enable pf if it is not already running and return the token WE
    // created (0 when pf was already enabled — the token belongs to
    // whoever enabled it and must not be released by us). The token
    // is persisted by the caller in the state file and released on
    // restore with pfctl -X.
    // `pfctl -E` prints the token on STDERR, not stdout, and
    // `pfctl -s info` has no token line — capture it here directly.
    // Any failure after the load flushes the block: install_floor
    // returning Err must never leave an unrecorded block on the host.
    let info = match run(&["/sbin/pfctl", "-s", "info"]) {
        Ok(i) => i,
        Err(e) => {
            let _ = run(&["/sbin/pfctl", "-a", "com.apple/rvpn", "-F", "rules"]);
            return Err(e);
        }
    };
    if !info.contains("Status: Enabled") {
        let enable_out = match run_stderr(&["/sbin/pfctl", "-E"]) {
            Ok(o) => o,
            Err(e) => {
                let _ = run(&["/sbin/pfctl", "-a", "com.apple/rvpn", "-F", "rules"]);
                return Err(e);
            }
        };
        let token = enable_out
            .lines()
            .find_map(|l| {
                l.trim()
                    .strip_prefix("Token")
                    .map(|t| t.trim().trim_start_matches(':').trim().to_string())
            })
            .and_then(|t| t.parse::<u64>().ok())
            .unwrap_or(0);
        if token == 0 {
            tracing::warn!(
                "pf enabled but no enable token parsed from pfctl -E output — pf will stay enabled after disconnect"
            );
        } else {
            tracing::info!("pf enabled by us (enable token {})", token);
        }
        Ok(token)
    } else {
        tracing::info!("pf was already enabled — not ours to release");
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pins the exact generated ruleset text: pf silently refuses rules
    /// it cannot parse, and the install path's only caller-visible signal
    /// is pfctl's exit status. Notably: pf's icmp6-type names are
    /// neighbrsol/neighbradv (checked against /sbin/pfctl on a real Mac).
    /// pfctl always prints a fixed warning block to stderr for `-f`
    /// calls, even with a valid ruleset — only what remains after
    /// stripping it is a failure signal.
    #[test]
    fn pfctl_stderr_known_warning_stripped() {
        // Real bytes recorded live (cat -e): the continuation lines have
        // NO leading space and a blank line follows.
        let warning_only = "pfctl: Use of -f option, could result in flushing of rules
present in the main ruleset added by the system at startup.
See /etc/pf.conf for further details.

";
        assert_eq!(filter_pfctl_stderr(warning_only).trim(), "");
        let parse_error = "pfctl: Use of -f option, could result in flushing of rules
present in the main ruleset added by the system at startup.
See /etc/pf.conf for further details.

stdin:1: unknown icmp6-type neighborsol
";
        assert_eq!(
            filter_pfctl_stderr(parse_error).trim(),
            "stdin:1: unknown icmp6-type neighborsol"
        );
        // A warning cut short (only one continuation) keeps the rest.
        let truncated = "pfctl: Use of -f option, could result in flushing of rules
unexpected next line
";
        assert_eq!(
            filter_pfctl_stderr(truncated).trim(),
            "unexpected next line"
        );
        // pf disabled: the ALTQ pair (real bytes from the #67 device
        // run, 2026-12-09) strips clean; anything else still fails.
        let altq = "No ALTQ support in kernel
ALTQ related functions disabled
";
        assert_eq!(filter_pfctl_stderr(altq).trim(), "");
        let altq_plus_error = "No ALTQ support in kernel
ALTQ related functions disabled
stdin:1: syntax error
";
        assert_eq!(
            filter_pfctl_stderr(altq_plus_error).trim(),
            "stdin:1: syntax error"
        );
    }

    /// Recorded `pfctl -nvf -` output for our ruleset (recorded on the
    /// dev Mac): pf rewrites rule text on parse, so the verify must
    /// compare against THIS form, not the input text.
    #[test]
    fn normalized_rules_extracted_from_recorded_nvf_output() {
        let recorded = "pass out quick on lo0 inet all flags S/SA keep state
pass out quick on utun8 inet all flags S/SA keep state
pass out quick inet from any to 203.0.113.7 flags S/SA keep state
pass out quick inet proto udp from any port = 68 to any port = 67 flags S/SA keep state
pass out quick inet proto udp from any port = 546 to any port = 547 flags S/SA keep state
pass out quick inet6 proto ipv6-icmp all icmp6-type routersol flags S/SA keep state
pass out quick inet6 proto ipv6-icmp all icmp6-type routeradv flags S/SA keep state
pass out quick inet6 proto ipv6-icmp all icmp6-type neighbrsol flags S/SA keep state
pass out quick inet6 proto ipv6-icmp all icmp6-type neighbradv flags S/SA keep state
pass out quick inet6 proto ipv6-icmp from any to fe80::/10 flags S/SA keep state
block return out quick inet all
block return out quick inet6 all
";
        let lines = normalized_rule_lines(recorded);
        assert_eq!(lines.len(), 12, "every normalized rule extracted");
        assert!(lines.iter().any(|l| l == "block return out quick inet all"));
        assert!(lines
            .iter()
            .any(|l| l.contains("port = 68 to any port = 67")));
        assert!(lines.iter().any(|l| l.contains("icmp6-type neighbrsol")));
        assert!(lines.iter().any(|l| l.contains("from any to fe80::/10")));
        // The input-text forms are NOT what pf shows: byte-comparing
        // floor_rules() against -sr would fail on every connect.
        let input = floor_rules(&["203.0.113.7".parse().unwrap()], Some("utun8"));
        assert!(input.contains("port 68 to any port 67"));
        assert!(!recorded.contains("port 68 to any port 67"));
    }

    #[test]
    fn pre_connect_floor_omits_tun_rules() {
        let rules = floor_rules(&[IpAddr::from([203, 0, 113, 7])], None);
        assert!(!rules.contains("on utun"), "no device exists pre-connect");
        assert!(rules.contains("pass out quick inet to 203.0.113.7"));
        let lines: Vec<&str> = rules.lines().collect();
        assert_eq!(lines[lines.len() - 2], "block return out quick inet all");
        assert_eq!(lines[lines.len() - 1], "block return out quick inet6 all");
        // The device variant adds exactly the two tun pass rules.
        let with_tun = floor_rules(&[IpAddr::from([203, 0, 113, 7])], Some("utun9"));
        assert!(with_tun.contains("pass out quick on utun9 inet all
"));
        assert!(with_tun.contains("pass out quick on utun9 inet6 all
"));
    }

    #[test]
    fn covering_route_interface_distinguishes_physical_from_utun() {
        let v4_en1 = "   route to: default\ndestination: 0.0.0.0/1\n    interface: en1\n";
        let v4_utun = "   route to: default\ndestination: 0.0.0.0/1\n    interface: utun7\n";
        assert_eq!(
            covering_route_interface("0.0.0.0/1", v4_en1).as_deref(),
            Some("en1"),
            "the physical default is not our route — no warn"
        );
        assert_eq!(
            covering_route_interface("0.0.0.0/1", v4_utun).as_deref(),
            Some("utun7")
        );
    }

    #[test]
    fn floor_rules_parse_shape() {
        let rules = floor_rules(
            &[
                IpAddr::from([203, 0, 113, 7]),
                IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]),
            ],
            Some("utun5"),
        );
        // Pass rules FIRST, block LAST — the block must be the final two
        // lines or the passes never match.
        let lines: Vec<&str> = rules.lines().collect();
        assert_eq!(lines[lines.len() - 2], "block return out quick inet all");
        assert_eq!(lines[lines.len() - 1], "block return out quick inet6 all");
        assert!(lines.iter().any(|l| *l == "pass out quick on lo0 inet all"));
        assert!(lines
            .iter()
            .any(|l| *l == "pass out quick on utun5 inet all"));
        assert!(lines
            .iter()
            .any(|l| *l == "pass out quick on utun5 inet6 all"));
        assert!(lines
            .iter()
            .any(|l| *l == "pass out quick inet proto udp from any port 68 to any port 67"));
        assert!(lines
            .iter()
            .any(|l| *l == "pass out quick inet6 proto ipv6-icmp to fe80::/10"));
        // The icmp6-type names pf actually parses.
        assert!(rules.contains("neighbrsol"), "{rules}");
        assert!(rules.contains("neighbradv"), "{rules}");
        assert!(!rules.contains("neighborsol"), "{rules}");
        assert!(!rules.contains("neighboradv"), "{rules}");
        assert!(rules.contains("pass out quick inet to 203.0.113.7"));
        assert!(rules.contains("pass out quick inet6 to 2001:db8::1"));
    }

    #[test]
    fn route_get_argv_has_inet6_for_v6() {
        // The device-run failure: a bare v6 address makes macOS `route`
        // answer "bad address" and every v6 probe failed. The family must
        // be explicit for v6 and absent for v4.
        assert_eq!(
            route_get_argv("2606:4700:4700::1111", true),
            vec!["/sbin/route", "-n", "get", "-inet6", "2606:4700:4700::1111"]
        );
        assert_eq!(
            route_get_argv("1.1.1.1", false),
            vec!["/sbin/route", "-n", "get", "1.1.1.1"]
        );
    }

    #[test]
    fn parse_route_get_v6_blackhole_real_bytes() {
        // Real bytes from the test Mac (2026-12-09, `route -n get -inet6 ::/1`
        // on the leftover blackhole). Note `destination:` prints as `::` —
        // the mask line carries the /1 — and the flags name BLACKHOLE.
        let sample = "   route to: ::\n destination: ::\n        mask: 8000::\n     gateway: ::1\n   interface: lo0\n        flags: <UP,GATEWAY,DONE,STATIC,BLACKHOLE,PRCLONING,GLOBAL>\n  recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire\n        0         0         0         0         0         0     16384         0\n";
        let p = parse_route_get_v6(sample).expect("a route is present");
        assert_eq!(p.interface, "lo0");
        assert!(p.discards);
        // Same shape without BLACKHOLE (a route via a real device): not a
        // discard route. Kills the mutation that drops the flags check.
        let real_route = sample
            .replace("interface: lo0", "interface: utun7")
            .replace(",BLACKHOLE", "");
        let p = parse_route_get_v6(&real_route).expect("a route is present");
        assert_eq!(p.interface, "utun7");
        assert!(!p.discards);
        // Not in table: empty stdout (macOS even exits 0) → None.
        assert!(parse_route_get_v6("").is_none());
    }

    #[test]
    fn covering_delete_owned_real_bytes() {
        // The delete decision on real bytes (Maya's M3a: dropping
        // `|| p.discards` must fail a test). The leftover-blackhole bytes:
        // discard route on lo0 — owned even though it is not our device.
        let blackhole = "   route to: ::\n destination: ::\n        mask: 8000::\n     gateway: ::1\n   interface: lo0\n        flags: <UP,GATEWAY,DONE,STATIC,BLACKHOLE,PRCLONING,GLOBAL>\n";
        assert!(covering_delete_owned("::/1", "utun5", Some(blackhole)));
        // A real route on a foreign device: NOT owned (that is someone
        // else's network). A real route on OUR device: owned.
        let foreign = blackhole
            .replace("interface: lo0", "interface: utun7")
            .replace(",BLACKHOLE", "");
        assert!(!covering_delete_owned("::/1", "utun5", Some(&foreign)));
        let ours = foreign.replace("interface: utun7", "interface: utun5");
        assert!(covering_delete_owned("::/1", "utun5", Some(&ours)));
        // Missing route (empty stdout): nothing to delete.
        assert!(!covering_delete_owned("::/1", "utun5", None));
        // v4 prefix: plain interface comparison.
        assert!(covering_delete_owned(
            "0.0.0.0/1",
            "utun5",
            Some("   interface: utun5\n")
        ));
        assert!(!covering_delete_owned(
            "0.0.0.0/1",
            "utun5",
            Some("   interface: utun7\n")
        ));
    }

    #[test]
    fn resolves_via_tun_v6_probe_never_bad_address() {
        // Call-site pin (Maya's M2b): the v6 probe must reach `route` with
        // -inet6. With the family flag missing, macOS answers "bad
        // address" — the ONLY outcome this test rejects. 2001:db8::/32 is
        // the v6 documentation prefix: with no v6 route the probe errors
        // (fine), with one it resolves through some interface (also fine).
        let addr: IpAddr = "2001:db8::1".parse().unwrap();
        match MacOsOps.resolves_via_tun(addr, "utun-no-such0") {
            Ok(_) => {}
            Err(e) => assert!(
                !format!("{:#}", e).contains("bad address"),
                "the v6 probe must pass -inet6: {:#}",
                e
            ),
        }
    }
}
