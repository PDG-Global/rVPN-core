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

//! Linux route + DNS operations: `ip` for routes; DNS via systemd-resolved
//! (resolvectl) or resolvconf. A raw /etc/resolv.conf rewrite is REFUSED —
//! it fights NetworkManager/DHCP hooks and can silently revert mid-session
//! (fail closed: no DNS control, no connect). All argv, no shell.

use std::net::IpAddr;
use std::process::Command;

use anyhow::{Context, Result, bail};

use super::routes::{CoveringAdd, DnsBackup, DnsEntry, Gateway, NetOps};

#[derive(Clone)]
pub struct LinuxOps {
    tun_name: String,
}

impl LinuxOps {
    /// /etc/resolv.conf must be the systemd-resolved stub (symlink to
    /// /run/systemd/resolve/stub-resolv.conf, or a file pointing at
    /// 127.0.0.53). Anything else means resolved never handles lookups and
    /// per-link DNS cannot take effect — refuse instead of leaking.
    fn verify_resolv_conf_is_stub() -> Result<()> {
        let p = std::path::Path::new("/etc/resolv.conf");
        if let Ok(target) = std::fs::read_link(p) {
            let t = target.to_string_lossy();
            if t.contains("systemd/resolve") {
                return Ok(());
            }
            bail!(
                "/etc/resolv.conf symlinks to {} — not the systemd-resolved stub; refusing to set link DNS",
                t
            );
        }
        let content = std::fs::read_to_string(p).context("read /etc/resolv.conf")?;
        if content.lines().any(|l| l.trim() == "nameserver 127.0.0.53") {
            Ok(())
        } else {
            bail!(
                "/etc/resolv.conf is a static file without the resolved stub (127.0.0.53) — refusing to set link DNS"
            )
        }
    }
}

impl LinuxOps {
    pub fn new(tun_name: String) -> Self {
        Self { tun_name }
    }
}

/// Absolute, root-owned paths for the binaries we run as root — never a
/// PATH lookup.
const IP_CANDIDATES: &[&str] = &["/usr/sbin/ip", "/sbin/ip", "/bin/ip", "/usr/bin/ip"];
const RESOLVECTL_CANDIDATES: &[&str] = &[
    "/usr/bin/resolvectl",
    "/usr/sbin/resolvectl",
    "/bin/resolvectl",
];
const RESOLVCONF_CANDIDATES: &[&str] = &["/usr/sbin/resolvconf", "/sbin/resolvconf"];
const NFT_CANDIDATES: &[&str] = &["/usr/sbin/nft", "/sbin/nft"];

fn bin(candidates: &[&'static str]) -> Result<&'static str> {
    for c in candidates {
        if std::path::Path::new(c).exists() {
            return Ok(c);
        }
    }
    anyhow::bail!("none of {:?} exists on this host", candidates)
}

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
/// run() variant that feeds `input` to the child's stdin (nft -f - loads
/// the ruleset atomically from stdin).
fn run_stdin(argv: &[&str], input: &str) -> Result<String> {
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
    if !out.status.success() {
        bail!(
            "{} failed with status {}: {}",
            bin,
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Which DNS mechanism the system offers. resolvectl wins when both exist.
#[derive(Debug, Clone, Copy, PartialEq)]
enum DnsMechanism {
    Resolvectl,
    Resolvconf,
}

fn detect_dns_mechanism() -> Result<DnsMechanism> {
    if bin(RESOLVECTL_CANDIDATES).is_ok()
        && Command::new(bin(RESOLVECTL_CANDIDATES).unwrap())
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    {
        return Ok(DnsMechanism::Resolvectl);
    }
    if bin(RESOLVCONF_CANDIDATES).is_ok()
        && Command::new(bin(RESOLVCONF_CANDIDATES).unwrap())
            .arg("--help")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    {
        return Ok(DnsMechanism::Resolvconf);
    }
    bail!(
        "neither resolvectl nor resolvconf found — refusing to connect: \
         without per-link DNS control the tunnel cannot take over DNS safely, \
         and rewriting /etc/resolv.conf directly can silently revert \
         mid-session (DNS leak). Install systemd-resolved or resolvconf."
    )
}

/// The rvpn_floor nft ruleset for `tun_name`. Shared by install_floor and
/// reload_floor. `destroy` needs nft >=1.0.7 and kernel >=6.3 (Ubuntu
/// 22.04, Debian 12 and RHEL 9 do not have it) — use the portable idiom:
/// add (a no-op when the table exists), delete (clears the old contents),
/// then redeclare the full table, all in one atomic -f - transaction.
/// `tun_name` is `None` for the PRE-CONNECT floor (the device does not
/// exist yet): the table then passes only loopback, DHCP, neighbour
/// discovery and the relay, and drops everything else — the same
/// fail-closed posture, just without the tunnel's accept rules. Unlike
/// pf, nftables is stateless here, so a pre-existing relay stream keeps
/// matching its accept rule; the pre-floor is for a uniform session
/// posture, not a Linux drop fix.
fn floor_ruleset(relays: &[IpAddr], tun_name: Option<&str>) -> String {
    let mut rules = String::new();
    rules.push_str("add table inet rvpn_floor\n");
    rules.push_str("delete table inet rvpn_floor\n");
    rules.push_str("table inet rvpn_floor {\n");
    rules.push_str("    chain output {\n");
    rules.push_str("        type filter hook output priority 0; policy drop;\n");
    rules.push_str("        oif \"lo\" accept\n");
    if let Some(tun) = tun_name {
        rules.push_str(&format!("        oifname \"{}\" accept\n", tun));
    }
    rules.push_str("        udp sport 68 udp dport 67 accept\n");
    rules.push_str("        udp sport 546 udp dport 547 accept\n");
    rules.push_str("        ip6 daddr fe80::/10 icmpv6 type != 0 accept\n");
    rules.push_str("        icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n");
    for relay in relays {
        let rule = if relay.is_ipv4() {
            format!("        ip daddr {} accept\n", relay)
        } else {
            format!("        ip6 daddr {} accept\n", relay)
        };
        rules.push_str(&rule);
    }
    rules.push_str("    }\n");
    // Forwarded packets too: if this host routes for others, the floor
    // must not let transit traffic escape either.
    rules.push_str("    chain forward {\n");
    rules.push_str("        type filter hook forward priority 0; policy drop;\n");
    // Bridge-local forwarding passes: with br_netfilter loaded (Docker),
    // container-to-container traffic on one bridge is forwarded traffic
    // and a blanket drop would break it. Anything forwarded OFF the
    // bridge still falls to the drop below.
    rules.push_str("        iifname == oifname accept\n");

    if let Some(tun) = tun_name {
        rules.push_str(&format!("        iifname \"{}\" accept\n", tun));
        rules.push_str(&format!("        oifname \"{}\" accept\n", tun));
    }
    for relay in relays {
        let rule = if relay.is_ipv4() {
            format!("        ip daddr {} accept\n", relay)
        } else {
            format!("        ip6 daddr {} accept\n", relay)
        };
        rules.push_str(&rule);
    }
    rules.push_str("    }\n");
    rules.push_str("}\n");
    rules
}

impl NetOps for LinuxOps {
    fn default_gateway(&self) -> Result<Gateway> {
        let out = run(&[bin(IP_CANDIDATES)?, "route", "show", "default"])?;
        for line in out.lines() {
            let mut parts = line.split_whitespace();
            if parts.next() != Some("default") {
                continue;
            }
            let mut gw = None;
            let mut dev = None;
            while let Some(tok) = parts.next() {
                match tok {
                    "via" => gw = parts.next().and_then(|v| v.parse::<IpAddr>().ok()),
                    "dev" => dev = parts.next().map(str::to_string),
                    _ => {}
                }
            }
            if let (Some(ip), Some(iface)) = (gw, dev) {
                return Ok(Gateway { ip, iface });
            }
        }
        bail!("no default route found")
    }

    fn default_gateway6(&self) -> Result<Option<Gateway>> {
        // No v6 default route is a normal case (v4-only network): None.
        // A disabled IPv6 stack makes `ip -6` fail outright — map that to
        // None too instead of failing the apply (IPv6-disabled Linux counts
        // as "no v6 gateway", i.e. already blocked by the covering
        // blackhole).
        let out = match run(&[bin(IP_CANDIDATES)?, "-6", "route", "show", "default"]) {
            Ok(o) => o,
            Err(e) => {
                tracing::debug!("ip -6 route failed (IPv6 disabled?): {:#}", e);
                return Ok(None);
            }
        };
        for line in out.lines() {
            if let Some(rest) = line.strip_prefix("default") {
                let mut via = None;
                let mut dev = None;
                let toks: Vec<&str> = rest.split_whitespace().collect();
                for w in toks.windows(2) {
                    if w[0] == "via" {
                        via = w[1].parse::<IpAddr>().ok();
                    }
                    if w[0] == "dev" {
                        dev = Some(w[1].to_string());
                    }
                }
                if let (Some(ip), Some(ifname)) = (via, dev) {
                    return Ok(Some(Gateway { ip, iface: ifname }));
                }
            }
        }
        Ok(None)
    }

    fn add_host_route(&self, relay: IpAddr, gw: &Gateway) -> Result<()> {
        let relay_s = format!("{}/{}", relay, if relay.is_ipv4() { 32 } else { 128 });
        let gw_s = gw.ip.to_string();
        let fam: &[&str] = if relay.is_ipv4() { &[] } else { &["-6"] };
        let mut argv: Vec<&str> = vec![bin(IP_CANDIDATES)?];
        argv.extend_from_slice(fam);
        argv.extend(["route", "add", &relay_s, "via", &gw_s, "dev", &gw.iface]);
        run(&argv).map(|_| ())
    }

    fn del_host_route(&self, relay: IpAddr) -> Result<()> {
        let relay_s = format!("{}/{}", relay, if relay.is_ipv4() { 32 } else { 128 });
        let fam: &[&str] = if relay.is_ipv4() { &[] } else { &["-6"] };
        let mut argv: Vec<&str> = vec![bin(IP_CANDIDATES)?];
        argv.extend_from_slice(fam);
        argv.extend(["route", "delete", &relay_s]);
        run(&argv).map(|_| ())
    }

    fn add_covering_route(
        &self,
        prefix: &str,
        tun_name: &str,
        v6_blackhole: bool,
    ) -> Result<CoveringAdd> {
        if prefix.contains(':') {
            if v6_blackhole {
                // A discard route may already be there (a crashed older
                // client left one, or another VPN installed its own). When
                // it discards, the fail-closed state we want is already in
                // place: leave it and report AlreadyPresent so the caller
                // never records it — a route we did not install is never
                // adopted and never removed at restore (`ip route add`
                // would fail "File exists" over it anyway). Any other
                // existing route for the prefix means v6 is NOT covered:
                // refuse.
                if let Ok(out) = run(&[bin(IP_CANDIDATES)?, "-6", "route", "show", prefix]) {
                    let first = out.split_whitespace().next().unwrap_or("");
                    if !out.trim().is_empty() {
                        if matches!(first, "blackhole" | "unreachable" | "prohibit") {
                            return Ok(CoveringAdd::AlreadyPresent);
                        }
                        bail!(
                            "IPv6 covering route {} already exists ({}) — refusing to connect",
                            prefix,
                            out.lines().next().unwrap_or("").trim()
                        );
                    }
                }
                run(&[
                    bin(IP_CANDIDATES)?,
                    "-6",
                    "route",
                    "add",
                    "blackhole",
                    prefix,
                ])
                .map(|_| CoveringAdd::Installed)
            } else {
                run(&[
                    bin(IP_CANDIDATES)?,
                    "-6",
                    "route",
                    "add",
                    prefix,
                    "dev",
                    tun_name,
                ])
                .map(|_| CoveringAdd::Installed)
            }
        } else {
            run(&[bin(IP_CANDIDATES)?, "route", "add", prefix, "dev", tun_name])
                .map(|_| CoveringAdd::Installed)
        }
    }

    /// Delete only if the route still belongs to OUR device (`dev
    /// <tun>`), so another VPN's identical /1 routes are untouched. The
    /// kernel treats a missing route as an error; a dead device already
    /// dropped its routes, so that is a no-op for us.
    /// v6 exception: a discard route (blackhole/unreachable/prohibit) has
    /// no `dev`, so the `dev <tun>` delete would never match the no-lease
    /// covering routes — delete those by their discard form instead. The
    /// caller only ever iterates routes WE recorded as installed.
    fn del_covering_route(&self, prefix: &str, tun_name: &str) -> Result<()> {
        let ip = bin(IP_CANDIDATES)?;
        let is_v6 = prefix.contains(':');
        // A v6 discard route (blackhole/unreachable/prohibit) has no
        // `dev`, so the `dev <tun>` delete below would never match it —
        // delete those by their discard form instead. The caller only ever
        // iterates routes WE recorded as installed.
        let discard_kind: Option<String> = if is_v6 {
            run(&[ip, "-6", "route", "show", prefix])
                .ok()
                .and_then(|out| {
                    let first = out.split_whitespace().next()?.to_string();
                    matches!(first.as_str(), "blackhole" | "unreachable" | "prohibit")
                        .then_some(first)
                })
        } else {
            None
        };
        let mut argv: Vec<&str> = vec![ip];
        if is_v6 {
            argv.push("-6");
        }
        match &discard_kind {
            Some(kind) => argv.extend(["route", "delete", kind, prefix]),
            None => argv.extend(["route", "delete", prefix, "dev", tun_name]),
        }
        match run(&argv) {
            Ok(_) => Ok(()),
            Err(e) => {
                tracing::debug!(
                    "covering route {} dev {} not removed (already gone or not ours): {:#}",
                    prefix,
                    tun_name,
                    e
                );
                Ok(())
            }
        }
    }

    fn capture_dns(&self) -> Result<DnsBackup> {
        // Per-link DNS on OUR tun device: prior state is empty by
        // construction, so the snapshot records only the mechanism. The
        // per-link settings vanish with the device; restore deletes them
        // explicitly anyway.
        let mech = detect_dns_mechanism()?;
        Ok(DnsBackup {
            entries: vec![DnsEntry {
                scope: match mech {
                    DnsMechanism::Resolvectl => bin(RESOLVECTL_CANDIDATES)?.into(),
                    DnsMechanism::Resolvconf => bin(RESOLVCONF_CANDIDATES)?.into(),
                },
                original: None,
            }],
        })
    }

    fn set_dns(&self, servers: &[IpAddr]) -> Result<()> {
        let args: Vec<String> = servers.iter().map(|s| s.to_string()).collect();
        match detect_dns_mechanism()? {
            DnsMechanism::Resolvectl => {
                // The link DNS only takes effect when /etc/resolv.conf is
                // the systemd-resolved stub. A static file (or another
                // manager's file) means resolved never sees the queries —
                // they would keep going to the LAN resolver. Refuse instead
                // of silently leaking.
                Self::verify_resolv_conf_is_stub()?;
                let mut argv = vec![bin(RESOLVECTL_CANDIDATES)?, "dns", &self.tun_name];
                argv.extend(args.iter().map(|s| s.as_str()));
                run(&argv)?;
                // Route ALL lookups to the tunnel link. If another link
                // already owns "~." our domain command fails loudly instead
                // of queries being captured by that link's DNS.
                run(&[bin(RESOLVECTL_CANDIDATES)?, "domain", &self.tun_name, "~."])?;
                // Verify the link actually took our servers.
                let status = run(&[bin(RESOLVECTL_CANDIDATES)?, "status", &self.tun_name])?;
                for srv in servers {
                    if !status.contains(&srv.to_string()) {
                        bail!(
                            "resolvectl verify failed: {} not in link {} DNS after set — refusing to connect",
                            srv,
                            self.tun_name
                        );
                    }
                }
                Ok(())
            }
            DnsMechanism::Resolvconf => {
                // resolvconf reads the record from stdin — no shell, pipe via
                // spawn with stdin.
                let mut child = Command::new(bin(RESOLVCONF_CANDIDATES)?)
                    .arg("-a")
                    .arg(&self.tun_name)
                    .stdin(std::process::Stdio::piped())
                    .spawn()
                    .context("spawn resolvconf")?;
                {
                    use std::io::Write;
                    let stdin = child.stdin.as_mut().context("resolvconf stdin")?;
                    for s in &args {
                        writeln!(stdin, "nameserver {}", s)?;
                    }
                }
                let status = child.wait().context("wait resolvconf")?;
                if !status.success() {
                    bail!("resolvconf -a failed ({})", status);
                }
                // Verify: openresolv merges records and re-orders them —
                // our servers must be the FIRST the resolver will query,
                // otherwise lookups leak to the LAN resolver alongside us.
                // A mismatch refuses the connect instead of leaking.
                let merged = std::fs::read_to_string("/etc/resolv.conf")
                    .context("read merged /etc/resolv.conf after resolvconf -a")?;
                let first_ns = merged
                    .lines()
                    .find_map(|l| l.strip_prefix("nameserver"))
                    .map(|r| r.trim().to_string());
                match first_ns {
                    Some(ns) if servers.iter().any(|s| s.to_string() == ns) => Ok(()),
                    other => bail!(
                        "resolvconf ordering leak: first resolver is {:?}, expected one of ours — refusing to connect",
                        other
                    ),
                }
            }
        }
    }

    fn restore_dns(&self, backup: &DnsBackup, _still_ours: &[IpAddr]) -> Result<()> {
        for entry in &backup.entries {
            match entry.scope.as_str() {
                name if name == bin(RESOLVECTL_CANDIDATES).unwrap_or("") => {
                    run(&[bin(RESOLVECTL_CANDIDATES)?, "revert", &self.tun_name])?;
                }
                name if name == bin(RESOLVCONF_CANDIDATES).unwrap_or("") => {
                    run(&[bin(RESOLVCONF_CANDIDATES)?, "-d", &self.tun_name])?;
                }
                other => {
                    tracing::warn!("unknown DNS mechanism {} in state — skipping", other);
                }
            }
        }
        Ok(())
    }
    /// The blocking floor: an nft output chain — loopback, the tun device,
    /// and the relay addresses pass; everything else drops. It survives
    /// the tun device going away, so the reconnect gap is blocked.
    /// A dedicated `inet rvpn` table keeps us out of the user's own nft
    /// rules; the base chain's drop policy acts before their chains.
    /// Replaced atomically via stdin (`nft -f -` applies the whole input as
    /// one transaction), so a reconnect re-install does not append duplicate
    /// rules to a growing chain. `destroy` drops the old table silently if
    /// it is absent. The table name is distinctive; DHCP renewals and IPv6
    /// neighbour discovery are passed, or a long session loses its lease or
    /// its v6 gateway.
    fn install_floor_pre(&self, relays: &[IpAddr]) -> Result<u64> {
        let nft = bin(NFT_CANDIDATES)?;
        run_stdin(&[nft, "-f", "-"], &floor_ruleset(relays, None))?;
        tracing::info!("nft floor installed (table rvpn_floor, pre-connect)");
        Ok(0)
    }

    fn install_floor(&self, relays: &[IpAddr], tun_name: &str) -> Result<u64> {
        let nft = bin(NFT_CANDIDATES)?;
        run_stdin(&[nft, "-f", "-"], &floor_ruleset(relays, Some(tun_name)))?;
        tracing::info!("nft floor installed (table rvpn_floor, tun {})", tun_name);
        Ok(0)
    }

    fn reload_floor(&self, relays: &[IpAddr], old_tun: &str, new_tun: &str) -> Result<()> {
        // The add+delete+redeclare transaction is atomic, so the old rules
        // stay live until the new ones land; on failure, redeclare the old
        // device back (fail closed).
        let nft = bin(NFT_CANDIDATES)?;
        match run_stdin(&[nft, "-f", "-"], &floor_ruleset(relays, Some(new_tun))) {
            Ok(_) => {
                tracing::info!(
                    "nft floor reloaded for the new tun device {} (was {})",
                    new_tun,
                    old_tun
                );
                Ok(())
            }
            Err(e) => {
                // An empty old_tun is the pre-connect floor: no
                // device rule to restore.
                let old = if old_tun.is_empty() { None } else { Some(old_tun) };
                let _ = run_stdin(&[nft, "-f", "-"], &floor_ruleset(relays, old));
                Err(e).context("reload nft floor for the new tun device (old rules restored)")
            }
        }
    }

    fn remove_floor(&self) -> Result<()> {
        // Tolerate "no such table": startup cleanup calls this even when no
        // floor was ever installed (remove leftovers by name regardless of
        // what the state file says). Also remove the legacy table name from
        // the previous revision.
        let nft = bin(NFT_CANDIDATES)?;
        let _ = run(&[nft, "delete", "table", "inet", "rvpn_floor"]);
        let _ = run(&[nft, "delete", "table", "inet", "rvpn"]);
        Ok(())
    }

    fn resolves_via_tun(&self, addr: IpAddr, tun_name: &str) -> Result<bool> {
        let family = if addr.is_ipv6() { "-6" } else { "-4" };
        let out = match run(&[
            bin(IP_CANDIDATES)?,
            family,
            "route",
            "get",
            &addr.to_string(),
        ]) {
            Ok(o) => o,
            // A blackholed destination (the no-lease v6 covering route)
            // makes `ip route get` fail with EINVAL — that IS the
            // blackhole working, i.e. "not via the tun", not a probe
            // failure.
            Err(_) => return Ok(false),
        };
        for tok in out.split_whitespace().collect::<Vec<_>>().windows(2) {
            if tok[0] == "dev" {
                return Ok(tok[1] == tun_name);
            }
        }
        bail!("ip route get {} printed no dev token", addr)
    }

    fn dns_matches(&self, expected: &[IpAddr]) -> Result<bool> {
        let expected_strs: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
        match detect_dns_mechanism()? {
            DnsMechanism::Resolvectl => {
                let out = run(&[bin(RESOLVECTL_CANDIDATES)?, "dns", &self.tun_name])?;
                let have: Vec<String> = out
                    .split_whitespace()
                    .filter(|t| t.parse::<IpAddr>().is_ok())
                    .map(|t| t.to_string())
                    .collect();
                Ok(have == expected_strs)
            }
            DnsMechanism::Resolvconf => {
                let out = run(&[bin(RESOLVCONF_CANDIDATES)?, "-l"])?;
                // Find the section for our tun link and compare its
                // nameserver lines.
                let mut in_section = false;
                let mut have: Vec<String> = Vec::new();
                for line in out.lines() {
                    if line.contains(&self.tun_name) {
                        in_section = true;
                        continue;
                    }
                    if in_section && !line.starts_with("nameserver") {
                        in_section = false;
                    }
                    if in_section {
                        if let Some(ns) = line.trim().strip_prefix("nameserver") {
                            have.push(ns.trim().to_string());
                        }
                    }
                }
                Ok(have == expected_strs)
            }
        }
    }
}
