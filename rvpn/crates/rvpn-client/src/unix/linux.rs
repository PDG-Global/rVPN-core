//! Linux route + DNS operations: `ip` for routes; DNS via systemd-resolved
//! (resolvectl) or resolvconf. A raw /etc/resolv.conf rewrite is REFUSED —
//! it fights NetworkManager/DHCP hooks and can silently revert mid-session
//! (fail closed: no DNS control, no connect). All argv, no shell.

use std::net::IpAddr;
use std::process::Command;

use anyhow::{Context, Result, bail};

use super::routes::{DnsBackup, DnsEntry, Gateway, NetOps};

pub struct LinuxOps {
    tun_name: String,
}

impl LinuxOps {
    pub fn new(tun_name: String) -> Self {
        Self { tun_name }
    }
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

/// Which DNS mechanism the system offers. resolvectl wins when both exist.
#[derive(Debug, Clone, Copy, PartialEq)]
enum DnsMechanism {
    Resolvectl,
    Resolvconf,
}

fn detect_dns_mechanism() -> Result<DnsMechanism> {
    if Command::new("resolvectl")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        return Ok(DnsMechanism::Resolvectl);
    }
    if Command::new("resolvconf")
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

impl NetOps for LinuxOps {
    fn default_gateway(&self) -> Result<Gateway> {
        let out = run(&["ip", "route", "show", "default"])?;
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

    fn add_host_route(&self, relay: IpAddr, gw: &Gateway) -> Result<()> {
        let relay_s = format!("{}/{}", relay, if relay.is_ipv4() { 32 } else { 128 });
        let gw_s = gw.ip.to_string();
        let ip = if relay.is_ipv4() { "ip" } else { "ip" };
        let _ = ip;
        let fam: &[&str] = if relay.is_ipv4() { &[] } else { &["-6"] };
        let mut argv: Vec<&str> = vec!["ip"];
        argv.extend_from_slice(fam);
        argv.extend(["route", "add", &relay_s, "via", &gw_s, "dev", &gw.iface]);
        run(&argv).map(|_| ())
    }

    fn del_host_route(&self, relay: IpAddr) -> Result<()> {
        let relay_s = format!("{}/{}", relay, if relay.is_ipv4() { 32 } else { 128 });
        let fam: &[&str] = if relay.is_ipv4() { &[] } else { &["-6"] };
        let mut argv: Vec<&str> = vec!["ip"];
        argv.extend_from_slice(fam);
        argv.extend(["route", "delete", &relay_s]);
        run(&argv).map(|_| ())
    }

    fn add_covering_route(&self, prefix: &str, tun_name: &str, v6_blackhole: bool) -> Result<()> {
        if prefix.contains(':') {
            if v6_blackhole {
                run(&["ip", "-6", "route", "add", "blackhole", prefix]).map(|_| ())
            } else {
                run(&["ip", "-6", "route", "add", prefix, "dev", tun_name]).map(|_| ())
            }
        } else {
            run(&["ip", "route", "add", prefix, "dev", tun_name]).map(|_| ())
        }
    }

    fn del_covering_route(&self, prefix: &str) -> Result<()> {
        if prefix.contains(':') {
            run(&["ip", "-6", "route", "delete", prefix]).map(|_| ())
        } else {
            run(&["ip", "route", "delete", prefix]).map(|_| ())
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
                    DnsMechanism::Resolvectl => "resolvectl".into(),
                    DnsMechanism::Resolvconf => "resolvconf".into(),
                },
                original: None,
            }],
        })
    }

    fn set_dns(&self, servers: &[IpAddr]) -> Result<()> {
        let args: Vec<String> = servers.iter().map(|s| s.to_string()).collect();
        match detect_dns_mechanism()? {
            DnsMechanism::Resolvectl => {
                let mut argv = vec!["resolvectl", "dns", &self.tun_name];
                argv.extend(args.iter().map(|s| s.as_str()));
                run(&argv)?;
                // Route ALL lookups to the tunnel link.
                run(&["resolvectl", "domain", &self.tun_name, "~."])?;
                Ok(())
            }
            DnsMechanism::Resolvconf => {
                // resolvconf reads the record from stdin — no shell, pipe via
                // spawn with stdin.
                let mut child = Command::new("resolvconf")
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
                Ok(())
            }
        }
    }

    fn restore_dns(&self, backup: &DnsBackup, _still_ours: &[IpAddr]) -> Result<()> {
        for entry in &backup.entries {
            match entry.scope.as_str() {
                "resolvectl" => {
                    run(&["resolvectl", "revert", &self.tun_name])?;
                }
                "resolvconf" => {
                    run(&["resolvconf", "-d", &self.tun_name])?;
                }
                other => {
                    tracing::warn!("unknown DNS mechanism {} in state — skipping", other);
                }
            }
        }
        Ok(())
    }
    fn resolves_via_tun(&self, addr: IpAddr, tun_name: &str) -> Result<bool> {
        let family = if addr.is_ipv6() { "-6" } else { "-4" };
        let out = run(&["ip", family, "route", "get", &addr.to_string()])?;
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
                let out = run(&["resolvectl", "dns", &self.tun_name])?;
                let have: Vec<String> = out
                    .split_whitespace()
                    .filter(|t| t.parse::<IpAddr>().is_ok())
                    .map(|t| t.to_string())
                    .collect();
                Ok(have == expected_strs)
            }
            DnsMechanism::Resolvconf => {
                let out = run(&["resolvconf", "-l"])?;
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
