//! macOS route + DNS operations: /sbin/route for routes, networksetup for
//! DNS (per network service, recording each prior value). All argv, no shell.
//! The process must be root; the caller refuses to start unprivileged.

use std::net::IpAddr;
use std::process::Command;

use anyhow::{Context, Result, anyhow, bail};

use super::routes::{DnsBackup, DnsEntry, Gateway, NetOps};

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

    fn add_covering_route(&self, prefix: &str, tun_name: &str, v6_blackhole: bool) -> Result<()> {
        if prefix.contains(':') {
            if v6_blackhole {
                // No v6 lease: blackhole, never leak direct.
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
                .map(|_| ())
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
                .map(|_| ())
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
            .map(|_| ())
        }
    }

    fn del_covering_route(&self, prefix: &str) -> Result<()> {
        if prefix.contains(':') {
            run(&["/sbin/route", "-n", "delete", "-inet6", "-net", prefix]).map(|_| ())
        } else {
            run(&["/sbin/route", "-n", "delete", "-net", prefix]).map(|_| ())
        }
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
        for entry in &backup.entries {
            let current = get_dns_servers(&entry.scope)?;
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
            match &entry.original {
                Some(orig) => {
                    let args: Vec<String> = orig.iter().map(|s| s.to_string()).collect();
                    let mut argv = vec!["/usr/sbin/networksetup", "-setdnsservers", &entry.scope];
                    argv.extend(args.iter().map(|s| s.as_str()));
                    run(&argv)?;
                }
                None => {
                    run(&[
                        "/usr/sbin/networksetup",
                        "-setdnsservers",
                        &entry.scope,
                        "Empty",
                    ])?;
                }
            }
        }
        Ok(())
    }
    /// The blocking floor: an rvpn pf anchor. Everything leaving the host
    /// is rejected except loopback, the tun device, and the relay addresses
    /// — it survives the tun device going away, so the reconnect gap is
    /// blocked (B1). The anchor namespaces our rules away from the user's
    /// own pf config; if pf is not enabled we enable it (tracked: restore
    /// disables it only when we enabled it).
    fn install_floor(&self, relays: &[IpAddr], tun_name: &str) -> Result<()> {
        let mut rules = String::new();
        rules.push_str("# rvpn blocking floor — managed by the client; do not edit.\n");
        rules.push_str("block return out quick inet all\n");
        rules.push_str("block return out quick inet6 all\n");
        rules.push_str("pass out quick on lo0 inet all\n");
        rules.push_str("pass out quick on lo0 inet6 all\n");
        rules.push_str(&format!("pass out quick on {} inet all\n", tun_name));
        rules.push_str(&format!("pass out quick on {} inet6 all\n", tun_name));
        for relay in relays {
            let family = if relay.is_ipv4() { "inet" } else { "inet6" };
            rules.push_str(&format!("pass out quick {} to {}\n", family, relay));
        }
        let path = "/etc/pf.anchors/rvpn";
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .with_context(|| format!("write pf anchor {}", path))?;
            f.write_all(rules.as_bytes())?;
            f.sync_all()?;
        }
        run(&["/sbin/pfctl", "-a", "rvpn", "-f", path])?;
        // Enable pf if it is not already running (restore disables it only
        // when WE enabled it — tracked by the caller in the state file).
        let info = run(&["/sbin/pfctl", "-s", "info"])?;
        if !info.contains("Status: Enabled") {
            run(&["/sbin/pfctl", "-E"])?;
        }
        Ok(())
    }

    fn remove_floor(&self) -> Result<()> {
        run(&["/sbin/pfctl", "-a", "rvpn", "-F", "all"])?;
        let _ = std::fs::remove_file("/etc/pf.anchors/rvpn");
        Ok(())
    }

    fn resolves_via_tun(&self, addr: IpAddr, tun_name: &str) -> Result<bool> {
        let out = run(&["/sbin/route", "-n", "get", &addr.to_string()])?;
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
