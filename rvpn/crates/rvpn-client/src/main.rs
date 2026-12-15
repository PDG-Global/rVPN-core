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

//! R-VPN Client Implementation - Brook-style simplified architecture

mod config;
mod dashboard;
mod dns;
mod dns_cache;
mod dns_proxy;
mod http_proxy;
mod identity_verification;
mod metrics;
mod proxy_common;
mod router;
mod server_pool;
mod socks5;
mod socks5_tunnel;
mod split_tunnel;
mod stats;
mod stream_relay;
// TLS re-exported from rvpn-tls crate
mod tun;
mod tunnel;
mod tunnel_pool;
mod watchdog;
#[cfg(unix)]
mod unix;
mod websocket;
#[cfg(windows)]
mod windows;

// Use mimalloc as the global allocator: glibc malloc arenas retain memory
// indefinitely under this client's allocation churn (a long-running Linux
// install grew to 850 MB RSS in a week; capping MALLOC_ARENA_MAX=2 pinned the
// same workload at ~27 MB, proving arena retention rather than a real leak).
// Disable with --no-default-features to build with the system allocator.
#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Maximum reconnection attempts before giving up
const MAX_RECONNECT_ATTEMPTS: u32 = 10;
/// Initial delay between reconnection attempts (ms)
const INITIAL_RECONNECT_DELAY_MS: u64 = 1000;
/// Maximum delay between reconnection attempts (ms)
const MAX_RECONNECT_DELAY_MS: u64 = 30000;

/// Retry delay for reconnect attempt `attempt` (1-based): capped
/// exponential backoff (1s, 2s, 4s, ... capped at MAX_RECONNECT_DELAY_MS)
/// with ±20% jitter — the same backoff/jitter pattern tunnel_pool uses —
/// so deterministic failures never hot-loop and concurrent clients do not
/// resynchronize their retries.
fn retry_delay(attempt: u32) -> std::time::Duration {
    let shift = attempt.saturating_sub(1).min(5);
    let base_ms = (INITIAL_RECONNECT_DELAY_MS << shift).min(MAX_RECONNECT_DELAY_MS);
    std::time::Duration::from_millis(tunnel_pool::jittered(base_ms as f64, 0.2) as u64)
}

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::id as process_id;

use anyhow::{Context as _, Result};
use clap::{Parser, Subcommand};
use tracing::{Level, error, info, warn};
use tracing_subscriber::FmtSubscriber;

use config::ClientConfig;
use socks5::Socks5Proxy;

/// Helper to run cleanup on drop
struct OnDrop<F: FnMut()>(F);

impl<F: FnMut()> OnDrop<F> {
    fn new(f: F) -> Self {
        Self(f)
    }
}

impl<F: FnMut()> Drop for OnDrop<F> {
    fn drop(&mut self) {
        self.0();
    }
}

/// CLI arguments
#[derive(Parser, Debug)]
#[command(name = "rvpn")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "R-VPN Client - A stealth VPN with Double Ratchet encryption")]
struct Args {
    /// Configuration file
    #[arg(short, long, default_value = "client.toml")]
    config: PathBuf,

    /// Server address (overrides config)
    #[arg(long)]
    server: Option<String>,

    /// Path to server prekey bundle JSON file
    #[arg(long)]
    bundle: Option<PathBuf>,

    /// TLS fingerprint for DPI resistance (chrome, firefox, safari, ios, android, edge, none)
    #[arg(long)]
    fingerprint: Option<String>,

    /// Enable the stats dashboard and set its HTTP listen address (e.g. 127.0.0.1:9800)
    #[arg(long)]
    dashboard_listen: Option<String>,

    /// Enable verbose logging
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Windows: ask rvpn-service to delete every rVPN WFP filter and exit —
    /// the recovery hatch after a client crash left the machine offline
    /// (fail closed). Fails closed itself: if the service is unreachable,
    /// nothing is done locally
    #[arg(long)]
    disconnect: bool,

    /// Subcommands
    #[command(subcommand)]
    command: Option<Commands>,
}

/// Subcommands
#[derive(Subcommand, Debug)]
enum Commands {
    /// Generate new identity key
    Keygen {
        /// Key type (ed25519)
        #[arg(long, default_value = "ed25519")]
        key_type: String,
        /// Output file path
        #[arg(short, long, default_value = "identity.key")]
        output: PathBuf,
    },
    /// Extract public key from identity file
    Pubkey {
        /// Input identity key file
        #[arg(short, long)]
        key: PathBuf,
        /// Output public key file
        #[arg(short, long, default_value = "public.key")]
        output: PathBuf,
    },
    /// Show VPN status
    Status {
        /// Number of historical entries to show
        #[arg(short, long, default_value_t = 5)]
        entries: usize,
    },
}

/// The max DNS servers we accept from a server push (Thomas's #66
/// requirement: cap the count).
const MAX_PUSHED_DNS: usize = 4;
/// Built-in fallback when neither the client config nor the server push
/// supplies a resolver (the old behavior for a missing `[tun].dns_servers`).
const BUILTIN_DNS: [std::net::IpAddr; 2] = [
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
];

/// True when a v4 address is private (RFC1918) or CGNAT (100.64.0.0/10).
fn is_private_v4(v4: &std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 10
        || (o[0] == 172 && o[1] >= 16 && o[1] <= 31)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && o[1] >= 64 && o[1] <= 127)
}

/// Keep only usable pushed resolvers: IP literals that are not loopback,
/// link-local, multicast, unspecified or private (RFC1918/CGNAT; ULA for
/// v6), at most MAX_PUSHED_DNS entries. An in-subnet private resolver can
/// never work — there is no DNS listener on the tun_ip and the uplink
/// filter denies the gateway and the pool — and a pushed `192.168.1.1`
/// would otherwise resolve on the user's physical LAN (off-tunnel leak
/// and a redirect to a LAN host). IPv6 is dropped when the tunnel has no
/// v6 lease: the blackhole covering routes make it fail closed, but a
/// dead resolver is worse than none.
/// `internal` is the server-validated subset of the push that lives
/// inside operator-opened ranges (public #66 follow-up): a private/CGNAT
/// entry is accepted only when the server advertised it there — the
/// operator opened its range with `allowed_internal_ranges`, so the
/// resolver IS reachable through the tunnel. Loopback, link-local,
/// multicast and unspecified stay refused even when advertised (the
/// server never lists them; this is defense in depth against a
/// hostile or buggy server).
fn filter_pushed_dns(
    pushed: &[std::net::IpAddr],
    has_v6: bool,
    internal: &[std::net::IpAddr],
) -> Vec<std::net::IpAddr> {
    let mut out: Vec<std::net::IpAddr> = Vec::new();
    for ip in pushed {
        let usable = match ip {
            std::net::IpAddr::V4(v4) => {
                if v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_unspecified()
                    || is_reserved_v4(v4)
                {
                    false
                } else {
                    // F2 (Maya's gate): an in-subnet private resolver can
                    // never work — there is no DNS listener on the tun_ip
                    // and the uplink filter denies the gateway and the
                    // pool. Private/CGNAT addresses are rejected UNLESS
                    // the server validated them against an operator-opened
                    // internal range and advertised them back.
                    !is_private_v4(v4) || internal.contains(ip)
                }
            }
            std::net::IpAddr::V6(v6) => {
                // NOTE (review low): if a v6 lease ever ships, a v4-mapped
                // address like ::ffff:127.0.0.1 would pass these checks —
                // refuse v4-mapped/v4-compatible forms when adding the lease.
                if !has_v6 {
                    false // v4-only tunnel: no v6 resolver
                } else {
                    !v6.is_loopback()
                        && !v6.is_unicast_link_local()
                        && !v6.is_multicast()
                        && !v6.is_unspecified()
                        && (v6.segments()[0] & 0xfe00) != 0xfc00 // not ULA fc00::/7
                }
            }
        };
        if usable && !out.contains(ip) {
            out.push(*ip); // dedupe before the cap (Maya's low)
        }
        if out.len() >= MAX_PUSHED_DNS {
            break;
        }
    }
    out
}

/// DNS mode (public #66, Jeremy's pick): "server" = use the
/// server-advertised resolvers, "custom" = the user's own list —
/// public IPv4 addresses only, reached through the tunnel (a LAN or
/// loopback resolver would have to leave via the physical interface,
/// which the kill switch forbids, so it is refused at startup; IPv6
/// and unparseable entries are dropped with a warning). One
/// explicit switch instead of hidden precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnsMode {
    Server,
    Custom,
}

/// Resolves the effective mode: an explicit dns_mode wins (unknown
/// values warn and fall back to "server"); when it is missing, a
/// non-empty dns_servers list implies "custom" so existing setups keep
/// working; otherwise "server" — the default for new installs.
fn resolve_dns_mode(dns_mode: Option<&str>, client_list: &[String]) -> DnsMode {
    // The mode never changes between reconnect attempts; log once per
    // process, not per attempt.
    static UNKNOWN_MODE_WARNED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    static LEGACY_MODE_LOGGED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    match dns_mode.map(str::to_ascii_lowercase) {
        Some(m) if m == "server" => DnsMode::Server,
        Some(m) if m == "custom" => DnsMode::Custom,
        Some(m) => {
            if !UNKNOWN_MODE_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                warn!("unknown [tun].dns_mode {:?}; using \"server\"", m);
            }
            DnsMode::Server
        }
        None => {
            if client_list.is_empty() {
                DnsMode::Server
            } else {
                if !LEGACY_MODE_LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    info!(
                        "[tun].dns_servers set without dns_mode; treating as dns_mode = \"custom\""
                    );
                }
                DnsMode::Custom
            }
        }
    }
}

/// Custom-mode resolvers must be public IPv4 addresses reached through
/// the tunnel: private, CGNAT, ULA, loopback, link-local, multicast,
/// unspecified and (while the tunnel is v4-only) IPv6 entries are
/// refused — a non-public resolver would have to leave via the physical
/// interface, which the kill switch forbids.
/// Reserved/special-use v4 ranges refused for ANY resolver role — fatal
/// in custom mode, dropped from a server push (Thomas's review low: the
/// push filter used to accept these). Shared so the two paths can't drift.
fn is_reserved_v4(v4: &std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_broadcast()
        || o[0] >= 240 // 240/4 reserved (incl. broadcast)
        || o[0] == 0 // "this network"
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0/24 IETF protocol
        || (o[0] == 198 && (18..=19).contains(&o[1])) // 198.18/15 benchmarking
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // documentation
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
}

fn custom_dns_entry_error(ip: &std::net::IpAddr) -> Option<&'static str> {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            let private = o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 100 && (64..=127).contains(&o[1]));
            let reserved = is_reserved_v4(v4);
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
        std::net::IpAddr::V6(_) => None, // dropped with a warning by the caller
    }
}

/// Validate the custom list at startup (once). Legacy-compatible:
/// entries the old code silently dropped (unparseable literals, IPv6 —
/// the tunnel is IPv4-only) are dropped with a warning; the NEWLY
/// refused classes (private/CGNAT/loopback/link-local/multicast/
/// unspecified/reserved) are a fatal error naming the bad entry. Every
/// entry is checked BEFORE the cap applies. Returns the deduped list,
/// capped at MAX_PUSHED_DNS.
fn validate_custom_dns_list(client: &[String]) -> Result<Vec<std::net::IpAddr>, String> {
    let mut out: Vec<std::net::IpAddr> = Vec::new();
    for raw in client {
        let ip: std::net::IpAddr = match raw.parse() {
            Ok(ip) => ip,
            Err(_) => {
                warn!("[tun].dns_servers entry {raw:?} is not a parseable IP literal; ignoring it");
                continue;
            }
        };
        if ip.is_ipv6() {
            warn!("[tun].dns_servers entry {raw} is IPv6; the tunnel is IPv4-only — ignoring it");
            continue;
        }
        if let Some(why) = custom_dns_entry_error(&ip) {
            return Err(format!(
                "{raw} is {why}; custom resolvers must be public IPv4 addresses reached through the tunnel"
            ));
        }
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    // Validate first, cap second: entries past the cap were still checked.
    out.truncate(MAX_PUSHED_DNS);
    Ok(out)
}

/// Startup DNS validation (C1): in custom mode every entry must be a
/// public IPv4 resolver. Runs FIRST in run_tun — before the PID file,
/// the instance lock, or any state — so a refused entry exits cleanly
/// (code 2) with nothing left behind.
fn validate_startup_dns(tun_config: &crate::config::TunConfig) -> Result<(), String> {
    if resolve_dns_mode(tun_config.dns_mode.as_deref(), &tun_config.dns_servers) != DnsMode::Custom
    {
        return Ok(());
    }
    validate_custom_dns_list(&tun_config.dns_servers).map(|_| ())
}

/// Effective DNS for the tunnel (public #66): in server mode, the
/// filtered server push (built-in fallback when the push is empty or
/// unusable); in custom mode, the user's own validated list. Logs which
/// source is in effect so a user can tell who picked their resolver.
/// `has_v6` is the v6 lease state (v4-only today).
fn effective_dns_servers(
    client: &[String],
    pushed: Option<&[std::net::IpAddr]>,
    internal: &[std::net::IpAddr],
    has_v6: bool,
    mode: DnsMode,
) -> Vec<std::net::IpAddr> {
    match mode {
        DnsMode::Custom => {
            // Entries were validated at startup (fatal there); this arm
            // re-derives the same list for reconnects.
            let client_parsed: Vec<std::net::IpAddr> = client
                .iter()
                .filter_map(|s| s.parse().ok())
                .filter(|ip: &std::net::IpAddr| {
                    ip.is_ipv4() && custom_dns_entry_error(ip).is_none()
                })
                .fold(Vec::new(), |mut acc, ip| {
                    if !acc.contains(&ip) && acc.len() < MAX_PUSHED_DNS {
                        acc.push(ip);
                    }
                    acc
                });
            if !client_parsed.is_empty() {
                info!("DNS source: custom list ({} servers)", client_parsed.len());
                return client_parsed;
            }
            warn!("dns_mode = \"custom\" but [tun].dns_servers has no usable entries; using built-in defaults");
            BUILTIN_DNS.to_vec()
        }
        DnsMode::Server => {
            if let Some(p) = pushed {
                let filtered = filter_pushed_dns(p, has_v6, internal);
                if !filtered.is_empty() {
                    if filtered.len() != p.len() {
                        warn!("{} pushed DNS servers dropped (not usable literals, off-tunnel LAN, or over cap)", p.len() - filtered.len());
                    }
                    info!("DNS source: server push ({} servers)", filtered.len());
                    return filtered;
                }
            }
            info!(
                "server advertised no usable DNS servers; using built-in defaults ({} servers)",
                BUILTIN_DNS.len()
            );
            BUILTIN_DNS.to_vec()
        }
    }
}
#[tokio::main]
async fn main() -> Result<()> {
    // Release builds panic=abort: the panic hook is the last chance to
    // restore routes/DNS/floor from the state file before the process
    // dies. Best effort only — a partial restore beats leaving the host
    // blocked. Runs BEFORE anything else can panic.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            eprintln!("panic — restoring routes/DNS from the state file before abort");
            crate::unix::routes::restore_from_state_file(
                &crate::unix::routes::state_path(),
                |state| {
                    #[cfg(target_os = "linux")]
                    {
                        crate::unix::linux::LinuxOps::new(state.tun_name.clone())
                    }
                    #[cfg(target_os = "macos")]
                    {
                        let _ = state;
                        crate::unix::macos::MacOsOps
                    }
                },
            );
        }
        // Release builds panic=abort so the runtime aborts anyway; a debug
        // (unwind) build must NOT unwind past the hook with the floor
        // still loaded — abort explicitly.
        std::process::abort();
    }));

    let args = Args::parse();

    // Setup logging
    let log_level = match args.verbose {
        0 => Level::INFO,
        1 => Level::DEBUG,
        _ => Level::TRACE,
    };

    let subscriber = FmtSubscriber::builder()
        .with_max_level(log_level)
        .with_target(false)
        .with_thread_ids(false)
        .with_file(true)
        .with_line_number(true)
        .finish();

    tracing::subscriber::set_global_default(subscriber).expect("Failed to set tracing subscriber");

    info!("R-VPN Client v{}", env!("CARGO_PKG_VERSION"));

    // `rvpn --disconnect`: one-shot recovery, before any config load. The
    // service owns the non-dynamic kill switch, so a crashed client leaves
    // the machine offline; this asks the service to delete every rVPN
    // filter. It fails closed: an unreachable service means an error and
    // NO local WFP fallback.
    #[cfg(windows)]
    if args.disconnect {
        let deleted = windows::service_pipe::disconnect()?;
        println!("rvpn-service deleted {deleted} rVPN WFP filter(s); networking is open");
        return Ok(());
    }
    #[cfg(not(windows))]
    if args.disconnect {
        anyhow::bail!("--disconnect is Windows-only (the rvpn-service owns WFP filters there)");
    }

    // Load configuration
    let config = if args.config.exists() {
        info!("Loading configuration from {:?}", args.config);
        ClientConfig::load(&args.config)?
    } else {
        info!("No config file found, using defaults");
        ClientConfig::default()
    };

    // Override with CLI arguments
    let mut config = config;
    if let Some(server) = args.server {
        config.server_address = server;
    }
    if let Some(bundle) = args.bundle {
        config.prekey_bundle = Some(bundle);
    }
    if let Some(fingerprint) = args.fingerprint {
        if let Some(fp) = rvpn_tls::fingerprint_from_str(&fingerprint) {
            config.tls_fingerprint = fp;
        }
    }
    if let Some(dashboard_listen) = args.dashboard_listen {
        config.dashboard.listen_address = dashboard_listen;
        config.dashboard.enabled = true;
    }

    // Handle subcommands
    match args.command {
        Some(Commands::Keygen { output, .. }) => {
            return keygen(output);
        }
        Some(Commands::Pubkey { key, output }) => {
            return pubkey(key, output);
        }
        Some(Commands::Status { entries }) => {
            return show_status(entries).await;
        }
        _ => {}
    }

    // Run in appropriate mode based on config
    if config.tun.enabled {
        // Run in TUN mode (full VPN)
        run_tun(config).await
    } else {
        // Run SOCKS5 proxy (Brook-style: each connection manages its own WebSocket)
        run_socks5(config).await
    }
}

/// Start the stats dashboard (global state + sampler + HTTP listener) when
/// enabled in the config. The state is created once and stored in the global
/// handle so the `dashboard::record_*` hook points find it. `shutdown` is
/// available in TUN mode; SOCKS5 mode runs the dashboard until process exit.
async fn start_dashboard(
    config: &ClientConfig,
    shutdown: Option<tokio::sync::watch::Receiver<bool>>,
) {
    if !config.dashboard.enabled {
        return;
    }

    let state = match dashboard::global() {
        Some(s) => s,
        None => {
            let s = std::sync::Arc::new(dashboard::DashboardState::new());
            dashboard::init(std::sync::Arc::clone(&s));
            s
        }
    };

    let listener = match tokio::net::TcpListener::bind(&config.dashboard.listen_address).await {
        Ok(l) => l,
        Err(e) => {
            warn!(
                "Failed to bind dashboard listener on {}: {}",
                config.dashboard.listen_address, e
            );
            return;
        }
    };

    // Parse the access allowlist; invalid entries are dropped with a warning.
    let allow: Vec<ip_network::IpNetwork> = config
        .dashboard
        .allow_cidrs
        .iter()
        .filter_map(|c| match c.parse() {
            Ok(net) => Some(net),
            Err(e) => {
                warn!(
                    "Dashboard: ignoring invalid allow_cidrs entry {:?}: {}",
                    c, e
                );
                None
            }
        })
        .collect();
    if allow.is_empty() {
        warn!(
            "Dashboard: allow_cidrs is empty after parsing — not starting (would 403 everything)"
        );
        return;
    }
    if !config.dashboard.listen_address.starts_with("127.")
        && !config.dashboard.listen_address.starts_with("[::1]")
        && config
            .dashboard
            .allow_cidrs
            .iter()
            .all(|c| c.starts_with("127.") || c.starts_with("::1"))
    {
        warn!(
            "Dashboard: listening on {} but allow_cidrs only covers localhost — \
             remote clients will get 403",
            config.dashboard.listen_address
        );
    }
    info!(
        "Dashboard: http://{}/ (allow: {})",
        config.dashboard.listen_address,
        config.dashboard.allow_cidrs.join(", ")
    );
    let allow = std::sync::Arc::new(allow);

    match shutdown {
        Some(rx) => {
            tokio::spawn(dashboard::run_sampler_until(
                std::sync::Arc::clone(&state),
                rx.clone(),
            ));
            tokio::spawn(dashboard::serve_until(listener, state, allow, rx));
        }
        None => {
            tokio::spawn(dashboard::run_sampler(std::sync::Arc::clone(&state)));
            tokio::spawn(dashboard::serve(listener, state, allow));
        }
    }
}

/// Run in SOCKS5 proxy mode (Brook-style)
async fn run_socks5(config: ClientConfig) -> Result<()> {
    info!("Starting R-VPN Client in SOCKS5 mode (Brook-style)");
    info!("Server: {}", config.server_address);

    // Save PID file
    let pid_file = config.data_dir.join("rvpn.pid");
    tokio::fs::create_dir_all(&config.data_dir).await?;
    tokio::fs::write(&pid_file, process_id().to_string()).await?;
    info!("Saved PID to {:?}", pid_file);

    // Set up cleanup on exit
    let pid_file_clone = pid_file.clone();
    let _guard = OnDrop::new(move || {
        let _ = std::fs::remove_file(&pid_file_clone);
    });

    let socks_addr: SocketAddr = config.socks5.listen_address.parse()?;

    // Initialize stats manager for historical tracking
    metrics::init_global_metrics();
    let stats_manager = stats::init_global_stats_manager_with_dir(config.data_dir.clone()).await;
    let _stats_handle = stats_manager.start_collection();

    // Optionally start the stats dashboard (SOCKS5 mode: runs until exit)
    start_dashboard(&config, None).await;

    // Create SOCKS5 proxy (each connection manages its own WebSocket)
    let proxy = Socks5Proxy::new(socks_addr, &config).await?;

    // Optionally start DNS proxy (forwards UDP DNS through the tunnel's /dns endpoint)
    if config.dns_proxy.enabled {
        let dns_listen: std::net::SocketAddr =
            config.dns_proxy.listen_address.parse().with_context(|| {
                format!(
                    "Invalid DNS proxy listen address: {}",
                    config.dns_proxy.listen_address
                )
            })?;

        // Parse nameservers — accept both "ip:port" and bare "ip" (defaults to :53)
        let mut nameservers: Vec<std::net::SocketAddr> = Vec::new();
        for ns_str in &config.dns_proxy.nameservers {
            let parsed: Result<std::net::SocketAddr, _> = ns_str.parse();
            match parsed {
                Ok(addr) => nameservers.push(addr),
                Err(_) => {
                    // Try parsing as bare IP and append :53
                    let with_port = format!("{}:53", ns_str);
                    match with_port.parse() {
                        Ok(addr) => nameservers.push(addr),
                        Err(e) => {
                            warn!(
                                "Failed to parse DNS nameserver '{}': {}. Expected format: ip:port or bare ip",
                                ns_str, e
                            );
                        }
                    }
                }
            }
        }
        if nameservers.is_empty() && !config.dns_proxy.nameservers.is_empty() {
            warn!("All configured DNS nameservers failed to parse. Using defaults.");
            nameservers = vec![
                "223.5.5.5:53".parse().unwrap(),
                "1.1.1.1:53".parse().unwrap(),
                "8.8.8.8:53".parse().unwrap(),
            ];
        }

        // All VPN server hostnames (primary + multi-server routing targets).
        // The DNS proxy resolves these locally so a tunnel reconnect never
        // depends on the tunnel itself for DNS.
        let extra_server_hosts: Vec<String> = config
            .extra_servers
            .iter()
            .map(|e| parse_server_url(&e.address).0)
            .collect();

        let dns_proxy = std::sync::Arc::new(dns_proxy::DnsProxy::new(
            dns_listen,
            proxy.server_host().to_string(),
            proxy.server_port(),
            proxy.server_path(),
            proxy.tls_fingerprint(),
            proxy.identity_key(),
            proxy.server_bundle(),
            proxy.split_tunnel(),
            proxy.dns_resolver(),
            nameservers,
            extra_server_hosts,
        ));

        tokio::spawn(async move {
            if let Err(e) = dns_proxy.run().await {
                error!("DNS proxy fatal error: {}", e);
            }
        });
    }

    // Optionally start HTTP proxy (shares mux tunnel with SOCKS5)
    if config.http_proxy.enabled {
        let http_listen: SocketAddr =
            config.http_proxy.listen_address.parse().with_context(|| {
                format!(
                    "Invalid HTTP proxy listen address: {}",
                    config.http_proxy.listen_address
                )
            })?;

        let http_proxy = http_proxy::HttpProxy::new(
            http_listen,
            &config,
            proxy.identity_key(),
            proxy.server_bundle(),
            proxy.split_tunnel(),
            proxy.dns_resolver(),
            proxy.mux_tunnel(),
            proxy.tunnel_pools(),
            proxy.pool(),
            proxy.router(),
        )
        .await?;

        tokio::spawn(async move {
            if let Err(e) = http_proxy.run().await {
                error!("HTTP proxy fatal error: {}", e);
            }
        });
    }

    // Run SOCKS5 proxy (never returns unless error)
    proxy.run().await?;

    Ok(())
}

/// Run in TUN mode (full VPN)
async fn run_tun(config: ClientConfig) -> Result<()> {
    use tun::TunDevice;
    use tunnel::VpnTunnel;

    // Multi-server routing is per-flow SOCKS5 only. TUN mode wraps the
    // whole network stack in one tunnel, so per-domain routing has no
    // meaningful hook. Refuse rather than silently ignoring the config.
    if !config.extra_servers.is_empty() || !config.routing.is_empty() {
        anyhow::bail!(
            "multi-server routing ([[server]] / [routing.<name>]) is only supported in SOCKS5 mode; \
             remove those sections or disable TUN mode"
        );
    }

    // Custom-mode DNS entries are validated FIRST: a refused entry is a
    // fatal config error (named, exit 2) before the PID file, the
    // instance lock, or any state exists.
    if let Err(e) = validate_startup_dns(&config.tun) {
        error!("invalid [tun].dns_servers entry: {e}");
        eprintln!("invalid [tun].dns_servers entry: {e}");
        std::process::exit(2);
    }

    info!("Starting R-VPN Client in TUN mode (full VPN)");
    info!("Server: {}", config.server_address);
    let if_name = config
        .tun
        .interface_name
        .as_deref()
        .unwrap_or("(auto-assigned by OS)");
    info!("TUN interface: {} (IP will be assigned by server)", if_name);

    // Save PID file
    let pid_file = config.data_dir.join("rvpn.pid");
    tokio::fs::create_dir_all(&config.data_dir).await?;
    tokio::fs::write(&pid_file, process_id().to_string()).await?;
    info!("Saved PID to {:?}", pid_file);

    // Set up cleanup on exit
    let pid_file_clone = pid_file.clone();
    let _guard = OnDrop::new(move || {
        let _ = std::fs::remove_file(&pid_file_clone);
    });

    // Parse server URL
    let (host, port, path) = parse_server_url(&config.server_address);

    // Windows: first undo any leftover route/DNS state from a crashed run,
    // then resolve the server IP while the network is still untouched so the
    // covering routes can pin a host route to it. The state file lives under
    // %ProgramData%\rvpn (created with a SYSTEM+Administrators-only ACL, so
    // the elevated restore can trust it). The pre-hardening location in the
    // user-writable data dir must NOT be parsed: a user could plant a crafted
    // file there and the elevated restore would act on it. Delete it
    // unopened; live changes it may describe are torn down by the admin
    // cleanup procedure instead.
    #[cfg(windows)]
    let route_state_path = crate::windows::routes::state_path()
        .context("Failed to prepare the route state directory")?;
    #[cfg(windows)]
    crate::windows::routes::restore_from_state_file(&route_state_path);
    // Unix: same crash-restore contract — if a previous run died after
    // writing its state file, put the routing/DNS state back before
    // anything touches the network. The file is only trusted when it is
    // root-owned and not group/world-writable (checked in read_state);
    // restore is only performed when we are root, since route/networksetup
    // mutations need it.
    // Take the instance lock BEFORE any startup restore, and hold it
    // for the process life — a second instance's crash-restore would tear
    // the live session's routes and DNS down. `_instance_lock` must stay
    // alive until process exit.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let _instance_lock =
        crate::unix::routes::acquire_state_lock(&crate::unix::routes::state_path()).map_err(
            |e| {
                error!("{}", e);
                e
            },
        )?;
    #[cfg(target_os = "macos")]
    {
        crate::unix::routes::restore_from_state_file(&crate::unix::routes::state_path(), |_| {
            crate::unix::macos::MacOsOps
        });
        // Always remove our own floor (pf anchor) by name: a previous run
        // that crashed in the unlink gap leaves the block installed with no
        // state file, and without this the user is offline until reboot.
        crate::unix::routes::remove_leftover_floor(&crate::unix::macos::MacOsOps);
    }
    #[cfg(target_os = "linux")]
    crate::unix::routes::restore_from_state_file(&crate::unix::routes::state_path(), |state| {
        crate::unix::linux::LinuxOps::new(state.tun_name.clone())
    });
    #[cfg(target_os = "linux")]
    {
        // Always remove our own floor (nft table) by name: a previous run
        // that crashed in the unlink gap leaves the block installed with no
        // state file, and without this the user is offline until reboot.
        crate::unix::routes::remove_leftover_floor(&crate::unix::linux::LinuxOps::new(
            String::new(),
        ));
    }
    #[cfg(windows)]
    {
        let legacy = config.data_dir.join("route_state.json");
        if legacy.exists() {
            warn!(
                "ignoring legacy route state file at {} (user-writable location); deleting it without trusting its contents",
                legacy.display()
            );
            let _ = std::fs::remove_file(&legacy);
        }
    }
    // Windows: resolve the server IP ONCE, while the network is still
    // untouched. Every reconnect of this session dials this pinned address
    // (the host route pins it and the IPv4 kill switch permits exactly it):
    // between attempts DNS is blocked off-tunnel, so re-resolving per
    // attempt could never succeed and reconnects would park forever. If the
    // server's IP genuinely changes (failover or a DNS move) reconnects
    // keep hitting the old address until they give up and park — the
    // right failure mode; the parked message tells the user that Disconnect
    // then Connect re-resolves (see BLOCKED_GIVE_UP_MESSAGE).
    #[cfg(windows)]
    let server_ip = resolve_server_ipv4(&host, port)
        .with_context(|| format!("Failed to resolve VPN server '{}'", host))?;

    // Unix: TUN mode needs root (route/DNS mutations). Refuse early rather
    // than mid-attempt.
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            anyhow::bail!("TUN mode requires root on macOS/Linux: run with sudo");
        }
    }

    // Unix: resolve the relay once per session (A and AAAA); a host route
    // pins each resolved address for the whole session, mirroring the
    // Windows pinned-address contract.
    #[cfg(unix)]
    let relay_addrs = resolve_server_addrs(&host, port)
        .with_context(|| format!("Failed to resolve VPN server '{}'", host))?;

    // Windows: every attempt of this session dials the pinned address;
    // SNI, the WebSocket Host header and the identity pin keep the
    // hostname, so TLS verification and known_hosts are unaffected.
    #[cfg(windows)]
    let dial_override = Some(std::net::SocketAddr::new(
        std::net::IpAddr::V4(server_ip),
        port,
    ));
    // Unix: same pinned-address contract — dial the session-resolved
    // address, because after DNS points into the tunnel a per-attempt
    // re-resolve could never succeed. Host routes cover every resolved
    // address; the pinned one is the first (v4 sorts first).
    #[cfg(unix)]
    let dial_override: Option<std::net::SocketAddr> =
        Some(std::net::SocketAddr::new(relay_addrs[0], port));

    // Windows: verify wintun.dll once, before the reconnect loop. The hash
    // pin, Authenticode signature and directory-trust checks are
    // deterministic: retrying them through the loop below could never
    // succeed and would only hot-loop on a permanent configuration error.
    // The returned guard pins the verified bytes (deny-write handle plus
    // loaded module) for the whole TUN-mode run; per-attempt device
    // creation re-verifies cheaply against the same pinned bytes.
    #[cfg(windows)]
    let _wintun = crate::windows::wintun::resolve_and_verify()?;

    // Initialize stats manager for historical tracking
    metrics::init_global_metrics();
    let stats_manager = stats::init_global_stats_manager_with_dir(config.data_dir.clone()).await;
    let _stats_handle = stats_manager.start_collection();

    // Reconnection state
    let mut reconnect_attempts: u32 = 0;
    let tun_config = config.tun.clone();

    // Windows: the session-lifetime leak-protection blocks (IPv6 fail-fast,
    // off-tunnel DNS, LAN name resolution, IPv4 kill switch) are owned by
    // rvpn-service and installed through the pipe Connect verb; this flag
    // only records that the service holds them for us. They are held
    // across every reconnect attempt of this session (fail closed: no
    // unprotected window between attempts) and removed only when the
    // session is torn down — the client asks the service to Disconnect on
    // a clean exit; on give-up they stay up until the user presses
    // Disconnect; on a crash they outlive the process by design. The
    // per-attempt tunnel permits are separate and sent per attempt (each
    // retry creates a fresh adapter with a new LUID).
    #[cfg(windows)]
    let mut service_blocks_held = false;

    // Unix: the route+DNS guard is session-scoped — it stays installed
    // across reconnect attempts (fail closed: traffic and DNS must not
    // leak to the physical interface during the gap between attempts).
    // It is restored only when run_tun exits: explicit disconnect,
    // shutdown signal, or giving up for good. A reconnect landing on a
    // differently-named tun device swaps the routes via
    // replace_for_reconnect, keeping DNS pointed at the tunnel.
    #[cfg(target_os = "macos")]
    let mut unix_route_guard: Option<
        crate::unix::routes::RouteGuard<crate::unix::macos::MacOsOps>,
    > = None;
    #[cfg(target_os = "linux")]
    let mut unix_route_guard: Option<
        crate::unix::routes::RouteGuard<crate::unix::linux::LinuxOps>,
    > = None;
    #[cfg(unix)]
    let mut dns_carried: Option<crate::unix::routes::DnsCarried> = None;

    // Unix: the blocking floor goes in BEFORE the relay connection opens.
    // pf normalizes a bare TCP pass rule to `flags S/SA keep state`, so a
    // floor loaded after the WebSocket connects has no state for the
    // established stream and its next packet hits `block return` — every
    // first connect died ~0.6 s in (device-run finding). With the
    // pre-floor the relay connection's own SYN creates its pf state. No
    // tun device exists yet, so the floor omits its pass rules; when
    // apply runs it sees the carried floor's empty device name and
    // reloads the rules for the real device.
    #[cfg(target_os = "macos")]
    {
        let token = crate::unix::routes::pre_install_floor(
            &crate::unix::macos::MacOsOps,
            &relay_addrs,
            &crate::unix::routes::state_path(),
        )?;
        dns_carried = Some(crate::unix::routes::DnsCarried {
            backup: Default::default(),
            dns_we_set: Vec::new(),
            tun_name: String::new(),
            floor_token: token,
        });
    }
    #[cfg(target_os = "linux")]
    {
        let token = crate::unix::routes::pre_install_floor(
            &crate::unix::linux::LinuxOps::new(String::new()),
            &relay_addrs,
            &crate::unix::routes::state_path(),
        )?;
        dns_carried = Some(crate::unix::routes::DnsCarried {
            backup: Default::default(),
            dns_we_set: Vec::new(),
            tun_name: String::new(),
            floor_token: token,
        });
    }

    // TLS session resumption store for the single TUN-mode server. Held here
    // (outside the reconnect loop) so every reconnect offers the cached TLS
    // 1.3 ticket instead of paying a full handshake.
    let resumption_store = rvpn_tls::ResumptionStore::new();

    // Health watchdog escalation flag: when set, the NEXT connect attempt
    // skips the resumption store (full handshake). Resumption is the one
    // piece of in-process state a normal reconnect carries over from the old
    // session, so the watchdog's first escalation step is a reconnect that
    // reuses nothing. Consumed (and cleared) by the connect call.
    let force_cold_next = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

    // Set up signal handling for graceful shutdown
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    // Spawn signal handler task
    tokio::spawn(async move {
        handle_signals(shutdown_tx).await;
    });

    // Optionally start the stats dashboard (exits with the shutdown signal)
    start_dashboard(&config, Some(shutdown_rx.clone())).await;

    // Deferred give-up error: set inside the loop, returned after the
    // stranded-state cleanup below has run.
    let mut give_up_err: Option<anyhow::Error> = None;

    // Main reconnection loop
    loop {
        // Check shutdown signal first
        if *shutdown_rx.borrow() {
            info!("Shutdown signal received, exiting TUN mode");
            break;
        }

        // reconnect_attempts resets only after the FULL setup succeeds (see
        // below), so a permanently failing setup step keeps accumulating
        // attempts and must give up here instead of looping forever — each
        // Windows retry creates a fresh wintun adapter.
        if reconnect_attempts >= MAX_RECONNECT_ATTEMPTS {
            error!(
                "Max connection attempts ({}) reached, giving up",
                MAX_RECONNECT_ATTEMPTS
            );
            // Fail closed: the leak-protection blocks stay up; park until
            // Disconnect instead of silently reopening networking.
            #[cfg(windows)]
            park_for_disconnect_if_blocked(service_blocks_held, &shutdown_rx).await;
            give_up_err = Some(anyhow::anyhow!(
                "Failed to connect after {} attempts",
                MAX_RECONNECT_ATTEMPTS
            ));
            break;
        }

        // Connect VPN tunnel
        info!(
            "Connecting VPN tunnel to {}:{}{} (attempt {})",
            host,
            port,
            path,
            reconnect_attempts + 1
        );

        let resumption_arg = if force_cold_next.swap(false, std::sync::atomic::Ordering::SeqCst) {
            info!("Health watchdog requested a cold reconnect: skipping TLS resumption for this attempt");
            None
        } else {
            Some(&resumption_store)
        };

        let tunnel = match VpnTunnel::connect(
            &host,
            port,
            &path,
            config.tls_fingerprint,
            config.sni_hostname.as_deref(),
            &config.identity_key_file,
            config.prekey_bundle.as_deref(),
            &config.server_identity,
            resumption_arg,
            dial_override,
        )
        .await
        {
            Ok(t) => {
                info!("VPN tunnel established successfully");
                t
            }
            Err(e) => {
                error!("Failed to connect VPN tunnel: {:#}", e);
                // VpnTunnel::connect already recorded handshake_fail; don't double-count.
                reconnect_attempts += 1;
                dashboard::record_reconnect();
                if reconnect_attempts >= MAX_RECONNECT_ATTEMPTS {
                    error!(
                        "Max connection attempts ({}) reached, giving up",
                        MAX_RECONNECT_ATTEMPTS
                    );
                    // Fail closed: the leak-protection blocks stay up; park
                    // until Disconnect instead of silently reopening
                    // networking.
                    #[cfg(windows)]
                    park_for_disconnect_if_blocked(service_blocks_held, &shutdown_rx).await;
                    give_up_err = Some(anyhow::anyhow!(
                        "Failed to connect after {} attempts: {:#}",
                        MAX_RECONNECT_ATTEMPTS,
                        e
                    ));
                    break;
                }
                let delay = retry_delay(reconnect_attempts);
                warn!(
                    "Retrying in {} ms (attempt {}/{})",
                    delay.as_millis(),
                    reconnect_attempts,
                    MAX_RECONNECT_ATTEMPTS
                );
                retry_sleep(delay, &mut shutdown_rx).await;
                continue;
            }
        };

        // Get the server-assigned virtual IP and gateway
        let (virtual_ip, gateway_ip, pushed_dns_servers, internal_dns_servers, mtu) = {
            let tunnel_guard = tunnel.read().await;
            (
                tunnel_guard.virtual_ip,
                tunnel_guard.gateway_ip,
                tunnel_guard.pushed_dns_servers.clone(),
                tunnel_guard.internal_dns_servers.clone(),
                tunnel_guard.mtu,
            )
        };

        let has_v6_lease = false; // VirtualIp sends ipv6: None today
                                  // Jeremy's pick (public #66): one explicit switch — server or
                                  // custom — resolved once per connection attempt.
        let dns_mode = resolve_dns_mode(tun_config.dns_mode.as_deref(), &tun_config.dns_servers);

        // Build the IP CIDR string from the server-assigned IP
        let ip_cidr = match virtual_ip {
            Some(ip) => {
                format!("{}/24", ip)
            }
            None => {
                error!("No IP address assigned by server - TUN mode requires server-assigned IP");
                reconnect_attempts += 1;
                let delay = retry_delay(reconnect_attempts);
                warn!(
                    "Retrying in {} ms (attempt {}/{})",
                    delay.as_millis(),
                    reconnect_attempts,
                    MAX_RECONNECT_ATTEMPTS
                );
                retry_sleep(delay, &mut shutdown_rx).await;
                continue;
            }
        };

        // Log gateway info (gateway is derived if not sent by server)
        if let Some(gw) = gateway_ip {
            info!(
                "Server assigned IP: {}, Gateway: {}, MTU: {}",
                ip_cidr, gw, mtu
            );
        } else {
            info!(
                "Server assigned IP: {}, MTU: {} (gateway will be derived)",
                ip_cidr, mtu
            );
        }

        // Create TUN device with server-assigned IP
        let tun_device = match TunDevice::create_with_ip(&tun_config, &ip_cidr)
            .with_context(|| "Failed to create TUN device")
        {
            Ok(d) => d,
            Err(e) => {
                error!("Failed to create TUN device: {:#}", e);
                reconnect_attempts += 1;
                let delay = retry_delay(reconnect_attempts);
                warn!("Retrying TUN device creation in {} ms", delay.as_millis());
                retry_sleep(delay, &mut shutdown_rx).await;
                continue;
            }
        };

        info!("TUN device ready");

        // Windows: tun-rs assigns the tunnel address via netsh, and netsh
        // returns before the unicast row is reliably queryable — checks
        // right after adapter creation can see ERROR_FILE_NOT_FOUND, and
        // each retry creates a NEW adapter that restarts the delay, so it
        // must be waited out on THIS adapter. The row can then still be
        // DAD-Tentative, which breaks source address selection (route
        // lookups error with ERROR_NETWORK_UNREACHABLE); DAD is meaningless
        // on a point-to-point tunnel interface, so force the address to
        // Preferred before route setup. Both failures retry like a
        // route-setup failure; a DAD Duplicate report is a real address
        // conflict and fails the attempt.
        #[cfg(windows)]
        {
            if let Some(assigned_ip) = virtual_ip {
                // adapter_index can fail transiently on a freshly created
                // adapter; returning out of run_tun here would drop the
                // leak blocks and silently reopen the network, so this goes
                // through the same retry path as every other setup step.
                let if_index = match tun_device.adapter_index() {
                    Ok(i) => i,
                    Err(e) => {
                        error!("Failed to query the tunnel adapter index: {:#}", e);
                        reconnect_attempts += 1;
                        let delay = retry_delay(reconnect_attempts);
                        warn!(
                            "Retrying in {} ms (attempt {}/{})",
                            delay.as_millis(),
                            reconnect_attempts,
                            MAX_RECONNECT_ATTEMPTS
                        );
                        retry_sleep(delay, &mut shutdown_rx).await;
                        continue;
                    }
                };
                if let Err(e) = crate::windows::routes::wait_for_unicast_address(
                    if_index,
                    assigned_ip,
                    std::time::Duration::from_secs(10),
                ) {
                    error!("Tunnel address did not materialize: {:#}", e);
                    reconnect_attempts += 1;
                    let delay = retry_delay(reconnect_attempts);
                    warn!(
                        "Retrying in {} ms (attempt {}/{})",
                        delay.as_millis(),
                        reconnect_attempts,
                        MAX_RECONNECT_ATTEMPTS
                    );
                    retry_sleep(delay, &mut shutdown_rx).await;
                    continue;
                }
                if let Err(e) = crate::windows::routes::force_dad_preferred(if_index, assigned_ip) {
                    error!("Failed to finalize tunnel address DAD state: {:#}", e);
                    reconnect_attempts += 1;
                    let delay = retry_delay(reconnect_attempts);
                    warn!(
                        "Retrying in {} ms (attempt {}/{})",
                        delay.as_millis(),
                        reconnect_attempts,
                        MAX_RECONNECT_ATTEMPTS
                    );
                    retry_sleep(delay, &mut shutdown_rx).await;
                    continue;
                }
            }
        }

        // Session-lifetime leak protection, installed through rvpn-service's
        // Connect verb: the IPv6 fail-fast block, the off-tunnel DNS blocks
        // (UDP/TCP 53, TCP 853 — the resolver's smart multi-homed path
        // bypasses route policy, so routes cannot contain DNS), the
        // per-packet transport-layer DNS block (UDP/TCP 53 — ALE authorizes
        // flows, not packets, so an established resolver flow would
        // otherwise keep sending out the physical adapter for its whole
        // lifetime after the tunnel adapter vanishes), the LAN
        // name-resolution blocks (LLMNR UDP 5355, mDNS UDP 5353, NetBIOS
        // UDP 137 — no on-tunnel resolver, so no tunnel permit; loopback is
        // permitted) and the IPv4 kill switch (all outbound IPv4 blocked
        // except loopback, DHCP UDP 67/68 and exactly the server's IP+port —
        // the routes are rolled back between attempts, so without it
        // ordinary IPv4 traffic would escape over Wi-Fi in the reconnect
        // window; LAN is blocked by default, "allow local network" is a
        // later explicit setting). Sent per attempt: each retry creates a
        // fresh adapter whose name binds the later TunnelPermit, and the
        // service's snapshot-install-sweep swap means re-sending never
        // opens an unprotected window (identical leftovers are adopted,
        // stale filters deleted only after their replacements are in).
        // Installed BEFORE route setup so the whole setup window (including
        // the up-to-10s route-verify wait) is covered. Fail closed: the
        // client has NO local WFP fallback — a failed verb tears down and
        // retries instead of reporting connected with a live leak. The
        // service's filters are non-dynamic: they survive this process, so
        // a crash leaves the machine offline until a reconnect,
        // `rvpn --disconnect`, or `rvpn-service --reset-filters`.
        #[cfg(windows)]
        {
            let adapter_name = match tun_device.adapter_name() {
                Ok(n) => n,
                Err(e) => {
                    error!(
                        "Failed to query the tunnel adapter name for the service Connect: {:#}",
                        e
                    );
                    reconnect_attempts += 1;
                    let delay = retry_delay(reconnect_attempts);
                    warn!(
                        "Retrying in {} ms (attempt {}/{})",
                        delay.as_millis(),
                        reconnect_attempts,
                        MAX_RECONNECT_ATTEMPTS
                    );
                    retry_sleep(delay, &mut shutdown_rx).await;
                    continue;
                }
            };
            let outcome = crate::windows::service_pipe::connect(server_ip, port, &adapter_name);
            // Once the Connect request is on the wire the service MAY have
            // armed the kill switch — even when the reply is lost and the
            // outcome is an error, the client cannot tell. Track the
            // blocks as held from that point, or a give-up would exit
            // without the park/BLOCKED message/Disconnect and leave the
            // machine offline.
            if outcome.sent {
                service_blocks_held = true;
            }
            match outcome.result {
                Ok(stale) => {
                    info!(
                        "Leak-protection blocks active for the session \
                         (service-owned: IPv6 fail-fast; off-tunnel DNS UDP/TCP 53, TCP 853; \
                         per-packet transport block for DNS UDP/TCP 53; \
                         LAN name resolution UDP 5355/5353/137 except loopback; \
                         IPv4 kill switch: only server, loopback and DHCP allowed, \
                         LAN blocked); held across reconnects, removed on Disconnect"
                    );
                    if stale > 0 {
                        warn!(
                            "rvpn-service could not sweep {stale} stale filter(s); the previous \
                             session's leftovers (e.g. the old server's permit) stay installed \
                             until the next Connect, a Disconnect, or `rvpn-service --reset-filters`"
                        );
                    }
                }
                Err(e) => {
                    error!("rvpn-service leak-protection install failed: {e:#}");
                    reconnect_attempts += 1;
                    let delay = retry_delay(reconnect_attempts);
                    warn!(
                        "Retrying in {} ms (attempt {}/{})",
                        delay.as_millis(),
                        reconnect_attempts,
                        MAX_RECONNECT_ATTEMPTS
                    );
                    retry_sleep(delay, &mut shutdown_rx).await;
                    continue;
                }
            }
        }

        // Windows: per-attempt tunnel permits (DNS at the ALE layer, DNS at
        // the transport layer, and IPv4) and the inbound tunnel-interface
        // block, installed through rvpn-service's TunnelPermit verb. All
        // four are scoped to THIS adapter's LUID, and each retry creates a
        // fresh adapter with a new LUID, so the verb is sent per attempt;
        // the service validates the LUID (exists, Wintun, this session's
        // Connect adapter name) and deletes the previous attempt's permits
        // BEFORE installing these, so the swap is fail closed. The inbound
        // block closes the tunnel interface itself to inbound accepts,
        // because the tunnel address sits inside RFC1918 10/8 and the
        // session inbound LAN permits are not adapter-scoped — without it
        // the server or any VPN peer (even forwarded from a pool wider than
        // the client's own prefix) could open inbound connections to the
        // client. The transport DNS permit keeps the tunnel's own DNS
        // packets flowing under the per-packet transport block (the ALE
        // permit alone does not cover that layer). While no permit exists
        // the session blocks keep DNS and IPv4 off every interface (fail
        // closed). Fail closed on verb failure like every other setup
        // step: retry instead of reporting connected with a live leak.
        #[cfg(windows)]
        {
            // Same retry path as every other setup step: a `?` here would
            // return out of run_tun and skip the reconnect.
            let adapter_index = match tun_device.adapter_index() {
                Ok(i) => i,
                Err(e) => {
                    error!(
                        "Failed to query the tunnel adapter index for the tunnel permits: {:#}",
                        e
                    );
                    reconnect_attempts += 1;
                    let delay = retry_delay(reconnect_attempts);
                    warn!(
                        "Retrying in {} ms (attempt {}/{})",
                        delay.as_millis(),
                        reconnect_attempts,
                        MAX_RECONNECT_ATTEMPTS
                    );
                    retry_sleep(delay, &mut shutdown_rx).await;
                    continue;
                }
            };
            let tunnel_luid = match crate::windows::routes::adapter_luid_value(adapter_index) {
                Ok(luid) => luid,
                Err(e) => {
                    error!(
                        "Failed to resolve tunnel adapter LUID for the tunnel permits: {:#}",
                        e
                    );
                    reconnect_attempts += 1;
                    let delay = retry_delay(reconnect_attempts);
                    warn!(
                        "Retrying in {} ms (attempt {}/{})",
                        delay.as_millis(),
                        reconnect_attempts,
                        MAX_RECONNECT_ATTEMPTS
                    );
                    retry_sleep(delay, &mut shutdown_rx).await;
                    continue;
                }
            };
            match crate::windows::service_pipe::tunnel_permit(tunnel_luid) {
                Ok(()) => {
                    info!(
                        "Tunnel permits active for this attempt's adapter (DNS ALE + transport UDP/TCP 53, IPv4 kill-switch lift, inbound tunnel block; LUID {tunnel_luid:#x})"
                    );
                }
                Err(e) => {
                    error!(
                        "rvpn-service tunnel permit failed ({e:#}); the kill switch would block the tunnel too"
                    );
                    reconnect_attempts += 1;
                    let delay = retry_delay(reconnect_attempts);
                    warn!(
                        "Retrying in {} ms (attempt {}/{})",
                        delay.as_millis(),
                        reconnect_attempts,
                        MAX_RECONNECT_ATTEMPTS
                    );
                    retry_sleep(delay, &mut shutdown_rx).await;
                    continue;
                }
            }
        }

        // Windows: pin the server host route, cover IPv4 (two /1s) and IPv6
        // (::/1 + 8000::/1) via the adapter, and set adapter DNS with a
        // winning interface metric. Every change is persisted to the state
        // file before it is applied; when this guard drops (disconnect,
        // reconnect, shutdown) everything is restored.
        #[cfg(windows)]
        let _route_guard = {
            let dns_servers = effective_dns_servers(
                &tun_config.dns_servers,
                pushed_dns_servers.as_deref(),
                &internal_dns_servers,
                has_v6_lease,
                dns_mode,
            );
            if dns_servers.is_empty() {
                warn!("no usable DNS servers; adapter DNS left unchanged");
            }
            // Same retry path as every other setup step: a `?` here would
            // return out of run_tun and drop the leak blocks.
            let adapter_name = match tun_device.adapter_name() {
                Ok(n) => n,
                Err(e) => {
                    error!(
                        "Failed to query the tunnel adapter name for route setup: {:#}",
                        e
                    );
                    reconnect_attempts += 1;
                    let delay = retry_delay(reconnect_attempts);
                    warn!(
                        "Retrying route setup in {} ms (attempt {}/{})",
                        delay.as_millis(),
                        reconnect_attempts,
                        MAX_RECONNECT_ATTEMPTS
                    );
                    retry_sleep(delay, &mut shutdown_rx).await;
                    continue;
                }
            };
            let adapter_index = match tun_device.adapter_index() {
                Ok(i) => i,
                Err(e) => {
                    error!(
                        "Failed to query the tunnel adapter index for route setup: {:#}",
                        e
                    );
                    reconnect_attempts += 1;
                    let delay = retry_delay(reconnect_attempts);
                    warn!(
                        "Retrying route setup in {} ms (attempt {}/{})",
                        delay.as_millis(),
                        reconnect_attempts,
                        MAX_RECONNECT_ATTEMPTS
                    );
                    retry_sleep(delay, &mut shutdown_rx).await;
                    continue;
                }
            };
            let route_cfg = crate::windows::routes::RouteConfig {
                server_ip: std::net::IpAddr::V4(server_ip),
                adapter_name,
                adapter_index,
                dns_servers,
            };
            match crate::windows::routes::apply(route_cfg, &route_state_path) {
                Ok(g) => g,
                Err(e) => {
                    error!("Failed to set up tunnel routes: {:#}", e);
                    reconnect_attempts += 1;
                    let delay = retry_delay(reconnect_attempts);
                    warn!(
                        "Retrying route setup in {} ms (attempt {}/{})",
                        delay.as_millis(),
                        reconnect_attempts,
                        MAX_RECONNECT_ATTEMPTS
                    );
                    retry_sleep(delay, &mut shutdown_rx).await;
                    continue;
                }
            }
        };

        // Unix: pin a host route for every relay address, cover IPv4 (two
        // /1s) and IPv6 (blackholed without a v6 lease) via the tun device,
        // and set system DNS to the tunnel servers — every change recorded
        // in the root-only state file before it is applied, so a crash can
        // be restored at startup. The guard is SESSION-scoped: it stays
        // installed across reconnect attempts (fail closed) and restores
        // only when run_tun exits. Apply once; on a reconnect with the
        // same tun name the routes still match; on a new name, swap via
        // replace_for_reconnect (DNS never leaves the tunnel).
        #[cfg(unix)]
        {
            let tun_name = match tun_device.adapter_name() {
                Ok(n) => n,
                Err(e) => {
                    error!(
                        "Failed to query the tun device name for route setup: {:#}",
                        e
                    );
                    reconnect_attempts += 1;
                    let delay = retry_delay(reconnect_attempts);
                    warn!(
                        "Retrying route setup in {} ms (attempt {}/{})",
                        delay.as_millis(),
                        reconnect_attempts,
                        MAX_RECONNECT_ATTEMPTS
                    );
                    retry_sleep(delay, &mut shutdown_rx).await;
                    continue;
                }
            };
            // Never trust name equality — utun/tun names are reused and
            // the kernel drops the old device's routes, so EVERY attempt
            // reinstalls and re-verifies. The old guard's routes are stale
            // (its device is closed); DNS never leaves the tunnel and the
            // DnsBackup carries forward.
            {
                if let Some(old) = unix_route_guard.take() {
                    info!(
                        "Reinstalling routes on '{}' for this attempt (previous device '{}'; its routes died with it); DNS stays on the tunnel",
                        tun_name,
                        old.tun_name()
                    );
                    dns_carried = Some(old.replace_for_reconnect());
                }
                let dns_servers = effective_dns_servers(
                    &tun_config.dns_servers,
                    pushed_dns_servers.as_deref(),
                    &internal_dns_servers,
                    has_v6_lease,
                    dns_mode,
                );
                let cfg = crate::unix::routes::RouteConfig {
                    relay_addrs: relay_addrs.clone(),
                    tun_name: tun_name.clone(),
                    dns_servers,
                    // The unix lease is IPv4-only today: v6 covering routes
                    // go in as a blackhole (fail closed).
                    has_v6_lease: false,
                };
                #[cfg(target_os = "macos")]
                let ops = crate::unix::macos::MacOsOps;
                #[cfg(target_os = "linux")]
                let ops = crate::unix::linux::LinuxOps::new(tun_name);
                // Pass a clone and consume dns_carried only on SUCCESS: an
                // early failure (e.g. gateway read on a network change,
                // exactly the reconnect case) must not drop the backup, or
                // the next attempt re-captures tunnel DNS as "original".
                let carried_arg = dns_carried.clone();
                // The ops run root-owned subprocesses (route, networksetup,
                // resolvectl, nft); run them on the blocking pool so the
                // runtime thread is never stalled behind a slow fork/exec.
                let apply_res = tokio::task::spawn_blocking(move || {
                    crate::unix::routes::apply_with_ops(
                        cfg,
                        &crate::unix::routes::state_path(),
                        ops,
                        carried_arg,
                    )
                })
                .await
                .expect("route setup task join");
                match apply_res {
                    Ok(g) => {
                        dns_carried = None;
                        unix_route_guard = Some(g);
                    }
                    Err(e) => {
                        error!("Failed to set up tunnel routes: {:#}", e);
                        // The failed attempt KEPT the blocking floor (and
                        // any captured DNS) for the retry — pick up its
                        // record from the state file so the retry neither
                        // re-installs the floor (install_floor skips
                        // pfctl -E when pf is already Enabled and would
                        // report token 0, overwriting the earlier
                        // attempt's real token) nor re-captures tunnel
                        // DNS as "original". The state file is
                        // authoritative: without this pickup a retry on
                        // the FIRST connect goes in with no floor and no
                        // DNS backup (the in-memory record was passed by
                        // value) — fail-open. The loop-exit restore below
                        // puts everything back on stop, give-up or signal.
                        let had_carried = dns_carried.is_some();
                        dns_carried = crate::unix::routes::carried_after_failed_apply(
                            dns_carried.take(),
                            &crate::unix::routes::state_path(),
                        );
                        if !had_carried && dns_carried.is_some() {
                            info!(
                                "the blocking floor and tunnel DNS stay up while route setup is retried — restored on stop or give-up"
                            );
                        }
                        reconnect_attempts += 1;
                        let delay = retry_delay(reconnect_attempts);
                        warn!(
                            "Retrying route setup in {} ms (attempt {}/{})",
                            delay.as_millis(),
                            reconnect_attempts,
                            MAX_RECONNECT_ATTEMPTS
                        );
                        retry_sleep(delay, &mut shutdown_rx).await;
                        continue;
                    }
                }
            }
        }

        // The connection is fully set up (handshake, TUN device, and on
        // Windows the WFP blocks and the routes above): only NOW does the
        // attempt counter reset. Resetting right after the handshake let a
        // permanently failing setup step loop forever — each Windows retry
        // creating a fresh adapter — because the counter restarted at zero
        // on every iteration.
        reconnect_attempts = 0;

        // Run TUN device until tunnel disconnects OR shutdown signal received
        // Use tokio::select! to wait on both simultaneously
        let (local_shutdown_tx, local_shutdown_rx) = tokio::sync::watch::channel(false);
        // Windows: connection watchdog. While connected it re-verifies every
        // 2s that the wintun adapter is still up and the covering routes
        // still resolve via it; a vanished adapter or leaked route means the
        // session can no longer be trusted, so it reports loudly and surfaces
        // as a disconnect (never self-healing). The select! cancels it during
        // intentional teardown, before the route guard rolls anything back,
        // so it never reports spuriously.
        #[cfg(windows)]
        let watchdog = crate::windows::routes::watchdog(
            _route_guard.watchdog_luid(),
            crate::windows::routes::WIN32_WATCHDOG_OPS,
            _route_guard.watchdog_dns_servers(),
        );
        // Unix: same contract — re-verify every 2s that DNS is still ours
        // (macOS network-service changes silently re-point it; the watchdog
        // reapplies) and that the probe addresses still resolve via the tun
        // while the relay addresses still escape it (a drift reports loudly
        // and surfaces as a disconnect; routes are never self-healed).
        #[cfg(target_os = "macos")]
        let watchdog = crate::unix::routes::watchdog(
            unix_route_guard
                .as_ref()
                .expect("guard set before run")
                .watchdog_snapshot(),
            crate::unix::macos::MacOsOps,
        );
        #[cfg(target_os = "linux")]
        let watchdog = crate::unix::routes::watchdog(
            unix_route_guard
                .as_ref()
                .expect("guard set before run")
                .watchdog_snapshot(),
            crate::unix::linux::LinuxOps::new(
                unix_route_guard
                    .as_ref()
                    .expect("guard set before run")
                    .tun_name()
                    .to_string(),
            ),
        );
        // Health watchdog (watchdog.rs): evaluates ping/pong RTT windows and
        // escalates a connected-but-degraded tunnel — first a cold reconnect
        // (returns Err here, routing through the normal reconnect path with
        // the resumption store skipped), then evidence capture + a clean
        // exit for the guardian, per [watchdog] config. Off => pending arm.
        let health_wd = {
            let slot = std::sync::Arc::clone(&tunnel.read().await.ping_rtt);
            let wd_cfg = config.watchdog.clone();
            let cold_flag = std::sync::Arc::clone(&force_cold_next);
            async move {
                match wd_cfg.enabled {
                    crate::watchdog::WatchdogMode::Off => {
                        std::future::pending::<anyhow::Result<()>>().await
                    }
                    _ => {
                        crate::watchdog::HealthWatchdog::new(wd_cfg, slot, cold_flag)
                            .run()
                            .await
                    }
                }
            }
        };
        let run_result = tokio::select! {
            result = tun_device.run(tunnel, local_shutdown_rx) => {
                Some(result)
            }
            _ = shutdown_rx_changed(&shutdown_rx) => {
                info!("Shutdown signal received during tunnel run");
                let _ = local_shutdown_tx.send(true);
                None
            }
            result = watchdog => {
                Some(result)
            }
            result = health_wd => {
                Some(result)
            }
        };

        // Check if we exited due to shutdown
        if *shutdown_rx.borrow() {
            info!("Shutdown signal received, exiting TUN mode");
            break;
        }

        match run_result {
            Some(Ok(())) => {
                info!("TUN device run completed normally");
                break;
            }
            Some(Err(e)) => {
                error!("TUN device error: {:#}", e);
                reconnect_attempts += 1;
                dashboard::record_reconnect();

                if reconnect_attempts >= MAX_RECONNECT_ATTEMPTS {
                    error!(
                        "Max reconnection attempts ({}) reached, giving up",
                        MAX_RECONNECT_ATTEMPTS
                    );
                    // Fail closed: the leak-protection blocks stay up; park
                    // until Disconnect instead of silently reopening
                    // networking.
                    #[cfg(windows)]
                    park_for_disconnect_if_blocked(service_blocks_held, &shutdown_rx).await;
                    give_up_err = Some(anyhow::anyhow!(
                        "Tunnel disconnected after {} reconnection attempts: {:#}",
                        MAX_RECONNECT_ATTEMPTS,
                        e
                    ));
                    break;
                }

                let delay = retry_delay(reconnect_attempts);
                warn!(
                    "Tunnel disconnected, reconnecting in {} ms (attempt {}/{})",
                    delay.as_millis(),
                    reconnect_attempts,
                    MAX_RECONNECT_ATTEMPTS
                );

                // Brief pause before reconnect
                retry_sleep(delay, &mut shutdown_rx).await;
            }
            None => {
                // Shutdown was triggered
                break;
            }
        }
    }

    // Unix: a loop exit WITHOUT a route guard but WITH a carried DNS
    // record means a connect attempt (first connect or reconnect) failed
    // and the retry never landed — DNS is still pointed at the tunnel and
    // the blocking floor is still loaded. Restore from the state file
    // (rewritten DNS+floor-only by the failed attempt's rollback), so
    // stopping during the gap never strands the block or the tunnel DNS
    // across a reboot.
    #[cfg(unix)]
    if unix_route_guard.is_none() && dns_carried.is_some() {
        tracing::warn!(
            "exiting with DNS and the blocking floor still held from a failed connect attempt — restoring"
        );
        #[cfg(target_os = "macos")]
        let restored_from_file = crate::unix::routes::restore_from_state_file(
            &crate::unix::routes::state_path(),
            |_| crate::unix::macos::MacOsOps,
        );
        #[cfg(target_os = "linux")]
        let restored_from_file = crate::unix::routes::restore_from_state_file(
            &crate::unix::routes::state_path(),
            |state| crate::unix::linux::LinuxOps::new(state.tun_name.clone()),
        );
        // The state file's DNS-only rewrite is best-effort: when it never
        // landed (write error is logged at write time), restore from the
        // in-memory carried record instead — a stranded exit must never
        // keep the block and tunnel DNS over a best-effort write.
        if !restored_from_file {
            #[cfg(target_os = "macos")]
            {
                let ops = crate::unix::macos::MacOsOps;
                crate::unix::routes::restore_from_carried(
                    &ops,
                    dns_carried.as_ref().expect("checked above"),
                    &crate::unix::routes::state_path(),
                );
            }
            #[cfg(target_os = "linux")]
            {
                let carried = dns_carried.as_ref().expect("checked above");
                let ops = crate::unix::linux::LinuxOps::new(carried.tun_name.clone());
                crate::unix::routes::restore_from_carried(
                    &ops,
                    carried,
                    &crate::unix::routes::state_path(),
                );
            }
        }
        dns_carried = None;
    }

    // Windows: the session's WFP filters are service-owned and non-dynamic
    // — they survive this process — so a clean exit must ask the service
    // to remove them. A failure leaves the machine fail closed (offline)
    // and names the recovery path.
    #[cfg(windows)]
    service_disconnect_if_held(service_blocks_held);
    info!("TUN mode shutdown complete");
    give_up_result(give_up_err)
}

/// Give-up: when the retry budget runs out the client EXITS (no
/// blocked-but-running state; a persistent kill switch is a separate
/// opt-in decision). The loop-exit restore has already put the floor and
/// DNS back; the process result is an error so shells and supervisors see
/// the failure — an exit-0 here once survived every test (Maya's M4a).
fn give_up_result(give_up_err: Option<anyhow::Error>) -> anyhow::Result<()> {
    if let Some(e) = give_up_err {
        error!(
            "the VPN has stopped after too many failed attempts — traffic is no longer protected"
        );
        return Err(e);
    }
    Ok(())
}

/// A retry-backoff sleep that wakes on the shutdown signal: SIGTERM
/// landing during a long backoff must act within about a second, not
/// after the 30 s cap — the floor blocks everything the whole time.
async fn retry_sleep(
    delay: std::time::Duration,
    shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
) {
    tokio::select! {
        _ = tokio::time::sleep(delay) => {}
        r = shutdown_rx.changed() => {
            if r.is_err() {
                // Sender dropped (the signal task panicked): changed()
                // returns immediately forever, which would collapse every
                // backoff to zero. Wait the delay out instead — the
                // attempt counter still bounds the retries.
                tokio::time::sleep(delay).await;
            }
        }
    }
}

/// Windows: ask rvpn-service to delete this session's WFP filters (the
/// client owns no WFP state of its own). A failure is fail closed — the
/// filters stay up and the machine stays offline — and is reported with
/// the recovery hatches instead of being hidden.
#[cfg(windows)]
fn service_disconnect_if_held(blocks_held: bool) {
    if !blocks_held {
        return;
    }
    match crate::windows::service_pipe::disconnect() {
        Ok(deleted) => info!(
            "rvpn-service removed the session's WFP filters ({deleted} filter(s)); networking is open"
        ),
        Err(e) => error!(
            "rvpn-service could not remove the WFP filters: {e:#}; the machine stays offline \
             (fail closed) — recover with `rvpn --disconnect` or `rvpn-service --reset-filters`"
        ),
    }
}

/// Handle shutdown signals (SIGINT, SIGTERM, SIGHUP and SIGQUIT on Unix;
/// Ctrl+C on Windows). SIGHUP is what closing the terminal sends — without
/// it the process dies with routes, DNS and the blocking floor left in
/// place.
async fn handle_signals(shutdown_tx: tokio::sync::watch::Sender<bool>) {
    #[cfg(unix)]
    {
        let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
            .expect("Failed to create SIGINT handler");
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("Failed to create SIGTERM handler");
        let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            .expect("Failed to create SIGHUP handler");
        let mut sigquit = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::quit())
            .expect("Failed to create SIGQUIT handler");

        tokio::select! {
            _ = sigint.recv() => {
                info!("Received SIGINT, initiating graceful shutdown...");
            }
            _ = sigterm.recv() => {
                info!("Received SIGTERM, initiating graceful shutdown...");
            }
            _ = sighup.recv() => {
                info!("Received SIGHUP, initiating graceful shutdown...");
            }
            _ = sigquit.recv() => {
                info!("Received SIGQUIT, initiating graceful shutdown...");
            }
        }
    }

    #[cfg(windows)]
    {
        tokio::signal::ctrl_c()
            .await
            .expect("Failed to listen for Ctrl+C");
        info!("Received Ctrl+C, initiating graceful shutdown...");
    }

    let _ = shutdown_tx.send(true);
}

/// Wait for shutdown signal to be received
async fn shutdown_rx_changed(shutdown_rx: &tokio::sync::watch::Receiver<bool>) {
    // This helper waits until the shutdown signal changes from false to true
    // It uses the watch::Channel's changed() method
    let mut rx = shutdown_rx.clone();
    // If already true, return immediately
    if *rx.borrow() {
        return;
    }
    // Otherwise wait for change
    let _ = rx.changed().await;
}

/// The blocked-state report shown when giving up with the leak-protection
/// blocks still active (Windows): the rvpn-service owns those filters as
/// non-dynamic state, so they outlive this process and the machine stays
/// offline (fail closed) until someone removes them — park here until the
/// user presses Disconnect, which asks the service to do it. The message
/// also names the failover edge: reconnects dial the server IP resolved
/// once at the first connect (resolve-once — DNS is blocked off-tunnel
/// between attempts), so if the server genuinely moved to a new address
/// (failover or a DNS move) the attempts keep hitting the old one and
/// park here; a manual Disconnect then Connect re-resolves and recovers.
#[cfg(windows)]
const BLOCKED_GIVE_UP_MESSAGE: &str =
    "NETWORKING BLOCKED (fail closed): leak-protection blocks (IPv6, off-tunnel DNS, \
     LAN name resolution, IPv4 kill switch) are still active. Press Disconnect (Ctrl+C) to \
     restore networking. The rvpn-service owns the kill switch, so a client crash leaves \
     the machine offline: recover with `rvpn --disconnect` or by reconnecting. If the server \
     moved to a new address (failover or DNS change), press Disconnect and then Connect \
     again — Connect re-resolves the server address.";

/// Give-up handling for the reconnect loop (Windows). While the service
/// holds this session's leak-protection blocks the machine is offline by
/// design (fail closed); report the blocked state and park until the user
/// presses Disconnect, then ask the service to remove the filters.
/// Returns true when it parked. Without blocks there is nothing to keep
/// up: return right away.
#[cfg(windows)]
async fn park_for_disconnect_if_blocked(
    blocks_held: bool,
    shutdown_rx: &tokio::sync::watch::Receiver<bool>,
) -> bool {
    if !blocks_held {
        return false;
    }
    error!("{BLOCKED_GIVE_UP_MESSAGE}");
    shutdown_rx_changed(shutdown_rx).await;
    info!("Disconnect received; asking rvpn-service to remove the leak-protection blocks");
    service_disconnect_if_held(blocks_held);
    true
}

/// Windows: resolve the server hostname ONCE per session (see the comment
/// at the call site in run_tun) and pick an IPv4 address — the host route
/// pin and the IPv4 kill switch are IPv4-only for now (localhost may
/// resolve to ::1 first). Behind an ops seam so tests can stub the
/// resolver.
#[cfg(windows)]
fn resolve_server_ipv4(host: &str, port: u16) -> Result<std::net::Ipv4Addr> {
    resolve_server_ipv4_with_ops(host, port, WIN32_RESOLVE_OPS)
}

/// Injectable resolver seam for tests (the ops-seam style used across the
/// Windows helpers).
#[cfg(windows)]
struct ServerResolveOps {
    resolve: fn(&str, u16) -> Result<Vec<std::net::SocketAddr>>,
}

#[cfg(windows)]
const WIN32_RESOLVE_OPS: ServerResolveOps = ServerResolveOps {
    resolve: resolve_socket_addrs,
};

#[cfg(windows)]
fn resolve_socket_addrs(host: &str, port: u16) -> Result<Vec<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs;
    Ok(format!("{}:{}", host, port).to_socket_addrs()?.collect())
}

#[cfg(windows)]
fn resolve_server_ipv4_with_ops(
    host: &str,
    port: u16,
    ops: ServerResolveOps,
) -> Result<std::net::Ipv4Addr> {
    (ops.resolve)(host, port)?
        .into_iter()
        .find_map(|addr| match addr.ip() {
            std::net::IpAddr::V4(ip) => Some(ip),
            std::net::IpAddr::V6(_) => None,
        })
        .ok_or_else(|| anyhow::anyhow!("DNS returned no IPv4 address for '{}'", host))
}

/// Unix: resolve every address (A and AAAA) for the server once per
/// session. Each resolved address gets a pinned host route for the session,
/// so relay DNS moves mid-session do not strand reconnects (mirrors the
/// Windows pinned-address contract).
#[cfg(unix)]
fn resolve_server_addrs(host: &str, port: u16) -> Result<Vec<std::net::IpAddr>> {
    use std::net::ToSocketAddrs;
    let mut addrs: Vec<std::net::IpAddr> = format!("{}:{}", host, port)
        .to_socket_addrs()?
        .into_iter()
        .map(|addr| addr.ip())
        .collect();
    addrs.sort();
    addrs.dedup();
    if addrs.is_empty() {
        anyhow::bail!("DNS returned no addresses for '{}'", host);
    }
    Ok(addrs)
}

/// Parse server URL into (host, port, path) components
fn parse_server_url(url: &str) -> (String, u16, String) {
    // Handle ws:// and wss:// URLs
    let url = url
        .strip_prefix("wss://")
        .or_else(|| url.strip_prefix("ws://"))
        .unwrap_or(url);

    // Split path
    let (host_port, path) = url
        .split_once('/')
        .map(|(hp, p)| (hp, format!("/{}", p)))
        .unwrap_or((url, "/".to_string()));

    // Handle IPv6: [host]:port
    if host_port.starts_with('[') {
        if let Some(bracket_end) = host_port.find(']') {
            let host = host_port[1..bracket_end].to_string();
            let port = if bracket_end + 1 < host_port.len()
                && host_port.as_bytes()[bracket_end + 1] == b':'
            {
                host_port[bracket_end + 2..].parse().unwrap_or(443)
            } else {
                443
            };
            return (host, port, path);
        }
    }

    // IPv4 or hostname
    let (host, port) = host_port
        .split_once(':')
        .map(|(h, p)| (h.to_string(), p.parse().unwrap_or(443)))
        .unwrap_or_else(|| (host_port.to_string(), 443));

    (host, port, path)
}

/// Generate a new identity key
fn keygen(output: PathBuf) -> Result<()> {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use rvpn_core::crypto::IdentityKey;

    let identity = IdentityKey::generate();

    // Create a simple key file format
    let key_data = format!(
        "R-VPN-IDENTITY-v1\n{}\n{}\n",
        BASE64.encode(identity.verifying_key.as_bytes()),
        BASE64.encode(identity.signing_key.to_bytes())
    );

    // Write with restrictive permissions (owner read/write only) on Unix
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&output)?
            .write_all(key_data.as_bytes())?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&output, key_data)?;
    }

    info!("Generated identity key: {:?}", output);

    Ok(())
}

/// Extract public key from identity file
fn pubkey(key_path: PathBuf, output: PathBuf) -> Result<()> {
    let content = std::fs::read_to_string(&key_path)?;
    let lines: Vec<&str> = content.lines().collect();

    if lines.len() < 3 || lines[0] != "R-VPN-IDENTITY-v1" {
        anyhow::bail!("Invalid key file format");
    }

    let public_key_b64 = lines[1];

    // Write public key file
    let key_data = format!("R-VPN-PUBLICKEY-v1\n{}\n", public_key_b64);
    std::fs::write(&output, key_data)?;
    info!("Extracted public key to: {:?}", output);

    Ok(())
}

/// Show connection status
async fn show_status(entries: usize) -> Result<()> {
    use crate::stats::StatsHistory;

    // Get data directory
    let data_dir = dirs::data_dir()
        .map(|d| d.join("rvpn"))
        .unwrap_or_else(|| PathBuf::from("."));

    // Check if client is running
    let pid_file = data_dir.join("rvpn.pid");
    let is_running = if pid_file.exists() {
        let pid_str = std::fs::read_to_string(&pid_file)?;
        let pid: u32 = pid_str.trim().parse()?;
        #[cfg(unix)]
        {
            // On Unix, signal 0 doesn't send anything but checks if process exists
            std::process::Command::new("kill")
                .args(["-0", &pid.to_string()])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        }
        #[cfg(windows)]
        {
            std::process::Command::new("tasklist")
                .args(["/FI", &format!("PID eq {}", pid), "/NH"])
                .output()
                .map(|o| {
                    let output = String::from_utf8_lossy(&o.stdout);
                    output.contains(&pid.to_string())
                })
                .unwrap_or(false)
        }
    } else {
        false
    };

    // Print status header
    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║                    R-VPN Client Status                      ║");
    println!("╠══════════════════════════════════════════════════════════════╣");

    if is_running {
        println!(
            "║  Status: \x1b[32mRunning\x1b[0m                                              ║"
        );
        if pid_file.exists() {
            if let Ok(pid_str) = std::fs::read_to_string(&pid_file) {
                println!(
                    "║  PID: {}                                                 ║",
                    pid_str.trim()
                );
            }
        }
    } else {
        println!("║  Status: \x1b[31mStopped\x1b[0m                                             ║");
    }

    // Load and display historical stats
    match StatsHistory::load_from(&data_dir).await {
        Ok(history) => {
            println!("╠══════════════════════════════════════════════════════════════╣");
            println!(
                "║  Historical Stats ({:.0} entries)                               ║",
                history.len()
            );
            println!("╠══════════════════════════════════════════════════════════════╣");

            if let Some(latest) = history.latest() {
                let snapshot = &latest.snapshot;
                println!(
                    "║  Last Update: {}                                   ║",
                    latest.formatted_time()
                );
                println!(
                    "║  Connection Uptime: {}                              ║",
                    format_uptime(snapshot.connection_uptime_secs)
                );
                println!(
                    "║  Messages Sent: {}                                 ║",
                    format_number(snapshot.messages_sent_total)
                );
                println!(
                    "║  Messages Received: {}                             ║",
                    format_number(snapshot.messages_received_total)
                );
                println!(
                    "║  Data Sent: {}                                      ║",
                    format_bytes(snapshot.bytes_sent_total)
                );
                println!(
                    "║  Data Received: {}                                  ║",
                    format_bytes(snapshot.bytes_received_total)
                );
            } else {
                println!("║  No historical data available                              ║");
            }

            // Show recent entries if requested
            if entries > 0 && history.len() > 1 {
                println!("╠══════════════════════════════════════════════════════════════╣");
                println!(
                    "║  Recent Entries (last {})                                ║",
                    entries
                );
                println!("╠══════════════════════════════════════════════════════════════╣");

                let history_vec: Vec<_> = history.entries().iter().rev().take(entries).collect();
                for entry in history_vec {
                    println!(
                        "║  {} - {:.1} msg/s                           ║",
                        entry.formatted_time(),
                        entry.snapshot.messages_received_per_sec
                    );
                }
            }
        }
        Err(e) => {
            println!("╠══════════════════════════════════════════════════════════════╣");
            println!(
                "║  Error loading stats: {}                                  ║",
                e
            );
        }
    }

    println!("╚══════════════════════════════════════════════════════════════╝");

    Ok(())
}

/// Format uptime
fn format_uptime(secs: u64) -> String {
    let hours = secs / 3600;
    let minutes = (secs % 3600) / 60;
    let seconds = secs % 60;
    format!("{:02}:{:02}:{:02}", hours, minutes, seconds)
}

/// Format number with commas
fn format_number(n: u64) -> String {
    n.to_string()
        .as_bytes()
        .rchunks(3)
        .rev()
        .map(std::str::from_utf8)
        .collect::<Result<Vec<&str>, _>>()
        .unwrap_or_default()
        .join(",")
}

/// Format bytes
fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit_idx = 0;
    while size >= 1024.0 && unit_idx < UNITS.len() - 1 {
        size /= 1024.0;
        unit_idx += 1;
    }
    format!("{:.2} {}", size, UNITS[unit_idx])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn give_up_exits_non_zero() {
        // Give-up must not exit 0 — shells and supervisors must see the
        // VPN stopped (Maya's M4a survived without this pin).
        assert!(give_up_result(Some(anyhow::anyhow!("route setup failed"))).is_err());
        assert!(give_up_result(None).is_ok());
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> std::net::IpAddr {
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn pushed_dns_filter_drops_unusable_literals() {
        let pushed = vec![
            v4(127, 0, 0, 53),                                // loopback
            v4(169, 254, 1, 1),                               // link-local
            v4(224, 0, 0, 251),                               // multicast
            v4(0, 0, 0, 0),                                   // unspecified
            std::net::IpAddr::V6("::1".parse().unwrap()),     // v6 loopback
            std::net::IpAddr::V6("fe80::1".parse().unwrap()), // v6 link-local
            std::net::IpAddr::V6("ff02::1".parse().unwrap()), // v6 multicast
            std::net::IpAddr::V6("::".parse().unwrap()),      // v6 unspecified
            v4(9, 9, 9, 9),                                   // usable
        ];
        let out = filter_pushed_dns(&pushed, false, &[]);
        assert_eq!(
            out,
            vec![v4(9, 9, 9, 9)],
            "only usable v4 literals survive on a v4-only tunnel"
        );
    }

    #[test]
    fn pushed_dns_filter_caps_at_four() {
        // Real public octets: documentation ranges are refused resolvers.
        let pushed: Vec<_> = (1u8..=8).map(|n| v4(8, 8, 8, n)).collect();
        let out = filter_pushed_dns(&pushed, false, &[]);
        assert_eq!(out.len(), MAX_PUSHED_DNS, "capped at the push cap");
        assert_eq!(
            out,
            pushed[..MAX_PUSHED_DNS],
            "first entries kept, order kept"
        );
    }

    #[test]
    fn dns_mode_explicit_wins_and_legacy_list_means_custom() {
        // Jeremy's spec: explicit mode wins; a missing mode with a
        // non-empty dns_servers implies custom (existing setups keep
        // working); otherwise server.
        assert_eq!(
            resolve_dns_mode(Some("server"), &["9.9.9.9".to_string()]),
            DnsMode::Server,
            "explicit server beats a non-empty list"
        );
        assert_eq!(
            resolve_dns_mode(Some("custom"), &[]),
            DnsMode::Custom,
            "explicit custom even with an empty list"
        );
        assert_eq!(
            resolve_dns_mode(Some("Custom"), &[]),
            DnsMode::Custom,
            "case-insensitive"
        );
        assert_eq!(
            resolve_dns_mode(Some("bogus"), &[]),
            DnsMode::Server,
            "unknown mode warns and falls back to server"
        );
        assert_eq!(
            resolve_dns_mode(None, &["9.9.9.9".to_string()]),
            DnsMode::Custom,
            "legacy: a non-empty list without dns_mode is custom"
        );
        assert_eq!(
            resolve_dns_mode(None, &[]),
            DnsMode::Server,
            "new installs default to server"
        );
    }

    #[test]
    fn custom_list_validation_names_the_bad_entry() {
        // A public list passes, deduped.
        let ok = validate_custom_dns_list(&[
            "9.9.9.9".to_string(),
            "9.9.9.9".to_string(),
            "1.1.1.1".to_string(),
        ])
        .unwrap();
        assert_eq!(ok, vec![v4(9, 9, 9, 9), v4(1, 1, 1, 1)]);
        // Each newly-refused class is FATAL and names the entry.
        for (entry, why) in [
            ("192.168.1.1", "private/LAN"),
            ("10.0.0.5", "private/LAN"),
            ("172.16.0.1", "private/LAN"),
            ("172.31.255.1", "private/LAN"),
            ("100.64.0.1", "private/LAN"),
            ("127.0.0.1", "loopback"),
            ("169.254.0.1", "link-local"),
            ("224.0.0.1", "multicast"),
            ("0.0.0.0", "unspecified"),
            ("0.1.2.3", "reserved"),
            ("255.255.255.255", "reserved"),
            ("240.0.0.1", "reserved"),
            ("198.18.0.1", "reserved"),
            ("192.0.0.1", "reserved"),
            ("192.0.2.1", "reserved"),
        ] {
            let err = validate_custom_dns_list(&[entry.to_string()]).unwrap_err();
            assert!(
                err.contains(entry) && err.contains(why),
                "{entry}: {err} (want {why})"
            );
        }
        // Legacy-compatible drops (NOT fatal): unparseable and v6.
        let ok = validate_custom_dns_list(&[
            "dns.google".to_string(),
            "2620:fe::fe".to_string(),
            "1.1.1.1".to_string(),
        ])
        .unwrap();
        assert_eq!(ok, vec![v4(1, 1, 1, 1)], "legacy drops warn, never fatal");
        // EVERY entry is validated before the cap: a bad 5th entry is
        // still fatal, a bad 6th too.
        let err = validate_custom_dns_list(&[
            "9.9.9.9".to_string(),
            "1.1.1.1".to_string(),
            "8.8.8.8".to_string(),
            "8.8.4.4".to_string(),
            "192.168.1.1".to_string(),
        ])
        .unwrap_err();
        assert!(err.contains("192.168.1.1"), "{err}");
        // The cap applies after validation: 5 valid entries cap to 4.
        let ok = validate_custom_dns_list(&[
            "9.9.9.9".to_string(),
            "1.1.1.1".to_string(),
            "8.8.8.8".to_string(),
            "8.8.4.4".to_string(),
            "208.67.222.222".to_string(),
        ])
        .unwrap();
        assert_eq!(ok.len(), MAX_PUSHED_DNS);
    }

    #[test]
    fn startup_dns_validation_call_site() {
        // N13: the run_tun call site — server mode and legacy-default
        // mode pass; custom with a refused entry fails and names it.
        let mut tun = crate::config::TunConfig::default();
        assert!(validate_startup_dns(&tun).is_ok(), "server default ok");
        tun.dns_servers = vec!["9.9.9.9".to_string()];
        assert!(validate_startup_dns(&tun).is_ok(), "legacy list ok");
        tun.dns_mode = Some("custom".to_string());
        tun.dns_servers = vec!["9.9.9.9".to_string(), "192.168.0.1".to_string()];
        let err = validate_startup_dns(&tun).unwrap_err();
        assert!(err.contains("192.168.0.1"), "{err}");
        tun.dns_mode = Some("server".to_string());
        assert!(
            validate_startup_dns(&tun).is_ok(),
            "server mode never validates the custom list"
        );
    }

    #[test]
    fn effective_dns_custom_drops_refused_classes_and_the_push() {
        // Custom mode: only public IPv4 entries survive (LAN/loopback/v6
        // are refused at startup; here they are simply not usable), the
        // list is deduped and capped, and the push is ignored.
        let client = vec![
            "192.168.1.1".to_string(),
            "garbage".to_string(),
            "9.9.9.9".to_string(),
            "9.9.9.9".to_string(),
            "127.0.0.1".to_string(),
            "1.1.1.1".to_string(),
        ];
        let pushed = vec![v4(8, 8, 4, 4)];
        let out = effective_dns_servers(&client, Some(&pushed), &[], false, DnsMode::Custom);
        assert_eq!(
            out,
            vec![v4(9, 9, 9, 9), v4(1, 1, 1, 1)],
            "custom keeps public v4 only, deduped, push ignored"
        );
        // Custom with an unusable list warns and uses the built-in pair.
        assert_eq!(
            effective_dns_servers(&[], Some(&pushed), &[], false, DnsMode::Custom),
            BUILTIN_DNS.to_vec(),
            "custom with no usable entries falls back to built-in"
        );
    }

    #[test]
    fn effective_dns_server_mode_uses_the_advertised_list() {
        let pushed = vec![v4(8, 8, 4, 4)];
        let out = effective_dns_servers(&[], Some(&pushed), &[], false, DnsMode::Server);
        assert_eq!(out, pushed, "server mode honors the advertised list");
        // A client list is IGNORED in server mode.
        let client = vec!["9.9.9.9".to_string()];
        assert_eq!(
            effective_dns_servers(&client, Some(&pushed), &[], false, DnsMode::Server),
            pushed,
            "server mode ignores the client list"
        );
    }

    #[test]
    fn effective_dns_builtin_when_no_client_no_push() {
        assert_eq!(
            effective_dns_servers(&[], None, &[], false, DnsMode::Server),
            BUILTIN_DNS.to_vec()
        );
        assert_eq!(
            effective_dns_servers(&[], Some(&[]), &[], false, DnsMode::Server),
            BUILTIN_DNS.to_vec(),
            "empty push falls back too"
        );
        // Only-unusable push falls back.
        let bad = vec![v4(127, 0, 0, 53)];
        assert_eq!(
            effective_dns_servers(&[], Some(&bad), &[], false, DnsMode::Server),
            BUILTIN_DNS.to_vec()
        );
    }

    #[test]
    fn pushed_private_always_rejected() {
        // F2 (Maya's gate): an in-subnet private resolver can never work,
        // so ALL private/CGNAT/ULA addresses are rejected.
        let pushed = vec![
            v4(10, 200, 0, 2),  // inside the tunnel subnet: still rejected
            v4(192, 168, 1, 1), // LAN: rejected
            v4(10, 0, 5, 1),    // RFC1918: rejected
            v4(172, 16, 0, 1),  // RFC1918: rejected
            v4(100, 64, 0, 1),  // CGNAT: rejected
            v4(9, 9, 9, 9),     // public: kept
        ];
        let out = filter_pushed_dns(&pushed, false, &[]);
        assert_eq!(out, vec![v4(9, 9, 9, 9)], "all private resolvers rejected");
    }

    #[test]
    fn server_real_output_flows_through_filter() {
        // Thomas's round-2 high: the server's real output for
        // allowed_internal_ranges=["10.0.0.0/8"] +
        // dns_servers=["10.0.0.5","8.8.8.8"] is
        // push=["10.0.0.5","8.8.8.8"], internal=["10.0.0.5"]
        // (asserted server-side in
        // server_dns_setup_populates_internal_advertisement_from_raw_list).
        // The client must accept the internal entry from exactly that pair.
        let push = vec![v4(10, 0, 5, 1), v4(8, 8, 8, 8)];
        let internal = vec![v4(10, 0, 5, 1)];
        let out = filter_pushed_dns(&push, false, &internal);
        assert_eq!(out, vec![v4(10, 0, 5, 1), v4(8, 8, 8, 8)]);
    }

    #[test]
    fn pushed_reserved_v4_dropped_like_custom_mode() {
        // Thomas's review low: the push filter accepted reserved classes
        // that custom mode refuses — same predicate now.
        let pushed = vec![
            v4(255, 255, 255, 255), // broadcast
            v4(240, 0, 0, 1),       // 240/4 reserved
            v4(192, 0, 0, 1),       // IETF protocol assignments
            v4(198, 18, 0, 1),      // benchmarking
            v4(192, 0, 2, 1),       // TEST-NET-1
            v4(198, 51, 100, 1),    // TEST-NET-2
            v4(203, 0, 113, 1),     // TEST-NET-3
            v4(9, 9, 9, 9),         // usable
        ];
        let out = filter_pushed_dns(&pushed, false, &pushed);
        assert_eq!(
            out,
            vec![v4(9, 9, 9, 9)],
            "reserved classes refused even when advertised"
        );
    }

    #[test]
    fn pushed_internal_resolver_accepted_only_when_advertised() {
        // #60: a private/CGNAT pushed resolver is accepted only when the
        // server validated it against an operator-opened range and
        // advertised it back in internal_dns_servers.
        let pushed = vec![v4(10, 0, 5, 1), v4(192, 168, 1, 1), v4(9, 9, 9, 9)];
        let out = filter_pushed_dns(&pushed, false, &[]);
        assert_eq!(out, vec![v4(9, 9, 9, 9)], "nothing advertised: dropped");
        let internal = vec![v4(10, 0, 5, 1)];
        let out = filter_pushed_dns(&pushed, false, &internal);
        assert_eq!(
            out,
            vec![v4(10, 0, 5, 1), v4(9, 9, 9, 9)],
            "advertised entry kept, unadvertised private still dropped"
        );
    }

    #[test]
    fn advertised_loopback_still_refused() {
        // Defense in depth against a hostile or buggy server: loopback,
        // link-local, multicast and unspecified stay refused even when
        // listed in internal_dns_servers.
        let bad = vec![
            v4(127, 0, 0, 53),
            v4(169, 254, 1, 1),
            v4(224, 0, 0, 251),
            v4(0, 0, 0, 0),
        ];
        let out = filter_pushed_dns(&bad, false, &bad);
        assert!(out.is_empty(), "refused classes win over the advertisement");
    }

    #[test]
    fn advertised_internal_counts_toward_cap() {
        // Dedup-before-cap still applies to advertised entries.
        let pushed = vec![
            v4(1, 1, 1, 1),
            v4(8, 8, 8, 8),
            v4(9, 9, 9, 9),
            v4(8, 8, 4, 4),
            v4(10, 0, 5, 1),
        ];
        let internal = vec![v4(10, 0, 5, 1)];
        let out = filter_pushed_dns(&pushed, false, &internal);
        assert_eq!(out.len(), 4, "cap applies after the exemption");
        assert!(!out.contains(&v4(10, 0, 5, 1)), "fifth entry over the cap");
    }

    #[test]
    fn server_mode_uses_advertised_internal_resolver() {
        let pushed = vec![v4(10, 0, 5, 1)];
        let out = effective_dns_servers(
            &[],
            Some(&pushed),
            &[v4(10, 0, 5, 1)],
            false,
            DnsMode::Server,
        );
        assert_eq!(out, vec![v4(10, 0, 5, 1)], "server mode keeps it");
        // Same push without the advertisement falls back to built-ins.
        let out = effective_dns_servers(&[], Some(&pushed), &[], false, DnsMode::Server);
        assert_eq!(out, vec![v4(1, 1, 1, 1), v4(8, 8, 8, 8)]);
    }

    #[test]
    fn pushed_dns_dedupes_before_cap() {
        // Six copies of one resolver occupy a single slot.
        let pushed = vec![
            v4(9, 9, 9, 9),
            v4(9, 9, 9, 9),
            v4(9, 9, 9, 9),
            v4(9, 9, 9, 9),
            v4(9, 9, 9, 9),
            v4(9, 9, 9, 9),
        ];
        let out = filter_pushed_dns(&pushed, false, &[]);
        assert_eq!(out, vec![v4(9, 9, 9, 9)], "deduped before the cap");
    }

    #[test]
    fn pushed_v6_dropped_on_v4_only_tunnel() {
        let pushed = vec![
            std::net::IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
            v4(9, 9, 9, 9),
        ];
        let out = filter_pushed_dns(&pushed, false, &[]);
        assert_eq!(out, vec![v4(9, 9, 9, 9)], "v6 dropped on a v4-only tunnel");
        // With a v6 lease a global v6 resolver survives, ULA does not.
        let out2 = filter_pushed_dns(
            &[
                std::net::IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
                std::net::IpAddr::V6("fd00::1".parse().unwrap()),
            ],
            true,
            &[],
        );
        assert_eq!(
            out2,
            vec![std::net::IpAddr::V6(
                "2001:4860:4860::8888".parse().unwrap()
            )],
            "global v6 survives with a v6 lease, ULA is dropped"
        );
    }

    /// Retry delays must grow exponentially up to the cap, with jitter
    /// staying within ±20% and never collapsing to zero, so a deterministic
    /// failure can never hot-loop.
    #[test]
    fn retry_delay_is_backoff_capped_and_jittered() {
        let first = retry_delay(1);
        let second = retry_delay(2);
        let capped = retry_delay(100);
        assert!(first >= std::time::Duration::from_millis(800));
        assert!(first <= std::time::Duration::from_millis(1200));
        assert!(second >= std::time::Duration::from_millis(1600));
        assert!(second <= std::time::Duration::from_millis(2400));
        // 30s base capped, jittered to [24s, 36s].
        assert!(capped >= std::time::Duration::from_millis(24000));
        assert!(capped <= std::time::Duration::from_millis(36000));
    }

    /// The blocked-state report must name the blocked state and the
    /// Disconnect action that restores networking — this is what the CLI
    /// shows while parked after give-up — and must explain the failover
    /// edge: reconnects dial the server IP resolved once at the first
    /// connect, so a genuinely moved server (failover or DNS change) keeps
    /// failing until a manual Disconnect + Connect re-resolves.
    #[cfg(windows)]
    #[test]
    fn blocked_give_up_message_points_at_disconnect_and_re_resolve() {
        assert!(BLOCKED_GIVE_UP_MESSAGE.contains("BLOCKED"));
        assert!(BLOCKED_GIVE_UP_MESSAGE.contains("Disconnect"));
        assert!(BLOCKED_GIVE_UP_MESSAGE.contains("Connect"));
        assert!(BLOCKED_GIVE_UP_MESSAGE.contains("re-resolve"));
    }

    /// IPv4 is preferred for the pinned dial address (the host route and
    /// the kill switch are IPv4-only), even when the resolver returns an
    /// IPv6 address first.
    #[cfg(windows)]
    #[test]
    fn resolve_server_ipv4_prefers_ipv4() {
        let ops = ServerResolveOps {
            resolve: |_host, port| {
                Ok(vec![
                    std::net::SocketAddr::new(std::net::IpAddr::V6("::1".parse().unwrap()), port),
                    std::net::SocketAddr::new(
                        std::net::IpAddr::V4("203.0.113.7".parse().unwrap()),
                        port,
                    ),
                ])
            },
        };
        let ip = resolve_server_ipv4_with_ops("vpn.example.com", 443, ops).expect("v4 found");
        assert_eq!(ip, std::net::Ipv4Addr::new(203, 0, 113, 7));
    }

    /// A resolver answer with no IPv4 address is a hard error — dialing an
    /// IPv6 server would slip past the IPv4-only kill switch and host
    /// route.
    #[cfg(windows)]
    #[test]
    fn resolve_server_ipv4_requires_ipv4() {
        let ops = ServerResolveOps {
            resolve: |_host, port| {
                Ok(vec![std::net::SocketAddr::new(
                    std::net::IpAddr::V6("::1".parse().unwrap()),
                    port,
                )])
            },
        };
        assert!(resolve_server_ipv4_with_ops("vpn.example.com", 443, ops).is_err());
    }

    /// Resolve-once: the session resolves the server exactly once and every
    /// reconnect attempt dials the same pinned address — between attempts
    /// DNS is blocked off-tunnel, so per-attempt resolution could never
    /// succeed. The stub resolver records its call count; computing the
    /// dial address for three simulated attempts must not re-resolve.
    #[cfg(windows)]
    #[test]
    fn server_ip_resolved_once_and_reused_across_reconnects() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static RESOLVE_CALLS: AtomicUsize = AtomicUsize::new(0);
        RESOLVE_CALLS.store(0, Ordering::SeqCst);

        let ops = ServerResolveOps {
            resolve: |_host, port| {
                RESOLVE_CALLS.fetch_add(1, Ordering::SeqCst);
                Ok(vec![std::net::SocketAddr::new(
                    std::net::IpAddr::V4("203.0.113.7".parse().unwrap()),
                    port,
                )])
            },
        };
        let server_ip =
            resolve_server_ipv4_with_ops("vpn.example.com", 443, ops).expect("resolve once");
        assert_eq!(
            RESOLVE_CALLS.load(Ordering::SeqCst),
            1,
            "the session resolves exactly once"
        );

        // Three simulated reconnect attempts reuse the pinned address; none
        // of them triggers a new resolution.
        let expected = std::net::SocketAddr::new(std::net::IpAddr::V4(server_ip), 443);
        for attempt in 1..=3 {
            let dial = std::net::SocketAddr::new(std::net::IpAddr::V4(server_ip), 443);
            assert_eq!(dial, expected, "attempt {attempt} dials the pinned address");
        }
        assert_eq!(RESOLVE_CALLS.load(Ordering::SeqCst), 1);
    }

    /// Give-up with blocks installed parks until the Disconnect signal
    /// (the blocks stay up while parked) and then returns; the parking
    /// future must not complete before the signal arrives.
    #[cfg(windows)]
    #[tokio::test]
    async fn give_up_parks_until_disconnect_when_blocks_are_held() {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let parked = park_for_disconnect_if_blocked(true, &rx);
        tokio::pin!(parked);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut parked)
                .await
                .is_err(),
            "give-up must not complete before Disconnect while blocks are held"
        );
        tx.send(true).unwrap();
        assert!(parked.await);
    }

    /// Give-up with no blocks installed returns immediately — there is
    /// nothing to keep up, so no parking and no blocked report.
    #[cfg(windows)]
    #[tokio::test]
    async fn give_up_without_blocks_returns_immediately() {
        let (_tx, rx) = tokio::sync::watch::channel(false);
        assert!(!park_for_disconnect_if_blocked(false, &rx).await);
    }
}
