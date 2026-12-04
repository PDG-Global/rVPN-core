//! rvpn-service — privileged Windows helper service for rVPN.
//!
//! Runs as LocalSystem and owns privileged operations (wintun adapter
//! creation, route/DNS changes). Target design: the rvpn-client desktop
//! app runs unelevated and drives this service over the ACL'd named pipe
//! `\\.\pipe\rvpn-service` (see pipe.rs). That split is NOT in effect yet:
//! today the client itself runs elevated (TUN mode performs its own
//! privileged route/DNS work), so the "unelevated client" statement is the
//! design goal, not the current state.

#[cfg(windows)]
mod adapter;
#[cfg(windows)]
mod boot;
#[cfg(windows)]
mod pipe;
mod protocol;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod verbs;
// The pipe verbs (verbs.rs) use the installers; --reset-filters and the
// boot wipe use wipe_all_rvpn_filters. Some one-shot helpers (block_dns,
// block_ipv6) are exercised only by tests.
#[cfg(windows)]
#[allow(dead_code)]
mod wfp;

#[cfg(windows)]
use anyhow::Result;
#[cfg(windows)]
use tracing_subscriber::EnvFilter;

#[cfg(windows)]
fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--reset-filters") {
        // Admin recovery hatch: delete every rVPN WFP filter and exit.
        // Works without the service running (see wfp.rs).
        let deleted = wfp::wipe_all_rvpn_filters()?;
        println!("deleted {deleted} rVPN WFP filter(s)");
        return Ok(());
    }
    if args.iter().any(|arg| arg == "--console") {
        // Dev mode: run as a plain console process without installing the
        // service. Exit with Ctrl+C.
        pipe::serve("console")?;
        Ok(())
    } else {
        service::run()
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("rvpn-service is a Windows-only binary; nothing to do on this platform");
    std::process::exit(2);
}
