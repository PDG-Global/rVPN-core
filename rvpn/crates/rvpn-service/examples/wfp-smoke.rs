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

//! Dev-only smoke driver for the real Win32 WFP path in rvpn-service's
//! wfp.rs (the reviewer gate before slice-4 PRs (b)/(c)). Run from an
//! ELEVATED shell — WFP filter add requires admin/SYSTEM:
//!
//!   wfp-smoke install   install the full leak-block set (dummy
//!                       documentation-range server + dummy tunnel LUID)
//!                       and EXIT WITHOUT DELETING — the non-dynamic
//!                       filters surviving process exit is exactly the
//!                       behaviour being proven
//!   wfp-smoke wipe      delete every rVPN WFP filter
//!                       (wfp::wipe_all_rvpn_filters)
//!
//! The crate is a binary (no lib target), so this example compiles the real
//! wfp.rs in via #[path]: the production code path, not a copy. No tracing
//! subscriber: without one the info! events are simply dropped.

#[cfg(windows)]
#[allow(dead_code)]
#[path = "../src/wfp.rs"]
mod wfp;

#[cfg(windows)]
mod smoke {
    use anyhow::Result;
    use std::net::Ipv4Addr;

    // TEST-NET-3 (documentation range, unroutable): nothing ever connects
    // here; the server permit's only job is to exist so the wipe can find
    // it. The LUID matches no real adapter — WFP accepts interface
    // conditions for nonexistent LUIDs (they simply never match).
    const DUMMY_SERVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
    const DUMMY_PORT: u16 = 8443;
    const DUMMY_LUID: u64 = 0x5eed_0000_0000_0001;

    pub fn run(arg: Option<&str>) -> Result<()> {
        match arg {
            Some("install") => install(),
            Some("wipe") => wipe(),
            _ => {
                eprintln!("usage: wfp-smoke install | wipe");
                eprintln!(
                    "  install: install leak blocks for dummy server {DUMMY_SERVER}:{DUMMY_PORT} and exit WITHOUT deleting (the filters survive the process)"
                );
                eprintln!("  wipe:    delete every rVPN WFP filter");
                std::process::exit(2);
            }
        }
    }

    fn install() -> Result<()> {
        // The real production path: wipes any pre-existing rVPN filters
        // (fresh slate), then installs the five session plans.
        let (blocks, unswept) = super::wfp::install_leak_blocks(DUMMY_SERVER, DUMMY_PORT)?;
        println!(
            "SMOKE: leak blocks: {} filters (IPv6 block, DNS block, DNS transport block, IPv4 kill switch, inbound LAN-only); {unswept} stale filter(s) unswept",
            blocks.filter_count()
        );
        // Per-attempt permits pinned to the dummy LUID (the reconnect-safe
        // split the service uses per connect attempt).
        let permits = [
            super::wfp::permit_tunnel_dns(DUMMY_LUID)?,
            super::wfp::permit_tunnel_dns_transport(DUMMY_LUID)?,
            super::wfp::permit_tunnel_ipv4(DUMMY_LUID)?,
            super::wfp::block_tunnel_inbound(DUMMY_LUID)?,
        ];
        let permit_count: usize = permits.iter().map(|g| g.filter_count()).sum();
        println!(
            "SMOKE: per-attempt permits: {permit_count} filters (dummy LUID {DUMMY_LUID:#018x})"
        );
        let total = blocks.filter_count() + permit_count;
        println!(
            "SMOKE: installed {total} filters under provider {:?}",
            super::wfp::RVPN_PROVIDER_KEY
        );
        println!(
            "SMOKE: exiting WITHOUT delete; the non-dynamic filters survive this process (verify, then run `wfp-smoke wipe`)"
        );
        // Deliberately no delete(): dropping the guards only closes the
        // engine handles — that is the behaviour under test.
        Ok(())
    }

    fn wipe() -> Result<()> {
        let deleted = super::wfp::wipe_all_rvpn_filters()?;
        println!("SMOKE: wiped {deleted} filters");
        Ok(())
    }
}

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    smoke::run(std::env::args().nth(1).as_deref())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("wfp-smoke is a Windows-only tool; nothing to do on this platform");
    std::process::exit(2);
}
