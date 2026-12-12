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

//! macOS + Linux TUN-mode route and DNS management.
//!
//! Mirrors the Windows reference (`windows/routes.rs`): fail-closed covering
//! routes (two /1s per family), a host route to every relay address via the
//! original gateway, system DNS pointed at the tunnel, and full restore on
//! exit, on signal, and after a crash (via a persisted state file).
//!
//! Rules (from the design review):
//! - root only; the caller refuses to start unprivileged before this runs.
//! - DNS that can't be set means NO connect (never routes-in-DNS-leaking).
//! - Linux requires systemd-resolved (resolvectl) or resolvconf; a raw
//!   /etc/resolv.conf rewrite is refused (fights NetworkManager/DHCP hooks
//!   and can silently revert mid-session).
//! - The state file is input to root commands: written with O_NOFOLLOW in a
//!   root-only directory (write-then-rename), parsed strictly, and restore
//!   refuses a file not owned by root or writable by group/other.
//! - All external commands run as argv lists — never through a shell.

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod routes;
