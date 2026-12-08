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
