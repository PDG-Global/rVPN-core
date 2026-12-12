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

//! Volatile-registry boot marker: detects whether this service start is the
//! first since the last reboot — which is when any rVPN WFP filters left by
//! the previous boot must be wiped (a reboot always starts with an open
//! network; see wfp.rs).
//!
//! The marker is the volatile key
//! `HKLM\SYSTEM\CurrentControlSet\Services\rvpn-service\BootMarker`:
//! volatile keys live only until the next reboot, so OPENING it is the boot
//! check — the key exists: same boot (keep the filters); it does not
//! (ERROR_FILE_NOT_FOUND): new boot (wipe the previous boot's filters, then
//! mark this boot). The marker is created only AFTER a successful wipe, so
//! a failed or interrupted wipe is retried on the next service start of the
//! same boot; a failure to mark after a successful wipe is tolerated (the
//! next start simply wipes again — wiping is idempotent). The marker is
//! created with a SYSTEM-only ACL ("D:P(A;;GA;;;SY)") so no non-admin can
//! plant it and suppress the wipe; if that create fails it is retried once
//! with the default (inherited) ACL — planting the marker needs HKLM\SYSTEM
//! write access, i.e. admin, either way, and a weaker-ACL marker beats no
//! marker (which would re-wipe on every start of the boot). service.rs
//! calls [`maintain_filters_on_boot`] once before serving.

use anyhow::{Result, bail};
use tracing::{error, info};
use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Memory::LocalFree;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_OPTION_VOLATILE, RegCloseKey,
    RegCreateKeyExW, RegOpenKeyExW,
};

const BOOT_MARKER_SUBKEY: &str = "SYSTEM\\CurrentControlSet\\Services\\rvpn-service\\BootMarker";

/// What the boot marker reported about this service start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootState {
    /// The marker already existed: no reboot since the last service start,
    /// so the rVPN WFP filters are this boot's — keep them.
    SameBoot,
    /// The marker does not exist: volatile keys die at reboot, so this is
    /// the first service start of a new boot and any rVPN WFP filters left
    /// by the previous boot must be wiped before serving.
    NewBoot,
}

/// What the boot state means for the non-dynamic filters (pure; the wipe
/// itself is `wfp::wipe_all_rvpn_filters`).
pub fn should_wipe_filters(state: BootState) -> bool {
    matches!(state, BootState::NewBoot)
}

/// Which security descriptor a marker create uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkerAcl {
    /// "D:P(A;;GA;;;SY)": SYSTEM-only, so no non-admin can plant the
    /// marker and suppress the boot wipe.
    SystemOnly,
    /// Null SECURITY_ATTRIBUTES: the key inherits its parent's default
    /// ACL. Weaker, so only the fallback when the SYSTEM-only create
    /// itself failed; planting the marker still needs HKLM\SYSTEM write
    /// access (admin).
    Default,
}

/// Registry operations behind the marker, injectable for tests (same seam
/// style as the wfp.rs engine ops) so unit tests never touch the real
/// registry. Production uses the Win32 wrappers below.
#[derive(Clone, Copy)]
struct RegOps {
    /// RegOpenKeyExW on the marker key: Ok(Some(handle)) when the marker
    /// exists (same boot), Ok(None) when it does not (ERROR_FILE_NOT_FOUND
    /// = new boot — the volatile key died with the last reboot).
    open: fn() -> Result<Option<HKEY>>,
    /// RegCreateKeyExW(REG_OPTION_VOLATILE, the given ACL) -> handle.
    create: fn(MarkerAcl) -> Result<HKEY>,
    close: fn(HKEY),
}

const WIN32_REG_OPS: RegOps = RegOps {
    open: open_boot_marker,
    create: create_boot_marker,
    close: close_key,
};

/// Boot-time filter maintenance, called once at service start before the
/// pipe is served. Failures are logged, never fatal: on a new boot stale
/// blocks failing closed is survivable (and `--reset-filters` is the
/// hatch), and a marker error must not wedge the service.
pub fn maintain_filters_on_boot() {
    maintain_filters_on_boot_with_ops(WIN32_REG_OPS, crate::wfp::wipe_all_rvpn_filters);
}

fn maintain_filters_on_boot_with_ops(ops: RegOps, wipe: fn() -> Result<usize>) {
    let state = match boot_state_with_ops(ops) {
        Ok(state) => state,
        Err(e) => {
            error!("boot marker check failed, keeping any existing filters: {e:#}");
            return;
        }
    };
    if !should_wipe_filters(state) {
        info!("same boot: keeping the rVPN WFP filters");
        return;
    }
    info!("new boot detected: wiping the previous boot's rVPN WFP filters");
    match wipe() {
        Ok(deleted) => {
            info!("boot wipe: deleted {deleted} rVPN WFP filter(s)");
            // Mark the boot only AFTER the wipe succeeded, so a failed or
            // interrupted wipe is retried on the next start of this boot.
            // A mark failure is tolerated: the next start wipes again,
            // which is idempotent.
            if let Err(e) = mark_boot_with_ops(ops) {
                error!("boot marker create failed (the next start wipes again): {e:#}");
            }
        }
        Err(e) => error!(
            "boot wipe failed, previous boot's filters remain; the marker is NOT set, so the next start retries: {e:#}"
        ),
    }
}

/// Open the marker: existing key -> SameBoot, missing key -> NewBoot.
fn boot_state_with_ops(ops: RegOps) -> Result<BootState> {
    match (ops.open)()? {
        Some(key) => {
            (ops.close)(key);
            info!("boot marker exists: same boot ({BOOT_MARKER_SUBKEY})");
            Ok(BootState::SameBoot)
        }
        None => {
            info!("no boot marker: new boot ({BOOT_MARKER_SUBKEY})");
            Ok(BootState::NewBoot)
        }
    }
}

/// Create the volatile marker for this boot. Called only after a
/// successful wipe. The SYSTEM-only ACL create is retried once with the
/// default (inherited) ACL on failure; if that fails too, the error
/// propagates to the caller, which tolerates it (the next start of this
/// boot simply wipes again — wiping is idempotent).
fn mark_boot_with_ops(ops: RegOps) -> Result<()> {
    let key = match (ops.create)(MarkerAcl::SystemOnly) {
        Ok(key) => key,
        Err(e) => {
            // A default-ACL marker still requires admin to plant (the
            // parent HKLM\SYSTEM key is admin-write), so the fallback
            // keeps the marker's guarantee while no marker at all would
            // force a re-wipe on every start of this boot.
            error!(
                "boot marker create with SYSTEM-only ACL failed, retrying once with the default ACL: {e:#}"
            );
            (ops.create)(MarkerAcl::Default)?
        }
    };
    (ops.close)(key);
    info!("boot marker created ({BOOT_MARKER_SUBKEY})");
    Ok(())
}

/// Open the marker key read-only. ERROR_FILE_NOT_FOUND means the volatile
/// key died with the last reboot: a new boot, reported as Ok(None). Any
/// other failure is a real error.
fn open_boot_marker() -> Result<Option<HKEY>> {
    let subkey = wide(BOOT_MARKER_SUBKEY);
    let mut key: HKEY = 0;
    let err = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut key) };
    match err {
        0 => Ok(Some(key)),
        ERROR_FILE_NOT_FOUND => Ok(None),
        _ => bail!(
            "RegOpenKeyExW failed: {}",
            std::io::Error::from_raw_os_error(err as i32)
        ),
    }
}

/// Create the volatile marker. `MarkerAcl::SystemOnly` applies a
/// SYSTEM-only DACL ("D:P(A;;GA;;;SY)": protected, full access for SYSTEM
/// only) so no non-admin can plant the marker and suppress the boot wipe;
/// `MarkerAcl::Default` passes null SECURITY_ATTRIBUTES (the inherited
/// default ACL) and is only the fallback when the SYSTEM-only create
/// failed.
fn create_boot_marker(acl: MarkerAcl) -> Result<HKEY> {
    let subkey = wide(BOOT_MARKER_SUBKEY);
    // For SystemOnly, convert the SDDL into a security descriptor held by
    // `attrs`; for Default the attrs pointer stays null.
    let mut sd: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let attrs = match acl {
        MarkerAcl::SystemOnly => {
            let sddl = wide("D:P(A;;GA;;;SY)");
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                bail!(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            }
        }
        MarkerAcl::Default => SECURITY_ATTRIBUTES {
            nLength: 0,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 0,
        },
    };
    let attrs_ptr = match acl {
        MarkerAcl::SystemOnly => &attrs,
        // Null SECURITY_ATTRIBUTES: the registry applies the default
        // (inherited) security descriptor.
        MarkerAcl::Default => std::ptr::null(),
    };
    let mut key: HKEY = 0;
    let mut disposition: u32 = 0;
    let err = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_VOLATILE,
            KEY_READ | KEY_WRITE,
            attrs_ptr,
            &mut key,
            &mut disposition,
        )
    };
    // RegCreateKeyExW has copied the descriptor; the SDDL buffer is ours to
    // free either way.
    if !sd.is_null() {
        unsafe {
            LocalFree(sd as isize);
        }
    }
    if err != 0 {
        bail!(
            "RegCreateKeyExW failed: {}",
            std::io::Error::from_raw_os_error(err as i32)
        );
    }
    Ok(key)
}

fn close_key(key: HKEY) {
    unsafe {
        RegCloseKey(key);
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const STUB_KEY: HKEY = 0x5eed;

    static TEST_LOCK: Mutex<()> = Mutex::new(());
    static CLOSED: AtomicUsize = AtomicUsize::new(0);
    // Call order of the wipe and the marker create.
    static EVENTS: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

    fn stub_open_found() -> Result<Option<HKEY>> {
        Ok(Some(STUB_KEY))
    }

    fn stub_open_missing() -> Result<Option<HKEY>> {
        Ok(None)
    }

    fn stub_open_fail() -> Result<Option<HKEY>> {
        bail!("injected registry failure")
    }

    fn record_acl(acl: MarkerAcl) {
        EVENTS.lock().unwrap().push(match acl {
            MarkerAcl::SystemOnly => "mark:system",
            MarkerAcl::Default => "mark:default",
        });
    }

    fn stub_create(acl: MarkerAcl) -> Result<HKEY> {
        record_acl(acl);
        Ok(STUB_KEY)
    }

    fn stub_create_fail(acl: MarkerAcl) -> Result<HKEY> {
        record_acl(acl);
        bail!("injected registry failure")
    }

    /// The SYSTEM-only create fails; the default-ACL retry succeeds.
    fn stub_create_fail_system_only(acl: MarkerAcl) -> Result<HKEY> {
        record_acl(acl);
        match acl {
            MarkerAcl::SystemOnly => bail!("injected registry failure"),
            MarkerAcl::Default => Ok(STUB_KEY),
        }
    }

    fn stub_close(key: HKEY) {
        assert_eq!(key, STUB_KEY, "the marker handle is what gets closed");
        CLOSED.fetch_add(1, Ordering::SeqCst);
    }

    fn stub_wipe_ok() -> Result<usize> {
        EVENTS.lock().unwrap().push("wipe");
        Ok(3)
    }

    fn stub_wipe_fail() -> Result<usize> {
        EVENTS.lock().unwrap().push("wipe");
        bail!("injected WFP failure")
    }

    fn test_ops(
        open: fn() -> Result<Option<HKEY>>,
        create: fn(MarkerAcl) -> Result<HKEY>,
    ) -> RegOps {
        RegOps {
            open,
            create,
            close: stub_close,
        }
    }

    /// An existing marker means no reboot since the last service start: the
    /// filters are this boot's — no wipe, no mark; the key handle is
    /// closed.
    #[test]
    fn same_boot_keeps_filters_and_never_marks() {
        let _lock = TEST_LOCK.lock().unwrap();
        CLOSED.store(0, Ordering::SeqCst);
        EVENTS.lock().unwrap().clear();
        maintain_filters_on_boot_with_ops(test_ops(stub_open_found, stub_create), stub_wipe_ok);
        assert!(EVENTS.lock().unwrap().is_empty(), "no wipe, no mark");
        assert_eq!(CLOSED.load(Ordering::SeqCst), 1, "the opened key is closed");
    }

    /// A missing marker means the volatile key died with the last reboot:
    /// the previous boot's filters are wiped FIRST, then the boot is
    /// marked.
    #[test]
    fn new_boot_wipes_then_marks() {
        let _lock = TEST_LOCK.lock().unwrap();
        CLOSED.store(0, Ordering::SeqCst);
        EVENTS.lock().unwrap().clear();
        maintain_filters_on_boot_with_ops(test_ops(stub_open_missing, stub_create), stub_wipe_ok);
        assert_eq!(
            EVENTS.lock().unwrap().as_slice(),
            &["wipe", "mark:system"],
            "the marker is created only after a successful wipe, with the SYSTEM-only ACL"
        );
        assert_eq!(CLOSED.load(Ordering::SeqCst), 1, "the created key is closed");
    }

    /// A failed SYSTEM-only create is retried once with the default
    /// (inherited) ACL: the boot still ends up marked after the wipe.
    #[test]
    fn mark_retries_once_with_default_acl() {
        let _lock = TEST_LOCK.lock().unwrap();
        CLOSED.store(0, Ordering::SeqCst);
        EVENTS.lock().unwrap().clear();
        maintain_filters_on_boot_with_ops(
            test_ops(stub_open_missing, stub_create_fail_system_only),
            stub_wipe_ok,
        );
        assert_eq!(
            EVENTS.lock().unwrap().as_slice(),
            &["wipe", "mark:system", "mark:default"],
            "the default-ACL retry runs once, after the failed SYSTEM-only create"
        );
        assert_eq!(CLOSED.load(Ordering::SeqCst), 1, "the retried key is closed");
    }

    /// A failed wipe leaves the boot UNMARKED, so the next service start of
    /// the same boot retries the wipe.
    #[test]
    fn wipe_failure_leaves_boot_unmarked() {
        let _lock = TEST_LOCK.lock().unwrap();
        EVENTS.lock().unwrap().clear();
        maintain_filters_on_boot_with_ops(test_ops(stub_open_missing, stub_create), stub_wipe_fail);
        assert_eq!(
            EVENTS.lock().unwrap().as_slice(),
            &["wipe"],
            "the wipe ran but the boot was never marked"
        );
    }

    /// A mark failure after a successful wipe is tolerated (logged, not
    /// fatal) once BOTH the SYSTEM-only create and its default-ACL retry
    /// have failed: the next start simply wipes again — wiping is
    /// idempotent.
    #[test]
    fn mark_failure_after_wipe_is_tolerated() {
        let _lock = TEST_LOCK.lock().unwrap();
        EVENTS.lock().unwrap().clear();
        maintain_filters_on_boot_with_ops(
            test_ops(stub_open_missing, stub_create_fail),
            stub_wipe_ok,
        );
        assert_eq!(
            EVENTS.lock().unwrap().as_slice(),
            &["wipe", "mark:system", "mark:default"],
            "both ACL attempts ran before giving up; the boot stays unmarked"
        );
    }

    /// A registry failure on the open keeps the filters and touches
    /// nothing: no wipe, no mark, no close.
    #[test]
    fn open_failure_keeps_filters() {
        let _lock = TEST_LOCK.lock().unwrap();
        CLOSED.store(0, Ordering::SeqCst);
        EVENTS.lock().unwrap().clear();
        maintain_filters_on_boot_with_ops(test_ops(stub_open_fail, stub_create), stub_wipe_ok);
        assert!(EVENTS.lock().unwrap().is_empty());
        assert_eq!(CLOSED.load(Ordering::SeqCst), 0);
    }
}
