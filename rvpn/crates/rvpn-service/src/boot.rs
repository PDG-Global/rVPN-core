//! Volatile-registry boot marker: detects whether this service start is the
//! first since the last reboot — which is when the persistent rVPN WFP
//! filters from the previous boot must be wiped (a reboot always starts
//! with an open network; see wfp.rs).
//!
//! The marker is the volatile key
//! `HKLM\SYSTEM\CurrentControlSet\Services\rvpn-service\BootMarker`:
//! volatile keys live only until the next reboot, so
//! `RegCreateKeyExW(REG_OPTION_VOLATILE)` reporting REG_OPENED_EXISTING_KEY
//! means the same boot (keep the filters), REG_CREATED_NEW_KEY means a new
//! boot (wipe them). service.rs calls [`check`] once before serving.

use anyhow::{Result, bail};
use tracing::info;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_CREATED_NEW_KEY, REG_OPENED_EXISTING_KEY,
    REG_OPTION_VOLATILE, RegCloseKey, RegCreateKeyExW,
};

const BOOT_MARKER_SUBKEY: &str = "SYSTEM\\CurrentControlSet\\Services\\rvpn-service\\BootMarker";

/// What the boot marker reported about this service start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootState {
    /// The marker already existed: no reboot since the last service start,
    /// so the persistent WFP filters are this boot's — keep them.
    SameBoot,
    /// The marker had to be created: volatile keys die at reboot, so this
    /// is the first service start of a new boot and any rVPN WFP filters
    /// left by the previous boot must be wiped before serving.
    NewBoot,
}

/// What the boot state means for the persistent filters (pure; the wipe
/// itself is `wfp::wipe_all_rvpn_filters`).
pub fn should_wipe_filters(state: BootState) -> bool {
    matches!(state, BootState::NewBoot)
}

/// Registry operations behind the marker, injectable for tests (same seam
/// style as the wfp.rs engine ops) so unit tests never touch the real
/// registry. Production uses the Win32 wrappers below.
#[derive(Clone, Copy)]
struct RegOps {
    /// RegCreateKeyExW on the marker key -> (handle, disposition).
    create: fn() -> Result<(HKEY, u32)>,
    close: fn(HKEY),
}

const WIN32_REG_OPS: RegOps = RegOps {
    create: create_boot_marker,
    close: close_key,
};

/// Check (and set) the boot marker. Called once at service start, before
/// the pipe is served.
pub fn check() -> Result<BootState> {
    check_with_ops(WIN32_REG_OPS)
}

fn check_with_ops(ops: RegOps) -> Result<BootState> {
    let (key, disposition) = (ops.create)()?;
    (ops.close)(key);
    let state = match disposition {
        REG_OPENED_EXISTING_KEY => BootState::SameBoot,
        REG_CREATED_NEW_KEY => BootState::NewBoot,
        other => bail!("RegCreateKeyExW: unexpected disposition {other}"),
    };
    info!("boot marker: {:?} ({})", state, BOOT_MARKER_SUBKEY);
    Ok(state)
}

fn create_boot_marker() -> Result<(HKEY, u32)> {
    let subkey = wide(BOOT_MARKER_SUBKEY);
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
            std::ptr::null(),
            &mut key,
            &mut disposition,
        )
    };
    if err != 0 {
        bail!(
            "RegCreateKeyExW failed: {}",
            std::io::Error::from_raw_os_error(err as i32)
        );
    }
    Ok((key, disposition))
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
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    const STUB_KEY: HKEY = 0x5eed;

    static TEST_LOCK: Mutex<()> = Mutex::new(());
    static NEXT_DISPOSITION: AtomicU32 = AtomicU32::new(REG_CREATED_NEW_KEY);
    static CLOSED: AtomicUsize = AtomicUsize::new(0);

    fn stub_create() -> Result<(HKEY, u32)> {
        Ok((STUB_KEY, NEXT_DISPOSITION.load(Ordering::SeqCst)))
    }

    fn stub_create_fail() -> Result<(HKEY, u32)> {
        bail!("injected registry failure")
    }

    fn stub_close(key: HKEY) {
        assert_eq!(key, STUB_KEY, "the marker handle is what gets closed");
        CLOSED.fetch_add(1, Ordering::SeqCst);
    }

    fn test_ops(create: fn() -> Result<(HKEY, u32)>) -> RegOps {
        RegOps {
            create,
            close: stub_close,
        }
    }

    /// An existing marker means no reboot since the last service start: the
    /// persistent filters are this boot's and must be kept.
    #[test]
    fn existing_marker_is_same_boot_and_keeps_filters() {
        let _lock = TEST_LOCK.lock().unwrap();
        CLOSED.store(0, Ordering::SeqCst);
        NEXT_DISPOSITION.store(REG_OPENED_EXISTING_KEY, Ordering::SeqCst);
        let state = check_with_ops(test_ops(stub_create)).expect("marker check succeeds");
        assert_eq!(state, BootState::SameBoot);
        assert!(!should_wipe_filters(state), "same boot keeps the filters");
        assert_eq!(
            CLOSED.load(Ordering::SeqCst),
            1,
            "the key handle is always closed"
        );
    }

    /// A newly created marker means the volatile key died with the last
    /// reboot: the previous boot's filters must be wiped.
    #[test]
    fn new_marker_is_new_boot_and_wipes_filters() {
        let _lock = TEST_LOCK.lock().unwrap();
        CLOSED.store(0, Ordering::SeqCst);
        NEXT_DISPOSITION.store(REG_CREATED_NEW_KEY, Ordering::SeqCst);
        let state = check_with_ops(test_ops(stub_create)).expect("marker check succeeds");
        assert_eq!(state, BootState::NewBoot);
        assert!(should_wipe_filters(state), "new boot wipes the filters");
        assert_eq!(
            CLOSED.load(Ordering::SeqCst),
            1,
            "the key handle is always closed"
        );
    }

    /// A registry failure propagates; the caller (service.rs) logs it and
    /// keeps serving.
    #[test]
    fn create_failure_propagates() {
        let _lock = TEST_LOCK.lock().unwrap();
        let result = check_with_ops(test_ops(stub_create_fail));
        assert!(result.is_err());
    }
}
