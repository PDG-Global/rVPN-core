//! Tunnel-adapter LUID validation for the TunnelPermit verb.
//!
//! The service must not install permit filters scoped to an arbitrary LUID
//! a pipe client hands it, so TunnelPermit first proves the LUID belongs
//! to a live Wintun adapter: an adapter with that LUID must exist, and it
//! must be a Wintun adapter (its description is the Wintun driver's).
//! "Our" adapter cannot be pinned by NAME — the client auto-assigns
//! adapter names by default (its `config.tun.interface_name` is None
//! unless configured), so the service has no expected name to check
//! against; the driver-description check is the workable substitute.

use anyhow::{Result, bail};
use tracing::info;
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::Networking::WinSock::AF_UNSPEC;

/// What the LUID check needs to know about one adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterInfo {
    /// NET_LUID.Value of the adapter.
    pub luid: u64,
    /// Adapter description (the driver name; a Wintun adapter's is
    /// "Wintun Userspace Tunnel").
    pub description: String,
}

/// Validate the LUID a TunnelPermit request carries: an adapter with that
/// LUID must exist and be a Wintun tunnel adapter. Production entry point
/// behind the verbs seam.
pub fn validate_tunnel_luid(tunnel_luid: u64) -> Result<()> {
    let adapters = enumerate_adapters()?;
    validate_tunnel_luid_in(tunnel_luid, &adapters)?;
    info!("tunnel LUID {tunnel_luid:#x} validated as a Wintun adapter");
    Ok(())
}

/// The pure check, separated from the Win32 enumeration for tests.
fn validate_tunnel_luid_in(tunnel_luid: u64, adapters: &[AdapterInfo]) -> Result<()> {
    let Some(adapter) = adapters.iter().find(|a| a.luid == tunnel_luid) else {
        bail!("no network adapter has LUID {tunnel_luid:#x}");
    };
    if !adapter.description.contains("Wintun") {
        bail!(
            "adapter with LUID {tunnel_luid:#x} is not a Wintun tunnel adapter (description: '{}')",
            adapter.description
        );
    }
    Ok(())
}

/// Every adapter on the machine as (LUID, description) pairs.
fn enumerate_adapters() -> Result<Vec<AdapterInfo>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    // Two-call sizing: a null buffer reports the needed size as
    // ERROR_BUFFER_OVERFLOW, the second call fills an allocated buffer.
    let mut size: u32 = 0;
    let err = unsafe { GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, None, &mut size) };
    if err != ERROR_BUFFER_OVERFLOW.0 {
        bail!("GetAdaptersAddresses (sizing) failed: 0x{err:08X}");
    }
    let mut buffer = vec![0u8; size as usize];
    let err = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC.0 as u32,
            flags,
            None,
            Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut size,
        )
    };
    if err != ERROR_SUCCESS.0 {
        bail!("GetAdaptersAddresses failed: 0x{err:08X}");
    }
    let mut adapters = Vec::new();
    let mut current = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !current.is_null() {
        let adapter = unsafe { &*current };
        // SAFETY: Luid.Value is the flat u64 view of the LUID union.
        let luid = unsafe { adapter.Luid.Value };
        adapters.push(AdapterInfo {
            luid,
            description: wide_string(adapter.Description.0),
        });
        current = adapter.Next;
    }
    Ok(adapters)
}

/// Read a null-terminated UTF-16 string pointer defensively (null -> "").
fn wide_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: GetAdaptersAddresses hands out null-terminated strings.
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINTUN_LUID: u64 = 0x5eed_0001;
    const PHYSICAL_LUID: u64 = 0x5eed_0002;

    fn adapters() -> Vec<AdapterInfo> {
        vec![
            AdapterInfo {
                luid: PHYSICAL_LUID,
                description: "Intel(R) Ethernet Controller".to_string(),
            },
            AdapterInfo {
                luid: WINTUN_LUID,
                description: "Wintun Userspace Tunnel".to_string(),
            },
        ]
    }

    /// A LUID that belongs to a Wintun adapter validates.
    #[test]
    fn wintun_luid_validates() {
        validate_tunnel_luid_in(WINTUN_LUID, &adapters()).expect("wintun adapter validates");
    }

    /// A LUID no adapter has is rejected.
    #[test]
    fn unknown_luid_is_rejected() {
        let err = validate_tunnel_luid_in(0xdead_beef, &adapters()).unwrap_err();
        assert!(
            err.to_string().contains("no network adapter"),
            "the error says the LUID does not exist: {err}"
        );
    }

    /// A LUID belonging to a physical (non-Wintun) adapter is rejected:
    /// permits scoped to it would carve the physical interface out of the
    /// kill switch.
    #[test]
    fn non_wintun_luid_is_rejected() {
        let err = validate_tunnel_luid_in(PHYSICAL_LUID, &adapters()).unwrap_err();
        assert!(
            err.to_string().contains("not a Wintun"),
            "the error says the adapter is not Wintun: {err}"
        );
    }
}
