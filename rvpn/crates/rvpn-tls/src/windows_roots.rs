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

//! Loading the Windows system root store ("ROOT") for BoringSSL.
//!
//! BoringSSL ships no root store on Windows (there is no /etc/ssl to point
//! `set_default_verify_paths()` at), so peer verification would have nothing
//! to chain against and every public-CA certificate would be refused. The
//! certificates here come from the same system store WinINET/Schannel trust,
//! opened read-only via CertOpenSystemStoreW.
//!
//! `set_default_verify_paths()` must NEVER be used on Windows release
//! builds as a substitute: BoringSSL's by_file lookup honors the
//! `SSL_CERT_FILE` environment variable, which would let anyone plant a
//! trusted CA. Debug builds may call it IN ADDITION to the roots loaded by
//! [`add_windows_roots`] so `SSL_CERT_FILE` works alongside the system store
//! for localhost self-signed smoke tests — see `install_platform_roots` in
//! tls_boring.rs, which owns that policy.

use anyhow::{Context, Result};
use boring::x509::store::X509StoreBuilderRef;
use boring::x509::X509;
use tracing::debug;
use windows::Win32::Security::Cryptography::{
    CertCloseStore, CertEnumCertificatesInStore, CertOpenSystemStoreW, CERT_CONTEXT, HCERTSTORE,
};

/// RAII guard for the HCERTSTORE returned by CertOpenSystemStoreW: closes
/// the store (CERT_CLOSE_STORE_DEFAULT semantics) when it goes out of scope.
struct RootStoreGuard(HCERTSTORE);

impl Drop for RootStoreGuard {
    fn drop(&mut self) {
        // Flags 0: close without forcing; every enumerated context has
        // already been freed by CertEnumCertificatesInStore as the iteration
        // advanced past it (the function frees its pPrevCertContext
        // argument), so no certificate context outlives the store.
        if let Err(e) = unsafe { CertCloseStore(Some(self.0), 0) } {
            debug!("CertCloseStore failed: {}", e);
        }
    }
}

/// Null-terminated UTF-16 for Win32 APIs.
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Copy every certificate from the Windows "ROOT" system store into `store`
/// (the SSL_CTX cert store used for peer verification) and return how many
/// were added.
///
/// Entries whose DER fails to parse, or that the X509 store rejects (e.g.
/// duplicates), are skipped with a debug log — one malformed entry must not
/// break trust for the rest. The caller enforces fail-closed: zero usable
/// roots means refusing to connect.
pub fn add_windows_roots(store: &mut X509StoreBuilderRef) -> Result<usize> {
    let subsystem = wide("ROOT");
    let raw =
        unsafe { CertOpenSystemStoreW(None, windows::core::PCWSTR::from_raw(subsystem.as_ptr())) }
            .context("CertOpenSystemStoreW(ROOT) failed")?;
    let store_handle = RootStoreGuard(raw);

    let mut count = 0usize;
    let mut prev: *const CERT_CONTEXT = std::ptr::null();
    loop {
        // The previous context is freed by this call as the enumeration
        // advances, which is why the guard above only needs to close the
        // store handle. The first call receives None.
        let prev_arg = if prev.is_null() { None } else { Some(prev) };
        let ctx = unsafe { CertEnumCertificatesInStore(store_handle.0, prev_arg) };
        if ctx.is_null() {
            break;
        }
        prev = ctx;
        let ctx = unsafe { &*ctx };
        if ctx.pbCertEncoded.is_null() || ctx.cbCertEncoded == 0 {
            debug!("skipping Windows root cert with empty DER");
            continue;
        }
        let der =
            unsafe { std::slice::from_raw_parts(ctx.pbCertEncoded, ctx.cbCertEncoded as usize) };
        match X509::from_der(der) {
            Ok(cert) => match store.add_cert(&cert) {
                Ok(()) => count += 1,
                Err(e) => debug!("skipping Windows root cert: add_cert failed: {}", e),
            },
            Err(e) => debug!("skipping Windows root cert: DER parse failed: {}", e),
        }
    }

    Ok(count)
}
