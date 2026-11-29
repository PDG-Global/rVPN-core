// Copyright (C) 2024-2025 PDG Global Limited (Hong Kong)
// SPDX-License-Identifier: AGPL-3.0-or-later
//
//! Windows server-certificate verification through the Windows chain engine
//! (`CertGetCertificateChain` + `CertVerifyCertificateChainPolicy`), replacing
//! BoringSSL's built-in verifier on Windows.
//!
//! Why: the chain engine is the same verification path Schannel and WinHTTP
//! use — it builds the chain against the live Windows root store (including
//! enterprise-managed and auto-updated roots) and applies the OS hostname
//! (CN/SAN) and validity policy. Chain building and the SSL policy check run
//! back to back on the same chain, so the hostname is verified against
//! exactly the chain that was trusted.
//!
//! The intermediates the server presented in the handshake are staged in an
//! in-memory certificate store (`CERT_STORE_PROV_MEMORY`) and handed to the
//! chain engine as `hAdditionalStore`, so the chain completes from the
//! handshake bytes alone. Without them the engine would have to FETCH a
//! missing intermediate over the network (AIA retrieval) — which the client's
//! own IPv4 kill switch blocks during a reconnect, so the chain would come
//! back partial and every reconnect would fail as untrusted. The same failure
//! hits any machine without internet access to the issuing CA.
//!
//! Trust model (defense in depth, fail closed):
//!
//! * The chain engine verifies the public-PKI identity of the server: the
//!   chain must root in the Windows trust store and the certificate's
//!   CN/SAN must match the expected hostname. A refusal of any kind aborts
//!   the TLS handshake.
//! * Independently of this, rvpn-client pins the server's own identity key
//!   via known_hosts (`identity_verification::verify_server_identity`), which
//!   remains the primary guard: even if a public CA were compromised and
//!   issued a cert for our hostname (passing this check), the pin would still
//!   refuse the impersonation. This module never weakens that pin.
//!
//! Revocation policy is explicit and best-effort, mirroring the documented
//! policy in rvpn-client's wintun.rs:
//!
//! * Definitive revocation (`CERT_TRUST_IS_REVOKED` / `CRYPT_E_REVOKED`)
//!   REFUSES the handshake.
//! * Unreachable CRL/OCSP — offline, no revocation provider, or an
//!   undetermined status (`CERT_TRUST_REVOCATION_STATUS_UNKNOWN` /
//!   `CERT_TRUST_IS_OFFLINE_REVOCATION` / `CRYPT_E_REVOCATION_OFFLINE` /
//!   `CRYPT_E_NO_REVOCATION_CHECK`) — must NOT block connecting: the chain
//!   is accepted and the caller logs a warning. A VPN client that fails when
//!   offline would be useless precisely when revocation data cannot be
//!   fetched. Revocation retrievals are bounded by a 5-second URL timeout
//!   and the accumulative-timeout flag so slow CRL/OCSP endpoints cannot
//!   stall the handshake.
//!
//! Resumed TLS handshakes carry no certificate flight, so the verify
//! callback (and therefore this module) does not run for them; the full
//! handshake that minted the session was verified here.
//!
//! The `ChainEngineOps` seam keeps the decision logic testable: unit tests
//! feed crafted `ChainStatus` values through `verify_server_chain_with_ops`
//! without touching the Win32 APIs.

use std::fmt;

use anyhow::{Context, Result};
use tracing::{debug, warn};
use windows::Win32::Foundation::{
    CERT_E_CN_NO_MATCH, CERT_E_EXPIRED, CERT_E_UNTRUSTEDROOT, CRYPT_E_NO_REVOCATION_CHECK,
    CRYPT_E_REVOCATION_OFFLINE, CRYPT_E_REVOKED,
};
use windows::Win32::Security::Cryptography::{
    CERT_CHAIN_PARA, CERT_CHAIN_POLICY_FLAGS, CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_SSL,
    CERT_CHAIN_POLICY_STATUS, CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT,
    CERT_CHAIN_REVOCATION_CHECK_CHAIN, CERT_TRUST_IS_NOT_TIME_VALID,
    CERT_TRUST_IS_OFFLINE_REVOCATION, CERT_TRUST_IS_REVOKED, CERT_TRUST_IS_UNTRUSTED_ROOT,
    CERT_TRUST_REVOCATION_STATUS_UNKNOWN,
};

/// Raw outcome codes of a chain evaluation, kept as plain `u32`s so the
/// decision logic in [`decide`] is testable with crafted values.
///
/// * `trust_bits` — `CERT_TRUST_STATUS.dwErrorStatus` from
///   `CertGetCertificateChain` (chain build + revocation result).
/// * `policy_error` — `CERT_CHAIN_POLICY_STATUS.dwError` from the SSL policy
///   check (`CERT_CHAIN_POLICY_SSL` with the expected hostname); 0 means the
///   policy check passed.
#[derive(Clone, Copy, Debug)]
pub struct ChainStatus {
    pub trust_bits: u32,
    pub policy_error: u32,
}

/// Outcome of an accepted chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChainVerdict {
    /// Chain trusted, hostname matched, revocation checked clean (or no
    /// revocation information existed to check).
    Trusted,
    /// Chain trusted and hostname matched, but revocation could not be
    /// determined (CRL/OCSP unreachable). Accepted per the best-effort
    /// revocation policy documented in this module's header; the caller
    /// logs a warning.
    TrustedRevocationUnknown,
}

/// Why a chain was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChainRefusal {
    /// Certificate or chain not time-valid (expired / not yet valid).
    Expired,
    /// Definitively revoked.
    Revoked,
    /// Chain roots in an untrusted (or self-signed) root.
    UntrustedRoot,
    /// Certificate CN/SAN does not match the expected hostname.
    NameMismatch,
    /// Any other chain/policy failure (fail closed).
    Other,
}

impl fmt::Display for ChainRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self {
            ChainRefusal::Expired => "certificate expired or not yet valid",
            ChainRefusal::Revoked => "certificate definitively revoked",
            ChainRefusal::UntrustedRoot => "certificate chain does not root in a trusted root",
            ChainRefusal::NameMismatch => "certificate name does not match the expected hostname",
            ChainRefusal::Other => "certificate chain failed verification",
        };
        f.write_str(what)
    }
}

impl std::error::Error for ChainRefusal {}

/// Injectable seam over the Win32 chain evaluation, so tests can simulate
/// chain-engine outcomes without a live certificate store.
#[derive(Clone, Copy)]
pub struct ChainEngineOps {
    /// Build the chain from the leaf certificate DER plus the intermediates
    /// the server sent in the handshake (`intermediates_der`, leaf already
    /// excluded) and evaluate the SSL policy against `hostname`; report the
    /// raw outcome codes.
    pub evaluate:
        fn(leaf_der: &[u8], intermediates_der: &[&[u8]], hostname: &str) -> Result<ChainStatus>,
}

/// The production chain engine backed by the Win32 APIs.
pub const WIN32_CHAIN_ENGINE_OPS: ChainEngineOps = ChainEngineOps {
    evaluate: evaluate_chain_win32,
};

/// Verify a server's certificate against the production Windows chain
/// engine. `intermediates_der` carries the chain certificates from the TLS
/// handshake (leaf excluded) so the chain builds without AIA network
/// fetches — see the module header. See the module header for the trust
/// and revocation policy.
pub fn verify_server_chain(
    leaf_der: &[u8],
    intermediates_der: &[&[u8]],
    hostname: &str,
) -> Result<ChainVerdict> {
    verify_server_chain_with_ops(
        leaf_der,
        intermediates_der,
        hostname,
        WIN32_CHAIN_ENGINE_OPS,
    )
}

/// Verify through an explicit ops implementation (test seam). Win32 API
/// failures surface as plain errors; verification refusals are wrapped
/// [`ChainRefusal`]s, downcast-able via `anyhow`.
pub fn verify_server_chain_with_ops(
    leaf_der: &[u8],
    intermediates_der: &[&[u8]],
    hostname: &str,
    ops: ChainEngineOps,
) -> Result<ChainVerdict> {
    let status = (ops.evaluate)(leaf_der, intermediates_der, hostname)?;
    decide(status).map_err(anyhow::Error::new)
}

/// Pure decision: turn raw chain outcome codes into a verdict or refusal.
///
/// Ordering matters:
///
/// 1. Definitive revocation refuses, even when other checks would pass or
///    the revocation status is also flagged undetermined — a definitive
///    answer wins over a best-effort one.
/// 2. Hard chain trust errors refuse (expired and untrusted-root get their
///    dedicated refusal kinds; anything else fails closed as `Other`).
///    The revocation-undetermined bits are not errors and are masked out.
/// 3. SSL policy errors refuse with the matching refusal kind — except the
///    revocation-offline codes, which are not failures.
/// 4. What remains is accepted: `TrustedRevocationUnknown` when revocation
///    could not be determined, otherwise `Trusted`.
fn decide(status: ChainStatus) -> Result<ChainVerdict, ChainRefusal> {
    // 1. Definitive revocation.
    if status.trust_bits & CERT_TRUST_IS_REVOKED != 0
        || status.policy_error == CRYPT_E_REVOKED.0 as u32
    {
        return Err(ChainRefusal::Revoked);
    }

    // 2. Hard chain trust errors; the revocation-undetermined bits are not
    //    errors and must not fail the chain.
    let hard_trust = status.trust_bits
        & !(CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION);
    if hard_trust & CERT_TRUST_IS_NOT_TIME_VALID != 0 {
        return Err(ChainRefusal::Expired);
    }
    if hard_trust & CERT_TRUST_IS_UNTRUSTED_ROOT != 0 {
        return Err(ChainRefusal::UntrustedRoot);
    }
    if hard_trust != 0 {
        return Err(ChainRefusal::Other);
    }

    // 3. SSL policy errors (hostname match, validity, …). The
    //    revocation-offline codes are not failures here — handled in step 4.
    let revocation_offline_policy = status.policy_error == CRYPT_E_REVOCATION_OFFLINE.0 as u32
        || status.policy_error == CRYPT_E_NO_REVOCATION_CHECK.0 as u32;
    if status.policy_error != 0 && !revocation_offline_policy {
        return Err(match status.policy_error {
            e if e == CERT_E_EXPIRED.0 as u32 => ChainRefusal::Expired,
            e if e == CERT_E_CN_NO_MATCH.0 as u32 => ChainRefusal::NameMismatch,
            e if e == CERT_E_UNTRUSTEDROOT.0 as u32 => ChainRefusal::UntrustedRoot,
            _ => ChainRefusal::Other,
        });
    }

    // 4. Accepted; flag when revocation could not be determined.
    let revocation_unknown = status.trust_bits
        & (CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION)
        != 0
        || revocation_offline_policy;
    Ok(if revocation_unknown {
        ChainVerdict::TrustedRevocationUnknown
    } else {
        ChainVerdict::Trusted
    })
}

/// Win32 implementation of the ops seam: `CertCreateCertificateContext` from
/// the leaf DER, `CertGetCertificateChain` (default engine, current time,
/// revocation checked across the whole chain with bounded URL retrievals),
/// then `CertVerifyCertificateChainPolicy` with the SSL server-auth policy
/// and the expected hostname. The same chain object feeds both reads, so the
/// policy is checked against exactly the chain that was built.
///
/// The intermediates the server sent in the handshake are staged in an
/// in-memory store (`CERT_STORE_PROV_MEMORY`) passed as `hAdditionalStore`:
/// without it the chain engine would have to FETCH a missing intermediate
/// over the network (AIA), which the client's own IPv4 kill switch blocks
/// during reconnect — the chain would be partial and every reconnect would
/// fail as untrusted. The same applies on machines without internet access
/// to the CA.
fn evaluate_chain_win32(
    leaf_der: &[u8],
    intermediates_der: &[&[u8]],
    hostname: &str,
) -> Result<ChainStatus> {
    evaluate_chain_win32_flags(leaf_der, intermediates_der, hostname, 0)
}

/// [`evaluate_chain_win32`] with extra chain flags, for the AIA-disabled
/// regression test (`CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL`).
fn evaluate_chain_win32_flags(
    leaf_der: &[u8],
    intermediates_der: &[&[u8]],
    hostname: &str,
    extra_chain_flags: u32,
) -> Result<ChainStatus> {
    use std::ffi::c_void;

    use windows::core::PWSTR;
    use windows::Win32::Security::Cryptography::{
        CertAddCertificateContextToStore, CertCreateCertificateContext, CertGetCertificateChain,
        CertOpenStore, CertVerifyCertificateChainPolicy, HTTPSPolicyCallbackData,
        HTTPSPolicyCallbackData_0, AUTHTYPE_SERVER, CERT_CHAIN_CONTEXT, CERT_OPEN_STORE_FLAGS,
        CERT_STORE_ADD_USE_EXISTING, CERT_STORE_PROV_MEMORY, X509_ASN_ENCODING,
    };

    let cert = unsafe { CertCreateCertificateContext(X509_ASN_ENCODING, leaf_der) };
    if cert.is_null() {
        anyhow::bail!("CertCreateCertificateContext failed on the peer certificate");
    }
    let cert = CertContextGuard(cert);

    // Stage the handshake intermediates in an in-memory store (see the
    // fn-level comment above). CertAddCertificateContextToStore copies the
    // context into the store, so each source context is freed immediately
    // after the add.
    let additional_store = if intermediates_der.is_empty() {
        None
    } else {
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_MEMORY,
                X509_ASN_ENCODING,
                None,
                CERT_OPEN_STORE_FLAGS(0),
                None,
            )
        }
        .context("CertOpenStore(CERT_STORE_PROV_MEMORY) failed")?;
        let store = CertStoreGuard(store);
        for (i, der) in intermediates_der.iter().enumerate() {
            let ctx = unsafe { CertCreateCertificateContext(X509_ASN_ENCODING, der) };
            if ctx.is_null() {
                anyhow::bail!("CertCreateCertificateContext failed on handshake intermediate #{i}");
            }
            let ctx = CertContextGuard(ctx);
            unsafe {
                CertAddCertificateContextToStore(
                    Some(store.0),
                    ctx.0,
                    CERT_STORE_ADD_USE_EXISTING,
                    None,
                )
            }
            .with_context(|| format!("failed to stage handshake intermediate #{i}"))?;
        }
        Some(store)
    };

    let chain_para = CERT_CHAIN_PARA {
        cbSize: std::mem::size_of::<CERT_CHAIN_PARA>() as u32,
        // Bound CRL/OCSP/AIA URL retrievals so a slow or unreachable
        // endpoint cannot stall the handshake.
        dwUrlRetrievalTimeout: 5_000,
        ..Default::default()
    };
    let mut chain: *mut CERT_CHAIN_CONTEXT = std::ptr::null_mut();
    unsafe {
        CertGetCertificateChain(
            None,
            cert.0,
            None,
            additional_store.as_ref().map(|s| s.0),
            &chain_para,
            CERT_CHAIN_REVOCATION_CHECK_CHAIN
                | CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT
                | extra_chain_flags,
            None,
            &mut chain,
        )
        .context("CertGetCertificateChain failed")?;
    }
    if chain.is_null() {
        anyhow::bail!("CertGetCertificateChain returned no chain");
    }
    let chain = ChainContextGuard(chain);
    let trust_bits = unsafe { (*chain.0).TrustStatus.dwErrorStatus };

    // SSL policy: server authentication + the expected hostname (checked
    // against the leaf's CN/SAN).
    let mut wide_name: Vec<u16> = hostname.encode_utf16().chain(std::iter::once(0)).collect();
    let mut https_para = HTTPSPolicyCallbackData {
        Anonymous: HTTPSPolicyCallbackData_0 {
            cbSize: std::mem::size_of::<HTTPSPolicyCallbackData>() as u32,
        },
        dwAuthType: AUTHTYPE_SERVER,
        fdwChecks: 0,
        pwszServerName: PWSTR::from_raw(wide_name.as_mut_ptr()),
    };
    let policy_para = CERT_CHAIN_POLICY_PARA {
        cbSize: std::mem::size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
        dwFlags: CERT_CHAIN_POLICY_FLAGS(0),
        pvExtraPolicyPara: &mut https_para as *mut HTTPSPolicyCallbackData as *mut c_void,
    };
    let mut policy_status = CERT_CHAIN_POLICY_STATUS {
        cbSize: std::mem::size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
        ..Default::default()
    };
    let ok = unsafe {
        CertVerifyCertificateChainPolicy(
            CERT_CHAIN_POLICY_SSL,
            chain.0,
            &policy_para,
            &mut policy_status,
        )
    };
    if !ok.as_bool() {
        anyhow::bail!("CertVerifyCertificateChainPolicy failed");
    }

    Ok(ChainStatus {
        trust_bits,
        policy_error: policy_status.dwError,
    })
}

/// Frees the certificate context on every exit path.
struct CertContextGuard(*mut windows::Win32::Security::Cryptography::CERT_CONTEXT);

impl Drop for CertContextGuard {
    fn drop(&mut self) {
        unsafe {
            let _ =
                windows::Win32::Security::Cryptography::CertFreeCertificateContext(Some(self.0));
        }
    }
}

/// Closes the certificate store on every exit path.
struct CertStoreGuard(windows::Win32::Security::Cryptography::HCERTSTORE);

impl Drop for CertStoreGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Security::Cryptography::CertCloseStore(Some(self.0), 0);
        }
    }
}

/// Frees the chain context on every exit path.
struct ChainContextGuard(*mut windows::Win32::Security::Cryptography::CERT_CHAIN_CONTEXT);

impl Drop for ChainContextGuard {
    fn drop(&mut self) {
        unsafe {
            windows::Win32::Security::Cryptography::CertFreeCertificateChain(self.0);
        }
    }
}

/// Map a refusal to the TLS alert BoringSSL sends to the peer when the
/// handshake is aborted.
pub(crate) fn refusal_alert(refusal: ChainRefusal) -> boring::ssl::SslAlert {
    match refusal {
        ChainRefusal::Expired => boring::ssl::SslAlert::CERTIFICATE_EXPIRED,
        ChainRefusal::Revoked => boring::ssl::SslAlert::CERTIFICATE_REVOKED,
        ChainRefusal::UntrustedRoot => boring::ssl::SslAlert::UNKNOWN_CA,
        ChainRefusal::NameMismatch => boring::ssl::SslAlert::BAD_CERTIFICATE,
        ChainRefusal::Other => boring::ssl::SslAlert::CERTIFICATE_UNKNOWN,
    }
}

/// Log helpers shared by the TLS glue: accepted chains are quiet at debug
/// level, revocation-undetermined accepts are warnings.
pub(crate) fn log_verdict(verdict: ChainVerdict, hostname: &str) {
    match verdict {
        ChainVerdict::Trusted => {
            debug!(
                "Windows chain engine verified server certificate for {}",
                hostname
            );
        }
        ChainVerdict::TrustedRevocationUnknown => {
            warn!(
                "Server certificate for {} accepted, but revocation status could not be \
                 determined (CRL/OCSP unreachable); best-effort revocation policy accepts \
                 the chain",
                hostname
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        static CANNED_STATUS: Cell<Option<ChainStatus>> = const { Cell::new(None) };
    }

    fn canned_evaluate(
        _leaf_der: &[u8],
        _intermediates_der: &[&[u8]],
        _hostname: &str,
    ) -> Result<ChainStatus> {
        Ok(CANNED_STATUS
            .with(|c| c.get())
            .expect("test must install a canned ChainStatus"))
    }

    const CANNED_OPS: ChainEngineOps = ChainEngineOps {
        evaluate: canned_evaluate,
    };

    fn with_canned(
        status: ChainStatus,
        f: impl FnOnce() -> Result<ChainVerdict>,
    ) -> Result<ChainVerdict> {
        CANNED_STATUS.with(|c| c.set(Some(status)));
        f()
    }

    fn verdict_of(status: ChainStatus) -> Result<ChainVerdict> {
        with_canned(status, || {
            verify_server_chain_with_ops(b"leaf-der", &[], "vpn.example.com", CANNED_OPS)
        })
    }

    fn refusal_of(status: ChainStatus) -> ChainRefusal {
        match verdict_of(status) {
            Ok(v) => panic!("expected refusal, got verdict {v:?}"),
            Err(e) => *e
                .downcast_ref::<ChainRefusal>()
                .expect("refusals must be ChainRefusal"),
        }
    }

    /// Valid chain that roots in the Windows store and matches the expected
    /// hostname: accepted.
    #[test]
    fn valid_chain_and_hostname_is_trusted() {
        let v = verdict_of(ChainStatus {
            trust_bits: 0,
            policy_error: 0,
        })
        .expect("valid chain must be accepted");
        assert_eq!(v, ChainVerdict::Trusted);
    }

    /// Chain builds fine but the leaf's CN/SAN does not match the expected
    /// hostname: refused as a name mismatch.
    #[test]
    fn wrong_hostname_is_refused() {
        let refusal = refusal_of(ChainStatus {
            trust_bits: 0,
            policy_error: CERT_E_CN_NO_MATCH.0 as u32,
        });
        assert_eq!(refusal, ChainRefusal::NameMismatch);
    }

    /// Chain roots in an untrusted (or self-signed) root: refused.
    #[test]
    fn untrusted_root_is_refused() {
        let refusal = refusal_of(ChainStatus {
            trust_bits: CERT_TRUST_IS_UNTRUSTED_ROOT,
            policy_error: CERT_E_UNTRUSTEDROOT.0 as u32,
        });
        assert_eq!(refusal, ChainRefusal::UntrustedRoot);
    }

    /// Expired (or not-yet-valid) certificate: refused.
    #[test]
    fn expired_is_refused() {
        let refusal = refusal_of(ChainStatus {
            trust_bits: CERT_TRUST_IS_NOT_TIME_VALID,
            policy_error: CERT_E_EXPIRED.0 as u32,
        });
        assert_eq!(refusal, ChainRefusal::Expired);
    }

    /// CRL/OCSP unreachable: the chain is otherwise valid and revocation is
    /// undetermined, so the handshake is ACCEPTED with the revocation-unknown
    /// flag (offline must not block connecting).
    #[test]
    fn revocation_undetermined_offline_accepts() {
        let v = verdict_of(ChainStatus {
            trust_bits: CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION,
            policy_error: CRYPT_E_REVOCATION_OFFLINE.0 as u32,
        })
        .expect("revocation-undetermined chain must be accepted");
        assert_eq!(v, ChainVerdict::TrustedRevocationUnknown);
    }

    /// Definitively revoked certificate: REFUSED, and definitive revocation
    /// wins even when the offline-undetermined bits are also set.
    #[test]
    fn revoked_definitive_is_refused() {
        let refusal = refusal_of(ChainStatus {
            trust_bits: CERT_TRUST_IS_REVOKED
                | CERT_TRUST_REVOCATION_STATUS_UNKNOWN
                | CERT_TRUST_IS_OFFLINE_REVOCATION,
            policy_error: CRYPT_E_REVOKED.0 as u32,
        });
        assert_eq!(refusal, ChainRefusal::Revoked);

        // Revocation reported by the trust bits alone is just as definitive.
        let refusal = refusal_of(ChainStatus {
            trust_bits: CERT_TRUST_IS_REVOKED,
            policy_error: 0,
        });
        assert_eq!(refusal, ChainRefusal::Revoked);
    }

    /// A hard trust error refuses even when the revocation status is also
    /// undetermined — offline revocation is no excuse for a bad chain.
    #[test]
    fn hard_trust_error_beats_revocation_unknown() {
        let refusal = refusal_of(ChainStatus {
            trust_bits: CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_IS_OFFLINE_REVOCATION,
            policy_error: CRYPT_E_REVOCATION_OFFLINE.0 as u32,
        });
        assert_eq!(refusal, ChainRefusal::UntrustedRoot);
    }

    /// Revocation undetermined via the trust bits alone (no offline policy
    /// error) is still an accept-with-flag.
    #[test]
    fn revocation_unknown_trust_bits_only_accepts() {
        let v = verdict_of(ChainStatus {
            trust_bits: CERT_TRUST_REVOCATION_STATUS_UNKNOWN,
            policy_error: 0,
        })
        .expect("revocation-undetermined chain must be accepted");
        assert_eq!(v, ChainVerdict::TrustedRevocationUnknown);
    }

    /// Unknown/other failures fail closed.
    #[test]
    fn unknown_failures_fail_closed() {
        let refusal = refusal_of(ChainStatus {
            // CERT_TRUST_IS_NOT_TRUSTED — not otherwise classified.
            trust_bits: 0x0000_0080,
            policy_error: 0,
        });
        assert_eq!(refusal, ChainRefusal::Other);

        let refusal = refusal_of(ChainStatus {
            trust_bits: 0,
            policy_error: 0x800B_FFFF, // an unrecognized HRESULT
        });
        assert_eq!(refusal, ChainRefusal::Other);
    }

    /// A chain whose intermediate is ONLY available from the TLS handshake
    /// still completes when the intermediates are staged in the additional
    /// store — with AIA/URL retrieval disabled entirely
    /// (`CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL`), i.e. the reconnect-behind-
    /// the-kill-switch scenario. The control run without the intermediates
    /// shows the partial chain this fix eliminates.
    #[test]
    fn handshake_intermediates_complete_chain_without_aia() {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        };
        use windows::Win32::Security::Cryptography::{
            CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, CERT_TRUST_IS_PARTIAL_CHAIN,
        };

        // Each cert needs a DISTINCT subject name: rcgen's default DN is
        // "rcgen self signed cert" for every cert, and with colliding names
        // the chain engine would treat the leaf as self-issued and never
        // look for the real issuers.
        fn named(name: &str) -> DistinguishedName {
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, name);
            dn
        }

        // root -> intermediate -> leaf(vpn.example.com). The root is not in
        // any machine store, so the completed chain is expected to come back
        // as an untrusted ROOT — the point is that it COMPLETES (no
        // partial-chain bit) purely from the handshake intermediates.
        let root_key = KeyPair::generate().expect("root keygen");
        let mut root_params =
            CertificateParams::new(vec!["rvpn-test-root".to_string()]).expect("root params");
        root_params.distinguished_name = named("rvpn-test-root");
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root = root_params.self_signed(&root_key).expect("root cert");

        let inter_key = KeyPair::generate().expect("intermediate keygen");
        let mut inter_params = CertificateParams::new(vec!["rvpn-test-intermediate".to_string()])
            .expect("intermediate params");
        inter_params.distinguished_name = named("rvpn-test-intermediate");
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let inter = inter_params
            .signed_by(&inter_key, &root, &root_key)
            .expect("intermediate cert");

        let leaf_key = KeyPair::generate().expect("leaf keygen");
        let leaf_params =
            CertificateParams::new(vec!["vpn.example.com".to_string()]).expect("leaf params");
        let leaf = leaf_params
            .signed_by(&leaf_key, &inter, &inter_key)
            .expect("leaf cert");

        // A fully independent hierarchy for the control run: the chain
        // engine caches discovered intermediates process-wide, so a control
        // leaf from the SAME hierarchy would still complete from the certs
        // the main run just used. The control leaf's issuer must have never
        // been seen for the chain to come back partial.
        let control_root_key = KeyPair::generate().expect("control root keygen");
        let mut control_root_params =
            CertificateParams::new(vec!["rvpn-test-control-root".to_string()])
                .expect("control root params");
        control_root_params.distinguished_name = named("rvpn-test-control-root");
        control_root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let control_root = control_root_params
            .self_signed(&control_root_key)
            .expect("control root cert");

        let control_inter_key = KeyPair::generate().expect("control intermediate keygen");
        let mut control_inter_params =
            CertificateParams::new(vec!["rvpn-test-control-intermediate".to_string()])
                .expect("control intermediate params");
        control_inter_params.distinguished_name = named("rvpn-test-control-intermediate");
        control_inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let control_inter = control_inter_params
            .signed_by(&control_inter_key, &control_root, &control_root_key)
            .expect("control intermediate cert");

        let control_key = KeyPair::generate().expect("control leaf keygen");
        let control_params = CertificateParams::new(vec!["vpn.example.com".to_string()])
            .expect("control leaf params");
        let control_leaf = control_params
            .signed_by(&control_key, &control_inter, &control_inter_key)
            .expect("control leaf cert");

        let leaf_der: &[u8] = leaf.der().as_ref();
        let inter_der: &[u8] = inter.der().as_ref();
        let root_der: &[u8] = root.der().as_ref();
        let control_leaf_der: &[u8] = control_leaf.der().as_ref();

        // Handshake intermediates (leaf excluded): intermediate + root.
        let status = evaluate_chain_win32_flags(
            leaf_der,
            &[inter_der, root_der],
            "vpn.example.com",
            CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
        )
        .expect("chain evaluation must not fail at the API level");
        assert_eq!(
            status.trust_bits & CERT_TRUST_IS_PARTIAL_CHAIN,
            0,
            "handshake intermediates must complete the chain without AIA"
        );
        assert_ne!(
            status.trust_bits & CERT_TRUST_IS_UNTRUSTED_ROOT,
            0,
            "the test root is not in the machine store, so the completed \
             chain must root untrusted"
        );
        assert_eq!(
            decide(status),
            Err(ChainRefusal::UntrustedRoot),
            "the untrusted test root must fail closed, not be accepted"
        );

        // Control: without the handshake intermediates the control leaf
        // (independent hierarchy) cannot complete its chain with URL
        // retrieval disabled — the failure mode this fix eliminates.
        let control = evaluate_chain_win32_flags(
            control_leaf_der,
            &[],
            "vpn.example.com",
            CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
        )
        .expect("control chain evaluation must not fail at the API level");
        assert_ne!(
            control.trust_bits & CERT_TRUST_IS_PARTIAL_CHAIN,
            0,
            "without the handshake intermediates the chain must be partial"
        );
    }

    /// Every refusal maps to a distinct, specific TLS alert.
    #[test]
    fn refusal_alerts_are_specific() {
        use boring::ssl::SslAlert;

        assert_eq!(
            refusal_alert(ChainRefusal::Expired),
            SslAlert::CERTIFICATE_EXPIRED
        );
        assert_eq!(
            refusal_alert(ChainRefusal::Revoked),
            SslAlert::CERTIFICATE_REVOKED
        );
        assert_eq!(
            refusal_alert(ChainRefusal::UntrustedRoot),
            SslAlert::UNKNOWN_CA
        );
        assert_eq!(
            refusal_alert(ChainRefusal::NameMismatch),
            SslAlert::BAD_CERTIFICATE
        );
        assert_eq!(
            refusal_alert(ChainRefusal::Other),
            SslAlert::CERTIFICATE_UNKNOWN
        );
    }
}
