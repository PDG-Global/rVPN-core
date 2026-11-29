// Copyright (C) 2024-2025 PDG Global Limited (Hong Kong)
// SPDX-License-Identifier: AGPL-3.0-or-later
//
//! Windows server-certificate verification through the Windows chain engine
//! (`CertGetCertificateChain` + `CertVerifyCertificateChainPolicy`), replacing
//! BoringSSL's built-in verifier on Windows.
//!
//! Why: the chain engine is the same verification path Schannel and WinHTTP
//! use — it builds the chain against the live Windows root store (including
//! enterprise-managed and auto-updated roots), fetches missing intermediates
//! via AIA, and applies the OS hostname (CN/SAN) and validity policy. Chain
//! building and the SSL policy check run back to back on the same chain, so
//! the hostname is verified against exactly the chain that was trusted.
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
    /// Build the chain from the leaf certificate DER and evaluate the SSL
    /// policy against `hostname`; report the raw outcome codes.
    pub evaluate: fn(cert_der: &[u8], hostname: &str) -> Result<ChainStatus>,
}

/// The production chain engine backed by the Win32 APIs.
pub const WIN32_CHAIN_ENGINE_OPS: ChainEngineOps = ChainEngineOps {
    evaluate: evaluate_chain_win32,
};

/// Verify a server's leaf certificate against the production Windows chain
/// engine. See the module header for the trust and revocation policy.
pub fn verify_server_chain(cert_der: &[u8], hostname: &str) -> Result<ChainVerdict> {
    verify_server_chain_with_ops(cert_der, hostname, WIN32_CHAIN_ENGINE_OPS)
}

/// Verify through an explicit ops implementation (test seam). Win32 API
/// failures surface as plain errors; verification refusals are wrapped
/// [`ChainRefusal`]s, downcast-able via `anyhow`.
pub fn verify_server_chain_with_ops(
    cert_der: &[u8],
    hostname: &str,
    ops: ChainEngineOps,
) -> Result<ChainVerdict> {
    let status = (ops.evaluate)(cert_der, hostname)?;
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
fn evaluate_chain_win32(cert_der: &[u8], hostname: &str) -> Result<ChainStatus> {
    use std::ffi::c_void;

    use windows::core::PWSTR;
    use windows::Win32::Security::Cryptography::{
        CertCreateCertificateContext, CertGetCertificateChain, CertVerifyCertificateChainPolicy,
        HTTPSPolicyCallbackData, HTTPSPolicyCallbackData_0, AUTHTYPE_SERVER, CERT_CHAIN_CONTEXT,
        X509_ASN_ENCODING,
    };

    let cert = unsafe { CertCreateCertificateContext(X509_ASN_ENCODING, cert_der) };
    if cert.is_null() {
        anyhow::bail!("CertCreateCertificateContext failed on the peer certificate");
    }
    let cert = CertContextGuard(cert);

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
            None,
            &chain_para,
            CERT_CHAIN_REVOCATION_CHECK_CHAIN | CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT,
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

    fn canned_evaluate(_cert_der: &[u8], _hostname: &str) -> Result<ChainStatus> {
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
            verify_server_chain_with_ops(b"leaf-der", "vpn.example.com", CANNED_OPS)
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
