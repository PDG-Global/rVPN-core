//! Client identity-key fingerprints, shared between the server (admission
//! decisions and operator display) and clients (users confirming their own
//! key on an approval screen — rvpn-core #47 / 1.4.1).
//!
//! The fingerprint is `hex(sha256(identity_key))`; the short form is its
//! first 16 hex chars. These exact strings are what the server's admission
//! log and allow-list match on, so all platforms must produce identical
//! output for the same key — do not "improve" the encoding here; the
//! canonical pin for QR/display is separate (`identity_pin`).

use sha2::{Digest, Sha256};

/// Full fingerprint of a 32-byte identity public key.
pub fn fingerprint_of(identity_key: &[u8; 32]) -> String {
    hex::encode(Sha256::digest(identity_key))
}

/// Short form for display (first 16 hex chars).
pub fn short_fingerprint(fp: &str) -> String {
    fp.chars().take(16).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_matches_sha256_hex_of_the_key() {
        let key = [0x42u8; 32];
        let fp = fingerprint_of(&key);
        assert_eq!(
            fp,
            "425ed4e4a36b30ea21b90e21c712c649e8214c29b7eaf68089d1039c6e55384c"
        );
        assert_eq!(short_fingerprint(&fp), "425ed4e4a36b30ea");
        assert_eq!(fp.len(), 64);
    }

    #[test]
    fn short_form_is_the_first_sixteen_hex_chars() {
        let fp = "abcdef0123456789ff".to_string();
        assert_eq!(short_fingerprint(&fp), "abcdef0123456789");
    }
}
