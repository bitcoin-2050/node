//! The hashes the wallet needs.

use bitcoin2050_primitives::Sha256;
pub use bitcoin2050_primitives::ripemd160;
use hmac::{KeyInit, Mac};
use sha2::{Digest, Sha512};

/// Bytes of a SHA-256 digest.
pub const SHA256_BYTES: usize = 32;
/// Bytes of a HASH160 digest (RIPEMD-160 of SHA-256).
pub const HASH160_BYTES: usize = 20;
/// Bytes of a SHA-512 digest.
pub const SHA512_BYTES: usize = 64;

/// SHA-256 of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; SHA256_BYTES] {
    Sha256::digest(data)
}

/// SHA-256 of SHA-256 of `data`.
#[must_use]
pub fn double_sha256(data: &[u8]) -> [u8; SHA256_BYTES] {
    let first_pass = sha256(data);
    sha256(&first_pass)
}

/// RIPEMD-160 of SHA-256 of `data`: key IDs and script hashes.
#[must_use]
pub fn hash160(data: &[u8]) -> [u8; HASH160_BYTES] {
    let first_pass = sha256(data);
    ripemd160(&first_pass)
}

/// SHA-512 of `data`.
#[must_use]
pub fn sha512(data: &[u8]) -> [u8; SHA512_BYTES] {
    let mut hasher = Sha512::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// HMAC-SHA512 of `data` under `key` (BIP32's `I = HMAC-SHA512(Key, Data)`).
#[must_use]
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; SHA512_BYTES] {
    // HMAC accepts a key of any length (RFC 2104): the constructor cannot refuse one.
    let Ok(mut mac) = hmac::Hmac::<Sha512>::new_from_slice(key) else {
        return [0; SHA512_BYTES];
    };
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// BIP340's tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || parts...)`.
#[must_use]
pub fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; SHA256_BYTES] {
    let tag_hash = sha256(tag.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(&tag_hash);
    hasher.update(&tag_hash);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        crate::wallet::descriptor::display::hex_of(bytes)
    }

    #[test]
    fn passing_hash160_of_the_empty_string_is_the_known_value() {
        // RIPEMD-160(SHA-256("")), a value every Bitcoin library publishes.
        assert_eq!(
            hex(&hash160(b"")),
            "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb"
        );
    }

    #[test]
    fn breaking_hmac_sha512_differs_when_the_key_differs() {
        let with_seed_key = hmac_sha512(b"Bitcoin seed", b"data");
        let with_other_key = hmac_sha512(b"Bitcoin seee", b"data");
        assert_ne!(with_seed_key, with_other_key);
    }

    #[test]
    fn neutral_double_sha256_is_sha256_twice() {
        assert_eq!(double_sha256(b"abc"), sha256(&sha256(b"abc")));
    }

    #[test]
    fn inverse_hmac_sha512_matches_rfc_4231_case_2() {
        // RFC 4231, test case 2: key "Jefe", data "what do ya want for nothing?".
        let mac = hmac_sha512(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex(&mac),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        );
    }

    #[test]
    fn derived_tagged_hash_matches_sha512_free_definition() {
        let tag_hash = sha256(b"TapTweak");
        let mut joined = tag_hash.to_vec();
        joined.extend_from_slice(&tag_hash);
        joined.extend_from_slice(b"key");
        assert_eq!(tagged_hash("TapTweak", &[b"key"]), sha256(&joined));
        assert_eq!(sha512(b"").len(), SHA512_BYTES);
    }
}
