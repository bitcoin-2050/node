//! A text signed with the key of a legacy address, and the check that the owner of an address signed
//! it: the signature lets anyone compute the public key, whose hash is the address.

mod signer;

use bitcoin2050_primitives::address::Destination;
use secp256k1::Message;

use signer::Candidate;

use crate::wallet::hashes::double_sha256;
use crate::wallet::keys::{KeyId, PrivateKey, PublicKey};
use crate::wallet::serialize::write_var_bytes;

/// What comes before every text signed, so that nobody signs a transaction for a text.
const MESSAGE_PREFIX: &[u8] = b"Bitcoin Signed Message:\n";
/// The first byte of a signature: this, plus which key made it, plus [`COMPRESSED_KEY_FLAG`].
const HEADER_BASE: u8 = 27;
/// The part of the first byte that says the key is written compressed.
const COMPRESSED_KEY_FLAG: u8 = 4;
/// A signature's first byte, then its two numbers.
const SIGNATURE_BYTES: usize = 65;

/// Whether the owner of the address signed the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Signed,
    NotSigned,
}

/// What is signed for `text`.
fn digest_of(text: &str) -> Message {
    let mut prefixed = Vec::new();
    write_var_bytes(&mut prefixed, MESSAGE_PREFIX);
    write_var_bytes(&mut prefixed, text.as_bytes());
    Message::from_digest(double_sha256(&prefixed))
}

/// The signature of `text` by `key`, the key whose hash is `key_hash`; `None` when the owner of that hash did not make it. A signature made while a bit
/// of the memory was wrong may tell something of the private key: nobody gets it.
pub(crate) fn signature_for(key_hash: &KeyId, key: &PrivateKey, text: &str) -> Option<Vec<u8>> {
    let signature = sign(key, text);
    (verify(key_hash, &signature, text) == Verdict::Signed).then_some(signature)
}

/// The signature of `text` by `key`, 65 bytes, which nobody checked.
fn sign(key: &PrivateKey, text: &str) -> Vec<u8> {
    let (candidate, numbers) = signer::sign(digest_of(text), key.secret());
    let compressed_flag = if key.is_compressed() {
        COMPRESSED_KEY_FLAG
    } else {
        0
    };
    let mut bytes = Vec::with_capacity(SIGNATURE_BYTES);
    bytes.push(HEADER_BASE + candidate.number() + compressed_flag);
    bytes.extend_from_slice(&numbers);
    bytes
}

/// The hash of the key `address` pays to: only such an address signs a text.
pub(crate) fn key_hash_of(address: &Destination) -> Option<KeyId> {
    match address {
        Destination::PublicKeyHash(key_hash) => Some(KeyId(*key_hash)),
        Destination::ScriptHash(_)
        | Destination::WitnessV0KeyHash(_)
        | Destination::WitnessV0ScriptHash(_)
        | Destination::WitnessV1Taproot(_)
        | Destination::Anchor
        | Destination::WitnessUnknown(_) => None,
    }
}

/// Whether `signature` is that of `text` by the key of `key_hash`. A signature that no key could
/// have made is one its owner did not make.
pub(crate) fn verify(key_hash: &KeyId, signature: &[u8], text: &str) -> Verdict {
    match signer_of(signature, text) {
        Some(public_key) if public_key.key_id() == *key_hash => Verdict::Signed,
        Some(_) | None => Verdict::NotSigned,
    }
}

/// The public key whose private key made `signature` over `text`.
fn signer_of(signature: &[u8], text: &str) -> Option<PublicKey> {
    let signature: &[u8; SIGNATURE_BYTES] = signature.try_into().ok()?;
    let (header, numbers) = signature.split_first()?;
    let flags = header.wrapping_sub(HEADER_BASE);
    let numbers = numbers.first_chunk()?;
    let key = signer::signer_of(numbers, Candidate::from_flags(flags), digest_of(text))?;
    if flags & COMPRESSED_KEY_FLAG != 0 {
        return Some(PublicKey::compressed(key));
    }
    PublicKey::from_slice(&key.serialize_uncompressed())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "the car is sold";

    fn key(is_compressed: bool) -> PrivateKey {
        PrivateKey::from_bytes(&[7; 32], is_compressed).unwrap()
    }

    #[test]
    fn passing_a_text_signed_by_an_address_verifies_for_both_forms_of_its_key() {
        for is_compressed in [true, false] {
            let key = key(is_compressed);
            let signature = sign(&key, TEXT);

            assert_eq!(signature.len(), SIGNATURE_BYTES);
            assert_eq!(
                verify(&key.public_key().key_id(), &signature, TEXT),
                Verdict::Signed
            );
        }
    }

    #[test]
    fn breaking_another_text_key_or_signature_is_not_signed() {
        let signature = sign(&key(true), TEXT);
        let owner = key(true).public_key().key_id();
        let other = key(false).public_key().key_id();
        let mut damaged = signature.clone();
        damaged[40] ^= 1;

        for (key_hash, given, text) in [
            (owner, signature.as_slice(), "the car is not sold"),
            (other, &signature, TEXT),
            (owner, &damaged, TEXT),
            (owner, &signature[1..], TEXT),
            (owner, &[], TEXT),
            (owner, &[0; SIGNATURE_BYTES], TEXT),
        ] {
            assert_eq!(verify(&key_hash, given, text), Verdict::NotSigned);
        }
    }

    /// The key that signs is not the one of the address, as when a bit of it changed in the memory.
    #[test]
    fn breaking_a_signature_that_the_address_did_not_make_is_given_to_nobody() {
        let (signer, other) = (key(true), key(false));
        let key_hash = signer.public_key().key_id();

        let given = signature_for(&key_hash, &signer, TEXT);

        assert_eq!(given, Some(sign(&signer, TEXT)));
        assert_eq!(signature_for(&key_hash, &other, TEXT), None);
    }

    #[test]
    fn neutral_only_an_address_of_a_key_hash_signs() {
        assert_eq!(
            key_hash_of(&Destination::PublicKeyHash([1; 20])),
            Some(KeyId([1; 20]))
        );
        assert_eq!(key_hash_of(&Destination::WitnessV0KeyHash([1; 20])), None);
        assert_eq!(key_hash_of(&Destination::WitnessV1Taproot([1; 32])), None);
    }

    #[test]
    fn inverse_the_key_is_found_back_from_its_signature() {
        let signature = sign(&key(true), TEXT);

        assert_eq!(signer_of(&signature, TEXT), Some(key(true).public_key()));
    }

    #[test]
    fn derived_the_same_text_and_key_give_the_same_signature() {
        assert_eq!(sign(&key(true), TEXT), sign(&key(true), TEXT));
        assert_ne!(sign(&key(true), TEXT), sign(&key(false), TEXT));
    }
}
