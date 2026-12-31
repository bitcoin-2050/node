//! Signatures nobody made, as long as real ones: they tell what a transaction will weigh once
//! signed.

use bitcoin2050_script::{
    ScriptError, SignatureChecker, SignatureVersion, TaprootSpendData, X_ONLY_PUBLIC_KEY_BYTES,
};

/// The byte that opens a DER sequence, and the one that opens an integer in it.
const DER_SEQUENCE: u8 = 0x30;
const DER_INTEGER: u8 = 0x02;
/// The bytes of each of the two integers of a signature whose first bits are zero.
const INTEGER_BYTES: u8 = 32;
/// The two integers, each behind its kind and its length.
const SEQUENCE_BYTES: u8 = 2 * (INTEGER_BYTES + 2);
/// `SIGHASH_ALL`, which ends an ordinary signature.
const SIGHASH_ALL_BYTE: u8 = 0x01;
/// A BIP340 signature with the default hash type.
const SCHNORR_SIGNATURE_BYTES: usize = 64;

/// An ECDSA signature as the rules write one, of the usual length.
pub(crate) fn ecdsa_placeholder() -> Vec<u8> {
    let mut signature = vec![DER_SEQUENCE, SEQUENCE_BYTES];
    for _integer in 0..2 {
        signature.extend_from_slice(&[DER_INTEGER, INTEGER_BYTES, 1]);
        signature.resize(signature.len() + usize::from(INTEGER_BYTES) - 1, 0);
    }
    signature.push(SIGHASH_ALL_BYTE);
    signature
}

/// A Schnorr signature of the usual length.
pub(super) fn schnorr_placeholder() -> Vec<u8> {
    vec![0; SCHNORR_SIGNATURE_BYTES]
}

/// Takes any signature that is there for a good one, and every lock for open.
pub(crate) struct PlaceholderChecker;

impl SignatureChecker for PlaceholderChecker {
    fn is_valid_ecdsa_signature(
        &self,
        signature: &[u8],
        _public_key: &[u8],
        _script_code: &[u8],
        _version: SignatureVersion,
    ) -> bool {
        !signature.is_empty()
    }

    fn is_lock_time_satisfied(&self, _required_lock_time: i64) -> bool {
        true
    }

    fn is_sequence_satisfied(&self, _required_sequence: i64) -> bool {
        true
    }

    fn check_schnorr_signature(
        &self,
        signature: &[u8],
        _public_key: &[u8; X_ONLY_PUBLIC_KEY_BYTES],
        _spend: &TaprootSpendData,
    ) -> Result<(), ScriptError> {
        if signature.is_empty() {
            return Err(ScriptError::SchnorrSignature);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_a_placeholder_is_written_as_a_signature_is() {
        let signature = ecdsa_placeholder();
        let (hash_type, der) = signature.split_last().unwrap();

        assert!(secp256k1::ecdsa::Signature::from_der(der).is_ok());
        assert_eq!((signature.len(), *hash_type), (71, SIGHASH_ALL_BYTE));
        assert_eq!(schnorr_placeholder().len(), 64);
    }

    #[test]
    fn breaking_no_signature_is_no_placeholder() {
        let spend = TaprootSpendData {
            annex_hash: None,
            leaf: None,
        };
        let checked = |signature: &[u8]| {
            PlaceholderChecker.check_schnorr_signature(signature, &[1; 32], &spend)
        };

        assert_eq!(checked(&[]), Err(ScriptError::SchnorrSignature));
        assert_eq!(checked(&schnorr_placeholder()), Ok(()));
        let version = SignatureVersion::WitnessV0;
        assert!(!PlaceholderChecker.is_valid_ecdsa_signature(&[], &[2; 33], &[], version));
    }
}
