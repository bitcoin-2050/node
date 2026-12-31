//! The largest weight the input of a signed transaction may have if it is signed anew: a signature
//! is sometimes a byte or two shorter than the next one will be.

use std::cell::Cell;

use bitcoin2050_primitives::{Transaction, TransactionInput, TransactionOutput};
use bitcoin2050_script::sighash::{SpentOutput, TransactionDigests};
use bitcoin2050_script::{
    InputScripts, ScriptError, SignatureChecker, SignatureVerifier, SignatureVersion,
    TaprootSpendData, TransactionSignatureChecker, VerificationFlags, X_ONLY_PUBLIC_KEY_BYTES,
    verify_script,
};

use super::selection::WEIGHT_UNITS_PER_VIRTUAL_BYTE;
use super::sizes::compact_size_bytes;

/// The largest ECDSA signature the network relays, its hash type included.
const MAX_SIGNATURE_BYTES: i64 = 72;
/// An input's outpoint and sequence.
const INPUT_FIXED_BYTES: i64 = 32 + 4 + 4;

/// The checker of a transaction, which also adds up what each valid signature lacks to be the largest.
struct MeasuringChecker<Inner> {
    inner: Inner,
    missing_weight: Cell<i64>,
}

impl<Inner: SignatureChecker> SignatureChecker for MeasuringChecker<Inner> {
    fn is_valid_ecdsa_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
        script_code: &[u8],
        version: SignatureVersion,
    ) -> bool {
        let is_valid =
            self.inner
                .is_valid_ecdsa_signature(signature, public_key, script_code, version);
        if is_valid {
            let weight_per_byte = match version {
                SignatureVersion::Legacy => WEIGHT_UNITS_PER_VIRTUAL_BYTE,
                SignatureVersion::WitnessV0 => 1,
            };
            let missing_bytes = MAX_SIGNATURE_BYTES.saturating_sub(length_of(signature));
            let missing_weight = missing_bytes.saturating_mul(weight_per_byte);
            self.missing_weight
                .set(self.missing_weight.get().saturating_add(missing_weight));
        }
        is_valid
    }

    fn is_lock_time_satisfied(&self, required_lock_time: i64) -> bool {
        self.inner.is_lock_time_satisfied(required_lock_time)
    }

    fn is_sequence_satisfied(&self, required_sequence: i64) -> bool {
        self.inner.is_sequence_satisfied(required_sequence)
    }

    fn check_schnorr_signature(
        &self,
        signature: &[u8],
        public_key: &[u8; X_ONLY_PUBLIC_KEY_BYTES],
        spend: &TaprootSpendData,
    ) -> Result<(), ScriptError> {
        self.inner
            .check_schnorr_signature(signature, public_key, spend)
    }
}

/// The weight of input `index` of `signed`, which spends `spent_outputs`, once every signature of
/// it is the largest there is.
#[must_use]
pub fn largest_weight_of(
    signed: &Transaction,
    spent_outputs: &[TransactionOutput],
    index: usize,
) -> i64 {
    let weight = weight_of(signed, index);
    weight.saturating_add(missing_signature_weight(signed, spent_outputs, index).unwrap_or(0))
}

/// The weight of the input as it is, the count of its witness elements included.
fn weight_of(signed: &Transaction, index: usize) -> i64 {
    let Some(input) = signed.inputs.get(index) else {
        return 0;
    };
    let script_sig_bytes = length_of(&input.script_sig);
    let base_bytes = INPUT_FIXED_BYTES
        .saturating_add(compact_size_bytes(script_sig_bytes))
        .saturating_add(script_sig_bytes);
    let elements = input.witness.to_items();
    let mut witness_bytes = compact_size_bytes(i64::try_from(elements.len()).unwrap_or(i64::MAX));
    for element in &elements {
        let element_bytes = length_of(element);
        witness_bytes = witness_bytes
            .saturating_add(compact_size_bytes(element_bytes))
            .saturating_add(element_bytes);
    }
    base_bytes
        .saturating_mul(WEIGHT_UNITS_PER_VIRTUAL_BYTE)
        .saturating_add(witness_bytes)
}

fn missing_signature_weight(
    signed: &Transaction,
    spent_outputs: &[TransactionOutput],
    index: usize,
) -> Option<i64> {
    let input = signed.inputs.get(index)?;
    let spent = spent_outputs.get(index)?;
    let coins: Vec<SpentOutput> = spent_outputs
        .iter()
        .map(|output| SpentOutput {
            amount_sats: u64::try_from(output.value.0).unwrap_or(0),
            script_pubkey: output.script_pubkey.to_vec(),
        })
        .collect();
    let digests = TransactionDigests::new(signed, &coins).ok()?;
    let verifier = SignatureVerifier::new();
    let checker = TransactionSignatureChecker::new(&verifier, &digests, index).ok()?;
    Some(missing_weight_under(checker, &verifier, input, spent))
}

/// What the signatures of `input`, which spends `spent`, lack to be the largest: those that `checker` finds valid.
fn missing_weight_under<Inner: SignatureChecker>(
    checker: Inner,
    verifier: &SignatureVerifier,
    input: &TransactionInput,
    spent: &TransactionOutput,
) -> i64 {
    let measuring = MeasuringChecker {
        inner: checker,
        missing_weight: Cell::new(0),
    };
    let witness = input.witness.to_items();
    let scripts = InputScripts {
        script_sig: &input.script_sig,
        script_pubkey: &spent.script_pubkey,
        witness: &witness,
    };
    // Valid or not, the signatures met are counted: the original only gives the shape.
    let verdict = verify_script(verifier, &scripts, VerificationFlags::STANDARD, &measuring);
    match verdict {
        Ok(()) | Err(_) => measuring.missing_weight.get(),
    }
}

fn length_of(bytes: &[u8]) -> i64 {
    i64::try_from(bytes.len()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{OutPoint, SerializedAmount, Txid, Witness};
    use serde_json::Value;

    use super::*;
    use crate::rpc::json::decode_hex;

    const INPUT_COUNT: usize = 4;

    /// Finds every signature valid: the transactions that these inputs come from are not known.
    struct TakesEverySignature;

    impl SignatureChecker for TakesEverySignature {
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
            _signature: &[u8],
            _public_key: &[u8; X_ONLY_PUBLIC_KEY_BYTES],
            _spend: &TaprootSpendData,
        ) -> Result<(), ScriptError> {
            Ok(())
        }
    }

    fn bytes_of(digits: &Value) -> Vec<u8> {
        decode_hex(digits.as_str().unwrap()).unwrap_or_default()
    }

    #[test]
    fn derived_every_known_input_has_its_largest_weight() {
        let json = include_str!("../../../tests/data/reference/largest_input_weights.json");
        let rows: Vec<Value> = serde_json::from_str(json).unwrap();
        assert_eq!(rows.len(), INPUT_COUNT);
        for row in rows {
            let witness = row["witness"].as_array().unwrap();
            let input = TransactionInput {
                previous_output: OutPoint {
                    txid: Txid::default(),
                    output_index: 0,
                },
                script_sig: bytes_of(&row["script_sig"]),
                sequence: u32::MAX,
                witness: Witness::from_items(witness.iter().map(bytes_of)),
            };
            let spent = TransactionOutput {
                value: SerializedAmount(0),
                script_pubkey: bytes_of(&row["spent_script"]).into(),
            };
            let verifier = SignatureVerifier::new();
            let missing = missing_weight_under(TakesEverySignature, &verifier, &input, &spent);
            let signed = Transaction {
                version: 2,
                inputs: vec![input],
                outputs: Vec::new(),
                lock_time: 0,
            };
            assert_eq!(
                weight_of(&signed, 0) + missing,
                row["largest_weight"].as_i64().unwrap()
            );
        }
    }
}
