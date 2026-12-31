//! What a device added to a payment: whether its signatures cover all of it.

use std::cell::RefCell;
use std::collections::BTreeSet;

use bitcoin2050_primitives::TransactionOutput;
use bitcoin2050_script::{
    InputScripts, ScriptError, SignatureChecker, SignatureVerifier, SignatureVersion,
    TaprootSpendData, VerificationFlags, X_ONLY_PUBLIC_KEY_BYTES, verify_script,
};

use super::sign::{DEFAULT_SCHNORR_BYTES, SIGHASH_ALL, SIGHASH_DEFAULT};
use super::{Psbt, PsbtInput};
use crate::script_signing::placeholder::PlaceholderChecker;

/// A signature, and the hash type that says what it covers.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct TypedSignature {
    bytes: Vec<u8>,
    hash_type: i32,
}

impl TypedSignature {
    fn ecdsa(bytes: &[u8]) -> TypedSignature {
        TypedSignature {
            bytes: bytes.to_vec(),
            hash_type: bytes.last().copied().map_or(SIGHASH_DEFAULT, i32::from),
        }
    }

    fn schnorr(bytes: &[u8]) -> TypedSignature {
        let says_its_type = bytes.len() > DEFAULT_SCHNORR_BYTES;
        let last = bytes.last().filter(|_| says_its_type);
        TypedSignature {
            bytes: bytes.to_vec(),
            hash_type: last.copied().map_or(SIGHASH_DEFAULT, i32::from),
        }
    }
}

/// Whether every signature that `signed` adds to `described`, the PSBT that was given to sign, covers the whole payment, or is of the type `asked`:
/// with any other, whoever sees the payment could change what it pays, or add a coin to it, which changes its txid. Those that others made before are theirs.
pub(crate) fn covers_the_payment(signed: &Psbt, described: &Psbt, asked: Option<i32>) -> bool {
    let covers_it = |signature: &TypedSignature| {
        [SIGHASH_DEFAULT, SIGHASH_ALL].contains(&signature.hash_type)
            || asked == Some(signature.hash_type)
    };
    let mut inputs = signed.inputs.iter().zip(&described.inputs);
    inputs.all(|(input, before)| {
        let coin = before.spent_output().or_else(|| input.spent_output());
        let made_before = signatures_of(before, coin);
        let made_now = signatures_of(input, coin);
        made_now.difference(&made_before).all(covers_it)
    })
}

/// The signatures of `input`, which spends `coin`: those in its final scripts and those beside them.
fn signatures_of(input: &PsbtInput, coin: Option<&TransactionOutput>) -> BTreeSet<TypedSignature> {
    let mut signatures = BTreeSet::new();
    for (_, signature) in input.partial_signatures.values() {
        signatures.insert(TypedSignature::ecdsa(signature));
    }
    for signature in input.taproot_script_signatures.values() {
        signatures.insert(TypedSignature::schnorr(signature));
    }
    if !input.taproot_key_signature.is_empty() {
        signatures.insert(TypedSignature::schnorr(&input.taproot_key_signature));
    }
    if let Some(coin) = coin.filter(|_| input.is_final()) {
        signatures.extend(signatures_checked_by_the_scripts_of(input, coin));
    }
    signatures
}

/// The signatures that the final scripts of `input` have checked when they spend `coin`. A key, a proof or any other data may look like one: only the
/// scripts tell. Scripts that fail spend nothing, and such a payment is never sent: what they had checked until then is given all the same.
fn signatures_checked_by_the_scripts_of(
    input: &PsbtInput,
    coin: &TransactionOutput,
) -> BTreeSet<TypedSignature> {
    let scripts = InputScripts {
        script_sig: &input.final_script_sig,
        script_pubkey: &coin.script_pubkey,
        witness: &input.final_witness,
    };
    let (verifier, checked) = (SignatureVerifier::new(), CheckedSignatures::default());
    match verify_script(&verifier, &scripts, VerificationFlags::STANDARD, &checked) {
        Ok(()) | Err(_) => checked.kept.into_inner(),
    }
}

/// Keeps every signature that a script checks, and takes it for a good one. A script that spends its coin has no other (BIP146, BIP342), so it goes here by
/// the same way.
#[derive(Default)]
struct CheckedSignatures {
    kept: RefCell<BTreeSet<TypedSignature>>,
}

impl SignatureChecker for CheckedSignatures {
    fn is_valid_ecdsa_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
        script_code: &[u8],
        version: SignatureVersion,
    ) -> bool {
        let is_there = PlaceholderChecker.is_valid_ecdsa_signature(
            signature,
            public_key,
            script_code,
            version,
        );
        if is_there {
            let signature = TypedSignature::ecdsa(signature);
            self.kept.borrow_mut().insert(signature);
        }
        is_there
    }

    fn is_lock_time_satisfied(&self, required_lock_time: i64) -> bool {
        PlaceholderChecker.is_lock_time_satisfied(required_lock_time)
    }

    fn is_sequence_satisfied(&self, required_sequence: i64) -> bool {
        PlaceholderChecker.is_sequence_satisfied(required_sequence)
    }

    fn check_schnorr_signature(
        &self,
        signature: &[u8],
        public_key: &[u8; X_ONLY_PUBLIC_KEY_BYTES],
        spend: &TaprootSpendData,
    ) -> Result<(), ScriptError> {
        PlaceholderChecker.check_schnorr_signature(signature, public_key, spend)?;
        let signature = TypedSignature::schnorr(signature);
        self.kept.borrow_mut().insert(signature);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{
        Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, Txid, Witness,
    };

    use super::*;
    use crate::psbt::PsbtVersion;
    use crate::script_signing::placeholder::ecdsa_placeholder;
    use crate::wallet::descriptor::taproot::build_output;
    use crate::wallet::hashes::sha256;
    use crate::wallet::script::{OP_CHECKSIG, pay_to_taproot, push_data};
    use crate::wallet::spend::taproot_signing::control_block;

    const OP_0: u8 = 0x00;
    const OP_DROP: u8 = 0x75;
    const ANNEX: [u8; 3] = [0x50, 1, 2];
    const SIGHASH_NONE_BYTE: u8 = 2;
    /// The bytes that make a leaf as long as a signature that says its type.
    const PADDING_BYTES: usize = 29;
    /// A key on the curve.
    const KEY: [u8; 32] = [
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
        0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8,
        0x17, 0x98,
    ];

    /// A payment of one coin at `script_pubkey`, and the same once a device finished it with `witness`.
    fn finished(script_pubkey: Vec<u8>, witness: Vec<Vec<u8>>) -> (Psbt, Psbt) {
        let transaction = Transaction {
            version: 2,
            inputs: vec![TransactionInput {
                previous_output: OutPoint {
                    txid: Txid::from_hash(Hash256::from_bytes([1; 32])),
                    output_index: 0,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness: Witness::default(),
            }],
            outputs: vec![TransactionOutput {
                value: SerializedAmount(90_000),
                script_pubkey: pay_to_taproot(&KEY).into(),
            }],
            lock_time: 0,
        };
        let mut asked = Psbt::from_transaction(&transaction, PsbtVersion::Two);
        asked.inputs[0].witness_utxo = Some(TransactionOutput {
            value: SerializedAmount(100_000),
            script_pubkey: script_pubkey.into(),
        });
        let mut signed = asked.clone();
        signed.inputs[0].final_witness = witness;
        (asked, signed)
    }

    /// `KEY` signs, below one more element of the stack, or below none.
    fn leaf_of(data: Option<&Vec<u8>>, padding_bytes: usize) -> Vec<u8> {
        let mut script = Vec::new();
        if data.is_some() {
            script.push(OP_DROP);
        }
        if padding_bytes > 0 {
            push_data(&mut script, &vec![7; padding_bytes]);
            script.push(OP_DROP);
        }
        push_data(&mut script, &KEY);
        script.push(OP_CHECKSIG);
        script
    }

    /// The payments that a leaf signed by `signature` finishes: trees of one to three leaves, with an annex and without, with data as long as a signature that
    /// says its type and without, and a leaf of that length too.
    fn spends_by_a_leaf(signature: &[u8]) -> Vec<(String, Psbt, Psbt)> {
        let trees: [&[u8]; 3] = [&[0], &[1, 1], &[1, 2, 2]];
        let mut spends = Vec::new();
        for depths in trees {
            for annex in [None, Some(ANNEX.to_vec())] {
                for data in [None, Some(vec![SIGHASH_NONE_BYTE; 65])] {
                    for padding_bytes in [0, PADDING_BYTES] {
                        let script = leaf_of(data.as_ref(), padding_bytes);
                        let leaves = depths.iter().map(|depth| (*depth, script.clone()));
                        let tree = build_output(&KEY, &leaves.collect::<Vec<_>>()).unwrap();
                        let leaf = tree.leaves.last().unwrap();
                        let mut witness = vec![signature.to_vec()];
                        witness.extend(data.clone());
                        witness.extend([script, control_block(&tree, leaf)]);
                        witness.extend(annex.clone());
                        let name = format!("{depths:?} {annex:?} {data:?} {padding_bytes}");
                        let (asked, signed) = finished(pay_to_taproot(&tree.output_key), witness);
                        spends.push((name, asked, signed));
                    }
                }
            }
        }
        spends
    }

    /// The proof of a leaf ends by any byte, and is as long as a signature when the tree has two leaves.
    #[test]
    fn passing_a_payment_finished_by_a_leaf_is_covered_whatever_its_witness_holds() {
        for signature in [vec![9; 64], [vec![9; 64], vec![1]].concat()] {
            for (name, asked, signed) in spends_by_a_leaf(&signature) {
                let coin = asked.inputs[0].spent_output().unwrap();
                let found = signatures_checked_by_the_scripts_of(&signed.inputs[0], coin);

                assert_eq!(
                    found,
                    [TypedSignature::schnorr(&signature)].into(),
                    "{name}"
                );
                assert!(covers_the_payment(&signed, &asked, None), "{name}");
            }
        }
    }

    #[test]
    fn breaking_a_leaf_signed_without_the_outputs_does_not_cover_the_payment() {
        let signature = [vec![9; 64], vec![SIGHASH_NONE_BYTE]].concat();
        for (name, asked, signed) in spends_by_a_leaf(&signature) {
            assert!(!covers_the_payment(&signed, &asked, None), "{name}");
            let as_asked = Some(i32::from(SIGHASH_NONE_BYTE));
            assert!(covers_the_payment(&signed, &asked, as_asked), "{name}");
        }
    }

    /// Data of the form of a signature, that no key checks, is no signature; what a key checks is one.
    #[test]
    fn inverse_what_a_script_drops_is_no_signature_and_what_it_checks_is_one() {
        let covers_all = ecdsa_placeholder();
        let mut covers_nothing = ecdsa_placeholder();
        *covers_nothing.last_mut().unwrap() = SIGHASH_NONE_BYTE;
        let mut script = vec![OP_DROP];
        push_data(&mut script, &[&[2][..], &KEY].concat());
        script.push(OP_CHECKSIG);
        let mut script_pubkey = vec![OP_0];
        push_data(&mut script_pubkey, &sha256(&script));

        for (checked, dropped, is_covered) in [
            (&covers_all, &covers_nothing, true),
            (&covers_nothing, &covers_all, false),
        ] {
            let witness = vec![checked.clone(), dropped.clone(), script.clone()];
            let (asked, signed) = finished(script_pubkey.clone(), witness);

            assert_eq!(covers_the_payment(&signed, &asked, None), is_covered);
        }
    }

    /// In a payment made by several, each says what his own signature covers: the device may leave that of another where it was, or finish the scripts with it.
    #[test]
    fn neutral_what_another_signed_before_is_not_held_against_the_device() {
        let of_another = [vec![9; 64], vec![SIGHASH_NONE_BYTE]].concat();
        let of_the_device = [vec![8; 64], vec![SIGHASH_NONE_BYTE]].concat();
        let (_, mut asked, finished_before) = spends_by_a_leaf(&of_another).remove(0);
        let (_, _, finished_by_the_device) = spends_by_a_leaf(&of_the_device).remove(0);
        assert!(covers_the_payment(&finished_before, &finished_before, None));

        let of_the_leaf = (KEY, [0; 32]);
        asked.inputs[0]
            .taproot_script_signatures
            .insert(of_the_leaf, of_another);

        assert!(covers_the_payment(&finished_before, &asked, None));
        assert!(!covers_the_payment(&finished_by_the_device, &asked, None));
    }
}
