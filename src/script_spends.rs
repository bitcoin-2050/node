//! What an input tells of the script it spends, without the output it takes: the key or the script it
//! had to show.

use bitcoin2050_primitives::TransactionInput;

use crate::script_forms::{
    OutputForm, classify_output, is_push_only, pushes_before_a_failure, witness_program,
};
use crate::wallet::hashes::{hash160, sha256};

/// Where the hash starts in a script that pays to the hash of a key, and of a script.
const KEY_HASH_OFFSET_BYTES: usize = 3;
const SCRIPT_HASH_OFFSET_BYTES: usize = 2;
const HASH160_BYTES: usize = 20;
/// The items that a spend from the hash of a key has in its witness: a signature and the key.
const KEY_SPEND_ITEMS: usize = 2;

/// Whether an input spends an output of a script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendsIt {
    /// It shows the key or the script whose hash the script has.
    Surely,
    /// It shows another one, or spends another form of script.
    Never,
    /// It shows nothing that says so: the output it takes does.
    Perhaps,
}

/// Whether `input` spends an output of `script_pubkey`.
#[must_use]
pub fn spends_it(script_pubkey: &[u8], input: &TransactionInput) -> SpendsIt {
    let is_shown = match classify_output(script_pubkey) {
        // A script that does more than push may leave the key or the script on top from wherever it pushed it.
        OutputForm::PayToPublicKeyHash | OutputForm::PayToScriptHash
            if !is_push_only(&input.script_sig) =>
        {
            return perhaps_if(input.witness.is_empty());
        }
        OutputForm::PayToPublicKeyHash => {
            shows_hash_in_script(input, hash_at(script_pubkey, KEY_HASH_OFFSET_BYTES))
        }
        OutputForm::PayToScriptHash => {
            shows_hash_in_script(input, hash_at(script_pubkey, SCRIPT_HASH_OFFSET_BYTES))
        }
        OutputForm::WitnessKeyHash => shows_witness_key(input, script_pubkey),
        OutputForm::WitnessScriptHash => shows_witness_script(input, script_pubkey),
        OutputForm::Taproot | OutputForm::WitnessUnknown | OutputForm::PayToAnchor => {
            return perhaps_if(input.script_sig.is_empty());
        }
        OutputForm::PayToPublicKey | OutputForm::Multisig { .. } | OutputForm::NonStandard => {
            return perhaps_if(input.witness.is_empty());
        }
        // Nobody can spend it.
        OutputForm::NullData => false,
    };
    if is_shown {
        SpendsIt::Surely
    } else {
        SpendsIt::Never
    }
}

fn perhaps_if(is_possible: bool) -> SpendsIt {
    if is_possible {
        SpendsIt::Perhaps
    } else {
        SpendsIt::Never
    }
}

fn hash_at(script_pubkey: &[u8], offset_bytes: usize) -> &[u8] {
    let end = offset_bytes.saturating_add(HASH160_BYTES);
    script_pubkey.get(offset_bytes..end).unwrap_or_default()
}

/// Whether the last value the script of `input` pushes, the key or the script itself, has `hash`.
fn shows_hash_in_script(input: &TransactionInput, hash: &[u8]) -> bool {
    let pushes = pushes_before_a_failure(&input.script_sig);
    pushes.last().is_some_and(|shown| hash160(shown) == hash)
}

fn program_of(script_pubkey: &[u8]) -> &[u8] {
    witness_program(script_pubkey).map_or(&[], |witness| witness.program)
}

fn shows_witness_key(input: &TransactionInput, script_pubkey: &[u8]) -> bool {
    let has_its_form = input.script_sig.is_empty() && input.witness.item_count() == KEY_SPEND_ITEMS;
    let key = input.witness.items().last();
    has_its_form && key.is_some_and(|key| hash160(key) == program_of(script_pubkey))
}

fn shows_witness_script(input: &TransactionInput, script_pubkey: &[u8]) -> bool {
    let shown = input.witness.items().last();
    input.script_sig.is_empty()
        && shown.is_some_and(|shown| sha256(shown) == program_of(script_pubkey))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is the test failure")]
mod tests {
    use bitcoin2050_primitives::{OutPoint, Txid, Witness};

    use super::*;

    const KEY: [u8; 33] = [2; 33];
    const SIGNATURE: [u8; 71] = [0x30; 71];

    fn input_of(script_sig: Vec<u8>, witness: Vec<Vec<u8>>) -> TransactionInput {
        TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(bitcoin2050_primitives::Hash256::ZERO),
                output_index: 0,
            },
            script_sig,
            sequence: 0,
            witness: Witness::from_items(witness),
        }
    }

    fn pushes(values: &[&[u8]]) -> Vec<u8> {
        let mut script = Vec::new();
        for value in values {
            script.push(u8::try_from(value.len()).unwrap());
            script.extend_from_slice(value);
        }
        script
    }

    fn pay_to_key_hash(key: &[u8]) -> Vec<u8> {
        [&[0x76, 0xa9, 20][..], &hash160(key), &[0x88, 0xac]].concat()
    }

    fn pay_to_script_hash(script: &[u8]) -> Vec<u8> {
        [&[0xa9, 20][..], &hash160(script), &[0x87]].concat()
    }

    fn taproot() -> Vec<u8> {
        [&[0x51, 32][..], &[7; 32]].concat()
    }

    /// Each form whose input shows a key or a script.
    fn shown_spends() -> Vec<(Vec<u8>, TransactionInput)> {
        let script = vec![0x51; 30];
        vec![
            (
                pay_to_key_hash(&KEY),
                input_of(pushes(&[&SIGNATURE, &KEY]), Vec::new()),
            ),
            (
                pay_to_script_hash(&script),
                input_of(pushes(&[&SIGNATURE, &script]), Vec::new()),
            ),
            (
                [&[0, 20][..], &hash160(&KEY)].concat(),
                input_of(Vec::new(), vec![SIGNATURE.to_vec(), KEY.to_vec()]),
            ),
            (
                [&[0, 32][..], &sha256(&script)].concat(),
                input_of(Vec::new(), vec![SIGNATURE.to_vec(), script]),
            ),
        ]
    }

    #[test]
    fn passing_the_key_or_the_script_shown_tells_what_is_spent() {
        for (script_pubkey, input) in shown_spends() {
            assert_eq!(spends_it(&script_pubkey, &input), SpendsIt::Surely);
        }
    }

    /// The key, the signature, then a swap: wallets never do it, and the rules of the chain take it. The last value pushed is
    /// the signature: only the output it takes says whose key it was.
    #[test]
    fn breaking_a_key_that_the_script_moves_is_not_told_to_be_another() {
        const OP_SWAP: u8 = 0x7c;
        let mut moved = pushes(&[&KEY, &SIGNATURE]);
        moved.push(OP_SWAP);
        let input = input_of(moved, Vec::new());

        for script_pubkey in [pay_to_key_hash(&KEY), pay_to_script_hash(&KEY)] {
            assert_eq!(spends_it(&script_pubkey, &input), SpendsIt::Perhaps);
        }
        let taken_by_a_witness = [&[0, 20][..], &hash160(&KEY)].concat();
        assert_eq!(spends_it(&taken_by_a_witness, &input), SpendsIt::Never);
    }

    #[test]
    fn breaking_another_key_or_script_spends_something_else() {
        let spends = shown_spends();
        for (index, (script_pubkey, _own)) in spends.iter().enumerate() {
            for (other_index, (_other, input)) in spends.iter().enumerate() {
                if index != other_index {
                    assert_eq!(spends_it(script_pubkey, input), SpendsIt::Never);
                }
            }
        }
    }

    #[test]
    fn neutral_a_spend_that_shows_no_script_is_not_decided() {
        let by_key = input_of(Vec::new(), vec![vec![1; 64]]);
        assert_eq!(spends_it(&taproot(), &by_key), SpendsIt::Perhaps);
        let pay_to_key = [&[33][..], &KEY, &[0xac]].concat();
        let old = input_of(pushes(&[&SIGNATURE]), Vec::new());
        assert_eq!(spends_it(&pay_to_key, &old), SpendsIt::Perhaps);
    }

    #[test]
    fn inverse_an_old_input_never_spends_taproot_nor_a_new_one_an_old_script() {
        let old = input_of(pushes(&[&SIGNATURE]), Vec::new());
        assert_eq!(spends_it(&taproot(), &old), SpendsIt::Never);
        let pay_to_key = [&[33][..], &KEY, &[0xac]].concat();
        let by_key = input_of(Vec::new(), vec![vec![1; 64]]);
        assert_eq!(spends_it(&pay_to_key, &by_key), SpendsIt::Never);
    }

    #[test]
    fn derived_a_wrapped_witness_spend_is_not_one_of_the_witness_script_itself() {
        let program = [&[0, 20][..], &hash160(&KEY)].concat();
        let wrapped = input_of(pushes(&[&program]), vec![SIGNATURE.to_vec(), KEY.to_vec()]);
        assert_eq!(spends_it(&program, &wrapped), SpendsIt::Never);
        let outside = pay_to_script_hash(&program);
        assert_eq!(spends_it(&outside, &wrapped), SpendsIt::Surely);
    }
}
