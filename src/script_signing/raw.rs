//! A whole transaction signed from keys, scripts and the coins it spends: each input as far as they
//! go, and what stops the others.

use std::collections::BTreeMap;

use bitcoin2050_primitives::{OutPoint, Transaction, TransactionOutput, Witness};
use bitcoin2050_script::sighash::{SpentOutput, TransactionDigests};
use bitcoin2050_script::{
    InputScripts, ScriptError, SignatureVerifier, TransactionSignatureChecker, VerificationFlags,
    verify_script,
};

use super::Keystore;
use super::data::{SignatureData, data_from_transaction};
use super::produce::{Creator, SignatureSource, produce_signature};
use super::taproot::TaprootSigning;
use crate::rpc::amount::MAX_MONEY_SATS;
use crate::rpc::script_display::{OutputType, solve};

/// `SIGHASH_SINGLE`: the output at the input's own position alone.
const SIGHASH_SINGLE: i32 = 0x03;
/// `SIGHASH_ANYONECANPAY`, which adds to a hash type.
const SIGHASH_ANYONECANPAY: i32 = 0x80;

/// The coins known among those a transaction spends.
pub(crate) type SpentCoins = BTreeMap<OutPoint, TransactionOutput>;

/// Why an input does not spend its coin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InputProblem {
    /// Its coin is unknown, or spent.
    CoinUnknown,
    /// Its signature covers an amount that nobody gave.
    AmountUnknown,
    /// Its scripts fail.
    Script(ScriptError),
}

/// The transaction's hashes could not be computed: it does not have a coin for each input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NotHashable;

/// How a transaction is signed.
pub(crate) struct RawSigner<'sign> {
    pub(crate) keystore: &'sign Keystore,
    /// A coin whose amount is unknown holds every bitcoin there is.
    pub(crate) coins: &'sign SpentCoins,
    pub(crate) hash_type: i32,
    /// The randomness of the taproot signatures (BIP340).
    pub(crate) auxiliary: [u8; 32],
}

impl RawSigner<'_> {
    /// Signs `transaction`; gives what is wrong with each input that does not spend its coin.
    ///
    /// # Errors
    ///
    /// [`NotHashable`]: nothing is signed.
    pub(crate) fn sign(
        &self,
        transaction: &mut Transaction,
    ) -> Result<BTreeMap<usize, InputProblem>, NotHashable> {
        let spent_outputs = spent_outputs_of(transaction, self.coins);
        let digests =
            TransactionDigests::new(transaction, &spent_outputs).map_err(|_| NotHashable)?;
        let has_every_coin = transaction
            .inputs
            .iter()
            .all(|input| self.coins.contains_key(&input.previous_output));
        let mut problems = BTreeMap::new();
        let mut signed = Vec::with_capacity(transaction.inputs.len());
        for (index, input) in transaction.inputs.iter().enumerate() {
            let Some(coin) = self.coins.get(&input.previous_output) else {
                problems.insert(index, InputProblem::CoinUnknown);
                signed.push(None);
                continue;
            };
            let data = self.sign_input(&digests, index, coin, has_every_coin);
            if let Some(problem) = problem_of(&digests, index, coin, &data, has_every_coin) {
                problems.insert(index, problem);
            }
            signed.push(Some(data));
        }
        for (input, data) in transaction.inputs.iter_mut().zip(signed) {
            if let Some(data) = data {
                input.script_sig = data.script_sig;
                input.witness = Witness::from_items(data.witness);
            }
        }
        Ok(problems)
    }

    fn sign_input(
        &self,
        digests: &TransactionDigests<'_>,
        index: usize,
        coin: &TransactionOutput,
        has_every_coin: bool,
    ) -> SignatureData {
        let mut data = data_from_transaction(digests, index, &coin.script_pubkey);
        let signs_one_output = self.hash_type & !SIGHASH_ANYONECANPAY == SIGHASH_SINGLE;
        let has_its_output = index < digests.transaction().outputs.len();
        if signs_one_output && !has_its_output {
            return data;
        }
        let taproot = if has_every_coin {
            TaprootSigning::Signed {
                auxiliary: self.auxiliary,
            }
        } else {
            TaprootSigning::Described
        };
        let creator = Creator {
            digests,
            input_index: index,
            hash_type: self.hash_type,
            keystore: self.keystore,
            taproot,
            source: SignatureSource::PrivateKeys,
        };
        produce_signature(&creator, &coin.script_pubkey, &mut data);
        data
    }
}

/// The coins in the order of the inputs; an unknown one is empty.
pub(crate) fn spent_outputs_of(transaction: &Transaction, coins: &SpentCoins) -> Vec<SpentOutput> {
    let mut spent_outputs = Vec::with_capacity(transaction.inputs.len());
    for input in &transaction.inputs {
        let coin = coins.get(&input.previous_output);
        spent_outputs.push(SpentOutput {
            amount_sats: coin.map_or(0, |coin| u64::try_from(coin.value.0).unwrap_or(0)),
            script_pubkey: coin.map_or_else(Vec::new, |coin| coin.script_pubkey.to_vec()),
        });
    }
    spent_outputs
}

/// What stops the input at `index`, whose scripts are in `data`, from spending `coin`.
fn problem_of(
    digests: &TransactionDigests<'_>,
    index: usize,
    coin: &TransactionOutput,
    data: &SignatureData,
    has_every_coin: bool,
) -> Option<InputProblem> {
    if coin.value.0 == MAX_MONEY_SATS && !data.witness.is_empty() {
        return Some(InputProblem::AmountUnknown);
    }
    if data.is_complete {
        return None;
    }
    let scripts = InputScripts {
        script_sig: &data.script_sig,
        script_pubkey: &coin.script_pubkey,
        witness: &data.witness,
    };
    let verifier = SignatureVerifier::new();
    let Ok(checker) = TransactionSignatureChecker::new(&verifier, digests, index) else {
        return Some(InputProblem::CoinUnknown);
    };
    let verdict = verify_script(&verifier, &scripts, VerificationFlags::STANDARD, &checker);
    let error = verdict.err()?;
    let is_taproot = matches!(solve(&coin.script_pubkey), OutputType::WitnessV1Taproot(_));
    // A taproot signature covers every coin: with one of them unknown there is no hash to check.
    if is_taproot && !has_every_coin && error == ScriptError::SchnorrSignature {
        return Some(InputProblem::Script(ScriptError::SchnorrSignatureHashType));
    }
    Some(InputProblem::Script(error))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Hash256, SerializedAmount, TransactionInput, Txid};

    use super::*;
    use crate::wallet::keys::{PUBLIC_KEYS_COMPUTED, PrivateKey};
    use crate::wallet::script::pay_to_witness_public_key_hash;

    const INPUT_COUNT: u32 = 40;
    const COIN_SATS: i64 = 1_000;

    fn outpoint(output_index: u32) -> OutPoint {
        OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes([9; 32])),
            output_index,
        }
    }

    /// A public key costs as much as a signature: one is computed for a key, not one for each of the coins
    /// that it signs for.
    #[test]
    fn derived_the_public_key_is_computed_once_for_all_the_inputs_of_a_key() {
        let key = PrivateKey::from_bytes(&[3; 32], true).unwrap();
        let script_pubkey = pay_to_witness_public_key_hash(&key.public_key().key_id().0);
        let coin = TransactionOutput {
            value: SerializedAmount(COIN_SATS),
            script_pubkey: script_pubkey.into(),
        };
        let coins: SpentCoins = (0..INPUT_COUNT)
            .map(|output_index| (outpoint(output_index), coin.clone()))
            .collect();
        let inputs = coins.keys().map(|previous_output| TransactionInput {
            previous_output: *previous_output,
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: Witness::default(),
        });
        let mut transaction = Transaction {
            version: 2,
            inputs: inputs.collect(),
            outputs: vec![coin.clone()],
            lock_time: 0,
        };
        let computed_before = PUBLIC_KEYS_COMPUTED.with(std::cell::Cell::get);

        let mut keystore = Keystore::default();
        keystore.add_key(key);
        let signer = RawSigner {
            keystore: &keystore,
            coins: &coins,
            hash_type: 0,
            auxiliary: [0; 32],
        };
        let problems = signer.sign(&mut transaction).unwrap();

        assert_eq!(problems, BTreeMap::new());
        let computed = PUBLIC_KEYS_COMPUTED.with(std::cell::Cell::get) - computed_before;
        assert_eq!(computed, 1);
    }
}
