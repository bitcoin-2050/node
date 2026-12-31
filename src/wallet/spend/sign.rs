//! The signatures of a transaction the wallet built, over all of it: `SIGHASH_ALL`, or
//! `SIGHASH_DEFAULT` for taproot.

use bitcoin2050_primitives::{Transaction, TransactionOutput, Witness};
use bitcoin2050_script::sighash::{SpentOutput, TransactionDigests};

use super::taproot_signing::TaprootInput;
use crate::random::NodeRandom;
use crate::rpc::script_display::{OutputType as ScriptType, solve};
use crate::script_signing::Keystore;
use crate::script_signing::data::{SignatureData, data_from_transaction};
use crate::script_signing::produce::{Creator, SignatureSource, produce_signature};
use crate::script_signing::taproot::TaprootSigning;
use crate::wallet::model::signing::{ScriptSigningData, SigningSession};
use crate::wallet::model::{Wallet, WalletError};

const SIGHASH_ALL: i32 = 0x01;

/// Why a transaction could not be signed.
#[derive(Debug)]
pub enum SignError {
    /// The wallet holds no key for the output input `input_index` spends.
    MissingKey {
        /// The input.
        input_index: usize,
    },
    /// The wallet's keys are not enough for the input's scripts to run to their end, as with a
    /// multisig whose other signers are elsewhere.
    Incomplete {
        /// The input.
        input_index: usize,
    },
    /// The signature hash could not be computed.
    SignatureHash(String),
    /// The wallet refused its keys (locked, damaged).
    Wallet(WalletError),
}

/// What one input will carry.
struct InputSignature {
    script_sig: Vec<u8>,
    witness: Vec<Vec<u8>>,
}

/// Signs every input of `transaction`, which spends `spent_outputs` in input order.
///
/// # Errors
///
/// [`SignError`]: the transaction is then left unsigned.
pub fn sign_transaction(
    wallet: &Wallet,
    transaction: &mut Transaction,
    spent_outputs: &[TransactionOutput],
    random: &mut NodeRandom,
) -> Result<(), SignError> {
    let signed_outputs: Vec<SpentOutput> = spent_outputs
        .iter()
        .map(|output| SpentOutput {
            amount_sats: u64::try_from(output.value.0).unwrap_or(0),
            script_pubkey: output.script_pubkey.to_vec(),
        })
        .collect();
    let mut signatures = Vec::with_capacity(spent_outputs.len());
    {
        let digests = digests_of(transaction, &signed_outputs)?;
        let mut session = SigningSession::new(wallet);
        for (input_index, spent) in spent_outputs.iter().enumerate() {
            let input = SigningInput {
                digests: &digests,
                input_index,
                script_pubkey: &spent.script_pubkey,
            };
            signatures.push(input.sign(&mut session, random)?);
        }
    }
    let mut signed = transaction.clone();
    for (input, signature) in signed.inputs.iter_mut().zip(signatures) {
        input.script_sig = signature.script_sig;
        input.witness = Witness::from_items(signature.witness);
    }
    check_every_input(&signed, &signed_outputs)?;
    *transaction = signed;
    Ok(())
}

fn digests_of<'transaction>(
    transaction: &'transaction Transaction,
    spent_outputs: &'transaction [SpentOutput],
) -> Result<TransactionDigests<'transaction>, SignError> {
    TransactionDigests::new(transaction, spent_outputs)
        .map_err(|error| SignError::SignatureHash(error.to_string()))
}

/// Runs the scripts of every input under the standard rules.
fn check_every_input(signed: &Transaction, spent_outputs: &[SpentOutput]) -> Result<(), SignError> {
    let digests = digests_of(signed, spent_outputs)?;
    for (input_index, spent) in spent_outputs.iter().enumerate() {
        let data = data_from_transaction(&digests, input_index, &spent.script_pubkey);
        if !data.is_complete {
            return Err(SignError::Incomplete { input_index });
        }
    }
    Ok(())
}

/// One input to sign.
struct SigningInput<'sign> {
    digests: &'sign TransactionDigests<'sign>,
    input_index: usize,
    script_pubkey: &'sign [u8],
}

impl SigningInput<'_> {
    fn sign(
        &self,
        session: &mut SigningSession<'_>,
        random: &mut NodeRandom,
    ) -> Result<InputSignature, SignError> {
        let missing_key = SignError::MissingKey {
            input_index: self.input_index,
        };
        let data = session
            .data_for(self.script_pubkey)
            .map_err(SignError::Wallet)?;
        let Some(data) = data else {
            return Err(missing_key);
        };
        if let ScriptType::WitnessV1Taproot(output_key) = solve(self.script_pubkey) {
            let input = TaprootInput {
                digests: self.digests,
                input_index: self.input_index,
                private_keys: &data.private_keys,
            };
            let tree = data.expanded.taproot_outputs.first();
            let witness = input
                .witness(&output_key, tree, random)
                .ok_or(missing_key)?;
            return Ok(InputSignature {
                script_sig: Vec::new(),
                witness,
            });
        }
        Ok(self.sign_by_scripts(&data))
    }

    /// The signatures and scripts the keys allow: a multisig may lack some, which
    /// [`check_every_input`] finds.
    fn sign_by_scripts(&self, data: &ScriptSigningData) -> InputSignature {
        let mut keystore = Keystore::default();
        for (_, private_key) in data.private_keys.iter() {
            keystore.add_key(private_key.clone());
        }
        for script in data.expanded.scripts.values() {
            keystore.add_script(script.clone());
        }
        let creator = Creator {
            digests: self.digests,
            input_index: self.input_index,
            hash_type: SIGHASH_ALL,
            keystore: &keystore,
            taproot: TaprootSigning::Refused,
            source: SignatureSource::PrivateKeys,
        };
        let mut signed = SignatureData::default();
        produce_signature(&creator, self.script_pubkey, &mut signed);
        InputSignature {
            script_sig: signed.script_sig,
            witness: signed.witness,
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Hash256, OutPoint, SerializedAmount, TransactionInput, Txid};
    use bitcoin2050_script::{Coverage, ScriptFlags, Template, verify_common_form};

    use super::*;
    use crate::wallet::descriptor::OutputType;
    use crate::wallet::model::test_support::{foreign_script, test_wallet};
    use crate::wallet::spend::sizes::{SpendKind, signed_size};

    const AMOUNT_SATS: i64 = 100_000;
    const REPLACEABLE_SEQUENCE: u32 = 0xffff_fffd;

    /// A transaction spending one output of each of `scripts` to a foreign script, and the outputs
    /// it spends.
    fn spending(scripts: &[Vec<u8>]) -> (Transaction, Vec<TransactionOutput>) {
        let spent: Vec<TransactionOutput> = scripts
            .iter()
            .map(|script| TransactionOutput {
                value: SerializedAmount(AMOUNT_SATS),
                script_pubkey: script.clone().into(),
            })
            .collect();
        let inputs = (0..scripts.len())
            .map(|index| TransactionInput {
                previous_output: OutPoint {
                    txid: Txid::from_hash(Hash256::from_bytes([u8::try_from(index).unwrap(); 32])),
                    output_index: 1,
                },
                script_sig: Vec::new(),
                sequence: REPLACEABLE_SEQUENCE,
                witness: Witness::default(),
            })
            .collect();
        let transaction = Transaction {
            version: 2,
            inputs,
            outputs: vec![TransactionOutput {
                value: SerializedAmount(AMOUNT_SATS * 4 - 1_000),
                script_pubkey: foreign_script().into(),
            }],
            lock_time: 0,
        };
        (transaction, spent)
    }

    fn one_script_of_each_kind(wallet: &mut Wallet) -> Vec<Vec<u8>> {
        OutputType::ALL
            .iter()
            .map(|output_type| wallet.new_receiving_script(*output_type, "").unwrap())
            .collect()
    }

    fn verdicts(transaction: &Transaction, spent: &[TransactionOutput]) -> Vec<Coverage> {
        let verifier = bitcoin2050_script::SignatureVerifier::new();
        let spent_outputs: Vec<SpentOutput> = spent
            .iter()
            .map(|output| SpentOutput {
                amount_sats: u64::try_from(output.value.0).unwrap(),
                script_pubkey: output.script_pubkey.to_vec(),
            })
            .collect();
        let digests = TransactionDigests::new(transaction, &spent_outputs).unwrap();
        (0..transaction.inputs.len())
            .map(|index| {
                verify_common_form(&verifier, &digests, index, ScriptFlags::POST_TAPROOT)
                    .map_or(Coverage::NotCovered, |verdict| verdict.coverage)
            })
            .collect()
    }

    #[test]
    fn passing_each_of_the_wallets_four_kinds_is_signed_validly() {
        let mut wallet = test_wallet();
        let scripts = one_script_of_each_kind(&mut wallet);
        let (mut transaction, spent) = spending(&scripts);

        sign_transaction(
            &wallet,
            &mut transaction,
            &spent,
            &mut NodeRandom::seeded(1),
        )
        .unwrap();

        assert_eq!(
            verdicts(&transaction, &spent),
            vec![
                Coverage::Verified(Template::EcdsaSingleKey),
                Coverage::Verified(Template::EcdsaSingleKey),
                Coverage::Verified(Template::EcdsaSingleKey),
                Coverage::Verified(Template::SchnorrKeyPath),
            ]
        );
    }

    #[test]
    fn breaking_an_output_the_wallet_does_not_own_is_not_signed() {
        let wallet = test_wallet();
        let (mut transaction, spent) = spending(&[foreign_script()]);

        let outcome = sign_transaction(
            &wallet,
            &mut transaction,
            &spent,
            &mut NodeRandom::seeded(2),
        );

        assert!(matches!(
            outcome,
            Err(SignError::MissingKey { input_index: 0 })
        ));
        assert_eq!(transaction.inputs[0].script_sig, Vec::<u8>::new());
    }

    #[test]
    fn neutral_signing_changes_only_the_script_signatures_and_witnesses() {
        let mut wallet = test_wallet();
        let scripts = one_script_of_each_kind(&mut wallet);
        let (mut transaction, spent) = spending(&scripts);
        let unsigned_txid = transaction.txid();

        sign_transaction(
            &wallet,
            &mut transaction,
            &spent,
            &mut NodeRandom::seeded(3),
        )
        .unwrap();

        // The txid leaves the witnesses out; the legacy and nested inputs' script signatures change
        // it, so compare everything else.
        let mut stripped = transaction.clone();
        for input in &mut stripped.inputs {
            input.script_sig.clear();
            input.witness = Witness::default();
        }
        assert_eq!(stripped.txid(), unsigned_txid);
    }

    #[test]
    fn inverse_a_payment_changed_after_signing_no_longer_verifies() {
        let mut wallet = test_wallet();
        let scripts = one_script_of_each_kind(&mut wallet);
        let (mut transaction, spent) = spending(&scripts);
        sign_transaction(
            &wallet,
            &mut transaction,
            &spent,
            &mut NodeRandom::seeded(4),
        )
        .unwrap();

        transaction.outputs[0].value = SerializedAmount(AMOUNT_SATS * 4);

        let still_valid = verdicts(&transaction, &spent)
            .into_iter()
            .filter(|coverage| *coverage != Coverage::NotCovered)
            .count();
        assert_eq!(still_valid, 0);
    }

    #[test]
    fn derived_the_signed_transaction_is_no_heavier_than_its_estimate() {
        let mut wallet = test_wallet();
        let scripts = one_script_of_each_kind(&mut wallet);
        let kinds: Vec<SpendKind> = scripts
            .iter()
            .map(|script| SpendKind::of_script(script).unwrap())
            .collect();
        for seed in 0..8 {
            let (mut transaction, spent) = spending(&scripts);
            let estimate = signed_size(&transaction, &kinds);

            sign_transaction(
                &wallet,
                &mut transaction,
                &spent,
                &mut NodeRandom::seeded(seed),
            )
            .unwrap();

            let actual = crate::wallet::spend::sizes::transaction_weight(&transaction);
            assert!(actual <= estimate.weight, "{actual} > {}", estimate.weight);
        }
    }
}
