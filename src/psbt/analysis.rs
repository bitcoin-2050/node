//! What a PSBT still needs, input by input, and what it will weigh and pay once signed.

use bitcoin2050_primitives::{Transaction, TransactionEncoding, TransactionOutput, Witness};
use bitcoin2050_script::ScriptFlags;
use bitcoin2050_script::sigops::{legacy_sigop_count, transaction_sigop_cost};

use super::sign::{Finalizing, InputProgress, InputSigner, PsbtSignError, UnsignedTransaction};
use super::{Psbt, PsbtInput};
use crate::mempool::fee_rate::FeeRate;
use crate::mempool::policy::transaction_weight_units;
use crate::random::NodeRandom;
use crate::rpc::amount::MAX_MONEY_SATS;
use crate::rpc::script_display::{OutputType, solve};
use crate::script_signing::Keystore;
use crate::script_signing::data::MissingData;
use crate::script_signing::produce::SignatureSource;

/// `OP_RETURN`, which makes an output that nobody spends.
const OP_RETURN: u8 = 0x6a;
/// The longest script that runs.
const MAX_SCRIPT_BYTES: usize = 10_000;
const WEIGHT_UNITS_PER_VIRTUAL_BYTE: u64 = 4;

/// Whoever works on a PSBT next (BIP174), in the order of the work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Role {
    Updater,
    Signer,
    Finalizer,
    Extractor,
}

impl Role {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Role::Updater => "updater",
            Role::Signer => "signer",
            Role::Finalizer => "finalizer",
            Role::Extractor => "extractor",
        }
    }
}

/// One input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InputAnalysis {
    /// Whether the coin it spends is known.
    pub(crate) has_coin: bool,
    pub(crate) is_final: bool,
    pub(crate) missing: MissingData,
    pub(crate) next: Role,
}

/// The size and the rate of the transaction once signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SignedEstimate {
    pub(crate) vbytes: i64,
    pub(crate) fee_rate: FeeRate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Analysis {
    pub(crate) inputs: Vec<InputAnalysis>,
    /// Known once every coin is.
    pub(crate) fee_sats: Option<i64>,
    pub(crate) estimate: Option<SignedEstimate>,
    pub(crate) next: Role,
}

/// Why a PSBT makes no transaction: the text says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InvalidPsbt(pub(crate) String);

fn invalid(reason: &str) -> InvalidPsbt {
    InvalidPsbt(format!("PSBT is not valid. {reason}"))
}

/// Whether no input can ever spend an output of `script`.
fn is_unspendable(script: &[u8]) -> bool {
    script.first() == Some(&OP_RETURN) || script.len() > MAX_SCRIPT_BYTES
}

impl Psbt {
    /// What is known of the transaction, and who goes on; `bytes_per_sigop` is what the mempool counts a
    /// signature operation for.
    ///
    /// # Errors
    ///
    /// [`InvalidPsbt`]: whatever is added, no transaction comes of it.
    pub(crate) fn analyze(
        &self,
        bytes_per_sigop: u64,
        random: &mut NodeRandom,
    ) -> Result<Analysis, InvalidPsbt> {
        let no_transaction =
            |_: PsbtSignError| InvalidPsbt("PSBT cannot be made into a valid transaction".into());
        let unsigned = UnsignedTransaction::from_psbt(self).map_err(no_transaction)?;
        let transaction = unsigned.hashed().map_err(no_transaction)?;
        // Nobody's keys: what the PSBT lacks is all that is looked for.
        let keystore = Keystore::default();
        let signer = InputSigner {
            transaction: &transaction,
            keystore: &keystore,
            sighash_type: None,
            finalizing: Finalizing::Finalize,
            source: SignatureSource::PrivateKeys,
        };
        // What is worked out of an input stays in this copy.
        let mut worked = self.clone();
        let (inputs, spent_sats) = analyze_inputs(&signer, &mut worked.inputs, random)?;
        let next = inputs.iter().map(|input| input.next).min();
        let mut analysis = Analysis {
            next: next.unwrap_or(Role::Extractor),
            inputs,
            fee_sats: None,
            estimate: None,
        };
        if analysis.inputs.iter().all(|input| input.has_coin) {
            let fee_sats = spent_sats.saturating_sub(self.paid_sats()?);
            let measuring = InputSigner {
                source: SignatureSource::Placeholders,
                ..signer
            };
            analysis.fee_sats = Some(fee_sats);
            let filled = worked.with_placeholders(&measuring, random);
            let vbytes =
                filled.and_then(|filled| virtual_size(&filled, &self.inputs, bytes_per_sigop));
            analysis.estimate = vbytes.map(|vbytes| SignedEstimate {
                vbytes,
                fee_rate: FeeRate::from_fee_and_size(fee_sats, vbytes),
            });
        }
        transaction
            .check_work()
            .map_err(|_| invalid("Its inputs ask for more work than any payment does"))?;
        Ok(analysis)
    }

    /// What the outputs add up to.
    fn paid_sats(&self) -> Result<i64, InvalidPsbt> {
        let mut total_sats = 0;
        for output in &self.outputs {
            total_sats = sum_of_money(total_sats, output.amount_sats)
                .ok_or_else(|| invalid("Output amount invalid"))?;
        }
        Ok(total_sats)
    }

    /// The transaction, with a signature of the usual length wherever one is missing; `None` when an input
    /// lacks something else.
    fn with_placeholders(
        &mut self,
        measuring: &InputSigner<'_>,
        random: &mut NodeRandom,
    ) -> Option<Transaction> {
        let mut transaction = self.unsigned_transaction().ok()?;
        for (index, input) in self.inputs.iter_mut().enumerate() {
            if is_taproot_known_by_its_coin(input) && input.is_final() {
                return None;
            }
            let (progress, _missing) = measuring.sign(index, input, random).ok()?;
            if progress != InputProgress::Complete {
                return None;
            }
            let signed = transaction.inputs.get_mut(index)?;
            signed.script_sig.clone_from(&input.final_script_sig);
            signed.witness = Witness::from_items(input.final_witness.clone());
        }
        Some(transaction)
    }
}

/// `total_sats` and `amount_sats` together, `None` when one of them, or both together, is no amount.
fn sum_of_money(total_sats: i64, amount_sats: i64) -> Option<i64> {
    let sum_sats = total_sats.checked_add(amount_sats)?;
    let is_money = |sats: i64| (0..=MAX_MONEY_SATS).contains(&sats);
    (is_money(amount_sats) && is_money(sum_sats)).then_some(sum_sats)
}

/// Each input, and what those whose coin is known spend together.
fn analyze_inputs(
    signer: &InputSigner<'_>,
    inputs: &mut [PsbtInput],
    random: &mut NodeRandom,
) -> Result<(Vec<InputAnalysis>, i64), InvalidPsbt> {
    let mut analyses = Vec::with_capacity(inputs.len());
    let mut spent_sats = 0;
    for (index, input) in inputs.iter_mut().enumerate() {
        let coin = coin_of(index, input)?;
        if let Some(coin) = coin {
            spent_sats = sum_of_money(spent_sats, coin.value.0)
                .ok_or_else(|| invalid(&format!("Input {index} has invalid value")))?;
            if is_unspendable(&coin.script_pubkey) {
                return Err(invalid(&format!("Input {index} spends unspendable output")));
            }
        }
        let has_coin = coin.is_some();
        analyses.push(analyze_input(signer, index, input, has_coin, random));
    }
    Ok((analyses, spent_sats))
}

fn analyze_input(
    signer: &InputSigner<'_>,
    index: usize,
    input: &mut PsbtInput,
    has_coin: bool,
    random: &mut NodeRandom,
) -> InputAnalysis {
    if signer.transaction.is_signed(index, input) {
        return InputAnalysis {
            has_coin,
            is_final: true,
            missing: MissingData::default(),
            next: Role::Extractor,
        };
    }
    // An input that cannot even be looked at has first to be described.
    let (progress, missing) = signer
        .sign(index, input, random)
        .unwrap_or((InputProgress::Incomplete, MissingData::default()));
    let lacks_only_signatures = missing.public_keys.is_empty()
        && missing.redeem_script.is_none()
        && missing.witness_script.is_none()
        && !missing.signatures.is_empty();
    let next = match progress {
        InputProgress::Complete => Role::Finalizer,
        InputProgress::Incomplete if lacks_only_signatures => Role::Signer,
        InputProgress::Incomplete => Role::Updater,
    };
    let missing = match progress {
        InputProgress::Complete => MissingData::default(),
        InputProgress::Incomplete => missing,
    };
    InputAnalysis {
        has_coin,
        is_final: false,
        missing,
        next,
    }
}

/// The coin `input` spends, `None` when it is not known yet.
fn coin_of(index: usize, input: &PsbtInput) -> Result<Option<&TransactionOutput>, InvalidPsbt> {
    let coin = input.spent_output();
    if coin.is_some() {
        return Ok(coin);
    }
    let output_index = usize::try_from(input.previous_output.output_index).unwrap_or(usize::MAX);
    let has_no_such_output = input
        .previous_transaction
        .as_ref()
        .is_some_and(|funding| output_index >= funding.outputs.len());
    if has_no_such_output {
        return Err(invalid(&format!("Input {index} specifies invalid prevout")));
    }
    Ok(None)
}

/// Whether `input` spends a taproot output told alone, without its transaction. Once such an input is
/// signed, the network's software gives no size for the transaction: neither does the node.
fn is_taproot_known_by_its_coin(input: &PsbtInput) -> bool {
    let is_alone = input.previous_transaction.is_none();
    is_alone
        && input.spent_output().is_some_and(|coin| {
            matches!(solve(&coin.script_pubkey), OutputType::WitnessV1Taproot(_))
        })
}

/// The size the network counts a fee by: that of the bytes, or of the signature operations when they
/// cost more; `None` when `inputs` are not those of `transaction`.
fn virtual_size(
    transaction: &Transaction,
    inputs: &[PsbtInput],
    bytes_per_sigop: u64,
) -> Option<i64> {
    let total_bytes = transaction.encoded_size_bytes(TransactionEncoding::WithWitness);
    let weight_units = transaction_weight_units(transaction, total_bytes);
    let spent_scripts = inputs.iter().map(|input| {
        let coin = input.spent_output();
        coin.map_or(&[][..], |coin| &*coin.script_pubkey)
    });
    let sigop_cost = transaction_sigop_cost(
        transaction,
        legacy_sigop_count(transaction),
        spent_scripts,
        ScriptFlags::POST_TAPROOT,
    )
    .ok()?;
    let sigop_weight_units = sigop_cost.saturating_mul(bytes_per_sigop);
    let counted_units = weight_units.max(sigop_weight_units);
    let vbytes = counted_units.div_ceil(WEIGHT_UNITS_PER_VIRTUAL_BYTE);
    Some(i64::try_from(vbytes).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Hash256, OutPoint, SerializedAmount, TransactionInput, Txid};

    use super::*;
    use crate::psbt::PsbtVersion;
    use crate::script_signing::data::KnownSignatures;
    use crate::wallet::hashes::hash160;
    use crate::wallet::keys::PrivateKey;
    use crate::wallet::script::pay_to_witness_public_key_hash;

    const BYTES_PER_SIGOP: u64 = 20;

    fn public_key() -> Vec<u8> {
        let key = PrivateKey::from_bytes(&[1; 32], true).unwrap();
        key.public_key().to_bytes()
    }

    /// A PSBT that spends one coin of `coin_sats` paying to `script`, and pays 90 000.
    fn psbt_spending(coin_sats: i64, script: Vec<u8>) -> Psbt {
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
                script_pubkey: pay_to_witness_public_key_hash(&[7; 20]).into(),
            }],
            lock_time: 0,
        };
        let mut psbt = Psbt::from_transaction(&transaction, PsbtVersion::Two);
        psbt.inputs[0].witness_utxo = Some(TransactionOutput {
            value: SerializedAmount(coin_sats),
            script_pubkey: script.into(),
        });
        psbt
    }

    fn to_the_key() -> Vec<u8> {
        pay_to_witness_public_key_hash(&hash160(&public_key()))
    }

    fn analyzed(psbt: &Psbt) -> Result<Analysis, InvalidPsbt> {
        psbt.analyze(BYTES_PER_SIGOP, &mut NodeRandom::seeded(1))
    }

    #[test]
    fn passing_each_step_names_who_goes_on() {
        let mut psbt = psbt_spending(100_000, to_the_key());
        psbt.inputs[0].witness_utxo = None;
        assert_eq!(analyzed(&psbt).unwrap().next, Role::Updater);

        let mut described = psbt_spending(100_000, to_the_key());
        let before = analyzed(&described).unwrap();
        assert_eq!(before.next, Role::Updater);
        assert_eq!(
            before.inputs[0].missing.public_keys,
            [hash160(&public_key())]
        );

        let origin = crate::wallet::descriptor::KeyOrigin {
            fingerprint: [1; 4],
            path: crate::wallet::keys::path::KeyPath::default(),
        };
        described.inputs[0].key_paths.insert(public_key(), origin);
        let analysis = analyzed(&described).unwrap();
        assert_eq!(analysis.next, Role::Signer);
        assert_eq!(analysis.fee_sats, Some(10_000));
        // One input with a signature and a key, one output, both of the usual kind.
        assert_eq!(analysis.estimate.unwrap().vbytes, 110);
    }

    #[test]
    fn breaking_what_no_signature_can_save_is_said() {
        let reason_of = |psbt: &Psbt| analyzed(psbt).unwrap_err().0;
        let beyond_all_money = psbt_spending(MAX_MONEY_SATS + 1, to_the_key());
        let unspendable = psbt_spending(100_000, vec![OP_RETURN]);
        let mut pays_too_much = psbt_spending(100_000, to_the_key());
        pays_too_much.outputs[0].amount_sats = -1;

        assert_eq!(
            reason_of(&beyond_all_money),
            "PSBT is not valid. Input 0 has invalid value"
        );
        assert_eq!(
            reason_of(&unspendable),
            "PSBT is not valid. Input 0 spends unspendable output"
        );
        assert_eq!(
            reason_of(&pays_too_much),
            "PSBT is not valid. Output amount invalid"
        );
    }

    /// Nobody can tell the size of a witness whose script is unknown.
    #[test]
    fn breaking_a_script_that_is_missing_leaves_no_estimate() {
        let script = crate::wallet::script::pay_to_witness_script_hash(&[0x51]);
        let psbt = psbt_spending(100_000, script);

        let analysis = analyzed(&psbt).unwrap();

        assert_eq!(analysis.next, Role::Updater);
        assert_eq!(analysis.fee_sats, Some(10_000));
        assert_eq!(analysis.estimate, None);
    }

    #[test]
    fn neutral_the_analysis_leaves_the_psbt_as_it_was() {
        let psbt = psbt_spending(100_000, to_the_key());
        let before = psbt.clone();

        analyzed(&psbt).unwrap();

        assert_eq!(psbt, before);
    }

    /// A signature that does not verify makes nothing final, whatever it looks like.
    #[test]
    fn inverse_a_false_signature_is_not_final() {
        let mut psbt = psbt_spending(100_000, to_the_key());
        let signature = crate::script_signing::placeholder::ecdsa_placeholder();
        let known = (public_key(), signature);
        psbt.inputs[0].partial_signatures =
            KnownSignatures::from([(hash160(&public_key()), known)]);

        let analysis = analyzed(&psbt).unwrap();

        assert!(!analysis.inputs[0].is_final);
        assert_ne!(analysis.next, Role::Extractor);
    }

    /// Fewer coins than inputs would count too few signature operations, and give a size too small: there is none.
    #[test]
    fn breaking_a_size_is_not_worked_out_without_every_coin() {
        let psbt = psbt_spending(100_000, to_the_key());
        let transaction = psbt.unsigned_transaction().unwrap();

        assert!(virtual_size(&transaction, &psbt.inputs, BYTES_PER_SIGOP).is_some());
        assert_eq!(virtual_size(&transaction, &[], BYTES_PER_SIGOP), None);
    }
}
