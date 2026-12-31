//! The signer and the finalizer: an input signed, or only described, by a keystore; the final
//! scripts made once the signatures are all there.

use std::rc::Rc;

use bitcoin2050_primitives::{Transaction, TransactionOutput, Witness};
use bitcoin2050_script::sighash::TransactionDigests;
use bitcoin2050_script::{
    InputScripts, SignatureVerifier, SpentOutput, TransactionSignatureChecker, VerificationFlags,
    verify_script,
};

use super::previous::TooLarge;
use super::records::EXTENDED_KEY_VERSION_BYTES;
use super::{Psbt, PsbtInput, PsbtOutput};
use crate::random::NodeRandom;
use crate::rpc::script_display::{OutputType as ScriptType, solve};
use crate::script_signing::Keystore;
use crate::script_signing::data::{MissingData, SignatureData};
use crate::script_signing::musig::ExtendedKeys;
use crate::script_signing::placeholder::PlaceholderChecker;
use crate::script_signing::produce::{Creator, SignatureSource, produce_signature};
use crate::script_signing::taproot::TaprootSigning;
use crate::script_signing::work::{PointsFor, WorkLeft};
use crate::wallet::keys::extended::ExtendedPublicKey;

pub(super) const SIGHASH_DEFAULT: i32 = 0;
pub(super) const SIGHASH_ALL: i32 = 1;
const SIGHASH_ANYONECANPAY: i32 = 0x80;
/// A Schnorr signature without its hash type, which is then the default one.
pub(super) const DEFAULT_SCHNORR_BYTES: usize = 64;

/// Why an input could not be filled or signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsbtSignError {
    /// The coin spent is not known, or is not the one named.
    MissingInputs,
    /// The hash type asked is not the one the input or its signatures have.
    SighashMismatch,
    /// The inputs ask for lock times that exclude each other: there is no transaction to sign.
    InvalidTransaction,
    /// The scripts and the aggregate keys of the inputs take more work than any payment does.
    TooMuchWork,
    /// The transactions that the inputs spend from do not fit in a PSBT.
    TooLarge(TooLarge),
}

impl From<TooLarge> for PsbtSignError {
    fn from(refusal: TooLarge) -> PsbtSignError {
        PsbtSignError::TooLarge(refusal)
    }
}

/// Whether an input is signed to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InputProgress {
    Complete,
    Incomplete,
}

/// Whether complete signatures become final scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Finalizing {
    Finalize,
    KeepParts,
}

/// The transaction of a PSBT and the coins it spends.
pub(crate) struct UnsignedTransaction {
    transaction: Transaction,
    spent_outputs: Vec<SpentOutput>,
    /// Whether every coin spent is known: a taproot signature covers them all.
    has_every_coin: bool,
    /// The extended keys that the PSBT gives.
    extended_keys: Rc<ExtendedKeys>,
}

/// The same, hashed once for all its inputs.
pub(crate) struct SigningTransaction<'transaction> {
    digests: TransactionDigests<'transaction>,
    spent_outputs: &'transaction [SpentOutput],
    has_every_coin: bool,
    extended_keys: Rc<ExtendedKeys>,
    /// What all its inputs together may still cost.
    work: WorkLeft,
}

impl UnsignedTransaction {
    /// That of `psbt`.
    ///
    /// # Errors
    ///
    /// [`PsbtSignError::InvalidTransaction`].
    pub(crate) fn from_psbt(psbt: &Psbt) -> Result<UnsignedTransaction, PsbtSignError> {
        let transaction = psbt
            .unsigned_transaction()
            .map_err(|_| PsbtSignError::InvalidTransaction)?;
        let mut spent_outputs = Vec::with_capacity(psbt.inputs.len());
        let mut has_every_coin = true;
        for input in &psbt.inputs {
            let spent = input.spent_output();
            has_every_coin &= spent.is_some();
            // An unknown coin only stands in its place: no signature is made that covers it.
            spent_outputs.push(spent.map_or_else(
                || SpentOutput {
                    amount_sats: 0,
                    script_pubkey: Vec::new(),
                },
                as_spent_output,
            ));
        }
        Ok(UnsignedTransaction {
            transaction,
            spent_outputs,
            has_every_coin,
            extended_keys: Rc::new(extended_keys_of(psbt)),
        })
    }

    /// Ready to be signed and verified.
    ///
    /// # Errors
    ///
    /// [`PsbtSignError::InvalidTransaction`].
    pub(crate) fn hashed(&self) -> Result<SigningTransaction<'_>, PsbtSignError> {
        let digests = TransactionDigests::new(&self.transaction, &self.spent_outputs)
            .map_err(|_| PsbtSignError::InvalidTransaction)?;
        Ok(SigningTransaction {
            digests,
            spent_outputs: &self.spent_outputs,
            has_every_coin: self.has_every_coin,
            extended_keys: Rc::clone(&self.extended_keys),
            work: WorkLeft::default(),
        })
    }
}

impl SigningTransaction<'_> {
    /// Whether what was asked until now is what a payment may ask.
    ///
    /// # Errors
    ///
    /// [`PsbtSignError::TooMuchWork`].
    pub(crate) fn check_work(&self) -> Result<(), PsbtSignError> {
        if self.work.is_over() {
            return Err(PsbtSignError::TooMuchWork);
        }
        Ok(())
    }

    /// Counts `count` more things looked for among those of the payment.
    ///
    /// # Errors
    ///
    /// [`PsbtSignError::TooMuchWork`].
    pub(crate) fn count_searches(&self, count: usize) -> Result<(), PsbtSignError> {
        let is_allowed = self.work.allows_searches(count);
        is_allowed.then_some(()).ok_or(PsbtSignError::TooMuchWork)
    }

    /// Counts `count` more points added, to know what a key is.
    ///
    /// # Errors
    ///
    /// [`PsbtSignError::TooMuchWork`].
    pub(crate) fn count_points(&self, count: usize) -> Result<(), PsbtSignError> {
        let is_allowed = self.work.allows_points(count, PointsFor::Looking);
        is_allowed.then_some(()).ok_or(PsbtSignError::TooMuchWork)
    }

    /// Whether `script_sig` and `witness` would spend the coin of input `index`, whatever their
    /// signatures sign.
    fn has_every_part(&self, index: usize, script_sig: &[u8], witness: &[Vec<u8>]) -> bool {
        let Some(spent) = self.spent_outputs.get(index) else {
            return false;
        };
        let scripts = InputScripts {
            script_sig,
            script_pubkey: &spent.script_pubkey,
            witness,
        };
        let verifier = SignatureVerifier::new();
        let flags = VerificationFlags::STANDARD;
        verify_script(&verifier, &scripts, flags, &PlaceholderChecker).is_ok()
    }

    /// Whether `script_sig` and `witness` spend the coin of input `index`.
    fn spends(&self, index: usize, script_sig: &[u8], witness: &[Vec<u8>]) -> bool {
        let Some(spent) = self.spent_outputs.get(index) else {
            return false;
        };
        let is_taproot = matches!(solve(&spent.script_pubkey), ScriptType::WitnessV1Taproot(_));
        if is_taproot && !self.has_every_coin {
            return false;
        }
        let verifier = SignatureVerifier::new();
        let Ok(checker) = TransactionSignatureChecker::new(&verifier, &self.digests, index) else {
            return false;
        };
        let scripts = InputScripts {
            script_sig,
            script_pubkey: &spent.script_pubkey,
            witness,
        };
        verify_script(&verifier, &scripts, VerificationFlags::STANDARD, &checker).is_ok()
    }

    /// Whether `input`, the one at `index`, is final, and its scripts spend its coin.
    pub(crate) fn is_signed(&self, index: usize, input: &PsbtInput) -> bool {
        input.spent_output().is_some()
            && self.spends(index, &input.final_script_sig, &input.final_witness)
    }
}

fn as_spent_output(output: &TransactionOutput) -> SpentOutput {
    SpentOutput {
        // A negative amount is never signed: no coin has one.
        amount_sats: u64::try_from(output.value.0).unwrap_or(0),
        script_pubkey: output.script_pubkey.to_vec(),
    }
}

/// How an input is signed.
pub(crate) struct InputSigner<'sign> {
    pub(crate) transaction: &'sign SigningTransaction<'sign>,
    pub(crate) keystore: &'sign Keystore,
    /// The hash type asked, if any.
    pub(crate) sighash_type: Option<i32>,
    pub(crate) finalizing: Finalizing,
    pub(crate) source: SignatureSource,
}

impl InputSigner<'_> {
    /// Signs `input`, the one at `index`, as far as the keystore goes, and tells the next signer
    /// what it knows. Gives what is still missing.
    ///
    /// # Errors
    ///
    /// [`PsbtSignError`]: nothing is signed.
    pub(crate) fn sign(
        &self,
        index: usize,
        input: &mut PsbtInput,
        random: &mut NodeRandom,
    ) -> Result<(InputProgress, MissingData), PsbtSignError> {
        if self.transaction.is_signed(index, input) {
            return Ok((InputProgress::Complete, MissingData::default()));
        }
        let spent = input
            .spent_output()
            .cloned()
            .ok_or(PsbtSignError::MissingInputs)?;
        let hash_type = agreed_hash_type(input, &spent, self.sighash_type)?;
        if is_unusual(hash_type, &spent) {
            input.sighash_type = Some(hash_type);
        }
        let creator = Creator {
            digests: &self.transaction.digests,
            input_index: index,
            hash_type,
            keystore: self.keystore,
            taproot: self.taproot_signing(random),
            source: self.source,
        };
        let mut data = signature_data_of(input);
        data.work = self.transaction.work.clone();
        data.taproot.musig.extended_keys = Rc::clone(&self.transaction.extended_keys);
        produce_signature(&creator, &spent.script_pubkey, &mut data);
        self.transaction.check_work()?;
        data.missing.nonce_trouble = data.taproot.musig.nonce_trouble;
        // The coin alone proves nothing of its amount to a signature that does not cover it.
        let is_coin_unproved = input.previous_transaction.is_none();
        if is_coin_unproved && !data.is_witness {
            return Ok((InputProgress::Incomplete, MissingData::default()));
        }
        let is_final = data.is_complete || self.is_solved(index, &data);
        if data.is_witness {
            input.witness_utxo = Some(spent);
        }
        let missing = std::mem::take(&mut data.missing);
        if is_final && self.finalizing == Finalizing::Finalize {
            keep_final_scripts(input, data);
        } else {
            keep_parts(input, data);
        }
        let progress = if is_final {
            InputProgress::Complete
        } else {
            InputProgress::Incomplete
        };
        Ok((progress, missing))
    }

    /// Whether the scripts made for the input at `index` spend its coin, or would once signed.
    fn is_solved(&self, index: usize, data: &SignatureData) -> bool {
        let transaction = self.transaction;
        match self.source {
            SignatureSource::PrivateKeys => {
                transaction.spends(index, &data.script_sig, &data.witness)
            }
            SignatureSource::Placeholders => {
                transaction.has_every_part(index, &data.script_sig, &data.witness)
            }
        }
    }

    fn taproot_signing(&self, random: &mut NodeRandom) -> TaprootSigning {
        if !self.transaction.has_every_coin {
            return TaprootSigning::Described;
        }
        TaprootSigning::Signed {
            auxiliary: random.next_32_bytes(),
        }
    }
}

/// The hash type to sign `input` with, whose coin is `spent`: the one `asked`, else the ordinary one. An input that wants another must have it
/// asked, so that nobody signs less than they think.
fn agreed_hash_type(
    input: &PsbtInput,
    spent: &TransactionOutput,
    asked: Option<i32>,
) -> Result<i32, PsbtSignError> {
    let ordinary = if is_taproot(spent) {
        SIGHASH_DEFAULT
    } else {
        SIGHASH_ALL
    };
    let hash_type = asked.unwrap_or(ordinary);
    if input.sighash_type.is_some_and(|wanted| wanted != hash_type)
        || !signatures_have_type(input, hash_type)
    {
        return Err(PsbtSignError::SighashMismatch);
    }
    Ok(hash_type)
}

/// Whether every input of `psbt` can be signed with the hash type `asked`: a call that ends by a refusal must not have used the nonces of the
/// inputs before.
///
/// # Errors
///
/// [`PsbtSignError::SighashMismatch`].
pub(crate) fn check_hash_types(psbt: &Psbt, asked: Option<i32>) -> Result<(), PsbtSignError> {
    for input in psbt.inputs.iter().filter(|input| !input.is_final()) {
        if let Some(spent) = input.spent_output() {
            agreed_hash_type(input, spent, asked)?;
        }
    }
    Ok(())
}

/// The extended keys that `psbt` gives, by their public key.
fn extended_keys_of(psbt: &Psbt) -> ExtendedKeys {
    let mut extended_keys = ExtendedKeys::new();
    for key in &psbt.global_keys {
        let without_version = key
            .serialized
            .get(EXTENDED_KEY_VERSION_BYTES..)
            .unwrap_or(&[]);
        if let Some(extended) = ExtendedPublicKey::from_unversioned_bytes(without_version) {
            extended_keys.insert(extended.public_key.inner().serialize(), extended);
        }
    }
    extended_keys
}

fn is_taproot(output: &TransactionOutput) -> bool {
    matches!(
        solve(&output.script_pubkey),
        ScriptType::WitnessV1Taproot(_)
    )
}

/// Whether a signature of `hash_type` covers the input that it is for, and not the others.
fn covers_one_input(hash_type: Option<i32>) -> bool {
    hash_type.is_some_and(|hash_type| hash_type & SIGHASH_ANYONECANPAY != 0)
}

/// Whether the input must say its hash type: another than the one a signer would take by itself.
fn is_unusual(hash_type: i32, spent: &TransactionOutput) -> bool {
    if is_taproot(spent) {
        return hash_type != SIGHASH_DEFAULT;
    }
    hash_type != SIGHASH_DEFAULT && hash_type != SIGHASH_ALL
}

/// Whether the signatures the input already carries were made with `hash_type`.
fn signatures_have_type(input: &PsbtInput, hash_type: i32) -> bool {
    let schnorr_signatures = input
        .taproot_script_signatures
        .values()
        .chain((!input.taproot_key_signature.is_empty()).then_some(&input.taproot_key_signature));
    let ends_as_asked = |signature: &Vec<u8>| {
        signature
            .last()
            .is_some_and(|last| i32::from(*last) == hash_type)
    };
    for signature in schnorr_signatures {
        let is_as_asked = if hash_type == SIGHASH_DEFAULT {
            signature.len() == DEFAULT_SCHNORR_BYTES
        } else {
            signature.len() > DEFAULT_SCHNORR_BYTES && ends_as_asked(signature)
        };
        if !is_as_asked {
            return false;
        }
    }
    // The default type is asked for every input at once: for these it means the ordinary one.
    hash_type == SIGHASH_DEFAULT
        || input
            .partial_signatures
            .values()
            .all(|(_, signature)| ends_as_asked(signature))
}

/// What the input tells its signers.
fn signature_data_of(input: &PsbtInput) -> SignatureData {
    let mut data = SignatureData::default();
    if input.is_final() {
        data.script_sig.clone_from(&input.final_script_sig);
        data.witness.clone_from(&input.final_witness);
        data.is_complete = true;
        return data;
    }
    data.signatures.clone_from(&input.partial_signatures);
    data.redeem_script.clone_from(&input.redeem_script);
    data.witness_script.clone_from(&input.witness_script);
    data.key_paths.clone_from(&input.key_paths);
    data.preimages.clone_from(&input.preimages);
    let taproot = &mut data.taproot;
    taproot
        .key_signature
        .clone_from(&input.taproot_key_signature);
    taproot
        .script_signatures
        .clone_from(&input.taproot_script_signatures);
    taproot.internal_key = input.taproot_internal_key;
    taproot.merkle_root = input.taproot_merkle_root;
    taproot.leaf_scripts.clone_from(&input.taproot_leaf_scripts);
    taproot.key_paths.clone_from(&input.taproot_key_paths);
    let musig = &mut taproot.musig;
    musig.participants.clone_from(&input.musig_participants);
    musig.public_nonces.clone_from(&input.musig_public_nonces);
    musig
        .partial_signatures
        .clone_from(&input.musig_partial_signatures);
    data
}

/// The final scripts take the place of what led to them.
fn keep_final_scripts(input: &mut PsbtInput, data: SignatureData) {
    input.partial_signatures.clear();
    input.key_paths.clear();
    input.redeem_script.clear();
    input.witness_script.clear();
    if !data.script_sig.is_empty() {
        input.final_script_sig = data.script_sig;
    }
    if !data.witness.is_empty() {
        input.final_witness = data.witness;
    }
}

/// What was learnt or signed, added to the input.
fn keep_parts(input: &mut PsbtInput, data: SignatureData) {
    input.partial_signatures = data.signatures;
    if input.redeem_script.is_empty() {
        input.redeem_script = data.redeem_script;
    }
    if input.witness_script.is_empty() {
        input.witness_script = data.witness_script;
    }
    input.key_paths = data.key_paths;
    input.taproot_key_signature = data.taproot.key_signature;
    input.taproot_script_signatures = data.taproot.script_signatures;
    input.taproot_internal_key = data.taproot.internal_key;
    input.taproot_merkle_root = data.taproot.merkle_root;
    input.taproot_leaf_scripts = data.taproot.leaf_scripts;
    input.taproot_key_paths = data.taproot.key_paths;
    let musig = data.taproot.musig;
    input.musig_participants = musig.participants;
    input.musig_public_nonces = musig.public_nonces;
    input.musig_partial_signatures = musig.partial_signatures;
}

/// Tells in `output`, which `transaction` pays, the scripts and keys of the keystore behind it, so
/// that a device recognizes its own change.
///
/// # Errors
///
/// [`PsbtSignError::TooMuchWork`].
pub(crate) fn describe_output(
    transaction: &SigningTransaction<'_>,
    keystore: &Keystore,
    output: &mut PsbtOutput,
) -> Result<(), PsbtSignError> {
    let creator = Creator {
        digests: &transaction.digests,
        input_index: 0,
        hash_type: SIGHASH_ALL,
        keystore,
        taproot: TaprootSigning::Described,
        source: SignatureSource::PrivateKeys,
    };
    let mut data = SignatureData {
        redeem_script: output.redeem_script.clone(),
        witness_script: output.witness_script.clone(),
        key_paths: output.key_paths.clone(),
        work: transaction.work.clone(),
        ..SignatureData::default()
    };
    data.taproot.internal_key = output.taproot_internal_key;
    data.taproot.key_paths.clone_from(&output.taproot_key_paths);
    let participants = &mut data.taproot.musig.participants;
    participants.clone_from(&output.musig_participants);
    produce_signature(&creator, &output.script_pubkey, &mut data);
    transaction.check_work()?;
    if output.redeem_script.is_empty() {
        output.redeem_script = data.redeem_script;
    }
    if output.witness_script.is_empty() {
        output.witness_script = data.witness_script;
    }
    output.key_paths = data.key_paths;
    output.taproot_internal_key = data.taproot.internal_key;
    if !data.taproot.tree.is_empty() {
        output.taproot_tree = data.taproot.tree;
    }
    output.taproot_key_paths = data.taproot.key_paths;
    output.musig_participants = data.taproot.musig.participants;
    Ok(())
}

impl Psbt {
    /// Leaves out the whole previous transactions when every input spends taproot, whose signatures
    /// cover the amounts: a witness of version 0 does not, and a signer must be able to check.
    pub(crate) fn drop_needless_transactions(&mut self) {
        let is_needless = |input: &PsbtInput| {
            let is_later_witness = input.witness_utxo.as_ref().is_some_and(|output| {
                matches!(
                    solve(&output.script_pubkey),
                    ScriptType::WitnessV1Taproot(_)
                        | ScriptType::Anchor
                        | ScriptType::WitnessUnknown { .. }
                )
            });
            is_later_witness && !covers_one_input(input.sighash_type)
        };
        if !self.inputs.iter().all(is_needless) {
            return;
        }
        for input in &mut self.inputs {
            input.previous_transaction = None;
        }
    }

    /// Whether [`Psbt::drop_needless_transactions`] leaves the transactions out once a signer, asked for the hash type `asked`, looked at each input:
    /// it gives its coin to every one that is not final.
    pub(crate) fn will_do_without_transactions(&self, asked: Option<i32>) -> bool {
        self.inputs.iter().all(|input| {
            let is_given_its_coin = input.witness_utxo.is_some() || !input.is_final();
            let spends_taproot = input.spent_output().is_some_and(is_taproot);
            is_given_its_coin && spends_taproot && !covers_one_input(asked.or(input.sighash_type))
        })
    }

    /// Whether each input is final and spends its coin.
    ///
    /// # Errors
    ///
    /// [`PsbtSignError::InvalidTransaction`].
    pub(crate) fn is_complete(&self) -> Result<bool, PsbtSignError> {
        let unsigned = UnsignedTransaction::from_psbt(self)?;
        let transaction = unsigned.hashed()?;
        let mut inputs = self.inputs.iter().enumerate();
        Ok(inputs.all(|(index, input)| transaction.is_signed(index, input)))
    }

    /// Makes the final scripts of every input whose signatures are all there; whether all are.
    ///
    /// # Errors
    ///
    /// [`PsbtSignError::InvalidTransaction`].
    pub(crate) fn finalize(&mut self, random: &mut NodeRandom) -> Result<bool, PsbtSignError> {
        let unsigned = UnsignedTransaction::from_psbt(self)?;
        let transaction = unsigned.hashed()?;
        let keystore = Keystore::default();
        let mut is_complete = true;
        for (index, input) in self.inputs.iter_mut().enumerate() {
            let signer = InputSigner {
                transaction: &transaction,
                keystore: &keystore,
                sighash_type: input.sighash_type,
                finalizing: Finalizing::Finalize,
                source: SignatureSource::PrivateKeys,
            };
            let outcome = signer.sign(index, input, random);
            if let Err(PsbtSignError::TooMuchWork) = outcome {
                return Err(PsbtSignError::TooMuchWork);
            }
            is_complete &= matches!(outcome, Ok((InputProgress::Complete, _)));
        }
        Ok(is_complete)
    }

    /// The signed transaction, once every input is final; `None` before.
    ///
    /// # Errors
    ///
    /// [`PsbtSignError::InvalidTransaction`].
    pub fn extract(
        &mut self,
        random: &mut NodeRandom,
    ) -> Result<Option<Transaction>, PsbtSignError> {
        if !self.finalize(random)? {
            return Ok(None);
        }
        let mut transaction = self
            .unsigned_transaction()
            .map_err(|_| PsbtSignError::InvalidTransaction)?;
        for (signed, input) in transaction.inputs.iter_mut().zip(&self.inputs) {
            signed.script_sig.clone_from(&input.final_script_sig);
            signed.witness = Witness::from_items(input.final_witness.clone());
        }
        Ok(Some(transaction))
    }
}
