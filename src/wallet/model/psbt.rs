//! The wallet's part in a PSBT: the coins it knows, where its keys come from, and its signatures.

use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use super::descriptor_manager::DescriptorManager;
use super::signing::private_keys_at;
use super::{Wallet, WalletError};
use crate::psbt::sign::{
    Finalizing, InputSigner, PsbtSignError, SigningTransaction, UnsignedTransaction,
    check_hash_types, describe_output,
};
use crate::psbt::{Psbt, PsbtInput};
use crate::random::NodeRandom;
use crate::rpc::script_display::{OutputType as ScriptType, solve};
use crate::script_signing::musig_shares::{NonceTrouble, PaymentNonces};
use crate::script_signing::produce::SignatureSource;
use crate::script_signing::{EVEN_KEY_PREFIX, KeyOrigins, Keystore, ODD_KEY_PREFIX};
use crate::wallet::descriptor::SigningKeys;
use crate::wallet::descriptor::expand::{ExpandedOutput, PrivateParents};
use crate::wallet::keys::{KeyId, PublicKey};

/// Whether the wallet signs, or only tells what it knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PsbtSigning {
    Sign,
    DescribeOnly,
}

/// What the wallet does with a PSBT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PsbtFill {
    pub(crate) signing: PsbtSigning,
    /// The hash type to sign with, if one is asked.
    pub(crate) sighash_type: Option<i32>,
    pub(crate) finalizing: Finalizing,
    pub(crate) origins: KeyOrigins,
}

/// What the wallet did of a PSBT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PsbtFilled {
    /// Whether every input is then signed to its end.
    pub(crate) is_complete: bool,
    /// Why the wallet did not take its part in a signature that several make, the gravest reason.
    pub(crate) nonce_trouble: Option<NonceTrouble>,
}

/// Why the wallet could not fill a PSBT.
#[derive(Debug)]
pub(crate) enum PsbtFillError {
    Psbt(PsbtSignError),
    /// The wallet's keys are damaged.
    Wallet(WalletError),
}

impl From<PsbtSignError> for PsbtFillError {
    fn from(error: PsbtSignError) -> PsbtFillError {
        PsbtFillError::Psbt(error)
    }
}

impl Wallet {
    /// Adds to `psbt` what the wallet knows of it, and its signatures when asked. What can be refused is looked at before an input is signed: a
    /// nonce serves once, even for an answer that nobody gets.
    ///
    /// # Errors
    ///
    /// [`PsbtFillError`].
    pub(crate) fn fill_psbt(
        &self,
        psbt: &mut Psbt,
        fill: PsbtFill,
        random: &mut NodeRandom,
    ) -> Result<PsbtFilled, PsbtFillError> {
        psbt.add_previous_transactions(
            |input| !input.is_final() && input.previous_transaction.is_none(),
            |txid| Some(self.transactions.get(txid)?.transaction.clone()),
        )
        .map_err(PsbtSignError::from)?;
        check_hash_types(psbt, fill.sighash_type)?;
        if !psbt.will_do_without_transactions(fill.sighash_type) {
            psbt.check_size().map_err(PsbtSignError::from)?;
        }
        let nonces = self.secret_nonces().of_a_payment();
        let filled = self.fill_with(psbt, fill, &nonces, random);
        if filled.is_err() {
            nonces.forget();
        }
        filled
    }

    /// [`Wallet::fill_psbt`] once the payment was looked at; `nonces` are those that it may be given.
    fn fill_with(
        &self,
        psbt: &mut Psbt,
        fill: PsbtFill,
        nonces: &PaymentNonces,
        random: &mut NodeRandom,
    ) -> Result<PsbtFilled, PsbtFillError> {
        let unsigned = UnsignedTransaction::from_psbt(psbt)?;
        let transaction = unsigned.hashed()?;
        let mut served = vec![ServedKeys::default(); psbt.inputs.len()];
        let mut nonce_trouble = None;
        for manager in self.managers.values() {
            let filler = ManagerFiller {
                wallet: self,
                manager,
                transaction: &transaction,
                fill,
                nonces,
                private_parents: OnceCell::new(),
                named_positions: RefCell::default(),
            };
            nonce_trouble = nonce_trouble.max(filler.fill(psbt, &mut served, random)?);
        }
        psbt.drop_needless_transactions();
        psbt.check_size().map_err(PsbtSignError::from)?;
        let is_complete = psbt.is_complete()?;
        Ok(PsbtFilled {
            is_complete,
            nonce_trouble: nonce_trouble.filter(|_| !is_complete),
        })
    }
}

/// The keys that the descriptors before had for an input: another one that has the same has nothing to add. A wallet has its receiving addresses and
/// its change in two descriptors, whose signers are the same.
#[derive(Debug, Clone, Default)]
struct ServedKeys {
    /// Whether an input was looked at by one of them.
    is_visited: bool,
    /// Those known, and those that signed.
    known: BTreeSet<KeyId>,
    signed: BTreeSet<KeyId>,
}

impl ServedKeys {
    fn add(&mut self, position: &KnownPosition) {
        self.known.extend(position.expanded.keys.keys());
        self.signed
            .extend(position.keys.iter().map(|(key_id, _)| *key_id));
    }

    /// Whether `position` has nothing more to say of `key`.
    fn has(&self, key: &KeyId, position: &KnownPosition) -> bool {
        self.signed.contains(key) || (self.known.contains(key) && position.keys.get(key).is_none())
    }
}

/// What a descriptor gives at one position, its private keys when the wallet signs and is open.
struct KnownPosition {
    expanded: ExpandedOutput,
    keys: SigningKeys,
}

impl KnownPosition {
    /// How many keys, scripts and leaves it has: what it takes to put them with others.
    fn size(&self) -> usize {
        let expanded = &self.expanded;
        let leaves = expanded.taproot_outputs.iter();
        let leaf_count: usize = leaves.map(|output| output.leaves.len()).sum();
        let participant_count: usize = expanded.aggregate_keys.values().map(Vec::len).sum();
        expanded.keys.len() + expanded.scripts.len() + leaf_count + participant_count
    }
}

/// One descriptor's part.
struct ManagerFiller<'fill> {
    wallet: &'fill Wallet,
    manager: &'fill DescriptorManager,
    transaction: &'fill SigningTransaction<'fill>,
    fill: PsbtFill,
    nonces: &'fill PaymentNonces,
    /// Its private keys before their positions, once an input has asked for them.
    private_parents: OnceCell<PrivateParents>,
    /// The positions that inputs named by their keys, derived once each. Each is counted as work: there are no more of them than a payment may ask.
    named_positions: RefCell<BTreeMap<i32, Rc<KnownPosition>>>,
}

impl ManagerFiller<'_> {
    /// Why a part of the wallet was not taken, the gravest reason. `served_inputs` has the keys that each input was given by the descriptors before.
    fn fill(
        &self,
        psbt: &mut Psbt,
        served_inputs: &mut [ServedKeys],
        random: &mut NodeRandom,
    ) -> Result<Option<NonceTrouble>, PsbtFillError> {
        let mut nonce_trouble = None;
        for ((index, input), served) in psbt.inputs.iter_mut().enumerate().zip(served_inputs) {
            if input.is_final() {
                continue;
            }
            let Some(script) = script_spent_by(input)? else {
                continue;
            };
            let Some(keystore) = self.keystore_for(&script, input, served)? else {
                continue;
            };
            let signer = InputSigner {
                transaction: self.transaction,
                keystore: &keystore,
                sighash_type: self.fill.sighash_type,
                finalizing: self.fill.finalizing,
                source: SignatureSource::PrivateKeys,
            };
            let (_progress, missing) = signer.sign(index, input, random)?;
            nonce_trouble = nonce_trouble.max(missing.nonce_trouble);
        }
        for output in &mut psbt.outputs {
            let Some(position) = self.manager.position_of(&output.script_pubkey) else {
                continue;
            };
            let position = self.derived(position, PsbtSigning::DescribeOnly)?;
            let mut keystore = Keystore::default();
            keystore.add_expanded(&position.expanded, self.fill.origins);
            describe_output(self.transaction, &keystore, output)?;
        }
        Ok(nonce_trouble)
    }

    /// The keys and scripts of the descriptor for `script`; for a script of someone else's, those of the keys the input names: the wallet may be one of
    /// several signers. `None` when the descriptors before gave the input all that this one has.
    fn keystore_for(
        &self,
        script: &[u8],
        input: &PsbtInput,
        served: &mut ServedKeys,
    ) -> Result<Option<Keystore>, PsbtFillError> {
        let positions = match self.manager.position_of(script) {
            Some(position) => vec![Rc::new(self.derived(position, self.fill.signing)?)],
            None => self.positions_named_by(script, input, served)?,
        };
        if served.is_visited && positions.is_empty() {
            return Ok(None);
        }
        served.is_visited = true;
        let mut keystore = Keystore::default();
        for position in &positions {
            served.add(position);
            self.add_position(&mut keystore, position);
        }
        Ok(Some(keystore))
    }

    /// The positions of the keys that an input names, those that it was given already aside. Several of the keys may be of one position.
    fn positions_named_by(
        &self,
        script: &[u8],
        input: &PsbtInput,
        served: &ServedKeys,
    ) -> Result<Vec<Rc<KnownPosition>>, PsbtFillError> {
        let mut named = BTreeMap::new();
        for key in keys_named_by(script, input) {
            let Some(number) = self.manager.position_of_key(&key) else {
                continue;
            };
            let position = self.named_position(number)?;
            if !served.has(&key.key_id(), &position) {
                named.insert(number, position);
            }
        }
        let size: usize = named.values().map(|position| position.size()).sum();
        self.transaction.count_searches(size)?;
        Ok(named.into_values().collect())
    }

    /// What the descriptor gives at a position that inputs name, derived the first time.
    fn named_position(&self, number: i32) -> Result<Rc<KnownPosition>, PsbtFillError> {
        if let Some(known) = self.named_positions.borrow().get(&number) {
            return Ok(Rc::clone(known));
        }
        let position = Rc::new(self.derived(number, self.fill.signing)?);
        self.transaction
            .count_points(position.expanded.keys.len())?;
        let mut positions = self.named_positions.borrow_mut();
        positions.insert(number, Rc::clone(&position));
        Ok(position)
    }

    fn derived(&self, number: i32, signing: PsbtSigning) -> Result<KnownPosition, PsbtFillError> {
        let expanded = self
            .manager
            .expand_from_cache(number)
            .map_err(|error| PsbtFillError::Wallet(error.into()))?;
        let keys = match signing {
            PsbtSigning::Sign => self.private_keys_at(number)?,
            PsbtSigning::DescribeOnly => SigningKeys::new(),
        };
        Ok(KnownPosition { expanded, keys })
    }

    fn add_position(&self, keystore: &mut Keystore, position: &KnownPosition) {
        keystore.add_expanded(&position.expanded, self.fill.origins);
        if self.fill.signing == PsbtSigning::Sign {
            keystore.sign_together_with(self.nonces);
            for (_, key) in position.keys.iter() {
                keystore.add_key(key.clone());
            }
        }
    }

    /// The private keys at `position`; none from a locked wallet, which then leaves its part unsigned.
    fn private_keys_at(&self, position: i32) -> Result<SigningKeys, PsbtFillError> {
        private_keys_at(self.parents()?, position).map_err(PsbtFillError::Wallet)
    }

    fn parents(&self) -> Result<&PrivateParents, PsbtFillError> {
        if let Some(parents) = self.private_parents.get() {
            return Ok(parents);
        }
        let parents = match self.wallet.private_parents_of(self.manager) {
            Err(WalletError::Locked) => PrivateParents::default(),
            other => other.map_err(PsbtFillError::Wallet)?,
        };
        Ok(self.private_parents.get_or_init(|| parents))
    }
}

/// The script of the coin `input` spends, `None` when the coin is not known.
fn script_spent_by(input: &PsbtInput) -> Result<Option<Vec<u8>>, PsbtSignError> {
    if let Some(output) = &input.witness_utxo {
        return Ok(Some(output.script_pubkey.to_vec()));
    }
    let Some(transaction) = &input.previous_transaction else {
        return Ok(None);
    };
    let index = usize::try_from(input.previous_output.output_index).unwrap_or(usize::MAX);
    let output = transaction
        .outputs
        .get(index)
        .ok_or(PsbtSignError::MissingInputs)?;
    Ok(Some(output.script_pubkey.to_vec()))
}

/// The keys an input names: those told with where they come from, and the output key of a taproot
/// script. An x-only key stands for both keys it may be.
fn keys_named_by(script: &[u8], input: &PsbtInput) -> Vec<PublicKey> {
    let mut keys: Vec<PublicKey> = input
        .key_paths
        .keys()
        .filter_map(|bytes| PublicKey::from_slice(bytes))
        .collect();
    let output_key = match solve(script) {
        ScriptType::WitnessV1Taproot(output_key) => Some(output_key),
        _ => None,
    };
    for x_only in output_key.iter().chain(input.taproot_key_paths.keys()) {
        for prefix in [EVEN_KEY_PREFIX, ODD_KEY_PREFIX] {
            let mut bytes = vec![prefix];
            bytes.extend_from_slice(x_only);
            keys.extend(PublicKey::from_slice(&bytes));
        }
    }
    keys
}
