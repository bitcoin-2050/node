//! Partially signed transactions: a transaction, and beside it what each signer needs and gives
//! (BIP174, version 2 of BIP370, taproot of BIP371, the musig2 fields of BIP373).

pub(crate) mod analysis;
mod combine;
pub(crate) mod covered;
pub mod decode;
pub(crate) mod encode;
pub mod previous;
pub(crate) mod records;
pub mod sign;

pub(crate) use decode::decode_base64_psbt;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bitcoin2050_primitives::{
    OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid, Witness,
};

use crate::script_signing::data::KnownSignatures;
use crate::wallet::descriptor::KeyOrigin;

/// The sequence of an input that says none (BIP370).
const FINAL_SEQUENCE: u32 = u32::MAX;
/// From this number on, a lock time is a time and not a height (`LOCKTIME_THRESHOLD`).
pub(crate) const LOCK_TIME_THRESHOLD: u32 = 500_000_000;

/// The versions of the format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PsbtVersion {
    /// BIP174: the unsigned transaction whole.
    Zero,
    /// BIP370: the transaction in pieces, which may still be added to.
    Two,
}

impl PsbtVersion {
    pub(crate) const fn number(self) -> u32 {
        match self {
            PsbtVersion::Zero => 0,
            PsbtVersion::Two => 2,
        }
    }

    /// The version numbered `number`, `None` for one that does not exist.
    pub(crate) const fn from_number(number: i64) -> Option<PsbtVersion> {
        match number {
            0 => Some(PsbtVersion::Zero),
            2 => Some(PsbtVersion::Two),
            _ => None,
        }
    }
}

/// What a program keeps under its own name: the name, the kind it gives, the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProprietaryField {
    pub(crate) identifier: Vec<u8>,
    pub(crate) subtype: u64,
    pub(crate) value: Vec<u8>,
}

/// The proprietary fields, by whole key.
pub(crate) type ProprietaryFields = BTreeMap<Vec<u8>, ProprietaryField>;
/// The fields of no known kind, by whole key: kept and passed on.
pub(crate) type UnknownFields = BTreeMap<Vec<u8>, Vec<u8>>;
/// Where each public key comes from.
pub(crate) type KeyPaths = BTreeMap<Vec<u8>, KeyOrigin>;
/// For each x-only key, the leaves it signs in, and where it comes from.
pub(crate) type TaprootKeyPaths = BTreeMap<[u8; 32], (BTreeSet<[u8; 32]>, KeyOrigin)>;
/// The participants of each aggregate key.
pub(crate) type MusigParticipants = BTreeMap<[u8; 33], Vec<[u8; 33]>>;
/// An aggregate key and the leaf it signs in, zeros for the key path.
pub(crate) type MusigSession = ([u8; 33], [u8; 32]);
/// The leaf of a signature that is in none.
pub(crate) const NO_LEAF: [u8; 32] = [0; 32];

/// A control block, the shortest first: the one a spend costs least with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ControlBlock(pub(crate) Vec<u8>);

impl PartialOrd for ControlBlock {
    fn partial_cmp(&self, other: &ControlBlock) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ControlBlock {
    fn cmp(&self, other: &ControlBlock) -> std::cmp::Ordering {
        (self.0.len(), &self.0).cmp(&(other.0.len(), &other.0))
    }
}

/// The control blocks of each leaf, by its script and its version.
pub(crate) type TaprootLeafScripts = BTreeMap<(Vec<u8>, u8), BTreeSet<ControlBlock>>;

/// A leaf of a taproot tree, depth first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TreeLeaf {
    pub(crate) depth: u8,
    pub(crate) leaf_version: u8,
    pub(crate) script: Vec<u8>,
}

/// The preimages known, by hash.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Preimages {
    pub(crate) ripemd160: BTreeMap<Vec<u8>, Vec<u8>>,
    pub(crate) sha256: BTreeMap<Vec<u8>, Vec<u8>>,
    pub(crate) hash160: BTreeMap<Vec<u8>, Vec<u8>>,
    pub(crate) hash256: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// One input and what its signers know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PsbtInput {
    pub(crate) previous_output: OutPoint,
    pub(crate) sequence: Option<u32>,
    /// The earliest time this input asks for.
    pub(crate) required_time: Option<u32>,
    /// The earliest height this input asks for.
    pub(crate) required_height: Option<u32>,
    /// The whole transaction that holds the coin spent, always the one that `previous_output` names: it was compared when it was read or found.
    pub(crate) previous_transaction: Option<Arc<Transaction>>,
    /// The coin spent, alone.
    pub(crate) witness_utxo: Option<TransactionOutput>,
    pub(crate) partial_signatures: KnownSignatures,
    pub(crate) sighash_type: Option<i32>,
    pub(crate) redeem_script: Vec<u8>,
    pub(crate) witness_script: Vec<u8>,
    pub(crate) key_paths: KeyPaths,
    pub(crate) preimages: Preimages,
    pub(crate) final_script_sig: Vec<u8>,
    pub(crate) final_witness: Vec<Vec<u8>>,
    pub(crate) taproot_key_signature: Vec<u8>,
    /// The signatures in a leaf, by key and leaf hash.
    pub(crate) taproot_script_signatures: BTreeMap<([u8; 32], [u8; 32]), Vec<u8>>,
    pub(crate) taproot_leaf_scripts: TaprootLeafScripts,
    pub(crate) taproot_key_paths: TaprootKeyPaths,
    pub(crate) taproot_internal_key: Option<[u8; 32]>,
    pub(crate) taproot_merkle_root: Option<[u8; 32]>,
    pub(crate) musig_participants: MusigParticipants,
    pub(crate) musig_public_nonces: BTreeMap<MusigSession, BTreeMap<[u8; 33], Vec<u8>>>,
    pub(crate) musig_partial_signatures: BTreeMap<MusigSession, BTreeMap<[u8; 33], [u8; 32]>>,
    pub(crate) proprietary: ProprietaryFields,
    pub(crate) unknown: UnknownFields,
}

impl PsbtInput {
    /// An input that spends `previous_output`, nothing else known.
    pub(crate) fn new(previous_output: OutPoint, sequence: Option<u32>) -> PsbtInput {
        PsbtInput {
            previous_output,
            sequence,
            required_time: None,
            required_height: None,
            previous_transaction: None,
            witness_utxo: None,
            partial_signatures: KnownSignatures::new(),
            sighash_type: None,
            redeem_script: Vec::new(),
            witness_script: Vec::new(),
            key_paths: KeyPaths::new(),
            preimages: Preimages::default(),
            final_script_sig: Vec::new(),
            final_witness: Vec::new(),
            taproot_key_signature: Vec::new(),
            taproot_script_signatures: BTreeMap::new(),
            taproot_leaf_scripts: TaprootLeafScripts::new(),
            taproot_key_paths: TaprootKeyPaths::new(),
            taproot_internal_key: None,
            taproot_merkle_root: None,
            musig_participants: MusigParticipants::new(),
            musig_public_nonces: BTreeMap::new(),
            musig_partial_signatures: BTreeMap::new(),
            proprietary: ProprietaryFields::new(),
            unknown: UnknownFields::new(),
        }
    }

    /// Whether its final scripts are there. They are not verified here.
    pub(crate) fn is_final(&self) -> bool {
        !self.final_script_sig.is_empty() || !self.final_witness.is_empty()
    }

    /// The coin it spends: from the whole transaction, or alone.
    pub(crate) fn spent_output(&self) -> Option<&TransactionOutput> {
        let Some(transaction) = &self.previous_transaction else {
            return self.witness_utxo.as_ref();
        };
        let index = usize::try_from(self.previous_output.output_index).ok()?;
        transaction.outputs.get(index)
    }
}

/// One output and what lets its owner recognize it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PsbtOutput {
    pub(crate) amount_sats: i64,
    pub(crate) script_pubkey: Vec<u8>,
    pub(crate) redeem_script: Vec<u8>,
    pub(crate) witness_script: Vec<u8>,
    pub(crate) key_paths: KeyPaths,
    pub(crate) taproot_internal_key: Option<[u8; 32]>,
    pub(crate) taproot_tree: Vec<TreeLeaf>,
    pub(crate) taproot_key_paths: TaprootKeyPaths,
    pub(crate) musig_participants: MusigParticipants,
    pub(crate) proprietary: ProprietaryFields,
    pub(crate) unknown: UnknownFields,
}

impl PsbtOutput {
    /// An output that pays `amount_sats` to `script_pubkey`, nothing else known.
    pub(crate) fn new(amount_sats: i64, script_pubkey: Vec<u8>) -> PsbtOutput {
        PsbtOutput {
            amount_sats,
            script_pubkey,
            redeem_script: Vec::new(),
            witness_script: Vec::new(),
            key_paths: KeyPaths::new(),
            taproot_internal_key: None,
            taproot_tree: Vec::new(),
            taproot_key_paths: TaprootKeyPaths::new(),
            musig_participants: MusigParticipants::new(),
            proprietary: ProprietaryFields::new(),
            unknown: UnknownFields::new(),
        }
    }
}

/// An extended public key of the signers, as serialized: 4 bytes of version, then the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GlobalKey {
    pub(crate) serialized: [u8; records::EXTENDED_KEY_BYTES],
    pub(crate) origin: KeyOrigin,
}

/// Which parts of the transaction may still change (BIP370, `PSBT_GLOBAL_TX_MODIFIABLE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ModifiableFlags(pub(crate) u8);

impl ModifiableFlags {
    /// Inputs may be added.
    pub(crate) const INPUTS: u8 = 1 << 0;
    /// Outputs may be added.
    pub(crate) const OUTPUTS: u8 = 1 << 1;
    /// A signature covers one output alone, at its own position.
    pub(crate) const HAS_SIGHASH_SINGLE: u8 = 1 << 2;

    pub(crate) const fn has(self, flag: u8) -> bool {
        self.0 & flag != 0
    }
}

/// A partially signed transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Psbt {
    pub(crate) version: PsbtVersion,
    pub(crate) transaction_version: i32,
    /// The lock time when no input asks for one.
    pub(crate) fallback_lock_time: Option<u32>,
    pub(crate) modifiable: Option<ModifiableFlags>,
    /// The signers' extended keys, in the order they are written.
    pub(crate) global_keys: Vec<GlobalKey>,
    pub(crate) inputs: Vec<PsbtInput>,
    pub(crate) outputs: Vec<PsbtOutput>,
    pub(crate) proprietary: ProprietaryFields,
    pub(crate) unknown: UnknownFields,
}

/// The inputs ask for lock times that no transaction can satisfy together: a height for one, a
/// time for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConflictingLockTimes;

impl Psbt {
    /// `transaction`, its signatures left out, as a new PSBT.
    pub(crate) fn from_transaction(transaction: &Transaction, version: PsbtVersion) -> Psbt {
        let inputs = transaction
            .inputs
            .iter()
            .map(|input| PsbtInput::new(input.previous_output, Some(input.sequence)));
        let outputs = transaction
            .outputs
            .iter()
            .map(|output| PsbtOutput::new(output.value.0, output.script_pubkey.to_vec()));
        Psbt {
            version,
            transaction_version: transaction.version,
            fallback_lock_time: Some(transaction.lock_time),
            modifiable: None,
            global_keys: Vec::new(),
            inputs: inputs.collect(),
            outputs: outputs.collect(),
            proprietary: ProprietaryFields::new(),
            unknown: UnknownFields::new(),
        }
    }

    /// The lock time (BIP370): the latest the inputs ask for, a height rather than a time when
    /// either would do, else the fallback.
    ///
    /// # Errors
    ///
    /// [`ConflictingLockTimes`].
    pub(crate) fn lock_time(&self) -> Result<u32, ConflictingLockTimes> {
        let fallback = self.fallback_lock_time.unwrap_or(0);
        if self.version == PsbtVersion::Zero {
            return Ok(fallback);
        }
        let mut latest_time = Some(0_u32);
        let mut latest_height = Some(0_u32);
        for input in &self.inputs {
            if input.required_time.is_none() && input.required_height.is_none() {
                continue;
            }
            latest_time = later(latest_time, input.required_time);
            latest_height = later(latest_height, input.required_height);
        }
        match (latest_height, latest_time) {
            (None, None) => Err(ConflictingLockTimes),
            (Some(height), _) if height > 0 => Ok(height),
            (_, Some(time)) if time > 0 => Ok(time),
            (_, _) => Ok(fallback),
        }
    }

    /// The transaction to sign, without a signature.
    ///
    /// # Errors
    ///
    /// [`ConflictingLockTimes`].
    pub(crate) fn unsigned_transaction(&self) -> Result<Transaction, ConflictingLockTimes> {
        let inputs = self.inputs.iter().map(|input| TransactionInput {
            previous_output: input.previous_output,
            script_sig: Vec::new(),
            sequence: input.sequence.unwrap_or(FINAL_SEQUENCE),
            witness: Witness::default(),
        });
        let outputs = self.outputs.iter().map(|output| TransactionOutput {
            value: SerializedAmount(output.amount_sats),
            script_pubkey: output.script_pubkey.clone().into(),
        });
        Ok(Transaction {
            version: self.transaction_version,
            inputs: inputs.collect(),
            outputs: outputs.collect(),
            lock_time: self.lock_time()?,
        })
    }

    /// What tells two PSBTs of one transaction (BIP370): its txid, the sequences left out in
    /// version 2, where they may differ.
    ///
    /// # Errors
    ///
    /// [`ConflictingLockTimes`].
    pub(crate) fn unique_id(&self) -> Result<Txid, ConflictingLockTimes> {
        let mut transaction = self.unsigned_transaction()?;
        if self.version == PsbtVersion::Two {
            for input in &mut transaction.inputs {
                input.sequence = 0;
            }
        }
        Ok(transaction.txid())
    }
}

/// The later of a lock kept so far and the one an input asks for; `None` once an input that asks
/// for one asks for none of this kind.
fn later(kept: Option<u32>, asked: Option<u32>) -> Option<u32> {
    match (kept, asked) {
        (Some(kept), Some(asked)) => Some(kept.max(asked)),
        (Some(_) | None, None) | (None, Some(_)) => None,
    }
}

#[cfg(test)]
mod stranger_tests;
#[cfg(test)]
mod tests;
