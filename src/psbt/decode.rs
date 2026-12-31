//! A PSBT read. Whatever is read comes from anyone: each length is checked before it is trusted,
//! and nothing is kept that its writer did not send.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use bitcoin2050_primitives::{
    ByteReader, DecodeError, DecodeErrorKind, Hash256, OutPoint, SerializedAmount, Transaction,
    TransactionOutput, Txid,
};

use super::records::{EXTENDED_KEY_BYTES, MAGIC, PROPRIETARY, global, input, output};
use super::{
    ControlBlock, GlobalKey, KeyPaths, LOCK_TIME_THRESHOLD, ModifiableFlags, MusigParticipants,
    MusigSession, NO_LEAF, ProprietaryField, ProprietaryFields, Psbt, PsbtInput, PsbtOutput,
    PsbtVersion, TaprootKeyPaths, TreeLeaf, UnknownFields,
};
use crate::hex_transaction::decode_legacy;
use crate::rpc::auth::decode_base64;
use crate::rpc::json::hex_string;
use crate::rpc::script_display::is_strict_signature;
use crate::wallet::descriptor::KeyOrigin;
use crate::wallet::hashes::hash160;
use crate::wallet::keys::PublicKey;
use crate::wallet::keys::path::{ChildNumber, KeyPath};
use crate::wallet::serialize::read_var_bytes;

/// The amount that stands for no output.
const NO_OUTPUT_AMOUNT: i64 = -1;
/// A master key's fingerprint, and each step of a path from it.
const PATH_STEP_BYTES: usize = 4;
/// A Schnorr signature, without and with its hash type.
const SCHNORR_BYTES: std::ops::RangeInclusive<usize> = 64..=65;
/// A public nonce of musig2: two points.
const MUSIG_PUBLIC_NONCE_BYTES: usize = 66;
/// The bit of a leaf version that is the parity of the output key, in a control block.
const LEAF_VERSION_PARITY_BIT: u8 = 1;
/// The deepest leaf of a taproot tree (BIP341).
const MAX_TREE_DEPTH: u8 = 128;
/// Where the fields of a serialized extended key start (BIP32).
const EXTENDED_KEY_DEPTH_AT: usize = 4;
const EXTENDED_KEY_PARENT_AT: usize = 5;
const EXTENDED_KEY_CHAIN_CODE_AT: usize = 13;
const EXTENDED_KEY_PUBLIC_KEY_AT: usize = 45;

/// Why bytes are not a PSBT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtDecodeError(String);

impl PsbtDecodeError {
    fn new(reason: &str) -> PsbtDecodeError {
        PsbtDecodeError(reason.to_owned())
    }
}

impl fmt::Display for PsbtDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for PsbtDecodeError {}

impl From<DecodeError> for PsbtDecodeError {
    fn from(error: DecodeError) -> PsbtDecodeError {
        PsbtDecodeError(error.to_string())
    }
}

fn refused<T>(reason: &str) -> Result<T, PsbtDecodeError> {
    Err(PsbtDecodeError::new(reason))
}

/// One record: its whole key, the kind and the data in it, and its value.
#[derive(Debug, Clone, Copy)]
struct Record<'bytes> {
    key: &'bytes [u8],
    kind: u64,
    key_data: &'bytes [u8],
    value: &'bytes [u8],
}

/// The records of the next map of `reader`, each key once, up to its end. `map_name` names it in an
/// error, and `missing_end` is said of one that does not end.
fn read_map<'bytes>(
    reader: &mut ByteReader<'bytes>,
    map_name: &str,
    missing_end: &str,
) -> Result<Vec<Record<'bytes>>, PsbtDecodeError> {
    let mut records = Vec::new();
    let mut seen_keys = BTreeSet::new();
    while reader.unread_byte_count() > 0 {
        let key = read_var_bytes(reader)?;
        if key.is_empty() {
            return Ok(records);
        }
        if !seen_keys.insert(key) {
            return Err(PsbtDecodeError::new(&format!(
                "Duplicate Key, {map_name} key \"{}\" already provided",
                hex_string(key)
            )));
        }
        let mut key_reader = ByteReader::new(key);
        let kind = key_reader.read_compact_size()?;
        records.push(Record {
            key,
            kind,
            key_data: key_reader.unread_bytes(),
            value: read_var_bytes(reader)?,
        });
    }
    Err(PsbtDecodeError::new(missing_end))
}

/// The PSBT of a Base64 text.
///
/// # Errors
///
/// [`PsbtDecodeError`].
pub(crate) fn decode_base64_psbt(text: &str) -> Result<Psbt, PsbtDecodeError> {
    let Some(bytes) = decode_base64(text) else {
        return refused("invalid base64");
    };
    decode_psbt(&bytes)
}

/// The PSBT of `bytes`, all of them.
///
/// # Errors
///
/// [`PsbtDecodeError`].
pub fn decode_psbt(bytes: &[u8]) -> Result<Psbt, PsbtDecodeError> {
    let mut reader = ByteReader::new(bytes);
    if reader.read_bytes(MAGIC.len())? != MAGIC {
        return refused("Invalid PSBT magic bytes");
    }
    let header = GlobalMap::read(&mut reader)?;
    let (mut psbt, declared) = header.into_psbt()?;
    read_inputs(&mut reader, &mut psbt, declared.input_count)?;
    read_outputs(&mut reader, &mut psbt, declared.output_count)?;
    if reader.unread_byte_count() > 0 {
        return refused("extra data after PSBT");
    }
    Ok(psbt)
}

/// `value` read whole by `read`.
fn exactly<'value, T>(
    value: &'value [u8],
    read: impl FnOnce(&mut ByteReader<'value>) -> Result<T, DecodeError>,
) -> Result<T, PsbtDecodeError> {
    const NOT_THE_STATED_SIZE: &str = "Size of value was not the stated size";
    let mut reader = ByteReader::new(value);
    let result = match read(&mut reader) {
        // It asks for more than its size says: what follows it is another record's.
        Err(error) if matches!(error.kind, DecodeErrorKind::UnexpectedEnd { .. }) => {
            return refused(NOT_THE_STATED_SIZE);
        }
        result => result?,
    };
    if reader.unread_byte_count() > 0 {
        return refused(NOT_THE_STATED_SIZE);
    }
    Ok(result)
}

fn hash_of(value: &[u8]) -> Result<[u8; 32], PsbtDecodeError> {
    exactly(value, ByteReader::read_array)
}

fn number_of(value: &[u8]) -> Result<u32, PsbtDecodeError> {
    exactly(value, ByteReader::read_u32_le)
}

/// Refuses a key whose data is not `data_bytes` long; the size it names counts the kind too.
fn expect_key_data(
    record: &Record<'_>,
    data_bytes: usize,
    name: &str,
) -> Result<(), PsbtDecodeError> {
    if record.key_data.len() == data_bytes {
        return Ok(());
    }
    refused(&format!(
        "Size of key was not {} for the type {name}",
        data_bytes.saturating_add(1)
    ))
}

/// The key data as an array: its size was checked, or is refused here.
fn key_array<const N: usize>(record: &Record<'_>, name: &str) -> Result<[u8; N], PsbtDecodeError> {
    expect_key_data(record, N, name)?;
    exactly(record.key_data, ByteReader::read_array)
}

/// Zeros stand for an absent key or root.
fn unless_zeros(bytes: [u8; 32]) -> Option<[u8; 32]> {
    (bytes != [0; 32]).then_some(bytes)
}

fn insert_unknown(unknown: &mut UnknownFields, record: &Record<'_>) {
    unknown.insert(record.key.to_vec(), record.value.to_vec());
}

fn insert_proprietary(
    fields: &mut ProprietaryFields,
    record: &Record<'_>,
) -> Result<(), PsbtDecodeError> {
    let mut reader = ByteReader::new(record.key_data);
    let identifier = read_var_bytes(&mut reader)?.to_vec();
    let subtype = reader.read_compact_size()?;
    fields.insert(
        record.key.to_vec(),
        ProprietaryField {
            identifier,
            subtype,
            value: record.value.to_vec(),
        },
    );
    Ok(())
}

/// A fingerprint, then the steps of a path.
fn key_origin(bytes: &[u8]) -> Result<KeyOrigin, PsbtDecodeError> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(PATH_STEP_BYTES) {
        return refused("Invalid length for HD key path");
    }
    let mut reader = ByteReader::new(bytes);
    let fingerprint = reader.read_array()?;
    let mut steps = Vec::with_capacity(reader.unread_byte_count() / PATH_STEP_BYTES);
    while reader.unread_byte_count() > 0 {
        steps.push(ChildNumber::from_encoded(reader.read_u32_le()?));
    }
    Ok(KeyOrigin {
        fingerprint,
        path: KeyPath::from_steps(steps),
    })
}

/// A public key as bytes, on the curve.
fn public_key(bytes: &[u8]) -> Result<Vec<u8>, PsbtDecodeError> {
    if PublicKey::from_slice(bytes).is_none() {
        return refused("Invalid pubkey");
    }
    Ok(bytes.to_vec())
}

/// Whether `record`'s key data has the size of a public key, compressed or not.
fn has_public_key_size(record: &Record<'_>) -> bool {
    matches!(record.key_data.len(), 33 | 65)
}

fn insert_key_path(paths: &mut KeyPaths, record: &Record<'_>) -> Result<(), PsbtDecodeError> {
    if !has_public_key_size(record) {
        return refused("Size of key was not the expected size for the type BIP32 keypath");
    }
    paths.insert(public_key(record.key_data)?, key_origin(record.value)?);
    Ok(())
}

/// The leaves a key signs in, then where the key comes from.
fn insert_taproot_key_path(
    paths: &mut TaprootKeyPaths,
    record: &Record<'_>,
    side: &str,
) -> Result<(), PsbtDecodeError> {
    let key = key_array(record, &format!("{side} Taproot BIP32 Keypath"))?;
    let mut reader = ByteReader::new(record.value);
    let Ok(leaf_hashes) = leaf_hashes_of(&mut reader) else {
        return refused(&format!(
            "{side} Taproot BIP32 keypath has an invalid length"
        ));
    };
    let origin = key_origin(reader.unread_bytes())?;
    paths.insert(key, (leaf_hashes, origin));
    Ok(())
}

/// The hashes of the leaves that a key signs for, after how many they are.
fn leaf_hashes_of(reader: &mut ByteReader<'_>) -> Result<BTreeSet<[u8; 32]>, DecodeError> {
    let leaf_count = reader.read_size_or_count()?;
    let mut leaf_hashes = BTreeSet::new();
    for _ in 0..leaf_count {
        leaf_hashes.insert(reader.read_array()?);
    }
    Ok(leaf_hashes)
}

/// A compressed public key on the curve.
fn compressed_key(bytes: [u8; 33], what: &str) -> Result<[u8; 33], PsbtDecodeError> {
    if PublicKey::from_slice(&bytes).is_none() {
        return refused(&format!("{what} is invalid"));
    }
    Ok(bytes)
}

fn insert_musig_participants(
    participants: &mut MusigParticipants,
    record: &Record<'_>,
    side: &str,
) -> Result<(), PsbtDecodeError> {
    let name = format!("{side} MuSig2 Participants Pubkeys");
    let aggregate = compressed_key(
        key_array(record, &name)?,
        &format!("{side} musig2 aggregate pubkey"),
    )?;
    let (keys, rest) = record.value.as_chunks::<33>();
    let mut members = Vec::with_capacity(keys.len());
    for key in keys {
        members.push(compressed_key(
            *key,
            &format!("{side} musig2 participant pubkey"),
        )?);
    }
    if !rest.is_empty() {
        return refused(&format!(
            "{side} musig2 participants pubkeys value size is not a multiple of 33"
        ));
    }
    participants.insert(aggregate, members);
    Ok(())
}

/// The participant, then the session: the aggregate key and the leaf, zeros without one.
fn musig_session(
    record: &Record<'_>,
    what: &str,
) -> Result<([u8; 33], MusigSession), PsbtDecodeError> {
    let mut reader = ByteReader::new(record.key_data);
    let has_leaf = match record.key_data.len() {
        66 => false,
        98 => true,
        _ => {
            return refused(&format!(
                "Input musig2 {what} key is not expected size of 67 or 99 bytes"
            ));
        }
    };
    let participant = reader.read_array()?;
    let aggregate = compressed_key(reader.read_array()?, "musig2 aggregate pubkey")?;
    let participant = compressed_key(participant, "musig2 participant pubkey")?;
    let leaf_hash = if has_leaf {
        reader.read_array()?
    } else {
        NO_LEAF
    };
    Ok((participant, (aggregate, leaf_hash)))
}

/// What the global map says of the rest.
#[derive(Debug, Clone, Copy)]
struct DeclaredCounts {
    input_count: usize,
    output_count: usize,
}

/// The global map, before its version is judged.
#[derive(Default)]
struct GlobalMap {
    unsigned_transaction: Option<Transaction>,
    global_keys: Vec<GlobalKey>,
    transaction_version: Option<i32>,
    fallback_lock_time: Option<u32>,
    input_count: Option<usize>,
    output_count: Option<usize>,
    modifiable: Option<ModifiableFlags>,
    version: u32,
    proprietary: ProprietaryFields,
    unknown: UnknownFields,
}

impl GlobalMap {
    fn read(reader: &mut ByteReader<'_>) -> Result<GlobalMap, PsbtDecodeError> {
        let mut map = GlobalMap::default();
        let missing_end = "Separator is missing at the end of the global map";
        for record in read_map(reader, "global", missing_end)? {
            map.apply(&record)?;
        }
        sort_global_keys(&mut map.global_keys);
        Ok(map)
    }

    fn apply(&mut self, record: &Record<'_>) -> Result<(), PsbtDecodeError> {
        match u8::try_from(record.kind).unwrap_or(u8::MAX) {
            global::UNSIGNED_TRANSACTION => {
                expect_key_data(record, 0, "Global Unsigned TX")?;
                self.unsigned_transaction = Some(unsigned_transaction(record.value)?);
            }
            global::EXTENDED_KEY => {
                let serialized = key_array(record, "Global XPUB")?;
                check_extended_key(&serialized)?;
                self.global_keys.push(GlobalKey {
                    serialized,
                    origin: key_origin(record.value)?,
                });
            }
            global::TRANSACTION_VERSION => {
                expect_key_data(record, 0, "Global Transaction Version")?;
                self.transaction_version = Some(exactly(record.value, ByteReader::read_i32_le)?);
            }
            global::FALLBACK_LOCK_TIME => {
                expect_key_data(record, 0, "Global Fallback Locktime")?;
                self.fallback_lock_time = Some(number_of(record.value)?);
            }
            global::INPUT_COUNT => {
                expect_key_data(record, 0, "Global Input Count")?;
                self.input_count = Some(exactly(record.value, ByteReader::read_size_or_count)?);
            }
            global::OUTPUT_COUNT => {
                expect_key_data(record, 0, "Global Output Count")?;
                self.output_count = Some(exactly(record.value, ByteReader::read_size_or_count)?);
            }
            global::MODIFIABLE => {
                expect_key_data(record, 0, "Global TX Modifiable Flags")?;
                let flags = exactly(record.value, ByteReader::read_u8)?;
                self.modifiable = Some(ModifiableFlags(flags));
            }
            global::VERSION => {
                expect_key_data(record, 0, "Global PSBT Version")?;
                self.version = number_of(record.value)?;
                if self.version > PsbtVersion::Two.number() {
                    return refused("Unsupported version number");
                }
            }
            PROPRIETARY => insert_proprietary(&mut self.proprietary, record)?,
            _ => insert_unknown(&mut self.unknown, record),
        }
        Ok(())
    }

    /// The PSBT the map begins, its inputs and outputs to come, except for those version 0 gives
    /// with its transaction.
    fn into_psbt(self) -> Result<(Psbt, DeclaredCounts), PsbtDecodeError> {
        match self.version {
            0 => self.into_version_0(),
            1 => refused("There is no PSBT version 1"),
            _ => self.into_version_2(),
        }
    }

    fn into_version_0(self) -> Result<(Psbt, DeclaredCounts), PsbtDecodeError> {
        let Some(transaction) = self.unsigned_transaction else {
            return refused("No unsigned transaction was provided");
        };
        let version_2_fields = [
            (self.transaction_version.is_some(), "PSBT_GLOBAL_TX_VERSION"),
            (
                self.fallback_lock_time.is_some(),
                "PSBT_GLOBAL_FALLBACK_LOCKTIME",
            ),
            (self.input_count.is_some(), "PSBT_GLOBAL_INPUT_COUNT"),
            (self.output_count.is_some(), "PSBT_GLOBAL_OUTPUT_COUNT"),
            (self.modifiable.is_some(), "PSBT_GLOBAL_TX_MODIFIABLE"),
        ];
        for (is_present, name) in version_2_fields {
            if is_present {
                return refused(&format!("{name} is not allowed in PSBTv0"));
            }
        }
        let mut psbt = Psbt::from_transaction(&transaction, PsbtVersion::Zero);
        psbt.global_keys = self.global_keys;
        psbt.proprietary = self.proprietary;
        psbt.unknown = self.unknown;
        let declared = DeclaredCounts {
            input_count: transaction.inputs.len(),
            output_count: transaction.outputs.len(),
        };
        Ok((psbt, declared))
    }

    fn into_version_2(self) -> Result<(Psbt, DeclaredCounts), PsbtDecodeError> {
        let Some(transaction_version) = self.transaction_version else {
            return refused("PSBT_GLOBAL_TX_VERSION is required in PSBTv2");
        };
        let Some(input_count) = self.input_count else {
            return refused("PSBT_GLOBAL_INPUT_COUNT is required in PSBTv2");
        };
        let Some(output_count) = self.output_count else {
            return refused("PSBT_GLOBAL_OUTPUT_COUNT is required in PSBTv2");
        };
        if self.unsigned_transaction.is_some() {
            return refused("PSBT_GLOBAL_UNSIGNED_TX is not allowed in PSBTv2");
        }
        let psbt = Psbt {
            version: PsbtVersion::Two,
            transaction_version,
            fallback_lock_time: self.fallback_lock_time,
            modifiable: self.modifiable,
            global_keys: self.global_keys,
            inputs: Vec::new(),
            outputs: Vec::new(),
            proprietary: self.proprietary,
            unknown: self.unknown,
        };
        let declared = DeclaredCounts {
            input_count,
            output_count,
        };
        Ok((psbt, declared))
    }
}

/// The transaction of a version 0, which carries no signature.
fn unsigned_transaction(bytes: &[u8]) -> Result<Transaction, PsbtDecodeError> {
    let transaction = decode_legacy(bytes)?;
    let is_unsigned = transaction
        .inputs
        .iter()
        .all(|input| input.script_sig.is_empty() && !input.has_witness());
    if !is_unsigned {
        return refused("Unsigned tx does not have empty scriptSigs and scriptWitnesses.");
    }
    Ok(transaction)
}

/// The keys in the order they are written: by origin (the fingerprint, then the shorter path), then
/// by public key and chain code; the first of two that share all of it is kept.
pub(super) fn sort_global_keys(keys: &mut Vec<GlobalKey>) {
    let order = |key: &GlobalKey| {
        let steps: Vec<u32> = key
            .origin
            .path
            .steps()
            .iter()
            .map(|step| step.encoded())
            .collect();
        let part =
            |start: usize, end: usize| key.serialized.get(start..end).unwrap_or(&[]).to_vec();
        (
            key.origin.fingerprint,
            steps.len(),
            steps,
            part(EXTENDED_KEY_PUBLIC_KEY_AT, EXTENDED_KEY_BYTES),
            part(EXTENDED_KEY_CHAIN_CODE_AT, EXTENDED_KEY_PUBLIC_KEY_AT),
        )
    };
    keys.sort_by_key(order);
    keys.dedup_by_key(|key| order(key));
}

/// A public key on the curve, and no parent for a master key (BIP32).
fn check_extended_key(serialized: &[u8; EXTENDED_KEY_BYTES]) -> Result<(), PsbtDecodeError> {
    let part = |start: usize, end: usize| serialized.get(start..end).unwrap_or(&[]);
    let is_master = part(EXTENDED_KEY_DEPTH_AT, EXTENDED_KEY_PARENT_AT) == [0];
    let parent_and_number = part(EXTENDED_KEY_PARENT_AT, EXTENDED_KEY_CHAIN_CODE_AT);
    if is_master && parent_and_number.iter().any(|byte| *byte != 0) {
        return refused("Invalid pubkey");
    }
    public_key(part(EXTENDED_KEY_PUBLIC_KEY_AT, EXTENDED_KEY_BYTES)).map(|_| ())
}

fn read_inputs(
    reader: &mut ByteReader<'_>,
    psbt: &mut Psbt,
    declared_count: usize,
) -> Result<(), PsbtDecodeError> {
    let mut known = std::mem::take(&mut psbt.inputs).into_iter();
    while reader.unread_byte_count() > 0 && psbt.inputs.len() < declared_count {
        let records = read_map(
            reader,
            "input",
            "Separator is missing at the end of an input map",
        )?;
        let input = match psbt.version {
            PsbtVersion::Zero => {
                let Some(input) = known.next() else {
                    break;
                };
                input
            }
            PsbtVersion::Two => PsbtInput::new(previous_output_of(&records)?, None),
        };
        psbt.inputs
            .push(filled_input(input, &records, psbt.version)?);
    }
    if psbt.inputs.len() != declared_count {
        return refused("Inputs provided does not match the number of inputs in transaction.");
    }
    Ok(())
}

/// The coin a version 2 input spends, which it must name.
fn previous_output_of(records: &[Record<'_>]) -> Result<OutPoint, PsbtDecodeError> {
    let value_of = |kind: u8| {
        records
            .iter()
            .find(|record| record.kind == u64::from(kind) && record.key_data.is_empty())
            .map(|record| record.value)
    };
    let Some(txid) = value_of(input::PREVIOUS_TXID) else {
        return refused("Previous TXID is required in PSBTv2");
    };
    let Some(output_index) = value_of(input::OUTPUT_INDEX) else {
        return refused("Previous output's index is required in PSBTv2");
    };
    Ok(OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes(hash_of(txid)?)),
        output_index: number_of(output_index)?,
    })
}

/// `input` with what `records` say of it.
fn filled_input(
    mut input: PsbtInput,
    records: &[Record<'_>],
    version: PsbtVersion,
) -> Result<PsbtInput, PsbtDecodeError> {
    for record in records {
        apply_input_record(&mut input, record, version)?;
    }
    let Some(transaction) = &input.previous_transaction else {
        return Ok(input);
    };
    if transaction.txid() != input.previous_output.txid {
        return refused("Non-witness UTXO does not match outpoint hash");
    }
    if input.spent_output().is_none() {
        return refused("Input specifies output index that does not exist");
    }
    Ok(input)
}

/// The fields of BIP174, then those of the later versions.
fn apply_input_record(
    input: &mut PsbtInput,
    record: &Record<'_>,
    version: PsbtVersion,
) -> Result<(), PsbtDecodeError> {
    match u8::try_from(record.kind).unwrap_or(u8::MAX) {
        input::PREVIOUS_TRANSACTION => {
            expect_key_data(record, 0, "Input Non-witness UTXO")?;
            let transaction = exactly(record.value, Transaction::decode)?;
            input.previous_transaction = Some(Arc::new(transaction));
        }
        input::WITNESS_UTXO => {
            expect_key_data(record, 0, "Input Witness UTXO")?;
            input.witness_utxo = transaction_output(record.value)?;
        }
        input::PARTIAL_SIGNATURE => insert_partial_signature(input, record)?,
        input::SIGHASH_TYPE => {
            expect_key_data(record, 0, "Input Sighash Type")?;
            input.sighash_type = Some(exactly(record.value, ByteReader::read_i32_le)?);
        }
        input::REDEEM_SCRIPT => {
            expect_key_data(record, 0, "Input redeemScript")?;
            input.redeem_script = record.value.to_vec();
        }
        input::WITNESS_SCRIPT => {
            expect_key_data(record, 0, "Input witnessScript")?;
            input.witness_script = record.value.to_vec();
        }
        input::KEY_PATH => insert_key_path(&mut input.key_paths, record)?,
        input::FINAL_SCRIPT_SIG => {
            expect_key_data(record, 0, "Input Final scriptSig")?;
            input.final_script_sig = record.value.to_vec();
        }
        input::FINAL_WITNESS => {
            expect_key_data(record, 0, "Input Final scriptWitness")?;
            input.final_witness = witness_stack(record.value)?;
        }
        input::RIPEMD160 | input::SHA256 | input::HASH160 | input::HASH256 => {
            insert_preimage(input, record)?;
        }
        input::PREVIOUS_TXID
        | input::OUTPUT_INDEX
        | input::SEQUENCE
        | input::REQUIRED_TIME
        | input::REQUIRED_HEIGHT => apply_version_2_record(input, record, version)?,
        input::TAPROOT_KEY_SIGNATURE..=input::MUSIG_PARTIAL_SIGNATURE => {
            apply_taproot_record(input, record)?;
        }
        PROPRIETARY => insert_proprietary(&mut input.proprietary, record)?,
        _ => insert_unknown(&mut input.unknown, record),
    }
    Ok(())
}

/// An amount and a script; the amount of -1 stands for nothing.
fn transaction_output(value: &[u8]) -> Result<Option<TransactionOutput>, PsbtDecodeError> {
    let mut reader = ByteReader::new(value);
    let amount = reader.read_i64_le()?;
    let script = read_var_bytes(&mut reader)?;
    if reader.unread_byte_count() > 0 {
        return refused("Size of value was not the stated size");
    }
    Ok((amount != NO_OUTPUT_AMOUNT).then(|| TransactionOutput {
        value: SerializedAmount(amount),
        script_pubkey: script.into(),
    }))
}

/// The elements of a witness, whose count is not trusted to make room.
fn witness_stack(value: &[u8]) -> Result<Vec<Vec<u8>>, PsbtDecodeError> {
    exactly(value, |reader| {
        let element_count = reader.read_size_or_count()?;
        let mut stack = Vec::new();
        for _ in 0..element_count {
            stack.push(read_var_bytes(reader)?.to_vec());
        }
        Ok(stack)
    })
}

fn insert_partial_signature(
    input: &mut PsbtInput,
    record: &Record<'_>,
) -> Result<(), PsbtDecodeError> {
    if !has_public_key_size(record) {
        return refused(
            "Size of key was not the expected size for the type partial signature pubkey",
        );
    }
    let key = public_key(record.key_data)?;
    if !is_strict_signature(record.value) {
        return refused("Signature is not a valid encoding");
    }
    input
        .partial_signatures
        .entry(hash160(&key))
        .or_insert_with(|| (key, record.value.to_vec()));
    Ok(())
}

fn insert_preimage(input: &mut PsbtInput, record: &Record<'_>) -> Result<(), PsbtDecodeError> {
    let preimages = &mut input.preimages;
    let (known, hash_bytes, name) = match u8::try_from(record.kind).unwrap_or(u8::MAX) {
        input::RIPEMD160 => (&mut preimages.ripemd160, 20, "Input RIPEMD160 Preimage"),
        input::SHA256 => (&mut preimages.sha256, 32, "Input SHA256 Preimage"),
        input::HASH160 => (&mut preimages.hash160, 20, "Input Hash160 Preimage"),
        _ => (&mut preimages.hash256, 32, "Input Hash256 Preimage"),
    };
    expect_key_data(record, hash_bytes, name)?;
    known.insert(record.key_data.to_vec(), record.value.to_vec());
    Ok(())
}

/// The fields that take the place of the whole transaction in version 2 (BIP370).
fn apply_version_2_record(
    input: &mut PsbtInput,
    record: &Record<'_>,
    version: PsbtVersion,
) -> Result<(), PsbtDecodeError> {
    let (key_name, field_name) = match u8::try_from(record.kind).unwrap_or(u8::MAX) {
        input::PREVIOUS_TXID => ("Input Previous TXID", "Previous txid"),
        input::OUTPUT_INDEX => ("Input Previous Output's Index", "Previous output's index"),
        input::SEQUENCE => ("Input Sequence", "Sequence"),
        input::REQUIRED_TIME => (
            "Input Required Time Based Locktime",
            "Required time based locktime",
        ),
        _ => (
            "Input Required Height Based Locktime",
            "Required height based locktime",
        ),
    };
    expect_key_data(record, 0, key_name)?;
    if version == PsbtVersion::Zero {
        return refused(&format!("{field_name} is not allowed in PSBTv0"));
    }
    match u8::try_from(record.kind).unwrap_or(u8::MAX) {
        input::SEQUENCE => input.sequence = Some(number_of(record.value)?),
        input::REQUIRED_TIME => input.required_time = Some(required_time(record.value)?),
        input::REQUIRED_HEIGHT => input.required_height = Some(required_height(record.value)?),
        // The coin spent was read first, for the input to exist.
        _ => {}
    }
    Ok(())
}

fn required_time(value: &[u8]) -> Result<u32, PsbtDecodeError> {
    let time = number_of(value)?;
    if time < LOCK_TIME_THRESHOLD {
        return refused("Required time based locktime is invalid (less than 500000000)");
    }
    Ok(time)
}

fn required_height(value: &[u8]) -> Result<u32, PsbtDecodeError> {
    let height = number_of(value)?;
    if height >= LOCK_TIME_THRESHOLD {
        return refused(
            "Required height based locktime is invalid (greater than or equal to 500000000)",
        );
    }
    if height == 0 {
        return refused("Required height based locktime is invalid (0)");
    }
    Ok(height)
}

/// A Schnorr signature, with or without its hash type.
fn schnorr_signature(value: &[u8], what: &str) -> Result<Vec<u8>, PsbtDecodeError> {
    if value.len() < *SCHNORR_BYTES.start() {
        return refused(&format!(
            "Input Taproot {what} path signature is shorter than 64 bytes"
        ));
    }
    if value.len() > *SCHNORR_BYTES.end() {
        return refused(&format!(
            "Input Taproot {what} path signature is longer than 65 bytes"
        ));
    }
    Ok(value.to_vec())
}

/// The fields of BIP371 and BIP373.
fn apply_taproot_record(input: &mut PsbtInput, record: &Record<'_>) -> Result<(), PsbtDecodeError> {
    match u8::try_from(record.kind).unwrap_or(u8::MAX) {
        input::TAPROOT_KEY_SIGNATURE => {
            expect_key_data(record, 0, "Input Taproot Key Path Signature")?;
            input.taproot_key_signature = schnorr_signature(record.value, "key")?;
        }
        input::TAPROOT_SCRIPT_SIGNATURE => {
            expect_key_data(record, 64, "Input Taproot Script Path Signature")?;
            let place = exactly(record.key_data, |reader| {
                Ok((reader.read_array()?, reader.read_array()?))
            })?;
            let signature = schnorr_signature(record.value, "script")?;
            input.taproot_script_signatures.insert(place, signature);
        }
        input::TAPROOT_LEAF_SCRIPT => insert_leaf_script(input, record)?,
        input::TAPROOT_KEY_PATH => {
            insert_taproot_key_path(&mut input.taproot_key_paths, record, "Input")?;
        }
        input::TAPROOT_INTERNAL_KEY => {
            expect_key_data(record, 0, "Input Taproot Internal Key")?;
            input.taproot_internal_key = unless_zeros(hash_of(record.value)?);
        }
        input::TAPROOT_MERKLE_ROOT => {
            expect_key_data(record, 0, "Input Taproot Merkle Root")?;
            input.taproot_merkle_root = unless_zeros(hash_of(record.value)?);
        }
        input::MUSIG_PARTICIPANTS => {
            insert_musig_participants(&mut input.musig_participants, record, "Input")?;
        }
        input::MUSIG_PUBLIC_NONCE => {
            let (participant, session) = musig_session(record, "pubnonce")?;
            if record.value.len() != MUSIG_PUBLIC_NONCE_BYTES {
                return refused("Input musig2 pubnonce value is not 66 bytes");
            }
            let nonces = input.musig_public_nonces.entry(session).or_default();
            // Zeros in the place of the leaf say the same as nothing: of two such records, the first one is kept, as other nodes keep it.
            nonces
                .entry(participant)
                .or_insert_with(|| record.value.to_vec());
        }
        input::MUSIG_PARTIAL_SIGNATURE => {
            let (participant, session) = musig_session(record, "partial sig")?;
            let signature = hash_of(record.value)?;
            let signatures = input.musig_partial_signatures.entry(session).or_default();
            signatures.entry(participant).or_insert(signature);
        }
        _ => insert_unknown(&mut input.unknown, record),
    }
    Ok(())
}

/// A leaf's control block, in the key, and its script and version, in the value.
fn insert_leaf_script(input: &mut PsbtInput, record: &Record<'_>) -> Result<(), PsbtDecodeError> {
    let Some(path_bytes) = record.key_data.len().checked_sub(33) else {
        return refused("Input Taproot leaf script key is not at least 34 bytes");
    };
    if !path_bytes.is_multiple_of(32) {
        return refused("Input Taproot leaf script key's control block size is not valid");
    }
    let Some((leaf_version, script)) = record.value.split_last() else {
        return refused("Input Taproot leaf script must be at least 1 byte");
    };
    input
        .taproot_leaf_scripts
        .entry((script.to_vec(), *leaf_version))
        .or_default()
        .insert(ControlBlock(record.key_data.to_vec()));
    Ok(())
}

fn read_outputs(
    reader: &mut ByteReader<'_>,
    psbt: &mut Psbt,
    declared_count: usize,
) -> Result<(), PsbtDecodeError> {
    let mut known = std::mem::take(&mut psbt.outputs).into_iter();
    while reader.unread_byte_count() > 0 && psbt.outputs.len() < declared_count {
        let records = read_map(
            reader,
            "output",
            "Separator is missing at the end of an output map",
        )?;
        let mut output = match psbt.version {
            PsbtVersion::Zero => {
                let Some(output) = known.next() else {
                    break;
                };
                output
            }
            PsbtVersion::Two => version_2_output(&records)?,
        };
        for record in &records {
            apply_output_record(&mut output, record, psbt.version)?;
        }
        psbt.outputs.push(output);
    }
    if psbt.outputs.len() != declared_count {
        return refused("Outputs provided does not match the number of outputs in transaction.");
    }
    Ok(())
}

/// The output of a version 2, which must give its amount and its script.
fn version_2_output(records: &[Record<'_>]) -> Result<PsbtOutput, PsbtDecodeError> {
    let value_of = |kind: u8| {
        records
            .iter()
            .find(|record| record.kind == u64::from(kind) && record.key_data.is_empty())
            .map(|record| record.value)
    };
    let Some(amount) = value_of(output::AMOUNT) else {
        return refused("Output amount is required in PSBTv2");
    };
    let Some(script) = value_of(output::SCRIPT) else {
        return refused("Output script is required in PSBTv2");
    };
    let amount_sats = exactly(amount, ByteReader::read_i64_le)?;
    Ok(PsbtOutput::new(amount_sats, script.to_vec()))
}

fn apply_output_record(
    output: &mut PsbtOutput,
    record: &Record<'_>,
    version: PsbtVersion,
) -> Result<(), PsbtDecodeError> {
    match u8::try_from(record.kind).unwrap_or(u8::MAX) {
        output::REDEEM_SCRIPT => {
            expect_key_data(record, 0, "Output redeemScript")?;
            output.redeem_script = record.value.to_vec();
        }
        output::WITNESS_SCRIPT => {
            expect_key_data(record, 0, "Output witnessScript")?;
            output.witness_script = record.value.to_vec();
        }
        output::KEY_PATH => insert_key_path(&mut output.key_paths, record)?,
        output::AMOUNT => {
            expect_key_data(record, 0, "Output Amount")?;
            if version == PsbtVersion::Zero {
                return refused("Output amount is not allowed in PSBTv0");
            }
        }
        output::SCRIPT => {
            expect_key_data(record, 0, "Output Script")?;
            if version == PsbtVersion::Zero {
                return refused("Output script is not allowed in PSBTv0");
            }
        }
        output::TAPROOT_INTERNAL_KEY => {
            expect_key_data(record, 0, "Output Taproot Internal Key")?;
            output.taproot_internal_key = unless_zeros(hash_of(record.value)?);
        }
        output::TAPROOT_TREE => {
            expect_key_data(record, 0, "Output Taproot Tree Key")?;
            output.taproot_tree = taproot_tree(record.value)?;
        }
        output::TAPROOT_KEY_PATH => {
            insert_taproot_key_path(&mut output.taproot_key_paths, record, "Output")?;
        }
        output::MUSIG_PARTICIPANTS => {
            insert_musig_participants(&mut output.musig_participants, record, "Output")?;
        }
        PROPRIETARY => insert_proprietary(&mut output.proprietary, record)?,
        _ => insert_unknown(&mut output.unknown, record),
    }
    Ok(())
}

/// The leaves of a tree, depth first, that make a whole one.
fn taproot_tree(value: &[u8]) -> Result<Vec<TreeLeaf>, PsbtDecodeError> {
    if value.is_empty() {
        return refused("Output Taproot tree must not be empty");
    }
    let mut reader = ByteReader::new(value);
    let mut leaves = Vec::new();
    while reader.unread_byte_count() > 0 {
        let depth = reader.read_u8()?;
        let leaf_version = reader.read_u8()?;
        let script = read_var_bytes(&mut reader)?.to_vec();
        if depth > MAX_TREE_DEPTH {
            return refused("Output Taproot tree has as leaf greater than Taproot maximum depth");
        }
        if leaf_version & LEAF_VERSION_PARITY_BIT != 0 {
            return refused("Output Taproot tree has a leaf with an invalid leaf version");
        }
        leaves.push(TreeLeaf {
            depth,
            leaf_version,
            script,
        });
    }
    if !is_whole_tree(&leaves) {
        return refused("Output Taproot tree is malformed");
    }
    Ok(leaves)
}

/// Whether leaves listed depth first join two by two up to one root.
fn is_whole_tree(leaves: &[TreeLeaf]) -> bool {
    let mut open_depths: Vec<u8> = Vec::new();
    for leaf in leaves {
        let mut depth = leaf.depth;
        if open_depths.last().is_some_and(|open| depth < *open) {
            return false;
        }
        while open_depths.last() == Some(&depth) {
            open_depths.pop();
            let Some(parent_depth) = depth.checked_sub(1) else {
                return false;
            };
            depth = parent_depth;
        }
        open_depths.push(depth);
    }
    open_depths == [0]
}

#[cfg(test)]
mod tests {
    use super::{MAX_TREE_DEPTH, TreeLeaf, is_whole_tree};

    const TREE_COUNT: usize = 43;

    /// The depths of the leaves, in their order. A tree without a leaf is refused before, and one deeper than a tree may be too.
    #[test]
    fn breaking_every_known_list_of_depths_is_a_whole_tree_or_is_none() {
        let json = include_str!("../../tests/data/reference/taproot_depths.json");
        let rows: Vec<(Vec<u8>, bool)> = serde_json::from_str(json).unwrap();
        assert_eq!(rows.len(), TREE_COUNT);
        for (depths, is_whole) in rows {
            if depths.is_empty() {
                continue;
            }
            let is_too_deep = depths.iter().any(|depth| *depth > MAX_TREE_DEPTH);
            let leaves: Vec<TreeLeaf> = depths
                .iter()
                .map(|depth| TreeLeaf {
                    depth: *depth,
                    leaf_version: 0xc0,
                    script: Vec::new(),
                })
                .collect();
            assert_eq!(
                is_whole_tree(&leaves) && !is_too_deep,
                is_whole,
                "{depths:?}"
            );
        }
    }
}
