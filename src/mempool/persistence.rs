//! `mempool.dat`: the mempool written at shutdown, and from time to time while somebody mines on the node, and read back at start, in the file format
//! nodes share.

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bitcoin2050_primitives::{
    ByteReader, ByteSink, DecodeError, Hash256, Transaction, TransactionEncoding, Txid,
    write_compact_size,
};
use bitcoin2050_utxo_store::held_files;

use super::Mempool;
use crate::storage::obfuscation::{OBFUSCATION_KEY_SIZE_BYTES, ObfuscationKey};
use crate::system_files::Refusal;

/// The form of the file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MempoolFileForm {
    /// Its bytes masked with a key of its own, so that no program takes a payment in it for something else.
    #[default]
    Masked,
    /// `-persistmempoolv1`: as they are, the only form that the oldest nodes read.
    Plain,
}

const VERSION_WITHOUT_KEY: u64 = 1;
const VERSION_WITH_KEY: u64 = 2;
/// The file's name beside the state.
pub const MEMPOOL_FILE_NAME: &str = "mempool.dat";
/// The most bytes read from the file: three times the default size limit, far above what a mempool
/// of that limit writes (its transactions' bytes are below its memory).
pub const MAX_MEMPOOL_FILE_BYTES: u64 = 900_000_000;
/// The bytes of a txid in the sets at the file's end.
const TXID_BYTES: usize = 32;

/// One transaction read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTransaction {
    /// Shared with the mempool that is written: nothing of it is copied while it is held.
    pub transaction: Arc<Transaction>,
    /// Its bytes with witness.
    pub raw_bytes: Arc<Vec<u8>>,
    /// When it entered the mempool, in seconds since the Unix epoch.
    pub entry_time_seconds: i64,
    /// Its fee delta (`prioritisetransaction`).
    pub fee_delta_sats: i64,
}

/// What `mempool.dat` holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredMempool {
    /// The transactions, in the order written.
    pub transactions: Vec<StoredTransaction>,
    /// The fee deltas of transactions not held.
    pub fee_deltas: Vec<(Txid, i64)>,
    /// The transactions submitted here and not yet broadcast.
    pub unbroadcast: Vec<Txid>,
}

/// Why the file could not be written or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersistenceError {
    /// The file system failed.
    FileSystem {
        path: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The file is larger than any mempool writes.
    TooLarge { size_bytes: u64 },
    /// A version the node does not write.
    UnknownVersion {
        /// The version read.
        version: u64,
    },
    /// The bytes do not decode.
    Decode(DecodeError),
    /// The obfuscation key is not eight bytes.
    BadKeyLength {
        /// The length read.
        length_bytes: u64,
    },
    /// The operating system gave no random key.
    RandomSourceFailed,
}

impl fmt::Display for PersistenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PersistenceError::FileSystem { path, kind } => {
                write!(
                    formatter,
                    "{}: {reason}",
                    path.display(),
                    reason = Refusal(*kind)
                )
            }
            PersistenceError::TooLarge { size_bytes } => {
                write!(formatter, "{size_bytes} bytes, more than any mempool file")
            }
            PersistenceError::UnknownVersion { version } => {
                write!(formatter, "version {version} is unknown")
            }
            PersistenceError::Decode(error) => {
                write!(formatter, "{error}")
            }
            PersistenceError::BadKeyLength { length_bytes } => {
                write!(formatter, "an obfuscation key of {length_bytes} bytes")
            }
            PersistenceError::RandomSourceFailed => {
                formatter.write_str("the system's random source failed")
            }
        }
    }
}

impl std::error::Error for PersistenceError {}

fn file_system_error(path: &Path) -> impl Fn(io::Error) -> PersistenceError + '_ {
    move |io_error| PersistenceError::FileSystem {
        path: path.to_path_buf(),
        kind: io_error.kind(),
    }
}

/// The contents of `mempool`, in the order (mining order).
#[must_use]
pub fn contents_of(mempool: &Mempool) -> StoredMempool {
    let mut transactions = Vec::with_capacity(mempool.len());
    for chunk in mempool.chunks_in_mining_order() {
        for entry in chunk.entries {
            transactions.push(StoredTransaction {
                transaction: Arc::clone(&entry.transaction),
                raw_bytes: Arc::clone(&entry.raw_bytes),
                entry_time_seconds: entry.entry_time_seconds,
                fee_delta_sats: mempool.fee_delta_of(&entry.txid),
            });
        }
    }
    let priorities = mempool.priorities().into_iter();
    let of_others = priorities.filter(|priority| priority.counted_fee_sats.is_none());
    StoredMempool {
        transactions,
        fee_deltas: of_others
            .map(|priority| (priority.txid, priority.fee_delta_sats))
            .collect(),
        unbroadcast: mempool.unbroadcast_txids(),
    }
}

/// Writes `contents` to `path`, through `path.new`, with a fresh random key.
///
/// # Errors
///
/// [`PersistenceError`].
pub fn write_mempool_file(contents: &StoredMempool, path: &Path) -> Result<(), PersistenceError> {
    write_mempool_file_as(MempoolFileForm::Masked, contents, path)
}

/// The same, in the form asked for.
///
/// # Errors
///
/// [`PersistenceError`].
pub fn write_mempool_file_as(
    form: MempoolFileForm,
    contents: &StoredMempool,
    path: &Path,
) -> Result<(), PersistenceError> {
    let bytes = match form {
        MempoolFileForm::Masked => {
            let key =
                ObfuscationKey::random().map_err(|_failed| PersistenceError::RandomSourceFailed)?;
            encode_mempool_file(contents, key)
        }
        MempoolFileForm::Plain => encode_plain_mempool_file(contents),
    };
    let temporary = path.with_extension("dat.new");
    write_synced(&temporary, &bytes)
        .inspect_err(|_| {
            // Half written, it would keep the room that the disk lacks.
            held_files::remove_file(&temporary).ok();
        })
        .map_err(file_system_error(&temporary))?;
    held_files::rename(&temporary, path).map_err(file_system_error(path))
}

fn write_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = held_files::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// The file's bytes for `contents`, masked with `key`.
#[must_use]
pub fn encode_mempool_file(contents: &StoredMempool, key: ObfuscationKey) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.write_bytes(&VERSION_WITH_KEY.to_le_bytes());
    let key_length = u64::try_from(OBFUSCATION_KEY_SIZE_BYTES).unwrap_or(u64::MAX);
    write_compact_size(&mut bytes, key_length);
    bytes.write_bytes(key.as_bytes());
    let masked_from = bytes.len();
    encode_payments(contents, &mut bytes);
    if let Some(masked) = bytes.get_mut(masked_from..) {
        let offset = u64::try_from(masked_from).unwrap_or(u64::MAX);
        key.apply(masked, offset);
    }
    bytes
}

fn encode_plain_mempool_file(contents: &StoredMempool) -> Vec<u8> {
    let mut bytes = VERSION_WITHOUT_KEY.to_le_bytes().to_vec();
    encode_payments(contents, &mut bytes);
    bytes
}

/// What follows the head of the file, whatever its form.
fn encode_payments(contents: &StoredMempool, bytes: &mut Vec<u8>) {
    let count = u64::try_from(contents.transactions.len()).unwrap_or(u64::MAX);
    bytes.write_bytes(&count.to_le_bytes());
    for stored in &contents.transactions {
        stored
            .transaction
            .encode_into(bytes, TransactionEncoding::WithWitness);
        bytes.write_bytes(&stored.entry_time_seconds.to_le_bytes());
        bytes.write_bytes(&stored.fee_delta_sats.to_le_bytes());
    }
    write_compact_size(
        bytes,
        u64::try_from(contents.fee_deltas.len()).unwrap_or(u64::MAX),
    );
    for (txid, delta_sats) in &contents.fee_deltas {
        bytes.write_bytes(txid.as_hash().as_bytes());
        bytes.write_bytes(&delta_sats.to_le_bytes());
    }
    write_compact_size(
        bytes,
        u64::try_from(contents.unbroadcast.len()).unwrap_or(u64::MAX),
    );
    for txid in &contents.unbroadcast {
        bytes.write_bytes(txid.as_hash().as_bytes());
    }
}

/// Whether there is a file at `path`, with more in it than a mempool without a payment writes.
#[must_use]
pub fn holds_something(path: &Path) -> bool {
    let empty = encode_mempool_file(&StoredMempool::default(), ObfuscationKey::NONE);
    let empty_bytes = u64::try_from(empty.len()).unwrap_or(u64::MAX);
    fs::metadata(path).is_ok_and(|metadata| metadata.len() > empty_bytes)
}

/// The reading: the contents of `path`, `None` when there is no file.
///
/// # Errors
///
/// [`PersistenceError`] for a file that does not read back.
pub fn read_mempool_file(path: &Path) -> Result<Option<StoredMempool>, PersistenceError> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(io_error) if io_error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(io_error) => return Err(file_system_error(path)(io_error)),
    };
    if metadata.len() > MAX_MEMPOOL_FILE_BYTES {
        return Err(PersistenceError::TooLarge {
            size_bytes: metadata.len(),
        });
    }
    let bytes = held_files::read(path).map_err(file_system_error(path))?;
    decode_mempool_file(bytes).map(Some)
}

/// The contents of a file's bytes.
///
/// # Errors
///
/// [`PersistenceError`] for bytes that do not decode.
pub fn decode_mempool_file(mut bytes: Vec<u8>) -> Result<StoredMempool, PersistenceError> {
    let (key, masked_from) = read_header(&bytes)?;
    if let Some(masked) = bytes.get_mut(masked_from..) {
        let offset = u64::try_from(masked_from).unwrap_or(u64::MAX);
        key.apply(masked, offset);
    }
    let body = bytes.get(masked_from..).unwrap_or_default();
    let mut reader = ByteReader::new(body);
    let transactions = read_transactions(&mut reader)?;
    let fee_deltas = read_fee_deltas(&mut reader)?;
    let unbroadcast = read_txids(&mut reader)?;
    Ok(StoredMempool {
        transactions,
        fee_deltas,
        unbroadcast,
    })
}

/// The version and the key, and where the masked bytes start.
fn read_header(bytes: &[u8]) -> Result<(ObfuscationKey, usize), PersistenceError> {
    let mut reader = ByteReader::new(bytes);
    let version = reader.read_u64_le().map_err(PersistenceError::Decode)?;
    match version {
        VERSION_WITHOUT_KEY => Ok((ObfuscationKey::NONE, reader.consumed_bytes())),
        VERSION_WITH_KEY => {
            let length_bytes = reader
                .read_compact_size()
                .map_err(PersistenceError::Decode)?;
            if usize::try_from(length_bytes).ok() != Some(OBFUSCATION_KEY_SIZE_BYTES) {
                return Err(PersistenceError::BadKeyLength { length_bytes });
            }
            let key = reader
                .read_array::<OBFUSCATION_KEY_SIZE_BYTES>()
                .map_err(PersistenceError::Decode)?;
            Ok((ObfuscationKey::from_bytes(key), reader.consumed_bytes()))
        }
        other => Err(PersistenceError::UnknownVersion { version: other }),
    }
}

/// The transactions, each with its bytes, time and fee delta. The count is not trusted for an
/// allocation: the list grows as transactions decode.
fn read_transactions(
    reader: &mut ByteReader<'_>,
) -> Result<Vec<StoredTransaction>, PersistenceError> {
    let count = reader.read_u64_le().map_err(PersistenceError::Decode)?;
    let mut transactions = Vec::new();
    for _ in 0..count {
        let transaction = Transaction::decode(reader).map_err(PersistenceError::Decode)?;
        let raw_bytes = transaction.encode(TransactionEncoding::WithWitness);
        let entry_time_seconds = reader.read_i64_le().map_err(PersistenceError::Decode)?;
        let fee_delta_sats = reader.read_i64_le().map_err(PersistenceError::Decode)?;
        transactions.push(StoredTransaction {
            transaction: Arc::new(transaction),
            raw_bytes: Arc::new(raw_bytes),
            entry_time_seconds,
            fee_delta_sats,
        });
    }
    Ok(transactions)
}

fn read_fee_deltas(reader: &mut ByteReader<'_>) -> Result<Vec<(Txid, i64)>, PersistenceError> {
    let count = reader
        .read_size_or_count()
        .map_err(PersistenceError::Decode)?;
    let mut fee_deltas = Vec::new();
    for _ in 0..count {
        let txid = read_txid(reader)?;
        let delta_sats = reader.read_i64_le().map_err(PersistenceError::Decode)?;
        fee_deltas.push((txid, delta_sats));
    }
    Ok(fee_deltas)
}

fn read_txids(reader: &mut ByteReader<'_>) -> Result<Vec<Txid>, PersistenceError> {
    let count = reader
        .read_size_or_count()
        .map_err(PersistenceError::Decode)?;
    let mut txids = Vec::new();
    for _ in 0..count {
        txids.push(read_txid(reader)?);
    }
    Ok(txids)
}

fn read_txid(reader: &mut ByteReader<'_>) -> Result<Txid, PersistenceError> {
    let bytes = reader
        .read_array::<TXID_BYTES>()
        .map_err(PersistenceError::Decode)?;
    Ok(Txid::from_hash(Hash256::from_bytes(bytes)))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{
        Hash256, OutPoint, SerializedAmount, Transaction, TransactionEncoding, TransactionInput,
        TransactionOutput, Txid, Witness,
    };

    use std::sync::Arc;

    use super::{
        PersistenceError, StoredMempool, StoredTransaction, decode_mempool_file,
        encode_mempool_file, encode_plain_mempool_file,
    };
    use crate::storage::obfuscation::ObfuscationKey;

    fn stored(byte: u8) -> StoredTransaction {
        let transaction = Transaction {
            version: 2,
            inputs: vec![TransactionInput {
                previous_output: OutPoint {
                    txid: Txid::from_hash(Hash256::from_bytes([byte; 32])),
                    output_index: 1,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness: Witness::from_items(vec![vec![0x51]]),
            }],
            outputs: vec![TransactionOutput {
                value: SerializedAmount(5_000),
                script_pubkey: vec![0x51, 0x02, 0x4e, 0x73].into(),
            }],
            lock_time: 0,
        };
        let raw_bytes = transaction.encode(TransactionEncoding::WithWitness);
        StoredTransaction {
            transaction: Arc::new(transaction),
            raw_bytes: Arc::new(raw_bytes),
            entry_time_seconds: 1_766_000_000,
            fee_delta_sats: 0,
        }
    }

    fn contents() -> StoredMempool {
        StoredMempool {
            transactions: vec![stored(1), stored(2)],
            fee_deltas: Vec::new(),
            unbroadcast: vec![Txid::from_hash(Hash256::from_bytes([9; 32]))],
        }
    }

    #[test]
    fn passing_a_mempool_written_reads_back_the_same() {
        let key = ObfuscationKey::from_bytes([1, 2, 3, 4, 5, 6, 7, 8]);
        let bytes = encode_mempool_file(&contents(), key);

        assert_eq!(decode_mempool_file(bytes), Ok(contents()));
    }

    #[test]
    fn inverse_a_plain_file_starts_with_its_first_payment_and_reads_back_the_same() {
        let bytes = encode_plain_mempool_file(&contents());

        // The version, then how many payments there are, then the first.
        assert_eq!(
            bytes[..16],
            [1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]
        );
        assert!(bytes[16..].starts_with(&stored(1).raw_bytes));
        assert_eq!(decode_mempool_file(bytes), Ok(contents()));
    }

    #[test]
    fn breaking_an_unknown_version_is_refused() {
        let mut bytes = encode_mempool_file(&contents(), ObfuscationKey::NONE);
        bytes[0] = 7;

        assert_eq!(
            decode_mempool_file(bytes),
            Err(PersistenceError::UnknownVersion { version: 7 })
        );
    }

    #[test]
    fn breaking_a_truncated_file_is_a_decode_error() {
        let mut bytes = encode_mempool_file(&contents(), ObfuscationKey::NONE);
        bytes.truncate(bytes.len() - 5);

        assert!(matches!(
            decode_mempool_file(bytes),
            Err(PersistenceError::Decode(_))
        ));
    }

    #[test]
    fn neutral_the_header_stays_in_clear_whatever_the_key() {
        let key = ObfuscationKey::from_bytes([0xff; 8]);
        let bytes = encode_mempool_file(&contents(), key);

        assert_eq!(&bytes[..8], &2_u64.to_le_bytes());
        assert_eq!(bytes[8], 8);
        assert_eq!(&bytes[9..17], &[0xff; 8]);
    }

    #[test]
    fn inverse_the_mask_changes_every_byte_after_the_header() {
        let clear = encode_mempool_file(&contents(), ObfuscationKey::NONE);
        let masked = encode_mempool_file(&contents(), ObfuscationKey::from_bytes([0xff; 8]));

        assert_eq!(clear.len(), masked.len());
        for (clear_byte, masked_byte) in clear[17..].iter().zip(&masked[17..]) {
            assert_eq!(clear_byte ^ 0xff, *masked_byte);
        }
    }

    #[test]
    fn derived_an_empty_mempool_is_twenty_seven_bytes() {
        let bytes = encode_mempool_file(&StoredMempool::default(), ObfuscationKey::NONE);

        assert_eq!(bytes.len(), 8 + 1 + 8 + 8 + 1 + 1);
    }
}
