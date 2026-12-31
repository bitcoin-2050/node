//! The final UTXO set written to disk, and read back.

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;
use std::{fmt, thread};

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_obfuscation::{OBFUSCATION_KEY_SIZE_BYTES, ObfuscationKey};
use bitcoin2050_primitives::constants::MAX_SCRIPT_SIZE_BYTES;
use bitcoin2050_primitives::{BlockHash, Hash256, Sha256};
use bitcoin2050_utxo_store::{Coin, OutPoint, held_files};
use bitcoin2050_validation::prepared_set::PreparedSet;

use bitcoin2050_validation::chain::ChainTip;

use crate::clock::Instant;
use crate::system_files::sync_name_of;

/// The first bytes of a state file.
pub const FORMAT_MAGIC: [u8; 8] = *b"B2050SET";
/// The version of the format this module writes: its bytes masked by the key in its header.
pub const FORMAT_VERSION: u32 = 2;
/// The version written before the key, read in clear.
pub const FORMAT_VERSION_IN_CLEAR: u32 = 1;
/// Bytes of the version field.
const VERSION_BYTES: usize = 4;
/// Bytes of the header before the masked part: the magic, the version and the key.
const MASKED_FROM_BYTES: usize = FORMAT_MAGIC.len() + VERSION_BYTES + OBFUSCATION_KEY_SIZE_BYTES;
/// Bytes of the SHA-256 trailer.
const CHECKSUM_BYTES: usize = 32;
const TXID_BYTES: usize = 32;
/// Bytes of the buffers between the file and the program: large writes, few calls.
const IO_BUFFER_BYTES: usize = 8 * 1024 * 1024;
/// Bytes of encoded records handed to the writing thread at once.
const CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// The capacity of a chunk: one more record of the largest size never reallocates it.
const CHUNK_CAPACITY_BYTES: usize = CHUNK_BYTES + RECORD_FIXED_BYTES + MAX_SCRIPT_SIZE_BYTES;
/// Bytes of a record before its script: txid, output index, height and coinbase, amount, script
/// length.
const RECORD_FIXED_BYTES: usize = TXID_BYTES + 4 + 4 + 8 + 2;
/// Chunks waiting for the writing thread: enough to keep it busy, few enough to bound the memory to
/// about 12 MiB.
const CHUNKS_IN_FLIGHT: usize = 2;
/// The suffix of the file being written, before it replaces the previous state.
const PARTIAL_SUFFIX: &str = "partial";
/// The node keeps a coin's height on 31 bits, the coinbase flag in the 32nd.
const LARGEST_COIN_HEIGHT: u32 = u32::MAX >> 1;

/// What the header of a state file says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateHeader {
    /// The network the coins belong to.
    pub network_magic: NetworkMagic,
    /// The last block whose changes the set holds.
    pub tip: ChainTip,
    /// Coins in the file.
    pub coin_count: u64,
}

/// Why a state cannot be written or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinalStateError {
    /// The file system refused an operation.
    FileSystem {
        /// The file or directory concerned.
        path: PathBuf,
        /// What was being done.
        operation: &'static str,
        /// What the operating system reported.
        reason: String,
    },
    /// The file does not start with [`FORMAT_MAGIC`].
    NotAStateFile,
    /// A format version this module does not read.
    UnknownFormatVersion {
        /// The version in the file.
        version: u32,
    },
    /// A script longer than an unspent coin may have.
    ScriptTooLong { length_bytes: usize },
    /// A height that does not fit the 31 bits.
    HeightTooLarge { height: u32 },
    /// The file ends inside a record or before its trailer.
    Truncated,
    /// The trailer is not the SHA-256 of the content: the file is damaged.
    ChecksumMismatch,
    /// Bytes follow the trailer.
    TrailingBytes,
    /// The thread writing the encoded coins stopped without its file.
    WriterStopped,
    /// The operating system's random source gave no key to mask the file with.
    RandomSourceFailed,
    /// The set gave fewer or more coins than it holds: an internal fault.
    EnumerationMismatch {
        /// Coins the set holds.
        held: u64,
        /// Coins it gave.
        given: u64,
    },
}

impl FinalStateError {
    /// Whether what the file holds is at fault, and not the system that reads it. [`FinalStateError::UnknownFormatVersion`] is not told
    /// from a file of a later version here.
    #[must_use]
    pub fn is_damage(&self) -> bool {
        matches!(
            self,
            FinalStateError::NotAStateFile
                | FinalStateError::UnknownFormatVersion { .. }
                | FinalStateError::ScriptTooLong { .. }
                | FinalStateError::HeightTooLarge { .. }
                | FinalStateError::Truncated
                | FinalStateError::ChecksumMismatch
                | FinalStateError::TrailingBytes
        )
    }
}

impl fmt::Display for FinalStateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FinalStateError::FileSystem {
                path,
                operation,
                reason,
            } => write!(formatter, "{operation} {}: {reason}", path.display()),
            FinalStateError::NotAStateFile => write!(formatter, "not a state file"),
            FinalStateError::UnknownFormatVersion { version } => {
                write!(formatter, "state format version {version} unknown")
            }
            FinalStateError::ScriptTooLong { length_bytes } => {
                write!(
                    formatter,
                    "a script of {length_bytes} bytes, past MAX_SCRIPT_SIZE"
                )
            }
            FinalStateError::HeightTooLarge { height } => {
                write!(formatter, "height {height} does not fit 31 bits")
            }
            FinalStateError::Truncated => write!(formatter, "the state file is truncated"),
            FinalStateError::ChecksumMismatch => {
                write!(
                    formatter,
                    "the state file's checksum does not match: damaged"
                )
            }
            FinalStateError::TrailingBytes => {
                write!(formatter, "bytes follow the state file's trailer")
            }
            FinalStateError::WriterStopped => {
                write!(formatter, "the thread writing the state stopped")
            }
            FinalStateError::RandomSourceFailed => {
                write!(formatter, "the random source gave no obfuscation key")
            }
            FinalStateError::EnumerationMismatch { held, given } => write!(
                formatter,
                "the set holds {held} coins and gave {given}: internal fault"
            ),
        }
    }
}

impl std::error::Error for FinalStateError {}

fn io_error(path: &Path, operation: &'static str, error: &io::Error) -> FinalStateError {
    FinalStateError::FileSystem {
        path: path.to_path_buf(),
        operation,
        reason: error.to_string(),
    }
}

/// The path the state is written to before it replaces `path`.
fn partial_path_of(path: &Path) -> PathBuf {
    path.with_extension(PARTIAL_SUFFIX)
}

/// Removes the state a previous run left at `path`. Nothing there is not an error.
///
/// # Errors
///
/// [`FinalStateError::FileSystem`] when a file there cannot be removed.
pub fn remove_previous_state(path: &Path) -> Result<(), FinalStateError> {
    for stale_path in [path.to_path_buf(), partial_path_of(path)] {
        match held_files::remove_file(&stale_path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(&stale_path, "remove", &error)),
        }
    }
    Ok(())
}

/// What writing the state took, phase by phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrittenState {
    /// The header written.
    pub header: StateHeader,
    /// Encoding, hashing and writing every coin.
    pub writing: Duration,
    /// Syncing the file, renaming it, syncing its directory.
    pub syncing: Duration,
}

/// Writes every coin of `set` and `tip` to `path`, durably: written beside it, synced, renamed over
/// it, and the directory synced.
///
/// # Errors
///
/// [`FinalStateError`]: the file system refused, a coin does not fit the format, or the set did not
/// give every coin it holds.
pub fn write_final_state(
    path: &Path,
    set: &PreparedSet,
    network_magic: NetworkMagic,
    tip: ChainTip,
) -> Result<WrittenState, FinalStateError> {
    let header = StateHeader {
        network_magic,
        tip,
        coin_count: u64::try_from(set.coin_count()).unwrap_or(u64::MAX),
    };
    let key = ObfuscationKey::random().map_err(|_| FinalStateError::RandomSourceFailed)?;
    let partial_path = partial_path_of(path);
    let created_file = held_files::create(&partial_path)
        .map_err(|error| io_error(&partial_path, "create", &error))?;
    let writing_start = Instant::now();
    let masked_file = MaskedFile {
        file: created_file,
        path: &partial_path,
        key,
    };
    let written_file = write_records(masked_file, set, &header)?;
    let writing = writing_start.elapsed();
    let syncing_start = Instant::now();
    written_file
        .sync_all()
        .map_err(|error| io_error(&partial_path, "sync", &error))?;
    held_files::rename(&partial_path, path).map_err(|error| io_error(path, "rename", &error))?;
    sync_parent_directory(path)?;
    Ok(WrittenState {
        header,
        writing,
        syncing: syncing_start.elapsed(),
    })
}

/// The file a state is written to, where it is, and the key its bytes are masked by.
struct MaskedFile<'path> {
    file: File,
    path: &'path Path,
    key: ObfuscationKey,
}

/// Encodes the header and every coin into chunks on the calling thread, while a writing thread
/// hashes, masks and writes each chunk, then the trailer.
fn write_records(
    masked_file: MaskedFile<'_>,
    set: &PreparedSet,
    header: &StateHeader,
) -> Result<File, FinalStateError> {
    let MaskedFile { file, path, key } = masked_file;
    let (chunk_sender, chunk_receiver) = sync_channel(CHUNKS_IN_FLIGHT);
    thread::scope(|scope| {
        // `Scope::spawn` panics when the system gives no thread: this write alone fails.
        let writer = thread::Builder::new()
            .spawn_scoped(scope, move || hash_and_write(file, key, &chunk_receiver))
            .map_err(|error| io_error(path, "start the thread that writes", &error))?;
        let encoded = encode_every_coin(set, header, key, &chunk_sender);
        // Hanging up ends the writing thread's loop.
        drop(chunk_sender);
        let written = writer.join().map_err(|_| FinalStateError::WriterStopped)?;
        // A write error is the cause; the encoder then only saw the writer stop.
        let written_file = written.map_err(|error| io_error(path, "write", &error))?;
        encoded?;
        Ok(written_file)
    })
}

/// Hashes, masks and writes every chunk received, then the trailer.
fn hash_and_write(file: File, key: ObfuscationKey, chunks: &Receiver<Vec<u8>>) -> io::Result<File> {
    let buffered = BufWriter::with_capacity(IO_BUFFER_BYTES, file);
    let mut writer = HashingWriter::new(buffered, key);
    for chunk in chunks {
        writer.write(chunk)?;
    }
    writer.finish()
}

/// The header, then every coin of `set`, encoded and sent in chunks of about [`CHUNK_BYTES`].
fn encode_every_coin(
    set: &PreparedSet,
    header: &StateHeader,
    key: ObfuscationKey,
    chunks: &SyncSender<Vec<u8>>,
) -> Result<(), FinalStateError> {
    let mut chunk = Vec::with_capacity(CHUNK_CAPACITY_BYTES);
    encode_header(header, key, &mut chunk);
    let mut encoded_coins = 0_u64;
    for (outpoint, coin) in set.coins() {
        encode_record(outpoint, coin, &mut chunk)?;
        encoded_coins = encoded_coins.saturating_add(1);
        if chunk.len() >= CHUNK_BYTES {
            let full_chunk =
                std::mem::replace(&mut chunk, Vec::with_capacity(CHUNK_CAPACITY_BYTES));
            chunks
                .send(full_chunk)
                .map_err(|_| FinalStateError::WriterStopped)?;
        }
    }
    if encoded_coins != header.coin_count {
        return Err(FinalStateError::EnumerationMismatch {
            held: header.coin_count,
            given: encoded_coins,
        });
    }
    if !chunk.is_empty() {
        chunks
            .send(chunk)
            .map_err(|_| FinalStateError::WriterStopped)?;
    }
    Ok(())
}

/// Syncs the directory holding `path`, so that the rename itself is durable.
fn sync_parent_directory(path: &Path) -> Result<(), FinalStateError> {
    sync_name_of(path).map_err(|error| io_error(path, "sync the directory of", &error))
}

fn encode_header(header: &StateHeader, key: ObfuscationKey, output: &mut Vec<u8>) {
    output.extend_from_slice(&FORMAT_MAGIC);
    output.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    output.extend_from_slice(key.as_bytes());
    output.extend_from_slice(header.network_magic.as_bytes());
    output.extend_from_slice(header.tip.block_hash.as_hash().as_bytes());
    output.extend_from_slice(&header.tip.height.to_le_bytes());
    output.extend_from_slice(&header.coin_count.to_le_bytes());
}

/// One coin's record.
///
/// # Errors
///
/// [`FinalStateError`] when its height or script does not fit the format.
fn encode_record(
    outpoint: &OutPoint,
    coin: &Coin,
    output: &mut Vec<u8>,
) -> Result<(), FinalStateError> {
    if coin.height > LARGEST_COIN_HEIGHT {
        return Err(FinalStateError::HeightTooLarge {
            height: coin.height,
        });
    }
    let script_length = coin.script_pubkey.len();
    let encoded_length = u16::try_from(script_length)
        .ok()
        .filter(|_| script_length <= MAX_SCRIPT_SIZE_BYTES)
        .ok_or(FinalStateError::ScriptTooLong {
            length_bytes: script_length,
        })?;
    let height_and_coinbase = (coin.height << 1) | u32::from(coin.is_coinbase);
    output.extend_from_slice(&outpoint.txid);
    output.extend_from_slice(&outpoint.output_index.to_le_bytes());
    output.extend_from_slice(&height_and_coinbase.to_le_bytes());
    output.extend_from_slice(&coin.amount_sats.to_le_bytes());
    output.extend_from_slice(&encoded_length.to_le_bytes());
    output.extend_from_slice(&coin.script_pubkey);
    Ok(())
}

/// Masks (or unmasks) `bytes`, which stand at `file_offset_bytes` of the file: the bytes of the
/// header up to the key and the key itself stay in clear.
fn mask_past_the_key(key: ObfuscationKey, file_offset_bytes: u64, bytes: &mut [u8]) {
    let masked_from = u64::try_from(MASKED_FROM_BYTES).unwrap_or(u64::MAX);
    let clear_bytes = masked_from.saturating_sub(file_offset_bytes);
    let clear_length = usize::try_from(clear_bytes)
        .unwrap_or(usize::MAX)
        .min(bytes.len());
    let Some(masked_part) = bytes.get_mut(clear_length..) else {
        return;
    };
    let masked_offset = file_offset_bytes.saturating_add(as_offset(clear_length));
    key.apply(masked_part, masked_offset);
}

/// A length as a file offset.
fn as_offset(length_bytes: usize) -> u64 {
    u64::try_from(length_bytes).unwrap_or(u64::MAX)
}

/// A writer that hashes what it writes in clear, masks it, and ends with the hash.
struct HashingWriter {
    inner: BufWriter<File>,
    hasher: Sha256,
    key: ObfuscationKey,
    offset_bytes: u64,
}

impl HashingWriter {
    fn new(inner: BufWriter<File>, key: ObfuscationKey) -> HashingWriter {
        HashingWriter {
            inner,
            hasher: Sha256::new(),
            key,
            offset_bytes: 0,
        }
    }

    fn write(&mut self, mut bytes: Vec<u8>) -> io::Result<()> {
        self.hasher.update(&bytes);
        mask_past_the_key(self.key, self.offset_bytes, &mut bytes);
        self.offset_bytes = self.offset_bytes.saturating_add(as_offset(bytes.len()));
        self.inner.write_all(&bytes)
    }

    /// Writes the trailer, masked, flushes, and gives the file back.
    fn finish(mut self) -> io::Result<File> {
        let mut checksum = self.hasher.finalize().to_vec();
        mask_past_the_key(self.key, self.offset_bytes, &mut checksum);
        self.inner.write_all(&checksum)?;
        self.inner
            .into_inner()
            .map_err(io::IntoInnerError::into_error)
    }
}

/// A reader that unmasks what it reads, and hashes it.
struct HashingReader {
    inner: BufReader<File>,
    hasher: Sha256,
    path: PathBuf,
    /// The key of the file, once its header gives it; none before, and for a file of version 1.
    key: ObfuscationKey,
    offset_bytes: u64,
}

impl HashingReader {
    /// Exactly `buffer.len()` bytes, hashed.
    fn read_exact(&mut self, buffer: &mut [u8]) -> Result<(), FinalStateError> {
        self.read_unhashed(buffer)?;
        self.hasher.update(buffer);
        Ok(())
    }

    fn read_unhashed(&mut self, buffer: &mut [u8]) -> Result<(), FinalStateError> {
        match self.inner.read_exact(buffer) {
            Ok(()) => {
                mask_past_the_key(self.key, self.offset_bytes, buffer);
                self.offset_bytes = self.offset_bytes.saturating_add(as_offset(buffer.len()));
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                Err(FinalStateError::Truncated)
            }
            Err(error) => Err(io_error(&self.path, "read", &error)),
        }
    }

    fn read_array<const SIZE: usize>(&mut self) -> Result<[u8; SIZE], FinalStateError> {
        let mut bytes = [0_u8; SIZE];
        self.read_exact(&mut bytes)?;
        Ok(bytes)
    }
}

/// Reads the state at `path`, calling `visit` on each coin, and checks its trailer.
///
/// # Errors
///
/// [`FinalStateError`]: unreadable, not a state file, damaged, or truncated. The coins already
/// visited must then be thrown away.
pub fn read_final_state(
    path: &Path,
    mut visit: impl FnMut(&OutPoint, &Coin),
) -> Result<StateHeader, FinalStateError> {
    let file = held_files::open(path).map_err(|error| io_error(path, "open", &error))?;
    let mut reader = HashingReader {
        inner: BufReader::with_capacity(IO_BUFFER_BYTES, file),
        hasher: Sha256::new(),
        path: path.to_path_buf(),
        key: ObfuscationKey::NONE,
        offset_bytes: 0,
    };
    let header = read_header(&mut reader)?;
    for _ in 0..header.coin_count {
        let (outpoint, coin) = read_record(&mut reader)?;
        visit(&outpoint, &coin);
    }
    check_trailer(reader)?;
    Ok(header)
}

fn read_header(reader: &mut HashingReader) -> Result<StateHeader, FinalStateError> {
    let magic: [u8; 8] = reader.read_array()?;
    if magic != FORMAT_MAGIC {
        return Err(FinalStateError::NotAStateFile);
    }
    let version = u32::from_le_bytes(reader.read_array()?);
    match version {
        FORMAT_VERSION => {
            let key: [u8; OBFUSCATION_KEY_SIZE_BYTES] = reader.read_array()?;
            reader.key = ObfuscationKey::from_bytes(key);
        }
        FORMAT_VERSION_IN_CLEAR => {}
        _ => return Err(FinalStateError::UnknownFormatVersion { version }),
    }
    let network_magic = NetworkMagic::from_bytes(reader.read_array()?);
    let tip_hash = BlockHash::from_hash(Hash256::from_bytes(reader.read_array()?));
    let tip_height = u32::from_le_bytes(reader.read_array()?);
    let coin_count = u64::from_le_bytes(reader.read_array()?);
    Ok(StateHeader {
        network_magic,
        tip: ChainTip {
            height: tip_height,
            block_hash: tip_hash,
        },
        coin_count,
    })
}

fn read_record(reader: &mut HashingReader) -> Result<(OutPoint, Coin), FinalStateError> {
    let txid: [u8; TXID_BYTES] = reader.read_array()?;
    let output_index = u32::from_le_bytes(reader.read_array()?);
    let height_and_coinbase = u32::from_le_bytes(reader.read_array()?);
    let amount_sats = u64::from_le_bytes(reader.read_array()?);
    let script_length = usize::from(u16::from_le_bytes(reader.read_array()?));
    if script_length > MAX_SCRIPT_SIZE_BYTES {
        return Err(FinalStateError::ScriptTooLong {
            length_bytes: script_length,
        });
    }
    let mut script_pubkey = vec![0_u8; script_length];
    reader.read_exact(&mut script_pubkey)?;
    let outpoint = OutPoint { txid, output_index };
    let coin = Coin {
        height: height_and_coinbase >> 1,
        is_coinbase: height_and_coinbase & 1 == 1,
        amount_sats,
        script_pubkey: script_pubkey.into(),
    };
    Ok((outpoint, coin))
}

/// The trailer must be the hash of everything read, and the end of the file.
fn check_trailer(mut reader: HashingReader) -> Result<(), FinalStateError> {
    let mut trailer = [0_u8; CHECKSUM_BYTES];
    reader.read_unhashed(&mut trailer)?;
    let computed = reader.hasher.finalize();
    if computed != trailer {
        return Err(FinalStateError::ChecksumMismatch);
    }
    let mut probe = [0_u8; 1];
    let extra = reader
        .inner
        .read(&mut probe)
        .map_err(|error| io_error(&reader.path, "read", &error))?;
    if extra > 0 {
        return Err(FinalStateError::TrailingBytes);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use bitcoin2050_block_files::NetworkMagic;
    use bitcoin2050_obfuscation::{OBFUSCATION_KEY_SIZE_BYTES, ObfuscationKey};
    use bitcoin2050_primitives::constants::MAX_SCRIPT_SIZE_BYTES;
    use bitcoin2050_primitives::{BlockHash, Hash256, Sha256};
    use bitcoin2050_utxo_store::{Coin, OutPoint};
    use bitcoin2050_validation::prepared_set::PreparedSet;

    use super::{
        FORMAT_MAGIC, FORMAT_VERSION, FORMAT_VERSION_IN_CLEAR, FinalStateError, MASKED_FROM_BYTES,
        StateHeader, VERSION_BYTES, encode_record, mask_past_the_key, read_final_state,
        remove_previous_state, write_final_state,
    };
    use bitcoin2050_validation::chain::ChainTip;

    const TIP: ChainTip = ChainTip {
        height: 166_861,
        block_hash: BlockHash::from_hash(Hash256::from_bytes([0xd0; 32])),
    };

    /// A file in the system's temporary directory, removed when dropped.
    struct TemporaryFile {
        path: PathBuf,
    }

    impl TemporaryFile {
        fn new(name: &str) -> TemporaryFile {
            let path = crate::test_folders::own_folder()
                .join(format!("final-state-{}-{name}.bin", std::process::id()));
            remove_previous_state(&path).unwrap();
            TemporaryFile { path }
        }
    }

    impl Drop for TemporaryFile {
        fn drop(&mut self) {
            // A temporary file left behind fails no test.
            let _left_behind = remove_previous_state(&self.path);
        }
    }

    fn coins() -> Vec<(OutPoint, Coin)> {
        let mut coins = Vec::new();
        for number in 0_u8..20 {
            let outpoint = OutPoint {
                txid: [number; 32],
                output_index: u32::from(number % 3),
            };
            let coin = Coin {
                height: u32::from(number) * 1_000,
                is_coinbase: number % 4 == 0,
                amount_sats: u64::from(number) * 12_345,
                script_pubkey: vec![0x51; usize::from(number)].into(),
            };
            coins.push((outpoint, coin));
        }
        coins
    }

    fn written(name: &str) -> TemporaryFile {
        let file = TemporaryFile::new(name);
        let set = PreparedSet::holding(&coins()).unwrap();
        write_final_state(&file.path, &set, NetworkMagic::TESTNET4, TIP).unwrap();
        file
    }

    fn read_back(file: &TemporaryFile) -> Result<Vec<(OutPoint, Coin)>, FinalStateError> {
        let mut read = Vec::new();
        read_final_state(&file.path, |outpoint, coin| {
            read.push((*outpoint, coin.clone()));
        })?;
        read.sort_by_key(|(outpoint, _)| *outpoint);
        Ok(read)
    }

    fn rewrite(file: &TemporaryFile, change: impl FnOnce(&mut Vec<u8>)) {
        let mut bytes = std::fs::read(&file.path).unwrap();
        change(&mut bytes);
        std::fs::write(&file.path, bytes).unwrap();
    }

    #[test]
    fn inverse_a_written_set_reads_back_coin_for_coin() {
        let file = written("round-trip");

        let read = read_back(&file).unwrap();

        let mut expected = coins();
        expected.sort_by_key(|(outpoint, _)| *outpoint);
        assert_eq!(read, expected);
    }

    #[test]
    fn derived_the_header_names_the_network_the_tip_and_the_count() {
        let file = written("header");

        let header = read_final_state(&file.path, |_, _| {}).unwrap();

        assert_eq!(header.network_magic, NetworkMagic::TESTNET4);
        assert_eq!(header.tip, TIP);
        assert_eq!(header.coin_count, 20);
    }

    #[test]
    fn passing_writing_replaces_the_previous_state_and_leaves_no_partial_file() {
        let file = written("replace");
        let empty = PreparedSet::new();

        write_final_state(&file.path, &empty, NetworkMagic::TESTNET4, TIP).unwrap();

        assert_eq!(read_back(&file).unwrap(), Vec::new());
        assert!(!file.path.with_extension("partial").exists());
    }

    #[test]
    fn breaking_a_flipped_byte_is_refused_by_the_checksum() {
        let file = written("flipped");
        rewrite(&file, |bytes| bytes[100] ^= 0x01);

        assert_eq!(read_back(&file), Err(FinalStateError::ChecksumMismatch));
    }

    #[test]
    fn breaking_a_truncated_file_is_refused() {
        let file = written("truncated");
        rewrite(&file, |bytes| bytes.truncate(bytes.len() - 1));

        assert_eq!(read_back(&file), Err(FinalStateError::Truncated));
    }

    #[test]
    fn breaking_bytes_after_the_trailer_are_refused() {
        let file = written("trailing");
        rewrite(&file, |bytes| bytes.push(0));

        assert_eq!(read_back(&file), Err(FinalStateError::TrailingBytes));
    }

    /// A script no file may hold as it is: any bytes a transaction chooses, here a marker.
    const MARKED_SCRIPT: &[u8] = b"marked script, never written in clear";

    /// A state holding one coin paid to [`MARKED_SCRIPT`].
    fn written_with_the_marked_script(name: &str) -> TemporaryFile {
        let file = TemporaryFile::new(name);
        let marked = OutPoint {
            txid: [0x77; 32],
            output_index: 0,
        };
        let coin = Coin {
            height: 7,
            is_coinbase: false,
            amount_sats: 1_000,
            script_pubkey: MARKED_SCRIPT.to_vec().into(),
        };
        let set = PreparedSet::holding(&[(marked, coin)]).unwrap();
        write_final_state(&file.path, &set, NetworkMagic::TESTNET4, TIP).unwrap();
        file
    }

    fn holds_the_marked_script(bytes: &[u8]) -> bool {
        bytes
            .windows(MARKED_SCRIPT.len())
            .any(|window| window == MARKED_SCRIPT)
    }

    /// The key of a written state, from its header.
    fn key_of(bytes: &[u8]) -> ObfuscationKey {
        let key_start = FORMAT_MAGIC.len() + VERSION_BYTES;
        let key: [u8; OBFUSCATION_KEY_SIZE_BYTES] =
            bytes[key_start..MASKED_FROM_BYTES].try_into().unwrap();
        ObfuscationKey::from_bytes(key)
    }

    /// No script is written in clear: a scanner of files could take one for something else.
    #[test]
    fn derived_no_script_of_the_set_is_written_in_clear() {
        let file = written_with_the_marked_script("no-script-in-clear");

        let bytes = std::fs::read(&file.path).unwrap();

        assert!(!holds_the_marked_script(&bytes));
        assert!(!key_of(&bytes).is_none());
    }

    /// Anyone with the key in the header reads the file back, as one reads `mempool.dat`: the bytes
    /// past the key, unmasked, hold the script.
    #[test]
    fn inverse_the_file_unmasked_with_its_header_key_holds_the_script() {
        let file = written_with_the_marked_script("unmasked");
        let mut bytes = std::fs::read(&file.path).unwrap();

        let key = key_of(&bytes);
        mask_past_the_key(key, 0, &mut bytes);

        assert!(holds_the_marked_script(&bytes));
    }

    /// A state written before the key (version 1, in clear) still reads; the next write masks it.
    #[test]
    fn neutral_a_state_of_version_1_in_clear_still_reads() {
        let file = TemporaryFile::new("version-1");
        let set = PreparedSet::holding(&coins()).unwrap();
        let header = StateHeader {
            network_magic: NetworkMagic::TESTNET4,
            tip: TIP,
            coin_count: 20,
        };
        let mut content = FORMAT_MAGIC.to_vec();
        content.extend_from_slice(&FORMAT_VERSION_IN_CLEAR.to_le_bytes());
        content.extend_from_slice(header.network_magic.as_bytes());
        content.extend_from_slice(header.tip.block_hash.as_hash().as_bytes());
        content.extend_from_slice(&header.tip.height.to_le_bytes());
        content.extend_from_slice(&header.coin_count.to_le_bytes());
        for (outpoint, coin) in set.coins() {
            encode_record(outpoint, coin, &mut content).unwrap();
        }
        let mut hasher = Sha256::new();
        hasher.update(&content);
        content.extend_from_slice(&hasher.finalize());
        std::fs::write(&file.path, &content).unwrap();

        let read = read_back(&file).unwrap();

        let mut expected = coins();
        expected.sort_by_key(|(outpoint, _)| *outpoint);
        assert_eq!(read, expected);
    }

    /// A key damaged in the header unmasks the rest into other bytes.
    #[test]
    fn breaking_a_damaged_key_is_refused_by_the_checksum() {
        let file = written_with_the_marked_script("damaged-key");
        let count_key_byte = FORMAT_MAGIC.len() + VERSION_BYTES + 4;
        rewrite(&file, |bytes| bytes[count_key_byte] ^= 0x01);

        assert_eq!(read_back(&file), Err(FinalStateError::ChecksumMismatch));
    }

    #[test]
    fn breaking_another_file_is_not_read_as_a_state() {
        let file = written("magic");
        rewrite(&file, |bytes| bytes[0] = b'X');

        assert_eq!(read_back(&file), Err(FinalStateError::NotAStateFile));
    }

    /// A script length past `MAX_SCRIPT_SIZE` is refused before anything is allocated.
    #[test]
    fn breaking_a_script_longer_than_may_be_is_refused_before_allocation() {
        let file = TemporaryFile::new("long-script");
        let mut bytes = FORMAT_MAGIC.to_vec();
        bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        // A zero key masks nothing: the rest of the file is written as it is read.
        bytes.extend_from_slice(&[0; OBFUSCATION_KEY_SIZE_BYTES]);
        bytes.extend_from_slice(NetworkMagic::TESTNET4.as_bytes());
        bytes.extend_from_slice(&[0; 32]);
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&1_u64.to_le_bytes());
        bytes.extend_from_slice(&[0; 32 + 4 + 4 + 8]);
        let too_long = u16::try_from(MAX_SCRIPT_SIZE_BYTES + 1).unwrap();
        bytes.extend_from_slice(&too_long.to_le_bytes());
        std::fs::write(&file.path, bytes).unwrap();

        assert_eq!(
            read_back(&file),
            Err(FinalStateError::ScriptTooLong {
                length_bytes: MAX_SCRIPT_SIZE_BYTES + 1
            })
        );
    }

    /// More coins than one chunk of the writing thread holds: every chunk is written, in order,
    /// under one checksum.
    #[test]
    fn derived_a_state_spanning_several_chunks_reads_back_whole() {
        let file = TemporaryFile::new("chunks");
        let mut many_coins = Vec::new();
        for number in 0_u32..200_000 {
            let mut txid = [0_u8; 32];
            txid[..4].copy_from_slice(&number.to_le_bytes());
            let outpoint = OutPoint {
                txid,
                output_index: number % 5,
            };
            let coin = Coin {
                height: number,
                is_coinbase: false,
                amount_sats: u64::from(number),
                script_pubkey: vec![0x00; 22].into(),
            };
            many_coins.push((outpoint, coin));
        }
        let set = PreparedSet::holding(&many_coins).unwrap();
        write_final_state(&file.path, &set, NetworkMagic::TESTNET4, TIP).unwrap();

        let read = read_back(&file).unwrap();

        many_coins.sort_by_key(|(outpoint, _)| *outpoint);
        assert!(std::fs::metadata(&file.path).unwrap().len() > 2 * 4 * 1024 * 1024);
        assert_eq!(read, many_coins);
    }

    #[test]
    fn neutral_removing_a_state_that_is_not_there_is_not_an_error() {
        let file = TemporaryFile::new("absent");

        assert_eq!(remove_previous_state(&file.path), Ok(()));
    }
}
