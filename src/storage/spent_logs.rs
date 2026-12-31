//! The coins spent since a block of the chain, kept while a node that prunes leaves its blocks out: with them it takes
//! its state back to that block, should another branch become the best one under it.
//!
//! A log starts after a block, its base, and holds, for each block connected after it, the coins that this block spent
//! and that the state held at the base. The state at the base is then the one of now, without the coins created since,
//! which their height tells, and with those of the log. The blocks between the base and the fork are asked of the peers
//! again.
//!
//! The logs follow one another, each based on the last block of the one before. They are synced before the state that
//! follows their last block is written: a cut leaves at most blocks past the state, which the next start takes away.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::{fmt, io};

use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_utxo_store::error::SpentCoinsError;
use bitcoin2050_utxo_store::{Coin, OutPoint, SpentCoins, held_files};
use bitcoin2050_validation::chain::ChainTip;

use crate::disk_writes::{self, WritePurpose};
use crate::storage::flat_files::{FileError, FileOperation, file_error, sync_directory};
use crate::storage::obfuscation::ObfuscationKey;
use crate::system_files::{PositionedBytes, write_all_at};

const FILE_NAME_PREFIX: &str = "spent-since-";
const FILE_NAME_SUFFIX: &str = ".log";
/// Digits of a height in a file's name.
const HEIGHT_DIGITS: usize = 10;
/// What a log starts with.
const FILE_MAGIC: &[u8; 8] = b"B50SPENT";
const HEIGHT_BYTES: usize = 4;
const LENGTH_BYTES: usize = 4;
const HASH_BYTES: usize = 32;
/// The magic, then the base: its height and its hash.
const HEADER_BYTES: usize = FILE_MAGIC.len() + HEIGHT_BYTES + HASH_BYTES;
/// Before the coins of a block: their length, then the block's height and its hash.
const FRAME_HEADER_BYTES: usize = LENGTH_BYTES + HEIGHT_BYTES + HASH_BYTES;

/// The blocks a log covers before the next one starts: the longer it is, the fewer coins are both older than its base and
/// spent in it, and the more blocks are connected again after a return to its base.
const BLOCKS_OF_A_LOG: u32 = 2_016;
/// The blocks under the last one that the logs always go back to: a week of them.
pub(crate) const LEAST_BLOCKS_BACK: u32 = 1_008;
/// Bytes gathered before they are written.
const WRITE_BYTES: usize = 1024 * 1024;

/// Why the coins spent since a block cannot be given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpentLogsError {
    /// A file refused.
    File(FileError),
    /// The coins of the block at `height` do not read.
    Damaged {
        /// The block that spent them.
        height: u32,
        /// What is wrong with them.
        reason: SpentCoinsError,
    },
}

impl fmt::Display for SpentLogsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SpentLogsError::File(file_error) => write!(formatter, "{file_error}"),
            SpentLogsError::Damaged { height, reason } => write!(
                formatter,
                "the coins spent by the block at height {height}: {reason}"
            ),
        }
    }
}

impl std::error::Error for SpentLogsError {}

/// Where the coins of a block lie in their log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Frame {
    block: ChainTip,
    offset_bytes: u64,
    length_bytes: usize,
}

impl Frame {
    fn end_bytes(self) -> u64 {
        self.offset_bytes.saturating_add(length_as_u64(
            self.length_bytes.saturating_add(FRAME_HEADER_BYTES),
        ))
    }
}

/// The coins spent since one block.
#[derive(Debug)]
struct SpentLog {
    base: ChainTip,
    path: PathBuf,
    file: File,
    frames: Vec<Frame>,
    /// The frames not written yet, as they will be, unmasked.
    pending: Vec<u8>,
    /// Where `pending` goes.
    written_bytes: u64,
    /// Whether the disk has all that was written.
    is_synced: bool,
}

/// Every log of a storage directory, the oldest first.
#[derive(Debug)]
pub struct SpentLogs {
    directory: PathBuf,
    key: ObfuscationKey,
    logs: Vec<SpentLog>,
    /// The height of the last state these logs were synced for: a cut goes back to it at most, until the next one.
    state_height: Option<u32>,
}

impl SpentLogs {
    /// The logs of `directory`, masked with `key`, as the last run left them. One that does not read is taken away, and
    /// those before it, which nothing links to the state any more.
    ///
    /// # Errors
    ///
    /// [`FileError`]: the directory or a file refused.
    pub(crate) fn in_directory(
        directory: &Path,
        key: ObfuscationKey,
    ) -> Result<SpentLogs, FileError> {
        let mut paths = Vec::new();
        let listing = fs::read_dir(directory)
            .map_err(|error| file_error(directory, FileOperation::Open, &error))?;
        for entry in listing {
            let entry =
                entry.map_err(|error| file_error(directory, FileOperation::Open, &error))?;
            if is_log_name(&entry.file_name().to_string_lossy()) {
                paths.push(entry.path());
            }
        }
        // A height has as many digits in every name.
        paths.sort_unstable();
        let mut logs: Vec<SpentLog> = Vec::new();
        for path in paths {
            let Some(log) = SpentLog::open(&path, key)? else {
                remove_file(&path)?;
                remove_logs(&mut logs)?;
                continue;
            };
            let follows = logs.last().is_none_or(|before| before.end() == log.base);
            if !follows {
                remove_logs(&mut logs)?;
            }
            logs.push(log);
        }
        Ok(SpentLogs {
            directory: directory.to_path_buf(),
            key,
            logs,
            state_height: None,
        })
    }

    /// The last block noted, or the base of the last log; `None` without a log.
    pub(crate) fn end(&self) -> Option<ChainTip> {
        self.logs.last().map(SpentLog::end)
    }

    /// The base of the last log: where the state goes back first.
    pub(crate) fn last_base(&self) -> Option<ChainTip> {
        self.logs.last().map(|log| log.base)
    }

    /// The lowest block that the logs go back to.
    pub(crate) fn first_base(&self) -> Option<ChainTip> {
        self.logs.first().map(|log| log.base)
    }

    /// Notes that `block`, connected on `parent`, spent `spent`. Without a log that ends at `parent`, the logs start again
    /// there.
    ///
    /// # Errors
    ///
    /// [`FileError`]: a file refused.
    pub(crate) fn note_block(
        &mut self,
        parent: ChainTip,
        block: ChainTip,
        spent: &SpentCoins,
    ) -> Result<(), FileError> {
        if self.end() != Some(parent) {
            self.remove_all()?;
            self.start_log(parent)?;
        }
        let Some(log) = self.logs.last_mut() else {
            return Ok(());
        };
        log.push(block, spent);
        let is_long_enough = block.height.saturating_sub(log.base.height) >= BLOCKS_OF_A_LOG;
        if is_long_enough || log.pending.len() >= WRITE_BYTES {
            log.write_pending(self.key)?;
        }
        if is_long_enough {
            self.start_log(block)?;
        }
        Ok(())
    }

    /// Makes durable what was noted so far, before the state after the last block is written; then takes away the logs that
    /// the state before it, which this one replaces, needs no more.
    ///
    /// # Errors
    ///
    /// [`FileError`]: a file refused.
    pub(crate) fn sync(&mut self) -> Result<(), FileError> {
        for log in &mut self.logs {
            log.write_pending(self.key)?;
            if !log.is_synced {
                log.sync_file()?;
            }
        }
        let next_state_height = self.end().map(|end| end.height);
        let last_state_height = std::mem::replace(&mut self.state_height, next_state_height);
        let oldest_needed_height =
            last_state_height.map_or(0, |height| height.saturating_sub(LEAST_BLOCKS_BACK));
        while self
            .logs
            .get(1)
            .is_some_and(|second| second.base.height <= oldest_needed_height)
        {
            let oldest = self.logs.remove(0);
            oldest.remove()?;
        }
        Ok(())
    }

    /// The last block noted among those up to `height`, or the base under it.
    pub(crate) fn end_up_to(&self, height: u32) -> Option<ChainTip> {
        let log = self.logs.iter().rfind(|log| log.base.height <= height)?;
        let noted = log
            .frames
            .iter()
            .rfind(|frame| frame.block.height <= height);
        Some(noted.map_or(log.base, |frame| frame.block))
    }

    /// Whether `block` is the base of a log or was noted in one: the node connected it, stored or not.
    pub(crate) fn knows(&self, block: ChainTip) -> bool {
        self.end_up_to(block.height) == Some(block)
    }

    /// Leaves the logs as they stood after `tip`, the last block of a state just read: what a cut left past it goes. All of
    /// them go when they hold another chain, or end before it and are not `is_linked`: the blocks between are not stored.
    ///
    /// # Errors
    ///
    /// [`FileError`]: a file refused.
    pub(crate) fn settle_at(&mut self, tip: ChainTip, is_linked: bool) -> Result<(), FileError> {
        self.state_height = Some(tip.height);
        while self
            .logs
            .last()
            .is_some_and(|last| last.base.height > tip.height)
        {
            if let Some(past) = self.logs.pop() {
                past.remove()?;
            }
        }
        let Some(last) = self.logs.last_mut() else {
            return Ok(());
        };
        last.cut_after(tip.height)?;
        let end = last.end();
        if end != tip && !(end.height < tip.height && is_linked) {
            self.remove_all()?;
        }
        Ok(())
    }

    /// The coins that the last log holds, spent since its base.
    ///
    /// # Errors
    ///
    /// [`SpentLogsError`]: the log cannot be read, or holds other bytes than the ones written.
    pub(crate) fn coins_spent_since_last_base(
        &self,
    ) -> Result<Vec<(OutPoint, Coin)>, SpentLogsError> {
        let Some(log) = self.logs.last() else {
            return Ok(Vec::new());
        };
        log.coins(self.key)
    }

    /// The state is back at the base of the last log: the log is left empty there. It says that the state may stand after a
    /// block that is not stored.
    ///
    /// # Errors
    ///
    /// [`FileError`]: a file refused.
    pub(crate) fn return_to_last_base(&mut self) -> Result<(), FileError> {
        match self.logs.last_mut() {
            Some(log) => log.cut_after(log.base.height),
            None => Ok(()),
        }
    }

    /// Takes away the last log, empty: the state goes further back.
    ///
    /// # Errors
    ///
    /// [`FileError`]: the file refused.
    pub(crate) fn drop_last(&mut self) -> Result<(), FileError> {
        match self.logs.pop() {
            Some(log) => log.remove(),
            None => Ok(()),
        }
    }

    /// Takes every log away: every block that the node may take back is stored.
    ///
    /// # Errors
    ///
    /// [`FileError`]: a file refused.
    pub(crate) fn remove_all(&mut self) -> Result<(), FileError> {
        remove_logs(&mut self.logs)
    }

    fn start_log(&mut self, base: ChainTip) -> Result<(), FileError> {
        let log = SpentLog::create(&self.directory, base, self.key)?;
        self.logs.push(log);
        Ok(())
    }
}

impl SpentLog {
    /// A log that starts after `base`, its name durable.
    fn create(
        directory: &Path,
        base: ChainTip,
        key: ObfuscationKey,
    ) -> Result<SpentLog, FileError> {
        let path = directory.join(file_name_of(base.height));
        let file = held_files::open_with(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true),
            &path,
        )
        .map_err(|error| file_error(&path, FileOperation::Open, &error))?;
        let mut log = SpentLog {
            base,
            path,
            file,
            frames: Vec::new(),
            pending: header_of(base),
            written_bytes: 0,
            is_synced: false,
        };
        log.write_pending(key)?;
        log.sync_file()?;
        sync_directory(directory)?;
        Ok(log)
    }

    /// The log in `path`, up to its last whole frame; `None` when its header does not read.
    fn open(path: &Path, key: ObfuscationKey) -> Result<Option<SpentLog>, FileError> {
        let refused = |operation| move |error: io::Error| file_error(path, operation, &error);
        let file = held_files::open_with(OpenOptions::new().read(true).write(true), path)
            .map_err(refused(FileOperation::Open))?;
        let file_bytes = file
            .metadata()
            .map_err(refused(FileOperation::Measure))?
            .len();
        let read_at = |offset_bytes: u64, length_bytes: usize| {
            read_masked(&file, key, offset_bytes, length_bytes)
                .map_err(refused(FileOperation::Read))
        };
        if file_bytes < length_as_u64(HEADER_BYTES) {
            return Ok(None);
        }
        let Some(base) = base_in(&read_at(0, HEADER_BYTES)?) else {
            return Ok(None);
        };
        let mut frames: Vec<Frame> = Vec::new();
        let mut offset_bytes = length_as_u64(HEADER_BYTES);
        let frame_header_bytes = length_as_u64(FRAME_HEADER_BYTES);
        while offset_bytes.saturating_add(frame_header_bytes) <= file_bytes {
            let frame_header = read_at(offset_bytes, FRAME_HEADER_BYTES)?;
            let last_height = frames.last().map_or(base.height, |last| last.block.height);
            let next = frame_in(&frame_header, offset_bytes).filter(|frame| {
                frame.end_bytes() <= file_bytes
                    && Some(frame.block.height) == last_height.checked_add(1)
            });
            let Some(frame) = next else {
                break;
            };
            offset_bytes = frame.end_bytes();
            frames.push(frame);
        }
        Ok(Some(SpentLog {
            base,
            path: path.to_path_buf(),
            file,
            frames,
            pending: Vec::new(),
            written_bytes: offset_bytes,
            is_synced: true,
        }))
    }

    fn end(&self) -> ChainTip {
        self.frames.last().map_or(self.base, |last| last.block)
    }

    /// Adds what `block` spent of the coins the state held at the base.
    fn push(&mut self, block: ChainTip, spent: &SpentCoins) {
        let older = SpentCoins {
            spent: coins_up_to(&spent.spent, self.base.height),
            replaced: coins_up_to(&spent.replaced, self.base.height),
        };
        let bytes = older.to_bytes();
        let offset_bytes = self
            .written_bytes
            .saturating_add(length_as_u64(self.pending.len()));
        // A block spends a few thousand coins: their bytes always fit.
        let stored_length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        self.pending.extend_from_slice(&stored_length.to_le_bytes());
        self.pending.extend_from_slice(&tip_bytes(block));
        self.pending.extend_from_slice(&bytes);
        self.frames.push(Frame {
            block,
            offset_bytes,
            length_bytes: bytes.len(),
        });
    }

    fn write_pending(&mut self, key: ObfuscationKey) -> Result<(), FileError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        key.apply(&mut self.pending, self.written_bytes);
        write_all_at(&self.file, &self.pending, self.written_bytes)
            .map_err(|error| file_error(&self.path, FileOperation::Write, &error))?;
        let pending_bytes = length_as_u64(self.pending.len());
        disk_writes::count(WritePurpose::SpentCoins, pending_bytes);
        self.written_bytes = self.written_bytes.saturating_add(pending_bytes);
        self.pending.clear();
        self.is_synced = false;
        Ok(())
    }

    fn sync_file(&mut self) -> Result<(), FileError> {
        self.file
            .sync_all()
            .map_err(|error| file_error(&self.path, FileOperation::Sync, &error))?;
        self.is_synced = true;
        Ok(())
    }

    /// Takes away the frames of the blocks above `height`.
    fn cut_after(&mut self, height: u32) -> Result<(), FileError> {
        self.frames.retain(|frame| frame.block.height <= height);
        let end_bytes = self
            .frames
            .last()
            .map_or(length_as_u64(HEADER_BYTES), |last| last.end_bytes());
        // What was not written yet starts where the file ends.
        let kept_pending = end_bytes.saturating_sub(self.written_bytes);
        self.pending
            .truncate(usize::try_from(kept_pending).unwrap_or(usize::MAX));
        self.written_bytes = self.written_bytes.min(end_bytes);
        self.file
            .set_len(self.written_bytes)
            .map_err(|error| file_error(&self.path, FileOperation::Truncate, &error))?;
        self.sync_file()
    }

    fn coins(&self, key: ObfuscationKey) -> Result<Vec<(OutPoint, Coin)>, SpentLogsError> {
        let mut coins = Vec::new();
        for frame in &self.frames {
            let coins_offset = frame
                .offset_bytes
                .saturating_add(length_as_u64(FRAME_HEADER_BYTES));
            let bytes = read_masked(&self.file, key, coins_offset, frame.length_bytes).map_err(
                |error| SpentLogsError::File(file_error(&self.path, FileOperation::Read, &error)),
            )?;
            let spent =
                SpentCoins::from_bytes(&bytes).map_err(|reason| SpentLogsError::Damaged {
                    height: frame.block.height,
                    reason,
                })?;
            coins.extend(spent.spent);
            coins.extend(spent.replaced);
        }
        Ok(coins)
    }

    fn remove(self) -> Result<(), FileError> {
        let SpentLog { path, file, .. } = self;
        drop(file);
        remove_file(&path)
    }
}

fn remove_logs(logs: &mut Vec<SpentLog>) -> Result<(), FileError> {
    // The last one first: what a cut leaves still starts at the oldest base.
    while let Some(log) = logs.pop() {
        log.remove()?;
    }
    Ok(())
}

fn remove_file(path: &Path) -> Result<(), FileError> {
    held_files::remove_file(path).map_err(|error| file_error(path, FileOperation::Remove, &error))
}

fn coins_up_to(coins: &[(OutPoint, Coin)], height: u32) -> Vec<(OutPoint, Coin)> {
    coins
        .iter()
        .filter(|(_, coin)| coin.height <= height)
        .cloned()
        .collect()
}

fn file_name_of(base_height: u32) -> String {
    format!("{FILE_NAME_PREFIX}{base_height:0HEIGHT_DIGITS$}{FILE_NAME_SUFFIX}")
}

fn is_log_name(name: &str) -> bool {
    name.starts_with(FILE_NAME_PREFIX) && name.ends_with(FILE_NAME_SUFFIX)
}

fn header_of(base: ChainTip) -> Vec<u8> {
    let mut header = FILE_MAGIC.to_vec();
    header.extend_from_slice(&tip_bytes(base));
    header
}

fn tip_bytes(tip: ChainTip) -> Vec<u8> {
    let mut bytes = tip.height.to_le_bytes().to_vec();
    bytes.extend_from_slice(tip.block_hash.as_hash().as_bytes());
    bytes
}

/// The base that `header` names, the header of a log.
fn base_in(header: &[u8]) -> Option<ChainTip> {
    let (magic, base) = header.split_first_chunk::<{ FILE_MAGIC.len() }>()?;
    if magic != FILE_MAGIC {
        return None;
    }
    tip_in(base)
}

fn tip_in(bytes: &[u8]) -> Option<ChainTip> {
    let (height, hash) = bytes.split_first_chunk::<HEIGHT_BYTES>()?;
    let hash = <[u8; HASH_BYTES]>::try_from(hash).ok()?;
    Some(ChainTip {
        height: u32::from_le_bytes(*height),
        block_hash: BlockHash::from_hash(Hash256::from_bytes(hash)),
    })
}

/// The frame whose header, `bytes`, stands at `offset_bytes`.
fn frame_in(bytes: &[u8], offset_bytes: u64) -> Option<Frame> {
    let (length, block) = bytes.split_first_chunk::<LENGTH_BYTES>()?;
    Some(Frame {
        block: tip_in(block)?,
        offset_bytes,
        length_bytes: usize::try_from(u32::from_le_bytes(*length)).ok()?,
    })
}

fn read_masked(
    file: &File,
    key: ObfuscationKey,
    offset_bytes: u64,
    length_bytes: usize,
) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; length_bytes];
    file.read_exact_at(&mut bytes, offset_bytes)?;
    key.apply(&mut bytes, offset_bytes);
    Ok(bytes)
}

fn length_as_u64(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests;
