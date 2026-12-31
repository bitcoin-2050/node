//! Where each batch goes once validated: every block stored with its undo data, and a line in the
//! tip log for each new tip, and writes one `UpdateTip` line to `debug.log` per block.

use std::fmt;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin2050_validation::UndoRecord;
use bitcoin2050_validation::chain::{BlockBatch, ChainTip};

use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader};

use bitcoin2050_p2p::header_chain::HeaderChain;

use crate::address_index::{AddressIndex, BlockConnected};
use crate::blocks_to_store::{LastBlocksHeld, StoringRule, ValidatedBlock};
use crate::blocks_wanted::WantsHeldStill;
use crate::chainstate_share::ChainstateRole;
use crate::clock::Instant;
use crate::services::sync_publication::{SyncPublication, SyncStanding};
use crate::storage::block_encoding::UndoForm;
use crate::storage::flat_files::FileError;
use crate::storage::record_preparation::PreparedBlockRecord;
use crate::storage::{NodeStorage, StorageError};
use crate::tip_line::{NewTip, log_update_tip_of};
use crate::tip_timeline::StoreSample;

pub use crate::storage::tip_log::TIP_LOG_FILE_NAME;

/// Why a validated batch could not be kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SinkError {
    /// The storage refused a block or its undo data.
    Storage(StorageError),
    /// The validation handed over another number of undo records than blocks.
    UndoRecordsMismatch {
        /// The batch's first height.
        first_height: u32,
        block_count: usize,
        /// The records handed over.
        record_count: usize,
    },
    /// The tip log could not be written.
    TipLog(FileError),
    /// The storage thread stopped: its own fault comes when it is joined.
    StorageThreadStopped,
}

impl fmt::Display for SinkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SinkError::Storage(storage_error) => write!(formatter, "{storage_error}"),
            SinkError::UndoRecordsMismatch {
                first_height,
                block_count,
                record_count,
            } => write!(
                formatter,
                "the batch at {first_height} has {block_count} blocks and {record_count} undo records"
            ),
            SinkError::TipLog(file_error) => write!(formatter, "tip log: {file_error}"),
            SinkError::StorageThreadStopped => formatter.write_str("the storage thread stopped"),
        }
    }
}

impl std::error::Error for SinkError {}

/// Where the blocks stored are published, for the interfaces and the wallets.
#[derive(Clone, Copy)]
pub(crate) struct BlocksPublication<'session> {
    pub(crate) header_chain: &'session HeaderChain,
    pub(crate) publication: &'session SyncPublication,
}

impl<'session> BlocksPublication<'session> {
    /// In `publication`, if there is one, the blocks of `header_chain`.
    pub(crate) fn along(
        header_chain: &'session HeaderChain,
        publication: Option<&'session SyncPublication>,
    ) -> Option<BlocksPublication<'session>> {
        let publication = publication?;
        Some(BlocksPublication {
            header_chain,
            publication,
        })
    }
}

/// The keeper of validated batches: the node's storage and its tip log, or nothing when the sync
/// keeps no state.
pub struct StorageSink<'storage> {
    storage: Option<&'storage mut NodeStorage>,
    role: ChainstateRole,
    held: LastBlocksHeld,
    publication: Option<BlocksPublication<'storage>>,
    /// The last block of the batches stored, whether it is published or not.
    last_stored_height: Option<u32>,
}

impl<'storage> StorageSink<'storage> {
    /// Keeps each validated batch of the active chainstate in `storage`, and logs each tip beside
    /// it in the storage's tip log, which stays open from one sink to the next
    /// ([`crate::storage::tip_log`]).
    ///
    /// # Errors
    ///
    /// [`SinkError::TipLog`] when the tip log cannot be opened.
    pub fn new(
        storage: Option<&'storage mut NodeStorage>,
    ) -> Result<StorageSink<'storage>, SinkError> {
        StorageSink::of_chainstate(storage, ChainstateRole::Active)
    }

    /// [`StorageSink::new`] for the chainstate of `role`: the background chainstate logs
    /// `UpdateTip` line only every 2,000 blocks, prefixed, its tip log kept in its own storage as
    /// before.
    ///
    /// # Errors
    ///
    /// [`SinkError::TipLog`] when the tip log cannot be opened.
    pub fn of_chainstate(
        mut storage: Option<&'storage mut NodeStorage>,
        role: ChainstateRole,
    ) -> Result<StorageSink<'storage>, SinkError> {
        if let Some(opened) = storage.as_deref_mut() {
            opened.tip_log_mut().open().map_err(SinkError::TipLog)?;
        }
        Ok(StorageSink {
            storage,
            role,
            held: LastBlocksHeld::default(),
            publication: None,
            last_stored_height: None,
        })
    }

    /// The same sink, which writes only the blocks that `rule` says.
    pub(crate) fn storing(self, rule: StoringRule) -> StorageSink<'storage> {
        StorageSink {
            held: LastBlocksHeld::under(rule),
            ..self
        }
    }

    /// The same sink, which publishes in `publication` what it stores.
    pub(crate) fn publishing(
        self,
        publication: Option<BlocksPublication<'storage>>,
    ) -> StorageSink<'storage> {
        StorageSink {
            publication,
            ..self
        }
    }

    /// Makes every block, undo record and index entry stored so far durable
    /// ([`NodeStorage::flush`]): what a write of the state stands on.
    ///
    /// # Errors
    ///
    /// [`SinkError::Storage`] when the storage cannot be synced.
    pub(crate) fn flush_storage(&mut self) -> Result<(), SinkError> {
        self.write_blocks_held()?;
        let Some(storage) = self.storage.as_deref_mut() else {
            return Ok(());
        };
        storage.flush().map_err(SinkError::Storage)?;
        Ok(())
    }

    /// Writes the blocks held back so far: the state is about to be written after the last of them,
    /// or the batches end.
    pub(crate) fn write_blocks_held(&mut self) -> Result<(), SinkError> {
        let Some(storage) = self.storage.as_deref_mut() else {
            return Ok(());
        };
        for block in self.held.take_all() {
            let stored_count = u32::try_from(block.transaction_count).unwrap_or(u32::MAX);
            storage
                .store_block_timed(&block.block_hash, &block.block_bytes, stored_count, None)
                .map_err(SinkError::Storage)?;
            storage
                .store_undo(&block.block_hash, &block.undo)
                .map_err(SinkError::Storage)?;
        }
        Ok(())
    }

    /// The storage the batches go to, if any: what the storage thread prunes and reads positions
    /// from between two batches.
    pub(crate) fn storage_mut(&mut self) -> Option<&mut NodeStorage> {
        self.storage.as_deref_mut()
    }

    /// Writes one line for the new tip `block_hash` at `height`, a disconnected tip's parent
    /// included.
    pub(crate) fn log_new_tip(
        &mut self,
        height: u32,
        block_hash: &BlockHash,
        transaction_count: usize,
    ) -> Result<(), SinkError> {
        if self.storage.is_none() {
            return Ok(());
        }
        self.append_tip_lines(&tip_log_line(height, block_hash, transaction_count))
    }

    /// Writes `lines`, each made by [`tip_log_line`], to the tip log in one call.
    pub(crate) fn append_tip_lines(&mut self, lines: &str) -> Result<(), SinkError> {
        let Some(storage) = self.storage.as_deref_mut() else {
            return Ok(());
        };
        let tip_log = storage.tip_log_mut();
        tip_log.append(lines).map_err(SinkError::TipLog)
    }
}

/// The line of the tip log for the new tip `block_hash` at `height`, now.
pub(crate) fn tip_log_line(
    height: u32,
    block_hash: &BlockHash,
    transaction_count: usize,
) -> String {
    let logged_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since_epoch| since_epoch.as_secs());
    format!("{logged_at} new best={block_hash} height={height} tx={transaction_count}\n")
}

/// The record of a block, if any, made ahead of its store.
pub(crate) type RecordMadeAhead = Option<PreparedBlockRecord>;

/// Stores the block `block_hash`, its record `made_ahead` written if it has one, then the undo data
/// of its undo record `record`, its transactions counted from the record, without any tip line and
/// without opening the tip log.
///
/// # Errors
///
/// [`SinkError::Storage`] when the storage refuses the block or its undo data.
pub(crate) fn store_block_and_undo(
    storage: &mut NodeStorage,
    block_hash: &BlockHash,
    block_bytes: &[u8],
    record: &UndoRecord,
    made_ahead: RecordMadeAhead,
) -> Result<StoreSample, SinkError> {
    let connected = record.block();
    let stored_count = u32::try_from(connected.transaction_count()).unwrap_or(u32::MAX);
    let undo_form = made_ahead
        .as_ref()
        .map_or(UndoForm::Compressed, PreparedBlockRecord::undo_form);
    let stored = storage
        .store_block_timed(block_hash, block_bytes, stored_count, made_ahead)
        .map_err(SinkError::Storage)?;
    let undo_start = Instant::now();
    storage
        .store_spent_coins(block_hash, connected.spent_coins(), undo_form)
        .map_err(SinkError::Storage)?;
    Ok(StoreSample {
        block_record_origin: stored.record_origin,
        block_record: stored.times.record,
        block_write: stored.times.write,
        undo: undo_start.elapsed(),
    })
}

/// A block stored, to be said once its batch is published.
#[derive(Debug, Clone, Copy)]
struct StoredTip<'batch> {
    height: u32,
    block_hash: BlockHash,
    transaction_count: usize,
    block_bytes: &'batch [u8],
}

/// Gives the blocks of `batch` to `address_index`, whether their bytes are written or not.
fn index_addresses_of(
    address_index: &AddressIndex,
    batch: &BlockBatch,
    undo_records: &[UndoRecord],
) -> Result<(), SinkError> {
    let mut blocks = Vec::with_capacity(batch.len());
    for (record, block_hash) in undo_records.iter().zip(batch.block_hashes()) {
        blocks.push(BlockConnected {
            connected: record.block(),
            block_hash: *block_hash,
        });
    }
    address_index
        .add_connected(&blocks)
        .map_err(|error| SinkError::Storage(StorageError::AddressIndex(error.to_string())))
}

/// `UpdateTip` line, as the chainstate of `role` writes it, for a block stored as its new tip, the
/// header read from the block's bytes.
fn log_update_tip_from_bytes(role: ChainstateRole, stored: &StoredTip<'_>) {
    let StoredTip {
        height,
        block_hash,
        transaction_count,
        block_bytes,
    } = *stored;
    let mut reader = ByteReader::new(block_bytes);
    match BlockHeader::decode(&mut reader) {
        Ok(header) => {
            let tip = NewTip {
                height,
                block_hash,
                version: header.version,
                block_time: header.time,
                transaction_count,
            };
            log_update_tip_of(&tip, role);
        }
        Err(error) => crate::log_warning!(
            "UpdateTip: the header of {block_hash} at height {height} does not read: {error}"
        ),
    }
}

fn header_of_block(block: &ValidatedBlock<'_>) -> Result<BlockHeader, SinkError> {
    let mut reader = ByteReader::new(block.block_bytes);
    BlockHeader::decode(&mut reader).map_err(|_undecodable| {
        SinkError::Storage(StorageError::UnreadableHeader {
            height: block.height,
        })
    })
}

impl StorageSink<'_> {
    /// Writes `block`, its record `made_ahead` if it has one, or holds it back, as its chain's rule and `wants` say.
    fn store_or_hold(
        &mut self,
        block: &ValidatedBlock<'_>,
        made_ahead: RecordMadeAhead,
        wants: &WantsHeldStill<'_>,
    ) -> Result<(), SinkError> {
        let header = header_of_block(block)?;
        self.note_spent_coins(block, &header)?;
        let is_held_back = self.held.holds_back_next(block, header.time, wants);
        self.tell_what_is_left_out(is_held_back);
        if is_held_back {
            self.held.hold(block);
        } else {
            self.write_blocks_held()?;
        }
        let Some(storage) = self.storage.as_deref_mut() else {
            return Ok(());
        };
        // The background chainstate's index takes each header as its block is validated, not all
        // of them at the start; a header already indexed is left as it is.
        storage
            .add_header_of_block(block.height, block.block_bytes)
            .map_err(SinkError::Storage)?;
        storage.forget_a_copy_unlike(block.block_hash, block.block_bytes);
        if is_held_back {
            let connected = block.record.block();
            let stored_count = u32::try_from(connected.transaction_count()).unwrap_or(u32::MAX);
            return storage
                .note_connected_unwritten(block.block_hash, stored_count)
                .map_err(SinkError::Storage);
        }
        store_block_and_undo(
            storage,
            block.block_hash,
            block.block_bytes,
            block.record,
            made_ahead,
        )?;
        Ok(())
    }

    /// Tells the readers of the chain whether the blocks that come now are left out.
    fn tell_what_is_left_out(&self, is_held_back: bool) {
        if let Some(published) = self.publication {
            published
                .publication
                .chain
                .note_blocks_left_out(is_held_back);
        }
    }

    /// Keeps the coins that `block` spent, when its chain leaves blocks out: another branch may take their place.
    fn note_spent_coins(
        &mut self,
        block: &ValidatedBlock<'_>,
        header: &BlockHeader,
    ) -> Result<(), SinkError> {
        if self.role != ChainstateRole::Active || !self.held.leaves_blocks_out() {
            return Ok(());
        }
        let Some(storage) = self.storage.as_deref_mut() else {
            return Ok(());
        };
        let parent = ChainTip {
            height: block.height.saturating_sub(1),
            block_hash: header.previous_block_hash,
        };
        let connected = ChainTip {
            height: block.height,
            block_hash: *block.block_hash,
        };
        let spent_coins = block.record.block().spent_coins();
        storage
            .spent_logs_mut()
            .note_block(parent, connected, spent_coins)
            .map_err(|error| SinkError::Storage(StorageError::SpentCoins(error)))
    }

    /// Publishes the blocks stored so far.
    ///
    /// A chain that leaves blocks out does so after each batch: whoever asks for the next ones must see the last one
    /// connected. One that writes them all publishes them with its state, and says no height that a cut could take back,
    /// unless somebody asks about the coins: they stand after the last batch, and the chain must then hold its block.
    pub(crate) fn show_what_is_stored(&self) {
        let (Some(published), Some(storage), Some(last_stored_height)) = (
            self.publication,
            self.storage.as_deref(),
            self.last_stored_height,
        ) else {
            return;
        };
        published.publication.publish_blocks(&SyncStanding {
            header_chain: published.header_chain,
            last_validated_height: last_stored_height,
            storage: Some(storage),
            snapshot: None,
            prune_mode: None,
            state_file: None,
        });
    }

    fn note_index_memory(&self) {
        let Some(storage) = self.storage.as_deref() else {
            return;
        };
        crate::memory_owners::record_usize(
            crate::memory_owners::MemoryOwner::block_index_of(self.role),
            storage.index().heap_bytes(),
        );
    }

    /// Stores `batch` and its undo records.
    ///
    /// # Errors
    ///
    /// [`SinkError`].
    pub fn store_batch(
        &mut self,
        batch: &BlockBatch,
        undo_records: &[UndoRecord],
        made_ahead: Vec<RecordMadeAhead>,
    ) -> Result<(), SinkError> {
        if self.storage.is_none() {
            return Ok(());
        }
        if undo_records.len() != batch.len() {
            return Err(SinkError::UndoRecordsMismatch {
                first_height: batch.first_height(),
                block_count: batch.len(),
                record_count: undo_records.len(),
            });
        }
        // Until the batch is published, nobody asks for more: what is asked then holds for every block after it.
        let wanted = self.held.wanted().clone();
        let wants = wanted.hold_still();
        let address_index = self.storage.as_deref().and_then(NodeStorage::address_index);
        let new_tips = match address_index {
            Some(address_index) => thread::scope(|scope| {
                let index = || index_addresses_of(&address_index, batch, undo_records);
                // The blocks wait for the one who stores them: the index works beside, on a thread of its own.
                let beside = thread::Builder::new().spawn_scoped(scope, index).ok();
                let stored = self.store_blocks(batch, undo_records, made_ahead, &wants);
                let indexed = match beside {
                    Some(thread) => thread
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
                    // The system gave no thread.
                    None => index(),
                };
                indexed.and(stored)
            })?,
            None => self.store_blocks(batch, undo_records, made_ahead, &wants)?,
        };
        self.note_index_memory();
        let block_count = u32::try_from(batch.len()).unwrap_or(0);
        let end_height = batch.first_height().saturating_add(block_count);
        self.last_stored_height = end_height.checked_sub(1);
        if self.held.leaves_blocks_out() {
            self.show_what_is_stored();
        }
        drop(wants);
        for tip in new_tips {
            self.log_new_tip(tip.height, &tip.block_hash, tip.transaction_count)?;
            log_update_tip_from_bytes(self.role, &tip);
        }
        Ok(())
    }

    /// Stores or holds back each block of `batch`; what is to be said of each once they are all published.
    fn store_blocks<'batch>(
        &mut self,
        batch: &'batch BlockBatch,
        undo_records: &[UndoRecord],
        made_ahead: Vec<RecordMadeAhead>,
        wants: &WantsHeldStill<'_>,
    ) -> Result<Vec<StoredTip<'batch>>, SinkError> {
        let mut made_ahead = made_ahead.into_iter();
        let mut height = batch.first_height();
        let mut blocks_after = batch.len();
        let mut new_tips = Vec::with_capacity(batch.len());
        for ((block_bytes, block_hash), record) in batch
            .blocks()
            .iter()
            .zip(batch.block_hashes())
            .zip(undo_records)
        {
            blocks_after = blocks_after.saturating_sub(1);
            let block = ValidatedBlock {
                height,
                block_hash,
                block_bytes,
                record,
                blocks_after,
            };
            self.store_or_hold(&block, made_ahead.next().flatten(), wants)?;
            new_tips.push(StoredTip {
                height,
                block_hash: *block_hash,
                transaction_count: record.block().transaction_count(),
                block_bytes,
            });
            height = height.saturating_add(1);
        }
        Ok(new_tips)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "a failure is the test failure, with its location"
)]
mod tip_log_tests {
    use std::fs;
    use std::path::PathBuf;

    use bitcoin2050_block_files::NetworkMagic;
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{SinkError, StorageSink, TIP_LOG_FILE_NAME};
    use crate::storage::NodeStorage;
    use crate::storage::flat_files::{FileError, FileOperation};

    fn block(number: u8) -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([number; 32]))
    }

    fn scratch_directory(name: &str) -> PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-tip-log-{name}-{}", std::process::id()));
        fs::remove_dir_all(&directory).ok();
        fs::create_dir_all(&directory).unwrap();
        directory
    }

    /// Logs the tip `number` through a sink made for it alone, as the follower makes one for each
    /// block it connects.
    fn log_tip_through_a_new_sink(storage: &mut NodeStorage, number: u8) {
        let mut sink = StorageSink::new(Some(storage)).unwrap();
        sink.log_new_tip(u32::from(number), &block(number), 1)
            .unwrap();
    }

    fn tip_log_lines(directory: &std::path::Path) -> Vec<String> {
        let text = fs::read_to_string(directory.join(TIP_LOG_FILE_NAME)).unwrap();
        text.lines().map(str::to_owned).collect()
    }

    /// Each new tip is one line of the log, in order, whichever sink wrote it.
    #[test]
    fn passing_each_new_tip_is_one_line_in_order() {
        let directory = scratch_directory("passing");
        let mut storage = NodeStorage::open(&directory, NetworkMagic::REGTEST).unwrap();

        log_tip_through_a_new_sink(&mut storage, 1);
        log_tip_through_a_new_sink(&mut storage, 2);

        let lines = tip_log_lines(&directory);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].ends_with(&format!("new best={} height=1 tx=1", block(1))));
        assert!(lines[1].ends_with(&format!("new best={} height=2 tx=1", block(2))));
        fs::remove_dir_all(&directory).ok();
    }

    /// A tip log that cannot be opened (a directory stands in its place) is refused with the file
    /// and the operation that failed, before any line is written.
    #[test]
    fn breaking_a_tip_log_that_cannot_be_opened_is_refused_at_its_opening() {
        let directory = scratch_directory("breaking");
        fs::create_dir_all(directory.join(TIP_LOG_FILE_NAME)).unwrap();
        let mut storage = NodeStorage::open(&directory, NetworkMagic::REGTEST).unwrap();

        let refusal = StorageSink::new(Some(&mut storage)).err();

        let expected_path = directory.join(TIP_LOG_FILE_NAME);
        assert!(
            matches!(
                &refusal,
                Some(SinkError::TipLog(FileError {
                    path,
                    operation: FileOperation::Open,
                    ..
                })) if *path == expected_path
            ),
            "{refusal:?}"
        );
        fs::remove_dir_all(&directory).ok();
    }

    /// A sink without a storage keeps no tip log: it writes nothing, anywhere.
    #[test]
    fn neutral_a_sink_without_storage_writes_no_tip_log() {
        let mut sink = StorageSink::new(None).unwrap();

        sink.log_new_tip(1, &block(1), 1).unwrap();
    }

    /// A storage closed then opened again appends to the same log: the lines of before stay, the
    /// new ones follow.
    #[test]
    fn inverse_a_storage_opened_again_appends_to_its_log() {
        let directory = scratch_directory("inverse");
        let mut storage = NodeStorage::open(&directory, NetworkMagic::REGTEST).unwrap();
        log_tip_through_a_new_sink(&mut storage, 1);
        drop(storage);

        let mut reopened = NodeStorage::open(&directory, NetworkMagic::REGTEST).unwrap();
        log_tip_through_a_new_sink(&mut reopened, 2);

        let lines = tip_log_lines(&directory);
        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains("height=2"));
        fs::remove_dir_all(&directory).ok();
    }

    /// The log is opened once: a sink made for each block writes through the descriptor the storage
    /// holds.
    #[test]
    fn derived_the_tip_log_is_opened_once_for_the_storage() {
        let directory = scratch_directory("derived");
        let mut storage = NodeStorage::open(&directory, NetworkMagic::REGTEST).unwrap();
        log_tip_through_a_new_sink(&mut storage, 1);
        let renamed = directory.join("tip-renamed.log");
        fs::rename(directory.join(TIP_LOG_FILE_NAME), &renamed).unwrap();

        log_tip_through_a_new_sink(&mut storage, 2);

        assert!(!directory.join(TIP_LOG_FILE_NAME).exists());
        let renamed_text = fs::read_to_string(&renamed).unwrap();
        assert_eq!(renamed_text.lines().count(), 2);
        fs::remove_dir_all(&directory).ok();
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "a failure is the test failure, with its location"
)]
mod tests {
    use std::path::{Path, PathBuf};

    use bitcoin2050_block_files::NetworkMagic;
    use bitcoin2050_primitives::Block;
    use bitcoin2050_validation::chain::BlockBatch;
    use bitcoin2050_validation::test_support::{GeneratedChain, MarkerVerifier, generate_chain};
    use bitcoin2050_validation::{UndoRecord, UndoRetention, validate_sequentially};

    use super::{SinkError, StorageSink, TIP_LOG_FILE_NAME, store_block_and_undo};
    use crate::address_index::RunningAddressIndex;
    use crate::chain::ChainName;
    use crate::services::chain_view::PublishedChain;
    use crate::storage::NodeStorage;
    use crate::storage::StorageError;
    use crate::storage::block_encoding::{BlockEncoding, CompactBlockData, RecordCompressor};
    use crate::storage::record_preparation::PreparedBlockRecord;
    use crate::storage::undo::BlockUndo;

    /// The magic and the length before the data of a record.
    const RECORD_HEADER_BYTES: usize = 8;
    const UNDO_CHECKSUM_BYTES: usize = 32;
    const FILE_BYTES: u32 = 1 << 20;

    /// A block that spends coins, at its height, and what connecting it leaves for its undo data.
    fn block_that_spends() -> (u32, Vec<u8>, UndoRecord) {
        let validated = validated_batch();
        let heights = validated.chain.first_height..;
        let blocks = heights
            .zip(validated.chain.blocks)
            .zip(validated.undo_records);
        let spends = |record: &UndoRecord| !record.block().spent_coins().spent.is_empty();
        blocks
            .map(|((height, bytes), record)| (height, bytes, record))
            .find(|(_, _, record)| spends(record))
            .unwrap()
    }

    /// A block written as it is, for pruning to delete it soon, has its undo data written as they are;
    /// a compressed block, compressed. Both read back alike.
    #[test]
    fn derived_undo_data_are_written_in_the_form_of_their_block() {
        let (height, block_bytes, record) = block_that_spends();
        let block_hash = Block::decode_exact(&block_bytes)
            .unwrap()
            .header
            .block_hash();
        let undo = BlockUndo::from_spent_coins(record.block().spent_coins());
        let as_encoded_bytes = 1 + undo.encode().len();
        let compressed_bytes = RecordCompressor::new().undo_data(&undo.encode()).len();
        assert_ne!(as_encoded_bytes, compressed_bytes);
        let cases = [
            (
                CompactBlockData::uncompressed(&block_bytes).unwrap(),
                as_encoded_bytes,
            ),
            (
                RecordCompressor::new().compact_block(&block_bytes),
                compressed_bytes,
            ),
        ];
        let directory = crate::test_folders::own_folder()
            .join(format!("node-undo-form-{}", std::process::id()));
        for (block_data, undo_data_bytes) in cases {
            let _was_left = std::fs::remove_dir_all(&directory).is_ok();
            let mut storage = NodeStorage::open_with_encoding(
                &directory,
                NetworkMagic::REGTEST,
                FILE_BYTES,
                BlockEncoding::Compact,
            )
            .unwrap();
            storage.add_header_of_block(height, &block_bytes).unwrap();
            let block_record_bytes = RECORD_HEADER_BYTES + block_data.data_bytes();
            let made_ahead = Some(PreparedBlockRecord::made(block_data));

            store_block_and_undo(&mut storage, &block_hash, &block_bytes, &record, made_ahead)
                .unwrap();

            let undo_record_bytes = RECORD_HEADER_BYTES + undo_data_bytes + UNDO_CHECKSUM_BYTES;
            let expected_bytes = u64::try_from(block_record_bytes + undo_record_bytes).unwrap();
            assert_eq!(storage.current_usage_bytes(), expected_bytes);
            assert_eq!(storage.read_undo(&block_hash).unwrap(), undo);
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    const COINS: usize = 300;
    const BLOCKS: usize = 9;

    /// A generated chain, its blocks validated.
    struct ValidatedBatch {
        chain: GeneratedChain,
        batch: BlockBatch,
        undo_records: Vec<UndoRecord>,
    }

    fn validated_batch() -> ValidatedBatch {
        let chain = generate_chain(2_050, COINS, BLOCKS, &[]);
        let mut batch = BlockBatch::starting_at(chain.first_height);
        for bytes in &chain.blocks {
            batch.push(bytes.clone()).unwrap();
        }
        let mut set = chain.initial_prepared_set().unwrap();
        let segment = chain.segment();
        let keep = UndoRetention::Keep;
        let report = validate_sequentially(&mut set, &segment, &MarkerVerifier, keep).unwrap();
        ValidatedBatch {
            chain,
            batch,
            undo_records: report.outcome.undo_records,
        }
    }

    fn fresh_directory(name: &str) -> PathBuf {
        let directory =
            crate::test_folders::own_folder().join(format!("node-{name}-{}", std::process::id()));
        let _was_left = std::fs::remove_dir_all(&directory).is_ok();
        directory
    }

    /// A storage in `directory`, and the index it feeds, empty.
    fn storage_with_an_index(directory: &Path) -> (NodeStorage, RunningAddressIndex) {
        let nothing = PublishedChain::new(ChainName::Regtest, None);
        let running = RunningAddressIndex::start(&directory.join("index"), nothing).unwrap();
        let blocks = directory.join("blocks");
        let mut storage = NodeStorage::open(&blocks, NetworkMagic::REGTEST).unwrap();
        storage.feed_address_index(running.index.clone());
        (storage, running)
    }

    /// Once a batch is stored, the index has every transaction of it: whoever is told of its blocks finds them.
    #[test]
    fn passing_a_batch_stored_is_whole_in_the_index() {
        let validated = validated_batch();
        let directory = fresh_directory("batch-indexed");
        let (mut storage, running) = storage_with_an_index(&directory);
        running.index.begin_at(validated.chain.first_height);

        let mut sink = StorageSink::new(Some(&mut storage)).unwrap();
        sink.store_batch(&validated.batch, &validated.undo_records, Vec::new())
            .unwrap();

        for (height, bytes) in (validated.chain.first_height..).zip(&validated.chain.blocks) {
            for transaction in Block::decode_exact(bytes).unwrap().transactions {
                let places = running
                    .index
                    .places_of_transaction(&transaction.txid())
                    .unwrap();
                assert!(places.iter().any(|place| place.height == height));
            }
        }
        drop(storage);
        running.stop();
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Refused by the index, a batch is refused whole, and no block of it is said to be the new tip.
    #[test]
    fn breaking_a_batch_that_the_index_refuses_makes_no_new_tip() {
        let validated = validated_batch();
        let directory = fresh_directory("batch-refused");
        // It waits for the first block of the chain, and is given later ones.
        let (mut storage, running) = storage_with_an_index(&directory);

        let mut sink = StorageSink::new(Some(&mut storage)).unwrap();
        let refused = sink.store_batch(&validated.batch, &validated.undo_records, Vec::new());

        let Err(SinkError::Storage(StorageError::AddressIndex(reason))) = refused else {
            unreachable!("{refused:?}");
        };
        assert!(
            reason.contains("comes after blocks it never had"),
            "{reason}"
        );
        let tip_log = directory.join("blocks").join(TIP_LOG_FILE_NAME);
        assert_eq!(std::fs::read_to_string(tip_log).unwrap(), "");
        drop(storage);
        running.stop();
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
