//! The last blocks verified at start: `-checkblocks` blocks from the tip down, at `-checklevel`,
//! each level adding to the one before.

use std::fmt;
use std::path::PathBuf;

use crate::validation_options::ValidationOptions;
use bitcoin2050_primitives::{BlockHash, DecodeError};
use bitcoin2050_utxo_store::{ApplyError, BlockChanges, ReferenceStore, SpentCoins, UtxoStore};
use bitcoin2050_validation::UndoRetention;
use bitcoin2050_validation::block_times::BlockTimes;
use bitcoin2050_validation::chain::{BlockBatch, ChainError, ChainTip, ChainValidator};
use bitcoin2050_validation::check::{
    BlockPlace, CheckError, CheckedBlock, HeaderCheck, check_block_at,
};
use bitcoin2050_validation::verify::InputVerifier;

use crate::archive::history_blocks::HistoryBlocks;
use crate::chain::ChainName;
use crate::genesis::GENESIS_HEIGHT;
use crate::storage::block_index::BlockPosition;
use crate::storage::undo::{BlockUndo, UndoMismatch};
use crate::storage::{NodeStorage, StorageError};

/// The blocks verified by default.
pub const DEFAULT_CHECK_BLOCKS: u32 = 6;
/// What a coin put aside takes in memory: its entry in a hash table and a script, rounded up.
const COIN_MEMORY_BYTES: usize = 256;

/// What is verified of each block (`-checklevel`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum CheckLevel {
    /// 0: it reads back from the disk.
    Read,
    /// 1: it passes the checks that need no other block.
    Block,
    /// 2: its undo data reads back.
    Undo,
    /// 3: it can be taken back out of the coins, in memory. The default.
    #[default]
    Disconnect,
    /// 4: it can be connected again, its scripts run.
    Connect,
}

impl CheckLevel {
    /// The level the node reads in `number`: held between 0 and 4.
    #[must_use]
    pub const fn of_number(number: i64) -> CheckLevel {
        match number {
            i64::MIN..=0 => CheckLevel::Read,
            1 => CheckLevel::Block,
            2 => CheckLevel::Undo,
            3 => CheckLevel::Disconnect,
            4..=i64::MAX => CheckLevel::Connect,
        }
    }

    const fn number(self) -> u8 {
        match self {
            CheckLevel::Read => 0,
            CheckLevel::Block => 1,
            CheckLevel::Undo => 2,
            CheckLevel::Disconnect => 3,
            CheckLevel::Connect => 4,
        }
    }
}

/// How many blocks are verified, and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastBlocksCheck {
    /// `-checklevel`.
    pub level: CheckLevel,
    /// `-checkblocks`: 0 for every block.
    pub block_count: u32,
}

impl Default for LastBlocksCheck {
    fn default() -> LastBlocksCheck {
        LastBlocksCheck {
            level: CheckLevel::default(),
            block_count: DEFAULT_CHECK_BLOCKS,
        }
    }
}

impl LastBlocksCheck {
    /// The blocks verified of a chain of `tip_height`, the genesis block never being one.
    fn depth_under(self, tip_height: u32) -> u32 {
        if self.block_count == 0 {
            return tip_height;
        }
        self.block_count.min(tip_height)
    }
}

/// The chain whose last blocks are verified: a state and the blocks beside it.
#[derive(Clone, Copy)]
pub struct LastBlocks<'node> {
    pub chain: ChainName,
    /// The last block of the state.
    pub tip: ChainTip,
    /// The coins after it.
    pub set: &'node dyn UtxoStore,
    /// The blocks and their undo data.
    pub storage: &'node NodeStorage,
    /// Those that a node validated behind the snapshot it started from, when it keeps them: they have a folder of their own.
    pub history: Option<&'node HistoryBlocks>,
    /// The block the state started from without its blocks, if it did: none is stored up to it
    /// ([`crate::snapshot_chainstates::read_state_base`]).
    pub state_base: Option<BlockHash>,
}

/// What the check needs beside the chain.
#[derive(Clone, Copy)]
pub struct CheckMeans<'node> {
    /// The memory the coins put aside may take: the bound, its coins cache.
    pub memory_bytes: usize,
    /// What runs the scripts of the blocks connected again.
    pub verifier: &'node dyn InputVerifier,
    /// How they are connected.
    pub assembly: ValidationOptions,
}

/// A block that does not verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorruptedBlock {
    pub height: u32,
    /// Its hash.
    pub block_hash: BlockHash,
    /// What is wrong with it.
    pub fault: BlockFault,
}

/// What is wrong with a block of the disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockFault {
    /// The folder of the blocks is empty: the disk it is on is not there, most often.
    NoBlockAtAll {
        /// That folder.
        directory: PathBuf,
    },
    /// It does not read back.
    Unreadable(StorageError),
    /// Its bytes hold no header.
    Undecodable(DecodeError),
    /// It breaks a rule: another block than the one validated.
    Bad(CheckError),
    /// Its undo data does not read back.
    UndoUnreadable(StorageError),
    /// Its undo data is another block's.
    UndoMismatched(UndoMismatch),
    /// The coins are not those it left.
    CoinsInconsistent(ApplyError),
    /// It does not connect again.
    Unconnectable(ChainError),
}

impl BlockFault {
    /// Whether the disk holds something else than the block validated. Otherwise the system refused to give its files.
    #[must_use]
    pub fn is_damage(&self) -> bool {
        match self {
            BlockFault::Unreadable(error) | BlockFault::UndoUnreadable(error) => error.is_damage(),
            BlockFault::NoBlockAtAll { .. }
            | BlockFault::Undecodable(_)
            | BlockFault::Bad(_)
            | BlockFault::UndoMismatched(_)
            | BlockFault::CoinsInconsistent(_)
            | BlockFault::Unconnectable(_) => true,
        }
    }

    /// Whether the index of the blocks does not have it: the block itself may be whole.
    #[must_use]
    pub fn is_unknown_to_the_index(&self) -> bool {
        matches!(
            self,
            BlockFault::Unreadable(StorageError::UnknownBlock { .. })
        )
    }
}

impl CheckReach {
    /// What was left out, for the log; nothing when the whole was looked at.
    #[must_use]
    pub fn left_out(self) -> Option<String> {
        match self {
            CheckReach::Whole => None,
            CheckReach::NoBlockAt { height } => Some(format!(
                "the blocks up to height {height} were not looked at: they are not on the disk"
            )),
            CheckReach::CoinsPastMemory => Some(
                "not every level was run: -dbcache is too small for the coins of these blocks"
                    .to_owned(),
            ),
        }
    }
}

impl fmt::Display for BlockFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlockFault::NoBlockAtAll { directory } => {
                write!(formatter, "{} holds no block", directory.display())
            }
            BlockFault::Unreadable(error) => write!(formatter, "it does not read: {error}"),
            BlockFault::Undecodable(error) => write!(formatter, "it is no block: {error}"),
            BlockFault::Bad(error) => write!(formatter, "it is not the block validated: {error}"),
            BlockFault::UndoUnreadable(error) => {
                write!(formatter, "its undo data does not read: {error}")
            }
            BlockFault::UndoMismatched(error) => write!(formatter, "its undo data: {error}"),
            BlockFault::CoinsInconsistent(error) => {
                write!(formatter, "the coins are not those it left: {error}")
            }
            BlockFault::Unconnectable(error) => {
                write!(formatter, "it does not connect again: {error}")
            }
        }
    }
}

impl fmt::Display for CorruptedBlock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if matches!(self.fault, BlockFault::NoBlockAtAll { .. }) {
            let height = self.height;
            return write!(
                formatter,
                "{}, and the coins are those of block {height}",
                self.fault
            );
        }
        let detected = if self.fault.is_damage() {
            "Corrupted block database detected"
        } else {
            "The block database cannot be read"
        };
        write!(
            formatter,
            "{detected}: block {} at height {}: {}",
            self.block_hash, self.height, self.fault
        )
    }
}

impl std::error::Error for CorruptedBlock {}

/// Checks that the storage knows where the block `tip` of a state is, before anything is written
/// there: an index lost starts a storage over, which writes on the block files.
///
/// # Errors
///
/// [`CorruptedBlock`] when it does not, unless the state stands on `state_base`, the block it
/// started from without its blocks, on the genesis block, or on a block it went back to, which was never stored
/// ([`crate::storage::spent_logs`]).
pub fn check_tip_is_stored(
    storage: &NodeStorage,
    tip: ChainTip,
    state_base: Option<BlockHash>,
) -> Result<(), Box<CorruptedBlock>> {
    if tip.height == GENESIS_HEIGHT || state_base == Some(tip.block_hash) {
        return Ok(());
    }
    let block_hash = tip.block_hash;
    let error = match storage.index().entry(&block_hash) {
        Some(entry) if entry.block_position.is_some() || storage.spent_logs().knows(tip) => {
            return Ok(());
        }
        Some(_) => StorageError::BlockNotStored { block_hash },
        None => StorageError::UnknownBlock { block_hash },
    };
    Err(Box::new(corrupted(tip, BlockFault::Unreadable(error))))
}

/// How much of what was asked a check that found no fault has looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckReach {
    /// All of it.
    Whole,
    /// It stopped above `height`, whose block is not on the disk.
    NoBlockAt { height: u32 },
    /// The coins of the oldest blocks were not looked at: they take more than the coins cache.
    CoinsPastMemory,
}

/// Verifies the last blocks of `last` as `check` says, whatever cannot be looked at.
///
/// # Errors
///
/// [`CorruptedBlock`]: the first block that does not verify, from the tip down.
pub fn verify_last_blocks(
    last: &LastBlocks<'_>,
    check: LastBlocksCheck,
    means: &CheckMeans<'_>,
) -> Result<(), Box<CorruptedBlock>> {
    reach_of_the_check(last, check, means).map(|_reach| ())
}

/// Verifies the last blocks of `last` as `check` says; how much of it could be looked at.
///
/// # Errors
///
/// [`CorruptedBlock`]: the first block that does not verify, from the tip down.
pub fn reach_of_the_check(
    last: &LastBlocks<'_>,
    check: LastBlocksCheck,
    means: &CheckMeans<'_>,
) -> Result<CheckReach, Box<CorruptedBlock>> {
    check_tip_is_stored(last.storage, last.tip, last.state_base)?;
    if last.tip.height == GENESIS_HEIGHT {
        return Ok(CheckReach::Whole);
    }
    if last.state_base == Some(last.tip.block_hash) && !last.has_block(last.tip) {
        return Ok(CheckReach::NoBlockAt {
            height: last.tip.height,
        });
    }
    let depth = check.depth_under(last.tip.height);
    crate::log_info!(
        "Verifying last {depth} blocks at level {}",
        check.level.number()
    );
    let mut coins = CoinsPutAside::over(last.set, means.memory_bytes);
    let mut verified = Vec::new();
    let mut reach = CheckReach::Whole;
    let mut place = last.tip;
    for _ in 0..depth {
        if !last.has_what_is_read_at(place, check.level) {
            crate::log_info!(
                "Block verification stopping at height {} (no data): that block is deleted, or older than the snapshot.",
                place.height
            );
            reach = CheckReach::NoBlockAt {
                height: place.height,
            };
            break;
        }
        let parent_hash = verify_block(last, place, check.level, &mut coins)
            .map_err(|fault| Box::new(corrupted(place, fault)))?;
        verified.push(place);
        place = ChainTip {
            height: place.height.saturating_sub(1),
            block_hash: parent_hash,
        };
    }
    if coins.has_left_a_block_out {
        crate::log_warning!(
            "The last blocks were not undone for a check: that takes more memory than -dbcache gives."
        );
        reach = CheckReach::CoinsPastMemory;
    } else if check.level == CheckLevel::Connect {
        connect_again(last, &verified, coins.moved, means)?;
    }
    Ok(reach)
}

fn corrupted(place: ChainTip, fault: BlockFault) -> CorruptedBlock {
    CorruptedBlock {
        height: place.height,
        block_hash: place.block_hash,
        fault,
    }
}

impl LastBlocks<'_> {
    fn has_block(&self, place: ChainTip) -> bool {
        self.is_stored(&place.block_hash) || self.place_in_the_history(place).is_some()
    }

    fn is_stored(&self, block_hash: &BlockHash) -> bool {
        let entry = self.storage.index().entry(block_hash);
        entry.is_some_and(|entry| entry.block_position.is_some())
    }

    /// The history and where it has the block at `place`, when `storage` does not have it.
    fn place_in_the_history(&self, place: ChainTip) -> Option<(&HistoryBlocks, BlockPosition)> {
        let history = self
            .history
            .filter(|_| !self.is_stored(&place.block_hash))?;
        let position = history.positions().position_at(place.height)?;
        Some((history, position))
    }

    fn read_block(&self, place: ChainTip) -> Result<Vec<u8>, StorageError> {
        match self.place_in_the_history(place) {
            Some((history, position)) => history.reader().read_block(position, &place.block_hash),
            None => self.storage.read_block(&place.block_hash),
        }
    }

    /// The undo data of the block at `place`, whose parent is `parent_hash`.
    fn read_undo(
        &self,
        place: ChainTip,
        parent_hash: &BlockHash,
    ) -> Result<BlockUndo, StorageError> {
        let Some((history, _)) = self.place_in_the_history(place) else {
            return self.storage.read_undo(&place.block_hash);
        };
        let position = history.positions().undo_position_at(place.height);
        let position = position.ok_or(StorageError::UndoNotStored {
            block_hash: place.block_hash,
        })?;
        history.reader().read_undo(position, parent_hash)
    }

    /// Whether what a check at `level` reads of the block at `place` is on the disk. A history validated without what its blocks spent, as
    /// `SwiftSync` validates it, has the blocks alone.
    fn has_what_is_read_at(&self, place: ChainTip, level: CheckLevel) -> bool {
        let reads_undo = level >= CheckLevel::Undo;
        match self.place_in_the_history(place) {
            Some((history, _)) if reads_undo => {
                history.positions().undo_position_at(place.height).is_some()
            }
            _ => self.has_block(place),
        }
    }
}

/// Verifies the block at `place`, the last one `coins` hold; its parent's hash.
fn verify_block(
    last: &LastBlocks<'_>,
    place: ChainTip,
    level: CheckLevel,
    coins: &mut CoinsPutAside<'_>,
) -> Result<BlockHash, BlockFault> {
    let block_hash = place.block_hash;
    let block_bytes = last.read_block(place).map_err(BlockFault::Unreadable)?;
    let entry = last.storage.index().entry(&block_hash);
    let parent_hash = entry
        .ok_or(BlockFault::Unreadable(StorageError::UnknownBlock {
            block_hash,
        }))?
        .header
        .previous_block_hash;
    if level < CheckLevel::Block {
        return Ok(parent_hash);
    }
    let checked_at = BlockPlace {
        network: last.chain.rule_chain(),
        height: place.height,
        header_check: HeaderCheck::ProofOfWork,
    };
    let checked = check_block_at(checked_at, &block_bytes, None).map_err(BlockFault::Bad)?;
    if level < CheckLevel::Undo {
        return Ok(parent_hash);
    }
    let undo = last
        .read_undo(place, &parent_hash)
        .map_err(BlockFault::UndoUnreadable)?;
    if level >= CheckLevel::Disconnect {
        disconnect(coins, &checked, undo)?;
    }
    Ok(parent_hash)
}

/// Takes the block `checked` out of `coins`, unless their memory is used up.
fn disconnect(
    coins: &mut CoinsPutAside<'_>,
    checked: &CheckedBlock,
    undo: BlockUndo,
) -> Result<(), BlockFault> {
    if coins.is_full {
        coins.has_left_a_block_out = true;
        return Ok(());
    }
    let spent = undo
        .into_spent_coins(checked.changes())
        .map_err(BlockFault::UndoMismatched)?;
    coins
        .undo(checked.changes(), &spent)
        .map_err(BlockFault::CoinsInconsistent)
}

/// The coins of a state with its last blocks taken back out, the state itself untouched.
struct CoinsPutAside<'set> {
    set: &'set dyn UtxoStore,
    /// The coins the blocks taken out created or spent.
    moved: ReferenceStore,
    memory_bytes: usize,
    /// The memory was used up: no other block is taken out.
    is_full: bool,
    /// A block came after the memory was used up.
    has_left_a_block_out: bool,
}

impl<'set> CoinsPutAside<'set> {
    fn over(set: &'set dyn UtxoStore, memory_bytes: usize) -> CoinsPutAside<'set> {
        CoinsPutAside {
            set,
            moved: ReferenceStore::new(),
            memory_bytes,
            is_full: false,
            has_left_a_block_out: false,
        }
    }

    /// Takes out a block of `changes`, which spent `spent`: the coins it created must be there as
    /// it created them, and those it spent must be gone.
    fn undo(&mut self, changes: &BlockChanges, spent: &SpentCoins) -> Result<(), ApplyError> {
        for transaction in &changes.transactions {
            for creation in &transaction.created {
                let Some(coin) = self.set.coin(&creation.outpoint)? else {
                    continue;
                };
                if coin != creation.coin {
                    return Err(ApplyError::UndoMismatch {
                        outpoint: creation.outpoint,
                    });
                }
                self.moved.insert_coin(creation.outpoint, coin);
            }
        }
        for (outpoint, _) in &spent.spent {
            // A coin spent and still there: the undo below refuses it.
            if let Some(coin) = self.set.coin(outpoint)? {
                self.moved.insert_coin(*outpoint, coin);
            }
        }
        self.moved.undo_block(changes, spent)?;
        let taken_bytes = self.moved.coin_count().saturating_mul(COIN_MEMORY_BYTES);
        self.is_full = taken_bytes > self.memory_bytes;
        Ok(())
    }
}

/// Connects again the blocks at `verified`, given from the tip down, on the coins `moved` that they
/// spend: every rule of a connection, the scripts included.
fn connect_again(
    last: &LastBlocks<'_>,
    verified: &[ChainTip],
    moved: ReferenceStore,
    means: &CheckMeans<'_>,
) -> Result<(), Box<CorruptedBlock>> {
    let Some(lowest) = verified.last() else {
        return Ok(());
    };
    let mut validator = ChainValidator::resuming(
        moved,
        times_before(last, *lowest),
        last.chain.rule_chain(),
        means.verifier,
        means.assembly.pipeline,
    );
    for place in verified.iter().rev() {
        let block = last
            .read_block(*place)
            .map_err(|error| Box::new(corrupted(*place, BlockFault::Unreadable(error))))?;
        let mut batch = BlockBatch::starting_at(place.height);
        batch
            .push(block)
            .map_err(|error| Box::new(corrupted(*place, BlockFault::Undecodable(error))))?;
        validator
            .validate_batch(&batch.into(), UndoRetention::Discard)
            .map_err(|error| Box::new(corrupted(*place, BlockFault::Unconnectable(error))))?;
    }
    Ok(())
}

/// The times of the blocks under `lowest`, from the genesis block, which the relative locks of the
/// blocks connected again read (BIP68).
fn times_before(last: &LastBlocks<'_>, lowest: ChainTip) -> BlockTimes {
    let block_count = usize::try_from(lowest.height).unwrap_or(0);
    let mut times = Vec::with_capacity(block_count);
    let mut next = last.storage.index().entry(&lowest.block_hash);
    while let Some(entry) = next {
        let parent = last
            .storage
            .index()
            .entry(&entry.header.previous_block_hash);
        times.extend(parent.map(|parent| parent.header.time));
        next = parent;
    }
    times.reverse();
    BlockTimes::new(GENESIS_HEIGHT, times)
}
