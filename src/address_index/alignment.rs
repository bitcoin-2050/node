//! The index put on the last block of the state when the node starts, from the blocks the node keeps.
//!
//! What the index has above that block is taken back; what it misses is read again from the block files.
//! A node that has deleted those blocks does not start, and says what its owner may do: it erases
//! nothing by itself.

use std::fmt;
use std::path::PathBuf;

use bitcoin2050_primitives::{Block, BlockHash, ByteReader};
use bitcoin2050_validation::chain::ChainTip;

use super::buffer::CoinsMismatch;
use super::contents::{BLOCKS_A_BRANCH_MAY_REPLACE, FIRST_HEIGHT};
use super::damage::{BlocksAtHand, Damage, Mending};
use super::table_file::TableFileError;
use super::{AddressIndex, BlockAt, FeedError, IndexError, IndexedBlock};
use crate::index_walk::WaysToHaveTheBlockAgain;
use crate::services::chain_view::PublishedChain;
use crate::storage::undo::BlockUndo;
use crate::storage::{NodeStorage, StorageError};

/// The blocks read before the node goes on: past it, they are read meanwhile, behind it.
const MOST_BLOCKS_READ_AT_START: usize = 1_000;

/// Why the index cannot follow the chain from where it is.
#[derive(Debug)]
pub enum AlignmentError {
    /// The node has deleted a block the index never had.
    BlockDeleted(Box<BlockDeleted>),
    /// The coins are missing beside blocks that are there: the index would be emptied, and could not be made again.
    CoinsMissing(Box<CoinsMissing>),
    /// The node starts from a snapshot of the coins, and does not have the blocks under it.
    StartsFromASnapshot,
    /// A block the node keeps does not read.
    Storage(StorageError),
    /// The bytes of a block the node keeps are not a block.
    Undecodable { height: u32 },
    /// The index itself.
    Feed(FeedError),
}

/// The index cannot be made from what the node keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockDeleted {
    /// The last block missing to the index.
    pub height: u32,
    /// The blocks and the state, to remove to start again.
    pub blocks_and_state: Vec<PathBuf>,
    /// What is wrong with a file of the index that has to be made again, if that is why the block is missed.
    pub damage: Option<String>,
}

/// The node has no coins, and keeps the last blocks of the index without those under them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinsMissing {
    /// The last block of the index.
    pub index_height: u32,
    /// The last block that the node deleted.
    pub deleted_height: u32,
    /// The blocks, to remove to start the chain again.
    pub blocks_and_state: Vec<PathBuf>,
}

impl From<FeedError> for AlignmentError {
    fn from(error: FeedError) -> AlignmentError {
        AlignmentError::Feed(error)
    }
}

impl From<IndexError> for AlignmentError {
    fn from(error: IndexError) -> AlignmentError {
        AlignmentError::Feed(FeedError::Index(error))
    }
}

impl AlignmentError {
    fn damage(&self) -> Option<Damage> {
        match self {
            AlignmentError::Feed(error) => error.damage(),
            _ => None,
        }
    }
}

/// The command that removes `paths`, for the shell of this system.
fn removal_command(paths: &[PathBuf]) -> String {
    let quoted: Vec<String> = paths
        .iter()
        .map(|path| format!("\"{}\"", path.display()))
        .collect();
    if cfg!(windows) {
        format!("Remove-Item -Recurse {}", quoted.join(", "))
    } else {
        format!("rm -r {}", quoted.join(" "))
    }
}

impl fmt::Display for BlockDeleted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(damage) = &self.damage {
            writeln!(
                formatter,
                "{damage}. This file of the index has to be made again."
            )?;
        }
        write!(
            formatter,
            "-addressindex reads each block once, from the first one, and this node no longer has the block at height {}. Nothing has been removed.\n\
             To build the index, the node must download and validate the chain again: a little over two hours with eight cores and a line of 1 Gbit/s. With the node stopped:\n\n    {}\n\nthen start it again with -addressindex=1. The wallets stay where they are.\n\
             To go on without the index, start the node without -addressindex.",
            self.height,
            removal_command(&self.blocks_and_state)
        )
    }
}

impl fmt::Display for CoinsMissing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the coins of this node are not where it looks for them, and its address index goes up to the block at height {}: started without them, the node \
             would empty that index, and it no longer has the block at height {} to make it again. Nothing has been removed.\n\
             Put the coins back, or start the node with the -utxo-state that it had. To start the chain again from nothing instead, with the node stopped:\n\n    \
             {}\n\nthen start it again with -addressindex=1. The wallets stay where they are.",
            self.index_height,
            self.deleted_height,
            removal_command(&self.blocks_and_state)
        )
    }
}

impl fmt::Display for AlignmentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AlignmentError::BlockDeleted(deleted) => write!(formatter, "{deleted}"),
            AlignmentError::CoinsMissing(missing) => write!(formatter, "{missing}"),
            AlignmentError::StartsFromASnapshot => formatter.write_str(
                "-addressindex reads each block once, from the first one, and a node that starts from a snapshot does not have those under it: go without the snapshot, or start the node without -addressindex",
            ),
            AlignmentError::Storage(error) => write!(
                formatter,
                "address index: {error}.\n{WaysToHaveTheBlockAgain}"
            ),
            AlignmentError::Undecodable { height } => write!(
                formatter,
                "address index: the block kept at height {height} does not decode"
            ),
            AlignmentError::Feed(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for AlignmentError {}

/// Refuses a snapshot to the node of `chain` when it keeps the index: at its start (`-snapshot`), and while it runs (`loadtxoutset`), where the session that
/// would open on the snapshot could not go on.
///
/// # Errors
///
/// [`AlignmentError::StartsFromASnapshot`].
pub fn refuse_a_snapshot(chain: &PublishedChain) -> Result<(), AlignmentError> {
    match chain.address_index() {
        Some(_index) => Err(AlignmentError::StartsFromASnapshot),
        None => Ok(()),
    }
}

/// A block the node keeps, and the coins it spent.
#[derive(Debug)]
pub(super) struct StoredBlock {
    pub(super) height: u32,
    pub(super) block: Block,
    pub(super) undo: BlockUndo,
}

impl StoredBlock {
    /// The block whose bytes are `block_bytes`; `None` when they are not a block.
    pub(super) fn decode(height: u32, block_bytes: &[u8], undo: BlockUndo) -> Option<StoredBlock> {
        let mut reader = ByteReader::new(block_bytes);
        let block = Block::decode(&mut reader).ok()?;
        Some(StoredBlock {
            height,
            block,
            undo,
        })
    }

    pub(super) fn as_indexed(&self) -> Result<IndexedBlock<'_>, CoinsMismatch> {
        let replaced = &self.undo.replaced_coins;
        IndexedBlock::of_stored(
            self.height,
            &self.block,
            self.undo.spent_coins.iter(),
            replaced.iter().map(|(_outpoint, coin)| coin),
        )
    }
}

/// Puts `index` on `state_tip`, the last block of the state, whose blocks are in `storage`; empty
/// without a state, when the chain starts again.
///
/// # Errors
///
/// [`AlignmentError`].
pub(crate) fn align(
    index: &AddressIndex,
    storage: &NodeStorage,
    state_tip: Option<ChainTip>,
    blocks_and_state: &[PathBuf],
) -> Result<(), AlignmentError> {
    let Some(tip) = state_tip.filter(|tip| tip.height >= FIRST_HEIGHT) else {
        refuse_to_empty_for_nothing(index, storage, blocks_and_state)?;
        return index.empty().map_err(AlignmentError::from);
    };
    let mut damages = index.take_damages_at_the_start();
    loop {
        if !damages.is_empty() {
            let blocks = BlocksOfTheState { storage, tip };
            forget_the_damaged(index, &blocks, damages, blocks_and_state)?;
        }
        let put = put_on(index, storage, tip, blocks_and_state);
        let Some(damage) = put.as_ref().err().and_then(AlignmentError::damage) else {
            return put;
        };
        damages = vec![damage];
    }
}

/// Refuses to empty `index` when its chain is still in `storage`, but for the blocks that would make it again. The coins alone are missing then: a disk
/// that is not there yet, or another form of the state asked for once.
fn refuse_to_empty_for_nothing(
    index: &AddressIndex,
    storage: &NodeStorage,
    blocks_and_state: &[PathBuf],
) -> Result<(), AlignmentError> {
    let Some(last) = index.whole_up_to() else {
        return Ok(());
    };
    let tip = ChainTip {
        height: last.height,
        block_hash: last.block_hash,
    };
    if !storage.holds_block_and_undo(&tip.block_hash) {
        return Ok(());
    }
    let blocks = BlocksOfTheState { storage, tip };
    let Err(deleted_height) = blocks.block_under(FIRST_HEIGHT, tip.height) else {
        return Ok(());
    };
    Err(AlignmentError::CoinsMissing(Box::new(CoinsMissing {
        index_height: tip.height,
        deleted_height,
        blocks_and_state: blocks_and_state.to_vec(),
    })))
}

fn block_deleted(
    height: u32,
    blocks_and_state: &[PathBuf],
    damage: Option<String>,
) -> AlignmentError {
    AlignmentError::BlockDeleted(Box::new(BlockDeleted {
        height,
        blocks_and_state: blocks_and_state.to_vec(),
        damage,
    }))
}

/// The blocks under the last one of the state, as the storage has them.
struct BlocksOfTheState<'storage> {
    storage: &'storage NodeStorage,
    tip: ChainTip,
}

impl BlocksAtHand for BlocksOfTheState<'_> {
    fn block_under(&self, first_height: u32, _next_height: u32) -> Result<Option<BlockAt>, u32> {
        let mut place = self.tip;
        while place.height >= first_height {
            if !self.storage.holds_block_and_undo(&place.block_hash) {
                return Err(place.height);
            }
            place = self.storage.parent_of(place).ok_or(place.height)?;
        }
        Ok(Some(block_at(place)))
    }
}

/// Forgets what the files of `damages` held, when the node has the blocks to read it again; touches nothing otherwise.
fn forget_the_damaged(
    index: &AddressIndex,
    blocks: &BlocksOfTheState<'_>,
    damages: Vec<Damage>,
    blocks_and_state: &[PathBuf],
) -> Result<(), AlignmentError> {
    let reason = damages.first().map(|damage| damage.reason.clone());
    let next_height = blocks.tip.height.saturating_add(1);
    match index.forget_what_is_lost(blocks, damages, next_height)? {
        Mending::ReadAgainFrom(_) => Ok(()),
        Mending::BlockDeleted(height) => Err(block_deleted(height, blocks_and_state, reason)),
    }
}

/// Puts `index`, whose files are whole as far as is known, on `tip`.
fn put_on(
    index: &AddressIndex,
    storage: &NodeStorage,
    tip: ChainTip,
    blocks_and_state: &[PathBuf],
) -> Result<(), AlignmentError> {
    let missing = blocks_missing(index, storage, tip)
        .map_err(|height| block_deleted(height, blocks_and_state, None))?;
    let last_known = match missing.last() {
        Some(first_missing) => storage.parent_of(*first_missing),
        None => Some(tip),
    };
    if let Some(former_file) = last_known.and_then(|last| file_of_a_branch(index, storage, last)) {
        return Err(IndexError::File(former_file).into());
    }
    if missing.is_empty() {
        index.go_back_to(block_at(tip))?;
        return Ok(());
    }
    let read_now = if missing.len() <= MOST_BLOCKS_READ_AT_START {
        missing.as_slice()
    } else {
        // The last ones first: a branch may take their place while the others are read.
        let kept_near = usize::try_from(BLOCKS_A_BRANCH_MAY_REPLACE).unwrap_or(usize::MAX);
        missing.get(..kept_near).unwrap_or(&[])
    };
    let Some(first) = read_now.last() else {
        return Ok(());
    };
    crate::log_info!(
        "address index: reading {} blocks up to height {}{}",
        read_now.len(),
        tip.height,
        if read_now.len() < missing.len() {
            ", the older ones while the node runs"
        } else {
            ""
        }
    );
    index.begin_at(first.height);
    for place in read_now.iter().rev() {
        let block = read_stored(storage, *place)?;
        let indexed = block.as_indexed().map_err(FeedError::from)?;
        index.add_block(&indexed)?;
    }
    Ok(())
}

fn block_at(tip: ChainTip) -> BlockAt {
    BlockAt {
        height: tip.height,
        block_hash: tip.block_hash,
    }
}

/// The blocks of the chain that ends at `tip` that `index` does not have, the last one first; the height
/// of the first of them that `storage` does not have either.
fn blocks_missing(
    index: &AddressIndex,
    storage: &NodeStorage,
    tip: ChainTip,
) -> Result<Vec<ChainTip>, u32> {
    let mut missing = Vec::new();
    let mut place = tip;
    while place.height >= FIRST_HEIGHT {
        if index.has(block_at(place)) {
            if index.has_every_block_under(place.height) {
                break;
            }
        } else if storage.holds_block_and_undo(&place.block_hash) {
            missing.push(place);
        } else {
            return Err(place.height);
        }
        place = storage.parent_of(place).ok_or(place.height)?;
    }
    Ok(missing)
}

/// The lowest file of `index` whose last block, up to `last_known`, is not of the chain of that block. The last file alone was compared with the chain:
/// one under it may be of an earlier day, when another branch had these heights.
fn file_of_a_branch(
    index: &AddressIndex,
    storage: &NodeStorage,
    last_known: ChainTip,
) -> Option<TableFileError> {
    let mut lowest = None;
    let mut place = last_known;
    for (path, end) in index.ends_of_files_down_from(last_known.height) {
        while place.height > end.height {
            place = storage.parent_of(place)?;
        }
        if place.block_hash != end.block_hash {
            lowest = Some(TableFileError::OfAnotherBranch { path });
        }
    }
    lowest
}

fn read_stored(storage: &NodeStorage, place: ChainTip) -> Result<StoredBlock, AlignmentError> {
    let block_hash: &BlockHash = &place.block_hash;
    let block_bytes = storage
        .read_block(block_hash)
        .map_err(AlignmentError::Storage)?;
    let undo = storage
        .read_undo(block_hash)
        .map_err(AlignmentError::Storage)?;
    StoredBlock::decode(place.height, &block_bytes, undo).ok_or(AlignmentError::Undecodable {
        height: place.height,
    })
}
