//! A BIP-456 hintsfile for a snapshot's base height, generated from the blocks one of our nodes
//! stored.

use std::collections::HashSet;
use std::fmt;

use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_swiftsync::{
    CoinbaseOutputs, GeneratedHintsfile, GenerationError, HintsfileGenerator,
};
use bitcoin2050_utxo_store::{BlockChanges, OutPoint};
use bitcoin2050_validation::chain::ChainTip;
use bitcoin2050_validation::check::{BlockPlace, CheckError, HeaderCheck, check_block_at};

use crate::storage::{NodeStorage, StorageError};

/// Why the hintsfile could not be generated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HintsGenerationError {
    /// The base block is not in the store's index.
    BaseNotStored {
        /// The base block.
        block_hash: BlockHash,
    },
    /// The base block stands at another height than the one given.
    BaseHeightMismatch {
        /// The height given.
        expected: u32,
        /// The height the index holds.
        found: u32,
    },
    /// The chain from the base block back to the genesis block breaks: a parent the index does not
    /// hold, or at another height than the one below.
    ChainBroken {
        /// The height whose parent is missing or misplaced.
        height: u32,
    },
    /// A stored block could not be read back.
    Storage(StorageError),
    /// A stored block fails the check stage: the store holds another block than the one validated.
    BlockRefused {
        /// The block's height.
        height: u32,
        /// Why.
        error: CheckError,
    },
    /// The `swiftsync` crate's generator refused.
    Generation(GenerationError),
}

impl fmt::Display for HintsGenerationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HintsGenerationError::BaseNotStored { block_hash } => {
                write!(formatter, "base block {block_hash} is not in the store")
            }
            HintsGenerationError::BaseHeightMismatch { expected, found } => write!(
                formatter,
                "the base block stands at height {found}, not {expected}"
            ),
            HintsGenerationError::ChainBroken { height } => write!(
                formatter,
                "the chain to the base block breaks below height {height}"
            ),
            HintsGenerationError::Storage(storage_error) => write!(formatter, "{storage_error}"),
            HintsGenerationError::BlockRefused { height, error } => {
                write!(formatter, "stored block {height} fails its checks: {error}")
            }
            HintsGenerationError::Generation(generation_error) => {
                write!(formatter, "{generation_error}")
            }
        }
    }
}

impl std::error::Error for HintsGenerationError {}

/// The BIP-456 hintsfile of `base`, from the blocks `storage` holds on the chain of `chain`'s rules
/// that ends at `base`.
///
/// # Errors
///
/// [`HintsGenerationError`]: the base or a block of its chain not stored, a block that fails its
/// checks, or the generator's refusal.
pub fn hintsfile_from_storage(
    storage: &NodeStorage,
    chain: Network,
    base: ChainTip,
) -> Result<GeneratedHintsfile, HintsGenerationError> {
    let hashes = chain_hashes_to(storage, base)?;
    let unspent_at_base = unspent_outpoints_at_base(storage, chain, &hashes)?;
    let mut generator = HintsfileGenerator::new(base.height, &unspent_at_base);
    for (height, block_hash) in hinted_blocks(&hashes) {
        let changes = checked_changes(storage, chain, height, &block_hash)?;
        let coinbase_outputs = CoinbaseOutputs::of_block(chain, height, &block_hash);
        generator
            .add_block(height, &changes, coinbase_outputs)
            .map_err(HintsGenerationError::Generation)?;
    }
    generator.finish().map_err(HintsGenerationError::Generation)
}

/// The hashes of the chain from the genesis block to `base`, each block's parent read from the
/// store's index.
fn chain_hashes_to(
    storage: &NodeStorage,
    base: ChainTip,
) -> Result<Vec<BlockHash>, HintsGenerationError> {
    let index = storage.index();
    let Some(base_entry) = index.entry(&base.block_hash) else {
        return Err(HintsGenerationError::BaseNotStored {
            block_hash: base.block_hash,
        });
    };
    if base_entry.height != base.height {
        return Err(HintsGenerationError::BaseHeightMismatch {
            expected: base.height,
            found: base_entry.height,
        });
    }
    let mut hashes = vec![base.block_hash];
    let mut current = base_entry;
    while current.height > 0 {
        let parent_hash = current.header.previous_block_hash;
        let expected_height = current.height.saturating_sub(1);
        let broken = HintsGenerationError::ChainBroken {
            height: current.height,
        };
        let parent = index.entry(&parent_hash).ok_or(broken.clone())?;
        if parent.height != expected_height {
            return Err(broken);
        }
        hashes.push(parent_hash);
        current = parent;
    }
    hashes.reverse();
    Ok(hashes)
}

/// The blocks hinted, from height 1, with their heights.
fn hinted_blocks(hashes: &[BlockHash]) -> impl Iterator<Item = (u32, BlockHash)> + '_ {
    (0_u32..).zip(hashes.iter().copied()).skip(1)
}

/// The outpoints unspent at the base: each hinted creation added, each input removed, in block and
/// transaction order.
fn unspent_outpoints_at_base(
    storage: &NodeStorage,
    chain: Network,
    hashes: &[BlockHash],
) -> Result<HashSet<OutPoint>, HintsGenerationError> {
    let mut unspent = HashSet::new();
    for (height, block_hash) in hinted_blocks(hashes) {
        let changes = checked_changes(storage, chain, height, &block_hash)?;
        let coinbase_outputs = CoinbaseOutputs::of_block(chain, height, &block_hash);
        apply_to_unspent(&changes, coinbase_outputs, &mut unspent);
    }
    Ok(unspent)
}

/// One block's inputs and hinted creations applied to `unspent`.
fn apply_to_unspent(
    changes: &BlockChanges,
    coinbase_outputs: CoinbaseOutputs,
    unspent: &mut HashSet<OutPoint>,
) {
    for (position, transaction) in changes.transactions.iter().enumerate() {
        for outpoint in &transaction.spent {
            unspent.remove(outpoint);
        }
        let is_unspendable_coinbase =
            position == 0 && coinbase_outputs == CoinbaseOutputs::Replaced;
        if is_unspendable_coinbase {
            continue;
        }
        for creation in &transaction.created {
            unspent.insert(creation.outpoint);
        }
    }
}

/// What the block `block_hash` at `height` spends and creates, read back from the store and through
/// the check stage.
fn checked_changes(
    storage: &NodeStorage,
    chain: Network,
    height: u32,
    block_hash: &BlockHash,
) -> Result<BlockChanges, HintsGenerationError> {
    let block_bytes = storage
        .read_block(block_hash)
        .map_err(HintsGenerationError::Storage)?;
    let place = BlockPlace {
        network: chain,
        height,
        header_check: HeaderCheck::AlreadyValidated,
    };
    let checked = check_block_at(place, &block_bytes, None)
        .map_err(|error| HintsGenerationError::BlockRefused { height, error })?;
    Ok(checked.changes().clone())
}
