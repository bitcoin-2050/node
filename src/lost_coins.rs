//! The coins are gone and the blocks are still there: a folder that is not mounted, that a copy
//! left out, or that was erased. The node says so and makes its coins again from its own block
//! files, up to the last block its index says was connected, rather than start again from
//! nothing and ask its peers for the whole chain.

use std::path::Path;

use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_validation::chain::ChainTip;
use bitcoin2050_validation::verify::InputVerifier;

use crate::assume_valid::{
    AssumedValidVerifier, assumed_valid_hash, scripts_spared_up_to, tell_of_the_scripts, why_run,
};
use crate::chain::ChainName;
use crate::clock::Instant;
use crate::coins_not_whole::CoinsFileNotWhole;
use crate::final_state::{FORMAT_VERSION, FinalStateError};
use crate::later_version::CoinsOfALaterVersion;
use crate::paged_state::PagedStateError;
use crate::reindex::{ReindexError, ReindexOptions, ReindexRequest, reindex_chainstate};
use crate::starting_over::ChainOnDisk;
use crate::state::{StateError, UtxoState};
use crate::storage::prune::MIN_BLOCKS_TO_KEEP;
use crate::storage::{INDEX_LOG_FILE_NAME, NodeStorage, StorageError};
use crate::sync::{Persistence, SyncError, SyncOptions, append_stored_headers};
use crate::system_files;

/// The first block that anybody validates: the one before is known to every node.
const FIRST_BLOCK_HEIGHT: u32 = 1;

/// Whether `directory` holds nothing: absent, or empty as the folder a disk was mounted on. One
/// that cannot be read may hold something.
pub(crate) fn holds_nothing(directory: &Path) -> bool {
    matches!(system_files::holds_anything(directory), Ok(false))
}

/// The last block of the chain the node had connected, when it has blocks and no coins left in any
/// form: the block its coins are to be made again for. `None` for a node that has its coins, or no
/// block yet. A block connected once above one that the operator refused, or on a branch left for
/// one of more work, is not on that chain ([`crate::storage::block_index::BlockIndex::last_connected_above`]).
///
/// # Errors
///
/// [`StorageError`]: the block index is there and cannot be read.
pub(crate) fn last_block_of_lost_coins(
    chain: ChainName,
    persistence: &Persistence,
) -> Result<Option<ChainTip>, StorageError> {
    let has_coins = system_files::may_be_there(&persistence.state_file)
        || !holds_nothing(&persistence.chainstate_directory());
    if has_coins {
        return Ok(None);
    }
    let connected = connected_chain(chain, persistence)?;
    let last = connected.and_then(|connected| connected.last_block_to_make_again());
    if last.is_none() && has_blocks_without_the_first(chain, persistence)? {
        crate::log_warning!(
            "The coins are gone, and this node does not have its first blocks beside the others: it started from a snapshot, or deleted them. It downloads and validates the chain again from the first block."
        );
    }
    Ok(last)
}

/// Whether the node has blocks and not the first of those that its coins would be made again from. One that validates its blocks again (`-reindex`) has it.
fn has_blocks_without_the_first(
    chain: ChainName,
    persistence: &Persistence,
) -> Result<bool, StorageError> {
    let storage_directory = persistence.storage_directory();
    if !storage_directory.join(INDEX_LOG_FILE_NAME).is_file() {
        return Ok(false);
    }
    let storage = NodeStorage::open(&storage_directory, chain.block_file_magic())?;
    let held = storage
        .index()
        .entries()
        .filter(|entry| entry.block_position.is_some());
    let mut heights = held
        .map(|entry| entry.height)
        .filter(|height| *height >= FIRST_BLOCK_HEIGHT);
    let lowest = heights.next().map(|first| heights.fold(first, u32::min));
    Ok(lowest.is_some_and(|lowest| lowest > FIRST_BLOCK_HEIGHT))
}

/// The chain the node had connected, as its blocks tell it.
struct ConnectedChain {
    storage: NodeStorage,
    genesis: ChainTip,
    tip: ChainTip,
}

impl ConnectedChain {
    /// The block that the coins are made again for: the last one, unless the undo data of a recent block is damaged. The coins then stop under that block:
    /// it is connected again, with those after it, as a new block is, and its undo data is written once more. `None` when nothing is left under it.
    fn last_block_to_make_again(&self) -> Option<ChainTip> {
        let mut last = self.tip;
        let mut current = self.tip;
        for _ in 0..MIN_BLOCKS_TO_KEEP {
            if current.height == self.genesis.height {
                break;
            }
            let Some(entry) = self.storage.index().entry(&current.block_hash) else {
                break;
            };
            let parent = ChainTip {
                height: current.height.saturating_sub(1),
                block_hash: entry.header.previous_block_hash,
            };
            if entry.undo_position.is_some() && self.is_undo_damaged(&current.block_hash) {
                last = parent;
            }
            current = parent;
        }
        if last != self.tip {
            crate::log_warning!(
                "The undo data of block {} is damaged: this block and those after it are connected again once the coins are there.",
                last.height.saturating_add(1)
            );
        }
        (last.height > self.genesis.height).then_some(last)
    }

    fn is_undo_damaged(&self, block_hash: &BlockHash) -> bool {
        let read = self.storage.read_undo(block_hash);
        read.is_err_and(|error| error.is_damage())
    }
}

/// The last block that the node of `persistence` has connected; `None` for a node without a block above the first.
///
/// # Errors
///
/// [`StorageError`]: the block index is there and cannot be read.
pub(crate) fn last_connected_block(
    chain: ChainName,
    persistence: &Persistence,
) -> Result<Option<ChainTip>, StorageError> {
    let connected = connected_chain(chain, persistence)?;
    Ok(connected.map(|connected| connected.tip))
}

/// `None` for a node without a block above the first.
fn connected_chain(
    chain: ChainName,
    persistence: &Persistence,
) -> Result<Option<ConnectedChain>, StorageError> {
    let storage_directory = persistence.storage_directory();
    if !storage_directory.join(INDEX_LOG_FILE_NAME).is_file() {
        return Ok(None);
    }
    let storage = NodeStorage::open(&storage_directory, chain.block_file_magic())?;
    let genesis = genesis_of(chain);
    let last_connected = storage.index().last_connected_above(&genesis.block_hash);
    Ok(last_connected.map(|tip| ConnectedChain {
        storage,
        genesis,
        tip,
    }))
}

/// Whether the coins of `chain` can be made again from the blocks of `storage`, once they are removed.
pub(crate) fn are_blocks_enough(chain: ChainName, storage: &NodeStorage) -> bool {
    let genesis = genesis_of(chain);
    let last_connected = storage.index().last_connected_above(&genesis.block_hash);
    last_connected.is_some_and(|tip| storage.holds_blocks_down_to(tip, genesis))
}

fn genesis_of(chain: ChainName) -> ChainTip {
    ChainTip {
        height: 0,
        block_hash: chain.p2p_network().genesis_block_hash(),
    }
}

/// Whether the node can make its coins again from its own files. Blocks that do not open are not enough, and the refusal that is told is
/// the one of the coins.
fn has_every_block(chain: ChainName, persistence: &Persistence) -> bool {
    connected_chain(chain, persistence).is_ok_and(|connected| {
        connected.is_some_and(|connected| are_blocks_enough(chain, &connected.storage))
    })
}

impl ConnectedChain {
    /// The headers of the chain of most work through the last block connected, as the node knows them.
    fn header_chain(&self, chain: ChainName) -> HeaderChain {
        let mut header_chain = HeaderChain::new(chain.p2p_network());
        let index = self.storage.index();
        let places = index.best_chain_places_through(&self.tip.block_hash);
        if let Err(refusal) =
            append_stored_headers(&mut header_chain, index, &places.unwrap_or_default())
        {
            // Fewer headers spare fewer scripts, and no other check.
            crate::log_warning!("headers: those of the block index do not append: {refusal}");
        }
        header_chain
    }
}

/// The height up to which the scripts are not run while the coins are made again, by the rule of a first download; the log says it of the
/// first block, and of the one where that changes.
fn scripts_to_spare(
    connected: &ConnectedChain,
    chain: ChainName,
    options: &SyncOptions,
) -> Option<u32> {
    let header_chain = connected.header_chain(chain);
    let minimum_chain_work = options.low_work_guard(chain).minimum_chain_work;
    let spared = scripts_spared_up_to(
        &header_chain,
        chain,
        options.assume_valid,
        minimum_chain_work,
    );
    let tell = |height: u32, decision: Result<(), &'static str>| {
        if let Some(block_hash) = header_chain.hash_at(height) {
            tell_of_the_scripts(height, &block_hash, decision);
        }
    };
    tell(FIRST_BLOCK_HEIGHT, spared.map(|_height| ()));
    let last_spared = spared.ok()?;
    let assumed = assumed_valid_hash(options.assume_valid, chain);
    let is_the_assumed = header_chain.hash_at(last_spared) == assumed;
    let reason = if is_the_assumed {
        why_run::ABOVE_THE_ASSUMED
    } else {
        why_run::TOO_RECENT
    };
    if last_spared < connected.tip.height {
        tell(last_spared.saturating_add(1), Err(reason));
    }
    Some(last_spared)
}

/// Wipes the coins of `chain`, and makes them again from the node's own blocks up to the last one connected, as its operator asked. A
/// node that has no block yet has nothing to do. One that lacks a block says which, and keeps its coins.
///
/// # Errors
///
/// [`SyncError::Storage`]: the block index does not open; [`SyncError::CoinsNotMadeAgain`]: a block is missing, or is not valid.
pub(crate) fn make_coins_again_on_request<Set: UtxoState>(
    chain: ChainName,
    persistence: &Persistence,
    verifier: &dyn InputVerifier,
    options: &SyncOptions,
) -> Result<(), SyncError> {
    let Some(connected) = connected_chain(chain, persistence).map_err(SyncError::Storage)? else {
        return Ok(());
    };
    let tip = connected.tip;
    crate::log_info!(
        "The coins are wiped, and made again from the blocks of this node up to block {} ({}), as -reindex-chainstate asks.",
        tip.height,
        tip.block_hash
    );
    let last_spared = scripts_to_spare(&connected, chain, options);
    // The rebuild opens the blocks itself.
    drop(connected);
    let request = ReindexRequest {
        chain,
        blocks_directory: persistence.storage_directory(),
        tip,
    };
    let started = Instant::now();
    let sparing = AssumedValidVerifier::new(verifier, last_spared);
    let reindex_options = options.for_a_rebuild::<Set>();
    let rebuilt = reindex_chainstate::<Set>(&request, persistence, &sparing, reindex_options)
        .map_err(|error| SyncError::CoinsNotMadeAgain(format!("-reindex-chainstate: {error}")))?;
    crate::log_info!(
        "The coins of {} blocks were made again from the block files in {:.3} s.",
        rebuilt.chain_block_count,
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

/// Tells the coins that do not open on a node that has every block from those of a node that pruned, or that started from a
/// snapshot: the first makes its coins again from its own files once they are removed, and has nothing to download.
pub(crate) fn tell_whether_the_blocks_are_enough(
    refusal: StateError,
    chain: ChainName,
    persistence: &Persistence,
) -> StateError {
    match refusal {
        StateError::Paged(PagedStateError::NotWhole { detail, directory })
            if has_every_block(chain, persistence) =>
        {
            StateError::Paged(PagedStateError::OnlyCoinsNotWhole { detail, directory })
        }
        StateError::Paged(PagedStateError::NotWhole { detail, directory })
            if ChainOnDisk::kept_in(persistence).has_other_folders_of_blocks() =>
        {
            StateError::Paged(PagedStateError::NotWholeAndBlocksElsewhere {
                detail,
                directory,
                blocks: ChainOnDisk::kept_in(persistence).folders_of_blocks(),
            })
        }
        StateError::Paged(PagedStateError::LaterVersion { detail }) => {
            StateError::LaterVersion(Box::new(CoinsOfALaterVersion {
                detail,
                place: persistence.chainstate_directory(),
                has_every_block: has_every_block(chain, persistence),
                blocks: ChainOnDisk::kept_in(persistence).folders_of_blocks(),
            }))
        }
        StateError::Read(FinalStateError::UnknownFormatVersion { version })
            if version > FORMAT_VERSION =>
        {
            StateError::LaterVersion(Box::new(CoinsOfALaterVersion {
                detail: format!("format {version}, and this version reads up to {FORMAT_VERSION}"),
                place: persistence.state_file.clone(),
                has_every_block: has_every_block(chain, persistence),
                blocks: ChainOnDisk::kept_in(persistence).folders_of_blocks(),
            }))
        }
        other => other,
    }
}

/// What a node that starts says of the one file of its coins, damaged or cut: which file, and what its owner does. Any other `error` is
/// left as it is.
pub(crate) fn tell_what_to_do_of_a_damaged_file(
    error: SyncError,
    chain: ChainName,
    persistence: &Persistence,
) -> SyncError {
    match error {
        SyncError::State(StateError::Read(damage)) if damage.is_damage() => {
            SyncError::State(StateError::FileNotWhole(Box::new(CoinsFileNotWhole {
                damage,
                file: persistence.state_file.clone(),
                has_every_block: has_every_block(chain, persistence),
                blocks: ChainOnDisk::kept_in(persistence).folders_of_blocks(),
            })))
        }
        other => other,
    }
}

/// Makes the coins of `chain` again from the node's own block files up to `tip`, and says in the
/// log what was lost and what came of it. When the files cannot give them back, it says why, and
/// the node starts as one that has no coins.
pub(crate) fn make_lost_coins_again<Set: UtxoState>(
    chain: ChainName,
    tip: ChainTip,
    persistence: &Persistence,
    verifier: &dyn InputVerifier,
    options: ReindexOptions,
) {
    crate::log_warning!(
        "The block index holds the chain up to block {} ({}) and its coins are gone from {}: they are made again from the block files, without asking any peer.",
        tip.height,
        tip.block_hash,
        persistence.state_directory().display()
    );
    let request = ReindexRequest {
        chain,
        blocks_directory: persistence.storage_directory(),
        tip,
    };
    let started = Instant::now();
    let rebuilt: Result<_, ReindexError> =
        reindex_chainstate::<Set>(&request, persistence, verifier, options);
    match rebuilt {
        Ok(chain_rebuilt) => crate::log_info!(
            "The coins of {} blocks were made again from the block files in {:.3} s.",
            chain_rebuilt.chain_block_count,
            started.elapsed().as_secs_f64()
        ),
        Err(error) => crate::log_warning!(
            "The coins cannot be made again from the block files up to block {}: {error}. The node starts again from its first block.",
            tip.height
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use bitcoin2050_primitives::TransactionEncoding;

    use super::*;
    use crate::test_blocks::{genesis_header, mined_block, spend_of_seed};

    fn persistence_in(name: &str) -> Persistence {
        let directory = crate::test_folders::own_folder().join(name);
        Persistence {
            state_file: directory.join("utxo-set.bin"),
            blocks_root: None,
            checkpoint_interval_blocks: NonZeroUsize::MIN,
            checkpoint_heavy_bytes: 0,
        }
    }

    /// Headers alone, as at the very first start: nothing was lost, and nothing is said of it.
    #[test]
    fn derived_blocks_without_the_first_make_no_coins_again_and_headers_alone_are_no_blocks() {
        let persistence = persistence_in("b2050-headers-alone");
        assert!(!has_blocks_without_the_first(ChainName::Regtest, &persistence).unwrap());

        let mut storage = NodeStorage::open(
            &persistence.storage_directory(),
            ChainName::Regtest.block_file_magic(),
        )
        .unwrap();
        let first = mined_block(&genesis_header(), vec![spend_of_seed(1)]);
        let second = mined_block(&first.header, vec![spend_of_seed(2)]);
        storage.add_header(1, first.header);
        storage.add_header(2, second.header);
        storage.flush().unwrap();
        assert!(!has_blocks_without_the_first(ChainName::Regtest, &persistence).unwrap());

        // The blocks after a snapshot: those before it are elsewhere, and no coins are made again from these.
        let bytes = second.encode(TransactionEncoding::WithWitness);
        storage
            .store_block(&second.header.block_hash(), &bytes, 1)
            .unwrap();
        storage.flush().unwrap();
        drop(storage);
        assert!(has_blocks_without_the_first(ChainName::Regtest, &persistence).unwrap());
        let last = last_block_of_lost_coins(ChainName::Regtest, &persistence).unwrap();
        assert_eq!(last, None);
    }

    /// `-reindex` keeps the blocks and forgets that they were connected: they are all there.
    #[test]
    fn neutral_every_block_from_the_first_is_there_even_if_none_was_connected() {
        let persistence = persistence_in("b2050-blocks-to-validate-again");
        let mut storage = NodeStorage::open(
            &persistence.storage_directory(),
            ChainName::Regtest.block_file_magic(),
        )
        .unwrap();
        let first = mined_block(&genesis_header(), vec![spend_of_seed(1)]);
        let second = mined_block(&first.header, vec![spend_of_seed(2)]);
        for (height, block) in [(1, &first), (2, &second)] {
            let bytes = block.encode(TransactionEncoding::WithWitness);
            let block_hash = block.header.block_hash();
            storage.add_header(height, block.header);
            storage.store_block(&block_hash, &bytes, 1).unwrap();
        }
        storage.flush().unwrap();
        drop(storage);

        assert!(!has_blocks_without_the_first(ChainName::Regtest, &persistence).unwrap());
    }

    /// The coins on the disk, on a node without all its blocks: both go, once its owner cannot start the later version again.
    #[test]
    fn breaking_coins_of_a_later_version_without_every_block_take_the_blocks_with_them() {
        let directory = crate::test_folders::own_folder().join("b2050-coins-of-a-later-version");
        let persistence = persistence_in("b2050-coins-of-a-later-version");
        let refusal = StateError::Paged(PagedStateError::LaterVersion {
            detail: "manifest: unknown format 6".to_owned(),
        });

        let told = tell_whether_the_blocks_are_enough(refusal, ChainName::Regtest, &persistence);

        let place = directory.join("chainstate");
        assert_eq!(
            told.to_string(),
            format!(
                "a later version of the node wrote the coins in {place} (manifest: unknown format 6). Nothing is wrong with them, and nothing was changed: start that version again.\nTo go on with this one, remove {place} and the folder blocks, leave the wallets, and start: the node downloads and validates the chain anew.",
                place = place.display()
            )
        );
    }
}
