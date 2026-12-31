//! The coins the node's state on disk looks up ahead, for the blocks that wait for their turn.

#[path = "../src/test_folders.rs"]
mod test_folders;

use std::num::NonZeroUsize;
use std::path::PathBuf;

use bitcoin2050::coins_cache::CacheAfterWrite;
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_utxo_store::{
    ApplyError, BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, SpentCoins,
    TransactionChanges, UtxoStore,
};
use bitcoin2050_validation::chain::ChainTip;
use bitcoin2050_validation::check::CheckedBlock;
use bitcoin2050_validation::prepared_set::KeyPreparer;
use bitcoin2050_validation::test_support::{
    GeneratedChain, MarkerVerifier, PlannedFault, generate_chain,
};
use bitcoin2050_validation::verify::ConnectedBlock;
use bitcoin2050_validation::{
    ChainOutcome, OrderedSet, PipelineOptions, UndoRetention, disconnect_blocks,
    validate_in_pipeline, validate_sequentially,
};

const COINS: usize = 600;
const BLOCKS: usize = 24;
const THREADS: NonZeroUsize = NonZeroUsize::new(6).unwrap();

/// A state directory of its own for one test, emptied first and removed at the end.
struct StateDirectory(PathBuf);

impl StateDirectory {
    fn new(name: &str) -> StateDirectory {
        let path =
            test_folders::own_folder().join(format!("paged-ahead-{}-{name}", std::process::id()));
        // A directory left by an earlier run of the same process number, if any.
        let _was_left = std::fs::remove_dir_all(&path).is_ok();
        StateDirectory(path)
    }

    /// The state after the block before `chain`, its coins all on the disk, none in memory.
    fn state_before(&self, chain: &GeneratedChain) -> PagedUtxoState {
        self.state_written_as(chain, CacheAfterWrite::Emptied)
    }

    /// The state after the block before `chain`, its coins on the disk, and in memory too when the
    /// write, as `cache` says, keeps them.
    fn state_written_as(&self, chain: &GeneratedChain, cache: CacheAfterWrite) -> PagedUtxoState {
        let tip = |height: u32| ChainTip {
            height,
            block_hash: BlockHash::from_hash(Hash256::from_bytes([7; 32])),
        };
        let mut created = Vec::new();
        for (outpoint, coin) in &chain.initial_coins {
            created.push(CoinCreation {
                outpoint: *outpoint,
                coin: coin.clone(),
                rule: CreationRule::MustBeNew,
            });
        }
        let funding = BlockChanges {
            transactions: vec![TransactionChanges {
                spent: Vec::new(),
                created,
            }],
        };
        let mut state = PagedUtxoState::create_empty(&self.0, tip(0)).unwrap();
        state.apply_block(&funding).unwrap();
        state
            .write_with(tip(chain.first_height - 1), cache)
            .unwrap();
        state
    }
}

impl Drop for StateDirectory {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.0).is_ok();
    }
}

/// The same state, told of no block that waits: the reference.
struct ToldOfNoBlock(PagedUtxoState);

impl OrderedSet for ToldOfNoBlock {
    fn key_preparer(&self) -> Option<KeyPreparer> {
        OrderedSet::key_preparer(&self.0)
    }

    fn connect_checked(&mut self, block: &mut CheckedBlock) -> Result<SpentCoins, ApplyError> {
        self.0.connect_checked(block)
    }

    fn disconnect_connected(&mut self, block: &ConnectedBlock) -> Result<(), ApplyError> {
        self.0.disconnect_connected(block)
    }
}

fn outcome_on(
    set: &mut impl OrderedSet,
    chain: &GeneratedChain,
    retention: UndoRetention,
) -> ChainOutcome {
    let options = PipelineOptions::with_threads(THREADS);
    let report =
        validate_in_pipeline(set, &chain.segment(), &MarkerVerifier, options, retention).unwrap();
    report.outcome
}

fn sorted_coins(state: &PagedUtxoState) -> Vec<(OutPoint, Coin)> {
    let mut coins = Vec::new();
    state
        .for_each_current_coin(&mut |outpoint, coin| coins.push((*outpoint, coin.clone())))
        .unwrap();
    coins
}

/// The outcome and the coins of the sequential executor on a set in memory.
fn sequential_reference(chain: &GeneratedChain) -> (ChainOutcome, Vec<(OutPoint, Coin)>) {
    let mut store = chain.initial_prepared_set().unwrap();
    let report = validate_sequentially(
        &mut store,
        &chain.segment(),
        &MarkerVerifier,
        UndoRetention::Discard,
    )
    .unwrap();
    let mut coins: Vec<(OutPoint, Coin)> = store
        .coins()
        .map(|(outpoint, coin)| (*outpoint, coin.clone()))
        .collect();
    coins.sort_unstable_by_key(|(outpoint, _)| *outpoint);
    (report.outcome, coins)
}

#[test]
fn passing_a_chain_whose_coins_are_on_the_disk_reaches_the_reference_set() {
    let chain = generate_chain(2_050, COINS, BLOCKS, &[]);
    let directory = StateDirectory::new("reference");
    let mut state = directory.state_before(&chain);

    let outcome = outcome_on(&mut state, &chain, UndoRetention::Discard);

    let (reference_outcome, reference_coins) = sequential_reference(&chain);
    assert_eq!(outcome, reference_outcome);
    assert_eq!(sorted_coins(&state), reference_coins);
    assert!(state.engine_report().spend_sources.read_from_engine() > 0);
    assert_eq!(state.engine_report().statistics.reads_on_demand, 0);
}

/// Every fault the generator places, in a block whose coins were looked up ahead, or kept in memory
/// by the last write.
#[test]
fn breaking_every_fault_gets_the_verdict_of_the_reference_and_its_set() {
    for (seed, fault) in (0_u64..).zip(PlannedFault::ALL) {
        for position in [1, BLOCKS / 2] {
            for cache in [CacheAfterWrite::Emptied, CacheAfterWrite::Kept] {
                let case = format!("{fault:?} at {position}, coins {cache:?}");
                let chain = generate_chain(seed, COINS, BLOCKS, &[(position, fault)]);
                let directory = StateDirectory::new("faults");
                let mut state = directory.state_written_as(&chain, cache);

                let outcome = outcome_on(&mut state, &chain, UndoRetention::Discard);

                let (reference_outcome, reference_coins) = sequential_reference(&chain);
                assert!(outcome.first_failure.is_some(), "{case}");
                assert_eq!(outcome, reference_outcome, "{case}");
                assert_eq!(sorted_coins(&state), reference_coins, "{case}");
            }
        }
    }
}

/// Told of the blocks that wait or not, the state counts the same spends and the same reads, and
/// holds the same coins.
#[test]
fn neutral_the_state_told_of_no_block_reads_and_holds_the_same() {
    let chain = generate_chain(31, COINS, BLOCKS, &[]);
    let told_directory = StateDirectory::new("told");
    let untold_directory = StateDirectory::new("untold");
    let mut told = told_directory.state_before(&chain);
    let mut untold = ToldOfNoBlock(untold_directory.state_before(&chain));

    let told_outcome = outcome_on(&mut told, &chain, UndoRetention::Discard);
    let untold_outcome = outcome_on(&mut untold, &chain, UndoRetention::Discard);

    assert_eq!(told_outcome, untold_outcome);
    assert_eq!(sorted_coins(&told), sorted_coins(&untold.0));
    assert_eq!(
        told.engine_report().spend_sources,
        untold.0.engine_report().spend_sources
    );
    assert_eq!(untold.0.engine_report().statistics.prefetched_blocks, 0);
}

/// Connected with their coins looked up ahead, then disconnected: the set of before.
#[test]
fn inverse_the_blocks_disconnected_give_the_first_set_back() {
    let chain = generate_chain(77, COINS, BLOCKS, &[]);
    let directory = StateDirectory::new("disconnected");
    let mut state = directory.state_before(&chain);
    let before = sorted_coins(&state);

    let outcome = outcome_on(&mut state, &chain, UndoRetention::Keep);
    let after = sorted_coins(&state);
    disconnect_blocks(&mut state, &outcome.undo_records).unwrap();

    assert_ne!(after, before);
    assert_eq!(sorted_coins(&state), before);
}

/// Coins looked up for blocks that never came at those heights, and before a write: the blocks that
/// come find their own.
#[test]
fn derived_coins_looked_up_for_other_blocks_change_nothing() {
    let chain = generate_chain(404, COINS, BLOCKS, &[]);
    let directory = StateDirectory::new("other-blocks");
    let mut state = directory.state_before(&chain);
    let on_the_disk: Vec<OutPoint> = sorted_coins(&state)
        .into_iter()
        .map(|(outpoint, _)| outpoint)
        .collect();
    let nowhere = [OutPoint {
        txid: [0xee; 32],
        output_index: 3,
    }];
    for height in chain.first_height..chain.first_height + 8 {
        let is_even = height.is_multiple_of(2);
        let wrong = if is_even {
            &on_the_disk[..]
        } else {
            &nowhere[..]
        };
        state.read_ahead_unchecked(height, wrong);
    }

    let outcome = outcome_on(&mut state, &chain, UndoRetention::Discard);

    let (reference_outcome, reference_coins) = sequential_reference(&chain);
    assert_eq!(outcome, reference_outcome);
    assert_eq!(sorted_coins(&state), reference_coins);
}
