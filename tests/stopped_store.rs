//! A store of coins that stops while blocks are validated: the validation ends there, without a word against
//! the block, and the state opens again as it was last written.

mod support;

use std::num::NonZeroUsize;
use std::ops::RangeInclusive;
use std::path::Path;

use bitcoin2050::coins_cache::CacheAfterWrite;
use bitcoin2050::paged_state::{PagedUtxoState, node_engine_options};
use bitcoin2050_consensus::ChainParameters;
use bitcoin2050_utxo_store::test_support::{FaultPlan, WriteStep};
use bitcoin2050_utxo_store::{ApplyError, PageStore, PageStoreOptions, UtxoStore};
use bitcoin2050_validation::chain::{BlockBatch, ChainError, ChainValidator};
use bitcoin2050_validation::{ExecutionError, PipelineOptions, ScriptVerifier, UndoRetention};
use support::{RegtestChain, TestDirectory};

const VALIDATING_THREADS: NonZeroUsize = NonZeroUsize::new(2).unwrap();
/// The blocks validated before the store stops.
const BLOCKS_BEFORE: u32 = 50;

/// The empty state of `chain` in `directory`, its store cut where `faults` says.
fn state_in(directory: &Path, faults: FaultPlan) -> PagedUtxoState {
    let options = PageStoreOptions {
        faults,
        ..node_engine_options()
    };
    let (engine, _) = PageStore::open(directory, options).unwrap();
    PagedUtxoState::over(engine)
}

/// The blocks of `chain` at `heights`.
fn batch_of(chain: &RegtestChain, heights: RangeInclusive<u32>) -> BlockBatch {
    let mut batch = BlockBatch::starting_at(*heights.start());
    let block_bytes = chain.block_bytes();
    for height in heights {
        let bytes = block_bytes[usize::try_from(height).unwrap()].clone();
        batch.push(bytes).unwrap();
    }
    batch
}

fn validator_of<'verifier>(
    chain: &RegtestChain,
    state: PagedUtxoState,
    verifier: &'verifier ScriptVerifier,
) -> ChainValidator<'verifier, PagedUtxoState> {
    let genesis = &chain.block_bytes()[0];
    let options = PipelineOptions::with_threads(VALIDATING_THREADS);
    ChainValidator::starting_at_genesis(
        state,
        genesis,
        &ChainParameters::REGTEST,
        verifier,
        options,
    )
    .unwrap()
}

/// Validates the first blocks, has their state written and cut before its manifest takes its name, then
/// gives the blocks up to `last_height`: what stops them.
fn refusal_after_a_cut_write(name: &str, last_height: u32) -> (ChainError, u32) {
    let chain = RegtestChain::with_spends();
    let directory = TestDirectory::new(name);
    let chainstate = directory.path.join("chainstate");
    drop(PagedUtxoState::create_empty(&chainstate, chain.tip_at(0)).unwrap());
    let faults = FaultPlan::none();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_of(&chain, state_in(&chainstate, faults.clone()), &verifier);
    let first_blocks = batch_of(&chain, 1..=BLOCKS_BEFORE);
    validator
        .validate_batch(&first_blocks.into(), UndoRetention::Discard)
        .unwrap();
    faults.stop_at_the_next(WriteStep::ManifestRename);
    let written = validator.set_mut().start_write(
        chain.tip_at(BLOCKS_BEFORE),
        CacheAfterWrite::Emptied,
        None,
    );
    assert!(!written.unwrap().wait(), "the write was not cut");

    let next_blocks = batch_of(&chain, BLOCKS_BEFORE + 1..=last_height);
    let refused = validator.validate_batch(&next_blocks.into(), UndoRetention::Discard);

    let refusal = refused.map(|_| ()).unwrap_err();
    drop(validator);
    let reopened = state_in(&chainstate, FaultPlan::none());
    let written_height = reopened.written_tip().height;
    let mut again = validator_of(&chain, reopened, &verifier);
    let every_block = batch_of(&chain, 1..=last_height);
    again
        .validate_batch(&every_block.into(), UndoRetention::Discard)
        .unwrap();
    assert!(again.set_mut().coin_count() > 0);
    (refusal, written_height)
}

/// A store that stopped is no fault of the block, connected alone or with others.
#[test]
fn breaking_a_store_that_stops_ends_the_validation_without_a_verdict() {
    for (name, last_height) in [("stopped-one", BLOCKS_BEFORE + 1), ("stopped-many", 100)] {
        let (refusal, written_height) = refusal_after_a_cut_write(name, last_height);

        let ChainError::Execution(ExecutionError::Store { error, .. }) = refusal else {
            panic!("{name}: {refusal:?}");
        };
        let ApplyError::Storage { description } = error else {
            panic!("{name}: {error:?}");
        };
        assert!(description.contains("the store stopped"), "{description}");
        assert!(description.contains("ManifestRename"), "{description}");
        assert_eq!(written_height, 0, "{name}");
    }
}
