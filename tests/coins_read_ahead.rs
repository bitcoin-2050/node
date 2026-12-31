//! The coins looked up ahead: random chains validated batch by batch (the source
//! on a thread of its own, its state on the disk, written after some of the batches, its runs
//! merged in the background), a reorganisation in the middle and an invalid block at the end of
//! some, against the sequential executor on a set in memory.

#[path = "../src/test_folders.rs"]
mod test_folders;

use std::collections::VecDeque;
use std::convert::Infallible;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use bitcoin2050::coins_cache::CacheAfterWrite;
use bitcoin2050::paged_state::{PagedStateError, PagedUtxoState, node_engine_options};
use bitcoin2050::validation_options::ValidationOptions;
use bitcoin2050_consensus::{BlockHeight, Network, NetworkParameters, block_subsidy_sats};
use bitcoin2050_primitives::{
    Block, BlockHash, Hash256, OutPoint as WireOutPoint, Transaction, TransactionEncoding,
};
use bitcoin2050_utxo_store::{
    BlockChanges, Coin, CoinCreation, CreationRule, MaintenanceMode, OutPoint, PageStore,
    PageStoreOptions, TransactionChanges, UtxoStore,
};
use bitcoin2050_validation::block_times::BlockTimes;
use bitcoin2050_validation::chain::{
    BatchLimits, BatchSource, BlockBatch, ChainError, ChainTip, ChainValidator, FeedError,
    ReceivedBatch, ValidatedBatchStore,
};
use bitcoin2050_validation::check::DecodedBlocks;
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::test_support::{
    ChainGenerator, GENERATED_FIRST_HEIGHT, MarkerVerifier, PlannedFault, SeededRandom, seal_block,
    set_merkle_root,
};
use bitcoin2050_validation::{
    BlockError, ChainSegment, OrderedSet, PipelineOptions, UndoRecord, UndoRetention,
    disconnect_blocks, validate_sequentially,
};

const DEFAULT_SCENES: u64 = 24;
const COINS: usize = 500;
const LARGEST_BATCH_BLOCKS: usize = 14;
const LARGEST_BRANCH_BLOCKS: usize = 30;
const LARGEST_WINDOW_BLOCKS: usize = 20;
const LARGEST_THREAD_COUNT: usize = 6;
/// The blocks before the first one whose times the validation knows.
const EARLIER_BLOCKS: u32 = 1_000;
const EARLIER_TIME: u32 = 1_700_000_000;
/// The regtest target, in its compact form.
const REGTEST_BITS: u32 = 0x207f_ffff;
/// The largest leading byte of a hash under that target.
const LARGEST_LEADING_BYTE: u8 = 0x7e;

/// What is wrong in a block of the second branch.
#[derive(Clone, Copy)]
enum Damage {
    /// One fault of the generator.
    Planned(PlannedFault),
    /// Transactions repeated, moved, removed, or made to spend other coins, from this seed.
    Rewritten(u64),
}

/// Rewrites `block` in one to three places, its coinbase left without a reward, so that no fee
/// decides the verdict; `earlier` holds transactions of the blocks before it.
fn rewrite(block: &mut Block, seed: u64, earlier: &[Transaction]) {
    let mut random = SeededRandom::new(seed);
    block.transactions[0].outputs[0].value.0 = 0;
    for _ in 0..random.between_one_and(3) {
        rewrite_once(&mut block.transactions, &mut random, earlier);
    }
    seal_block(block);
}

fn rewrite_once(
    transactions: &mut Vec<Transaction>,
    random: &mut SeededRandom,
    earlier: &[Transaction],
) {
    let count = transactions.len();
    if count < 2 {
        transactions.push(earlier[random.below(earlier.len())].clone());
        return;
    }
    let chosen = 1 + random.below(count - 1);
    let other = random.below(count);
    let input_index = random.below(transactions[chosen].inputs.len());
    let any_output_index = u32::try_from(random.below(4)).unwrap();
    match random.below(8) {
        0 => transactions.insert(chosen, transactions[other].clone()),
        1 => transactions.swap(chosen, other.max(1)),
        2 => drop(transactions.remove(chosen)),
        3 => {
            let copied = transactions[other].inputs[0].clone();
            transactions[chosen].inputs.push(copied);
        }
        4 => {
            let spent_txid = transactions[other].identifiers().txid;
            transactions[chosen].inputs[input_index].previous_output = WireOutPoint {
                txid: spent_txid,
                output_index: any_output_index,
            };
        }
        5 => {
            let spent = &mut transactions[chosen].inputs[input_index].previous_output;
            spent.output_index = any_output_index;
        }
        6 => transactions.push(earlier[random.below(earlier.len())].clone()),
        _ => {
            let spender = &earlier[random.below(earlier.len())];
            transactions[chosen].inputs[input_index] = spender.inputs[0].clone();
        }
    }
}

/// The transactions of `blocks` that spend coins, and their coinbases.
fn transactions_of(blocks: &[Vec<u8>]) -> Vec<Transaction> {
    let mut transactions = Vec::new();
    for block_bytes in blocks {
        transactions.extend(Block::decode_exact(block_bytes).unwrap().transactions);
    }
    transactions
}

/// Blocks on one another, given the proof of work of the regtest and its subsidy, which is over at
/// their height: their coinbases keep the fees alone.
struct Miner {
    previous_hash: BlockHash,
}

impl Miner {
    fn seal(&mut self, height: u32, block_bytes: &[u8]) -> Vec<u8> {
        let mut block = Block::decode_exact(block_bytes).unwrap();
        let has_right_root = block.header.merkle_root == block.compute_merkle_root().root();
        let reward = &mut block.transactions[0].outputs[0].value;
        let mainnet = NetworkParameters::for_network(Network::Mainnet);
        let subsidy_sats = block_subsidy_sats(BlockHeight::new(height), mainnet);
        reward.0 -= i64::try_from(subsidy_sats).unwrap();
        if has_right_root {
            set_merkle_root(&mut block);
        }
        self.seal_header(block)
    }

    fn seal_rewritten(
        &mut self,
        block_bytes: &[u8],
        seed: u64,
        earlier: &[Transaction],
    ) -> Vec<u8> {
        let mut block = Block::decode_exact(block_bytes).unwrap();
        rewrite(&mut block, seed, earlier);
        self.seal_header(block)
    }

    fn seal_header(&mut self, mut block: Block) -> Vec<u8> {
        block.header.previous_block_hash = self.previous_hash;
        block.header.bits = REGTEST_BITS;
        block.header.nonce = 0;
        while block.header.block_hash().as_hash().as_bytes()[31] > LARGEST_LEADING_BYTE {
            block.header.nonce += 1;
        }
        self.previous_hash = block.header.block_hash();
        block.encode(TransactionEncoding::WithWitness)
    }

    fn branch(
        &mut self,
        generator: &mut ChainGenerator,
        block_count: usize,
        damage: Option<(usize, Damage)>,
        earlier: &[Transaction],
    ) -> Vec<Vec<u8>> {
        let mut blocks = Vec::with_capacity(block_count);
        for position in 0..block_count {
            let damage_here = damage.filter(|(damaged, _)| *damaged == position);
            let height = generator.next_height();
            let sealed = match damage_here {
                None => self.seal(height, &generator.next_block(None)),
                Some((_, Damage::Planned(fault))) => {
                    self.seal(height, &generator.next_block(Some(fault)))
                }
                Some((_, Damage::Rewritten(seed))) => {
                    let block_bytes = generator.next_block(None);
                    self.seal_rewritten(&block_bytes, seed, earlier)
                }
            };
            blocks.push(sealed);
        }
        blocks
    }
}

/// A chain, and the branch that replaces its end, damaged or not.
struct Scene {
    initial_coins: Vec<(OutPoint, Coin)>,
    first_branch: Vec<Vec<u8>>,
    /// The blocks of the first branch the second one keeps.
    shared_count: usize,
    second_branch: Vec<Vec<u8>>,
}

impl Scene {
    fn drawn(number: u64, random: &mut SeededRandom) -> Scene {
        let mut generator = ChainGenerator::new(number, COINS);
        let initial_coins = generator.initial_coins().to_vec();
        let mut miner = Miner {
            previous_hash: BlockHash::from_hash(Hash256::from_bytes([3; 32])),
        };
        let shared_count = random.between_one_and(LARGEST_BRANCH_BLOCKS);
        let mut first_branch = miner.branch(&mut generator, shared_count, None, &[]);
        let mut other_miner = Miner {
            previous_hash: miner.previous_hash,
        };
        let mut other_generator = generator.clone();
        other_generator.reseed(number.wrapping_mul(7).wrapping_add(1));
        let replaced_count = random.below(LARGEST_BRANCH_BLOCKS);
        first_branch.extend(miner.branch(&mut generator, replaced_count, None, &[]));
        let second_count = random.between_one_and(LARGEST_BRANCH_BLOCKS);
        let damage = match random.below(8) {
            0 | 1 => None,
            2..5 => Some(Damage::Planned(
                PlannedFault::ALL[random.below(PlannedFault::ALL.len())],
            )),
            _ => Some(Damage::Rewritten(random.next_u64())),
        };
        let damage = damage.map(|damage| (random.below(second_count), damage));
        let earlier = transactions_of(&first_branch);
        Scene {
            initial_coins,
            first_branch,
            shared_count,
            second_branch: other_miner.branch(&mut other_generator, second_count, damage, &earlier),
        }
    }

    fn second_height(&self) -> u32 {
        GENERATED_FIRST_HEIGHT + u32::try_from(self.shared_count).unwrap()
    }

    /// The times of the blocks before the second branch.
    fn times_before_second(&self) -> BlockTimes {
        let earlier = earlier_times();
        let segment = ChainSegment::new(
            Network::Regtest,
            GENERATED_FIRST_HEIGHT,
            &self.first_branch[..self.shared_count],
        );
        segment
            .with_earlier_block_times(&earlier)
            .unwrap()
            .block_times()
    }
}

fn earlier_times() -> BlockTimes {
    let count = usize::try_from(EARLIER_BLOCKS).unwrap();
    BlockTimes::new(
        GENERATED_FIRST_HEIGHT - EARLIER_BLOCKS,
        vec![EARLIER_TIME; count],
    )
}

/// The batches of a branch, decoded, brought a little late some of the time.
struct GeneratedSource {
    batches: VecDeque<ReceivedBatch>,
    random: SeededRandom,
    is_tending: bool,
}

impl GeneratedSource {
    fn bringing(
        first_height: u32,
        blocks: &[Vec<u8>],
        random: &mut SeededRandom,
    ) -> GeneratedSource {
        let mut batches = VecDeque::new();
        let mut rest = blocks;
        let mut next_height = first_height;
        while !rest.is_empty() {
            let size = random.between_one_and(LARGEST_BATCH_BLOCKS).min(rest.len());
            let (batch_blocks, after) = rest.split_at(size);
            batches.push_back(received_batch(next_height, batch_blocks));
            next_height += u32::try_from(size).unwrap();
            rest = after;
        }
        GeneratedSource {
            batches,
            is_tending: random.one_in(2),
            random: SeededRandom::new(random.next_u64()),
        }
    }
}

fn received_batch(first_height: u32, blocks: &[Vec<u8>]) -> ReceivedBatch {
    let mut decoded = Vec::with_capacity(blocks.len());
    let mut batch = BlockBatch::starting_at(first_height);
    for block_bytes in blocks {
        decoded.push(Block::decode_exact_with_identifiers(block_bytes).unwrap());
        batch.push(block_bytes.clone()).unwrap();
    }
    ReceivedBatch {
        batch,
        decoded_blocks: Some(DecodedBlocks::new(decoded)),
    }
}

impl BatchSource for GeneratedSource {
    type Error = Infallible;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, Infallible>> {
        if self.random.one_in(3) {
            let late_micros = self.random.next_u64() % 2_000;
            thread::sleep(Duration::from_micros(late_micros));
        }
        self.batches.pop_front().map(Ok)
    }

    fn tends_while_waiting(&self) -> bool {
        self.is_tending
    }

    fn tend(&mut self) {
        thread::sleep(Duration::from_micros(50));
    }
}

/// Keeps the undo records, and writes the state after some of the batches.
struct RandomWrites {
    random: SeededRandom,
    /// One write after this many batches, on the average: often, the runs are merged.
    batches_per_write: usize,
    records: Vec<UndoRecord>,
    tip: ChainTip,
}

impl RandomWrites {
    fn new(random: &mut SeededRandom) -> RandomWrites {
        RandomWrites {
            batches_per_write: random.between_one_and(3),
            random: SeededRandom::new(random.next_u64()),
            records: Vec::new(),
            tip: tip_at(GENERATED_FIRST_HEIGHT - 1),
        }
    }
}

fn tip_at(height: u32) -> ChainTip {
    ChainTip {
        height,
        block_hash: BlockHash::from_hash(Hash256::from_bytes([9; 32])),
    }
}

impl ValidatedBatchStore<PagedUtxoState> for RandomWrites {
    type Error = PagedStateError;

    fn store_validated_batch(
        &mut self,
        batch: BlockBatch,
        undo_records: Vec<UndoRecord>,
    ) -> Result<(), PagedStateError> {
        let last_position = u32::try_from(batch.len() - 1).unwrap();
        self.tip = tip_at(batch.first_height() + last_position);
        self.records.extend(undo_records);
        Ok(())
    }

    fn after_batch_stored(&mut self, set: &mut PagedUtxoState) -> Result<(), PagedStateError> {
        if !self.random.one_in(self.batches_per_write) {
            return Ok(());
        }
        let cache = match self.random.below(4) {
            0 => CacheAfterWrite::Kept,
            1 => CacheAfterWrite::KeptYoungest,
            _ => CacheAfterWrite::Emptied,
        };
        set.write_with(self.tip, cache)
    }
}

/// A directory of its own for one scene, removed at the end.
struct StateDirectory(PathBuf);

impl StateDirectory {
    fn new(name: &str) -> StateDirectory {
        let path = test_folders::own_folder().join(format!("ahead-{}-{name}", std::process::id()));
        let _was_left = std::fs::remove_dir_all(&path).is_ok();
        StateDirectory(path)
    }
}

impl Drop for StateDirectory {
    fn drop(&mut self) {
        let _was_removed = std::fs::remove_dir_all(&self.0).is_ok();
    }
}

/// Small pages and segments, so that the runs are merged many times in a scene.
fn small_engine_options(random: &mut SeededRandom) -> PageStoreOptions {
    let maintenance = if random.one_in(4) {
        MaintenanceMode::Lockstep
    } else {
        MaintenanceMode::Background
    };
    PageStoreOptions {
        page_target_bytes: 256 << random.below(4),
        segment_target_bytes: 4_096 << random.below(4),
        read_ahead_threads: random.between_one_and(8),
        maintenance,
        run_chunk_bytes: 1_024 << random.below(6),
        merge_span_bytes: 1_024 << random.below(6),
        ..node_engine_options()
    }
}

/// One transaction that creates `coins`.
fn funding_changes(coins: &[(OutPoint, Coin)]) -> BlockChanges {
    let mut created = Vec::with_capacity(coins.len());
    for (outpoint, coin) in coins {
        created.push(CoinCreation {
            outpoint: *outpoint,
            coin: coin.clone(),
            rule: CreationRule::MustBeNew,
        });
    }
    BlockChanges {
        transactions: vec![TransactionChanges {
            spent: Vec::new(),
            created,
        }],
    }
}

/// The state holding the scene's first coins, all on the disk.
fn state_before(
    directory: &StateDirectory,
    scene: &Scene,
    random: &mut SeededRandom,
) -> PagedUtxoState {
    drop(PagedUtxoState::create_empty(&directory.0, tip_at(0)).unwrap());
    let (engine, _) = PageStore::open(&directory.0, small_engine_options(random)).unwrap();
    let mut state = PagedUtxoState::over(engine);
    state
        .apply_block(&funding_changes(&scene.initial_coins))
        .unwrap();
    state.write_at(tip_at(GENERATED_FIRST_HEIGHT - 1)).unwrap();
    state
}

fn random_options(random: &mut SeededRandom) -> ValidationOptions {
    let thread_count = NonZeroUsize::new(random.between_one_and(LARGEST_THREAD_COUNT)).unwrap();
    let window_blocks = NonZeroUsize::new(random.between_one_and(LARGEST_WINDOW_BLOCKS)).unwrap();
    ValidationOptions {
        pipeline: PipelineOptions {
            window_blocks,
            ..PipelineOptions::with_threads(thread_count)
        },
        batch_limits: BatchLimits {
            target_bytes: usize::MAX,
            max_blocks: LARGEST_BATCH_BLOCKS,
        },
        expected_coin_count: 0,
    }
}

/// The first invalid block of a branch: its height and the rule it breaks.
type Refusal = Option<(u32, BlockError)>;

/// The branch at `first_height` validated on `state` as the node validates it.
fn validate_on_disk(
    state: PagedUtxoState,
    (first_height, blocks): (u32, &[Vec<u8>]),
    earlier: BlockTimes,
    random: &mut SeededRandom,
) -> (PagedUtxoState, Vec<UndoRecord>, Refusal) {
    let options = random_options(random).pipeline;
    let mut validator =
        ChainValidator::resuming(state, earlier, Network::Regtest, &MarkerVerifier, options);
    let source = GeneratedSource::bringing(first_height, blocks, random);
    let mut store = RandomWrites::new(random);
    let retention = if random.one_in(3) {
        UndoRetention::KeepUpTo { spent_bytes: 400 }
    } else {
        UndoRetention::Keep
    };
    let validated = validator.validate_every_batch_into(source, &mut store, retention);
    let refusal = match validated {
        Ok(_) => None,
        Err(FeedError::Validation(ChainError::InvalidBlock(invalid))) => {
            Some((invalid.height, invalid.error))
        }
        Err(fault) => panic!("no verdict: {fault:?}"),
    };
    (validator.finish().unwrap().set, store.records, refusal)
}

/// The same on a set in memory, by the sequential executor.
fn validate_in_memory(
    set: &mut PreparedSet,
    (first_height, blocks): (u32, &[Vec<u8>]),
    earlier: &BlockTimes,
) -> (Vec<UndoRecord>, Refusal) {
    let segment = ChainSegment::new(Network::Regtest, first_height, blocks)
        .with_earlier_block_times(earlier)
        .unwrap();
    let report = validate_sequentially(set, &segment, &MarkerVerifier, UndoRetention::Keep);
    let outcome = report.unwrap().outcome;
    let refusal = outcome
        .first_failure
        .map(|failure| (failure.height, failure.error));
    (outcome.undo_records, refusal)
}

fn sorted_coins_in_memory(set: &PreparedSet) -> Vec<(OutPoint, Coin)> {
    let mut coins: Vec<(OutPoint, Coin)> = set
        .coins()
        .map(|(outpoint, coin)| (*outpoint, coin.clone()))
        .collect();
    coins.sort_unstable_by_key(|(outpoint, _)| *outpoint);
    coins
}

fn sorted_coins_on_disk(state: &PagedUtxoState) -> Vec<(OutPoint, Coin)> {
    let mut coins = Vec::new();
    state
        .for_each_current_coin(&mut |outpoint, coin| coins.push((*outpoint, coin.clone())))
        .unwrap();
    coins
}

/// Looks coins up for blocks that will never come at those heights.
fn look_up_for_nothing(state: &mut PagedUtxoState, scene: &Scene, random: &mut SeededRandom) {
    for offset in 0..random.below(12) {
        let height = scene.second_height() + u32::try_from(offset).unwrap();
        let mut wanted = Vec::new();
        for _ in 0..random.below(40) {
            let (outpoint, _) = &scene.initial_coins[random.below(scene.initial_coins.len())];
            wanted.push(*outpoint);
        }
        state.read_ahead_unchecked(height, &wanted);
    }
}

/// What a campaign met, to know that its scenes are not empty.
#[derive(Debug, Default)]
struct Met {
    refusals: usize,
    reorganised_blocks: usize,
    blocks_with_coins_ahead: u64,
    coins_read: u64,
    /// The coins given to the blocks, each compared with that of the set in memory.
    coins_given: usize,
    /// The segments the runs were merged into: what every scene does.
    segments_compacted: u64,
    /// The runs merged among themselves, which happens only when the maintenance thread falls
    /// behind: shown, never asked for.
    runs_merged: u64,
}

impl Met {
    fn add(&mut self, state: &PagedUtxoState) {
        let report = state.engine_report();
        self.blocks_with_coins_ahead += report.statistics.prefetched_blocks;
        self.coins_read += report.spend_sources.read_from_engine();
        self.segments_compacted += report.statistics.segments_compacted;
        self.runs_merged += report.statistics.runs_merged;
    }
}

/// Each block was given, for each coin it spends, the coin that the set in memory gives; how many coins were
/// compared. The batch of an invalid block is not stored, nor the valid blocks before it in the batch.
fn check_the_coins_given(
    on_disk: &[UndoRecord],
    in_memory: &[UndoRecord],
    refusal: &Refusal,
) -> usize {
    if refusal.is_none() {
        assert_eq!(on_disk.len(), in_memory.len());
    }
    assert!(on_disk.len() <= in_memory.len());
    let mut compared = 0;
    for (position, (given, expected)) in on_disk.iter().zip(in_memory).enumerate() {
        let (given, expected) = (given.block().spent_coins(), expected.block().spent_coins());
        assert_eq!(given, expected, "{position}");
        compared += given.spent.len();
    }
    compared
}

fn play(number: u64, met: &mut Met) {
    let mut random = SeededRandom::new(number.wrapping_mul(0x1000_0001).wrapping_add(17));
    let scene = Scene::drawn(number, &mut random);
    let directory = StateDirectory::new(&number.to_string());
    let state = state_before(&directory, &scene, &mut random);
    let mut reference = PreparedSet::holding(&scene.initial_coins).unwrap();
    let first = (GENERATED_FIRST_HEIGHT, scene.first_branch.as_slice());
    let second = (scene.second_height(), scene.second_branch.as_slice());

    let (mut state, records, refusal) =
        validate_on_disk(state, first, earlier_times(), &mut random);
    let (reference_records, reference_refusal) =
        validate_in_memory(&mut reference, first, &earlier_times());
    assert_eq!(refusal, None, "scene {number}, first branch");
    assert_eq!(reference_refusal, None, "scene {number}, first branch");
    met.coins_given += check_the_coins_given(&records, &reference_records, &refusal);
    for record in records[scene.shared_count..].iter().rev() {
        let block = record.block();
        state
            .undo_block(block.checked().changes(), block.spent_coins())
            .unwrap();
    }
    disconnect_blocks(&mut reference, &reference_records[scene.shared_count..]).unwrap();
    met.reorganised_blocks += records.len() - scene.shared_count;
    look_up_for_nothing(&mut state, &scene, &mut random);
    let times = scene.times_before_second();
    let (second_reference_records, second_reference_refusal) =
        validate_in_memory(&mut reference, second, &times);
    let (mut state, second_records, second_refusal) =
        validate_on_disk(state, second, times, &mut random);
    met.coins_given +=
        check_the_coins_given(&second_records, &second_reference_records, &second_refusal);

    let expected = sorted_coins_in_memory(&reference);
    assert_eq!(
        second_refusal, second_reference_refusal,
        "scene {number}, second branch"
    );
    assert_eq!(sorted_coins_on_disk(&state), expected, "scene {number}");
    assert_eq!(state.coin_count(), expected.len(), "scene {number}");
    met.refusals += usize::from(second_refusal.is_some());
    met.add(&state);
    state.write_at(tip_at(GENERATED_FIRST_HEIGHT + 99)).unwrap();
    drop(state);
    let reopened = PagedUtxoState::open(&directory.0).unwrap().unwrap();
    assert_eq!(
        sorted_coins_on_disk(&reopened),
        expected,
        "scene {number}, reopened"
    );
}

fn number_from_environment(name: &str, otherwise: u64) -> u64 {
    std::env::var(name).map_or(otherwise, |text| text.parse().unwrap())
}

/// The whole campaign: the same verdicts and the same coins as the sequential executor.
#[test]
fn breaking_no_scene_parts_the_state_from_the_sequential_reference() {
    let first_scene = number_from_environment("FIRST_SCENE", 0);
    let scene_count = number_from_environment("SCENES", DEFAULT_SCENES);
    let mut met = Met::default();

    for number in first_scene..first_scene + scene_count {
        play(number, &mut met);
    }

    println!("{scene_count} scenes: {met:?}");
    assert!(met.refusals > 0);
    assert!(met.reorganised_blocks > 0);
    assert!(met.blocks_with_coins_ahead > 0);
    assert!(met.coins_read > 0);
    assert!(met.coins_given > 0);
    assert!(met.segments_compacted > 0);
}
