//! Several blocks connected at once to the node's state on disk, on several threads, their coins in the
//! memory, among those kept, in a write under way or in the engine alone: the verdict, the records
//! and the coins are those of one thread, one block after the other, on a set in memory.

#[path = "../src/test_folders.rs"]
mod test_folders;

use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::mpsc::{SyncSender, sync_channel};

use bitcoin2050::chain::ChainName;
use bitcoin2050::coins_cache::CacheAfterWrite;
use bitcoin2050::paged_state::{ConnectedBlocks, DuplicateChecks, PagedUtxoState};
use bitcoin2050::storage_sink::SinkError;
use bitcoin2050::storage_thread::BlocksDurable;
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_utxo_store::{
    ApplyError, BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, SpentCoins,
    TransactionChanges, UtxoStore,
};
use bitcoin2050_validation::chain::ChainTip;
use bitcoin2050_validation::check::CheckedBlock;
use bitcoin2050_validation::prepared_set::{KeyPreparer, PreparedSet};
use bitcoin2050_validation::test_support::{
    GeneratedChain, MarkerVerifier, PlacedFault, SeededRandom, check_generated_block_preparing,
    generate_chain, generate_chain_with_placed_faults, generated_segment,
};
use bitcoin2050_validation::verify::ConnectedBlock;
use bitcoin2050_validation::{
    ChainOutcome, ConnectedTogether, Crew, OrderedSet, PipelineOptions, UndoRetention,
    validate_in_pipeline, validate_sequentially,
};

/// Few, so that the blocks often spend the coins of those just before.
const COINS: usize = 200;
/// Coins that no block spends, kept in the cache: enough for it to go into the tables that several
/// threads share.
const COINS_LEFT_ALONE: u32 = 4_000;
/// The height that tells them from the others.
const HEIGHT_LEFT_ALONE: u32 = 3;
const BLOCKS: usize = 24;
/// The blocks between two writes of the state.
const BLOCKS_PER_WRITE: usize = 6;
const SEEDS: u64 = 12;
const THREADS: NonZeroUsize = NonZeroUsize::new(6).unwrap();

/// Where BIP30 has the new coins looked up: at every block, or as on the main network, nowhere at the
/// heights of the generated chains.
const CHECKS: [fn() -> DuplicateChecks; 2] = [
    || DuplicateChecks::EveryBlock,
    || DuplicateChecks::of_chain(ChainName::Mainnet),
];

/// A state directory of its own for one test, emptied first and removed at the end.
struct StateDirectory(PathBuf);

impl StateDirectory {
    fn new(name: &str) -> StateDirectory {
        let path =
            test_folders::own_folder().join(format!("paged-several-{}-{name}", std::process::id()));
        // A directory left by an earlier run of the same process number, if any.
        let _was_left = std::fs::remove_dir_all(&path).is_ok();
        StateDirectory(path)
    }
}

impl Drop for StateDirectory {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.0).is_ok();
    }
}

fn tip(height: u32) -> ChainTip {
    ChainTip {
        height,
        block_hash: BlockHash::from_hash(Hash256::from_bytes([7; 32])),
    }
}

/// The state, and how many blocks at most it was given at once.
struct Watched {
    /// Holds back the write under way. Before the state: dropped first, by a test that fails, it lets the
    /// write end.
    blocks_to_wait_for: Option<SyncSender<Result<(), SinkError>>>,
    state: PagedUtxoState,
    largest_group: usize,
}

impl Watched {
    /// The state after the block before `chain`, its coins a third in the engine alone, a third kept
    /// in the cache too, and a third in the memory alone.
    fn before(
        directory: &StateDirectory,
        chain: &GeneratedChain,
        checks: DuplicateChecks,
    ) -> Watched {
        Watched::holding_too(&[], directory, chain, checks)
    }

    /// The same, with `others` in the engine alone.
    fn holding_too(
        others_in_the_engine: &[(OutPoint, Coin)],
        directory: &StateDirectory,
        chain: &GeneratedChain,
        checks: DuplicateChecks,
    ) -> Watched {
        let mut state = PagedUtxoState::create_empty(&directory.0, tip(0))
            .unwrap()
            .with_duplicate_checks(checks);
        let third = chain.initial_coins.len() / 3;
        let (in_the_engine, others) = chain.initial_coins.split_at(third);
        let (kept, in_memory) = others.split_at(third);
        let kept = [kept, &coins_left_alone()].concat();
        for (height, coins, cache) in [
            (
                1,
                [in_the_engine, others_in_the_engine].concat(),
                CacheAfterWrite::Emptied,
            ),
            (2, kept, CacheAfterWrite::Kept),
        ] {
            state.apply_block(&creating(&coins)).unwrap();
            state.write_with(tip(height), cache).unwrap();
        }
        state.apply_block(&creating(in_memory)).unwrap();
        Watched {
            state,
            largest_group: 0,
            blocks_to_wait_for: None,
        }
    }

    /// Starts to write the state after `height`: the write goes on until the next one starts.
    fn start_write(&mut self, height: u32, cache: CacheAfterWrite) {
        self.let_the_write_end();
        let (durable, answered) = sync_channel(1);
        let blocks = BlocksDurable::told_by(answered);
        self.state
            .start_write(tip(height), cache, Some(blocks))
            .unwrap();
        self.blocks_to_wait_for = Some(durable);
    }

    fn let_the_write_end(&mut self) {
        if let Some(durable) = self.blocks_to_wait_for.take() {
            durable.send(Ok(())).unwrap();
        }
        self.state.finish_write().unwrap();
    }

    /// The coins of the chain.
    fn coins(&mut self) -> Vec<(OutPoint, Coin)> {
        self.let_the_write_end();
        let mut coins = Vec::new();
        self.state
            .for_each_current_coin(&mut |outpoint, coin| coins.push((*outpoint, coin.clone())))
            .unwrap();
        coins.retain(|(_, coin)| coin.height != HEIGHT_LEFT_ALONE);
        coins
    }
}

impl OrderedSet for Watched {
    fn key_preparer(&self) -> Option<KeyPreparer> {
        OrderedSet::key_preparer(&self.state)
    }

    fn connect_checked(&mut self, block: &mut CheckedBlock) -> Result<SpentCoins, ApplyError> {
        self.state.connect_checked(block)
    }

    fn connects_together(&self) -> bool {
        self.state.connects_together()
    }

    fn connect_together(
        &mut self,
        blocks: Vec<CheckedBlock>,
        crew: &Crew<'_>,
    ) -> ConnectedTogether {
        self.largest_group = self.largest_group.max(blocks.len());
        self.state.connect_together(blocks, crew)
    }

    fn read_ahead_together(&mut self, waiting: &[&CheckedBlock], crew: &Crew<'_>) {
        self.state.read_ahead_together(waiting, crew);
    }

    fn disconnect_connected(&mut self, block: &ConnectedBlock) -> Result<(), ApplyError> {
        self.state.disconnect_connected(block)
    }
}

fn coins_left_alone() -> Vec<(OutPoint, Coin)> {
    let mut coins = Vec::new();
    for number in 0..COINS_LEFT_ALONE {
        let mut txid = [0xa1; 32];
        txid[..4].copy_from_slice(&number.to_le_bytes());
        let outpoint = OutPoint {
            txid,
            output_index: number,
        };
        let coin = Coin {
            height: HEIGHT_LEFT_ALONE,
            is_coinbase: false,
            amount_sats: 1,
            script_pubkey: vec![0x51].into(),
        };
        coins.push((outpoint, coin));
    }
    coins
}

/// A block that creates `coins`, as if by one transaction.
fn creating(coins: &[(OutPoint, Coin)]) -> BlockChanges {
    let created = coins.iter().map(|(outpoint, coin)| CoinCreation {
        outpoint: *outpoint,
        coin: coin.clone(),
        rule: CreationRule::MustBeNew,
    });
    BlockChanges {
        transactions: vec![TransactionChanges {
            spent: Vec::new(),
            created: created.collect(),
        }],
    }
}

/// What one thread says of `chain` on a set in memory, and the coins it leaves.
fn one_thread(chain: &GeneratedChain) -> (ChainOutcome, Vec<(OutPoint, Coin)>) {
    let mut set = chain.initial_prepared_set().unwrap();
    let retention = UndoRetention::Keep;
    let report =
        validate_sequentially(&mut set, &chain.segment(), &MarkerVerifier, retention).unwrap();
    (report.outcome, sorted_coins(&set))
}

fn sorted_coins(set: &PreparedSet) -> Vec<(OutPoint, Coin)> {
    let coins = set.coins();
    let mut coins: Vec<_> = coins
        .map(|(outpoint, coin)| (*outpoint, coin.clone()))
        .collect();
    coins.sort_unstable_by_key(|(outpoint, _)| *outpoint);
    coins
}

/// Validates `chain` on `set`, a few blocks at a time, a write of the state started between two; the
/// outcome of each part, up to the first that holds an invalid block.
fn in_parts(
    set: &mut Watched,
    chain: &GeneratedChain,
    random: &mut SeededRandom,
) -> Vec<ChainOutcome> {
    let options = PipelineOptions::with_threads(THREADS);
    let mut outcomes = Vec::new();
    let mut height = chain.first_height;
    for blocks in chain.blocks.chunks(BLOCKS_PER_WRITE) {
        let segment = generated_segment(height, blocks);
        let retention = UndoRetention::Keep;
        let report = validate_in_pipeline(set, &segment, &MarkerVerifier, options, retention);
        let outcome = report.unwrap().outcome;
        let is_refused = outcome.first_failure.is_some();
        outcomes.push(outcome);
        if is_refused {
            break;
        }
        height += u32::try_from(blocks.len()).unwrap();
        let caches = [
            CacheAfterWrite::Kept,
            CacheAfterWrite::KeptYoungest,
            CacheAfterWrite::Emptied,
        ];
        set.start_write(height - 1, caches[random.below(caches.len())]);
    }
    outcomes
}

/// The coins each block spent, block by block, and the blocks confirmed before the refusal, if any.
fn spent_and_refusal(outcomes: &[ChainOutcome]) -> (Vec<SpentCoins>, Option<(u32, String)>) {
    let records = outcomes.iter().flat_map(|outcome| &outcome.undo_records);
    let spent = records.map(|record| record.block().spent_coins().clone());
    let failure = outcomes.last().and_then(|last| last.first_failure.as_ref());
    let refusal = failure.map(|failure| (failure.height, format!("{:?}", failure.error)));
    (spent.collect(), refusal)
}

#[test]
fn passing_blocks_connected_together_on_the_disk_state_end_as_those_of_one_thread() {
    let mut largest_group = 0;
    for seed in 0..SEEDS {
        for (which, checks) in CHECKS.iter().enumerate() {
            let chain = generate_chain(seed, COINS, BLOCKS, &[]);
            let (expected, expected_coins) = one_thread(&chain);
            let directory = StateDirectory::new(&format!("valid-{seed}-{which}"));
            let mut set = Watched::before(&directory, &chain, checks());

            let outcomes = in_parts(&mut set, &chain, &mut SeededRandom::new(seed));

            let expected = spent_and_refusal(&[expected]);
            assert_eq!(spent_and_refusal(&outcomes), expected, "seed {seed}");
            assert!(set.coins() == expected_coins, "seed {seed}");
            largest_group = largest_group.max(set.largest_group);
        }
    }
    assert!(largest_group > 1, "no two blocks were connected together");
}

/// Faults of every kind at drawn places: the same block refused, for the same reason, and the coins
/// of the blocks before it.
#[test]
fn breaking_a_faulty_block_is_refused_on_the_disk_state_as_by_one_thread() {
    let mut random = SeededRandom::new(0xfa17);
    let mut refused_count = 0;
    for seed in 0..4 * SEEDS {
        let faults = [
            (
                random.below(BLOCKS),
                PlacedFault::ALL[random.below(PlacedFault::ALL.len())],
            ),
            (
                random.below(BLOCKS),
                PlacedFault::ALL[random.below(PlacedFault::ALL.len())],
            ),
        ];
        let chain = generate_chain_with_placed_faults(seed, COINS, BLOCKS, &faults);
        let (expected, expected_coins) = one_thread(&chain);
        let directory = StateDirectory::new(&format!("faulty-{seed}"));
        let checks = CHECKS[random.below(CHECKS.len())]();
        let mut set = Watched::before(&directory, &chain, checks);

        let outcomes = in_parts(&mut set, &chain, &mut random);

        let expected = spent_and_refusal(&[expected]);
        assert_eq!(spent_and_refusal(&outcomes), expected, "{seed} {faults:?}");
        assert!(set.coins() == expected_coins, "seed {seed}, {faults:?}");
        refused_count += usize::from(expected.1.is_some());
    }
    assert!(refused_count > 0);
}

/// Where a coin is that a block is about to make again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MadeBefore {
    EngineAlone,
    EngineAndKept,
    /// The engine does not have it yet.
    WriteUnderWay,
    Memory,
}

const MADE_BEFORE: [MadeBefore; 4] = [
    MadeBefore::EngineAlone,
    MadeBefore::EngineAndKept,
    MadeBefore::WriteUnderWay,
    MadeBefore::Memory,
];

/// A coin that the block at `position` of `chain` makes and no block of the chain spends before the
/// next.
fn made_by(chain: &GeneratedChain, position: u32) -> (OutPoint, Coin) {
    let mut set = chain.initial_prepared_set().unwrap();
    let blocks = &chain.blocks[..=usize::try_from(position).unwrap()];
    let segment = generated_segment(chain.first_height, blocks);
    let retention = UndoRetention::Discard;
    validate_sequentially(&mut set, &segment, &MarkerVerifier, retention).unwrap();
    let coins = sorted_coins(&set);
    let height = chain.first_height + position;
    let mut made = coins.into_iter().filter(|(_, coin)| coin.height == height);
    made.next().unwrap()
}

/// BIP30: a coin still unspent is not made again, wherever it is, by a block connected with others as
/// by a block connected alone: the same block refused, for the same reason. Where the rule does not
/// apply, only the memory is looked at, and both ways agree again.
#[test]
fn breaking_an_unspent_coin_is_not_made_again_wherever_it_is() {
    for made_before in MADE_BEFORE {
        for (which, checks) in CHECKS.iter().enumerate() {
            let mut outcomes = Vec::new();
            for connects_together in [false, true] {
                let chain = generate_chain(31, COINS, 4, &[]);
                let made = [made_by(&chain, 1)];
                let name = format!("again-{made_before:?}-{which}-{connects_together}");
                let directory = StateDirectory::new(&name);
                let is_in_the_engine_alone = made_before == MadeBefore::EngineAlone;
                let in_the_engine = if is_in_the_engine_alone {
                    &made[..]
                } else {
                    &[]
                };
                let mut set = Watched::holding_too(in_the_engine, &directory, &chain, checks());
                if !is_in_the_engine_alone {
                    set.state.apply_block(&creating(&made)).unwrap();
                }
                match made_before {
                    MadeBefore::EngineAndKept => {
                        let cache = CacheAfterWrite::Kept;
                        set.state.write_with(tip(4), cache).unwrap();
                    }
                    MadeBefore::WriteUnderWay => set.start_write(4, CacheAfterWrite::Kept),
                    MadeBefore::EngineAlone | MadeBefore::Memory => {}
                }

                outcomes.push(outcome_as(connects_together, &mut set, &chain));
            }

            let is_looked_at = which == 0 || made_before == MadeBefore::Memory;
            let failure = &outcomes[0].first_failure;
            assert_eq!(failure.is_some(), is_looked_at, "{made_before:?} {which}");
            if let Some(failure) = failure {
                assert_eq!(failure.position, 1, "{made_before:?}");
                assert!(format!("{:?}", failure.error).contains("DuplicateCoin"));
            }
            assert_eq!(outcomes[1], outcomes[0], "{made_before:?} {which}");
        }
    }
}

/// After a reorganisation, the new branch confirms the same transactions higher up: their coins take
/// the new height, on the disk too, where the engine still held them at the old one. A coin that kept
/// the old height would be spendable too early.
#[test]
fn breaking_coins_confirmed_again_after_a_reorganisation_take_their_new_height() {
    const BLOCKS_HIGHER: u32 = 5;
    for seed in 0..SEEDS {
        let chain = generate_chain(seed, COINS, BLOCKS_PER_WRITE, &[]);
        let higher = GeneratedChain {
            first_height: chain.first_height + BLOCKS_HIGHER,
            ..chain.clone()
        };
        let (_, expected_coins) = one_thread(&higher);
        for connects_together in [false, true] {
            let directory = StateDirectory::new(&format!("higher-{seed}-{connects_together}"));
            let mut set = Watched::before(&directory, &chain, CHECKS[1]());
            let first = outcome_as(connects_together, &mut set, &chain);
            let last_height = higher.first_height + 100;
            set.state
                .write_with(tip(last_height), CacheAfterWrite::Kept)
                .unwrap();
            undo(&mut set, &[first]);

            let again = outcome_as(connects_together, &mut set, &higher);
            set.state
                .write_with(tip(last_height), CacheAfterWrite::Kept)
                .unwrap();

            assert_eq!(again.first_failure, None, "seed {seed}");
            assert_eq!(
                set.coins(),
                expected_coins,
                "seed {seed}, {connects_together}"
            );
        }
    }
}

/// Undoes the blocks of `outcomes`, the last one first.
fn undo(set: &mut Watched, outcomes: &[ChainOutcome]) {
    let records: Vec<_> = outcomes
        .iter()
        .flat_map(|outcome| &outcome.undo_records)
        .collect();
    for record in records.into_iter().rev() {
        let block = record.block();
        let changes = block.checked().changes();
        set.state.undo_block(changes, block.spent_coins()).unwrap();
    }
}

/// What validating the whole `chain` says, its blocks connected together or one by one.
fn outcome_as(connects_together: bool, set: &mut Watched, chain: &GeneratedChain) -> ChainOutcome {
    let options = PipelineOptions::with_threads(THREADS);
    let segment = chain.segment();
    let retention = UndoRetention::Keep;
    let report = if connects_together {
        validate_in_pipeline(set, &segment, &MarkerVerifier, options, retention)
    } else {
        let mut one_by_one = OneByOne(&mut set.state);
        validate_in_pipeline(
            &mut one_by_one,
            &segment,
            &MarkerVerifier,
            options,
            retention,
        )
    };
    report.unwrap().outcome
}

/// The coins read ahead for a block are those that only the engine has: one that the write under way
/// creates is not asked of the engine, which would look for it in vain.
#[test]
fn neutral_a_coin_of_the_write_under_way_is_not_asked_of_the_engine_ahead() {
    let mut taken_from_the_write = 0;
    for seed in 0..SEEDS {
        let chain = generate_chain(seed, COINS, BLOCKS, &[]);
        let directory = StateDirectory::new(&format!("ahead-{seed}"));
        let mut set = Watched::before(&directory, &chain, CHECKS[1]());
        let (first, second) = chain.blocks.split_at(BLOCKS / 2);
        let height = chain.first_height + u32::try_from(first.len()).unwrap();
        validate_as(true, &mut set, chain.first_height, first);
        set.start_write(height - 1, CacheAfterWrite::Emptied);
        let preparer = OrderedSet::key_preparer(&set.state);
        let next = check_generated_block_preparing(&second[0], height, preparer.as_ref()).unwrap();
        let before = set.state.engine_report();

        set.read_ahead_together(&[&next], &Crew::alone());
        let connected = set.connect_together(vec![next], &Crew::alone());

        assert_eq!(connected.refusal, None, "seed {seed}");
        let after = set.state.engine_report();
        let asked = after.statistics.cold_lookups_ahead - before.statistics.cold_lookups_ahead;
        let read = after.spend_sources.read_from_engine() - before.spend_sources.read_from_engine();
        assert_eq!(asked, read, "seed {seed}");
        taken_from_the_write += after.spend_sources.spends - before.spend_sources.spends - read;
    }
    assert!(
        taken_from_the_write > 0,
        "no block spent a coin of the write"
    );
}

/// The reads the node counts are the same, whether the blocks are connected one by one or together, in
/// the middle of a write too: a coin of the write is not read from the engine.
#[test]
fn neutral_the_coins_counted_as_read_do_not_depend_on_the_blocks_connected_together() {
    for seed in 0..SEEDS {
        let chain = generate_chain(seed, COINS, BLOCKS, &[]);
        let mut sources = Vec::new();
        for connects_together in [false, true] {
            let directory = StateDirectory::new(&format!("counted-{seed}-{connects_together}"));
            let mut set = Watched::before(&directory, &chain, CHECKS[1]());
            let (first, second) = chain.blocks.split_at(BLOCKS / 2);
            let second_height = chain.first_height + u32::try_from(first.len()).unwrap();
            validate_as(connects_together, &mut set, chain.first_height, first);
            set.start_write(second_height - 1, CacheAfterWrite::Kept);
            validate_as(connects_together, &mut set, second_height, second);
            let report = set.state.engine_report();
            sources.push(report.spend_sources);
            // A block that spends a coin of the write is connected with the others all the same.
            let block_count = u64::try_from(BLOCKS).unwrap();
            let expected = ConnectedBlocks {
                together: if connects_together { block_count } else { 0 },
                one_by_one: if connects_together { 0 } else { block_count },
            };
            assert_eq!(report.connected, expected, "seed {seed}");
        }
        assert!(sources[0].read_from_engine() > 0);
        assert_eq!(sources[0], sources[1], "seed {seed}");
    }
}

/// Validates valid `blocks`, connected together or one by one.
fn validate_as(connects_together: bool, set: &mut Watched, first_height: u32, blocks: &[Vec<u8>]) {
    let options = PipelineOptions::with_threads(THREADS);
    let segment = generated_segment(first_height, blocks);
    let retention = UndoRetention::Discard;
    let report = if connects_together {
        validate_in_pipeline(set, &segment, &MarkerVerifier, options, retention)
    } else {
        let mut one_by_one = OneByOne(&mut set.state);
        validate_in_pipeline(
            &mut one_by_one,
            &segment,
            &MarkerVerifier,
            options,
            retention,
        )
    };
    assert_eq!(report.unwrap().outcome.confirmed_block_count, blocks.len());
}

/// The state, which takes blocks one by one.
struct OneByOne<'state>(&'state mut PagedUtxoState);

impl OrderedSet for OneByOne<'_> {
    fn key_preparer(&self) -> Option<KeyPreparer> {
        OrderedSet::key_preparer(self.0)
    }

    fn connect_checked(&mut self, block: &mut CheckedBlock) -> Result<SpentCoins, ApplyError> {
        self.0.connect_checked(block)
    }

    fn disconnect_connected(&mut self, block: &ConnectedBlock) -> Result<(), ApplyError> {
        self.0.disconnect_connected(block)
    }
}

/// Blocks connected together are undone, then connected again: a reorganisation that comes back.
#[test]
fn inverse_blocks_undone_then_connected_again_leave_the_same_coins() {
    for seed in 0..SEEDS {
        let chain = generate_chain(seed, COINS, BLOCKS, &[]);
        let (_, expected_coins) = one_thread(&chain);
        let directory = StateDirectory::new(&format!("undone-{seed}"));
        let mut set = Watched::before(&directory, &chain, CHECKS[1]());
        let before = set.coins();

        let first = in_parts(&mut set, &chain, &mut SeededRandom::new(seed));
        undo(&mut set, &first);
        let undone = set.coins();
        let again = in_parts(&mut set, &chain, &mut SeededRandom::new(seed + 1));

        assert!(undone == before, "seed {seed}");
        assert_eq!(spent_and_refusal(&again), spent_and_refusal(&first));
        assert!(set.coins() == expected_coins, "seed {seed}");
    }
}

/// The state written after blocks connected together, then opened again, is that of the same blocks
/// connected one by one.
#[test]
fn derived_the_state_opened_again_is_that_of_blocks_connected_one_by_one() {
    let chain = generate_chain(41, COINS, BLOCKS, &[]);
    let last_height = chain.first_height + u32::try_from(BLOCKS).unwrap() - 1;
    let mut opened_again = Vec::new();
    for connects_together in [false, true] {
        let directory = StateDirectory::new(&format!("opened-again-{connects_together}"));
        let mut set = Watched::before(&directory, &chain, CHECKS[1]());
        validate_as(
            connects_together,
            &mut set,
            chain.first_height,
            &chain.blocks,
        );
        set.state
            .write_with(tip(last_height), CacheAfterWrite::Kept)
            .unwrap();
        drop(set);

        let state = PagedUtxoState::open(&directory.0).unwrap().unwrap();
        let mut coins = Vec::new();
        state
            .for_each_current_coin(&mut |outpoint, coin| coins.push((*outpoint, coin.clone())))
            .unwrap();
        opened_again.push((state.written_tip(), state.coin_count(), coins));
    }
    assert_eq!(opened_again[0], opened_again[1]);
}
