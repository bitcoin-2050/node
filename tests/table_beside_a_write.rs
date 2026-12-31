//! A table of shared scripts made while the state is being written: the blocks that spend the coins of that
//! write find the scripts those coins pay, and so do those of another branch once they are undone.

mod support;

use std::num::NonZeroUsize;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::script::{Builder, PushBytesBuf};
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, opcodes};
use bitcoin2050::coins_cache::CacheAfterWrite;
use bitcoin2050::paged_state::{PagedUtxoState, node_engine_options};
use bitcoin2050_consensus::ChainParameters;
use bitcoin2050_utxo_store::test_support::{FaultPlan, WriteStep};
use bitcoin2050_utxo_store::{Coin, PageStore, PageStoreOptions};
use bitcoin2050_validation::block_times::BlockTimes;
use bitcoin2050_validation::chain::{BlockBatch, ChainValidator};
use bitcoin2050_validation::{
    PipelineOptions, ScriptVerifier, UndoRecord, UndoRetention, disconnect_blocks,
};
use support::{CoinEntry, CoinbaseClaim, RegtestChain, TestDirectory, expected_coins, spend};

const VALIDATING_THREADS: NonZeroUsize = NonZeroUsize::new(2).unwrap();
const PATIENCE: Duration = Duration::from_mins(1);
const POLL: Duration = Duration::from_millis(5);
/// Enough mature coinbases for the blocks after them.
const EMPTY_BLOCKS: u32 = 110;
/// The scripts that many coins pay: each asks for a word of its own.
const LOCK_COUNT: u8 = 12;
const WORD_BYTES: usize = 20;
const LOCKED_SATS: u64 = 1_000;
/// The list of deletions that the held write starts: each write has one, and there are three before it.
const LIST_OF_THE_HELD_WRITE: u32 = 4;

/// An output that whoever gives the word of `lock` can spend, and nobody else.
fn locked_with(lock: u8) -> TxOut {
    TxOut {
        value: Amount::from_sat(LOCKED_SATS),
        script_pubkey: Builder::new()
            .push_slice([lock; WORD_BYTES])
            .push_opcode(opcodes::all::OP_EQUAL)
            .into_script(),
    }
}

/// A transaction that pays each lock as many times as `payments_of` says, from the coinbase of the block at
/// `height`.
fn paying_locks(
    chain: &RegtestChain,
    height: u32,
    payments_of: impl Fn(u8) -> usize,
) -> Transaction {
    let mut outputs = Vec::new();
    for lock in 0..LOCK_COUNT {
        outputs.extend(vec![locked_with(lock); payments_of(lock)]);
    }
    spend(&[chain.coinbase_outpoint(height)], outputs)
}

/// A transaction that opens every output of `paid`, each with its word.
fn opening_every_lock(paid: &Transaction, output: TxOut) -> Transaction {
    let txid = paid.compute_txid();
    let mut spent = Vec::new();
    for vout in 0..u32::try_from(paid.output.len()).unwrap() {
        spent.push(OutPoint { txid, vout });
    }
    let mut opening = spend(&spent, vec![output]);
    for (input, locked) in opening.input.iter_mut().zip(&paid.output) {
        let word = locked.script_pubkey.as_bytes()[1..=WORD_BYTES].to_vec();
        input.script_sig = push_of(word);
    }
    opening
}

fn push_of(word: Vec<u8>) -> ScriptBuf {
    let pushed = PushBytesBuf::try_from(word).unwrap();
    Builder::new().push_slice(pushed).into_script()
}

/// A chain whose last blocks pay the locks, then open them.
struct LockedChain {
    chain: RegtestChain,
    /// The transaction whose coins the held write holds.
    paid: Transaction,
}

impl LockedChain {
    /// After the empty blocks, one block for each write, then the one that opens the locks.
    fn mined() -> LockedChain {
        let mut chain = RegtestChain::new();
        chain.mine_empty_blocks(EMPTY_BLOCKS);
        // The first table has the last lock first.
        let first = paying_locks(&chain, 1, |lock| 10 + 3 * usize::from(lock));
        chain.mine(vec![first], CoinbaseClaim::Subsidy);
        let second = paying_locks(&chain, 2, |_| 1);
        chain.mine(vec![second], CoinbaseClaim::Subsidy);
        // The second one has it last.
        let third = paying_locks(&chain, 3, |lock| 5 * usize::from(LOCK_COUNT - lock));
        chain.mine(vec![third], CoinbaseClaim::Subsidy);
        let paid = paying_locks(&chain, 4, |_| 2);
        chain.mine(vec![paid.clone()], CoinbaseClaim::Subsidy);
        let opening = opening_every_lock(&paid, locked_with(0));
        chain.mine(vec![opening], CoinbaseClaim::Subsidy);
        LockedChain { chain, paid }
    }

    /// The height of the block that the held write ends with.
    fn paid_height(&self) -> u32 {
        self.chain.tip_height() - 1
    }

    /// Another branch, that opens the same locks two blocks later and to another lock.
    fn other_branch(&self) -> RegtestChain {
        let shared = usize::try_from(self.paid_height()).unwrap() + 1;
        let mut other = self.chain.first_blocks(shared);
        other.mine_empty_blocks(1);
        let opening = opening_every_lock(&self.paid, locked_with(LOCK_COUNT - 1));
        other.mine(vec![opening], CoinbaseClaim::Subsidy);
        other
    }
}

/// The coins of `state`, on the disk and in memory, as [`expected_coins`] gives them.
fn coins_of(state: &PagedUtxoState) -> Vec<CoinEntry> {
    let mut coins = Vec::new();
    let mut add = |outpoint: &bitcoin2050_utxo_store::OutPoint, coin: &Coin| {
        let place = (outpoint.txid, outpoint.output_index);
        let script = coin.script_pubkey.to_vec();
        coins.push((
            place,
            (coin.height, coin.is_coinbase, coin.amount_sats, script),
        ));
    };
    state.for_each_current_coin(&mut add).unwrap();
    coins.sort();
    coins
}

/// The validation of a chain over the state in `directory`, written and undone as the test asks.
struct ValidatedState<'verifier> {
    validator: ChainValidator<'verifier, PagedUtxoState>,
}

impl<'verifier> ValidatedState<'verifier> {
    /// The empty state of `chain` in `directory`, its writes held where `faults` says.
    fn empty(
        chain: &RegtestChain,
        directory: &Path,
        faults: FaultPlan,
        verifier: &'verifier ScriptVerifier,
    ) -> ValidatedState<'verifier> {
        drop(PagedUtxoState::create_empty(directory, chain.tip_at(0)).unwrap());
        let options = PageStoreOptions {
            faults,
            ..node_engine_options()
        };
        let (engine, _) = PageStore::open(directory, options).unwrap();
        let validator = ChainValidator::starting_at_genesis(
            PagedUtxoState::over(engine),
            &chain.block_bytes()[0],
            &ChainParameters::REGTEST,
            verifier,
            PipelineOptions::with_threads(VALIDATING_THREADS),
        );
        ValidatedState {
            validator: validator.unwrap(),
        }
    }

    /// Validates the blocks of `chain` from `first_height` to `last_height`.
    fn connect(
        &mut self,
        chain: &RegtestChain,
        first_height: u32,
        last_height: u32,
    ) -> Vec<UndoRecord> {
        let mut batch = BlockBatch::starting_at(first_height);
        for height in first_height..=last_height {
            let block = &chain.blocks[usize::try_from(height).unwrap()];
            batch.push(bitcoin::consensus::serialize(block)).unwrap();
        }
        self.validator
            .validate_batch(&batch.into(), UndoRetention::Keep)
            .unwrap()
    }

    fn state(&mut self) -> &mut PagedUtxoState {
        self.validator.set_mut()
    }

    /// Starts the write of the state after the block of `chain` at `height`, nothing kept in memory.
    fn start_write(&mut self, chain: &RegtestChain, height: u32) {
        let tip = chain.tip_at(height);
        let started = self
            .state()
            .start_write(tip, CacheAfterWrite::Emptied, None);
        started.unwrap();
    }

    /// Writes the state after the block at `height` until the table being made is in use.
    fn write_until_a_table_is_used(&mut self, chain: &RegtestChain, height: u32) {
        let start = Instant::now();
        while self.state().engine().script_table().is_empty() {
            assert!(start.elapsed() < PATIENCE, "no table is made");
            self.state().write_at(chain.tip_at(height)).unwrap();
            thread::sleep(POLL);
        }
    }

    /// The same validation, on the branch that `chain` is, from the block after `height`.
    fn on_another_branch(
        self,
        chain: &RegtestChain,
        height: u32,
        verifier: &'verifier ScriptVerifier,
    ) -> ValidatedState<'verifier> {
        let state = self.validator.finish().unwrap().set;
        let blocks = &chain.blocks[..=usize::try_from(height).unwrap()];
        let times = blocks.iter().map(|block| block.header.time).collect();
        ValidatedState {
            validator: ChainValidator::resuming(
                state,
                BlockTimes::new(0, times),
                ChainParameters::REGTEST.network(),
                verifier,
                PipelineOptions::with_threads(VALIDATING_THREADS),
            ),
        }
    }
}

/// Waits until the write has come to where `hold` stops it.
fn wait_until_it_holds(hold: &FaultPlan) {
    let start = Instant::now();
    while !hold.is_holding() {
        assert!(start.elapsed() < PATIENCE, "the write is never held");
        thread::sleep(POLL);
    }
}

/// How long a table of these few coins takes, many times over, on a machine that does little else.
const TIME_FOR_A_TABLE: Duration = Duration::from_millis(500);

/// The state after the coins of `locked` were paid: their write was started with one table, and ended with
/// another. A busy machine may not have made the second one in time: it is given twice as long, in another
/// folder of `directory`, until it has.
fn state_written_across_a_table<'verifier>(
    locked: &LockedChain,
    directory: &Path,
    verifier: &'verifier ScriptVerifier,
) -> ValidatedState<'verifier> {
    let mut time_for_a_table = TIME_FOR_A_TABLE;
    while time_for_a_table < PATIENCE {
        let folder = directory.join(format!("chainstate-{}", time_for_a_table.as_millis()));
        let written = state_written_with(locked, &folder, verifier, time_for_a_table);
        if let Some(validated) = written {
            return validated;
        }
        time_for_a_table *= 2;
    }
    panic!("no table is made during the write");
}

/// The same, or nothing when the second table was not made in `time_for_a_table`.
fn state_written_with<'verifier>(
    locked: &LockedChain,
    directory: &Path,
    verifier: &'verifier ScriptVerifier,
    time_for_a_table: Duration,
) -> Option<ValidatedState<'verifier>> {
    let hold = FaultPlan::hold_before(WriteStep::DeletionListWrite, LIST_OF_THE_HELD_WRITE);
    let chain = &locked.chain;
    let mut validated = ValidatedState::empty(chain, directory, hold.clone(), verifier);
    let paid_height = locked.paid_height();
    let [first, second, third] = [3, 2, 1].map(|blocks_before| paid_height - blocks_before);
    validated.connect(chain, 1, first);
    validated.state().write_at(chain.tip_at(first)).unwrap();
    validated.connect(chain, second, second);
    validated.state().renew_table_after_the_next_write();
    validated.write_until_a_table_is_used(chain, second);
    let first_table = validated.state().engine().script_table().encode();

    validated.connect(chain, third, third);
    validated.state().renew_table_after_the_next_write();
    validated.start_write(chain, third);
    validated.connect(chain, paid_height, paid_height);
    // Ends the write before, which starts the second table, then starts its own with the first.
    validated.start_write(chain, paid_height);
    wait_until_it_holds(&hold);
    thread::sleep(time_for_a_table);
    hold.release();
    validated.state().finish_write().unwrap();

    let second_table = validated.state().engine().script_table();
    (second_table.encode() != first_table).then_some(validated)
}

/// Coins written across a table are opened with their own words, then the block that opened them is undone,
/// and another branch opens them again: valid blocks are never refused, and the set is the branch's.
#[test]
fn inverse_a_reorganisation_over_coins_written_across_a_table_ends_on_the_right_set() {
    let locked = LockedChain::mined();
    let directory = TestDirectory::new("table-across-a-write");
    let verifier = ScriptVerifier::new();
    let mut validated = state_written_across_a_table(&locked, &directory.path, &verifier);
    let (chain, paid_height) = (&locked.chain, locked.paid_height());

    let undo_records = validated.connect(chain, paid_height + 1, chain.tip_height());

    assert_eq!(coins_of(validated.state()), expected_coins(&chain.blocks));
    disconnect_blocks(validated.state(), &undo_records).unwrap();
    let before = &chain.blocks[..=usize::try_from(paid_height).unwrap()];
    assert_eq!(coins_of(validated.state()), expected_coins(before));
    let other = locked.other_branch();
    let mut on_the_other = validated.on_another_branch(&other, paid_height, &verifier);
    on_the_other.connect(&other, paid_height + 1, other.tip_height());
    assert_eq!(
        coins_of(on_the_other.state()),
        expected_coins(&other.blocks)
    );
}
