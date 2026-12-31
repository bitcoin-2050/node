//! The payments that the last run left, brought back while others ask about the mempool.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use bitcoin2050_primitives::{OutPoint, Transaction};

use super::payments_back::{LoopTurn, PaymentsBack, TURN_OF_THE_READERS};
use super::tests::identified_block_of;
use super::{MempoolRuntime, unix_now_seconds};
use crate::fee_estimation::MempoolLoadOutcome;
use crate::mempool::options::MempoolOptions;
use crate::mempool::persistence::{StoredMempool, StoredTransaction, write_mempool_file};
use crate::mempool::restoring::MempoolLoad;
use crate::mempool::service::RESTORED_AT_ONCE;
use crate::test_mempool::{FEE_SATS, TestChain, bytes_of, confirmed_outpoint, spending};

/// Twenty handfuls: whoever asks has nineteen turns between them.
const PAYMENT_COUNT: usize = 20 * RESTORED_AT_ONCE;
/// How many of these turns a reader that never stops asking gets at the very least: nearly all when it is given the time to wake
/// up, one or two by luck when it is not.
const FEWEST_TURNS: usize = 5;
/// What each payment spends: small enough for one coin of the chain to have paid them all.
const COIN_SATS: u64 = 20_000;

/// A `mempool.dat` of its own for a test, removed with it.
struct OwnFile(PathBuf);

impl OwnFile {
    fn holding(name: &str, transactions: &[Transaction]) -> OwnFile {
        let file_name = format!("payments-back-{name}-{}.dat", std::process::id());
        let path = crate::test_folders::own_folder().join(file_name);
        let stored = |transaction: &Transaction| StoredTransaction {
            transaction: Arc::new(transaction.clone()),
            raw_bytes: Arc::new(bytes_of(transaction)),
            entry_time_seconds: unix_now_seconds(),
            fee_delta_sats: 0,
        };
        let contents = StoredMempool {
            transactions: transactions.iter().map(stored).collect(),
            ..StoredMempool::default()
        };
        write_mempool_file(&contents, &path).unwrap();
        OwnFile(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for OwnFile {
    fn drop(&mut self) {
        std::fs::remove_file(&self.0).ok();
    }
}

impl MempoolRuntime {
    /// The turns of a loop that has nothing else to do, until they are all back; what became of them.
    pub(super) fn load_file(
        &mut self,
        path: &Path,
        chain: &TestChain,
    ) -> Result<MempoolLoad, MempoolLoadOutcome> {
        self.begin_payments_back(path, chain);
        self.note_turn(LoopTurn::Quiet);
        let shared = self.shared().clone();
        loop {
            let outcome = self.bring_some_back(&mut shared.write(), chain);
            if let Some(outcome) = outcome {
                let load = self.payments_back.as_ref().map(PaymentsBack::load);
                self.end_payments_back(outcome);
                return load
                    .filter(|_| outcome == MempoolLoadOutcome::Loaded)
                    .ok_or(outcome);
            }
            thread::sleep(TURN_OF_THE_READERS);
        }
    }
}

/// A chain that holds a coin for each of `count` payments, and the payments.
fn payments(count: usize) -> (TestChain, Vec<Transaction>) {
    let mut chain = TestChain::with_coins(1);
    let coins = spending(&[confirmed_outpoint(0)], &vec![COIN_SATS; count]);
    chain.confirm(&coins);
    let txid = coins.identifiers().txid;
    let mut payments = Vec::with_capacity(count);
    for index in 0..count {
        let coin = OutPoint {
            txid,
            output_index: u32::try_from(index).unwrap(),
        };
        payments.push(spending(&[coin], &[COIN_SATS - FEE_SATS]));
    }
    (chain, payments)
}

/// Whoever asks while they come back is answered in between, not after the last of them.
#[test]
fn passing_the_mempool_is_read_while_the_payments_come_back() {
    let (chain, payments) = payments(PAYMENT_COUNT);
    let file = OwnFile::holding("read", &payments);
    let mut runtime = MempoolRuntime::with_options(MempoolOptions::default());
    let shared = runtime.shared().clone();
    let is_over = AtomicBool::new(false);
    let counts_seen = || {
        let mut counts = Vec::new();
        while !is_over.load(Ordering::Acquire) {
            counts.push(shared.read().len());
        }
        counts
    };

    let (load, mut counts) = thread::scope(|scope| {
        let reader = scope.spawn(counts_seen);
        let load = runtime.load_file(file.path(), &chain);
        is_over.store(true, Ordering::Release);
        (load, reader.join().unwrap())
    });

    assert_eq!(
        load.unwrap().accepted,
        u64::try_from(PAYMENT_COUNT).unwrap()
    );
    counts.dedup();
    counts.retain(|count| (1..PAYMENT_COUNT).contains(count));
    assert!(counts.len() >= FEWEST_TURNS, "read on the way: {counts:?}");
}

/// A count that ends in the middle of a handful: the last payments are not left out.
#[test]
fn derived_every_payment_is_back_whatever_their_count() {
    let count = 2 * RESTORED_AT_ONCE + 1;
    let (chain, payments) = payments(count);
    let file = OwnFile::holding("count", &payments);
    let mut runtime = MempoolRuntime::with_options(MempoolOptions::default());

    let load = runtime.load_file(file.path(), &chain).unwrap();

    assert_eq!(load.accepted, u64::try_from(count).unwrap());
    let mempool = runtime.shared().read();
    for payment in &payments {
        assert!(mempool.contains_txid(&payment.identifiers().txid));
    }
}

/// A runtime whose payments, those of `file`, are read and none is back yet.
fn runtime_reading(file: &OwnFile, chain: &TestChain) -> MempoolRuntime {
    let mut runtime = MempoolRuntime::with_options(MempoolOptions::default());
    runtime.begin_payments_back(file.path(), chain);
    runtime.note_turn(LoopTurn::Quiet);
    while !runtime.payments_back.as_ref().unwrap().is_due() {
        thread::sleep(TURN_OF_THE_READERS);
    }
    runtime
}

/// One turn; whether they are all back.
fn turn(runtime: &mut MempoolRuntime, chain: &TestChain) -> bool {
    let shared = runtime.shared().clone();
    let outcome = runtime.bring_some_back(&mut shared.write(), chain);
    if let Some(outcome) = outcome {
        runtime.end_payments_back(outcome);
    }
    outcome.is_some()
}

fn turns_until_the_end(runtime: &mut MempoolRuntime, chain: &TestChain) {
    while !turn(runtime, chain) {}
}

/// The mempool says that it is loaded once the last one is there, and not before: until then nobody writes it over their file.
#[test]
fn breaking_one_turn_does_not_bring_them_all_back() {
    let (chain, payments) = payments(PAYMENT_COUNT);
    let file = OwnFile::holding("turn", &payments);
    let mut runtime = runtime_reading(&file, &chain);

    assert!(!turn(&mut runtime, &chain));

    let count = runtime.shared().read().len();
    assert!((1..PAYMENT_COUNT).contains(&count), "{count}");
    assert!(runtime.shared().is_last_run_awaited());
    turns_until_the_end(&mut runtime, &chain);
    assert_eq!(runtime.shared().read().len(), PAYMENT_COUNT);
    assert!(!runtime.shared().is_last_run_awaited());
}

/// A block connected in the middle takes its payments with it, those that are back and those that are still to come.
#[test]
fn derived_a_block_that_comes_in_the_middle_takes_its_payments() {
    let (mut chain, payments) = payments(PAYMENT_COUNT);
    let file = OwnFile::holding("block", &payments);
    let mut runtime = runtime_reading(&file, &chain);
    assert!(!turn(&mut runtime, &chain));

    let confirmed = [
        payments.first().unwrap().clone(),
        payments.last().unwrap().clone(),
    ];
    let block = identified_block_of(confirmed.to_vec());
    for payment in &confirmed {
        chain.confirm(payment);
    }
    runtime.block_connected(&block, 501).unwrap();
    turns_until_the_end(&mut runtime, &chain);

    let mempool = runtime.shared().read();
    assert_eq!(mempool.len(), PAYMENT_COUNT - confirmed.len());
    for payment in &confirmed {
        assert!(!mempool.contains_txid(&payment.identifiers().txid));
    }
}

/// A file that does not read is nobody's payments: the node goes on without them.
#[test]
fn neutral_a_file_that_does_not_read_leaves_the_mempool_empty() {
    let (chain, payments) = payments(1);
    let file = OwnFile::holding("unread", &payments);
    std::fs::write(file.path(), b"no payment").unwrap();
    let mut runtime = MempoolRuntime::with_options(MempoolOptions::default());

    let outcome = runtime.load_file(file.path(), &chain);

    assert_eq!(outcome, Err(MempoolLoadOutcome::NotLoaded));
    assert!(runtime.shared().read().is_empty());
    assert!(!runtime.shared().is_last_run_awaited());
}

/// Those that a moment is enough for are there before the node answers anybody.
#[test]
fn passing_a_few_payments_are_all_back_before_the_loop() {
    let (chain, payments) = payments(3);
    let file = OwnFile::holding("few", &payments);
    let mut runtime = runtime_reading(&file, &chain);

    runtime.bring_first_payments_back(&chain);

    assert!(!runtime.is_bringing_payments_back());
    assert!(!runtime.shared().is_last_run_awaited());
    assert_eq!(runtime.shared().read().len(), payments.len());
}
