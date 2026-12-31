//! The payments written to their file while the node runs.

use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use bitcoin2050_primitives::Txid;

use super::{MempoolRuntime, unix_now_seconds};
use crate::clock::Instant;
use crate::mempool::accept::{AcceptArguments, AcceptContext};
use crate::mempool::arguments::MempoolFile;
use crate::mempool::options::MempoolOptions;
use crate::mempool::persistence::read_mempool_file;
use crate::test_mempool::{
    FEE_SATS, TEST_COIN_VALUE_SATS, TestChain, bytes_of, confirmed_outpoint, spending,
};

const PATIENCE: Duration = Duration::from_secs(20);
/// Long enough for a writing that should not be to be seen.
const A_WHILE: Duration = Duration::from_millis(200);

/// A directory of its own for a test, removed with it.
struct OwnDirectory(PathBuf);

impl OwnDirectory {
    fn new(name: &str) -> OwnDirectory {
        let path = crate::test_folders::own_folder()
            .join(format!("kept-file-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        OwnDirectory(path)
    }

    fn file(&self) -> PathBuf {
        self.0.join("mempool.dat")
    }
}

impl Drop for OwnDirectory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// A node whose payments are written as soon as they change, and its chain.
fn node() -> (MempoolRuntime, TestChain) {
    let runtime =
        MempoolRuntime::with_options(MempoolOptions::default()).written_every(Duration::ZERO);
    (runtime, TestChain::with_coins(4))
}

/// Gives the node a payment that spends coin `coin`; its txid.
fn pay(runtime: &MempoolRuntime, chain: &TestChain, coin: u8) -> Txid {
    let payment = spending(
        &[confirmed_outpoint(coin)],
        &[TEST_COIN_VALUE_SATS - FEE_SATS],
    );
    // Now, by the clock of the next run: it lets go of the payments that are too old.
    let now_seconds = unix_now_seconds();
    let context = AcceptContext { chain, now_seconds };
    let arguments = AcceptArguments::single(now_seconds);
    let bytes = bytes_of(&payment);
    let mut mempool = runtime.shared().write();
    mempool
        .accept_transaction(payment.clone(), bytes, context, &arguments)
        .unwrap();
    payment.identifiers().txid
}

/// The payments in the file, once it holds `count` of them.
fn wait_for(count: usize, runtime: &mut MempoolRuntime, path: &Path) -> Vec<Txid> {
    let give_up_at = Instant::now() + PATIENCE;
    loop {
        runtime.keep_file_when_due(path);
        let stored = read_mempool_file(path).unwrap().unwrap_or_default();
        if stored.transactions.len() == count {
            let written = stored.transactions.iter();
            return written
                .map(|payment| payment.transaction.identifiers().txid)
                .collect();
        }
        assert!(Instant::now() < give_up_at, "the file never holds {count}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// Whether nothing is written during [`A_WHILE`], though it is always time.
fn stays_unwritten(runtime: &mut MempoolRuntime, path: &Path) -> bool {
    let give_up_at = Instant::now() + A_WHILE;
    while Instant::now() < give_up_at {
        runtime.keep_file_when_due(path);
        thread::sleep(Duration::from_millis(5));
    }
    !path.exists()
}

/// Nothing is asked of the node before its end: it is killed.
#[test]
fn passing_a_node_that_is_killed_finds_its_payments_again() {
    let directory = OwnDirectory::new("killed");
    let (mut runtime, chain) = node();
    let first = pay(&runtime, &chain, 0);
    assert_eq!(wait_for(1, &mut runtime, &directory.file()), [first]);
    pay(&runtime, &chain, 1);
    wait_for(2, &mut runtime, &directory.file());
    drop(runtime);

    let (mut next_run, _chain) = node();
    let load = next_run.load_file(&directory.file(), &chain).unwrap();

    assert_eq!(load.accepted, 2);
}

#[test]
fn breaking_the_payments_of_the_last_run_are_not_written_over_before_they_are_back() {
    let directory = OwnDirectory::new("awaited");
    let (mut runtime, chain) = node();
    runtime.shared().await_last_run();
    pay(&runtime, &chain, 0);

    assert!(stays_unwritten(&mut runtime, &directory.file()));

    runtime.shared().settle_last_run();
    wait_for(1, &mut runtime, &directory.file());
}

#[test]
fn breaking_a_disk_that_refuses_the_file_stops_nothing_and_is_asked_again() {
    let directory = OwnDirectory::new("refused");
    let file = directory.0.join("missing").join("mempool.dat");
    let (mut runtime, chain) = node();
    pay(&runtime, &chain, 0);
    assert!(stays_unwritten(&mut runtime, &file));

    std::fs::create_dir(directory.0.join("missing")).unwrap();
    pay(&runtime, &chain, 1);

    wait_for(2, &mut runtime, &file);
}

#[test]
fn neutral_payments_that_have_not_changed_are_not_written_again() {
    let directory = OwnDirectory::new("unchanged");
    let (mut runtime, chain) = node();
    pay(&runtime, &chain, 0);
    wait_for(1, &mut runtime, &directory.file());

    std::fs::remove_file(directory.file()).unwrap();

    assert!(stays_unwritten(&mut runtime, &directory.file()));
}

#[test]
fn neutral_a_node_told_to_keep_no_file_writes_none() {
    let directory = OwnDirectory::new("unused");
    let (runtime, chain) = node();
    let mut runtime = runtime.keeping(MempoolFile::Unused);
    pay(&runtime, &chain, 0);

    assert!(stays_unwritten(&mut runtime, &directory.file()));
}

/// The node writes it by itself, somebody asks for it, and the node stops: all of them go through one name before the file takes its own.
#[test]
fn inverse_the_file_reads_back_whoever_writes_it_at_the_same_time() {
    const WRITERS: usize = 4;
    let directory = OwnDirectory::new("together");
    let (runtime, chain) = node();
    pay(&runtime, &chain, 0);
    let shared = runtime.shared().clone();
    let write = || {
        for _writing in 0..10 {
            shared.write_file(&directory.file()).unwrap();
            let stored = read_mempool_file(&directory.file()).unwrap().unwrap();
            assert_eq!(stored.transactions.len(), 1);
        }
    };

    thread::scope(|scope| {
        for _writer in 0..WRITERS {
            scope.spawn(write);
        }
    });
}
