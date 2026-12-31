//! A wallet that a call holds for long: the chain goes on, whoever else listens to it hears of each block at once, and the
//! wallet learns afterwards what it missed.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "../src/test_folders.rs"]
mod test_folders;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use bitcoin2050::chain::ChainName;
use bitcoin2050::clock::Instant;
use bitcoin2050::services::chain_view::PublishedChain;
use bitcoin2050::services::event_queue::{EventQueue, MAX_PENDING_CALLBACKS, OwnedBlockEvent};
use bitcoin2050::services::notifications::{BlockEvent, ChainNotifications, DownloadState};
use bitcoin2050::wallet::context::{CreateWalletRequest, LoadedWallet, WalletContext};
use bitcoin2050::wallet::model::CreateOptions;
use bitcoin2050::wallet::notifications::WalletNotifications;
use bitcoin2050::wallet::options::WalletOptions;
use bitcoin2050_primitives::{BlockView, Hash256, TransactionEncoding, Txid};

/// More events than the node lets wait before it waits for them.
const EVENT_COUNT: usize = 2 * MAX_PENDING_CALLBACKS;
/// Far more than a loaded machine needs to put a few events in a box.
const WITHIN: Duration = Duration::from_secs(10);

/// Another listener, told after the wallets.
#[derive(Default)]
struct Counter(AtomicUsize);

impl ChainNotifications for Counter {
    fn block_connected(&self, _block: &BlockEvent<'_>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn block_disconnected(&self, _block: &BlockEvent<'_>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn tip_updated(&self, _block: &BlockEvent<'_>, _state: DownloadState) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn transaction_added(&self, _txid: Txid, _bytes: &[u8], _mempool_sequence: u64) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn transaction_removed(&self, _txid: Txid, _mempool_sequence: u64) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn wallets_of(test_name: &str) -> (Arc<WalletContext>, Arc<LoadedWallet>) {
    let directory =
        test_folders::own_folder().join(format!("held-{}-{test_name}", std::process::id()));
    std::fs::remove_dir_all(&directory).ok();
    std::fs::create_dir_all(&directory).unwrap();
    let options = WalletOptions {
        keypool_size: 1,
        ..WalletOptions::default()
    };
    let wallets = WalletContext::new(ChainName::Regtest, &directory, None, options).unwrap();
    let request = CreateWalletRequest {
        name: "held",
        create: &CreateOptions::default(),
        passphrase: None,
        load_on_startup: None,
    };
    wallets.create_wallet(&request).unwrap();
    let wallet = wallets.wallet("held").unwrap();
    (Arc::new(wallets), wallet)
}

fn genesis_event() -> OwnedBlockEvent {
    let bytes = bitcoin::consensus::serialize(&bitcoin::blockdata::constants::genesis_block(
        bitcoin::Network::Regtest,
    ));
    let block = BlockView::decode_exact(&bytes)
        .unwrap()
        .to_identified_block();
    OwnedBlockEvent {
        block_hash: block.block().header.block_hash(),
        height: 0,
        block: Arc::new(block),
    }
}

/// One event of each kind that the node's loop gives, in turn.
fn give(queue: &EventQueue, number: usize) {
    let txid = Txid::from_hash(Hash256::from_bytes([7; 32]));
    let block = genesis_event();
    match number % 4 {
        0 => queue.block_connected(Arc::new(block)),
        1 => {
            let first = block.block.block().transactions.first().unwrap();
            let bytes = first.encode(TransactionEncoding::WithWitness);
            queue.transaction_added(txid, bytes, 1);
        }
        2 => queue.transaction_removed(txid, 2),
        _ => queue.block_disconnected(block),
    }
}

/// The loop gives more events than it lets wait, then asks whether it may go on, as before each block: it does at once, and the
/// other listener has heard them all.
#[test]
fn breaking_a_wallet_held_by_a_call_holds_neither_the_chain_nor_the_other_listeners() {
    let (wallets, wallet) = wallets_of("chain");
    let held = wallet.lock();
    let counter = Arc::new(Counter::default());
    let chain = PublishedChain::new(ChainName::Regtest, None);
    let notifications = WalletNotifications::new(wallets, chain);
    let queue = EventQueue::start(vec![Arc::new(notifications), Arc::clone(&counter) as _]);
    let queue = queue.unwrap();
    let (goes_on, went_on) = mpsc::channel();

    let started = Instant::now();
    let looping = std::thread::spawn(move || {
        for number in 0..EVENT_COUNT {
            give(&queue, number);
            queue.limit_pending();
        }
        queue.wait_until_delivered();
        goes_on.send(started.elapsed()).ok();
    });
    let waited = went_on.recv_timeout(WITHIN);

    drop(held);
    looping.join().unwrap();
    let waited = waited.expect("the loop waits for the wallet");
    assert_eq!(counter.0.load(Ordering::SeqCst), EVENT_COUNT);
    println!("{EVENT_COUNT} events given in {waited:?}, the wallet held");
}
