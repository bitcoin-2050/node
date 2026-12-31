//! The payments given to the mempool again, in front of a mempool that does not answer.

#[path = "../src/test_folders.rs"]
mod test_folders;

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin2050::chain::ChainName;
use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::clock::Instant;
use bitcoin2050::mempool::Mempool;
use bitcoin2050::mempool::options::MempoolOptions;
use bitcoin2050::mempool::service::{
    BroadcastOutcome, MempoolRequest, SharedMempool, mempool_channel,
};
use bitcoin2050::peer_pool::PeerEvent;
use bitcoin2050::services::chain_view::{ChainEntry, ChainPlace, PublishedChain};
use bitcoin2050::services::notifications::ChainNotifications;
use bitcoin2050::services::requests::LocalRequests;
use bitcoin2050::wallet::context::{CreateWalletRequest, WalletContext};
use bitcoin2050::wallet::descriptor::OutputType;
use bitcoin2050::wallet::model::commit::TransactionComments;
use bitcoin2050::wallet::model::transaction::TransactionState;
use bitcoin2050::wallet::model::{CreateOptions, LastBlock};
use bitcoin2050::wallet::notifications::WalletNotifications;
use bitcoin2050::wallet::options::WalletOptions;
use bitcoin2050::wallet::resubmission::{NextSubmission, WalletResubmitter};
use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionEncoding, TransactionInput,
    TransactionOutput, Txid, Witness,
};

const NOW_SECONDS: u32 = 1_800_000_100;
/// What the thread may wait for an answer of the mempool (`MEMPOOL_ANSWER_TIMEOUT`), which its
/// documentation gives as the most a stopping node waits.
const ONE_ANSWER: Duration = Duration::from_secs(10);
/// For the thread to look at the wallets (once a second) and for a busy machine.
const MARGIN: Duration = Duration::from_secs(5);
/// Long enough for a thread to reach the wait a test is about, on a loaded machine too.
const TIME_TO_REACH_A_WAIT: Duration = Duration::from_millis(500);
/// Past every wait of the code under test: what has not ended by then waits for ever, or for
/// whoever holds it.
const PAST_EVERY_WAIT: Duration = Duration::from_secs(30);

/// The regtest chain at its genesis block.
fn chain_at_genesis() -> PublishedChain {
    let genesis = ChainName::Regtest.p2p_network().genesis_header();
    let chain = PublishedChain::new(ChainName::Regtest, None);
    let entry = ChainEntry {
        block_hash: genesis.block_hash(),
        header: genesis,
        height: 0,
        chain_work: ChainWork::of_bits(genesis.bits),
        transaction_count: 1,
        block_position: None,
        undo_position: None,
        place: ChainPlace::Active,
    };
    chain.publish_all(&[entry], Vec::new());
    chain
}

/// The same chain, one block of today above: a node started at the tip, not one that catches up
/// from far behind.
fn chain_at_a_recent_tip() -> PublishedChain {
    let chain = chain_at_genesis();
    let genesis = chain.tip().unwrap();
    let mut header = genesis.header;
    let since_1970 = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    header.previous_block_hash = genesis.block_hash;
    header.time = u32::try_from(since_1970.as_secs()).unwrap();
    chain.push_active(ChainEntry {
        block_hash: header.block_hash(),
        header,
        height: 1,
        ..genesis
    });
    chain
}

/// Wallets with one payment each, in front of a mempool whose requests pile up unanswered.
struct SilentNode {
    resubmitter: WalletResubmitter,
    /// Held, never read but by the tests: the mempool is there, and says nothing.
    mempool_requests: Receiver<MempoolRequest>,
    requests: LocalRequests,
    events_sender: Sender<PeerEvent>,
    _events: Receiver<PeerEvent>,
}

impl SilentNode {
    fn with_wallets(test_name: &str, wallet_names: &[&str]) -> SilentNode {
        let node = SilentNode::just_started(test_name, wallet_names, chain_at_genesis());
        node.follow_the_chain();
        node
    }

    /// From now on the node follows the chain, and its loop takes requests.
    fn follow_the_chain(&self) {
        self.requests.attach(self.events_sender.clone());
    }

    /// The wallets loaded, the node not following the chain yet.
    fn just_started(test_name: &str, wallet_names: &[&str], chain: PublishedChain) -> SilentNode {
        let directory = test_folders::own_folder()
            .join(format!("resubmission-{}-{test_name}", std::process::id()));
        std::fs::remove_dir_all(&directory).ok();
        std::fs::create_dir_all(&directory).unwrap();
        let tip = chain.tip().unwrap();
        let options = WalletOptions {
            keypool_size: 3,
            ..WalletOptions::default()
        };
        let wallets = WalletContext::new(ChainName::Regtest, &directory, None, options).unwrap();
        let create = CreateOptions {
            tip: Some(LastBlock {
                block_hash: tip.block_hash,
                height: i32::try_from(tip.height).unwrap(),
            }),
            ..CreateOptions::default()
        };
        for (name, seed) in wallet_names.iter().zip(1_u8..) {
            wallets
                .create_wallet(&CreateWalletRequest {
                    name,
                    create: &create,
                    passphrase: None,
                    load_on_startup: None,
                })
                .unwrap();
            let loaded = wallets.wallet(name).unwrap();
            let mut wallet = loaded.lock();
            let script = wallet.new_receiving_script(OutputType::Bech32, "").unwrap();
            wallet
                .commit_transaction(
                    &payment(seed, script),
                    TransactionComments::default(),
                    NOW_SECONDS,
                )
                .unwrap();
        }
        let requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        let shared = SharedMempool::new(Mempool::new(MempoolOptions::default()));
        let (client, mempool_requests) = mempool_channel(shared);
        SilentNode {
            resubmitter: WalletResubmitter {
                wallets: Arc::new(wallets),
                chain,
                mempool: client.waking(requests.clone()),
            },
            mempool_requests,
            requests,
            events_sender,
            _events: events,
        }
    }
}

/// What a balance asked for now would rest on: the first answer prepared as a call does, then
/// whether the wallet knows its payment is in the mempool.
fn first_answer(resubmitter: &WalletResubmitter, wallet_name: &'static str) -> JoinHandle<bool> {
    let resubmitter = resubmitter.clone();
    std::thread::spawn(move || {
        let loaded = resubmitter.wallets.wallet(wallet_name).unwrap();
        resubmitter.prepare_first_answer(&loaded);
        let wallet = loaded.lock();
        let mut payments = wallet.transactions().values();
        payments.all(|payment| payment.state == TransactionState::InMempool)
    })
}

/// The time `unloadwallet` takes, or `None` if it has not answered by `longest_wait`.
fn time_to_unload(
    resubmitter: &WalletResubmitter,
    wallet_name: &'static str,
    longest_wait: Duration,
) -> Option<Duration> {
    let wallets = Arc::clone(&resubmitter.wallets);
    let (unloaded, unloading_end) = mpsc::channel();
    let started = Instant::now();
    std::thread::spawn(move || {
        let outcome = wallets.unload_wallet(wallet_name, None);
        unloaded.send(outcome).ok();
    });
    let outcome = unloading_end.recv_timeout(longest_wait).ok()?;
    assert_eq!(outcome, Ok(Vec::new()));
    Some(started.elapsed())
}

/// From now on the mempool takes every payment it is given.
fn take_every_payment(mempool_requests: Receiver<MempoolRequest>) {
    std::thread::spawn(move || {
        while let Ok(request) = mempool_requests.recv() {
            accept(request);
        }
    });
}

/// The mempool takes the payment that `request` gives it.
fn accept(request: MempoolRequest) {
    if let MempoolRequest::Broadcast {
        transaction, reply, ..
    } = request
    {
        let txid = transaction.transaction.txid();
        let wtxid = transaction.transaction.wtxid();
        reply
            .send(Ok(BroadcastOutcome::Accepted { txid, wtxid }))
            .ok();
    }
}

fn payment(seed: u8, script_pubkey: Vec<u8>) -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([seed; 32])),
                output_index: 0,
            },
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(50_000),
            script_pubkey: script_pubkey.into(),
        }],
        lock_time: 0,
    }
}

/// The time the thread takes to stop once a first payment waits for its answer.
fn time_to_stop(test_name: &str, wallet_names: &[&str]) -> Duration {
    let node = SilentNode::with_wallets(test_name, wallet_names);
    let running = node.resubmitter.clone().start().unwrap();
    // Held: dropped, its answer's channel would close, and the thread go on at once.
    let _unanswered = node.mempool_requests.recv_timeout(ONE_ANSWER).unwrap();
    let started = Instant::now();
    running.stop();
    started.elapsed()
}

/// The control: with one wallet, a stop waits for one answer at most.
#[test]
fn passing_a_stop_waits_for_the_one_answer_under_way() {
    let waited = time_to_stop("one-wallet", &["first"]);

    assert!(waited < ONE_ANSWER + MARGIN, "{waited:?}");
}

#[test]
fn breaking_a_stop_does_not_wait_for_an_answer_for_each_wallet() {
    let waited = time_to_stop("three-wallets", &["first", "second", "third"]);

    assert!(waited < ONE_ANSWER + MARGIN, "{waited:?} for three wallets");
}

/// `unloadwallet` returns once nothing holds the wallet any more: it can then be loaded, moved or
/// copied.
#[test]
fn breaking_a_wallet_unloaded_during_a_submission_can_be_loaded_again() {
    let node = SilentNode::with_wallets("unloaded", &["first"]);
    let running = node.resubmitter.clone().start().unwrap();
    // Held: dropped, its answer's channel would close, and the thread go on at once.
    let _unanswered = node.mempool_requests.recv_timeout(ONE_ANSWER).unwrap();
    let wallets = &node.resubmitter.wallets;

    wallets.unload_wallet("first", None).unwrap();
    let loaded_again = wallets.load_wallet("first", None, &|_wallet| Ok(()));

    running.stop();
    assert!(loaded_again.is_ok(), "{loaded_again:?}");
}

/// The control: a call made before the node follows the chain waits for it, and knows the mempool
/// when it answers.
#[test]
fn passing_the_first_answer_of_a_node_just_started_knows_the_mempool() {
    let node = SilentNode::just_started("first-answer", &["first"], chain_at_a_recent_tip());
    let answer = first_answer(&node.resubmitter, "first");
    std::thread::sleep(TIME_TO_REACH_A_WAIT);
    node.follow_the_chain();
    take_every_payment(node.mempool_requests);

    assert!(answer.join().unwrap());
}

/// Two calls at once on a node just started, as a program that asks for a balance and for the
/// payments: the would both wait (`-28`, then the wallet complete).
#[test]
fn breaking_the_second_of_two_first_answers_knows_the_mempool_too() {
    let node = SilentNode::just_started("two-answers", &["first"], chain_at_a_recent_tip());
    let first = first_answer(&node.resubmitter, "first");
    std::thread::sleep(TIME_TO_REACH_A_WAIT);
    let second = first_answer(&node.resubmitter, "first");
    std::thread::sleep(TIME_TO_REACH_A_WAIT);
    node.follow_the_chain();
    take_every_payment(node.mempool_requests);

    assert!(first.join().unwrap(), "the first answer");
    assert!(second.join().unwrap(), "the second answer");
}

/// The thread's own submission under way when a call comes: the call makes its own, and neither
/// spoils the other.
#[test]
fn inverse_a_first_answer_during_the_threads_submission_knows_the_mempool() {
    let node = SilentNode::with_wallets("thread-and-call", &["first"]);
    let running = node.resubmitter.clone().start().unwrap();
    let unanswered = node.mempool_requests.recv_timeout(ONE_ANSWER).unwrap();
    let answer = first_answer(&node.resubmitter, "first");
    std::thread::sleep(TIME_TO_REACH_A_WAIT);
    take_every_payment(node.mempool_requests);
    drop(unanswered);

    let knows_the_mempool = answer.join().unwrap();

    running.stop();
    assert!(knows_the_mempool);
}

/// The wallet's blocks are read again while a submission is under way: what that one knew is not enough, and the next look starts over. Taken for done, the
/// payments to it that wait would be told of a block later only.
#[test]
fn breaking_a_submission_under_way_does_not_hide_that_the_blocks_were_read_again() {
    let node = SilentNode::with_wallets("read-again", &["first"]);
    let loaded = node.resubmitter.wallets.wallet("first").unwrap();
    let resubmitter = node.resubmitter.clone();
    let look = std::thread::spawn(move || resubmitter.submit_what_is_due(Instant::now()));
    let asked = node.mempool_requests.recv_timeout(ONE_ANSWER).unwrap();

    loaded.note_blocks_read_again();
    accept(asked);
    look.join().unwrap();

    assert_eq!(loaded.next_submission(), NextSubmission::AfterLoading(None));
}

/// A mempool too busy to answer the first try within ten seconds (blocks to connect): the next call
/// tries again.
#[test]
fn breaking_an_answer_after_a_first_try_that_failed_knows_the_mempool() {
    let node = SilentNode::with_wallets("failed-try", &["first"]);
    node.resubmitter.submit_what_is_due(Instant::now());
    let unanswered = node.mempool_requests.try_recv().unwrap();
    take_every_payment(node.mempool_requests);

    let knows_the_mempool = first_answer(&node.resubmitter, "first").join().unwrap();

    drop(unanswered);
    assert!(knows_the_mempool);
}

/// The control: a wallet nobody holds is unloaded at once.
#[test]
fn passing_a_wallet_nobody_holds_is_unloaded_at_once() {
    let node = SilentNode::with_wallets("not-held", &["first", "second"]);

    let waited = time_to_unload(&node.resubmitter, "second", PAST_EVERY_WAIT);

    assert!(waited.is_some_and(|waited| waited < MARGIN), "{waited:?}");
}

/// A call that waits for the node to follow the chain lets the wallet go when it is unloaded, as a
/// submission does.
#[test]
fn breaking_a_wallet_unloaded_during_its_first_answer_is_let_go() {
    let node = SilentNode::just_started("first-unload", &["first"], chain_at_a_recent_tip());
    let _answer = first_answer(&node.resubmitter, "first");
    std::thread::sleep(TIME_TO_REACH_A_WAIT);

    let waited = time_to_unload(&node.resubmitter, "first", PAST_EVERY_WAIT);

    assert!(waited.is_some_and(|waited| waited < MARGIN), "{waited:?}");
}

/// The thread waits for the answer to one wallet's payment: it holds the others too (`wallets()`
/// clones every handle), and only looks whether the first is being unloaded.
#[test]
fn breaking_unloading_a_wallet_does_not_wait_for_another_ones_submission() {
    let node = SilentNode::with_wallets("other-submission", &["first", "second"]);
    let running = node.resubmitter.clone().start().unwrap();
    let _unanswered = node.mempool_requests.recv_timeout(ONE_ANSWER).unwrap();

    let waited = time_to_unload(&node.resubmitter, "second", PAST_EVERY_WAIT);

    running.stop();
    assert!(waited.is_some_and(|waited| waited < MARGIN), "{waited:?}");
}

/// One wallet's lock held for long, as a wallet that catches up on months of blocks holds its own
/// (`caught_up`, `block_until_synced`).
#[test]
fn breaking_unloading_a_wallet_does_not_wait_for_another_that_catches_up() {
    let node = SilentNode::with_wallets("other-catch-up", &["first", "second"]);
    let first = node.resubmitter.wallets.wallet("first").unwrap();
    let catching_up = first.lock();
    let running = node.resubmitter.clone().start().unwrap();
    std::thread::sleep(2 * TIME_TO_REACH_A_WAIT + MARGIN);

    let waited = time_to_unload(&node.resubmitter, "second", PAST_EVERY_WAIT);

    drop(catching_up);
    drop(first);
    running.stop();
    assert!(waited.is_some_and(|waited| waited < MARGIN), "{waited:?}");
}

/// The same wait on the other surface: the thread that tells the wallets of the node's events holds
/// them all while it waits for one.
#[test]
fn inverse_unloading_a_wallet_does_not_wait_for_an_event_another_one_holds_up() {
    let node = SilentNode::with_wallets("other-event", &["first", "second"]);
    let first = node.resubmitter.wallets.wallet("first").unwrap();
    let catching_up = first.lock();
    let wallets = Arc::clone(&node.resubmitter.wallets);
    let notifications = WalletNotifications::new(wallets, node.resubmitter.chain.clone());
    let unknown = Txid::from_hash(Hash256::from_bytes([9; 32]));
    let telling = std::thread::spawn(move || notifications.transaction_removed(unknown, 1));
    std::thread::sleep(TIME_TO_REACH_A_WAIT);

    let waited = time_to_unload(&node.resubmitter, "second", PAST_EVERY_WAIT);

    drop(catching_up);
    telling.join().unwrap();
    assert!(waited.is_some_and(|waited| waited < MARGIN), "{waited:?}");
}

/// What the node tells the wallets while one of them waits for the mempool's answer.
#[derive(Debug, Clone, Copy)]
enum ToldMeanwhile {
    PaymentTaken,
    PaymentGone,
    /// A payment of someone else leaves the mempool.
    StrangerGone,
}

/// Where the wallet says its payment is once the mempool has answered that it took it: told of `told_before` before the
/// payment is given to the mempool, and of `told_meanwhile` before the answer.
fn state_after_an_answer(
    test_name: &str,
    told_before: &[ToldMeanwhile],
    told_meanwhile: &[ToldMeanwhile],
) -> TransactionState {
    let node = SilentNode::with_wallets(test_name, &["first"]);
    let wallets = Arc::clone(&node.resubmitter.wallets);
    let kept = {
        let loaded = wallets.wallet("first").unwrap();
        let wallet = loaded.lock();
        let payment = wallet.transactions().values().next().unwrap();
        payment.transaction.clone()
    };
    let notifications =
        WalletNotifications::new(Arc::clone(&wallets), node.resubmitter.chain.clone());
    let tell = |event: ToldMeanwhile| match event {
        ToldMeanwhile::PaymentTaken => {
            let raw_bytes = kept.encode(TransactionEncoding::WithWitness);
            notifications.transaction_added(kept.txid(), &raw_bytes, 1);
        }
        ToldMeanwhile::PaymentGone => notifications.transaction_removed(kept.txid(), 2),
        ToldMeanwhile::StrangerGone => {
            let stranger = payment(9, vec![0x51]);
            notifications.transaction_removed(stranger.txid(), 2);
        }
    };
    told_before.iter().copied().for_each(tell);
    let resubmitter = node.resubmitter.clone();
    let submitting = std::thread::spawn(move || resubmitter.submit_what_is_due(Instant::now()));
    let request = node.mempool_requests.recv_timeout(ONE_ANSWER).unwrap();
    let MempoolRequest::Broadcast { reply, .. } = request else {
        panic!("the wallet's payment is given to the mempool: {request:?}");
    };

    told_meanwhile.iter().copied().for_each(tell);
    let taken = BroadcastOutcome::Accepted {
        txid: kept.txid(),
        wtxid: kept.wtxid(),
    };
    reply.send(Ok(taken)).unwrap();
    submitting.join().unwrap();

    let loaded = wallets.wallet("first").unwrap();
    let wallet = loaded.lock();
    wallet.transactions()[&kept.txid()].state
}

const INACTIVE: TransactionState = TransactionState::Inactive {
    is_abandoned: false,
};

#[test]
fn passing_a_payment_that_the_mempool_took_is_there() {
    let state = state_after_an_answer("taken", &[], &[ToldMeanwhile::PaymentTaken]);

    assert_eq!(state, TransactionState::InMempool);
}

/// A full mempool takes a payment, then lets it go for one that pays more, before the wallet has read the answer: nothing
/// tells it a second time that the payment is gone.
#[test]
fn breaking_a_payment_gone_before_its_answer_is_read_is_not_said_to_be_there() {
    let events = [ToldMeanwhile::PaymentTaken, ToldMeanwhile::PaymentGone];

    let state = state_after_an_answer("gone-before-the-answer", &[], &events);

    assert_eq!(state, INACTIVE);
}

#[test]
fn neutral_another_payment_gone_meanwhile_changes_nothing() {
    let events = [ToldMeanwhile::PaymentTaken, ToldMeanwhile::StrangerGone];

    let state = state_after_an_answer("stranger-gone", &[], &events);

    assert_eq!(state, TransactionState::InMempool);
}

/// The other way round: gone, then taken again.
#[test]
fn inverse_a_payment_taken_again_before_its_answer_is_read_is_there() {
    let events = [
        ToldMeanwhile::PaymentTaken,
        ToldMeanwhile::PaymentGone,
        ToldMeanwhile::PaymentTaken,
    ];

    let state = state_after_an_answer("taken-again", &[], &events);

    assert_eq!(state, TransactionState::InMempool);
}

/// It left the mempool once, before it was given again: that says nothing of this answer, which may come before the
/// mempool's own event.
#[test]
fn derived_a_payment_gone_earlier_is_there_once_taken_again() {
    let events = [ToldMeanwhile::PaymentTaken, ToldMeanwhile::PaymentGone];

    let state = state_after_an_answer("gone-earlier", &events, &[]);

    assert_eq!(state, TransactionState::InMempool);
}
