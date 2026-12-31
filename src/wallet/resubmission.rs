//! The wallets' unconfirmed payments given to the mempool again: a payment sent just before a
//! crash, or refused by a mempool too full for its fee, would otherwise wait for its sender to
//! notice.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

use bitcoin2050_primitives::{Transaction, TransactionEncoding, Txid};

use super::chain_source::PublishedWalletChain;
use super::context::{LoadedWallet, WalletContext};
use super::log::{WalletLogCategory, log_wallet};
use super::model::Wallet;
use super::model::catch_up::CatchUpError;
use super::model::transaction::TransactionState;
use super::options::PaymentSending;
use super::unread_blocks::UnreadBlocksReader;
use crate::clock::Instant;
use crate::mempool::MempoolFault;
use crate::mempool::package::PackageTransaction;
use crate::mempool::service::{
    Announcement, BroadcastOutcome, MempoolClient, PendingSubmission, ServiceError,
};
use crate::random::NodeRandom;
use crate::services::chain_view::PublishedChain;

/// How often the thread looks whether a wallet has something to submit.
const LOOK_INTERVAL: Duration = Duration::from_secs(1);
/// The least time between two announcements (12 h).
const LEAST_RESEND_DELAY: Duration = Duration::from_hours(12);
/// And the random time added to it, at most (24 h).
const RANDOM_RESEND_SECONDS: u64 = 24 * 60 * 60;
/// A payment is announced again only when received this long before the last block, in seconds
/// (`ResubmitWalletTransactions`: 5 minutes).
const LEAST_AGE_AT_LAST_BLOCK_SECONDS: i64 = 5 * 60;
/// How long the mempool may take to answer, checking scripts included.
const MEMPOOL_ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
/// How often a wait for the mempool looks whether the node stops or the wallet is being unloaded:
/// neither waits for more than this.
const LEAVING_LOOK_INTERVAL: Duration = Duration::from_millis(50);
/// How long the calls that need a wallet's balance wait for a node just started to follow the
/// chain, from the first of them.
const FIRST_CALL_WAIT: Duration = Duration::from_secs(10);
/// How long to wait after a submission that could not be made.
const RETRY_DELAY: Duration = Duration::from_secs(60);

/// When a loaded wallet next submits its payments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextSubmission {
    /// It was just loaded: as soon as the node follows the chain and has the payments of its last run, and not before the time given when a first try
    /// failed.
    AfterLoading(Option<Instant>),
    /// They were submitted: announced again from this time on.
    Again(Instant),
}

/// Whether a wallet's payments could be submitted, whatever the mempool made of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Submission {
    Made,
    /// The wallet could not be brought to the chain, or the mempool did not answer.
    Failed,
}

/// The order to stop, given once.
#[derive(Debug, Clone, Default)]
struct StopOrder(Arc<AtomicBool>);

impl StopOrder {
    fn give(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn is_given(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Which unconfirmed payments are submitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentAge {
    /// Every one (`force`).
    Any,
    /// Those received more than five minutes before this time, the last block's.
    FiveMinutesBefore(i64),
}

impl Wallet {
    /// The wallet's unconfirmed payments (`ResubmitWalletTransactions`), in the order it received
    /// them, so that a payment comes after those it spends.
    #[must_use]
    pub fn unconfirmed_payments(&self, age: PaymentAge) -> Vec<Transaction> {
        let mut found: Vec<_> = self
            .transactions()
            .values()
            .filter(|payment| {
                let is_unconfirmed = match payment.state {
                    TransactionState::InMempool => true,
                    TransactionState::Inactive { is_abandoned } => {
                        !is_abandoned && self.may_enter_mempool(payment)
                    }
                    TransactionState::Confirmed { .. }
                    | TransactionState::BlockConflicted { .. } => false,
                };
                let is_old_enough = match age {
                    PaymentAge::Any => true,
                    PaymentAge::FiveMinutesBefore(block_time_seconds) => {
                        i64::from(payment.time_received)
                            <= block_time_seconds.saturating_sub(LEAST_AGE_AT_LAST_BLOCK_SECONDS)
                    }
                };
                is_unconfirmed && is_old_enough && !payment.is_coinbase()
            })
            .collect();
        found.sort_by_key(|payment| payment.order_position);
        found
            .into_iter()
            .map(|payment| payment.transaction.clone())
            .collect()
    }
}

/// The wallets, and what submitting their payments takes.
#[derive(Debug, Clone)]
pub struct WalletResubmitter {
    /// The node's wallets.
    pub wallets: Arc<WalletContext>,
    /// The chain it follows.
    pub chain: PublishedChain,
    pub mempool: MempoolClient,
}

/// The thread, stopped when this is dropped.
#[derive(Debug)]
pub struct RunningResubmitter {
    stop_order: StopOrder,
    /// Dropped to wake the thread between two looks.
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl WalletResubmitter {
    /// Starts the thread.
    ///
    /// # Errors
    ///
    /// The system's refusal of a thread.
    pub fn start(self) -> std::io::Result<RunningResubmitter> {
        let (stop, stopped) = mpsc::channel::<()>();
        let stop_order = StopOrder::default();
        let order_heard = stop_order.clone();
        let thread = std::thread::Builder::new()
            .name("wallet-resend".to_owned())
            .spawn(move || {
                let mut unread_blocks =
                    UnreadBlocksReader::new(Arc::clone(&self.wallets), self.chain.clone());
                while stopped.recv_timeout(self.time_to_the_next_look())
                    == Err(RecvTimeoutError::Timeout)
                {
                    unread_blocks.read(now_seconds());
                    self.submit_until_stopped(Instant::now(), &order_heard);
                }
            })?;
        Ok(RunningResubmitter {
            stop_order,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    /// The first look comes as soon as the node follows its chain and has the payments of its last run: the next block may be asked of it at once, and
    /// must hold the payments of its wallets.
    fn time_to_the_next_look(&self) -> Duration {
        let has_a_wallet_just_loaded = || {
            let mut wallets = self.wallets.wallets_in_turn();
            wallets.any(|loaded| loaded.next_submission() == NextSubmission::AfterLoading(None))
        };
        if self.is_soon_served() && has_a_wallet_just_loaded() {
            LEAVING_LOOK_INTERVAL
        } else {
            LOOK_INTERVAL
        }
    }

    /// Submits the payments of every wallet whose time has come.
    pub fn submit_what_is_due(&self, now: Instant) {
        self.submit_until_stopped(now, &StopOrder::default());
    }

    fn submit_until_stopped(&self, now: Instant, stop_order: &StopOrder) {
        if !self.mempool.is_served_with_the_last_run() {
            return;
        }
        let Some(tip) = self.chain.tip() else {
            return;
        };
        let is_catching_up = self.chain.is_catching_up(&tip);
        for loaded in self.wallets.wallets_in_turn() {
            if stop_order.is_given() {
                return;
            }
            // A call may hold it for long: it is for the next look, and the other wallets do not wait for that.
            if loaded.try_lock().is_none() {
                continue;
            }
            match loaded.next_submission() {
                NextSubmission::AfterLoading(not_before) => {
                    if not_before.is_none_or(|time| now >= time) {
                        self.submit_first(&loaded, now, stop_order);
                    }
                }
                NextSubmission::Again(time) => {
                    if now < time || is_catching_up {
                        continue;
                    }
                    let readings_again = loaded.readings_again();
                    let next = match self.announce_again(&loaded, stop_order) {
                        Submission::Made => NextSubmission::Again(now + random_resend_delay()),
                        Submission::Failed => NextSubmission::Again(now + RETRY_DELAY),
                    };
                    loaded.submit_next(readings_again, next);
                }
            }
        }
    }

    /// Before the first answer that needs `loaded`'s balance: its payments given to the mempool and
    /// the mempool made known to it, if the thread did not do so yet.
    pub fn prepare_first_answer(&self, loaded: &LoadedWallet) {
        if matches!(loaded.next_submission(), NextSubmission::Again(_)) {
            return;
        }
        if self.is_soon_served() {
            let wait_ends = loaded.first_answer_wait_ends(FIRST_CALL_WAIT);
            let waits_on = || {
                !self.mempool.is_served_with_the_last_run()
                    && !loaded.is_unloading()
                    && Instant::now() < wait_ends
            };
            while waits_on() {
                std::thread::sleep(LEAVING_LOOK_INTERVAL);
            }
        }
        if self.mempool.is_served_with_the_last_run() && !loaded.is_unloading() {
            self.submit_first(loaded, Instant::now(), &StopOrder::default());
        }
    }

    /// Whether the node, its chain at the tip, is about to follow it.
    fn is_soon_served(&self) -> bool {
        let tip = self.chain.tip();
        tip.is_some_and(|tip| !self.chain.is_catching_up(&tip))
    }

    /// The submission a wallet makes once loaded, and when the next one comes.
    fn submit_first(&self, loaded: &LoadedWallet, now: Instant, stop_order: &StopOrder) {
        let readings_again = loaded.readings_again();
        let next = match self.submit_after_loading(loaded, stop_order) {
            Submission::Made => NextSubmission::Again(now + random_resend_delay()),
            Submission::Failed => NextSubmission::AfterLoading(Some(now + RETRY_DELAY)),
        };
        loaded.submit_next(readings_again, next);
    }

    /// `loaded`, brought to the active chain, or `None`, logged, when it cannot be.
    fn caught_up<'loaded>(
        &self,
        loaded: &'loaded LoadedWallet,
    ) -> Option<MutexGuard<'loaded, Wallet>> {
        let chain = PublishedWalletChain::read_by(loaded, &self.chain);
        match loaded.catch_up(&chain, now_seconds()) {
            Ok(wallet) => Some(wallet),
            Err(CatchUpError::Abandoned) => None,
            Err(error) => {
                log(
                    loaded,
                    &format!("error: catching up before submitting: {error}"),
                );
                None
            }
        }
    }

    /// The mempool is read first: it may have a payment in the place of another that this wallet, put back from an older copy, still has. That one would
    /// push it out again if it paid more, and pay somebody that its owner chose to pay no more.
    fn submit_after_loading(&self, loaded: &LoadedWallet, stop_order: &StopOrder) -> Submission {
        if self.caught_up(loaded).is_none() {
            return Submission::Failed;
        }
        self.learn_mempool(loaded);
        let payments = loaded.lock().unconfirmed_payments(PaymentAge::Any);
        self.submit(loaded, payments, Announcement::ToNobody, stop_order)
    }

    /// The part of one wallet in a round of resubmission.
    fn announce_again(&self, loaded: &LoadedWallet, stop_order: &StopOrder) -> Submission {
        let time_before = self.last_block_time(&loaded.lock());
        let payments = {
            let Some(wallet) = self.caught_up(loaded) else {
                return Submission::Failed;
            };
            // The node notes its clock at each change of the tip: it never goes back when a block
            // leaves the chain, though the block before it is older.
            let last_change_time = time_before.max(self.last_block_time(&wallet));
            let Some(last_block_time) = last_change_time else {
                return Submission::Failed;
            };
            wallet.unconfirmed_payments(PaymentAge::FiveMinutesBefore(last_block_time))
        };
        self.submit(loaded, payments, Announcement::ToEveryPeer, stop_order)
    }

    /// The time of `wallet`'s last block, on the active chain or off it; `None` when the node does
    /// not know the block.
    fn last_block_time(&self, wallet: &Wallet) -> Option<i64> {
        let last_block = wallet.last_block()?;
        let entry = self.chain.entry_of(&last_block.block_hash)?;
        Some(i64::from(entry.header.time))
    }

    /// Gives `payments` to the mempool in their order, and marks those it takes.
    fn submit(
        &self,
        loaded: &LoadedWallet,
        payments: Vec<Transaction>,
        announcement: Announcement,
        stop_order: &StopOrder,
    ) -> Submission {
        let options = loaded.lock().options().clone();
        if options.sending == PaymentSending::ByTheOwner {
            return Submission::Made;
        }
        let max_fee_sats = options.max_tx_fee_sats;
        let mut taken = PaymentsTaken::default();
        for transaction in payments {
            let txid = transaction.txid();
            let was_there = self.mempool.shared().read().contains_txid(&txid);
            let package = PackageTransaction {
                raw_bytes: transaction.encode(TransactionEncoding::WithWitness),
                transaction,
            };
            let exits_before = loaded.lock().mempool_exits_of(&txid);
            let answer = self
                .mempool
                .start_submission(package, Some(max_fee_sats), announcement)
                .and_then(|pending| {
                    wait_unless(&pending, || stop_order.is_given() || loaded.is_unloading())
                });
            match answer {
                Ok(Ok(BroadcastOutcome::Accepted { .. })) => {
                    taken.count(self.how_it_was_taken(&txid, was_there));
                    if let Err(error) = loaded.lock().note_accepted_since(&txid, exits_before) {
                        log(loaded, &format!("error: recording a payment: {error}"));
                    }
                }
                // The node ignores why a payment is refused here: it is tried again next time.
                Ok(
                    Ok(
                        BroadcastOutcome::AlreadyInUtxoSet
                        | BroadcastOutcome::MaxFeeExceeded
                        | BroadcastOutcome::Rejected(_),
                    )
                    | Err(_),
                ) => {}
                Err(ServiceError::NodeStopped | ServiceError::TimedOut) => {
                    return Submission::Failed;
                }
            }
        }
        taken.tell(loaded, announcement);
        Submission::Made
    }

    /// What became of the payment `txid`, just taken by the mempool, which had it before or not.
    fn how_it_was_taken(&self, txid: &Txid, was_there: bool) -> TakenPayment {
        if was_there {
            TakenPayment::AlreadyThere
        } else if self.mempool.shared().read().is_unbroadcast(txid) {
            TakenPayment::PutBackUnheard
        } else {
            TakenPayment::PutBack
        }
    }

    /// The wallet told of every transaction the mempool already holds, parents first.
    fn learn_mempool(&self, loaded: &LoadedWallet) {
        let mut held: Vec<_> = self.mempool.shared().read().entries().cloned().collect();
        held.sort_by_key(|entry| entry.entry_sequence);
        let now = now_seconds();
        for entry in held {
            let mut wallet = loaded.lock();
            // Asked with the wallet locked: what leaves the mempool after this is told to the wallet after this too.
            if !self.mempool.shared().read().contains_txid(&entry.txid) {
                continue;
            }
            if let Err(error) = wallet.transaction_added_to_mempool(&entry.transaction, now) {
                log(
                    loaded,
                    &format!("error: transactionAddedToMempool: {error}"),
                );
                return;
            }
        }
    }
}

impl RunningResubmitter {
    /// Stops the thread and waits for it.
    pub fn stop(mut self) {
        self.stop_order.give();
        self.stop.take();
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            crate::log_error!("The wallets' resubmission thread panicked");
        }
    }
}

/// What the mempool made of a payment that it takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TakenPayment {
    AlreadyThere,
    PutBack,
    /// No other node had asked for it.
    PutBackUnheard,
}

/// How many payments of a wallet the mempool took.
#[derive(Debug, Default)]
struct PaymentsTaken {
    submitted: u32,
    /// Those that it did not have any more, and that another node may have.
    put_back: u32,
    /// Those that it did not have any more, and that no other node had asked for.
    unheard: u32,
}

impl PaymentsTaken {
    fn count(&mut self, payment: TakenPayment) {
        self.submitted = self.submitted.saturating_add(1);
        let count = match payment {
            TakenPayment::AlreadyThere => return,
            TakenPayment::PutBack => &mut self.put_back,
            TakenPayment::PutBackUnheard => &mut self.unheard,
        };
        *count = count.saturating_add(1);
    }

    /// The owner reads what became of those put back only when they were announced to nobody.
    fn tell(&self, loaded: &LoadedWallet, announcement: Announcement) {
        if self.submitted > 0 {
            let count = self.submitted;
            log(
                loaded,
                &format!("ResubmitWalletTransactions: resubmit {count} unconfirmed transactions"),
            );
        }
        if announcement != Announcement::ToNobody {
            return;
        }
        if self.put_back > 0 {
            log(loaded, &told_to_nobody(self.put_back));
        }
        if self.unheard > 0 {
            log(loaded, &told_again_by_itself(self.unheard));
        }
    }
}

/// What the owner of a wallet reads of its payments that the mempool did not have any more, as after a cut: whether another node has them is not known here.
fn told_to_nobody(count: u32) -> String {
    format!(
        "Unconfirmed payments put back in the mempool, which did not have them any more: {count}. They wait for a block. The other nodes may have them or not, and are not told of them for now. To tell them, once the node has peers (getconnectioncount): sendrawtransaction with what getrawtransaction gives for each"
    )
}

/// The same of those that no other node had asked for when this one was cut: nobody knows them, and the node goes on telling of them.
fn told_again_by_itself(count: u32) -> String {
    format!(
        "Unconfirmed payments put back in the mempool, which no other node had asked for yet: {count}. The node tells its peers of them again within a quarter of an hour"
    )
}

/// The mempool's answer, unless `is_leaving` says to leave first: then as if it had not come in
/// time.
fn wait_unless(
    pending: &PendingSubmission,
    is_leaving: impl Fn() -> bool,
) -> Result<Result<BroadcastOutcome, MempoolFault>, ServiceError> {
    let longest_wait_ends = Instant::now() + MEMPOOL_ANSWER_TIMEOUT;
    loop {
        let answer = pending.wait(LEAVING_LOOK_INTERVAL);
        let goes_on = matches!(answer, Err(ServiceError::TimedOut))
            && Instant::now() < longest_wait_ends
            && !is_leaving();
        if !goes_on {
            return answer;
        }
    }
}

fn log(loaded: &LoadedWallet, message: &str) {
    log_wallet(WalletLogCategory::Default, loaded.name(), message);
}

/// The clock, in seconds since 1970, as the wallet's times.
fn now_seconds() -> u32 {
    u32::try_from(crate::rpc::methods::now_seconds()).unwrap_or(u32::MAX)
}

/// 12 to 36 hours, 12 when the system gives no randomness.
fn random_resend_delay() -> Duration {
    let added_seconds = NodeRandom::from_system()
        .map_or(0, |mut random| random.random_range(RANDOM_RESEND_SECONDS));
    LEAST_RESEND_DELAY + Duration::from_secs(added_seconds)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::mpsc::Receiver;

    use bitcoin2050_primitives::OutPoint;

    use super::*;
    use crate::mempool::Mempool;
    use crate::mempool::options::MempoolOptions;
    use crate::mempool::service::{MempoolRequest, SharedMempool, mempool_channel};
    use crate::peer_pool::PeerEvent;
    use crate::services::chain_view::PruneMode;
    use crate::services::chain_view::{ChainEntry, ChainPlace, OffChainStatus};
    use crate::services::requests::LocalRequests;
    use crate::wallet::model::catch_up::WalletChain;
    use crate::wallet::model::commit::TransactionComments;
    use crate::wallet::model::sync::{BlockDate, BlockFacts};
    use crate::wallet::model::test_support::{
        coinbase, foreign_script, payment, receiving_script, test_wallet,
    };
    use crate::wallet::model::{CreateOptions, LastBlock};
    use crate::wallet::options::WalletOptions;

    const NOW: u32 = 1_800_000_100;
    const WALLET_NAME: &str = "w";

    /// What the mempool was given, in order.
    type Submitted = Arc<Mutex<Vec<(Txid, Announcement)>>>;

    /// A node of one wallet, whose loop takes every transaction it is given.
    struct TestNode {
        resubmitter: WalletResubmitter,
        submitted: Submitted,
        requests: LocalRequests,
        /// Where the loop's wakes go: kept, or the follower would count as gone.
        events: Receiver<PeerEvent>,
        events_sender: Sender<PeerEvent>,
    }

    fn take_every_request(requests: &Receiver<MempoolRequest>, submitted: &Submitted) {
        while let Ok(request) = requests.recv() {
            let MempoolRequest::Broadcast {
                transaction,
                announcement,
                reply,
                ..
            } = request
            else {
                continue;
            };
            let txid = transaction.transaction.txid();
            let wtxid = transaction.transaction.wtxid();
            submitted.lock().unwrap().push((txid, announcement));
            reply
                .send(Ok(BroadcastOutcome::Accepted { txid, wtxid }))
                .unwrap();
        }
    }

    impl TestNode {
        fn new(name: &str) -> TestNode {
            let directory = crate::test_folders::own_folder()
                .join(format!("b2050-resubmit-{name}-{}", std::process::id()));
            std::fs::remove_dir_all(&directory).ok();
            std::fs::create_dir_all(&directory).unwrap();
            let chain = crate::rpc::context::RpcContext::for_tests().chain;
            let tip = chain.tip().unwrap();
            let options = WalletOptions {
                keypool_size: 3,
                ..WalletOptions::default()
            };
            let wallets = WalletContext::new(chain.chain(), &directory, None, options).unwrap();
            let create = CreateOptions {
                tip: Some(LastBlock {
                    block_hash: tip.block_hash,
                    height: i32::try_from(tip.height).unwrap(),
                }),
                ..CreateOptions::default()
            };
            wallets
                .create_wallet(&crate::wallet::context::CreateWalletRequest {
                    name: WALLET_NAME,
                    create: &create,
                    passphrase: None,
                    load_on_startup: None,
                })
                .unwrap();
            let requests = LocalRequests::new();
            let shared = SharedMempool::new(Mempool::new(MempoolOptions::default()));
            let (client, receiver) = mempool_channel(shared);
            let submitted = Submitted::default();
            let loop_submitted = Arc::clone(&submitted);
            std::thread::spawn(move || take_every_request(&receiver, &loop_submitted));
            let (events_sender, events) = mpsc::channel();
            TestNode {
                resubmitter: WalletResubmitter {
                    wallets: Arc::new(wallets),
                    chain,
                    mempool: client.waking(requests.clone()),
                },
                submitted,
                requests,
                events,
                events_sender,
            }
        }

        fn follow_the_chain(&self) {
            self.requests.attach(self.events_sender.clone());
        }

        fn wallet(&self) -> Arc<LoadedWallet> {
            self.resubmitter.wallets.wallet(WALLET_NAME).unwrap()
        }

        /// A payment the wallet keeps, inactive, as after a restart.
        fn keep_payment(&self) -> Transaction {
            self.keep_payment_from(&[])
        }

        /// The same, that spends `spent`.
        fn keep_payment_from(&self, spent: &[OutPoint]) -> Transaction {
            let loaded = self.wallet();
            let mut wallet = loaded.lock();
            let script = receiving_script(&mut wallet);
            let kept = payment(spent, &[(script, 40_000)]);
            wallet
                .commit_transaction(&kept, TransactionComments::default(), NOW)
                .unwrap();
            kept
        }

        fn submitted(&self) -> Vec<(Txid, Announcement)> {
            self.submitted.lock().unwrap().clone()
        }
    }

    fn coin_of_a_stranger() -> OutPoint {
        OutPoint {
            txid: payment(&[], &[(foreign_script(), 90_000)]).txid(),
            output_index: 0,
        }
    }

    #[test]
    fn passing_a_loaded_wallets_payment_goes_to_the_mempool_without_an_announcement() {
        let node = TestNode::new("loaded");
        let kept = node.keep_payment();
        node.follow_the_chain();

        node.resubmitter.submit_what_is_due(Instant::now());

        assert_eq!(
            node.submitted(),
            vec![(kept.txid(), Announcement::ToNobody)]
        );
        assert_eq!(
            node.wallet().lock().transactions()[&kept.txid()].state,
            TransactionState::InMempool
        );
        assert!(node.events.try_recv().is_ok(), "the loop was woken");
    }

    /// The thread has the other wallets to look at: it comes back to that one once it is free.
    #[test]
    fn neutral_a_wallet_that_a_call_holds_is_not_waited_for() {
        let node = TestNode::new("held");
        let kept = node.keep_payment();
        node.follow_the_chain();
        let loaded = node.wallet();
        let resubmitter = &node.resubmitter;
        let (tell, told) = mpsc::channel();

        let held = loaded.lock();
        let answer = std::thread::scope(|scope| {
            scope.spawn(move || {
                resubmitter.submit_what_is_due(Instant::now());
                tell.send(()).unwrap();
            });
            let answer = told.recv_timeout(Duration::from_secs(10));
            drop(held);
            answer
        });

        assert_eq!(answer, Ok(()), "the thread waited for the wallet");
        assert_eq!(node.submitted(), vec![]);
        resubmitter.submit_what_is_due(Instant::now());
        let submitted = (kept.txid(), Announcement::ToNobody);
        assert_eq!(node.submitted(), vec![submitted]);
    }

    #[test]
    fn breaking_a_payment_abandoned_confirmed_or_mined_is_not_submitted() {
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        let states = [
            TransactionState::Inactive { is_abandoned: true },
            TransactionState::Confirmed {
                block_hash: crate::genesis::genesis_block(crate::chain::ChainName::Regtest)
                    .header
                    .block_hash(),
                block_height: 0,
                position_in_block: 1,
            },
        ];
        for (amount_sats, state) in (10_000..).zip(states) {
            let kept = payment(&[], &[(script.clone(), amount_sats)]);
            wallet.sync_transaction(&kept, state, NOW).unwrap();
        }
        let mined = coinbase(1, &script, 50_000);
        let inactive = TransactionState::Inactive {
            is_abandoned: false,
        };
        wallet.sync_transaction(&mined, inactive, NOW).unwrap();

        assert_eq!(wallet.transactions().len(), 3);
        assert_eq!(wallet.unconfirmed_payments(PaymentAge::Any), Vec::new());
    }

    /// During the first sync, nobody may ask the wallets anything for hours.
    #[test]
    fn derived_the_thread_reads_the_blocks_of_the_wallets_while_the_node_downloads_the_chain() {
        let node = TestNode::new("first-sync");
        let chain = node.resubmitter.chain.clone();
        chain.publish_prune_mode(Some(PruneMode::Manual));
        let running = node.resubmitter.clone().start().unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        while chain.prune_lock().is_none() {
            assert!(Instant::now() < deadline, "nobody looked at the wallets");
            std::thread::sleep(LEAVING_LOOK_INTERVAL);
        }
        running.stop();
        assert_eq!(chain.prune_lock(), Some(0));
    }

    #[test]
    fn neutral_a_node_that_does_not_follow_the_chain_yet_submits_nothing() {
        let node = TestNode::new("not-following");
        node.keep_payment();

        node.resubmitter.submit_what_is_due(Instant::now());

        assert_eq!(node.submitted(), Vec::new());
        assert_eq!(
            node.wallet().next_submission(),
            NextSubmission::AfterLoading(None)
        );
    }

    /// The other way round: what the mempool holds reaches the wallet just loaded.
    #[test]
    fn inverse_a_loaded_wallet_learns_a_payment_the_mempool_already_holds() {
        let node = TestNode::new("learns");
        let script = receiving_script(&mut node.wallet().lock());
        let received = payment(&[], &[(script, 70_000)]);
        node.resubmitter
            .mempool
            .shared()
            .write()
            .hold_for_tests(&received);
        node.follow_the_chain();

        node.resubmitter.submit_what_is_due(Instant::now());

        assert_eq!(
            node.wallet().lock().transactions()[&received.txid()].state,
            TransactionState::InMempool
        );
    }

    /// The copy of a wallet that is put back has a payment that its owner gave up since, and whose coin pays somebody else now.
    #[test]
    fn breaking_a_payment_given_up_since_the_copy_does_not_push_out_the_one_after_it() {
        let node = TestNode::new("given-up");
        let given_up = node.keep_payment_from(&[coin_of_a_stranger()]);
        let after_it = payment(&[coin_of_a_stranger()], &[(foreign_script(), 70_000)]);
        let mempool = node.resubmitter.mempool.shared();
        mempool.write().hold_for_tests(&after_it);
        node.follow_the_chain();

        node.resubmitter.submit_what_is_due(Instant::now());

        assert_eq!(node.submitted(), Vec::new());
        let loaded = node.wallet();
        assert!(loaded.lock().is_kept_out_of_mempool(&given_up.txid()));
        assert!(matches!(loaded.next_submission(), NextSubmission::Again(_)));
    }

    /// The wallet made it to replace the one that is there: a node stopped at once may not have given it to the mempool yet.
    #[test]
    fn neutral_a_replacement_goes_to_the_mempool_that_still_has_what_it_replaces() {
        let node = TestNode::new("replacement");
        let replaced = node.keep_payment_from(&[coin_of_a_stranger()]);
        let replacement = payment(&[coin_of_a_stranger()], &[(foreign_script(), 60_000)]);
        let loaded = node.wallet();
        loaded
            .lock()
            .commit_replacement(&replacement, &replaced.txid(), NOW)
            .unwrap();
        let mempool = node.resubmitter.mempool.shared();
        mempool.write().hold_for_tests(&replaced);
        node.follow_the_chain();

        node.resubmitter.submit_what_is_due(Instant::now());

        let submitted = node.submitted();
        assert!(submitted.contains(&(replacement.txid(), Announcement::ToNobody)));
    }

    /// The mempool is looked at, then told to the wallet: a payment that leaves it in between is told gone before it is
    /// told there. Two threads, the wallet held until the first has looked.
    #[test]
    fn breaking_a_rival_gone_while_the_mempool_is_told_keeps_nothing_out() {
        let node = TestNode::new("gone-meanwhile");
        let loaded = node.wallet();
        let waiting = node.keep_payment_from(&[coin_of_a_stranger()]);
        let rival = payment(&[coin_of_a_stranger()], &[(foreign_script(), 70_000)]);
        let mempool = node.resubmitter.mempool.shared().clone();
        mempool.write().hold_for_tests(&rival);
        let held = Arc::clone(mempool.read().entry(&rival.txid()).unwrap());
        let holders_before = Arc::strong_count(&held);
        let mut wallet = loaded.lock();

        let teller = std::thread::spawn({
            let (resubmitter, loaded) = (node.resubmitter.clone(), Arc::clone(&loaded));
            move || resubmitter.learn_mempool(&loaded)
        });
        let deadline = Instant::now() + Duration::from_secs(60);
        while Arc::strong_count(&held) == holders_before {
            assert!(Instant::now() < deadline, "nobody looks at the mempool");
            std::thread::yield_now();
        }
        mempool.write().let_go_for_tests(&rival.txid());
        wallet
            .transaction_removed_from_mempool(&rival.txid())
            .unwrap();
        drop(wallet);
        teller.join().unwrap();

        assert!(!loaded.lock().is_kept_out_of_mempool(&waiting.txid()));
    }

    /// The other way round: the rival is still there.
    #[test]
    fn inverse_a_rival_still_there_keeps_the_payment_out() {
        let node = TestNode::new("still-there");
        let loaded = node.wallet();
        let waiting = node.keep_payment_from(&[coin_of_a_stranger()]);
        let rival = payment(&[coin_of_a_stranger()], &[(foreign_script(), 70_000)]);
        let mempool = node.resubmitter.mempool.shared();
        mempool.write().hold_for_tests(&rival);

        node.resubmitter.learn_mempool(&loaded);

        assert!(loaded.lock().is_kept_out_of_mempool(&waiting.txid()));
    }

    /// A block leaves the chain without the wallet hearing of it, as when the disk refuses what it
    /// writes then: the payment it held is announced again at the next turn.
    #[test]
    fn inverse_a_payment_whose_block_left_the_chain_is_announced_again() {
        let node = TestNode::new("block-left");
        node.follow_the_chain();
        let genesis = node.resubmitter.chain.tip().unwrap();
        let mut header = genesis.header;
        header.previous_block_hash = genesis.block_hash;
        header.time = NOW;
        let entry = ChainEntry {
            block_hash: header.block_hash(),
            header,
            height: 1,
            place: ChainPlace::Active,
            ..genesis
        };
        node.resubmitter.chain.push_active(entry);
        let loaded = node.wallet();
        let script = receiving_script(&mut loaded.lock());
        let received = payment(&[], &[(script, 60_000)]);
        let mined = [coinbase(1, &foreign_script(), 50), received.clone()];
        let facts = BlockFacts {
            block_hash: entry.block_hash,
            height: 1,
            previous_hash: genesis.block_hash,
            date: BlockDate::Joining {
                time_seconds: entry.header.time,
            },
            transactions: &mined,
        };
        let received_at = NOW - 3_600;
        loaded.lock().block_connected(&facts, received_at).unwrap();
        node.resubmitter.chain.pop_active(OffChainStatus::ValidFork);

        let submission = node
            .resubmitter
            .announce_again(&loaded, &StopOrder::default());

        assert_eq!(submission, Submission::Made);
        assert_eq!(
            node.submitted(),
            vec![(received.txid(), Announcement::ToEveryPeer)]
        );
    }

    /// The first call that needs the balance knows the mempool, without waiting for the thread's
    /// next look; a second one submits nothing more.
    #[test]
    fn passing_the_first_answer_already_knows_the_mempool() {
        let node = TestNode::new("first-answer");
        let kept = node.keep_payment();
        node.follow_the_chain();
        let loaded = node.wallet();

        node.resubmitter.prepare_first_answer(&loaded);
        node.resubmitter.prepare_first_answer(&loaded);

        assert_eq!(
            loaded.lock().transactions()[&kept.txid()].state,
            TransactionState::InMempool
        );
        assert_eq!(node.submitted().len(), 1);
    }

    /// The call that waited long enough is answered, and what the wallet kept still waits: the payments of the last run may hold the one that took its place.
    #[test]
    fn breaking_an_answer_that_waited_enough_sends_nothing_before_the_last_run_is_back() {
        let node = TestNode::new("waited-enough");
        node.keep_payment();
        node.follow_the_chain();
        let loaded = node.wallet();
        let mempool = node.resubmitter.mempool.shared();
        mempool.await_last_run();
        loaded.first_answer_wait_ends(Duration::ZERO);

        node.resubmitter.prepare_first_answer(&loaded);
        assert_eq!(node.submitted(), Vec::new());

        mempool.settle_last_run();
        node.resubmitter.prepare_first_answer(&loaded);
        assert_eq!(node.submitted().len(), 1);
    }

    /// A node that catches up from far behind answers at once, without the mempool.
    #[test]
    fn neutral_a_node_far_behind_does_not_hold_the_first_answer() {
        let node = TestNode::new("far-behind");
        node.keep_payment();
        let started = Instant::now();

        node.resubmitter.prepare_first_answer(&node.wallet());

        assert!(started.elapsed() < FIRST_CALL_WAIT);
        assert_eq!(node.submitted(), Vec::new());
    }

    /// A wallet reads the chain until the node shuts down, or until it is itself being unloaded,
    /// another wallet's unloading changing nothing.
    #[test]
    fn derived_a_wallet_reads_the_chain_until_a_shutdown_or_its_own_unloading() {
        let stopping = TestNode::new("reader-stops");
        let unloading = TestNode::new("reader-unloads");
        let is_abandoned = |node: &TestNode| {
            let loaded = node.wallet();
            PublishedWalletChain::read_by(&loaded, &node.resubmitter.chain).is_scan_abandoned()
        };
        assert!(!is_abandoned(&stopping));

        stopping.resubmitter.chain.announce_shutdown();
        let held = unloading.wallet();
        let wallets = Arc::clone(&unloading.resubmitter.wallets);
        let unloader = std::thread::spawn(move || wallets.unload_wallet(WALLET_NAME, None));
        while !held.is_unloading() {
            std::thread::yield_now();
        }

        let reader = PublishedWalletChain::read_by(&held, &unloading.resubmitter.chain);
        assert!(is_abandoned(&stopping));
        assert!(reader.is_scan_abandoned());
        drop(held);
        assert_eq!(unloader.join().unwrap(), Ok(Vec::new()));
    }

    /// A wallet is unloaded once nothing holds it, and whoever holds it hears that it is being
    /// unloaded.
    #[test]
    fn inverse_an_unloading_waits_for_the_last_handle_on_the_wallet() {
        let node = TestNode::new("unloading");
        let held = node.wallet();
        let wallets = Arc::clone(&node.resubmitter.wallets);
        let (unloaded, unloading_end) = mpsc::channel();
        std::thread::spawn(move || {
            unloaded
                .send(wallets.unload_wallet(WALLET_NAME, None))
                .unwrap();
        });

        let while_held = unloading_end.recv_timeout(Duration::from_millis(500));
        let is_told = held.is_unloading();
        drop(held);

        assert_eq!(while_held, Err(RecvTimeoutError::Timeout));
        assert!(is_told);
        assert_eq!(
            unloading_end.recv_timeout(Duration::from_secs(30)),
            Ok(Ok(Vec::new()))
        );
    }

    /// A payment comes after the one it spends, and is announced again only when it was received
    /// five minutes before the last block.
    #[test]
    fn derived_payments_keep_their_order_and_wait_five_minutes() {
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        let inactive = TransactionState::Inactive {
            is_abandoned: false,
        };
        let parent = payment(&[], &[(script, 90_000)]);
        let spent = OutPoint {
            txid: parent.txid(),
            output_index: 0,
        };
        let child = payment(&[spent], &[(foreign_script(), 80_000)]);
        wallet.sync_transaction(&parent, inactive, NOW).unwrap();
        wallet.sync_transaction(&child, inactive, NOW + 1).unwrap();
        let received_at = i64::from(NOW);

        let ordered = wallet.unconfirmed_payments(PaymentAge::Any);
        let at_five_minutes =
            wallet.unconfirmed_payments(PaymentAge::FiveMinutesBefore(received_at + 300));

        assert_eq!(ordered, vec![parent.clone(), child]);
        assert_eq!(at_five_minutes, vec![parent]);
    }

    /// Once submitted, a wallet waits 12 to 36 hours, whatever happens in between.
    #[test]
    fn derived_the_next_submission_is_12_to_36_hours_later() {
        let node = TestNode::new("next");
        node.keep_payment();
        node.follow_the_chain();
        let now = Instant::now();

        node.resubmitter.submit_what_is_due(now);
        node.resubmitter
            .submit_what_is_due(now + (LEAST_RESEND_DELAY / 2));

        assert_eq!(node.submitted().len(), 1);
        let NextSubmission::Again(time) = node.wallet().next_submission() else {
            panic!("the payments were submitted");
        };
        let longest = LEAST_RESEND_DELAY + Duration::from_secs(RANDOM_RESEND_SECONDS);
        assert!((LEAST_RESEND_DELAY..longest).contains(&(time - now)));
    }
}
