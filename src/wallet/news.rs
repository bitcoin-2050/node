//! What the node tells a wallet, kept in a box of its own until somebody holds the wallet: a call may hold it for long, and
//! neither the chain nor the other wallets wait for that.
//!
//! Whoever locks the wallet takes the box first, in the order it was filled ([`LoadedWallet::lock`]): a call sees all that the
//! node had told before it. A thread takes the boxes of the wallets that nobody asks anything ([`RunningNewsReader`]).
//!
//! A box has a bound. Past it, it is emptied and the wallet has fallen behind: the next to bring it to the tip of the chain
//! reads the blocks it missed from the disk, then the mempool, whole. Only a payment that came and went meanwhile is not
//! known.

use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use bitcoin2050_primitives::{Transaction, Txid};

use super::chain_source::PublishedWalletChain;
use super::context::{HeldByAnother, LoadedWallet, ReadingStopped, WalletContext};
use super::log::{WalletLogCategory, log_wallet};
use super::model::Wallet;
use super::model::catch_up::WalletChain;
use crate::mempool::service::SharedMempool;
use crate::services::chain_view::PublishedChain;
use crate::services::event_queue::OwnedBlockEvent;

/// The blocks a box keeps: further behind, the wallet reads them from the disk, as when it is loaded.
const MOST_BLOCKS_KEPT: usize = 10;
/// The bytes of payments it keeps.
const MOST_PAYMENT_BYTES_KEPT: usize = 16 * 1024 * 1024;
/// How long the thread waits before it looks again at a wallet that somebody held.
const LOOK_AGAIN_AFTER: Duration = Duration::from_millis(20);
const THREAD_NAME: &str = "wallet-news";

/// Something that the node tells its wallets.
#[derive(Debug, Clone)]
pub(super) enum News {
    BlockConnected(Arc<OwnedBlockEvent>),
    BlockDisconnected(Arc<OwnedBlockEvent>),
    /// A payment entered the mempool, of this many bytes.
    PaymentAdded(Arc<Transaction>, usize),
    /// A payment left it, other than by a block.
    PaymentRemoved(Txid),
    /// A payment left it because a block spends its coins otherwise.
    PaymentThrownOut(Txid),
}

impl News {
    fn height(&self) -> Option<u32> {
        match self {
            News::BlockConnected(block) | News::BlockDisconnected(block) => Some(block.height),
            News::PaymentAdded(..) | News::PaymentRemoved(_) | News::PaymentThrownOut(_) => None,
        }
    }

    fn block_count(&self) -> usize {
        match self {
            News::BlockConnected(_) | News::BlockDisconnected(_) => 1,
            News::PaymentAdded(..) | News::PaymentRemoved(_) | News::PaymentThrownOut(_) => 0,
        }
    }

    fn payment_bytes(&self) -> usize {
        match self {
            News::PaymentAdded(_, size_bytes) => size_bytes.saturating_add(size_of::<News>()),
            News::PaymentRemoved(_) | News::PaymentThrownOut(_) => size_of::<News>(),
            News::BlockConnected(_) | News::BlockDisconnected(_) => 0,
        }
    }
}

/// Where a wallet reads what it was not told.
#[derive(Debug, Clone)]
pub(super) struct NodeView {
    pub(super) chain: PublishedChain,
    /// `None` for a node that runs no mempool.
    pub(super) mempool: Option<SharedMempool>,
}

/// One of the news, when it was told, and by which node.
#[derive(Debug)]
pub(super) struct TimedNews {
    pub(super) news: News,
    pub(super) told_at: u32,
    pub(super) node: Arc<NodeView>,
}

#[derive(Debug, Default)]
struct Waiting {
    news: VecDeque<TimedNews>,
    block_count: usize,
    payment_bytes: usize,
    /// Set once the box overflowed, until the wallet has read the chain and the mempool again.
    fallen_behind: Option<FallenBehind>,
}

/// What a wallet has yet to read because its box overflowed.
#[derive(Debug)]
struct FallenBehind {
    node: Arc<NodeView>,
    /// The height of the first block it was not told of, or of the last one before it.
    first_height: u32,
}

impl Waiting {
    /// The first block in the box, or the tip when it has none.
    fn first_height(&self, node: &NodeView) -> u32 {
        let first_block = self.news.iter().find_map(|told| told.news.height());
        first_block.unwrap_or_else(|| node.chain.tip().map_or(0, |tip| tip.height))
    }
}

/// The box of one wallet.
#[derive(Debug, Default)]
pub(super) struct NewsBox {
    waiting: Mutex<Waiting>,
    /// Whether there is anything to take, asked at each lock of the wallet.
    has_some: AtomicBool,
}

impl NewsBox {
    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Puts `told` in the box; `false` when it overflows, and is emptied.
    pub(super) fn put(&self, told: TimedNews) -> bool {
        let mut waiting = self.waiting();
        if waiting.fallen_behind.is_some() {
            // It comes with what the wallet has yet to read.
            return true;
        }
        waiting.block_count = waiting.block_count.saturating_add(told.news.block_count());
        waiting.payment_bytes = waiting
            .payment_bytes
            .saturating_add(told.news.payment_bytes());
        let is_too_much = waiting.block_count > MOST_BLOCKS_KEPT
            || waiting.payment_bytes > MOST_PAYMENT_BYTES_KEPT;
        if is_too_much {
            let first_height = waiting.first_height(&told.node);
            *waiting = Waiting {
                fallen_behind: Some(FallenBehind {
                    node: told.node,
                    first_height,
                }),
                ..Waiting::default()
            };
        } else {
            waiting.news.push_back(told);
        }
        self.has_some.store(true, Ordering::Release);
        !is_too_much
    }

    fn take_next(&self) -> Option<TimedNews> {
        let mut waiting = self.waiting();
        let taken = waiting.news.pop_front()?;
        waiting.block_count = waiting.block_count.saturating_sub(taken.news.block_count());
        waiting.payment_bytes = waiting
            .payment_bytes
            .saturating_sub(taken.news.payment_bytes());
        if waiting.news.is_empty() {
            self.has_some.store(false, Ordering::Release);
        }
        Some(taken)
    }

    /// Where to read what the wallet was not told, if it has fallen behind: from now on it is told again.
    fn start_again(&self) -> Option<Arc<NodeView>> {
        let mut waiting = self.waiting();
        let behind = waiting.fallen_behind.take()?;
        self.has_some.store(false, Ordering::Release);
        Some(behind.node)
    }

    fn node_to_read_again(&self) -> Option<Arc<NodeView>> {
        let waiting = self.waiting();
        let behind = waiting.fallen_behind.as_ref()?;
        Some(Arc::clone(&behind.node))
    }

    /// The first block that the wallet has yet to read because the box could not keep it: it must not be pruned.
    pub(super) fn first_height_not_kept(&self) -> Option<u32> {
        self.waiting()
            .fallen_behind
            .as_ref()
            .map(|behind| behind.first_height)
    }

    fn len(&self) -> usize {
        self.waiting().news.len()
    }

    fn has_some(&self) -> bool {
        self.has_some.load(Ordering::Acquire)
    }
}

impl LoadedWallet {
    /// Tells `wallet`, this one's, all that was in its box when it was locked.
    pub(super) fn take_the_news(&self, wallet: &mut Wallet) {
        if !self.news().has_some() {
            return;
        }
        // What comes meanwhile is for the next to lock it: this one would never be done.
        for _ in 0..self.news().len() {
            let Some(told) = self.news().take_next() else {
                return;
            };
            super::notifications::tell(self, wallet, &told);
        }
    }

    /// Has `wallet`, this one's and at the tip of the chain, know the mempool as it is, if its box overflowed.
    pub(super) fn read_the_mempool_again(&self, wallet: &mut Wallet, now: u32) {
        // First of all: what comes after this is in the box, what came before is in the mempool.
        let Some(node) = self.news().start_again() else {
            return;
        };
        let Some(mempool) = &node.mempool else {
            return;
        };
        let mut held: Vec<_> = mempool.read().entries().cloned().collect();
        held.sort_by_key(|entry| entry.entry_sequence);
        let held_txids: BTreeSet<Txid> = held.iter().map(|entry| entry.txid).collect();
        let mut outcome = Ok(());
        for gone in wallet.known_in_mempool().difference(&held_txids) {
            outcome = outcome.and(wallet.transaction_removed_from_mempool(gone));
        }
        for entry in held {
            outcome = outcome.and(wallet.transaction_added_to_mempool(&entry.transaction, now));
        }
        if let Err(error) = outcome {
            let message = format!("error: reading the mempool again: {error}");
            log_wallet(WalletLogCategory::Default, self.name(), &message);
        }
    }

    /// Tells the wallet what is in its box, unless somebody holds it; whether nothing is left there.
    fn take_the_news_if_free(&self, now: u32) -> bool {
        if !self.news().has_some() {
            return true;
        }
        let is_free = self.try_lock().is_some();
        let Some(node) = self.news().node_to_read_again().filter(|_| is_free) else {
            return is_free;
        };
        let chain = PublishedWalletChain::read_by(self, &node.chain);
        self.read_what_it_missed_if_free(&chain, now)
    }

    /// Has the wallet read the blocks of `chain` that its box could not keep, unless somebody takes it meanwhile: the other
    /// wallets do not wait for that. Whether nothing is left to read.
    fn read_what_it_missed_if_free(&self, chain: &dyn WalletChain, now: u32) -> bool {
        match self.catch_up_while_free(chain, now) {
            Ok(_at_the_tip) => true,
            Err(ReadingStopped::Held(HeldByAnother)) => false,
            Err(ReadingStopped::Failed(error)) => {
                // Tried again at the next news, and by whoever asks the wallet something.
                let event_name = "reading what it was not told";
                super::notifications::log_failure(self.name(), event_name, &error);
                true
            }
        }
    }
}

/// What wakes the thread.
#[derive(Debug, Default)]
struct Rings {
    has_news: bool,
    is_stopping: bool,
}

/// Rung at each piece of news.
#[derive(Debug, Default)]
pub struct NewsBell {
    rings: Mutex<Rings>,
    rung: Condvar,
}

impl NewsBell {
    fn rings(&self) -> MutexGuard<'_, Rings> {
        self.rings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn ring(&self) {
        self.rings().has_news = true;
        self.rung.notify_one();
    }

    fn stop(&self) {
        self.rings().is_stopping = true;
        self.rung.notify_one();
    }

    /// Waits for news, `at_most` that long when given; whether to stop.
    fn wait(&self, at_most: Option<Duration>) -> bool {
        let is_quiet = |rings: &mut Rings| !rings.has_news && !rings.is_stopping;
        let rings = self.rings();
        let mut rings = match at_most {
            Some(patience) => {
                let waited = self.rung.wait_timeout_while(rings, patience, is_quiet);
                waited.unwrap_or_else(PoisonError::into_inner).0
            }
            None => self
                .rung
                .wait_while(rings, is_quiet)
                .unwrap_or_else(PoisonError::into_inner),
        };
        rings.has_news = false;
        rings.is_stopping
    }
}

/// The thread that tells the wallets nobody asks anything.
#[derive(Debug)]
pub struct RunningNewsReader {
    bell: Arc<NewsBell>,
    thread: JoinHandle<()>,
}

impl RunningNewsReader {
    /// Starts the thread for `wallets`, woken by `bell`.
    ///
    /// # Errors
    ///
    /// The system's refusal of a thread.
    pub fn start(
        wallets: Arc<WalletContext>,
        bell: Arc<NewsBell>,
    ) -> std::io::Result<RunningNewsReader> {
        let heard = Arc::clone(&bell);
        let thread = std::thread::Builder::new()
            .name(THREAD_NAME.to_owned())
            .spawn(move || tell_until_stopped(&wallets, &heard))?;
        Ok(RunningNewsReader { bell, thread })
    }

    /// Stops the thread once every wallet knows what it was told.
    pub fn stop(self) {
        self.bell.stop();
        if self.thread.join().is_err() {
            crate::log_error!("The thread that tells the wallets the news panicked");
        }
    }
}

fn tell_until_stopped(wallets: &WalletContext, bell: &NewsBell) {
    let mut is_all_told = true;
    loop {
        let is_stopping = bell.wait((!is_all_told).then_some(LOOK_AGAIN_AFTER));
        let now = super::notifications::now_seconds();
        is_all_told = true;
        for loaded in wallets.wallets_in_turn() {
            is_all_told &= loaded.take_the_news_if_free(now);
        }
        if is_stopping {
            for loaded in wallets.wallets_in_turn() {
                drop(loaded.lock());
            }
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
    use std::thread;

    use bitcoin2050_primitives::{Block, BlockHash, BlockView, OutPoint, TransactionEncoding};

    use super::*;
    use crate::chain::ChainName;
    use crate::mempool::Mempool;
    use crate::mempool::options::MempoolOptions;
    use crate::wallet::model::catch_up::{BlockUnavailable, ChainBlock};
    use crate::wallet::model::commit::TransactionComments;
    use crate::wallet::model::test_support::{
        TestChain, foreign_script, payment, receiving_script, test_wallet,
    };
    use crate::wallet::model::transaction::TransactionState;

    const NOW: u32 = 1_800_000_100;

    /// A node that shows no chain: the blocks of these tests follow one another, and their wallet reads the rest elsewhere.
    fn silent_node() -> Arc<NodeView> {
        node_with(None)
    }

    fn node_with(mempool: Option<SharedMempool>) -> Arc<NodeView> {
        Arc::new(NodeView {
            chain: PublishedChain::new(ChainName::Regtest, None),
            mempool,
        })
    }

    fn told(news: News) -> TimedNews {
        TimedNews {
            news,
            told_at: NOW,
            node: silent_node(),
        }
    }

    fn shared(block: &Block, place: &ChainBlock) -> Arc<OwnedBlockEvent> {
        let bytes = block.encode(TransactionEncoding::WithWitness);
        let read = BlockView::decode_exact(&bytes).unwrap();
        Arc::new(OwnedBlockEvent {
            block_hash: place.block_hash,
            height: u32::try_from(place.height).unwrap(),
            block: Arc::new(read.to_identified_block()),
        })
    }

    fn added(transaction: &Transaction) -> News {
        News::PaymentAdded(Arc::new(transaction.clone()), 1_000)
    }

    /// A wallet at the tip of a chain, and a script of its own.
    fn wallet_on_a_chain() -> (TestChain, LoadedWallet, Vec<u8>) {
        let chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        (chain, LoadedWallet::alone(wallet), script)
    }

    /// Mines a block of `payments` and puts it in the box of `loaded`; whether the box kept it.
    fn mine_and_tell(
        chain: &mut TestChain,
        loaded: &LoadedWallet,
        payments: Vec<Transaction>,
    ) -> bool {
        let place = chain.mine(payments);
        let block = chain.read_block(&place).unwrap();
        let news = News::BlockConnected(shared(&block, &place));
        loaded.news().put(told(news))
    }

    fn state_of(loaded: &LoadedWallet, transaction: &Transaction) -> Option<TransactionState> {
        let wallet = loaded.lock();
        let known = wallet.transactions().get(&transaction.txid());
        known.map(|known| known.state)
    }

    #[test]
    fn passing_what_came_while_the_wallet_was_held_is_known_to_the_next_to_hold_it() {
        let (mut chain, loaded, script) = wallet_on_a_chain();
        let waiting = payment(&[], &[(script.clone(), 1_000)]);
        let mined = payment(&[], &[(script, 2_000)]);

        let held = loaded.lock();
        assert!(loaded.news().put(told(added(&waiting))));
        assert!(mine_and_tell(&mut chain, &loaded, vec![mined.clone()]));
        assert!(!held.transactions().contains_key(&waiting.txid()));
        drop(held);

        assert_eq!(
            state_of(&loaded, &waiting),
            Some(TransactionState::InMempool)
        );
        let confirmed = state_of(&loaded, &mined);
        assert!(matches!(
            confirmed,
            Some(TransactionState::Confirmed { .. })
        ));
    }

    /// Out of order, the payment would be known as one that waits.
    #[test]
    fn derived_the_news_are_told_in_their_order() {
        let (_chain, loaded, script) = wallet_on_a_chain();
        let gone = payment(&[], &[(script, 1_000)]);
        loaded.news().put(told(added(&gone)));
        loaded.news().put(told(News::PaymentRemoved(gone.txid())));
        let inactive = TransactionState::Inactive {
            is_abandoned: false,
        };
        assert_eq!(state_of(&loaded, &gone), Some(inactive));
    }

    #[test]
    fn inverse_a_block_put_in_the_box_then_taken_back_leaves_the_wallet_before_it() {
        let (mut chain, loaded, script) = wallet_on_a_chain();
        let before = loaded.lock().last_block();
        let paid = payment(&[], &[(script, 2_000)]);
        mine_and_tell(&mut chain, &loaded, vec![paid]);
        let (place, block) = chain.disconnect_tip();
        let news = News::BlockDisconnected(shared(&block, &place));
        loaded.news().put(told(news));
        assert_eq!(loaded.lock().last_block(), before);
    }

    /// Full, the box is emptied and keeps nothing more; the blocks from the first it had are held from the pruning until
    /// the wallet has read the chain.
    #[test]
    fn breaking_a_box_too_small_has_the_wallet_read_the_chain_again() {
        let (mut chain, loaded, script) = wallet_on_a_chain();
        let held = loaded.lock();
        for _ in 0..MOST_BLOCKS_KEPT {
            assert!(mine_and_tell(&mut chain, &loaded, Vec::new()));
        }
        assert_eq!(loaded.news().first_height_not_kept(), None);
        let paid = payment(&[], &[(script, 2_000)]);
        assert!(!mine_and_tell(&mut chain, &loaded, vec![paid.clone()]));
        assert_eq!(loaded.news().first_height_not_kept(), Some(1));
        mine_and_tell(&mut chain, &loaded, Vec::new());
        assert_eq!(loaded.news().len(), 0);
        drop(held);

        let last_height = || loaded.lock().last_block().map(|last| last.height);
        assert_eq!(last_height(), Some(0));
        drop(loaded.catch_up(&chain, NOW).unwrap());

        assert_eq!(last_height(), chain.tip().map(|tip| tip.height));
        assert!(state_of(&loaded, &paid).is_some());
        assert_eq!(loaded.news().first_height_not_kept(), None);
    }

    /// What left the mempool while the box overflowed was told to nobody: a payment of the wallet, and one of strangers that kept
    /// another out. What came meanwhile and is still there is known.
    #[test]
    fn derived_the_mempool_is_known_as_it_is_after_an_overflow() {
        let (chain, loaded, script) = wallet_on_a_chain();
        let mempool = SharedMempool::new(Mempool::new(MempoolOptions::default()));
        let coin = OutPoint {
            txid: payment(&[], &[(foreign_script(), 90_000)]).txid(),
            output_index: 0,
        };
        let gone = payment(&[], &[(script.clone(), 1_000)]);
        let kept_out = payment(&[coin], &[(script.clone(), 2_000)]);
        let rival = payment(&[coin], &[(foreign_script(), 3_000)]);
        let come = payment(&[], &[(script, 4_000)]);
        let comments = TransactionComments::default();
        loaded
            .lock()
            .commit_transaction(&kept_out, comments, NOW)
            .unwrap();
        for transaction in [&gone, &rival] {
            loaded.news().put(told(added(transaction)));
        }
        let held = loaded.lock();
        assert!(held.is_kept_out_of_mempool(&kept_out.txid()));

        mempool.write().hold_for_tests(&come);
        let too_large = News::PaymentAdded(Arc::new(come.clone()), MOST_PAYMENT_BYTES_KEPT);
        let is_kept = loaded.news().put(TimedNews {
            node: node_with(Some(mempool)),
            ..told(too_large)
        });
        assert!(!is_kept);
        loaded.news().put(told(News::PaymentRemoved(gone.txid())));
        loaded.news().put(told(News::PaymentRemoved(rival.txid())));
        drop(held);
        drop(loaded.catch_up(&chain, NOW).unwrap());

        let inactive = TransactionState::Inactive {
            is_abandoned: false,
        };
        assert_eq!(state_of(&loaded, &gone), Some(inactive));
        assert_eq!(state_of(&loaded, &come), Some(TransactionState::InMempool));
        assert!(!loaded.lock().is_kept_out_of_mempool(&kept_out.txid()));
    }

    #[test]
    fn breaking_too_many_bytes_of_payments_overflow_the_box_too() {
        let (_chain, loaded, script) = wallet_on_a_chain();
        let waiting = Arc::new(payment(&[], &[(script, 1_000)]));
        let half = MOST_PAYMENT_BYTES_KEPT / 2;
        let news = News::PaymentAdded(waiting, half);
        assert!(loaded.news().put(told(news.clone())));
        assert!(!loaded.news().put(told(news)));
        assert!(loaded.news().first_height_not_kept().is_some());
    }

    /// The height of the block at which a [`ChainWithAStop`] stops its reader.
    const STOP_AT: i32 = 4;
    /// Far more than a reader takes to leave a wallet, far less than for ever.
    const ANSWER: Duration = Duration::from_secs(10);

    /// A chain that stops its reader at one block: it says so, and gives the block once it is let go.
    struct ChainWithAStop<'chain> {
        chain: &'chain TestChain,
        reached: Sender<()>,
        let_go: Receiver<()>,
    }

    impl WalletChain for ChainWithAStop<'_> {
        fn tip(&self) -> Option<ChainBlock> {
            self.chain.tip()
        }
        fn active_at(&self, height: i32) -> Option<ChainBlock> {
            self.chain.active_at(height)
        }
        fn active_height_of(&self, block_hash: &BlockHash) -> Option<i32> {
            self.chain.active_height_of(block_hash)
        }
        fn block_of(&self, block_hash: &BlockHash) -> Option<ChainBlock> {
            self.chain.block_of(block_hash)
        }
        fn first_block_from_time(&self, time_seconds: i64) -> Option<ChainBlock> {
            self.chain.first_block_from_time(time_seconds)
        }
        fn read_block(&self, block: &ChainBlock) -> Result<Block, BlockUnavailable> {
            if block.height == STOP_AT {
                self.reached.send(()).unwrap();
                self.let_go.recv().unwrap();
            }
            self.chain.read_block(block)
        }
        fn holds(&self, block: &ChainBlock) -> bool {
            self.chain.holds(block)
        }
        fn latest_time_up_to(&self, height: i32) -> Option<u32> {
            self.chain.latest_time_up_to(height)
        }
    }

    /// A wallet that missed six blocks, and the chain that has them.
    struct StoppedReading {
        chain: TestChain,
        loaded: LoadedWallet,
    }

    impl StoppedReading {
        fn new() -> StoppedReading {
            let (mut chain, loaded, _script) = wallet_on_a_chain();
            for _ in 0..6 {
                chain.mine(Vec::new());
            }
            StoppedReading { chain, loaded }
        }

        fn last_height(&self) -> i32 {
            self.loaded.lock().last_block().unwrap().height
        }

        fn is_all_read_if_free(&self, chain: &dyn WalletChain) -> bool {
            self.loaded.read_what_it_missed_if_free(chain, NOW)
        }

        /// Runs `read` in a thread, and `meanwhile` while it is stopped, which is given what lets it go.
        fn stop<Read: Send, Seen>(
            &self,
            read: impl FnOnce(&dyn WalletChain) -> Read + Send,
            meanwhile: impl FnOnce(Sender<()>) -> Seen,
        ) -> (Read, Seen) {
            let (reached, is_reached) = channel();
            let (go_on, let_go) = channel();
            thread::scope(|scope| {
                let reader = scope.spawn(|| {
                    read(&ChainWithAStop {
                        chain: &self.chain,
                        reached,
                        let_go,
                    })
                });
                is_reached.recv().unwrap();
                let seen = meanwhile(go_on);
                (reader.join().unwrap(), seen)
            })
        }

        /// Has somebody hold the wallet as its reader comes for the block it was stopped at, until the reader has answered.
        fn take_the_wallet_from_the_reader(&self) -> Result<bool, RecvTimeoutError> {
            let (tell, told) = channel();
            let ((), answer) = self.stop(
                |chain| tell.send(self.is_all_read_if_free(chain)).unwrap(),
                |go_on| {
                    let held = self.loaded.lock();
                    go_on.send(()).unwrap();
                    let answer = told.recv_timeout(ANSWER);
                    drop(held);
                    answer
                },
            );
            answer
        }
    }

    /// A call takes the wallet while the thread reads what it missed: the thread leaves it there, for the other wallets.
    #[test]
    fn breaking_a_wallet_taken_while_it_reads_what_it_missed_is_not_waited_for() {
        let reading = StoppedReading::new();

        let answer = reading.take_the_wallet_from_the_reader();

        assert_eq!(answer, Ok(false), "the thread waited for the wallet");
        assert_eq!(reading.last_height(), STOP_AT - 1);
    }

    /// Once it is free again, the reading goes on from the block where it was left.
    #[test]
    fn inverse_a_wallet_given_back_reads_the_rest_of_what_it_missed() {
        let reading = StoppedReading::new();
        reading.take_the_wallet_from_the_reader().unwrap();

        assert!(reading.is_all_read_if_free(&reading.chain));

        let tip_height = reading.chain.tip().map(|tip| tip.height);
        assert_eq!(Some(reading.last_height()), tip_height);
        assert!(!reading.loaded.is_catching_up());
    }

    /// Whoever asks the wallet something reads what it missed first: the thread leaves it to them.
    #[test]
    fn neutral_a_wallet_that_another_brings_to_the_tip_is_not_waited_for() {
        let reading = StoppedReading::new();
        let (tell, told) = channel();

        let (last_block, answer) = reading.stop(
            |chain| {
                let wallet = reading.loaded.catch_up(chain, NOW).unwrap();
                wallet.last_block().map(|last| last.height)
            },
            |go_on| {
                thread::scope(|scope| {
                    scope.spawn(|| {
                        let answer = reading.is_all_read_if_free(&reading.chain);
                        tell.send(answer).unwrap();
                    });
                    let answer = told.recv_timeout(ANSWER);
                    go_on.send(()).unwrap();
                    answer
                })
            },
        );

        assert_eq!(answer, Ok(false), "the thread waited for the other reader");
        assert_eq!(last_block, reading.chain.tip().map(|tip| tip.height));
    }

    /// The bound is on what waits: what was told leaves its room.
    #[test]
    fn neutral_a_wallet_that_keeps_up_never_fills_its_box() {
        let (mut chain, loaded, _script) = wallet_on_a_chain();
        for _ in 0..3 * MOST_BLOCKS_KEPT {
            assert!(mine_and_tell(&mut chain, &loaded, Vec::new()));
            drop(loaded.lock());
        }
        let last_height = loaded.lock().last_block().map(|last| last.height);
        assert_eq!(last_height, chain.tip().map(|tip| tip.height));
    }
}
