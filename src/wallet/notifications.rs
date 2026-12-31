//! The wallets subscribed to the node's chain and mempool events.

use std::sync::Arc;

use bitcoin2050_primitives::{Transaction, Txid};

use super::chain_source::PublishedWalletChain;
use super::context::{LoadedWallet, WalletContext};
use super::log::{WalletLogCategory, log_wallet};
use super::model::catch_up::{CatchUpError, WalletChain};
use super::model::sync::{BlockDate, BlockFacts};
use super::model::{Standing, Wallet};
use super::news::{News, NewsBell, NodeView, TimedNews};
use crate::mempool::service::SharedMempool;
use crate::services::chain_view::PublishedChain;
use crate::services::event_queue::OwnedBlockEvent;
use crate::services::notifications::{BlockEvent, ChainNotifications, DownloadState};

/// The node's wallets, told of each event: it goes into the box of each wallet, and nobody waits for one that a call holds
/// ([`super::news`]).
#[derive(Debug)]
pub struct WalletNotifications {
    wallets: Arc<WalletContext>,
    node: Arc<NodeView>,
    bell: Arc<NewsBell>,
}

impl WalletNotifications {
    /// The subscriber for `wallets`, reading missed blocks from `chain`.
    #[must_use]
    pub fn new(wallets: Arc<WalletContext>, chain: PublishedChain) -> WalletNotifications {
        let node = NodeView {
            chain,
            mempool: None,
        };
        WalletNotifications {
            wallets,
            node: Arc::new(node),
            bell: Arc::default(),
        }
    }

    /// The same, for a wallet that fell behind to read `mempool` too, `bell` being rung at each event.
    #[must_use]
    pub fn reading_mempool(
        self,
        mempool: SharedMempool,
        bell: Arc<NewsBell>,
    ) -> WalletNotifications {
        let node = NodeView {
            chain: self.node.chain.clone(),
            mempool: Some(mempool),
        };
        WalletNotifications {
            node: Arc::new(node),
            bell,
            ..self
        }
    }

    fn put_in_each_box(&self, news: &News) {
        if self.wallets.is_empty() {
            return;
        }
        let told_at = now_seconds();
        for loaded in self.wallets.wallets_in_turn() {
            let is_kept = loaded.news().put(TimedNews {
                news: news.clone(),
                told_at,
                node: Arc::clone(&self.node),
            });
            if !is_kept {
                log_wallet(
                    WalletLogCategory::Default,
                    loaded.name(),
                    "Busy for too long to be told of each block and payment: it will read the chain and the mempool again",
                );
            }
        }
        self.bell.ring();
    }
}

/// The clock, in seconds since 1970, as the wallet's times.
pub(super) fn now_seconds() -> u32 {
    let seconds = crate::rpc::methods::now_seconds();
    u32::try_from(seconds).unwrap_or(u32::MAX)
}

/// What the wallets read of the block of `event`; `None` past the last height they count.
fn facts_of<'block>(event: &BlockEvent<'block>) -> Option<BlockFacts<'block>> {
    let block = event.block.block();
    Some(BlockFacts {
        block_hash: event.block_hash,
        height: i32::try_from(event.height).ok()?,
        previous_hash: block.header.previous_block_hash,
        date: BlockDate::Joining {
            time_seconds: block.header.time,
        },
        transactions: &block.transactions,
    })
}

/// The blocks a wallet may read at once on an event: one further behind reads the others when it is next asked something.
const MOST_BLOCKS_READ_ON_AN_EVENT: i32 = 10;

/// Tells `wallet`, that of `loaded`, one of the news of its box.
pub(super) fn tell(loaded: &LoadedWallet, wallet: &mut Wallet, told: &TimedNews) {
    let now = told.told_at;
    let (event_name, outcome) = match &told.news {
        News::BlockConnected(event) => {
            let chain = PublishedWalletChain::read_by(loaded, &told.node.chain);
            let facts = facts_of(&event.as_event());
            let outcome = facts.map_or(Ok(()), |facts| {
                follow_block(loaded, wallet, &facts, &chain, now)
            });
            ("blockConnected", outcome)
        }
        News::BlockDisconnected(event) => {
            let facts = facts_of(&event.as_event());
            let outcome = facts.map_or(Ok(()), |facts| leave_block(wallet, &facts, now));
            ("blockDisconnected", outcome)
        }
        News::PaymentAdded(transaction, _size_bytes) => (
            "transactionAddedToMempool",
            wallet
                .transaction_added_to_mempool(transaction, now)
                .map_err(CatchUpError::Wallet),
        ),
        News::PaymentRemoved(txid) => (
            "transactionRemovedFromMempool",
            wallet
                .transaction_removed_from_mempool(txid)
                .map_err(CatchUpError::Wallet),
        ),
        News::PaymentThrownOut(txid) => (
            "transactionRemovedFromMempool",
            wallet
                .transaction_thrown_out_of_mempool(txid)
                .map_err(CatchUpError::Wallet),
        ),
    };
    if let Err(error) = outcome {
        log_failure(loaded.name(), event_name, &error);
    }
}

/// Tells `wallet`, that of `loaded`, of the block `facts`, unless it comes with others: those the wallet is reading now, or
/// has yet to read.
fn follow_block(
    loaded: &LoadedWallet,
    wallet: &mut Wallet,
    facts: &BlockFacts<'_>,
    chain: &dyn WalletChain,
    now: u32,
) -> Result<(), CatchUpError> {
    wallet.note_left_for_a_block(facts.transactions);
    if wallet.standing() == Standing::Unplaced {
        // It comes with the first look at the chain, which the node has the wallet take as soon as it follows it.
        return Ok(());
    }
    let last_block = wallet.last_block();
    let blocks_behind = last_block.map_or(0, |last| facts.height.saturating_sub(last.height));
    if loaded.is_catching_up() || blocks_behind > MOST_BLOCKS_READ_ON_AN_EVENT {
        return Ok(());
    }
    connect_block(wallet, facts, chain, now)
}

/// Connects `facts` to `wallet`, catching up first when the block does not follow the wallet's last
/// block.
fn connect_block(
    wallet: &mut Wallet,
    facts: &BlockFacts<'_>,
    chain: &dyn WalletChain,
    now: u32,
) -> Result<(), CatchUpError> {
    let follows_last_block = wallet
        .last_block()
        .is_some_and(|last_block| last_block.block_hash == facts.previous_hash);
    if follows_last_block {
        wallet.block_connected(facts, now)?;
        return Ok(());
    }
    wallet.catch_up(chain, now)?;
    Ok(())
}

/// Takes the block `facts` back from `wallet`, if it is its last. One that never looked at the chain would pass for one that did, its older payments
/// still without a place.
fn leave_block(wallet: &mut Wallet, facts: &BlockFacts<'_>, now: u32) -> Result<(), CatchUpError> {
    let is_last_block = wallet
        .last_block()
        .is_some_and(|last_block| last_block.block_hash == facts.block_hash);
    if !is_last_block || wallet.standing() == Standing::Unplaced {
        return Ok(());
    }
    wallet
        .block_disconnected(facts, now)
        .map_err(CatchUpError::Wallet)
}

/// Logs a wallet's failure to follow an event; a scan stopped for a shutdown is none.
pub(super) fn log_failure(wallet_name: &str, event_name: &str, error: &CatchUpError) {
    if matches!(error, CatchUpError::Abandoned) {
        return;
    }
    log_wallet(
        WalletLogCategory::Default,
        wallet_name,
        &format!("error: {event_name}: {error}"),
    );
}

impl ChainNotifications for WalletNotifications {
    fn block_connected(&self, event: &BlockEvent<'_>) {
        self.shared_block_connected(&Arc::new(OwnedBlockEvent::copied_from(event)));
    }

    fn block_disconnected(&self, event: &BlockEvent<'_>) {
        self.shared_block_disconnected(&Arc::new(OwnedBlockEvent::copied_from(event)));
    }

    fn shared_block_connected(&self, event: &Arc<OwnedBlockEvent>) {
        self.put_in_each_box(&News::BlockConnected(Arc::clone(event)));
    }

    fn shared_block_disconnected(&self, event: &Arc<OwnedBlockEvent>) {
        self.put_in_each_box(&News::BlockDisconnected(Arc::clone(event)));
    }

    fn tip_updated(&self, _block: &BlockEvent<'_>, _state: DownloadState) {
        // The wallet follows each block connected, not only the new tip.
    }

    fn transaction_added(&self, txid: Txid, transaction_bytes: &[u8], _mempool_sequence: u64) {
        if self.wallets.is_empty() {
            // Not even decoded.
            return;
        }
        match Transaction::decode_exact(transaction_bytes) {
            Ok(transaction) => {
                let size_bytes = transaction_bytes.len();
                self.put_in_each_box(&News::PaymentAdded(Arc::new(transaction), size_bytes));
            }
            Err(error) => log_wallet(
                WalletLogCategory::Default,
                "*",
                &format!(
                    "error: mempool transaction {} does not decode for the wallets: {error}",
                    txid.as_hash().to_display_hex()
                ),
            ),
        }
    }

    fn transaction_removed(&self, txid: Txid, _mempool_sequence: u64) {
        self.put_in_each_box(&News::PaymentRemoved(txid));
    }

    fn transaction_thrown_out(&self, txid: Txid, _mempool_sequence: u64) {
        self.put_in_each_box(&News::PaymentThrownOut(txid));
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Block, OutPoint};

    use super::*;
    use crate::wallet::model::catch_up::{ChainBlock, WalletChain};
    use crate::wallet::model::test_support::{
        TestChain, foreign_script, joining, loaded_again, payment, receiving_script, test_wallet,
    };
    use crate::wallet::model::transaction::TransactionState;

    const NOW: u32 = 1_800_000_100;

    /// Tells `loaded` of the block `facts`, as when it is in its box.
    fn follow_block(
        loaded: &LoadedWallet,
        facts: &BlockFacts<'_>,
        chain: &dyn WalletChain,
        now: u32,
    ) -> Result<(), CatchUpError> {
        super::follow_block(loaded, &mut loaded.lock(), facts, chain, now)
    }

    #[test]
    fn passing_a_block_following_the_last_block_is_connected_without_reading_the_files() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        let paid = payment(&[], &[(script, 12_000)]);
        let paid_txid = paid.txid();
        let mined = chain.mine(vec![paid]);
        let block = chain.read_block(&mined).unwrap();
        chain.prune(1);
        let facts = BlockFacts {
            block_hash: mined.block_hash,
            height: 1,
            previous_hash: mined.previous_hash,
            date: joining(&block),
            transactions: &block.transactions,
        };

        connect_block(&mut wallet, &facts, &chain, NOW).unwrap();

        assert!(wallet.transactions().contains_key(&paid_txid));
        assert_eq!(wallet.last_block().unwrap().block_hash, mined.block_hash);
    }

    #[test]
    fn inverse_a_block_after_a_gap_makes_the_wallet_read_the_blocks_it_missed() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        let paid = payment(&[], &[(script, 12_000)]);
        let paid_txid = paid.txid();
        chain.mine(Vec::new());
        chain.mine(vec![paid]);
        let newest = chain.mine(Vec::new());
        let block = chain.read_block(&newest).unwrap();
        let facts = BlockFacts {
            block_hash: newest.block_hash,
            height: 3,
            previous_hash: newest.previous_hash,
            date: joining(&block),
            transactions: &block.transactions,
        };

        connect_block(&mut wallet, &facts, &chain, NOW).unwrap();

        assert!(wallet.transactions().contains_key(&paid_txid));
        assert_eq!(wallet.last_block().unwrap().block_hash, newest.block_hash);
    }

    /// A wallet loaded while the node still has events to tell reads the chain first: the events that follow say again
    /// what was before.
    #[test]
    fn breaking_events_older_than_what_the_wallet_read_change_nothing() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        let strangers_coin = OutPoint {
            txid: payment(&[], &[(foreign_script(), 50_000)]).txid(),
            output_index: 0,
        };
        let promised = payment(&[strangers_coin], &[(script.clone(), 40_000)]);
        let sent_elsewhere = payment(&[strangers_coin], &[(foreign_script(), 30_000)]);
        let received = payment(&[], &[(script, 12_000)]);
        wallet.transaction_added_to_mempool(&promised, NOW).unwrap();
        wallet
            .transaction_removed_from_mempool(&promised.txid())
            .unwrap();
        let mined = chain.mine(vec![received.clone(), sent_elsewhere.clone()]);
        wallet.catch_up(&chain, NOW).unwrap();
        let block = chain.read_block(&mined).unwrap();
        let facts = BlockFacts {
            block_hash: mined.block_hash,
            height: mined.height,
            previous_hash: mined.previous_hash,
            date: joining(&block),
            transactions: &block.transactions,
        };
        let loaded = LoadedWallet::alone(wallet);

        for late in [&received, &sent_elsewhere] {
            let mut told = loaded.lock();
            told.transaction_added_to_mempool(late, NOW).unwrap();
        }
        follow_block(&loaded, &facts, &chain, NOW).unwrap();

        let after = loaded.lock();
        let state = after.transactions()[&received.txid()].state;
        assert!(
            matches!(state, TransactionState::Confirmed { .. }),
            "{state:?}"
        );
        assert!(!after.is_kept_out_of_mempool(&promised.txid()));
    }

    /// The node waits for its events: a wallet far behind reads no block on one of them.
    #[test]
    fn breaking_a_wallet_far_behind_reads_no_block_on_an_event() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        for _ in 0..MOST_BLOCKS_READ_ON_AN_EVENT {
            chain.mine(Vec::new());
        }
        let newest = chain.mine(Vec::new());
        let block = chain.read_block(&newest).unwrap();
        let facts = BlockFacts {
            block_hash: newest.block_hash,
            height: newest.height,
            previous_hash: newest.previous_hash,
            date: joining(&block),
            transactions: &block.transactions,
        };
        let loaded = LoadedWallet::alone(wallet);

        follow_block(&loaded, &facts, &chain, NOW).unwrap();
        let after_the_event = loaded.lock().last_block().unwrap().height;
        let once_asked = loaded.catch_up(&chain, NOW).unwrap().last_block().unwrap();

        assert_eq!(after_the_event, 0);
        assert_eq!(once_asked.block_hash, newest.block_hash);
    }

    fn facts_of<'block>(located: &ChainBlock, block: &'block Block) -> BlockFacts<'block> {
        BlockFacts {
            block_hash: located.block_hash,
            height: located.height,
            previous_hash: located.previous_hash,
            date: joining(block),
            transactions: &block.transactions,
        }
    }

    /// A wallet just loaded, three blocks of the chain in its file with a payment in each; the last of them left for two others, which its node tells
    /// it before anybody asks it anything.
    struct ToldFirst {
        chain: TestChain,
        loaded: LoadedWallet,
        paid: Vec<Txid>,
        left: (ChainBlock, Block),
        joined: Vec<ChainBlock>,
    }

    impl ToldFirst {
        fn new() -> ToldFirst {
            let mut chain = TestChain::new();
            let mut wallet = test_wallet();
            wallet.catch_up(&chain, NOW).unwrap();
            let mut paid = Vec::new();
            for amount_sats in [11_000, 12_000, 13_000] {
                let script = receiving_script(&mut wallet);
                let payment = payment(&[], &[(script, amount_sats)]);
                paid.push(payment.txid());
                chain.mine(vec![payment]);
            }
            wallet.catch_up(&chain, NOW).unwrap();
            let left = chain.disconnect_tip();
            let joined = vec![chain.mine(Vec::new()), chain.mine(Vec::new())];
            ToldFirst {
                chain,
                loaded: LoadedWallet::alone(loaded_again(&wallet)),
                paid,
                left,
                joined,
            }
        }

        fn tell_all(&self) {
            let (left, block_left) = &self.left;
            leave_block(&mut self.loaded.lock(), &facts_of(left, block_left), NOW).unwrap();
            for located in &self.joined {
                let block = self.chain.read_block(located).unwrap();
                follow_block(&self.loaded, &facts_of(located, &block), &self.chain, NOW).unwrap();
            }
        }

        /// How many confirmations the wallet gives to each payment, once asked.
        fn confirmations(&self) -> Vec<i32> {
            let wallet = self.loaded.catch_up(&self.chain, NOW).unwrap();
            let depth_of = |txid| wallet.depth_of(&wallet.transactions()[txid]);
            self.paid.iter().map(depth_of).collect()
        }
    }

    /// The first news of a wallet just loaded is that its last block left: it looks where its older payments are all the same.
    #[test]
    fn breaking_a_wallet_told_that_its_last_block_left_before_it_looked_finds_its_older_payments() {
        let told = ToldFirst::new();

        told.tell_all();

        assert_eq!(told.confirmations(), [4, 3, 0]);
    }

    /// Until it looked, the news of blocks change nothing in it, and it does not pass for a wallet that did.
    #[test]
    fn neutral_the_news_of_blocks_leave_a_wallet_that_never_looked_as_it_was() {
        let told = ToldFirst::new();
        let (before, written) = {
            let wallet = told.loaded.lock();
            (wallet.last_block(), wallet.records().clone())
        };

        told.tell_all();

        let wallet = told.loaded.lock();
        assert_eq!(wallet.standing(), Standing::Unplaced);
        assert_eq!(wallet.last_block(), before);
        assert_eq!(wallet.records(), &written);
    }

    /// Once it has looked, it takes the same news one by one and reads nothing.
    #[test]
    fn inverse_a_wallet_that_looked_first_follows_the_same_news() {
        let mut told = ToldFirst::new();
        let mut before = TestChain::clone(&told.chain);
        before.disconnect_tip();
        before.disconnect_tip();
        before.connect_again(told.left.clone());
        assert_eq!(
            told.loaded.catch_up(&before, NOW).unwrap().standing(),
            Standing::Placed
        );

        told.tell_all();
        for height in 0..=told.joined[1].height {
            told.chain.prune(height);
        }

        assert_eq!(told.confirmations(), [4, 3, 0]);
    }
}
