//! A wallet whose node starts behind where it was, its coins on a disk that is not there: the blocks above its tip come back one after the other. It has
//! deleted them long ago, and the wallet cannot read them again. At each height, the wallet says what one that stopped there would say.

use std::cell::RefCell;

use bitcoin2050_primitives::{Block, BlockHash, OutPoint, Transaction, Txid};

use super::catch_up::{BlockUnavailable, CatchUp, ChainBlock, WalletChain};
use super::history::AbandonError;
use super::test_support::{
    TestChain, foreign_script, loaded_again, payment, receiving_script, test_wallet,
};
use super::transaction::TransactionState;
use super::{LastBlock, Wallet};
use crate::wallet::context::LoadedWallet;

const NOW: u32 = 1_800_000_100;
/// The last block that the node and the wallet had.
const LAST_HEIGHT: i32 = 12;
/// The blocks that hold a payment to the wallet, each with a reward to it too.
const PAID_AT: [i32; 3] = [2, 7, LAST_HEIGHT];
const NOT_ABANDONED: TransactionState = TransactionState::Inactive {
    is_abandoned: false,
};

/// A node whose tip is under the last block it had.
struct NodeBehind {
    whole: TestChain,
    tip_height: i32,
}

impl NodeBehind {
    fn is_connected(&self, height: i32) -> bool {
        height <= self.tip_height
    }
}

impl WalletChain for NodeBehind {
    fn tip(&self) -> Option<ChainBlock> {
        self.whole.active_at(self.tip_height)
    }
    fn active_at(&self, height: i32) -> Option<ChainBlock> {
        let block = self.whole.active_at(height)?;
        self.is_connected(height).then_some(block)
    }
    fn active_height_of(&self, block_hash: &BlockHash) -> Option<i32> {
        let height = self.whole.active_height_of(block_hash)?;
        self.is_connected(height).then_some(height)
    }
    fn block_of(&self, block_hash: &BlockHash) -> Option<ChainBlock> {
        self.whole.block_of(block_hash)
    }
    fn block_to_come(&self, block_hash: &BlockHash) -> Option<LastBlock> {
        let height = self.whole.active_height_of(block_hash)?;
        let block = LastBlock {
            block_hash: *block_hash,
            height,
        };
        (!self.is_connected(height)).then_some(block)
    }
    fn first_block_from_time(&self, time_seconds: i64) -> Option<ChainBlock> {
        let block = self.whole.first_block_from_time(time_seconds)?;
        self.is_connected(block.height).then_some(block)
    }
    fn read_block(&self, block: &ChainBlock) -> Result<Block, BlockUnavailable> {
        self.whole.read_block(block)
    }
    fn holds(&self, block: &ChainBlock) -> bool {
        self.whole.holds(block)
    }
    fn latest_time_up_to(&self, height: i32) -> Option<u32> {
        self.whole.latest_time_up_to(height)
    }
}

/// The same, that connects its next block each time it is asked for its tip.
struct NodeThatGoesOn {
    node: RefCell<NodeBehind>,
}

impl WalletChain for NodeThatGoesOn {
    fn tip(&self) -> Option<ChainBlock> {
        let mut node = self.node.borrow_mut();
        node.tip_height = (node.tip_height + 1).min(LAST_HEIGHT);
        node.tip()
    }
    fn active_at(&self, height: i32) -> Option<ChainBlock> {
        self.node.borrow().active_at(height)
    }
    fn active_height_of(&self, block_hash: &BlockHash) -> Option<i32> {
        self.node.borrow().active_height_of(block_hash)
    }
    fn block_of(&self, block_hash: &BlockHash) -> Option<ChainBlock> {
        self.node.borrow().block_of(block_hash)
    }
    fn block_to_come(&self, block_hash: &BlockHash) -> Option<LastBlock> {
        self.node.borrow().block_to_come(block_hash)
    }
    fn first_block_from_time(&self, time_seconds: i64) -> Option<ChainBlock> {
        self.node.borrow().first_block_from_time(time_seconds)
    }
    fn read_block(&self, block: &ChainBlock) -> Result<Block, BlockUnavailable> {
        self.node.borrow().read_block(block)
    }
    fn holds(&self, block: &ChainBlock) -> bool {
        self.node.borrow().holds(block)
    }
    fn latest_time_up_to(&self, height: i32) -> Option<u32> {
        self.node.borrow().latest_time_up_to(height)
    }
}

/// A wallet that has read a chain of `LAST_HEIGHT` blocks, all deleted since, and is loaded again by a node behind it.
struct Reader {
    node: NodeBehind,
    wallet: Wallet,
    /// The payment and the reward of each block of [`PAID_AT`].
    received: Vec<(i32, [Txid; 2])>,
}

impl Reader {
    fn of_a_node_at(tip_height: i32) -> Reader {
        let mut whole = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&whole, NOW).unwrap();
        let mut received = Vec::new();
        for height in 1..=LAST_HEIGHT {
            if PAID_AT.contains(&height) {
                received.push((height, pay_in_the_next_block(&mut whole, &mut wallet)));
            } else {
                whole.mine(Vec::new());
            }
        }
        wallet.catch_up(&whole, NOW).unwrap();
        for height in 1..=LAST_HEIGHT {
            whole.prune(height);
        }
        Reader {
            node: NodeBehind { whole, tip_height },
            wallet: loaded_again(&wallet),
            received,
        }
    }

    /// The node goes to `tip_height`, and the wallet follows it.
    fn go_to(&mut self, tip_height: i32) {
        self.node.tip_height = tip_height;
        self.wallet.catch_up(&self.node, NOW).unwrap();
    }

    fn state_of(&self, txid: &Txid) -> TransactionState {
        self.wallet.transactions()[txid].state
    }

    /// Checks that the wallet is at `height`, and has what the blocks up to it paid, no more.
    fn check_at(&self, height: i32) {
        assert_eq!(self.wallet.last_block().unwrap().height, height);
        for (paid_at, txids) in &self.received {
            let depth = (height - paid_at + 1).max(0);
            for txid in txids {
                let transaction = &self.wallet.transactions()[txid];
                let found = self.wallet.depth_of(transaction);
                assert_eq!(found, depth, "of height {paid_at}, at {height}");
            }
        }
    }
}

/// The payment and the reward of the block mined on `chain`, both to `wallet`.
fn pay_in_the_next_block(chain: &mut TestChain, wallet: &mut Wallet) -> [Txid; 2] {
    let script = receiving_script(wallet);
    let amount_sats = 1_000 + i64::from(chain.tip().unwrap().height);
    let paid = payment(&[], &[(script.clone(), amount_sats)]);
    let mined = chain.mine_reward_with(&script, 50, vec![paid.clone()]);
    let reward = chain.read_block(&mined).unwrap().transactions[0].txid();
    [paid.txid(), reward]
}

fn spending(txid: Txid, amount_sats: i64) -> Transaction {
    let coin = OutPoint {
        txid,
        output_index: 0,
    };
    payment(&[coin], &[(foreign_script(), amount_sats)])
}

/// The node is stopped at each height, and its wallet loaded again, or goes on.
#[test]
fn passing_a_wallet_follows_a_node_that_comes_back_without_reading_its_blocks_again() {
    for is_loaded_each_time in [false, true] {
        let mut reader = Reader::of_a_node_at(0);
        for height in 0..=LAST_HEIGHT {
            if is_loaded_each_time {
                reader.wallet = loaded_again(&reader.wallet);
            }
            reader.go_to(height);
            reader.check_at(height);
        }
        assert_eq!(reader.wallet.read_ahead(), None);
    }
}

/// The node takes another branch on its way: the blocks that the wallet had read there do not come back.
#[test]
fn breaking_a_node_that_turns_on_its_way_back_takes_the_wallet_with_it() {
    let mut reader = Reader::of_a_node_at(9);
    reader.go_to(9);
    while reader.node.whole.tip().unwrap().height > 9 {
        reader.node.whole.disconnect_tip();
    }
    for _ in 0..5 {
        let block = reader.node.whole.mine(Vec::new());
        reader.node.whole.hold(block.height);
    }

    reader.go_to(14);

    let (_, [paid_at_the_end, _]) = reader.received.pop().unwrap();
    reader.check_at(14);
    assert_eq!(reader.state_of(&paid_at_the_end), NOT_ABANDONED);
    assert_eq!(reader.wallet.read_ahead(), None);
}

/// A node cut off meanwhile, or started with a former version, finds the file as it was.
#[test]
fn neutral_the_file_of_a_wallet_does_not_change_while_its_node_comes_back() {
    let mut reader = Reader::of_a_node_at(0);
    let file = reader.wallet.records().clone();

    for height in [0, 1, 6, 11] {
        reader.go_to(height);
        reader.wallet.keep_last_block().unwrap();
        let last_block_in_the_file = loaded_again(&reader.wallet).last_block().unwrap();
        let last_block_had = reader.node.whole.active_at(LAST_HEIGHT).unwrap();
        assert_eq!(last_block_in_the_file.block_hash, last_block_had.block_hash);
    }

    let is_changed = |(key, value): &(&Vec<u8>, &Vec<u8>)| file.get(*key) != Some(*value);
    let mut changed = reader.wallet.records().iter().filter(is_changed);
    let names_the_last_block = |key: &[u8]| key.windows(9).any(|part| part == b"bestblock");
    assert!(changed.all(|(key, _)| names_the_last_block(key)));
}

/// The other way: a wallet behind its node reads the blocks it missed, as ever.
#[test]
fn inverse_a_wallet_behind_its_node_reads_the_blocks_it_missed() {
    let mut whole = TestChain::new();
    let mut wallet = test_wallet();
    wallet.catch_up(&whole, NOW).unwrap();
    let received = vec![(1, pay_in_the_next_block(&mut whole, &mut wallet))];
    whole.mine(Vec::new());
    whole.mine(Vec::new());
    let mut reader = Reader {
        node: NodeBehind {
            whole,
            tip_height: 2,
        },
        wallet,
        received,
    };

    let outcome = reader.wallet.catch_up(&reader.node, NOW).unwrap();

    let two_blocks = CatchUp::Scanned {
        first_height: 1,
        block_count: 2,
    };
    assert_eq!(outcome, two_blocks);
    reader.check_at(2);
}

/// What was paid with a reward of a block to come is neither given up nor let be; what was made in the place of a payment of such a block lost.
#[test]
fn derived_what_is_made_while_the_node_comes_back_is_settled_by_the_blocks_it_connects() {
    let mut reader = Reader::of_a_node_at(12);
    reader.go_to(12);
    let (_, [_, reward]) = reader.received[1];
    let spends_a_reward = spending(reward, 40);
    let (_, [paid, _]) = reader.received[0];
    let spent_in_a_block = spending(paid, 900);
    for unconfirmed in [&spends_a_reward, &spent_in_a_block] {
        let wallet = &mut reader.wallet;
        wallet
            .sync_transaction(unconfirmed, NOT_ABANDONED, NOW)
            .unwrap();
    }
    reader.node.whole.mine(vec![spent_in_a_block.clone()]);
    reader.go_to(13);
    reader.node.whole.prune(13);

    reader.go_to(4);
    let abandoned = reader.wallet.abandon_transaction(&spent_in_a_block.txid());
    let in_its_place = spending(paid, 800);
    let wallet = &mut reader.wallet;
    wallet
        .sync_transaction(&in_its_place, TransactionState::InMempool, NOW)
        .unwrap();
    reader.wallet = loaded_again(&reader.wallet);
    reader.go_to(13);

    assert!(matches!(abandoned, Err(AbandonError::NotEligible)));
    assert_eq!(reader.state_of(&spends_a_reward.txid()), NOT_ABANDONED);
    let is_in_its_block = matches!(
        reader.state_of(&spent_in_a_block.txid()),
        TransactionState::Confirmed {
            block_height: 13,
            ..
        }
    );
    assert!(is_in_its_block);
    let has_lost = matches!(
        reader.state_of(&in_its_place.txid()),
        TransactionState::BlockConflicted {
            block_height: 13,
            ..
        }
    );
    assert!(has_lost);
}

/// The node connects its next block each time that the wallet asks where it is: the wallet answers all the same, and does not run after it.
#[test]
fn breaking_a_node_that_goes_on_meanwhile_does_not_keep_the_wallet_from_answering() {
    let Reader { node, wallet, .. } = Reader::of_a_node_at(0);
    let hurried = NodeThatGoesOn {
        node: RefCell::new(node),
    };
    let loaded = LoadedWallet::alone(wallet);

    let last_height = loaded
        .catch_up(&hurried, NOW)
        .unwrap()
        .last_block()
        .unwrap()
        .height;

    assert!(last_height < hurried.tip().unwrap().height);
}
