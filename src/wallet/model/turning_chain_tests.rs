//! A wallet that catches up while the chain moves from one of its questions to the next: a node that puts its blocks back after a cut, or takes another
//! branch. Each test moves the chain at every question in turn, and cuts the node after every write. What the wallet must say is worked out from the
//! blocks alone.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use bitcoin2050_primitives::{Block, BlockHash, OutPoint, Transaction, Txid};

use super::catch_up::{BlockUnavailable, CatchUp, ChainBlock, WalletChain};
use super::test_support::{TestChain, foreign_script, payment, receiving_script, test_wallet};
use super::transaction::TransactionState;
use super::{Standing, Wallet};
use crate::chain::ChainName;
use crate::wallet::options::WalletOptions;
use crate::wallet::storage::memory::MemoryStore;
use crate::wallet::storage::{RecordBatch, StoreError, WalletStore};

const NOW: u32 = 1_800_000_100;
/// The wallets of these tests are read hundreds of times: they derive few keys.
const KEYPOOL_SIZE: u32 = 3;
/// Later than any question: the chain does not move.
const NEVER: usize = usize::MAX;
/// How many questions after the chain moved it moves again: at once, a little later, or once the wallet asks no more.
const QUESTIONS_BETWEEN_MOVES: [usize; 4] = [0, 1, 4, 1_000];

type Records = BTreeMap<Vec<u8>, Vec<u8>>;

/// A store that remembers what it held after each write: what a node cut off there finds when it starts again.
#[derive(Default)]
struct RememberingStore {
    held: MemoryStore,
    after_each_write: Arc<Mutex<Vec<Records>>>,
}

impl WalletStore for RememberingStore {
    fn records(&self) -> &Records {
        self.held.records()
    }
    fn apply(&mut self, batch: &RecordBatch) -> Result<(), StoreError> {
        self.held.apply(batch)?;
        if batch.is_empty() {
            return Ok(());
        }
        let now_held = self.held.records().clone();
        self.after_each_write.lock().unwrap().push(now_held);
        Ok(())
    }
    fn backup(&self, destination: &Path) -> Result<(), StoreError> {
        self.held.backup(destination)
    }
    fn format_name(&self) -> &'static str {
        self.held.format_name()
    }
}

/// The states of a chain, each taken by the node at a question of the wallet.
struct MovingChain<'story> {
    states: &'story [TestChain],
    /// The question from which each state after the first is the chain.
    moves_at: Vec<usize>,
    questions_asked: Cell<usize>,
}

impl MovingChain<'_> {
    fn now(&self) -> &TestChain {
        let question = self.questions_asked.get();
        self.questions_asked.set(question + 1);
        let moves_made = self
            .moves_at
            .iter()
            .filter(|moves_at| **moves_at <= question)
            .count();
        &self.states[moves_made]
    }
}

/// The node keeps the headers and the blocks of the branches it left.
impl WalletChain for MovingChain<'_> {
    fn tip(&self) -> Option<ChainBlock> {
        self.now().tip()
    }
    fn active_at(&self, height: i32) -> Option<ChainBlock> {
        self.now().active_at(height)
    }
    fn active_height_of(&self, block_hash: &BlockHash) -> Option<i32> {
        self.now().active_height_of(block_hash)
    }
    fn active_heights_of(&self, block_hashes: &[BlockHash]) -> Vec<Option<i32>> {
        self.now().active_heights_of(block_hashes)
    }
    fn block_of(&self, block_hash: &BlockHash) -> Option<ChainBlock> {
        let mut states = self.states.iter();
        states.find_map(|state| state.block_of(block_hash))
    }
    fn first_block_from_time(&self, time_seconds: i64) -> Option<ChainBlock> {
        self.now().first_block_from_time(time_seconds)
    }
    fn read_block(&self, block: &ChainBlock) -> Result<Block, BlockUnavailable> {
        let mut states = self.states.iter();
        states
            .find_map(|state| state.read_block(block).ok())
            .ok_or(BlockUnavailable::Pruned)
    }
    fn holds(&self, _block: &ChainBlock) -> bool {
        true
    }
    fn latest_time_up_to(&self, height: i32) -> Option<u32> {
        self.now().latest_time_up_to(height)
    }
}

/// A wallet at the end of a chain, what becomes of that chain, and all that ever paid the wallet.
struct Story {
    /// The file of the wallet when the node is cut off.
    file: Records,
    states: Vec<TestChain>,
    transactions: Vec<Transaction>,
}

/// The blocks of a story, made one by one.
struct Miner {
    chain: TestChain,
    wallet: Wallet,
    transactions: Vec<Transaction>,
}

impl Miner {
    /// A chain of two blocks, each with a reward and a payment of the wallet, which read them.
    fn new() -> Miner {
        let chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let mut miner = Miner {
            chain,
            wallet,
            transactions: Vec::new(),
        };
        miner.mine_for_the_wallet();
        miner.mine_for_the_wallet();
        miner
    }

    /// Its amount is that of no other: two payments of the same amount would spend the same coin.
    fn new_payment(&mut self) -> Transaction {
        let script = receiving_script(&mut self.wallet);
        let amount_sats = 10_000 + i64::try_from(self.transactions.len()).unwrap();
        let paid = payment(&[], &[(script, amount_sats)]);
        self.transactions.push(paid.clone());
        paid
    }

    /// Gives the payment of the new block.
    fn mine_for_the_wallet(&mut self) -> Transaction {
        let paid = self.new_payment();
        let script = receiving_script(&mut self.wallet);
        let block = self.chain.mine_reward_with(&script, 50, vec![paid.clone()]);
        let reward = self.chain.read_block(&block).unwrap().transactions[0].clone();
        self.transactions.push(reward);
        paid
    }

    fn take_back(&mut self, block_count: usize) {
        for _ in 0..block_count {
            self.chain.disconnect_tip();
        }
    }

    /// The file of the wallet once it has read the chain as it is.
    fn file(&mut self) -> Records {
        self.wallet.catch_up(&self.chain, NOW).unwrap();
        self.wallet.records().clone()
    }

    fn tell(self, file: Records, states: Vec<TestChain>) -> Story {
        Story {
            file,
            states,
            transactions: self.transactions,
        }
    }
}

/// The wallet of `records`, and what its file will hold after each write to come.
fn wallet_of(records: &Records) -> (Wallet, Arc<Mutex<Vec<Records>>>) {
    let mut batch = RecordBatch::new();
    for (key, value) in records {
        batch.put(key.clone(), value.clone());
    }
    let mut store = RememberingStore::default();
    store.held.apply(&batch).unwrap();
    let writes = Arc::clone(&store.after_each_write);
    let options = WalletOptions {
        keypool_size: KEYPOOL_SIZE,
        ..WalletOptions::default()
    };
    let wallet = Wallet::load("copy", ChainName::Regtest, Box::new(store), options).unwrap();
    (wallet, writes)
}

/// Where the blocks of `chain` have each of their transactions.
fn places_in(chain: &TestChain) -> BTreeMap<Txid, TransactionState> {
    let mut places = BTreeMap::new();
    for height in 0..=chain.tip().unwrap().height {
        let located = chain.active_at(height).unwrap();
        let block = chain.read_block(&located).unwrap();
        for (position, transaction) in (0..).zip(&block.transactions) {
            let place = TransactionState::Confirmed {
                block_hash: located.block_hash,
                block_height: height,
                position_in_block: position,
            };
            places.insert(transaction.txid(), place);
        }
    }
    places
}

/// Checks that `wallet`, asked once more, has every transaction of `story` where the last state of the chain has it. In no block, a payment waits
/// and a reward is given up.
fn check_at_the_end(mut wallet: Wallet, story: &Story, moment: &str) {
    let chain = story.states.last().unwrap();
    wallet.catch_up(chain, NOW).unwrap();
    assert_eq!(
        wallet.last_block().unwrap().block_hash,
        chain.tip().unwrap().block_hash,
        "{moment}"
    );
    let places = places_in(chain);
    for (number, transaction) in story.transactions.iter().enumerate() {
        let txid = transaction.txid();
        let in_no_block = TransactionState::Inactive {
            is_abandoned: transaction.is_coinbase(),
        };
        let expected = places.get(&txid).copied().unwrap_or(in_no_block);
        let known = wallet.transactions().get(&txid);
        // One that no block has now may never have been read.
        let said = known.map_or(in_no_block, |known| known.state);
        assert_eq!(said, expected, "transaction {number}, {moment}");
    }
}

/// The questions at which the chain of `story` moves, in every way tried: `None` of them is after the last question of a catch-up.
fn all_moves(story: &Story) -> Vec<Vec<usize>> {
    let move_count = story.states.len() - 1;
    let chain = MovingChain {
        states: &story.states,
        moves_at: vec![NEVER; move_count],
        questions_asked: Cell::new(0),
    };
    let (mut wallet, _) = wallet_of(&story.file);
    wallet.catch_up(&chain, NOW).unwrap();
    // A chain that moves is asked a little more.
    let question_count = 2 * chain.questions_asked.get();
    let mut moves: Vec<Vec<usize>> = (0..question_count).map(|first| vec![first]).collect();
    for _ in 1..move_count {
        let begun = std::mem::take(&mut moves);
        for earlier in begun {
            for distance in QUESTIONS_BETWEEN_MOVES {
                let mut longer = earlier.clone();
                longer.push(earlier.last().unwrap() + distance);
                moves.push(longer);
            }
        }
    }
    moves
}

/// Plays `story` with its chain moving at every question: the wallet is right in the end, in its memory, in its file, and in what its file was after
/// each write, for a node cut off there.
fn check_at_every_question(story: &Story) {
    for moves_at in all_moves(story) {
        let moment = format!("the chain moving at questions {moves_at:?}");
        let chain = MovingChain {
            states: &story.states,
            moves_at,
            questions_asked: Cell::new(0),
        };
        let (mut wallet, writes) = wallet_of(&story.file);
        wallet.catch_up(&chain, NOW).unwrap();
        let files = std::mem::take(&mut *writes.lock().unwrap());
        check_at_the_end(wallet, story, &moment);
        for (number, file) in files.iter().enumerate() {
            let cut = format!("cut after write {number}, {moment}");
            check_at_the_end(wallet_of(file).0, story, &cut);
        }
    }
}

/// The chain grows while the wallet looks for its place in it.
#[test]
fn passing_blocks_that_join_at_any_question_are_read() {
    let mut miner = Miner::new();
    let file = miner.file();
    miner.mine_for_the_wallet();
    let one_more = miner.chain.clone();
    miner.mine_for_the_wallet();
    let two_more = miner.chain.clone();

    check_at_every_question(&miner.tell(file, vec![one_more, two_more]));
}

/// The branch begins under the last block of the wallet: its first blocks stand at the heights of blocks that the wallet read, and are read all the same.
#[test]
fn breaking_a_branch_taken_at_any_question_is_read_from_its_fork() {
    let mut miner = Miner::new();
    let paid_before = miner.mine_for_the_wallet();
    miner.mine_for_the_wallet();
    let left = miner.chain.clone();
    let paid_there = miner.new_payment();
    let file = miner.file();
    miner.take_back(2);
    miner.chain.mine(vec![paid_there]);
    miner.chain.mine(vec![paid_before]);
    miner.chain.mine(Vec::new());
    let taken = miner.chain.clone();

    check_at_every_question(&miner.tell(file, vec![left, taken]));
}

/// The node comes back under its wallet and puts its blocks back; it is cut off a second time as the wallet writes what it makes of that.
#[test]
fn breaking_the_rewards_of_blocks_put_back_at_any_question_outlive_another_cut() {
    let mut miner = Miner::new();
    let behind = miner.chain.clone();
    miner.mine_for_the_wallet();
    let less_behind = miner.chain.clone();
    miner.mine_for_the_wallet();
    let whole = miner.chain.clone();
    let file = miner.file();

    check_at_every_question(&miner.tell(file, vec![behind, less_behind, whole]));
}

/// Another branch takes the place of the last two blocks, which win in the end.
#[test]
fn inverse_blocks_that_leave_and_return_at_any_question_keep_their_rewards() {
    let mut miner = Miner::new();
    miner.mine_for_the_wallet();
    miner.mine_for_the_wallet();
    let before = miner.chain.clone();
    let file = miner.file();
    let last = miner.chain.disconnect_tip();
    let last_but_one = miner.chain.disconnect_tip();
    for _ in 0..3 {
        miner.chain.mine(Vec::new());
    }
    let replaced = miner.chain.clone();
    miner.take_back(3);
    miner.chain.connect_again(last_but_one);
    miner.chain.connect_again(last);
    miner.chain.mine(Vec::new());
    miner.chain.mine(Vec::new());
    let returned = miner.chain.clone();

    check_at_every_question(&miner.tell(file, vec![before, replaced, returned]));
}

/// The node puts the last block back, then leaves it for another branch before the wallet read it.
#[test]
fn breaking_a_block_put_back_then_replaced_at_any_question_is_not_taken_for_read() {
    let mut miner = Miner::new();
    let behind = miner.chain.clone();
    miner.mine_for_the_wallet();
    let put_back = miner.chain.clone();
    let file = miner.file();
    miner.take_back(1);
    miner.chain.mine(Vec::new());
    miner.chain.mine(Vec::new());
    let replaced = miner.chain.clone();

    check_at_every_question(&miner.tell(file, vec![behind, put_back, replaced]));
}

/// The node comes back under its wallet, and another block takes the place of the last one: its reward is lost, and its payment is in the next block.
#[test]
fn derived_a_reward_replaced_while_the_node_is_behind_is_given_up() {
    let mut miner = Miner::new();
    let behind = miner.chain.clone();
    let paid = miner.mine_for_the_wallet();
    let file = miner.file();
    miner.take_back(1);
    miner.chain.mine(Vec::new());
    let replaced = miner.chain.clone();
    miner.chain.mine(vec![paid]);
    let further = miner.chain.clone();

    check_at_every_question(&miner.tell(file, vec![behind, replaced, further]));
}

/// What was paid with a reward that is lost waits for nothing any more, whenever the wallet learns it.
#[test]
fn derived_what_a_lost_reward_paid_is_given_up_with_it() {
    let mut miner = Miner::new();
    let behind = miner.chain.clone();
    miner.mine_for_the_wallet();
    let reward = miner.transactions.last().unwrap().txid();
    miner.file();
    let coin = OutPoint {
        txid: reward,
        output_index: 0,
    };
    let spending = payment(&[coin], &[(foreign_script(), 40)]);
    miner
        .wallet
        .transaction_added_to_mempool(&spending, NOW)
        .unwrap();
    miner.wallet.catch_up(&behind, NOW).unwrap();
    miner.take_back(1);
    miner.chain.mine(Vec::new());

    miner.wallet.catch_up(&miner.chain, NOW).unwrap();

    let given_up = TransactionState::Inactive { is_abandoned: true };
    for txid in [reward, spending.txid()] {
        assert_eq!(miner.wallet.transactions()[&txid].state, given_up);
    }
}

/// A wallet read from its file is where the chain is, by the name of its last block: it looks where its transactions are all the same, once.
#[test]
fn derived_a_wallet_just_loaded_looks_once_for_its_transactions() {
    let mut miner = Miner::new();
    let (mut wallet, _) = wallet_of(&miner.file());
    let before = wallet.standing();

    let first = wallet.catch_up(&miner.chain, NOW).unwrap();
    let next = wallet.catch_up(&miner.chain, NOW).unwrap();

    assert_eq!(
        [before, wallet.standing()],
        [Standing::Unplaced, Standing::Placed]
    );
    let nothing_read = CatchUp::Scanned {
        first_height: 3,
        block_count: 0,
    };
    assert_eq!([first, next], [nothing_read, CatchUp::AlreadySynced]);
}

/// The wallet that is where the chain is asks and writes nothing twice.
#[test]
fn neutral_a_chain_at_rest_leaves_the_file_as_it_is() {
    let mut miner = Miner::new();
    let file = miner.file();
    let (mut wallet, writes) = wallet_of(&file);

    wallet.catch_up(&miner.chain, NOW).unwrap();

    assert_eq!(writes.lock().unwrap().len(), 0);
    assert_eq!(wallet.records(), &file);
}
