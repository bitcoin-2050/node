//! The template made on a block before the verdict, against the one computed once the block is connected.

use std::time::Duration;

use bitcoin2050_block_template::identifier_tables::IdentifierSet;
use bitcoin2050_block_template::{AssemblerOptions, BlockTemplate};
use bitcoin2050_consensus::UnixTimeSeconds;
use bitcoin2050_primitives::{
    Block, BlockHeader, IdentifiedBlock, OutPoint, SerializedAmount, Transaction,
    TransactionEncoding, TransactionInput, TransactionOutput, Txid, Witness,
};
use bitcoin2050_utxo_store::{Coin, OutPoint as SetOutPoint};
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::test_support::SeededRandom;

use super::awaited::{AskedAhead, Waiting};
use super::node_chain::NodeTemplateChain;
use super::young_payments::YoungPayments;
use super::{ConfirmedTemplate, MiningService, PreparedTemplate};
use crate::active_chain::ActiveChain;
use crate::chain::ChainName;
use crate::clock::Instant;
use crate::mempool::Mempool;
use crate::mempool::chain_view::ChainCoin;
use crate::mempool::options::MempoolOptions;
use crate::mempool::service::SharedMempool;
use crate::test_mempool::{
    NOW_SECONDS, TEST_COIN_VALUE_SATS, TestChain, accept, confirmed_outpoint, output_of, spending,
};

/// The blocks drawn and compared.
const RANDOM_BLOCKS: u64 = 1_000;
const CONFIRMED_COINS: u8 = 40;
const MEMPOOL_TRANSACTIONS: usize = 30;
/// Past the maturity of the coins.
pub(super) const TIP_HEIGHT: u32 = 200;

/// A chain, its coins, and a mempool on them.
pub(super) struct Scene {
    pub(super) active: ActiveChain,
    pub(super) coins: TestChain,
    pub(super) mempool: SharedMempool,
    pub(super) service: MiningService,
    /// What the mempool holds, parents first.
    held: Vec<Transaction>,
    /// The confirmed coins nobody spends yet.
    free: Vec<OutPoint>,
}

pub(super) fn regtest_chain() -> ActiveChain {
    let mut active = ActiveChain::default();
    let mut header = ChainName::Regtest.p2p_network().genesis_header();
    active.push(header);
    for nonce in 1..=TIP_HEIGHT {
        header = BlockHeader {
            previous_block_hash: header.block_hash(),
            time: header.time + 600,
            nonce,
            ..header
        };
        active.push(header);
    }
    active
}

/// A mempool of transactions drawn at random: each spends one or two coins, confirmed or not, at a fee of its own.
pub(super) fn scene(random: &mut SeededRandom) -> Scene {
    let mut coins = TestChain::with_coins(CONFIRMED_COINS);
    coins.tip_height = TIP_HEIGHT;
    let mut free: Vec<(OutPoint, u64)> = (0..CONFIRMED_COINS)
        .map(|index| (confirmed_outpoint(index), TEST_COIN_VALUE_SATS))
        .collect();
    let mut mempool = Mempool::new(MempoolOptions::default());
    let mut held = Vec::new();
    for _ in 0..MEMPOOL_TRANSACTIONS {
        let (mut spent, mut value_sats) = (Vec::new(), 0);
        for _ in 0..random.between_one_and(2) {
            let (outpoint, coin_sats) = free.swap_remove(random.below(free.len()));
            spent.push(outpoint);
            value_sats += coin_sats;
        }
        let fee_sats = 500 * u64::try_from(random.between_one_and(12)).unwrap();
        let output_count = u64::try_from(random.between_one_and(3)).unwrap();
        let each_sats = value_sats.saturating_sub(fee_sats) / output_count;
        let values = vec![each_sats; usize::try_from(output_count).unwrap()];
        let transaction = spending(&spent, &values);
        if accept(&mut mempool, &coins, &transaction).is_err() {
            continue;
        }
        for output_index in 0..u32::try_from(output_count).unwrap() {
            free.push((output_of(&transaction, output_index), each_sats));
        }
        held.push(transaction);
    }
    let is_confirmed = |outpoint: &OutPoint| coins.coins.contains_key(outpoint);
    let free = free.into_iter().map(|(outpoint, _)| outpoint);
    let free = free.filter(is_confirmed).collect();
    let mempool = SharedMempool::new(mempool);
    Scene {
        active: regtest_chain(),
        coins,
        service: MiningService::new(ChainName::Regtest, Some(mempool.clone())),
        mempool,
        held,
        free,
    }
}

fn coinbase() -> Transaction {
    Transaction {
        version: 1,
        inputs: vec![TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig: vec![0x02, 0xc9, 0x00],
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: vec![0x51].into(),
        }],
        lock_time: 0,
    }
}

impl Scene {
    /// A block of some held transactions, each with those it spends, and at times of others the mempool never saw:
    /// one that takes the coins of a held transaction, one that takes a free coin.
    fn random_block(&self, random: &mut SeededRandom) -> IdentifiedBlock {
        let mut transactions = vec![coinbase()];
        let mut mined: Vec<Txid> = Vec::new();
        let mut left_out = Vec::new();
        for transaction in &self.held {
            let has_its_parents = transaction.inputs.iter().all(|input| {
                let outpoint = &input.previous_output;
                self.coins.coins.contains_key(outpoint) || mined.contains(&outpoint.txid)
            });
            if has_its_parents && random.below(3) > 0 {
                mined.push(transaction.identifiers().txid);
                transactions.push(transaction.clone());
            } else if has_its_parents {
                left_out.push(transaction);
            }
        }
        if !left_out.is_empty() && random.below(2) == 0 {
            let robbed = left_out[random.below(left_out.len())];
            transactions.push(spending(&[robbed.inputs[0].previous_output], &[1_000]));
        }
        if let Some(outpoint) = self.free.first() {
            transactions.push(spending(&[*outpoint], &[2_000]));
        }
        self.block_of(transactions)
    }

    pub(super) fn block_of(&self, transactions: Vec<Transaction>) -> IdentifiedBlock {
        let parent = self.active.tip().unwrap();
        let mut block = Block {
            header: BlockHeader {
                previous_block_hash: parent.block_hash,
                time: parent.header.time + 600,
                ..parent.header
            },
            transactions,
        };
        block.header.merkle_root = block.compute_merkle_root().root();
        let bytes = block.encode(TransactionEncoding::WithWitness);
        Block::decode_exact_with_identifiers(&bytes).unwrap()
    }

    fn prepared_on(&self, block: &IdentifiedBlock) -> Option<PreparedTemplate> {
        let block_hash = block.block().header.block_hash();
        let now = UnixTimeSeconds::new(NOW_SECONDS);
        let waiting = Waiting::default();
        let awaited = &waiting.awaited();
        let asked = AskedAhead { now, awaited };
        let prepared =
            self.service
                .template_after_block(self.active.headers(), block, block_hash, asked);
        prepared.unwrap()
    }

    /// The template started on the announcement of `block`, of whose transactions `confirmed` are known.
    fn announced(
        &self,
        block: &IdentifiedBlock,
        confirmed: IdentifierSet<Txid>,
    ) -> Option<PreparedTemplate> {
        let now = UnixTimeSeconds::new(NOW_SECONDS);
        let header = block.block().header;
        let waiting = Waiting::default();
        let awaited = &waiting.awaited();
        let asked = AskedAhead { now, awaited };
        let started = self.service.template_after_announcement(
            self.active.headers(),
            header,
            confirmed,
            asked,
        );
        started.unwrap()
    }

    /// The block becomes the tip, as the follower makes it.
    fn connect(&mut self, block: &IdentifiedBlock) {
        self.active.push(block.block().header);
        for transaction in &block.block().transactions {
            self.coins.confirm(transaction);
        }
        self.coins.tip_height = self.active.tip_height();
        let transactions = block.block().transactions.iter();
        let txids = block
            .identifiers()
            .iter()
            .map(|identifiers| identifiers.txid);
        self.mempool
            .write()
            .remove_for_block(
                transactions.zip(txids),
                self.active.tip_height(),
                NOW_SECONDS,
            )
            .unwrap();
    }

    /// The block becomes the tip, and the template `prepared` on it the one served, as the follower does it.
    fn serve_ahead(&mut self, block: &IdentifiedBlock, prepared: PreparedTemplate) {
        self.connect(block);
        self.mempool.write().count_new_tip();
        let state = self.state();
        let chain = NodeTemplateChain::new(self.service.parameters(), &self.active, &state);
        let confirmed = prepared.confirmed_by(&chain).unwrap();
        self.service.serve_confirmed(confirmed);
    }

    /// A payment that the mempool did not have comes.
    pub(super) fn take_a_payment(&mut self) -> Txid {
        let payment = spending(&[self.free.remove(0)], &[TEST_COIN_VALUE_SATS - 5_000]);
        accept(&mut self.mempool.write(), &self.coins, &payment).unwrap();
        payment.identifiers().txid
    }

    /// Whether whoever asks `seconds_later` is given the template kept.
    fn is_fresh(&self, seconds_later: i64) -> bool {
        let tip = self.active.tip().unwrap().block_hash;
        let now = UnixTimeSeconds::new(NOW_SECONDS + seconds_later);
        self.service.is_template_fresh(&tip, now)
    }

    /// The confirmed coins, as the state holds them.
    pub(super) fn state(&self) -> PreparedSet {
        let mut held = Vec::new();
        for (outpoint, coin) in &self.coins.coins {
            let key = SetOutPoint {
                txid: *outpoint.txid.as_hash().as_bytes(),
                output_index: outpoint.output_index,
            };
            let coin = Coin {
                height: coin.height.min(self.active.tip_height()),
                is_coinbase: coin.is_coinbase,
                amount_sats: coin.amount_sats,
                script_pubkey: coin.script_pubkey.as_slice().into(),
            };
            held.push((key, coin));
        }
        PreparedSet::holding(&held).unwrap()
    }

    pub(super) fn computed_on(&self, state: &PreparedSet) -> BlockTemplate {
        let chain = NodeTemplateChain::new(self.service.parameters(), &self.active, state);
        let now = UnixTimeSeconds::new(NOW_SECONDS);
        self.service
            .build_ipc_template(&chain, now, AssemblerOptions::DEFAULT)
            .unwrap()
    }

    /// Nothing mined already, and no parent missing: each input spends a confirmed coin, or one created before it in
    /// the template.
    pub(super) fn assert_mineable(&self, template: &BlockTemplate, block: &IdentifiedBlock) {
        let mut created: Vec<Txid> = Vec::new();
        for entry in &template.transactions {
            let txid = entry.identifiers.txid;
            assert!(block.identifiers().iter().all(|mined| mined.txid != txid));
            for input in &entry.transaction.inputs {
                let outpoint = &input.previous_output;
                let is_there = self.coins.coins.contains_key(outpoint);
                assert!(is_there || created.contains(&outpoint.txid), "{outpoint:?}");
            }
            created.push(txid);
        }
    }
}

#[test]
fn passing_the_template_before_the_verdict_is_the_one_after_it_on_a_thousand_random_blocks() {
    let mut taken_count = 0;
    for seed in 0..RANDOM_BLOCKS {
        let mut random = SeededRandom::new(seed);
        let mut scene = scene(&mut random);
        let block = scene.random_block(&mut random);

        let prepared = scene.prepared_on(&block).expect("memory is enough");
        scene.connect(&block);

        let state = scene.state();
        let chain = NodeTemplateChain::new(scene.service.parameters(), &scene.active, &state);
        let confirmed = prepared.confirmed_by(&chain).expect("a sound template");
        assert_eq!(
            *confirmed.template(),
            scene.computed_on(&state),
            "seed {seed}"
        );
        scene.assert_mineable(confirmed.template(), &block);
        taken_count += confirmed.template().transactions.len();
    }
    // The comparison is of templates that hold something.
    assert!(taken_count > 5_000, "{taken_count} transactions in all");
}

/// The coins of a transaction that stays are no longer known by heart: no template rather than a wrong one.
#[test]
fn breaking_a_coin_that_the_memory_lacks_leaves_no_template() {
    let mut random = SeededRandom::new(1);
    let scene = scene(&mut random);
    let block = scene.block_of(vec![coinbase()]);
    assert!(scene.prepared_on(&block).is_some());

    scene.mempool.write().release_confirmed_coins();

    assert!(scene.prepared_on(&block).is_none());
}

/// A coin the template would create a second time stands in the state: BIP30 forbids it, and only the state knows.
#[test]
fn breaking_a_coin_that_stands_already_takes_the_template_back() {
    let mut random = SeededRandom::new(2);
    let mut scene = scene(&mut random);
    let block = scene.block_of(vec![coinbase()]);
    let prepared = scene.prepared_on(&block).unwrap();
    scene.connect(&block);
    let repeated = OutPoint {
        txid: scene.held[0].identifiers().txid,
        output_index: 0,
    };
    let any_coin = scene.coins.coins[&confirmed_outpoint(0)].clone();
    scene.coins.coins.insert(repeated, any_coin);

    let state = scene.state();
    let chain = NodeTemplateChain::new(scene.service.parameters(), &scene.active, &state);

    assert!(prepared.confirmed_by(&chain).is_none());
}

#[test]
fn neutral_a_template_made_ahead_leaves_the_mempool_as_it_was() {
    let mut random = SeededRandom::new(3);
    let scene = scene(&mut random);
    let block = scene.random_block(&mut random);
    let (txids, updates) = {
        let mempool = scene.mempool.read();
        (mempool.txids(), mempool.transactions_updated())
    };

    scene.prepared_on(&block).unwrap();

    let mempool = scene.mempool.read();
    assert_eq!(mempool.txids(), txids);
    assert_eq!(mempool.transactions_updated(), updates);
}

/// A block refused in the end changes nothing: the template on the block before is made as if nothing had been.
#[test]
fn inverse_a_block_refused_leaves_the_template_of_the_tip() {
    let mut random = SeededRandom::new(4);
    let scene = scene(&mut random);
    let state = scene.state();
    let before = scene.computed_on(&state);
    let refused = scene.random_block(&mut random);

    drop(scene.prepared_on(&refused));

    assert_eq!(scene.computed_on(&state), before);
}

/// A miner who asks on a new block when nothing has come since is given the template made ahead, at once.
#[test]
fn passing_the_template_made_ahead_is_served_while_no_payment_comes() {
    let mut random = SeededRandom::new(5);
    let mut scene = scene(&mut random);
    let block = scene.random_block(&mut random);
    let prepared = scene.prepared_on(&block).unwrap();

    scene.serve_ahead(&block, prepared);

    assert!(scene.is_fresh(0));
    assert!(scene.is_fresh(60));
}

/// Nobody asked for the template made ahead: the first who does, in the same second, is given what came after the block.
#[test]
fn breaking_a_template_made_ahead_is_not_served_without_the_payment_that_came_after_it() {
    let mut random = SeededRandom::new(5);
    let mut scene = scene(&mut random);
    let block = scene.block_of(vec![coinbase()]);
    let prepared = scene.prepared_on(&block).unwrap();
    scene.serve_ahead(&block, prepared);

    let payment = scene.take_a_payment();

    assert!(!scene.is_fresh(0));
    let state = scene.state();
    let chain = NodeTemplateChain::new(scene.service.parameters(), &scene.active, &state);
    let now = UnixTimeSeconds::new(NOW_SECONDS);
    scene.service.refresh_template(&chain, now).unwrap();
    let work = scene.service.last_work().unwrap();
    let mut transactions = work.template().transactions.iter();
    assert!(transactions.any(|entry| entry.identifiers.txid == payment));
}

/// A payment taken between the making of the template and the verdict on its block is not in it either.
#[test]
fn derived_a_payment_that_came_before_the_verdict_has_the_template_made_anew() {
    let mut random = SeededRandom::new(5);
    let mut scene = scene(&mut random);
    let block = scene.block_of(vec![coinbase()]);
    let prepared = scene.prepared_on(&block).unwrap();
    scene.take_a_payment();

    scene.serve_ahead(&block, prepared);

    assert!(!scene.is_fresh(0));
}

/// The template made for a request is still given for five seconds, whatever comes.
#[test]
fn neutral_a_template_made_for_a_request_is_given_again_for_five_seconds() {
    let mut random = SeededRandom::new(5);
    let mut scene = scene(&mut random);
    let state = scene.state();
    let chain = NodeTemplateChain::new(scene.service.parameters(), &scene.active, &state);
    let now = UnixTimeSeconds::new(NOW_SECONDS);
    scene.service.refresh_template(&chain, now).unwrap();

    scene.take_a_payment();

    assert!(scene.is_fresh(5));
    assert!(!scene.is_fresh(6));
}

/// A pool judges itself whether new fees are worth a job: it is given those of the last second, not of the last five.
#[test]
fn derived_a_pool_is_given_the_payments_that_came_more_than_a_second_ago() {
    let mut random = SeededRandom::new(5);
    let mut scene = scene(&mut random);
    let state = scene.state();
    let chain = NodeTemplateChain::new(scene.service.parameters(), &scene.active, &state);
    let later = |second| UnixTimeSeconds::new(NOW_SECONDS + second);
    scene.service.refresh_template(&chain, later(0)).unwrap();
    scene.service.let_go_of_what_is_old_for_a_pool(later(60));
    assert!(scene.is_fresh(60), "no payment came: nothing is old");

    scene.service.tip_changed();
    scene.service.refresh_template(&chain, later(0)).unwrap();
    scene.take_a_payment();

    scene.service.let_go_of_what_is_old_for_a_pool(later(1));
    assert!(scene.is_fresh(1));
    scene.service.let_go_of_what_is_old_for_a_pool(later(2));
    assert!(!scene.is_fresh(2));
}

/// The number of transactions told to leave is that of the mempool's own count, once they have.
#[test]
fn derived_the_leaving_foretold_are_those_that_leave() {
    for seed in 0..100 {
        let mut random = SeededRandom::new(seed);
        let mut scene = scene(&mut random);
        let block = scene.random_block(&mut random);
        let prepared = scene.prepared_on(&block).unwrap();
        let held_before = scene.mempool.read().len();
        scene.connect(&block);
        let state = scene.state();
        let chain = NodeTemplateChain::new(scene.service.parameters(), &scene.active, &state);

        let confirmed = prepared.confirmed_by(&chain).unwrap();

        let left = held_before - scene.mempool.read().len();
        assert_eq!(confirmed.leaving_count(), left, "seed {seed}");
    }
}

/// Each coin that the final check reads from memory is, to the satoshi, the one the state holds once the block is
/// connected: one read too rich would let a template claim more than its fees.
#[test]
fn derived_every_coin_read_before_the_verdict_is_the_one_of_the_state_after_it() {
    let mut created_by_the_block = 0;
    for seed in 0..200 {
        let mut random = SeededRandom::new(seed);
        let mut scene = scene(&mut random);
        let block = scene.random_block(&mut random);
        let height = scene.active.tip_height() + 1;
        let foretold: Vec<(OutPoint, ChainCoin)> = {
            let mempool = scene.mempool.read();
            let after_block = mempool.after_block(&block, height).unwrap();
            let inputs = scene.held.iter().flat_map(|held| &held.inputs);
            let outpoints = inputs.map(|input| input.previous_output);
            let read =
                |outpoint: OutPoint| Some((outpoint, after_block.confirmed_coin(&outpoint)?));
            outpoints.filter_map(read).collect()
        };

        scene.connect(&block);

        for (outpoint, coin) in foretold {
            // Spent by the block, it is no coin of the next one.
            let Some(held) = scene.coins.coins.get(&outpoint) else {
                continue;
            };
            assert_eq!(coin.amount_sats, held.amount_sats, "seed {seed}");
            assert_eq!(coin.script_pubkey, held.script_pubkey, "seed {seed}");
            assert_eq!(coin.height, held.height.min(height), "seed {seed}");
            assert_eq!(coin.is_coinbase, held.is_coinbase, "seed {seed}");
            created_by_the_block += usize::from(coin.height == height);
        }
    }
    assert!(
        created_by_the_block > 100,
        "{created_by_the_block} coins of the blocks"
    );
}

/// A miner that was waiting for the block takes the work made for it, although payments came since, and is given them a
/// moment later.
#[test]
fn passing_a_miner_that_was_waiting_is_given_the_template_made_ahead_whatever_came_since() {
    let mut random = SeededRandom::new(5);
    let mut scene = scene(&mut random);
    let block = scene.block_of(vec![coinbase()]);
    let waiting = scene.service.note_waiting_miner();
    let prepared = scene.prepared_on(&block).unwrap();
    scene.serve_ahead(&block, prepared);
    drop(waiting);

    scene.take_a_payment();

    assert!(scene.is_fresh(0));
    assert!(scene.is_fresh(1));
    assert!(!scene.is_fresh(2));
}

/// Nobody waits any more when the block comes: the next to ask is given every payment.
#[test]
fn neutral_a_miner_that_no_longer_waits_changes_nothing() {
    let mut random = SeededRandom::new(5);
    let mut scene = scene(&mut random);
    let block = scene.block_of(vec![coinbase()]);
    drop(scene.service.note_waiting_miner());
    let prepared = scene.prepared_on(&block).unwrap();
    scene.serve_ahead(&block, prepared);

    scene.take_a_payment();

    assert!(!scene.is_fresh(0));
}

/// Another block became the tip meanwhile: no template of the one that lost is given, not even a part of one.
#[test]
fn breaking_a_template_nobody_waits_for_any_more_is_not_given() {
    let mut random = SeededRandom::new(7);
    let scene = scene(&mut random);
    let block = scene.block_of(Vec::new());
    let (header, block_hash) = (block.block().header, block.block().header.block_hash());
    let (headers, now) = (scene.active.headers(), UnixTimeSeconds::new(NOW_SECONDS));
    let waiting = Waiting::default();
    let awaited = waiting.awaited();
    drop(waiting);
    let asked = AskedAhead {
        now,
        awaited: &awaited,
    };

    let after_block = scene
        .service
        .template_after_block(headers, &block, block_hash, asked);
    let after_announcement =
        scene
            .service
            .template_after_announcement(headers, header, IdentifierSet::default(), asked);

    assert!(after_block.unwrap().is_none());
    assert!(after_announcement.unwrap().is_none());
    // The mempool is free.
    drop(scene.mempool.write());
}

/// The version that the operator of a test chain chose is in a template made before the verdict too.
#[test]
fn derived_the_version_asked_for_is_in_a_template_made_ahead() {
    const ASKED: i32 = 1_337;
    let mut scene = scene(&mut SeededRandom::new(1));
    scene.service = scene.service.with_block_version(Some(ASKED));
    let block = scene.block_of(Vec::new());

    let prepared = scene.prepared_on(&block).unwrap();

    assert_eq!(prepared.work.template().header.version, ASKED);
}

/// The transactions of `block` that the mempool holds, as a short announcement finds them.
fn found_by_the_announcement(scene: &Scene, block: &IdentifiedBlock) -> IdentifierSet<Txid> {
    let mempool = scene.mempool.read();
    let txids = block.identifiers().iter().map(|found| found.txid);
    txids.filter(|txid| mempool.contains_txid(txid)).collect()
}

/// The template of an announcement, some transactions of the block unknown: it is the very one of the block when none of
/// them takes a coin that the mempool spends, and is known not to be when one does.
#[test]
fn derived_the_template_of_an_announcement_is_that_of_its_block_or_known_not_to_be() {
    let (mut same_count, mut other_count) = (0, 0);
    for seed in 0..RANDOM_BLOCKS {
        let mut random = SeededRandom::new(seed);
        let scene = scene(&mut random);
        let block = scene.random_block(&mut random);
        let confirmed = found_by_the_announcement(&scene, &block);
        let spent = scene.mempool.read().spent_outside_of(&confirmed, &block);
        let started = scene.announced(&block, confirmed).unwrap();

        let whole = scene.prepared_on(&block).unwrap();

        let Some(spent) = spent else {
            other_count += 1;
            continue;
        };
        same_count += 1;
        assert_eq!(
            started.work.template(),
            whole.work.template(),
            "seed {seed}"
        );
        assert_eq!(started.leaving_count, whole.leaving_count, "seed {seed}");
        assert!(!started.spends_any(&spent), "seed {seed}");
    }
    assert!(
        same_count > 100 && other_count > 100,
        "{same_count} {other_count}"
    );
}

/// The announcement did not find a payment that is held, two of them sharing its short name: it would stay in the work.
#[test]
fn breaking_a_held_payment_that_the_announcement_did_not_find_is_seen_when_the_block_comes() {
    let mut random = SeededRandom::new(5);
    let scene = scene(&mut random);
    let block = scene.block_of(vec![coinbase(), scene.held[0].clone()]);

    let spent = scene
        .mempool
        .read()
        .spent_outside_of(&IdentifierSet::default(), &block);

    assert_eq!(spent, None);
}

/// A payment taken for one of the block is not in it: it would be missing from the work.
#[test]
fn breaking_a_payment_taken_for_one_of_the_block_is_seen_when_the_block_comes() {
    let mut random = SeededRandom::new(5);
    let scene = scene(&mut random);
    let block = scene.block_of(vec![coinbase()]);
    let mistaken = [scene.held[0].identifiers().txid].into_iter().collect();

    let spent = scene.mempool.read().spent_outside_of(&mistaken, &block);

    assert_eq!(spent, None);
}

/// A payment of the work left the mempool while the block was on its way, and the block takes its coin: the mempool no
/// longer says so, the work does.
#[test]
fn breaking_a_work_whose_coin_the_block_takes_is_seen_without_the_mempool() {
    let mut random = SeededRandom::new(5);
    let scene = scene(&mut random);
    let empty_block = scene.block_of(vec![coinbase()]);
    let started = scene
        .announced(&empty_block, IdentifierSet::default())
        .unwrap();
    let taken = started.work.template().transactions[0].transaction.inputs[0].previous_output;

    assert!(started.spends_any(&[taken]));
    assert!(!started.spends_any(&[confirmed_outpoint(u8::MAX)]));
}

/// The block is told before its template is made: whoever asks meanwhile waits for that template, and is not made another. He
/// has it when it comes, and not at the end of the longest wait.
#[test]
fn passing_who_asks_before_the_template_is_made_waits_for_it() {
    let mut random = SeededRandom::new(5);
    let mut scene = scene(&mut random);
    let block = scene.random_block(&mut random);
    let prepared = scene.prepared_on(&block).unwrap();
    let tip = block.block().header.block_hash();
    scene.service.expect_template_on(tip);

    let is_given_at_once = std::thread::scope(|scope| {
        let service = &scene.service;
        let asking = scope.spawn(move || {
            let asked_at = Instant::now();
            service.wait_for_template_on_its_way(&tip);
            asked_at.elapsed()
        });
        std::thread::sleep(Duration::from_millis(50));
        let has_waited = !asking.is_finished();
        service.serve_confirmed(ConfirmedTemplate(prepared));
        assert!(asking.join().unwrap() < super::LONGEST_WAY_OF_A_TEMPLATE);
        has_waited
    });
    scene.connect(&block);
    scene.mempool.write().count_new_tip();

    assert!(is_given_at_once);
    assert!(scene.is_fresh(0));
}

/// The template does not come after all: whoever waits is let go at once, for one to be made.
#[test]
fn breaking_a_template_that_does_not_come_keeps_nobody_waiting() {
    let mut random = SeededRandom::new(5);
    let scene = scene(&mut random);
    let tip = scene.active.tip().unwrap().block_hash;
    scene.service.expect_template_on(tip);
    scene.service.tip_changed();
    let started = Instant::now();

    scene.service.wait_for_template_on_its_way(&tip);

    assert!(started.elapsed() < super::LONGEST_WAY_OF_A_TEMPLATE / 2);
    assert!(!scene.is_fresh(0));
}

/// Who asks on another block is not concerned.
#[test]
fn neutral_a_template_on_its_way_keeps_nobody_waiting_on_another_block() {
    let mut random = SeededRandom::new(5);
    let scene = scene(&mut random);
    let block = scene.random_block(&mut random);
    scene
        .service
        .expect_template_on(block.block().header.block_hash());
    let tip = scene.active.tip().unwrap().block_hash;
    let started = Instant::now();

    scene.service.wait_for_template_on_its_way(&tip);

    assert!(started.elapsed() < super::LONGEST_WAY_OF_A_TEMPLATE / 2);
}

/// A miner was waiting when the block was told, and has its answer before the template is made: the template is still kept
/// for it.
#[test]
fn derived_a_miner_told_before_the_template_is_made_is_still_given_it() {
    let mut random = SeededRandom::new(5);
    let mut scene = scene(&mut random);
    let block = scene.block_of(vec![coinbase()]);
    let prepared = scene.prepared_on(&block).unwrap();
    let waiting = scene.service.note_waiting_miner();
    let tip = block.block().header.block_hash();
    scene.service.expect_template_on(tip);
    drop(waiting);

    scene.serve_ahead(&block, prepared);
    scene.take_a_payment();

    assert!(scene.is_fresh(0));
}

/// Younger than this, a payment is left out of the templates in the scenes that leave some out.
const LEAST_PAYMENT_AGE: Duration = Duration::from_millis(500);
/// Far enough from the instant of a template, before or after, for the time that a test takes not to count.
const FAR_FROM_THE_TEMPLATE: Duration = Duration::from_secs(10);

impl Scene {
    /// The same scene, whose templates leave out the payments that have just come.
    pub(super) fn leaving_young_payments(self) -> Scene {
        let young_payments = YoungPayments::LeftWhenYoungerThan(LEAST_PAYMENT_AGE);
        let service = MiningService::new(ChainName::Regtest, Some(self.mempool.clone()))
            .leaving_young_payments(young_payments);
        Scene { service, ..self }
    }

    /// Has one held payment in three come a moment ago, and the others long before; gives the young ones.
    pub(super) fn age_the_payments(&self, random: &mut SeededRandom) -> Vec<Txid> {
        let now = Instant::now();
        let mut young = Vec::new();
        let mut mempool = self.mempool.write();
        for transaction in &self.held {
            let txid = transaction.identifiers().txid;
            if random.below(3) == 0 {
                // Not yet come by the clock of the template: young however long the test takes.
                mempool.set_arrival_for_tests(&txid, now + FAR_FROM_THE_TEMPLATE);
                young.push(txid);
            } else {
                mempool.set_arrival_for_tests(&txid, now - FAR_FROM_THE_TEMPLATE);
            }
        }
        young
    }

    /// Has every held payment come long before.
    pub(super) fn let_the_payments_grow_old(&self) {
        let long_before = Instant::now() - FAR_FROM_THE_TEMPLATE;
        let mut mempool = self.mempool.write();
        for transaction in &self.held {
            mempool.set_arrival_for_tests(&transaction.identifiers().txid, long_before);
        }
    }
}

/// On random blocks, over payments that spend one another: nothing young is taken, and what is taken has all that it spends.
#[test]
fn passing_a_template_made_ahead_leaves_out_the_young_payments_and_stays_mineable() {
    const SCENES: u64 = 200;
    let (mut taken_count, mut young_count) = (0, 0);
    for seed in 0..SCENES {
        let mut random = SeededRandom::new(seed);
        let mut scene = scene(&mut random).leaving_young_payments();
        let young = scene.age_the_payments(&mut random);
        let block = scene.random_block(&mut random);

        let prepared = scene.prepared_on(&block).expect("memory is enough");
        scene.connect(&block);

        let template = prepared.work.template();
        scene.assert_mineable(template, &block);
        let taken = template.transactions.iter();
        let young_taken = taken.filter(|entry| young.contains(&entry.identifiers.txid));
        assert_eq!(young_taken.count(), 0, "seed {seed}");
        taken_count += template.transactions.len();
        young_count += young.len();
    }
    // Templates that hold something, of mempools where something was young.
    assert!(taken_count > 100, "{taken_count} transactions in all");
    assert!(young_count > 500, "{young_count} young payments in all");
}

/// What was left out is owed to the next template: the one made ahead is not kept as that of a mempool that did not change.
#[test]
fn derived_a_template_made_ahead_without_the_young_payments_is_made_anew_when_asked() {
    let mut random = SeededRandom::new(5);
    let mut scene = scene(&mut random).leaving_young_payments();
    let young = scene.age_the_payments(&mut random);
    assert_ne!(young, [] as [Txid; 0]);
    let block = scene.block_of(vec![coinbase()]);
    let prepared = scene.prepared_on(&block).expect("memory is enough");

    scene.serve_ahead(&block, prepared);

    assert!(!scene.is_fresh(0));
}
