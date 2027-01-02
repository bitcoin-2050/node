//! A new node whose peer gives it a chain with a block that breaks a rule: it keeps the blocks before it, leaves the
//! peer, and serves from there, alone or with the next peer that comes.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::time::Duration;

use daemon::Daemon;
use serde_json::{Value, json};
use support::rpc_client;
use support::{
    AskedFor, CoinbaseClaim, ConnectedInOrder, PeerBehaviour, RegtestChain, ServedPeers,
    serve_connections,
};

/// The blocks that every chain of these tests begins with, the last ones with payments.
const COMMON_HEIGHT: u32 = 103;
/// The coins on the disk rather than in memory.
const COINS_ON_THE_DISK: &str = "-utxo-state=disk";
const COINS_IN_MEMORY: &str = "-utxo-state=memory";
/// More times than a node calls a peer it named, in one test.
const MOST_CALLS: usize = 1_000;
/// Far more than a loaded machine needs.
const WAIT_MS: u64 = 60_000;

fn common_chain() -> RegtestChain {
    let chain = RegtestChain::with_spends();
    assert_eq!(chain.tip_height(), COMMON_HEIGHT);
    chain
}

/// The common blocks, one whose coinbase takes a satoshi too many, and two on it.
fn chain_with_an_invalid_block() -> RegtestChain {
    let mut chain = common_chain();
    chain.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    chain.mine_empty_blocks(2);
    chain
}

/// A new node, and the one peer that it is told of, which gives `chain`.
fn new_node_given(
    name: &str,
    chain: &RegtestChain,
    coins_place: &'static str,
) -> (Daemon, ServedPeers) {
    let (address, peer) = serve_connections(chain, PeerBehaviour::Honest, MOST_CALLS);
    let only_peer = format!("-connect={address}");
    let node = Daemon::start_with(name, &[&only_peer, coins_place]);
    (node, peer)
}

/// Waits until the active chain of `node` has the last block of `chain` at `height`.
fn wait_for_block(node: &mut Daemon, chain: &RegtestChain, height: u32) {
    let expected = chain.tip_at(height).block_hash.to_string();
    let reached = node.expect("waitforblock", &json!([expected, WAIT_MS]));
    assert_eq!(reached["hash"], json!(expected), "{reached}");
}

fn digest_of_the_coins(node: &mut Daemon) -> Value {
    node.expect("gettxoutsetinfo", &json!(["muhash"]))["muhash"].clone()
}

/// The coins after the last common block, by a node that nobody lied to.
fn expected_digest(name: &str) -> Value {
    let chain = common_chain();
    let (mut node, _peer) = new_node_given(name, &chain, COINS_IN_MEMORY);
    wait_for_block(&mut node, &chain, COMMON_HEIGHT);
    digest_of_the_coins(&mut node)
}

#[test]
fn passing_a_new_node_keeps_the_blocks_before_an_invalid_one_and_serves_its_miner() {
    let expected = expected_digest("refused-while-syncing-honest");
    let chain = chain_with_an_invalid_block();
    for coins_place in [COINS_IN_MEMORY, COINS_ON_THE_DISK] {
        let name = format!("refused-while-syncing{coins_place}");
        let (mut node, _peer) = new_node_given(&name, &chain, coins_place);

        wait_for_block(&mut node, &chain, COMMON_HEIGHT);

        let template = node.expect("getblocktemplate", &json!([{ "rules": ["segwit"] }]));
        assert_eq!(template["height"], json!(COMMON_HEIGHT + 1));
        assert_eq!(digest_of_the_coins(&mut node), expected);
        let first_invalid = chain.tip_at(COMMON_HEIGHT + 1).block_hash.to_string();
        let refused = node.call("getblock", &json!([first_invalid]));
        assert!(refused.is_err(), "{refused:?}");
    }
}

/// The rule is one of those checked on receipt, before the block goes to the validation.
#[test]
fn breaking_a_block_refused_on_receipt_costs_none_of_those_before_it() {
    let mut chain = common_chain();
    chain.mine_claiming_height(COMMON_HEIGHT + 7);
    chain.mine_empty_blocks(2);

    let (mut node, _peer) = new_node_given("refused-on-receipt", &chain, COINS_IN_MEMORY);

    wait_for_block(&mut node, &chain, COMMON_HEIGHT);
    let template = node.expect("getblocktemplate", &json!([{ "rules": ["segwit"] }]));
    assert_eq!(template["height"], json!(COMMON_HEIGHT + 1));
}

/// Nothing before the first block: the node stands at the genesis block, and serves from there.
#[test]
fn breaking_an_invalid_first_block_leaves_the_node_at_the_genesis_block() {
    let mut chain = RegtestChain::new();
    chain.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);

    let (mut node, _peer) = new_node_given("refused-first-block", &chain, COINS_IN_MEMORY);

    let first_block = chain.tip_at(1).block_hash.to_string();
    let invalid = wait_for_judged_branch(&mut node, &first_block);
    assert_eq!(invalid["status"], json!("invalid"));
    let template = node.expect("getblocktemplate", &json!([{ "rules": ["segwit"] }]));
    assert_eq!(template["height"], json!(1));
}

#[test]
fn neutral_a_chain_without_an_invalid_block_is_synced_to_its_end() {
    let mut chain = common_chain();
    chain.mine_empty_blocks(3);

    let (mut node, _peer) = new_node_given("not-refused", &chain, COINS_IN_MEMORY);

    wait_for_block(&mut node, &chain, COMMON_HEIGHT + 3);
}

/// The right chain comes from another peer, and leaves the wrong one under its last valid block: the node goes back on
/// its own blocks, then forward.
#[test]
fn inverse_the_chain_of_the_next_peer_is_followed_from_the_block_where_it_forks() {
    let wrong_chain = chain_with_an_invalid_block();
    let fork_height = COMMON_HEIGHT - 1;
    let blocks_to_the_fork = usize::try_from(fork_height).unwrap() + 1;
    let mut right_chain = common_chain().first_blocks(blocks_to_the_fork);
    right_chain.mine_empty_blocks(4);
    for coins_place in [COINS_IN_MEMORY, COINS_ON_THE_DISK] {
        let name = format!("refused-then-right{coins_place}");
        let (mut node, _wrong_peer) = new_node_given(&name, &wrong_chain, coins_place);
        wait_for_block(&mut node, &wrong_chain, COMMON_HEIGHT);
        let (address, _right_peer) =
            serve_connections(&right_chain, PeerBehaviour::Honest, MOST_CALLS);

        node.expect("addnode", &json!([address.to_string(), "onetry"]));

        wait_for_block(&mut node, &right_chain, right_chain.tip_height());
    }
}

/// Another peer is connected and a thousand blocks ahead when the wrong one is left: the sync goes on with it from the blocks
/// kept, in batches, and only its end is left to what follows the tip block after block.
#[test]
fn derived_the_sync_goes_on_with_a_peer_that_is_far_ahead() {
    const BLOCKS_AHEAD: u32 = 1_100;
    // The node is on its way along the wrong chain when the other peer connects, which it does before the first block comes.
    let order = ConnectedInOrder::once_the_first_is_asked_for(AskedFor::Blocks);
    let gives_slowly = PeerBehaviour::SlowLine {
        bytes_per_piece: 50,
        pause: Duration::from_millis(3),
    }
    .first_of(order);
    let connects_after_it = PeerBehaviour::Honest.second_of(order);
    let wrong_chain = chain_with_an_invalid_block();
    let mut right_chain = common_chain();
    right_chain.mine_empty_blocks(BLOCKS_AHEAD);
    let (wrong_address, _wrong_peer) = serve_connections(&wrong_chain, gives_slowly, MOST_CALLS);
    let (right_address, _right_peer) =
        serve_connections(&right_chain, connects_after_it, MOST_CALLS);
    let peers = [wrong_address, right_address].map(|address| format!("-connect={address}"));
    let mut node = Daemon::start_with("refused-far-behind", &[&peers[0], &peers[1]]);

    wait_for_block(&mut node, &right_chain, right_chain.tip_height());

    node.expect("stop", &json!([]));
    node.wait_until_it_leaves();
    let log = node.log();
    let right_tip = right_chain.tip();
    let start_of_the_follower = format!(
        "followed from {} (height {})",
        right_tip.block_hash, right_tip.height
    );
    assert!(log.contains("bad-cb-amount"), "the wrong chain never came");
    assert!(log.contains(&start_of_the_follower), "{log}");
}

/// The branch that ends with the block `tip_hash` among those the node knows, once it has judged that block: it knows its header before.
fn wait_for_judged_branch(node: &mut Daemon, tip_hash: &str) -> Value {
    const LOOKS: usize = 600;
    const BETWEEN_TWO_LOOKS: Duration = Duration::from_millis(100);
    for _ in 0..LOOKS {
        let tips = node.expect("getchaintips", &json!([]));
        let is_judged =
            |tip: &&Value| tip["hash"] == json!(tip_hash) && tip["status"] != json!("headers-only");
        if let Some(tip) = tips.as_array().unwrap().iter().find(is_judged) {
            return tip.clone();
        }
        std::thread::sleep(BETWEEN_TWO_LOOKS);
    }
    unreachable!("no branch of {tip_hash} that the node has judged is among the tips");
}

/// What was kept is on the disk: started again with nobody to ask, the node is where it was.
#[test]
fn derived_the_blocks_kept_outlive_a_restart_without_a_peer() {
    let chain = chain_with_an_invalid_block();
    for coins_place in [COINS_IN_MEMORY, COINS_ON_THE_DISK] {
        let name = format!("refused-restarted{coins_place}");
        let (mut node, _peer) = new_node_given(&name, &chain, coins_place);
        wait_for_block(&mut node, &chain, COMMON_HEIGHT);
        let digest = digest_of_the_coins(&mut node);

        node.restart(&["-connect=0", coins_place]);

        assert_eq!(
            node.expect("getblockcount", &json!([])),
            json!(COMMON_HEIGHT)
        );
        assert_eq!(digest_of_the_coins(&mut node), digest);
    }
}
