//! What the operator asks of the chain: `invalidateblock`, `reconsiderblock`, `preciousblock` and
//! `submitheader`, on the node itself.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::path::Path;

use bitcoin2050::rpc::json::{decode_hex, hex_string};
use bitcoin2050_primitives::{Block, Transaction, TransactionEncoding, compute_merkle_root};
use daemon::{Daemon, Network, fresh_directory, refusal_to_go_on};
use serde_json::{Value, json};

const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// Another one: a block made in the same second for the same address is the same block.
const OTHER_ADDRESS: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";
const ALONE: [&str; 1] = ["-connect=0"];
const INVALID_ADDRESS_OR_KEY: i64 = -5;
const INVALID_PARAMETER: i64 = -8;
const DATABASE_ERROR: i64 = -20;
const DESERIALIZATION_ERROR: i64 = -22;
const VERIFY_ERROR: i64 = -25;
const HEADER_LETTERS: usize = 160;

fn mine(daemon: &mut Daemon, count: u32) -> Vec<Value> {
    let hashes = daemon.expect("generatetoaddress", &json!([count, FOREIGN_ADDRESS]));
    hashes.as_array().unwrap().clone()
}

/// A block unlike those of [`mine`].
fn mine_another(daemon: &mut Daemon) -> Value {
    daemon.expect("generatetoaddress", &json!([1, OTHER_ADDRESS]))[0].clone()
}

fn order(daemon: &mut Daemon, method: &str, block_hash: &Value) {
    assert_eq!(daemon.expect(method, &json!([block_hash])), Value::Null);
}

fn tip(daemon: &mut Daemon) -> Value {
    daemon.expect("getbestblockhash", &json!([]))
}

/// The state of the chain that ends at `block_hash`, in `getchaintips`.
fn standing_of(daemon: &mut Daemon, block_hash: &Value) -> Value {
    let tips = daemon.expect("getchaintips", &json!([]));
    let of_it = tips
        .as_array()
        .unwrap()
        .iter()
        .find(|end| &end["hash"] == block_hash);
    of_it.map_or(Value::Null, |end| end["status"].clone())
}

/// What the next block of the tip would be, its work not given to the chain.
fn next_block(daemon: &mut Daemon) -> Block {
    let made = daemon.expect("generateblock", &json!([FOREIGN_ADDRESS, [], false]));
    let bytes = decode_hex(made["hex"].as_str().unwrap()).unwrap();
    Block::decode_exact(&bytes).unwrap()
}

/// `block` once something of it was changed: its root and its work, done again.
fn solved(mut block: Block) -> Block {
    let txids: Vec<_> = block.transactions.iter().map(Transaction::txid).collect();
    block.header.merkle_root = compute_merkle_root(&txids).root();
    // The target of this chain: a first bit of zero.
    while block.header.block_hash().as_hash().as_bytes()[31] > 0x7e {
        block.header.nonce += 1;
    }
    block
}

/// `block` as it is submitted.
fn text_of(block: &Block) -> String {
    hex_string(&block.encode(TransactionEncoding::WithWitness))
}

/// A block on the tip whose miner takes a satoshi too many, as it is submitted.
fn overpaid_block(daemon: &mut Daemon) -> String {
    let mut block = next_block(daemon);
    block.transactions[0].outputs[0].value.0 += 1;
    text_of(&solved(block))
}

/// Three blocks beside the last two of the chain, one more than it has: the miner of the first one takes a satoshi too many, and the two others
/// follow it. The chain grows by two blocks.
fn branch_on_an_overpaid_block(daemon: &mut Daemon) -> [String; 3] {
    let first = overpaid_block(daemon);
    let mut parent = Block::decode_exact(&decode_hex(&first).unwrap()).unwrap();
    let mut following = [String::new(), String::new()];
    for place in &mut following {
        mine_another(daemon);
        let mut block = next_block(daemon);
        block.header.previous_block_hash = parent.header.block_hash();
        parent = solved(block);
        *place = text_of(&parent);
    }
    let [second, third] = following;
    [first, second, third]
}

/// Two chains of as much work: the last block of each, the active one first. The node goes back to the
/// one it had before the other, once nothing is held against it.
fn two_equal_chains(daemon: &mut Daemon) -> (Value, Value) {
    let first = mine(daemon, 3);
    order(daemon, "invalidateblock", &first[2]);
    let second = mine_another(daemon);
    order(daemon, "reconsiderblock", &first[2]);
    (first[2].clone(), second)
}

#[test]
fn passing_a_block_refused_leaves_the_chain_with_all_that_follows_it() {
    let mut daemon = Daemon::start("orders-refused");
    let blocks = mine(&mut daemon, 5);

    order(&mut daemon, "invalidateblock", &blocks[2]);

    assert_eq!(tip(&mut daemon), blocks[1]);
    assert_eq!(standing_of(&mut daemon, &blocks[4]), "invalid");
    let instead = mine_another(&mut daemon);
    assert_eq!(daemon.expect("getblockcount", &json!([])), 3);
    assert_eq!(tip(&mut daemon), instead);
}

/// The order holds after a stop, and after a power cut.
#[test]
fn passing_a_block_refused_is_still_refused_after_a_start() {
    let mut daemon = Daemon::start("orders-restart");
    let blocks = mine(&mut daemon, 5);
    order(&mut daemon, "invalidateblock", &blocks[2]);

    daemon.restart(&ALONE);
    assert_eq!(tip(&mut daemon), blocks[1]);
    daemon.restart_after_a_kill(&ALONE);
    assert_eq!(tip(&mut daemon), blocks[1]);

    order(&mut daemon, "reconsiderblock", &blocks[2]);
    assert_eq!(tip(&mut daemon), blocks[4]);
    daemon.restart(&ALONE);
    assert_eq!(tip(&mut daemon), blocks[4]);
}

#[test]
fn breaking_an_order_that_cannot_be_obeyed_changes_nothing() {
    let mut daemon = Daemon::start("orders-refusals");
    let blocks = mine(&mut daemon, 2);
    let unknown = "11".repeat(32);

    for method in ["invalidateblock", "reconsiderblock", "preciousblock"] {
        let params = json!([unknown]);
        daemon.assert_refused(method, &params, INVALID_ADDRESS_OR_KEY, "Block not found");
        daemon.assert_refused(
            method,
            &json!(["moon"]),
            INVALID_PARAMETER,
            "blockhash must be of length 64 (not 4, for 'moon')",
        );
    }
    let genesis = daemon.expect("getblockhash", &json!([0]));
    order(&mut daemon, "invalidateblock", &genesis);

    assert_eq!(tip(&mut daemon), blocks[1]);
}

/// The coins of a block pruned cannot be put back: the node says so, and its chain stays as it is.
#[test]
fn breaking_a_chain_does_not_go_back_past_what_was_pruned() {
    let options = ["-connect=0", "-prune=1", "-fastprune=1"];
    let mut daemon = Daemon::start_with("orders-pruned", &options);
    let blocks = mine(&mut daemon, 600);
    let last_pruned = daemon.expect("pruneblockchain", &json!([500]));
    let last_pruned = usize::try_from(last_pruned.as_u64().unwrap()).unwrap();
    let pruned_block = &blocks[last_pruned - 1];

    daemon.assert_refused(
        "invalidateblock",
        &json!([pruned_block]),
        DATABASE_ERROR,
        &format!(
            "The block at height {last_pruned} is no longer on the disk with its undo data: the chain cannot go back past it"
        ),
    );
    assert_eq!(tip(&mut daemon), blocks[599]);
    order(&mut daemon, "invalidateblock", &blocks[last_pruned]);
    assert_eq!(&tip(&mut daemon), pruned_block);
}

/// The last blocks hold at every level; one byte of the last one changed on the disk is found.
#[test]
fn passing_the_last_blocks_are_checked_while_the_node_runs() {
    let mut daemon = Daemon::start("orders-verify");
    mine(&mut daemon, 8);
    for level in 0..=4 {
        assert_eq!(
            daemon.expect("verifychain", &json!([level, 0])),
            true,
            "level {level}"
        );
    }
    assert_eq!(daemon.expect("verifychain", &json!([])), true);
    assert_eq!(daemon.expect("verifychain", &json!([4, -1])), true);
    assert_eq!(daemon.expect("getblockcount", &json!([])), 8);

    let undo_file = daemon.directory.join("regtest/blocks/undo-00000.dat");
    let undo_length = std::fs::metadata(&undo_file).unwrap().len();
    std::fs::write(&undo_file, vec![0; usize::try_from(undo_length).unwrap()]).unwrap();

    assert_eq!(daemon.expect("verifychain", &json!([1])), true);
    assert_eq!(daemon.expect("verifychain", &json!([2])), false);
    assert!(daemon.log().contains("Corrupted block database detected"));
}

/// A check that reaches blocks no longer on the disk is no yes, at any level: they were not looked
/// at. The blocks that are there still hold.
#[test]
fn breaking_a_check_past_what_was_pruned_does_not_say_yes() {
    let options = ["-connect=0", "-prune=1", "-fastprune=1"];
    let mut daemon = Daemon::start_with("orders-verify-pruned", &options);
    mine(&mut daemon, 600);
    let last_pruned = daemon.expect("pruneblockchain", &json!([500]));
    let kept_count = 600 - last_pruned.as_u64().unwrap();

    for level in 0..=4 {
        let checks = [
            json!([level, kept_count]),
            json!([level, kept_count + 1]),
            json!([level, 0]),
        ];
        let answers = checks.map(|check| daemon.expect("verifychain", &check));
        assert_eq!(
            answers,
            [json!(true), json!(false), json!(false)],
            "level {level}"
        );
    }
    let expected_reason = format!(
        "Verification error: the blocks up to height {last_pruned} were not looked at: they are not on the disk"
    );
    assert!(daemon.log().contains(&expected_reason));
}

/// The payments of the blocks refused wait in the mempool for the next one.
/// A node whose wallet was given the first `block_count` blocks.
fn owner_of_coins(name: &str, block_count: u32) -> Daemon {
    owner_of_coins_started_with(name, block_count, &["-connect=0", "-fallbackfee=0.0002"])
}

fn owner_of_coins_started_with(name: &str, block_count: u32, options: &[&str]) -> Daemon {
    let mut daemon = Daemon::start_with(name, options);
    daemon.expect("createwallet", &json!(["miner"]));
    let own_address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([block_count, own_address]));
    daemon
}

fn mempool(daemon: &mut Daemon) -> Value {
    daemon.expect("getrawmempool", &json!([]))
}

/// The transactions of the last ten blocks go back to the mempool, not those of the blocks before.
#[test]
fn breaking_the_payments_of_blocks_refused_far_from_the_tip_are_lost() {
    let mut daemon = owner_of_coins("orders-deep", 120);
    let payment = daemon.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 1]));
    let blocks = mine(&mut daemon, 10);
    order(&mut daemon, "invalidateblock", &blocks[0]);
    assert_eq!(mempool(&mut daemon), json!([payment]));
    order(&mut daemon, "reconsiderblock", &blocks[0]);
    mine(&mut daemon, 1);

    order(&mut daemon, "invalidateblock", &blocks[0]);

    assert_eq!(mempool(&mut daemon), json!([]));
}

/// Two chains of as many blocks: between the two, the coin of the payment was too young.
#[test]
fn derived_a_payment_that_no_next_block_would_take_leaves_the_mempool() {
    let mut daemon = owner_of_coins("orders-young", 1);
    let blocks = mine(&mut daemon, 100);
    order(&mut daemon, "invalidateblock", &blocks[98]);
    mine_another(&mut daemon);
    let other = mine(&mut daemon, 1);
    order(&mut daemon, "reconsiderblock", &blocks[98]);
    assert_eq!(tip(&mut daemon), blocks[99]);
    daemon.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 1]));

    order(&mut daemon, "invalidateblock", &blocks[98]);

    assert_eq!(tip(&mut daemon), other[0]);
    assert_eq!(mempool(&mut daemon), json!([]));
}

#[test]
fn neutral_a_payment_survives_the_block_that_is_refused() {
    let mut daemon = owner_of_coins("orders-payment", 101);
    let payment = daemon.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 1]));
    let block = mine(&mut daemon, 1);
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([]));

    order(&mut daemon, "invalidateblock", &block[0]);

    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([payment]));
    let told = daemon.expect("gettransaction", &json!([payment]));
    assert_eq!(told["confirmations"], 0);
    mine_another(&mut daemon);
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([]));
}

/// A payment in the mempool, of the coin of one bitcoin that `payment`, confirmed, made for the wallet. It has no witness.
fn payment_of_the_coin_of(daemon: &mut Daemon, payment: &Value) -> Transaction {
    let made = daemon.expect("gettransaction", &json!([payment, false, true]));
    let outputs = made["decoded"]["vout"].as_array().unwrap();
    let place = outputs.iter().position(|output| output["value"] == 1.0);
    let spent = json!([{ "txid": payment, "vout": place.unwrap() }]);
    let unsigned = daemon.expect(
        "createrawtransaction",
        &json!([spent, [{ FOREIGN_ADDRESS: 0.999 }]]),
    );
    let signed = daemon.expect("signrawtransactionwithwallet", &json!([unsigned]));
    daemon.expect("sendrawtransaction", &json!([signed["hex"]]));
    let bytes = decode_hex(signed["hex"].as_str().unwrap()).unwrap();
    Transaction::decode_exact(&bytes).unwrap()
}

/// The next block of the tip with `payment` alone, which has no witness: nor has the block, nor a commitment to one.
fn block_with(daemon: &mut Daemon, payment: Transaction) -> String {
    let mut block = next_block(daemon);
    let coinbase = &mut block.transactions[0];
    coinbase.outputs.retain(|output| output.value.0 > 0);
    coinbase.inputs[0].witness.edit(Vec::clear);
    block.transactions.push(payment);
    text_of(&solved(block))
}

/// The mempool knows the coins that its payments spend. One made by a block that is refused is a coin no more: a block that spends
/// it without the payment that makes it is false. Only coins kept on the disk are read from the mempool.
#[test]
fn breaking_the_coin_of_a_block_refused_is_spent_by_no_block_without_its_payment() {
    let options = ["-connect=0", "-fallbackfee=0.0002", "-utxo-state=disk"];
    let mut daemon = owner_of_coins_started_with("orders-coin-gone", 101, &options);
    let own_address = daemon.expect("getnewaddress", &json!(["", "legacy"]));
    let payment = daemon.expect("sendtoaddress", &json!([own_address, 1]));
    let block = mine(&mut daemon, 1);
    let spending = payment_of_the_coin_of(&mut daemon, &payment);
    order(&mut daemon, "invalidateblock", &block[0]);
    assert_eq!(mempool(&mut daemon).as_array().unwrap().len(), 2);

    let without_the_payment = block_with(&mut daemon, spending);
    let verdict = daemon.expect("submitblock", &json!([without_the_payment]));

    assert_eq!(verdict, "bad-txns-inputs-missingorspent");
}

/// A block taken back takes with it those before it and those after it, whatever was said of them.
#[test]
fn inverse_reconsidering_a_descendant_takes_back_the_whole_chain() {
    let mut daemon = Daemon::start("orders-taken-back");
    let blocks = mine(&mut daemon, 6);
    order(&mut daemon, "invalidateblock", &blocks[4]);
    order(&mut daemon, "invalidateblock", &blocks[1]);
    assert_eq!(tip(&mut daemon), blocks[0]);

    order(&mut daemon, "reconsiderblock", &blocks[3]);

    assert_eq!(tip(&mut daemon), blocks[5]);
}

/// Two chains end on the block refused: taking back a block of one says nothing of the other, though it is the longer one. The scene is one that
/// nodes check themselves with; where it comes from is in the `NOTICE` file at the root.
#[test]
fn neutral_reconsidering_a_block_leaves_the_other_chain_refused() {
    let mut daemon = Daemon::start("orders-two-chains");
    let first = mine(&mut daemon, 4);
    order(&mut daemon, "invalidateblock", &first[2]);
    mine_another(&mut daemon);
    let other = mine(&mut daemon, 2);
    order(&mut daemon, "reconsiderblock", &first[2]);
    assert_eq!(tip(&mut daemon), other[1]);
    order(&mut daemon, "invalidateblock", &first[1]);
    assert_eq!(tip(&mut daemon), first[0]);
    assert_eq!(standing_of(&mut daemon, &first[3]), "invalid");
    assert_eq!(standing_of(&mut daemon, &other[1]), "invalid");

    order(&mut daemon, "reconsiderblock", &first[2]);

    assert_eq!(tip(&mut daemon), first[3]);
    assert_eq!(standing_of(&mut daemon, &other[1]), "invalid");
    daemon.restart(&ALONE);
    assert_eq!(tip(&mut daemon), first[3]);
    assert_eq!(standing_of(&mut daemon, &other[1]), "invalid");
    order(&mut daemon, "reconsiderblock", &other[0]);
    assert_eq!(tip(&mut daemon), other[1]);
}

/// A chain left for another is still known after a start, and may be preferred then.
#[test]
fn inverse_the_other_chain_is_known_after_a_start() {
    let mut daemon = Daemon::start("orders-branches");
    let (_, other) = two_equal_chains(&mut daemon);

    daemon.restart(&ALONE);

    assert_eq!(standing_of(&mut daemon, &other), "valid-fork");
    order(&mut daemon, "preciousblock", &other);
    assert_eq!(tip(&mut daemon), other);
}

/// Of two chains of as much work, the one the node followed when it started comes first.
#[test]
fn inverse_the_chain_followed_at_the_start_is_followed_again() {
    let mut daemon = Daemon::start("orders-start");
    let (active, other) = two_equal_chains(&mut daemon);
    daemon.restart(&ALONE);

    order(&mut daemon, "invalidateblock", &active);
    assert_eq!(tip(&mut daemon), other);
    order(&mut daemon, "reconsiderblock", &active);

    assert_eq!(tip(&mut daemon), active);
}

/// A block that broke a rule is still shown after a start, and judged again if it comes again: the
/// fault may have been the machine's.
#[test]
fn neutral_a_block_that_failed_is_shown_after_a_start_and_judged_again() {
    let mut daemon = Daemon::start("orders-failed");
    mine(&mut daemon, 2);
    let overpaid = json!([overpaid_block(&mut daemon)]);
    assert_eq!(daemon.expect("submitblock", &overpaid), "bad-cb-amount");
    let tips = daemon.expect("getchaintips", &json!([]));
    assert_eq!(tips[0]["status"], "invalid");
    let header = json!([overpaid[0].as_str().unwrap()[..HEADER_LETTERS]]);
    daemon.assert_refused("submitheader", &header, VERIFY_ERROR, "duplicate-invalid");

    daemon.restart(&ALONE);

    assert_eq!(daemon.expect("getchaintips", &json!([])), tips);
    assert_eq!(daemon.expect("submitheader", &header), Value::Null);
    assert_eq!(daemon.expect("submitblock", &overpaid), "bad-cb-amount");
    assert_eq!(daemon.expect("getchaintips", &json!([])), tips);
}

/// A refused chain far ahead of the active one is said wherever the node describes itself, until it is
/// taken back.
#[test]
fn derived_a_refused_chain_far_ahead_is_warned_of() {
    let mut daemon = Daemon::start("orders-warning");
    let blocks = mine(&mut daemon, 9);
    let warnings_of =
        |node: &mut Daemon, method: &str| node.expect(method, &json!([]))["warnings"].clone();
    order(&mut daemon, "invalidateblock", &blocks[1]);
    assert_eq!(warnings_of(&mut daemon, "getblockchaininfo"), json!([]));

    // All that follows the block refused counts, once it is read back.
    daemon.restart(&ALONE);

    let sentence = "Warning: Found invalid chain more than 6 blocks longer than our best chain. This could be due to database corruption or consensus incompatibility with peers.";
    for method in ["getblockchaininfo", "getnetworkinfo", "getmininginfo"] {
        assert_eq!(warnings_of(&mut daemon, method), json!([sentence]));
    }
    daemon.restart(&["-connect=0", "-deprecatedrpc=warnings"]);
    let in_one_text = warnings_of(&mut daemon, "getblockchaininfo");
    assert_eq!(in_one_text, sentence);
    order(&mut daemon, "reconsiderblock", &blocks[1]);
    assert_eq!(warnings_of(&mut daemon, "getblockchaininfo"), "");
}

/// How the coinbase of a block at `height`, sixteen at most, says it (BIP34): one operation, then a byte, since two at least are
/// asked for.
fn small_height_script(height: u8) -> Vec<u8> {
    const OP_1: u8 = 0x51;
    vec![OP_1 + height - 1, 0]
}

/// `count` blocks after the tip, as they are submitted: the miner of the first one takes a satoshi too many.
fn chain_on_an_overpaid_block(daemon: &mut Daemon, count: u32) -> Vec<String> {
    let template = next_block(daemon);
    let mut parent = Block::decode_exact(&decode_hex(&overpaid_block(daemon)).unwrap()).unwrap();
    let mut chain = vec![text_of(&parent)];
    for place in 1..count {
        let mut block = template.clone();
        block.header.previous_block_hash = parent.header.block_hash();
        block.header.time = parent.header.time + 1;
        let height = u8::try_from(1 + place).unwrap();
        block.transactions[0].inputs[0].script_sig = small_height_script(height);
        parent = solved(block);
        chain.push(text_of(&parent));
    }
    chain
}

/// The node hears of the headers first, then of the blocks, the last one first: the first block is judged once all are there.
fn submit_from_the_last(daemon: &mut Daemon, chain: &[String]) {
    for block in chain {
        let header = json!([block[..HEADER_LETTERS]]);
        assert_eq!(daemon.expect("submitheader", &header), Value::Null);
    }
    for block in chain.iter().rev() {
        daemon.expect("submitblock", &json!([block]));
    }
}

/// The blocks that follow a refused one are refused with it: they count in how far ahead that chain is.
#[test]
fn breaking_a_chain_refused_from_its_first_block_is_warned_of_when_it_is_far_ahead() {
    let mut daemon = Daemon::start("orders-warning-found");
    let chain = chain_on_an_overpaid_block(&mut daemon, 7);

    submit_from_the_last(&mut daemon, &chain);

    let info = daemon.expect("getblockchaininfo", &json!([]));
    assert_eq!(info["blocks"], 0);
    let warnings = info["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1);
    let warning = warnings[0].as_str().unwrap();
    assert!(
        warning.contains("Found invalid chain more than 6 blocks longer"),
        "{warning}"
    );
}

#[test]
fn neutral_a_refused_chain_six_blocks_ahead_is_not_warned_of() {
    let mut daemon = Daemon::start("orders-warning-near");
    let chain = chain_on_an_overpaid_block(&mut daemon, 6);

    submit_from_the_last(&mut daemon, &chain);

    let info = daemon.expect("getblockchaininfo", &json!([]));
    assert_eq!(
        (&info["blocks"], &info["warnings"]),
        (&json!(0), &json!([]))
    );
}

/// It is said from the first answer after a start: nobody reads that all is well before.
#[test]
fn derived_a_node_just_started_warns_of_a_refused_chain_at_once() {
    let mut daemon = Daemon::start("orders-warning-at-once");
    let blocks = mine(&mut daemon, 9);
    order(&mut daemon, "invalidateblock", &blocks[1]);

    let first_answer = daemon.first_answer_after_a_restart(&ALONE, "getblockchaininfo");

    assert_eq!(first_answer["blocks"], 1);
    assert_eq!(first_answer["warnings"].as_array().unwrap().len(), 1);
}

#[test]
fn inverse_of_two_equal_chains_the_one_preferred_is_followed() {
    let mut daemon = Daemon::start("orders-precious");
    let (active, other) = two_equal_chains(&mut daemon);
    assert_eq!(tip(&mut daemon), active);

    order(&mut daemon, "preciousblock", &other);
    assert_eq!(tip(&mut daemon), other);
    order(&mut daemon, "preciousblock", &active);
    assert_eq!(tip(&mut daemon), active);

    let last = mine(&mut daemon, 1);
    order(&mut daemon, "preciousblock", &other);
    assert_eq!(tip(&mut daemon), last[0]);
}

/// To prefer a refused block does not take its refusal back, and is not forgotten: it comes first once that is done.
#[test]
fn inverse_a_block_preferred_while_refused_comes_first_once_taken_back() {
    let mut daemon = Daemon::start("orders-precious-while-refused");
    let (active, other) = two_equal_chains(&mut daemon);
    order(&mut daemon, "preciousblock", &other);
    order(&mut daemon, "invalidateblock", &other);
    order(&mut daemon, "preciousblock", &active);

    order(&mut daemon, "preciousblock", &other);
    let while_refused = tip(&mut daemon);
    order(&mut daemon, "reconsiderblock", &other);

    assert_eq!(while_refused, active);
    assert_eq!(tip(&mut daemon), other);
}

/// The last block of another chain is preferred while the one before it is missing: once that one comes, the chain that was whole
/// first is followed, as if nothing had been asked.
#[test]
fn neutral_a_block_preferred_before_its_chain_is_whole_takes_its_turn() {
    let mut daemon = Daemon::start("orders-precious-early");
    mine(&mut daemon, 1);
    let first = solved(next_block(&mut daemon));
    mine_another(&mut daemon);
    let mut second = next_block(&mut daemon);
    second.header.previous_block_hash = first.header.block_hash();
    let second = solved(second);
    let active = mine_another(&mut daemon);
    let header = json!([text_of(&first)[..HEADER_LETTERS]]);
    daemon.expect("submitheader", &header);
    daemon.expect("submitblock", &json!([text_of(&second)]));
    let second_hash = json!(second.header.block_hash().as_hash().to_display_hex());

    order(&mut daemon, "preciousblock", &second_hash);
    assert_eq!(tip(&mut daemon), active);
    let verdict = daemon.expect("submitblock", &json!([text_of(&first)]));

    assert_eq!(verdict, "inconclusive");
    assert_eq!(tip(&mut daemon), active);
    order(&mut daemon, "preciousblock", &second_hash);
    assert_eq!(tip(&mut daemon), second_hash);
}

/// A block that broke a rule is known by the files alone after a start. To prefer it does not take back what the operator refused before it.
#[test]
fn breaking_a_block_preferred_after_a_refused_one_leaves_it_refused() {
    let mut daemon = Daemon::start("orders-precious-refused");
    let blocks = mine(&mut daemon, 3);
    let overpaid = overpaid_block(&mut daemon);
    let bytes = decode_hex(&overpaid).unwrap();
    let block_hash = Block::decode_exact(&bytes).unwrap().header.block_hash();
    let wrong = json!(block_hash.as_hash().to_display_hex());
    daemon.expect("submitblock", &json!([overpaid]));
    daemon.restart(&ALONE);
    order(&mut daemon, "invalidateblock", &blocks[1]);

    order(&mut daemon, "preciousblock", &wrong);

    assert_eq!(tip(&mut daemon), blocks[0]);
    let instead = mine_another(&mut daemon);
    assert_eq!(tip(&mut daemon), instead);
    assert_eq!(daemon.expect("getblockcount", &json!([])), 2);
}

/// A block whose child, there before it, breaks a rule: the node connects it, judges the child, and goes back to its chain. The block itself is good, and
/// whoever gave it is told so.
#[test]
fn derived_a_good_block_whose_child_breaks_a_rule_is_said_to_be_good() {
    let mut daemon = Daemon::start("orders-good-parent");
    mine(&mut daemon, 1);
    let good = solved(next_block(&mut daemon));
    let active = mine_another(&mut daemon);
    let mut child = next_block(&mut daemon);
    child.header.previous_block_hash = good.header.block_hash();
    child.transactions[0].outputs[0].value.0 += 1;
    let header = json!([text_of(&good)[..HEADER_LETTERS]]);
    daemon.expect("submitheader", &header);
    daemon.expect("submitblock", &json!([text_of(&solved(child))]));

    let verdict = daemon.expect("submitblock", &json!([text_of(&good)]));

    assert_eq!(verdict, Value::Null);
    assert_eq!(tip(&mut daemon), active);
}

/// A branch that would be the best chain and whose first block breaks a rule: no block of it is judged but that one, and each of them is known as
/// refused when it comes again.
#[test]
fn breaking_the_blocks_after_a_refused_one_are_refused_without_a_verdict_of_their_own() {
    let mut daemon = Daemon::start("orders-refused-branch");
    mine(&mut daemon, 1);
    let branch = branch_on_an_overpaid_block(&mut daemon);
    let active = tip(&mut daemon);

    for block in &branch {
        let verdict = daemon.expect("submitblock", &json!([block]));
        assert_eq!(verdict, "inconclusive");
    }

    assert_eq!(tip(&mut daemon), active);
    assert_each_is_known_as_refused(&mut daemon, &branch);
    daemon.restart(&ALONE);
    assert_each_is_known_as_refused(&mut daemon, &branch);
    assert_eq!(tip(&mut daemon), active);
}

fn assert_each_is_known_as_refused(daemon: &mut Daemon, blocks: &[String]) {
    for (place, block) in blocks.iter().enumerate() {
        let again = daemon.expect("submitblock", &json!([block]));
        assert_eq!(again, "duplicate-invalid", "block {place}");
    }
}

fn decoded(block: &str) -> Block {
    Block::decode_exact(&decode_hex(block).unwrap()).unwrap()
}

/// A block after `parent`, as it is submitted. All its rules hold when the chain is as high as `parent`.
fn block_after(daemon: &mut Daemon, parent: &str) -> String {
    let mut block = next_block(daemon);
    block.header.previous_block_hash = decoded(parent).header.block_hash();
    text_of(&solved(block))
}

/// Whoever built on a block that broke a rule is told that it is for that block, whatever the node
/// went through since: a start, or an order that takes everything back.
#[test]
fn breaking_a_block_on_a_false_one_is_refused_for_that_one() {
    let mut daemon = Daemon::start("orders-false-parent");
    let blocks = mine(&mut daemon, 2);
    for step in [
        "at once",
        "after a start",
        "after an order",
        "after an order, beside a block as heavy that came later",
    ] {
        let false_block = overpaid_block(&mut daemon);
        let following = block_after(&mut daemon, &false_block);
        let submitted = json!([false_block]);
        assert_eq!(daemon.expect("submitblock", &submitted), "bad-cb-amount");
        let false_hash = json!(
            decoded(&false_block)
                .header
                .block_hash()
                .as_hash()
                .to_display_hex()
        );
        match step {
            "after a start" => daemon.restart(&ALONE),
            "after an order" => order(&mut daemon, "reconsiderblock", &blocks[0]),
            "after an order, beside a block as heavy that came later" => {
                mine_another(&mut daemon);
                order(&mut daemon, "reconsiderblock", &blocks[0]);
            }
            _ => {}
        }

        let header = json!([following[..HEADER_LETTERS]]);
        daemon.assert_refused("submitheader", &header, VERIFY_ERROR, "bad-prevblk");
        let verdict = daemon.expect("submitblock", &json!([following]));
        assert_eq!(verdict, "bad-prevblk", "{step}");
        assert_eq!(standing_of(&mut daemon, &false_hash), "invalid", "{step}");
        mine_another(&mut daemon);
    }
}

/// Behind the tip, a false block that the operator takes back is not to be connected: the node holds
/// nothing against it any more, nor against what follows it.
#[test]
fn neutral_a_block_on_a_false_one_taken_back_behind_the_tip_waits() {
    let mut daemon = Daemon::start("orders-false-behind");
    let blocks = mine(&mut daemon, 2);
    let false_block = overpaid_block(&mut daemon);
    let submitted = json!([false_block]);
    assert_eq!(daemon.expect("submitblock", &submitted), "bad-cb-amount");
    mine_another(&mut daemon);
    let following = block_after(&mut daemon, &false_block);
    mine(&mut daemon, 2);

    order(&mut daemon, "reconsiderblock", &blocks[0]);

    let verdict = daemon.expect("submitblock", &json!([following]));
    assert_eq!(verdict, "inconclusive");
}

/// Changes the last byte written in the block file of the node of `directory`, stopped.
fn damage_the_last_block_written(directory: &Path) {
    let file = directory.join("regtest/blocks/blocks-00000.dat");
    let mut bytes = std::fs::read(&file).unwrap();
    // The end of the file is not written yet.
    let last_written = bytes.iter().rposition(|byte| *byte != 0).unwrap();
    bytes[last_written] ^= 0x20;
    std::fs::write(&file, bytes).unwrap();
}

/// A bit of the disk changed in a block kept beside the chain, whose branch becomes the best one: the node stays on its chain
/// until it is given the block again, then goes over.
#[test]
fn breaking_a_block_beside_the_chain_that_no_longer_reads_is_taken_again() {
    let mut daemon = Daemon::start("orders-damaged");
    mine(&mut daemon, 1);
    let beside = text_of(&solved(next_block(&mut daemon)));
    let own_tip = mine_another(&mut daemon);
    let kept = daemon.expect("submitblock", &json!([beside]));
    assert_eq!(kept, "inconclusive");
    let following = block_after(&mut daemon, &beside);
    let directory = daemon.directory.clone();
    daemon.restart_after(&ALONE, || damage_the_last_block_written(&directory));

    daemon.expect("submitblock", &json!([following]));
    assert_eq!(tip(&mut daemon), own_tip);
    assert!(daemon.log().contains("is damaged on the disk"));

    daemon.expect("submitblock", &json!([beside]));
    let best = decoded(&following).header.block_hash();
    assert_eq!(tip(&mut daemon), best.as_hash().to_display_hex());
}

/// The blocks that the operator refused come again: they stay refused, until the order is taken back.
#[test]
fn inverse_blocks_refused_by_the_operator_are_known_again_once_reconsidered() {
    let mut daemon = Daemon::start("orders-given-again");
    let blocks = mine(&mut daemon, 3);
    let refused: Vec<String> = blocks[1..]
        .iter()
        .map(|block_hash| {
            let whole = daemon.expect("getblock", &json!([block_hash, 0]));
            whole.as_str().unwrap().to_owned()
        })
        .collect();
    order(&mut daemon, "invalidateblock", &blocks[1]);

    assert_each_is_known_as_refused(&mut daemon, &refused);
    daemon.restart(&ALONE);
    assert_each_is_known_as_refused(&mut daemon, &refused);
    assert_eq!(tip(&mut daemon), blocks[0]);

    order(&mut daemon, "reconsiderblock", &blocks[1]);
    for block in &refused {
        assert_eq!(daemon.expect("submitblock", &json!([block])), "duplicate");
    }
    assert_eq!(tip(&mut daemon), blocks[2]);
}

/// The header of a block given to another node leads it there, without the block.
#[test]
fn passing_a_header_given_by_hand_is_a_chain_without_its_blocks() {
    let mut miner = Daemon::start("orders-headers-miner");
    let blocks = mine(&mut miner, 2);
    let header_of = |daemon: &mut Daemon, block_hash: &Value| {
        daemon.expect("getblockheader", &json!([block_hash, false]))
    };
    let headers = [
        header_of(&mut miner, &blocks[0]),
        header_of(&mut miner, &blocks[1]),
    ];
    let mut daemon = Daemon::start("orders-headers");

    let missing = blocks[0].as_str().unwrap();
    daemon.assert_refused(
        "submitheader",
        &json!([headers[1]]),
        VERIFY_ERROR,
        &format!("Must submit previous header ({missing}) first"),
    );
    order(&mut daemon, "submitheader", &headers[0]);
    order(&mut daemon, "submitheader", &headers[1]);
    order(&mut daemon, "submitheader", &headers[1]);

    assert_eq!(standing_of(&mut daemon, &blocks[1]), "headers-only");
    assert_eq!(daemon.expect("getblockcount", &json!([])), 0);
}

/// Taken back, a chain of headers is still ahead of the node's own: nothing is wrong with it any more.
#[test]
fn inverse_headers_taken_back_are_warned_of_no_more() {
    let mut miner = Daemon::start("orders-far-miner");
    let blocks = mine(&mut miner, 8);
    let mut daemon = Daemon::start("orders-far");
    for block in &blocks {
        let header = miner.expect("getblockheader", &json!([block, false]));
        order(&mut daemon, "submitheader", &header);
    }
    let warnings = |node: &mut Daemon| {
        let info = node.expect("getblockchaininfo", &json!([]));
        info["warnings"].as_array().unwrap().len()
    };
    order(&mut daemon, "invalidateblock", &blocks[0]);
    daemon.restart(&ALONE);
    assert_eq!(warnings(&mut daemon), 1);

    order(&mut daemon, "reconsiderblock", &blocks[0]);

    assert_eq!(standing_of(&mut daemon, &blocks[7]), "headers-only");
    assert_eq!(warnings(&mut daemon), 0);
}

#[test]
fn breaking_a_header_that_breaks_a_rule_is_refused_with_its_reason() {
    let mut daemon = Daemon::start("orders-bad-headers");
    let blocks = mine(&mut daemon, 2);
    let header = daemon.expect("getblockheader", &json!([blocks[1], false]));
    let header = header.as_str().unwrap().to_owned();
    for undecodable in ["", "moon", "00", &header[..HEADER_LETTERS - 2]] {
        daemon.assert_refused(
            "submitheader",
            &json!([undecodable]),
            DESERIALIZATION_ERROR,
            "Block header decode failed",
        );
    }
    // The time of the header, before that of its parent.
    let too_old = format!("{}01000000{}", &header[..136], &header[144..]);

    let refusal = daemon.call("submitheader", &json!([too_old])).unwrap_err();

    let is_refused = ["high-hash", "time-too-old"]
        .iter()
        .any(|reason| refusal.to_string().contains(reason));
    assert!(is_refused, "{refusal}");
    order(&mut daemon, "invalidateblock", &blocks[1]);
    daemon.assert_refused(
        "submitheader",
        &json!([header]),
        VERIFY_ERROR,
        "duplicate-invalid",
    );
}

/// A list of orders that does not read stops the start: the node would follow what was refused.
#[test]
fn derived_the_file_of_the_orders_says_what_was_refused() {
    let directory = fresh_directory("orders-file");
    let mut daemon = Daemon::start_in(&directory, &ALONE);
    let blocks = mine(&mut daemon, 2);
    let file = directory.join("regtest/invalidated-blocks.json");
    assert!(!file.exists());

    order(&mut daemon, "invalidateblock", &blocks[1]);

    let kept: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(kept, json!({"invalidated_blocks": [blocks[1]]}));
    order(&mut daemon, "reconsiderblock", &blocks[1]);
    let kept_after: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(kept_after, json!({"invalidated_blocks": []}));
}

/// One digit of a name changed in the file: the node says that it knows no such block. The one that was refused still is: the index of the blocks has it
/// too. The right name is told by no such word.
#[test]
fn breaking_a_refused_block_that_the_node_does_not_know_is_told_at_the_start() {
    const TOLD: &str = "and this node knows no such block: the file may be damaged";
    let directory = fresh_directory("orders-file-damaged");
    let mut daemon = Daemon::start_in(&directory, &ALONE);
    let blocks = mine(&mut daemon, 2);
    let refused = blocks[1].as_str().unwrap().to_owned();
    order(&mut daemon, "invalidateblock", &blocks[1]);
    daemon.restart_after(&ALONE, || {});
    assert!(!daemon.log().contains(TOLD), "{}", daemon.log());
    let file = directory.join("regtest/invalidated-blocks.json");
    let first_digit = if refused.starts_with('7') { "6" } else { "7" };
    let changed = format!("{first_digit}{}", &refused[1..]);

    daemon.restart_after(&ALONE, || {
        let kept = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, kept.replace(&refused, &changed)).unwrap();
    });

    let told =
        format!("names the block {changed} among those that invalidateblock refused, {TOLD}");
    assert!(daemon.log().contains(&told), "{}", daemon.log());
    assert_eq!(daemon.expect("getblockcount", &json!([])), 1);
}

/// The header of a block refused beside the chain is on the disk before the order: the node knows after a cut what it refuses, and the
/// order is one that can be taken back.
#[test]
fn breaking_a_block_refused_beside_the_chain_is_still_known_after_a_power_cut() {
    let mut daemon = Daemon::start("orders-beside-cut");
    mine(&mut daemon, 1);
    let beside = next_block(&mut daemon);
    mine_another(&mut daemon);
    let mut after_it = next_block(&mut daemon);
    daemon.restart(&ALONE);
    let beside_hash = json!(beside.header.block_hash().to_string());
    daemon
        .call("submitblock", &json!([text_of(&beside)]))
        .unwrap();

    order(&mut daemon, "invalidateblock", &beside_hash);
    daemon.restart_after_a_kill(&ALONE);

    assert_eq!(standing_of(&mut daemon, &beside_hash), "invalid");
    order(&mut daemon, "reconsiderblock", &beside_hash);
    after_it.header.previous_block_hash = beside.header.block_hash();
    let after_it = solved(after_it);
    daemon
        .call("submitblock", &json!([text_of(&after_it)]))
        .unwrap();
    assert_eq!(
        tip(&mut daemon),
        json!(after_it.header.block_hash().to_string())
    );
}

/// An order whose block the node does not know, as earlier cuts left some: it is taken back by the name alone, and the start says no more of
/// it.
#[test]
fn breaking_an_order_on_a_block_that_the_node_does_not_know_is_taken_back() {
    const UNKNOWN: &str = "7000000000000000000000000000000000000000000000000000000000000001";
    let directory = fresh_directory("orders-unknown");
    let mut daemon = Daemon::start_in(&directory, &ALONE);
    mine(&mut daemon, 1);
    daemon.assert_refused(
        "reconsiderblock",
        &json!([UNKNOWN]),
        INVALID_ADDRESS_OR_KEY,
        "Block not found",
    );
    let file = directory.join("regtest/invalidated-blocks.json");
    daemon.restart_after(&ALONE, || {
        std::fs::write(&file, json!({"invalidated_blocks": [UNKNOWN]}).to_string()).unwrap();
    });

    order(&mut daemon, "reconsiderblock", &json!(UNKNOWN));

    let kept: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(kept, json!({"invalidated_blocks": []}));
    daemon.assert_refused(
        "reconsiderblock",
        &json!([UNKNOWN]),
        INVALID_ADDRESS_OR_KEY,
        "Block not found",
    );
}

/// What the refusal of an unreadable list says to do: without the file, the node starts, and the block is refused as before, until it is taken back.
#[test]
fn inverse_an_unreadable_list_removed_leaves_the_blocks_refused_until_they_are_taken_back() {
    let directory = fresh_directory("orders-file-unreadable");
    let mut daemon = Daemon::start_in(&directory, &ALONE);
    let blocks = mine(&mut daemon, 2);
    order(&mut daemon, "invalidateblock", &blocks[1]);
    daemon.leave();
    let file = directory.join("regtest/invalidated-blocks.json");
    std::fs::write(&file, "{").unwrap();

    let said = refusal_to_go_on(Network::Regtest, &directory, &ALONE);

    assert!(
        said.contains("getchaintips calls invalid the chains still refused, and reconsiderblock takes one back"),
        "{said}"
    );
    std::fs::remove_file(&file).unwrap();
    let mut started_again = Daemon::start_in(&directory, &ALONE);
    assert_eq!(started_again.expect("getblockcount", &json!([])), 1);
    order(&mut started_again, "reconsiderblock", &blocks[1]);
    assert_eq!(started_again.expect("getblockcount", &json!([])), 2);
}
