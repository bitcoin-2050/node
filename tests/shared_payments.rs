//! A block that takes the place of another with the same payments: their scripts are not run twice, and a payment whose witness
//! was changed on the way is refused all the same.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use bitcoin::block::Header;
use bitcoin::hashes::Hash;
use bitcoin::hex::FromHex;
use bitcoin::{
    Address, Amount, Block, BlockHash, Network, OutPoint, ScriptBuf, Transaction, Witness,
};
use daemon::Daemon;
use serde_json::{Value, json};

const PAYMENT_COUNT: usize = 3;
/// Blocks for the coin of each payment to be spendable.
const TRUNK_LENGTH: usize = 100 + PAYMENT_COUNT;
const FOREIGN_ADDRESS: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";
const SECOND_FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// The scripts of a block are spared under more than two weeks of work, at ten minutes a block.
const HEADERS_OF_TWO_WEEKS: usize = 2_017;
/// `100000 OP_CHECKLOCKTIMEVERIFY OP_DROP OP_TRUE`.
const LOCKED_SCRIPT_HEX: &str = "03a08601b17551";

/// The node under test, which hears of blocks alone, and the one that makes them.
struct Scene {
    node: Daemon,
    maker: Daemon,
    payments: Vec<Value>,
}

impl Scene {
    fn new(name: &str) -> Scene {
        Scene::with_options(name, &[])
    }

    fn with_options(name: &str, options: &[&str]) -> Scene {
        let mut node = Daemon::start_with(&format!("{name}-node"), options);
        let mut maker = Daemon::start_with(&format!("{name}-maker"), options);
        maker.expect("createwallet", &json!(["payer"]));
        let address = maker.expect("getnewaddress", &json!([]));
        let trunk = maker.expect("generatetoaddress", &json!([TRUNK_LENGTH, address]));
        for hash in trunk.as_array().unwrap() {
            let block = maker.expect("getblock", &json!([hash, 0]));
            assert_eq!(node.expect("submitblock", &json!([block])), Value::Null);
        }
        let mut payments = Vec::new();
        for coin in maker.expect("listunspent", &json!([])).as_array().unwrap() {
            let spent = json!([{"txid": coin["txid"], "vout": coin["vout"]}]);
            let outputs = json!([{FOREIGN_ADDRESS: 49.999}]);
            let made = maker.expect("createrawtransaction", &json!([spent, outputs]));
            let signed = maker.expect("signrawtransactionwithwallet", &json!([made]));
            payments.push(signed["hex"].clone());
        }
        assert_eq!(payments.len(), PAYMENT_COUNT);
        Scene {
            node,
            maker,
            payments,
        }
    }

    /// A branch from the trunk made by the other node, which leaves it: a block of `payments` paid to `address`, then
    /// `empty_count` empty ones.
    fn branch(&mut self, address: &str, payments: &[Value], empty_count: usize) -> Vec<Block> {
        let mut hashes = Vec::new();
        for position in 0..=empty_count {
            let in_the_block = if position == 0 { payments } else { &[] };
            let made = self
                .maker
                .expect("generateblock", &json!([address, in_the_block]));
            hashes.push(made["hash"].clone());
        }
        let mut blocks = Vec::new();
        for hash in &hashes {
            blocks.push(self.made(hash));
        }
        self.maker.expect("invalidateblock", &json!([hashes[0]]));
        blocks
    }

    /// The block `hash` of the other node.
    fn made(&mut self, hash: &Value) -> Block {
        let block = self.maker.expect("getblock", &json!([hash, 0]));
        let bytes = Vec::<u8>::from_hex(block.as_str().unwrap()).unwrap();
        bitcoin::consensus::deserialize(&bytes).unwrap()
    }

    /// Adds to the trunk a coin that is locked for whoever reads `OP_CHECKLOCKTIMEVERIFY`, and free for whoever passes over it;
    /// the payment that spends it at once.
    fn payment_of_a_locked_coin(&mut self) -> Transaction {
        let script = ScriptBuf::from_hex(LOCKED_SCRIPT_HEX).unwrap();
        let address = Address::p2wsh(&script, Network::Regtest).to_string();
        let mut unsigned: Transaction = decoded(&self.payments[0]);
        unsigned.output[0].script_pubkey = ScriptBuf::new_p2wsh(&script.wscript_hash());
        unsigned.input[0].witness = Witness::new();
        let unsigned_hex = bitcoin::consensus::encode::serialize_hex(&unsigned);
        let signed = self
            .maker
            .expect("signrawtransactionwithwallet", &json!([unsigned_hex]));
        let made = self
            .maker
            .expect("generateblock", &json!([address, [signed["hex"]]]));
        let block = self.made(&made["hash"]);
        assert_eq!(self.give(&block), Value::Null);
        let coin = OutPoint::new(unsigned.compute_txid(), 0);
        let value = unsigned.output[0].value - Amount::from_sat(1_000);
        unsigned.input[0].previous_output = coin;
        unsigned.input[0].witness = Witness::from_slice(&[script.as_bytes()]);
        unsigned.output[0].value = value;
        unsigned
    }

    /// What the node says of `block`.
    fn give(&mut self, block: &Block) -> Value {
        let block_hex = bitcoin::consensus::encode::serialize_hex(block);
        self.node.expect("submitblock", &json!([block_hex]))
    }

    fn give_header(&mut self, header: &Header) {
        let header_hex = bitcoin::consensus::encode::serialize_hex(header);
        let answer = self.node.expect("submitheader", &json!([header_hex]));
        assert_eq!(answer, Value::Null);
    }

    fn tip(&mut self) -> BlockHash {
        let tip = self.node.expect("getbestblockhash", &json!([]));
        tip.as_str().unwrap().parse().unwrap()
    }

    fn waiting_count(&mut self) -> usize {
        let waiting = self.node.expect("getrawmempool", &json!([]));
        waiting.as_array().unwrap().len()
    }

    /// What `getchaintips` says of the branch that ends at `tip`.
    fn status_of(&mut self, tip: BlockHash) -> Value {
        let tips = self.node.expect("getchaintips", &json!([]));
        let tips = tips.as_array().unwrap();
        let found = tips.iter().find(|known| known["hash"] == tip.to_string());
        found.unwrap()["status"].clone()
    }
}

/// `block` with a signature changed.
fn with_a_signature_changed(block: &Block) -> Block {
    let mut changed = block.clone();
    let payment = &mut changed.txdata[2];
    let txid_before = payment.compute_txid();
    let mut items = payment.input[0].witness.to_vec();
    // Before the byte that says what is signed.
    let place = items[0].len() - 2;
    items[0][place] ^= 1;
    payment.input[0].witness = Witness::from_slice(&items);
    assert_eq!(payment.compute_txid(), txid_before);
    committed_again(changed)
}

/// `block` once its payments were changed: its commitment to their witnesses, its Merkle root and its work done again.
fn committed_again(mut block: Block) -> Block {
    let witness_root = block.witness_root().unwrap();
    let reserved = block.txdata[0].input[0].witness.to_vec().remove(0);
    let commitment = Block::compute_witness_commitment(&witness_root, &reserved);
    let output = block.txdata[0]
        .output
        .iter_mut()
        .find(|output| output.script_pubkey.is_op_return())
        .unwrap();
    let mut script = output.script_pubkey.to_bytes();
    // `OP_RETURN`, a push of 36 bytes, and the four bytes that announce the commitment come first.
    script[6..38].copy_from_slice(&commitment.to_byte_array());
    output.script_pubkey = script.into();
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    with_its_work_done(block)
}

fn decoded(transaction: &Value) -> Transaction {
    let bytes = Vec::<u8>::from_hex(transaction.as_str().unwrap()).unwrap();
    bitcoin::consensus::deserialize(&bytes).unwrap()
}

fn with_its_work_done(mut block: Block) -> Block {
    do_the_work_of(&mut block.header);
    block
}

fn do_the_work_of(header: &mut Header) {
    let target = header.target();
    while header.validate_pow(target).is_err() {
        header.nonce += 1;
    }
}

/// The header of a block one second after that of `parent`.
fn header_after(parent: &Header) -> Header {
    let mut header = *parent;
    header.prev_blockhash = parent.block_hash();
    header.time += 1;
    do_the_work_of(&mut header);
    header
}

fn moved_after(block: &Block, parent: &Block) -> Block {
    let mut moved = block.clone();
    moved.header.prev_blockhash = parent.block_hash();
    with_its_work_done(moved)
}

#[test]
fn passing_a_branch_with_the_same_payments_takes_the_place_of_the_other() {
    let mut scene = Scene::new("shared-same");
    let payments = scene.payments.clone();
    let left = scene.branch(FOREIGN_ADDRESS, &payments, 0);
    let mut in_another_order = payments.clone();
    in_another_order.reverse();
    let taken = scene.branch(SECOND_FOREIGN_ADDRESS, &in_another_order, 1);

    assert_eq!(scene.give(&left[0]), Value::Null);
    assert_eq!(scene.tip(), left[0].block_hash());
    assert_eq!(scene.give(&taken[0]), json!("inconclusive"));
    assert_eq!(scene.give(&taken[1]), Value::Null);

    assert_eq!(scene.tip(), taken[1].block_hash());
    assert_eq!(scene.waiting_count(), 0);
    let kept = scene.node.expect("gettxoutsetinfo", &json!(["none"]));
    // One coin for each block, one for each payment, less those spent.
    assert_eq!(kept["txouts"], json!(TRUNK_LENGTH + 2));
}

/// The payment is the same by its txid; its signature is false.
#[test]
fn breaking_a_payment_of_the_block_left_with_a_false_signature_is_refused() {
    let mut scene = Scene::new("shared-changed");
    let payments = scene.payments.clone();
    let left = scene.branch(FOREIGN_ADDRESS, &payments, 0);
    let taken = scene.branch(SECOND_FOREIGN_ADDRESS, &payments, 1);
    let changed = with_a_signature_changed(&taken[0]);
    let after_it = moved_after(&taken[1], &changed);
    scene.give(&left[0]);

    assert_eq!(scene.give(&changed), json!("inconclusive"));
    scene.give(&after_it);

    assert_eq!(scene.tip(), left[0].block_hash());
    assert_eq!(scene.status_of(after_it.block_hash()), json!("invalid"));
    assert_eq!(scene.give(&changed), json!("duplicate-invalid"));
    assert_eq!(scene.waiting_count(), 0);
}

/// A rule starts between the block that leaves and the one that takes its place: what passed without it is run again with it.
#[test]
fn breaking_a_payment_that_passed_under_older_rules_is_run_under_those_of_its_new_block() {
    // The trunk, the block that makes the locked coin, then the first block of each branch.
    let first_height = TRUNK_LENGTH + 2;
    for (rule_starts_at, is_taken) in [(first_height + 1, false), (first_height + 100, true)] {
        let option = format!("-testactivationheight=cltv@{rule_starts_at}");
        let mut scene = Scene::with_options("shared-rules", &[&option]);
        let payment = scene.payment_of_a_locked_coin();
        let payment_hex = json!(bitcoin::consensus::encode::serialize_hex(&payment));
        let left = scene.branch(FOREIGN_ADDRESS, &[payment_hex], 0);
        let taken = scene.branch(SECOND_FOREIGN_ADDRESS, &[], 1);
        let mut with_the_payment = taken[1].clone();
        with_the_payment.txdata.push(payment);
        let with_the_payment = committed_again(with_the_payment);
        assert_eq!(scene.give(&left[0]), Value::Null);

        assert_eq!(scene.give(&taken[0]), json!("inconclusive"));
        scene.give(&with_the_payment);

        let new_tip = with_the_payment.block_hash();
        let expected_tip = if is_taken {
            new_tip
        } else {
            left[0].block_hash()
        };
        assert_eq!(scene.tip(), expected_tip, "{option}");
        let expected_status = if is_taken { "active" } else { "invalid" };
        assert_eq!(scene.status_of(new_tip), json!(expected_status), "{option}");
    }
}

/// A block that the operator vouches for is connected without its scripts being run: nothing is known of them. Once it leaves
/// the chain, the block that takes its place is not vouched for, and has the same payment run.
#[test]
fn breaking_a_payment_whose_scripts_were_spared_is_run_in_the_block_that_takes_its_place() {
    let mut scene = Scene::new("shared-spared");
    let payments = scene.payments.clone();
    let vouched_for = with_a_signature_changed(&scene.branch(FOREIGN_ADDRESS, &payments, 0)[0]);
    let taken = scene.branch(SECOND_FOREIGN_ADDRESS, &payments, 1);
    let with_the_same_payment = with_a_signature_changed(&taken[0]);
    let after_it = moved_after(&taken[1], &with_the_same_payment);
    let false_payment = |block: &Block| block.txdata[2].compute_wtxid();
    assert_eq!(
        false_payment(&with_the_same_payment),
        false_payment(&vouched_for)
    );
    let option = format!("-assumevalid={}", vouched_for.block_hash());
    scene.node.restart(&[&option]);
    // The headers alone: the node waits for their blocks, and leaves this branch for a shorter one that is whole.
    let mut parent = vouched_for.header;
    scene.give_header(&parent);
    for _ in 0..HEADERS_OF_TWO_WEEKS {
        parent = header_after(&parent);
        scene.give_header(&parent);
    }

    assert_eq!(scene.give(&vouched_for), Value::Null);
    assert_eq!(scene.tip(), vouched_for.block_hash());
    assert_eq!(scene.give(&with_the_same_payment), json!("inconclusive"));
    scene.give(&after_it);

    assert_eq!(scene.tip(), vouched_for.block_hash());
    assert_eq!(scene.status_of(after_it.block_hash()), json!("invalid"));
}

#[test]
fn neutral_the_branch_without_the_change_is_taken_after_the_false_one() {
    let mut scene = Scene::new("shared-after");
    let payments = scene.payments.clone();
    let left = scene.branch(FOREIGN_ADDRESS, &payments, 0);
    let taken = scene.branch(SECOND_FOREIGN_ADDRESS, &payments, 1);
    let changed = with_a_signature_changed(&taken[0]);
    scene.give(&left[0]);
    scene.give(&changed);
    scene.give(&moved_after(&taken[1], &changed));
    assert_eq!(scene.tip(), left[0].block_hash());

    scene.give(&taken[0]);
    assert_eq!(scene.give(&taken[1]), Value::Null);

    assert_eq!(scene.tip(), taken[1].block_hash());
}

/// There and back: each branch is taken in turn as it gets longer.
#[test]
fn inverse_the_way_back_to_the_first_branch_is_taken_too() {
    let mut scene = Scene::new("shared-back");
    let payments = scene.payments.clone();
    let first = scene.branch(FOREIGN_ADDRESS, &payments, 2);
    let second = scene.branch(SECOND_FOREIGN_ADDRESS, &payments, 1);
    scene.give(&first[0]);
    scene.give(&second[0]);
    scene.give(&second[1]);
    assert_eq!(scene.tip(), second[1].block_hash());

    scene.give(&first[1]);
    assert_eq!(scene.give(&first[2]), Value::Null);

    assert_eq!(scene.tip(), first[2].block_hash());
    assert_eq!(scene.waiting_count(), 0);
}

/// What the new branch leaves out waits for a later block, and is good in it.
#[test]
fn derived_a_payment_that_the_new_branch_leaves_out_waits_and_is_confirmed_later() {
    let mut scene = Scene::new("shared-less");
    let payments = scene.payments.clone();
    let left = scene.branch(FOREIGN_ADDRESS, &payments, 0);
    let taken = scene.branch(SECOND_FOREIGN_ADDRESS, &payments[1..], 1);
    scene.give(&left[0]);
    scene.give(&taken[0]);
    scene.give(&taken[1]);
    assert_eq!(scene.waiting_count(), 1);

    let mined = scene
        .node
        .expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));

    let block = scene.node.expect("getblock", &json!([mined[0], 1]));
    assert_eq!(block["nTx"], json!(2));
    assert_eq!(scene.waiting_count(), 0);
}
