//! A payment with a witness that waits on a chain where witnesses are not allowed yet: no template can hold it, and whoever asks
//! for one is told so in the words that every node uses for the rule.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use daemon::Daemon;
use serde_json::{Value, json};

const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// `OP_TRUE`, as a descriptor.
const ANYBODY: &str = "raw(51)";
/// The first block that may hold witnesses.
const SEGWIT_HEIGHT: u32 = 104;
/// A reward matures once a hundred blocks follow it.
const BLOCKS_BEFORE_A_REWARD_IS_SPENT: u32 = 101;
const MISC_ERROR: i64 = -1;
const REFUSAL: &str = "TestBlockValidity failed: unexpected-witness, CheckWitnessMalleation : unexpected witness data found";

/// A node two blocks under the first one with witnesses, whose wallet has a reward to spend.
fn node_before_segwit(name: &str) -> Daemon {
    let activation = format!("-testactivationheight=segwit@{SEGWIT_HEIGHT}");
    let mut node = Daemon::start_with(name, &["-connect=0", "-fallbackfee=0.0002", &activation]);
    node.expect("createwallet", &json!(["payer"]));
    let own = node.expect("getnewaddress", &json!([]));
    node.expect(
        "generatetoaddress",
        &json!([BLOCKS_BEFORE_A_REWARD_IS_SPENT, own]),
    );
    node
}

fn pay(node: &mut Daemon) -> Value {
    node.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 1.0]))
}

fn template_params() -> Value {
    json!([{ "rules": ["segwit"] }])
}

#[test]
fn passing_the_payment_is_in_the_first_template_that_may_hold_it() {
    let mut node = node_before_segwit("before-segwit-reached");
    node.expect("generatetodescriptor", &json!([2, ANYBODY]));
    let payment = pay(&mut node);

    let template = node.expect("getblocktemplate", &template_params());

    assert_eq!(template["height"], json!(SEGWIT_HEIGHT));
    assert_eq!(template["transactions"][0]["txid"], payment);
}

#[test]
fn breaking_a_template_that_would_hold_a_witness_is_refused_in_the_words_of_the_rule() {
    let mut node = node_before_segwit("before-segwit-refused");
    pay(&mut node);

    node.assert_refused("getblocktemplate", &template_params(), MISC_ERROR, REFUSAL);
    let one_block = json!([1, ANYBODY]);
    node.assert_refused("generatetodescriptor", &one_block, MISC_ERROR, REFUSAL);
    let to_an_address = json!([1, FOREIGN_ADDRESS]);
    node.assert_refused("generatetoaddress", &to_an_address, MISC_ERROR, REFUSAL);
}

#[test]
fn neutral_without_such_a_payment_a_template_is_made() {
    let mut node = node_before_segwit("before-segwit-empty");

    let template = node.expect("getblocktemplate", &template_params());

    assert_eq!(
        template["height"],
        json!(BLOCKS_BEFORE_A_REWARD_IS_SPENT + 1)
    );
}

/// A block of no payment asks nothing of the one that waits.
#[test]
fn inverse_a_block_without_the_payment_is_made_while_it_waits() {
    let mut node = node_before_segwit("before-segwit-beside");
    let payment = pay(&mut node);

    node.expect("generateblock", &json!([ANYBODY, []]));

    assert_eq!(node.expect("getrawmempool", &json!([])), json!([payment]));
}

/// Refused as long as it could not be held, the payment is confirmed by the first block that may hold it.
#[test]
fn derived_the_payment_refused_before_is_confirmed_at_the_height_of_witnesses() {
    let mut node = node_before_segwit("before-segwit-then");
    pay(&mut node);
    for _ in 0..2 {
        node.assert_refused("getblocktemplate", &template_params(), MISC_ERROR, REFUSAL);
        node.expect("generateblock", &json!([ANYBODY, []]));
    }

    node.expect("generatetodescriptor", &json!([1, ANYBODY]));

    assert_eq!(node.expect("getblockcount", &json!([])), SEGWIT_HEIGHT);
    assert_eq!(node.expect("getrawmempool", &json!([])), json!([]));
}
