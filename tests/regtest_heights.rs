//! Regtest whose rules start at the heights that the operator chooses, on the node itself:
//! `-testactivationheight`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::process::Command;

use daemon::{Daemon, fresh_directory};
use serde_json::{Value, json};

const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const FIRST_WITNESS_HEIGHT: u32 = 4;
const LATE_SEGWIT: &str = "-testactivationheight=segwit@4";

fn node_with_late_segwit(name: &str) -> Daemon {
    Daemon::start_with(name, &["-connect=0", LATE_SEGWIT])
}

fn mine(node: &mut Daemon, block_count: u32) {
    let params = json!([block_count, FOREIGN_ADDRESS]);
    node.expect("generatetoaddress", &params);
}

/// The witness of the transaction that pays the miner of the block at `height`.
fn coinbase_witness(node: &mut Daemon, height: u32) -> Value {
    let hash = node.expect("getblockhash", &json!([height]));
    let block = node.expect("getblock", &json!([hash, 2]));
    block["tx"][0]["vin"][0]["txinwitness"].clone()
}

/// What the program says before it gives up starting with `options`.
fn refusal_of(options: &[&str]) -> String {
    let directory = fresh_directory("heights-refused");
    let output = Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .arg("-natpmp=0")
        .arg(format!("-datadir={}", directory.display()))
        .args(options)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(!output.status.success());
    String::from_utf8(output.stderr).unwrap().trim().to_owned()
}

#[test]
fn passing_a_rule_is_announced_and_active_from_its_height() {
    let mut node = node_with_late_segwit("heights-announced");
    let is_active = |daemon: &mut Daemon| {
        let deployments = daemon.expect("getdeploymentinfo", &json!([]));
        let segwit = &deployments["deployments"]["segwit"];
        assert_eq!(segwit["height"], json!(FIRST_WITNESS_HEIGHT));
        segwit["active"].clone()
    };

    mine(&mut node, FIRST_WITNESS_HEIGHT - 2);
    assert_eq!(is_active(&mut node), json!(false));

    // Active for the block that comes next.
    mine(&mut node, 1);
    assert_eq!(is_active(&mut node), json!(true));
}

/// A block made by hand, and what miners are told, before the height and from it on.
#[test]
fn neutral_a_block_made_by_hand_and_its_template_follow_the_height_too() {
    let mut node = node_with_late_segwit("heights-by-hand");
    let template_of =
        |daemon: &mut Daemon| daemon.expect("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let make = |daemon: &mut Daemon| daemon.expect("generateblock", &json!([FOREIGN_ADDRESS, []]));
    // A node far from its last block gives no template: one made now is its tip.
    make(&mut node);

    let before = template_of(&mut node);
    make(&mut node);
    make(&mut node);
    let from_then_on = template_of(&mut node);
    make(&mut node);

    assert_eq!(before["rules"], json!(["csv"]));
    assert_eq!(before["sizelimit"], 1_000_000);
    assert_eq!(before.get("weightlimit"), None);
    assert_eq!(from_then_on["height"], FIRST_WITNESS_HEIGHT);
    assert_eq!(from_then_on["rules"], json!(["csv", "!segwit", "taproot"]));
    assert_eq!(from_then_on["weightlimit"], 4_000_000);
    assert_eq!(
        coinbase_witness(&mut node, FIRST_WITNESS_HEIGHT - 1),
        Value::Null
    );
    assert_ne!(
        coinbase_witness(&mut node, FIRST_WITNESS_HEIGHT),
        Value::Null
    );
}

#[test]
fn breaking_a_height_is_refused_when_it_does_not_read_and_on_every_other_network() {
    assert_eq!(
        refusal_of(&["-regtest", "-testactivationheight=segwit"]),
        "Error: Invalid format (segwit) for -testactivationheight=name@height."
    );
    for (option, network) in [
        ("-chain=main", "mainnet"),
        ("-testnet4", "testnet4"),
        ("-signet", "signet"),
    ] {
        assert_eq!(
            refusal_of(&[option, LATE_SEGWIT]),
            format!("Error: The -testactivationheight option may not be used on {network}.")
        );
    }
}

/// The node would refuse a block of its own that carried one.
#[test]
fn neutral_a_block_made_before_the_height_carries_no_witness() {
    let mut node = node_with_late_segwit("heights-before");

    mine(&mut node, FIRST_WITNESS_HEIGHT - 1);

    for height in 1..FIRST_WITNESS_HEIGHT {
        assert_eq!(coinbase_witness(&mut node, height), Value::Null);
    }
}

#[test]
fn inverse_a_block_made_from_the_height_on_carries_one() {
    let mut node = node_with_late_segwit("heights-after");

    mine(&mut node, FIRST_WITNESS_HEIGHT + 1);

    for height in [FIRST_WITNESS_HEIGHT, FIRST_WITNESS_HEIGHT + 1] {
        let witness = coinbase_witness(&mut node, height);
        assert_eq!(witness[0].as_str().unwrap(), "00".repeat(32));
    }
}

#[test]
fn derived_a_node_that_starts_again_with_the_same_heights_goes_on() {
    let mut node = node_with_late_segwit("heights-again");
    mine(&mut node, FIRST_WITNESS_HEIGHT);

    node.restart(&["-connect=0", LATE_SEGWIT]);
    mine(&mut node, 1);

    let count = node.expect("getblockcount", &json!([]));
    assert_eq!(count, json!(FIRST_WITNESS_HEIGHT + 1));
}
