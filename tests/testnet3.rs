//! Testnet3 on real daemons: its first three blocks, those that everyone has, taken from the operator then from another node, and what
//! the chain changes in the answers. `-minimumchainwork=0` lets the chain be followed that short.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::time::{Duration, Instant};

use daemon::local_ports::unused_local_port;
use daemon::{Daemon, Network, fresh_directory};
use serde_json::{Value, json};

/// The first three blocks after the genesis block, one a line.
const BLOCKS: &str = include_str!("data/testnet3/blocks-1-to-3.hex");
const BLOCK_COUNT: u64 = 3;
const THIRD_BLOCK: &str = "000000008b896e272758da5297bcd98fdc6d97c9b765ecec401e286dc1fdbe10";
const NO_MINIMUM_WORK: &str = "-minimumchainwork=0";
const DEPRECATION: &str = "Warning: Support for testnet3 is deprecated and will be removed in an upcoming release. Consider switching to testnet4.";
const PATIENCE: Duration = Duration::from_secs(60);

/// A node of `network` that listens to this computer on `port` and calls `peer` alone, or nobody.
fn start(network: Network, name: &str, port: u16, peer: Option<u16>) -> Daemon {
    let bind = format!("-bind=127.0.0.1:{port}");
    let connect = peer.map_or_else(
        || "-connect=0".to_owned(),
        |peer_port| format!("-connect=127.0.0.1:{peer_port}"),
    );
    let options = ["-dnsseed=0", "-listen=1", &bind, &connect, NO_MINIMUM_WORK];
    Daemon::start_on_in(network, &fresh_directory(name), &options)
}

/// A node alone, given the three blocks.
fn start_with_the_blocks(name: &str, port: u16) -> Daemon {
    let mut daemon = start(Network::Testnet3, name, port, None);
    for block in BLOCKS.lines() {
        assert_eq!(daemon.expect("submitblock", &json!([block])), Value::Null);
    }
    daemon
}

#[test]
fn passing_the_first_blocks_of_testnet3_are_followed() {
    let mut daemon = start_with_the_blocks("testnet3-alone", unused_local_port());

    let chain = daemon.expect("getblockchaininfo", &json!([]));

    assert_eq!(chain["chain"], "test");
    assert_eq!(chain["blocks"], BLOCK_COUNT);
    assert_eq!(chain["bestblockhash"], THIRD_BLOCK);
    assert!(daemon.directory.join("testnet3/blocks").is_dir());
    assert!(daemon.log().contains(DEPRECATION), "{}", daemon.log());
}

/// One bit of the nonce changed: the block has no proof of work any more.
#[test]
fn breaking_an_altered_block_of_testnet3_is_refused() {
    const NONCE_FIRST_DIGIT: usize = 152;
    let mut daemon = start(
        Network::Testnet3,
        "testnet3-altered",
        unused_local_port(),
        None,
    );
    let mut altered = BLOCKS.lines().next().unwrap().to_owned();
    altered.replace_range(NONCE_FIRST_DIGIT..=NONCE_FIRST_DIGIT, "1");

    assert_eq!(daemon.expect("submitblock", &json!([altered])), "high-hash");
    assert_eq!(daemon.expect("getblockcount", &json!([])), 0);
}

/// Testnet4 is another chain, and says nothing of the end of testnet3.
#[test]
fn neutral_testnet4_takes_no_block_of_testnet3() {
    let mut daemon = start(
        Network::Testnet4,
        "testnet4-beside",
        unused_local_port(),
        None,
    );
    let first_block = BLOCKS.lines().next().unwrap();

    assert_eq!(
        daemon.expect("submitblock", &json!([first_block])),
        "prev-blk-not-found"
    );
    assert!(!daemon.log().contains("testnet3 is deprecated"));
}

#[test]
fn inverse_a_second_node_takes_testnet3_from_the_first() {
    let port = unused_local_port();
    let _first = start_with_the_blocks("testnet3-first", port);

    let mut second = start(
        Network::Testnet3,
        "testnet3-second",
        unused_local_port(),
        Some(port),
    );
    let started = Instant::now();
    while second.expect("getblockcount", &json!([])) != BLOCK_COUNT {
        assert!(started.elapsed() < PATIENCE, "{}", second.log());
        std::thread::sleep(Duration::from_millis(50));
    }

    assert_eq!(second.expect("getbestblockhash", &json!([])), THIRD_BLOCK);
}

/// The heights of its rules, its addresses, and work for its miners with no peer at all, as on every test chain.
#[test]
fn derived_the_answers_are_those_of_testnet3() {
    let mut daemon = start_with_the_blocks("testnet3-answers", unused_local_port());

    let rules = daemon.expect("getdeploymentinfo", &json!([]));
    for (rule, height) in [
        ("bip34", 21_111),
        ("bip66", 330_776),
        ("bip65", 581_885),
        ("csv", 770_112),
        ("segwit", 834_624),
    ] {
        assert_eq!(rules["deployments"][rule]["height"], height, "{rule}");
        assert_eq!(rules["deployments"][rule]["active"], false, "{rule}");
    }
    let template = daemon.expect("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    assert_eq!(template["height"], BLOCK_COUNT + 1);
    assert_eq!(template["bits"], "1d00ffff");
    daemon.expect("createwallet", &json!(["coins"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    assert!(address.as_str().unwrap().starts_with("tb1"), "{address}");
}
