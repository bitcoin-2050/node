//! A testnet4 kept private, from its first block, on real daemons: `-minimumchainwork=0` lets it live although it has far less work
//! than the chain everyone knows. No block is mined here: those of `data/private-testnet4` were, once.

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

/// The first three blocks of a private testnet4, one a line.
const BLOCKS: &str = include_str!("data/private-testnet4/blocks-1-to-3.hex");
const BLOCK_COUNT: u64 = 3;
const TESTNET4_GENESIS: &str = "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043";
const NO_MINIMUM_WORK: &str = "-minimumchainwork=0";
const PATIENCE: Duration = Duration::from_secs(60);
/// Far longer than a node of this computer takes to give three blocks to another.
const LONG_ENOUGH_TO_SYNC: Duration = Duration::from_secs(8);

/// A testnet4 node that listens to this computer on `port` and calls `peer` alone, or nobody.
fn start_private(name: &str, port: u16, peer: Option<u16>, more_options: &[&str]) -> Daemon {
    let bind = format!("-bind=127.0.0.1:{port}");
    let connect = peer.map_or_else(
        || "-connect=0".to_owned(),
        |peer_port| format!("-connect=127.0.0.1:{peer_port}"),
    );
    let mut options = vec!["-dnsseed=0", "-listen=1", bind.as_str(), connect.as_str()];
    options.extend(more_options);
    Daemon::start_on_in(Network::Testnet4, &fresh_directory(name), &options)
}

/// A node alone on the private chain, given its three blocks.
fn start_with_the_blocks(name: &str, port: u16) -> Daemon {
    let mut daemon = start_private(name, port, None, &[NO_MINIMUM_WORK]);
    for block in BLOCKS.lines() {
        assert_eq!(daemon.expect("submitblock", &json!([block])), Value::Null);
    }
    daemon
}

fn height_of(daemon: &mut Daemon) -> Value {
    daemon.expect("getblockcount", &json!([]))
}

fn wait_for_the_blocks(daemon: &mut Daemon) {
    let started = Instant::now();
    while height_of(daemon) != BLOCK_COUNT {
        assert!(started.elapsed() < PATIENCE, "{}", daemon.log());
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Nobody else is there: the node begins the chain with the blocks it is given.
#[test]
fn passing_a_node_alone_begins_a_private_testnet4() {
    let mut daemon = start_with_the_blocks("private-testnet4-alone", unused_local_port());

    let chain = daemon.expect("getblockchaininfo", &json!([]));

    assert_eq!(chain["chain"], "testnet4");
    assert_eq!(chain["blocks"], BLOCK_COUNT);
}

#[test]
fn inverse_a_second_node_takes_the_private_chain_from_the_first() {
    let port = unused_local_port();
    let mut first = start_with_the_blocks("private-testnet4-first", port);

    let mut second = start_private(
        "private-testnet4-second",
        unused_local_port(),
        Some(port),
        &[NO_MINIMUM_WORK],
    );
    wait_for_the_blocks(&mut second);

    assert_eq!(
        first.expect("getbestblockhash", &json!([])),
        second.expect("getbestblockhash", &json!([]))
    );
}

/// Without the option, the minimum work of the public chain holds: this one is not followed.
#[test]
fn neutral_without_the_option_a_private_chain_is_not_followed() {
    let port = unused_local_port();
    let _first = start_with_the_blocks("private-testnet4-ignored", port);

    let mut second = start_private(
        "private-testnet4-public",
        unused_local_port(),
        Some(port),
        &[],
    );
    std::thread::sleep(LONG_ENOUGH_TO_SYNC);

    assert_eq!(height_of(&mut second), 0);
    let genesis = second.expect("getblockhash", &json!([0]));
    assert_eq!(genesis, TESTNET4_GENESIS);
}
