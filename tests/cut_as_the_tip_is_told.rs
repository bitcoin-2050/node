//! The node is killed at the very moment it tells a new tip, or its disk refuses the block then: it may not be on the disk yet.
//! The node starts again on a chain that holds, and goes on.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::thread;
use std::time::Duration;

use daemon::Daemon;
use rpc_client::RpcError;
use serde_json::{Value, json};

const WITHIN: Duration = Duration::from_secs(60);
const ANY_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// Enough for the kill to fall before, during and after the write.
const CUTS: usize = 8;

fn height(node: &mut Daemon) -> u64 {
    let count = node.expect("getblockcount", &json!([]));
    count.as_u64().unwrap()
}

/// Whether every block of the chain is there and holds, down to the scripts and the coins that it spent.
fn is_whole(node: &mut Daemon) -> bool {
    node.expect("verifychain", &json!([4, 0])) == Value::Bool(true)
}

#[test]
fn breaking_a_node_killed_as_it_tells_a_tip_starts_again_on_a_chain_that_holds() {
    let mut node = Daemon::start("cut-as-the-tip-is-told");
    node.expect("generatetoaddress", &json!([5, ANY_ADDRESS]));
    node.restart(&[]);
    let durable = height(&mut node);

    for _ in 0..CUTS {
        let before = node.expect("getbestblockhash", &json!([]));
        let mut miner = node.another_caller();
        let mining = thread::spawn(move || {
            // Its answer is lost with the node.
            miner
                .call("generatetoaddress", &json!([1, ANY_ADDRESS]), WITHIN)
                .ok();
        });
        node.expect("waitfornewblock", &json!([0, before]));

        node.restart_after_a_kill(&[]);
        mining.join().unwrap();

        assert!(height(&mut node) >= durable);
        assert!(is_whole(&mut node));
    }
    let height_after_the_cuts = height(&mut node);
    node.expect("generatetoaddress", &json!([3, ANY_ADDRESS]));

    assert_eq!(height(&mut node), height_after_the_cuts + 3);
    assert!(is_whole(&mut node));
}

/// The disk refuses the undo data of the block whose tip was just told: the node says what and where, and stops, as it does for
/// any write refused. Once the disk takes them, it starts again on what it had, and takes the block again.
#[test]
fn breaking_a_disk_that_refuses_the_last_block_stops_the_node_which_starts_again_without_it() {
    let mut node = Daemon::start("disk-refuses-the-last-block");
    let blocks = node.directory.join("regtest").join("blocks");
    let undo_file = blocks.join("undo-00000.dat");
    assert!(!undo_file.exists(), "the first block has nothing to undo");
    // A folder stands where the file goes.
    std::fs::create_dir(&undo_file).unwrap();

    let answer = node.call("generatetoaddress", &json!([1, ANY_ADDRESS]));
    let log = node.log_once_it_ends(WITHIN);

    // Its last word, or nothing if it ended before it was said.
    let is_stopping = matches!(
        &answer,
        Err(RpcError::Remote { code: -9, .. } | RpcError::Failed(_))
    );
    assert!(is_stopping, "{answer:?}");
    let refusal = format!("storing: storage: cannot open {}", undo_file.display());
    assert!(log.contains(&refusal), "{log}");
    std::fs::remove_dir(&undo_file).unwrap();
    node.restart_after_a_kill(&[]);
    assert_eq!(height(&mut node), 0);
    node.expect("generatetoaddress", &json!([2, ANY_ADDRESS]));
    assert!(is_whole(&mut node));
}
