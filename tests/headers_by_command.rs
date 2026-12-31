//! Headers given one by one by the operator (`submitheader`), whose blocks nobody has: each is told at once by the commands that
//! list the branches, beside those told before it.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use bitcoin::hex::DisplayHex;
use daemon::Daemon;
use serde_json::{Value, json};
use support::RegtestChain;
use support::rpc_client;
use support::running_node::empty_chain;
use support::scripted_peer::header_of;

const ALONE: [&str; 1] = ["-connect=0"];
const SHARED_BLOCKS: u32 = 4;
const BRANCH_BLOCKS: u32 = 3;

/// A node that has `chain`, given block by block.
fn node_with(name: &str, chain: &RegtestChain) -> Daemon {
    let mut node = Daemon::start_with(name, &ALONE);
    for block_bytes in &chain.block_bytes()[1..] {
        submit_block(&mut node, block_bytes);
    }
    node
}

fn submit_block(node: &mut Daemon, block_bytes: &[u8]) -> Value {
    node.expect("submitblock", &json!([block_bytes.to_lower_hex_string()]))
}

fn submit_header(node: &mut Daemon, block_bytes: &[u8]) {
    let header = header_of(block_bytes).encode();
    node.expect("submitheader", &json!([header[..].to_lower_hex_string()]));
}

/// `common`, then blocks of its own: another first one for each `branch`.
fn branch_of(common: &RegtestChain, branch: u32) -> RegtestChain {
    let mut chain = common.clone();
    let tip_time = header_of(common.block_bytes().last().unwrap()).time;
    chain.mine_at_time(tip_time + branch);
    chain.mine_empty_blocks(BRANCH_BLOCKS - 1);
    chain
}

/// The height, the length and the standing of the branch that ends with the last block of `chain`; `None` when it is no end.
fn end_of(node: &mut Daemon, chain: &RegtestChain) -> Option<(Value, Value, Value)> {
    let tips = node.expect("getchaintips", &json!([]));
    let last = json!(chain.tip().block_hash.to_string());
    let of_it = tips
        .as_array()
        .unwrap()
        .iter()
        .find(|end| end["hash"] == last)?;
    let end = (&of_it["height"], &of_it["branchlen"], &of_it["status"]);
    Some((end.0.clone(), end.1.clone(), end.2.clone()))
}

fn headers_only(height: u32, length: u32) -> (Value, Value, Value) {
    (json!(height), json!(length), json!("headers-only"))
}

/// The headers of a branch are given one after the other, in turn with those of another: each is there when its command is answered.
#[test]
fn passing_each_header_is_told_as_soon_as_it_was_given() {
    let common = empty_chain(SHARED_BLOCKS);
    let branches = [branch_of(&common, 5), branch_of(&common, 7)];
    let mut node = node_with("headers-told", &common);

    for length in 1..=BRANCH_BLOCKS {
        for branch in &branches {
            let height = SHARED_BLOCKS + length;
            let given_so_far = branch.first_blocks(usize::try_from(height).unwrap() + 1);
            submit_header(&mut node, given_so_far.block_bytes().last().unwrap());

            assert_eq!(
                end_of(&mut node, &given_so_far),
                Some(headers_only(height, length))
            );
        }
    }

    assert_eq!(
        node.expect("getchaintips", &json!([]))
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn breaking_a_header_that_is_refused_is_not_told() {
    let common = empty_chain(SHARED_BLOCKS);
    let branch = branch_of(&common, 5);
    let mut node = node_with("headers-refused", &common);
    let mut without_work =
        header_of(&branch.block_bytes()[usize::try_from(SHARED_BLOCKS).unwrap() + 1]);
    without_work.bits = 0x1d00_ffff;

    let header = without_work.encode()[..].to_lower_hex_string();
    node.assert_refused("submitheader", &json!([header]), -25, "high-hash");

    assert_eq!(
        node.expect("getchaintips", &json!([]))
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

/// Given again, it is the header it was.
#[test]
fn neutral_a_header_given_twice_is_told_once() {
    let common = empty_chain(SHARED_BLOCKS);
    let branch = branch_of(&common, 5).first_blocks(usize::try_from(SHARED_BLOCKS).unwrap() + 2);
    let last = branch.block_bytes().pop().unwrap();
    let mut node = node_with("headers-twice", &common);

    submit_header(&mut node, &last);
    let once = node.expect("getchaintips", &json!([]));
    submit_header(&mut node, &last);

    assert_eq!(node.expect("getchaintips", &json!([])), once);
}

/// The blocks come after their headers: the branch is no more one of headers alone, then it is the chain.
#[test]
fn inverse_the_blocks_of_headers_told_alone_change_what_is_told_of_them() {
    let common = empty_chain(SHARED_BLOCKS + 1);
    let shared = common.first_blocks(usize::try_from(SHARED_BLOCKS).unwrap() + 1);
    let branch = branch_of(&shared, 5);
    let mut node = node_with("headers-then-blocks", &common);
    let blocks = &branch.block_bytes()[usize::try_from(SHARED_BLOCKS).unwrap() + 1..];
    for block_bytes in blocks {
        submit_header(&mut node, block_bytes);
    }
    assert_eq!(
        end_of(&mut node, &branch),
        Some(headers_only(SHARED_BLOCKS + BRANCH_BLOCKS, BRANCH_BLOCKS))
    );

    submit_block(&mut node, &blocks[0]);
    let first_alone = branch.first_blocks(usize::try_from(SHARED_BLOCKS).unwrap() + 2);
    assert_eq!(
        end_of(&mut node, &first_alone),
        None,
        "the headers after it are still there"
    );
    for block_bytes in &blocks[1..] {
        submit_block(&mut node, block_bytes);
    }

    let (_, length, standing) = end_of(&mut node, &branch).unwrap();
    assert_eq!((length, standing), (json!(0), json!("active")));
}

/// What was told header by header is what the node tells when it looks at all of them again, once it is started again.
#[test]
fn derived_what_was_told_one_by_one_is_what_is_told_after_a_restart() {
    let common = empty_chain(SHARED_BLOCKS);
    let mut node = node_with("headers-restarted", &common);
    for branch in [5, 7, 9] {
        let branch = branch_of(&common, branch);
        for block_bytes in &branch.block_bytes()[usize::try_from(SHARED_BLOCKS).unwrap() + 1..] {
            submit_header(&mut node, block_bytes);
        }
    }
    let sorted = |tips: Value| {
        let mut lines: Vec<String> = tips
            .as_array()
            .unwrap()
            .iter()
            .map(Value::to_string)
            .collect();
        lines.sort();
        lines
    };
    let told = sorted(node.expect("getchaintips", &json!([])));

    node.restart(&ALONE);

    assert_eq!(told.len(), 4);
    assert_eq!(sorted(node.expect("getchaintips", &json!([]))), told);
}
