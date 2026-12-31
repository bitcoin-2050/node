//! What the log says of the network, line for line as other nodes write it: programs look for these words.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/pair.rs"]
mod pair;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::net::Ipv4Addr;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin2050::address::{AddressEncoding, AddressMessage, GossipedAddress, NetworkAddress};
use bitcoin2050::handshake::REQUIRED_PEER_SERVICES;
use bitcoin2050::tx_relay::{MSG_TX, MSG_WITNESS_TX, MSG_WTX};
use bitcoin2050_p2p::message::{InventoryEntry, InventoryKind, InventoryList, NetworkMessage};
use bitcoin2050_primitives::{BlockHash, Hash256};
use daemon::Daemon;
use pair::Pair;
use serde_json::json;

const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(20);
const ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// The blocks after which the first reward may be spent, one included that spends it.
const BLOCKS_BEFORE_A_REWARD_IS_SPENT: u32 = 101;

fn announce(pair: &mut Pair, entries: &[(InventoryKind, Hash256)]) {
    let mut list = Vec::new();
    for (kind, hash) in entries {
        list.push(InventoryEntry {
            kind: *kind,
            hash: *hash,
        });
    }
    let inventory = InventoryList::new(list).unwrap();
    pair.link
        .send(&NetworkMessage::Inventory(inventory))
        .unwrap();
    pair.heard_before_the_answer("");
}

fn count_in_log(node: &Daemon, line: &str) -> usize {
    node.log().matches(line).count()
}

fn wait_for_the_line(node: &Daemon, line: &str) {
    let deadline = Instant::now() + WITHIN;
    while count_in_log(node, line) == 0 {
        assert!(Instant::now() < deadline, "the log never says {line:?}");
        thread::sleep(POLL);
    }
}

/// The peer said that it names transactions by their wtxid: `tx` entries are passed over. The others count once in a
/// message, and again in the next.
#[test]
fn passing_each_transaction_announced_is_told_of_once_in_a_message() {
    let mut pair = Pair::new("words-inv", &[]);
    pair.node.expect("generatetoaddress", &json!([1, ADDRESS]));
    let first = Hash256::from_bytes([0xaa; 32]);
    let second = Hash256::from_bytes([0xbb; 32]);

    let twice_each = [
        (MSG_TX, first),
        (MSG_WTX, first),
        (MSG_WTX, second),
        (MSG_WTX, first),
        (MSG_WITNESS_TX, first),
    ];
    announce(&mut pair, &twice_each);

    let told_of = |kind: &str, hash: Hash256| format!("got inv: {kind} {hash} new peer=0");
    assert_eq!(count_in_log(&pair.node, &told_of("wtx", first)), 1);
    assert_eq!(count_in_log(&pair.node, &told_of("wtx", second)), 1);
    assert_eq!(count_in_log(&pair.node, &told_of("witness-tx", first)), 1);
    assert_eq!(count_in_log(&pair.node, &told_of("tx", first)), 0);

    announce(&mut pair, &[(MSG_WTX, second)]);
    assert_eq!(count_in_log(&pair.node, &told_of("wtx", second)), 2);
}

#[test]
fn inverse_a_block_announced_is_told_as_one_the_node_has_or_not() {
    let mut pair = Pair::new("words-inv-block", &[]);
    let mined = pair.node.expect("generatetoaddress", &json!([1, ADDRESS]));
    let had: BlockHash = mined[0].as_str().unwrap().parse().unwrap();
    let new = Hash256::from_bytes([0xcc; 32]);

    let blocks = [
        (InventoryKind::BLOCK, *had.as_hash()),
        (InventoryKind::BLOCK, new),
    ];
    announce(&mut pair, &blocks);

    let log = pair.node.log();
    assert!(log.contains(&format!("got inv: block {had} have peer=0")));
    assert!(log.contains(&format!("got inv: block {new} new peer=0")));
}

/// Nobody asked for the payment before its block: the operator may want to know that it was never sent.
#[test]
fn breaking_a_payment_mined_before_anybody_asked_for_it_is_told_of() {
    let mut node = Daemon::start_with("words-unsent", &["-connect=0", "-fallbackfee=0.0002"]);
    node.expect("createwallet", &json!(["purse"]));
    let own_address = node.expect("getnewaddress", &json!([]));
    let blocks = json!([BLOCKS_BEFORE_A_REWARD_IS_SPENT, own_address]);
    node.expect("generatetoaddress", &blocks);
    let txid = node.expect("sendtoaddress", &json!([ADDRESS, 1]));
    let removed = format!(
        "Removed {} from set of unbroadcast txns before confirmation that txn was sent out",
        txid.as_str().unwrap()
    );
    assert_eq!(count_in_log(&node, &removed), 0);

    node.expect("generatetoaddress", &json!([1, ADDRESS]));

    assert_eq!(count_in_log(&node, &removed), 1);
}

/// Who the peer is, for an operator who wants it in the log (`-logips`): beside its number, when it comes and when it goes.
#[test]
fn passing_the_address_of_a_peer_is_told_when_asked() {
    let told = lines_about_a_peer("words-logips", &["-logips=1"]);
    let [connected, left] = &told[..] else {
        panic!("{told:?}");
    };

    assert!(
        connected.contains("peer=0, peeraddr=127.0.0.1:"),
        "{connected}"
    );
    assert!(left.contains("peer=0, peeraddr=127.0.0.1:"), "{left}");
}

#[test]
fn neutral_the_address_of_a_peer_stays_out_of_the_log() {
    let told = lines_about_a_peer("words-no-logips", &[]);

    assert_eq!(told.len(), 2, "{told:?}");
    assert!(
        told.iter().all(|line| !line.contains("127.0.0.1")),
        "{told:?}"
    );
}

/// The lines of a node started with `options` for a peer that connects, then leaves on demand.
fn lines_about_a_peer(name: &str, options: &[&str]) -> Vec<String> {
    let mut pair = Pair::new(name, options);
    // The peer has done its handshake before the node has read the end of it. Left meanwhile, it never was connected for the
    // node, and no line says that it was.
    wait_for_the_line(&pair.node, "peer connected");
    pair.node.expect("disconnectnode", &json!(["", 0]));
    wait_for_the_line(&pair.node, "Disconnecting peer=0");
    let log = pair.node.log();
    let is_about_it =
        |line: &&str| line.contains("peer connected") || line.contains("Disconnecting peer=0");
    log.lines().filter(is_about_it).map(str::to_owned).collect()
}

#[test]
fn derived_the_addresses_kept_are_counted_at_each_start() {
    let mut node = Daemon::start("words-addresses");
    assert_eq!(count_in_log(&node, "Loaded 0 addresses from peers.dat"), 1);
    node.expect("addpeeraddress", &json!(["8.8.8.8", 8333]));

    node.restart(&["-connect=0"]);

    assert_eq!(count_in_log(&node, "Loaded 1 addresses from peers.dat"), 1);
}

/// Without the category, nothing is written of what peers announce.
#[test]
fn neutral_a_log_without_its_category_says_nothing_of_announcements() {
    let mut pair = Pair::new("words-none", &["-debugexclude=net"]);
    pair.node.expect("generatetoaddress", &json!([1, ADDRESS]));

    announce(&mut pair, &[(MSG_WTX, Hash256::from_bytes([0xaa; 32]))]);

    assert_eq!(count_in_log(&pair.node, "got inv"), 0);
}

/// A peer asks for addresses as it greets the node. Asked again, the node says nothing to it, and the log says why.
#[test]
fn neutral_a_second_question_for_addresses_is_told_and_left_without_an_answer() {
    let mut pair = Pair::new("words-getaddr", &[]);
    let line = "Ignoring repeated \"getaddr\". peer=0";
    pair.heard_before_the_answer("");
    assert_eq!(count_in_log(&pair.node, line), 0);

    pair.send("getaddr", Vec::new());

    let started = Instant::now();
    while count_in_log(&pair.node, line) == 0 {
        assert!(started.elapsed() < WITHIN, "never told");
        thread::sleep(POLL);
    }
}

/// The addresses that a peer tells are told in the log when their category is asked for: each one kept, then how many were.
#[test]
fn passing_the_addresses_kept_are_told_of() {
    let mut pair = Pair::new("words-addresses-told", &["-debug=addrman"]);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let told = GossipedAddress {
        time_seconds: u32::try_from(now.as_secs()).unwrap(),
        services: REQUIRED_PEER_SERVICES,
        address: NetworkAddress::Ipv4(Ipv4Addr::new(9, 9, 9, 9)),
        port: 8_333,
    };
    let message = AddressMessage::new(AddressEncoding::AddrV2, vec![told]).unwrap();

    pair.send("addrv2", message.encode());

    let started = Instant::now();
    while count_in_log(&pair.node, "Added 1 addresses (of 1) from 127.0.0.1") == 0 {
        assert!(started.elapsed() < WITHIN, "{}", pair.node.log());
        thread::sleep(POLL);
    }
    assert_eq!(count_in_log(&pair.node, "Added 9.9.9.9:8333 to new"), 1);
}

/// A peer tells of a block, is asked for it and says nothing; the operator gives it, and the chain has it. The peer is left all the same, and the
/// log says which block it owed, at its own height.
#[test]
fn derived_a_block_that_came_another_way_is_told_at_its_height_when_its_peer_is_left() {
    const ONE_HEADER: u8 = 1;
    const NO_TRANSACTION: u8 = 0;
    const HEADER_BYTES: usize = 80;
    const PAST_THE_PATIENCE_SECONDS: u64 = 20 * 60;
    let mut maker = Daemon::start_with("words-late-maker", &["-connect=0"]);
    let mined = maker.expect("generatetoaddress", &json!([3, ADDRESS]));
    let blocks: Vec<String> = mined
        .as_array()
        .unwrap()
        .iter()
        .map(|block_hash| {
            let block = maker.expect("getblock", &json!([block_hash, 0]));
            block.as_str().unwrap().to_owned()
        })
        .collect();
    let mut pair = Pair::new("words-late", &["-connect=0", "-peertimeout=999999999"]);
    let since_1970 = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = since_1970.unwrap().as_secs();
    pair.node.expect("setmocktime", &json!([now]));
    for block in &blocks[..2] {
        pair.node.expect("submitblock", &json!([block]));
    }

    let last: Vec<u8> = bitcoin::hex::FromHex::from_hex(&blocks[2]).unwrap();
    let mut told = vec![ONE_HEADER];
    told.extend(&last[..HEADER_BYTES]);
    told.push(NO_TRANSACTION);
    pair.send("headers", told);
    let deadline = Instant::now() + WITHIN;
    while pair.node.expect("getpeerinfo", &json!([]))[0]["inflight"] != json!([3]) {
        assert!(Instant::now() < deadline, "the block was never asked for");
        thread::sleep(POLL);
    }
    pair.node.expect("submitblock", &json!([blocks[2]]));
    let later = now + PAST_THE_PATIENCE_SECONDS;
    pair.node.expect("setmocktime", &json!([later]));

    let block_hash = mined[2].as_str().unwrap();
    let owed = format!("block {block_hash} at height 3 did not come in time");
    wait_for_the_line(&pair.node, &owed);
}

/// All that is said of a call is in the log before its answer leaves, for whoever asked for the debug lines.
#[test]
fn derived_what_is_said_of_a_call_is_in_the_log_before_its_answer() {
    const CALLS: usize = 1_000;
    let mut node = Daemon::start_with("words-at-once", &["-connect=0", "-debug"]);
    // Read as it is on the disk: the log of the other tests waits for its last line.
    let file = node.directory.join("regtest").join("debug.log");
    let mut read_bytes = std::fs::read(&file).unwrap().len();
    for call in 1..=CALLS {
        node.expect("uptime", &json!([]));
        let log = std::fs::read(&file).unwrap();
        let told = String::from_utf8_lossy(&log[read_bytes..]);
        assert!(told.contains("HTTPResponse"), "call {call}: {told}");
        read_bytes = log.len();
    }
}
