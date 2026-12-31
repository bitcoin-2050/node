//! What some peers may do that the others may not, on the node itself: `-whitelist` and `-whitebind`.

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
use std::time::{Duration, Instant};

use daemon::{Daemon, fresh_directory, local_ports::unused_local_port};
use serde_json::{Value, json};

const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

fn wait_for(what: &str, mut is_there: impl FnMut() -> bool) {
    let started = Instant::now();
    while !is_there() {
        assert!(started.elapsed() < WITHIN, "{what} never came");
        thread::sleep(POLL);
    }
}

/// A node that listens on `port` with `options`, and one that calls it.
struct Pair {
    host: Daemon,
    guest: Daemon,
}

impl Pair {
    fn new(name: &str, options: &[&str]) -> Pair {
        let port = unused_local_port();
        let bind = format!("-bind=127.0.0.1:{port}");
        let mut all = vec!["-listen=1", "-fallbackfee=0.0002", bind.as_str()];
        all.extend(options);
        let host = Daemon::start_with(&format!("{name}-host"), &all);
        let call = format!("-connect=127.0.0.1:{port}");
        let guest = Daemon::start_with(&format!("{name}-guest"), &[&call, "-fallbackfee=0.0002"]);
        let mut pair = Pair { host, guest };
        pair.wait_until_joined();
        pair
    }

    fn wait_until_joined(&mut self) {
        let host = &mut self.host;
        wait_for("the guest", || {
            let peers = host.expect("getpeerinfo", &json!([]));
            peers[0]["version"]
                .as_u64()
                .is_some_and(|version| version > 0)
        });
    }

    fn permissions(&mut self) -> Value {
        self.host.expect("getpeerinfo", &json!([]))[0]["permissions"].clone()
    }

    fn guest_sends(&mut self, message_type: &str, payload: &str) {
        let peers = self.guest.expect("getpeerinfo", &json!([]));
        let params = json!([peers[0]["id"], message_type, payload]);
        self.guest.expect("sendmsgtopeer", &params);
    }
}

#[test]
fn passing_a_peer_has_the_permissions_of_its_address() {
    let mut usual = Pair::new("permitted-usual", &["-whitelist=127.0.0.0/8"]);
    assert_eq!(
        usual.permissions(),
        json!(["noban", "relay", "mempool", "download"])
    );
    let mut named = Pair::new("permitted-named", &["-whitelist=addr,relay@127.0.0.1"]);
    assert_eq!(named.permissions(), json!(["relay", "addr"]));
}

/// A message that has any other peer left leaves this one where it is.
#[test]
fn neutral_a_peer_never_banned_stays_whatever_it_sends() {
    let mut pair = Pair::new("permitted-stays", &["-whitelist=noban@127.0.0.1"]);
    // Neither 0 nor 1: no such announcement.
    pair.guest_sends("sendcmpct", "020200000000000000");
    pair.guest_sends("mempool", "");
    pair.guest_sends("moon", "00");

    let host = &mut pair.host;
    wait_for("the messages", || {
        let peers = host.expect("getpeerinfo", &json!([]));
        !peers[0]["bytesrecv_per_msg"]["*other*"].is_null()
    });

    assert_eq!(host.expect("getconnectioncount", &json!([])), 1);
    assert_eq!(host.expect("listbanned", &json!([])), json!([]));
}

#[test]
fn breaking_a_peer_without_permission_is_left_for_the_same_message() {
    let mut pair = Pair::new("permitted-none", &[]);
    assert_eq!(pair.permissions(), json!([]));

    pair.guest_sends("mempool", "");

    let host = &mut pair.host;
    let first = json!(0);
    wait_for("the disconnection", || {
        let peers = host.expect("getpeerinfo", &json!([]));
        peers
            .as_array()
            .unwrap()
            .iter()
            .all(|peer| peer["id"] != first)
    });
}

/// The value does not read: the node says what is wrong, and does not start.
#[test]
fn breaking_a_permission_nobody_knows_stops_the_start() {
    let directory = fresh_directory("permitted-refused");
    for (option, sentence) in [
        (
            "-whitelist=moon@127.0.0.1",
            "Invalid P2P permission: 'moon'",
        ),
        (
            "-whitebind=noban@127.0.0.1",
            "Need to specify a port with -whitebind: '127.0.0.1'",
        ),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
            .args(["-regtest", "-connect=0", option])
            .arg(format!("-datadir={}", directory.display()))
            .output()
            .unwrap();
        assert!(!output.status.success());
        let said = String::from_utf8(output.stderr).unwrap();
        assert!(said.contains(sentence), "{said}");
    }
}

/// One address for everybody, another whose callers may do more.
#[test]
fn inverse_the_address_called_gives_the_permissions() {
    let port = unused_local_port();
    let bind = format!("-whitebind=mempool@127.0.0.1:{port}");
    let mut pair = Pair::new("permitted-bind", &[&bind]);
    assert_eq!(pair.permissions(), json!([]));

    let node = json!([format!("127.0.0.1:{port}"), "onetry"]);
    let mut second = Daemon::start_with("permitted-bind-second", &["-connect=0"]);
    second.expect("addnode", &node);

    let host = &mut pair.host;
    wait_for("the second guest", || {
        let peers = host.expect("getpeerinfo", &json!([]));
        let mut peers = peers.as_array().unwrap().iter();
        peers.any(|peer| peer["permissions"] == json!(["mempool"]))
    });
}

/// The guest comes after the payment, and asks for what waits: it is told of it at once.
#[test]
fn derived_a_peer_with_the_permission_is_told_of_every_payment_that_waits() {
    let mut pair = Pair::new("permitted-mempool", &["-whitelist=mempool@127.0.0.1"]);
    let host = &mut pair.host;
    host.expect("createwallet", &json!(["miner"]));
    let address = host.expect("getnewaddress", &json!([]));
    host.expect("generatetoaddress", &json!([101, address]));
    let height = json!(101);
    let guest = &mut pair.guest;
    wait_for("the blocks", || {
        guest.expect("getblockcount", &json!([])) == height
    });
    pair.guest.expect("setnetworkactive", &json!([false]));
    let payment = pair
        .host
        .expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 1]));
    pair.guest.expect("setnetworkactive", &json!([true]));
    pair.wait_until_joined();
    let connected = &mut pair.guest;
    wait_for("the host", || {
        connected.expect("getconnectioncount", &json!([])) == json!(1)
    });

    pair.guest_sends("mempool", "");

    let told = &mut pair.guest;
    wait_for("the payment", || {
        told.expect("getrawmempool", &json!([])) == json!([payment])
    });
}

/// Where the script of the coinbase starts: after the header, the number of transactions, the version, the number of
/// inputs, the output spent (none) and the length of the script, which says the height first. In hexadecimal digits.
const COINBASE_EXTRA_BYTE_AT: usize = 2 * (80 + 1 + 4 + 2 + 1 + 36 + 1 + 1);

/// The first block of a node that nobody knows, and a copy of it whose coinbase is not the one its header commits to.
fn unknown_block_and_wrong_copy(name: &str) -> (String, String) {
    let mut stranger = Daemon::start(name);
    let hashes = stranger.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));
    let block = stranger.expect("getblock", &json!([hashes[0], 0]));
    let block = block.as_str().unwrap().to_owned();
    let (start, end) = block.split_at(COINBASE_EXTRA_BYTE_AT);
    let (byte, end) = end.split_at(2);
    let other_byte = if byte == "00" { "01" } else { "00" };
    let wrong_copy = format!("{start}{other_byte}{end}");
    (block, wrong_copy)
}

/// A wrong copy says nothing against the block: the peer stays, and the right copy is taken from it.
#[test]
fn inverse_a_peer_never_banned_gives_the_right_copy_after_a_wrong_one() {
    let mut pair = Pair::new("permitted-copy", &["-whitelist=noban@127.0.0.1"]);
    let (block, wrong_copy) = unknown_block_and_wrong_copy("permitted-copy-stranger");
    let first_peer = pair.host.expect("getpeerinfo", &json!([]))[0]["id"].clone();

    pair.guest_sends("block", &wrong_copy);
    pair.guest_sends("block", &block);

    let host = &mut pair.host;
    wait_for("the block", || {
        host.expect("getblockcount", &json!([])) == json!(1)
    });
    let peers = host.expect("getpeerinfo", &json!([]));
    assert_eq!(peers[0]["id"], first_peer);
}

#[test]
fn derived_a_peer_without_permission_is_left_for_a_wrong_copy() {
    let mut pair = Pair::new("unpermitted-copy", &[]);
    let (_, wrong_copy) = unknown_block_and_wrong_copy("unpermitted-copy-stranger");
    let first_peer = pair.host.expect("getpeerinfo", &json!([]))[0]["id"].clone();

    pair.guest_sends("block", &wrong_copy);

    let host = &mut pair.host;
    wait_for("the disconnection", || {
        let peers = host.expect("getpeerinfo", &json!([]));
        let mut peers = peers.as_array().unwrap().iter();
        peers.all(|peer| peer["id"] != first_peer)
    });
    assert_eq!(host.expect("getblockcount", &json!([])), json!(0));
}

/// The header of `block`, which asks for much more work than was done, alone in a list of headers.
fn headers_without_work(block: &str) -> String {
    const BITS_AT: usize = 2 * (4 + 32 + 32 + 4);
    const HEADER_END: usize = 2 * 80;
    /// The difficulty of the first block of the main network, written as in a header.
    const MUCH_WORK: &str = "ffff001d";
    let before_bits = &block[..BITS_AT];
    let nonce = &block[BITS_AT + MUCH_WORK.len()..HEADER_END];
    format!("01{before_bits}{MUCH_WORK}{nonce}00")
}

#[test]
fn neutral_a_peer_never_banned_stays_after_a_header_without_work() {
    let mut pair = Pair::new("permitted-header", &["-whitelist=noban@127.0.0.1"]);
    let (block, _) = unknown_block_and_wrong_copy("permitted-header-stranger");
    let first_peer = pair.host.expect("getpeerinfo", &json!([]))[0]["id"].clone();

    pair.guest_sends("headers", &headers_without_work(&block));
    pair.guest_sends("block", &block);

    let host = &mut pair.host;
    wait_for("the block", || {
        host.expect("getblockcount", &json!([])) == json!(1)
    });
    let peers = host.expect("getpeerinfo", &json!([]));
    assert_eq!(peers[0]["id"], first_peer);
}

/// The operator refuses the chain of a peer named with `-connect`. It tells of each block that comes after, and stays: left, it would
/// be called again at once.
#[test]
fn neutral_a_peer_named_by_the_operator_stays_on_a_chain_refused() {
    let Pair {
        mut host,
        mut guest,
    } = Pair::new("named-refused", &[]);
    let blocks = host.expect("generatetoaddress", &json!([2, FOREIGN_ADDRESS]));
    wait_for("the blocks", || {
        guest.expect("getblockcount", &json!([])) == json!(2)
    });
    let named = guest.expect("getpeerinfo", &json!([]))[0]["id"].clone();
    guest.expect("invalidateblock", &json!([blocks[1]]));

    host.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));

    wait_for("the header", || {
        let log = guest.log();
        log.contains("not punishing manually connected peer=")
    });
    assert_eq!(guest.expect("getpeerinfo", &json!([]))[0]["id"], named);
    assert_eq!(guest.expect("getblockcount", &json!([])), 1);
}

/// Two blocks of a node that nobody knows, one on the other.
fn two_unknown_blocks(name: &str) -> [String; 2] {
    let mut stranger = Daemon::start(name);
    let hashes = stranger.expect("generatetoaddress", &json!([2, FOREIGN_ADDRESS]));
    [0, 1].map(|place| {
        let block = stranger.expect("getblock", &json!([hashes[place], 0]));
        block.as_str().unwrap().to_owned()
    })
}

/// A block whose parent the node has never heard of: this peer stays, and gives both in their order.
#[test]
fn neutral_a_peer_never_banned_stays_after_a_block_on_an_unknown_one() {
    let mut pair = Pair::new("permitted-orphan", &["-whitelist=noban@127.0.0.1"]);
    let [first, second] = two_unknown_blocks("permitted-orphan-stranger");
    let first_peer = pair.host.expect("getpeerinfo", &json!([]))[0]["id"].clone();

    pair.guest_sends("block", &second);
    pair.guest_sends("block", &first);
    pair.guest_sends("block", &second);

    let host = &mut pair.host;
    wait_for("the blocks", || {
        host.expect("getblockcount", &json!([])) == json!(2)
    });
    let peers = host.expect("getpeerinfo", &json!([]));
    assert_eq!(peers[0]["id"], first_peer);
}

#[test]
fn breaking_a_peer_without_permission_is_left_for_a_block_on_an_unknown_one() {
    let mut pair = Pair::new("unpermitted-orphan", &[]);
    let [_, second] = two_unknown_blocks("unpermitted-orphan-stranger");
    let first_peer = pair.host.expect("getpeerinfo", &json!([]))[0]["id"].clone();

    pair.guest_sends("block", &second);

    let host = &mut pair.host;
    wait_for("the disconnection", || {
        let peers = host.expect("getpeerinfo", &json!([]));
        let mut peers = peers.as_array().unwrap().iter();
        peers.all(|peer| peer["id"] != first_peer)
    });
    assert_eq!(host.expect("getblockcount", &json!([])), json!(0));
}
