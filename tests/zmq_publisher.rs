//! What the node publishes over ZMQ, on the real program: at each address that its options take, and in the order of what happened.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[allow(
    dead_code,
    reason = "each test program uses its part of the coins that anybody may spend"
)]
#[path = "support/free_coins.rs"]
mod free_coins;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hex::DisplayHex;
use bitcoin::{Amount, Block, Transaction};
use bitcoin2050_zmtp::{FrameReader, MinorVersion, SocketType, Subscription, shake_hands};
use daemon::Daemon;
use daemon::local_ports::unused_local_port;
use free_coins::{COIN_SATS, FreeCoins, simple};
use serde_json::{Value, json};

const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const FEE_SATS: u64 = 1_000;
/// The longest a message is waited for.
const WITHIN: Duration = Duration::from_secs(30);
/// Long enough for a message that should not come.
const A_WHILE: Duration = Duration::from_millis(500);
/// More messages than any of these tests has to leave aside.
const MOST_MESSAGES: usize = 200;
/// The largest message of these tests: a block of a few payments.
const LARGEST_MESSAGE_BYTES: usize = 1024 * 1024;

/// A program that listens to one topic.
struct Subscriber {
    frames: FrameReader<TcpStream>,
}

impl Subscriber {
    /// Of `topic`, on a connection just made. What is published from the next call on reaches it.
    fn calling_on(mut stream: TcpStream, topic: &str) -> Subscriber {
        stream.set_read_timeout(Some(WITHIN)).unwrap();
        shake_hands(&mut stream, SocketType::Sub).unwrap();
        let subscription = Subscription::Subscribe(topic.as_bytes().to_vec());
        stream
            .write_all(&subscription.encode(MinorVersion::One))
            .unwrap();
        Subscriber {
            frames: FrameReader::new(stream, LARGEST_MESSAGE_BYTES),
        }
    }

    fn at_port(port: u16, topic: &str) -> Subscriber {
        let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        Subscriber::calling_on(stream, topic)
    }

    /// The body of the next message.
    fn body(&mut self) -> Vec<u8> {
        self.frames.next_message().unwrap().unwrap().swap_remove(1)
    }

    /// Mines blocks until the subscription is taken: the node publishes nothing to a subscriber it has not heard yet.
    fn wait_until_it_hears(&mut self, node: &mut Daemon) {
        for _ in 0..MOST_MESSAGES {
            mine(node, &[]);
            if !self.is_silent() {
                return self.leave_aside_what_came();
            }
        }
        panic!("the subscriber never heard anything");
    }

    fn leave_aside_what_came(&mut self) {
        let has_heard_all = (0..MOST_MESSAGES).any(|_| self.is_silent());
        assert!(has_heard_all, "the messages never end");
    }

    /// The next event of `sequence`: what happened, and to what.
    fn event(&mut self) -> (char, String) {
        let body = self.body();
        (char::from(body[32]), body[..32].to_lower_hex_string())
    }

    /// Whether no message comes for [`A_WHILE`]; one that does is left aside.
    fn is_silent(&mut self) -> bool {
        self.wait_at_most(A_WHILE);
        let is_silent = self.frames.next_message().is_err();
        self.wait_at_most(WITHIN);
        is_silent
    }

    fn wait_at_most(&mut self, longest: Duration) {
        let stream = self.frames.stream_mut();
        stream.set_read_timeout(Some(longest)).unwrap();
    }
}

/// Mines a block of `payments` and nothing else, whose hash is given.
fn mine(node: &mut Daemon, payments: &[&Transaction]) -> String {
    let payments: Vec<String> = payments
        .iter()
        .map(|payment| serialize_hex(*payment))
        .collect();
    let mined = node.expect("generateblock", &json!([ANYBODY, payments]));
    mined["hash"].as_str().unwrap().to_owned()
}

fn send(node: &mut Daemon, payment: &Transaction) -> String {
    let sent = node.expect("sendrawtransaction", &json!([serialize_hex(payment), 0]));
    sent.as_str().unwrap().to_owned()
}

fn is_listed(node: &mut Daemon) -> Value {
    node.expect("getzmqnotifications", &json!([]))
}

/// A node with free coins that publishes `sequence`, and who listens to it.
fn sequence_of(name: &str) -> (FreeCoins, Subscriber) {
    let mut free = FreeCoins::start(name);
    let port = unused_local_port();
    let address = format!("-zmqpubsequence=tcp://127.0.0.1:{port}");
    free.daemon.restart(&["-connect=0", &address]);
    let mut subscriber = Subscriber::at_port(port, "sequence");
    subscriber.wait_until_it_hears(&mut free.daemon);
    (free, subscriber)
}

/// The loopback, written in a way that the system reads: Unix in two numbers, Windows by its name.
const LOOPBACK_OF_THE_SYSTEM: &str = if cfg!(windows) { "localhost" } else { "127.1" };

/// One topic at two addresses, the second written in a way that the system reads: each has its messages, and the mark of the topic.
#[test]
fn passing_one_topic_is_published_at_every_address_it_is_given() {
    let (first, second) = (unused_local_port(), unused_local_port());
    let addresses = [
        format!("-zmqpubhashblock=tcp://127.0.0.1:{first}"),
        format!("-zmqpubhashblock=tcp://{LOOPBACK_OF_THE_SYSTEM}:{second}"),
    ];
    let mut node = Daemon::start_with(
        "zmq-two-addresses",
        &[
            "-connect=0",
            &addresses[0],
            &addresses[1],
            "-zmqpubhashblockhwm=7",
        ],
    );

    for port in [first, second] {
        let mut subscriber = Subscriber::at_port(port, "hashblock");
        subscriber.wait_until_it_hears(&mut node);
        let hash = mine(&mut node, &[]);
        assert_eq!(subscriber.body().to_lower_hex_string(), hash);
    }

    let listed = json!([
        {"type": "pubhashblock", "address": format!("tcp://127.0.0.1:{first}"), "hwm": 7},
        {"type": "pubhashblock", "address": format!("tcp://{LOOPBACK_OF_THE_SYSTEM}:{second}"), "hwm": 7},
    ]);
    assert_eq!(is_listed(&mut node), listed);
}

/// The file of the socket stays after a kill, as after any stop: the next start takes its place, and nobody else than the user of the node may call it.
#[cfg(unix)]
#[test]
fn passing_a_unix_socket_is_taken_over_after_a_kill() {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;

    let path = daemon::fresh_directory("zmq-kill").join("s");
    let option = format!("-zmqpubhashblock=unix:{}", path.display());
    let arguments = ["-connect=0", option.as_str()];
    let mut node = Daemon::start_with("zmq-unix", &arguments);
    let of_the_first_start = std::fs::symlink_metadata(&path).unwrap();

    node.restart_after_a_kill(&arguments);

    let stream = UnixStream::connect(&path).unwrap();
    let mut subscriber =
        Subscriber::calling_on(TcpStream::from(OwnedFd::from(stream)), "hashblock");
    subscriber.wait_until_it_hears(&mut node);
    mine(&mut node, &[]);
    assert_eq!(subscriber.body().len(), 32);
    let shown = format!("ipc://{}", path.display());
    assert_eq!(is_listed(&mut node)[0]["address"], json!(shown));
    assert_eq!(of_the_first_start.permissions().mode() & 0o777, 0o700);
    drop(node);
    std::fs::remove_file(&path).unwrap();
}

/// The node starts, does all the rest, and says why it publishes nothing.
#[test]
fn breaking_an_address_where_nobody_can_listen_leaves_a_node_that_works() {
    let port = unused_local_port();
    let good = format!("-zmqpubhashblock=tcp://127.0.0.1:{port}");

    let mut node = Daemon::start_with("zmq-foo", &["-connect=0", &good, "-zmqpubrawtx=foo"]);

    assert_eq!(is_listed(&mut node), json!([]));
    assert!(TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).is_err());
    mine(&mut node, &[]);
    let told = "nothing is published over ZMQ, for the node cannot listen at the address of -zmqpubrawtx, 'foo': it starts neither with tcp:// nor with unix:";
    assert!(node.log().contains(told));
}

/// A block takes the coin of a payment that waited: the payment leaves first, then the block is told.
#[test]
fn derived_a_payment_that_a_block_throws_out_is_told_before_the_block() {
    let (mut free, mut subscriber) = sequence_of("zmq-conflict");
    let coin = free.coins[0];
    let waiting = simple(2, coin, COIN_SATS, FEE_SATS);
    let rival = simple(2, coin, COIN_SATS, 2 * FEE_SATS);

    let waiting_txid = send(&mut free.daemon, &waiting);
    let block = mine(&mut free.daemon, &[&rival]);

    assert_eq!(subscriber.event(), ('A', waiting_txid.clone()));
    assert_eq!(subscriber.event(), ('R', waiting_txid));
    assert_eq!(subscriber.event(), ('C', block));
}

/// A branch takes the place of a block that held a payment: the block leaves, its payment is back, then the blocks of the branch are told.
#[test]
fn inverse_a_payment_of_a_block_that_leaves_is_back_before_the_blocks_of_the_branch() {
    let (mut free, mut subscriber) = sequence_of("zmq-branch");
    let node = &mut free.daemon;
    let payment = simple(2, free.coins[0], COIN_SATS, FEE_SATS);
    let left = mine(node, &[&payment]);
    node.expect("invalidateblock", &json!([left]));
    let branch = [mine(node, &[]), mine(node, &[])];
    node.expect("invalidateblock", &json!([branch[0]]));
    node.expect("reconsiderblock", &json!([left]));
    assert_eq!(node.expect("getbestblockhash", &json!([])), json!(left));
    while subscriber.event() != ('C', left.clone()) {}
    while !subscriber.is_silent() {}
    subscriber
        .frames
        .stream_mut()
        .set_read_timeout(Some(WITHIN))
        .unwrap();

    node.expect("reconsiderblock", &json!([branch[0]]));

    let events: Vec<(char, String)> = (0..4).map(|_| subscriber.event()).collect();
    let [first, second] = branch;
    let txid = payment.compute_txid().to_string();
    assert_eq!(
        events,
        [('D', left), ('A', txid), ('C', first), ('C', second)]
    );
}

/// `block`, paid one coin more than it may: every rule that is looked at before its coins holds.
fn overpaid(block: &str) -> Block {
    let mut block: Block = deserialize_hex(block).unwrap();
    block.txdata[0].output[0].value += Amount::ONE_BTC;
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    let target = block.header.target();
    while block.header.validate_pow(target).is_err() {
        block.header.nonce += 1;
    }
    block
}

/// The branch turns out false after its first block: that one is told all the same before it leaves, and no block is told to leave that
/// was not told to come.
#[test]
fn breaking_the_blocks_of_a_false_branch_are_told_before_they_leave() {
    let (mut free, mut subscriber) = sequence_of("zmq-false-branch");
    let node = &mut free.daemon;
    let first = mine(node, &[]);
    let next = node.expect("generateblock", &json!([ANYBODY, [], false]));
    node.expect("invalidateblock", &json!([first]));
    let payment = simple(2, free.coins[0], COIN_SATS, FEE_SATS);
    let kept = mine(node, &[&payment]);
    node.expect("reconsiderblock", &json!([first]));
    assert_eq!(node.expect("getbestblockhash", &json!([])), json!(first));
    node.expect("preciousblock", &json!([kept]));
    assert_eq!(node.expect("getbestblockhash", &json!([])), json!(kept));
    while !subscriber.is_silent() {}
    subscriber
        .frames
        .stream_mut()
        .set_read_timeout(Some(WITHIN))
        .unwrap();

    let false_block = overpaid(next["hex"].as_str().unwrap());
    let verdict = node.expect("submitblock", &json!([serialize_hex(&false_block)]));

    assert_eq!(verdict, json!("bad-cb-amount"));
    let events: Vec<(char, String)> = (0..4).map(|_| subscriber.event()).collect();
    assert_eq!(
        events,
        [
            ('D', kept.clone()),
            ('C', first.clone()),
            ('D', first),
            ('C', kept),
        ]
    );
    assert!(subscriber.is_silent());
}
