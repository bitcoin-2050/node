//! `-capturemessages`: every message exchanged with a peer is on the disk, whole, in the order it went, and read by the tools of the protocol.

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

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use daemon::Daemon;
use pair::Pair;
use serde_json::json;

const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(20);
const RECEIVED: &str = "msgs_recv.dat";
const SENT: &str = "msgs_sent.dat";
const TIME_BYTES: usize = 8;
const NAME_BYTES: usize = 12;
const SIZE_BYTES: usize = 4;
/// The bytes of a filter of the light wallets, too many for a peer that has none: they are only kept.
const PAYLOAD: [u8; 3] = [1, 2, 3];

/// A message as a file holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Captured {
    time_micros: u64,
    name: String,
    payload: Vec<u8>,
}

fn captures_directory(node: &Daemon) -> PathBuf {
    node.directory.join("regtest").join("message_capture")
}

/// The folders of the captures: one for each peer.
fn peer_directories(node: &Daemon) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(captures_directory(node)).unwrap();
    entries.map(|entry| entry.unwrap().path()).collect()
}

fn messages_in(file: &Path) -> Vec<Captured> {
    let bytes = std::fs::read(file).unwrap();
    let mut left = bytes.as_slice();
    let mut messages = Vec::new();
    while !left.is_empty() {
        let (time, rest) = left.split_at(TIME_BYTES);
        let (name, rest) = rest.split_at(NAME_BYTES);
        let (size, rest) = rest.split_at(SIZE_BYTES);
        let size = u32::from_le_bytes(size.try_into().unwrap());
        let (payload, rest) = rest.split_at(usize::try_from(size).unwrap());
        let name = std::str::from_utf8(name).unwrap();
        messages.push(Captured {
            time_micros: u64::from_le_bytes(time.try_into().unwrap()),
            name: name.trim_end_matches('\0').to_owned(),
            payload: payload.to_vec(),
        });
        left = rest;
    }
    messages
}

fn names_in(file: &Path) -> Vec<String> {
    let messages = messages_in(file).into_iter();
    messages.map(|message| message.name).collect()
}

/// From the first word of the peer on, what it says and what it is told are kept, each in its file.
#[test]
fn passing_every_message_is_kept_from_the_first() {
    let mut pair = Pair::new("capture-all", &["-capturemessages"]);
    pair.send("unheardof", PAYLOAD.to_vec());
    pair.heard_before_the_answer("");

    let directories = peer_directories(&pair.node);
    assert_eq!(directories.len(), 1);
    let received = messages_in(&directories[0].join(RECEIVED));
    assert_eq!(received[0].name, "version");
    let unheard = received.iter().find(|one| one.name == "unheardof");
    assert_eq!(unheard.unwrap().payload, PAYLOAD);
    let sent = names_in(&directories[0].join(SENT));
    assert_eq!(sent[0], "version");
    assert_eq!(sent.last().unwrap(), "pong");
}

/// A node that was not asked for it keeps nothing.
#[test]
fn neutral_without_the_option_nothing_is_kept() {
    let mut pair = Pair::new("capture-none", &[]);
    pair.heard_before_the_answer("");

    assert!(!captures_directory(&pair.node).exists());
}

/// A place where nothing can be written is told in the log, and the peer is served all the same.
#[test]
fn breaking_messages_that_cannot_be_kept_are_told_and_the_peer_stays() {
    let mut node = Daemon::start_with("capture-refused", &["-connect=0"]);
    std::fs::write(
        captures_directory(&node),
        "a file in the place of the folder",
    )
    .unwrap();
    let port = daemon::local_ports::unused_local_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    node.restart_after(&["-listen=1", &bind, "-capturemessages"], || {});

    let mut pair = Pair::with(node, port);
    pair.heard_before_the_answer("");

    let log = pair.node.log();
    assert!(log.contains("-capturemessages: 1 message(s) not kept in"));
}

/// The two sides of a call between two of our nodes keep the same bytes: what one sent is what the other received.
#[test]
fn inverse_what_one_node_sends_is_what_the_other_receives() {
    let port = daemon::local_ports::unused_local_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let listening_node = Daemon::start_with(
        "capture-called",
        &["-listen=1", &bind, "-connect=0", "-capturemessages"],
    );
    let mut calling_node =
        Daemon::start_with("capture-caller", &["-connect=0", "-capturemessages"]);
    calling_node.expect("addnode", &json!([format!("127.0.0.1:{port}"), "onetry"]));
    let started = Instant::now();
    while calling_node.greeted_peers().is_empty() {
        assert!(started.elapsed() < WITHIN, "the two never greet each other");
        std::thread::sleep(POLL);
    }

    let sent = messages_in(&peer_directories(&calling_node)[0].join(SENT));
    let received = messages_in(&peer_directories(&listening_node)[0].join(RECEIVED));

    let without_time = |messages: &[Captured]| -> Vec<(String, Vec<u8>)> {
        let first_two = messages.iter().take(2).cloned();
        first_two.map(|one| (one.name, one.payload)).collect()
    };
    assert_eq!(without_time(&sent).len(), 2);
    assert_eq!(without_time(&received), without_time(&sent));
}

/// The time is that of the message, in microseconds, and the folder has a name that every system takes.
#[test]
fn derived_each_message_has_its_time_and_each_address_a_folder_without_a_colon() {
    let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let mut pair = Pair::new("capture-times", &["-capturemessages"]);
    pair.heard_before_the_answer("");

    let directory = peer_directories(&pair.node).remove(0);
    let name = directory.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("127.0.0.1_"), "{name}");
    let received = messages_in(&directory.join(RECEIVED));
    // The peer goes on talking: nothing that was read came after this.
    let after = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    for message in received {
        let time = Duration::from_micros(message.time_micros);
        assert!((before..=after).contains(&time), "{message:?}");
    }
}
