//! The connections the node opens leave by one door (`dialer`), where the proxies are: read in the
//! sources, so that a new connection opened beside it is seen the day it is written. Its files have
//! a door too (`held_files`), patient with one that a backup is copying.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

use std::path::{Path, PathBuf};

/// What opens a connection, sends a datagram, or asks the system for a name.
const WAYS_OUT: [&str; 7] = [
    "TcpStream::connect",
    "UnixStream::connect",
    "UdpSocket",
    "to_socket_addrs",
    "PeerLink::connect(",
    "PeerLink::connect_with(",
    "rustix::net::connect",
];

/// Where each is allowed, and why.
const ALLOWED: [(&str, &str); 15] = [
    (
        "accept_wait.rs",
        "two sockets of this machine that hear each other alone, on Windows",
    ),
    ("dialer.rs", "the door itself"),
    ("dialer/proxy_address.rs", "the way to the proxy"),
    (
        "dns_seeds.rs",
        "the system's resolver, never asked behind a proxy of names",
    ),
    (
        "ipc/mod.rs",
        "a socket of its own file system, asked whether another node holds it",
    ),
    ("peer.rs", "the direct ways, which only the tests take"),
    (
        "port_mapping/exchange.rs",
        "the router of the local network, never asked behind a proxy unless `-natpmp` says so",
    ),
    (
        "port_mapping/gateway/mod.rs",
        "a socket that sends nothing: the system says which address of ours it would call from",
    ),
    (
        "proxy_options.rs",
        "the name of the operator's own proxy, once",
    ),
    ("rpc/server.rs", "the server wakes its own listener"),
    (
        "tools/cli/http.rs",
        "another program: it calls the node it is told to",
    ),
    (
        "tools/cli/ipc_client.rs",
        "another program: a socket of the file system",
    ),
    (
        "tor/control_port.rs",
        "the control port of the operator's own Tor",
    ),
    (
        "zmq/listener.rs",
        "the name that the operator gave to listen at: a card of this machine, or one that the system looks up",
    ),
    (
        "zmq/socket_file.rs",
        "a socket of its own file system, asked whether another program holds it",
    ),
];

/// What Windows refuses on a file that another program holds.
const FILE_OPERATIONS: [&str; 9] = [
    "File::create(",
    "File::create_new(",
    "File::open(",
    "fs::read(",
    "fs::read_to_string(",
    "fs::remove_dir_all(",
    "fs::remove_file(",
    "fs::rename(",
    "fs::write(",
];

/// Where they are allowed, and why.
const FILES_NOBODY_HOLDS: [(&str, &str); 7] = [
    (
        "disk_writes.rs",
        "what a process of Linux wrote, in `/proc`",
    ),
    (
        "ipc/mod.rs",
        "a socket of the file system, which Windows has not",
    ),
    (
        "lent_blocks/ahead/slow_peers.rs",
        "tests, under a name of their own",
    ),
    (
        "machine_memory.rs",
        "the memory of a Linux machine, in `/proc`",
    ),
    (
        "port_mapping/gateway/linux.rs",
        "the routes of a Linux machine, in `/proc`",
    ),
    (
        "test_folders.rs",
        "the folder of a test, which goes with it: nobody else opens it",
    ),
    (
        "zmq/socket_file.rs",
        "a socket of the file system, which Windows has not",
    ),
];

/// Where the loop waits for those who read the mempool, and how many times: never in a turn of its own, where a block may
/// be waiting for it.
const WAITS_FOR_THE_READERS: [(&str, usize, &str); 3] = [
    (
        "archive/served_history.rs",
        1,
        "not the mempool: what is said of the history served",
    ),
    (
        "mempool_runtime.rs",
        4,
        "a block taken or left, and the return of the payments of those left",
    ),
    (
        "mempool_runtime/payments_back.rs",
        1,
        "the first payments of the last run, before the loop starts: the others come back in the turns where nobody reads",
    ),
];

/// What holds a wallet, which a call may keep for long.
const WAYS_TO_HOLD_A_WALLET: [&str; 4] = [
    "loaded.lock()",
    "loaded.try_lock()",
    "loaded.catch_up(",
    "LoadedWallet::lock",
];

/// The sources that wait for one beside the calls, and what runs them: neither the loop nor the thread that tells the events
/// of the chain, which would hold every block for it.
const WAITS_FOR_A_WALLET: [(&str, &str); 6] = [
    (
        "wallet/launch.rs",
        "the start, before the node has a block to tell",
    ),
    ("wallet/news.rs", "a thread of its own"),
    ("wallet/relock.rs", "a thread of its own"),
    ("wallet/rescan.rs", "the call that asks for it"),
    ("wallet/resubmission.rs", "a thread of its own"),
    (
        "wallet/unread_blocks.rs",
        "the thread of the resubmission, and the start",
    ),
];

fn source_files(directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let name = path.to_string_lossy().into_owned();
        let is_source = path.extension().is_some_and(|extension| extension == "rs");
        let is_of_tests = name.ends_with("tests.rs") || name.ends_with("test_support.rs");
        if path.is_dir() {
            source_files(&path, files);
        } else if is_source && !is_of_tests {
            files.push(path);
        }
    }
}

/// The lines of `source` that are the program's: neither its tests nor its comments.
fn program_lines(source: &str) -> impl Iterator<Item = &str> {
    let starts_tests = |line: &&str| line.starts_with("mod ") && line.ends_with("tests {");
    source
        .lines()
        .take_while(move |line| !starts_tests(line))
        .filter(|line| !line.trim_start().starts_with("//"))
}

/// Each source file whose program lines `have_one`, by its path under `src`.
fn files_where(have_one: impl Fn(&[&str]) -> bool) -> Vec<String> {
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    source_files(&sources, &mut files);
    let mut found = Vec::new();
    for file in files {
        let source = std::fs::read_to_string(&file).unwrap();
        let lines: Vec<&str> = program_lines(&source).collect();
        if have_one(&lines) {
            let relative = file.strip_prefix(&sources).unwrap();
            // On Windows, the folders of a path are not separated as they are above.
            found.push(relative.to_string_lossy().replace('\\', "/"));
        }
    }
    found.sort();
    found
}

fn names_any(lines: &[&str], calls: &[&str]) -> bool {
    lines
        .iter()
        .any(|line| calls.iter().any(|call| line.contains(call)))
}

fn count_of(lines: &[&str], call: &str) -> usize {
    lines.iter().map(|line| line.matches(call).count()).sum()
}

#[test]
fn derived_no_source_opens_a_connection_beside_the_door() {
    let allowed: Vec<&str> = ALLOWED.iter().map(|(file, _)| *file).collect();

    assert_eq!(files_where(|lines| names_any(lines, &WAYS_OUT)), allowed);
}

#[test]
fn derived_no_source_handles_a_file_beside_its_door() {
    let allowed: Vec<&str> = FILES_NOBODY_HOLDS.iter().map(|(file, _)| *file).collect();
    let opened_beside = files_where(|lines| {
        count_of(lines, "OpenOptions::new()") > count_of(lines, "held_files::open_with(")
    });

    assert_eq!(
        files_where(|lines| names_any(lines, &FILE_OPERATIONS)),
        allowed
    );
    // The second one asks which file a program holds: it does not wait for it to be closed.
    assert_eq!(opened_beside, ["ipc/spawned.rs", "system_files.rs"]);
}

/// Every other change goes through `write_unless_read`, which waits for no template.
#[test]
fn derived_the_loop_waits_for_the_readers_of_the_mempool_in_known_places_alone() {
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut waits = Vec::new();
    for file in files_where(|lines| names_any(lines, &["shared.write()", "shared().write()"])) {
        let source = std::fs::read_to_string(sources.join(&file)).unwrap();
        let lines: Vec<&str> = program_lines(&source).collect();
        let count = count_of(&lines, "shared.write()") + count_of(&lines, "shared().write()");
        waits.push((file, count));
    }

    let known: Vec<(String, usize)> = WAITS_FOR_THE_READERS
        .iter()
        .map(|(file, count, _)| ((*file).to_owned(), *count))
        .collect();
    assert_eq!(waits, known);
}

/// The events of the chain go into the box of each wallet (`wallet/news.rs`), and nobody waits for one that a call holds.
#[test]
fn derived_neither_the_loop_nor_the_events_wait_for_a_wallet() {
    let mut waiting = files_where(|lines| names_any(lines, &WAYS_TO_HOLD_A_WALLET));
    waiting.retain(|file| !file.starts_with("wallet/rpc/"));

    let known: Vec<&str> = WAITS_FOR_A_WALLET.iter().map(|(file, _)| *file).collect();
    assert_eq!(waiting, known);
}
