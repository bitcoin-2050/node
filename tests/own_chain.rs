//! A chain of one's own, described by a file, on real daemons: they begin it, judge it, join it, and refuse those that have
//! another file. Its blocks take a hundred tries or so, as those of regtest take two.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::io::Write;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use daemon::local_ports::unused_local_port;
use daemon::{Daemon, Network, fresh_directory};
use serde_json::{Value, json};

/// Seven coins a block, halved every eight; a second between two blocks, a difficulty adjusted every ten.
const QUICK_CHAIN: &str = include_str!("data/own-chain/quick.chain");
/// Where its data are, and those of the same file with two seconds between two blocks.
const QUICK: Network = Network::OfItsFile("quick-d8d7dad8");
const SLOWER: Network = Network::OfItsFile("quick-b83fa541");
/// An address of nobody on this chain: a witness program of twenty zero bytes, which the first test checks.
const NOBODY: &str = "quick1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqv9p290";
/// More tries than any block of these tests takes.
const TRIES: u64 = 100_000_000;
const PATIENCE: Duration = Duration::from_secs(60);
const ELLSWIFT_ENCODING_SIZE_BYTES: usize = 64;
/// 4,095 bytes of garbage and the sixteen that end it (BIP324).
const MOST_BEFORE_A_MESSAGE_BYTES: usize = 4_095 + 16;
/// A peer that says nothing readable is left after a minute.
const PATIENCE_WITH_A_STRANGER: Duration = Duration::from_secs(90);

const FIRST_BITS: u32 = 0x2001_ffff;
const SECONDS_BETWEEN_BLOCKS: u64 = 1;
const BLOCKS_BETWEEN_ADJUSTMENTS: u64 = 10;
const REWARD_SATS: u64 = 700_000_000;
const BLOCKS_BETWEEN_HALVINGS: u64 = 8;

/// The same chain, but for the time between two blocks.
fn slower_chain() -> String {
    QUICK_CHAIN.replace("seconds_between_blocks=1\n", "seconds_between_blocks=2\n")
}

/// A data directory whose `bitcoin.conf` names the file of the chain beside it.
fn directory_with(name: &str, chain: &str) -> PathBuf {
    let directory = fresh_directory(name);
    std::fs::write(directory.join("our.chain"), chain).unwrap();
    std::fs::write(directory.join("bitcoin.conf"), "chainfile=our.chain\n").unwrap();
    directory
}

fn start(network: Network, directory: &Path, port: u16, more: &[&str]) -> Daemon {
    let bind = format!("-bind=127.0.0.1:{port}");
    let mut arguments = vec!["-listen=1", bind.as_str()];
    arguments.extend(more);
    Daemon::start_on_in(network, directory, &arguments)
}

/// It listens to nobody: nobody else is on the chain.
fn start_alone(name: &str) -> Daemon {
    Daemon::start_on_in(QUICK, &directory_with(name, QUICK_CHAIN), &[])
}

fn mine(daemon: &mut Daemon, block_count: u64) {
    let hashes = daemon.expect("generatetoaddress", &json!([block_count, NOBODY, TRIES]));
    assert_eq!(hashes.as_array().unwrap().len() as u64, block_count);
}

fn wait_until(what: &str, patience: Duration, mut condition: impl FnMut() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(started.elapsed() < patience, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Nobody else is there: the node begins the chain, and says which one it is, wherever it is asked.
#[test]
fn passing_the_first_node_of_a_chain_begins_it_and_says_which_one_it_is() {
    let mut daemon = start_alone("own-chain-alone");

    mine(&mut daemon, 3);

    let chain = daemon.expect("getblockchaininfo", &json!([]));
    assert_eq!(chain["chain"], "quick");
    assert_eq!(chain["blocks"], 3);
    let nobody = daemon.expect("validateaddress", &json!([NOBODY]));
    assert_eq!(nobody["isvalid"], true);
    assert_eq!(nobody["witness_program"], "00".repeat(20));
    let log = daemon.log();
    for line in [
        "Chain of your own: quick, first block 0009247d74c62664a2841bc0af5c42b99f6949ce12cd874df936e28f34bd792f, message start d8d7dad8",
        "This chain is yours alone: its coins are worth nothing",
    ] {
        assert!(log.contains(line), "{line}");
    }
}

/// The addresses of the chains that exist mean nothing here, so that nobody pays one of them by mistake.
#[test]
fn breaking_an_address_of_another_chain_is_refused() {
    let mut daemon = start_alone("own-chain-addresses");
    for address in [
        "bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs",
        "tb1qpazkpu8zldf5whf7wwhkhuspw0r0ms73j5tn0y",
        "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",
        "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
        "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
    ] {
        let answer = daemon.expect("validateaddress", &json!([address]));
        assert_eq!(answer["isvalid"], false, "{address}");
    }
}

/// The highest 128 bits of a target, the lowest ones being zero: enough for each target of this chain.
fn target_of(bits: u32) -> u128 {
    let exponent = bits >> 24;
    let mantissa = u128::from(bits & 0x00ff_ffff);
    mantissa << (8 * (exponent - 3 - 16))
}

/// The shortest form of a target, as a header writes it.
fn bits_of(target: u128) -> u32 {
    let byte_count = (128 - target.leading_zeros()).div_ceil(8);
    let mantissa = u32::try_from(target >> (8 * (byte_count - 3))).unwrap();
    let exponent = byte_count + 16;
    if mantissa & 0x0080_0000 == 0 {
        return (exponent << 24) | mantissa;
    }
    ((exponent + 1) << 24) | (mantissa >> 8)
}

/// What the file says of the difficulty and of the reward, computed here again from the times of the blocks alone: no other
/// program follows this chain, and would judge ours.
#[test]
fn derived_each_block_has_the_difficulty_and_the_reward_that_the_file_says() {
    let mut daemon = start_alone("own-chain-rules");
    let block_count = 45;
    mine(&mut daemon, block_count);

    let mut blocks = Vec::new();
    for height in 0..=block_count {
        let hash = daemon.expect("getblockhash", &json!([height]));
        blocks.push(daemon.expect("getblock", &json!([hash, 2])));
    }

    let period_seconds = SECONDS_BETWEEN_BLOCKS * BLOCKS_BETWEEN_ADJUSTMENTS;
    let mut bits = FIRST_BITS;
    let mut adjustments = 0;
    for (height, block) in (0_u64..).zip(&blocks) {
        if height > 0 && height % BLOCKS_BETWEEN_ADJUSTMENTS == 0 {
            let time_at = |place: u64| blocks[usize::try_from(place).unwrap()]["time"].as_u64();
            let first = time_at(height - BLOCKS_BETWEEN_ADJUSTMENTS).unwrap();
            let taken = time_at(height - 1).unwrap() - first;
            let counted = taken.clamp(period_seconds / 4, period_seconds * 4);
            let target = target_of(bits) * u128::from(counted) / u128::from(period_seconds);
            bits = bits_of(target.min(target_of(FIRST_BITS)));
            adjustments += 1;
        }
        assert_eq!(block["bits"], format!("{bits:08x}"), "at block {height}");

        let reward_sats = REWARD_SATS >> (height / BLOCKS_BETWEEN_HALVINGS);
        let coins = format!(
            "{}.{:08}",
            reward_sats / 100_000_000,
            reward_sats % 100_000_000
        );
        let paid = block["tx"][0]["vout"].as_array().unwrap();
        assert_eq!(
            paid[0]["value"],
            coins.parse::<f64>().unwrap(),
            "at block {height}"
        );
        for output in paid.iter().skip(1) {
            assert_eq!(output["value"], 0.0, "at block {height}");
        }
    }
    assert_eq!(adjustments, 4);
    assert_ne!(bits, FIRST_BITS, "the difficulty never moved");
}

/// Another computer with a copy of the file takes the chain from the first, and finds it again when it starts again.
#[test]
fn inverse_a_second_node_with_the_same_file_takes_the_chain_from_the_first() {
    let port = unused_local_port();
    let first_directory = directory_with("own-chain-first", QUICK_CHAIN);
    let mut first = start(QUICK, &first_directory, port, &[]);
    mine(&mut first, 12);
    let tip = first.expect("getbestblockhash", &json!([]));

    let peer = format!("-addnode=127.0.0.1:{port}");
    let second_directory = directory_with("own-chain-second", QUICK_CHAIN);
    let mut second = start(QUICK, &second_directory, unused_local_port(), &[&peer]);
    wait_until(
        "the second node has the chain of the first",
        PATIENCE,
        || second.expect("getbestblockhash", &json!([])) == tip,
    );
    second.restart(&["-connect=0"]);

    assert_eq!(second.expect("getbestblockhash", &json!([])), tip);
}

/// Nineteen blocks, the last ones after as long as their period should take: the next period is no harder than the first.
fn mine_an_easy_period(daemon: &mut Daemon) {
    const BEFORE_THE_REST: u64 = 12;
    mine(daemon, BEFORE_THE_REST);
    std::thread::sleep(Duration::from_secs(
        SECONDS_BETWEEN_BLOCKS * BLOCKS_BETWEEN_ADJUSTMENTS + 2,
    ));
    mine(daemon, 2 * BLOCKS_BETWEEN_ADJUSTMENTS - 1 - BEFORE_THE_REST);
}

/// The best chain is the one of most work, not the longest. A node that stands higher goes over to it when it starts again in front of
/// it, whatever the heights say.
#[test]
fn derived_a_shorter_chain_of_more_work_is_followed_at_a_start() {
    let port = unused_local_port();
    let quick_directory = directory_with("own-chain-heavier", QUICK_CHAIN);
    let mut heavier = start(QUICK, &quick_directory, port, &[]);
    // Mined at once, these make the blocks of the next period five times harder.
    mine(&mut heavier, 23);
    let mut longer = start_alone("own-chain-longer");
    mine_an_easy_period(&mut longer);
    mine(&mut longer, 10);
    let work_of = |daemon: &mut Daemon| {
        let chain = daemon.expect("getblockchaininfo", &json!([]));
        chain["chainwork"].as_str().unwrap().to_owned()
    };
    assert!(work_of(&mut longer) < work_of(&mut heavier));
    let tip = heavier.expect("getbestblockhash", &json!([]));

    longer.restart(&[&format!("-connect=127.0.0.1:{port}")]);

    wait_until("the node is on the chain of most work", PATIENCE, || {
        longer.expect("getbestblockhash", &json!([])) == tip
    });
    assert_eq!(longer.expect("getblockcount", &json!([])), 23);
}

/// A node that looks for others, before it begins the chain alone: its neighbour never answers.
fn start_beside_a_silent_neighbour(name: &str) -> (Daemon, TcpListener) {
    let silent = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let neighbour = format!("-addnode={}", silent.local_addr().unwrap());
    let directory = directory_with(name, QUICK_CHAIN);
    let daemon = Daemon::start_on_in(QUICK, &directory, &[&neighbour]);
    (daemon, silent)
}

#[test]
fn passing_a_block_asked_before_the_node_begins_the_chain_is_made() {
    let (mut daemon, _silent) = start_beside_a_silent_neighbour("own-chain-at-once");

    mine(&mut daemon, 1);

    assert_eq!(daemon.expect("getblockcount", &json!([])), 1);
}

/// A miner found it while its node started again: it is not lost.
#[test]
fn passing_a_block_given_before_the_node_begins_the_chain_is_taken() {
    let mut miner = start_alone("own-chain-miner");
    mine(&mut miner, 1);
    let found = miner.expect("getbestblockhash", &json!([]));
    let block = miner.expect("getblock", &json!([found, 0]));
    let (mut daemon, _silent) = start_beside_a_silent_neighbour("own-chain-given");

    assert_eq!(daemon.expect("submitblock", &json!([block])), json!(null));

    assert_eq!(daemon.expect("getbestblockhash", &json!([])), found);
}

/// Each asked at the same moment, while the node looks for others: none is refused for a reason that goes by itself.
#[test]
fn derived_what_only_a_node_at_work_knows_is_answered_once_it_is() {
    let (daemon, _silent) = start_beside_a_silent_neighbour("own-chain-commands");
    let nothing = "00".repeat(32);
    let commands = [
        ("gettxout", json!([nothing, 0])),
        ("gettxoutsetinfo", json!([])),
        ("getblocktemplate", json!([{"rules": ["segwit"]}])),
        (
            "scantxoutset",
            json!(["start", [format!("addr({NOBODY})")]]),
        ),
    ];

    std::thread::scope(|scope| {
        for (method, params) in &commands {
            let mut caller = daemon.another_caller();
            scope.spawn(move || {
                let answer = caller.call(method, params, PATIENCE);
                assert!(answer.is_ok(), "{method}: {answer:?}");
            });
        }
    });
}

/// The file names a node of a private network: whoever has the file finds the chain, without another option. That node has
/// the same file, finds nobody but itself, and begins the chain; until then it mines nothing.
#[test]
fn passing_a_seed_of_the_file_is_all_that_a_node_needs_to_join() {
    let port = unused_local_port();
    let same_file = format!("{QUICK_CHAIN}seed=127.0.0.1:{port}\n");
    let first_directory = directory_with("own-chain-seed", &same_file);
    let mut first = start(QUICK, &first_directory, port, &[]);
    wait_until("the seed begins the chain", PATIENCE, || {
        let two_blocks = json!([2, NOBODY, TRIES]);
        first.call("generatetoaddress", &two_blocks).is_ok()
    });
    let tip = first.expect("getbestblockhash", &json!([]));

    let second_directory = directory_with("own-chain-seeded", &same_file);
    let mut second = start(QUICK, &second_directory, unused_local_port(), &[]);

    wait_until(
        "the second node has the chain of the seed",
        PATIENCE,
        || second.expect("getbestblockhash", &json!([])) == tip,
    );
}

/// Two files that differ by one number are two chains: their nodes take nothing from one another, and both say why.
#[test]
fn breaking_two_nodes_of_different_files_do_not_speak_and_say_so() {
    let port = unused_local_port();
    let first_directory = directory_with("own-chain-apart", QUICK_CHAIN);
    let mut first = start(QUICK, &first_directory, port, &[]);
    mine(&mut first, 3);

    let peer = format!("-addnode=127.0.0.1:{port}");
    let encrypted_directory = directory_with("own-chain-stranger", &slower_chain());
    let mut encrypted = start(SLOWER, &encrypted_directory, unused_local_port(), &[&peer]);
    let plain_directory = directory_with("own-chain-stranger-in-v1", &slower_chain());
    let plain_port = unused_local_port();
    let plain = start(
        SLOWER,
        &plain_directory,
        plain_port,
        &[&peer, "-v2transport=0"],
    );

    let advice = "All the nodes of a chain have the same file (-chainfile)";
    let says = |daemon: &Daemon, reason: &str| {
        let log = daemon.log();
        log.lines().any(|line| {
            line.contains("is not on this chain") && line.contains(reason) && line.contains(advice)
        })
    };
    let unreadable = "nothing of what the peer encrypts can be read here";
    for (daemon, reason) in [
        (&plain, "expected magic"),
        (&first, "v1 peer of another network"),
        (&encrypted, unreadable),
        (&first, unreadable),
    ] {
        wait_until(reason, PATIENCE_WITH_A_STRANGER, || says(daemon, reason));
    }
    assert_eq!(first.greeted_peers(), Vec::<Value>::new());
    assert_eq!(encrypted.expect("getblockcount", &json!([])), 0);
}

/// How much a stranger sends before its first message is drawn at random (BIP324): past what the garbage may be, the node knows at
/// once that it reads nothing, and tells its operator so in the same words.
#[test]
fn derived_a_stranger_that_sends_the_most_is_told_of_in_the_same_words() {
    let port = unused_local_port();
    let directory = directory_with("own-chain-much", QUICK_CHAIN);
    let node = start(QUICK, &directory, port, &[]);
    let mut stranger = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();

    let sent = [0x5a; ELLSWIFT_ENCODING_SIZE_BYTES + MOST_BEFORE_A_MESSAGE_BYTES];
    stranger.write_all(&sent).unwrap();

    let words = "is not on this chain: nothing of what the peer encrypts can be read here";
    wait_until(words, PATIENCE, || node.log().contains(words));
}

/// A number changed in the file makes another chain, whose blocks go elsewhere; changed back, the first one is where it was
/// left.
#[test]
fn neutral_a_file_changed_and_changed_back_finds_the_first_chain_as_it_was() {
    let mut daemon = start_alone("own-chain-changed");
    mine(&mut daemon, 3);
    let tip = daemon.expect("getbestblockhash", &json!([]));
    let directory = daemon.directory.clone();
    daemon.leave();
    let file = directory.join("our.chain");

    std::fs::write(&file, slower_chain()).unwrap();
    let mut other = Daemon::start_on_in(SLOWER, &directory, &[]);
    assert_eq!(other.expect("getblockcount", &json!([])), 0);
    other.leave();

    std::fs::write(&file, QUICK_CHAIN).unwrap();
    let mut back = Daemon::start_on_in(QUICK, &directory, &[]);
    assert_eq!(back.expect("getbestblockhash", &json!([])), tip);
}

/// A file that would pass for a real network stops the node before it writes anything.
#[test]
fn breaking_a_file_that_imitates_a_known_chain_starts_nothing() {
    let imitation = QUICK_CHAIN.replace("port=25637\n", "port=8333\n");
    let directory = directory_with("own-chain-imitation", &imitation);

    let outcome = Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .arg("-natpmp=0")
        .arg(format!("-datadir={}", directory.display()))
        .output()
        .unwrap();

    assert!(!outcome.status.success());
    let errors = String::from_utf8(outcome.stderr).unwrap();
    let reason = format!(
        "-chainfile, {}: the port 8333 is that of a chain that exists already",
        directory.join("our.chain").display()
    );
    assert!(errors.contains(&reason), "{errors}");
    let mut left = Vec::new();
    for entry in std::fs::read_dir(&directory).unwrap() {
        left.push(entry.unwrap().file_name().into_string().unwrap());
    }
    left.sort();
    assert_eq!(left, ["bitcoin.conf", "our.chain"]);
    std::fs::remove_dir_all(&directory).unwrap();
}
