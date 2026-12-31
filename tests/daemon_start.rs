//! The program itself, from its start to its end: what it refuses to start with, who it leaves alone, what it
//! synchronizes, and how it stops.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::collections::BTreeMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

use daemon::{Daemon, Network, fresh_directory, refusal_to_go_on};
#[cfg(unix)]
use rustix::process::{Pid, Signal};
use serde_json::json;
use support::local_ports::unused_local_port;
use support::running_node::listener;
use support::scripted_peer::{ScriptedPeer, header_of};
use support::{OurServingNode, RegtestChain, TestDirectory, rpc_client, write_regtest_snapshot};

const END_PATIENCE: Duration = Duration::from_secs(120);
/// Longer than a node waits before it writes its indexes.
const REST: Duration = Duration::from_secs(3);
const BASE_HEIGHT: u32 = 110;
/// What Windows answers to whoever reads what another program holds locked.
const ERROR_LOCK_VIOLATION: i32 = 33;

/// The program on regtest, its data in `directory`, with `arguments`.
fn program(directory: &Path, arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"));
    command
        .arg("-natpmp=0")
        .arg(format!("-datadir={}", directory.display()))
        .arg("-listenonion=0")
        .args(arguments)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// The bytes of a file. Of one that a program holds locked, Windows shows them to nobody else, and lets nobody else write
/// them: its length is told instead.
fn bytes_of(file: &Path) -> Vec<u8> {
    match std::fs::read(file) {
        Ok(bytes) => bytes,
        Err(refusal) if cfg!(windows) && refusal.raw_os_error() == Some(ERROR_LOCK_VIOLATION) => {
            let length = file.metadata().unwrap().len();
            format!("locked, {length} bytes").into_bytes()
        }
        Err(refusal) => panic!("{}: {refusal}", file.display()),
    }
}

/// What is in `directory`, whatever its depth: each file with its bytes, each door of a program with none.
fn files_under(directory: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files_under(&path));
        } else {
            let bytes = if path.is_file() {
                bytes_of(&path)
            } else {
                Vec::new()
            };
            found.insert(path, bytes);
        }
    }
    found
}

/// The same, once the node that lives there has written what it had to.
fn files_once_at_rest(directory: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let started = Instant::now();
    let mut files = files_under(directory);
    loop {
        std::thread::sleep(REST);
        let files_now = files_under(directory);
        if files_now == files {
            return files;
        }
        assert!(started.elapsed() < END_PATIENCE);
        files = files_now;
    }
}

/// The program run to its end, which it reaches by itself.
fn run(directory: &Path, arguments: &[&str]) -> Output {
    let mut process = program(directory, arguments).spawn().unwrap();
    // Read while it runs: a program that writes more than a pipe holds would wait for its reader.
    let mut outputs = [
        Box::new(process.stdout.take().unwrap()) as Box<dyn Read + Send>,
        Box::new(process.stderr.take().unwrap()),
    ]
    .map(|mut stream| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).unwrap();
            bytes
        })
    })
    .into_iter();
    let status = wait_for_the_end(&mut process);
    let mut next_output = || outputs.next().unwrap().join().unwrap();
    Output {
        status,
        stdout: next_output(),
        stderr: next_output(),
    }
}

/// The last lines on the standard error, where the program says why it leaves.
fn reason_of(refused: &Output) -> String {
    assert_eq!(refused.status.code(), Some(1));
    let text = String::from_utf8(refused.stderr.clone()).unwrap();
    text.lines()
        .filter(|line| !line.contains("[error]"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// What the program wrote in its log.
fn log_in(directory: &Path) -> String {
    std::fs::read_to_string(directory.join("regtest/debug.log")).unwrap()
}

fn wait_for_the_end(process: &mut Child) -> ExitStatus {
    let started = Instant::now();
    while started.elapsed() < END_PATIENCE {
        if let Some(status) = process.try_wait().unwrap() {
            return status;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    process.kill().unwrap();
    panic!("the program did not end within {END_PATIENCE:?}");
}

/// Asks a process to stop as a terminal or a system does.
#[cfg(unix)]
fn send_signal(process: &Child, signal: Signal) {
    rustix::process::kill_process(Pid::from_child(process), signal).unwrap();
}

/// Each command line that does not read, with the reason given; nothing is created.
#[test]
fn breaking_each_command_line_refused_says_why() {
    let directory = TestDirectory::new("start-lines");
    let cases = [
        (
            vec!["color"],
            "`color` is not an option: options start with -",
        ),
        (
            vec!["-color"],
            "Error parsing command line arguments: Invalid parameter -color",
        ),
        (
            vec!["-rpcport"],
            "-rpcport needs a value: `-rpcport`, as -rpcport=<value>",
        ),
        (
            vec!["-regtest", "-signet"],
            "Invalid combination of -regtest, -signet, -testnet, -testnet4 and -chain. Can use at most one: -signet, -regtest",
        ),
        (
            vec!["-chain=moon"],
            "-chain=`moon`: unknown chain `moon`: the node follows main, test, testnet4, signet and regtest",
        ),
    ];

    for (arguments, reason) in cases {
        let refused = run(&directory.path, &arguments);
        assert_eq!(reason_of(&refused), format!("Error: {reason}"));
    }
    let nowhere = directory.path.join("nowhere");
    let missing = format!(
        "Error: Specified data directory \"{}\" does not exist.",
        nowhere.display()
    );
    assert_eq!(reason_of(&run(&nowhere, &["-regtest"])), missing);
    assert_eq!(std::fs::read_dir(&directory.path).unwrap().count(), 0);
}

/// Each configuration file that does not read, with its line.
#[test]
fn breaking_each_configuration_file_refused_names_its_line() {
    let directory = TestDirectory::new("start-files");
    let file = directory.path.join("bitcoin.conf");
    let start = "Error: Error reading configuration file";
    let cases = [
        (
            "regtest=1\nconf=other\n",
            format!(
                "{start}: conf cannot be set in the configuration file; use includeconf= if you want to include additional config files"
            ),
        ),
        (
            "regtest=1\n[regtest\n",
            format!("{start}: parse error on line 2: [regtest"),
        ),
        (
            "just words\n",
            format!("{start}: parse error on line 1: just words"),
        ),
    ];

    for (text, reason) in cases {
        std::fs::write(&file, text).unwrap();
        assert_eq!(reason_of(&run(&directory.path, &[])), reason, "{text}");
    }
    let folder = directory.path.join("folder.conf");
    std::fs::create_dir(&folder).unwrap();
    assert_eq!(
        reason_of(&run(&directory.path, &["-conf=folder.conf"])),
        format!(
            "{start}: Config file \"{}\" is a directory.",
            folder.display()
        )
    );
    let missing = directory.path.join("missing.conf");
    assert_eq!(
        reason_of(&run(&directory.path, &["-conf=missing.conf"])),
        format!(
            "{start}: specified config file \"{}\" could not be opened.",
            missing.display()
        )
    );
}

/// The options read once the log is open: each value refused, named as it was given.
#[test]
fn breaking_each_value_the_node_cannot_use_is_named() {
    let directory = TestDirectory::new("start-values");
    let subnets = "Invalid -rpcallowip subnet specification: bad. Valid values are a single IP (e.g. 1.2.3.4), a network/netmask (e.g. 1.2.3.4/255.255.255.0), a network/CIDR (e.g. 1.2.3.4/24), all ipv4 (0.0.0.0/0), or all ipv6 (::/0). RFC4193 is allowed only if -cjdnsreachable=0.\nError: Unable to start HTTP server. See debug log for details.";
    let told = |reason: &str| format!("Error: {reason}");
    let cases = [
        (vec!["-prune=2"], told("-prune `2`: at least 550 MiB")),
        (
            vec!["-maxconnections=-1"],
            told("-maxconnections must be greater or equal than zero"),
        ),
        (
            vec!["-zmqpubrawblock=tcp://moon"],
            told("Invalid port specified in -zmqpubrawblock: 'tcp://moon'"),
        ),
        (
            vec!["-rpcauth=bad"],
            told("RPC credentials: Invalid -rpcauth argument."),
        ),
        (
            vec!["-ipcbind=moon"],
            told("IPC address: Unrecognized address 'moon'"),
        ),
        (
            vec!["-txindex=1", "-prune=1"],
            told("Prune mode is incompatible with -txindex."),
        ),
        (
            vec!["-txospenderindex=1", "-prune=1"],
            told("Prune mode is incompatible with -txospenderindex."),
        ),
        (
            vec!["-reindex-chainstate", "-prune=550"],
            told("Prune mode is incompatible with -reindex-chainstate. Use full -reindex instead."),
        ),
        (vec!["-rpcallowip=bad"], told(subnets)),
        (
            vec!["-rpcallowip=127.0.0.1", "-rpcbind=moon"],
            told("Invalid port specified in -rpcbind: 'moon'"),
        ),
    ];

    for (arguments, reason) in cases {
        let all: Vec<&str> = [&["-regtest"][..], &arguments].concat();
        assert_eq!(reason_of(&run(&directory.path, &all)), reason);
        let written = log_in(&directory.path);
        let last_line = written.lines().last().unwrap();
        let last_words = reason.lines().last().unwrap();
        let without_prefix = last_words.strip_prefix("Error: ").unwrap();
        assert!(last_line.contains(without_prefix), "{last_line}");
    }
}

/// The password comes in the clear to such an address. This one is of no computer: the log says it, nothing is opened, and the program leaves.
#[test]
fn derived_an_rpc_address_open_to_a_network_is_told_in_the_log() {
    let directory = TestDirectory::new("start-open-address");
    let open_to_a_network = [
        "-regtest",
        "-listen=0",
        "-rpcport=8332",
        "-rpcallowip=192.0.2.7",
        "-rpcbind=192.0.2.1",
    ];

    let refused = run(&directory.path, &open_to_a_network);

    assert_eq!(refused.status.code(), Some(1));
    let written = log_in(&directory.path);
    let told = "Whoever is on the way to 192.0.2.1:8332 reads the passwords of the RPC, which come in the clear";
    assert_eq!(written.matches(told).count(), 1, "{written}");
}

/// The commands of this computer call one of the two addresses or the other: whoever holds one of them would be given the password of the node. It does not
/// start, whichever is taken, and says what to do.
#[test]
fn breaking_a_port_held_on_one_address_alone_stops_the_program() {
    for address in [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()] {
        let address: IpAddr = address;
        // A computer may have no IPv6.
        let Ok(other_program) = TcpListener::bind((address, 0)) else {
            continue;
        };
        let held = other_program.local_addr().unwrap();
        let own_directory = TestDirectory::new("start-held");
        let port = format!("-rpcport={}", held.port());

        let refused = run(&own_directory.path, &["-regtest", "-listen=0", &port]);

        let reason = reason_of(&refused);
        let expected = format!(
            "Error: RPC port: another program already listens on {held}, a second node maybe"
        );
        assert!(reason.starts_with(&expected), "{reason}");
        assert!(!own_directory.path.join("regtest/.cookie").exists());
    }
}

/// A port already taken, and a data directory already used: the second program leaves, the first
/// one goes on.
#[test]
fn breaking_what_another_program_holds_is_left_to_it() {
    let mut first = Daemon::start("start-first");
    let taken = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = taken.local_addr().unwrap().port();
    let _taken_too = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).unwrap();
    let port = format!("-rpcport={port}");
    let own_directory = TestDirectory::new("start-second");

    let on_its_port = run(&own_directory.path, &["-regtest", "-listen=0", &port]);
    let in_its_directory = run(&first.directory, &["-regtest", "-listen=0", "-server=0"]);

    let port_reason = reason_of(&on_its_port);
    assert!(
        port_reason.starts_with("Error: RPC port: "),
        "{port_reason}"
    );
    assert_eq!(
        reason_of(&in_its_directory),
        format!(
            "Error: Cannot obtain a lock on directory {}. The node is probably already running.",
            first.directory.join("regtest").display()
        )
    );
    assert_eq!(first.expect("getblockcount", &json!([])), 0);
}

/// The same command given twice, or a copy of a configuration tried with other ports: the second program touches nothing before it
/// knows that the first one lives there. That one is still reached by its cookie, and keeps its indexes and its log.
#[test]
fn breaking_a_second_program_changes_nothing_of_the_first() {
    let every_service = [
        "-addressindex",
        "-txindex",
        "-blockfilterindex",
        "-coinstatsindex",
        // Refused on Windows, where this interface is not offered: the first program would not start.
        #[cfg(unix)]
        "-ipcbind=unix",
    ];
    let mut first = Daemon::start_with("start-twice", &every_service);
    let to_anybody = json!([3, "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"]);
    first.expect("generatetoaddress", &to_anybody);
    let before = files_once_at_rest(&first.directory);

    let mut second = vec!["-regtest", "-listen=0", "-rpcport=0"];
    second.extend(every_service);
    for _ in 0..3 {
        let refused = run(&first.directory, &second);
        assert!(reason_of(&refused).starts_with("Error: Cannot obtain a lock on directory"));
    }

    let after = files_under(&first.directory);
    let mut changed = after.clone();
    changed.retain(|path, bytes| before.get(path) != Some(&*bytes));
    assert_eq!(changed.keys().collect::<Vec<_>>(), Vec::<&PathBuf>::new());
    assert_eq!(after.len(), before.len());
    let height = first
        .another_caller()
        .call("getblockcount", &json!([]), END_PATIENCE);
    assert_eq!(height.unwrap(), 3);
}

/// `-version` and `-help` answer and leave, `-version` first, whatever else is asked.
#[test]
fn neutral_the_version_and_the_help_start_nothing() {
    let directory = TestDirectory::new("start-help");

    let version = run(&directory.path, &["-help", "-version", "-regtest"]);
    let help = run(&directory.path, &["-help", "-regtest"]);

    let first_line = format!(
        "Bitcoin 2050 daemon version v{} bitcoin2050d\n",
        env!("CARGO_PKG_VERSION")
    );
    for (answer, further) in [
        (&version, "Copyright (C) 2026 Mounir R'Quiba"),
        (&help, "Usage: bitcoin2050d [options]"),
    ] {
        let text = String::from_utf8(answer.stdout.clone()).unwrap();
        assert!(answer.status.success());
        assert!(text.starts_with(&first_line), "{text}");
        assert!(text.contains(further), "{text}");
        assert_eq!(answer.stderr, b"");
    }
    assert_eq!(std::fs::read_dir(&directory.path).unwrap().count(), 0);
}

/// Told to stop by a signal, the program writes what it holds and leaves without a fault; started
/// again, it goes on from there.
#[cfg(unix)]
#[test]
fn inverse_a_program_stopped_by_a_signal_goes_on_from_there() {
    let directory = TestDirectory::new("start-signal");
    let chain = RegtestChain::with_spends();
    let server = OurServingNode::start(&chain, "start-signal-server");
    let connect = format!("-connect={}", server.address);
    let tip = chain.tip();
    let follow = ["-regtest", "-server=0", "-listen=0", connect.as_str()];
    for signal in [Signal::TERM, Signal::INT] {
        std::fs::remove_file(directory.path.join("regtest/debug.log")).ok();
        let mut process = program(&directory.path, &follow).spawn().unwrap();
        // The first start connects the blocks; the second has them, and says it is ready.
        let ready = [
            format!("height={} ", tip.height),
            "Imported mempool transactions".to_owned(),
        ];
        let started = Instant::now();
        while started.elapsed() < END_PATIENCE {
            let written = std::fs::read_to_string(directory.path.join("regtest/debug.log"));
            if written.is_ok_and(|text| ready.iter().any(|line| text.contains(line))) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        send_signal(&process, signal);

        assert!(wait_for_the_end(&mut process).success(), "{signal:?}");
        let written = log_in(&directory.path);
        assert!(
            written.contains("stopping cleanly, what the node holds is written"),
            "{written}"
        );
        let final_state = format!("coins at {} (height {})", tip.block_hash, tip.height);
        assert!(written.contains(&final_state), "{written}");
    }
    server.stop();
}

/// A data directory synchronized to the tip of a chain, which it was named, by a program that then left.
struct SynchronizedDirectory {
    directory: TestDirectory,
    chain: RegtestChain,
}

impl SynchronizedDirectory {
    fn new(name: &str) -> SynchronizedDirectory {
        let directory = TestDirectory::new(name);
        let chain = RegtestChain::with_spends();
        let server = OurServingNode::start(&chain, &format!("{name}-server"));
        let synchronized = SynchronizedDirectory { directory, chain };
        let connect = format!("-connect={}", server.address);
        let ended = synchronized.run_to(synchronized.chain.tip_height(), &connect);
        server.stop();
        let errors = String::from_utf8_lossy(&ended.stderr);
        assert!(ended.status.success(), "{errors}");
        synchronized
    }

    /// The program asked to stop at the tip, said to be at `height`, with one more option.
    fn run_to(&self, height: u32, option: &str) -> Output {
        let named = [
            format!("-tip-height={height}"),
            format!("-tip-hash={}", self.chain.tip().block_hash),
        ];
        let arguments = [
            "-regtest",
            "-server=0",
            "-listen=0",
            named[0].as_str(),
            named[1].as_str(),
            option,
        ];
        run(&self.directory.path, &arguments)
    }

    fn rebuild_from_its_blocks(&self, height: u32) -> Output {
        let blocks = self.directory.path.join("regtest/blocks");
        self.run_to(height, &format!("-reindex-chainstate={}", blocks.display()))
    }

    /// Started again without any peer, the program has the whole chain, its blocks and its coins.
    fn check_whole_chain(&self) {
        let mut daemon = Daemon::start_in(&self.directory.path, &["-connect=0"]);
        let tip = self.chain.tip();
        assert_eq!(daemon.expect("getblockcount", &json!([])), tip.height);
        let block = daemon.expect("getblock", &json!([tip.block_hash.to_string()]));
        assert_eq!(block["height"], tip.height);
        let coins = daemon.expect("gettxoutsetinfo", &json!(["none"]));
        let expected = support::expected_coins(&self.chain.blocks).len();
        assert_eq!(coins["txouts"], expected);
        // Stopped, its directory kept.
        daemon.leave();
    }
}

/// Given the block to stop at, the program synchronizes to it, says what it did and leaves.
#[test]
fn passing_a_named_block_is_reached_and_the_program_leaves() {
    let synchronized = SynchronizedDirectory::new("start-named-tip");

    let written = log_in(&synchronized.directory.path);
    let tip = synchronized.chain.tip();
    let reached = format!("{} (height {})", tip.block_hash, tip.height);
    for line in ["started from the genesis block", "synced in ", &reached] {
        assert!(written.contains(line), "{line}: {written}");
    }
    synchronized.check_whole_chain();
}

/// The state is rebuilt from the blocks the node keeps, without any peer, and the node goes on.
#[test]
fn inverse_a_state_is_rebuilt_from_the_blocks_of_the_node() {
    let synchronized = SynchronizedDirectory::new("start-rebuild");
    let data = synchronized.directory.path.join("regtest");
    std::fs::remove_file(data.join("utxo-set.bin")).unwrap();

    let rebuilt = synchronized.rebuild_from_its_blocks(synchronized.chain.tip_height());

    let errors = String::from_utf8_lossy(&rebuilt.stderr);
    assert!(rebuilt.status.success(), "{errors}");
    let text = String::from_utf8(rebuilt.stdout).unwrap();
    let block_count = synchronized.chain.blocks.len();
    let counted = format!("{block_count} blocks, 0 headers off the chain");
    assert!(text.contains(&counted), "{text}");
    synchronized.check_whole_chain();
}

/// Asked for a block its files do not lead to, the program says so and leaves the state it had.
#[test]
fn breaking_a_rebuilding_refused_leaves_the_state() {
    let synchronized = SynchronizedDirectory::new("start-no-rebuild");

    let refused = synchronized.rebuild_from_its_blocks(5);

    let expected = format!(
        "Error: the node's own blocks do not lead to {} at height 5",
        synchronized.chain.tip().block_hash
    );
    assert_eq!(reason_of(&refused), expected);
    synchronized.check_whole_chain();
}

/// Started from a snapshot, the program follows the chain at once and validates the history behind
/// it; the next start needs the snapshot no more.
#[test]
fn passing_a_snapshot_is_followed_and_its_history_validated() {
    let directory = TestDirectory::new("start-snapshot");
    let mut chain = RegtestChain::with_spends();
    chain.mine_empty_blocks(20);
    let server = OurServingNode::start(&chain, "start-snapshot-server");
    let (snapshot, anchor) = write_regtest_snapshot(&chain, &directory, BASE_HEIGHT);
    let connect = format!("-connect={}", server.address);
    let snapshot = format!("-snapshot={}", snapshot.display());
    let trusted = format!(
        "-regtest-snapshot-anchor={}:{}:{}",
        anchor.base_height(),
        anchor.base_block_hash(),
        anchor.hash_serialized()
    );
    let arguments = [
        "-utxo-state=disk",
        "-txindex=1",
        "-blockfilterindex=1",
        connect.as_str(),
        snapshot.as_str(),
        trusted.as_str(),
    ];
    let mut daemon = Daemon::start_with("start-snapshot", &arguments);

    wait_until(
        &mut daemon,
        "the history is validated",
        is_history_validated,
    );

    let tip = daemon.expect("getbestblockhash", &json!([]));
    assert_eq!(tip, chain.tip().block_hash.to_string());
    check_history_is_read(&mut daemon, &chain);
    daemon.restart(&arguments);
    check_history_is_read(&mut daemon, &chain);
    drop(daemon);
    server.stop();
}

/// Waits until `daemon` is at the end of `chain`.
fn wait_for_the_tip_of(daemon: &mut Daemon, chain: &RegtestChain) {
    let tip = json!(chain.tip().block_hash.to_string());
    wait_until(daemon, "the node is at the tip", |daemon| {
        daemon.expect("getbestblockhash", &json!([])) == tip
    });
}

/// Answers whoever calls `listener` with the headers of `chain`, then with three more and one without its work.
fn give_a_false_header_to_all(listener: &TcpListener, chain: &RegtestChain) {
    let mut longer = chain.clone();
    longer.mine_empty_blocks(4);
    let mut blocks = longer.block_bytes();
    let false_header = blocks.last_mut().unwrap();
    // On regtest half of the hashes are enough: those whose last byte is below 0x80.
    while header_of(false_header).block_hash().as_hash().as_bytes()[31] < 0x80 {
        // The nonce ends the header.
        false_header[76] = false_header[76].wrapping_add(1);
    }
    loop {
        let mut called = ScriptedPeer::accept(listener, chain);
        called.blocks.clone_from(&blocks);
        called.serve_until(END_PATIENCE, |peer| peer.is_closed);
    }
}

/// Its only peer connects each time it is called, and gives nothing that holds: the node has its chain, and answers its operator all the
/// same. It goes on with whoever comes later.
#[test]
fn breaking_a_node_whose_peer_gives_false_headers_answers_its_operator() {
    let mut chain = RegtestChain::with_spends();
    let clock = format!(
        "-mocktime={}",
        chain.blocks.last().unwrap().header.time + 3_600
    );
    let server = OurServingNode::start(&chain, "start-false-server");
    let options = |address: SocketAddr| {
        let connect = format!("-connect={address}");
        // The false peer speaks the older transport only: called in the newer one, it would be gone at the first word, as if nobody were there.
        let transport = "-v2transport=0".to_owned();
        [
            connect,
            transport,
            clock.clone(),
            "-utxo-state=disk".to_owned(),
        ]
    };
    let mut daemon = Daemon::start_with("start-false", &as_words(&options(server.address)));
    wait_for_the_tip_of(&mut daemon, &chain);
    server.stop();
    let (listener, false_address) = listener();
    // It ends with the program of the tests.
    std::thread::spawn({
        let chain = chain.clone();
        move || give_a_false_header_to_all(&listener, &chain)
    });

    daemon.restart(&as_words(&options(false_address)));

    let last_block = json!([chain.tip().block_hash.to_string()]);
    wait_until(&mut daemon, "an order is obeyed", |daemon| {
        daemon.call("invalidateblock", &last_block).is_ok()
    });
    daemon.expect("reconsiderblock", &last_block);
    wait_for_the_tip_of(&mut daemon, &chain);
    chain.mine_empty_blocks(5);
    let server_back = OurServingNode::start(&chain, "start-false-server-back");
    let address = server_back.address.to_string();
    daemon.expect("addnode", &json!([address, "add"]));
    wait_for_the_tip_of(&mut daemon, &chain);
    drop(daemon);
    server_back.stop();
}

/// The node knows the coins of a block whose header nobody gave it yet: it waits for a peer, and
/// answers its operator meanwhile.
#[test]
fn passing_a_node_given_a_snapshot_waits_for_its_first_peer() {
    let directory = TestDirectory::new("start-snapshot-alone");
    let mut chain = RegtestChain::with_spends();
    chain.mine_empty_blocks(20);
    let server = OurServingNode::start(&chain, "start-snapshot-alone-server");
    let options = options_of_the_snapshot(&chain, &directory);
    let mut daemon = Daemon::start_with("start-snapshot-alone", &as_words(&options));

    assert_eq!(daemon.expect("getblockcount", &json!([])), 0);
    let address = server.address.to_string();
    daemon.expect("addnode", &json!([address, "add"]));
    wait_for_the_tip_of(&mut daemon, &chain);
    drop(daemon);
    server.stop();
}

/// Nobody to call: the peer that calls is asked for its headers, then for its blocks.
#[test]
fn inverse_a_peer_that_calls_a_node_given_a_snapshot_brings_it_to_the_tip() {
    let directory = TestDirectory::new("start-snapshot-called");
    let mut chain = RegtestChain::with_spends();
    chain.mine_empty_blocks(20);
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
    let mut options = options_of_the_snapshot(&chain, &directory);
    let bind = format!("-bind={address}");
    options.extend([bind, "-listen=1".to_owned(), "-v2transport=0".to_owned()]);
    let mut daemon = Daemon::start_with("start-snapshot-called", &as_words(&options));
    let mut caller = ScriptedPeer::call(address, &chain);

    let serving = std::thread::spawn(move || caller.serve_until(END_PATIENCE, |_| false));

    wait_for_the_tip_of(&mut daemon, &chain);
    drop(daemon);
    serving.join().unwrap();
}

/// A chain of more work than `chain`, that leaves it under [`BASE_HEIGHT`].
fn longer_from_under_the_base(chain: &RegtestChain) -> RegtestChain {
    let mut longer = chain.first_blocks(50);
    longer.mine_at_time(chain.blocks[50].header.time + 1);
    longer.mine_empty_blocks(chain.tip_height() + 5 - 50);
    longer
}

/// As long as the history under the snapshot is not checked, the node has nothing to go back with:
/// a longer chain that leaves under it is that of a peer to do without, at the next start too.
#[test]
fn breaking_a_longer_chain_from_under_an_unchecked_snapshot_does_not_stop_the_next_start() {
    let directory = TestDirectory::new("start-snapshot-unchecked");
    let mut chain = RegtestChain::with_spends();
    chain.mine_empty_blocks(20);
    let (listener, address) = listener();
    let connect = format!("-connect={address}");
    let mut options = options_of_the_snapshot(&chain, &directory);
    options.extend([connect.clone(), "-v2transport=0".to_owned()]);
    let mut daemon = Daemon::start_with("start-snapshot-unchecked", &as_words(&options));
    let mut peer = ScriptedPeer::accept(&listener, &chain);
    peer.withheld = Some(chain.tip_at(1).block_hash);
    // Until the node leaves.
    let serving = std::thread::spawn(move || peer.serve_until(END_PATIENCE, |_| false));
    wait_for_the_tip_of(&mut daemon, &chain);
    let longer = longer_from_under_the_base(&chain);
    let server = OurServingNode::start(&longer, "start-snapshot-unchecked-server");
    let elsewhere = format!("-connect={}", server.address);
    for option in &mut options {
        if *option == connect {
            option.clone_from(&elsewhere);
        }
    }

    daemon.restart(&as_words(&options));

    wait_until(&mut daemon, "the peer is left", |daemon| {
        daemon.log().contains("the peer's chain holds")
    });
    wait_for_the_tip_of(&mut daemon, &chain);
    drop(daemon);
    serving.join().unwrap();
    server.stop();
}

/// Everyone is on a chain that leaves the node's own under its snapshot. Whoever starts over as the
/// node says, with the same options, would be given the coins of the other chain again.
#[test]
fn breaking_a_better_chain_from_under_the_snapshot_says_to_leave_the_snapshot_out() {
    let directory = TestDirectory::new("start-snapshot-left");
    let mut chain = RegtestChain::with_spends();
    chain.mine_empty_blocks(20);
    let server = OurServingNode::start(&chain, "start-snapshot-left-server");
    let options = from_a_snapshot(&chain, &directory, &server);
    let data = fresh_directory("start-snapshot-left");
    let mut daemon = Daemon::start_in(&data, &as_words(&options));
    wait_until(
        &mut daemon,
        "the history is validated",
        is_history_validated,
    );
    let longer = longer_from_under_the_base(&chain);
    let everyone = OurServingNode::start(&longer, "start-snapshot-left-everyone");

    daemon.leave();
    let among_everyone = from_a_snapshot(&chain, &directory, &everyone);
    let said = refusal_to_go_on(Network::Regtest, &data, &as_words(&among_everyone));

    let advice = "start again: the node downloads and validates the chain anew. Leave out `-snapshot` as well: it gives the coins of the branch left behind.";
    assert!(said.contains(advice), "{said}");
    std::fs::remove_dir_all(&data).unwrap();
    server.stop();
    everyone.stop();
}

/// A first peer that is still behind the snapshot, or on a chain without its block, is left: the
/// node goes on with the next one.
#[test]
fn breaking_a_peer_whose_chain_is_without_the_snapshot_does_not_stop_the_node() {
    let directory = TestDirectory::new("start-snapshot-behind");
    let mut chain = RegtestChain::with_spends();
    chain.mine_empty_blocks(20);
    let elsewhere = longer_from_under_the_base(&chain);
    let server = OurServingNode::start(&chain, "start-snapshot-behind-server");
    let useless_peers = [
        (
            "behind",
            chain.first_blocks(100),
            "headers end at height 99",
        ),
        ("elsewhere", elsewhere, "the peer's chain holds"),
    ];
    for (name, useless_chain, reason) in useless_peers {
        let useless = OurServingNode::start(&useless_chain, &format!("start-snapshot-{name}-peer"));
        let options = from_a_snapshot(&chain, &directory, &useless);
        let mut daemon = Daemon::start_with(&format!("start-snapshot-{name}"), &as_words(&options));

        wait_until(&mut daemon, "the peer is left", |daemon| {
            daemon.log().contains(reason)
        });
        let address = server.address.to_string();
        daemon.expect("addnode", &json!([address, "add"]));
        wait_for_the_tip_of(&mut daemon, &chain);
        drop(daemon);
        useless.stop();
    }
    server.stop();
}

/// The snapshots of a small chain, with what is known of each.
fn known_snapshot(height: u32) -> (PathBuf, String, String) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/snapshots");
    let known = std::fs::read(directory.join(format!("regtest-{height}.json"))).unwrap();
    let known: serde_json::Value = serde_json::from_slice(&known).unwrap();
    let text = |name: &str| known[name].as_str().unwrap().to_owned();
    (
        directory.join(format!("regtest-{height}.dat")),
        text("base_hash"),
        text("txoutset_hash"),
    )
}

/// Started from `snapshot` on `network` with `more`, the program leaves with `reason` and no coins behind.
fn check_snapshot_refused(
    directory: &TestDirectory,
    network: &str,
    snapshot: &Path,
    more: Option<&str>,
    reason: &str,
) {
    let given = format!("-snapshot={}", snapshot.display());
    let mut arguments = vec![network, "-utxo-state=disk", "-server=0", "-listen=0"];
    arguments.extend(["-connect=0", given.as_str()]);
    arguments.extend(more);

    let refused = run(&directory.path, &arguments);

    assert_eq!(reason_of(&refused), format!("Error: {reason}"));
    assert!(!directory.path.join("regtest/chainstate").exists());
}

/// A snapshot of another chain, of a block nobody knows, or no snapshot at all.
#[test]
fn breaking_each_snapshot_that_is_not_known_says_why() {
    let directory = TestDirectory::new("start-snapshots");
    let (snapshot, base, _) = known_snapshot(114);
    let garbage = directory.path.join("garbage.dat");
    std::fs::write(&garbage, b"garbage").unwrap();
    let nowhere = directory.path.join("nowhere.dat");
    let elsewhere = format!(
        "-snapshot `{}`: snapshots are known for `main`, `testnet4` and `regtest`, loaded into the state on disk (-utxo-state=disk)",
        snapshot.display()
    );

    for (network, file, reason) in [
        (
            "-regtest",
            &snapshot,
            format!("snapshot: the snapshot's base block {base} is not a known one"),
        ),
        (
            "-testnet4",
            &snapshot,
            "snapshot: The network of the snapshot (regtest) does not match the network of this node (testnet4).".to_owned(),
        ),
        ("-signet", &snapshot, elsewhere),
        (
            "-regtest",
            &nowhere,
            format!("snapshot: {}: entity not found", nowhere.display()),
        ),
        (
            "-regtest",
            &garbage,
            "snapshot: not a UTXO snapshot: starts with [67, 61, 72, 62, 61]".to_owned(),
        ),
    ] {
        check_snapshot_refused(&directory, network, file, None, &reason);
    }
}

/// A snapshot whose coins are not those the operator trusts, or that is cut.
#[test]
fn breaking_a_snapshot_of_other_coins_says_why() {
    let directory = TestDirectory::new("start-other-coins");
    let (snapshot, base, set_hash) = known_snapshot(114);
    let (_, _, other_hash) = known_snapshot(119);
    let cut = directory.path.join("cut.dat");
    std::fs::write(&cut, &std::fs::read(&snapshot).unwrap()[..60]).unwrap();
    let trusting = |hash: &str| format!("-regtest-snapshot-anchor=114:{base}:{hash}");
    let start = "initial sync: snapshot: snapshot";

    for (file, trusted, reason) in [
        (
            &cut,
            &set_hash,
            format!("{start}, byte 51: it ends inside a value"),
        ),
        (
            &snapshot,
            &other_hash,
            format!("{start} content hash {set_hash}, the anchor pins {other_hash}"),
        ),
    ] {
        let more = trusting(trusted);
        check_snapshot_refused(&directory, "-regtest", file, Some(&more), &reason);
    }
}

fn wait_until(daemon: &mut Daemon, what: &str, mut is_reached: impl FnMut(&mut Daemon) -> bool) {
    let started = Instant::now();
    while !is_reached(daemon) {
        assert!(started.elapsed() < END_PATIENCE, "waited until {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The blocks under the snapshot are read as any other: by their hash, with the coins they spent,
/// by the indexes, and by a wallet that looks for its payments.
fn check_history_is_read(daemon: &mut Daemon, chain: &RegtestChain) {
    wait_until(daemon, "the indexes reach the tip", |daemon| {
        let indexes = daemon.expect("getindexinfo", &json!([]));
        let indexes = indexes.as_object().unwrap();
        indexes.len() == 2 && indexes.values().all(|index| index["synced"] == true)
    });
    let first_spend = chain
        .blocks
        .iter()
        .position(|block| block.txdata.len() > 1)
        .unwrap();
    assert!(u32::try_from(first_spend).unwrap() < BASE_HEIGHT);
    for height in [1, first_spend] {
        let block = &chain.blocks[height];
        let hash = daemon.expect("getblockhash", &json!([height]));
        let read = daemon.expect("getblock", &json!([hash, 3]));
        assert_eq!(read["nTx"], block.txdata.len());
        if height == first_spend {
            assert!(read["tx"][1]["vin"][0]["prevout"]["value"].is_number());
        }
        let first_txid = block.txdata[0].compute_txid().to_string();
        let found = daemon.expect("getrawtransaction", &json!([first_txid, 1]));
        assert_eq!(found["blockhash"], hash);
        let filter = daemon.expect("getblockfilter", &json!([hash]));
        assert!(filter["filter"].is_string());
    }
    let name = format!("wallet-{}", daemon.rpc_address.port());
    daemon.expect("createwallet", &json!([name]));
    let looked_in = daemon.expect("rescanblockchain", &json!([0]));
    assert_eq!(looked_in["stop_height"], chain.tip_height());
    daemon.expect("unloadwallet", &json!([name]));
}

/// The options of a node started from the snapshot of `chain` at [`BASE_HEIGHT`], beside `server`.
fn from_a_snapshot(
    chain: &RegtestChain,
    directory: &TestDirectory,
    server: &OurServingNode,
) -> Vec<String> {
    let mut options = options_of_the_snapshot(chain, directory);
    options.push(format!("-connect={}", server.address));
    options
}

/// The same, without a peer.
fn options_of_the_snapshot(chain: &RegtestChain, directory: &TestDirectory) -> Vec<String> {
    let (snapshot, anchor) = write_regtest_snapshot(chain, directory, BASE_HEIGHT);
    vec![
        "-utxo-state=disk".to_owned(),
        "-prune=1".to_owned(),
        format!("-snapshot={}", snapshot.display()),
        format!(
            "-regtest-snapshot-anchor={}:{}:{}",
            anchor.base_height(),
            anchor.base_block_hash(),
            anchor.hash_serialized()
        ),
    ]
}

fn as_words(options: &[String]) -> Vec<&str> {
    options.iter().map(String::as_str).collect()
}

/// What the headers of three old blocks say of their transactions: the first, one that spends, and the base.
fn check_old_blocks_are_counted(daemon: &mut Daemon, chain: &RegtestChain) {
    let spends = |block: &bitcoin::Block| block.txdata.len() > 1;
    let first_spend = chain.blocks.iter().position(spends).unwrap();
    let base = usize::try_from(BASE_HEIGHT).unwrap();
    assert!(first_spend < base);
    for height in [1, first_spend, base] {
        let hash = daemon.expect("getblockhash", &json!([height]));
        let header = daemon.expect("getblockheader", &json!([hash]));
        assert_eq!(header["nTx"], chain.blocks[height].txdata.len(), "{height}");
    }
}

/// A node starts again where nobody answers it: it goes no further than what it has. Its old blocks are there all the same, read
/// or thrown away: without a peer, it said that they had no transactions, or that they were not downloaded.
#[test]
fn breaking_a_node_that_starts_again_alone_still_answers_for_its_old_blocks() {
    for (name, keeps_old_blocks) in [("start-alone-pruned", false), ("start-alone-whole", true)] {
        let directory = TestDirectory::new(name);
        let mut chain = RegtestChain::with_spends();
        chain.mine_empty_blocks(20);
        let server = OurServingNode::start(&chain, &format!("{name}-server"));
        let mut options = from_a_snapshot(&chain, &directory, &server);
        if keeps_old_blocks {
            options.retain(|option| option != "-prune=1");
        }
        let mut daemon = Daemon::start_with(name, &as_words(&options));
        wait_until(
            &mut daemon,
            "the history is validated",
            is_history_validated,
        );
        let old_block = daemon.expect("getblockhash", &json!([1]));

        server.stop();
        daemon.restart(&as_words(&options));

        wait_until(&mut daemon, "the chain is read again", |daemon| {
            daemon.call("getblockheader", &json!([old_block])).is_ok()
        });
        let header = daemon.expect("getblockheader", &json!([old_block]));
        assert_eq!(header["nTx"], 1, "{name}");
        let is_read = daemon.call("getblock", &json!([old_block])).is_ok();
        assert_eq!(is_read, keeps_old_blocks, "{name}");
    }
}

/// One chainstate, all of whose blocks were validated.
fn is_history_validated(daemon: &mut Daemon) -> bool {
    let answer = daemon.expect("getchainstates", &json!([]));
    let states = answer["chainstates"].as_array().unwrap();
    states.len() == 1 && states[0]["validated"] == true
}

/// The history validated, then thrown away: its blocks still say how many transactions they have, at once, after a
/// restart, and once an archive has fetched them again.
#[test]
fn derived_old_blocks_say_how_many_transactions_they_have() {
    let directory = TestDirectory::new("start-counted");
    let mut chain = RegtestChain::with_spends();
    // An archive leaves the last 288 blocks to the node.
    chain.mine_empty_blocks(320);
    let server = OurServingNode::start(&chain, "start-counted-server");
    let mut options = from_a_snapshot(&chain, &directory, &server);
    let mut daemon = Daemon::start_with("start-counted", &as_words(&options));
    wait_until(
        &mut daemon,
        "the history is validated",
        is_history_validated,
    );
    check_old_blocks_are_counted(&mut daemon, &chain);

    options.push("-archiveclasses=1:0".to_owned());
    options.push("-archiveunitblocks=10".to_owned());
    options.push("-archiveroundseconds=1".to_owned());
    options.push(format!("-archivesource={}", server.address));
    daemon.restart(&as_words(&options));
    check_old_blocks_are_counted(&mut daemon, &chain);
    wait_until(&mut daemon, "the blocks are fetched", |daemon| {
        let hash = daemon.expect("getblockhash", &json!([BASE_HEIGHT - 5]));
        daemon.call("getblock", &json!([hash, 0])).is_ok()
    });
    check_old_blocks_are_counted(&mut daemon, &chain);
    drop(daemon);
    server.stop();
}
