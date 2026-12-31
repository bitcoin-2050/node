//! The options about the program itself, on the program: the file of its number, the background, and the
//! commands it runs.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use daemon::{Daemon, fresh_directory, local_ports::unused_local_port};
use serde_json::json;

const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
/// Long enough for a command that the node runs beside itself.
const SETTLED_AFTER: Duration = Duration::from_millis(500);
const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// Another one: a block made in the same second for the same address is the same block.
const OTHER_ADDRESS: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";
const PID_FILE: &str = "regtest/bitcoin2050d.pid";

fn wait_for(what: &str, mut is_there: impl FnMut() -> bool) {
    let started = Instant::now();
    while !is_there() {
        assert!(started.elapsed() < WITHIN, "{what} never came");
        thread::sleep(POLL);
    }
}

/// The program started by hand on `directory`, until the one started ends.
fn started(directory: &Path, port: u16, options: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .args(["-regtest", "-connect=0", "-listen=0", "-listenonion=0"])
        .arg(format!("-datadir={}", directory.display()))
        .arg(format!("-rpcport={port}"))
        .args(options)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// Asks the node of `directory` one thing, with the program made for it.
fn ask(directory: &Path, port: u16, method: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bitcoin2050-cli"))
        .arg("-regtest")
        .arg(format!("-datadir={}", directory.display()))
        .arg(format!("-rpcport={port}"))
        .arg(method)
        .output()
        .unwrap()
}

#[test]
fn passing_the_node_leaves_the_terminal_once_it_is_ready() {
    let directory = fresh_directory("program-background");
    let port = unused_local_port();

    let first = started(&directory, port, &["-daemonwait"]);

    assert!(first.status.success());
    assert_eq!(first.stdout, b"Bitcoin 2050 starting\n");
    let answer = ask(&directory, port, "getblockcount");
    assert_eq!(answer.stdout, b"0\n", "{answer:?}");
    let pid_file = directory.join(PID_FILE);
    let number = fs::read_to_string(&pid_file).unwrap();
    assert!(number.trim().parse::<u32>().unwrap() > 1);
    assert!(ask(&directory, port, "stop").status.success());
    wait_for("the end of the node", || !pid_file.exists());
    assert_eq!(news_left_in(&directory), Vec::<String>::new());
    fs::remove_dir_all(&directory).unwrap();
}

/// The files that say how a start in the background goes, by their names.
fn news_left_in(directory: &Path) -> Vec<String> {
    let entries = fs::read_dir(directory.join("regtest")).unwrap();
    let names = entries.map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned());
    let mut news: Vec<String> = names.filter(|name| name.starts_with("starting-")).collect();
    news.sort();
    news
}

/// Has the node of `directory` stop, and waits for its end.
fn stop_the_node_of(directory: &Path, port: u16) {
    assert!(ask(directory, port, "stop").status.success());
    let pid_file = directory.join(PID_FILE);
    wait_for("the end of the node", || !pid_file.exists());
}

/// Nobody waits for the node that is started with `-daemon`: start after start, it leaves nothing for them.
#[test]
fn breaking_a_node_that_nobody_waits_for_leaves_no_file_at_each_start() {
    let directory = fresh_directory("program-at-once");
    let port = unused_local_port();

    for _start in 0..2 {
        assert!(started(&directory, port, &["-daemon"]).status.success());
        wait_for("the node", || {
            ask(&directory, port, "getblockcount").status.success()
        });
        stop_the_node_of(&directory, port);
    }

    assert_eq!(news_left_in(&directory), Vec::<String>::new());
    fs::remove_dir_all(&directory).unwrap();
}

/// The number of a process that has ended.
fn process_that_ended() -> u32 {
    let mut process = Command::new(env!("CARGO_BIN_EXE_bitcoin2050-cli"))
        .arg("-version")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    process.wait().unwrap();
    process.id()
}

/// A start was cut short: whoever waited for it is no more, and its file goes at the next one. That of a start beside this one, whose process is there, stays, and so does
/// a file of somebody else.
#[test]
fn inverse_what_a_start_cut_short_left_goes_at_the_next_one() {
    let directory = fresh_directory("program-cut");
    let port = unused_local_port();
    fs::create_dir_all(directory.join("regtest")).unwrap();
    let ended = process_that_ended();
    let beside = format!("starting-{}", std::process::id());
    let half_written = format!("starting-{ended}.new");
    let of_somebody = "starting-notes.txt".to_owned();
    for name in [
        &format!("starting-{ended}"),
        &half_written,
        &beside,
        &of_somebody,
    ] {
        fs::write(directory.join("regtest").join(name), "ready").unwrap();
    }

    assert!(started(&directory, port, &["-daemonwait"]).status.success());

    assert_eq!(news_left_in(&directory), [beside, of_somebody]);
    stop_the_node_of(&directory, port);
    fs::remove_dir_all(&directory).unwrap();
}

/// Names that start as those of these files, and give the number of no process: they are somebody's. The node leaves them where they are, and starts.
#[test]
fn neutral_a_file_whose_name_has_no_number_of_a_process_is_left_alone() {
    let directory = fresh_directory("program-names");
    let port = unused_local_port();
    fs::create_dir_all(directory.join("regtest")).unwrap();
    let of_an_ended_one = format!("starting-{}.txt", process_that_ended());
    let mut names = [
        "starting-",
        "starting--5",
        "starting-+5",
        "starting-0",
        "starting--2147483648",
        "starting-99999999999999999999",
        &of_an_ended_one,
    ];
    names.sort_unstable();
    for name in names {
        fs::write(directory.join("regtest").join(name), "kept").unwrap();
    }

    let first = started(&directory, port, &["-daemonwait"]);

    assert!(first.status.success(), "{first:?}");
    assert_eq!(news_left_in(&directory), names);
    stop_the_node_of(&directory, port);
    fs::remove_dir_all(&directory).unwrap();
}

/// What is wrong is told in the terminal: an option at once, the rest when it waits.
#[test]
fn breaking_a_node_that_cannot_start_says_so_in_the_terminal() {
    let directory = fresh_directory("program-refused");
    let port = unused_local_port();

    let wrong_option = started(&directory, port, &["-daemon", "-zmqpubrawblock=tcp://moon"]);
    assert!(!wrong_option.status.success());
    let said = String::from_utf8(wrong_option.stderr).unwrap();
    assert!(
        said.contains("Invalid port specified in -zmqpubrawblock: 'tcp://moon'"),
        "{said}"
    );

    let wrong_file = directory.join("no/such/node.pid");
    let pid = format!("-pid={}", wrong_file.display());
    let unwritable = started(&directory, port, &["-daemonwait", &pid]);
    assert!(!unwritable.status.success());
    let expected = b"Error during initialization - check debug.log for details\n";
    assert_eq!(unwritable.stderr, expected);
    let log = fs::read_to_string(directory.join("regtest/debug.log")).unwrap();
    assert!(log.contains("Unable to create the PID file"));
    fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn neutral_without_an_option_the_node_stays_and_writes_its_number() {
    let mut daemon = Daemon::start("program-usual");
    let pid_file = daemon.directory.join(PID_FILE);
    assert!(pid_file.exists());

    daemon.restart(&["-connect=0", "-pid=0"]);

    assert!(!pid_file.exists());
}

/// A second node on the same data leaves the number of the first alone.
#[test]
fn neutral_the_number_is_that_of_the_node_that_has_the_data() {
    let daemon = Daemon::start("program-two");
    let number = fs::read_to_string(daemon.directory.join(PID_FILE)).unwrap();

    let second = started(&daemon.directory, unused_local_port(), &[]);

    assert!(!second.status.success());
    let after = fs::read_to_string(daemon.directory.join(PID_FILE)).unwrap();
    assert_eq!(after, number);
}

/// Each payment of a wallet is told when it comes, then when a block takes it.
#[test]
fn passing_a_payment_of_a_wallet_is_told_twice() {
    let directory = fresh_directory("program-payment");
    let told = directory.join("told");
    let command = format!("-walletnotify=echo %s %w %h >> '{}'", told.display());
    let options = ["-connect=0", "-fallbackfee=0.0002", command.as_str()];
    let mut daemon = Daemon::start_in(&directory, &options);
    daemon.expect("createwallet", &json!(["my shop"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([101, address]));

    let txid = daemon.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 1]));
    daemon.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));

    let txid = txid.as_str().unwrap();
    for line in [format!("{txid} my shop -1"), format!("{txid} my shop 102")] {
        wait_for(&line, || {
            fs::read_to_string(&told).is_ok_and(|heard| heard.lines().any(|one| one == line))
        });
    }
}

/// A block spends the coin of a payment that waited: the operator, told of the payment when it was made, hears once more of it, and of the one
/// that took its place.
#[test]
fn breaking_a_payment_that_a_block_throws_out_is_told_of_once() {
    let directory = fresh_directory("program-thrown-out");
    let told = directory.join("told");
    let command = format!("-walletnotify=echo %s %h >> '{}'", told.display());
    let options = ["-connect=0", "-fallbackfee=0.0002", command.as_str()];
    let mut daemon = Daemon::start_in(&directory, &options);
    daemon.expect("createwallet", &json!(["shop"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([101, address]));
    let waiting = daemon.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 1]));
    let sent = daemon.expect("getrawtransaction", &json!([waiting, 1]));
    let coin = json!([{"txid": sent["vin"][0]["txid"], "vout": sent["vin"][0]["vout"]}]);
    let rival = json!([coin, [{FOREIGN_ADDRESS: 49}]]);
    let rival = daemon.expect("createrawtransaction", &rival);
    let rival = daemon.expect("signrawtransactionwithwallet", &json!([rival]));
    let lines_about = |line: String| {
        let heard = fs::read_to_string(&told).unwrap_or_default();
        heard.lines().filter(|one| *one == line).count()
    };
    let that_it_waits = || lines_about(format!("{} -1", waiting.as_str().unwrap()));
    wait_for("the payment", || that_it_waits() > 0);
    thread::sleep(SETTLED_AFTER);
    let told_before = that_it_waits();

    let mined = daemon.expect("generateblock", &json!([FOREIGN_ADDRESS, [rival["hex"]]]));

    let block = daemon.expect("getblock", &json!([mined["hash"]]));
    let rival_txid = block["tx"][1].as_str().unwrap();
    wait_for("the rival", || {
        lines_about(format!("{rival_txid} 102")) == 1
    });
    wait_for("the payment lost", || that_it_waits() > told_before);
    thread::sleep(SETTLED_AFTER);
    assert_eq!(that_it_waits(), told_before + 1);
}

/// The sentence is one word for the command: what follows it is still read by the shell.
#[test]
fn passing_a_warning_is_told_once() {
    let directory = fresh_directory("program-warning");
    let told = directory.join("told");
    let command = format!("-alertnotify=echo %s >> '{}'", told.display());
    let options = ["-connect=0", command.as_str()];
    let mut daemon = Daemon::start_in(&directory, &options);
    let blocks = daemon.expect("generatetoaddress", &json!([9, FOREIGN_ADDRESS]));
    daemon.expect("invalidateblock", &json!([blocks[1]]));
    assert!(!told.exists());

    daemon.restart(&options);

    let sentence = "Warning: Found invalid chain more than 6 blocks longer than our best chain. This could be due to database corruption or consensus incompatibility with peers.\n";
    wait_for("the warning", || {
        fs::read_to_string(&told).is_ok_and(|heard| heard == sentence)
    });
    daemon.expect("generatetoaddress", &json!([1, OTHER_ADDRESS]));
    assert_eq!(fs::read_to_string(&told).unwrap(), sentence);
}

/// Miners signal a rule that the node does not know, for a whole period: one period later it is in force, and whoever runs
/// the node reads it in the answers and hears of it once, at this start and at the next ones.
#[test]
fn derived_a_rule_in_force_that_the_node_does_not_know_is_told() {
    const PERIOD_BLOCKS: u32 = 144;
    let directory = fresh_directory("program-unknown-rule");
    let told = directory.join("told");
    let command = format!("-alertnotify=echo %s >> '{}'", told.display());
    let options = ["-connect=0", command.as_str()];
    let mut daemon = Daemon::start_in(&directory, &options);
    let mine_a_period = |node: &mut Daemon| {
        node.expect(
            "generatetoaddress",
            &json!([PERIOD_BLOCKS, FOREIGN_ADDRESS]),
        );
    };
    mine_a_period(&mut daemon);
    // The fourth bit.
    daemon.restart(&["-connect=0", "-blockversion=536870920"]);
    mine_a_period(&mut daemon);
    daemon.restart(&options);
    let warnings_of = |node: &mut Daemon| {
        let info = node.expect("getmininginfo", &json!([]));
        info["warnings"].clone()
    };
    assert_eq!(warnings_of(&mut daemon), json!([]));

    mine_a_period(&mut daemon);

    let sentence = "Unknown new rules activated (versionbit 3)";
    let heard = || fs::read_to_string(&told).unwrap_or_default();
    wait_for("the warning", || heard() == format!("{sentence}\n"));
    assert_eq!(warnings_of(&mut daemon), json!([sentence]));
    daemon.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));
    assert_eq!(heard(), format!("{sentence}\n"));

    daemon.restart(&options);
    wait_for("the warning again", || {
        heard() == format!("{sentence}\n{sentence}\n")
    });
    assert_eq!(warnings_of(&mut daemon), json!([sentence]));
}

/// The commands of the operator run at the start, at each block and at the end.
#[test]
fn derived_each_command_runs_at_its_moment() {
    let directory = fresh_directory("program-commands");
    let written = |name: &str| -> PathBuf { directory.join(name) };
    let append = |what: &str, name: &str| format!("echo {what} >> '{}'", written(name).display());
    let options = [
        "-connect=0".to_owned(),
        format!("-startupnotify={}", append("ready", "startup")),
        format!("-blocknotify={}", append("%s", "blocks")),
        format!("-shutdownnotify={}", append("first", "shutdown")),
        format!("-shutdownnotify={}", append("second", "shutdown")),
    ];
    let options: Vec<&str> = options.iter().map(String::as_str).collect();
    let mut daemon = Daemon::start_in(&directory, &options);
    wait_for("the start", || written("startup").exists());
    assert!(!written("shutdown").exists());

    let mined = daemon.expect("generatetoaddress", &json!([2, FOREIGN_ADDRESS]));

    let last = mined[1].as_str().unwrap().to_owned();
    let blocks = written("blocks");
    wait_for("the last block", || {
        fs::read_to_string(&blocks).is_ok_and(|told| told.contains(&last))
    });
    daemon.leave();
    let mut told: Vec<String> = fs::read_to_string(written("shutdown"))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    told.sort_unstable();
    assert_eq!(told, ["first", "second"]);
    fs::remove_dir_all(&directory).unwrap();
}
