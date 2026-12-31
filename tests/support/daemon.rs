//! The daemon itself, alone, as the tests start it and call it: on regtest, unless they say so.
#![allow(
    dead_code,
    reason = "shared by several test programs, each using its own part"
)]

use std::fs::File;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::rpc_client::{RpcClient, RpcCookie, RpcError};

#[path = "local_ports.rs"]
#[allow(
    clippy::duplicate_mod,
    reason = "a test program may take the shared support beside this file: each has its own copy"
)]
pub(crate) mod local_ports;
#[path = "../../src/test_folders.rs"]
#[allow(
    clippy::duplicate_mod,
    reason = "a test program may take the shared support beside this file: each has its own copy"
)]
pub(crate) mod test_folders;

use local_ports::{give_back, unused_local_port};

/// What it writes on its standard error, in its data directory.
const ERRORS_FILE: &str = "errors.txt";
/// The option of a node that others may call.
const LISTENING: &str = "-listen=1";
const MOST_PORTS_TRIED: usize = 5;
const START_PATIENCE: Duration = Duration::from_secs(60);
const CALL_PATIENCE: Duration = Duration::from_secs(120);
const STOP_PATIENCE: Duration = Duration::from_secs(30);
/// What the node still does once it has answered is written within that time after the line before.
const LOG_SETTLED_AFTER: Duration = Duration::from_millis(20);
/// A node that never stops writing is read all the same.
const LOG_READINGS: usize = 50;

/// The network a daemon is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Network {
    Mainnet,
    Testnet3,
    Testnet4,
    Signet,
    Regtest,
    /// A chain that the `bitcoin.conf` of the test names, with the directory of its data.
    OfItsFile(&'static str),
}

impl Network {
    /// The option that names it, none for the mainnet nor for what the file of the test names.
    fn option(self) -> Option<&'static str> {
        match self {
            Network::Mainnet | Network::OfItsFile(_) => None,
            Network::Testnet3 => Some("-testnet"),
            Network::Testnet4 => Some("-testnet4"),
            Network::Signet => Some("-signet"),
            Network::Regtest => Some("-regtest"),
        }
    }

    /// Where its files are, under `-datadir`.
    fn directory_in(self, data_directory: &Path) -> PathBuf {
        match self {
            Network::Mainnet => data_directory.to_path_buf(),
            Network::Testnet3 => data_directory.join("testnet3"),
            Network::Testnet4 => data_directory.join("testnet4"),
            Network::Signet => data_directory.join("signet"),
            Network::Regtest => data_directory.join("regtest"),
            Network::OfItsFile(directory) => data_directory.join(directory),
        }
    }
}

/// A daemon that left by itself.
#[derive(Debug)]
pub(crate) struct Departure {
    /// `None` when a signal ended it.
    pub(crate) exit_code: Option<i32>,
    /// What it wrote on its standard error.
    pub(crate) errors: String,
}

impl Departure {
    fn told_by(status: ExitStatus, directory: &Path) -> Departure {
        Departure {
            exit_code: status.code(),
            errors: std::fs::read_to_string(directory.join(ERRORS_FILE)).unwrap(),
        }
    }
}

/// The program, its data in a directory of its own, both gone once this is dropped.
pub(crate) struct Daemon {
    process: Child,
    rpc: RpcClient,
    network: Network,
    /// `-datadir`.
    pub(crate) directory: PathBuf,
    /// Where it answers calls.
    pub(crate) rpc_address: SocketAddr,
}

impl Daemon {
    /// Alone, without any peer.
    pub(crate) fn start(name: &str) -> Daemon {
        Daemon::start_with(name, &["-connect=0"])
    }

    /// With `arguments`; it listens to nobody, unless they say so.
    pub(crate) fn start_with(name: &str, arguments: &[&str]) -> Daemon {
        Daemon::start_in(&fresh_directory(name), arguments)
    }

    /// With `arguments`, and its ears where it puts them by itself: on every interface of this computer.
    /// For the test of that very default, and no other (`tests/repository.rs`).
    pub(crate) fn start_on_every_interface(name: &str, arguments: &[&str]) -> Daemon {
        let directory = fresh_directory(name);
        let (process, rpc, rpc_address) =
            launch_wherever_it_listens(Network::Regtest, &directory, arguments);
        Daemon {
            process,
            rpc,
            network: Network::Regtest,
            directory,
            rpc_address,
        }
    }

    /// On another network, without any peer.
    pub(crate) fn start_on(network: Network, name: &str) -> Daemon {
        Daemon::start_on_in(network, &fresh_directory(name), &["-connect=0"])
    }

    /// On another network, with `arguments`.
    pub(crate) fn start_on_with(network: Network, name: &str, arguments: &[&str]) -> Daemon {
        Daemon::start_on_in(network, &fresh_directory(name), arguments)
    }

    /// On the data already in `directory`.
    pub(crate) fn start_in(directory: &Path, arguments: &[&str]) -> Daemon {
        Daemon::start_on_in(Network::Regtest, directory, arguments)
    }

    /// On `network`, on the data already in `directory`.
    pub(crate) fn start_on_in(network: Network, directory: &Path, arguments: &[&str]) -> Daemon {
        let (process, rpc, rpc_address) = launch(network, directory, arguments);
        Daemon {
            process,
            rpc,
            network,
            directory: directory.to_path_buf(),
            rpc_address,
        }
    }

    /// On the data in `directory`, which may be damaged: the daemon, or how it left.
    pub(crate) fn try_start_in(directory: &Path, arguments: &[&str]) -> Result<Daemon, Departure> {
        let network = Network::Regtest;
        let (process, rpc, rpc_address) = try_launch(network, directory, arguments)?;
        Ok(Daemon {
            process,
            rpc,
            network,
            directory: directory.to_path_buf(),
            rpc_address,
        })
    }

    /// How it left, when it does so by itself `within` this long.
    pub(crate) fn departure(&mut self, within: Duration) -> Option<Departure> {
        let started = Instant::now();
        while started.elapsed() < within {
            if let Some(status) = self.process.try_wait().unwrap() {
                return Some(Departure::told_by(status, &self.directory));
            }
            std::thread::sleep(LOG_SETTLED_AFTER);
        }
        None
    }

    /// Stopped, then started again on the same data, with `arguments`.
    pub(crate) fn restart(&mut self, arguments: &[&str]) {
        self.restart_after(arguments, || {});
    }

    /// Stopped, its files changed by `change`, then started again on them, with `arguments`.
    pub(crate) fn restart_after(&mut self, arguments: &[&str], change: impl Fn()) {
        self.stop();
        change();
        self.start_again(arguments);
    }

    /// Stopped, started again with `arguments`, and asked `method` from its first moment on, without a rest: its first answer.
    pub(crate) fn first_answer_after_a_restart(
        &mut self,
        arguments: &[&str],
        method: &str,
    ) -> Value {
        self.stop();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
        self.process = spawn(self.network, &self.directory, arguments, address);
        let cookie_file = self.network.directory_in(&self.directory).join(".cookie");
        let started = Instant::now();
        while started.elapsed() < START_PATIENCE {
            if let Ok(cookie) = RpcCookie::read_from_file(&cookie_file) {
                let mut client = RpcClient::new(address, cookie);
                if let Ok(answer) = client.call(method, &json!([]), CALL_PATIENCE) {
                    (self.rpc, self.rpc_address) = (client, address);
                    return answer;
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("{method} had no answer within {START_PATIENCE:?}");
    }

    /// Waits until the node, which stops by itself, has written what it holds and is gone.
    pub(crate) fn wait_until_it_leaves(&mut self) {
        let started = Instant::now();
        while self.process.try_wait().unwrap().is_none() {
            assert!(started.elapsed() < START_PATIENCE, "{}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Started again on the same data, with `arguments`, once it has left.
    pub(crate) fn start_again(&mut self, arguments: &[&str]) {
        (self.process, self.rpc, self.rpc_address) =
            launch(self.network, &self.directory, arguments);
    }

    /// Killed as a power cut would, without a word, then started again on the same data.
    pub(crate) fn restart_after_a_kill(&mut self, arguments: &[&str]) {
        self.process.kill().unwrap();
        self.process.wait().unwrap();
        self.start_again(arguments);
    }

    /// Stopped, its data left where they are.
    pub(crate) fn leave(mut self) {
        self.stop();
        self.directory = PathBuf::new();
    }

    /// Asked to stop as anyone asks it, and killed only if it does not.
    fn stop(&mut self) {
        let asked = self.rpc.call("stop", &json!([]), STOP_PATIENCE);
        let started = Instant::now();
        while asked.is_ok() && started.elapsed() < STOP_PATIENCE {
            if matches!(self.process.try_wait(), Ok(Some(_))) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        stop_at_once(&mut self.process);
        give_back(self.rpc_address.port());
    }

    /// Another program that calls it at the same time.
    pub(crate) fn another_caller(&self) -> RpcClient {
        self.caller_while_it_runs().unwrap()
    }

    fn caller_while_it_runs(&self) -> Result<RpcClient, RpcError> {
        let cookie_file = self.network.directory_in(&self.directory).join(".cookie");
        let cookie = RpcCookie::read_from_file(&cookie_file)?;
        Ok(RpcClient::new(self.rpc_address, cookie))
    }

    pub(crate) fn call(&mut self, method: &str, params: &Value) -> Result<Value, RpcError> {
        self.rpc.call(method, params, CALL_PATIENCE)
    }

    /// Its answers to `calls`, all asked at once.
    pub(crate) fn call_all(
        &mut self,
        calls: &[(&str, Value)],
    ) -> Result<Vec<Result<Value, RpcError>>, RpcError> {
        self.rpc.call_all(calls, CALL_PATIENCE)
    }

    pub(crate) fn expect(&mut self, method: &str, params: &Value) -> Value {
        self.call(method, params).unwrap()
    }

    /// The peers that said who they are, as `getpeerinfo` shows them: those whose connection has only just opened are left
    /// out.
    pub(crate) fn greeted_peers(&mut self) -> Vec<Value> {
        let peers = self.expect("getpeerinfo", &json!([]));
        let mut peers = peers.as_array().unwrap().clone();
        peers.retain(|peer| peer["version"] != 0);
        peers
    }

    /// Checks that a call is refused with this number and this message.
    pub(crate) fn assert_refused(
        &mut self,
        method: &str,
        params: &Value,
        code: i64,
        message: &str,
    ) {
        let expected = RpcError::Remote {
            code,
            message: message.to_owned(),
        };
        let refusal = self.call(method, params).unwrap_err();
        assert_eq!(refusal, expected, "{method} {params}");
    }

    /// What the log holds of all that the node did before this. A thread of its own writes it, later than the answers, and in
    /// order: once the line of a last call is there, all those before are.
    pub(crate) fn log(&self) -> String {
        let file = self.network.directory_in(&self.directory).join("debug.log");
        if let Some(mark) = self.mark_the_log() {
            let started = Instant::now();
            while !std::fs::read_to_string(&file).unwrap().contains(&mark) {
                assert!(started.elapsed() < CALL_PATIENCE, "{mark} never written");
                std::thread::sleep(LOG_SETTLED_AFTER);
            }
        }
        let mut read = std::fs::read_to_string(&file).unwrap();
        for _ in 0..LOG_READINGS {
            std::thread::sleep(LOG_SETTLED_AFTER);
            let read_again = std::fs::read_to_string(&file).unwrap();
            if read_again.len() == read.len() {
                break;
            }
            read = read_again;
        }
        read
    }

    /// The whole log, once the program has ended by itself, with an error, `within` this long.
    pub(crate) fn log_once_it_ends(&mut self, within: Duration) -> String {
        let started = Instant::now();
        let status = loop {
            if let Some(status) = self.process.try_wait().unwrap() {
                break status;
            }
            assert!(started.elapsed() < within, "the program goes on");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(!status.success(), "the program ended well");
        self.log()
    }

    /// Has the node write a line that nothing else makes it write, and gives what it holds; `None` when it answers no more, or
    /// writes no line for a call.
    fn mark_the_log(&self) -> Option<String> {
        static MARKS_MADE: AtomicU64 = AtomicU64::new(0);
        let mut caller = self.caller_while_it_runs().ok()?;
        let categories = caller.call("logging", &json!([]), CALL_PATIENCE).ok()?;
        if categories["rpc"] != json!(true) {
            return None;
        }
        let number = MARKS_MADE.fetch_add(1, Ordering::Relaxed);
        // No command has this name: the node writes it, then refuses it.
        let mark = format!("mark-{number}-of-the-log");
        let answer = caller.call(&mark, &json!([]), CALL_PATIENCE);
        matches!(answer, Err(RpcError::Remote { .. })).then_some(mark)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if self.directory.as_os_str().is_empty() {
            return;
        }
        self.stop();
        std::fs::remove_dir_all(&self.directory).ok();
    }
}

/// An empty directory for the data of the daemon `name`.
pub(crate) fn fresh_directory(name: &str) -> PathBuf {
    let directory = test_folders::own_folder().join(name);
    std::fs::remove_dir_all(&directory).ok();
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

/// What the program says when it refuses to start on the data in `directory`, with `arguments`. One that starts all the
/// same would run on: it is stopped, and the test fails.
pub(crate) fn refusal_to_start(network: Network, directory: &Path, arguments: &[&str]) -> String {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
    let mut process = spawn(network, directory, arguments, address);
    let started = Instant::now();
    let mut end = None;
    while end.is_none() && started.elapsed() < START_PATIENCE {
        std::thread::sleep(LOG_SETTLED_AFTER);
        end = process.try_wait().unwrap();
        if network.directory_in(directory).join(".cookie").exists() {
            break;
        }
    }
    stop_at_once(&mut process);
    let errors = std::fs::read_to_string(directory.join(ERRORS_FILE)).unwrap();
    let status = end.unwrap_or_else(|| panic!("the node started with {arguments:?}"));
    assert_eq!(status.code(), Some(1), "{arguments:?}: {errors}");
    errors
}

/// What the program says when it ends by itself while it starts on the data in `directory`, with `arguments`: it may answer already, and
/// find then what it cannot go on with. One that goes on is stopped, and the test fails.
pub(crate) fn refusal_to_go_on(network: Network, directory: &Path, arguments: &[&str]) -> String {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
    let mut process = spawn(network, directory, arguments, address);
    let started = Instant::now();
    let mut end = None;
    while end.is_none() && started.elapsed() < START_PATIENCE {
        std::thread::sleep(LOG_SETTLED_AFTER);
        end = process.try_wait().unwrap();
    }
    stop_at_once(&mut process);
    let errors = std::fs::read_to_string(directory.join(ERRORS_FILE)).unwrap();
    let status = end.unwrap_or_else(|| panic!("the node goes on with {arguments:?}"));
    assert_eq!(status.code(), Some(1), "{arguments:?}: {errors}");
    errors
}

/// Starts the program on the data in `directory`, and waits for it to answer. It listens to this computer
/// alone, or to nobody.
fn launch(
    network: Network,
    directory: &Path,
    arguments: &[&str],
) -> (Child, RpcClient, SocketAddr) {
    assert!(
        !arguments.contains(&LISTENING) || is_bound_to_this_computer(directory, arguments),
        "a test would open a node to the network: {arguments:?} names no address of this computer"
    );
    launch_wherever_it_listens(network, directory, arguments)
}

/// Whether every address to listen on, on the command line or in the file of `directory`, is of this
/// computer alone, and there is one: without any, the node listens on every interface.
fn is_bound_to_this_computer(directory: &Path, arguments: &[&str]) -> bool {
    let file = std::fs::read_to_string(directory.join("bitcoin.conf")).unwrap_or_default();
    let mut binds: Vec<&str> = Vec::new();
    binds.extend(
        arguments
            .iter()
            .filter_map(|line| line.strip_prefix("-bind=")),
    );
    binds.extend(file.lines().filter_map(|line| line.strip_prefix("bind=")));
    !binds.is_empty()
        && binds
            .iter()
            .all(|address| address.starts_with("127.0.0.1:"))
}

fn launch_wherever_it_listens(
    network: Network,
    directory: &Path,
    arguments: &[&str],
) -> (Child, RpcClient, SocketAddr) {
    match try_launch(network, directory, arguments) {
        Ok(launched) => launched,
        Err(departure) => panic!("the daemon left at once: {departure:?}"),
    }
}

fn try_launch(
    network: Network,
    directory: &Path,
    arguments: &[&str],
) -> Result<(Child, RpcClient, SocketAddr), Departure> {
    for _port in 0..MOST_PORTS_TRIED {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
        let mut process = spawn(network, directory, arguments, address);
        match client_once_ready(&mut process, network, directory, address) {
            Ok(rpc) => return Ok((process, rpc, address)),
            Err(NotReady::PortTaken) => stop_at_once(&mut process),
            Err(NotReady::Left(departure)) => {
                give_back(address.port());
                return Err(departure);
            }
        }
    }
    panic!("{MOST_PORTS_TRIED} ports in a row were taken before the daemon listened to them");
}

fn spawn(network: Network, directory: &Path, arguments: &[&str], address: SocketAddr) -> Child {
    let is_alone = !arguments.contains(&LISTENING);
    // Never the Tor of the machine: a test that wants one names its own.
    let names_a_tor = arguments
        .iter()
        .any(|argument| argument.starts_with("-torcontrol="));
    Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
        // Every line of the log is written, those of the details too.
        .args(["-keypool=10", "-debug=1"])
        .args(network.option())
        .args(is_alone.then_some("-listen=0"))
        .args((!names_a_tor).then_some("-listenonion=0"))
        // Never the router of the network this machine is on.
        .arg("-natpmp=0")
        .args(arguments)
        .arg(format!("-datadir={}", directory.display()))
        .arg(format!("-rpcport={}", address.port()))
        .stdout(Stdio::null())
        .stderr(File::create(directory.join(ERRORS_FILE)).unwrap())
        .spawn()
        .unwrap()
}

/// Why the daemon does not answer.
enum NotReady {
    /// Another program took the port between its choice and its use.
    PortTaken,
    Left(Departure),
}

fn client_once_ready(
    process: &mut Child,
    network: Network,
    directory: &Path,
    address: SocketAddr,
) -> Result<RpcClient, NotReady> {
    let network_directory = network.directory_in(directory);
    let cookie_file = network_directory.join(".cookie");
    let read_log = || std::fs::read_to_string(network_directory.join("debug.log"));
    let started = Instant::now();
    let mut last_refusal = "it wrote no cookie".to_owned();
    while started.elapsed() < START_PATIENCE {
        if let Ok(cookie) = RpcCookie::read_from_file(&cookie_file) {
            let mut client = RpcClient::new(address, cookie);
            // Answered once the node follows its chain: before, some commands are not.
            match client.call("getpeerinfo", &json!([]), CALL_PATIENCE) {
                Ok(_) => return Ok(client),
                Err(refusal) => last_refusal = format!("{refusal:?}"),
            }
        }
        if let Some(status) = process.try_wait().unwrap() {
            let departure = Departure::told_by(status, directory);
            let is_taken = departure
                .errors
                .contains("RPC port: another program already listens");
            return Err(if is_taken {
                NotReady::PortTaken
            } else {
                NotReady::Left(departure)
            });
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    stop_at_once(process);
    let log = read_log().unwrap_or_else(|error| error.to_string());
    panic!("the daemon did not answer within {START_PATIENCE:?}: {last_refusal}\nits log:\n{log}");
}

/// Kills the daemon and waits for its end: a test that fails leaves none behind.
fn stop_at_once(process: &mut Child) {
    process.kill().ok();
    process.wait().ok();
}
