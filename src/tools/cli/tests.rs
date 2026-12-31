//! Tests of `bitcoin2050-cli` end to end against a fake server on the loopback, in the five
//! families.

#[cfg(windows)]
mod no_socket_tests;
#[cfg(unix)]
mod socket_tests;

use std::io::Cursor;
use std::path::{Path, PathBuf};

use super::{CliEnvironment, run};
use crate::test_ports::unused_local_port;
use crate::tools::terminal::Echo;
use crate::tools::test_support::{PlayedTerminal, ReceivedRequest, fake_server, scratch_directory};

/// What one run gave.
pub(super) struct Outcome {
    pub(super) exit_code: i32,
    pub(super) stdout: String,
    pub(super) stderr: String,
}

fn fixed_clock() -> i64 {
    1_766_000_000
}

pub(super) fn run_with(
    words: &[&str],
    stdin: &str,
    terminal: &PlayedTerminal,
    home: &Path,
) -> Outcome {
    let words: Vec<Vec<u8>> = words.iter().map(|word| word.as_bytes().to_vec()).collect();
    let mut stdin_reader = Cursor::new(stdin.as_bytes().to_vec());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut environment = CliEnvironment {
        home_directory: Some(home.to_path_buf()),
        terminal,
        stdin: &mut stdin_reader,
        stdout: &mut stdout,
        stderr: &mut stderr,
        clock: fixed_clock,
    };
    let exit_code = run(&words, &mut environment);
    Outcome {
        exit_code,
        stdout: String::from_utf8(stdout).unwrap(),
        stderr: String::from_utf8(stderr).unwrap(),
    }
}

/// A run against a fake server answering `replies`, with a password, from a data directory with no
/// configuration file.
pub(super) fn call(
    name: &str,
    extra_words: &[&str],
    replies: Vec<(u16, &str)>,
) -> (Outcome, Vec<ReceivedRequest>) {
    let directory = scratch_directory(name);
    let replies = replies
        .into_iter()
        .map(|(status, body)| (status, body.to_owned()))
        .collect();
    let (port, server) = fake_server(replies);
    let datadir = format!("-datadir={}", directory.display());
    let port_option = format!("-rpcport={port}");
    let mut words = vec![
        datadir.as_str(),
        port_option.as_str(),
        "-rpcuser=alice",
        "-rpcpassword=secret",
    ];
    words.extend_from_slice(extra_words);
    let outcome = run_with(&words, "", &PlayedTerminal::default(), &directory);
    (outcome, server.join().unwrap())
}

pub(super) fn result_reply(result: &str) -> String {
    format!(r#"{{"result":{result},"error":null,"id":"1"}}"#)
}

#[test]
fn passing_a_call_sends_the_request_and_prints_the_result() {
    let reply = result_reply("101");
    let (outcome, requests) = call("plain-call", &["getblockcount"], vec![(200, &reply)]);
    assert_eq!(
        (
            outcome.exit_code,
            outcome.stdout.as_str(),
            outcome.stderr.as_str()
        ),
        (0, "101\n", "")
    );
    let request = &requests[0];
    assert_eq!(request.request_line, "POST / HTTP/1.1");
    assert_eq!(
        request.body,
        "{\"method\":\"getblockcount\",\"params\":[],\"id\":\"1\",\"jsonrpc\":\"2.0\"}\n"
    );
    assert_eq!(
        request.header("Authorization").as_deref(),
        Some("Basic YWxpY2U6c2VjcmV0")
    );
    assert_eq!(request.header("Host").as_deref(), Some("127.0.0.1"));
    assert_eq!(request.header("Connection").as_deref(), Some("close"));
}

#[test]
fn passing_an_object_result_is_indented_and_a_string_printed_raw() {
    let object = result_reply(r#"{"chain":"regtest","pruned":false,"list":[]}"#);
    let (outcome, _) = call(
        "object-result",
        &["getblockchaininfo"],
        vec![(200, &object)],
    );
    assert_eq!(
        outcome.stdout,
        "{\n  \"chain\": \"regtest\",\n  \"pruned\": false,\n  \"list\": [\n  ]\n}\n"
    );
    let text = result_reply(r#""a\nb""#);
    let (raw, _) = call("string-result", &["getbestblockhash"], vec![(200, &text)]);
    assert_eq!(raw.stdout, "a\nb\n");
}

#[test]
fn passing_the_cookie_is_read_in_the_networks_directory() {
    let directory = scratch_directory("cookie");
    std::fs::create_dir_all(directory.join("regtest")).unwrap();
    std::fs::write(directory.join("regtest/.cookie"), "__cookie__:abc").unwrap();
    let reply = result_reply("1");
    let (port, server) = fake_server(vec![(200, reply)]);
    let datadir = format!("-datadir={}", directory.display());
    let port_option = format!("-rpcport={port}");
    let words = [
        datadir.as_str(),
        "-regtest",
        port_option.as_str(),
        "getblockcount",
    ];
    let outcome = run_with(&words, "", &PlayedTerminal::default(), &directory);
    assert_eq!(outcome.exit_code, 0);
    let requests = server.join().unwrap();
    assert_eq!(
        requests[0].header("Authorization").as_deref(),
        Some("Basic X19jb29raWVfXzphYmM=")
    );
}

#[test]
fn breaking_a_server_error_prints_code_and_message_and_exits_with_its_absolute_value() {
    let reply = r#"{"result":null,"error":{"code":-5,"message":"Block not found"},"id":"1"}"#;
    let (outcome, _) = call("server-error", &["getblock", "00"], vec![(500, reply)]);
    assert_eq!(outcome.exit_code, 5);
    assert_eq!(outcome.stdout, "");
    assert_eq!(
        outcome.stderr,
        "error code: -5\nerror message:\nBlock not found\n"
    );
}

#[test]
fn breaking_a_missing_wallet_choice_adds_the_advice() {
    let reply =
        r#"{"result":null,"error":{"code":-19,"message":"Multiple wallets are loaded."},"id":"1"}"#;
    let (outcome, _) = call("wallet-not-specified", &["getbalance"], vec![(500, reply)]);
    assert_eq!(outcome.exit_code, 19);
    assert_eq!(
        outcome.stderr,
        "error code: -19\nerror message:\nMultiple wallets are loaded. Or for the CLI, specify the \"-rpcwallet=<walletname>\" option before the command (run \"bitcoin2050-cli -h\" for help or \"bitcoin2050-cli listwallets\" to see which wallets are currently loaded).\n"
    );
}

#[test]
fn breaking_no_server_is_a_connection_error_with_its_reason() {
    let directory = scratch_directory("no-server");
    let port = unused_local_port();
    let datadir = format!("-datadir={}", directory.display());
    let port_option = format!("-rpcport={port}");
    let outcome = run_with(
        &[datadir.as_str(), port_option.as_str(), "getblockcount"],
        "",
        &PlayedTerminal::default(),
        &directory,
    );
    assert_eq!(outcome.exit_code, 1);
    assert_eq!(
        outcome.stderr,
        format!(
            "error: Error while attempting to communicate with server 127.0.0.1:{port} (Could not connect to the server)\n\nMake sure the bitcoin2050d server is running and that you are connecting to the correct RPC port.\nUse \"bitcoin2050-cli -help\" for more info.\n"
        )
    );
}

#[test]
fn breaking_refused_credentials_name_the_configuration_file() {
    let (outcome, _) = call("unauthorized", &["getblockcount"], vec![(401, "")]);
    let expected_path = crate::test_folders::own_folder()
        .join("unauthorized")
        .join("bitcoin.conf");
    assert_eq!(outcome.exit_code, 1);
    assert_eq!(
        outcome.stderr,
        format!(
            "error: Authorization failed: Incorrect rpcuser or rpcpassword were specified. Configuration file: ({})\n",
            expected_path.display()
        )
    );
}

#[test]
fn breaking_bad_options_and_arguments_get_the_messages() {
    let directory = scratch_directory("bad-options");
    let terminal = PlayedTerminal::default();
    let datadir = format!("-datadir={}", directory.display());
    let cases: [(&[&str], &str); 6] = [
        (
            &["-rpcport=x", "getblockcount"],
            "error: Invalid port provided in -rpcport: x\n",
        ),
        (
            &["-rpcconnect=127.0.0.1:0", "getblockcount"],
            "error: Invalid port provided in -rpcconnect: 127.0.0.1:0\n",
        ),
        (
            &["-getinfo", "-netinfo"],
            "error: Only one of -getinfo, -netinfo may be specified.\n",
        ),
        (&["-getinfo", "x"], "error: -getinfo takes no arguments\n"),
        (
            &["-rpcport=1", "getblockhash", "ten"],
            "error: Error parsing JSON: ten\n",
        ),
        (
            &["-stdinwalletpassphrase", "getblockcount"],
            "error: -stdinwalletpassphrase is only applicable for walletpassphrase(change)\n",
        ),
    ];
    for (words, message) in cases {
        let mut all_words = vec![datadir.as_str()];
        all_words.extend_from_slice(words);
        let outcome = run_with(&all_words, "", &terminal, &directory);
        assert_eq!(
            (outcome.exit_code, outcome.stderr.as_str()),
            (1, message),
            "{words:?}"
        );
    }
    let no_command = run_with(&[datadir.as_str()], "", &terminal, &directory);
    assert_eq!(
        no_command.stderr,
        "error: too few parameters (need at least command)\n"
    );
    let unknown = run_with(&["-foo"], "", &terminal, &directory);
    assert_eq!(
        unknown.stderr,
        "Error parsing command line arguments: Invalid parameter -foo\n"
    );
}

#[test]
fn breaking_a_missing_data_directory_and_a_bad_network_stop_before_any_call() {
    let home = scratch_directory("missing-datadir");
    let terminal = PlayedTerminal::default();
    let missing = run_with(
        &["-datadir=/no/such/directory", "getblockcount"],
        "",
        &terminal,
        &home,
    );
    assert_eq!(
        missing.stderr,
        "Error: Specified data directory \"/no/such/directory\" does not exist.\n"
    );
    let datadir = format!("-datadir={}", home.display());
    let unknown_chain = run_with(
        &[datadir.as_str(), "-chain=moon", "getblockcount"],
        "",
        &terminal,
        &home,
    );
    assert_eq!(
        (unknown_chain.exit_code, unknown_chain.stderr.as_str()),
        (1, "Error: Unknown chain moon.\n")
    );
}

#[test]
fn neutral_the_color_option_and_a_negated_wallet_change_nothing_for_a_plain_call() {
    let reply = result_reply("7");
    let (plain, plain_requests) = call("plain-reference", &["getblockcount"], vec![(200, &reply)]);
    let (coloured, coloured_requests) = call(
        "plain-coloured",
        &["-color=bogus", "-norpcwallet", "getblockcount"],
        vec![(200, &reply)],
    );
    assert_eq!(plain.stdout, coloured.stdout);
    assert_eq!(plain_requests[0].body, coloured_requests[0].body);
    assert_eq!(coloured_requests[0].request_line, "POST / HTTP/1.1");
}

#[test]
fn neutral_a_null_result_prints_nothing_and_succeeds() {
    let reply = result_reply("null");
    let (outcome, _) = call("null-result", &["setmocktime", "0"], vec![(200, &reply)]);
    assert_eq!(
        (
            outcome.exit_code,
            outcome.stdout.as_str(),
            outcome.stderr.as_str()
        ),
        (0, "", "")
    );
}

#[test]
fn inverse_arguments_from_standard_input_send_the_same_request() {
    let directory = scratch_directory("stdin-arguments");
    let reply = result_reply("1");
    let (port, server) = fake_server(vec![(200, reply.clone()), (200, reply)]);
    let datadir = format!("-datadir={}", directory.display());
    let port_option = format!("-rpcport={port}");
    let terminal = PlayedTerminal::default();
    let from_line = run_with(
        &[
            datadir.as_str(),
            port_option.as_str(),
            "-rpcuser=u",
            "-rpcpassword=p",
            "getblock",
            "00",
            "2",
        ],
        "",
        &terminal,
        &directory,
    );
    let from_stdin = run_with(
        &[
            datadir.as_str(),
            port_option.as_str(),
            "-rpcuser=u",
            "-rpcpassword=p",
            "-stdin",
            "getblock",
        ],
        "00\n2",
        &terminal,
        &directory,
    );
    assert_eq!(from_line.stdout, from_stdin.stdout);
    let requests = server.join().unwrap();
    assert_eq!(requests[0].body, requests[1].body);
    assert_eq!(
        requests[0].body,
        "{\"method\":\"getblock\",\"params\":[\"00\",2],\"id\":\"1\",\"jsonrpc\":\"2.0\"}\n"
    );
}

#[test]
fn inverse_the_password_from_standard_input_hides_the_echo_then_restores_it() {
    let directory = scratch_directory("stdin-password");
    let (port, server) = fake_server(vec![(200, result_reply("null"))]);
    let datadir = format!("-datadir={}", directory.display());
    let port_option = format!("-rpcport={port}");
    let terminal = PlayedTerminal {
        is_stdin_terminal: true,
        ..PlayedTerminal::default()
    };
    let words = [
        datadir.as_str(),
        port_option.as_str(),
        "-rpcuser=alice",
        "-stdinrpcpass",
        "walletlock",
    ];
    let outcome = run_with(&words, "secret\n", &terminal, &directory);
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.stderr, "RPC password> ");
    assert_eq!(outcome.stdout, "\n");
    assert_eq!(
        *terminal.echo_changes.borrow(),
        vec![Echo::Hidden, Echo::Visible]
    );
    let requests = server.join().unwrap();
    assert_eq!(
        requests[0].header("Authorization").as_deref(),
        Some("Basic YWxpY2U6c2VjcmV0")
    );
}

#[test]
fn inverse_a_wallet_name_goes_into_the_endpoint_percent_encoded() {
    let reply = result_reply("0");
    let (_, requests) = call(
        "wallet-endpoint",
        &["-rpcwallet=my wallet/é", "getbalance"],
        vec![(200, &reply)],
    );
    assert_eq!(
        requests[0].request_line,
        "POST /wallet/my%20wallet%2F%C3%A9 HTTP/1.1"
    );
}

#[test]
fn derived_no_argument_prints_the_usage_then_too_few_parameters() {
    let home = scratch_directory("usage");
    let outcome = run_with(&[], "", &PlayedTerminal::default(), &home);
    assert_eq!(outcome.exit_code, 1);
    assert!(outcome.stdout.starts_with(&format!(
        "Bitcoin 2050 RPC client version v{}\n\nbitcoin2050-cli gives orders to a Bitcoin 2050 node",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(outcome.stdout.contains("\nOptions:\n\n  -color=<when>\n"));
    assert!(
        outcome
            .stdout
            .contains("\nDebugging/Testing options:\n\nChain selection options:\n\n")
    );
    assert_eq!(outcome.stderr, "Error: too few parameters\n");
    let version = run_with(&["-version"], "", &PlayedTerminal::default(), &home);
    assert_eq!(version.exit_code, 0);
    assert!(version.stdout.contains("GNU Affero General Public License"));
}

#[test]
fn derived_generate_asks_an_address_then_mines_to_it() {
    let address = result_reply(r#""bcrt1qaddress""#);
    let blocks = result_reply(r#"["00ff"]"#);
    let (outcome, requests) = call(
        "generate",
        &["-generate", "2"],
        vec![(200, &address), (200, &blocks)],
    );
    assert_eq!(
        outcome.stdout,
        "{\n  \"address\": \"bcrt1qaddress\",\n  \"blocks\": [\n    \"00ff\"\n  ]\n}\n"
    );
    assert_eq!(
        requests[0].body,
        "{\"method\":\"getnewaddress\",\"params\":[],\"id\":\"1\",\"jsonrpc\":\"2.0\"}\n"
    );
    assert_eq!(
        requests[1].body,
        "{\"method\":\"generatetoaddress\",\"params\":[2,\"bcrt1qaddress\"],\"id\":1,\"jsonrpc\":\"2.0\"}\n"
    );
}

#[test]
fn breaking_generate_shows_the_error_of_the_node() {
    let address = result_reply(r#""bcrt1qaddress""#);
    let refusal = r#"{"jsonrpc":"2.0","result":null,"error":{"code":-28,"message":"Synchronizing the chain with the peers..."},"id":1}"#;

    let (outcome, _) = call(
        "generate-refused",
        &["-generate"],
        vec![(200, &address), (200, refusal)],
    );

    assert_eq!(outcome.exit_code, 28);
    assert_eq!(outcome.stdout, "");
    assert_eq!(
        outcome.stderr,
        "error code: -28\nerror message:\nSynchronizing the chain with the peers...\n"
    );
}

#[test]
fn derived_getinfo_lays_out_the_batch() {
    let batch = r#"[{"result":{"version":320100,"timeoffset":0,"connections_in":0,"connections_out":1,"connections":1,"networks":[{"name":"ipv4","proxy":""}],"relayfee":0.00001000,"warnings":[]},"error":null,"id":0},{"result":{"chain":"regtest","blocks":101,"headers":101,"verificationprogress":1,"difficulty":4.656542373906925e-10},"error":null,"id":1},{"result":null,"error":{"code":-18,"message":"No wallet"},"id":2},{"result":null,"error":{"code":-18,"message":"No wallet"},"id":3}]"#;
    let wallets = result_reply("[]");
    let (outcome, requests) = call(
        "getinfo",
        &["-getinfo"],
        vec![(200, batch), (200, &wallets)],
    );
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(
        outcome.stdout,
        "Chain: regtest\nBlocks: 101\nHeaders: 101\nVerification progress: 100.0000%\nDifficulty: 4.656542373906925e-10\n\nNetwork: in 0, out 1, total 1\nVersion: 320100\nTime offset (s): 0\nProxies: n/a\nMin tx relay fee rate (BTC/kvB): 0.00001000\n\nWarnings: (none)\n"
    );
    assert!(
        requests[0]
            .body
            .starts_with(r#"[{"method":"getnetworkinfo","params":null,"id":0,"jsonrpc":"2.0"},"#)
    );
    assert!(requests[1].body.contains("listwallets"));
}

#[test]
fn derived_the_home_directory_places_the_default_data_directory() {
    let home = scratch_directory("default-datadir");
    let outcome = run_with(
        &[
            "-rpcport=1",
            "-rpcpassword=x",
            "-rpcwait=0",
            "-rpcclienttimeout=1",
            "-rpcconnect=127.0.0.1",
            "-ipcconnect=unix",
            "getblockcount",
        ],
        "",
        &PlayedTerminal::default(),
        &home,
    );
    assert_eq!(
        outcome.stderr,
        "error: -rpcconnect and -ipcconnect options cannot both be enabled\n"
    );
    let default_directory: PathBuf = if cfg!(target_os = "macos") {
        home.join("Library/Application Support/Bitcoin-2050")
    } else if cfg!(windows) {
        home.join("AppData/Local/Bitcoin-2050")
    } else {
        home.join(".bitcoin-2050")
    };
    assert!(
        !default_directory.exists(),
        "the client creates no directory"
    );
}
