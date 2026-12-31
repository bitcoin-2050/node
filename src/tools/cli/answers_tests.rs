//! Tests of the command-line client: the calls it makes of its own, what a server may answer, the
//! secrets read from the terminal, and the configuration, in the five families.

use std::path::Path;

use super::connection::{encode_base64, split_host_port};
use super::tests::{Outcome, call, result_reply, run_with};
use crate::test_ports::unused_local_port;
use crate::tools::terminal::Echo;
use crate::tools::test_support::{
    PlayedTerminal, fake_server, fake_server_that_first, scratch_directory,
};

/// The batch `-getinfo` asks, answered by a node with no wallet of its own chosen.
const GETINFO_BATCH: &str = r#"[{"result":{"version":320100,"timeoffset":0,"connections_in":0,"connections_out":1,"connections":1,"networks":[{"name":"ipv4","proxy":""}],"relayfee":0.00001000,"warnings":[]},"error":null,"id":0},{"result":{"chain":"regtest","blocks":101,"headers":101,"verificationprogress":1,"difficulty":4.656542373906925e-10},"error":null,"id":1},{"result":null,"error":{"code":-18,"message":"No wallet"},"id":2},{"result":null,"error":{"code":-18,"message":"No wallet"},"id":3}]"#;

fn error_reply(code: i32, message: &str) -> String {
    format!(r#"{{"result":null,"error":{{"code":{code},"message":"{message}"}},"id":"1"}}"#)
}

/// A run of `words` from `directory`, which nothing answers.
fn run_alone(words: &[&str], stdin: &str, terminal: &PlayedTerminal, directory: &Path) -> Outcome {
    let datadir = format!("-datadir={}", directory.display());
    let mut all_words = vec![datadir.as_str()];
    all_words.extend_from_slice(words);
    run_with(&all_words, stdin, terminal, directory)
}

#[test]
fn passing_addrinfo_counts_the_addresses_of_each_network() {
    let reply = result_reply(
        r#"{"ipv4":{"new":5,"tried":2,"total":7},"onion":{"new":1,"tried":0,"total":1},"all_networks":{"new":6,"tried":2,"total":8}}"#,
    );

    let (outcome, requests) = call("addrinfo", &["-addrinfo"], vec![(200, &reply)]);

    assert_eq!(
        outcome.stdout,
        "{\n  \"addresses_known\": {\n    \"ipv4\": 7,\n    \"onion\": 1,\n    \"total\": 8\n  }\n}\n"
    );
    assert_eq!(
        requests[0].body,
        "{\"method\":\"getaddrmaninfo\",\"params\":null,\"id\":1,\"jsonrpc\":\"2.0\"}\n"
    );
}

#[test]
fn passing_getinfo_shows_the_balance_of_each_wallet() {
    let wallets = result_reply(r#"["savings","daily"]"#);
    let savings = result_reply(r#"{"mine":{"trusted":1.50000000}}"#);
    let daily = result_reply(r#"{"mine":{"trusted":0.00012000}}"#);

    let (outcome, requests) = call(
        "getinfo-wallets",
        &["-getinfo"],
        vec![
            (200, GETINFO_BATCH),
            (200, &wallets),
            (200, &savings),
            (200, &daily),
        ],
    );

    assert!(
        outcome
            .stdout
            .contains("\nBalances\n1.50000000 savings\n0.00012000 daily\n"),
        "{}",
        outcome.stdout
    );
    assert_eq!(requests[2].request_line, "POST /wallet/savings HTTP/1.1");
    assert_eq!(requests[3].request_line, "POST /wallet/daily HTTP/1.1");
}

#[test]
fn passing_a_server_that_warms_up_is_waited_for() {
    let warming = error_reply(-28, "Loading block index…");
    let reply = result_reply("7");

    let (outcome, requests) = call(
        "warm-up",
        &["-rpcwait", "getblockcount"],
        vec![(500, &warming), (200, &reply)],
    );

    assert_eq!((outcome.exit_code, outcome.stdout.as_str()), (0, "7\n"));
    assert_eq!(requests.len(), 2);
}

/// The node writes its cookie, or a new one over that of a node killed before, once the client has looked
/// for it: the client looks again, and once only.
#[test]
fn passing_a_cookie_written_while_the_client_connects_is_read_again() {
    for left_by_the_last_node in [None, Some("__cookie__:old")] {
        let directory = scratch_directory("cookie-late");
        let cookie_file = directory.join(".cookie");
        if let Some(old_cookie) = left_by_the_last_node {
            std::fs::write(&cookie_file, old_cookie).unwrap();
        }
        let replies = vec![(401, String::new()), (200, result_reply("7"))];
        let (port, server) = fake_server_that_first(replies, move || {
            std::fs::write(&cookie_file, "__cookie__:new").unwrap();
        });
        let port_option = format!("-rpcport={port}");

        let outcome = run_alone(
            &[&port_option, "getblockcount"],
            "",
            &PlayedTerminal::default(),
            &directory,
        );

        assert_eq!((outcome.exit_code, outcome.stdout.as_str()), (0, "7\n"));
        let sent = server.join().unwrap();
        let new_credentials = String::from_utf8(encode_base64(b"__cookie__:new")).unwrap();
        let expected = format!("Authorization: Basic {new_credentials}");
        assert!(!sent[0].headers.contains(&expected));
        assert!(sent[1].headers.contains(&expected));
        assert_eq!(sent[0].body, sent[1].body);
    }
}

/// An answer no node gives, or a server that is not one.
#[test]
fn breaking_each_answer_that_cannot_be_read_says_what_it_was() {
    let cases = [
        (
            503,
            "Work queue depth exceeded",
            "Server response: Work queue depth exceeded",
        ),
        (418, "tea", "server returned HTTP error 418"),
        (200, "", "no response from server"),
        (200, "<html>", "couldn't parse reply from server"),
        (
            200,
            "{}",
            "expected reply to have result, error and id properties",
        ),
        (
            500,
            r#"{"result":null,"error":"broken","id":"1"}"#,
            "JSON value of type null is not of expected type number",
        ),
    ];

    for (status, body, message) in cases {
        let (outcome, _) = call("unreadable", &["getblockcount"], vec![(status, body)]);

        assert_eq!(
            (outcome.exit_code, outcome.stderr),
            (1, format!("error: {message}\n")),
            "{body}"
        );
    }
}

#[test]
fn breaking_each_credential_refused_says_where_it_came_from() {
    let directory = scratch_directory("cookie-refused");
    std::fs::write(directory.join(".cookie"), "__cookie__:old\n").unwrap();
    let configuration = directory.join("bitcoin.conf");
    let cases = [
        (
            "-rpccookiefile=.cookie",
            "Cookie file credentials were invalid and no rpcpassword was specified.",
        ),
        (
            "-rpccookiefile=nowhere",
            "Failed to read cookie file and no rpcpassword was specified.",
        ),
        (
            "-norpccookiefile",
            "Cookie file was disabled via -norpccookiefile and no rpcpassword was specified.",
        ),
    ];

    for (option, reason) in cases {
        let (port, server) = fake_server(vec![(401, String::new())]);
        let port_option = format!("-rpcport={port}");
        let outcome = run_alone(
            &[&port_option, option, "getblockcount"],
            "",
            &PlayedTerminal::default(),
            &directory,
        );
        server.join().unwrap();

        assert_eq!(
            outcome.stderr,
            format!(
                "error: Authorization failed: {reason} Configuration file: ({})\n",
                configuration.display()
            )
        );
    }
}

#[test]
fn breaking_a_server_waited_for_too_long_is_a_timeout() {
    let directory = scratch_directory("wait-timeout");
    let port_option = format!("-rpcport={}", unused_local_port());

    let outcome = run_alone(
        &[
            &port_option,
            "-rpcwait",
            "-rpcwaittimeout=1",
            "getblockcount",
        ],
        "",
        &PlayedTerminal::default(),
        &directory,
    );

    assert_eq!(outcome.exit_code, 1);
    assert!(
        outcome.stderr.starts_with(
            "error: timeout on transient error: Error while attempting to communicate with server"
        ),
        "{}",
        outcome.stderr
    );
}

#[test]
fn breaking_the_calls_of_the_client_itself_are_refused_with_their_reason() {
    let address = result_reply(r#""bcrt1qaddress""#);
    let locked = error_reply(-12, "Keypool ran out");
    let unknown = error_reply(-32601, "Method not found");
    let cases: [(&[&str], &str, i32, &str); 6] = [
        (
            &["-generate", "1", "2", "3"],
            &address,
            1,
            "error: too many arguments (maximum 2 for nblocks and maxtries)\n",
        ),
        (
            &["-generate", "0"],
            &address,
            1,
            "error: the first argument (number of blocks to generate, default: 1) must be an integer value greater than zero\n",
        ),
        (
            &["-generate"],
            &locked,
            12,
            "error code: -12\nerror message:\nKeypool ran out\n",
        ),
        (
            &["-addrinfo"],
            &unknown,
            1,
            "error: -addrinfo requires a node that has the getaddrmaninfo RPC (26.0 or later).\n",
        ),
        (
            &["-addrinfo"],
            &locked,
            12,
            "error code: -12\nerror message:\nKeypool ran out\n",
        ),
        (
            &["-color=pink", "-getinfo", "-rpcwallet=w"],
            GETINFO_BATCH,
            1,
            "error: Invalid value for -color option. Valid values: always, auto, never.\n",
        ),
    ];

    for (words, reply, exit_code, message) in cases {
        let (outcome, _) = call("own-calls", words, vec![(200, reply)]);

        assert_eq!(
            (outcome.exit_code, outcome.stderr.as_str()),
            (exit_code, message),
            "{words:?}"
        );
    }
    let directory = scratch_directory("addrinfo-arguments");
    let with_argument = run_alone(
        &["-addrinfo", "all"],
        "",
        &PlayedTerminal::default(),
        &directory,
    );
    assert_eq!(
        with_argument.stderr,
        "error: -addrinfo takes no arguments\n"
    );
}

#[test]
fn breaking_a_secret_that_never_comes_sends_nothing() {
    let directory = scratch_directory("no-secret");

    for (option, method) in [
        ("-stdinrpcpass", "getblockcount"),
        ("-stdinwalletpassphrase", "walletpassphrase"),
    ] {
        let terminal = PlayedTerminal::default();
        let outcome = run_alone(&[option, method], "", &terminal, &directory);

        assert!(
            outcome.stderr.ends_with(&format!(
                "error: {option} specified but failed to read from standard input\n"
            )),
            "{}",
            outcome.stderr
        );
        assert_eq!(
            *terminal.echo_changes.borrow(),
            [Echo::Hidden, Echo::Visible]
        );
    }
}

#[test]
fn breaking_a_configuration_that_cannot_be_used_stops_before_any_call() {
    let directory = scratch_directory("bad-configuration");
    let terminal = PlayedTerminal::default();
    let file = directory.join("bitcoin.conf");

    std::fs::write(&file, "-rpcport=1\n").unwrap();
    let unreadable = run_alone(&["getblockcount"], "", &terminal, &directory);
    std::fs::write(&file, "regtest=1\nsignet=1\n").unwrap();
    let two_networks = run_alone(&["getblockcount"], "", &terminal, &directory);

    assert_eq!(
        (unreadable.exit_code, unreadable.stderr.as_str()),
        (
            1,
            "Error reading configuration file: parse error on line 1: -rpcport=1, options in configuration file must be specified without leading -\n"
        )
    );
    assert_eq!(two_networks.exit_code, 1);
    assert!(
        two_networks.stderr.contains("EXCEPTION")
            && two_networks
                .stderr
                .contains("Invalid combination of -regtest, -signet, -testnet, -testnet4 and -chain. Can use at most one.")
            && two_networks.stderr.contains("in AppInitRPC()"),
        "{}",
        two_networks.stderr
    );
}

#[test]
fn neutral_the_port_given_twice_uses_the_second_and_says_so() {
    let reply = result_reply("7");

    let (outcome, _) = call(
        "two-ports",
        &["-rpcconnect=127.0.0.1:1", "getblockcount"],
        vec![(200, &reply)],
    );

    assert_eq!(outcome.stdout, "7\n");
    assert!(
        outcome.stderr.starts_with(
            "Warning: Port specified in both -rpcconnect and -rpcport. Using -rpcport "
        ),
        "{}",
        outcome.stderr
    );
}

#[test]
fn neutral_the_help_of_netinfo_calls_nobody() {
    let directory = scratch_directory("netinfo-help");
    let terminal = PlayedTerminal::default();

    let short = run_alone(&["-netinfo", "h"], "", &terminal, &directory);
    let long = run_alone(&["-netinfo", "help"], "", &terminal, &directory);

    assert_eq!((short.exit_code, short.stderr.as_str()), (0, ""));
    assert!(
        short
            .stdout
            .starts_with("-netinfo (level [outonly]) | help")
    );
    assert_eq!(short.stdout, long.stdout);
}

/// The passphrase typed goes before the time, the first word of the command line.
#[test]
fn inverse_the_passphrase_of_the_wallet_is_typed_and_not_shown() {
    let directory = scratch_directory("stdin-passphrase");
    let (port, server) = fake_server(vec![(200, result_reply("null"))]);
    let port_option = format!("-rpcport={port}");
    let terminal = PlayedTerminal {
        is_stdin_terminal: true,
        ..PlayedTerminal::default()
    };

    let outcome = run_alone(
        &[
            &port_option,
            "-rpcpassword=x",
            "-stdinwalletpassphrase",
            "walletpassphrase",
            "60",
        ],
        "correct horse\n",
        &terminal,
        &directory,
    );

    assert_eq!(outcome.stderr, "Wallet passphrase> ");
    assert_eq!(outcome.stdout, "\n");
    assert_eq!(
        *terminal.echo_changes.borrow(),
        [Echo::Hidden, Echo::Visible]
    );
    let requests = server.join().unwrap();
    assert!(
        requests[0]
            .body
            .contains(r#""params":["correct horse",60]"#),
        "{}",
        requests[0].body
    );
}

#[test]
fn derived_a_host_and_its_port_are_told_apart() {
    let split = |text: &str| {
        split_host_port(text.as_bytes())
            .map(|(host, port)| (String::from_utf8(host).unwrap(), port))
    };
    for (text, host, port) in [
        ("node", "node", 0),
        ("node:8332", "node", 8332),
        ("[::1]:8332", "::1", 8332),
        ("[::1]", "::1", 0),
        ("::1", "::1", 0),
    ] {
        assert_eq!(split(text), Some((host.to_owned(), port)), "{text}");
    }
    for refused in ["node:", "node:0", "node:65536", ":", "[::1]:x"] {
        assert_eq!(split(refused), None, "{refused}");
    }
}
