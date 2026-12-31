//! The commands made for those who write a client or look for a fault: `echo`, `echojson`, `echoipc`,
//! `generate`, `getmemoryinfo` and `logging`, on the node itself.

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

use daemon::Daemon;
use pair::Pair;
use rpc_client::RpcError;
use serde_json::{Value, json};

const MISC_ERROR: i64 = -1;
const TYPE_ERROR: i64 = -3;
const INVALID_PARAMETER: i64 = -8;
const METHOD_NOT_FOUND: i64 = -32_601;

#[test]
fn passing_a_client_gets_back_what_it_sent() {
    let mut daemon = Daemon::start("small-echo");
    let sent = json!(["moon", 21, 0.000_000_01, true, null, {"height": 1}, [1, [2]]]);

    assert_eq!(daemon.expect("echo", &sent), sent);
    assert_eq!(daemon.expect("echojson", &sent), sent);
    assert_eq!(daemon.expect("echo", &json!([])), json!([]));
    assert_eq!(daemon.expect("echoipc", &json!(["moon"])), "moon");
    let memory = daemon.expect("getmemoryinfo", &json!([]));
    let names: Vec<&String> = memory["locked"].as_object().unwrap().keys().collect();
    let expected = [
        "used",
        "free",
        "total",
        "locked",
        "chunks_used",
        "chunks_free",
    ];
    assert_eq!(names, expected);
}

/// Without a time to wait, in milliseconds, they wait for ever.
const WAITING_COMMANDS: [&str; 2] = ["waitfornewblock", "waitforminingtip"];
/// "Send me each new block at once, in the compact form of version 2": what the message `sendcmpct` holds then.
const NEW_BLOCKS_AT_ONCE: [u8; 9] = [1, 2, 0, 0, 0, 0, 0, 0, 0];

/// The commands that need no argument, as the node lists them, and `stop` after the others.
fn commands_that_need_nothing(node: &mut Daemon) -> Vec<String> {
    let description = node.expect("getopenrpcinfo", &json!([true]));
    let mut names = Vec::new();
    for command in description["methods"].as_array().unwrap() {
        let mut params = command["params"].as_array().unwrap().iter();
        if params.all(|param| param["required"] == false) && command["name"] != "stop" {
            names.push(command["name"].as_str().unwrap().to_owned());
        }
    }
    names.push("stop".to_owned());
    names
}

/// On a node with a wallet, a payment that waits and a peer, each command that needs no argument answers what it says that it answers. The node lists
/// them: one that is added is asked too.
#[test]
fn derived_every_command_that_needs_nothing_answers_as_it_says() {
    let options = ["-rpcdoccheck=1", "-fallbackfee=0.0001"];
    let mut pair = Pair::new("small-every-answer", &options);
    pair.send("sendcmpct", NEW_BLOCKS_AT_ONCE.to_vec());
    pair.heard_before_the_answer("sendcmpct");
    let node = &mut pair.node;
    node.expect("createwallet", &json!(["shop"]));
    let address = node.expect("getnewaddress", &json!([]));
    node.expect("generatetoaddress", &json!([101, address]));
    node.expect("sendtoaddress", &json!([address, 1]));

    let mut refused = Vec::new();
    for name in commands_that_need_nothing(node) {
        let waits = WAITING_COMMANDS.contains(&name.as_str());
        let params = if waits { json!([1]) } else { json!([]) };
        match node.call(&name, &params) {
            Ok(_) => {}
            Err(RpcError::Remote { message, .. }) => {
                assert!(!message.contains("Internal bug"), "{name}: {message}");
                refused.push(name);
            }
            Err(error) => panic!("{name}: {error:?}"),
        }
    }

    // `generate` always fails. The others need what is not there: the name of a peer or of a wallet, a device, an option, a passphrase.
    let expected = [
        "disconnectnode",
        "enumeratesigners",
        "generate",
        "getprivatebroadcastinfo",
        "migratewallet",
        "unloadwallet",
        "walletlock",
    ];
    assert_eq!(refused, expected);
}

#[test]
fn breaking_what_is_not_understood_is_refused_with_its_number() {
    let mut daemon = Daemon::start("small-refusals");
    let refused = [
        (
            "getmemoryinfo",
            json!(["moon"]),
            INVALID_PARAMETER,
            "unknown mode moon",
        ),
        (
            "getmemoryinfo",
            json!(["mallocinfo"]),
            INVALID_PARAMETER,
            "mallocinfo mode not available",
        ),
        (
            "logging",
            json!([["moon"]]),
            INVALID_PARAMETER,
            "unknown logging category moon",
        ),
        (
            "logging",
            json!([[7]]),
            TYPE_ERROR,
            "JSON value of type number is not of expected type string",
        ),
    ];

    for (method, params, code, message) in refused {
        daemon.assert_refused(method, &params, code, message);
    }
    let gone = daemon.call("generate", &json!([]));
    let Err(RpcError::Remote { code, message }) = gone else {
        panic!("{gone:?}");
    };
    assert_eq!(code, METHOD_NOT_FOUND);
    assert!(message.contains("has been replaced by the -generate cli option"));
    let too_many = daemon.call("echo", &json!([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]));
    let Err(RpcError::Remote {
        code: misuse_code, ..
    }) = too_many
    else {
        panic!("{too_many:?}");
    };
    assert_eq!(misuse_code, MISC_ERROR);
}

/// To read the categories turns none of them.
#[test]
fn neutral_the_categories_asked_for_stay_as_they_are() {
    let mut daemon = Daemon::start_with("small-reading", &["-connect=0", "-debugexclude=net"]);

    let first = daemon.expect("logging", &json!([]));
    let second = daemon.expect("logging", &json!([[], []]));

    assert_eq!(first, second);
    assert_eq!(first["net"], false);
    assert_eq!(first["rpc"], true);
}

#[test]
fn inverse_a_category_turned_off_is_silent_until_it_is_turned_on() {
    let mut daemon = Daemon::start("small-logging");
    let lines_of_rpc = |node: &Daemon| {
        let line = "ThreadRPCServer method=getblockcount user=__cookie__";
        node.log().matches(line).count()
    };

    let silent = daemon.expect("logging", &json!([[], ["rpc"]]));
    assert_eq!(silent["rpc"], false);
    let silent_from = lines_of_rpc(&daemon);
    daemon.expect("getblockcount", &json!([]));
    daemon.expect("getblockcount", &json!([]));
    assert_eq!(lines_of_rpc(&daemon), silent_from);

    let heard = daemon.expect("logging", &json!([["rpc"]]));
    assert_eq!(heard["rpc"], true);
    daemon.expect("getblockcount", &json!([]));
    assert!(lines_of_rpc(&daemon) > silent_from);
}

/// Both lists are read, the one that turns off after the other: what is in both ends up off.
#[test]
fn derived_a_category_in_both_lists_ends_up_off() {
    let mut daemon = Daemon::start("small-both");

    let answer = daemon.expect("logging", &json!([["net", "mempool"], ["net"]]));
    assert_eq!(answer["net"], false);
    assert_eq!(answer["mempool"], true);
    let none = daemon.expect("logging", &json!([[], ["all"]]));
    let is_any_on = none
        .as_object()
        .unwrap()
        .values()
        .any(|value| value != &Value::Bool(false));
    assert!(!is_any_on);
    let every = daemon.expect("logging", &json!([["1"]]));
    assert_eq!(every["net"], true);
}
