//! The address where the programs call the node, spoken to byte for byte: each request gets its status, whoever sends
//! it and however wrong it is, and the node goes on.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use daemon::Daemon;
use rpc_client::{encode_base64, with_plain_numbers};
use serde_json::{Value, json};

const ANSWER_PATIENCE: Duration = Duration::from_secs(60);

/// What the node answered: its status, its headers in one text, its body.
#[derive(Debug)]
struct Answer {
    status: u16,
    headers: String,
    body: String,
}

/// Sends `request`, closes this side, and reads everything the node says until it closes too.
fn say(daemon: &Daemon, request: &[u8]) -> Answer {
    let mut stream = TcpStream::connect(daemon.rpc_address).unwrap();
    stream.set_read_timeout(Some(ANSWER_PATIENCE)).unwrap();
    stream.write_all(request).unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    let (headers, body) = text.split_once("\r\n\r\n").unwrap();
    Answer {
        status: headers.split(' ').nth(1).unwrap().parse().unwrap(),
        headers: headers.to_owned(),
        body: body.to_owned(),
    }
}

/// `Authorization`, with the node's own cookie.
fn authorization(daemon: &Daemon) -> String {
    let cookie = std::fs::read(daemon.directory.join("regtest/.cookie")).unwrap();
    format!("Authorization: Basic {}\r\n", encode_base64(&cookie))
}

fn request(method: &str, path: &str, headers: &str, body: &str) -> Vec<u8> {
    let length = body.len();
    format!(
        "{method} {path} HTTP/1.1\r\nHost: node\r\nConnection: close\r\n{headers}Content-Length: {length}\r\n\r\n{body}"
    )
    .into_bytes()
}

/// A call as its programs send it, answered with the JSON of `body`.
fn call_at(daemon: &Daemon, path: &str, body: &str) -> (u16, Value) {
    let answer = say(daemon, &request("POST", path, &authorization(daemon), body));
    let value = serde_json::from_str(&answer.body).unwrap_or(Value::Null);
    (answer.status, with_plain_numbers(value))
}

/// Who does not say who they are, or says it wrong, gets nothing but the way to say it.
#[test]
fn breaking_a_caller_without_the_cookie_is_turned_away() {
    let daemon = Daemon::start("http-cookie");
    let body = r#"{"method": "getblockcount"}"#;
    let wrong = format!(
        "Authorization: Basic {}\r\n",
        encode_base64(b"__cookie__:guess")
    );

    for headers in [
        "",
        "Authorization: Basic ???\r\n",
        "Authorization: Bearer x\r\n",
        &wrong,
    ] {
        let answer = say(&daemon, &request("POST", "/", headers, body));
        assert_eq!(
            (answer.status, answer.body.as_str()),
            (401, ""),
            "{headers}"
        );
        let asked = "WWW-Authenticate: Basic realm=\"jsonrpc\"";
        assert!(answer.headers.contains(asked), "{}", answer.headers);
    }
    let known = say(
        &daemon,
        &request("POST", "/", &authorization(&daemon), body),
    );
    assert_eq!(known.status, 200);
}

/// Another method than `POST`, another path, or a request that does not read.
#[test]
fn breaking_each_request_that_is_no_call_gets_its_status() {
    let daemon = Daemon::start("http-statuses");
    let known = authorization(&daemon);
    let only_post = "JSONRPC server handles only POST requests";
    let too_long = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(9_000));
    let announced = "POST / HTTP/1.1\r\nContent-Length: 33554433\r\n\r\n";
    let cases: [(Vec<u8>, u16, &str); 9] = [
        (request("GET", "/", &known, ""), 405, only_post),
        (request("PUT", "/", &known, "{}"), 405, only_post),
        (request("DELETE", "/", &known, ""), 405, ""),
        (request("POST", "/nowhere", &known, "{}"), 404, ""),
        (request("GET", "/rest/chaininfo.json", "", ""), 404, ""),
        (b"nonsense, at length\r\n\r\n".to_vec(), 400, ""),
        (b"GET / HTTP/2.0\r\n\r\n".to_vec(), 400, ""),
        (too_long.into_bytes(), 400, ""),
        (announced.into(), 413, ""),
    ];

    for (bytes, status, body) in cases {
        let answer = say(&daemon, &bytes);
        let sent = String::from_utf8_lossy(&bytes[..bytes.len().min(60)]).into_owned();
        assert_eq!(
            (answer.status, answer.body.as_str()),
            (status, body),
            "{sent}"
        );
    }
    let (status, _) = call_at(&daemon, "/", r#"{"method": "getblockcount"}"#);
    assert_eq!(status, 200, "the node goes on");
}

/// The two versions of the protocol: the first says its errors by the status too, the second by
/// the answer alone; a call without an identifier gets none in the second.
#[test]
fn passing_each_version_of_the_protocol_is_answered_its_own_way() {
    let daemon = Daemon::start("http-versions");
    let count_missing = json!({"code": -32_601, "message": "Method not found"});

    let first = call_at(&daemon, "/", r#"{"id": "a", "method": "getblockcount"}"#);
    let second = r#"{"jsonrpc": "2.0", "id": "a", "method": "getblockcount"}"#;
    let second = call_at(&daemon, "/", second);
    let first_error = call_at(&daemon, "/", r#"{"id": 1, "method": "count"}"#);
    let second_error = r#"{"jsonrpc": "2.0", "id": 1, "method": "count"}"#;
    let second_error = call_at(&daemon, "/", second_error);
    let nobody_waits = r#"{"jsonrpc": "2.0", "method": "getblockcount"}"#;
    let nobody_waits = call_at(&daemon, "/", nobody_waits);

    assert_eq!(first, (200, json!({"result": 0, "error": null, "id": "a"})));
    assert_eq!(
        second,
        (200, json!({"jsonrpc": "2.0", "result": 0, "id": "a"}))
    );
    let told_twice = json!({"result": null, "error": count_missing, "id": 1});
    assert_eq!(first_error, (404, told_twice));
    let told_once = json!({"jsonrpc": "2.0", "error": count_missing, "id": 1});
    assert_eq!(second_error, (200, told_once));
    assert_eq!(nobody_waits, (204, Value::Null));
}

/// A body that is no call.
#[test]
fn breaking_each_body_that_is_no_call_says_why() {
    let daemon = Daemon::start("http-bodies");
    let failure = |code: i64, message: &str| json!({"result": null, "error": {"code": code, "message": message}, "id": null});
    let without_id = |code: i64, message: &str| json!({"result": null, "error": {"code": code, "message": message}});

    for (body, status, answer) in [
        ("", 500, failure(-32_700, "Parse error")),
        ("{", 500, failure(-32_700, "Parse error")),
        ("5", 500, failure(-32_700, "Top-level object parse error")),
        ("{}", 400, without_id(-32_600, "Missing method")),
        (
            r#"{"method": "getblockcount", "params": 5}"#,
            400,
            without_id(-32_600, "Params must be an array or object"),
        ),
        (
            r#"{"method": "getblockhash", "params": {"height": 0, "height": 1}}"#,
            500,
            without_id(-8, "Parameter height specified multiple times"),
        ),
    ] {
        assert_eq!(call_at(&daemon, "/", body), (status, answer), "{body}");
    }
}

/// Several calls at once: each has its answer, in order, a wrong one too; those nobody waits for
/// have none.
#[test]
fn derived_a_batch_is_answered_call_by_call() {
    let daemon = Daemon::start("http-batches");
    let quiet = r#"{"jsonrpc": "2.0", "method": "getblockcount"}"#;
    let batch = format!(
        r#"[{{"id": 1, "method": "getblockcount"}}, {quiet}, 7, {{"id": 2, "method": "count"}}, {{"params": []}}]"#
    );

    let (status, answers) = call_at(&daemon, "/", &batch);

    assert_eq!(status, 200);
    let invalid = json!({"code": -32_600, "message": "Invalid Request object"});
    let missing = json!({"code": -32_601, "message": "Method not found"});
    let nameless = json!({"code": -32_600, "message": "Missing method"});
    assert_eq!(
        answers,
        json!([
            {"result": 0, "error": null, "id": 1},
            {"result": null, "error": invalid, "id": null},
            {"result": null, "error": missing, "id": 2},
            {"result": null, "error": nameless}
        ])
    );
    assert_eq!(call_at(&daemon, "/", "[]"), (200, json!([])));
    let nobody_waits = call_at(&daemon, "/", &format!("[{quiet}, {quiet}]"));
    assert_eq!(nobody_waits, (204, Value::Null));
}

/// One connection serves several calls, those sent before the first answer too, until one asks
/// for its end.
#[test]
fn neutral_one_connection_serves_several_calls() {
    let daemon = Daemon::start("http-kept");
    let body = r#"{"method": "uptime"}"#;
    let known = authorization(&daemon);
    let kept = format!(
        "POST / HTTP/1.1\r\n{known}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let last = request("POST", "/", &known, body);

    let answer = say(&daemon, &[kept.as_bytes(), kept.as_bytes(), &last].concat());

    let whole = format!("{}\r\n\r\n{}", answer.headers, answer.body);
    assert_eq!(whole.matches("HTTP/1.1 200 OK").count(), 3);
    assert_eq!(whole.matches("Connection: close").count(), 1);
}

/// Two hundred clients who never end their first line, more than the node serves at once: whoever has the password is answered,
/// and the one who gave it before keeps his connection.
#[test]
fn breaking_requests_that_never_end_keep_nobody_out() {
    const STRANGERS: usize = 200;
    let daemon = Daemon::start("http-unfinished");
    let body = r#"{"method": "getblockcount"}"#;
    let kept_call = format!(
        "POST / HTTP/1.1\r\n{}Content-Length: {}\r\n\r\n{body}",
        authorization(&daemon),
        body.len()
    );
    let mut kept = TcpStream::connect(daemon.rpc_address).unwrap();
    kept.set_read_timeout(Some(ANSWER_PATIENCE)).unwrap();
    let mut ask_again = || {
        kept.write_all(kept_call.as_bytes()).unwrap();
        let mut answer = [0; 15];
        kept.read_exact(&mut answer).unwrap();
        String::from_utf8(answer.to_vec()).unwrap()
    };
    assert_eq!(ask_again(), "HTTP/1.1 200 OK");

    let strangers: Vec<TcpStream> = (0..STRANGERS)
        .map(|_| {
            let mut stranger = TcpStream::connect(daemon.rpc_address).unwrap();
            stranger.write_all(b"POST / HT").unwrap();
            stranger
        })
        .collect();

    for _ in 0..5 {
        assert_eq!(call_at(&daemon, "/", body).0, 200);
    }
    kept.write_all(kept_call.as_bytes()).unwrap();
    kept.shutdown(std::net::Shutdown::Write).unwrap();
    let mut rest = String::new();
    kept.read_to_string(&mut rest).unwrap();
    assert_eq!(rest.matches("HTTP/1.1 200 OK").count(), 1, "{rest}");
    drop(strangers);
}

/// Two wallets: each is reached by its own address, whatever its name holds; without it, the node
/// asks which one.
#[test]
fn inverse_each_wallet_is_reached_by_its_own_address() {
    let mut daemon = Daemon::start("http-wallets");
    daemon.expect("createwallet", &json!(["savings"]));
    daemon.expect("createwallet", &json!(["petite caisse"]));
    let ask = r#"{"id": 1, "method": "getwalletinfo"}"#;

    let (_, first) = call_at(&daemon, "/wallet/savings", ask);
    let (_, second) = call_at(&daemon, "/wallet/petite%20caisse", ask);
    let (missing_status, missing) = call_at(&daemon, "/wallet/other", ask);
    let (_, which) = call_at(&daemon, "/", ask);

    assert_eq!(first["result"]["walletname"], "savings");
    assert_eq!(second["result"]["walletname"], "petite caisse");
    assert_eq!(missing_status, 500);
    assert_eq!(missing["error"]["code"], -18);
    assert_eq!(which["error"]["code"], -19);
    let unload_other = r#"{"id": 1, "method": "unloadwallet", "params": ["savings"]}"#;
    let (_, refused) = call_at(&daemon, "/wallet/petite%20caisse", unload_other);
    let two_names =
        "The RPC endpoint wallet and the wallet name parameter specify different wallets";
    assert_eq!(refused["error"]["message"], two_names);
    let unload_itself = r#"{"id": 1, "method": "unloadwallet"}"#;
    let (_, unloaded) = call_at(&daemon, "/wallet/petite%20caisse", unload_itself);
    assert_eq!(unloaded["result"], json!({}));
    assert_eq!(daemon.expect("listwallets", &json!([])), json!(["savings"]));
}
