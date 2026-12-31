//! The REST addresses of a real daemon: each gives what the command of the same thing gives, in the three formats,
//! and refuses what it cannot answer in words.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::fmt::Write as _;
use std::io::{Read, Write as _};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use daemon::Daemon;
use serde_json::{Value, json};

/// How long the indexes may take to reach the tip.
const INDEX_PATIENCE: Duration = Duration::from_secs(60);
/// The coinbase of block 1 can be spent once this many blocks are there.
const MATURE_HEIGHT: u32 = 101;
const NO_SUCH_HASH: &str = "00000000000000000000000000000000000000000000000000000000000000aa";

/// An answer of the REST interface.
struct Answer {
    status: u16,
    content_type: String,
    body: Vec<u8>,
}

impl Answer {
    fn text(&self) -> String {
        String::from_utf8(self.body.clone()).unwrap()
    }

    fn json(&self) -> Value {
        assert_eq!(self.content_type, "application/json", "{}", self.text());
        rpc_client::with_plain_numbers(serde_json::from_slice(&self.body).unwrap())
    }
}

/// A daemon with every index, a wallet, and one payment that waits.
struct RestNode {
    daemon: Daemon,
    waiting_txid: String,
}

/// An index that never reached a tip is not waited for by the commands that read it.
fn wait_for_the_indexes(daemon: &mut Daemon) {
    let started = Instant::now();
    loop {
        let indexes = daemon.expect("getindexinfo", &json!([]));
        let mut each = indexes.as_object().unwrap().values();
        if each.all(|index| index["synced"] == true && index["best_block_height"] == MATURE_HEIGHT)
        {
            return;
        }
        assert!(started.elapsed() < INDEX_PATIENCE, "{indexes}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

impl RestNode {
    fn start(name: &str) -> RestNode {
        let indexes = [
            "-connect=0",
            "-rest=1",
            "-txindex=1",
            "-blockfilterindex=1",
            "-fallbackfee=0.0001",
        ];
        let mut daemon = Daemon::start_with(name, &indexes);
        daemon.expect("createwallet", &json!(["savings"]));
        let address = daemon.expect("getnewaddress", &json!([]));
        daemon.expect("generatetoaddress", &json!([MATURE_HEIGHT, address]));
        let waiting = daemon.expect("sendtoaddress", &json!([address, 1.5]));
        wait_for_the_indexes(&mut daemon);
        RestNode {
            daemon,
            waiting_txid: waiting.as_str().unwrap().to_owned(),
        }
    }

    fn rpc(&mut self, method: &str, params: &Value) -> Value {
        self.daemon.expect(method, params)
    }

    fn hash_at(&mut self, height: u32) -> String {
        let hash = self.rpc("getblockhash", &json!([height]));
        hash.as_str().unwrap().to_owned()
    }

    fn get(&self, target: &str) -> Answer {
        self.ask(target, &[])
    }

    fn ask(&self, target: &str, body: &[u8]) -> Answer {
        let mut stream = TcpStream::connect(self.daemon.rpc_address).unwrap();
        let method = if body.is_empty() { "GET" } else { "POST" };
        let size_bytes = body.len();
        write!(
            stream,
            "{method} {target} HTTP/1.1\r\nHost: node\r\nConnection: close\r\nContent-Length: {size_bytes}\r\n\r\n"
        )
        .unwrap();
        stream.write_all(body).unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).unwrap();
        let end = received.windows(4).position(|four| four == b"\r\n\r\n");
        let (head_bytes, body_received) = received.split_at(end.unwrap() + 4);
        let head = String::from_utf8(head_bytes.to_vec()).unwrap();
        let content_type = head
            .lines()
            .find_map(|line| line.strip_prefix("Content-Type: "));
        Answer {
            status: head[9..12].parse().unwrap(),
            content_type: content_type.unwrap_or_default().to_owned(),
            body: body_received.to_vec(),
        }
    }

    /// The same thing in bytes, in hexadecimal and as the text given: all say `expected_hex`.
    fn assert_bytes_and_hex(&self, address: &str, expected_hex: &str) {
        let hex = self.get(&format!("{address}.hex"));
        assert_eq!((hex.status, hex.content_type.as_str()), (200, "text/plain"));
        assert_eq!(hex.text(), format!("{expected_hex}\n"), "{address}");
        let bytes = self.get(&format!("{address}.bin"));
        assert_eq!(bytes.content_type, "application/octet-stream");
        assert_eq!(hex_of(&bytes.body), expected_hex, "{address}");
    }

    fn assert_refused(&self, target: &str, status: u16, reason: &str) {
        let answer = self.get(target);
        assert_eq!(
            (answer.status, answer.text()),
            (status, format!("{reason}\r\n")),
            "{target}"
        );
    }
}

fn hex_of(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

/// The bytes of a hash as explorers show it, in the order they have on the wire.
fn wire_hex_of(shown_hash: &str) -> String {
    let bytes: Vec<&str> = (0..32)
        .rev()
        .map(|i| &shown_hash[2 * i..2 * i + 2])
        .collect();
    bytes.concat()
}

fn bytes_of(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[test]
fn passing_a_block_and_the_chain_are_those_of_the_commands() {
    let mut node = RestNode::start("rest-blocks");
    let hash = node.hash_at(MATURE_HEIGHT);
    let raw_block = node.rpc("getblock", &json!([hash, 0]));
    node.assert_bytes_and_hex(&format!("/rest/block/{hash}"), raw_block.as_str().unwrap());
    let whole = node.get(&format!("/rest/block/{hash}.json")).json();
    assert_eq!(whole, node.rpc("getblock", &json!([hash, 3])));
    let short = node
        .get(&format!("/rest/block/notxdetails/{hash}.json"))
        .json();
    assert_eq!(short, node.rpc("getblock", &json!([hash, 1])));
    let chain = node.get("/rest/chaininfo.json").json();
    assert_eq!(chain, node.rpc("getblockchaininfo", &json!([])));
    let shown = node.get(&format!("/rest/blockhashbyheight/{MATURE_HEIGHT}.hex"));
    assert_eq!(shown.text(), format!("{hash}\n"));
    let wire = node.get(&format!("/rest/blockhashbyheight/{MATURE_HEIGHT}.bin"));
    assert_eq!(hex_of(&wire.body), wire_hex_of(&hash));
}

#[test]
fn passing_headers_come_one_after_the_other_up_to_the_count() {
    let mut node = RestNode::start("rest-headers");
    let headers: Vec<(String, Value)> = (90..=95)
        .map(|height| {
            let hash = node.hash_at(height);
            let header = node.rpc("getblockheader", &json!([hash]));
            (hash, header)
        })
        .collect();
    let first = headers[0].0.clone();
    let shown_headers = |count: usize| -> Value {
        headers[..count]
            .iter()
            .map(|(_, header)| header.clone())
            .collect()
    };
    for (target, count) in [
        (format!("/rest/headers/{first}.json"), 5),
        (format!("/rest/headers/{first}.json?count=6"), 6),
        (format!("/rest/headers/2/{first}.json"), 2),
    ] {
        assert_eq!(node.get(&target).json(), shown_headers(count), "{target}");
    }
    let mut two_headers = String::new();
    for (hash, _) in &headers[..2] {
        let raw = node.rpc("getblockheader", &json!([hash, false]));
        two_headers.push_str(raw.as_str().unwrap());
    }
    node.assert_bytes_and_hex(&format!("/rest/headers/2/{first}"), &two_headers);
    let tip = node.hash_at(MATURE_HEIGHT);
    let from_the_tip = node.get(&format!("/rest/headers/{tip}.json")).json();
    assert_eq!(
        from_the_tip.as_array().unwrap().len(),
        1,
        "nothing after it"
    );
}

/// One that waits has no block; once mined, it names its block.
#[test]
fn inverse_a_transaction_is_found_waiting_then_in_its_block() {
    let mut node = RestNode::start("rest-transactions");
    let txid = node.waiting_txid.clone();
    let raw = node.rpc("getrawtransaction", &json!([txid]));
    node.assert_bytes_and_hex(&format!("/rest/tx/{txid}"), raw.as_str().unwrap());
    let waiting = node.get(&format!("/rest/tx/{txid}.json")).json();
    assert_eq!((&waiting["hex"], waiting.get("blockhash")), (&raw, None));

    let info = node.get("/rest/mempool/info.json").json();
    assert_eq!(info, node.rpc("getmempoolinfo", &json!([])));
    for (query, params) in [
        ("", json!([true])),
        ("?verbose=true", json!([true])),
        ("?verbose=false", json!([false])),
        ("?verbose=false&mempool_sequence=true", json!([false, true])),
    ] {
        let contents = node.get(&format!("/rest/mempool/contents.json{query}"));
        assert_eq!(
            contents.json(),
            node.rpc("getrawmempool", &params),
            "{query}"
        );
    }

    let address = node.rpc("getnewaddress", &json!([]));
    let mined = node.rpc("generatetoaddress", &json!([1, address]));
    let confirmed = node.get(&format!("/rest/tx/{txid}.json")).json();
    assert_eq!(
        (&confirmed["hex"], &confirmed["blockhash"]),
        (&raw, &mined[0])
    );
    let empty = node.get("/rest/mempool/contents.json").json();
    assert_eq!(empty, json!({}));
}

/// A coin spent by a payment that waits is still in the chain, and no longer once the payments that wait count.
#[test]
fn passing_coins_are_looked_up_in_the_chain_and_among_what_waits() {
    let mut node = RestNode::start("rest-coins");
    let txid = node.waiting_txid.clone();
    let payment = node.rpc("getrawtransaction", &json!([txid, true]));
    let spent = format!(
        "{}-{}",
        payment["vin"][0]["txid"].as_str().unwrap(),
        payment["vin"][0]["vout"]
    );
    let created = format!("{txid}-0");
    let coins = |path: &str| node.get(&format!("/rest/getutxos{path}.json")).json();
    let in_the_chain = coins(&format!("/{spent}/{created}"));
    assert_eq!(in_the_chain["bitmap"], "10");
    assert_eq!(in_the_chain["chainHeight"], MATURE_HEIGHT);
    assert_eq!(in_the_chain["utxos"][0]["height"], 1);
    assert_eq!(in_the_chain["utxos"][0]["value"], 50.0);
    let with_what_waits = coins(&format!("/checkmempool/{spent}/{created}"));
    assert_eq!(with_what_waits["bitmap"], "01");
    let coin = &with_what_waits["utxos"][0];
    assert_eq!(coin["height"], 0x7fff_ffff, "no block has it yet");
    assert_eq!(coin["scriptPubKey"], payment["vout"][0]["scriptPubKey"]);
    assert_eq!(coin["value"], payment["vout"][0]["value"]);
}

/// BIP64 puts the first coin asked in the lowest bit: read from the other end, a coin that is spent is said to be there.
#[test]
fn derived_the_first_coin_asked_is_the_lowest_bit_of_the_answer() {
    let node = RestNode::start("rest-coins-bits");
    let created = format!("{}-0", node.waiting_txid);
    let absent = format!("{NO_SUCH_HASH}-0");
    let bits_of = |coins: &[&str]| {
        let asked = format!("/{}", coins.join("/"));
        let answer = node.get(&format!("/rest/getutxos/checkmempool{asked}.bin"));
        assert_eq!(answer.status, 200, "{}", answer.text());
        // The height of the tip and its hash come first, then how many bytes of bits.
        answer.body[36..38].to_vec()
    };

    assert_eq!(bits_of(&[&created, &absent, &absent]), [1, 0b001]);
    assert_eq!(bits_of(&[&absent, &created, &absent]), [1, 0b010]);
    assert_eq!(bits_of(&[&absent, &absent, &created]), [1, 0b100]);
}

/// The same question asked in bytes: how many coins, then each. Nodes read the size of the body where BIP64 puts
/// the choice of counting what waits, which therefore always counts.
#[test]
fn inverse_coins_asked_in_bytes_are_those_asked_by_the_address() {
    let node = RestNode::start("rest-coins-in-bytes");
    let created = node.waiting_txid.clone();
    let question = [
        &[1][..],
        &bytes_of(&wire_hex_of(&created)),
        &0_u32.to_le_bytes(),
    ]
    .concat();
    let by_the_address = format!("/rest/getutxos/checkmempool/{created}-0");
    let expected = node.get(&format!("{by_the_address}.bin"));
    assert_eq!(expected.status, 200);
    assert_eq!(
        node.ask("/rest/getutxos.bin", &question).body,
        expected.body
    );
    let in_text = node.ask("/rest/getutxos.hex", hex_of(&question).as_bytes());
    assert_eq!(in_text.text(), format!("{}\n", hex_of(&expected.body)));

    let both = node.ask(&format!("{by_the_address}.bin"), &question);
    let refusal = "Combination of URI scheme inputs and raw post data is not allowed\r\n";
    assert_eq!((both.status, both.text().as_str()), (400, refusal));
    let cut_short = node.ask("/rest/getutxos.bin", &question[..20]);
    assert_eq!(
        (cut_short.status, cut_short.text().as_str()),
        (400, "Parse error\r\n")
    );
}

#[test]
fn passing_the_filters_of_blocks_are_those_of_the_command() {
    let mut node = RestNode::start("rest-filters");
    let hash = node.hash_at(MATURE_HEIGHT - 1);
    let filter = node.rpc("getblockfilter", &json!([hash]));
    let shown = node
        .get(&format!("/rest/blockfilter/basic/{hash}.json"))
        .json();
    assert_eq!(shown, json!({ "filter": filter["filter"] }));
    let filter_hex = filter["filter"].as_str().unwrap();
    let size_byte = u8::try_from(filter_hex.len() / 2).unwrap();
    let serialized = format!("00{}{size_byte:02x}{filter_hex}", wire_hex_of(&hash));
    node.assert_bytes_and_hex(&format!("/rest/blockfilter/basic/{hash}"), &serialized);

    let tip = node.hash_at(MATURE_HEIGHT);
    let tip_filter = node.rpc("getblockfilter", &json!([tip]));
    let both = json!([filter["header"], tip_filter["header"]]);
    for target in [
        format!("/rest/blockfilterheaders/basic/{hash}.json"),
        format!("/rest/blockfilterheaders/basic/{hash}.json?count=2"),
        format!("/rest/blockfilterheaders/basic/2/{hash}.json"),
    ] {
        assert_eq!(node.get(&target).json(), both, "{target}");
    }
    let wire = [&both[0], &both[1]].map(|header| wire_hex_of(header.as_str().unwrap()));
    let address = format!("/rest/blockfilterheaders/basic/2/{hash}");
    node.assert_bytes_and_hex(&address, &wire.concat());
}

#[test]
fn breaking_what_does_not_exist_is_not_found() {
    let mut node = RestNode::start("rest-not-found");
    let hash = node.hash_at(1);
    let no_such_hash = format!("{NO_SUCH_HASH} not found");
    for address in ["tx", "block"] {
        let target = format!("/rest/{address}/{NO_SUCH_HASH}.json");
        node.assert_refused(&target, 404, &no_such_hash);
    }
    let formats = "output format not found (available: .bin, .hex, .json)";
    for target in [
        format!("/rest/tx/{}", node.waiting_txid),
        format!("/rest/block/{hash}"),
        format!("/rest/headers/{hash}"),
        "/rest/blockhashbyheight/1".to_owned(),
    ] {
        node.assert_refused(&target, 404, formats);
    }
    for target in ["/rest/chaininfo.hex", "/rest/mempool/info.hex"] {
        node.assert_refused(target, 404, "output format not found (available: json)");
    }
    assert_eq!(node.get("/rest/nothing.json").status, 404);
    let nowhere = node.get(&format!("/rest/headers/{NO_SUCH_HASH}.json"));
    assert_eq!(
        nowhere.json(),
        json!([]),
        "nothing follows an unknown block"
    );
}

/// An ending that is no format stays in the name, which is then no hash and no height.
#[test]
fn breaking_an_address_badly_written_is_refused_with_what_was_read() {
    let mut node = RestNode::start("rest-badly-written");
    let hash = node.hash_at(1);
    for (target, reason) in [
        (
            "/rest/block/7.json".to_owned(),
            "Invalid hash: 7".to_owned(),
        ),
        (
            "/rest/headers/7.json".to_owned(),
            "Invalid hash: 7".to_owned(),
        ),
        (
            format!("/rest/block/{hash}.txt"),
            format!("Invalid hash: {hash}.txt"),
        ),
        (
            "/rest/blockhashbyheight/one.json".to_owned(),
            "Invalid height: one".to_owned(),
        ),
        (
            "/rest/blockhashbyheight/1.txt".to_owned(),
            "Invalid height: 1.txt".to_owned(),
        ),
    ] {
        node.assert_refused(&target, 400, &reason);
    }
    for count in ["0", "2001", "many"] {
        let refusal =
            format!("Header count is invalid or out of acceptable range (1-2000): {count}");
        for list in ["headers", "blockfilterheaders/basic"] {
            let target = format!("/rest/{list}/{hash}.json?count={count}");
            node.assert_refused(&target, 400, &refusal);
        }
    }
}

#[test]
fn breaking_questions_about_coins_and_what_waits_are_refused_with_the_reason() {
    let node = RestNode::start("rest-coins-refusals");
    let coin = format!("{NO_SUCH_HASH}-0");
    let empty = "Error: empty request";
    let one_too_many = vec![coin.as_str(); 16].join("/");
    let must_be = "query parameter must be either \"true\" or \"false\".";
    let no_sequence =
        "Verbose results cannot contain mempool sequence values. (hint: set \"verbose=false\")";
    for (target, reason) in [
        ("/rest/getutxos.json".to_owned(), empty.to_owned()),
        (
            "/rest/getutxos/checkmempool.json".to_owned(),
            empty.to_owned(),
        ),
        (
            format!("/rest/getutxos/{NO_SUCH_HASH}.json"),
            "Parse error".to_owned(),
        ),
        (
            format!("/rest/getutxos/{coin}-1.json"),
            "Parse error".to_owned(),
        ),
        (
            format!("/rest/getutxos/{NO_SUCH_HASH}-+1.json"),
            "Parse error".to_owned(),
        ),
        (
            format!("/rest/getutxos/{one_too_many}.json"),
            "Error: max outpoints exceeded (max: 15, tried: 16)".to_owned(),
        ),
        (
            "/rest/mempool/contents.json?verbose=yes".to_owned(),
            format!("The \"verbose\" {must_be}"),
        ),
        (
            "/rest/mempool/contents.json?mempool_sequence=yes".to_owned(),
            format!("The \"mempool_sequence\" {must_be}"),
        ),
        (
            "/rest/mempool/contents.json?mempool_sequence=true".to_owned(),
            no_sequence.to_owned(),
        ),
        (
            "/rest/mempool/fees.json".to_owned(),
            "Invalid URI format. Expected /rest/mempool/<info|contents>.json".to_owned(),
        ),
    ] {
        node.assert_refused(&target, 400, &reason);
    }
    let nothing = node.get(&format!("/rest/getutxos/{coin}.json")).json();
    assert_eq!(
        (&nothing["bitmap"], &nothing["utxos"]),
        (&json!("0"), &json!([]))
    );
}

/// Closed until it is asked for, and without the index a filter is refused.
#[test]
fn neutral_nothing_is_served_that_was_not_asked_for() {
    let closed = Daemon::start("rest-closed");
    let node = RestNode {
        daemon: closed,
        waiting_txid: String::new(),
    };
    assert_eq!(node.get("/rest/chaininfo.json").status, 404);
    let without_index = RestNode {
        daemon: Daemon::start_with("rest-no-index", &["-connect=0", "-rest=1"]),
        waiting_txid: String::new(),
    };
    let target = format!("/rest/blockfilter/basic/{NO_SUCH_HASH}.json");
    without_index.assert_refused(&target, 400, "Index is not enabled for filtertype basic");
    let unknown = format!("/rest/blockfilter/large/{NO_SUCH_HASH}.json");
    without_index.assert_refused(&unknown, 400, "Unknown filtertype large");
}
