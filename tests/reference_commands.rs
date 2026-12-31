//! The files that the commands of a node are checked against (`tests/data/reference`), played by a real daemon: every case, and how
//! many there are.

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;
#[path = "reference/tables.rs"]
mod tables;

use bitcoin2050::rpc::script_display::descriptor_checksum;
use daemon::Daemon;
use serde_json::{Value, json};
use tables::{rows, table, text};

const SORTED_KEY_COUNT: usize = 4;
const SCRIPT_COUNT: usize = 10;
const INVALID_PSBT_COUNT: usize = 63;
const INVALID_PSBT_WITH_MESSAGE_COUNT: usize = 23;
const VALID_PSBT_COUNT: usize = 48;
const SIGNED_PSBT_COUNT: usize = 6;
const STATISTICS_BLOCK_COUNT: usize = 104;
const STATISTICS_COUNT: usize = 3;
/// The height of the first block whose statistics are known.
const FIRST_STATISTICS_HEIGHT: u64 = 101;

const TRANSACTION_VERSION: u32 = 2;

/// `RPC_DESERIALIZATION_ERROR`.
const DOES_NOT_DECODE: i64 = -22;
/// `RPC_INVALID_PARAMETER`.
const INVALID_PARAMETER: i64 = -8;

fn with_checksum(descriptor: &str) -> String {
    format!("{descriptor}#{}", descriptor_checksum(descriptor))
}

fn joined(keys: &Value) -> String {
    let mut texts = Vec::new();
    for key in keys.as_array().unwrap() {
        texts.push(text(key));
    }
    texts.join(",")
}

#[test]
fn neutral_the_order_of_the_keys_changes_no_address_of_sorted_ones() {
    let mut daemon = Daemon::start("reference-bip67");
    let vectors = table(include_str!("data/reference/rpc_bip67.json"));
    for row in rows(&vectors, SORTED_KEY_COUNT) {
        let unsorted = format!("sh(sortedmulti(2,{}))", joined(&row["keys"]));
        let sorted = format!("sh(multi(2,{}))", joined(&row["sorted_keys"]));
        for descriptor in [unsorted, sorted] {
            let addresses = daemon.expect("deriveaddresses", &json!([with_checksum(&descriptor)]));
            assert_eq!(addresses, json!([row["address"]]), "{descriptor}");
        }
    }
}

#[test]
fn passing_every_known_script_is_decoded_by_the_command() {
    let mut daemon = Daemon::start("reference-decodescript");
    let vectors = table(include_str!("data/reference/rpc_decodescript.json"));
    for row in rows(&vectors, SCRIPT_COUNT) {
        let decoded = daemon.expect("decodescript", &json!([row[0]]));
        assert_eq!(decoded, row[1], "{}", row[0]);
    }
}

fn psbts() -> Value {
    table(include_str!("data/reference/rpc_psbt.json"))
}

fn refusal_of(daemon: &mut Daemon, psbt: &Value) -> String {
    match daemon.call("decodepsbt", &json!([psbt])) {
        Err(rpc_client::RpcError::Remote { code, message }) => {
            assert_eq!(code, DOES_NOT_DECODE, "{message}: {psbt}");
            message
        }
        other => panic!("not refused: {other:?}: {psbt}"),
    }
}

#[test]
fn breaking_every_known_invalid_psbt_is_refused_with_its_message() {
    let mut daemon = Daemon::start("reference-psbt-invalid");
    let vectors = psbts();
    for psbt in rows(&vectors["invalid"], INVALID_PSBT_COUNT) {
        let message = refusal_of(&mut daemon, psbt);
        assert!(message.starts_with("TX decode failed"), "{message}: {psbt}");
    }
    let mut told_otherwise = Vec::new();
    for row in rows(
        &vectors["invalid_with_msg"],
        INVALID_PSBT_WITH_MESSAGE_COUNT,
    ) {
        let message = refusal_of(&mut daemon, &row[0]);
        let expected = format!("TX decode failed {}", text(&row[1]));
        if !message.contains(&expected) {
            told_otherwise.push((message, expected));
        }
    }
    assert_eq!(told_otherwise, []);
}

#[test]
fn passing_every_known_valid_psbt_is_decoded() {
    let mut daemon = Daemon::start("reference-psbt-valid");
    for psbt in rows(&psbts()["valid"], VALID_PSBT_COUNT) {
        let decoded = daemon.call("decodepsbt", &json!([psbt]));
        assert!(decoded.is_ok(), "{decoded:?}: {psbt}");
    }
}

/// Made, signed, combined, finished, then taken out: each part as its file says, to the last letter.
#[test]
fn passing_every_known_psbt_goes_from_hand_to_hand() {
    let mut daemon = Daemon::start("reference-psbt-roles");
    let vectors = psbts();
    for row in rows(&vectors["creator"], 1) {
        let request = json!([
            row["inputs"],
            row["outputs"],
            0,
            false,
            TRANSACTION_VERSION,
            row["version"]
        ]);
        assert_eq!(daemon.expect("createpsbt", &request), row["result"]);
    }
    for (position, row) in rows(&vectors["signer"], SIGNED_PSBT_COUNT)
        .iter()
        .enumerate()
    {
        let wallet = format!("signer-{position}");
        daemon.expect("createwallet", &json!([wallet]));
        for private_key in row["privkeys"].as_array().unwrap() {
            let descriptor = with_checksum(&format!("combo({})", text(private_key)));
            let request = json!([[{"desc": descriptor, "timestamp": "now"}]]);
            let imported = daemon.expect("importdescriptors", &request);
            assert_eq!(imported[0]["success"], true, "{imported}");
        }
        let signed = daemon.expect("walletprocesspsbt", &json!([row["psbt"], true, "ALL"]));
        assert_eq!(signed["psbt"], row["result"], "{position}");
        daemon.expect("unloadwallet", &json!([wallet]));
    }
    for row in rows(&vectors["combiner"], 1) {
        let combined = daemon.expect("combinepsbt", &json!([row["combine"]]));
        assert_eq!(combined, row["result"]);
    }
    for row in rows(&vectors["finalizer"], 1) {
        let finished = daemon.expect("finalizepsbt", &json!([row["finalize"], false]));
        assert_eq!(finished["psbt"], row["result"]);
    }
    for row in rows(&vectors["extractor"], 1) {
        let finished = daemon.expect("finalizepsbt", &json!([row["extract"], true]));
        assert_eq!(finished["hex"], row["result"]);
    }
    let message = "Parameter 'txs' cannot be empty";
    daemon.assert_refused("combinepsbt", &json!([[]]), INVALID_PARAMETER, message);
}

#[test]
fn passing_every_known_block_has_its_statistics() {
    let mut daemon = Daemon::start("reference-block-stats");
    let vectors = table(include_str!("data/reference/rpc_getblockstats.json"));
    daemon.expect("setmocktime", &json!([vectors["mocktime"]]));
    let blocks = rows(&vectors["blocks"], STATISTICS_BLOCK_COUNT);
    // The first is the one that every chain of tests starts with.
    let known = daemon.expect("submitblock", &json!([blocks[0]]));
    assert_eq!(known, "duplicate");
    for block in &blocks[1..] {
        assert_eq!(daemon.expect("submitblock", &json!([block])), Value::Null);
    }
    for (position, expected) in (0..).zip(rows(&vectors["stats"], STATISTICS_COUNT)) {
        let by_height = json!([FIRST_STATISTICS_HEIGHT + position]);
        assert_eq!(&daemon.expect("getblockstats", &by_height), expected);
        let by_hash = json!([expected["blockhash"]]);
        assert_eq!(&daemon.expect("getblockstats", &by_hash), expected);
        for (name, value) in expected.as_object().unwrap() {
            let one = json!([FIRST_STATISTICS_HEIGHT + position, [name]]);
            assert_eq!(daemon.expect("getblockstats", &one), json!({name: value}));
        }
    }
}
