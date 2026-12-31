//! A PSBT made to keep a node busy: the commands that would look into it say why they do not, and the node answers the next call.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use bitcoin2050::tools::cli::connection::encode_base64;
use bitcoin2050::wallet::hashes::sha256;
use daemon::Daemon;
use serde_json::{Value, json};

const INVALID_PARAMETER: i64 = -8;
const TOO_MUCH_WORK: &str = "The PSBT asks for more work than any payment does: its scripts have too many ways to be satisfied, or its aggregate keys too many participants";
/// A key on the curve.
const OUTPUT_KEY: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];
const UNSIGNED_TRANSACTION: u8 = 0x00;
const WITNESS_UTXO: u8 = 0x01;
const TAPROOT_LEAF_SCRIPT: u8 = 0x15;
const LEAF_VERSION: u8 = 0xc0;

fn write_length(out: &mut Vec<u8>, length: usize) {
    if let Ok(short) = u8::try_from(length)
        && short < 0xfd
    {
        out.push(short);
    } else {
        out.push(0xfd);
        out.extend_from_slice(&u16::try_from(length).unwrap().to_le_bytes());
    }
}

fn write_record(out: &mut Vec<u8>, kind: u8, key: &[u8], value: &[u8]) {
    write_length(out, key.len() + 1);
    out.push(kind);
    out.extend_from_slice(key);
    write_length(out, value.len());
    out.extend_from_slice(value);
}

/// `thresh(threshold, l:1, s:l:1, …)`: a thousand children that take a 0 or a 1 each, for a threshold of two bytes.
fn widest_leaf(threshold: u8) -> Vec<u8> {
    const CHOICE: [u8; 5] = [0x63, 0x00, 0x67, 0x51, 0x68];
    const SWAP: u8 = 0x7c;
    const ADD: u8 = 0x93;
    const EQUAL: u8 = 0x87;
    let mut leaf = CHOICE.to_vec();
    for _ in 1..1_000 {
        leaf.push(SWAP);
        leaf.extend_from_slice(&CHOICE);
        leaf.push(ADD);
    }
    leaf.extend_from_slice(&[2, threshold, 1, EQUAL]);
    leaf
}

/// A PSBT that spends one taproot coin with any of `leaf_count` leaves.
fn psbt_of_leaves(leaf_count: u8) -> String {
    let mut transaction = vec![2, 0, 0, 0, 1];
    transaction.extend_from_slice(&[7; 32]);
    transaction.extend_from_slice(&[0, 0, 0, 0, 0, 0xfd, 0xff, 0xff, 0xff, 1]);
    transaction.extend_from_slice(&90_000_u64.to_le_bytes());
    transaction.extend_from_slice(&[1, 0x51, 0, 0, 0, 0]);
    let mut coin = 100_000_u64.to_le_bytes().to_vec();
    coin.extend_from_slice(&[34, 0x51, 32]);
    coin.extend_from_slice(&OUTPUT_KEY);

    let mut psbt = b"psbt\xff".to_vec();
    write_record(&mut psbt, UNSIGNED_TRANSACTION, &[], &transaction);
    psbt.push(0);
    write_record(&mut psbt, WITNESS_UTXO, &[], &coin);
    for number in 0..leaf_count {
        let leaf = widest_leaf(number);
        let control_block = [&[LEAF_VERSION][..], &OUTPUT_KEY, &sha256(&leaf)].concat();
        let value = [&leaf[..], &[LEAF_VERSION]].concat();
        write_record(&mut psbt, TAPROOT_LEAF_SCRIPT, &control_block, &value);
    }
    psbt.extend_from_slice(&[0, 0]);
    String::from_utf8(encode_base64(&psbt)).unwrap()
}

#[test]
fn breaking_a_psbt_of_too_much_work_is_refused_with_its_reason() {
    let mut daemon = Daemon::start("psbt-of-a-stranger");
    daemon.expect("createwallet", &json!(["own"]));
    let psbt = psbt_of_leaves(u8::MAX);

    for (method, params) in [
        ("finalizepsbt", json!([psbt])),
        ("walletprocesspsbt", json!([psbt])),
        ("descriptorprocesspsbt", json!([psbt, []])),
    ] {
        daemon.assert_refused(method, &params, INVALID_PARAMETER, TOO_MUCH_WORK);
    }
    let analysis = daemon.expect("analyzepsbt", &json!([psbt]));
    assert_eq!(
        analysis["error"],
        "PSBT is not valid. Its inputs ask for more work than any payment does"
    );
}

/// What only reads the PSBT answers as before, and so does everything for one with a few of the same leaves.
#[test]
fn neutral_the_same_psbt_is_shown_and_a_smaller_one_is_looked_into() {
    let mut daemon = Daemon::start("psbt-of-few-leaves");
    let largest = psbt_of_leaves(u8::MAX);

    let shown = daemon.expect("decodepsbt", &json!([largest]));
    let leaves = &shown["inputs"][0]["taproot_scripts"];
    assert_eq!(leaves.as_array().map(Vec::len), Some(255));
    let combined = daemon.expect("combinepsbt", &json!([[largest, largest]]));
    assert_eq!(combined, Value::from(largest));

    let few = psbt_of_leaves(10);
    let finalized = daemon.expect("finalizepsbt", &json!([few]));
    assert_eq!(finalized, json!({"psbt": few, "complete": false}));
}
