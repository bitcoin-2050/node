//! The addresses, the private keys and the Bech32 strings that nodes check themselves against (`tests/data/reference`): every row
//! is played, and counted.

use crate::tables::{bytes, rows, table, text};
use bitcoin2050::chain::ChainName;
use bitcoin2050::rpc::addresses::{decode_destination, encode_destination};
use bitcoin2050::rpc::bech32_errors::locate_errors;
use bitcoin2050::wallet::keys::PrivateKey;
use bitcoin2050_primitives::address::Destination;
use serde_json::Value;

const VALID_TEXT_COUNT: usize = 70;
const VALID_PRIVATE_KEY_COUNT: usize = 16;
const INVALID_TEXT_COUNT: usize = 70;
const INVALID_BECH32_COUNT: usize = 33;
/// Rows whose bytes are no UTF-8: no text of a command can hold them.
const INVALID_BECH32_NOT_UTF8_COUNT: usize = 3;

const EVERY_CHAIN: [ChainName; 4] = [
    ChainName::Mainnet,
    ChainName::Testnet4,
    ChainName::Signet,
    ChainName::Regtest,
];

fn chain_of(row: &Value) -> ChainName {
    match text(&row[2]["chain"]) {
        "main" => ChainName::Mainnet,
        "testnet4" => ChainName::Testnet4,
        "signet" => ChainName::Signet,
        "regtest" => ChainName::Regtest,
        other => panic!("a chain without its name: {other}"),
    }
}

fn is_private_key(row: &Value) -> bool {
    row[2]["isPrivkey"].as_bool().unwrap()
}

#[test]
fn inverse_every_known_private_key_is_read_from_its_text_and_written_back() {
    let known = table(include_str!("../data/reference/key_io_valid.json"));
    let mut played = 0;
    for row in rows(&known, VALID_TEXT_COUNT) {
        if !is_private_key(row) {
            continue;
        }
        let is_compressed = row[2]["isCompressed"].as_bool().unwrap();
        let secret: [u8; 32] = bytes(&row[1]).try_into().unwrap();
        let expected = PrivateKey::from_bytes(&secret, is_compressed).unwrap();
        let read = PrivateKey::from_wif(text(&row[0]), chain_of(row));
        assert_eq!(read.as_ref(), Some(&expected), "{row}");
        assert_eq!(expected.to_wif(chain_of(row)), text(&row[0]));
        assert!(decode_destination(text(&row[0]), chain_of(row)).is_err());
        played += 1;
    }
    assert_eq!(played, VALID_PRIVATE_KEY_COUNT);
}

#[test]
fn inverse_every_known_address_gives_its_script_and_is_the_key_of_nobody() {
    let known = table(include_str!("../data/reference/key_io_valid.json"));
    let mut played = 0;
    for row in rows(&known, VALID_TEXT_COUNT) {
        if is_private_key(row) {
            continue;
        }
        let address = text(&row[0]);
        let destination = decode_destination(address, chain_of(row)).unwrap();
        assert_eq!(destination.script_pubkey(), bytes(&row[1]), "{row}");
        let of_script = Destination::of_script(&bytes(&row[1])).unwrap();
        assert_eq!(encode_destination(&of_script, chain_of(row)), address);
        assert_eq!(PrivateKey::from_wif(address, chain_of(row)), None);
        played += 1;
    }
    assert_eq!(played, VALID_TEXT_COUNT - VALID_PRIVATE_KEY_COUNT);
}

#[test]
fn breaking_every_known_wrong_text_is_neither_an_address_nor_a_private_key_of_any_chain() {
    let wrong = table(include_str!("../data/reference/key_io_invalid.json"));
    for row in rows(&wrong, INVALID_TEXT_COUNT) {
        for chain in EVERY_CHAIN {
            let refused = text(&row[0]);
            let message = decode_destination(refused, chain).unwrap_err().message;
            assert!(!message.is_empty(), "{refused}");
            assert_eq!(PrivateKey::from_wif(refused, chain), None, "{refused}");
        }
    }
}

#[test]
fn breaking_every_known_wrong_bech32_string_is_told_with_the_place_of_its_errors() {
    let vectors = table(include_str!("../data/reference/bech32.json"));
    let mut not_utf8_count = 0;
    for row in rows(&vectors["invalid"], INVALID_BECH32_COUNT) {
        let Some(refused) = row["text"].as_str() else {
            let is_utf8 = str::from_utf8(&bytes(&row["text"]["bytes"])).is_ok();
            assert!(!is_utf8);
            not_utf8_count += 1;
            continue;
        };
        let mut positions = Vec::new();
        for position in row["positions"].as_array().unwrap() {
            positions.push(usize::try_from(position.as_u64().unwrap()).unwrap());
        }
        let expected = (text(&row["message"]).to_owned(), positions);
        assert_eq!(locate_errors(refused), expected, "{refused}");
    }
    assert_eq!(not_utf8_count, INVALID_BECH32_NOT_UTF8_COUNT);
}

#[test]
fn neutral_nothing_is_wrong_in_the_known_bech32_strings() {
    let vectors = table(include_str!("../data/reference/bech32.json"));
    for encoding in ["valid_bech32", "valid_bech32m"] {
        for string in vectors[encoding].as_array().unwrap() {
            assert_eq!(locate_errors(text(string)), (String::new(), Vec::new()));
        }
    }
}
