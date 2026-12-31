//! The hashes that nodes check themselves against (`tests/data/reference`): every row is played, and counted.

use crate::tables::{bytes, number, rows, table, text};
use bitcoin2050::rolling_bloom::murmur_hash3;
use bitcoin2050::sha3::sha3_256;
use bitcoin2050::siphash::{SipHashKey, siphash_2_4, siphash_2_4_each};
use bitcoin2050::wallet::hashes::{hmac_sha512, sha512};
use serde_json::Value;

const SIPHASH_COUNT: usize = 146;
/// Those that hash one text of 32 bytes, as the identifiers are.
const SIPHASH_IDENTIFIER_COUNT: usize = 13;
const MURMUR_HASH3_COUNT: usize = 14;
const SHA512_COUNT: usize = 11;
const HMAC_SHA512_COUNT: usize = 9;
const SHA3_256_COUNT: usize = 55;

/// Rounds of the generator of the longest message, five bytes each.
const LONG_MESSAGE_ROUNDS: u32 = 200_000;

fn hashes() -> Value {
    table(include_str!("../data/reference/hashes.json"))
}

fn big_endian_number(value: &Value) -> u64 {
    u64::from_str_radix(text(value), 16).unwrap()
}

/// Every round adds its number, shifted by 0, 4, 8, 12 then 16 bits, a byte each.
fn long_message() -> Vec<u8> {
    let mut message = Vec::new();
    for round in 0..LONG_MESSAGE_ROUNDS {
        for shift in [0, 4, 8, 12, 16] {
            message.push((round >> shift).to_le_bytes()[0]);
        }
    }
    message
}

fn message_of(value: &Value) -> Vec<u8> {
    if let Some(message) = value.as_str() {
        return message.as_bytes().to_vec();
    }
    if let Some(repeated) = value["repeated"].as_str() {
        let count = usize::try_from(number(&value["count"])).unwrap();
        return repeated.repeat(count).into_bytes();
    }
    assert_eq!(value["made_by"], "long_test_string");
    long_message()
}

#[test]
fn passing_every_known_message_has_its_siphash_2_4() {
    let vectors = table(include_str!("../data/reference/siphash.json"));
    for row in rows(&vectors, SIPHASH_COUNT) {
        let key = SipHashKey {
            first_half: big_endian_number(&row["key"][0]),
            second_half: big_endian_number(&row["key"][1]),
        };
        let mut message = Vec::new();
        for part in row["input"].as_array().unwrap() {
            message.extend_from_slice(&bytes(part));
        }
        let expected = big_endian_number(&row["expected"]["siphash24"]);
        assert_eq!(siphash_2_4(key, &message), expected, "{row}");
    }
}

#[test]
fn passing_every_known_message_has_its_murmur_hash3() {
    let vectors = table(include_str!("../data/reference/murmur_hash3.json"));
    for row in rows(&vectors, MURMUR_HASH3_COUNT) {
        let seed = u32::try_from(number(&row["seed"])).unwrap();
        let hash = murmur_hash3(seed, &bytes(&row["message"]));
        assert_eq!(u64::from(hash), number(&row["hash"]), "{row}");
    }
}

#[test]
fn passing_every_known_message_has_its_sha512() {
    for row in rows(&hashes()["sha512"], SHA512_COUNT) {
        let digest = sha512(&message_of(&row["message"]));
        assert_eq!(digest.to_vec(), bytes(&row["digest"]));
    }
}

#[test]
fn passing_every_known_message_has_its_hmac_sha512() {
    for row in rows(&hashes()["hmac_sha512"], HMAC_SHA512_COUNT) {
        let code = hmac_sha512(&bytes(&row["key"]), &bytes(&row["message"]));
        assert_eq!(code.to_vec(), bytes(&row["code"]), "{row}");
    }
}

#[test]
fn passing_every_known_message_has_its_sha3_256() {
    for row in rows(&hashes()["sha3_256"], SHA3_256_COUNT) {
        let digest = sha3_256(&bytes(&row["message"]));
        assert_eq!(digest.to_vec(), bytes(&row["digest"]));
    }
}

#[test]
fn neutral_identifiers_hashed_several_at_a_time_have_the_same_siphash_2_4() {
    let vectors = table(include_str!("../data/reference/siphash.json"));
    let mut played = 0;
    for row in rows(&vectors, SIPHASH_COUNT) {
        let parts = row["input"].as_array().unwrap();
        let [part] = parts.as_slice() else {
            continue;
        };
        let Ok(identifier) = <[u8; 32]>::try_from(bytes(part)) else {
            continue;
        };
        let key = SipHashKey {
            first_half: big_endian_number(&row["key"][0]),
            second_half: big_endian_number(&row["key"][1]),
        };
        let mut hashes = Vec::new();
        siphash_2_4_each(key, &[identifier; 9], |hash| hashes.push(hash));
        let expected = big_endian_number(&row["expected"]["siphash24"]);
        assert_eq!(hashes, [expected; 9], "{row}");
        played += 1;
    }
    assert_eq!(played, SIPHASH_IDENTIFIER_COUNT);
}
