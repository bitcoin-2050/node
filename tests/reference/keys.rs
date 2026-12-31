//! The extended keys of BIP32 and their paths.

use bitcoin2050::chain::ChainName;
use bitcoin2050::wallet::keys::extended::{DerivationError, ExtendedPrivateKey, ExtendedPublicKey};
use bitcoin2050::wallet::keys::path::{ChildNumber, HARDENED_FLAG, parse_key_path};
use serde_json::Value;

use crate::tables::{bytes, number, rows, table, text};

const SEED_COUNT: usize = 4;
const DERIVED_KEY_COUNT: usize = 17;
const REFUSED_KEY_COUNT: usize = 16;
const PATH_COUNT: usize = 62;
const DEEPEST_KEY: u8 = 255;

fn extended_keys() -> Value {
    table(include_str!("../data/reference/extended_keys.json"))
}

fn step_of(value: &Value) -> ChildNumber {
    let step = u32::try_from(number(value)).unwrap();
    if step >= HARDENED_FLAG {
        ChildNumber::hardened(step - HARDENED_FLAG)
    } else {
        ChildNumber::normal(step)
    }
}

#[test]
fn inverse_every_known_key_is_derived_written_and_read_back() {
    let tables = extended_keys();
    let mut played = 0;
    for row in rows(&tables["seeds"], SEED_COUNT) {
        let mut private_key = ExtendedPrivateKey::from_seed(&bytes(&row["seed"])).unwrap();
        for derived in row["derived"].as_array().unwrap() {
            let (public_text, private_text) = (text(&derived[0]), text(&derived[1]));
            let public_key = private_key.to_public();
            assert_eq!(public_key.encode(ChainName::Mainnet), public_text);
            assert_eq!(private_key.encode(ChainName::Mainnet), private_text);
            let read_public = ExtendedPublicKey::decode(public_text, ChainName::Mainnet);
            assert_eq!(read_public, Some(public_key.clone()));
            let read_private = ExtendedPrivateKey::decode(private_text, ChainName::Mainnet);
            assert_eq!(
                read_private.unwrap().encode(ChainName::Mainnet),
                private_text
            );
            let step = step_of(&derived[2]);
            private_key = private_key.derive_child(step).unwrap();
            if !step.is_hardened() {
                let derived_apart = public_key.derive_child(step);
                assert_eq!(derived_apart, Ok(private_key.to_public()));
            }
            played += 1;
        }
    }
    assert_eq!(played, DERIVED_KEY_COUNT);
}

#[test]
fn breaking_every_known_text_that_is_no_key_is_refused() {
    let tables = extended_keys();
    for row in rows(&tables["refused"], REFUSED_KEY_COUNT) {
        let refused = text(row);
        assert_eq!(
            ExtendedPublicKey::decode(refused, ChainName::Mainnet),
            None,
            "{refused}"
        );
        assert!(
            ExtendedPrivateKey::decode(refused, ChainName::Mainnet).is_none(),
            "{refused}"
        );
    }
}

#[test]
fn breaking_every_known_path_is_read_or_refused() {
    let tables = extended_keys();
    for row in rows(&tables["ParseHDKeypath"], PATH_COUNT) {
        let is_read = parse_key_path(text(&row[0])).is_some();
        assert_eq!(Value::Bool(is_read), row[2], "{row}");
    }
}

#[test]
fn breaking_no_key_is_derived_deeper_than_a_byte_can_say() {
    let tables = extended_keys();
    let first = &tables["seeds"][0]["derived"][0];
    let mut public_key = ExtendedPublicKey::decode(text(&first[0]), ChainName::Mainnet).unwrap();
    let mut private_key = ExtendedPrivateKey::decode(text(&first[1]), ChainName::Mainnet).unwrap();
    let step = ChildNumber::normal(0);
    for _ in 0..DEEPEST_KEY {
        public_key = public_key.derive_child(step).unwrap();
        private_key = private_key.derive_child(step).unwrap();
    }
    assert_eq!(private_key.to_public(), public_key);
    let too_deep = DerivationError::DepthOverflow;
    assert_eq!(public_key.derive_child(step), Err(too_deep));
    assert_eq!(private_key.derive_child(step).err(), Some(too_deep));
}
