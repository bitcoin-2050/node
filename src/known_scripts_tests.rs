//! The scripts that nodes check themselves against: the form of each, who it pays, how its words are read and shown, and which trees of
//! taproot are whole. Where these values come from is in the `NOTICE` file at the root.

use std::fmt::Write as _;

use bitcoin2050_primitives::address::Destination;
use serde_json::Value;

use crate::rpc::json::decode_hex;
use crate::rpc::script_display::{SighashDecoding, script_to_asm};
use crate::script_forms::{OutputForm, classify_output, has_valid_operations, is_pay_to_anchor};
use crate::tools::tx_tool::script::{parse_script, push_data};
use crate::wallet::hashes::{hash160, sha256};
use crate::wallet::keys::PrivateKey;

const SCRIPT_TEXT_COUNT: usize = 24;
const REFUSED_SCRIPT_TEXT_COUNT: usize = 3;
/// The operation that became `OP_CHECKLOCKTIMEVERIFY`.
const OP_NOP2: u8 = 0xb1;
const ANCHOR: &str = "1 0x024e73";

fn script(text: &str) -> Vec<u8> {
    parse_script(text).unwrap()
}

fn pushed(data: &[u8]) -> Vec<u8> {
    let mut push = Vec::new();
    push_data(&mut push, data);
    push
}

/// The three compressed keys of the scripts.
fn keys() -> [Vec<u8>; 3] {
    [1, 2, 3].map(|number| {
        let key = PrivateKey::from_bytes(&[number; 32], true).unwrap();
        key.public_key().to_bytes()
    })
}

fn multisig(required: u8, keys: &[Vec<u8>], announced: u8) -> Vec<u8> {
    let mut written = script(&required.to_string());
    for key in keys {
        written.extend(pushed(key));
    }
    written.extend(script(&format!("{announced} CHECKMULTISIG")));
    written
}

fn to_key(key: &[u8]) -> Vec<u8> {
    [pushed(key), script("CHECKSIG")].concat()
}

fn to_key_hash(hash: &[u8]) -> Vec<u8> {
    [
        script("DUP HASH160"),
        pushed(hash),
        script("EQUALVERIFY CHECKSIG"),
    ]
    .concat()
}

fn to_script_hash(hash: &[u8]) -> Vec<u8> {
    [script("HASH160"), pushed(hash), script("EQUAL")].concat()
}

fn program(version: u8, bytes: &[u8]) -> Vec<u8> {
    [script(&version.to_string()), pushed(bytes)].concat()
}

#[test]
fn passing_every_known_script_has_its_form() {
    let keys = keys();
    let key_hash = hash160(&keys[0]);
    let redeem_script = to_key_hash(&key_hash);
    let of_three = OutputForm::Multisig {
        required: 2,
        key_count: 3,
    };
    let of_two = OutputForm::Multisig {
        required: 1,
        key_count: 2,
    };
    let data = script("RETURN 0x0100 0x014b 0x01ff");
    let known = [
        (to_key(&keys[0]), OutputForm::PayToPublicKey),
        (redeem_script.clone(), OutputForm::PayToPublicKeyHash),
        (
            to_script_hash(&hash160(&redeem_script)),
            OutputForm::PayToScriptHash,
        ),
        (multisig(1, &keys[..2], 2), of_two),
        (multisig(2, &keys, 3), of_three),
        (data, OutputForm::NullData),
        (program(0, &key_hash), OutputForm::WitnessKeyHash),
        (
            program(0, &sha256(&redeem_script)),
            OutputForm::WitnessScriptHash,
        ),
        (program(1, &[0; 32]), OutputForm::Taproot),
        (program(16, &[0; 32]), OutputForm::WitnessUnknown),
        (script(ANCHOR), OutputForm::PayToAnchor),
        (script("9 ADD 11 EQUAL"), OutputForm::NonStandard),
    ];
    for (written, form) in known {
        assert_eq!(classify_output(&written), form, "{written:?}");
    }
}

#[test]
fn breaking_every_known_script_that_misses_its_form_is_nonstandard_or_unknown() {
    let [key, ..] = keys();
    let nonstandard = [
        to_key(&[0x01; 30]),
        to_key_hash(&key),
        to_script_hash(&[0x01; 21]),
        multisig(0, std::slice::from_ref(&key), 1),
        multisig(2, std::slice::from_ref(&key), 1),
        multisig(1, std::slice::from_ref(&key), 2),
        multisig(1, &[], 1),
        script("RETURN 0x014b ADD"),
        program(0, &[0x01; 19]),
    ];
    for written in nonstandard {
        assert_eq!(
            classify_output(&written),
            OutputForm::NonStandard,
            "{written:?}"
        );
    }
    let unknown = [
        program(1, &[0x01; 31]),
        program(1, &[0x01; 33]),
        script("2 0x024e73"),
        script("1 0x02ffff"),
    ];
    for written in unknown {
        assert_eq!(
            classify_output(&written),
            OutputForm::WitnessUnknown,
            "{written:?}"
        );
        assert!(!is_pay_to_anchor(&written));
    }
}

/// Who each script pays, `None` for one without an address, and the script made again from whom it pays.
#[test]
fn inverse_every_known_script_pays_its_destination_which_makes_the_script_again() {
    let keys = keys();
    let key_hash = hash160(&keys[0]);
    let redeem_script = to_key_hash(&key_hash);
    let script_hash = hash160(&redeem_script);
    let witness_script_hash = sha256(&redeem_script);
    let x_only: [u8; 32] = keys[0][1..].try_into().unwrap();
    let known = [
        (redeem_script, Destination::PublicKeyHash(key_hash)),
        (
            to_script_hash(&script_hash),
            Destination::ScriptHash(script_hash),
        ),
        (
            program(0, &key_hash),
            Destination::WitnessV0KeyHash(key_hash),
        ),
        (
            program(0, &witness_script_hash),
            Destination::WitnessV0ScriptHash(witness_script_hash),
        ),
        (program(1, &x_only), Destination::WitnessV1Taproot(x_only)),
        (script(ANCHOR), Destination::Anchor),
    ];
    for (written, destination) in known {
        assert_eq!(destination.script_pubkey(), written);
        assert_eq!(Destination::of_script(&written), Some(destination));
    }
    for (version, bytes) in [(1, keys[0].clone()), (2, x_only.to_vec())] {
        let written = program(version, &bytes);
        let destination = Destination::of_script(&written).unwrap();
        assert_eq!(destination.witness(), Some((version, bytes)));
        assert_eq!(destination.script_pubkey(), written);
    }
    let without_address = [
        to_key(&keys[0]),
        multisig(1, &keys[..1], 1),
        script("RETURN 0x014b"),
        Vec::new(),
    ];
    for written in without_address {
        assert_eq!(Destination::of_script(&written), None, "{written:?}");
    }
}

fn script_texts() -> Value {
    let json = include_str!("../tests/data/reference/script_texts.json");
    serde_json::from_str(json).unwrap()
}

#[test]
fn passing_every_known_text_of_a_script_is_read_alone_and_after_the_others() {
    let texts = script_texts();
    let rows = texts["read"].as_array().unwrap();
    assert_eq!(rows.len(), SCRIPT_TEXT_COUNT);
    let mut all_texts = String::new();
    let mut all_bytes = Vec::new();
    for row in rows {
        let (text, digits) = (row[0].as_str().unwrap(), row[1].as_str().unwrap());
        let bytes = decode_hex(digits).unwrap_or_default();
        assert_eq!(parse_script(text), Ok(bytes.clone()), "{text}");
        write!(all_texts, " {text} ").unwrap();
        all_bytes.extend(bytes);
    }
    assert_eq!(parse_script(&all_texts), Ok(all_bytes));
}

#[test]
fn breaking_every_known_wrong_text_of_a_script_is_refused_with_its_message() {
    let texts = script_texts();
    let rows = texts["refused"].as_array().unwrap();
    assert_eq!(rows.len(), REFUSED_SCRIPT_TEXT_COUNT);
    for row in rows {
        let text = row[0].as_str().unwrap();
        assert_eq!(
            parse_script(text),
            Err(row[1].as_str().unwrap().to_owned()),
            "{text}"
        );
    }
}

const SIGNATURE: &str = "304502207fa7a6d1e0ee81132a269ad84e68d695483745cde8b541e3bf630749894e342a022100c1f7ab20e13e22fb95281a870f3dcf38d782e53023ee313d741ad0cfbc0c5090";
const SHOWN_KEY: &str = "03b0da749730dc9b4b1f4a14d6902877a92541f5368778853d9c4a0cb7802dcfb2";
/// The last byte of a signature, and what is shown in its place where signatures are looked for.
const SIGNATURE_TYPES: [(&str, &str); 8] = [
    ("00", "00"),
    ("80", "80"),
    ("01", "[ALL]"),
    ("02", "[NONE]"),
    ("03", "[SINGLE]"),
    ("81", "[ALL|ANYONECANPAY]"),
    ("82", "[NONE|ANYONECANPAY]"),
    ("83", "[SINGLE|ANYONECANPAY]"),
];

#[test]
fn neutral_the_type_of_a_signature_is_named_only_where_signatures_are_looked_for() {
    for decoding in [SighashDecoding::Attempt, SighashDecoding::Never] {
        let shown = script_to_asm(&[OP_NOP2], decoding);
        assert_eq!(shown, "OP_CHECKLOCKTIMEVERIFY");
    }
    for (byte, name) in SIGNATURE_TYPES {
        let written = script(&format!("0x48{SIGNATURE}{byte} 0x21{SHOWN_KEY}"));
        let named = script_to_asm(&written, SighashDecoding::Attempt);
        assert_eq!(named, format!("{SIGNATURE}{name} {SHOWN_KEY}"));
        let plain = script_to_asm(&written, SighashDecoding::Never);
        assert_eq!(plain, format!("{SIGNATURE}{byte} {SHOWN_KEY}"));
    }
}

#[test]
fn breaking_a_script_with_an_opcode_that_does_not_exist_has_no_valid_operations() {
    let known = [
        ("0x76a9141234567890abcdefa1a2a3a4a5a6a7a8a9a0aaab88ac", true),
        ("0x76a914ff34567890abcdefa1a2a3a4a5a6a7a8a9a0aaab88ac", true),
        ("0xff88ac", false),
        ("0x88acc0", false),
    ];
    for (text, is_valid) in known {
        assert_eq!(has_valid_operations(&script(text)), is_valid, "{text}");
    }
}
