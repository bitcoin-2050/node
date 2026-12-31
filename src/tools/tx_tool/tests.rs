//! Tests of `bitcoin2050-tx`, in the five families, beyond its own vectors.

use std::io::Cursor;

use super::decode::decode_hex_transaction;
use crate::hex_transaction::decode_legacy;
use bitcoin2050_primitives::constants::MAX_MONEY_SATS;

use super::mutate::parse_money;
use super::script::{parse_script, script_number_bytes};
use super::{TxToolEnvironment, run};
use crate::rpc::json::hex_string;

struct Outcome {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

fn run_with(words: &[&str], stdin: &str) -> Outcome {
    let words: Vec<Vec<u8>> = words.iter().map(|word| word.as_bytes().to_vec()).collect();
    let mut stdin_reader = Cursor::new(stdin.as_bytes().to_vec());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut environment = TxToolEnvironment {
        stdin: &mut stdin_reader,
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let exit_code = run(&words, &mut environment);
    Outcome {
        exit_code,
        stdout: String::from_utf8(stdout).unwrap(),
        stderr: String::from_utf8(stderr).unwrap(),
    }
}

/// Keys 1 and 2 (WIF, mainnet) and their compressed public keys.
const KEY_ONE_WIF: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
const KEY_TWO_WIF: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74NMTptX4";
const KEY_ONE_PUBLIC: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const KEY_TWO_PUBLIC: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const FUNDING_TXID: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// A two-of-two multisig, its P2SH and P2WSH outputs, signed with both keys.
fn signed_multisig(wrapper_flag: &str, amount: &str) -> Outcome {
    let redeem = format!(
        "522102{}2102{}52ae",
        &KEY_ONE_PUBLIC[2..],
        &KEY_TWO_PUBLIC[2..]
    );
    let script_pubkey = if wrapper_flag == "S" {
        let hash = crate::wallet::hashes::hash160(&crate::rpc::json::decode_hex(&redeem).unwrap());
        format!("a914{}87", hex_string(&hash))
    } else {
        let hash = crate::wallet::hashes::sha256(&crate::rpc::json::decode_hex(&redeem).unwrap());
        format!("0020{}", hex_string(&hash))
    };
    let keys = format!("set=privatekeys:[\"{KEY_ONE_WIF}\",\"{KEY_TWO_WIF}\"]");
    let previous = format!(
        "set=prevtxs:[{{\"txid\":\"{FUNDING_TXID}\",\"vout\":0,\"scriptPubKey\":\"{script_pubkey}\",\"redeemScript\":\"{redeem}\",\"amount\":{amount}}}]"
    );
    let input = format!("in={FUNDING_TXID}:0");
    run_with(
        &[
            "-create",
            &input,
            "outaddr=0.5:1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
            &keys,
            &previous,
            "sign=ALL",
        ],
        "",
    )
}

#[test]
fn passing_create_with_outputs_of_every_kind_gives_a_transaction() {
    let outcome = run_with(
        &[
            "-create",
            "nversion=1",
            "locktime=10",
            &format!("in={FUNDING_TXID}:1:5"),
            "outdata=0.1:00ff",
            &format!("outpubkey=0:{KEY_ONE_PUBLIC}:WS"),
            &format!("outmultisig=1:1:2:{KEY_ONE_PUBLIC}:{KEY_TWO_PUBLIC}"),
            "outscript=0:OP_DROP 1 'abc' 0x51",
        ],
        "",
    );
    assert_eq!((outcome.exit_code, outcome.stderr.as_str()), (0, ""));
    let transaction = decode_hex_transaction(outcome.stdout.trim().as_bytes()).unwrap();
    assert_eq!((transaction.version, transaction.lock_time), (1, 10));
    assert_eq!(transaction.inputs[0].sequence, 5);
    assert_eq!(transaction.outputs.len(), 4);
    assert_eq!(
        hex_string(&transaction.outputs[0].script_pubkey),
        "6a0200ff"
    );
    assert_eq!(
        hex_string(&transaction.outputs[3].script_pubkey),
        "75510361626351"
    );
}

#[test]
fn passing_p2sh_and_p2wsh_multisig_inputs_are_signed_completely() {
    let script_hash_outcome = signed_multisig("S", "1");
    assert_eq!(
        (
            script_hash_outcome.exit_code,
            script_hash_outcome.stderr.as_str()
        ),
        (0, "")
    );
    let script_hash_signed =
        decode_hex_transaction(script_hash_outcome.stdout.trim().as_bytes()).unwrap();
    let script_sig = &script_hash_signed.inputs[0].script_sig;
    assert_eq!(
        script_sig.first(),
        Some(&0x00),
        "OP_0 before the signatures"
    );
    assert_eq!(script_hash_signed.inputs[0].witness.item_count(), 0);
    let witness_outcome = signed_multisig("W", "1");
    let witness_signed = decode_hex_transaction(witness_outcome.stdout.trim().as_bytes()).unwrap();
    assert_eq!(witness_signed.inputs[0].script_sig.len(), 0);
    assert_eq!(
        witness_signed.inputs[0].witness.item_count(),
        4,
        "empty item, two signatures, the script"
    );
}

#[test]
fn breaking_commands_refused_get_the_texts() {
    let cases: [(&[&str], &str); 10] = [
        (
            &["-create", "nversion=4"],
            "error: Invalid TX version requested: '4'\n",
        ),
        (
            &["-create", "locktime=-1"],
            "error: Invalid TX locktime requested: '-1'\n",
        ),
        (
            &["-create", "delin=0"],
            "error: Invalid TX input index '0'\n",
        ),
        (&["-create", "in=zz:0"], "error: invalid TX input txid\n"),
        (
            &["-create", "outaddr=1:notanaddress"],
            "error: invalid TX output address\n",
        ),
        (
            &[
                "-create",
                "outaddr=0.123456789:1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
            ],
            "error: invalid TX output value\n",
        ),
        (
            &["-create", "outscript=0:NOSUCHOP"],
            "error: script parse error: unknown opcode\n",
        ),
        (
            &["-create", "sign=ALL"],
            "error: privatekeys register variable must be set.\n",
        ),
        (
            &["-create", "sign=EVERYTHING"],
            "error: unknown sighash flag/sign option\n",
        ),
        (&["-create", "frobnicate=1"], "error: unknown command\n"),
    ];
    for (words, message) in cases {
        let outcome = run_with(words, "");
        assert_eq!(
            (outcome.exit_code, outcome.stderr.as_str()),
            (1, message),
            "{words:?}"
        );
    }
    let bad_hex = run_with(&["zz"], "");
    assert_eq!(bad_hex.stderr, "error: invalid transaction encoding\n");
    let missing = run_with(&["-json"], "");
    assert_eq!(missing.stderr, "error: too few parameters\n");
}

/// The chain's options are read before the help: a malformed one ends the program with the text.
#[test]
fn breaking_a_malformed_chain_option_is_refused_before_anything_else() {
    let outcome = run_with(&["-regtest", "-vbparams=testdummy", "-help"], "");
    assert_eq!(outcome.exit_code, 1);
    assert_eq!(outcome.stdout, "");
    assert_eq!(
        outcome.stderr,
        "Error: Version bits parameters malformed, expecting deployment:start:end[:min_activation_height]\n"
    );
    let challenge = run_with(&["-signet", "-signetchallenge=xy", "-create"], "");
    assert_eq!(
        challenge.stderr,
        "Error: -signetchallenge must be hex, not 'xy'.\n"
    );
}

#[test]
fn breaking_a_witness_input_without_amount_is_refused_after_signing() {
    let outcome = signed_multisig("W", "null");
    assert_eq!(outcome.exit_code, 1);
    assert_eq!(outcome.stderr, "error: Amount is not a number or string\n");
}

#[test]
fn neutral_a_complete_input_is_kept_by_a_second_sign() {
    let first = signed_multisig("S", "1");
    let hex = first.stdout.trim().to_owned();
    let keys = format!("set=privatekeys:[\"{KEY_ONE_WIF}\"]");
    let previous = format!(
        "set=prevtxs:[{{\"txid\":\"{FUNDING_TXID}\",\"vout\":0,\"scriptPubKey\":\"a914{}87\"}}]",
        hex_string(&crate::wallet::hashes::hash160(
            &crate::rpc::json::decode_hex(&format!(
                "522102{}2102{}52ae",
                &KEY_ONE_PUBLIC[2..],
                &KEY_TWO_PUBLIC[2..]
            ))
            .unwrap()
        ))
    );
    let second = run_with(&[hex.as_str(), &keys, &previous, "sign=ALL"], "");
    assert_eq!(second.stdout.trim(), hex);
    let ignored = run_with(&["-create", "replaceable"], "");
    assert_eq!(ignored.stdout, "02000000000000000000\n");
}

#[test]
fn inverse_a_transaction_without_input_reads_back_through_the_legacy_serialization() {
    let created = run_with(&["-create", "outdata=00"], "");
    let hex = created.stdout.trim();
    assert_eq!(hex, "0200000000010000000000000000036a010000000000");
    let bytes = crate::rpc::json::decode_hex(hex).unwrap();
    assert!(decode_legacy(&bytes).is_ok());
    let again = run_with(&[hex], "");
    assert_eq!(again.stdout.trim(), hex);
    let removed = run_with(&["-create", &format!("in={FUNDING_TXID}:0"), "delin=0"], "");
    assert_eq!(removed.stdout, "02000000000000000000\n");
}

#[test]
fn derived_numbers_money_and_scripts_follow_the_encodings() {
    assert_eq!(script_number_bytes(0), Vec::<u8>::new());
    assert_eq!(script_number_bytes(127), vec![0x7f]);
    assert_eq!(script_number_bytes(128), vec![0x80, 0x00]);
    assert_eq!(script_number_bytes(-128), vec![0x80, 0x80]);
    assert_eq!(parse_money("0"), Some(0));
    assert_eq!(parse_money(" 21000000 "), Some(MAX_MONEY_SATS));
    assert_eq!(parse_money("21000000.00000001"), None);
    assert_eq!(parse_money("1."), Some(100_000_000));
    assert_eq!(parse_money(".5"), Some(50_000_000));
    assert_eq!(parse_money("1 .5"), None);
    assert_eq!(
        parse_script("-1 0 16 17").unwrap(),
        vec![0x4f, 0x00, 0x60, 0x01, 0x11]
    );
    assert_eq!(
        parse_script("4294967296"),
        Err("script parse error: decimal numeric value only allowed in the range -0xFFFFFFFF...0xFFFFFFFF".to_owned())
    );
}

#[test]
fn derived_a_p2sh_p2wpkh_output_signs_without_its_redeem_script() {
    // Each compressed key brings its P2WPKH script by itself.
    let known_output = "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000017160014751e76e8199196d454941c45d1b3a323f1433bd6ffffffff0180f0fa02000000001976a914751e76e8199196d454941c45d1b3a323f1433bd688ac02473044022037078824b7917d2be19f5645678346046fb218c70370f5a98e6f4a5d3d54dd660220483130bdea4ca7885a81354935d7d067a4c422d9070b855176f60b905a8d196101210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179800000000";
    let keys = format!("set=privatekeys:[\"{KEY_ONE_WIF}\",\"{KEY_TWO_WIF}\"]");
    let previous = format!(
        "set=prevtxs:[{{\"txid\":\"{FUNDING_TXID}\",\"vout\":0,\"scriptPubKey\":\"a914bcfeb728b584253d5f3f70bcb780e9ef218a68f487\",\"amount\":0.5}}]"
    );
    let input = format!("in={FUNDING_TXID}:0");
    let outcome = run_with(
        &[
            "-create",
            &input,
            "outaddr=0.5:1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
            &keys,
            &previous,
            "sign=ALL",
        ],
        "",
    );
    assert_eq!(outcome.stdout.trim(), known_output);
}
