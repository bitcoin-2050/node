//! Each rule of the relay policy at its limit and one past it, with the text the node answers.

use bitcoin2050_primitives::{
    OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid, Witness,
};

use super::super::options::{BareMultisig, MempoolOptions};
use super::{
    MAX_STANDARD_TRANSACTION_WEIGHT_UNITS, StandardnessViolation, check_inputs_standard,
    check_standard_transaction, is_witness_standard, spends_non_anchor_witness_program,
};

const OP_CHECKSIG: u8 = 0xac;
const OP_NOP: u8 = 0x61;
const ANCHOR: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];

fn p2sh() -> Vec<u8> {
    [&[0xa9, 0x14][..], &[1; 20], &[0x87]].concat()
}

fn p2wsh() -> Vec<u8> {
    [&[0x00, 0x20][..], &[1; 32]].concat()
}

fn p2tr() -> Vec<u8> {
    [&[0x51, 0x20][..], &[1; 32]].concat()
}

fn p2wpkh() -> Vec<u8> {
    [&[0x00, 0x14][..], &[3; 20]].concat()
}

/// `data` pushed by one opcode of a length up to 75 bytes, or `OP_PUSHDATA2`.
fn push(data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(data.len()).unwrap();
    match u8::try_from(length) {
        Ok(short @ 0..=75) => [&[short][..], data].concat(),
        _ => [&[0x4d][..], &length.to_le_bytes(), data].concat(),
    }
}

/// A spend of one output with `script_sig` and `witness`, to one payment.
fn spend(script_sig: Vec<u8>, witness: Vec<Vec<u8>>) -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::default(),
                output_index: 0,
            },
            script_sig,
            sequence: 0xffff_fffd,
            witness: Witness::from_items(witness),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(10_000),
            script_pubkey: p2wpkh().into(),
        }],
        lock_time: 0,
    }
}

/// The name of the rule a transaction of `weight_units` breaks, `None` when it is standard.
fn refusal(transaction: &Transaction, weight_units: u64) -> Option<&'static str> {
    check_standard_transaction(transaction, weight_units, &MempoolOptions::default())
        .err()
        .map(StandardnessViolation::reason)
}

/// The limits themselves are within the rules: the largest weight, the longest signature script.
#[test]
fn passing_a_transaction_at_every_limit_is_standard() {
    let longest_script_sig = vec![0x51; 1_650];

    let refused = refusal(
        &spend(longest_script_sig, Vec::new()),
        MAX_STANDARD_TRANSACTION_WEIGHT_UNITS,
    );

    assert_eq!(refused, None);
}

/// One past each limit, the reason is the one of the rule.
#[test]
fn breaking_each_rule_answers_its_own_reason() {
    let plain = spend(Vec::new(), Vec::new());
    let mut version_zero = plain.clone();
    version_zero.version = 0;
    let mut dusty = plain.clone();
    dusty.outputs[0].value = SerializedAmount(1);
    dusty.outputs.push(dusty.outputs[0].clone());
    let mut unknown_output = plain.clone();
    unknown_output.outputs[0].script_pubkey = vec![0x51].into();

    let reasons = [
        refusal(&version_zero, 400),
        refusal(&plain, MAX_STANDARD_TRANSACTION_WEIGHT_UNITS + 1),
        refusal(&spend(vec![0x51; 1_651], Vec::new()), 400),
        refusal(&spend(vec![OP_NOP], Vec::new()), 400),
        refusal(&spend(vec![0x05, 0x01], Vec::new()), 400),
        refusal(&unknown_output, 400),
        refusal(&dusty, 400),
    ];

    let expected = [
        "version",
        "tx-size",
        "scriptsig-size",
        "scriptsig-not-pushonly",
        "scriptsig-not-pushonly",
        "scriptpubkey",
        "dust",
    ];
    assert_eq!(reasons, expected.map(Some));
}

/// The two rules an option decides: no data at all, no bare multisig.
#[test]
fn breaking_what_an_option_refuses_is_refused_by_name() {
    let options = MempoolOptions {
        max_data_carrier_bytes: None,
        bare_multisig: BareMultisig::Refused,
        ..MempoolOptions::default()
    };
    let key = push(&[&[0x02][..], &[9; 32]].concat());
    let refused_output = |script_pubkey: Vec<u8>| {
        let mut transaction = spend(Vec::new(), Vec::new());
        transaction.outputs[0].script_pubkey = script_pubkey.into();
        check_standard_transaction(&transaction, 400, &options)
            .unwrap_err()
            .reason()
    };

    assert_eq!(refused_output(vec![0x6a]), "datacarrier");
    assert_eq!(
        refused_output([&[0x51][..], &key, &[0x51, 0xae]].concat()),
        "bare-multisig"
    );
}

/// A bare multisig is standard up to three keys, with one signature at least.
#[test]
fn breaking_a_bare_multisig_of_four_keys_is_not_a_standard_output() {
    let key = push(&[&[0x02][..], &[9; 32]].concat());
    let paying = |key_count: u8| {
        let mut script = vec![0x51];
        for _ in 0..key_count {
            script.extend_from_slice(&key);
        }
        script.extend([0x50 + key_count, 0xae]);
        let mut transaction = spend(Vec::new(), Vec::new());
        transaction.outputs[0].script_pubkey = script.into();
        refusal(&transaction, 400)
    };

    assert_eq!(paying(3), None);
    assert_eq!(paying(4), Some("scriptpubkey"));
}

/// An input of no known form, a P2SH spend without its script, or with one of sixteen signature
/// operations: each says which input and why.
#[test]
fn breaking_each_spent_form_refused_says_which_input_and_why() {
    let sixteen_checks = push(&[OP_CHECKSIG; 16]);
    let answers = [
        check_inputs_standard(&spend(Vec::new(), Vec::new()), &[&[0x51]]),
        check_inputs_standard(&spend(Vec::new(), Vec::new()), &[&p2sh()]),
        check_inputs_standard(&spend(sixteen_checks, Vec::new()), &[&p2sh()]),
        check_inputs_standard(&spend(push(&[0; 521]), Vec::new()), &[&p2sh()]),
        check_inputs_standard(&spend(vec![0; 10_001], Vec::new()), &[&p2sh()]),
    ];

    let expected = [
        "input 0 script unknown",
        "input 0 P2SH redeemscript missing",
        "p2sh redeemscript sigops exceed limit (input 0: 16 > 15)",
        "p2sh scriptsig malformed (input 0: Push value size limit exceeded)",
        "p2sh scriptsig malformed (input 0: Script is too big)",
    ];
    assert_eq!(answers, expected.map(|text| Err(text.to_owned())));
}

/// BIP54: 2,500 signature operations outside the witness, one more refused.
#[test]
fn breaking_more_than_2500_legacy_signature_operations_are_refused() {
    let with_checks = |count: usize| {
        let answer =
            check_inputs_standard(&spend(vec![OP_CHECKSIG; count], Vec::new()), &[&p2wpkh()]);
        answer.err()
    };

    assert_eq!(with_checks(2_500), None);
    assert_eq!(
        with_checks(2_501),
        Some("non-witness sigops exceed bip54 limit".to_owned())
    );
}

/// The limits of a P2WSH witness: 3,600 bytes of script, 100 items of 80 bytes.
#[test]
fn breaking_a_script_hash_witness_past_a_limit_is_not_standard() {
    let is_standard =
        |witness: Vec<Vec<u8>>| is_witness_standard(&spend(Vec::new(), witness), &[&p2wsh()]);
    let mut at_every_limit = vec![vec![7; 80]; 100];
    at_every_limit.push(vec![0x51; 3_600]);
    let mut one_item_more = at_every_limit.clone();
    one_item_more.insert(0, Vec::new());

    assert!(is_standard(at_every_limit));
    assert!(!is_standard(one_item_more));
    assert!(!is_standard(vec![vec![7; 81], vec![0x51]]));
    assert!(!is_standard(vec![vec![0x51; 3_601]]));
}

/// The limits of a taproot witness: no annex, a control block, 80 bytes per item of a tapscript.
#[test]
fn breaking_a_taproot_witness_past_a_limit_is_not_standard() {
    let is_standard =
        |witness: Vec<Vec<u8>>| is_witness_standard(&spend(Vec::new(), witness), &[&p2tr()]);
    let (script, tapscript_leaf, other_leaf) = (vec![0x51], vec![0xc1; 33], vec![0xfa; 33]);

    assert!(is_standard(vec![vec![5; 64]]));
    assert!(is_standard(vec![
        vec![7; 80],
        script.clone(),
        tapscript_leaf.clone()
    ]));
    assert!(!is_standard(vec![
        vec![7; 81],
        script.clone(),
        tapscript_leaf
    ]));
    assert!(is_standard(vec![vec![7; 81], script.clone(), other_leaf]));
    assert!(!is_standard(vec![script, Vec::new()]));
    assert!(!is_standard(vec![vec![5; 64], vec![0x50]]));
}

/// A witness where none is taken: an anchor's spend, a P2SH script that is no witness program, a
/// P2SH spend whose script does not read.
#[test]
fn breaking_a_witness_on_a_spend_that_takes_none_is_not_standard() {
    let witness = vec![vec![1]];
    let nested = |script_sig: Vec<u8>| {
        is_witness_standard(&spend(script_sig, witness.clone()), &[p2sh().as_slice()])
    };

    assert!(!is_witness_standard(
        &spend(Vec::new(), witness.clone()),
        &[&ANCHOR]
    ));
    assert!(!nested(push(&[0x51])));
    assert!(!nested(vec![0x05, 0x01]));
    assert!(!nested(Vec::new()));
    assert!(nested(push(&p2wpkh())));
}

/// The limits of P2WSH hold inside P2SH too; those of taproot do not, a nested program of version
/// 1 having no meaning.
#[test]
fn neutral_a_nested_taproot_program_is_held_to_no_taproot_limit() {
    let with_annex = vec![vec![5; 64], vec![0x50]];
    let too_long_item = vec![vec![7; 81], vec![0x51]];

    assert!(is_witness_standard(
        &spend(push(&p2tr()), with_annex),
        &[&p2sh()]
    ));
    assert!(!is_witness_standard(
        &spend(push(&p2wsh()), too_long_item),
        &[&p2sh()]
    ));
}

/// Which spends need a witness: a program spent as it is or inside P2SH, an anchor excepted.
#[test]
fn derived_only_a_witness_program_other_than_an_anchor_needs_a_witness() {
    let needs_witness = |script_sig: Vec<u8>, spent_script: &[u8]| {
        spends_non_anchor_witness_program(&spend(script_sig, Vec::new()), &[spent_script])
    };

    assert!(needs_witness(Vec::new(), &p2wpkh()));
    assert!(needs_witness(push(&p2wsh()), &p2sh()));
    assert!(!needs_witness(Vec::new(), &ANCHOR));
    assert!(!needs_witness(push(&[0x51]), &p2sh()));
    assert!(!needs_witness(Vec::new(), &p2sh()));
    assert!(!needs_witness(vec![0x05, 0x01], &p2sh()));
    assert!(!needs_witness(push(&p2wpkh()), &[0x51]));
}
