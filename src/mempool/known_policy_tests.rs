//! What nodes check of their own rules of relay: which transactions are standard, and the reason of each that is not; the least value
//! of each form of output; how many signature operations a transaction may hold; what a fee rate asks. Where these values come from is in
//! the `NOTICE` file at the root.

use bitcoin2050_primitives::constants::MAX_MONEY_SATS;
use bitcoin2050_primitives::{
    OutPoint, SerializedAmount, Transaction, TransactionEncoding, TransactionInput,
    TransactionOutput, Txid, Witness,
};
use bitcoin2050_script::sigops::redeem_script_sigop_count;

use super::fee_rate::FeeRate;
use super::options::{BareMultisig, MempoolOptions};
use super::policy::{
    check_inputs_standard, check_standard_transaction, spends_non_anchor_witness_program,
    transaction_weight_units,
};
use crate::script_forms::is_pay_to_anchor;
use crate::tools::tx_tool::script::{parse_script, push_data};
use crate::wallet::hashes::{hash160, sha256};

const CENT: i64 = 1_000_000;
/// The bytes of the longest `OP_RETURN` output that nodes took before the limit was lifted.
const OLDER_DATA_CARRIER_BYTES: u64 = 83;
const FORTY_BYTES: &str =
    "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38";
/// A public key and the words that spend it: only their sizes count here.
const KEY_BYTES: [u8; 33] = [0x02; 33];
const SIGOPS_OF_THE_FULL_REDEEM_SCRIPT: usize = 15;
/// 166 inputs of fifteen operations make 2,490.
const FULL_INPUT_COUNT: usize = 166;
const TOO_MANY_SIGOPS: &str = "non-witness sigops exceed bip54 limit";

/// A script from the words that spell it.
fn script(text: &str) -> Vec<u8> {
    parse_script(text).unwrap()
}

fn pushed(data: &[u8]) -> Vec<u8> {
    let mut push = Vec::new();
    push_data(&mut push, data);
    push
}

fn output(value_sats: i64, script_pubkey: Vec<u8>) -> TransactionOutput {
    TransactionOutput {
        value: SerializedAmount(value_sats),
        script_pubkey: script_pubkey.into(),
    }
}

fn input(script_sig: Vec<u8>) -> TransactionInput {
    TransactionInput {
        previous_output: OutPoint {
            txid: Txid::default(),
            output_index: 1,
        },
        script_sig,
        sequence: u32::MAX,
        witness: Witness::default(),
    }
}

fn key_hash_output() -> Vec<u8> {
    let key_hash = pushed(&hash160(&KEY_BYTES));
    [
        script("DUP HASH160"),
        key_hash,
        script("EQUALVERIFY CHECKSIG"),
    ]
    .concat()
}

fn script_hash_output(redeem_script: &[u8]) -> Vec<u8> {
    [
        script("HASH160"),
        pushed(&hash160(redeem_script)),
        script("EQUAL"),
    ]
    .concat()
}

/// A payment of 0.9 bitcoin to a key hash, that every node relays.
fn standard_payment() -> Transaction {
    Transaction {
        version: 1,
        inputs: vec![input(pushed(&[0; 65]))],
        outputs: vec![output(90 * CENT, key_hash_output())],
        lock_time: 0,
    }
}

fn weight_units(transaction: &Transaction) -> u64 {
    let size_bytes = transaction.encoded_size_bytes(TransactionEncoding::WithWitness);
    transaction_weight_units(transaction, size_bytes)
}

/// Why `transaction` is not standard under `options`, or `standard`.
fn verdict_under(transaction: &Transaction, options: &MempoolOptions) -> &'static str {
    match check_standard_transaction(transaction, weight_units(transaction), options) {
        Ok(()) => "standard",
        Err(violation) => violation.reason(),
    }
}

fn verdict(transaction: &Transaction) -> &'static str {
    verdict_under(transaction, &MempoolOptions::default())
}

fn with_data_limit(max_data_carrier_bytes: u64) -> MempoolOptions {
    MempoolOptions {
        max_data_carrier_bytes: Some(max_data_carrier_bytes),
        ..MempoolOptions::default()
    }
}

#[test]
fn passing_a_payment_is_standard_with_one_output_of_dust_and_not_with_two() {
    let mut payment = standard_payment();
    assert_eq!(verdict(&payment), "standard");
    payment.outputs.push(output(0, key_hash_output()));
    assert_eq!(verdict(&payment), "standard");

    payment.outputs[0].value = SerializedAmount(545);
    assert_eq!(verdict(&payment), "dust");
    payment.outputs[0].value = SerializedAmount(546);
    assert_eq!(verdict(&payment), "standard");

    let odd_rate = MempoolOptions {
        dust_relay_fee_rate: FeeRate::per_kilo_vbyte(3_702),
        ..MempoolOptions::default()
    };
    payment.outputs[0].value = SerializedAmount(673);
    assert_eq!(verdict_under(&payment, &odd_rate), "dust");
    payment.outputs[0].value = SerializedAmount(674);
    assert_eq!(verdict_under(&payment, &odd_rate), "standard");
}

#[test]
fn breaking_a_version_other_than_one_to_three_is_not_standard() {
    let mut payment = standard_payment();
    for (version, expected) in [
        (-1, "version"),
        (0, "version"),
        (4, "version"),
        (1, "standard"),
        (2, "standard"),
        (3, "standard"),
    ] {
        payment.version = version;
        assert_eq!(verdict(&payment), expected, "{version}");
    }
}

#[test]
fn breaking_an_output_of_data_holds_pushes_alone_whatever_they_are() {
    let mut payment = standard_payment();
    let twice = format!("RETURN 0x4c50{FORTY_BYTES}{FORTY_BYTES}");
    let known = [
        ("1".to_owned(), "scriptpubkey"),
        (twice, "standard"),
        ("RETURN 0".to_owned(), "standard"),
        ("RETURN 0x0100 0x0101".to_owned(), "standard"),
        // OP_RESERVED counts as a push.
        (
            "RETURN RESERVED -1 0 0x0101 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16".to_owned(),
            "standard",
        ),
        (
            format!("RETURN 0 0x0101 2 0x24{}", "ff".repeat(36)),
            "standard",
        ),
        ("RETURN RETURN".to_owned(), "scriptpubkey"),
        ("RETURN".to_owned(), "standard"),
    ];
    for (text, expected) in known {
        payment.outputs[0].script_pubkey = script(&text).into();
        assert_eq!(verdict(&payment), expected, "{text}");
    }
}

#[test]
fn neutral_the_limit_of_data_counts_every_output_together() {
    let mut payment = standard_payment();
    let long = script(&format!("RETURN 0x4c50{FORTY_BYTES}{FORTY_BYTES}"));
    assert_eq!(u64::try_from(long.len()).unwrap(), OLDER_DATA_CARRIER_BYTES);
    payment.outputs = vec![output(0, long.clone())];
    assert_eq!(
        verdict_under(&payment, &with_data_limit(OLDER_DATA_CARRIER_BYTES)),
        "standard"
    );
    assert_eq!(
        verdict_under(&payment, &with_data_limit(OLDER_DATA_CARRIER_BYTES - 1)),
        "datacarrier"
    );

    let short = script(&format!("RETURN 0x28{FORTY_BYTES}"));
    let empty = script("RETURN");
    for (first, second) in [
        (&short, &short),
        (&short, &empty),
        (&empty, &empty),
        (&long, &long),
    ] {
        payment.outputs = vec![output(0, first.clone()), output(0, second.clone())];
        assert_eq!(verdict(&payment), "standard");
    }
    let both = 2 * OLDER_DATA_CARRIER_BYTES;
    assert_eq!(verdict_under(&payment, &with_data_limit(both)), "standard");
    assert_eq!(
        verdict_under(&payment, &with_data_limit(both - 1)),
        "datacarrier"
    );
}

#[test]
fn breaking_the_script_of_an_input_is_short_and_made_of_pushes() {
    let mut payment = standard_payment();
    payment.outputs[0].value = SerializedAmount(MAX_MONEY_SATS);
    payment.inputs[0].script_sig = pushed(&[0; 1_647]);
    assert_eq!(verdict(&payment), "standard");
    payment.inputs[0].script_sig = pushed(&[0; 1_648]);
    assert_eq!(verdict(&payment), "scriptsig-size");

    let pushes = [
        script("1 0 -1 16"),
        pushed(&[0; 75]),
        pushed(&[0; 235]),
        pushed(&[0; 1_234]),
        script("9"),
    ]
    .concat();
    payment.inputs[0].script_sig = pushes.clone();
    assert_eq!(verdict(&payment), "standard");
    let of_one_byte = [0, 1, 2, 3, pushes.len() - 1];
    let others = "NOP VERIFY IF ROT 3DUP SIZE EQUAL ADD SUB HASH256 CODESEPARATOR CHECKSIG CHECKLOCKTIMEVERIFY";
    for position in of_one_byte {
        for operation in script(others) {
            payment.inputs[0].script_sig = pushes.clone();
            payment.inputs[0].script_sig[position] = operation;
            assert_eq!(
                verdict(&payment),
                "scriptsig-not-pushonly",
                "{operation:#x}"
            );
        }
    }
}

#[test]
fn breaking_a_transaction_heavier_than_400000_units_is_not_standard() {
    let mut payment = standard_payment();
    payment.inputs = vec![input(Vec::new()); 2_438];
    payment.outputs = vec![output(
        MAX_MONEY_SATS,
        [script("RETURN"), pushed(&[0; 19])].concat(),
    )];
    assert_eq!(
        (weight_units(&payment), verdict(&payment)),
        (400_000, "standard")
    );
    payment.outputs[0].script_pubkey = [script("RETURN"), pushed(&[0; 20])].concat().into();
    assert_eq!(
        (weight_units(&payment), verdict(&payment)),
        (400_004, "tx-size")
    );
}

#[test]
fn neutral_a_bare_multisig_is_standard_unless_the_operator_refuses_it() {
    let mut payment = standard_payment();
    let multisig = [script("1"), pushed(&KEY_BYTES), script("1 CHECKMULTISIG")].concat();
    payment.outputs[0].script_pubkey = multisig.into();
    assert_eq!(verdict(&payment), "standard");
    let refused = MempoolOptions {
        bare_multisig: BareMultisig::Refused,
        ..MempoolOptions::default()
    };
    assert_eq!(verdict_under(&payment, &refused), "bare-multisig");
}

/// Two of two, one of two, two of three: the most that is standard is three keys; and the two numbers say how many there are.
#[test]
fn breaking_a_multisig_of_four_keys_or_with_a_wrong_number_is_not_standard() {
    let verdict_of = |opening: &str, key_count: usize, closing: &str| {
        let mut multisig = script(opening);
        for _ in 0..key_count {
            multisig.extend(pushed(&KEY_BYTES));
        }
        multisig.extend(script(closing));
        let mut payment = standard_payment();
        payment.outputs[0].script_pubkey = multisig.into();
        verdict(&payment)
    };
    let standard = [
        ("2", 2, "2 CHECKMULTISIG"),
        ("1", 2, "2 CHECKMULTISIG"),
        ("2", 3, "3 CHECKMULTISIG"),
    ];
    for (opening, key_count, closing) in standard {
        assert_eq!(verdict_of(opening, key_count, closing), "standard");
    }
    let refused = [
        ("1", 4, "4 CHECKMULTISIG"),
        ("3", 2, "2 CHECKMULTISIG"),
        ("2", 2, "3 CHECKMULTISIG"),
        ("0", 2, "2 CHECKMULTISIG"),
        ("1", 2, "0 CHECKMULTISIG"),
        ("1", 2, "CHECKMULTISIG"),
        ("1", 2, ""),
    ];
    for (opening, key_count, closing) in refused {
        let refusal = verdict_of(opening, key_count, closing);
        assert_eq!(refusal, "scriptpubkey", "{opening} {key_count} {closing}");
    }
}

/// Each form of output, with the least value that is worth spending.
fn least_values() -> Vec<(Vec<u8>, i64)> {
    let to_key = |key: &[u8]| [pushed(key), script("CHECKSIG")].concat();
    let mut known = vec![
        (to_key(&[0x02; 33]), 576),
        (to_key(&[0x04; 65]), 672),
        (key_hash_output(), 546),
        (script_hash_output(&[]), 540),
        ([script("0"), pushed(&[0; 20])].concat(), 294),
        ([script("0"), pushed(&[0; 32])].concat(), 330),
        ([script("1"), pushed(&[0; 32])].concat(), 330),
        (script("1 0x024e73"), 240),
    ];
    for version in 1..=16 {
        known.push((
            [script(&version.to_string()), pushed(&[0; 2])].concat(),
            240,
        ));
    }
    known
}

#[test]
fn derived_each_form_of_output_has_its_known_least_value() {
    let mut payment = standard_payment();
    // The one output of dust allowed is there already.
    payment.outputs.push(output(0, key_hash_output()));
    for (script_pubkey, least_sats) in least_values() {
        payment.outputs[0] = output(least_sats, script_pubkey.clone());
        assert_eq!(verdict(&payment), "standard", "{script_pubkey:?}");
        payment.outputs[0] = output(least_sats - 1, script_pubkey.clone());
        assert_eq!(verdict(&payment), "dust", "{script_pubkey:?}");
    }
    assert!(is_pay_to_anchor(&script("1 0x024e73")));
}

/// A redeem script with as many signature operations as one may have.
fn full_redeem_script() -> Vec<u8> {
    let mut redeem_script = [script("0"), pushed(&KEY_BYTES)].concat();
    for _ in 1..SIGOPS_OF_THE_FULL_REDEEM_SCRIPT {
        redeem_script.extend(script("2DUP CHECKSIG DROP"));
    }
    redeem_script.extend(script("CHECKSIG NOT"));
    redeem_script
}

/// The verdict on a transaction that spends `spent`, each output with the script that spends it.
fn inputs_verdict(spent: &[(Vec<u8>, Vec<u8>)]) -> Result<(), String> {
    let mut transaction = standard_payment();
    transaction.inputs = spent
        .iter()
        .map(|(_, script_sig)| input(script_sig.clone()))
        .collect();
    let spent_scripts: Vec<&[u8]> = spent.iter().map(|(script, _)| script.as_slice()).collect();
    check_inputs_standard(&transaction, &spent_scripts)
}

#[test]
fn breaking_a_transaction_holds_2500_signature_operations_and_not_one_more() {
    let redeem_script = full_redeem_script();
    let full = (script_hash_output(&redeem_script), pushed(&redeem_script));
    let per_input = redeem_script_sigop_count(&full.0, &full.1);
    assert_eq!(
        usize::try_from(per_input).unwrap(),
        SIGOPS_OF_THE_FULL_REDEEM_SCRIPT
    );
    let too_many = Err(TOO_MANY_SIGOPS.to_owned());

    let mut spent = vec![full.clone(); FULL_INPUT_COUNT];
    assert_eq!(inputs_verdict(&spent), Ok(()));
    spent.push(full);
    assert_eq!(inputs_verdict(&spent), too_many);

    spent.truncate(FULL_INPUT_COUNT);
    let of_a_key = (
        [pushed(&KEY_BYTES), script("CHECKSIG")].concat(),
        Vec::new(),
    );
    spent.extend(vec![of_a_key.clone(); 10]);
    assert_eq!(inputs_verdict(&spent), Ok(()));
    // The operations of a witness are not counted here.
    let key_program = [script("0"), pushed(&hash160(&KEY_BYTES))].concat();
    let script_program = [script("0"), pushed(&sha256(&of_a_key.0))].concat();
    let taproot = [script("1"), pushed(&KEY_BYTES[1..])].concat();
    for program in [key_program, script_program, taproot] {
        spent.push((program, Vec::new()));
    }
    assert_eq!(inputs_verdict(&spent), Ok(()));
    spent.push(of_a_key);
    assert_eq!(inputs_verdict(&spent), too_many);
}

fn spends_a_program(spent_script: &[u8], script_sig: Vec<u8>) -> bool {
    let mut transaction = standard_payment();
    transaction.inputs = vec![input(script_sig)];
    spends_non_anchor_witness_program(&transaction, &[spent_script])
}

#[test]
fn inverse_a_witness_program_is_seen_in_the_output_and_in_the_script_it_hashes() {
    let to_a_key = [pushed(&KEY_BYTES), script("CHECKSIG")].concat();
    let plain = script("1 CHECKSIG");
    assert!(!spends_a_program(&to_a_key, Vec::new()));
    assert!(!spends_a_program(&key_hash_output(), Vec::new()));
    let script_sig = [script("0"), pushed(&plain)].concat();
    assert!(!spends_a_program(&script_hash_output(&plain), script_sig));

    let witness_script = script("12 HASH160 DUP EQUAL");
    let programs = [
        [script("0"), pushed(&sha256(&witness_script))].concat(),
        [script("0"), pushed(&hash160(&KEY_BYTES))].concat(),
        [script("1"), pushed(&KEY_BYTES[1..])].concat(),
        // A version and a size that mean nothing yet.
        [script("1"), pushed(&KEY_BYTES)].concat(),
    ];
    for program in programs {
        assert!(spends_a_program(&program, Vec::new()), "{program:?}");
        let nested = script_hash_output(&program);
        assert!(spends_a_program(&nested, pushed(&program)), "{program:?}");
        assert!(!spends_a_program(&nested, Vec::new()), "{program:?}");
    }
    let anchor = script("1 0x024e73");
    assert!(!spends_a_program(&anchor, Vec::new()));
}

/// Rates per 1,000 virtual bytes, with the fee of each size.
const KNOWN_FEES: [(i64, &[(i64, i64)]); 5] = [
    (0, &[(0, 0), (100_000, 0)]),
    (
        1_000,
        &[
            (0, 0),
            (1, 1),
            (121, 121),
            (999, 999),
            (1_000, 1_000),
            (9_000, 9_000),
        ],
    ),
    (
        -1_000,
        &[
            (0, 0),
            (1, -1),
            (121, -121),
            (999, -999),
            (1_000, -1_000),
            (9_000, -9_000),
        ],
    ),
    (
        123,
        &[
            (0, 0),
            (8, 1),
            (9, 2),
            (121, 15),
            (122, 16),
            (999, 123),
            (1_000, 123),
            (9_000, 1_107),
        ],
    ),
    (-123, &[(0, 0), (8, -1), (9, -1)]),
];

#[test]
fn passing_every_known_rate_asks_its_fee_of_each_size() {
    for (rate, fees) in KNOWN_FEES {
        for (size_vbytes, fee_sats) in fees {
            let asked = FeeRate::per_kilo_vbyte(rate).fee_for(*size_vbytes);
            assert_eq!(asked, *fee_sats, "{rate} for {size_vbytes}");
        }
    }
}

#[test]
fn derived_a_rate_keeps_the_whole_fraction_and_is_shown_per_thousand_bytes() {
    let per_kilo = FeeRate::per_kilo_vbyte;
    for (fee_sats, size_vbytes) in [(-1, 0), (0, 0), (1, 0), (1, -1_000)] {
        assert_eq!(
            FeeRate::from_fee_and_size(fee_sats, size_vbytes),
            per_kilo(0)
        );
    }
    for sats in [-1, 0, 1] {
        assert_eq!(FeeRate::from_fee_and_size(sats, 1_000), per_kilo(sats));
    }
    for (fee_sats, size_vbytes, below, above) in [
        (1, 1_001, 0, 1),
        (2, 1_001, 1, 2),
        (26, 789, 32, 33),
        (27, 789, 34, 35),
    ] {
        let rate = FeeRate::from_fee_and_size(fee_sats, size_vbytes);
        assert!(
            rate > per_kilo(below) && rate < per_kilo(above),
            "{fee_sats}"
        );
    }
    let largest = FeeRate::from_fee_and_size(MAX_MONEY_SATS, i64::from(i32::MAX));
    assert_eq!(largest.sats_per_kilo_vbyte(), 977_888_703);

    let shown = [
        (1, "0.00000001 BTC/kvB"),
        (0, "0.00000000 BTC/kvB"),
        (-1, "-0.00000001 BTC/kvB"),
        (-1_000, "-0.00001000 BTC/kvB"),
        (-100_000_001, "-1.00000001 BTC/kvB"),
    ];
    for (sats, text) in shown {
        assert_eq!(per_kilo(sats).text(), text);
    }
}
