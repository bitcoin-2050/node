//! The transactions the node relays, rule by rule: a policy, stricter than the consensus.

use bitcoin2050_primitives::{Transaction, TransactionEncoding, TransactionOutput};
use bitcoin2050_script::sigops::{MultisigCounting, redeem_script_sigop_count, script_sigop_count};

use super::fee_rate::FeeRate;
use super::options::{BareMultisig, MempoolOptions};
use crate::script_forms::{
    OutputForm, classify_output, evaluate_push_only, is_anchor_program, is_pay_to_anchor,
    is_pay_to_script_hash, is_push_only, is_unspendable, witness_program,
};

#[cfg(test)]
#[path = "policy_tests.rs"]
mod policy_tests;

const MIN_STANDARD_VERSION: i32 = 1;
const MAX_STANDARD_VERSION: i32 = 3;
/// `MAX_STANDARD_TX_WEIGHT`.
pub const MAX_STANDARD_TRANSACTION_WEIGHT_UNITS: u64 = 400_000;
/// The least size, the witness aside: a transaction of 64 bytes could pass for a node of the Merkle tree.
pub const MIN_STANDARD_NON_WITNESS_SIZE_BYTES: usize = 65;
const MAX_STANDARD_SCRIPT_SIG_BYTES: usize = 1_650;
const MAX_DUST_OUTPUTS: usize = 1;
/// `MAX_P2SH_SIGOPS`.
const MAX_P2SH_SIGOPS: u32 = 15;
/// BIP54's limit.
const MAX_LEGACY_SIGOPS: u32 = 2_500;
const MAX_STANDARD_WITNESS_SCRIPT_BYTES: usize = 3_600;
const MAX_STANDARD_WITNESS_STACK_ITEMS: usize = 100;
const MAX_STANDARD_WITNESS_STACK_ITEM_BYTES: usize = 80;
const MAX_STANDARD_TAPSCRIPT_STACK_ITEM_BYTES: usize = 80;
/// The most keys a standard bare multisig may have ("x-of-3").
const MAX_STANDARD_BARE_MULTISIG_KEYS: u8 = 3;
/// BIP341: an annex starts with this byte (`ANNEX_TAG`).
const ANNEX_TAG: u8 = 0x50;
/// BIP341: the leaf version bits of a control block (`TAPROOT_LEAF_MASK`) and the tapscript leaf
/// version (`TAPROOT_LEAF_TAPSCRIPT`).
const TAPROOT_LEAF_MASK: u8 = 0xfe;
const TAPROOT_LEAF_TAPSCRIPT: u8 = 0xc0;
/// BIP141 and BIP341 program sizes.
const SCRIPT_HASH_PROGRAM_BYTES: usize = 32;
const TAPROOT_PROGRAM_BYTES: usize = 32;
/// The witness version of segwit v0 programs (BIP141).
const SEGWIT_V0_WITNESS_VERSION: u8 = 0;
/// The witness version of taproot programs (BIP341).
const TAPROOT_WITNESS_VERSION: u8 = 1;
/// What spending an output adds to its size when its dust threshold is computed.
const SPEND_SIZE_OF_WITNESS_OUTPUT_BYTES: u64 = 32 + 4 + 1 + (107 / 4) + 4;
const SPEND_SIZE_OF_OTHER_OUTPUT_BYTES: u64 = 32 + 4 + 1 + 107 + 4;
/// The bytes of an output's value.
const OUTPUT_VALUE_BYTES: u64 = 8;

/// A rule a transaction breaks, with the reject reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandardnessViolation {
    /// A version outside 1 to 3 (`version`).
    Version,
    /// Heavier than 400,000 weight units (`tx-size`).
    TooHeavy,
    /// A signature script longer than 1,650 bytes (`scriptsig-size`).
    ScriptSigTooLarge,
    /// A signature script that is not only pushes (`scriptsig-not-pushonly`).
    ScriptSigNotPushOnly,
    /// An output of a nonstandard form (`scriptpubkey`).
    NonStandardOutput,
    /// More `OP_RETURN` bytes than allowed (`datacarrier`).
    DataCarrier,
    /// A bare multisig output while they are refused (`bare-multisig`).
    BareMultisig,
    /// More than one dust output (`dust`).
    Dust,
}

impl StandardnessViolation {
    /// The reject reason.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            StandardnessViolation::Version => "version",
            StandardnessViolation::TooHeavy => "tx-size",
            StandardnessViolation::ScriptSigTooLarge => "scriptsig-size",
            StandardnessViolation::ScriptSigNotPushOnly => "scriptsig-not-pushonly",
            StandardnessViolation::NonStandardOutput => "scriptpubkey",
            StandardnessViolation::DataCarrier => "datacarrier",
            StandardnessViolation::BareMultisig => "bare-multisig",
            StandardnessViolation::Dust => "dust",
        }
    }
}

/// BIP141 weight: three times the size without witness, plus the full size.
#[must_use]
pub fn transaction_weight_units(transaction: &Transaction, total_size_bytes: usize) -> u64 {
    let base_size_bytes = transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness);
    // The `primitives` crate's one writing of BIP141's weight, where a bare `* 3` stood.
    bitcoin2050_primitives::weight_units_from_sizes(base_size_bytes, total_size_bytes)
}

/// Whether a transaction is standard; the first rule it breaks is the one told.
///
/// # Errors
///
/// The first [`StandardnessViolation`].
pub fn check_standard_transaction(
    transaction: &Transaction,
    weight_units: u64,
    options: &MempoolOptions,
) -> Result<(), StandardnessViolation> {
    let version = transaction.version;
    if !(MIN_STANDARD_VERSION..=MAX_STANDARD_VERSION).contains(&version) {
        return Err(StandardnessViolation::Version);
    }
    if weight_units > MAX_STANDARD_TRANSACTION_WEIGHT_UNITS {
        return Err(StandardnessViolation::TooHeavy);
    }
    for input in &transaction.inputs {
        if input.script_sig.len() > MAX_STANDARD_SCRIPT_SIG_BYTES {
            return Err(StandardnessViolation::ScriptSigTooLarge);
        }
        if !is_push_only(&input.script_sig) {
            return Err(StandardnessViolation::ScriptSigNotPushOnly);
        }
    }
    check_outputs_standard(transaction, options)?;
    if dust_output_count(transaction, options.dust_relay_fee_rate) > MAX_DUST_OUTPUTS {
        return Err(StandardnessViolation::Dust);
    }
    Ok(())
}

/// The outputs' forms, the data carrier budget, and bare multisig.
fn check_outputs_standard(
    transaction: &Transaction,
    options: &MempoolOptions,
) -> Result<(), StandardnessViolation> {
    let mut data_carrier_bytes_left = options.max_data_carrier_bytes.unwrap_or(0);
    for output in &transaction.outputs {
        let form = classify_output(&output.script_pubkey);
        if !is_standard_form(form) {
            return Err(StandardnessViolation::NonStandardOutput);
        }
        match form {
            OutputForm::NullData => {
                let size_bytes = u64::try_from(output.script_pubkey.len()).unwrap_or(u64::MAX);
                data_carrier_bytes_left = data_carrier_bytes_left
                    .checked_sub(size_bytes)
                    .ok_or(StandardnessViolation::DataCarrier)?;
            }
            OutputForm::Multisig { .. } => {
                if options.bare_multisig == BareMultisig::Refused {
                    return Err(StandardnessViolation::BareMultisig);
                }
            }
            OutputForm::NonStandard
            | OutputForm::PayToPublicKey
            | OutputForm::PayToPublicKeyHash
            | OutputForm::PayToScriptHash
            | OutputForm::PayToAnchor
            | OutputForm::WitnessKeyHash
            | OutputForm::WitnessScriptHash
            | OutputForm::Taproot
            | OutputForm::WitnessUnknown => {}
        }
    }
    Ok(())
}

/// Every form but the nonstandard one, and multisig only up to x-of-3.
fn is_standard_form(form: OutputForm) -> bool {
    match form {
        OutputForm::NonStandard => false,
        OutputForm::Multisig {
            required,
            key_count,
        } => {
            let is_key_count_standard = (1..=MAX_STANDARD_BARE_MULTISIG_KEYS).contains(&key_count);
            is_key_count_standard && (1..=key_count).contains(&required)
        }
        OutputForm::PayToPublicKey
        | OutputForm::PayToPublicKeyHash
        | OutputForm::PayToScriptHash
        | OutputForm::NullData
        | OutputForm::PayToAnchor
        | OutputForm::WitnessKeyHash
        | OutputForm::WitnessScriptHash
        | OutputForm::Taproot
        | OutputForm::WitnessUnknown => true,
    }
}

/// The fee, at `dust_relay_fee_rate`, of spending `output`, nothing for an unspendable one.
#[must_use]
pub fn dust_threshold(output: &TransactionOutput, dust_relay_fee_rate: FeeRate) -> i64 {
    if is_unspendable(&output.script_pubkey) {
        return 0;
    }
    let script_length = output.script_pubkey.len();
    let script_bytes = u64::try_from(script_length).unwrap_or(u64::MAX);
    let output_size_bytes = OUTPUT_VALUE_BYTES
        .saturating_add(compact_size_length(script_length))
        .saturating_add(script_bytes);
    let spend_size_bytes = if witness_program(&output.script_pubkey).is_some() {
        SPEND_SIZE_OF_WITNESS_OUTPUT_BYTES
    } else {
        SPEND_SIZE_OF_OTHER_OUTPUT_BYTES
    };
    let size_vbytes = output_size_bytes.saturating_add(spend_size_bytes);
    dust_relay_fee_rate.fee_for(i64::try_from(size_vbytes).unwrap_or(i64::MAX))
}

/// Whether an output costs more to spend than it holds.
#[must_use]
pub fn is_dust(output: &TransactionOutput, dust_relay_fee_rate: FeeRate) -> bool {
    output.value.0 < dust_threshold(output, dust_relay_fee_rate)
}

/// How many outputs are dust.
#[must_use]
pub fn dust_output_count(transaction: &Transaction, dust_relay_fee_rate: FeeRate) -> usize {
    transaction
        .outputs
        .iter()
        .filter(|output| is_dust(output, dust_relay_fee_rate))
        .count()
}

/// The bytes of a `CompactSize` prefix for `length`, as the `primitives` crate's writer counts
/// them.
fn compact_size_length(length: usize) -> u64 {
    let length = u64::try_from(length).unwrap_or(u64::MAX);
    let prefix_bytes = bitcoin2050_primitives::compact_size_length_bytes(length);
    u64::try_from(prefix_bytes).unwrap_or(u64::MAX)
}

/// BIP54's legacy signature operations, then each spent output's form, `spent_scripts` in input
/// order.
///
/// # Errors
///
/// The debug message for the first input refused (the reason is always
/// `bad-txns-nonstandard-inputs`).
pub fn check_inputs_standard(
    transaction: &Transaction,
    spent_scripts: &[&[u8]],
) -> Result<(), String> {
    if !is_within_legacy_sigop_limit(transaction, spent_scripts) {
        return Err("non-witness sigops exceed bip54 limit".to_owned());
    }
    for (input_index, (input, spent_script)) in
        transaction.inputs.iter().zip(spent_scripts).enumerate()
    {
        match classify_output(spent_script) {
            OutputForm::NonStandard => return Err(format!("input {input_index} script unknown")),
            OutputForm::WitnessUnknown => {
                return Err(format!("input {input_index} witness program is undefined"));
            }
            OutputForm::PayToScriptHash => {
                check_redeem_script_standard(input_index, &input.script_sig)?;
            }
            OutputForm::PayToPublicKey
            | OutputForm::PayToPublicKeyHash
            | OutputForm::Multisig { .. }
            | OutputForm::NullData
            | OutputForm::PayToAnchor
            | OutputForm::WitnessKeyHash
            | OutputForm::WitnessScriptHash
            | OutputForm::Taproot => {}
        }
    }
    Ok(())
}

/// The accurate count of each signature script and each spent script (the redeem script's for
/// P2SH), at most 2,500 in all.
fn is_within_legacy_sigop_limit(transaction: &Transaction, spent_scripts: &[&[u8]]) -> bool {
    let mut sigops: u32 = 0;
    for (input, spent_script) in transaction.inputs.iter().zip(spent_scripts) {
        let script_sig_count = script_sigop_count(&input.script_sig, MultisigCounting::Announced);
        let spent_count = spent_script_sigop_count(spent_script, &input.script_sig);
        sigops = sigops
            .saturating_add(script_sig_count)
            .saturating_add(spent_count);
        if sigops > MAX_LEGACY_SIGOPS {
            return false;
        }
    }
    true
}

/// The redeem script's accurate count for a P2SH output, the output's own accurate count otherwise.
fn spent_script_sigop_count(spent_script: &[u8], script_sig: &[u8]) -> u32 {
    if is_pay_to_script_hash(spent_script) {
        return redeem_script_sigop_count(spent_script, script_sig);
    }
    script_sigop_count(spent_script, MultisigCounting::Announced)
}

/// A P2SH spend: the redeem script is there and has at most 15 signature operations.
fn check_redeem_script_standard(input_index: usize, script_sig: &[u8]) -> Result<(), String> {
    let stack = evaluate_push_only(script_sig).map_err(|error| {
        format!(
            "p2sh scriptsig malformed (input {input_index}: {})",
            error.message()
        )
    })?;
    let Some(redeem_script) = stack.last() else {
        return Err(format!("input {input_index} P2SH redeemscript missing"));
    };
    let sigop_count = script_sigop_count(redeem_script, MultisigCounting::Announced);
    if sigop_count > MAX_P2SH_SIGOPS {
        return Err(format!(
            "p2sh redeemscript sigops exceed limit (input {input_index}: {sigop_count} > {MAX_P2SH_SIGOPS})"
        ));
    }
    Ok(())
}

/// Each witness within the P2WSH and taproot limits, and none on a spend that takes no witness.
#[must_use]
pub fn is_witness_standard(transaction: &Transaction, spent_scripts: &[&[u8]]) -> bool {
    for (input, spent_script) in transaction.inputs.iter().zip(spent_scripts) {
        if input.witness.is_empty() {
            continue;
        }
        let stack: Vec<&[u8]> = input.witness.items().collect();
        if is_pay_to_anchor(spent_script) {
            return false;
        }
        let Some((program_script, is_nested)) = witness_script_of(spent_script, &input.script_sig)
        else {
            return false;
        };
        let Some(program) = witness_program(&program_script) else {
            return false;
        };
        let is_standard = match (program.version, program.program.len(), is_nested) {
            (SEGWIT_V0_WITNESS_VERSION, SCRIPT_HASH_PROGRAM_BYTES, _) => {
                is_script_hash_witness_standard(&stack)
            }
            (TAPROOT_WITNESS_VERSION, TAPROOT_PROGRAM_BYTES, false) => {
                is_taproot_witness_standard(&stack)
            }
            _ => true,
        };
        if !is_standard {
            return false;
        }
    }
    true
}

/// The script whose witness program a spend satisfies: the spent script, or the redeem script of a
/// P2SH spend, with whether it was nested.
fn witness_script_of(spent_script: &[u8], script_sig: &[u8]) -> Option<(Vec<u8>, bool)> {
    if !is_pay_to_script_hash(spent_script) {
        return Some((spent_script.to_vec(), false));
    }
    let stack = evaluate_push_only(script_sig).ok()?;
    let redeem_script = stack.last()?.clone();
    Some((redeem_script, true))
}

/// The P2WSH limits: a witness script of at most 3,600 bytes, at most 100 other items, each at most
/// 80 bytes.
fn is_script_hash_witness_standard(stack: &[&[u8]]) -> bool {
    let Some((witness_script, items)) = stack.split_last() else {
        return true;
    };
    if witness_script.len() > MAX_STANDARD_WITNESS_SCRIPT_BYTES {
        return false;
    }
    if items.len() > MAX_STANDARD_WITNESS_STACK_ITEMS {
        return false;
    }
    items
        .iter()
        .all(|item| item.len() <= MAX_STANDARD_WITNESS_STACK_ITEM_BYTES)
}

/// The taproot limits: no annex, a non-empty control block, and tapscript items of at most 80
/// bytes.
fn is_taproot_witness_standard(stack: &[&[u8]]) -> bool {
    let has_annex = stack.len() >= 2
        && stack
            .last()
            .is_some_and(|last| last.first() == Some(&ANNEX_TAG));
    if has_annex {
        return false;
    }
    match stack {
        [] => false,
        [_key_path_signature] => true,
        [items @ .., _script, control_block] => {
            let Some(leaf_byte) = control_block.first() else {
                return false;
            };
            if leaf_byte & TAPROOT_LEAF_MASK != TAPROOT_LEAF_TAPSCRIPT {
                return true;
            }
            items
                .iter()
                .all(|item| item.len() <= MAX_STANDARD_TAPSCRIPT_STACK_ITEM_BYTES)
        }
    }
}

/// Whether an input spends a witness program other than an anchor, directly or through P2SH.
#[must_use]
pub fn spends_non_anchor_witness_program(
    transaction: &Transaction,
    spent_scripts: &[&[u8]],
) -> bool {
    for (input, spent_script) in transaction.inputs.iter().zip(spent_scripts) {
        if let Some(program) = witness_program(spent_script)
            && !is_anchor_program(program)
        {
            return true;
        }
        if !is_pay_to_script_hash(spent_script) {
            continue;
        }
        let Ok(stack) = evaluate_push_only(&input.script_sig) else {
            continue;
        };
        let Some(redeem_script) = stack.last() else {
            continue;
        };
        if witness_program(redeem_script).is_some() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{
        OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid, Witness,
    };

    use super::{
        StandardnessViolation, check_inputs_standard, check_standard_transaction, dust_threshold,
        is_witness_standard,
    };
    use crate::mempool::fee_rate::FeeRate;
    use crate::mempool::options::{BareMultisig, MempoolOptions};

    fn p2wpkh() -> Vec<u8> {
        [&[0x00, 0x14][..], &[3; 20]].concat()
    }

    fn output(value_sats: i64, script_pubkey: Vec<u8>) -> TransactionOutput {
        TransactionOutput {
            value: SerializedAmount(value_sats),
            script_pubkey: script_pubkey.into(),
        }
    }

    fn spending(outputs: Vec<TransactionOutput>) -> Transaction {
        Transaction {
            version: 2,
            inputs: vec![TransactionInput {
                previous_output: OutPoint {
                    txid: Txid::default(),
                    output_index: 0,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness: Witness::default(),
            }],
            outputs,
            lock_time: 0,
        }
    }

    #[test]
    fn passing_a_plain_segwit_payment_is_standard() {
        let transaction = spending(vec![output(10_000, p2wpkh())]);

        assert_eq!(
            check_standard_transaction(&transaction, 400, &MempoolOptions::default()),
            Ok(())
        );
    }

    #[test]
    fn breaking_two_dust_outputs_are_refused_as_dust() {
        let transaction = spending(vec![output(1, p2wpkh()), output(1, p2wpkh())]);

        assert_eq!(
            check_standard_transaction(&transaction, 400, &MempoolOptions::default()),
            Err(StandardnessViolation::Dust)
        );
    }

    /// `OP_TRUE`: anyone could spend it.
    #[test]
    fn breaking_an_output_of_no_known_form_is_refused() {
        let transaction = spending(vec![output(10_000, vec![0x51])]);

        assert_eq!(
            check_standard_transaction(&transaction, 400, &MempoolOptions::default()),
            Err(StandardnessViolation::NonStandardOutput)
        );
    }

    #[test]
    fn breaking_version_four_is_refused_before_anything_else() {
        let mut transaction = spending(vec![output(1, vec![0xff])]);
        transaction.version = 4;

        assert_eq!(
            check_standard_transaction(&transaction, 400_001, &MempoolOptions::default()),
            Err(StandardnessViolation::Version)
        );
    }

    #[test]
    fn breaking_data_past_the_carrier_budget_is_refused() {
        let options = MempoolOptions {
            max_data_carrier_bytes: Some(3),
            ..MempoolOptions::default()
        };
        let transaction = spending(vec![output(0, vec![0x6a, 0x02, 1, 2])]);

        assert_eq!(
            check_standard_transaction(&transaction, 400, &options),
            Err(StandardnessViolation::DataCarrier)
        );
    }

    #[test]
    fn neutral_a_bare_multisig_is_standard_unless_refused_by_option() {
        let key = [&[0x02][..], &[9; 32]].concat();
        let script = [&[0x51, 33][..], &key, &[0x51, 0xae]].concat();
        let transaction = spending(vec![output(10_000, script)]);
        let mut options = MempoolOptions::default();

        assert_eq!(
            check_standard_transaction(&transaction, 400, &options),
            Ok(())
        );
        options.bare_multisig = BareMultisig::Refused;
        assert_eq!(
            check_standard_transaction(&transaction, 400, &options),
            Err(StandardnessViolation::BareMultisig)
        );
    }

    #[test]
    fn inverse_the_dust_threshold_of_a_witness_output_is_below_a_legacy_ones() {
        let rate = FeeRate::per_kilo_vbyte(3_000);
        let p2pkh = [&[0x76, 0xa9, 0x14][..], &[1; 20], &[0x88, 0xac]].concat();

        assert_eq!(dust_threshold(&output(0, p2wpkh()), rate), 294);
        assert_eq!(dust_threshold(&output(0, p2pkh), rate), 546);
    }

    #[test]
    fn derived_an_unknown_witness_version_spent_is_a_nonstandard_input() {
        let transaction = spending(vec![output(10_000, p2wpkh())]);
        let future_program = [&[0x52, 0x20][..], &[1; 32]].concat();

        assert_eq!(
            check_inputs_standard(&transaction, &[&future_program]),
            Err("input 0 witness program is undefined".to_owned())
        );
    }

    #[test]
    fn derived_a_witness_on_a_legacy_spend_is_not_standard() {
        let mut transaction = spending(vec![output(10_000, p2wpkh())]);
        transaction.inputs[0].witness = Witness::from_items(vec![vec![1]]);
        let p2pkh = [&[0x76, 0xa9, 0x14][..], &[1; 20], &[0x88, 0xac]].concat();

        assert!(!is_witness_standard(&transaction, &[&p2pkh]));
    }

    /// A P2SH scriptSig of 1,001 pushes passes the stack of 1,000: a malformed nonstandard input.
    #[test]
    fn breaking_a_p2sh_script_sig_of_1001_pushes_is_a_malformed_nonstandard_input() {
        let refused = super::check_redeem_script_standard(0, &[0x51; 1_001]);

        assert_eq!(
            refused,
            Err("p2sh scriptsig malformed (input 0: Stack size limit exceeded)".to_owned())
        );
    }

    /// 1,000 pushes are within the stack.
    #[test]
    fn neutral_a_p2sh_script_sig_of_1000_pushes_is_within_the_stack() {
        let mut script_sig = vec![0x51; 999];
        script_sig.push(0x00);

        assert_eq!(super::check_redeem_script_standard(0, &script_sig), Ok(()));
    }
}
