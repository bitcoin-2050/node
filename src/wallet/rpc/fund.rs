//! A transaction funded by the wallet: the outputs and the coins the caller gave, coins of the wallet to
//! cover them, and the change. `fundrawtransaction`, `walletcreatefundedpsbt` and `send` share it.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin2050_primitives::{OutPoint, Transaction};
use serde_json::Value;

use super::fund_options::fee_choice_of;
use super::spend::{fee_control_of, fee_paying_positions, system_random};
use super::spend_environment::NodeSpendEnvironment;
use crate::mempool::fee_rate::FeeRate;
use crate::rpc::addresses::decode_destination;
use crate::rpc::amount::amount_from_value;
use crate::rpc::call_options::CallOptions;
use crate::rpc::json::decode_hex;
use crate::rpc::methods::multisig::public_key_of;
use crate::rpc::params::{int_of, integer_of, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::raw_transaction::{invalid_parameter, outpoint_of};
use crate::rpc::strict_object::ANY_TYPE;
use crate::rpc::table::CallScope;
use crate::script_signing::raw::SpentCoins;
use crate::wallet::descriptor::{ChecksumRequirement, KeyOrigin, OutputType, parse};
use crate::wallet::hashes::hash160;
use crate::wallet::keys::path::KeyPath;
use crate::wallet::model::Wallet;
use crate::wallet::model::coins::{LockPersistence, TRUC_MAX_WEIGHT, TRUC_VERSION};
use crate::wallet::script::pay_to_witness_public_key_hash;
use crate::wallet::spend::build::{
    BuiltTransaction, OtherInputs, Payment, Signing, SpendControl, create_payments,
};
use crate::wallet::spend::preselected::PreselectedInput;
use crate::wallet::spend::rounds::MAX_STANDARD_TX_WEIGHT;

/// The lightest input: outpoint, sequence and empty script at four units a byte, and an empty witness.
const MIN_INPUT_WEIGHT: i64 = 165;

/// Every option of the three commands: each takes those of the others in silence.
const KNOWN_OPTIONS: [(&str, &str); 27] = [
    ("add_inputs", "bool"),
    ("add_to_wallet", "bool"),
    ("changeAddress", "string"),
    ("changePosition", "number"),
    ("change_address", "string"),
    ("change_position", "number"),
    ("change_type", "string"),
    ("conf_target", "number"),
    ("estimate_mode", "string"),
    ("feeRate", ANY_TYPE),
    ("fee_rate", ANY_TYPE),
    ("includeWatching", "bool"),
    ("include_unsafe", "bool"),
    ("include_watching", "bool"),
    ("input_weights", "array"),
    ("inputs", "array"),
    ("lockUnspents", "bool"),
    ("lock_unspents", "bool"),
    ("locktime", "number"),
    ("max_tx_weight", "number"),
    ("maxconf", "number"),
    ("minconf", "number"),
    ("psbt", "bool"),
    ("replaceable", "bool"),
    ("solving_data", "object"),
    ("subtractFeeFromOutputs", "array"),
    ("subtract_fee_from_outputs", "array"),
];

/// The options for which a null is as good as nothing. For any other, a value was meant and is missing.
const NULL_IS_NOTHING: [&str; 12] = [
    "add_to_wallet",
    "conf_target",
    "estimate_mode",
    "feeRate",
    "fee_rate",
    "includeWatching",
    "include_watching",
    "inputs",
    "locktime",
    "psbt",
    "subtractFeeFromOutputs",
    "subtract_fee_from_outputs",
];

/// Whether a rate the caller gave may be below the lowest the network relays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LowRates {
    Accepted,
    Refused,
}

/// What a command asks to fund.
pub(super) struct FundRequest<'call> {
    /// The version, the lock time and the inputs; its outputs are in `payments`.
    pub(super) transaction: Transaction,
    pub(super) payments: Vec<Payment>,
    pub(super) options: &'call CallOptions,
    /// The coins of the inputs that the node knows.
    pub(super) coins: SpentCoins,
    /// Whether coins are added to those given, unless an option says it.
    pub(super) other_inputs: OtherInputs,
    pub(super) low_rates: LowRates,
}

/// The first of `names` that the options hold: some have an old name and a new one.
fn option_of<'options>(
    options: &'options CallOptions,
    names: [&str; 2],
) -> Option<&'options Value> {
    names.iter().find_map(|name| options.get(name))
}

/// The outputs of `options` that pay the fee, among those called `names`.
///
/// # Errors
///
/// A position that is none, or given twice.
pub(super) fn payers_of(
    options: &CallOptions,
    option: &str,
    names: &[String],
) -> Result<BTreeSet<usize>, RpcError> {
    match options.get(option) {
        None => Ok(BTreeSet::new()),
        Some(Value::Object(members)) => {
            let instructions = Value::Array(members.values().cloned().collect());
            fee_paying_positions(Some(&instructions), names)
        }
        Some(Value::Array(_)) => fee_paying_positions(options.get(option), names),
        Some(_) => Err(RpcError::new(
            RpcErrorCode::MiscError,
            "JSON value is not an object or array as expected",
        )),
    }
}

fn refuse_nulls(options: &CallOptions) -> Result<(), RpcError> {
    for (name, expected) in KNOWN_OPTIONS {
        let is_null = options.has(name) && options.get(name).is_none();
        if is_null && !NULL_IS_NOTHING.contains(&name) {
            return Err(type_error(&Value::Null, expected));
        }
    }
    Ok(())
}

/// The transaction funded, unsigned.
///
/// # Errors
///
/// The option that is wrong, or why the wallet cannot fund it.
pub(super) fn fund(
    scope: &CallScope<'_>,
    wallet: &mut Wallet,
    request: &FundRequest<'_>,
) -> Result<BuiltTransaction, RpcError> {
    let options = request.options;
    options.check(&KNOWN_OPTIONS)?;
    refuse_nulls(options)?;
    let mut control = SpendControl {
        version: request.transaction.version,
        lock_time: Some(request.transaction.lock_time),
        other_inputs: other_inputs_of(options, request.other_inputs)?,
        signing: Signing::Unsigned,
        ..SpendControl::default()
    };
    read_change(&mut control, options, wallet, request.payments.len())?;
    let locks_coins =
        option_of(options, ["lock_unspents", "lockUnspents"]) == Some(&Value::Bool(true));
    control.includes_unsafe = options.bool("include_unsafe")?.unwrap_or(false);
    read_fee(scope, &mut control, options, request.low_rates)?;
    control.depths = depths_of(options, control.depths)?;
    if let Some(solving_data) = options.get("solving_data") {
        read_solving_data(&mut control, solving_data, wallet)?;
    }
    let weights = input_weights_of(options)?;
    control.max_weight = max_weight_of(options, control.version)?;
    if request.payments.is_empty() {
        return Err(invalid_parameter("TX must have at least one output"));
    }
    control.preselected = preselected_inputs(wallet, request, &weights)?;
    let environment = NodeSpendEnvironment::from_scope(scope);
    let mut random = system_random()?;
    let built = create_payments(
        wallet,
        &request.payments,
        &control,
        &environment,
        &mut random,
    )
    .map_err(|error| wallet_error(&error.message()))?;
    if locks_coins {
        lock_inputs(wallet, &built.transaction)?;
    }
    Ok(built)
}

fn wallet_error(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::WalletError, message)
}

fn other_inputs_of(options: &CallOptions, usual: OtherInputs) -> Result<OtherInputs, RpcError> {
    Ok(match options.bool("add_inputs")? {
        None => usual,
        Some(true) => OtherInputs::Allowed,
        Some(false) => OtherInputs::Refused,
    })
}

/// Where the change goes, and in which place among the outputs.
fn read_change(
    control: &mut SpendControl,
    options: &CallOptions,
    wallet: &Wallet,
    payment_count: usize,
) -> Result<(), RpcError> {
    let invalid = |message: &str| RpcError::new(RpcErrorCode::InvalidAddressOrKey, message);
    let address = option_of(options, ["change_address", "changeAddress"]);
    if let Some(Value::String(address)) = address {
        let destination = decode_destination(address, wallet.chain())
            .map_err(|_| invalid("Change address must be a valid bitcoin address"))?;
        control.change_script = Some(destination.script_pubkey());
    }
    if let Some(position) = option_of(options, ["change_position", "changePosition"]) {
        let position = usize::try_from(int_of(position)?).unwrap_or(usize::MAX);
        if position > payment_count {
            return Err(invalid_parameter("changePosition out of bounds"));
        }
        control.change_position = Some(position);
    }
    let Some(Value::String(name)) = options.get("change_type") else {
        return Ok(());
    };
    if address.is_some() {
        return Err(invalid_parameter(
            "Cannot specify both change address and address type options",
        ));
    }
    let change_type = OutputType::from_name(name);
    control.change_type =
        Some(change_type.ok_or_else(|| invalid(&format!("Unknown change type '{name}'")))?);
    Ok(())
}

/// The fee asked: a rate in coins per kilobyte, one in satoshis per byte, or a target.
fn read_fee(
    scope: &CallScope<'_>,
    control: &mut SpendControl,
    options: &CallOptions,
    low_rates: LowRates,
) -> Result<(), RpcError> {
    let old_rate = options.get("feeRate");
    if old_rate.is_some() {
        let conflicts = [
            (
                "fee_rate",
                "Cannot specify both fee_rate (sat/vB) and feeRate (BTC/kvB)",
            ),
            (
                "conf_target",
                "Cannot specify both conf_target and feeRate. Please provide either a confirmation target in blocks for automatic fee estimation, or an explicit fee rate.",
            ),
            (
                "estimate_mode",
                "Cannot specify both estimate_mode and feeRate",
            ),
        ];
        for (name, message) in conflicts {
            if options.has(name) {
                return Err(invalid_parameter(message));
            }
        }
    }
    let old_rate = old_rate.map(amount_from_value).transpose()?;
    let replaceable = options.bool("replaceable")?;
    let mut fee = fee_control_of(scope, fee_choice_of(options), replaceable)?;
    fee.overrides_minimum = fee.fee_rate.is_some() && low_rates == LowRates::Accepted;
    if let Some(sats_per_kvb) = old_rate {
        fee.fee_rate = Some(FeeRate::per_kilo_vbyte(sats_per_kvb));
        fee.overrides_minimum = true;
    }
    control.fee = fee;
    Ok(())
}

fn depths_of(options: &CallOptions, usual: (i32, i32)) -> Result<(i32, i32), RpcError> {
    let min_depth = options.integer("minconf")?.unwrap_or(usual.0);
    if min_depth < 0 {
        return Err(invalid_parameter("Negative minconf"));
    }
    let max_depth = options.integer("maxconf")?.unwrap_or(usual.1);
    if options.has("maxconf") && max_depth < min_depth {
        return Err(invalid_parameter(&format!(
            "maxconf can't be lower than minconf: {max_depth} < {min_depth}"
        )));
    }
    Ok((min_depth, max_depth))
}

fn max_weight_of(options: &CallOptions, version: i32) -> Result<Option<i64>, RpcError> {
    let asked = options.integer("max_tx_weight")?.map(i64::from);
    if version != TRUC_VERSION {
        return Ok(asked);
    }
    Ok(Some(asked.map_or(TRUC_MAX_WEIGHT, |weight| {
        weight.min(TRUC_MAX_WEIGHT)
    })))
}

/// The keys, the scripts and the descriptors of the coins that are not the wallet's.
fn read_solving_data(
    control: &mut SpendControl,
    solving_data: &Value,
    wallet: &Wallet,
) -> Result<(), RpcError> {
    let known = &mut control.solving_data;
    for text in texts_of(solving_data, "pubkeys")? {
        let public_key = public_key_of(text)?;
        let key_id = public_key.key_id();
        let origin = KeyOrigin {
            fingerprint: key_id.fingerprint(),
            path: KeyPath::default(),
        };
        known.keys.insert(key_id, (public_key, origin));
        let witness_script = pay_to_witness_public_key_hash(&key_id.0);
        known
            .scripts
            .insert(hash160(&witness_script), witness_script);
    }
    for text in texts_of(solving_data, "scripts")? {
        let script = decode_hex(text).ok_or_else(|| {
            RpcError::new(
                RpcErrorCode::InvalidAddressOrKey,
                &format!("'{text}' is not hex"),
            )
        })?;
        known.scripts.insert(hash160(&script), script);
    }
    for text in texts_of(solving_data, "descriptors")? {
        let unreadable = |reason: &str| {
            // Put together at once: a text that grows leaves a copy where it was, and this one may repeat a private key.
            let message = ["Unable to parse descriptor '", text, "': ", reason].concat();
            RpcError::repeating(RpcErrorCode::InvalidParameter, message)
        };
        let parsed = parse(text, wallet.chain(), ChecksumRequirement::Required)
            .map_err(|error| unreadable(&error.message))?;
        for descriptor in &parsed.descriptors {
            let (expanded, _cache) = descriptor
                .expand(0, Some(&parsed.keys), None)
                .map_err(|error| unreadable(&error.to_string()))?;
            known.keys.extend(expanded.keys);
            known.scripts.extend(expanded.scripts);
            known.taproot_outputs.extend(expanded.taproot_outputs);
        }
    }
    Ok(())
}

/// The texts of the array `name` of `object`, none when it is absent.
fn texts_of<'call>(object: &'call Value, name: &str) -> Result<Vec<&'call str>, RpcError> {
    let elements = match object.get(name) {
        None => return Ok(Vec::new()),
        Some(Value::Array(elements)) => elements,
        Some(other) => return Err(type_error(other, "array")),
    };
    let mut texts = Vec::with_capacity(elements.len());
    for element in elements {
        texts.push(
            element
                .as_str()
                .ok_or_else(|| type_error(element, "string"))?,
        );
    }
    Ok(texts)
}

/// The weight told for the inputs that have one.
fn input_weights_of(options: &CallOptions) -> Result<BTreeMap<OutPoint, i64>, RpcError> {
    let mut weights = BTreeMap::new();
    let Some(Value::Array(inputs)) = options.get("input_weights") else {
        return Ok(weights);
    };
    let no_member = serde_json::Map::new();
    for input in inputs {
        // What is no object has none of the members looked for.
        let members = input.as_object().unwrap_or(&no_member);
        let outpoint = outpoint_of(members)?;
        let Some(weight @ Value::Number(_)) = members.get("weight") else {
            return Err(invalid_parameter("Invalid parameter, missing weight key"));
        };
        let weight = integer_of(weight)?;
        if weight < MIN_INPUT_WEIGHT {
            return Err(invalid_parameter(
                "Invalid parameter, weight cannot be less than 165 (41 bytes (size of outpoint + sequence + empty scriptSig) * 4 (witness scaling factor)) + 1 (empty witness)",
            ));
        }
        if weight > MAX_STANDARD_TX_WEIGHT {
            return Err(invalid_parameter(&format!(
                "Invalid parameter, weight cannot be greater than the maximum standard tx weight of {MAX_STANDARD_TX_WEIGHT}"
            )));
        }
        weights.insert(outpoint, weight);
    }
    Ok(weights)
}

/// The coins of the inputs given, those of others with what the node knows of them.
fn preselected_inputs(
    wallet: &Wallet,
    request: &FundRequest<'_>,
    weights: &BTreeMap<OutPoint, i64>,
) -> Result<Vec<PreselectedInput>, RpcError> {
    let mut chosen: Vec<PreselectedInput> = Vec::with_capacity(request.transaction.inputs.len());
    for input in &request.transaction.inputs {
        let outpoint = input.previous_output;
        let external_output = if wallet.own_output_at(&outpoint).is_some() {
            None
        } else {
            let coin = request.coins.get(&outpoint).cloned();
            Some(coin.ok_or_else(|| wallet_error("Unable to find UTXO for external input"))?)
        };
        // A coin named twice is spent once, as it was named last.
        chosen.retain(|known| known.outpoint != outpoint);
        chosen.push(PreselectedInput {
            external_output,
            weight: weights.get(&outpoint).copied(),
            sequence: Some(input.sequence),
            script_sig: input.script_sig.clone(),
            witness: input.witness.clone(),
            ..PreselectedInput::new(outpoint)
        });
    }
    for (outpoint, weight) in weights {
        let is_chosen = chosen.iter().any(|known| known.outpoint == *outpoint);
        if !is_chosen {
            chosen.push(input_named_by_its_weight(wallet, *outpoint, *weight)?);
        }
    }
    Ok(chosen)
}

/// A coin whose weight is told is one to spend, though the transaction does not have it yet.
fn input_named_by_its_weight(
    wallet: &Wallet,
    outpoint: OutPoint,
    weight: i64,
) -> Result<PreselectedInput, RpcError> {
    if wallet.own_output_at(&outpoint).is_none() {
        return Err(wallet_error(&format!(
            "Not found pre-selected input {}:{}",
            outpoint.txid.as_hash().to_display_hex(),
            outpoint.output_index
        )));
    }
    Ok(PreselectedInput {
        weight: Some(weight),
        ..PreselectedInput::new(outpoint)
    })
}

fn lock_inputs(wallet: &mut Wallet, transaction: &Transaction) -> Result<(), RpcError> {
    for input in &transaction.inputs {
        wallet
            .lock_coin(input.previous_output, LockPersistence::InMemory)
            .map_err(|error| {
                wallet_error(&format!("Error: a coin could not be locked: {error}"))
            })?;
    }
    Ok(())
}
