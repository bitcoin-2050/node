//! Sending.

use std::collections::BTreeSet;
use std::time::Duration;

use bitcoin2050_primitives::{Transaction, TransactionEncoding, Txid};
use serde_json::Value;

use super::coins::reused_addresses_param;
use super::spend_environment::NodeSpendEnvironment;
use super::{ensure_unlocked, lock_synced, wallet_for_request};
use crate::mempool::fee_rate::FeeRate;
use crate::mempool::package::PackageTransaction;
use crate::mempool::service::BroadcastOutcome;
use crate::random::NodeRandom;
use crate::rpc::addresses::{Destination, decode_destination};
use crate::rpc::amount::{amount_from_value, amount_from_value_with_decimals};
use crate::rpc::answers::{Answer, hex, object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType, Standing, int_of, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::raw_transaction::invalid_parameter;
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::wallet::context::LoadedWallet;
use crate::wallet::log::{WalletLogCategory, log_wallet};
use crate::wallet::model::coins::ReusedAddresses;
use crate::wallet::model::commit::{MempoolExits, TransactionComments};
use crate::wallet::model::{Wallet, WalletError, WalletFlags};
use crate::wallet::options::PaymentSending;
use crate::wallet::spend::build::{BuiltTransaction, Recipient, SpendControl, create_transaction};
use crate::wallet::spend::fees::{FeeControl, FeeEstimateMode};

/// How long the wallet waits for the mempool's answer.
const MEMPOOL_ANSWER_TIMEOUT: Duration = Duration::from_secs(60);
/// A fee rate given in sat/vB has three decimals.
const FEE_RATE_DECIMALS: i64 = 3;
const ESTIMATE_MODES: [&str; 3] = ["unset", "economical", "conservative"];

const SEND_TO_ADDRESS_PARAMS: [ParamSpec; 11] = [
    ParamSpec::required(
        "address",
        ParamType::String,
        "The address to pay.",
    ),
    ParamSpec::required(
        "amount",
        ParamType::Amount,
        "The amount in BTC to send. eg 0.1",
    ),
    ParamSpec::optional(
        "comment",
        ParamType::String,
        "What the payment is for: only the wallet keeps it.",
    ),
    ParamSpec::optional(
        "comment_to",
        ParamType::String,
        "A comment to store the name of the person or organization to which you're sending the transaction.",
    ),
    ParamSpec::optional(
        "subtractfeefromamount",
        ParamType::Bool,
        "Whether the one who is paid pays the fee: it comes out of the amount.",
    )
    .or_value("false"),
    ParamSpec::optional(
        "replaceable",
        ParamType::Bool,
        "Whether the payment says that it may be replaced (BIP125).",
    )
    .or_else_told("what -walletrbf says"),
    ParamSpec::optional(
        "conf_target",
        ParamType::Number,
        "In how many blocks the payment is to be confirmed.",
    )
    .or_else_told("what -txconfirmtarget says"),
    ParamSpec::optional(
        "estimate_mode",
        ParamType::String,
        "How careful the estimate of the fee is: unset, economical or conservative, in any case.",
    )
    .or_value("\"unset\""),
    ParamSpec::optional(
        "avoid_reuse",
        ParamType::Bool,
        "Whether the coins of addresses already paid from are left; only for a wallet that tells them apart (avoid_reuse).",
    )
    .or_value("true"),
    ParamSpec::optional(
        "fee_rate",
        ParamType::Amount,
        "Specify a fee rate in sat/vB.",
    )
    .or_else_told("what the wallet estimates"),
    ParamSpec::optional(
        "verbose",
        ParamType::Bool,
        "Whether the answer says how the fee was chosen.",
    )
    .or_value("false"),
];

const SENDTOADDRESS_ANSWERS: &[Answer] = &[
    hex("", "The identifier of the transaction.").when("verbose is false"),
    object(
        "",
        &[&[
            hex("txid", "The identifier of the transaction."),
            text("fee_reason", "Why this fee rate was chosen."),
        ]],
        "",
    )
    .when("verbose is true"),
];

/// `sendtoaddress`.
pub const SEND_TO_ADDRESS: MethodSpec = MethodSpec {
    name: "sendtoaddress",
    category: Category::Wallet,
    params: &SEND_TO_ADDRESS_PARAMS,
    answers: SENDTOADDRESS_ANSWERS,
    summary: "Pays an address.",
    handler: sendtoaddress,
};

const SEND_MANY_PARAMS: [ParamSpec; 10] = [
    ParamSpec::optional("dummy", ParamType::String, "No longer used: \"\".")
        .or_value("\"\"")
        .standing(Standing::Placeholder),
    ParamSpec::required(
        "amounts",
        shared_params::AMOUNTS,
        "What each address receives, in BTC.",
    ),
    ParamSpec::optional("minconf", ParamType::Number, "Ignored dummy value")
        .standing(Standing::Placeholder),
    ParamSpec::optional("comment", ParamType::String, "A comment"),
    ParamSpec::optional(
        "subtractfeefrom",
        ParamType::List(shared_params::TEXTS),
        "The addresses that pay the fee, in equal parts: it comes out of their amounts.",
    ),
    ParamSpec::optional(
        "replaceable",
        ParamType::Bool,
        "Whether the payment says that it may be replaced (BIP125).",
    )
    .or_else_told("what -walletrbf says"),
    ParamSpec::optional(
        "conf_target",
        ParamType::Number,
        "In how many blocks the payment is to be confirmed.",
    )
    .or_else_told("what -txconfirmtarget says"),
    ParamSpec::optional(
        "estimate_mode",
        ParamType::String,
        "How careful the estimate of the fee is: unset, economical or conservative, in any case.",
    )
    .or_value("\"unset\""),
    ParamSpec::optional(
        "fee_rate",
        ParamType::Amount,
        "Specify a fee rate in sat/vB.",
    )
    .or_else_told("what the wallet estimates"),
    ParamSpec::optional(
        "verbose",
        ParamType::Bool,
        "Whether the answer says how the fee was chosen.",
    )
    .or_value("false"),
];

/// `sendmany`.
pub const SEND_MANY: MethodSpec = MethodSpec {
    name: "sendmany",
    category: Category::Wallet,
    params: &SEND_MANY_PARAMS,
    answers: SENDTOADDRESS_ANSWERS,
    summary: "Pays several addresses at once.",
    handler: sendmany,
};

/// The positions of `sendtoaddress`'s and `sendmany`'s fee parameters.
struct FeeParameterPositions {
    conf_target: usize,
    estimate_mode: usize,
    fee_rate: usize,
}

/// A string parameter, kept only when not empty (`comment`, `comment_to`).
fn non_empty_string(scope: &CallScope<'_>, position: usize) -> Result<Option<String>, RpcError> {
    let Some(value) = scope.params.get(position) else {
        return Ok(None);
    };
    let Value::String(text) = value else {
        return Err(type_error(value, "string"));
    };
    Ok((!text.is_empty()).then(|| text.clone()))
}

/// A boolean parameter, `None` when absent.
fn optional_bool(scope: &CallScope<'_>, position: usize) -> Result<Option<bool>, RpcError> {
    match scope.params.get(position) {
        None => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(other) => Err(type_error(other, "bool")),
    }
}

/// What a call says of the fee.
#[derive(Debug, Clone, Copy)]
pub(super) struct FeeChoice<'call> {
    pub(super) conf_target: Option<&'call Value>,
    pub(super) estimate_mode: Option<&'call Value>,
    /// In satoshis per virtual byte.
    pub(super) fee_rate: Option<&'call Value>,
}

/// The fee asked at `positions`.
fn fee_control(
    scope: &CallScope<'_>,
    positions: &FeeParameterPositions,
    replaceable: Option<bool>,
) -> Result<FeeControl, RpcError> {
    let choice = FeeChoice {
        conf_target: scope.params.get(positions.conf_target),
        estimate_mode: scope.params.get(positions.estimate_mode),
        fee_rate: scope.params.get(positions.fee_rate),
    };
    fee_control_of(scope, choice, replaceable)
}

/// An explicit rate in sat/vB (signalling replacement unless told otherwise), or an estimate mode
/// and a confirmation target, never both.
pub(super) fn fee_control_of(
    scope: &CallScope<'_>,
    choice: FeeChoice<'_>,
    replaceable: Option<bool>,
) -> Result<FeeControl, RpcError> {
    let FeeChoice {
        conf_target,
        estimate_mode,
        fee_rate,
    } = choice;
    let mut control = FeeControl {
        signals_replacement: replaceable,
        ..FeeControl::default()
    };
    if let Some(rate) = fee_rate {
        if conf_target.is_some() {
            return Err(invalid_parameter(
                "Cannot specify both conf_target and fee_rate. Please provide either a confirmation target in blocks for automatic fee estimation, or an explicit fee rate.",
            ));
        }
        if estimate_mode.is_some_and(|mode| mode.as_str() != Some("unset")) {
            return Err(invalid_parameter(
                "Cannot specify both estimate_mode and fee_rate",
            ));
        }
        let sats_per_kvb = amount_from_value_with_decimals(rate, FEE_RATE_DECIMALS)?;
        control.fee_rate = Some(FeeRate::per_kilo_vbyte(sats_per_kvb));
        control.signals_replacement = Some(replaceable.unwrap_or(true));
        return Ok(control);
    }
    if let Some(mode) = estimate_mode {
        control.estimate_mode = estimate_mode_of(mode)?;
    }
    if let Some(target) = conf_target {
        control.confirm_target_blocks = Some(confirm_target_of(scope, target)?);
    }
    Ok(control)
}

/// The mode named, case ignored.
fn estimate_mode_of(value: &Value) -> Result<FeeEstimateMode, RpcError> {
    let Value::String(text) = value else {
        return Err(type_error(value, "string"));
    };
    match text.to_ascii_lowercase().as_str() {
        "unset" => Ok(FeeEstimateMode::Unset),
        "economical" => Ok(FeeEstimateMode::Economical),
        "conservative" => Ok(FeeEstimateMode::Conservative),
        _ => Err(invalid_parameter(&format!(
            "Invalid estimate_mode parameter, must be one of: \"{}\"",
            ESTIMATE_MODES.join("\", \"")
        ))),
    }
}

/// 1 to the estimator's largest target.
fn confirm_target_of(scope: &CallScope<'_>, value: &Value) -> Result<u32, RpcError> {
    let maximum = scope.context.fee_estimator.as_ref().map_or(
        0,
        crate::fee_estimation::SharedFeeEstimator::maximum_target_blocks,
    );
    let target = int_of(value)?;
    let refusal = || {
        invalid_parameter(&format!(
            "Invalid conf_target, must be between 1 and {maximum}"
        ))
    };
    let target = u32::try_from(target).map_err(|_| refusal())?;
    if target < 1 || target > maximum {
        return Err(refusal());
    }
    Ok(target)
}

/// Each address valid and named once, each amount read before its address is checked.
fn parse_outputs(
    outputs: &serde_json::Map<String, Value>,
    wallet: &Wallet,
) -> Result<Vec<(Destination, i64)>, RpcError> {
    let mut seen_scripts = BTreeSet::new();
    let mut parsed = Vec::with_capacity(outputs.len());
    for (address, value) in outputs {
        let amount_sats = amount_from_value(value)?;
        let destination = decode_destination(address, wallet.chain()).map_err(|_| {
            RpcError::new(
                RpcErrorCode::InvalidAddressOrKey,
                &format!("Invalid Bitcoin address: {address}"),
            )
        })?;
        if !seen_scripts.insert(destination.script_pubkey()) {
            return Err(invalid_parameter(&format!(
                "Invalid parameter, duplicated address: {address}"
            )));
        }
        parsed.push((destination, amount_sats));
    }
    Ok(parsed)
}

/// Addresses or positions, each once.
pub(super) fn fee_paying_positions(
    value: Option<&Value>,
    addresses: &[String],
) -> Result<BTreeSet<usize>, RpcError> {
    let mut positions = BTreeSet::new();
    let Some(value) = value else {
        return Ok(positions);
    };
    let Value::Array(instructions) = value else {
        return Err(type_error(value, "array"));
    };
    for instruction in instructions {
        let position = fee_paying_position(instruction, addresses)?;
        if !positions.insert(position) {
            return Err(invalid_parameter(&format!(
                "Invalid parameter 'subtract fee from output', duplicated position: {position}"
            )));
        }
    }
    Ok(positions)
}

fn fee_paying_position(instruction: &Value, addresses: &[String]) -> Result<usize, RpcError> {
    let position = match instruction {
        Value::String(address) => {
            let found = addresses.iter().position(|known| known == address);
            let Some(found) = found else {
                return Err(invalid_parameter(&format!(
                    "Invalid parameter 'subtract fee from output', destination {address} not found in tx outputs"
                )));
            };
            i64::try_from(found).unwrap_or(i64::MAX)
        }
        Value::Number(_) => int_of(instruction)?,
        other => {
            return Err(invalid_parameter(&format!(
                "Invalid parameter 'subtract fee from output', invalid value type: {}",
                crate::rpc::protocol::type_name(other)
            )));
        }
    };
    if position < 0 {
        return Err(invalid_parameter(&format!(
            "Invalid parameter 'subtract fee from output', negative position: {position}"
        )));
    }
    let index = usize::try_from(position).unwrap_or(usize::MAX);
    if index >= addresses.len() {
        return Err(invalid_parameter(&format!(
            "Invalid parameter 'subtract fee from output', position too large: {position}"
        )));
    }
    Ok(index)
}

fn sendtoaddress(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = lock_synced(scope, &loaded)?;
    let comments = TransactionComments {
        comment: non_empty_string(scope, 2)?,
        comment_to: non_empty_string(scope, 3)?,
    };
    let replaceable = optional_bool(scope, 5)?;
    let reused_addresses = reused_addresses_param(&wallet, scope.params.get(8))?;
    let positions = FeeParameterPositions {
        conf_target: 6,
        estimate_mode: 7,
        fee_rate: 9,
    };
    let control = SpendControl {
        fee: fee_control(scope, &positions, replaceable)?,
        groups_by_address: reused_addresses == ReusedAddresses::Excluded,
        reused_addresses,
        ..SpendControl::default()
    };
    ensure_unlocked(&loaded, &mut wallet)?;
    let address = scope.params.string(0)?;
    let amount = scope.params.get(1).unwrap_or(&Value::Null);
    let mut outputs = serde_json::Map::new();
    outputs.insert(address.to_owned(), amount.clone());
    let pays_fee = optional_bool(scope, 4)?.unwrap_or(false);
    let recipients: Vec<Recipient> = parse_outputs(&outputs, &wallet)?
        .into_iter()
        .map(|(destination, amount_sats)| Recipient {
            destination,
            amount_sats,
            pays_fee,
        })
        .collect();
    let is_verbose = optional_bool(scope, 10)?.unwrap_or(false);
    send_money(
        scope,
        &loaded,
        wallet,
        SendRequest {
            recipients,
            control,
            comments,
            is_verbose,
        },
    )
}

fn sendmany(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let wallet = lock_synced(scope, &loaded)?;
    if non_empty_string(scope, 0)?.is_some() {
        return Err(invalid_parameter("Dummy value must be set to \"\""));
    }
    let Some(Value::Object(amounts)) = scope.params.get(1) else {
        let value = scope.params.get(1).unwrap_or(&Value::Null);
        return Err(type_error(value, "object"));
    };
    let comments = TransactionComments {
        comment: non_empty_string(scope, 3)?,
        comment_to: None,
    };
    let replaceable = optional_bool(scope, 5)?;
    let positions = FeeParameterPositions {
        conf_target: 6,
        estimate_mode: 7,
        fee_rate: 8,
    };
    let control = SpendControl {
        fee: fee_control(scope, &positions, replaceable)?,
        ..SpendControl::default()
    };
    let addresses: Vec<String> = amounts.keys().cloned().collect();
    let parsed = parse_outputs(amounts, &wallet)?;
    let payers = fee_paying_positions(scope.params.get(4), &addresses)?;
    let recipients: Vec<Recipient> = parsed
        .into_iter()
        .enumerate()
        .map(|(index, (destination, amount_sats))| Recipient {
            destination,
            amount_sats,
            pays_fee: payers.contains(&index),
        })
        .collect();
    let is_verbose = optional_bool(scope, 9)?.unwrap_or(false);
    send_money(
        scope,
        &loaded,
        wallet,
        SendRequest {
            recipients,
            control,
            comments,
            is_verbose,
        },
    )
}

/// What a send asks: the recipients, the coin control, the comments, and whether the answer is
/// verbose.
struct SendRequest {
    recipients: Vec<Recipient>,
    control: SpendControl,
    comments: TransactionComments,
    is_verbose: bool,
}

/// Built, signed and kept under the wallet's lock; then given to the mempool with the lock released
/// (`CommitTransaction`).
fn send_money(
    scope: &CallScope<'_>,
    loaded: &LoadedWallet,
    mut wallet: std::sync::MutexGuard<'_, Wallet>,
    request: SendRequest,
) -> Result<Json, RpcError> {
    let SendRequest {
        mut recipients,
        control,
        comments,
        is_verbose,
    } = request;
    ensure_unlocked(loaded, &mut wallet)?;
    if wallet.flags().has(WalletFlags::EXTERNAL_SIGNER) {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            "Error: sendtoaddress and sendmany are not supported for wallets with external signers; use send instead",
        ));
    }
    if wallet.flags().has(WalletFlags::DISABLE_PRIVATE_KEYS) {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            "Error: Private keys are disabled for this wallet",
        ));
    }
    let mut random = system_random()?;
    random.shuffle(&mut recipients);
    let environment = NodeSpendEnvironment::from_scope(scope);
    let built = create_transaction(
        &mut wallet,
        &recipients,
        &control,
        &environment,
        &mut random,
    )
    .map_err(|error| RpcError::new(RpcErrorCode::WalletInsufficientFunds, &error.message()))?;
    wallet
        .commit_transaction(&built.transaction, comments, now_u32())
        .map_err(|error| not_kept(&error))?;
    let max_fee_sats = wallet.options().max_tx_fee_sats;
    drop(wallet);
    submit_to_mempool(scope, loaded, &built.transaction, max_fee_sats);
    Ok(send_answer(&built, is_verbose))
}

/// A source of randomness for one call.
///
/// # Errors
///
/// [`RpcErrorCode::WalletError`] when the system gives none.
pub(super) fn system_random() -> Result<NodeRandom, RpcError> {
    NodeRandom::from_system().map_err(|_| {
        RpcError::new(
            RpcErrorCode::WalletError,
            "Error: the system gives no randomness",
        )
    })
}

/// The clock, as the wallet dates its transactions.
pub(super) fn now_u32() -> u32 {
    u32::try_from(crate::rpc::methods::now_seconds()).unwrap_or(u32::MAX)
}

/// The refusal when the wallet could not write a transaction: it is then not sent.
pub(super) fn not_kept(error: &WalletError) -> RpcError {
    RpcError::new(
        RpcErrorCode::WalletError,
        &format!("Error: the wallet could not keep the transaction: {error}"),
    )
}

/// The transaction given to the mempool; accepted, the wallet marks it in the mempool at once;
/// refused, the wallet keeps it and logs why.
pub(super) fn submit_to_mempool(
    scope: &CallScope<'_>,
    loaded: &LoadedWallet,
    transaction: &Transaction,
    max_fee_sats: i64,
) {
    if loaded.lock().options().sending == PaymentSending::ByTheOwner {
        return;
    }
    let txid = transaction.txid();
    let log = |message: &str| log_wallet(WalletLogCategory::Default, loaded.name(), message);
    log(&format!(
        "Submitting wtx {} to mempool for relay",
        txid.as_hash().to_display_hex()
    ));
    let Some(client) = scope.context.mempool.as_ref() else {
        log(
            "CommitTransaction(): Transaction cannot be broadcast immediately, the node runs no mempool",
        );
        return;
    };
    let package = PackageTransaction {
        transaction: transaction.clone(),
        raw_bytes: transaction.encode(TransactionEncoding::WithWitness),
    };
    let exits_before = loaded.lock().mempool_exits_of(&txid);
    let reason = match client.broadcast(package, Some(max_fee_sats), MEMPOOL_ANSWER_TIMEOUT) {
        Ok(Ok(BroadcastOutcome::Accepted { .. })) => {
            note_accepted(loaded, &txid, exits_before);
            return;
        }
        Ok(Ok(BroadcastOutcome::AlreadyInUtxoSet)) => {
            "Transaction outputs already in utxo set".to_owned()
        }
        Ok(Ok(BroadcastOutcome::MaxFeeExceeded)) => {
            "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)".to_owned()
        }
        Ok(Ok(BroadcastOutcome::Rejected(rejection))) => rejection.reason.to_string(),
        Ok(Err(fault)) => fault.to_string(),
        Err(service_error) => service_error.to_string(),
    };
    log(&format!(
        "CommitTransaction(): Transaction cannot be broadcast immediately, {reason}"
    ));
}

fn note_accepted(loaded: &LoadedWallet, txid: &Txid, exits_before: MempoolExits) {
    let mut wallet = loaded.lock();
    if let Err(error) = wallet.note_accepted_since(txid, exits_before) {
        log_wallet(
            WalletLogCategory::Default,
            loaded.name(),
            &format!("error: the wallet could not record its transaction in the mempool: {error}"),
        );
    }
}

/// The txid, or `{"txid", "fee_reason"}` when verbose.
fn send_answer(built: &BuiltTransaction, is_verbose: bool) -> Json {
    let txid = built.transaction.txid().as_hash().to_display_hex();
    if !is_verbose {
        return Json::string(&txid);
    }
    let mut answer = JsonObject::new();
    answer.push("txid", Json::string(&txid));
    answer.push("fee_reason", Json::string(built.fee_reason.name()));
    Json::Object(answer)
}
