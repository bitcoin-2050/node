//! The commands that fund a transaction: `fundrawtransaction`, `walletcreatefundedpsbt`, `send`.

use bitcoin2050_primitives::{Transaction, TransactionOutput};
use serde_json::Value;

use super::finish::{describe, finish_transaction};
use super::fund::{FundRequest, LowRates, fund, payers_of};
use super::fund_options::{FeePositions, options_with_fee};
use super::spend::system_random;
use super::{lock_synced, option_members, wallet_for_request};
use crate::hex_transaction::{TriedWritings, decode_hex_transaction};
use crate::psbt::Psbt;
use crate::rpc::answers::{Answer, amount, boolean, hex, number, object, text};
use crate::rpc::call_options::CallOptions;
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::methods::psbt::psbt_text;
use crate::rpc::methods::psbt_making::{PSBT_VERSION, psbt_version_param};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::previous_outputs::known_coins;
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::raw_transaction::{TransactionParts, invalid_parameter, parse_outputs};
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::rpc::transaction_json::push_transaction_hex;
use crate::script_signing::KeyOrigins;
use crate::wallet::spend::build::{
    BuiltTransaction, DEFAULT_TRANSACTION_VERSION, OtherInputs, Payment,
};

/// How the outputs of a raw transaction are called: they have no name.
const UNNAMED_OUTPUT: &str = "dummy";

const CHANGE_ADDRESS: ParamSpec = ParamSpec::optional(
    "changeAddress",
    ParamType::String,
    "The address that takes the change.",
)
.or_else_told("chosen by the wallet");
const CHANGE_POSITION: ParamSpec = ParamSpec::optional(
    "changePosition",
    ParamType::Number,
    "The place of the change among the outputs.",
)
.or_else_told("any place, at random");
const OLD_INCLUDE_WATCHING: ParamSpec =
    ParamSpec::optional("includeWatching", ParamType::Bool, "No longer used.").or_value("false");
const OLD_LOCK_UNSPENTS: ParamSpec = ParamSpec::optional(
    "lockUnspents",
    ParamType::Bool,
    "Whether the coins chosen are kept from any other payment.",
)
.or_value("false");
const OLD_SUBTRACT_FEE: ParamSpec = ParamSpec::optional(
    "subtractFeeFromOutputs",
    ParamType::List(shared_params::NUMBERS),
    "The places of the outputs that the fee is taken from, in equal parts.",
)
.or_value("[]");

const FUND_RAW_OPTIONS: [ParamSpec; 18] = [
    option_members::ADD_INPUTS.or_value("true"),
    option_members::INCLUDE_UNSAFE,
    option_members::MINCONF,
    option_members::MAXCONF,
    CHANGE_ADDRESS,
    CHANGE_POSITION,
    option_members::CHANGE_TYPE,
    OLD_INCLUDE_WATCHING,
    OLD_LOCK_UNSPENTS,
    option_members::FEE_RATE,
    option_members::FEE_RATE_PER_KVB,
    OLD_SUBTRACT_FEE,
    option_members::INPUT_WEIGHTS,
    option_members::MAX_TX_WEIGHT,
    option_members::CONF_TARGET,
    option_members::ESTIMATE_MODE,
    option_members::REPLACEABLE.or_else_told(option_members::AS_THE_WALLET_SAYS),
    option_members::SOLVING_DATA,
];
const FUNDED_PSBT_OPTIONS: [ParamSpec; 17] = [
    option_members::ADD_INPUTS.or_else_told(option_members::ALONE_WHEN_GIVEN),
    option_members::INCLUDE_UNSAFE,
    option_members::MINCONF,
    option_members::MAXCONF,
    CHANGE_ADDRESS,
    CHANGE_POSITION,
    option_members::CHANGE_TYPE,
    OLD_INCLUDE_WATCHING,
    OLD_LOCK_UNSPENTS,
    option_members::FEE_RATE,
    option_members::FEE_RATE_PER_KVB,
    OLD_SUBTRACT_FEE,
    option_members::MAX_TX_WEIGHT,
    option_members::CONF_TARGET,
    option_members::ESTIMATE_MODE,
    option_members::REPLACEABLE.or_else_told(option_members::AS_THE_WALLET_SAYS),
    option_members::SOLVING_DATA,
];
const SEND_OPTIONS: [ParamSpec; 20] = [
    option_members::ADD_INPUTS.or_else_told(option_members::ALONE_WHEN_GIVEN),
    option_members::INCLUDE_UNSAFE,
    option_members::MINCONF,
    option_members::MAXCONF,
    option_members::ADD_TO_WALLET,
    ParamSpec::optional(
        "change_address",
        ParamType::String,
        "The address that takes the change.",
    )
    .or_else_told("chosen by the wallet"),
    ParamSpec::optional(
        "change_position",
        ParamType::Number,
        "The place of the change among the outputs.",
    )
    .or_else_told("any place, at random"),
    option_members::CHANGE_TYPE,
    option_members::FEE_RATE,
    option_members::INCLUDE_WATCHING,
    option_members::INPUTS,
    option_members::LOCKTIME,
    option_members::LOCK_UNSPENTS,
    option_members::PSBT,
    ParamSpec::optional(
        "subtract_fee_from_outputs",
        ParamType::List(shared_params::NUMBERS),
        "The places of the outputs that the fee is taken from, in equal parts.",
    )
    .or_value("[]"),
    option_members::MAX_TX_WEIGHT,
    option_members::CONF_TARGET,
    option_members::ESTIMATE_MODE,
    option_members::REPLACEABLE.or_else_told(option_members::AS_THE_WALLET_SAYS),
    option_members::SOLVING_DATA,
];

const OUTPUTS: ParamSpec = ParamSpec::required(
    "outputs",
    ParamType::ListOrObject(shared_params::OUTPUTS),
    "What the transaction pays: {address: amount} for each address, and {\"data\": hexadecimal} for bytes to carry.\nNo address comes twice, and the data once at most.",
);
const VERSION: ParamSpec =
    ParamSpec::optional("version", ParamType::Number, "Transaction version").or_value("2");

const FUND_RAW_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required(
        "hexstring",
        ParamType::Hex,
        "The transaction, in hexadecimal.",
    ),
    ParamSpec::optional(
        "options",
        ParamType::Options(&FUND_RAW_OPTIONS),
        "How coins and change are added.",
    ),
    ParamSpec::optional(
        "iswitness",
        ParamType::Bool,
        "Whether the bytes are read with their witnesses, or without. Not told, they are read both ways, and the one that makes sense is kept.",
    ).or_else_told("found by reading it both ways"),
];
const FUNDED_PSBT_PARAMS: [ParamSpec; 7] = [
    ParamSpec::optional(
        "inputs",
        ParamType::List(shared_params::INPUTS_AND_WEIGHTS),
        "The coins to spend; none, for the wallet to choose them.",
    ),
    OUTPUTS,
    ParamSpec::optional(
        "locktime",
        ParamType::Number,
        "The height or the time before which no block takes the transaction; with another than 0, the inputs say so too.",
    )
    .or_value("0"),
    ParamSpec::optional(
        "options",
        ParamType::Options(&FUNDED_PSBT_OPTIONS),
        "How coins and change are added.",
    ),
    ParamSpec::optional(
        "bip32derivs",
        ParamType::Bool,
        "Whether the paths of the keys are written, where the wallet knows them.",
    )
    .or_value("true"),
    VERSION,
    PSBT_VERSION,
];
const SEND_PARAMS: [ParamSpec; 6] = [
    OUTPUTS,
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
        "options",
        ParamType::Options(&SEND_OPTIONS),
        "How the coins are chosen and sent.",
    ),
    VERSION,
];

const FUNDRAWTRANSACTION_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        hex("hex", "The bytes, in hexadecimal."),
        amount("fee", "The fee, in BTC."),
        number(
            "changepos",
            "The place of the change among the outputs, or -1 when there is none.",
        ),
    ]],
    "",
)];

const WALLETCREATEFUNDEDPSBT_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("psbt", "The PSBT, in base 64."),
        amount("fee", "The fee, in BTC."),
        number(
            "changepos",
            "The place of the change among the outputs, or -1 when there is none.",
        ),
    ]],
    "",
)];

const SEND_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        boolean("complete", "Whether every signature is there."),
        hex("txid", "The identifier of the transaction.").if_any(),
        hex("hex", "The bytes, in hexadecimal.").if_any(),
        text("psbt", "The PSBT, in base 64.").if_any(),
    ]],
    "",
)];

/// `fundrawtransaction`.
pub const FUND_RAW_TRANSACTION: MethodSpec = MethodSpec {
    name: "fundrawtransaction",
    category: Category::RawTransactions,
    params: &FUND_RAW_PARAMS,
    answers: FUNDRAWTRANSACTION_ANSWERS,
    summary: "Adds to a transaction the coins that it needs, and the change.\nThe change is one output at most.\nThe outputs that are there keep their amounts, but for those that subtractFeeFromOutputs names.\nA signature that was there may no longer be good.\nThe coins added are not signed: signrawtransactionwithkey\nand signrawtransactionwithwallet do it.",
    handler: fundrawtransaction,
};

/// `walletcreatefundedpsbt`.
pub const WALLET_CREATE_FUNDED_PSBT: MethodSpec = MethodSpec {
    name: "walletcreatefundedpsbt",
    category: Category::Wallet,
    params: &FUNDED_PSBT_PARAMS,
    answers: WALLETCREATEFUNDEDPSBT_ANSWERS,
    summary: "Makes a PSBT, with coins of the wallet for what it pays.\nIt is the Creator and the Updater of BIP174.\nThe inputs given have to be coins of the wallet or of the chain; for those of others, solving_data says how they are signed.",
    handler: walletcreatefundedpsbt,
};

/// `send`.
pub const SEND: MethodSpec = MethodSpec {
    name: "send",
    category: Category::Wallet,
    params: &SEND_PARAMS,
    answers: SEND_ANSWERS,
    summary: "Send a transaction.",
    handler: send,
};

fn undecodable() -> RpcError {
    RpcError::new(RpcErrorCode::DeserializationError, "TX decode failed")
}

/// `outputs` as payments, those at `payers` paying the fee.
fn payments_of(
    outputs: &[TransactionOutput],
    payers: &std::collections::BTreeSet<usize>,
) -> Vec<Payment> {
    let outputs = outputs.iter().enumerate();
    let payments = outputs.map(|(index, output)| Payment {
        script_pubkey: output.script_pubkey.to_vec(),
        amount_sats: output.value.0,
        pays_fee: payers.contains(&index),
    });
    payments.collect()
}

fn fundrawtransaction(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let tried = match scope.params.get(2) {
        None => TriedWritings::Both,
        Some(_) if scope.params.bool_or(2, true)? => TriedWritings::WithWitness,
        Some(_) => TriedWritings::WithoutWitness,
    };
    let (transaction, _bytes) =
        decode_hex_transaction(scope.params.string(0)?, tried).ok_or_else(undecodable)?;
    let coins = known_coins(scope, &transaction)?;
    let mut wallet = lock_synced(scope, &loaded)?;
    let options = CallOptions::from_param(scope, 1)?;
    let names = vec![UNNAMED_OUTPUT.to_owned(); transaction.outputs.len()];
    let payers = payers_of(&options, "subtractFeeFromOutputs", &names)?;
    let request = FundRequest {
        payments: payments_of(&transaction.outputs, &payers),
        transaction,
        options: &options,
        coins,
        other_inputs: OtherInputs::Allowed,
        low_rates: LowRates::Accepted,
    };
    let built = fund(scope, &mut wallet, &request)?;
    let mut answer = JsonObject::new();
    push_transaction_hex(&mut answer, &built.transaction);
    push_fee_and_change(&mut answer, &built);
    Ok(Json::Object(answer))
}

/// What a funded transaction pays, and where its change is: -1 for none.
fn push_fee_and_change(answer: &mut JsonObject, built: &BuiltTransaction) {
    answer.push("fee", Json::amount(built.fee_sats));
    let position = built
        .change_position
        .and_then(|position| i64::try_from(position).ok());
    answer.push("changepos", Json::signed(position.unwrap_or(-1)));
}

/// A transaction made of the outputs and the inputs of a call, before it is funded.
struct Drafted {
    transaction: Transaction,
    payments: Vec<Payment>,
}

/// The parts of a call that makes the transaction it funds.
struct DraftParts<'call> {
    inputs: Option<&'call Value>,
    outputs: Option<&'call Value>,
    lock_time: Option<&'call Value>,
    version: i64,
    replaceable: bool,
    /// The option that names the outputs paying the fee.
    payers_option: &'static str,
}

fn draft(
    scope: &CallScope<'_>,
    options: &CallOptions,
    parts: &DraftParts<'_>,
) -> Result<Drafted, RpcError> {
    let chain = scope.context.chain_name();
    let transaction = TransactionParts {
        inputs: parts.inputs,
        outputs: parts.outputs,
        lock_time: parts.lock_time,
        replaceable: Some(parts.replaceable),
        version: parts.version,
    }
    .construct(chain)?;
    let names = parse_outputs(parts.outputs, chain)?;
    let names: Vec<String> = names.into_iter().map(|output| output.name).collect();
    let payers = payers_of(options, parts.payers_option, &names)?;
    let payments = payments_of(&transaction.outputs, &payers);
    Ok(Drafted {
        transaction,
        payments,
    })
}

/// The weights that the inputs tell, given to the options, where the funding reads them.
fn move_input_weights(options: &mut CallOptions, inputs: Option<&Value>) -> Result<(), RpcError> {
    if options.has("input_weights") {
        return Err(invalid_parameter(
            "Input weights should be specified in inputs rather than in options.",
        ));
    }
    let Some(Value::Array(inputs)) = inputs else {
        return Ok(());
    };
    if inputs.is_empty() {
        return Ok(());
    }
    let has_weight = |input: &&Value| input.get("weight").is_some();
    let weighed = inputs.iter().filter(has_weight).cloned().collect();
    options.set("input_weights", Value::Array(weighed));
    Ok(())
}

/// Coins are added only when the call names none, unless an option says otherwise.
fn usual_other_inputs(transaction: &Transaction) -> OtherInputs {
    if transaction.inputs.is_empty() {
        OtherInputs::Allowed
    } else {
        OtherInputs::Refused
    }
}

fn version_param(scope: &CallScope<'_>, position: usize) -> Result<i64, RpcError> {
    let default = u32::try_from(DEFAULT_TRANSACTION_VERSION).unwrap_or(0);
    scope.params.unsigned_or(position, default).map(i64::from)
}

fn walletcreatefundedpsbt(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut options = CallOptions::from_param(scope, 3)?;
    let signals_rbf = loaded.lock().options().signals_rbf;
    let parts = DraftParts {
        inputs: scope.params.get(0),
        outputs: scope.params.get(1),
        lock_time: scope.params.get(2),
        version: version_param(scope, 5)?,
        replaceable: replaceable_of(&options)?.unwrap_or(signals_rbf),
        payers_option: "subtractFeeFromOutputs",
    };
    let Drafted {
        transaction,
        payments,
    } = draft(scope, &options, &parts)?;
    move_input_weights(&mut options, scope.params.get(0))?;
    let coins = known_coins(scope, &transaction)?;
    let mut wallet = lock_synced(scope, &loaded)?;
    let request = FundRequest {
        other_inputs: usual_other_inputs(&transaction),
        transaction,
        payments,
        options: &options,
        coins,
        low_rates: LowRates::Accepted,
    };
    let built = fund(scope, &mut wallet, &request)?;
    let version = psbt_version_param(scope, 6)?;
    let origins = if scope.params.bool_or(4, true)? {
        KeyOrigins::Told
    } else {
        KeyOrigins::Hidden
    };
    let mut psbt = Psbt::from_transaction(&built.transaction, version);
    describe(&wallet, &mut psbt, origins, &mut system_random()?)?;
    let mut answer = JsonObject::new();
    answer.push("psbt", Json::String(psbt_text(&psbt)?));
    push_fee_and_change(&mut answer, &built);
    Ok(Json::Object(answer))
}

/// Whether the transaction may be replaced, when the options say it.
fn replaceable_of(options: &CallOptions) -> Result<Option<bool>, RpcError> {
    if options.get("replaceable").is_none() {
        return Ok(None);
    }
    options.bool("replaceable")
}

fn send(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let positions = FeePositions {
        conf_target: 1,
        estimate_mode: 2,
        fee_rate: 3,
    };
    let mut options = options_with_fee(scope, 4, positions)?;
    let signals_rbf = loaded.lock().options().signals_rbf;
    let inputs = options.get("inputs").cloned();
    let lock_time = options.get("locktime").cloned();
    let parts = DraftParts {
        inputs: inputs.as_ref(),
        outputs: scope.params.get(0),
        lock_time: lock_time.as_ref(),
        version: version_param(scope, 5)?,
        replaceable: options.bool("replaceable")?.unwrap_or(signals_rbf),
        payers_option: "subtract_fee_from_outputs",
    };
    let Drafted {
        transaction,
        payments,
    } = draft(scope, &options, &parts)?;
    move_input_weights(&mut options, inputs.as_ref())?;
    let coins = known_coins(scope, &transaction)?;
    let mut wallet = lock_synced(scope, &loaded)?;
    let request = FundRequest {
        other_inputs: usual_other_inputs(&transaction),
        transaction,
        payments,
        options: &options,
        coins,
        low_rates: LowRates::Refused,
    };
    let built = fund(scope, &mut wallet, &request)?;
    finish_transaction(scope, &loaded, wallet, &options, built.transaction)
}
