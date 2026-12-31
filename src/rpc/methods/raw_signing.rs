//! Transactions made and signed by hand, without a wallet: `createrawtransaction`,
//! `combinerawtransaction`, `signrawtransactionwithkey`.

use std::collections::BTreeMap;

use bitcoin2050_primitives::constants::COIN_SATS;
use bitcoin2050_primitives::{Transaction, TransactionEncoding, TransactionOutput, Txid, Witness};
use bitcoin2050_script::ScriptError;
use bitcoin2050_script::sighash::TransactionDigests;
use serde_json::Value;

use crate::hex_transaction::{TriedWritings, decode_hex_transaction};
use crate::mempool::script_messages::script_error_message;
use crate::rpc::answers::{Answer, boolean, hex, list, number, object, text};
use crate::rpc::json::{Json, JsonObject, hex_string};
use crate::rpc::methods::psbt::system_random;
use crate::rpc::params::{ParamSpec, ParamType, type_error};
use crate::rpc::previous_outputs::{add_told_coins, known_coins};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::raw_transaction::{TransactionParts, invalid_parameter};
use crate::rpc::script_display::sighash_type_named;
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::rpc::transaction_json::push_transaction_hex;
use crate::script_signing::Keystore;
use crate::script_signing::data::{SignatureData, data_from_transaction};
use crate::script_signing::produce::{Creator, SignatureSource, produce_signature};
use crate::script_signing::raw::{InputProblem, RawSigner, SpentCoins, spent_outputs_of};
use crate::script_signing::taproot::TaprootSigning;
use crate::wallet::keys::PrivateKey;

/// The version of a transaction when the call does not say it.
const DEFAULT_VERSION: u32 = 2;
const SIGHASH_DEFAULT: i32 = 0;
const SIGHASH_ALL: i32 = 1;
/// The first characters of a script that a message shows.
const SHOWN_SCRIPT_HEX: usize = 30;

/// What `createrawtransaction` and `createpsbt` begin with.
pub(super) const TRANSACTION_PARTS: [ParamSpec; 5] = [
    ParamSpec::required(
        "inputs",
        ParamType::List(shared_params::INPUTS),
        "The inputs: a json object for each, with its \"txid\", its \"vout\" and maybe its \"sequence\"",
    ),
    ParamSpec::required(
        "outputs",
        ParamType::ListOrObject(shared_params::OUTPUTS),
        "What the transaction pays: {address: amount} for each address, and {\"data\": hexadecimal} for bytes to carry.\nNo address comes twice, and the data once at most.",
    ),
    ParamSpec::optional(
        "locktime",
        ParamType::Number,
        "The height or the time before which no block takes the transaction; with another than 0, the inputs say so too.",
    ).or_value("0"),
    ParamSpec::optional(
        "replaceable",
        ParamType::Bool,
        "Whether the inputs say that the transaction may be replaced (BIP125).\nIt is refused with sequence numbers that say the opposite.",
    ).or_value("true"),
    ParamSpec::optional("version", ParamType::Number, "Transaction version").or_value("2"),
];
const COMBINE_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "txs",
    ParamType::List(shared_params::HEXES),
    "The same transaction, each time with other signatures, in hexadecimal.",
)];
/// `prevtxs`, wherever it stands.
pub(crate) const PREVIOUS_OUTPUTS: ParamSpec = ParamSpec::optional(
    "prevtxs",
    ParamType::List(shared_params::PREVIOUS_OUTPUTS),
    "The outputs spent that the node may not know: an object for each, with its \"txid\", \"vout\" and \"scriptPubKey\", its \"redeemScript\" or \"witnessScript\" if it pays to the hash of one, and its \"amount\" for a segwit input",
);
/// `sighashtype`, wherever it stands.
pub(crate) const SIGHASH_TYPE: ParamSpec = ParamSpec::optional(
    "sighashtype",
    ParamType::String,
    "What the signatures cover. One of\n\"DEFAULT\", \"ALL\", \"NONE\", \"SINGLE\", \"ALL|ANYONECANPAY\", \"NONE|ANYONECANPAY\", \"SINGLE|ANYONECANPAY\"",
).or_else_told("\"DEFAULT\" for a taproot output, \"ALL\" for another");
const SIGN_WITH_KEY_PARAMS: [ParamSpec; 4] = [
    ParamSpec::required(
        "hexstring",
        ParamType::String,
        "The transaction, in hexadecimal.",
    ),
    ParamSpec::required(
        "privkeys",
        ParamType::List(shared_params::TEXTS),
        "The private keys that sign, as wallets write them.",
    ),
    PREVIOUS_OUTPUTS,
    SIGHASH_TYPE,
];

const SIGNRAWTRANSACTIONWITHKEY_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        hex("hex", "The bytes, in hexadecimal."),
        boolean("complete", "Whether every signature is there."),
        list(
            "errors",
            &[object(
                "",
                &[&[
                    hex("txid", "The identifier of the transaction."),
                    number("vout", "The place of the output in it."),
                    list("witness", &[hex("", "")], "The witness of the input."),
                    hex("scriptSig", "The script that spends, in hexadecimal."),
                    number("sequence", "The sequence number of the input."),
                    text("error", "What went wrong."),
                ]],
                "",
            )],
            "What went wrong.",
        )
        .if_any(),
    ]],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "createrawtransaction",
        category: Category::RawTransactions,
        params: &TRANSACTION_PARTS,
        answers: &[hex("", "The transaction in hexadecimal.")],
        summary: "Makes a transaction from inputs and outputs.\nIt pays addresses, or carries data.\nIt is given in hexadecimal.\nNothing is signed, kept or sent.",
        handler: createrawtransaction,
    },
    MethodSpec {
        name: "combinerawtransaction",
        category: Category::RawTransactions,
        params: &COMBINE_PARAMS,
        answers: &[text(
            "",
            "The transaction with all its signatures, in hexadecimal.",
        )],
        summary: "Puts together the signatures of several copies of a transaction.\nSome may still be missing afterwards.",
        handler: combinerawtransaction,
    },
    MethodSpec {
        name: "signrawtransactionwithkey",
        category: Category::RawTransactions,
        params: &SIGN_WITH_KEY_PARAMS,
        answers: SIGNRAWTRANSACTIONWITHKEY_ANSWERS,
        summary: "Signs a transaction with the private keys given, and with no other.\nThe outputs that it spends may be given too, when the chain does not have them yet.",
        handler: signrawtransactionwithkey,
    },
];

fn undecodable(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::DeserializationError, message)
}

/// `transaction` as its hex text.
fn hex_of(transaction: &Transaction) -> Json {
    Json::String(hex_string(
        &transaction.encode(TransactionEncoding::WithWitness),
    ))
}

/// The transaction of the first five parameters, unsigned.
pub(super) fn transaction_of_parts(scope: &CallScope<'_>) -> Result<Transaction, RpcError> {
    let replaceable = match scope.params.get(3) {
        None => None,
        Some(_) => Some(scope.params.bool_or(3, true)?),
    };
    let parts = TransactionParts {
        inputs: scope.params.get(0),
        outputs: scope.params.get(1),
        lock_time: scope.params.get(2),
        replaceable,
        version: i64::from(scope.params.unsigned_or(4, DEFAULT_VERSION)?),
    };
    parts.construct(scope.context.chain_name())
}

fn createrawtransaction(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    Ok(hex_of(&transaction_of_parts(scope)?))
}

/// The hash type named at `position`, if any.
///
/// # Errors
///
/// A name that is none.
pub(crate) fn sighash_type_param(
    scope: &CallScope<'_>,
    position: usize,
) -> Result<Option<i32>, RpcError> {
    if scope.params.get(position).is_none() {
        return Ok(None);
    }
    let name = scope.params.string(position)?;
    sighash_type_named(name)
        .map(Some)
        .ok_or_else(|| invalid_parameter(&format!("'{name}' is not a valid sighash parameter.")))
}

/// The transaction to sign, the first parameter.
///
/// # Errors
///
/// "TX decode failed".
pub(crate) fn transaction_to_sign(scope: &CallScope<'_>) -> Result<Transaction, RpcError> {
    let decoded = decode_hex_transaction(scope.params.string(0)?, TriedWritings::WithWitness);
    decoded
        .map(|(transaction, _bytes)| transaction)
        .ok_or_else(|| undecodable("TX decode failed. Make sure the tx has at least one input."))
}

fn signrawtransactionwithkey(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let transaction = transaction_to_sign(scope)?;
    let mut keystore = Keystore::default();
    for text in array_param(scope, 1)? {
        let Value::String(text) = text else {
            return Err(type_error(text, "string"));
        };
        let key = PrivateKey::from_wif(text, scope.context.chain_name());
        keystore.add_bare_key(key.ok_or_else(|| {
            RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Invalid private key")
        })?);
    }
    let mut coins = known_coins(scope, &transaction)?;
    add_told_coins(scope.params.get(2), &mut coins, Some(&mut keystore))?;
    let hash_type = sighash_type_param(scope, 3)?;
    signed_answer(transaction, &keystore, &coins, hash_type)
}

/// The array at `position`.
fn array_param<'call>(
    scope: &CallScope<'call>,
    position: usize,
) -> Result<&'call Vec<Value>, RpcError> {
    match scope.params.get(position) {
        Some(Value::Array(elements)) => Ok(elements),
        other => Err(type_error(other.unwrap_or(&Value::Null), "array")),
    }
}

/// `transaction` signed as far as `keystore` goes, and what is wrong with the inputs that are not.
///
/// # Errors
///
/// A segwit input signed without its amount.
pub(crate) fn signed_answer(
    mut transaction: Transaction,
    keystore: &Keystore,
    coins: &SpentCoins,
    hash_type: Option<i32>,
) -> Result<Json, RpcError> {
    let signer = RawSigner {
        keystore,
        coins,
        hash_type: hash_type.unwrap_or(SIGHASH_DEFAULT),
        auxiliary: system_random()?.next_32_bytes(),
    };
    let problems = signer.sign(&mut transaction).map_err(|_| {
        RpcError::new(
            RpcErrorCode::InternalError,
            "the coins of the transaction do not match its inputs",
        )
    })?;
    let errors = errors_json(&transaction, coins, &problems)?;
    let mut answer = JsonObject::new();
    push_transaction_hex(&mut answer, &transaction);
    answer.push("complete", Json::Bool(problems.is_empty()));
    if !errors.is_empty() {
        answer.push("errors", Json::Array(errors));
    }
    Ok(Json::Object(answer))
}

fn errors_json(
    transaction: &Transaction,
    coins: &SpentCoins,
    problems: &BTreeMap<usize, InputProblem>,
) -> Result<Vec<Json>, RpcError> {
    let mut errors = Vec::with_capacity(problems.len());
    for (index, problem) in problems {
        let Some(input) = transaction.inputs.get(*index) else {
            continue;
        };
        let message = match problem {
            InputProblem::CoinUnknown => "Input not found or already spent",
            InputProblem::AmountUnknown => {
                let coin = coins.get(&input.previous_output);
                return Err(RpcError::new(
                    RpcErrorCode::TypeError,
                    &format!(
                        "Missing amount for {}",
                        coin.map_or_else(String::new, coin_text)
                    ),
                ));
            }
            InputProblem::Script(error) => signing_error_message(*error),
        };
        let mut entry = JsonObject::new();
        let txid = input.previous_output.txid.as_hash().to_display_hex();
        entry.push("txid", Json::String(txid));
        entry.push(
            "vout",
            Json::unsigned(u64::from(input.previous_output.output_index)),
        );
        let witness = input.witness.to_items();
        let witness = witness.iter().map(|item| Json::String(hex_string(item)));
        entry.push("witness", Json::Array(witness.collect()));
        entry.push("scriptSig", Json::String(hex_string(&input.script_sig)));
        entry.push("sequence", Json::unsigned(u64::from(input.sequence)));
        entry.push("error", Json::string(message));
        errors.push(Json::Object(entry));
    }
    Ok(errors)
}

/// The text for an input whose scripts fail; two of them are what a missing signature gives.
fn signing_error_message(error: ScriptError) -> &'static str {
    match error {
        ScriptError::InvalidStackOperation => {
            "Unable to sign input, invalid stack size (possibly missing key)"
        }
        ScriptError::SignatureNullFail => {
            "CHECK(MULTI)SIG failing with non-zero signature (possibly need more signatures)"
        }
        other => script_error_message(other),
    }
}

/// A coin as a message names it.
fn coin_text(coin: &TransactionOutput) -> String {
    let mut script = hex_string(&coin.script_pubkey);
    script.truncate(SHOWN_SCRIPT_HEX);
    format!(
        "CTxOut(nValue={}.{:08}, scriptPubKey={script})",
        coin.value.0 / COIN_SATS,
        coin.value.0 % COIN_SATS
    )
}

fn combinerawtransaction(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let texts = array_param(scope, 0)?;
    if texts.len() < 2 {
        return Err(undecodable(
            "Missing transactions. At least two transactions required.",
        ));
    }
    let mut variants = Vec::with_capacity(texts.len());
    for (index, text) in texts.iter().enumerate() {
        let Value::String(text) = text else {
            return Err(type_error(text, "string"));
        };
        let decoded =
            decode_hex_transaction(text, TriedWritings::WithWitness).ok_or_else(|| {
                undecodable(&format!(
                    "TX decode failed for tx {index}. Make sure the tx has at least one input."
                ))
            })?;
        variants.push(decoded.0);
    }
    refuse_other_transactions(&variants)?;
    let Some(first) = variants.first() else {
        return Err(undecodable("Missing transactions."));
    };
    let coins = known_coins(scope, first)?;
    combined(&variants, first, &coins).map(|transaction| hex_of(&transaction))
}

/// The id of `transaction` without its signatures.
fn unsigned_id(transaction: &Transaction) -> Txid {
    let mut unsigned = transaction.clone();
    for input in &mut unsigned.inputs {
        input.script_sig.clear();
        input.witness = Witness::default();
    }
    unsigned.txid()
}

fn refuse_other_transactions(variants: &[Transaction]) -> Result<(), RpcError> {
    let wanted = variants.first().map(unsigned_id);
    for (index, variant) in variants.iter().enumerate() {
        if Some(unsigned_id(variant)) != wanted {
            return Err(invalid_parameter(&format!(
                "Transaction number {} not compatible with first transaction",
                index.saturating_add(1)
            )));
        }
    }
    Ok(())
}

/// `first` with the signatures of all `variants`.
fn combined(
    variants: &[Transaction],
    first: &Transaction,
    coins: &SpentCoins,
) -> Result<Transaction, RpcError> {
    let spent_outputs = spent_outputs_of(first, coins);
    let not_hashable = |_| RpcError::new(RpcErrorCode::InternalError, "no hash to sign");
    let mut digests = Vec::with_capacity(variants.len());
    for variant in variants {
        digests.push(TransactionDigests::new(variant, &spent_outputs).map_err(not_hashable)?);
    }
    let own_digests = TransactionDigests::new(first, &spent_outputs).map_err(not_hashable)?;
    let keystore = Keystore::default();
    let mut merged = first.clone();
    for (index, input) in merged.inputs.iter_mut().enumerate() {
        let coin = coins.get(&input.previous_output).ok_or_else(|| {
            RpcError::new(
                RpcErrorCode::VerifyError,
                "Input not found or already spent",
            )
        })?;
        let mut data = SignatureData::default();
        for variant_digests in &digests {
            data.merge(data_from_transaction(
                variant_digests,
                index,
                &coin.script_pubkey,
            ));
        }
        let creator = Creator {
            digests: &own_digests,
            input_index: index,
            hash_type: SIGHASH_ALL,
            keystore: &keystore,
            taproot: TaprootSigning::Refused,
            source: SignatureSource::PrivateKeys,
        };
        produce_signature(&creator, &coin.script_pubkey, &mut data);
        input.script_sig = data.script_sig;
        input.witness = Witness::from_items(data.witness);
    }
    Ok(merged)
}
