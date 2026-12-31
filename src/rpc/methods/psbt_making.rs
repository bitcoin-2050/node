//! PSBTs made and looked at without a wallet: `createpsbt`, `converttopsbt`, `analyzepsbt`.

use bitcoin2050_primitives::{Transaction, Witness};

use super::psbt::{psbt_of_text, psbt_text, system_random};
use super::raw_signing::{TRANSACTION_PARTS, transaction_of_parts};
use crate::hex_transaction::{TriedWritings, decode_hex_transaction};
use crate::mempool::options::DEFAULT_BYTES_PER_SIGOP;
use crate::psbt::analysis::{Analysis, InputAnalysis, InvalidPsbt};
use crate::psbt::{Psbt, PsbtVersion};
use crate::rpc::answers::{Answer, amount, boolean, hex, list, number, object, text};
use crate::rpc::json::{Json, JsonObject, hex_string};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::raw_transaction::invalid_parameter;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::script_signing::data::{KeyHash, MissingData};

/// `psbt_version`, wherever it stands.
pub(crate) const PSBT_VERSION: ParamSpec = ParamSpec::optional(
    "psbt_version",
    ParamType::Number,
    "The version of the PSBT itself: 0 or 2.",
)
.or_value("2");
const CREATE_PSBT_PARAMS: [ParamSpec; 6] = [
    TRANSACTION_PARTS[0],
    TRANSACTION_PARTS[1],
    TRANSACTION_PARTS[2],
    TRANSACTION_PARTS[3],
    TRANSACTION_PARTS[4],
    PSBT_VERSION,
];
const CONVERT_PARAMS: [ParamSpec; 4] = [
    ParamSpec::required(
        "hexstring",
        ParamType::Hex,
        "The transaction, in hexadecimal.",
    ),
    ParamSpec::optional(
        "permitsigdata",
        ParamType::Bool,
        "true to drop the signatures that the transaction has, false to refuse one that has some.",
    ).or_value("false"),
    ParamSpec::optional(
        "iswitness",
        ParamType::Bool,
        "Whether the bytes are read with their witnesses, or without. Not told, they are read both ways, and the one that makes sense is kept.",
    ).or_else_told("found by reading it both ways"),
    PSBT_VERSION,
];
const ANALYZE_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "psbt",
    ParamType::String,
    "The PSBT, in base 64.",
)];

const ANALYZEPSBT_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        list(
            "inputs",
            &[object(
                "",
                &[&[
                    boolean("has_utxo", "Whether the coin it spends is given."),
                    boolean("is_final", "Whether the input is finished."),
                    object(
                        "missing",
                        &[&[
                            list("pubkeys", &[hex("", "")], "The public keys.").if_any(),
                            list(
                                "signatures",
                                &[hex("", "")],
                                "The keys whose signature is not there.",
                            )
                            .if_any(),
                            hex("redeemscript", "The hash of the script that is not given.")
                                .if_any(),
                            hex("witnessscript", "The hash of the script that is not given.")
                                .if_any(),
                        ]],
                        "What is still needed.",
                    )
                    .if_any(),
                    text(
                        "next",
                        "Whose turn it is: updater, signer, finalizer or extractor.",
                    )
                    .if_any(),
                ]],
                "",
            )],
            "Each input, in order.",
        )
        .if_any(),
        number("estimated_vsize", "Its virtual size once it is signed.").if_any(),
        amount(
            "estimated_feerate",
            "The fee rate of the transaction once it is signed, in BTC/kvB.",
        )
        .if_any(),
        amount("fee", "The fee, in BTC.").if_any(),
        text(
            "next",
            "Whose turn it is: updater, signer, finalizer or extractor.",
        ),
        text("error", "What went wrong.").if_any(),
    ]],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "createpsbt",
        category: Category::RawTransactions,
        params: &CREATE_PSBT_PARAMS,
        answers: &[text("", "The PSBT, in base 64.")],
        summary: "Makes a PSBT from inputs and outputs.\nIt is the Creator of BIP174.\nNothing is signed, kept or sent.",
        handler: createpsbt,
    },
    MethodSpec {
        name: "converttopsbt",
        category: Category::RawTransactions,
        params: &CONVERT_PARAMS,
        answers: &[text("", "The PSBT, in base 64.")],
        summary: "Makes a PSBT of a transaction, for what createrawtransaction and fundrawtransaction gave\ncreatepsbt and walletcreatefundedpsbt make one directly.",
        handler: converttopsbt,
    },
    MethodSpec {
        name: "analyzepsbt",
        category: Category::RawTransactions,
        params: &ANALYZE_PARAMS,
        answers: ANALYZEPSBT_ANSWERS,
        summary: "Tells what a PSBT still needs, and from whom.\nOne that asks for more work than any payment does is not valid.",
        handler: analyzepsbt,
    },
];

/// The version asked at `position`, 2 unless told.
///
/// # Errors
///
/// A version that does not exist.
pub(crate) fn psbt_version_param(
    scope: &CallScope<'_>,
    position: usize,
) -> Result<PsbtVersion, RpcError> {
    let number = scope
        .params
        .unsigned_or(position, PsbtVersion::Two.number())?;
    PsbtVersion::from_number(i64::from(number))
        .ok_or_else(|| invalid_parameter("The PSBT version can only be 2 or 0"))
}

fn blank_psbt(transaction: &Transaction, version: PsbtVersion) -> Result<Json, RpcError> {
    let psbt = Psbt::from_transaction(transaction, version);
    Ok(Json::String(psbt_text(&psbt)?))
}

fn createpsbt(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let transaction = transaction_of_parts(scope)?;
    blank_psbt(&transaction, psbt_version_param(scope, 5)?)
}

fn converttopsbt(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let undecodable = |message| RpcError::new(RpcErrorCode::DeserializationError, message);
    let drops_signatures = scope.params.bool_or(1, false)?;
    let tried = match scope.params.get(2) {
        None => TriedWritings::Both,
        Some(_) if scope.params.bool_or(2, true)? => TriedWritings::WithWitness,
        Some(_) => TriedWritings::WithoutWitness,
    };
    let (mut transaction, _bytes) = decode_hex_transaction(scope.params.string(0)?, tried)
        .ok_or_else(|| undecodable("TX decode failed"))?;
    for input in &mut transaction.inputs {
        let is_signed = !input.script_sig.is_empty() || !input.witness.is_empty();
        if is_signed && !drops_signatures {
            return Err(undecodable(
                "Inputs must not have scriptSigs and scriptWitnesses",
            ));
        }
        input.script_sig.clear();
        input.witness = Witness::default();
    }
    blank_psbt(&transaction, psbt_version_param(scope, 3)?)
}

fn analyzepsbt(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let psbt = psbt_of_text(scope.params.string(0)?)?;
    let bytes_per_sigop = scope
        .context
        .mempool
        .as_ref()
        .map_or(DEFAULT_BYTES_PER_SIGOP, |client| {
            client.shared().read().options().bytes_per_sigop
        });
    let answer = match psbt.analyze(bytes_per_sigop, &mut system_random()?) {
        Ok(analysis) => analysis_json(&analysis),
        Err(InvalidPsbt(reason)) => {
            let mut answer = JsonObject::new();
            // Whatever was made of it, one has to begin again.
            answer.push("next", Json::string("creator"));
            answer.push("error", Json::String(reason));
            answer
        }
    };
    Ok(Json::Object(answer))
}

fn analysis_json(analysis: &Analysis) -> JsonObject {
    let mut answer = JsonObject::new();
    if !analysis.inputs.is_empty() {
        let inputs = analysis.inputs.iter().map(input_json).collect();
        answer.push("inputs", Json::Array(inputs));
    }
    if let Some(estimate) = analysis.estimate {
        answer.push("estimated_vsize", Json::signed(estimate.vbytes));
        answer.push(
            "estimated_feerate",
            Json::amount(estimate.fee_rate.sats_per_kilo_vbyte()),
        );
    }
    if let Some(fee_sats) = analysis.fee_sats {
        answer.push("fee", Json::amount(fee_sats));
    }
    answer.push("next", Json::string(analysis.next.name()));
    answer
}

fn input_json(input: &InputAnalysis) -> Json {
    let mut entry = JsonObject::new();
    entry.push("has_utxo", Json::Bool(input.has_coin));
    entry.push("is_final", Json::Bool(input.is_final));
    entry.push("next", Json::string(input.next.name()));
    if input.missing != MissingData::default() {
        entry.push("missing", Json::Object(missing_json(&input.missing)));
    }
    Json::Object(entry)
}

fn missing_json(missing: &MissingData) -> JsonObject {
    let hashes = |hashes: &[KeyHash]| {
        let hashes = hashes.iter().map(|hash| Json::String(hex_string(hash)));
        Json::Array(hashes.collect())
    };
    let mut entry = JsonObject::new();
    if !missing.public_keys.is_empty() {
        entry.push("pubkeys", hashes(&missing.public_keys));
    }
    if let Some(script_hash) = &missing.redeem_script {
        entry.push("redeemscript", Json::String(hex_string(script_hash)));
    }
    if let Some(program) = &missing.witness_script {
        entry.push("witnessscript", Json::String(hex_string(program)));
    }
    if !missing.signatures.is_empty() {
        entry.push("signatures", hashes(&missing.signatures));
    }
    entry
}
