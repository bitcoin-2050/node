//! PSBTs without a wallet: `decodepsbt`, `combinepsbt`, `joinpsbts`, `finalizepsbt`.

use serde_json::Value;

use crate::psbt::previous::{MAX_PSBT_BYTES, TooLarge};
use crate::psbt::sign::PsbtSignError;
use crate::psbt::{Psbt, PsbtVersion, decode_base64_psbt};
use crate::random::NodeRandom;
use crate::rpc::answers::{Answer, amount, boolean, hex, list, map, number, object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::psbt_json::psbt_json;
use crate::rpc::raw_transaction::invalid_parameter;
use crate::rpc::shared_answers::{SCRIPT_PUB_KEY, TRANSACTION};
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::rpc::transaction_json::push_transaction_hex;

const DECODE_PSBT_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "psbt",
    ParamType::String,
    "The PSBT, in base 64.",
)];
const TXS: ParamSpec = ParamSpec::required(
    "txs",
    ParamType::List(shared_params::TEXTS),
    "The PSBTs, in base 64.",
);
const COMBINE_PSBT_PARAMS: [ParamSpec; 1] = [TXS];
const FINALIZE_PSBT_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required("psbt", ParamType::String, "The PSBT, in base 64."),
    ParamSpec::optional(
        "extract",
        ParamType::Bool,
        "Whether a transaction that has all its signatures is given as such,\nready to send, instead of its PSBT.",
    ).or_value("true"),
];

/// The outputs of a PSBT.
const PSBT_OUTPUTS: &[Answer] = &[list(
    "outputs",
    &[object(
        "",
        &[&[
            object(
                "redeem_script",
                &[&[
                    text("asm", "The script in words."),
                    hex("hex", "The bytes, in hexadecimal."),
                    text("type", "What kind it is."),
                ]],
                "The script behind the hash.",
            )
            .if_any(),
            object(
                "witness_script",
                &[&[
                    text("asm", "The script in words."),
                    hex("hex", "The bytes, in hexadecimal."),
                    text("type", "What kind it is."),
                ]],
                "The segwit script behind the hash.",
            )
            .if_any(),
            list(
                "bip32_derivs",
                &[object(
                    "",
                    &[&[
                        text("pubkey", "The public key."),
                        text(
                            "master_fingerprint",
                            "The first bytes of the hash of the master key.",
                        ),
                        text("path", "The path of the key from the master key."),
                    ]],
                    "",
                )],
                "From which key each public key comes.",
            )
            .if_any(),
            number("amount", "The amount, in BTC.").if_any(),
            object("script", &[&SCRIPT_PUB_KEY], "What kind of script it is.").if_any(),
            hex(
                "taproot_internal_key",
                "The key before the tree was mixed in.",
            )
            .if_any(),
            list(
                "taproot_tree",
                &[object(
                    "",
                    &[&[
                        number("depth", "How deep it is in the tree."),
                        number("leaf_ver", "The version of the script."),
                        text("script", "What kind of script it is."),
                    ]],
                    "",
                )],
                "The scripts of the tree, from the first.",
            )
            .if_any(),
            list(
                "taproot_bip32_derivs",
                &[object(
                    "",
                    &[&[
                        text("pubkey", "The public key."),
                        text(
                            "master_fingerprint",
                            "The first bytes of the hash of the master key.",
                        ),
                        text("path", "The path of the key from the master key."),
                        list(
                            "leaf_hashes",
                            &[hex("", "")],
                            "The scripts of the tree that have this key.",
                        ),
                    ]],
                    "",
                )],
                "From which key each taproot key comes.",
            )
            .if_any(),
            list(
                "musig2_participant_pubkeys",
                &[object(
                    "",
                    &[&[
                        hex("aggregate_pubkey", "The key made of theirs."),
                        list(
                            "participant_pubkeys",
                            &[hex("", "")],
                            "Their keys, in order.",
                        ),
                    ]],
                    "",
                )],
                "Who signs together, for each key made of several.",
            )
            .if_any(),
            map(
                "unknown",
                &hex("", ""),
                "What the PSBT holds that this node does not know.",
            )
            .if_any(),
            list(
                "proprietary",
                &[object(
                    "",
                    &[&[
                        hex("identifier", "Whose data it is."),
                        number("subtype", "What kind of data it is, for its owner."),
                        hex("key", "The key."),
                        hex("value", "The value."),
                    ]],
                    "",
                )],
                "What programs keep for themselves.",
            )
            .if_any(),
        ]],
        "",
    )],
    "Each output, in order.",
)];

/// The inputs of a PSBT.
const PSBT_INPUTS: &[Answer] = &[list(
    "inputs",
    &[object(
        "",
        &[&[
            object(
                "non_witness_utxo",
                TRANSACTION,
                "The whole transaction of the coin.",
            )
            .if_any(),
            object(
                "witness_utxo",
                &[&[
                    number("amount", "The amount, in BTC."),
                    object(
                        "scriptPubKey",
                        &[&[
                            text("asm", "The script in words."),
                            text("desc", "A descriptor of the script."),
                            hex("hex", "The bytes, in hexadecimal."),
                            text("type", "What kind it is."),
                            text("address", "The address.").if_any(),
                        ]],
                        "The script of the output.",
                    ),
                ]],
                "The coin alone.",
            )
            .if_any(),
            map(
                "partial_signatures",
                &text("", ""),
                "The signatures already there, by public key.",
            )
            .if_any(),
            text("sighash", "What the signatures cover.").if_any(),
            object(
                "redeem_script",
                &[&[
                    text("asm", "The script in words."),
                    hex("hex", "The bytes, in hexadecimal."),
                    text("type", "What kind it is."),
                ]],
                "The script behind the hash.",
            )
            .if_any(),
            object(
                "witness_script",
                &[&[
                    text("asm", "The script in words."),
                    hex("hex", "The bytes, in hexadecimal."),
                    text("type", "What kind it is."),
                ]],
                "The segwit script behind the hash.",
            )
            .if_any(),
            list(
                "bip32_derivs",
                &[object(
                    "",
                    &[&[
                        text("pubkey", "The public key."),
                        text(
                            "master_fingerprint",
                            "The first bytes of the hash of the master key.",
                        ),
                        text("path", "The path of the key from the master key."),
                    ]],
                    "",
                )],
                "From which key each public key comes.",
            )
            .if_any(),
            object(
                "final_scriptSig",
                &[&[
                    text("asm", "The script in words."),
                    hex("hex", "The bytes, in hexadecimal."),
                ]],
                "The script that spends, finished.",
            )
            .if_any(),
            list(
                "final_scriptwitness",
                &[hex("", "")],
                "The witness, finished.",
            )
            .if_any(),
            map(
                "ripemd160_preimages",
                &text("", ""),
                "What gives each RIPEMD-160 hash.",
            )
            .if_any(),
            map(
                "sha256_preimages",
                &text("", ""),
                "What gives each SHA-256 hash.",
            )
            .if_any(),
            map(
                "hash160_preimages",
                &text("", ""),
                "What gives each HASH160 hash.",
            )
            .if_any(),
            map(
                "hash256_preimages",
                &text("", ""),
                "What gives each double SHA-256 hash.",
            )
            .if_any(),
            hex("previous_txid", "The transaction of the coin.").if_any(),
            number("previous_vout", "The place of the coin in it.").if_any(),
            number("sequence", "The sequence number of the input.").if_any(),
            number("time_locktime", "The lock time it needs, as a time.").if_any(),
            number("height_locktime", "The lock time it needs, as a height.").if_any(),
            hex("taproot_key_path_sig", "The taproot signature by the key.").if_any(),
            list(
                "taproot_script_path_sigs",
                &[object(
                    "",
                    &[&[
                        text("pubkey", "The public key."),
                        text("leaf_hash", "The hash of the script of the tree."),
                        text("sig", "The signature."),
                    ]],
                    "",
                )],
                "The taproot signatures by a script.",
            )
            .if_any(),
            list(
                "taproot_scripts",
                &[object(
                    "",
                    &[&[
                        hex("script", "What kind of script it is."),
                        number("leaf_ver", "The version of the script."),
                        list(
                            "control_blocks",
                            &[hex("", "")],
                            "What proves that the script is in the tree.",
                        ),
                    ]],
                    "",
                )],
                "The scripts of the tree.",
            )
            .if_any(),
            list(
                "taproot_bip32_derivs",
                &[object(
                    "",
                    &[&[
                        text("pubkey", "The public key."),
                        text(
                            "master_fingerprint",
                            "The first bytes of the hash of the master key.",
                        ),
                        text("path", "The path of the key from the master key."),
                        list(
                            "leaf_hashes",
                            &[hex("", "")],
                            "The scripts of the tree that have this key.",
                        ),
                    ]],
                    "",
                )],
                "From which key each taproot key comes.",
            )
            .if_any(),
            hex(
                "taproot_internal_key",
                "The key before the tree was mixed in.",
            )
            .if_any(),
            hex("taproot_merkle_root", "The root of the tree of scripts.").if_any(),
            list(
                "musig2_participant_pubkeys",
                &[object(
                    "",
                    &[&[
                        hex("aggregate_pubkey", "The key made of theirs."),
                        list(
                            "participant_pubkeys",
                            &[hex("", "")],
                            "Their keys, in order.",
                        ),
                    ]],
                    "",
                )],
                "Who signs together, for each key made of several.",
            )
            .if_any(),
            list(
                "musig2_pubnonces",
                &[object(
                    "",
                    &[&[
                        hex("participant_pubkey", "The key of one of them."),
                        hex("aggregate_pubkey", "The key made of theirs."),
                        hex("leaf_hash", "The hash of the script of the tree.").if_any(),
                        hex("pubnonce", "The number."),
                    ]],
                    "",
                )],
                "The numbers each of them gave before signing.",
            )
            .if_any(),
            list(
                "musig2_partial_sigs",
                &[object(
                    "",
                    &[&[
                        hex("participant_pubkey", "The key of one of them."),
                        hex("aggregate_pubkey", "The key made of theirs."),
                        hex("leaf_hash", "The hash of the script of the tree.").if_any(),
                        hex("partial_sig", "The part."),
                    ]],
                    "",
                )],
                "The part of the signature each of them gave.",
            )
            .if_any(),
            map(
                "unknown",
                &hex("", ""),
                "What the PSBT holds that this node does not know.",
            )
            .if_any(),
            list(
                "proprietary",
                &[object(
                    "",
                    &[&[
                        hex("identifier", "Whose data it is."),
                        number("subtype", "What kind of data it is, for its owner."),
                        hex("key", "The key."),
                        hex("value", "The value."),
                    ]],
                    "",
                )],
                "What programs keep for themselves.",
            )
            .if_any(),
        ]],
        "",
    )],
    "Each input, in order.",
)];

const DECODEPSBT_ANSWERS: &[Answer] = &[object(
    "",
    &[
        &[
            object("tx", TRANSACTION, "The transaction without its signatures.").if_any(),
            list(
                "global_xpubs",
                &[object(
                    "",
                    &[&[
                        text("xpub", "The public key that others come from."),
                        hex(
                            "master_fingerprint",
                            "The first bytes of the hash of the master key.",
                        ),
                        text("path", "The path of the key from the master key."),
                    ]],
                    "",
                )],
                "The extended public keys of the whole transaction.",
            ),
            number("tx_version", "The version of the transaction.").if_any(),
            number(
                "fallback_locktime",
                "The lock time when no input asks for one.",
            )
            .if_any(),
            number("input_count", "How many inputs it has.").if_any(),
            number("output_count", "How many outputs it has.").if_any(),
            boolean(
                "inputs_modifiable",
                "Whether inputs may still be added or taken away.",
            )
            .if_any(),
            boolean(
                "outputs_modifiable",
                "Whether outputs may still be added or taken away.",
            )
            .if_any(),
            boolean(
                "has_sighash_single",
                "Whether an input signs a single output.",
            )
            .if_any(),
            number("psbt_version", "The version of the PSBT itself.").if_any(),
            list(
                "proprietary",
                &[object(
                    "",
                    &[&[
                        hex("identifier", "Whose data it is."),
                        number("subtype", "What kind of data it is, for its owner."),
                        hex("key", "The key."),
                        hex("value", "The value."),
                    ]],
                    "",
                )],
                "What programs keep for themselves.",
            ),
            map(
                "unknown",
                &hex("", ""),
                "What the PSBT holds that this node does not know.",
            ),
        ],
        PSBT_INPUTS,
        PSBT_OUTPUTS,
        &[amount("fee", "The fee, in BTC.").if_any()],
    ],
    "",
)];

const FINALIZEPSBT_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("psbt", "The PSBT, in base 64.").if_any(),
        hex("hex", "The bytes, in hexadecimal.").if_any(),
        boolean("complete", "Whether every signature is there."),
    ]],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "decodepsbt",
        category: Category::RawTransactions,
        params: &DECODE_PSBT_PARAMS,
        answers: DECODEPSBT_ANSWERS,
        summary: "Reads a PSBT.",
        handler: decodepsbt,
    },
    MethodSpec {
        name: "combinepsbt",
        category: Category::RawTransactions,
        params: &COMBINE_PSBT_PARAMS,
        answers: &[text("", "The PSBT, in base 64.")],
        summary: "Makes one PSBT of several that sign the same transaction.\nIt is the Combiner of BIP174.",
        handler: combinepsbt,
    },
    MethodSpec {
        name: "joinpsbts",
        category: Category::RawTransactions,
        params: &COMBINE_PSBT_PARAMS,
        answers: &[text("", "The PSBT, in base 64.")],
        summary: "Makes one PSBT that has the inputs and the outputs of several, all of version 0.\nTwo of them that spend the same coin are refused.",
        handler: joinpsbts,
    },
    MethodSpec {
        name: "finalizepsbt",
        category: Category::RawTransactions,
        params: &FINALIZE_PSBT_PARAMS,
        answers: FINALIZEPSBT_ANSWERS,
        summary: "Finishes the inputs of a PSBT. Once every signature is there, it gives the transaction, ready for sendrawtransaction; otherwise the PSBT, with the inputs that could be finished.\nIt is the Finalizer and the Extractor of BIP174.\nA PSBT that asks for more work than any payment does is refused.",
        handler: finalizepsbt,
    },
];

/// The refusal of a PSBT that cannot be signed.
pub(crate) fn psbt_error(error: PsbtSignError) -> RpcError {
    let (code, message) = match error {
        PsbtSignError::MissingInputs => (RpcErrorCode::VerifyError, "Inputs missing or spent"),
        PsbtSignError::SighashMismatch => (
            RpcErrorCode::DeserializationError,
            "Specified sighash value does not match value stored in PSBT",
        ),
        PsbtSignError::InvalidTransaction => {
            (RpcErrorCode::VerifyError, "The transaction cannot be valid")
        }
        PsbtSignError::TooMuchWork => (
            RpcErrorCode::InvalidParameter,
            "The PSBT asks for more work than any payment does: its scripts have too many ways to be satisfied, or its aggregate keys too many participants",
        ),
        PsbtSignError::TooLarge(refusal) => return too_large(refusal),
    };
    RpcError::new(code, message)
}

fn too_large(refusal: TooLarge) -> RpcError {
    invalid_parameter(&format!(
        "The PSBT would hold {} bytes of the transactions that its inputs spend from, and a wallet reads {MAX_PSBT_BYTES} at most: spend them in several transactions",
        refusal.size_bytes
    ))
}

/// The PSBT of a Base64 text.
///
/// # Errors
///
/// "TX decode failed", and why.
pub(crate) fn psbt_of_text(text: &str) -> Result<Psbt, RpcError> {
    decode_base64_psbt(text).map_err(|error| {
        RpcError::new(
            RpcErrorCode::DeserializationError,
            &format!("TX decode failed {error}"),
        )
    })
}

/// `psbt` as text.
///
/// # Errors
///
/// "The transaction cannot be valid", for lock times that exclude each other.
pub(crate) fn psbt_text(psbt: &Psbt) -> Result<String, RpcError> {
    psbt.to_base64()
        .map_err(|_| psbt_error(PsbtSignError::InvalidTransaction))
}

/// A source of randomness for one call.
///
/// # Errors
///
/// [`RpcErrorCode::InternalError`] when the system gives none.
pub(super) fn system_random() -> Result<NodeRandom, RpcError> {
    NodeRandom::from_system().map_err(|_| {
        RpcError::new(
            RpcErrorCode::InternalError,
            "the system gives no randomness",
        )
    })
}

fn decodepsbt(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let psbt = psbt_of_text(scope.params.string(0)?)?;
    Ok(psbt_json(&psbt, scope.context.chain_name()))
}

/// The PSBTs of the array given.
fn psbts_param(scope: &CallScope<'_>, too_few: (usize, &str)) -> Result<Vec<Psbt>, RpcError> {
    let Some(Value::Array(texts)) = scope.params.get(0) else {
        return Err(type_error(
            scope.params.get(0).unwrap_or(&Value::Null),
            "array",
        ));
    };
    let (fewest, message) = too_few;
    if texts.len() < fewest {
        return Err(invalid_parameter(message));
    }
    let mut psbts = Vec::with_capacity(texts.len());
    for text in texts {
        let Value::String(text) = text else {
            return Err(type_error(text, "string"));
        };
        psbts.push(psbt_of_text(text)?);
    }
    Ok(psbts)
}

fn combinepsbt(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let psbts = psbts_param(scope, (1, "Parameter 'txs' cannot be empty"))?;
    let mut combined: Option<Psbt> = None;
    for psbt in psbts {
        match &mut combined {
            None => combined = Some(psbt),
            Some(known) => known
                .combine(&psbt)
                .map_err(|_| invalid_parameter("PSBTs not compatible (different transactions)"))?,
        }
    }
    let combined = combined.ok_or_else(|| invalid_parameter("Parameter 'txs' cannot be empty"))?;
    Ok(Json::String(psbt_text(&combined)?))
}

fn joinpsbts(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let too_few = (2, "At least two PSBTs are required to join PSBTs.");
    let psbts = psbts_param(scope, too_few)?;
    if psbts.iter().any(|psbt| psbt.version != PsbtVersion::Zero) {
        return Err(invalid_parameter(
            "joinpsbts only operates on version 0 PSBTs",
        ));
    }
    let joined = Psbt::join(&psbts, &mut system_random()?).map_err(|spent_twice| {
        let outpoint = spent_twice.0;
        invalid_parameter(&format!(
            "Input {}:{} exists in multiple PSBTs",
            outpoint.txid.as_hash().to_display_hex(),
            outpoint.output_index
        ))
    })?;
    Ok(Json::String(psbt_text(&joined)?))
}

fn finalizepsbt(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let mut psbt = psbt_of_text(scope.params.string(0)?)?;
    let is_extracted = scope.params.bool_or(1, true)?;
    let signed = match psbt.extract(&mut system_random()?) {
        Err(PsbtSignError::TooMuchWork) => return Err(psbt_error(PsbtSignError::TooMuchWork)),
        // Lock times that exclude each other leave the PSBT as it is: incomplete.
        Err(_) => None,
        Ok(signed) => signed,
    };
    let mut answer = JsonObject::new();
    match &signed {
        Some(transaction) if is_extracted => push_transaction_hex(&mut answer, transaction),
        Some(_) | None => answer.push("psbt", Json::String(psbt_text(&psbt)?)),
    }
    answer.push("complete", Json::Bool(signed.is_some()));
    Ok(Json::Object(answer))
}
