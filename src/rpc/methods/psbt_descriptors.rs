//! A PSBT completed from descriptors, without a wallet: `utxoupdatepsbt`, `descriptorprocesspsbt`.

use bitcoin2050_primitives::OutPoint;
use serde_json::Value;

use super::psbt::{psbt_error, psbt_of_text, psbt_text, system_random};
use super::raw_signing::{SIGHASH_TYPE, sighash_type_param};
use super::rawtransaction::indexed_or_waiting;
use crate::psbt::sign::{
    Finalizing, InputSigner, PsbtSignError, UnsignedTransaction, describe_output,
};
use crate::psbt::{Psbt, PsbtInput};
use crate::rpc::answers::{Answer, boolean, hex, object, text};
use crate::rpc::coin_lookups::coins_even_if_spent_in_mempool;
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::scan_objects::for_each_position;
use crate::rpc::script_display::{OutputType, solve};
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::rpc::transaction_json::push_transaction_hex;
use crate::script_signing::produce::SignatureSource;
use crate::script_signing::{KeyOrigins, Keystore};

const DESCRIPTORS_SUMMARY: &str = "Descriptors, each alone or as an object: \"desc\" for the descriptor, and \"range\" for how far to derive it, the last place or [first, last], 1000 without it";
const UPDATE_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required("psbt", ParamType::String, "The PSBT, in base 64."),
    ParamSpec::optional(
        "descriptors",
        ParamType::List(shared_params::DESCRIPTORS),
        DESCRIPTORS_SUMMARY,
    ),
];
const PROCESS_PARAMS: [ParamSpec; 5] = [
    ParamSpec::required("psbt", ParamType::String, "The PSBT, in base 64."),
    ParamSpec::required(
        "descriptors",
        ParamType::List(shared_params::DESCRIPTORS),
        DESCRIPTORS_SUMMARY,
    ),
    SIGHASH_TYPE,
    ParamSpec::optional(
        "bip32derivs",
        ParamType::Bool,
        "Whether the paths of the keys are written, where the node knows them",
    )
    .or_value("true"),
    ParamSpec::optional(
        "finalize",
        ParamType::Bool,
        "Whether the inputs that have all their signatures are finished too.",
    )
    .or_value("true"),
];

const DESCRIPTORPROCESSPSBT_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("psbt", "The PSBT, in base 64."),
        boolean("complete", "Whether every signature is there."),
        hex("hex", "The bytes, in hexadecimal.").if_any(),
    ]],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "utxoupdatepsbt",
        category: Category::RawTransactions,
        params: &UPDATE_PARAMS,
        answers: &[text("", "The PSBT with what was found, in base 64.")],
        summary: "Adds to a PSBT what descriptors, the coins, the index of the transactions and the mempool say of its inputs and of its outputs.\nA PSBT that asks for more work than any payment does is refused.\nSo is one that would hold more than 100000000 bytes of the transactions that its inputs spend from.",
        handler: utxoupdatepsbt,
    },
    MethodSpec {
        name: "descriptorprocesspsbt",
        category: Category::RawTransactions,
        params: &PROCESS_PARAMS,
        answers: DESCRIPTORPROCESSPSBT_ANSWERS,
        summary: "Adds to a PSBT what descriptors, the coins and the mempool say of it, then signs with the keys of the descriptors.\nA PSBT that asks for more work than any payment does is refused.\nSo is one that would hold more than 100000000 bytes of the transactions that its inputs spend from.",
        handler: descriptorprocesspsbt,
    },
];

/// What a call does with the descriptors.
struct Processing {
    sighash_type: Option<i32>,
    finalizing: Finalizing,
    origins: KeyOrigins,
    /// Whether the private keys written in the descriptors sign.
    signs: bool,
}

fn utxoupdatepsbt(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let processing = Processing {
        sighash_type: None,
        finalizing: Finalizing::KeepParts,
        origins: KeyOrigins::Told,
        signs: false,
    };
    Ok(Json::String(psbt_text(&processed(scope, &processing)?)?))
}

fn descriptorprocesspsbt(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let origins = if scope.params.bool_or(3, true)? {
        KeyOrigins::Told
    } else {
        KeyOrigins::Hidden
    };
    let finalizing = if scope.params.bool_or(4, true)? {
        Finalizing::Finalize
    } else {
        Finalizing::KeepParts
    };
    let processing = Processing {
        sighash_type: sighash_type_param(scope, 2)?,
        finalizing,
        origins,
        signs: true,
    };
    let mut psbt = processed(scope, &processing)?;
    let is_complete = psbt.is_complete().map_err(psbt_error)?;
    let mut answer = JsonObject::new();
    answer.push("psbt", Json::String(psbt_text(&psbt)?));
    answer.push("complete", Json::Bool(is_complete));
    let signed = if is_complete {
        psbt.extract(&mut system_random()?).map_err(psbt_error)?
    } else {
        None
    };
    if let Some(transaction) = signed {
        push_transaction_hex(&mut answer, &transaction);
    }
    Ok(Json::Object(answer))
}

/// The keys and scripts of the descriptors, the second parameter.
fn keystore_param(scope: &CallScope<'_>, processing: &Processing) -> Result<Keystore, RpcError> {
    let mut keystore = Keystore::default();
    let descriptors = match scope.params.get(1) {
        None => return Ok(keystore),
        Some(Value::Array(descriptors)) => descriptors,
        Some(other) => return Err(type_error(other, "array")),
    };
    for descriptor in descriptors {
        let mut is_derived = true;
        for_each_position(descriptor, scope.context.chain_name(), |derived| {
            keystore.add_expanded(&derived.expanded, processing.origins);
            if !processing.signs {
                return;
            }
            match derived.private_keys() {
                Ok(private_keys) => {
                    for (_, key) in private_keys.iter() {
                        keystore.add_bare_key(key.clone());
                    }
                }
                Err(_not_derived) => is_derived = false,
            }
        })?;
        if !is_derived {
            return Err(RpcError::new(
                RpcErrorCode::InvalidAddressOrKey,
                "a private key of the descriptor does not derive",
            ));
        }
    }
    Ok(keystore)
}

/// The PSBT of the first parameter with its coins, what the descriptors tell of them, and their
/// signatures.
fn processed(scope: &CallScope<'_>, processing: &Processing) -> Result<Psbt, RpcError> {
    let keystore = keystore_param(scope, processing)?;
    let mut psbt = psbt_of_text(scope.params.string(0)?)?;
    add_coins(scope, &mut psbt, &keystore)?;
    let unsigned = UnsignedTransaction::from_psbt(&psbt).map_err(psbt_error)?;
    let transaction = unsigned.hashed().map_err(psbt_error)?;
    let signer = InputSigner {
        transaction: &transaction,
        keystore: &keystore,
        sighash_type: processing.sighash_type,
        finalizing: processing.finalizing,
        source: SignatureSource::PrivateKeys,
    };
    let mut random = system_random()?;
    for (index, input) in psbt.inputs.iter_mut().enumerate() {
        // Its scripts are final, good or not: it asks nothing more of anybody.
        if input.is_final() {
            continue;
        }
        // An input that lacks something stays as it is; only a signature that would cover less than
        // asked stops everything, and a PSBT made to keep the node busy.
        let refusal = signer.sign(index, input, &mut random).err();
        let stops_everything = |error: &PsbtSignError| {
            matches!(
                error,
                PsbtSignError::SighashMismatch | PsbtSignError::TooMuchWork
            )
        };
        if let Some(error) = refusal.filter(stops_everything) {
            return Err(psbt_error(error));
        }
    }
    for output in &mut psbt.outputs {
        describe_output(&transaction, &keystore, output).map_err(psbt_error)?;
    }
    psbt.drop_needless_transactions();
    psbt.check_size()
        .map_err(|refusal| psbt_error(refusal.into()))?;
    Ok(psbt)
}

/// Gives each input the transaction it spends from, or failing that its coin when a segwit signature
/// covers its amount.
fn add_coins(scope: &CallScope<'_>, psbt: &mut Psbt, keystore: &Keystore) -> Result<(), RpcError> {
    psbt.add_previous_transactions(
        |input| input.previous_transaction.is_none(),
        |txid| indexed_or_waiting(scope, txid),
    )
    .map_err(|refusal| psbt_error(refusal.into()))?;
    let mut lacking: Vec<&mut PsbtInput> = psbt.inputs.iter_mut().collect();
    lacking.retain(|input| input.previous_transaction.is_none());
    let outpoints = lacking.iter().map(|input| input.previous_output);
    let outpoints: Vec<OutPoint> = outpoints.collect();
    let coins = coins_even_if_spent_in_mempool(scope.context, &outpoints)?;
    for (input, coin) in lacking.into_iter().zip(coins) {
        input.witness_utxo = coin
            .filter(|coin| is_segwit(&coin.script_pubkey, keystore))
            .or(input.witness_utxo.take());
    }
    Ok(())
}

/// Whether spending `script` takes a witness, as far as the scripts at hand tell.
fn is_segwit(script: &[u8], keystore: &Keystore) -> bool {
    let is_witness_program = |program: &[u8]| {
        matches!(
            solve(program),
            OutputType::WitnessV0KeyHash(_)
                | OutputType::WitnessV0ScriptHash(_)
                | OutputType::WitnessV1Taproot(_)
                | OutputType::Anchor
                | OutputType::WitnessUnknown { .. }
        )
    };
    match solve(script) {
        OutputType::ScriptHash(script_hash) => keystore
            .script_of(&script_hash)
            .is_some_and(is_witness_program),
        _ => is_witness_program(script),
    }
}
