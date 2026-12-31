//! `createmultisig`: the address that several keys spend together, without a wallet.

use serde_json::Value;

use crate::chain::ChainName;
use crate::rpc::addresses::encode_destination;
use crate::rpc::answers::{Answer, hex, list, object, text};
use crate::rpc::json::{Json, JsonObject, decode_hex, hex_string};
use crate::rpc::params::{ParamSpec, ParamType, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::raw_transaction::invalid_parameter;
use crate::rpc::script_display::extract_destination;
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::wallet::descriptor::OutputType;
use crate::wallet::descriptor::expand::ExpandedOutput;
use crate::wallet::descriptor::infer::infer_descriptor;
use crate::wallet::hashes::hash160;
use crate::wallet::keys::{COMPRESSED_PUBLIC_KEY_BYTES, PublicKey, UNCOMPRESSED_PUBLIC_KEY_BYTES};
use crate::wallet::script::{multisig, pay_to_script_hash, pay_to_witness_script_hash};

/// The largest element a script pushes (consensus): a longer redeem script could never be shown.
const MAX_SCRIPT_ELEMENT_BYTES: usize = 520;
/// The most keys `OP_CHECKMULTISIG` takes.
const MAX_KEYS: usize = 20;
const DEFAULT_ADDRESS_TYPE: &str = "legacy";
const TYPE_NOT_MADE: &str =
    "Unable to make chosen address type, please ensure no uncompressed public keys are present.";

const CREATE_MULTISIG_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required(
        "nrequired",
        ParamType::Number,
        "How many of the keys have to sign.",
    ),
    ParamSpec::required(
        "keys",
        ParamType::List(shared_params::HEXES),
        "The public keys, in hexadecimal.",
    ),
    ParamSpec::optional(
        "address_type",
        ParamType::String,
        "The kind of address: \"legacy\", \"p2sh-segwit\" or \"bech32\".",
    )
    .or_value("\"legacy\""),
];

const CREATEMULTISIG_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("address", "The address."),
        hex(
            "redeemScript",
            "The script that the address is the hash of.",
        ),
        text("descriptor", "The descriptor."),
        list("warnings", &[text("", "")], "What to be careful of.").if_any(),
    ]],
    "",
)];

/// `createmultisig`.
pub const CREATE_MULTISIG: MethodSpec = MethodSpec {
    name: "createmultisig",
    category: Category::Util,
    params: &CREATE_MULTISIG_PARAMS,
    answers: CREATEMULTISIG_ANSWERS,
    summary: "Makes an address whose coins some of several keys have to sign for.\nIt gives the address, and the script to keep: without it, the coins are lost.",
    handler: createmultisig,
};

fn invalid_key(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidAddressOrKey, message)
}

/// The public key a hex text gives.
///
/// # Errors
///
/// A text that is no key on the curve.
pub(crate) fn public_key_of(text: &str) -> Result<PublicKey, RpcError> {
    let bytes = decode_hex(text)
        .ok_or_else(|| invalid_key(&format!("Pubkey \"{text}\" must be a hex string")))?;
    let has_length_of_a_key = [COMPRESSED_PUBLIC_KEY_BYTES, UNCOMPRESSED_PUBLIC_KEY_BYTES];
    if !has_length_of_a_key.contains(&bytes.len()) {
        return Err(invalid_key(&format!(
            "Pubkey \"{text}\" must have a length of either {COMPRESSED_PUBLIC_KEY_BYTES} or {UNCOMPRESSED_PUBLIC_KEY_BYTES} bytes"
        )));
    }
    PublicKey::from_slice(&bytes).ok_or_else(|| {
        invalid_key(&format!(
            "Pubkey \"{text}\" must be cryptographically valid."
        ))
    })
}

fn createmultisig(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let required = scope.params.integer_or(0, 0)?;
    let texts = match scope.params.get(1) {
        Some(Value::Array(texts)) => texts,
        other => return Err(type_error(other.unwrap_or(&Value::Null), "array")),
    };
    let mut keys = Vec::with_capacity(texts.len());
    for text in texts {
        let text = text.as_str().ok_or_else(|| type_error(text, "string"))?;
        keys.push(public_key_of(text)?);
    }
    let asked_type = match scope.params.get(2) {
        None => DEFAULT_ADDRESS_TYPE,
        Some(_) => scope.params.string(2)?,
    };
    let asked_type = address_type_named(asked_type)?;
    let script = multisig_script(required, &keys)?;
    let output_type = if keys.iter().all(PublicKey::is_compressed) {
        asked_type
    } else {
        OutputType::Legacy
    };
    let output = output_of(&script, output_type)?;
    let mut answer = output_json(&script, &output, scope.context.chain_name());
    if output_type != asked_type {
        answer.push("warnings", Json::Array(vec![Json::string(TYPE_NOT_MADE)]));
    }
    Ok(Json::Object(answer))
}

fn address_type_named(name: &str) -> Result<OutputType, RpcError> {
    match OutputType::from_name(name) {
        None => Err(invalid_key(&format!("Unknown address type '{name}'"))),
        Some(OutputType::Bech32m) => Err(invalid_key(
            "createmultisig cannot create bech32m multisig addresses",
        )),
        Some(output_type) => Ok(output_type),
    }
}

/// The script that `required` of `keys` satisfy.
fn multisig_script(required: i64, keys: &[PublicKey]) -> Result<Vec<u8>, RpcError> {
    if required < 1 {
        return Err(invalid_parameter(
            "a multisignature address must require at least one key to redeem",
        ));
    }
    let required = u32::try_from(required).unwrap_or(u32::MAX);
    if usize::try_from(required).unwrap_or(usize::MAX) > keys.len() {
        return Err(invalid_parameter(&format!(
            "not enough keys supplied (got {} keys, but need at least {required} to redeem)",
            keys.len()
        )));
    }
    if keys.len() > MAX_KEYS {
        return Err(invalid_parameter(&format!(
            "Number of keys involved in the multisignature address creation > {MAX_KEYS}\nReduce the number"
        )));
    }
    Ok(multisig(required, keys))
}

/// An output that pays to a script, and the scripts behind it.
struct ScriptOutput {
    script_pubkey: Vec<u8>,
    scripts: Vec<Vec<u8>>,
}

fn output_of(script: &[u8], output_type: OutputType) -> Result<ScriptOutput, RpcError> {
    let witness_program = pay_to_witness_script_hash(script);
    match output_type {
        OutputType::Legacy => {
            if script.len() > MAX_SCRIPT_ELEMENT_BYTES {
                return Err(invalid_parameter(&format!(
                    "redeemScript exceeds size limit: {} > {MAX_SCRIPT_ELEMENT_BYTES}",
                    script.len()
                )));
            }
            Ok(ScriptOutput {
                script_pubkey: pay_to_script_hash(script),
                scripts: vec![script.to_vec()],
            })
        }
        OutputType::P2shSegwit => Ok(ScriptOutput {
            script_pubkey: pay_to_script_hash(&witness_program),
            scripts: vec![script.to_vec(), witness_program],
        }),
        OutputType::Bech32 | OutputType::Bech32m => Ok(ScriptOutput {
            script_pubkey: witness_program,
            scripts: vec![script.to_vec()],
        }),
    }
}

fn output_json(script: &[u8], output: &ScriptOutput, chain: ChainName) -> JsonObject {
    let mut known = ExpandedOutput::default();
    for behind in &output.scripts {
        known.scripts.insert(hash160(behind), behind.clone());
    }
    let mut answer = JsonObject::new();
    if let Some(destination) = extract_destination(&output.script_pubkey) {
        answer.push(
            "address",
            Json::String(encode_destination(&destination, chain)),
        );
    }
    answer.push("redeemScript", Json::String(hex_string(script)));
    if let Some(descriptor) = infer_descriptor(&output.script_pubkey, &known) {
        answer.push("descriptor", Json::String(descriptor));
    }
    answer
}
