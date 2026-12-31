//! `decodescript`: a script read, and the addresses that would pay to it.

use bitcoin2050_miniscript::ScriptContext;

use crate::chain::ChainName;
use crate::rpc::addresses::{Destination, encode_destination};
use crate::rpc::answers::{Answer, hex, object, text};
use crate::rpc::json::Json;
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::RpcError;
use crate::rpc::script_display::{OutputType, descriptor_body, solve, with_descriptor_checksum};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::rpc::transaction_json::{HexField, script_json};
use crate::script_forms::{has_valid_operations, is_unspendable, operations_of};
use crate::wallet::descriptor::expand::ExpandedOutput;
use crate::wallet::descriptor::infer::miniscript_text;
use crate::wallet::hashes::{hash160, sha256};

/// `OP_CHECKSIGADD` (BIP342).
const OP_CHECKSIGADD: u8 = 0xba;
/// The size of a compressed public key: the only one a version 0 witness program takes (BIP143).
const COMPRESSED_KEY_BYTES: usize = 33;

const DECODESCRIPT_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "hexstring",
    ParamType::Hex,
    "the hex-encoded script",
)];

const DECODESCRIPT_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("asm", "The script in words."),
        text("desc", "A descriptor of the script."),
        text("type", "What kind of script it is."),
        text("address", "The address.").if_any(),
        text(
            "p2sh",
            "The address that pays to its hash, when it may be used so.",
        )
        .if_any(),
        object(
            "segwit",
            &[&[
                text("asm", "The script in words."),
                hex("hex", "The bytes, in hexadecimal."),
                text("type", "What kind of script it is."),
                text("address", "The address.").if_any(),
                text("desc", "A descriptor of the script."),
                text(
                    "p2sh-segwit",
                    "The address that pays to the hash of its segwit form.",
                ),
            ]],
            "The same script, paid through segwit.",
        )
        .if_any(),
    ]],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "decodescript",
    category: Category::RawTransactions,
    params: &DECODESCRIPT_PARAMS,
    answers: DECODESCRIPT_ANSWERS,
    summary: "Reads a script written in hexadecimal.",
    handler: decodescript,
}];

fn decodescript(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let text = scope.params.string(0)?;
    let script = if text.is_empty() {
        Vec::new()
    } else {
        scope.params.hex(0, "argument")?
    };
    let chain = scope.context.chain_name();
    let mut object = script_json(&script, chain, HexField::LeftOut);
    let output_type = solve(&script);
    if !can_be_wrapped(&script, &output_type) {
        return Ok(Json::Object(object));
    }
    let pay_to_script = Destination::ScriptHash(hash160(&script));
    object.push("p2sh", address_json(&pay_to_script, chain));
    if let Some(witness) = witness_output_for(&script, &output_type) {
        object.push(
            "segwit",
            segwit_json(&script, &output_type, &witness, chain),
        );
    }
    Ok(Json::Object(object))
}

fn address_json(destination: &Destination, chain: ChainName) -> Json {
    Json::String(encode_destination(destination, chain))
}

/// Whether an output may pay to the hash of `script`: it is no hash of a script itself, it can be
/// spent, and none of its operations is one that only taproot has.
fn can_be_wrapped(script: &[u8], output_type: &OutputType) -> bool {
    match output_type {
        OutputType::Multisig { .. }
        | OutputType::NonStandard
        | OutputType::PublicKey(_)
        | OutputType::PublicKeyHash(_)
        | OutputType::WitnessV0KeyHash(_)
        | OutputType::WitnessV0ScriptHash(_) => {}
        OutputType::NullData
        | OutputType::ScriptHash(_)
        | OutputType::WitnessUnknown { .. }
        | OutputType::WitnessV1Taproot(_)
        | OutputType::Anchor => return false,
    }
    if !has_valid_operations(script) || is_unspendable(script) {
        return false;
    }
    let operations = operations_of(script).unwrap_or_default();
    !operations
        .iter()
        .any(|operation| operation.opcode == OP_CHECKSIGADD || is_success_opcode(operation.opcode))
}

/// The opcodes that make a tapscript succeed whatever it says (BIP342, `OP_SUCCESSx`).
fn is_success_opcode(opcode: u8) -> bool {
    matches!(
        opcode,
        80 | 98 | 126..=129 | 131..=134 | 137..=138 | 141..=142 | 149..=153 | 187..=254
    )
}

/// The witness output that pays to `script`: to its key when it is the output of one key, to its
/// hash otherwise. `None` when no witness can satisfy it.
fn witness_output_for(script: &[u8], output_type: &OutputType) -> Option<Destination> {
    let is_compressed = |key: &Vec<u8>| key.len() == COMPRESSED_KEY_BYTES;
    match output_type {
        OutputType::PublicKey(key) if is_compressed(key) => {
            Some(Destination::WitnessV0KeyHash(hash160(key)))
        }
        OutputType::PublicKeyHash(key_hash) => Some(Destination::WitnessV0KeyHash(*key_hash)),
        OutputType::Multisig { keys, .. } if keys.iter().all(is_compressed) => {
            Some(Destination::WitnessV0ScriptHash(sha256(script)))
        }
        OutputType::NonStandard => Some(Destination::WitnessV0ScriptHash(sha256(script))),
        OutputType::PublicKey(_)
        | OutputType::Multisig { .. }
        | OutputType::NullData
        | OutputType::ScriptHash(_)
        | OutputType::WitnessV0KeyHash(_)
        | OutputType::WitnessV0ScriptHash(_)
        | OutputType::WitnessV1Taproot(_)
        | OutputType::WitnessUnknown { .. }
        | OutputType::Anchor => None,
    }
}

fn segwit_json(
    script: &[u8],
    output_type: &OutputType,
    witness: &Destination,
    chain: ChainName,
) -> Json {
    let witness_script = witness.script_pubkey();
    let mut object = script_json(&witness_script, chain, HexField::Shown);
    // The script behind the hash is known here: the descriptor says it, when it has a name for it.
    let inside = match output_type {
        OutputType::Multisig { .. } => Some(descriptor_body(script, chain)),
        OutputType::NonStandard => {
            miniscript_text(script, ScriptContext::WitnessV0, &ExpandedOutput::default())
        }
        OutputType::PublicKey(_)
        | OutputType::PublicKeyHash(_)
        | OutputType::ScriptHash(_)
        | OutputType::NullData
        | OutputType::WitnessV0KeyHash(_)
        | OutputType::WitnessV0ScriptHash(_)
        | OutputType::WitnessV1Taproot(_)
        | OutputType::WitnessUnknown { .. }
        | OutputType::Anchor => None,
    };
    if let (Some(inside), Some(descriptor)) = (inside, object.get_mut("desc")) {
        *descriptor = Json::String(with_descriptor_checksum(&format!("wsh({inside})")));
    }
    let nested = Destination::ScriptHash(hash160(&witness_script));
    object.push("p2sh-segwit", address_json(&nested, chain));
    Json::Object(object)
}
