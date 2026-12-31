//! The `util` methods: `validateaddress`.

use crate::rpc::addresses::{decode_destination, describe, encode_destination};
use crate::rpc::answers::{Answer, boolean, hex, list, number, object, text};
use crate::rpc::json::{Json, JsonObject, hex_string};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::RpcError;
use crate::rpc::table::{CallScope, Category, MethodSpec};

const VALIDATEADDRESS_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "address",
    ParamType::String,
    "The address to read.",
)];
const VALIDATEADDRESS_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        boolean("isvalid", "Whether the address is one of this network."),
        text("address", "The address.").if_any(),
        hex("scriptPubKey", "The script of the output, in hexadecimal.").if_any(),
        boolean("isscript", "Whether it is that of a script.").if_any(),
        boolean("iswitness", "Whether it is a segwit address.").if_any(),
        number("witness_version", "The version of segwit it is of.").if_any(),
        hex("witness_program", "What the segwit address holds.").if_any(),
        text("error", "What is wrong with the address.").if_any(),
        list(
            "error_locations",
            &[number("", "")],
            "Where the address is likely wrong.",
        )
        .if_any(),
    ]],
    "",
)];

/// The methods of this category.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "validateaddress",
    category: Category::Util,
    params: &VALIDATEADDRESS_PARAMS,
    answers: VALIDATEADDRESS_ANSWERS,
    summary: "Return information about the given bitcoin address.",
    handler: validateaddress,
}];

fn validateaddress(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let text = scope.params.string(0)?;
    let chain = scope.context.chain_name();
    let mut object = JsonObject::new();
    match decode_destination(text, chain) {
        Ok(destination) => {
            object.push("isvalid", Json::Bool(true));
            object.push(
                "address",
                Json::String(encode_destination(&destination, chain)),
            );
            object.push(
                "scriptPubKey",
                Json::String(hex_string(&destination.script_pubkey())),
            );
            let (is_script, is_witness, witness) = describe(&destination);
            if let Some(is_script) = is_script {
                object.push("isscript", Json::Bool(is_script));
            }
            object.push("iswitness", Json::Bool(is_witness));
            if let Some((version, program_hex)) = witness {
                object.push("witness_version", Json::unsigned(u64::from(version)));
                object.push("witness_program", Json::String(program_hex));
            }
        }
        Err(error) => {
            object.push("isvalid", Json::Bool(false));
            let locations = error
                .error_locations
                .iter()
                .map(|position| Json::unsigned(u64::try_from(*position).unwrap_or(u64::MAX)))
                .collect();
            object.push("error_locations", Json::Array(locations));
            object.push("error", Json::String(error.message));
        }
    }
    Ok(Json::Object(object))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::rpc::context::RpcContext;
    use crate::rpc::json::Json;
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall, RpcError, RpcErrorCode};
    use crate::rpc::table::MethodTable;

    fn call(
        context: &RpcContext,
        method: &str,
        params: serde_json::Value,
    ) -> Result<Json, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: method.to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        MethodTable::standard().execute(context, &call)
    }

    #[test]
    fn passing_a_regtest_segwit_address_is_described() {
        let context = RpcContext::for_tests();
        let text = call(
            &context,
            "validateaddress",
            json!(["bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"]),
        )
        .unwrap()
        .to_compact_string();
        assert_eq!(
            text,
            "{\"isvalid\":true,\"address\":\"bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080\",\"scriptPubKey\":\"0014751e76e8199196d454941c45d1b3a323f1433bd6\",\"isscript\":false,\"iswitness\":true,\"witness_version\":0,\"witness_program\":\"751e76e8199196d454941c45d1b3a323f1433bd6\"}"
        );
    }

    #[test]
    fn breaking_a_target_out_of_range_and_an_unknown_mode_are_refused() {
        let context = RpcContext::for_tests();
        let zero = call(&context, "estimatesmartfee", json!([0])).unwrap_err();
        assert_eq!(
            zero,
            RpcError::new(
                RpcErrorCode::InvalidParameter,
                "Invalid conf_target, must be between 1 and 1008"
            )
        );
        let mode = call(&context, "estimatesmartfee", json!([6, "fast"])).unwrap_err();
        assert_eq!(
            mode.message,
            "Invalid estimate_mode parameter, must be one of: \"unset\", \"economical\", \"conservative\""
        );
    }

    #[test]
    fn neutral_without_data_the_estimate_says_so() {
        let context = RpcContext::for_tests();
        let text = call(&context, "estimatesmartfee", json!([6]))
            .unwrap()
            .to_compact_string();
        assert_eq!(
            text,
            "{\"errors\":[\"Insufficient data or no feerate found\"],\"blocks\":1}"
        );
    }

    #[test]
    fn inverse_an_invalid_address_carries_its_error() {
        let context = RpcContext::for_tests();
        let text = call(&context, "validateaddress", json!(["nonsense"]))
            .unwrap()
            .to_compact_string();
        assert!(text.starts_with("{\"isvalid\":false,\"error_locations\":[],\"error\":"));
    }

    /// A regtest bech32 address with two characters changed: the two positions and message.
    #[test]
    fn inverse_a_mistyped_bech32_address_tells_where_it_is_wrong() {
        let context = RpcContext::for_tests();
        let mistyped = "bcrt1qmn2yd0k00ukwgejq3ckx6nel6dd3ul84hw0dgw";
        let text = call(&context, "validateaddress", json!([mistyped]))
            .unwrap()
            .to_compact_string();
        assert_eq!(
            text,
            "{\"isvalid\":false,\"error_locations\":[10,30],\"error\":\"Invalid Bech32 checksum\"}"
        );
    }

    #[test]
    fn derived_case_of_the_mode_does_not_matter() {
        let context = RpcContext::for_tests();
        assert!(call(&context, "estimatesmartfee", json!([2, "CONSERVATIVE"])).is_ok());
    }
}
