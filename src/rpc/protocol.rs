//! JSON-RPC: version 1.0 by default, with both `result` and `error` in a reply.

use serde_json::Value;

use super::http::HttpStatus;
use super::json::{Json, JsonObject};
use super::params::wipe_texts;
use crate::wallet::keys::secret_text::SecretText;

/// The RPC error codes: those the node's methods raise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcErrorCode {
    /// An invalid request, answered 400 in version 1.0.
    InvalidRequest,
    /// `RPC_METHOD_NOT_FOUND`, answered 404 in version 1.0.
    MethodNotFound,
    InvalidParams,
    InternalError,
    ParseError,
    /// Any other failure of a method.
    MiscError,
    TypeError,
    InvalidAddressOrKey,
    InvalidParameter,
    DatabaseError,
    DeserializationError,
    VerifyError,
    VerifyRejected,
    VerifyAlreadyInUtxoSet,
    /// Something that has a bound holds as much as it may.
    LimitExceeded,
    /// `RPC_IN_WARMUP`.
    InWarmup,
    ClientNotConnected,
    ClientInInitialDownload,
    ClientNodeAlreadyAdded,
    ClientNodeNotAdded,
    ClientNodeNotConnected,
    /// No place for one more connection of the kind.
    ClientNodeCapacityReached,
    ClientInvalidIpOrSubnet,
    ClientP2pDisabled,
    ClientMempoolDisabled,
    MethodDeprecated,
    WalletError,
    WalletInsufficientFunds,
    WalletInvalidLabelName,
    WalletKeypoolRanOut,
    WalletUnlockNeeded,
    WalletPassphraseIncorrect,
    WalletWrongEncryptionState,
    WalletEncryptionFailed,
    WalletAlreadyUnlocked,
    WalletNotFound,
    /// `RPC_WALLET_NOT_SPECIFIED`.
    WalletNotSpecified,
    WalletAlreadyLoaded,
    WalletAlreadyExists,
}

impl RpcErrorCode {
    /// The number the node sends.
    #[must_use]
    pub const fn number(self) -> i64 {
        match self {
            RpcErrorCode::InvalidRequest => -32_600,
            RpcErrorCode::MethodNotFound => -32_601,
            RpcErrorCode::InvalidParams => -32_602,
            RpcErrorCode::InternalError => -32_603,
            RpcErrorCode::ParseError => -32_700,
            RpcErrorCode::MiscError => -1,
            RpcErrorCode::TypeError => -3,
            RpcErrorCode::InvalidAddressOrKey => -5,
            RpcErrorCode::InvalidParameter => -8,
            RpcErrorCode::DatabaseError => -20,
            RpcErrorCode::DeserializationError => -22,
            RpcErrorCode::VerifyError => -25,
            RpcErrorCode::VerifyRejected => -26,
            RpcErrorCode::VerifyAlreadyInUtxoSet => -27,
            RpcErrorCode::LimitExceeded => -37,
            RpcErrorCode::InWarmup => -28,
            RpcErrorCode::ClientNotConnected => -9,
            RpcErrorCode::ClientInInitialDownload => -10,
            RpcErrorCode::ClientNodeAlreadyAdded => -23,
            RpcErrorCode::ClientNodeNotAdded => -24,
            RpcErrorCode::ClientNodeNotConnected => -29,
            RpcErrorCode::ClientNodeCapacityReached => -34,
            RpcErrorCode::ClientInvalidIpOrSubnet => -30,
            RpcErrorCode::ClientP2pDisabled => -31,
            RpcErrorCode::ClientMempoolDisabled => -33,
            RpcErrorCode::MethodDeprecated => -32,
            RpcErrorCode::WalletError => -4,
            RpcErrorCode::WalletInsufficientFunds => -6,
            RpcErrorCode::WalletInvalidLabelName => -11,
            RpcErrorCode::WalletKeypoolRanOut => -12,
            RpcErrorCode::WalletUnlockNeeded => -13,
            RpcErrorCode::WalletPassphraseIncorrect => -14,
            RpcErrorCode::WalletWrongEncryptionState => -15,
            RpcErrorCode::WalletEncryptionFailed => -16,
            RpcErrorCode::WalletAlreadyUnlocked => -17,
            RpcErrorCode::WalletNotFound => -18,
            RpcErrorCode::WalletNotSpecified => -19,
            RpcErrorCode::WalletAlreadyLoaded => -35,
            RpcErrorCode::WalletAlreadyExists => -36,
        }
    }
}

/// An error a call answers with: `JSONRPCError(code, message)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    pub code: RpcErrorCode,
    /// The message, its own text where the node has one.
    pub message: String,
}

impl RpcError {
    /// An error of `code` saying `message`.
    #[must_use]
    pub fn new(code: RpcErrorCode, message: &str) -> RpcError {
        RpcError {
            code,
            message: message.to_owned(),
        }
    }

    /// An error of `code` whose `message` repeats what was given, which may be a private key: taken where it stands, no copy of it is left.
    #[must_use]
    pub(crate) fn repeating(code: RpcErrorCode, message: String) -> RpcError {
        RpcError { code, message }
    }

    /// The error object: `{"code": …, "message": …}`. Its message may repeat a private key.
    #[must_use]
    pub fn to_json(&self) -> Json {
        let mut object = JsonObject::new();
        object.push("code", Json::signed(self.code.number()));
        let message = SecretText::from(self.message.clone());
        object.push("message", Json::Secret(message));
        Json::Object(object)
    }
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} ({})", self.message, self.code.number())
    }
}

impl std::error::Error for RpcError {}

/// The JSON-RPC version of a request (`JSONRPCVersion`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonRpcVersion {
    /// No `jsonrpc`, or `"1.0"`: `result` and `error` both in the reply.
    Legacy,
    /// `"2.0"`.
    Version2,
}

/// One call, read (`JSONRPCRequest::parse`).
#[derive(Debug, Clone, PartialEq)]
pub struct RpcCall {
    /// Its `id`: `None` when the request had none, which makes a version 2.0 request a
    /// notification.
    pub call_id: Option<Value>,
    pub method: String,
    /// Its parameters, an array or an object; `[]` when absent or null.
    pub params: Value,
    pub version: JsonRpcVersion,
}

/// What it was given may be a passphrase or a private key: its texts are wiped once it is answered.
impl Drop for RpcCall {
    fn drop(&mut self) {
        wipe_texts(&mut self.params);
    }
}

impl RpcCall {
    /// Whether no reply is due: a version 2.0 request without an `id`.
    #[must_use]
    pub fn is_notification(&self) -> bool {
        is_notification(self.call_id.as_ref(), self.version)
    }
}

fn is_notification(call_id: Option<&Value>, version: JsonRpcVersion) -> bool {
    call_id.is_none() && version == JsonRpcVersion::Version2
}

/// What a request's `id` and version were, as far as they were read before a failure: the reply
/// echoes them.
#[derive(Debug, Clone, PartialEq)]
pub struct CallEnvelope {
    /// The `id`, if read.
    pub call_id: Option<Value>,
    /// The version, if read; legacy before.
    pub version: JsonRpcVersion,
}

impl CallEnvelope {
    /// Whether no reply is due in a batch, even for a request that says nothing else that can be read.
    #[must_use]
    pub fn is_notification(&self) -> bool {
        is_notification(self.call_id.as_ref(), self.version)
    }
}

/// Reads one request object (`JSONRPCRequest::parse`).
///
/// # Errors
///
/// [`RpcErrorCode::InvalidRequest`] with the message, beside what was read of the envelope.
pub fn parse_call(request: &Value) -> Result<RpcCall, (RpcError, CallEnvelope)> {
    let mut envelope = CallEnvelope {
        call_id: None,
        version: JsonRpcVersion::Legacy,
    };
    let invalid = |message: &str, envelope_so_far: &CallEnvelope| {
        (
            RpcError::new(RpcErrorCode::InvalidRequest, message),
            envelope_so_far.clone(),
        )
    };
    let Some(object) = request.as_object() else {
        // Nobody can say which call it was: a null says so, where a call without `id` has none in its answer.
        envelope.call_id = Some(Value::Null);
        return Err(invalid("Invalid Request object", &envelope));
    };
    envelope.call_id = object.get("id").cloned();
    envelope.version = match object.get("jsonrpc") {
        None | Some(Value::Null) => JsonRpcVersion::Legacy,
        Some(Value::String(text)) if text == "1.0" => JsonRpcVersion::Legacy,
        Some(Value::String(text)) if text == "2.0" => JsonRpcVersion::Version2,
        Some(Value::String(_)) => return Err(invalid("JSON-RPC version not supported", &envelope)),
        Some(_) => return Err(invalid("jsonrpc field must be a string", &envelope)),
    };
    let method = match object.get("method") {
        None | Some(Value::Null) => return Err(invalid("Missing method", &envelope)),
        Some(Value::String(method)) => method.clone(),
        Some(_) => return Err(invalid("Method must be a string", &envelope)),
    };
    let params = match object.get("params") {
        None | Some(Value::Null) => Value::Array(Vec::new()),
        Some(params @ (Value::Array(_) | Value::Object(_))) => params.clone(),
        Some(_) => return Err(invalid("Params must be an array or object", &envelope)),
    };
    Ok(RpcCall {
        call_id: envelope.call_id,
        method,
        params,
        version: envelope.version,
    })
}

/// The reply object (`JSONRPCReplyObj`): `jsonrpc` in version 2.0, then `result` or `error` (both
/// in version 1.0, the absent one null), then `id` when the request had one.
#[must_use]
pub fn reply_object(
    outcome: Result<Json, &RpcError>,
    call_id: Option<&Value>,
    version: JsonRpcVersion,
) -> Json {
    let mut reply = JsonObject::new();
    if version == JsonRpcVersion::Version2 {
        reply.push("jsonrpc", Json::string("2.0"));
    }
    match outcome {
        Ok(result) => {
            reply.push("result", result);
            if version == JsonRpcVersion::Legacy {
                reply.push("error", Json::Null);
            }
        }
        Err(error) => {
            if version == JsonRpcVersion::Legacy {
                reply.push("result", Json::Null);
            }
            reply.push("error", error.to_json());
        }
    }
    if let Some(call_id) = call_id {
        reply.push("id", json_of_request_value(call_id));
    }
    Json::Object(reply)
}

/// The HTTP status of a version 1.0 error (`JSONErrorReply`): 400 for an invalid request, 404 for
/// an unknown method, 500 otherwise.
#[must_use]
pub fn legacy_error_status(code: RpcErrorCode) -> HttpStatus {
    match code {
        RpcErrorCode::InvalidRequest => HttpStatus::BadRequest,
        RpcErrorCode::MethodNotFound => HttpStatus::NotFound,
        RpcErrorCode::InvalidParams
        | RpcErrorCode::InternalError
        | RpcErrorCode::ParseError
        | RpcErrorCode::MiscError
        | RpcErrorCode::TypeError
        | RpcErrorCode::InvalidAddressOrKey
        | RpcErrorCode::InvalidParameter
        | RpcErrorCode::DatabaseError
        | RpcErrorCode::DeserializationError
        | RpcErrorCode::VerifyError
        | RpcErrorCode::VerifyRejected
        | RpcErrorCode::VerifyAlreadyInUtxoSet
        | RpcErrorCode::LimitExceeded
        | RpcErrorCode::InWarmup
        | RpcErrorCode::ClientNotConnected
        | RpcErrorCode::ClientInInitialDownload
        | RpcErrorCode::ClientNodeAlreadyAdded
        | RpcErrorCode::ClientNodeNotAdded
        | RpcErrorCode::ClientNodeNotConnected
        | RpcErrorCode::ClientNodeCapacityReached
        | RpcErrorCode::ClientInvalidIpOrSubnet
        | RpcErrorCode::ClientP2pDisabled
        | RpcErrorCode::ClientMempoolDisabled
        | RpcErrorCode::MethodDeprecated
        | RpcErrorCode::WalletError
        | RpcErrorCode::WalletInsufficientFunds
        | RpcErrorCode::WalletInvalidLabelName
        | RpcErrorCode::WalletKeypoolRanOut
        | RpcErrorCode::WalletUnlockNeeded
        | RpcErrorCode::WalletPassphraseIncorrect
        | RpcErrorCode::WalletWrongEncryptionState
        | RpcErrorCode::WalletEncryptionFailed
        | RpcErrorCode::WalletAlreadyUnlocked
        | RpcErrorCode::WalletNotFound
        | RpcErrorCode::WalletNotSpecified
        | RpcErrorCode::WalletAlreadyLoaded
        | RpcErrorCode::WalletAlreadyExists => HttpStatus::InternalServerError,
    }
}

/// A value of a request, written back (an `id` echoed).
#[must_use]
pub fn json_of_request_value(value: &Value) -> Json {
    match value {
        Value::Null => Json::Null,
        Value::Bool(flag) => Json::Bool(*flag),
        Value::Number(number) => json_of_number(number),
        Value::String(text) => Json::string(text),
        Value::Array(items) => Json::Array(items.iter().map(json_of_request_value).collect()),
        Value::Object(members) => {
            let mut object = JsonObject::new();
            for (name, member) in members {
                object.push(name, json_of_request_value(member));
            }
            Json::Object(object)
        }
    }
}

fn json_of_number(number: &serde_json::Number) -> Json {
    if let Some(unsigned) = number.as_u64() {
        return Json::unsigned(unsigned);
    }
    if let Some(signed) = number.as_i64() {
        return Json::signed(signed);
    }
    Json::real(number.as_f64().unwrap_or(0.0))
}

/// The name the node gives a JSON value's type.
#[must_use]
pub fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn passing_a_legacy_call_is_read_with_its_id_and_params() {
        let call = parse_call(&json!({"method": "getblockcount", "id": 7})).unwrap();
        assert_eq!(call.method, "getblockcount");
        assert_eq!(call.params, json!([]));
        assert_eq!(call.version, JsonRpcVersion::Legacy);
        assert!(!call.is_notification());
    }

    #[test]
    fn breaking_malformed_requests_get_the_messages() {
        let message_of = |request: Value| parse_call(&request).unwrap_err().0.message;
        assert_eq!(message_of(json!([1])), "Invalid Request object");
        assert_eq!(message_of(json!({"id": 1})), "Missing method");
        assert_eq!(message_of(json!({"method": 1})), "Method must be a string");
        assert_eq!(
            message_of(json!({"method": "x", "params": 3})),
            "Params must be an array or object"
        );
        assert_eq!(
            message_of(json!({"method": "x", "jsonrpc": "3.0"})),
            "JSON-RPC version not supported"
        );
        assert_eq!(
            message_of(json!({"method": "x", "jsonrpc": 2})),
            "jsonrpc field must be a string"
        );
        assert_eq!(
            parse_call(&json!(null)).unwrap_err().0.code,
            RpcErrorCode::InvalidRequest
        );
    }

    #[test]
    fn neutral_a_legacy_request_without_id_is_still_answered() {
        let call = parse_call(&json!({"method": "uptime"})).unwrap();
        assert!(!call.is_notification());
        let notification = parse_call(&json!({"method": "uptime", "jsonrpc": "2.0"})).unwrap();
        assert!(notification.is_notification());
    }

    #[test]
    fn inverse_a_result_and_an_error_reply_mirror_each_other() {
        let call_id = json!("a");
        let result = reply_object(
            Ok(Json::unsigned(1)),
            Some(&call_id),
            JsonRpcVersion::Legacy,
        );
        assert_eq!(
            result.to_compact_string(),
            "{\"result\":1,\"error\":null,\"id\":\"a\"}"
        );
        let error = RpcError::new(RpcErrorCode::MethodNotFound, "Method not found");
        let failure = reply_object(Err(&error), Some(&call_id), JsonRpcVersion::Legacy);
        assert_eq!(
            failure.to_compact_string(),
            "{\"result\":null,\"error\":{\"code\":-32601,\"message\":\"Method not found\"},\"id\":\"a\"}"
        );
    }

    #[test]
    fn derived_version_2_replies_carry_only_one_of_result_and_error() {
        let reply = reply_object(Ok(Json::Null), Some(&json!(1)), JsonRpcVersion::Version2);
        assert_eq!(
            reply.to_compact_string(),
            "{\"jsonrpc\":\"2.0\",\"result\":null,\"id\":1}"
        );
        assert_eq!(
            legacy_error_status(RpcErrorCode::InvalidRequest),
            HttpStatus::BadRequest
        );
        assert_eq!(
            legacy_error_status(RpcErrorCode::MethodNotFound),
            HttpStatus::NotFound
        );
        assert_eq!(
            legacy_error_status(RpcErrorCode::MiscError),
            HttpStatus::InternalServerError
        );
    }
}
