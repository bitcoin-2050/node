//! A text signed with a private key, and the check of one: `signmessagewithprivkey`,
//! `verifymessage`. `signmessage`, of the wallet, is with the wallet's methods.

use crate::rpc::addresses::decode_destination;
use crate::rpc::answers::{boolean, text};
use crate::rpc::auth::decode_base64;
use crate::rpc::json::{Json, base64_string};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::signed_message::{Verdict, key_hash_of, signature_for, verify};
use crate::wallet::keys::{KeyId, PrivateKey};

const SIGN_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required("privkey", ParamType::String, "The private key that signs."),
    ParamSpec::required("message", ParamType::String, "The text to sign."),
];
const VERIFY_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required(
        "address",
        ParamType::String,
        "The address whose key signed.",
    ),
    ParamSpec::required(
        "signature",
        ParamType::String,
        "What signmessage gave, in base 64.",
    ),
    ParamSpec::required("message", ParamType::String, "The text that was signed."),
];
/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "signmessagewithprivkey",
        category: Category::Util,
        params: &SIGN_PARAMS,
        answers: &[text("", "The signature.")],
        summary: "Signs a text with a private key.",
        handler: signmessagewithprivkey,
    },
    MethodSpec {
        name: "verifymessage",
        category: Category::Util,
        params: &VERIFY_PARAMS,
        answers: &[boolean("", "Whether the signature is that of the address.")],
        summary: "Tells whether a text was signed by the key of an address.",
        handler: verifymessage,
    },
];

fn signmessagewithprivkey(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let key_text = scope.params.string(0)?;
    let message = scope.params.string(1)?;
    let key = PrivateKey::from_wif(key_text, scope.context.chain_name())
        .ok_or_else(|| RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Invalid private key"))?;
    signed_text(&key.public_key().key_id(), &key, message)
}

/// The answer of a command that signs `text` with `key`, the key whose hash is `key_hash`.
///
/// # Errors
///
/// "Sign failed": the signature made is a wrong one.
pub(crate) fn signed_text(
    key_hash: &KeyId,
    key: &PrivateKey,
    text: &str,
) -> Result<Json, RpcError> {
    let signature = signature_for(key_hash, key, text)
        .ok_or_else(|| RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Sign failed"))?;
    Ok(Json::String(base64_string(&signature)))
}

fn verifymessage(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let key_hash = signing_key_hash(scope, 0)?;
    let signature = decode_base64(scope.params.string(1)?)
        .ok_or_else(|| RpcError::new(RpcErrorCode::TypeError, "Malformed base64 encoding"))?;
    let verdict = verify(&key_hash, &signature, scope.params.string(2)?);
    Ok(Json::Bool(verdict == Verdict::Signed))
}

/// The key hash of the address at `position`, whose key signs texts.
///
/// # Errors
///
/// "Invalid address", or "Address does not refer to key".
pub(crate) fn signing_key_hash(scope: &CallScope<'_>, position: usize) -> Result<KeyId, RpcError> {
    let address = decode_destination(scope.params.string(position)?, scope.context.chain_name())
        .map_err(|_| RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Invalid address"))?;
    key_hash_of(&address)
        .ok_or_else(|| RpcError::new(RpcErrorCode::TypeError, "Address does not refer to key"))
}
