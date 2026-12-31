//! `signmessage`: a text signed with the key of one of the wallet's addresses.

use super::{ensure_unlocked, wallet_for_request};
use crate::rpc::answers::text;
use crate::rpc::json::Json;
use crate::rpc::methods::messages::{signed_text, signing_key_hash};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::wallet::script::pay_to_public_key_hash;

const SIGN_MESSAGE_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required("address", ParamType::String, "The address whose key signs."),
    ParamSpec::required("message", ParamType::String, "The text to sign."),
];

/// `signmessage`.
pub const SIGN_MESSAGE: MethodSpec = MethodSpec {
    name: "signmessage",
    category: Category::Wallet,
    params: &SIGN_MESSAGE_PARAMS,
    answers: &[text("", "The signature.")],
    summary: "Signs a text with the key of an address of the wallet.\nA wallet with a password has to be open: see walletpassphrase.",
    handler: signmessage,
};

fn signmessage(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = loaded.lock();
    ensure_unlocked(&loaded, &mut wallet)?;
    let key_hash = signing_key_hash(scope, 0)?;
    let message = scope.params.string(1)?;
    let not_available = || RpcError::new(RpcErrorCode::WalletError, "Private key not available");
    let signing_data = wallet
        .signing_data_for(&pay_to_public_key_hash(&key_hash.0))
        .map_err(|_| not_available())?
        .ok_or_else(not_available)?;
    let key = signing_data
        .private_keys
        .get(&key_hash)
        .ok_or_else(not_available)?;
    signed_text(&key_hash, key, message)
}
