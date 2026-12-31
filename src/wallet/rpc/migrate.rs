//! `migratewallet`.

use super::wallets::{attach_to, unique_wallet_name};
use super::{context_error, now_unsigned, send_what_waits_since_the_start, wallet_context};
use crate::rpc::answers::{Answer, object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::RpcError;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::wallet::context::MigrateWalletRequest;

const MIGRATE_WALLET_PARAMS: [ParamSpec; 3] = [
    ParamSpec::optional(
        "wallet_name",
        ParamType::String,
        "The wallet to turn into a new one; that of the address of the call when it is left out, and the same one when both name it.",
    ),
    ParamSpec::optional(
        "passphrase",
        ParamType::String,
        "What unlocks the wallet, when it is encrypted.",
    ),
    ParamSpec::optional(
        "load_wallet",
        ParamType::Bool,
        "Whether the new wallet is open once it is made.",
    ),
];

const MIGRATE_WALLET_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("wallet_name", "The new wallet, which has the name of the old one."),
        text(
            "watchonly_name",
            "The wallet made for what the old one only watched, when it watched something.",
        )
        .if_any(),
        text(
            "solvables_name",
            "The wallet made for the scripts that the old one knew without watching them, when there were some.",
        )
        .if_any(),
        text("backup_path", "Where the copy of the old wallet is."),
    ]],
    "",
)];

/// `migratewallet`.
pub const MIGRATE_WALLET: MethodSpec = MethodSpec {
    name: "migratewallet",
    category: Category::Wallet,
    params: &MIGRATE_WALLET_PARAMS,
    answers: MIGRATE_WALLET_ANSWERS,
    summary: "Makes a wallet of descriptors from one of the older kind, with all that it holds. The old file is copied first, in the directory of the wallets.",
    handler: migratewallet,
};

fn migratewallet(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let context = wallet_context(scope)?;
    let given_text = |index: usize| match scope.params.get(index) {
        Some(_) => scope.params.string(index).map(Some),
        None => Ok(None),
    };
    let name = unique_wallet_name(scope.wallet_endpoint, given_text(0)?)?;
    let is_loaded_after = super::wallets::optional_bool(scope, 2)?.unwrap_or(true);
    let request = MigrateWalletRequest {
        name: &name,
        passphrase: given_text(1)?,
        is_loaded_after,
        now: now_unsigned(),
    };
    let migrated = context
        .migrate_wallet(&request, &attach_to(&scope.context.chain))
        .map_err(context_error)?;
    if is_loaded_after {
        send_what_waits_since_the_start(scope);
    }
    let mut object = JsonObject::new();
    object.push("wallet_name", Json::string(&migrated.name));
    let others = [
        ("watchonly_name", &migrated.watch_only_name),
        ("solvables_name", &migrated.solvables_name),
    ];
    for (key, other_name) in others {
        if let Some(other_name) = other_name {
            object.push(key, Json::string(other_name));
        }
    }
    let backup_file = migrated.backup_file.display().to_string();
    object.push("backup_path", Json::string(&backup_file));
    Ok(Json::Object(object))
}
