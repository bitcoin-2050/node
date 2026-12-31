//! `restorewallet`.

use std::path::Path;

use super::wallets::{attach_to, name_and_warnings, optional_bool};
use super::{context_error, send_what_waits_since_the_start, wallet_context};
use crate::rpc::answers::{Answer, list, object, text};
use crate::rpc::json::Json;
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::RpcError;
use crate::rpc::table::{CallScope, Category, MethodSpec};

const RESTORE_WALLET_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required(
        "wallet_name",
        ParamType::String,
        "What the wallet will be called here.",
    ),
    ParamSpec::required(
        "backup_file",
        ParamType::String,
        "The file that backupwallet wrote.",
    ),
    ParamSpec::optional(
        "load_on_startup",
        ParamType::Bool,
        "Whether the node opens the wallet each time it starts: true for yes, false for no; without it, nothing changes.",
    ),
];

const RESTOREWALLET_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("name", "The wallet."),
        list("warnings", &[text("", "")], "What to be careful of.").if_any(),
    ]],
    "",
)];

/// `restorewallet`.
pub const RESTORE_WALLET: MethodSpec = MethodSpec {
    name: "restorewallet",
    category: Category::Wallet,
    params: &RESTORE_WALLET_PARAMS,
    answers: RESTOREWALLET_ANSWERS,
    summary: "Opens a wallet from its backup.",
    handler: restorewallet,
};

fn restorewallet(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let context = wallet_context(scope)?;
    let name = scope.params.string(0)?;
    let backup_file = Path::new(scope.params.string(1)?);
    let load_on_startup = optional_bool(scope, 2)?;
    let attach = attach_to(&scope.context.chain);
    let warnings = context
        .restore_wallet(name, backup_file, load_on_startup, &attach)
        .map_err(context_error)?;
    // As a wallet that is loaded: the copy may be older than an address that a waiting payment pays.
    send_what_waits_since_the_start(scope);
    Ok(name_and_warnings(name, &warnings))
}
