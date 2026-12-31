//! Wallet management.

use std::path::Path;

use super::{
    context_error, lock_synced, now_unsigned, push_warnings, send_what_waits_since_the_start,
    wallet_context, wallet_for_request,
};
use crate::external_signer::SignerProgram;
use crate::rpc::answers::{
    Answer, NOTHING, boolean, list, number, object, object_or_false, text, time,
};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::methods::signers::{signer_program, signer_refusal};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_answers::LAST_PROCESSED_BLOCK;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::chain_view::PublishedChain;
use crate::wallet::chain_source::{PublishedWalletChain, want_blocks_since};
use crate::wallet::context::{CreateWalletRequest, WalletContext};
use crate::wallet::model::catch_up::BEYOND_PRUNED_DATA;
use crate::wallet::model::{
    CreateOptions, EncryptionAtCreation, InitialContents, LastBlock, PrivateKeyPolicy, ReusePolicy,
    Wallet, WalletFlags,
};

/// The `walletversion` clients expect.
const LATEST_LEGACY_WALLET_MIN_VERSION: u64 = 169_900;

const CREATE_WALLET_PARAMS: [ParamSpec; 8] = [
    ParamSpec::required(
        "wallet_name",
        ParamType::String,
        "What the wallet is called.",
    ),
    ParamSpec::optional(
        "disable_private_keys",
        ParamType::Bool,
        "Whether the wallet can never hold a private key: it only looks.",
    )
    .or_value("false"),
    ParamSpec::optional(
        "blank",
        ParamType::Bool,
        "Whether the wallet begins without any key.",
    )
    .or_value("false"),
    ParamSpec::optional(
        "passphrase",
        ParamType::String,
        "The password of the wallet.",
    ),
    ParamSpec::optional(
        "avoid_reuse",
        ParamType::Bool,
        "Whether the coins of addresses already paid from are set apart.",
    )
    .or_value("false"),
    ParamSpec::optional(
        "descriptors",
        ParamType::Bool,
        "No longer used: true, or nothing.",
    )
    .or_value("true"),
    ParamSpec::optional(
        "load_on_startup",
        ParamType::Bool,
        "Whether the node opens the wallet each time it starts: true for yes, false for no; without it, nothing changes.",
    ),
    ParamSpec::optional(
        "external_signer",
        ParamType::Bool,
        "Whether a device keeps the keys and signs, through -signer.",
    )
    .or_value("false"),
];

const CREATEWALLET_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("name", "The wallet."),
        list("warnings", &[text("", "")], "What to be careful of.").if_any(),
    ]],
    "",
)];

const LISTWALLETDIR_ANSWERS: &[Answer] = &[object(
    "",
    &[&[list(
        "wallets",
        &[object(
            "",
            &[&[
                text("name", "The wallet."),
                list("warnings", &[text("", "")], "What to be careful of."),
            ]],
            "",
        )],
        "The wallets.",
    )]],
    "",
)];

const GETWALLETINFO_ANSWERS: &[Answer] = &[object(
    "",
    &[
        &[
            text("walletname", "The wallet."),
            number("walletversion", "Always the same: no longer used."),
            text("format", "How the wallet is kept on the disk."),
            number(
                "txcount",
                "How many transactions the chain has up to there.",
            ),
            number("keypoolsize", "How many addresses to receive are ready."),
            number(
                "keypoolsize_hd_internal",
                "How many addresses for the change are ready.",
            ),
            time(
                "unlocked_until",
                "When it locks itself again; 0 once locked.",
            )
            .if_any(),
            boolean(
                "private_keys_enabled",
                "Whether the wallet may hold private keys.",
            ),
            boolean(
                "avoid_reuse",
                "Whether addresses already paid from are set apart.",
            ),
            object_or_false(
                "scanning",
                &[&[
                    number("duration", "For how long it has run, in microseconds."),
                    number("progress", "How far the scan is, out of 100."),
                ]],
                "How far the reading of old blocks is, or false when there is none.",
            ),
            boolean("descriptors", "Whether it is made of descriptors: always."),
            boolean("external_signer", "Whether a device signs for it."),
            boolean("blank", "Whether it was made without any key."),
            time(
                "birthtime",
                "The time of its first key: blocks before it are not read.",
            )
            .if_any(),
            list("flags", &[text("", "")], "The marks set on the wallet."),
        ],
        &LAST_PROCESSED_BLOCK,
    ],
    "",
)];

/// `createwallet`.
pub const CREATE_WALLET: MethodSpec = MethodSpec {
    name: "createwallet",
    category: Category::Wallet,
    params: &CREATE_WALLET_PARAMS,
    answers: CREATEWALLET_ANSWERS,
    summary: "Makes a wallet, and opens it.",
    handler: createwallet,
};

/// Whether the wallet asked for holds private keys, and whether it is given some at once.
fn keys_asked(scope: &CallScope<'_>) -> Result<(PrivateKeyPolicy, InitialContents), RpcError> {
    let private_keys = if scope.params.bool_or(1, false)? {
        PrivateKeyPolicy::Disabled
    } else {
        PrivateKeyPolicy::Enabled
    };
    let contents = if scope.params.bool_or(2, false)? {
        InitialContents::Blank
    } else {
        InitialContents::GeneratedKeys
    };
    Ok((private_keys, contents))
}

fn createwallet(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let context = wallet_context(scope)?;
    let (private_keys, contents) = keys_asked(scope)?;
    let creation_time = now_unsigned();
    let is_born_with_keys =
        private_keys == PrivateKeyPolicy::Enabled && contents == InitialContents::GeneratedKeys;
    let birth_time = is_born_with_keys.then_some(creation_time);
    want_blocks_since(&scope.context.chain, birth_time);
    let tip = scope.context.chain.tip().map(|entry| LastBlock {
        block_hash: entry.block_hash,
        height: i32::try_from(entry.height).unwrap_or(i32::MAX),
    });
    let create = CreateOptions {
        private_keys,
        contents,
        reuse: if scope.params.bool_or(4, false)? {
            ReusePolicy::Avoided
        } else {
            ReusePolicy::Allowed
        },
        encryption: EncryptionAtCreation::Clear,
        tip,
        creation_time,
    };
    let mut warnings = Vec::new();
    let passphrase = match scope.params.get(3) {
        Some(_) => Some(scope.params.string(3)?),
        None => None,
    };
    if passphrase == Some("") {
        warnings.push("Empty string given as passphrase, wallet will not be encrypted.".to_owned());
    }
    if !scope.params.bool_or(5, true)? {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            "descriptors argument must be set to \"true\"; it is no longer possible to create a legacy wallet.",
        ));
    }
    let has_a_device = scope.params.bool_or(7, false)?;
    let name = scope.params.string(0)?;
    let load_on_startup = optional_bool(scope, 6)?;
    let request = CreateWalletRequest {
        name,
        create: &create,
        passphrase,
        load_on_startup,
    };
    let created = if has_a_device {
        create_signer_wallet(scope, context, &request)?
    } else {
        context.create_wallet(&request).map_err(context_error)?
    };
    warnings.extend(created);
    Ok(name_and_warnings(name, &warnings))
}

/// The wallet of `request`, whose keys are in the only device connected.
fn create_signer_wallet(
    scope: &CallScope<'_>,
    context: &WalletContext,
    request: &CreateWalletRequest<'_>,
) -> Result<Vec<String>, RpcError> {
    if !request.name.is_empty() && request.create.private_keys != PrivateKeyPolicy::Disabled {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            "Private keys must be disabled when using an external signer",
        ));
    }
    let has_a_passphrase = request.passphrase.is_some_and(|text| !text.is_empty());
    let is_refused_anyway =
        request.name.is_empty() || has_a_passphrase || context.wallet_path(request.name).exists();
    if is_refused_anyway {
        // The device is not asked for nothing: the refusal is that of any other wallet.
        return context.create_wallet(request).map_err(context_error);
    }
    let given = signer_program(scope)
        .and_then(SignerProgram::only_signer)
        .and_then(|signer| signer.descriptors())
        .map_err(|error| signer_refusal(&error))?;
    context
        .create_signer_wallet(request, &given)
        .map_err(context_error)
}

pub(super) fn optional_bool(
    scope: &CallScope<'_>,
    position: usize,
) -> Result<Option<bool>, RpcError> {
    match scope.params.get(position) {
        Some(_) => Ok(Some(scope.params.bool_or(position, false)?)),
        None => Ok(None),
    }
}

pub(super) fn name_and_warnings(name: &str, warnings: &[String]) -> Json {
    let mut object = JsonObject::new();
    object.push("name", Json::string(name));
    push_warnings(&mut object, warnings);
    Json::Object(object)
}

const LOAD_WALLET_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required(
        "filename",
        ParamType::String,
        "The wallet: its name in the directory of the wallets, or a whole path.",
    ),
    ParamSpec::optional(
        "load_on_startup",
        ParamType::Bool,
        "Whether the node opens the wallet each time it starts: true for yes, false for no; without it, nothing changes.",
    ),
];

/// `loadwallet`.
pub const LOAD_WALLET: MethodSpec = MethodSpec {
    name: "loadwallet",
    category: Category::Wallet,
    params: &LOAD_WALLET_PARAMS,
    answers: CREATEWALLET_ANSWERS,
    summary: "Opens a wallet.",
    handler: loadwallet,
};

fn loadwallet(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let context = wallet_context(scope)?;
    let name = scope.params.string(0)?;
    let load_on_startup = optional_bool(scope, 1)?;
    let warnings = context
        .load_wallet(name, load_on_startup, &attach_to(&scope.context.chain))
        .map_err(context_error)?;
    send_what_waits_since_the_start(scope);
    Ok(name_and_warnings(name, &warnings))
}

/// What ties a wallet just read from its file to `chain`: it refuses one that needs blocks the
/// node pruned.
pub(super) fn attach_to(chain: &PublishedChain) -> impl Fn(&mut Wallet) -> Result<(), String> {
    let chain = chain.clone();
    move |wallet: &mut Wallet| -> Result<(), String> {
        want_blocks_since(&chain, wallet.birth_time());
        wallet.attach_to_chain(&|block_hash| {
            chain
                .entry_of(block_hash)
                .filter(|entry| entry.place == crate::services::chain_view::ChainPlace::Active)
                .map(|entry| i32::try_from(entry.height).unwrap_or(i32::MAX))
        });
        match wallet.first_block_missing(&PublishedWalletChain::read_at_loading(&chain)) {
            Some(_) => Err(why_blocks_are_missing(&chain)),
            None => Ok(()),
        }
    }
}

/// Why the node lacks blocks that a wallet has to read: it deleted them, or it started from a snapshot, and downloads those before it in the background.
fn why_blocks_are_missing(chain: &PublishedChain) -> String {
    let is_history_to_come = chain
        .chainstates()
        .is_some_and(|chainstates| chainstates.historical().is_some());
    if !is_history_to_come {
        return BEYOND_PRUNED_DATA.to_owned();
    }
    let first_height = first_height_held_to_the_tip(chain);
    format!(
        "Error loading wallet. Wallet requires blocks to be downloaded, and software does not currently support loading wallets while blocks are being downloaded out of order when using assumeutxo snapshots. Wallet should be able to load successfully after node sync reaches height {first_height}"
    )
}

/// The lowest block from which the node has all those up to its tip, which is counted whether it has it or not.
fn first_height_held_to_the_tip(chain: &PublishedChain) -> u32 {
    let mut first_height = chain.tip().map_or(0, |tip| tip.height);
    while let Some(below) = first_height.checked_sub(1) {
        let is_held = chain
            .active_at(below)
            .is_some_and(|entry| chain.holds_block(&entry));
        if !is_held {
            break;
        }
        first_height = below;
    }
    first_height
}

const UNLOAD_WALLET_PARAMS: [ParamSpec; 2] = [
    ParamSpec::optional("wallet_name", ParamType::String, "The wallet to close.")
        .or_else_told("the wallet that the address of the call names"),
    ParamSpec::optional(
        "load_on_startup",
        ParamType::Bool,
        "Whether the node opens the wallet each time it starts: true for yes, false for no; without it, nothing changes.",
    ),
];

/// `unloadwallet`.
pub const UNLOAD_WALLET: MethodSpec = MethodSpec {
    name: "unloadwallet",
    category: Category::Wallet,
    params: &UNLOAD_WALLET_PARAMS,
    answers: &[object(
        "",
        &[&[list("warnings", &[text("", "")], "What to be careful of.").if_any()]],
        "",
    )],
    summary: "Closes a wallet: the one that the address of the call names, or that wallet_name does.",
    handler: unloadwallet,
};

fn unloadwallet(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let context = wallet_context(scope)?;
    let given = match scope.params.get(0) {
        Some(_) => Some(scope.params.string(0)?),
        None => None,
    };
    let name = unique_wallet_name(scope.wallet_endpoint, given)?;
    let load_on_startup = optional_bool(scope, 1)?;
    let warnings = context
        .unload_wallet(&name, load_on_startup)
        .map_err(context_error)?;
    let mut object = JsonObject::new();
    push_warnings(&mut object, &warnings);
    Ok(Json::Object(object))
}

pub(super) fn unique_wallet_name(
    endpoint: Option<&str>,
    given: Option<&str>,
) -> Result<String, RpcError> {
    match (endpoint, given) {
        (Some(endpoint), Some(given)) if endpoint != given => Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "The RPC endpoint wallet and the wallet name parameter specify different wallets",
        )),
        (Some(endpoint), _) => Ok(endpoint.to_owned()),
        (None, Some(given)) => Ok(given.to_owned()),
        (None, None) => Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Either the RPC endpoint wallet or the wallet name parameter must be provided",
        )),
    }
}

/// `listwallets`.
pub const LIST_WALLETS: MethodSpec = MethodSpec {
    name: "listwallets",
    category: Category::Wallet,
    params: &[],
    answers: &[list("", &[text("", "")], "")],
    summary: "Lists the wallets that are open.",
    handler: listwallets,
};

fn listwallets(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let context = wallet_context(scope)?;
    let names = context
        .wallets()
        .iter()
        .map(|loaded| Json::string(loaded.name()))
        .collect();
    Ok(Json::Array(names))
}

/// `listwalletdir`.
pub const LIST_WALLET_DIRECTORY: MethodSpec = MethodSpec {
    name: "listwalletdir",
    category: Category::Wallet,
    params: &[],
    answers: LISTWALLETDIR_ANSWERS,
    summary: "Lists the wallets of the directory.",
    handler: listwalletdir,
};

fn listwalletdir(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let context = wallet_context(scope)?;
    let mut wallets = Vec::new();
    for listed in context.list_wallet_directory() {
        let warnings = listed.warning.map(Json::String);
        let mut wallet = JsonObject::new();
        wallet.push("name", Json::string(&listed.name));
        wallet.push("warnings", Json::Array(warnings.into_iter().collect()));
        wallets.push(Json::Object(wallet));
    }
    let mut object = JsonObject::new();
    object.push("wallets", Json::Array(wallets));
    Ok(Json::Object(object))
}

/// `getwalletinfo`.
pub const GET_WALLET_INFO: MethodSpec = MethodSpec {
    name: "getwalletinfo",
    category: Category::Wallet,
    params: &[],
    answers: GETWALLETINFO_ANSWERS,
    summary: "Tells what the wallet is, and how many keys and transactions it has.",
    handler: getwalletinfo,
};

fn getwalletinfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    // A wallet that cannot read a block it missed still says which one is its last.
    let mut wallet = lock_synced(scope, &loaded).unwrap_or_else(|_unreadable| loaded.lock());
    loaded.relock_if_expired(&mut wallet, crate::clock::since_1970());
    let (external, internal) = wallet.keypool_sizes();
    let flags = wallet.flags();
    let mut object = JsonObject::new();
    object.push("walletname", Json::string(wallet.name()));
    object.push(
        "walletversion",
        Json::unsigned(LATEST_LEGACY_WALLET_MIN_VERSION),
    );
    object.push("format", Json::string(wallet.format_name()));
    object.push(
        "txcount",
        Json::unsigned(u64::try_from(wallet.transactions().len()).unwrap_or(u64::MAX)),
    );
    object.push("keypoolsize", Json::unsigned(u64::from(external)));
    object.push(
        "keypoolsize_hd_internal",
        Json::unsigned(u64::from(internal)),
    );
    if wallet.is_encrypted() {
        object.push("unlocked_until", Json::signed(wallet.relock_time()));
    }
    object.push(
        "private_keys_enabled",
        Json::Bool(!flags.has(WalletFlags::DISABLE_PRIVATE_KEYS)),
    );
    object.push(
        "avoid_reuse",
        Json::Bool(flags.has(WalletFlags::AVOID_REUSE)),
    );
    object.push("scanning", scanning_of(&loaded));
    object.push(
        "descriptors",
        Json::Bool(flags.has(WalletFlags::DESCRIPTORS)),
    );
    object.push(
        "external_signer",
        Json::Bool(flags.has(WalletFlags::EXTERNAL_SIGNER)),
    );
    object.push("blank", Json::Bool(flags.has(WalletFlags::BLANK_WALLET)));
    if let Some(birth_time) = wallet.birth_time() {
        object.push("birthtime", Json::unsigned(birth_time));
    }
    object.push("flags", flag_names(flags));
    append_last_processed_block(&mut object, &wallet);
    Ok(Json::Object(object))
}

/// The rescan under way, or `false`.
fn scanning_of(loaded: &crate::wallet::context::LoadedWallet) -> Json {
    let Some(progress) = loaded.rescan().progress() else {
        return Json::Bool(false);
    };
    let mut scanning = JsonObject::new();
    scanning.push("duration", Json::unsigned(progress.elapsed.as_secs()));
    scanning.push("progress", Json::real(progress.fraction));
    Json::Object(scanning)
}

/// The flags set, each known one by the name, others as `unknown_flag_<bit>`.
fn flag_names(flags: WalletFlags) -> Json {
    let mut names = Vec::new();
    for bit in 0..64_u32 {
        let flag = 1_u64 << bit;
        if !flags.has(flag) {
            continue;
        }
        let known = WalletFlags::NAMES
            .iter()
            .find(|(known_flag, _)| *known_flag == flag);
        match known {
            Some((_, name)) => names.push(Json::string(name)),
            None => names.push(Json::string(&format!("unknown_flag_{bit}"))),
        }
    }
    Json::Array(names)
}

/// Adds the hash and height of the last block the wallet has read.
pub fn append_last_processed_block(object: &mut JsonObject, wallet: &Wallet) {
    let mut last = JsonObject::new();
    if let Some(block) = wallet.last_block() {
        last.push(
            "hash",
            Json::string(&block.block_hash.as_hash().to_display_hex()),
        );
        last.push("height", Json::signed(i64::from(block.height)));
    } else {
        last.push("hash", Json::string(&"0".repeat(64)));
        last.push("height", Json::signed(-1));
    }
    object.push("lastprocessedblock", Json::Object(last));
}

const BACKUP_WALLET_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "destination",
    ParamType::String,
    "A directory, or the whole path of the file.",
)];

/// `backupwallet`.
pub const BACKUP_WALLET: MethodSpec = MethodSpec {
    name: "backupwallet",
    category: Category::Wallet,
    params: &BACKUP_WALLET_PARAMS,
    answers: &[NOTHING],
    summary: "Copies the wallet to a file, without closing it.",
    handler: backupwallet,
};

fn backupwallet(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    // The backup opens its destination as a file: a directory fails.
    let destination = Path::new(scope.params.string(0)?);
    // A wallet that cannot be brought to the last block is copied as it is: its keys are what matters most.
    let mut wallet = lock_synced(scope, &loaded).unwrap_or_else(|_behind| loaded.lock());
    wallet
        .back_up_at_the_last_block(destination)
        .map_err(|_| RpcError::new(RpcErrorCode::WalletError, "Error: Wallet backup failed!"))?;
    Ok(Json::Null)
}

#[cfg(test)]
mod tests {
    use super::unique_wallet_name;
    use crate::rpc::protocol::RpcErrorCode;

    /// The wallet that the address of a call names and the one that it is given, as nodes check them: one name, or the same one twice. Where
    /// these cases come from is in the `NOTICE` file at the root.
    #[test]
    fn breaking_a_call_names_one_wallet_and_one_only() {
        let named = [
            (Some("foo"), None),
            (Some("foo"), Some("foo")),
            (None, Some("foo")),
        ];
        for (endpoint, given) in named {
            assert_eq!(unique_wallet_name(endpoint, given).unwrap(), "foo");
        }

        let different =
            "The RPC endpoint wallet and the wallet name parameter specify different wallets";
        let missing =
            "Either the RPC endpoint wallet or the wallet name parameter must be provided";
        let refused = [
            (None, None, missing),
            (Some("foo"), Some("bar"), different),
            (Some("foo"), Some("foobar"), different),
            (Some("foobar"), Some("foo"), different),
        ];
        for (endpoint, given, message) in refused {
            let error = unique_wallet_name(endpoint, given).unwrap_err();
            assert_eq!(error.code, RpcErrorCode::InvalidParameter);
            assert_eq!(error.message, message);
        }
    }
}
