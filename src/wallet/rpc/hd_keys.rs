//! The extended keys of a wallet: `gethdkeys`, `addhdkey`, `derivehdkey`, `createwalletdescriptor`;
//! and `setwalletflag`.

use std::collections::BTreeSet;

use super::{ensure_unlocked, lock_synced, now_unsigned, option_members, wallet_for_request};
use crate::rpc::answers::{Answer, boolean, list, object, text};
use crate::rpc::call_options::CallOptions;
use crate::rpc::json::{Json, JsonObject, hex_string};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::raw_transaction::invalid_parameter;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::wallet::descriptor::{ChecksumRequirement, OutputType, SigningKeys, parse};
use crate::wallet::keys::PrivateKey;
use crate::wallet::keys::extended::{ExtendedPrivateKey, ExtendedPublicKey};
use crate::wallet::keys::path::{HardenedMarker, KeyPath, parse_key_path};
use crate::wallet::model::addresses::DescriptorImport;
use crate::wallet::model::hd_keys::HdKeyFilter;
use crate::wallet::model::{Wallet, WalletError, WalletFlags};

const GET_HD_KEYS_OPTIONS: [ParamSpec; 2] = [
    ParamSpec::optional(
        "active_only",
        ParamType::Bool,
        "Show the keys of the active descriptors only.",
    )
    .or_value("false"),
    option_members::SHOW_PRIVATE,
];
const CREATE_DESCRIPTOR_OPTIONS: [ParamSpec; 2] = [
    ParamSpec::optional(
        "internal",
        ParamType::Bool,
        "Make one descriptor only: for the change if true, to receive if false.",
    )
    .or_else_told("one of each"),
    option_members::HD_KEY.or_else_told("the key of the active descriptors"),
];
const GET_HD_KEYS_PARAMS: [ParamSpec; 1] = [ParamSpec::optional(
    "options",
    ParamType::Options(&GET_HD_KEYS_OPTIONS),
    "\"active_only\": leave out the keys that no active descriptor uses; \"private\": show the private keys",
)];
const ADD_HD_KEY_PARAMS: [ParamSpec; 1] = [ParamSpec::optional(
    "hdkey",
    ParamType::String,
    "The private key to add, in its extended form (BIP32); without it, one is made at random.",
)
.or_else_told("a new one, at random")];
const DERIVE_HD_KEY_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required(
        "path",
        ParamType::String,
        "The path from the key, with a hardened step at least.",
    ),
    ParamSpec::optional(
        "options",
        ParamType::Options(&[
            option_members::SHOW_PRIVATE,
            option_members::HD_KEY
                .or_else_told("the key of an unused(KEY) descriptor, or of the active ones"),
        ]),
        "\"private\": show the private key; \"hdkey\": the HD key that the wallet knows the private key of, listed using 'gethdkeys', to derive from",
    ),
];
const CREATE_DESCRIPTOR_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required(
        "type",
        ParamType::String,
        "The kind of address that it gives: \"legacy\", \"p2sh-segwit\", \"bech32\" or \"bech32m\".",
    ),
    ParamSpec::optional(
        "options",
        ParamType::Options(&CREATE_DESCRIPTOR_OPTIONS),
        "\"internal\": true for the change alone, false to receive alone; \"hdkey\": the key to make it from, among those of gethdkeys",
    ),
];
const SET_FLAG_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required(
        "flag",
        ParamType::String,
        "The setting to change: avoid_reuse is the only one.",
    ),
    ParamSpec::optional("value", ParamType::Bool, "The new state.").or_value("true"),
];

const GETHDKEYS_ANSWERS: &[Answer] = &[list(
    "",
    &[object(
        "",
        &[&[
            text("xpub", "The public key that others come from."),
            boolean("has_private", "Whether the wallet has its private key."),
            text("xprv", "The extended private key, when asked for.").if_any(),
            list(
                "descriptors",
                &[object(
                    "",
                    &[&[
                        text("desc", "A descriptor of the script."),
                        boolean("active", "Whether new addresses are made from it."),
                    ]],
                    "",
                )],
                "The descriptors, in the order of their texts.",
            ),
        ]],
        "",
    )],
    "",
)];

const DERIVEHDKEY_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text(
            "origin",
            "The fingerprint and the path, as descriptors write them.",
        ),
        text("xpub", "The public key that others come from."),
        text("xprv", "The extended private key, when asked for.").if_any(),
    ]],
    "",
)];

const SETWALLETFLAG_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("flag_name", "The flag changed."),
        boolean("flag_state", "What it is now."),
        text("warnings", "What to be careful of.").if_any(),
    ]],
    "",
)];

/// `gethdkeys`.
pub const GET_HD_KEYS: MethodSpec = MethodSpec {
    name: "gethdkeys",
    category: Category::Wallet,
    params: &GET_HD_KEYS_PARAMS,
    answers: GETHDKEYS_ANSWERS,
    summary: "Lists the keys that the others come from (BIP32), and the descriptors that use each.",
    handler: gethdkeys,
};
/// `addhdkey`.
pub const ADD_HD_KEY: MethodSpec = MethodSpec {
    name: "addhdkey",
    category: Category::Wallet,
    params: &ADD_HD_KEY_PARAMS,
    answers: &[object(
        "",
        &[&[text("xpub", "The public key that others come from.")]],
        "",
    )],
    summary: "Adds a key to the wallet, for createwalletdescriptor to use.",
    handler: addhdkey,
};
/// `derivehdkey`.
pub const DERIVE_HD_KEY: MethodSpec = MethodSpec {
    name: "derivehdkey",
    category: Category::Wallet,
    params: &DERIVE_HD_KEY_PARAMS,
    answers: DERIVEHDKEY_ANSWERS,
    summary: "Derives a key from one of the wallet, along a path.\nIt takes the private key of the wallet.\nA wallet with a password has to be open: see walletpassphrase.",
    handler: derivehdkey,
};
/// `createwalletdescriptor`.
pub const CREATE_WALLET_DESCRIPTOR: MethodSpec = MethodSpec {
    name: "createwalletdescriptor",
    category: Category::Wallet,
    params: &CREATE_DESCRIPTOR_PARAMS,
    answers: &[object(
        "",
        &[&[list(
            "descs",
            &[text("", "")],
            "The public descriptors added.",
        )]],
        "",
    )],
    summary: "Makes the descriptor of a kind of address that the wallet does not have yet.\nA wallet with a password has to be open: see walletpassphrase.",
    handler: createwalletdescriptor,
};
/// `setwalletflag`.
pub const SET_WALLET_FLAG: MethodSpec = MethodSpec {
    name: "setwalletflag",
    category: Category::Wallet,
    params: &SET_FLAG_PARAMS,
    answers: SETWALLETFLAG_ANSWERS,
    summary: "Changes a setting of the wallet.",
    handler: setwalletflag,
};

fn wallet_error(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::WalletError, message)
}

fn invalid_key(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidAddressOrKey, message)
}

fn not_changed(error: &WalletError) -> RpcError {
    wallet_error(&format!("Error: the wallet could not be changed: {error}"))
}

fn gethdkeys(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = lock_synced(scope, &loaded)?;
    let options = CallOptions::from_param(scope, 0)?;
    let filter = if options.bool("active_only")?.unwrap_or(false) {
        HdKeyFilter::Active
    } else {
        HdKeyFilter::All
    };
    let shows_private = options.bool("private")?.unwrap_or(false);
    if shows_private {
        ensure_unlocked(&loaded, &mut wallet)?;
    }
    let signing_keys = wallet.all_signing_keys().ok();
    let mut listed = Vec::new();
    for key_use in wallet.hd_keys(filter) {
        let mut entry = JsonObject::new();
        entry.push("xpub", Json::String(key_use.key.encode(wallet.chain())));
        let mut descriptors = BTreeSet::new();
        let mut has_private = false;
        for descriptor_id in &key_use.descriptors {
            let Some(manager) = wallet.managers().get(descriptor_id) else {
                continue;
            };
            let text = manager
                .descriptor_string(signing_keys.as_ref())
                .ok_or_else(|| wallet_error("Can't get descriptor string."))?;
            descriptors.insert((text, wallet.active_role(descriptor_id).is_some()));
            has_private |= manager.has_private_key_of(&key_use.key.public_key.key_id());
        }
        entry.push("has_private", Json::Bool(has_private));
        if shows_private && has_private {
            let private_key = wallet
                .private_hd_key(&key_use.key)
                .map_err(|error| not_changed(&error))?;
            if let Some(private_key) = private_key {
                entry.push("xprv", Json::Secret(private_key.encode(wallet.chain())));
            }
        }
        entry.push("descriptors", descriptors_json(descriptors));
        listed.push(Json::Object(entry));
    }
    Ok(Json::Array(listed))
}

fn descriptors_json(descriptors: BTreeSet<(String, bool)>) -> Json {
    let mut listed = Vec::with_capacity(descriptors.len());
    for (text, is_active) in descriptors {
        let mut entry = JsonObject::new();
        entry.push("desc", Json::String(text));
        entry.push("active", Json::Bool(is_active));
        listed.push(Json::Object(entry));
    }
    Json::Array(listed)
}

fn addhdkey(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = lock_synced(scope, &loaded)?;
    if wallet.flags().has(WalletFlags::DISABLE_PRIVATE_KEYS) {
        return Err(wallet_error(
            "addhdkey is not available for wallets without private keys",
        ));
    }
    ensure_unlocked(&loaded, &mut wallet)?;
    let chain = wallet.chain();
    let key = match scope.params.get(0) {
        None => new_hd_key()?,
        Some(_) => given_private_key(scope.params.string(0)?, &wallet)?,
    };
    let text = format!("unused({})", key.to_public().encode(chain));
    let parsed = parse(&text, chain, ChecksumRequirement::Optional)
        .map_err(|error| wallet_error(&error.message))?;
    let descriptor = parsed
        .descriptors
        .into_iter()
        .next()
        .ok_or_else(|| wallet_error("the key makes no descriptor"))?;
    if wallet.has_descriptor(&descriptor) {
        return Err(wallet_error("HD key already exists"));
    }
    let import = DescriptorImport {
        descriptor,
        keys: SigningKeys::of_one(key.private_key.clone()),
        range: (0, 0, 0),
        creation_time: now_unsigned(),
        label: String::new(),
        is_internal: false,
    };
    wallet
        .import_descriptor(&import)
        .map_err(|message| wallet_error(&message))?;
    let mut answer = JsonObject::new();
    answer.push("xpub", Json::String(key.to_public().encode(chain)));
    Ok(Json::Object(answer))
}

/// A master key made of the system's randomness.
fn new_hd_key() -> Result<ExtendedPrivateKey, RpcError> {
    let seed_key =
        PrivateKey::random().map_err(|_| wallet_error("Error: the system gives no randomness"))?;
    ExtendedPrivateKey::from_seed(seed_key.secret_bytes().as_ref())
        .map_err(|_| wallet_error("Error: the random key does not derive"))
}

fn given_private_key(text: &str, wallet: &Wallet) -> Result<ExtendedPrivateKey, RpcError> {
    let chain = wallet.chain();
    ExtendedPrivateKey::decode(text, chain).ok_or_else(|| {
        invalid_key(if ExtendedPublicKey::decode(text, chain).is_some() {
            "Extended public key (xpub) provided, but extended private key (xprv) is required"
        } else {
            "Could not parse HD key"
        })
    })
}

/// The extended key named by the option `hdkey`, none when it is absent.
fn named_key(
    options: &CallOptions,
    wallet: &Wallet,
) -> Result<Option<ExtendedPublicKey>, RpcError> {
    let Some(text) = options.text("hdkey")? else {
        return Ok(None);
    };
    let key = ExtendedPublicKey::decode(text, wallet.chain());
    key.map(Some)
        .ok_or_else(|| invalid_key("Unable to parse HD key. Please provide a valid xpub"))
}

/// The private side of `key`.
fn private_side_of(
    wallet: &Wallet,
    key: &ExtendedPublicKey,
) -> Result<ExtendedPrivateKey, RpcError> {
    let private_key = wallet
        .private_hd_key(key)
        .map_err(|error| not_changed(&error))?;
    private_key.ok_or_else(|| {
        let text = key.encode(wallet.chain());
        invalid_key(&format!("Private key for {text} is not known"))
    })
}

fn derivehdkey(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = lock_synced(scope, &loaded)?;
    if wallet.flags().has(WalletFlags::DISABLE_PRIVATE_KEYS) {
        return Err(wallet_error(
            "derivehdkey is not available for watch-only wallets",
        ));
    }
    let path = parse_key_path(scope.params.string(0)?)
        .ok_or_else(|| invalid_parameter("Invalid BIP32 keypath"))?;
    let options = CallOptions::from_param(scope, 1)?;
    let shows_private = options.bool("private")?.unwrap_or(false);
    if !path.steps().iter().any(|step| step.is_hardened()) {
        return Err(invalid_parameter(
            "Derivation path requires at least one hardened step",
        ));
    }
    ensure_unlocked(&loaded, &mut wallet)?;
    let key = match named_key(&options, &wallet)? {
        Some(named) => named_among_usable(&wallet, named)?,
        None => only_usable_key(&wallet)?,
    };
    let private_key = private_side_of(&wallet, &key)?;
    let child = private_key
        .derive_path(path.steps())
        .map_err(|_| invalid_parameter("Unable to derive HD key at the requested path"))?;
    let mut answer = JsonObject::new();
    answer.push("origin", Json::String(origin_text(&key, &path)));
    answer.push(
        "xpub",
        Json::String(child.to_public().encode(wallet.chain())),
    );
    if shows_private {
        answer.push("xprv", Json::Secret(child.encode(wallet.chain())));
    }
    Ok(Json::Object(answer))
}

/// Where a key derived from `key` by `path` comes from, as a descriptor writes it.
fn origin_text(key: &ExtendedPublicKey, path: &KeyPath) -> String {
    format!(
        "[{}{}]",
        hex_string(&key.fingerprint()),
        path.to_suffix(HardenedMarker::Letter)
    )
}

/// `named`, when a descriptor in use, or one that keeps it for later, has it.
fn named_among_usable(
    wallet: &Wallet,
    named: ExtendedPublicKey,
) -> Result<ExtendedPublicKey, RpcError> {
    let is_usable = [HdKeyFilter::Unused, HdKeyFilter::Active]
        .into_iter()
        .flat_map(|filter| wallet.hd_keys(filter))
        .any(|key_use| key_use.key == named);
    if !is_usable {
        return Err(invalid_key(
            "HD key is not used by an active or unused(KEY) descriptor",
        ));
    }
    Ok(named)
}

/// The key to derive from when the call names none: the one kept for later, or else the one in use.
fn only_usable_key(wallet: &Wallet) -> Result<ExtendedPublicKey, RpcError> {
    let kept = wallet.hd_keys(HdKeyFilter::Unused);
    if let [first, rest @ ..] = kept.as_slice() {
        if !rest.is_empty() {
            return Err(invalid_key(
                "Unable to determine which HD key to use. Please specify with 'hdkey'",
            ));
        }
        return Ok(first.key.clone());
    }
    match wallet.hd_keys(HdKeyFilter::Active).as_slice() {
        [] => Err(invalid_key("No active or unused(KEY) descriptor found")),
        [only] => Ok(only.key.clone()),
        _ => Err(invalid_key(
            "Unable to determine which HD key to use from active descriptors. Please specify with 'hdkey'",
        )),
    }
}

fn createwalletdescriptor(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let name = scope.params.string(0)?;
    let output_type = OutputType::from_name(name)
        .ok_or_else(|| invalid_key(&format!("Unknown address type '{name}'")))?;
    let options = CallOptions::from_param(scope, 1)?;
    let roles = match options.get("internal") {
        None => vec![false, true],
        Some(_) => options.bool("internal")?.into_iter().collect(),
    };
    let mut wallet = lock_synced(scope, &loaded)?;
    ensure_unlocked(&loaded, &mut wallet)?;
    let key = match named_key(&options, &wallet)? {
        Some(named) => named,
        None => match wallet.hd_keys(HdKeyFilter::Active).as_slice() {
            [only] => only.key.clone(),
            _ => {
                return Err(invalid_key(
                    "Unable to determine which HD key to use from active descriptors. Please specify with 'hdkey'",
                ));
            }
        },
    };
    let master = private_side_of(&wallet, &key)?;
    let mut added = Vec::new();
    for is_internal in roles {
        let descriptor_id = wallet
            .add_generated_descriptor(&master, output_type, is_internal, now_unsigned())
            .map_err(|error| not_changed(&error))?;
        let manager = descriptor_id.and_then(|added_id| wallet.managers().get(&added_id));
        let signing_keys = wallet.all_signing_keys().ok();
        let text = manager.and_then(|manager| manager.descriptor_string(signing_keys.as_ref()));
        added.extend(text.map(Json::String));
    }
    if added.is_empty() {
        return Err(wallet_error("Descriptor already exists"));
    }
    let mut answer = JsonObject::new();
    answer.push("descs", Json::Array(added));
    Ok(Json::Object(answer))
}

fn setwalletflag(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    const REUSE_CAVEAT: &str = "You need to rescan the blockchain in order to correctly mark used destinations in the past. Until this is done, some destinations may be considered unused, even if the opposite is the case.";
    let loaded = wallet_for_request(scope)?;
    let mut wallet = lock_synced(scope, &loaded)?;
    let name = scope.params.string(0)?;
    let is_set = scope.params.bool_or(1, true)?;
    let Some((flag, _)) = WalletFlags::NAMES.iter().find(|(_, known)| *known == name) else {
        return Err(invalid_parameter(&format!("Unknown wallet flag: {name}")));
    };
    if *flag != WalletFlags::AVOID_REUSE {
        return Err(invalid_parameter(&format!(
            "Wallet flag is immutable: {name}"
        )));
    }
    if wallet.flags().has(*flag) == is_set {
        return Err(invalid_parameter(&format!(
            "Wallet flag is already set to {is_set}: {name}"
        )));
    }
    wallet
        .change_flag(*flag, is_set)
        .map_err(|error| not_changed(&error))?;
    let mut answer = JsonObject::new();
    answer.push("flag_name", Json::string(name));
    answer.push("flag_state", Json::Bool(is_set));
    if is_set {
        answer.push("warnings", Json::string(REUSE_CAVEAT));
    }
    Ok(Json::Object(answer))
}
