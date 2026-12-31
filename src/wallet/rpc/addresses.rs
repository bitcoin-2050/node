//! Addresses.

use std::collections::BTreeMap;

use super::{ensure_unlocked, label_from_value, wallet_for_request};
use crate::rpc::addresses::{Destination, decode_destination, describe, encode_destination};
use crate::rpc::answers::{Answer, NOTHING, boolean, hex, list, number, object, text, time};
use crate::rpc::json::{Json, JsonObject, hex_string};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::script_display::{OutputType as ScriptType, solve};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::wallet::chain_source::PublishedWalletChain;
use crate::wallet::context::LoadedWallet;
use crate::wallet::descriptor::expand::ExpandedOutput;
use crate::wallet::descriptor::infer::{infer_descriptor, key_of_x_only, witness_script_of};
use crate::wallet::descriptor::{KeyOrigin, OutputType, SigningKeys};
use crate::wallet::keys::KeyId;
use crate::wallet::keys::path::HardenedMarker;
use crate::wallet::model::Wallet;
use crate::wallet::model::addresses::NewAddressError;
use crate::wallet::model::catch_up::BEYOND_PRUNED_DATA;
use crate::wallet::storage::records::DescriptorId;

/// The `hdseedid` of a descriptor wallet's keys: zeros.
const ZERO_SEED_ID: &str = "0000000000000000000000000000000000000000";

const GET_NEW_ADDRESS_PARAMS: [ParamSpec; 2] = [
    ParamSpec::optional("label", ParamType::String, "The label of the address.").or_value("\"\""),
    ParamSpec::optional(
        "address_type",
        ParamType::String,
        "The kind of address: \"legacy\", \"p2sh-segwit\", \"bech32\" or \"bech32m\".",
    )
    .or_else_told("what -addresstype says"),
];

/// What is known of the address that a script address holds, but for the one that this one may hold in its turn: `sh(wsh(pkh(…)))`.
const EMBEDDED_ADDRESS: &[Answer] = &[
    text("address", "The address.").if_any(),
    hex("scriptPubKey", "The script of the output, in hexadecimal.").if_any(),
    boolean("isscript", "Whether it is that of a script.").if_any(),
    boolean("iswitness", "Whether it is a segwit address.").if_any(),
    number("witness_version", "The version of segwit it is of.").if_any(),
    hex("witness_program", "What the segwit address holds.").if_any(),
    text("script", "What kind of script it is.").if_any(),
    hex("hex", "The script behind the hash.").if_any(),
    list("pubkeys", &[text("", "")], "The keys of the script.").if_any(),
    number("sigsrequired", "How many signatures it takes.").if_any(),
    hex("pubkey", "The public key.").if_any(),
    boolean(
        "iscompressed",
        "Whether the public key is in its short form.",
    )
    .if_any(),
];

const INNERMOST_ADDRESS: Answer = object(
    "embedded",
    &[EMBEDDED_ADDRESS],
    "What is known of the address inside that one.",
)
.if_any();

const GETADDRESSINFO_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("address", "The address."),
        hex("scriptPubKey", "The script of the output, in hexadecimal."),
        boolean("ismine", "Whether the wallet can spend what it receives."),
        boolean("iswatchonly", "Always false: no longer used."),
        boolean(
            "solvable",
            "Whether everything needed to spend is known, but for the signatures.",
        ),
        text("desc", "A descriptor of the script.").if_any(),
        text("parent_desc", "The descriptor that gave the address.").if_any(),
        boolean("isscript", "Whether it is that of a script.").if_any(),
        boolean("ischange", "Whether it took the change of a payment."),
        boolean("iswitness", "Whether it is a segwit address."),
        number("witness_version", "The version of segwit it is of.").if_any(),
        hex("witness_program", "What the segwit address holds.").if_any(),
        text("script", "What kind of script it is.").if_any(),
        hex("hex", "The script behind the hash.").if_any(),
        list("pubkeys", &[text("", "")], "The keys of the script.").if_any(),
        number("sigsrequired", "How many signatures it takes.").if_any(),
        hex("pubkey", "The public key.").if_any(),
        object(
            "embedded",
            &[EMBEDDED_ADDRESS, &[INNERMOST_ADDRESS]],
            "What is known of the address inside this one.",
        )
        .if_any(),
        boolean(
            "iscompressed",
            "Whether the public key is in its short form.",
        )
        .if_any(),
        time("timestamp", "When the key was made.").if_any(),
        text("hdkeypath", "The path of the key from the master key.").if_any(),
        hex("hdseedid", "The hash of the seed of the keys.").if_any(),
        hex(
            "hdmasterfingerprint",
            "The first bytes of the hash of the master key.",
        )
        .if_any(),
        list("labels", &[text("", "")], "Its labels: one at most."),
    ]],
    "",
)];

/// `getnewaddress`.
pub const GET_NEW_ADDRESS: MethodSpec = MethodSpec {
    name: "getnewaddress",
    category: Category::Wallet,
    params: &GET_NEW_ADDRESS_PARAMS,
    answers: &[text("", "The address.")],
    summary: "Gives a new address to be paid at.",
    handler: getnewaddress,
};

fn getnewaddress(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = loaded.lock();
    refuse_without_its_blocks(scope, &loaded, &wallet)?;
    if !can_get_addresses(&wallet, false) {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            "Error: This wallet has no available keys",
        ));
    }
    let label = label_from_value(scope.params.get(0))?;
    let output_type = output_type_param(scope, 1)?.unwrap_or(wallet.options().address_type);
    let script = wallet
        .new_receiving_script(output_type, &label)
        .map_err(|error| new_address_error(&error))?;
    address_json(&script, &wallet)
}

const GET_RAW_CHANGE_ADDRESS_PARAMS: [ParamSpec; 1] = [ParamSpec::optional(
    "address_type",
    ParamType::String,
    "The kind of address: \"legacy\", \"p2sh-segwit\", \"bech32\" or \"bech32m\".",
)
.or_else_told("what -changetype says")];

/// `getrawchangeaddress`.
pub const GET_RAW_CHANGE_ADDRESS: MethodSpec = MethodSpec {
    name: "getrawchangeaddress",
    category: Category::Wallet,
    params: &GET_RAW_CHANGE_ADDRESS_PARAMS,
    answers: &[text("", "The address.")],
    summary: "Gives a new address for the change of a transaction made by hand.",
    handler: getrawchangeaddress,
};

fn getrawchangeaddress(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = loaded.lock();
    refuse_without_its_blocks(scope, &loaded, &wallet)?;
    if !can_get_addresses(&wallet, true) {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            "Error: This wallet has no available keys",
        ));
    }
    let default_type = wallet
        .options()
        .change_type
        .unwrap_or(wallet.options().address_type);
    let output_type = output_type_param(scope, 0)?.unwrap_or(default_type);
    let script = wallet
        .new_change_script(output_type)
        .map_err(|error| new_address_error(&error))?;
    address_json(&script, &wallet)
}

/// Refuses to give an address of `wallet`, that of `loaded`, when the node pruned blocks it needs:
/// this node would never show what the address is paid. `loadwallet` refuses such a wallet, but one
/// loaded at the start is loaded before the node knows its chain.
///
/// # Errors
///
/// [`BEYOND_PRUNED_DATA`].
fn refuse_without_its_blocks(
    scope: &CallScope<'_>,
    loaded: &LoadedWallet,
    wallet: &Wallet,
) -> Result<(), RpcError> {
    let chain = PublishedWalletChain::read_by(loaded, &scope.context.chain);
    match wallet.first_block_missing(&chain) {
        Some(_) => Err(RpcError::new(RpcErrorCode::WalletError, BEYOND_PRUNED_DATA)),
        None => Ok(()),
    }
}

/// An active descriptor of some type can give one.
fn can_get_addresses(wallet: &Wallet, is_internal: bool) -> bool {
    OutputType::ALL.iter().any(|output_type| {
        wallet
            .active_descriptor(*output_type, is_internal)
            .and_then(|descriptor_id| wallet.managers().get(&descriptor_id))
            .is_some_and(
                crate::wallet::model::descriptor_manager::DescriptorManager::can_get_addresses,
            )
    })
}

/// An address type parameter.
fn output_type_param(
    scope: &CallScope<'_>,
    position: usize,
) -> Result<Option<OutputType>, RpcError> {
    if scope.params.get(position).is_none() {
        return Ok(None);
    }
    let name = scope.params.string(position)?;
    OutputType::from_name(name).map(Some).ok_or_else(|| {
        RpcError::new(
            RpcErrorCode::InvalidAddressOrKey,
            &format!("Unknown address type '{name}'"),
        )
    })
}

/// The error for a refused new address.
fn new_address_error(error: &NewAddressError) -> RpcError {
    RpcError::new(RpcErrorCode::WalletKeypoolRanOut, &error.message())
}

fn address_json(script: &[u8], wallet: &Wallet) -> Result<Json, RpcError> {
    let destination = crate::rpc::script_display::extract_destination(script).ok_or_else(|| {
        RpcError::new(
            RpcErrorCode::WalletKeypoolRanOut,
            "Error: Cannot extract destination from the generated scriptpubkey",
        )
    })?;
    Ok(Json::string(&encode_destination(
        &destination,
        wallet.chain(),
    )))
}

const GET_ADDRESS_INFO_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "address",
    ParamType::String,
    "The address to tell of.",
)];

/// `getaddressinfo`.
pub const GET_ADDRESS_INFO: MethodSpec = MethodSpec {
    name: "getaddressinfo",
    category: Category::Wallet,
    params: &GET_ADDRESS_INFO_PARAMS,
    answers: GETADDRESSINFO_ANSWERS,
    summary: "Tells whether an address is right, and what it pays to.",
    handler: getaddressinfo,
};

fn getaddressinfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let wallet = loaded.lock();
    let text = scope.params.string(0)?;
    let destination = decode_destination(text, wallet.chain())
        .map_err(|error| RpcError::new(RpcErrorCode::InvalidAddressOrKey, &error.message))?;
    let script = destination.script_pubkey();
    let mut object = JsonObject::new();
    object.push(
        "address",
        Json::string(&encode_destination(&destination, wallet.chain())),
    );
    object.push("scriptPubKey", Json::String(hex_string(&script)));
    object.push("ismine", Json::Bool(wallet.is_mine(&script)));
    let expanded = expanded_of(&wallet, &script);
    push_solvability(&mut object, &script, expanded.as_ref());
    if let Some(parent) = parent_descriptor(&wallet, &script) {
        object.push("parent_desc", Json::String(parent));
    }
    object.push("iswatchonly", Json::Bool(false));
    push_destination_details(&mut object, &destination, expanded.as_ref(), &wallet);
    object.push("ischange", Json::Bool(wallet.is_change_script(&script)));
    push_metadata(
        &mut object,
        &destination,
        expanded.as_ref(),
        &wallet,
        &script,
    );
    object.push("labels", labels_of(&wallet, &destination));
    Ok(Json::Object(object))
}

/// The keys and scripts of the descriptor position that derived `script`.
pub(crate) fn expanded_of(wallet: &Wallet, script: &[u8]) -> Option<ExpandedOutput> {
    let manager = wallet.managers_of(script).into_iter().next()?;
    let position = manager.position_of(script)?;
    manager.expand_from_cache(position).ok()
}

/// `solvable` and `desc`: the descriptor inferred with the key's origin.
pub(crate) fn push_solvability(
    object: &mut JsonObject,
    script: &[u8],
    expanded: Option<&ExpandedOutput>,
) {
    let inferred = expanded.and_then(|output| infer_descriptor(script, output));
    match inferred {
        Some(text) => {
            object.push("solvable", Json::Bool(true));
            object.push("desc", Json::String(text));
        }
        None => object.push("solvable", Json::Bool(false)),
    }
}

/// The first descriptor that derived `script`, without its private keys.
fn parent_descriptor(wallet: &Wallet, script: &[u8]) -> Option<String> {
    parent_descriptors(wallet, script).into_iter().next()
}

/// The normalized public form of every descriptor that derived `script`.
pub(crate) fn parent_descriptors(wallet: &Wallet, script: &[u8]) -> Vec<String> {
    ParentDescriptors::of_wallet(wallet).of_script(script)
}

/// The normalized public forms of a wallet's descriptors, each written once. A wallet has a few descriptors for thousands of coins, and
/// each text takes a copy of the keys, a derivation and a checksum.
pub(crate) struct ParentDescriptors<'wallet> {
    wallet: &'wallet Wallet,
    keys: Option<SigningKeys>,
    /// `None` for a descriptor that has no such form.
    texts: BTreeMap<DescriptorId, Option<String>>,
}

impl ParentDescriptors<'_> {
    pub(crate) fn of_wallet(wallet: &Wallet) -> ParentDescriptors<'_> {
        ParentDescriptors {
            wallet,
            keys: wallet.all_signing_keys().ok(),
            texts: BTreeMap::new(),
        }
    }

    /// Those of the descriptors that derived `script`.
    pub(crate) fn of_script(&mut self, script: &[u8]) -> Vec<String> {
        let mut descriptors = Vec::new();
        for manager in self.wallet.managers_of(script) {
            let text = self
                .texts
                .entry(manager.descriptor_id())
                .or_insert_with(|| manager.descriptor_string(self.keys.as_ref()));
            descriptors.extend(text.clone());
        }
        descriptors
    }
}

fn push_destination_details(
    object: &mut JsonObject,
    destination: &Destination,
    expanded: Option<&ExpandedOutput>,
    wallet: &Wallet,
) {
    let (is_script, is_witness, witness) = describe(destination);
    if let Some(is_script) = is_script {
        object.push("isscript", Json::Bool(is_script));
    }
    object.push("iswitness", Json::Bool(is_witness));
    if let Some((version, program_hex)) = witness {
        object.push("witness_version", Json::unsigned(u64::from(version)));
        object.push("witness_program", Json::String(program_hex));
    }
    let Some(expanded) = expanded else {
        return;
    };
    match destination {
        Destination::PublicKeyHash(hash) => {
            if let Some((key, _)) = expanded.keys.get(&KeyId(*hash)) {
                object.push("pubkey", Json::String(hex_string(&key.to_bytes())));
                object.push("iscompressed", Json::Bool(key.is_compressed()));
            }
        }
        Destination::WitnessV0KeyHash(hash) => {
            if let Some((key, _)) = expanded.keys.get(&KeyId(*hash)) {
                object.push("pubkey", Json::String(hex_string(&key.to_bytes())));
            }
        }
        Destination::ScriptHash(hash) => {
            if let Some(redeem) = expanded.scripts.get(hash) {
                push_subscript(object, redeem, expanded, wallet);
            }
        }
        Destination::WitnessV0ScriptHash(program) => {
            if let Some(witness_script) = witness_script_of(expanded, program) {
                push_subscript(object, witness_script, expanded, wallet);
            }
        }
        Destination::WitnessV1Taproot(_)
        | Destination::Anchor
        | Destination::WitnessUnknown { .. } => {}
    }
}

/// The script behind a hash: its address's details as `embedded`, or what a multisignature, which
/// has no address, asks.
fn push_subscript(
    object: &mut JsonObject,
    script: &[u8],
    expanded: &ExpandedOutput,
    wallet: &Wallet,
) {
    let script_type = solve(script);
    object.push("script", Json::string(script_type.name()));
    object.push("hex", Json::String(hex_string(script)));
    if let ScriptType::Multisig { required, keys } = script_type {
        let keys = keys.iter().map(|key| Json::String(hex_string(key)));
        object.push("sigsrequired", Json::unsigned(u64::from(required)));
        object.push("pubkeys", Json::Array(keys.collect()));
        return;
    }
    let Some(embedded) = crate::rpc::script_display::extract_destination(script) else {
        return;
    };
    let mut sub = JsonObject::new();
    push_destination_details(&mut sub, &embedded, Some(expanded), wallet);
    sub.push(
        "address",
        Json::string(&encode_destination(&embedded, wallet.chain())),
    );
    sub.push("scriptPubKey", Json::String(hex_string(script)));
    if let Some(pubkey) = sub.get("pubkey").cloned() {
        object.push("pubkey", pubkey);
    }
    object.push("embedded", Json::Object(sub));
}

/// The descriptor's creation time and the key's origin.
fn push_metadata(
    object: &mut JsonObject,
    destination: &Destination,
    expanded: Option<&ExpandedOutput>,
    wallet: &Wallet,
    script: &[u8],
) {
    let Some(expanded) = expanded else {
        return;
    };
    let Some(manager) = wallet.managers_of(script).into_iter().next() else {
        return;
    };
    let Some(origin) = origin_of_destination(destination, expanded) else {
        return;
    };
    object.push("timestamp", Json::unsigned(manager.creation_time));
    object.push(
        "hdkeypath",
        Json::String(origin.path.to_master_path(HardenedMarker::Letter)),
    );
    object.push("hdseedid", Json::string(ZERO_SEED_ID));
    object.push(
        "hdmasterfingerprint",
        Json::String(hex_string(&origin.fingerprint)),
    );
}

/// The key of an address, then its origin.
fn origin_of_destination<'output>(
    destination: &Destination,
    expanded: &'output ExpandedOutput,
) -> Option<&'output KeyOrigin> {
    match destination {
        Destination::PublicKeyHash(hash) | Destination::WitnessV0KeyHash(hash) => {
            expanded.keys.get(&KeyId(*hash)).map(|(_, origin)| origin)
        }
        Destination::ScriptHash(hash) => {
            let redeem = expanded.scripts.get(hash)?;
            let ScriptType::WitnessV0KeyHash(key_hash) = solve(redeem) else {
                return None;
            };
            expanded
                .keys
                .get(&KeyId(key_hash))
                .map(|(_, origin)| origin)
        }
        Destination::WitnessV1Taproot(_) => {
            let output = expanded.taproot_outputs.first()?;
            if output.merkle_root.is_some() {
                return None;
            }
            key_of_x_only(expanded, &output.internal_key).map(|(_, origin)| origin)
        }
        Destination::WitnessV0ScriptHash(_)
        | Destination::Anchor
        | Destination::WitnessUnknown { .. } => None,
    }
}

/// The `labels` array: the label of a labelled address book entry.
fn labels_of(wallet: &Wallet, destination: &Destination) -> Json {
    let address = encode_destination(destination, wallet.chain());
    let label = wallet
        .address_book()
        .get(&address)
        .and_then(|entry| entry.label.clone());
    Json::Array(label.iter().map(|text| Json::string(text)).collect())
}

const KEYPOOL_REFILL_PARAMS: [ParamSpec; 1] = [ParamSpec::optional(
    "newsize",
    ParamType::Number,
    "How many addresses to have ready.",
)
.or_else_told("what -keypool says")];

/// `keypoolrefill`.
pub const KEYPOOL_REFILL: MethodSpec = MethodSpec {
    name: "keypoolrefill",
    category: Category::Wallet,
    params: &KEYPOOL_REFILL_PARAMS,
    answers: &[NOTHING],
    summary: "Makes addresses beforehand, until each descriptor has this many ready.",
    handler: keypoolrefill,
};

fn keypoolrefill(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = loaded.lock();
    let requested = scope.params.integer_or(0, 0)?;
    if requested < 0 {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Invalid parameter, expected valid size.",
        ));
    }
    let size = u32::try_from(requested).unwrap_or(u32::MAX);
    ensure_unlocked(&loaded, &mut wallet)?;
    let target = if size == 0 { None } else { Some(size) };
    // The node ignores the top-up's result and checks the size after it.
    let refilled = wallet.top_up_keypool(target);
    let (external, internal) = wallet.keypool_sizes();
    if refilled.is_err() || external.saturating_add(internal) < size {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            "Error refreshing keypool.",
        ));
    }
    Ok(Json::Null)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::model::test_support::test_wallet;

    /// Whatever the number of coins of a descriptor, its text is the same: writing it for each made a long list slow.
    #[test]
    fn derived_the_text_of_a_descriptor_is_written_once_for_all_its_scripts() {
        const SCRIPTS_OF_EACH: usize = 5;
        let wallet = test_wallet();
        let mut parents = ParentDescriptors::of_wallet(&wallet);

        for manager in wallet.managers().values() {
            let expected = manager.descriptor_string(wallet.all_signing_keys().ok().as_ref());
            for (script, _position) in manager.scripts().take(SCRIPTS_OF_EACH) {
                assert_eq!(parents.of_script(script), Vec::from_iter(expected.clone()));
            }
        }

        assert_eq!(parents.texts.len(), wallet.managers().len());
    }
}
