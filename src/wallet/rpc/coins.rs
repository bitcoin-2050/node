//! Balances and coins.

use std::collections::BTreeSet;

use bitcoin2050_primitives::{Hash256, OutPoint, Txid};
use serde_json::Value;

use super::addresses::{ParentDescriptors, expanded_of, push_solvability};
use super::wallets::append_last_processed_block;
use super::{lock_synced, wallet_for_request};
use crate::mempool::picture::FamilyTotals;
use crate::rpc::addresses::{Destination, decode_destination, encode_destination};
use crate::rpc::amount::amount_from_value;
use crate::rpc::answers::{Answer, amount, boolean, hex, list, number, object, text};
use crate::rpc::json::{Json, JsonObject, hex_string};
use crate::rpc::params::{ParamSpec, ParamType, Standing, int_of, integer_of, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::script_display::extract_destination;
use crate::rpc::shared_answers::LAST_PROCESSED_BLOCK;
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::script_forms::witness_program;
use crate::wallet::descriptor::expand::ExpandedOutput;
use crate::wallet::descriptor::infer::witness_script_of;
use crate::wallet::descriptor::{OutputType, output_type_of_destination};
use crate::wallet::model::coins::{
    CoinFilter, DEFAULT_MAX_DEPTH, ImmatureCoinbase, LockPersistence, NonMempoolSpends,
    ReusedAddresses, TrucCheck, UnsafeCoins, WalletCoin,
};
use crate::wallet::model::{Wallet, WalletFlags};

/// `listunspent` default fewest confirmations.
const LIST_UNSPENT_DEFAULT_MIN_DEPTH: i64 = 1;

const GET_BALANCE_PARAMS: [ParamSpec; 4] = [
    ParamSpec::optional(
        "dummy",
        ParamType::String,
        "No longer used: \"*\", or nothing.",
    )
    .standing(Standing::Placeholder),
    ParamSpec::optional(
        "minconf",
        ParamType::Number,
        "Count only what has this many confirmations.",
    ).or_value("0"),
    ParamSpec::optional("include_watchonly", ParamType::Bool, "No longer used").or_value("false"),
    ParamSpec::optional(
        "avoid_reuse",
        ParamType::Bool,
        "Whether the coins of addresses already paid from are left out; only for a wallet that tells them apart (avoid_reuse).",
    ).or_value("true"),
];

const GETBALANCES_ANSWERS: &[Answer] = &[object(
    "",
    &[
        &[object(
            "mine",
            &[&[
                amount(
                    "trusted",
                    "What is confirmed or comes from the wallet itself, in BTC.",
                ),
                amount(
                    "untrusted_pending",
                    "What others paid and no block has confirmed, in BTC.",
                ),
                amount(
                    "immature",
                    "The rewards of blocks that may not be spent yet, in BTC.",
                ),
                amount(
                    "nonmempool",
                    "What payments that are not in the mempool spend, in BTC.",
                ),
                amount(
                    "used",
                    "What is on addresses already paid from, when the wallet avoids them, in BTC.",
                )
                .if_any(),
            ]],
            "What the wallet can spend.",
        )],
        &LAST_PROCESSED_BLOCK,
    ],
    "",
)];

const LISTUNSPENT_ANSWERS: &[Answer] = &[list(
    "",
    &[object(
        "",
        &[&[
            hex("txid", "The identifier of the transaction."),
            number("vout", "The place of the output in it."),
            text("address", "The address.").if_any(),
            text("label", "Its label.").if_any(),
            hex("scriptPubKey", "The script of the output, in hexadecimal."),
            amount("amount", "The amount, in BTC."),
            number("confirmations", "How many blocks have confirmed it."),
            number(
                "ancestorcount",
                "How many payments of the mempool it depends on, itself counted.",
            )
            .if_any(),
            number(
                "ancestorsize",
                "The virtual size of those payments together.",
            )
            .if_any(),
            number(
                "ancestorfees",
                "The fees of those payments together, in satoshis.",
            )
            .if_any(),
            hex(
                "redeemScript",
                "The script that the address is the hash of.",
            )
            .if_any(),
            text(
                "witnessScript",
                "The script that the segwit address is the hash of.",
            )
            .if_any(),
            boolean("spendable", "Always true: no longer used."),
            boolean(
                "solvable",
                "Whether everything needed to spend is known, but for the signatures.",
            ),
            boolean(
                "reused",
                "Whether its address was already paid from, when the wallet avoids that.",
            )
            .if_any(),
            text("desc", "A descriptor of the script.").if_any(),
            list(
                "parent_descs",
                &[text("", "")],
                "The descriptors that gave the script.",
            ),
            boolean(
                "safe",
                "Whether it may be spent without fear that it disappears.",
            ),
        ]],
        "",
    )],
    "",
)];

const LISTLOCKUNSPENT_ANSWERS: &[Answer] = &[list(
    "",
    &[object(
        "",
        &[&[
            hex("txid", "The transaction of the coin."),
            number("vout", "The place of the coin in it."),
        ]],
        "",
    )],
    "",
)];

/// `getbalance`.
pub const GET_BALANCE: MethodSpec = MethodSpec {
    name: "getbalance",
    category: Category::Wallet,
    params: &GET_BALANCE_PARAMS,
    answers: &[amount("", "The amount, in BTC.")],
    summary: "Tells how much the wallet may spend.",
    handler: getbalance,
};

/// `getbalances`.
pub const GET_BALANCES: MethodSpec = MethodSpec {
    name: "getbalances",
    category: Category::Wallet,
    params: &[],
    answers: GETBALANCES_ANSWERS,
    summary: "Returns an object with all balances in BTC.",
    handler: getbalances,
};

const QUERY_OPTIONS: [ParamSpec; 5] = [
    ParamSpec::optional(
        "minimumAmount",
        ParamType::Amount,
        "The least that each coin holds, in BTC.",
    )
    .or_value("\"0.00\""),
    ParamSpec::optional(
        "maximumAmount",
        ParamType::Amount,
        "The most that each coin holds, in BTC.",
    )
    .or_else_told("no limit"),
    ParamSpec::optional("maximumCount", ParamType::Number, "The most coins to list.")
        .or_else_told("no limit"),
    ParamSpec::optional(
        "minimumSumAmount",
        ParamType::Amount,
        "Stop once the coins listed hold this much together, in BTC.",
    )
    .or_else_told("no limit"),
    ParamSpec::optional(
        "include_immature_coinbase",
        ParamType::Bool,
        "List the coins of mined blocks that may not be spent yet too.",
    )
    .or_value("false"),
];
const LIST_UNSPENT_PARAMS: [ParamSpec; 5] = [
    ParamSpec::optional(
        "minconf",
        ParamType::Number,
        "The least confirmations of a coin.",
    )
    .or_value("1"),
    ParamSpec::optional(
        "maxconf",
        ParamType::Number,
        "The most confirmations of a coin.",
    )
    .or_value("9999999"),
    ParamSpec::optional(
        "addresses",
        ParamType::List(shared_params::TEXTS),
        "The only addresses whose coins are wanted.",
    )
    .or_value("[]"),
    ParamSpec::optional(
        "include_unsafe",
        ParamType::Bool,
        "Whether the coins that may still be taken back are listed too.",
    )
    .or_value("true"),
    ParamSpec::optional(
        "query_options",
        ParamType::Options(&QUERY_OPTIONS),
        "JSON with query options",
    ),
];

/// `listunspent`.
pub const LIST_UNSPENT: MethodSpec = MethodSpec {
    name: "listunspent",
    category: Category::Wallet,
    params: &LIST_UNSPENT_PARAMS,
    answers: LISTUNSPENT_ANSWERS,
    summary: "Returns array of unspent transaction outputs with between minconf and maxconf (inclusive) confirmations.",
    handler: listunspent,
};

const LOCK_UNSPENT_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required(
        "unlock",
        ParamType::Bool,
        "true to let the coins be spent again, false to keep them aside.",
    ),
    ParamSpec::optional(
        "transactions",
        ParamType::List(shared_params::OUTPOINTS),
        "The coins, each with its txid and its vout; all of them when none is given.",
    )
    .or_value("[]"),
    ParamSpec::optional(
        "persistent",
        ParamType::Bool,
        "Whether it still holds after a restart.",
    )
    .or_value("false"),
];

/// `lockunspent`.
pub const LOCK_UNSPENT: MethodSpec = MethodSpec {
    name: "lockunspent",
    category: Category::Wallet,
    params: &LOCK_UNSPENT_PARAMS,
    answers: &[boolean("", "Whether it was done.")],
    summary: "Keeps some coins aside, or lets them be spent again.",
    handler: lockunspent,
};

/// `listlockunspent`.
pub const LIST_LOCK_UNSPENT: MethodSpec = MethodSpec {
    name: "listlockunspent",
    category: Category::Wallet,
    params: &[],
    answers: LISTLOCKUNSPENT_ANSWERS,
    summary: "Gives the coins that are kept aside.",
    handler: listlockunspent,
};

/// Whether the coins of an address already spent from count: the parameter `avoid_reuse`, else the
/// wallet's flag; asked without the flag, the -4.
pub(crate) fn reused_addresses_param(
    wallet: &Wallet,
    value: Option<&Value>,
) -> Result<ReusedAddresses, RpcError> {
    let can_avoid_reuse = wallet.flags().has(WalletFlags::AVOID_REUSE);
    let avoid_reuse = match value {
        None => can_avoid_reuse,
        Some(Value::Bool(flag)) => *flag,
        Some(other) => return Err(type_error(other, "bool")),
    };
    if avoid_reuse && !can_avoid_reuse {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            "wallet does not have the \"avoid reuse\" feature enabled",
        ));
    }
    if avoid_reuse {
        return Ok(ReusedAddresses::Excluded);
    }
    Ok(ReusedAddresses::Included)
}

fn getbalance(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let wallet = lock_synced(scope, &loaded)?;
    if let Some(dummy) = scope.params.get(0) {
        let Value::String(text) = dummy else {
            return Err(type_error(dummy, "string"));
        };
        if text != "*" {
            return Err(RpcError::new(
                RpcErrorCode::MethodDeprecated,
                "dummy first argument must be excluded or set to \"*\".",
            ));
        }
    }
    let min_depth = depth_param(scope, 1, 0)?;
    let reused_addresses = reused_addresses_param(&wallet, scope.params.get(3))?;
    let balance = wallet.balance(min_depth, NonMempoolSpends::Excluded, reused_addresses);
    Ok(Json::amount(balance.trusted_sats))
}

fn getbalances(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let wallet = lock_synced(scope, &loaded)?;
    let balance_with =
        |reused_addresses| wallet.balance(0, NonMempoolSpends::Included, reused_addresses);
    let whole = balance_with(ReusedAddresses::Included);
    let balance = balance_with(ReusedAddresses::Excluded);
    let mut mine = JsonObject::new();
    mine.push("trusted", Json::amount(balance.trusted_sats));
    mine.push(
        "untrusted_pending",
        Json::amount(balance.untrusted_pending_sats),
    );
    mine.push("immature", Json::amount(balance.immature_sats));
    // What is spent outside the mempool may be counted in `used`.
    mine.push("nonmempool", Json::amount(whole.nonmempool_sats));
    if wallet.flags().has(WalletFlags::AVOID_REUSE) {
        let used_sats = whole.counted_sats().saturating_sub(balance.counted_sats());
        mine.push("used", Json::amount(used_sats));
    }
    let mut balances = JsonObject::new();
    balances.push("mine", Json::Object(mine));
    append_last_processed_block(&mut balances, &wallet);
    Ok(Json::Object(balances))
}

/// A confirmation count parameter, or `default`.
fn depth_param(scope: &CallScope<'_>, position: usize, default: i64) -> Result<i32, RpcError> {
    let depth = scope.params.integer_or(position, default)?;
    i32::try_from(depth)
        .map_err(|_| RpcError::new(RpcErrorCode::MiscError, "JSON integer out of range"))
}

/// The addresses `listunspent` filters on: each valid, none twice.
fn address_filter(value: Option<&Value>, wallet: &Wallet) -> Result<BTreeSet<Vec<u8>>, RpcError> {
    let mut scripts = BTreeSet::new();
    let Some(value) = value else {
        return Ok(scripts);
    };
    let Value::Array(addresses) = value else {
        return Err(type_error(value, "array"));
    };
    for address in addresses {
        let Value::String(text) = address else {
            return Err(type_error(address, "string"));
        };
        let destination = decode_destination(text, wallet.chain()).map_err(|_| {
            RpcError::new(
                RpcErrorCode::InvalidAddressOrKey,
                &format!("Invalid Bitcoin address: {text}"),
            )
        })?;
        if !scripts.insert(destination.script_pubkey()) {
            return Err(RpcError::new(
                RpcErrorCode::InvalidParameter,
                &format!("Invalid parameter, duplicated address: {text}"),
            ));
        }
    }
    Ok(scripts)
}

/// The `query_options` of `listunspent` applied to `filter`.
fn apply_query_options(filter: &mut CoinFilter, value: Option<&Value>) -> Result<(), RpcError> {
    let Some(value) = value else {
        return Ok(());
    };
    let Value::Object(options) = value else {
        return Err(type_error(value, "object"));
    };
    for (name, option) in options {
        match name.as_str() {
            "minimumAmount" => filter.min_amount_sats = amount_from_value(option)?,
            "maximumAmount" => filter.max_amount_sats = amount_from_value(option)?,
            "minimumSumAmount" => filter.min_sum_sats = amount_from_value(option)?,
            "maximumCount" => {
                let count = integer_of(option)?;
                filter.max_count = usize::try_from(count).unwrap_or(0);
            }
            "include_immature_coinbase" => {
                let Value::Bool(is_included) = option else {
                    return Err(type_error(option, "bool"));
                };
                filter.immature_coinbase = if *is_included {
                    ImmatureCoinbase::Included
                } else {
                    ImmatureCoinbase::Excluded
                };
            }
            unknown => {
                return Err(RpcError::new(
                    RpcErrorCode::TypeError,
                    &format!("Unexpected key {unknown}"),
                ));
            }
        }
    }
    Ok(())
}

/// `listunspent`'s coin filter, from 0 satoshis: its depths, then its safety and query options.
fn list_unspent_filter(scope: &CallScope<'_>, depths: (i32, i32)) -> Result<CoinFilter, RpcError> {
    let include_unsafe = scope.params.bool_or(3, true)?;
    let mut filter = CoinFilter {
        min_depth: depths.0,
        max_depth: depths.1,
        unsafe_coins: if include_unsafe {
            UnsafeCoins::Included
        } else {
            UnsafeCoins::Excluded
        },
        min_amount_sats: 0,
        truc: TrucCheck::Unchecked,
        ..CoinFilter::default()
    };
    apply_query_options(&mut filter, scope.params.get(4))?;
    Ok(filter)
}

fn listunspent(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let min_depth = depth_param(scope, 0, LIST_UNSPENT_DEFAULT_MIN_DEPTH)?;
    let max_depth = depth_param(scope, 1, i64::from(DEFAULT_MAX_DEPTH))?;
    let addresses = address_filter(scope.params.get(2), &loaded.lock())?;
    let filter = list_unspent_filter(scope, (min_depth, max_depth))?;
    let wallet = lock_synced(scope, &loaded)?;
    let mut parents = ParentDescriptors::of_wallet(&wallet);
    let mut coins = wallet.available_coins(&filter);
    coins.sort_by_cached_key(|coin| place_in_a_listing(&wallet, &coin.output.script_pubkey));
    let mut entries = Vec::new();
    for coin in coins {
        let script = &coin.output.script_pubkey;
        let destination = extract_destination(script);
        let is_listed = addresses.is_empty()
            || (destination.is_some() && addresses.contains(script.as_slice()));
        if !is_listed {
            continue;
        }
        let ancestry = mempool_ancestry(scope, &coin);
        entries.push(Json::Object(unspent_entry(
            &wallet,
            &coin,
            destination.as_ref(),
            ancestry,
            &mut parents,
        )));
    }
    Ok(Json::Array(entries))
}

/// The place of a coin paid to `script` among the others: by the type of its address, from the oldest to taproot, then those
/// without an address. Programs written for other nodes take the first coins of the list, and expect the same ones.
fn place_in_a_listing(wallet: &Wallet, script: &[u8]) -> u8 {
    const AFTER_EVERY_TYPE: u8 = u8::MAX;
    let Some(destination) = extract_destination(script) else {
        return AFTER_EVERY_TYPE;
    };
    let output_type = match &destination {
        Destination::ScriptHash(hash) if hides_a_witness_program(wallet, script, hash) => {
            Some(OutputType::P2shSegwit)
        }
        other => output_type_of_destination(other),
    };
    output_type.map_or(AFTER_EVERY_TYPE, OutputType::record_number)
}

/// Whether the wallet knows a witness program behind `hash`, the one that `script` pays to.
fn hides_a_witness_program(wallet: &Wallet, script: &[u8], hash: &[u8; 20]) -> bool {
    let expanded = expanded_of(wallet, script);
    let redeem_script = expanded
        .as_ref()
        .and_then(|output| output.scripts.get(hash));
    redeem_script.is_some_and(|redeem_script| witness_program(redeem_script).is_some())
}

/// What the mempool counts for an unconfirmed coin's transaction with its ancestors.
fn mempool_ancestry(scope: &CallScope<'_>, coin: &WalletCoin) -> Option<FamilyTotals> {
    if coin.depth != 0 {
        return None;
    }
    let client = scope.context.mempool.as_ref()?;
    let txid = coin.outpoint.txid;
    let picture = client.shared().picture_of_cluster(&txid).with_relatives();
    let member = picture.member(&txid)?;
    Some(FamilyTotals::over(&member.with_ancestors()))
}

/// One entry of `listunspent`.
fn unspent_entry(
    wallet: &Wallet,
    coin: &WalletCoin,
    destination: Option<&Destination>,
    ancestry: Option<FamilyTotals>,
    parents: &mut ParentDescriptors<'_>,
) -> JsonObject {
    let script = &coin.output.script_pubkey;
    let mut entry = JsonObject::new();
    entry.push(
        "txid",
        Json::string(&coin.outpoint.txid.as_hash().to_display_hex()),
    );
    entry.push(
        "vout",
        Json::unsigned(u64::from(coin.outpoint.output_index)),
    );
    let expanded = expanded_of(wallet, script);
    if let Some(destination) = destination {
        let address = encode_destination(destination, wallet.chain());
        entry.push("address", Json::string(&address));
        // A book entry without a label is change.
        let label = wallet
            .address_book()
            .get(&address)
            .and_then(|book_entry| book_entry.label.as_deref());
        if let Some(label) = label {
            entry.push("label", Json::string(label));
        }
        if let Some(output) = expanded.as_ref() {
            push_hidden_scripts(&mut entry, destination, output);
        }
    }
    entry.push("scriptPubKey", Json::String(hex_string(script)));
    entry.push("amount", Json::amount(coin.output.value.0));
    entry.push("confirmations", Json::signed(i64::from(coin.depth)));
    if let Some(ancestors) = ancestry {
        entry.push("ancestorcount", Json::unsigned(ancestors.count));
        entry.push("ancestorsize", Json::unsigned(ancestors.size_vbytes));
        entry.push("ancestorfees", Json::signed(ancestors.fees_sats));
    }
    entry.push("spendable", Json::Bool(true));
    push_solvability(&mut entry, script, expanded.as_ref());
    let parent_texts = parents
        .of_script(script)
        .into_iter()
        .map(|text| Json::string(&text))
        .collect();
    entry.push("parent_descs", Json::Array(parent_texts));
    if wallet.flags().has(WalletFlags::AVOID_REUSE) {
        entry.push("reused", Json::Bool(wallet.is_reused(script)));
    }
    entry.push("safe", Json::Bool(coin.is_safe));
    entry
}

/// The scripts a coin's address hides behind a hash, which its spender has to show.
fn push_hidden_scripts(
    entry: &mut JsonObject,
    destination: &Destination,
    expanded: &ExpandedOutput,
) {
    let program = match destination {
        Destination::ScriptHash(hash) => {
            let Some(redeem_script) = expanded.scripts.get(hash) else {
                return;
            };
            entry.push("redeemScript", Json::String(hex_string(redeem_script)));
            match extract_destination(redeem_script) {
                Some(Destination::WitnessV0ScriptHash(program)) => program,
                Some(_) | None => return,
            }
        }
        Destination::WitnessV0ScriptHash(program) => *program,
        Destination::PublicKeyHash(_)
        | Destination::WitnessV0KeyHash(_)
        | Destination::WitnessV1Taproot(_)
        | Destination::Anchor
        | Destination::WitnessUnknown { .. } => return,
    };
    if let Some(witness_script) = witness_script_of(expanded, &program) {
        entry.push("witnessScript", Json::String(hex_string(witness_script)));
    }
}

/// The type error for a member of an object (`RPCTypeCheckObj`).
fn field_type_error(value: &Value, field: &str, expected: &str) -> RpcError {
    let type_name = crate::rpc::protocol::type_name(value);
    RpcError::new(
        RpcErrorCode::TypeError,
        &format!(
            "JSON value of type {type_name} for field {field} is not of expected type {expected}"
        ),
    )
}

/// The member `field` of `object`, the "Missing" error when absent or null.
fn required_field<'object>(
    object: &'object serde_json::Map<String, Value>,
    field: &str,
) -> Result<&'object Value, RpcError> {
    match object.get(field) {
        Some(value) if !value.is_null() => Ok(value),
        Some(_) | None => Err(RpcError::new(
            RpcErrorCode::TypeError,
            &format!("Missing {field}"),
        )),
    }
}

/// An outpoint of `lockunspent`'s list: `{"txid": hex, "vout": n}`; other members are ignored.
fn outpoint_of(value: &Value) -> Result<OutPoint, RpcError> {
    let Value::Object(object) = value else {
        return Err(type_error(value, "object"));
    };
    let txid_value = required_field(object, "txid")?;
    let Value::String(txid_text) = txid_value else {
        return Err(field_type_error(txid_value, "txid", "string"));
    };
    let vout_value = required_field(object, "vout")?;
    if !vout_value.is_number() {
        return Err(field_type_error(vout_value, "vout", "number"));
    }
    let txid = parse_txid_param(txid_text)?;
    let vout = int_of(vout_value)?;
    let output_index = u32::try_from(vout).map_err(|_| {
        RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Invalid parameter, vout cannot be negative",
        )
    })?;
    Ok(OutPoint { txid, output_index })
}

/// A txid member: 64 characters, then hexadecimal.
fn parse_txid_param(text: &str) -> Result<Txid, RpcError> {
    const TXID_HEX_LENGTH: usize = 64;
    if text.len() != TXID_HEX_LENGTH {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            &format!(
                "txid must be of length {TXID_HEX_LENGTH} (not {}, for '{text}')",
                text.len()
            ),
        ));
    }
    let Some(mut bytes) = crate::rpc::json::decode_hex(text) else {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            &format!("txid must be hexadecimal string (not '{text}')"),
        ));
    };
    bytes.reverse();
    let mut array = [0_u8; 32];
    array.copy_from_slice(&bytes);
    Ok(Txid::from_hash(Hash256::from_bytes(array)))
}

/// `lockunspent`'s checks of one outpoint to lock or unlock.
fn check_lockable(
    wallet: &Wallet,
    outpoint: &OutPoint,
    is_unlock: bool,
    persistence: LockPersistence,
) -> Result<(), RpcError> {
    let Some(wallet_transaction) = wallet.transactions().get(&outpoint.txid) else {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Invalid parameter, unknown transaction",
        ));
    };
    let output_count = wallet_transaction.transaction.outputs.len();
    if usize::try_from(outpoint.output_index).map_or(true, |index| index >= output_count) {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Invalid parameter, vout index out of bounds",
        ));
    }
    if wallet.is_spent(outpoint) {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Invalid parameter, expected unspent output",
        ));
    }
    let is_locked = wallet.locked_coins().contains_key(outpoint);
    if is_unlock && !is_locked {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Invalid parameter, expected locked output",
        ));
    }
    if !is_unlock && is_locked && persistence == LockPersistence::InMemory {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Invalid parameter, output already locked",
        ));
    }
    Ok(())
}

fn lockunspent(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = lock_synced(scope, &loaded)?;
    let Some(unlock_value) = scope.params.get(0) else {
        return Err(RpcError::new(RpcErrorCode::InvalidParams, "Missing unlock"));
    };
    let Value::Bool(is_unlock) = unlock_value else {
        return Err(type_error(unlock_value, "bool"));
    };
    let persistence = if scope.params.bool_or(2, false)? {
        LockPersistence::Written
    } else {
        LockPersistence::InMemory
    };
    let Some(list_value) = scope.params.get(1) else {
        if *is_unlock {
            wallet
                .unlock_all_coins()
                .map_err(|error| lock_store_error(&error))?;
        }
        return Ok(Json::Bool(true));
    };
    let Value::Array(list) = list_value else {
        return Err(type_error(list_value, "array"));
    };
    let mut outpoints = Vec::new();
    for item in list {
        let outpoint = outpoint_of(item)?;
        check_lockable(&wallet, &outpoint, *is_unlock, persistence)?;
        outpoints.push(outpoint);
    }
    let outcome = if *is_unlock {
        wallet.unlock_coins(&outpoints)
    } else {
        wallet.lock_coins(&outpoints, persistence)
    };
    outcome.map_err(|error| lock_store_error(&error))?;
    Ok(Json::Bool(true))
}

fn lock_store_error(error: &crate::wallet::model::coins::LockError) -> RpcError {
    RpcError::new(
        RpcErrorCode::WalletError,
        &format!("Error: the wallet could not write the lock: {error}"),
    )
}

fn listlockunspent(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let wallet = loaded.lock();
    let mut entries = Vec::new();
    for outpoint in wallet.locked_coins().keys() {
        let mut entry = JsonObject::new();
        entry.push(
            "txid",
            Json::string(&outpoint.txid.as_hash().to_display_hex()),
        );
        entry.push("vout", Json::unsigned(u64::from(outpoint.output_index)));
        entries.push(Json::Object(entry));
    }
    Ok(Json::Array(entries))
}
