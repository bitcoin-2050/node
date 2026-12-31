//! What the wallet's addresses received, in all: `getreceivedbyaddress`, `getreceivedbylabel`,
//! `listreceivedbyaddress`, `listreceivedbylabel`. What was spent since still counts.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin2050_primitives::Txid;

use super::labels::{LabelledAddress, address_param, labelled_addresses};
use super::{label_from_value, lock_synced, wallet_for_request};
use crate::rpc::addresses::{Destination, decode_destination};
use crate::rpc::answers::{Answer, amount, hex, list, number, object, text};
use crate::rpc::destination_order::OrderedDestination;
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::script_display::extract_destination;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::wallet::model::Wallet;
use crate::wallet::model::transaction::WalletTransaction;

/// The confirmations a payment needs to count, unless told otherwise.
const DEFAULT_MIN_CONFIRMATIONS: i64 = 1;

const MIN_CONFIRMATIONS: ParamSpec = ParamSpec::optional(
    "minconf",
    ParamType::Number,
    "Count only what has this many confirmations.",
)
.or_value("1");
const INCLUDE_IMMATURE_COINBASE: ParamSpec = ParamSpec::optional(
    "include_immature_coinbase",
    ParamType::Bool,
    "Whether the rewards that cannot be spent yet count too.",
)
.or_value("false");
const INCLUDE_WATCH_ONLY: ParamSpec =
    ParamSpec::optional("include_watchonly", ParamType::Bool, "No longer used").or_value("false");

const GET_RECEIVED_BY_ADDRESS_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required("address", ParamType::String, "The address that was paid."),
    MIN_CONFIRMATIONS,
    INCLUDE_IMMATURE_COINBASE,
];

const LISTRECEIVEDBYADDRESS_ANSWERS: &[Answer] = &[list(
    "",
    &[object(
        "",
        &[&[
            text("address", "The address."),
            amount("amount", "All that it received, in BTC."),
            number(
                "confirmations",
                "How many blocks have confirmed the last payment.",
            ),
            text("label", "Its label."),
            list(
                "txids",
                &[hex("", "")],
                "The identifiers of the transactions.",
            ),
        ]],
        "",
    )],
    "",
)];

const LISTRECEIVEDBYLABEL_ANSWERS: &[Answer] = &[list(
    "",
    &[object(
        "",
        &[&[
            amount("amount", "All that its addresses received, in BTC."),
            number(
                "confirmations",
                "How many blocks have confirmed the last payment.",
            ),
            text("label", "Its label."),
        ]],
        "",
    )],
    "",
)];

/// `getreceivedbyaddress`.
pub const GET_RECEIVED_BY_ADDRESS: MethodSpec = MethodSpec {
    name: "getreceivedbyaddress",
    category: Category::Wallet,
    params: &GET_RECEIVED_BY_ADDRESS_PARAMS,
    answers: &[amount("", "The amount, in BTC.")],
    summary: "Tells how much an address received.",
    handler: getreceivedbyaddress,
};

const GET_RECEIVED_BY_LABEL_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required(
        "label",
        ParamType::String,
        "The label; \"\" for the addresses without one.",
    ),
    MIN_CONFIRMATIONS,
    INCLUDE_IMMATURE_COINBASE,
];

/// `getreceivedbylabel`.
pub const GET_RECEIVED_BY_LABEL: MethodSpec = MethodSpec {
    name: "getreceivedbylabel",
    category: Category::Wallet,
    params: &GET_RECEIVED_BY_LABEL_PARAMS,
    answers: &[amount("", "The amount, in BTC.")],
    summary: "Tells how much the addresses of a label received.",
    handler: getreceivedbylabel,
};

const LIST_RECEIVED_BY_ADDRESS_PARAMS: [ParamSpec; 5] = [
    MIN_CONFIRMATIONS,
    ParamSpec::optional(
        "include_empty",
        ParamType::Bool,
        "Whether the addresses never paid are listed too.",
    )
    .or_value("false"),
    INCLUDE_WATCH_ONLY,
    ParamSpec::optional(
        "address_filter",
        ParamType::String,
        "The only address wanted; an empty text is for all of them.",
    ),
    INCLUDE_IMMATURE_COINBASE,
];

/// `listreceivedbyaddress`.
pub const LIST_RECEIVED_BY_ADDRESS: MethodSpec = MethodSpec {
    name: "listreceivedbyaddress",
    category: Category::Wallet,
    params: &LIST_RECEIVED_BY_ADDRESS_PARAMS,
    answers: LISTRECEIVEDBYADDRESS_ANSWERS,
    summary: "Lists what each address received.",
    handler: listreceivedbyaddress,
};

const LIST_RECEIVED_BY_LABEL_PARAMS: [ParamSpec; 4] = [
    MIN_CONFIRMATIONS,
    ParamSpec::optional(
        "include_empty",
        ParamType::Bool,
        "Whether the labels never paid are listed too.",
    )
    .or_value("false"),
    INCLUDE_WATCH_ONLY,
    INCLUDE_IMMATURE_COINBASE,
];

/// `listreceivedbylabel`.
pub const LIST_RECEIVED_BY_LABEL: MethodSpec = MethodSpec {
    name: "listreceivedbylabel",
    category: Category::Wallet,
    params: &LIST_RECEIVED_BY_LABEL_PARAMS,
    answers: LISTRECEIVEDBYLABEL_ANSWERS,
    summary: "Lists what the addresses of each label received.",
    handler: listreceivedbylabel,
};

/// Which payments count.
#[derive(Debug, Clone, Copy)]
struct CountedPayments {
    min_confirmations: i32,
    /// Whether the rewards of blocks too young to be spent count.
    includes_immature: bool,
}

impl CountedPayments {
    fn from_params(
        scope: &CallScope<'_>,
        min_confirmations_position: usize,
        immature_position: usize,
    ) -> Result<CountedPayments, RpcError> {
        let min_confirmations = scope
            .params
            .integer_or(min_confirmations_position, DEFAULT_MIN_CONFIRMATIONS)?;
        Ok(CountedPayments {
            min_confirmations: i32::try_from(min_confirmations).unwrap_or(i32::MAX),
            includes_immature: scope.params.bool_or(immature_position, false)?,
        })
    }

    /// The confirmations of `transaction`, when its payments count. The reward of a block that left
    /// the chain never does.
    fn depth_counted(self, wallet: &Wallet, transaction: &WalletTransaction) -> Option<i32> {
        let depth = wallet.depth_of(transaction);
        let is_orphan_reward = transaction.is_coinbase() && depth < 1;
        let is_too_young = wallet.is_immature_coinbase(transaction) && !self.includes_immature;
        (depth >= self.min_confirmations && !is_orphan_reward && !is_too_young).then_some(depth)
    }
}

/// The sum of what `scripts` received.
fn received_sats(wallet: &Wallet, scripts: &BTreeSet<Vec<u8>>, counted: CountedPayments) -> i64 {
    let mut total_sats: i64 = 0;
    for transaction in wallet.transactions().values() {
        if counted.depth_counted(wallet, transaction).is_none() {
            continue;
        }
        for output in &transaction.transaction.outputs {
            if scripts.contains(&*output.script_pubkey) {
                total_sats = total_sats.saturating_add(output.value.0);
            }
        }
    }
    total_sats
}

/// The scripts of `destinations` that are the wallet's.
fn own_scripts(
    wallet: &Wallet,
    destinations: &[Destination],
) -> Result<BTreeSet<Vec<u8>>, RpcError> {
    let scripts: BTreeSet<Vec<u8>> = destinations
        .iter()
        .map(Destination::script_pubkey)
        .filter(|script| wallet.is_mine(script))
        .collect();
    if scripts.is_empty() {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            "Address not found in wallet",
        ));
    }
    Ok(scripts)
}

fn getreceivedbyaddress(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let wallet = lock_synced(scope, &loaded)?;
    let destination = address_param(scope, 0, &wallet)?;
    let scripts = own_scripts(&wallet, &[destination])?;
    let counted = CountedPayments::from_params(scope, 1, 2)?;
    Ok(Json::amount(received_sats(&wallet, &scripts, counted)))
}

fn getreceivedbylabel(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let wallet = lock_synced(scope, &loaded)?;
    let label = label_from_value(scope.params.get(0))?;
    let labelled = labelled_addresses(&wallet, |other| other == label);
    let destinations: Vec<Destination> = labelled.into_keys().map(|key| key.0).collect();
    if destinations.is_empty() {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            "Label not found in wallet",
        ));
    }
    let scripts = own_scripts(&wallet, &destinations)?;
    let counted = CountedPayments::from_params(scope, 1, 2)?;
    Ok(Json::amount(received_sats(&wallet, &scripts, counted)))
}

/// What one address, or one label, received.
#[derive(Debug, Clone, Default)]
struct Tally {
    amount_sats: i64,
    /// The confirmations of the latest payment, `None` without any.
    confirmations: Option<i32>,
    txids: Vec<Txid>,
}

impl Tally {
    fn add(&mut self, amount_sats: i64, confirmations: Option<i32>) {
        self.amount_sats = self.amount_sats.saturating_add(amount_sats);
        self.confirmations = match (self.confirmations, confirmations) {
            (Some(known), Some(added)) => Some(known.min(added)),
            (known, added) => known.or(added),
        };
    }

    /// The `amount` and `confirmations` members added to `object`.
    fn push_to(&self, object: &mut JsonObject) {
        object.push("amount", Json::amount(self.amount_sats));
        let confirmations = self.confirmations.unwrap_or(0);
        object.push("confirmations", Json::signed(i64::from(confirmations)));
    }
}

/// What each address of the wallet received; `only` keeps one address.
fn tally_by_address(
    wallet: &Wallet,
    counted: CountedPayments,
    only: Option<&OrderedDestination>,
) -> BTreeMap<OrderedDestination, Tally> {
    let mut tallies: BTreeMap<OrderedDestination, Tally> = BTreeMap::new();
    for transaction in wallet.transactions().values() {
        let Some(depth) = counted.depth_counted(wallet, transaction) else {
            continue;
        };
        for output in &transaction.transaction.outputs {
            let Some(destination) = extract_destination(&output.script_pubkey) else {
                continue;
            };
            let destination = OrderedDestination(destination);
            let is_left_out = only.is_some_and(|wanted| *wanted != destination);
            if is_left_out || !wallet.is_mine(&output.script_pubkey) {
                continue;
            }
            let tally = tallies.entry(destination).or_default();
            tally.add(output.value.0, Some(depth));
            tally.txids.push(transaction.txid);
        }
    }
    tallies
}

/// The labelled addresses that received something, with what they did; with `includes_empty`, the
/// wallet's others too.
fn received_by_labelled_address<'wallet>(
    wallet: &'wallet Wallet,
    mut tallies: BTreeMap<OrderedDestination, Tally>,
    includes_empty: bool,
    only: Option<&OrderedDestination>,
) -> Vec<(LabelledAddress<'wallet>, Tally)> {
    let mut received = Vec::new();
    for (destination, labelled) in labelled_addresses(wallet, |_any| true) {
        if only.is_some_and(|wanted| *wanted != destination) {
            continue;
        }
        let is_empty_and_shown =
            || includes_empty && wallet.is_mine(&destination.0.script_pubkey());
        let tally = match tallies.remove(&destination) {
            Some(tally) => tally,
            None if is_empty_and_shown() => Tally::default(),
            None => continue,
        };
        received.push((labelled, tally));
    }
    received
}

/// The address `listreceivedbyaddress` is limited to, if any.
fn address_filter(
    scope: &CallScope<'_>,
    wallet: &Wallet,
) -> Result<Option<OrderedDestination>, RpcError> {
    if scope.params.get(3).is_none() {
        return Ok(None);
    }
    let text = scope.params.string(3)?;
    if text.is_empty() {
        return Ok(None);
    }
    decode_destination(text, wallet.chain())
        .map(|destination| Some(OrderedDestination(destination)))
        .map_err(|_| {
            RpcError::new(
                RpcErrorCode::WalletError,
                "address_filter parameter was invalid",
            )
        })
}

fn listreceivedbyaddress(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let wallet = lock_synced(scope, &loaded)?;
    let counted = CountedPayments::from_params(scope, 0, 4)?;
    let includes_empty = scope.params.bool_or(1, false)?;
    let only = address_filter(scope, &wallet)?;
    let tallies = tally_by_address(&wallet, counted, only.as_ref());
    let received = received_by_labelled_address(&wallet, tallies, includes_empty, only.as_ref());
    let mut entries = Vec::with_capacity(received.len());
    for (labelled, tally) in received {
        let mut entry = JsonObject::new();
        entry.push("address", Json::string(labelled.address));
        tally.push_to(&mut entry);
        entry.push("label", Json::string(labelled.label));
        let txids = tally
            .txids
            .iter()
            .map(|txid| Json::string(&txid.as_hash().to_display_hex()));
        entry.push("txids", Json::Array(txids.collect()));
        entries.push(Json::Object(entry));
    }
    Ok(Json::Array(entries))
}

fn listreceivedbylabel(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let wallet = lock_synced(scope, &loaded)?;
    let counted = CountedPayments::from_params(scope, 0, 3)?;
    let includes_empty = scope.params.bool_or(1, false)?;
    let tallies = tally_by_address(&wallet, counted, None);
    let mut by_label: BTreeMap<&str, Tally> = BTreeMap::new();
    for (labelled, tally) in received_by_labelled_address(&wallet, tallies, includes_empty, None) {
        by_label
            .entry(labelled.label)
            .or_default()
            .add(tally.amount_sats, tally.confirmations);
    }
    let mut entries = Vec::with_capacity(by_label.len());
    for (label, tally) in by_label {
        let mut entry = JsonObject::new();
        tally.push_to(&mut entry);
        entry.push("label", Json::string(label));
        entries.push(Json::Object(entry));
    }
    Ok(Json::Array(entries))
}
