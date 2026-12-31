//! The wallet's history: its transactions, listed, one by one or since a block.

use std::collections::BTreeSet;

use bitcoin2050_primitives::{Hash256, Txid};
use serde_json::Value;

use super::addresses::parent_descriptors;
use super::wallets::append_last_processed_block;
use super::{label_from_value, lock_synced, wallet_for_request};
use crate::mempool::replacement::signals_replacement;
use crate::rpc::addresses::encode_destination;
use crate::rpc::answers::{Answer, NOTHING, amount, boolean, hex, list, number, object, text};
use crate::rpc::context::RpcContext;
use crate::rpc::deprecated;
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_answers::{
    LAST_PROCESSED_BLOCK, TRANSACTION_OF_THE_WALLET, WALLET_TRANSACTION,
};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::rpc::transaction_json::{TransactionDetail, push_transaction_hex, transaction_json};
use crate::wallet::model::Wallet;
use crate::wallet::model::history::{AbandonError, ChangeOutputs, OutputEntry};
use crate::wallet::model::transaction::{TransactionState, WalletTransaction};

/// How many entries `listtransactions` returns by default.
const LIST_TRANSACTIONS_DEFAULT_COUNT: i64 = 10;
/// The error for a txid the wallet does not hold.
const NOT_A_WALLET_TRANSACTION: &str = "Invalid or non-wallet transaction id";

const LIST_TRANSACTIONS_PARAMS: [ParamSpec; 4] = [
    ParamSpec::optional(
        "label",
        ParamType::String,
        "The label whose payments are wanted,\nor \"*\" for all of them.",
    ),
    ParamSpec::optional("count", ParamType::Number, "How many to list.").or_value("10"),
    ParamSpec::optional(
        "skip",
        ParamType::Number,
        "How many of the last ones to leave out.",
    )
    .or_value("0"),
    ParamSpec::optional("include_watchonly", ParamType::Bool, "No longer used").or_value("false"),
];

const LISTTRANSACTIONS_ANSWERS: &[Answer] = &[list(
    "",
    &[object(
        "",
        &[
            &[
                text("address", "The address.").if_any(),
                text("category", "send, receive, generate, immature or orphan."),
                amount(
                    "amount",
                    "What it gives to the address, in BTC; negative when the wallet pays.",
                ),
                text("label", "Its label.").if_any(),
                number("vout", "The place of the output in it."),
                amount(
                    "fee",
                    "The fee, in BTC, as a negative number, for a payment of the wallet.",
                )
                .if_any(),
            ],
            &WALLET_TRANSACTION,
            &[boolean("abandoned", "Whether the wallet gave it up.")],
        ],
        "",
    )],
    "",
)];

const GETTRANSACTION_ANSWERS: &[Answer] = &[object(
    "",
    &[
        &[
            amount("amount", "What the wallet gains or gives, in BTC."),
            amount(
                "fee",
                "The fee, in BTC, as a negative number, for a payment of the wallet.",
            )
            .if_any(),
        ],
        &WALLET_TRANSACTION,
        &[
            list(
                "details",
                &[object(
                    "",
                    &[&[
                        text("address", "The address.").if_any(),
                        text("category", "send, receive, generate, immature or orphan."),
                        amount("amount", "What the wallet gains or gives, in BTC."),
                        text("label", "Its label.").if_any(),
                        number("vout", "The place of the output in it."),
                        amount(
                            "fee",
                            "The fee, in BTC, as a negative number, for a payment of the wallet.",
                        )
                        .if_any(),
                        boolean("abandoned", "Whether the wallet gave it up."),
                        list(
                            "parent_descs",
                            &[text("", "")],
                            "The descriptors that gave the script.",
                        )
                        .if_any(),
                    ]],
                    "",
                )],
                "What it does to each address.",
            ),
            hex("hex", "The transaction, in hexadecimal."),
            object(
                "decoded",
                TRANSACTION_OF_THE_WALLET,
                "The transaction itself, when asked for.",
            )
            .if_any(),
        ],
        &LAST_PROCESSED_BLOCK,
    ],
    "",
)];

/// `listtransactions`.
pub const LIST_TRANSACTIONS: MethodSpec = MethodSpec {
    name: "listtransactions",
    category: Category::Wallet,
    params: &LIST_TRANSACTIONS_PARAMS,
    answers: LISTTRANSACTIONS_ANSWERS,
    summary: "Lists the last payments of the wallet; with a label, only what pays its addresses.",
    handler: listtransactions,
};

const GET_TRANSACTION_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required("txid", ParamType::Hex, "The transaction id"),
    ParamSpec::optional("include_watchonly", ParamType::Bool, "No longer used").or_value("false"),
    ParamSpec::optional(
        "verbose",
        ParamType::Bool,
        "Whether the transaction itself is read too, in `decoded`.",
    )
    .or_value("false"),
];

/// `gettransaction`.
pub const GET_TRANSACTION: MethodSpec = MethodSpec {
    name: "gettransaction",
    category: Category::Wallet,
    params: &GET_TRANSACTION_PARAMS,
    answers: GETTRANSACTION_ANSWERS,
    summary: "Tells all that the wallet knows of a transaction of its own.",
    handler: gettransaction,
};

const ABANDON_TRANSACTION_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "txid",
    ParamType::Hex,
    "The transaction id",
)];

/// `abandontransaction`.
pub const ABANDON_TRANSACTION: MethodSpec = MethodSpec {
    name: "abandontransaction",
    category: Category::Wallet,
    params: &ABANDON_TRANSACTION_PARAMS,
    answers: &[NOTHING],
    summary: "Gives up a transaction that no block has and that does not wait here: its coins may be spent again. Those that depend on it are given up too.",
    handler: abandontransaction,
};

/// Whether the transaction's own members are added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EntryDetail {
    /// Only the output's members (`gettransaction`'s `details`).
    OutputOnly,
    /// The output's and the transaction's (`listtransactions`).
    WithTransaction,
}

/// The transaction's members added to `entry`.
fn push_transaction_members(
    entry: &mut JsonObject,
    wallet: &Wallet,
    wallet_transaction: &WalletTransaction,
    node: &RpcContext,
) {
    entry.push(
        "confirmations",
        Json::signed(i64::from(wallet.depth_of(wallet_transaction))),
    );
    if wallet_transaction.is_coinbase() {
        entry.push("generated", Json::Bool(true));
    }
    if let TransactionState::Confirmed {
        block_hash,
        block_height,
        position_in_block,
    } = wallet_transaction.state
    {
        entry.push(
            "blockhash",
            Json::string(&block_hash.as_hash().to_display_hex()),
        );
        entry.push("blockheight", Json::signed(i64::from(block_height)));
        entry.push("blockindex", Json::signed(i64::from(position_in_block)));
        let block_time = node
            .chain
            .entry_of(&block_hash)
            .map_or(0, |block| block.header.time);
        entry.push("blocktime", Json::unsigned(u64::from(block_time)));
    } else {
        let is_trusted = wallet.is_trusted(wallet_transaction, &mut BTreeSet::new());
        entry.push("trusted", Json::Bool(is_trusted));
    }
    push_identity_members(entry, wallet, wallet_transaction);
    if deprecated::is_kept(node, deprecated::REPLACEABILITY) {
        let is_unconfirmed = wallet.depth_of(wallet_transaction) <= 0;
        let word = if is_unconfirmed {
            replaceability_word(node, wallet_transaction)
        } else {
            "no"
        };
        entry.push("bip125-replaceable", Json::string(word));
    }
    push_optional_strings(entry, wallet_transaction);
}

/// Whether a payment that waits says that it may be replaced: `unknown` when it is not in the mempool, where what it spends
/// would tell.
fn replaceability_word(node: &RpcContext, wallet_transaction: &WalletTransaction) -> &'static str {
    let transaction = &wallet_transaction.transaction;
    let is_replaceable = match node.mempool.as_ref() {
        Some(client) => {
            let mempool = client.shared().read();
            mempool.replaceability_of(transaction, &wallet_transaction.txid)
        }
        None => signals_replacement(transaction).then_some(true),
    };
    match is_replaceable {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

/// The txid, wtxid, conflicts and times.
fn push_identity_members(
    entry: &mut JsonObject,
    wallet: &Wallet,
    wallet_transaction: &WalletTransaction,
) {
    entry.push(
        "txid",
        Json::string(&wallet_transaction.txid.as_hash().to_display_hex()),
    );
    entry.push(
        "wtxid",
        Json::string(&wallet_transaction.wtxid.as_hash().to_display_hex()),
    );
    let other_forms = wallet_transaction.other_forms.keys();
    let alternate_wtxids = other_forms
        .map(|wtxid| Json::string(&wtxid.as_hash().to_display_hex()))
        .collect();
    entry.push("alternate_wtxids", Json::Array(alternate_wtxids));
    let conflicts = wallet
        .conflicts_of(wallet_transaction)
        .iter()
        .map(|txid| Json::string(&txid.as_hash().to_display_hex()))
        .collect();
    entry.push("walletconflicts", Json::Array(conflicts));
    let rivals = wallet
        .mempool_rivals_of(&wallet_transaction.txid)
        .map(|txid| Json::string(&txid.as_hash().to_display_hex()))
        .collect();
    entry.push("mempoolconflicts", Json::Array(rivals));
    entry.push(
        "time",
        Json::unsigned(u64::from(wallet_transaction.transaction_time())),
    );
    entry.push(
        "timereceived",
        Json::unsigned(u64::from(wallet_transaction.time_received)),
    );
}

/// The comment, recipient comment and replacement links, when set.
fn push_optional_strings(entry: &mut JsonObject, wallet_transaction: &WalletTransaction) {
    if let Some(comment) = &wallet_transaction.comment {
        entry.push("comment", Json::string(comment));
    }
    if let Some(comment_to) = &wallet_transaction.comment_to {
        entry.push("to", Json::string(comment_to));
    }
    if let Some(replaces) = wallet_transaction.replaces_txid {
        entry.push(
            "replaces_txid",
            Json::string(&replaces.as_hash().to_display_hex()),
        );
    }
    if let Some(replaced_by) = wallet_transaction.replaced_by_txid {
        entry.push(
            "replaced_by_txid",
            Json::string(&replaced_by.as_hash().to_display_hex()),
        );
    }
}

/// The label of `output`'s address, when its book entry has one (change entries skipped).
fn label_of(wallet: &Wallet, output: &OutputEntry) -> Option<String> {
    let destination = output.destination.as_ref()?;
    let address = encode_destination(destination, wallet.chain());
    wallet.address_book().get(&address)?.label.clone()
}

/// The category of a received output: a coinbase is `orphan` out of the chain, `immature` before
/// maturity, `generate` after; anything else is `receive`.
fn received_category(wallet: &Wallet, wallet_transaction: &WalletTransaction) -> &'static str {
    if !wallet_transaction.is_coinbase() {
        return "receive";
    }
    if wallet.depth_of(wallet_transaction) < 1 {
        return "orphan";
    }
    if wallet.is_immature_coinbase(wallet_transaction) {
        return "immature";
    }
    "generate"
}

/// Whether what a transaction pays the wallet is listed once a block conflicts with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConflictedTransactions {
    LeftOut,
    Listed,
}

/// What the listing reads and writes.
#[derive(Clone, Copy)]
pub(super) struct ListingContext<'call> {
    pub(super) wallet: &'call Wallet,
    pub(super) node: &'call RpcContext,
    pub(super) detail: EntryDetail,
    pub(super) label_filter: Option<&'call str>,
    pub(super) change: ChangeOutputs,
    pub(super) conflicted: ConflictedTransactions,
}

/// One entry per output sent (unless a label filters), then one per output received.
pub(super) fn list_transaction_entries(
    listing: &ListingContext<'_>,
    wallet_transaction: &WalletTransaction,
    entries: &mut Vec<Json>,
) {
    let amounts = listing
        .wallet
        .amounts_of(wallet_transaction, listing.change);
    if listing.label_filter.is_none() {
        for sent in &amounts.sent {
            entries.push(Json::Object(sent_entry(
                listing,
                wallet_transaction,
                sent,
                amounts.fee_sats,
            )));
        }
    }
    // The node lists received outputs from a depth of 0: not those a block conflicts with.
    let is_left_out = listing.conflicted == ConflictedTransactions::LeftOut
        && listing.wallet.depth_of(wallet_transaction) < 0;
    if amounts.received.is_empty() || is_left_out {
        return;
    }
    for received in &amounts.received {
        let label = label_of(listing.wallet, received);
        if let Some(filter) = listing.label_filter
            && label.as_deref().unwrap_or("") != filter
        {
            continue;
        }
        entries.push(Json::Object(received_entry(
            listing,
            wallet_transaction,
            received,
            label,
        )));
    }
}

fn push_address(entry: &mut JsonObject, wallet: &Wallet, output: &OutputEntry) {
    if let Some(destination) = &output.destination {
        entry.push(
            "address",
            Json::string(&encode_destination(destination, wallet.chain())),
        );
    }
}

fn sent_entry(
    listing: &ListingContext<'_>,
    wallet_transaction: &WalletTransaction,
    sent: &OutputEntry,
    fee_sats: i64,
) -> JsonObject {
    let mut entry = JsonObject::new();
    push_address(&mut entry, listing.wallet, sent);
    entry.push("category", Json::string("send"));
    entry.push("amount", Json::amount(sent.amount_sats.saturating_neg()));
    if let Some(label) = label_of(listing.wallet, sent) {
        entry.push("label", Json::string(&label));
    }
    entry.push("vout", Json::unsigned(u64::from(sent.vout)));
    entry.push("fee", Json::amount(fee_sats.saturating_neg()));
    if listing.detail == EntryDetail::WithTransaction {
        push_transaction_members(&mut entry, listing.wallet, wallet_transaction, listing.node);
    }
    entry.push(
        "abandoned",
        Json::Bool(wallet_transaction.state.is_abandoned()),
    );
    entry
}

fn received_entry(
    listing: &ListingContext<'_>,
    wallet_transaction: &WalletTransaction,
    received: &OutputEntry,
    label: Option<String>,
) -> JsonObject {
    let mut entry = JsonObject::new();
    push_address(&mut entry, listing.wallet, received);
    let parents = parent_descriptors(listing.wallet, &received.script_pubkey)
        .into_iter()
        .map(|text| Json::string(&text))
        .collect();
    entry.push("parent_descs", Json::Array(parents));
    entry.push(
        "category",
        Json::string(received_category(listing.wallet, wallet_transaction)),
    );
    entry.push("amount", Json::amount(received.amount_sats));
    if let Some(label) = label {
        entry.push("label", Json::string(&label));
    }
    entry.push("vout", Json::unsigned(u64::from(received.vout)));
    entry.push(
        "abandoned",
        Json::Bool(wallet_transaction.state.is_abandoned()),
    );
    if listing.detail == EntryDetail::WithTransaction {
        push_transaction_members(&mut entry, listing.wallet, wallet_transaction, listing.node);
    }
    entry
}

/// A count or skip of `listtransactions`, refused negative.
fn non_negative_param(
    scope: &CallScope<'_>,
    position: usize,
    default: i64,
    negative_message: &str,
) -> Result<usize, RpcError> {
    let value = scope.params.integer_or(position, default)?;
    let value = i32::try_from(value)
        .map_err(|_| RpcError::new(RpcErrorCode::MiscError, "JSON integer out of range"))?;
    usize::try_from(value)
        .map_err(|_| RpcError::new(RpcErrorCode::InvalidParameter, negative_message))
}

/// `listtransactions`' label filter: none for absent or `*`, refused when empty.
fn label_filter_param(scope: &CallScope<'_>) -> Result<Option<String>, RpcError> {
    let Some(value) = scope.params.get(0) else {
        return Ok(None);
    };
    if value == &Value::String("*".to_owned()) {
        return Ok(None);
    }
    let label = label_from_value(Some(value))?;
    if label.is_empty() {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Label argument must be a valid label name or \"*\".",
        ));
    }
    Ok(Some(label))
}

fn listtransactions(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let wallet = lock_synced(scope, &loaded)?;
    let label_filter = label_filter_param(scope)?;
    let count = non_negative_param(scope, 1, LIST_TRANSACTIONS_DEFAULT_COUNT, "Negative count")?;
    let skip = non_negative_param(scope, 2, 0, "Negative from")?;
    let listing = ListingContext {
        wallet: &wallet,
        node: scope.context,
        detail: EntryDetail::WithTransaction,
        label_filter: label_filter.as_deref(),
        change: ChangeOutputs::LeftOut,
        conflicted: ConflictedTransactions::LeftOut,
    };
    let wanted = count.saturating_add(skip);
    let mut newest_first = Vec::new();
    for wallet_transaction in wallet.ordered_transactions().into_iter().rev() {
        list_transaction_entries(&listing, wallet_transaction, &mut newest_first);
        if newest_first.len() >= wanted {
            break;
        }
    }
    let first = skip.min(newest_first.len());
    let last = first.saturating_add(count).min(newest_first.len());
    let mut page: Vec<Json> = newest_first.drain(first..last).collect();
    page.reverse();
    Ok(Json::Array(page))
}

/// A txid parameter at `position`.
fn txid_param(scope: &CallScope<'_>, position: usize) -> Result<Txid, RpcError> {
    let bytes = scope.params.hash(position, "txid")?;
    Ok(Txid::from_hash(Hash256::from_bytes(bytes)))
}

fn gettransaction(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let wallet = lock_synced(scope, &loaded)?;
    let txid = txid_param(scope, 0)?;
    let is_verbose = match scope.params.get(2) {
        None => false,
        Some(Value::Bool(flag)) => *flag,
        Some(other) => return Err(type_error(other, "bool")),
    };
    let Some(wallet_transaction) = wallet.transactions().get(&txid) else {
        return Err(RpcError::new(
            RpcErrorCode::InvalidAddressOrKey,
            NOT_A_WALLET_TRANSACTION,
        ));
    };
    let mut entry = transaction_summary(&wallet, wallet_transaction);
    push_transaction_members(&mut entry, &wallet, wallet_transaction, scope.context);
    let listing = ListingContext {
        wallet: &wallet,
        node: scope.context,
        detail: EntryDetail::OutputOnly,
        label_filter: None,
        change: ChangeOutputs::LeftOut,
        conflicted: ConflictedTransactions::LeftOut,
    };
    let mut details = Vec::new();
    list_transaction_entries(&listing, wallet_transaction, &mut details);
    entry.push("details", Json::Array(details));
    push_transaction_hex(&mut entry, &wallet_transaction.transaction);
    if is_verbose {
        entry.push("decoded", decoded_with_change(&wallet, wallet_transaction));
    }
    append_last_processed_block(&mut entry, &wallet);
    Ok(Json::Object(entry))
}

/// `gettransaction`'s `amount` (credit less debit, less the fee) and `fee`, when the wallet funded
/// the transaction.
fn transaction_summary(wallet: &Wallet, wallet_transaction: &WalletTransaction) -> JsonObject {
    let transaction = &wallet_transaction.transaction;
    let credit_sats = wallet.mature_credit_of(wallet_transaction);
    let debit_sats = wallet.debit_of(transaction);
    let net_sats = credit_sats.saturating_sub(debit_sats);
    let is_from_me = wallet.is_from_me(transaction);
    let mut output_total_sats: i64 = 0;
    for output in &transaction.outputs {
        output_total_sats = output_total_sats.saturating_add(output.value.0);
    }
    let fee_sats = if is_from_me {
        output_total_sats.saturating_sub(debit_sats)
    } else {
        0
    };
    let mut entry = JsonObject::new();
    entry.push("amount", Json::amount(net_sats.saturating_sub(fee_sats)));
    if is_from_me {
        entry.push("fee", Json::amount(fee_sats));
    }
    entry
}

/// The decoded transaction, each change output marked `ischange`.
fn decoded_with_change(wallet: &Wallet, wallet_transaction: &WalletTransaction) -> Json {
    let transaction = &wallet_transaction.transaction;
    let mut decoded = transaction_json(
        transaction,
        None,
        TransactionDetail::Details,
        wallet.chain(),
    );
    if let Some(Json::Array(outputs)) = decoded.get_mut("vout") {
        for (output_json, output) in outputs.iter_mut().zip(&transaction.outputs) {
            let is_change = wallet.is_change_script(&output.script_pubkey);
            if let (Json::Object(object), true) = (output_json, is_change) {
                object.push("ischange", Json::Bool(true));
            }
        }
    }
    Json::Object(decoded)
}

fn abandontransaction(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = lock_synced(scope, &loaded)?;
    let txid = txid_param(scope, 0)?;
    match wallet.abandon_transaction(&txid) {
        Ok(()) => Ok(Json::Null),
        Err(AbandonError::Unknown) => Err(RpcError::new(
            RpcErrorCode::InvalidAddressOrKey,
            NOT_A_WALLET_TRANSACTION,
        )),
        Err(AbandonError::NotEligible) => Err(RpcError::new(
            RpcErrorCode::InvalidAddressOrKey,
            "Transaction not eligible for abandonment",
        )),
        Err(AbandonError::Wallet(error)) => Err(RpcError::new(
            RpcErrorCode::WalletError,
            &format!("Error: the wallet could not record the abandonment: {error}"),
        )),
    }
}
