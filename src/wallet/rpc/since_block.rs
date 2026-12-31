//! `listsinceblock`: what happened to the wallet since a block, and what a block that left the
//! chain took back.

use bitcoin2050_primitives::{Block, BlockHash, Hash256};

use super::transactions::{
    ConflictedTransactions, EntryDetail, ListingContext, list_transaction_entries,
};
use super::{label_from_value, lock_synced, wallet_for_request};
use crate::rpc::answers::{Answer, hex, list, object};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_answers::PAYMENT_OF_THE_WALLET;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::chain_view::{ChainEntry, ChainPlace, PublishedChain};
use crate::wallet::model::Wallet;
use crate::wallet::model::history::ChangeOutputs;

/// `lastblock` names the tip unless told otherwise.
const DEFAULT_TARGET_CONFIRMATIONS: i64 = 1;

const LIST_SINCE_BLOCK_PARAMS: [ParamSpec; 6] = [
    ParamSpec::optional(
        "blockhash",
        ParamType::String,
        "The block after which to begin; without it, everything is listed.",
    ),
    ParamSpec::optional(
        "target_confirmations",
        ParamType::Number,
        "How far from the end of the chain `lastblock` is: 1 for the last block. It leaves no transaction out.",
    ).or_value("1"),
    ParamSpec::optional("include_watchonly", ParamType::Bool, "No longer used").or_value("false"),
    ParamSpec::optional(
        "include_removed",
        ParamType::Bool,
        "Whether \"removed\" is given, with what the blocks that left the chain held\n(a node that deleted these blocks has less to say)",
    ).or_value("true"),
    ParamSpec::optional(
        "include_change",
        ParamType::Bool,
        "Whether the change is listed too.",
    ).or_value("false"),
    ParamSpec::optional(
        "label",
        ParamType::String,
        "Only what pays the addresses of this label.",
    ),
];

const LISTSINCEBLOCK_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        list(
            "transactions",
            &[object("", PAYMENT_OF_THE_WALLET, "")],
            "The transactions.",
        ),
        list(
            "removed",
            &[object("", PAYMENT_OF_THE_WALLET, "")],
            "What the blocks that left the chain held, in the same form.",
        )
        .if_any(),
        hex("lastblock", "The block to give to the next call."),
    ]],
    "",
)];

/// `listsinceblock`.
pub const LIST_SINCE_BLOCK: MethodSpec = MethodSpec {
    name: "listsinceblock",
    category: Category::Wallet,
    params: &LIST_SINCE_BLOCK_PARAMS,
    answers: LISTSINCEBLOCK_ANSWERS,
    summary: "Lists the transactions of the wallet since a block, or all of them.\nFor a block that left the chain, it begins where the two branches part.\nWith include_removed, \"removed\" has those that the blocks which left the chain held.",
    handler: listsinceblock,
};

/// The block asked, and the last block of its chain that is still in the active one.
struct Since {
    asked: ChainEntry,
    fork: ChainEntry,
}

/// The block named by the first parameter, none when absent or empty.
fn since_param(scope: &CallScope<'_>) -> Result<Option<Since>, RpcError> {
    if scope.params.get(0).is_none() || scope.params.string(0)?.is_empty() {
        return Ok(None);
    }
    let block_hash = BlockHash::from_hash(Hash256::from_bytes(scope.params.hash(0, "blockhash")?));
    let chain = &scope.context.chain;
    let not_found = || RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Block not found");
    let asked = chain.entry_of(&block_hash).ok_or_else(not_found)?;
    let fork = fork_of(chain, asked).ok_or_else(not_found)?;
    Ok(Some(Since { asked, fork }))
}

/// `block`, or the first of its ancestors that is in the active chain.
fn fork_of(chain: &PublishedChain, block: ChainEntry) -> Option<ChainEntry> {
    let mut candidate = block;
    while candidate.place != ChainPlace::Active {
        candidate = parent_of(chain, &candidate)?;
    }
    Some(candidate)
}

fn parent_of(chain: &PublishedChain, block: &ChainEntry) -> Option<ChainEntry> {
    chain.ancestor_at(block, block.height.checked_sub(1)?)
}

fn target_confirmations_param(scope: &CallScope<'_>) -> Result<i32, RpcError> {
    let target = scope.params.integer_or(1, DEFAULT_TARGET_CONFIRMATIONS)?;
    if target < 1 {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Invalid parameter",
        ));
    }
    Ok(i32::try_from(target).unwrap_or(i32::MAX))
}

fn listsinceblock(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let wallet = lock_synced(scope, &loaded)?;
    let since = since_param(scope)?;
    let target_confirmations = target_confirmations_param(scope)?;
    let includes_removed = scope.params.bool_or(3, true)?;
    let change = if scope.params.bool_or(4, false)? {
        ChangeOutputs::Listed
    } else {
        ChangeOutputs::LeftOut
    };
    let label_filter = match scope.params.get(5) {
        None => None,
        given @ Some(_) => Some(label_from_value(given)?),
    };
    let listing = ListingContext {
        wallet: &wallet,
        node: scope.context,
        detail: EntryDetail::WithTransaction,
        label_filter: label_filter.as_deref(),
        change,
        conflicted: ConflictedTransactions::LeftOut,
    };
    let mut answer = JsonObject::new();
    answer.push(
        "transactions",
        Json::Array(entries_since(&listing, since.as_ref())),
    );
    if includes_removed {
        let removed = entries_removed(scope, &listing, since.as_ref())?;
        answer.push("removed", Json::Array(removed));
    }
    answer.push(
        "lastblock",
        Json::string(&block_to_ask_next(scope, &wallet, target_confirmations)),
    );
    Ok(Json::Object(answer))
}

/// The entries of the transactions with fewer confirmations than the fork, all without one.
fn entries_since(listing: &ListingContext<'_>, since: Option<&Since>) -> Vec<Json> {
    let depth_of_fork = since.map(|since| {
        let fork_height = i32::try_from(since.fork.height).unwrap_or(i32::MAX);
        listing
            .wallet
            .last_block_height()
            .saturating_add(1)
            .saturating_sub(fork_height)
    });
    let mut entries = Vec::new();
    for transaction in listing.wallet.transactions().values() {
        let depth = listing.wallet.depth_of(transaction).saturating_abs();
        if depth_of_fork.is_none_or(|limit| depth < limit) {
            list_transaction_entries(listing, transaction, &mut entries);
        }
    }
    entries
}

/// The entries of the wallet's transactions in the blocks from the one asked back to the fork,
/// whatever became of them since.
fn entries_removed(
    scope: &CallScope<'_>,
    listing: &ListingContext<'_>,
    since: Option<&Since>,
) -> Result<Vec<Json>, RpcError> {
    let mut entries = Vec::new();
    let Some(since) = since else {
        return Ok(entries);
    };
    let listing = ListingContext {
        conflicted: ConflictedTransactions::Listed,
        ..*listing
    };
    let mut block = since.asked;
    while block.height > since.fork.height {
        for transaction in &read_detached_block(scope, &block)?.transactions {
            if let Some(known) = listing.wallet.transactions().get(&transaction.txid()) {
                list_transaction_entries(&listing, known, &mut entries);
            }
        }
        let Some(parent) = parent_of(&scope.context.chain, &block) else {
            break;
        };
        block = parent;
    }
    Ok(entries)
}

fn read_detached_block(scope: &CallScope<'_>, block: &ChainEntry) -> Result<Block, RpcError> {
    let unreadable = || RpcError::new(RpcErrorCode::InternalError, "Can't read block from disk");
    let bytes = scope
        .context
        .chain
        .read_block(block)
        .map_err(|_| unreadable())?;
    Block::decode_exact(&bytes).map_err(|_| unreadable())
}

/// The block to give to the next call: the one with `target_confirmations`, or the first block of
/// a chain that is still too short.
fn block_to_ask_next(scope: &CallScope<'_>, wallet: &Wallet, target_confirmations: i32) -> String {
    let next_height = wallet.last_block_height().saturating_add(1);
    let height = next_height.saturating_sub(target_confirmations).max(0);
    let chain = &scope.context.chain;
    let last_block = wallet
        .last_block()
        .and_then(|last| chain.entry_of(&last.block_hash));
    let height = u32::try_from(height).unwrap_or(0);
    let block = last_block
        .and_then(|last| chain.ancestor_at(&last, height))
        .or_else(|| chain.active_at(height));
    block.map_or_else(String::new, |entry| {
        entry.block_hash.as_hash().to_display_hex()
    })
}
