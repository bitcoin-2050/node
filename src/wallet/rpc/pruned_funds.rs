//! Payments that a wallet is told of without reading their blocks, which the node may have deleted:
//! `importprunedfunds`, `removeprunedfunds`; and `exportwatchonlywallet`.

use std::path::Path;

use bitcoin2050_primitives::{Hash256, Txid};

use super::spend::now_u32;
use super::{lock_synced, wallet_for_request};
use crate::partial_merkle_tree::TransactionsProof;
use crate::rpc::answers::{NOTHING, object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::methods::raw_signing::transaction_to_sign;
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::chain_view::ChainPlace;
use crate::wallet::log::{WalletLogCategory, log_wallet};
use crate::wallet::model::sync::BlockDate;
use crate::wallet::model::transaction::TransactionState;

const IMPORT_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required(
        "rawtransaction",
        ParamType::Hex,
        "The transaction that pays the wallet, in hexadecimal.",
    ),
    ParamSpec::required(
        "txoutproof",
        ParamType::Hex,
        "What gettxoutproof gave for it.",
    ),
];
const REMOVE_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "txid",
    ParamType::Hex,
    "The transaction to forget.",
)];
const EXPORT_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "destination",
    ParamType::String,
    "Where the file goes.",
)];
/// The name of the command that has to be asked for at the start.
const REMOVE_PRUNED_FUNDS_NAME: &str = "removeprunedfunds";

/// `importprunedfunds`.
pub const IMPORT_PRUNED_FUNDS: MethodSpec = MethodSpec {
    name: "importprunedfunds",
    category: Category::Wallet,
    params: &IMPORT_PARAMS,
    answers: &[NOTHING],
    summary: "Adds a payment to a wallet without reading the chain, for a node that no longer has the old blocks. The wallet has to know the address already. What spends that payment has to be added too, or the chain read from there.",
    handler: importprunedfunds,
};
/// `removeprunedfunds`.
pub const REMOVE_PRUNED_FUNDS: MethodSpec = MethodSpec {
    name: REMOVE_PRUNED_FUNDS_NAME,
    category: Category::Wallet,
    params: &REMOVE_PARAMS,
    answers: &[NOTHING],
    summary: "(DEPRECATED) A later version will no longer have it: it takes -deprecatedrpc=removeprunedfunds to be used.\nTakes a transaction out of the wallet, which changes what the wallet says it has. It undoes importprunedfunds.",
    handler: removeprunedfunds,
};
/// `exportwatchonlywallet`.
pub const EXPORT_WATCH_ONLY_WALLET: MethodSpec = MethodSpec {
    name: "exportwatchonlywallet",
    category: Category::Wallet,
    params: &EXPORT_PARAMS,
    answers: &[object(
        "",
        &[&[text("exported_file", "Where the wallet was written.")]],
        "",
    )],
    summary: "Writes a copy of the wallet that sees the payments and cannot spend: its public descriptors, its transactions and its labels. A descriptor whose last steps are hardened only gives the addresses made so far; the others give all of them. restorewallet opens the copy in another node.",
    handler: exportwatchonlywallet,
};

fn invalid(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidAddressOrKey, message)
}

fn wallet_error(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::WalletError, message)
}

fn importprunedfunds(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let transaction = transaction_to_sign(scope)?;
    let proof_bytes = scope.params.hex(1, "proof")?;
    let proof = TransactionsProof::decode(&proof_bytes)
        .map_err(|error| RpcError::new(RpcErrorCode::MiscError, &error.to_string()))?;
    let shown = proof
        .proved_transactions()
        .ok()
        .filter(|shown| shown.merkle_root == *proof.header.merkle_root.as_hash())
        .ok_or_else(|| invalid("Something wrong with merkleblock"))?;
    let mut wallet = lock_synced(scope, &loaded)?;
    let block_hash = proof.header.block_hash();
    let block = scope
        .context
        .chain
        .entry_of(&block_hash)
        .filter(|entry| entry.place == ChainPlace::Active)
        .ok_or_else(|| invalid("Block not found in chain"))?;
    let txid = transaction.txid();
    let position = shown
        .txids
        .iter()
        .position(|shown_txid| *shown_txid == txid);
    let position = position
        .and_then(|position| shown.positions.get(position))
        .ok_or_else(|| invalid("Transaction given doesn't exist in proof"))?;
    if !wallet.is_mine_transaction(&transaction) {
        return Err(invalid(
            "No addresses in wallet correspond to included transaction",
        ));
    }
    let state = TransactionState::Confirmed {
        block_hash,
        block_height: i32::try_from(block.height).unwrap_or(i32::MAX),
        position_in_block: i32::try_from(*position).unwrap_or(i32::MAX),
    };
    let block_date = BlockDate::Joining {
        time_seconds: proof.header.time,
    };
    wallet
        .keep_told_transaction(&transaction, state, block_date, now_u32())
        .map_err(|error| wallet_error(&format!("Error: the payment could not be kept: {error}")))?;
    Ok(Json::Null)
}

fn removeprunedfunds(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    if !scope
        .context
        .deprecated_methods
        .contains(REMOVE_PRUNED_FUNDS_NAME)
    {
        return Err(RpcError::new(
            RpcErrorCode::MethodDeprecated,
            "DEPRECATION WARNING: This feature will be removed in the next major release. Start the node with the `-deprecatedrpc=removeprunedfunds` option in order to use this.",
        ));
    }
    let mut wallet = lock_synced(scope, &loaded)?;
    let txid = Txid::from_hash(Hash256::from_bytes(scope.params.hash(0, "txid")?));
    let is_removed = wallet.remove_transaction(&txid).map_err(|error| {
        wallet_error(&format!("Error: the wallet could not be changed: {error}"))
    })?;
    if !is_removed {
        return Err(wallet_error(&format!(
            "Transaction {} does not belong to this wallet",
            txid.as_hash().to_display_hex()
        )));
    }
    Ok(Json::Null)
}

fn exportwatchonlywallet(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let text = scope.params.string(0)?;
    let mut wallet = lock_synced(scope, &loaded)?;
    // A locked wallet gives the addresses it has already derived.
    wallet.top_up_keypool(None).ok();
    if text.is_empty() {
        return Err(wallet_error("Error: Export destination cannot be empty"));
    }
    let destination = Path::new(text);
    if destination.exists() {
        return Err(wallet_error(&format!(
            "Error: Export destination '{text}' already exists"
        )));
    }
    if wallet.managers().is_empty() {
        return Err(wallet_error("Error: Wallet has no descriptors to export"));
    }
    let records = wallet
        .watch_only_records()
        .map_err(|error| wallet_error(&format!("Error: {error}")))?;
    super::wallet_context(scope)?
        .write_wallet_file(destination, &records)
        .map_err(|error| {
            let message = format!("Error: Could not create file '{text}'");
            log_wallet(
                WalletLogCategory::Default,
                loaded.name(),
                &format!("{message}: {error}"),
            );
            wallet_error(&message)
        })?;
    let mut answer = JsonObject::new();
    answer.push("exported_file", Json::string(text));
    Ok(Json::Object(answer))
}
