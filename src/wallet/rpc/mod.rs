//! The wallet's RPC methods, category `wallet`, and what they share: the wallet a request names,
//! the unlock check, labels.

pub mod addresses;
pub mod bump;
pub mod coins;
pub mod descriptors;
pub mod encrypt;
mod finish;
mod fund;
mod fund_options;
pub mod funded;
pub mod groupings;
pub mod hd_keys;
pub mod labels;
pub mod messages;
pub mod migrate;
mod option_members;
pub mod pruned_funds;
pub mod psbt;
pub mod raw_signing;
pub mod received;
pub mod rescan;
pub mod restore;
pub mod sendall;
pub mod signer;
pub mod since_block;
pub mod spend;
pub mod spend_environment;
#[cfg(test)]
mod submission_tests;
#[cfg(test)]
mod tests;
pub mod transactions;
pub mod wallets;

use std::sync::{Arc, MutexGuard};

use serde_json::Value;

use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, MethodSpec};
use crate::wallet::chain_source::PublishedWalletChain;
use crate::wallet::context::{LoadedWallet, WalletContext, WalletContextError};
use crate::wallet::model::Wallet;
use crate::wallet::model::catch_up::{BEYOND_PRUNED_DATA, CatchUpError};
use crate::wallet::resubmission::WalletResubmitter;

/// Every wallet method.
pub const METHODS: &[MethodSpec] = &[
    wallets::CREATE_WALLET,
    wallets::LOAD_WALLET,
    wallets::UNLOAD_WALLET,
    wallets::LIST_WALLETS,
    wallets::LIST_WALLET_DIRECTORY,
    wallets::GET_WALLET_INFO,
    wallets::BACKUP_WALLET,
    restore::RESTORE_WALLET,
    migrate::MIGRATE_WALLET,
    addresses::GET_NEW_ADDRESS,
    addresses::GET_RAW_CHANGE_ADDRESS,
    addresses::GET_ADDRESS_INFO,
    addresses::KEYPOOL_REFILL,
    labels::SET_LABEL,
    labels::GET_ADDRESSES_BY_LABEL,
    labels::LIST_LABELS,
    groupings::LIST_ADDRESS_GROUPINGS,
    messages::SIGN_MESSAGE,
    received::GET_RECEIVED_BY_ADDRESS,
    received::GET_RECEIVED_BY_LABEL,
    received::LIST_RECEIVED_BY_ADDRESS,
    received::LIST_RECEIVED_BY_LABEL,
    coins::GET_BALANCE,
    coins::GET_BALANCES,
    coins::LIST_UNSPENT,
    coins::LOCK_UNSPENT,
    coins::LIST_LOCK_UNSPENT,
    transactions::LIST_TRANSACTIONS,
    since_block::LIST_SINCE_BLOCK,
    transactions::GET_TRANSACTION,
    transactions::ABANDON_TRANSACTION,
    spend::SEND_TO_ADDRESS,
    spend::SEND_MANY,
    sendall::SEND_ALL,
    funded::SEND,
    funded::FUND_RAW_TRANSACTION,
    funded::WALLET_CREATE_FUNDED_PSBT,
    raw_signing::SIGN_RAW_TRANSACTION_WITH_WALLET,
    raw_signing::SIMULATE_RAW_TRANSACTION,
    bump::BUMP_FEE,
    bump::PSBT_BUMP_FEE,
    psbt::WALLET_PROCESS_PSBT,
    descriptors::LIST_DESCRIPTORS,
    hd_keys::GET_HD_KEYS,
    hd_keys::ADD_HD_KEY,
    hd_keys::DERIVE_HD_KEY,
    hd_keys::CREATE_WALLET_DESCRIPTOR,
    hd_keys::SET_WALLET_FLAG,
    pruned_funds::IMPORT_PRUNED_FUNDS,
    pruned_funds::REMOVE_PRUNED_FUNDS,
    pruned_funds::EXPORT_WATCH_ONLY_WALLET,
    signer::WALLET_DISPLAY_ADDRESS,
    descriptors::IMPORT_DESCRIPTORS,
    rescan::RESCAN_BLOCKCHAIN,
    rescan::ABORT_RESCAN,
    encrypt::ENCRYPT_WALLET,
    encrypt::WALLET_PASSPHRASE,
    encrypt::WALLET_LOCK,
    encrypt::WALLET_PASSPHRASE_CHANGE,
];

/// The text when the request names no wallet and none is loaded.
const NO_WALLET_LOADED: &str = "No wallet is loaded. Load a wallet using loadwallet or create a new one with createwallet. (Note: A default wallet is no longer automatically created)";
/// The text when several are loaded.
const MULTIPLE_WALLETS_LOADED: &str = "Multiple wallets are loaded. Please select which wallet to use by requesting the RPC through the /wallet/<walletname> URI path.";
/// The text when the named wallet is not loaded.
const WALLET_NOT_LOADED: &str = "Requested wallet does not exist or is not loaded";
/// The text when a locked wallet is asked for its keys.
pub const UNLOCK_NEEDED: &str =
    "Error: Please enter the wallet passphrase with walletpassphrase first.";

/// The wallets, or "Method not found" when the node runs without them.
///
/// # Errors
///
/// [`RpcErrorCode::MethodNotFound`].
pub fn wallet_context<'scope>(
    scope: &CallScope<'scope>,
) -> Result<&'scope Arc<WalletContext>, RpcError> {
    scope
        .context
        .wallets
        .as_ref()
        .ok_or_else(|| RpcError::new(RpcErrorCode::MethodNotFound, "Method not found"))
}

/// The wallet of the `/wallet/<name>` path, else the only one loaded.
///
/// # Errors
///
/// The -18 and -19 errors.
pub fn wallet_for_request(scope: &CallScope<'_>) -> Result<Arc<LoadedWallet>, RpcError> {
    let context = wallet_context(scope)?;
    if let Some(name) = scope.wallet_endpoint {
        return context
            .wallet(name)
            .ok_or_else(|| RpcError::new(RpcErrorCode::WalletNotFound, WALLET_NOT_LOADED));
    }
    let wallets = context.wallets();
    match wallets.as_slice() {
        [only] => Ok(Arc::clone(only)),
        [] => Err(RpcError::new(
            RpcErrorCode::WalletNotFound,
            NO_WALLET_LOADED,
        )),
        _ => Err(RpcError::new(
            RpcErrorCode::WalletNotSpecified,
            MULTIPLE_WALLETS_LOADED,
        )),
    }
}

/// Refuses when `wallet`, that of `loaded`, is locked, after the relock time is applied.
///
/// # Errors
///
/// [`RpcErrorCode::WalletUnlockNeeded`].
pub fn ensure_unlocked(loaded: &LoadedWallet, wallet: &mut Wallet) -> Result<(), RpcError> {
    loaded.relock_if_expired(wallet, crate::clock::since_1970());
    if wallet.is_locked() {
        return Err(RpcError::new(
            RpcErrorCode::WalletUnlockNeeded,
            UNLOCK_NEEDED,
        ));
    }
    Ok(())
}

/// `loaded`, locked, for a call that needs what it holds: its first submission made, so that it
/// knows the mempool, then `block_until_synced`.
///
/// # Errors
///
/// `block_until_synced`'s.
pub fn lock_synced<'loaded>(
    scope: &CallScope<'_>,
    loaded: &'loaded LoadedWallet,
) -> Result<MutexGuard<'loaded, Wallet>, RpcError> {
    if let Some(resubmitter) = resubmitter_of(scope) {
        resubmitter.prepare_first_answer(loaded);
    }
    block_until_synced(scope, loaded)
}

fn resubmitter_of(scope: &CallScope<'_>) -> Option<WalletResubmitter> {
    Some(WalletResubmitter {
        wallets: Arc::clone(scope.context.wallets.as_ref()?),
        chain: scope.context.chain.clone(),
        mempool: scope.context.mempool.clone()?,
    })
}

/// The payments of the wallets just loaded given to the mempool, for a block about to be made to hold them.
pub(crate) fn send_what_waits_since_the_start(scope: &CallScope<'_>) {
    let Some(resubmitter) = resubmitter_of(scope) else {
        return;
    };
    for loaded in resubmitter.wallets.wallets_in_turn() {
        resubmitter.prepare_first_answer(&loaded);
    }
}

/// `loaded`, whose blocks were just read again, made to know the mempool too before the command ends: the next address that it gives would be
/// one that a waiting payment pays.
pub(super) fn know_the_mempool_again(scope: &CallScope<'_>, loaded: &LoadedWallet) {
    loaded.note_blocks_read_again();
    if let Some(resubmitter) = resubmitter_of(scope) {
        resubmitter.prepare_first_answer(loaded);
    }
}

/// The wallet brought up to the node's active chain before it answers, from the node's block files
/// if it missed blocks.
///
/// # Errors
///
/// The -4 prune error when a missed block is pruned.
fn block_until_synced<'loaded>(
    scope: &CallScope<'_>,
    loaded: &'loaded LoadedWallet,
) -> Result<MutexGuard<'loaded, Wallet>, RpcError> {
    let chain = PublishedWalletChain::read_by(loaded, &scope.context.chain);
    let now = u32::try_from(crate::rpc::methods::now_seconds()).unwrap_or(u32::MAX);
    match loaded.catch_up(&chain, now) {
        Ok(wallet) => Ok(wallet),
        Err(CatchUpError::Abandoned) if loaded.is_unloading() => Err(RpcError::new(
            RpcErrorCode::WalletNotFound,
            WALLET_NOT_LOADED,
        )),
        Err(CatchUpError::Abandoned) => Err(RpcError::new(
            RpcErrorCode::ClientNotConnected,
            "Shutting down",
        )),
        Err(CatchUpError::BeyondPrunedData { .. }) => {
            Err(RpcError::new(RpcErrorCode::WalletError, BEYOND_PRUNED_DATA))
        }
        Err(CatchUpError::Unreadable { height, reason }) => Err(RpcError::new(
            RpcErrorCode::WalletError,
            &format!("Error: the wallet could not read block {height}: {reason}"),
        )),
        Err(CatchUpError::Wallet(error)) => Err(RpcError::new(
            RpcErrorCode::WalletError,
            &format!("Error: the wallet could not record the chain: {error}"),
        )),
    }
}

/// Null is the empty label, `*` is refused.
///
/// # Errors
///
/// [`RpcErrorCode::WalletInvalidLabelName`], or a type error.
pub fn label_from_value(value: Option<&Value>) -> Result<String, RpcError> {
    let Some(value) = value else {
        return Ok(String::new());
    };
    let Value::String(label) = value else {
        return Err(crate::rpc::params::type_error(value, "string"));
    };
    if label == "*" {
        return Err(RpcError::new(
            RpcErrorCode::WalletInvalidLabelName,
            "Invalid label name",
        ));
    }
    Ok(label.clone())
}

/// A context error with the code.
#[must_use]
pub fn context_error(error: WalletContextError) -> RpcError {
    let (code, message) = match error {
        WalletContextError::NotFound(message) => (RpcErrorCode::WalletNotFound, message),
        WalletContextError::AlreadyLoaded(message) => (RpcErrorCode::WalletAlreadyLoaded, message),
        WalletContextError::AlreadyExists(message) => (RpcErrorCode::WalletAlreadyExists, message),
        WalletContextError::InvalidParameter(message) => (RpcErrorCode::InvalidParameter, message),
        WalletContextError::EncryptionFailed(message) => {
            (RpcErrorCode::WalletEncryptionFailed, message)
        }
        WalletContextError::Signer(message) => (RpcErrorCode::MiscError, message),
        WalletContextError::Failed(message) => (RpcErrorCode::WalletError, message),
    };
    RpcError::new(code, &message)
}

/// The clock, in seconds since 1970, as an unsigned time.
#[must_use]
pub fn now_unsigned() -> u64 {
    u64::try_from(crate::rpc::methods::now_seconds()).unwrap_or(0)
}

/// The warnings member the node adds when there are some.
pub fn push_warnings(object: &mut crate::rpc::json::JsonObject, warnings: &[String]) {
    if warnings.is_empty() {
        return;
    }
    let texts = warnings
        .iter()
        .map(|warning| crate::rpc::json::Json::string(warning))
        .collect();
    object.push("warnings", crate::rpc::json::Json::Array(texts));
}
