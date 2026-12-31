//! The wallets started with the node: the wallet directory checked, then each wallet of `-wallet`
//! and of the settings' list loaded; a wallet that does not load stops the start.

use std::path::Path;
use std::sync::Arc;

use super::arguments::WalletArguments;
use super::chain_source::want_blocks_since;
use super::context::{VERIFICATION_FAILED, WalletContext, WalletContextError};
use super::model::Wallet;
use crate::chain::ChainName;
use crate::logging::warn_at_the_start;
use crate::services::chain_view::PublishedChain;

/// The wallets of a node whose state file is `state_file`, or `None` under `--disablewallet`.
///
/// # Errors
///
/// The init error, as text.
pub fn start_wallets(
    arguments: &WalletArguments,
    chain: ChainName,
    state_file: &Path,
) -> Result<Option<Arc<WalletContext>>, String> {
    if arguments.is_disabled {
        return Ok(None);
    }
    let data_directory = state_file
        .parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let options = arguments.options().map_err(|error| error.message)?;
    let context = WalletContext::new(
        chain,
        data_directory,
        arguments.wallet_directory.as_deref(),
        options,
    )?;
    if arguments.opens_none {
        return Ok(Some(Arc::new(context)));
    }
    // The chain is published later: the wallets are brought to it then.
    let leave_unattached = |_wallet: &mut Wallet| -> Result<(), String> { Ok(()) };
    for name in context.startup_wallet_names(&arguments.wallets)? {
        context.finish_the_migration_of(&name);
        // A wallet moved away must not keep the node, and the others, from starting.
        let directory = context.wallet_path(&name);
        if !directory.exists() {
            warn_at_the_start(&format!(
                "No wallet at '{}': the node starts without it.",
                directory.display()
            ));
            continue;
        }
        // Its owner needs a node that runs to turn it into a new one.
        if let Some(way_out) = context.why_it_waits_for_a_migration(&name) {
            crate::log_warning!(
                "Skipping the wallet of '{}'. {way_out}",
                directory.display()
            );
            continue;
        }
        context
            .load_wallet(&name, None, &leave_unattached)
            .map_err(|error| {
                let told = context_error_text(&error);
                let reason = told.strip_prefix(VERIFICATION_FAILED);
                reason.map(str::to_owned).unwrap_or(told)
            })?;
    }
    Ok(Some(Arc::new(context)))
}

/// Has the node write the blocks to come that the wallets loaded in `context` will read of `chain`: to call before its
/// first block is connected.
pub fn want_blocks_of_loaded_wallets(context: &WalletContext, chain: &PublishedChain) {
    for loaded in context.wallets_in_turn() {
        let birth_time = loaded.lock().birth_time();
        want_blocks_since(chain, birth_time);
    }
}

fn context_error_text(error: &WalletContextError) -> String {
    match error {
        WalletContextError::NotFound(message)
        | WalletContextError::AlreadyLoaded(message)
        | WalletContextError::AlreadyExists(message)
        | WalletContextError::InvalidParameter(message)
        | WalletContextError::EncryptionFailed(message)
        | WalletContextError::Signer(message)
        | WalletContextError::Failed(message) => message.clone(),
    }
}
