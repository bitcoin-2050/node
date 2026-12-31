//! The wallets' lines in the log of the node, each after the name of its wallet.

use crate::logging::{LogCategory, on_one_line};

/// Which of the log categories a line belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletLogCategory {
    /// Always written.
    Default,
    /// `-debug=walletdb`: database writes and reads.
    WalletDatabase,
}

/// Writes one wallet line: `[name] message`.
pub fn log_wallet(category: WalletLogCategory, wallet_name: &str, message: &str) {
    let wallet_name = on_one_line(wallet_name);
    match category {
        WalletLogCategory::Default => crate::log_info!("[{wallet_name}] {message}"),
        WalletLogCategory::WalletDatabase => {
            crate::log_debug!(LogCategory::WalletDb, "[{wallet_name}] {message}");
        }
    }
}
