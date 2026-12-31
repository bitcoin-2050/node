//! The blocks that the wallets of a node that prunes have not read yet, above all during its first sync: nobody may ask a
//! wallet anything for hours, and no block may go before each has read it.

use std::collections::HashMap;
use std::sync::Arc;

use super::chain_source::PublishedWalletChain;
use super::context::{LoadedWallet, WalletContext};
use super::log::{WalletLogCategory, log_wallet};
use super::model::catch_up::CatchUpError;
use super::model::sync::BEST_BLOCK_WRITE_INTERVAL;
use super::notifications::{self, now_seconds};
use crate::services::chain_view::{PruneLockHolder, PublishedChain};

/// Holds from the pruning the blocks that the wallets loaded in `context` have not read: to call before the first block
/// is connected, and before [`UnreadBlocksReader::read`].
pub fn hold_unread_blocks(context: &WalletContext, chain: &PublishedChain) {
    let lowest_height = context
        .wallets_in_turn()
        .map(|loaded| last_height_kept(&loaded))
        .min();
    chain.publish_prune_lock(PruneLockHolder::Wallets, lowest_height);
}

/// Before a prune asked by hand: the wallets loaded in `context` read what they missed, and let go of it. Otherwise the
/// operator would be told that no block can go, and a moment later they could.
///
/// Not during the first sync: they may have hours to read, and what they have read is let go of as they do.
pub fn let_go_of_the_blocks_read(context: &WalletContext, chain: &PublishedChain) {
    let is_following = chain.tip().is_some_and(|tip| !chain.is_catching_up(&tip));
    if !is_following {
        return;
    }
    for loaded in context.wallets_in_turn() {
        let view = PublishedWalletChain::read_by(&loaded, chain);
        if let Err(error) = loaded.catch_up(&view, now_seconds()).map(drop) {
            // What it has not read stays: the thread goes on holding it.
            notifications::log_failure(loaded.name(), "pruneblockchain", &error);
            return;
        }
    }
    hold_for_those_behind(context, chain);
}

/// At the tip of the chain, a wallet has yet to read only the blocks that its box could not keep ([`super::news`]): these
/// are held, and nothing when no wallet is in that case.
fn hold_for_those_behind(context: &WalletContext, chain: &PublishedChain) {
    chain.publish_prune_lock_of_now(PruneLockHolder::Wallets, || {
        let wallets = context.wallets_in_turn();
        wallets
            .filter_map(|loaded| loaded.news().first_height_not_kept())
            .min()
    });
}

/// How long the blocks wait for a wallet that cannot read them: a disk may refuse for a moment, and the sync waits meanwhile once they take too much.
const MOST_SECONDS_WAITED_FOR_A_WALLET: u32 = 10 * 60;

/// A wallet that could not read.
#[derive(Debug, Clone, Copy)]
struct FailedWallet {
    since_seconds: u32,
    is_given_up: bool,
}

/// Reads the blocks for the wallets of a node that prunes, during its first sync. The sync may wait for it: should its
/// thread fail, it holds nothing any more.
pub struct UnreadBlocksReader {
    wallets: Arc<WalletContext>,
    chain: PublishedChain,
    /// The wallets that cannot read, by name.
    failed_wallets: HashMap<String, FailedWallet>,
    /// Whether blocks are held that some wallet may have yet to read: those of the first sync, and those that it had
    /// missed when the node started. The end of the first sync does not say that the wallets are there too.
    holds_unread_blocks: bool,
}

/// Where the wallets are after a look at them.
#[derive(Debug, Clone, Copy, Default)]
struct ReadingProgress {
    /// The lowest height from which one of them would go on if the node were killed now.
    lowest_height: Option<u32>,
    /// Whether one of them could not read, and is tried again.
    is_awaiting_a_wallet: bool,
}

impl UnreadBlocksReader {
    #[must_use]
    pub fn new(wallets: Arc<WalletContext>, chain: PublishedChain) -> UnreadBlocksReader {
        let holds_unread_blocks = chain.prune_lock_of(PruneLockHolder::Wallets).is_some();
        UnreadBlocksReader {
            wallets,
            chain,
            failed_wallets: HashMap::new(),
            holds_unread_blocks,
        }
    }

    /// While the node downloads the chain and prunes, brings the wallets to its tip, then lets go of the blocks that all
    /// of them have read; once more when the download has ended, for its last blocks. Afterwards they follow each block,
    /// far from what is pruned.
    pub fn read(&mut self, now: u32) {
        let Some(tip) = self.chain.tip() else {
            return;
        };
        if self.chain.prune_mode().is_none() {
            return;
        }
        let is_catching_up = self.chain.is_catching_up(&tip);
        self.holds_unread_blocks |= is_catching_up;
        let mut is_awaiting_a_wallet = false;
        if self.holds_unread_blocks {
            let Ok(progress) = self.read_to_the_tip(now) else {
                return;
            };
            self.let_go_from(progress.lowest_height);
            is_awaiting_a_wallet = progress.is_awaiting_a_wallet;
        }
        if !is_catching_up && !is_awaiting_a_wallet {
            self.holds_unread_blocks = false;
            hold_for_those_behind(&self.wallets, &self.chain);
        }
    }

    /// Brings to the tip every wallet that can read.
    ///
    /// # Errors
    ///
    /// [`CatchUpError::Abandoned`] alone: the node stops.
    fn read_to_the_tip(&mut self, now: u32) -> Result<ReadingProgress, CatchUpError> {
        let mut progress = ReadingProgress::default();
        for loaded in self.wallets.wallets_in_turn() {
            let view = PublishedWalletChain::read_by(&loaded, &self.chain);
            match loaded.catch_up(&view, now).map(drop) {
                Ok(()) => {
                    self.failed_wallets.remove(loaded.name());
                }
                Err(CatchUpError::Abandoned) => return Err(CatchUpError::Abandoned),
                Err(error) => {
                    if self.is_given_up(&loaded, &error, now) {
                        continue;
                    }
                    progress.is_awaiting_a_wallet = true;
                }
            }
            let height = last_height_kept(&loaded);
            let lowest = progress.lowest_height.unwrap_or(height);
            progress.lowest_height = Some(lowest.min(height));
        }
        Ok(progress)
    }

    /// Whether `loaded`, which could not read for `error`, is waited for no longer: the blocks to come are not held for it then, nor does the sync wait.
    /// Told when the wait begins and when it ends.
    fn is_given_up(&mut self, loaded: &LoadedWallet, error: &CatchUpError, now: u32) -> bool {
        // Nobody gives back a block that is gone.
        let is_hopeless = matches!(error, CatchUpError::BeyondPrunedData { .. });
        let failed = self
            .failed_wallets
            .entry(loaded.name().to_owned())
            .or_insert_with(|| {
                if !is_hopeless {
                    log_wait(loaded, error);
                }
                FailedWallet {
                    since_seconds: now,
                    is_given_up: false,
                }
            });
        let waited_seconds = now.saturating_sub(failed.since_seconds);
        let is_over = is_hopeless || waited_seconds >= MOST_SECONDS_WAITED_FOR_A_WALLET;
        if is_over && !failed.is_given_up {
            failed.is_given_up = true;
            log_failure(loaded, error);
        }
        is_over
    }

    fn let_go_from(&self, lowest_height: Option<u32>) {
        self.chain
            .publish_prune_lock(PruneLockHolder::Wallets, lowest_height);
    }
}

impl Drop for UnreadBlocksReader {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.let_go_from(None);
            crate::log_error!(
                "the thread that reads the blocks for the wallets failed: they are pruned without being read"
            );
        }
    }
}

fn log_wait(loaded: &LoadedWallet, error: &CatchUpError) {
    let waited_minutes = MOST_SECONDS_WAITED_FOR_A_WALLET / 60;
    log_wallet(
        WalletLogCategory::Default,
        loaded.name(),
        &format!(
            "error: the wallet cannot read the blocks of the first sync: {error}. They are kept for it for {waited_minutes} minutes, and it tries again every second"
        ),
    );
}

fn log_failure(loaded: &LoadedWallet, error: &CatchUpError) {
    log_wallet(
        WalletLogCategory::Default,
        loaded.name(),
        &format!(
            "error: the wallet cannot read the blocks of the first sync, which are pruned without it: {error}"
        ),
    );
}

/// The height from which `loaded` would go on if the node were killed now, or one under it: its file says its last block
/// at times only.
fn last_height_kept(loaded: &LoadedWallet) -> u32 {
    let last_block = loaded.lock().last_block();
    let height = last_block.map_or(0, |block| {
        block.height.saturating_sub(BEST_BLOCK_WRITE_INTERVAL)
    });
    u32::try_from(height).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::ChainName;
    use crate::genesis::genesis_block;
    use crate::wallet::model::LastBlock;
    use crate::wallet::model::test_support::test_wallet;
    use crate::wallet::options::WalletOptions;

    fn reader_that_holds(chain: &PublishedChain) -> UnreadBlocksReader {
        chain.publish_prune_lock(PruneLockHolder::Wallets, Some(700));
        let directory =
            crate::test_folders::own_folder().join("b2050-unread-blocks-without-wallets");
        let wallets =
            WalletContext::new(chain.chain(), &directory, None, WalletOptions::default()).unwrap();
        UnreadBlocksReader::new(Arc::new(wallets), chain.clone())
    }

    /// The sync would wait for ever for a thread that is no more.
    #[test]
    fn breaking_a_reader_whose_thread_fails_holds_nothing_any_more() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        let reader = reader_that_holds(&chain);
        let failed = std::thread::spawn(move || {
            let _reader = reader;
            panic!("a defect of the thread");
        });
        let defect = failed.join().unwrap_err();
        assert_eq!(defect.downcast_ref(), Some(&"a defect of the thread"));
        assert_eq!(chain.prune_lock(), None);
    }

    /// The wallets may have hours to read: the operator does not wait for them.
    #[test]
    fn neutral_a_prune_asked_during_the_first_sync_leaves_the_blocks_to_the_thread() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        let reader = reader_that_holds(&chain);
        let_go_of_the_blocks_read(&reader.wallets, &chain);
        assert_eq!(chain.prune_lock(), Some(700));
    }

    /// A node that stops writes its last state, and prunes after it.
    #[test]
    fn inverse_a_reader_that_ends_with_the_node_holds_to_the_end() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        drop(reader_that_holds(&chain));
        assert_eq!(chain.prune_lock(), Some(700));
    }

    /// Killed at once, the node finds in the wallet's file a last block that is up to 144 blocks old.
    #[test]
    fn derived_the_blocks_held_go_back_to_what_the_file_of_a_wallet_says() {
        let loaded = LoadedWallet::alone(test_wallet());
        assert_eq!(last_height_kept(&loaded), 0);
        let last_block = LastBlock {
            block_hash: genesis_block(ChainName::Regtest).header.block_hash(),
            height: 1_000,
        };
        loaded.lock().set_last_block(Some(last_block)).unwrap();
        assert_eq!(last_height_kept(&loaded), 856);
    }
}
