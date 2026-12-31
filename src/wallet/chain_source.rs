//! The node's published chain as the wallets read it ([`WalletChain`]): the active blocks, the
//! blocks off it, and their bytes from the node's block files.

use bitcoin2050_primitives::{Block, BlockHash};

use super::context::LoadedWallet;
use super::model::LastBlock;
use super::model::catch_up::{BlockUnavailable, ChainBlock, TIMESTAMP_WINDOW_SECONDS, WalletChain};
use crate::genesis::genesis_block;
use crate::logging::LogCategory;
use crate::services::chain_view::{ChainEntry, ChainPlace, PublishedChain, ReadFailure};

/// Has the node write every block to come that may pay a wallet whose first key was made at `birth_time`; every block for
/// one without a key, which reads them all. To call before the wallet is brought to the tip of `chain`: a node that
/// prunes may have connected a block since without writing it.
pub fn want_blocks_since(chain: &PublishedChain, birth_time: Option<u64>) {
    let Some(birth_time) = birth_time else {
        chain.blocks_wanted().want_every_block();
        return;
    };
    let birth_time_seconds = i64::try_from(birth_time).unwrap_or(i64::MAX);
    chain
        .blocks_wanted()
        .want_from(birth_time_seconds.saturating_sub(TIMESTAMP_WINDOW_SECONDS));
}

/// The published chain, read by a wallet.
#[derive(Debug, Clone, Copy)]
pub struct PublishedWalletChain<'chain> {
    chain: &'chain PublishedChain,
    /// `None` for a wallet being loaded.
    reader: Option<&'chain LoadedWallet>,
}

impl<'chain> PublishedWalletChain<'chain> {
    /// The view of `chain` that `reader` has.
    #[must_use]
    pub const fn read_by(
        reader: &'chain LoadedWallet,
        chain: &'chain PublishedChain,
    ) -> PublishedWalletChain<'chain> {
        PublishedWalletChain {
            chain,
            reader: Some(reader),
        }
    }

    /// The view of `chain` that a wallet being loaded has.
    #[must_use]
    pub const fn read_at_loading(chain: &'chain PublishedChain) -> PublishedWalletChain<'chain> {
        PublishedWalletChain {
            chain,
            reader: None,
        }
    }
}

/// The wallet's location of `entry`; `None` for a height beyond the wallet's heights.
fn chain_block_of(entry: &ChainEntry) -> Option<ChainBlock> {
    Some(ChainBlock {
        block_hash: entry.block_hash,
        height: i32::try_from(entry.height).ok()?,
        previous_hash: entry.header.previous_block_hash,
    })
}

impl WalletChain for PublishedWalletChain<'_> {
    fn is_scan_abandoned(&self) -> bool {
        self.chain.is_shutting_down() || self.reader.is_some_and(LoadedWallet::is_unloading)
    }

    fn has_block_filters(&self) -> bool {
        self.chain.block_filters().is_some()
    }

    fn has_filter_of(&self, block: &ChainBlock) -> bool {
        let index = self.chain.block_filters();
        index.is_some_and(|index| index.header_of(&block.block_hash).is_some())
    }

    fn may_have_one_of(&self, block: &ChainBlock, scripts: &[Vec<u8>]) -> Option<bool> {
        let index = self.chain.block_filters()?;
        let ChainBlock {
            block_hash, height, ..
        } = block;
        let Some((filter, _header)) = index.lookup(block_hash) else {
            crate::log_debug!(
                LogCategory::Scan,
                "Fast rescan: inspect block {height} [{block_hash}] (WARNING: block filter not found!)"
            );
            return None;
        };
        let scripts: Vec<&[u8]> = scripts.iter().map(Vec::as_slice).collect();
        let is_matched = filter.matches_any(&scripts);
        if is_matched {
            crate::log_debug!(
                LogCategory::Scan,
                "Fast rescan: inspect block {height} [{block_hash}] (filter matched)"
            );
        }
        Some(is_matched)
    }

    fn tip(&self) -> Option<ChainBlock> {
        let tip = self.chain.tip()?;
        chain_block_of(&tip)
    }

    fn active_at(&self, height: i32) -> Option<ChainBlock> {
        let height = u32::try_from(height).ok()?;
        let entry = self.chain.active_at(height)?;
        chain_block_of(&entry)
    }

    fn active_height_of(&self, block_hash: &BlockHash) -> Option<i32> {
        let entry = self.chain.entry_of(block_hash)?;
        if entry.place != ChainPlace::Active {
            return None;
        }
        i32::try_from(entry.height).ok()
    }

    fn active_heights_of(&self, block_hashes: &[BlockHash]) -> Vec<Option<i32>> {
        let heights = self.chain.active_heights_of(block_hashes);
        let as_wallet_heights = heights
            .into_iter()
            .map(|height| i32::try_from(height?).ok());
        as_wallet_heights.collect()
    }

    fn block_of(&self, block_hash: &BlockHash) -> Option<ChainBlock> {
        let entry = self.chain.entry_of(block_hash)?;
        chain_block_of(&entry)
    }

    fn block_to_come(&self, block_hash: &BlockHash) -> Option<LastBlock> {
        let entry = self.chain.block_to_come(block_hash)?;
        Some(LastBlock {
            block_hash: entry.block_hash,
            height: i32::try_from(entry.height).ok()?,
        })
    }

    fn first_block_from_time(&self, time_seconds: i64) -> Option<ChainBlock> {
        let entry = self.chain.earliest_active_at_least(time_seconds)?;
        chain_block_of(&entry)
    }

    fn holds(&self, block: &ChainBlock) -> bool {
        let entry = self.chain.entry_of(&block.block_hash);
        entry.is_some_and(|entry| entry.height == 0 || self.chain.holds_block(&entry))
    }

    fn latest_time_up_to(&self, height: i32) -> Option<u32> {
        let height = u32::try_from(height).ok()?;
        let latest_time = self.chain.latest_time_up_to(height)?;
        u32::try_from(latest_time).ok()
    }

    fn read_block(&self, block: &ChainBlock) -> Result<Block, BlockUnavailable> {
        let Some(entry) = self.chain.entry_of(&block.block_hash) else {
            return Err(BlockUnavailable::Unreadable(
                "the node does not know this block".to_owned(),
            ));
        };
        // The genesis block is written in every node.
        if entry.height == 0 {
            return Ok(genesis_block(self.chain.chain()));
        }
        if self.chain.is_block_pruned(&entry) {
            return Err(BlockUnavailable::Pruned);
        }
        let block_bytes = self.chain.read_block(&entry).map_err(unavailable_of)?;
        Block::decode_exact(&block_bytes)
            .map_err(|error| BlockUnavailable::Unreadable(format!("block decoding: {error}")))
    }
}

/// A read failure as the wallet sees it: a block the node does not hold is pruned for the wallet.
fn unavailable_of(failure: ReadFailure) -> BlockUnavailable {
    match failure {
        ReadFailure::NoStorage | ReadFailure::NotHeld => BlockUnavailable::Pruned,
        ReadFailure::Files(reason) | ReadFailure::RefusedBySystem(reason) => {
            BlockUnavailable::Unreadable(reason)
        }
    }
}
