//! The blocks the node deleted, asked of its peers again: each one checked against the header the
//! node holds, then kept for a while in a bounded place of the disk.

pub mod fetches;
pub mod store;
pub mod waiting_calls;

use std::sync::Arc;

use crate::services::chain_view::{ChainEntry, ChainPlace, PublishedChain};
use crate::services::requests::{LocalRequest, LocalRequests, OldBlockRequest};
use fetches::{BlockSource, FetchOldBlock, FetchRefusal};
use waiting_calls::WaitingCalls;

/// The disk the old blocks take at most, unless `-oldblockspace` says otherwise: 1 GiB, some
/// thousand blocks.
pub const DEFAULT_SPACE_BYTES: u64 = 1 << 30;

/// Whether a block the node deleted is asked of its peers when an interface asks for it
/// (`-fetcholdblocks`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OldBlockFetching {
    /// Only when the caller names the peer (`getblockfrompeer`).
    #[default]
    ByHand,
    /// Whenever one is asked for.
    Automatic,
}

/// How the interfaces have old blocks asked for.
#[derive(Debug)]
pub struct OldBlockAsking {
    pub fetching: OldBlockFetching,
    /// The calls that wait for one.
    pub waiting: WaitingCalls,
}

/// Brings the block of `entry` back to this node, when it is missing and `asking` allows it: once
/// this returns, [`PublishedChain::read_block`] has it. Nothing is asked for a block held already,
/// nor for one that is not of the active chain.
///
/// # Errors
///
/// [`FetchRefusal`]: no peer gave it in time.
pub fn bring_back(
    chain: &PublishedChain,
    requests: &LocalRequests,
    asking: &OldBlockAsking,
    entry: &ChainEntry,
) -> Result<(), FetchRefusal> {
    let is_wanted = asking.fetching == OldBlockFetching::Automatic
        && entry.place == ChainPlace::Active
        && !chain.holds_block(entry);
    if !is_wanted {
        return Ok(());
    }
    // Given back at the end of the wait.
    let Some(_place) = asking.waiting.enter() else {
        return Err(FetchRefusal::EnoughWait);
    };
    let asked = requests.ask(|reply| {
        LocalRequest::OldBlock(OldBlockRequest::Wanted(FetchOldBlock {
            block_hash: entry.block_hash,
            height: entry.height,
            source: BlockSource::AnyPeer,
            reply,
        }))
    });
    asked.unwrap_or_else(|failure| Err(FetchRefusal::NotFollowing(failure)))
}

/// Where the old blocks are kept, once the interfaces start.
pub type SharedOldBlocks = Arc<store::OldBlockStore>;
