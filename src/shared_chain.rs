//! What a peer's headers say of the chain the node downloads: which of its blocks the peer has.

use std::sync::{Arc, OnceLock};

use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_primitives::BlockHeader;

/// What a `headers` message says of a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SharedChain {
    /// Its sender has the chain up to this height at least.
    UpTo(u32),
    /// Its sender is on another branch, which leaves the chain after this height.
    LeavesAfter(u32),
    /// Nothing: no header, or none that follows a block of the chain.
    Unknown,
}

/// What `headers`, in the order received, say of `chain`.
pub(crate) fn shared_chain_of(headers: &[BlockHeader], chain: &HeaderChain) -> SharedChain {
    let mut last_shared = SharedChain::Unknown;
    for header in headers {
        if let Some(height) = chain.height_of(&header.block_hash()) {
            last_shared = SharedChain::UpTo(height);
            continue;
        }
        // The first header the chain does not hold says where the sender's goes on.
        return match chain.height_of(&header.previous_block_hash) {
            Some(height) if height < chain.tip_height() => SharedChain::LeavesAfter(height),
            Some(height) => SharedChain::UpTo(height),
            None => last_shared,
        };
    }
    last_shared
}

/// The height a download ended at, before the end of its chain: the last block some peer but the
/// one that keeps silent has. Read once the download is over.
#[derive(Debug, Clone, Default)]
pub struct EarlyEnd {
    last_height: Arc<OnceLock<u32>>,
}

impl EarlyEnd {
    /// The last block the download gave; `None` when it went to the end of its chain.
    #[must_use]
    pub fn last_height(&self) -> Option<u32> {
        self.last_height.get().copied()
    }

    /// A download ends once: the first end noted stays.
    pub(crate) fn note(&self, last_height: u32) {
        self.last_height.get_or_init(|| last_height);
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_p2p::header_chain::HeaderChain;
    use bitcoin2050_p2p::network::Network;
    use bitcoin2050_primitives::BlockHeader;

    use super::{EarlyEnd, SharedChain, shared_chain_of};
    use crate::test_blocks::{mined_regtest_branch, mined_regtest_headers};

    const CHAIN_BLOCKS: usize = 10;

    /// A chain of ten blocks, and its headers after the genesis block.
    fn chain() -> (HeaderChain, Vec<BlockHeader>) {
        let headers = mined_regtest_headers(CHAIN_BLOCKS, 1);
        let mut chain = HeaderChain::new(Network::Regtest);
        chain.append(&headers).unwrap();
        (chain, headers)
    }

    /// Headers on the block at `height` of `headers`, none of them in [`chain`].
    fn branch_after(headers: &[BlockHeader], height: usize, count: usize) -> Vec<BlockHeader> {
        mined_regtest_branch(&headers[height - 1], height, count, 2)
    }

    #[test]
    fn passing_headers_of_the_chain_say_how_far_the_peer_has_it() {
        let (chain, headers) = chain();

        assert_eq!(
            shared_chain_of(&headers[2..6], &chain),
            SharedChain::UpTo(6)
        );
    }

    #[test]
    fn breaking_headers_that_leave_the_chain_say_where() {
        let (chain, headers) = chain();
        let branch = branch_after(&headers, 5, 3);
        let shared_then_branch: Vec<BlockHeader> =
            headers[3..5].iter().chain(&branch).copied().collect();

        assert_eq!(
            shared_chain_of(&branch, &chain),
            SharedChain::LeavesAfter(5)
        );
        assert_eq!(
            shared_chain_of(&shared_then_branch, &chain),
            SharedChain::LeavesAfter(5)
        );
    }

    #[test]
    fn neutral_no_header_or_an_unknown_parent_says_nothing() {
        let (chain, headers) = chain();
        let unlinked = &branch_after(&headers, 5, 3)[1..];

        assert_eq!(shared_chain_of(&[], &chain), SharedChain::Unknown);
        assert_eq!(shared_chain_of(unlinked, &chain), SharedChain::Unknown);
    }

    /// The other way round: a peer ahead of the chain has all of it.
    #[test]
    fn inverse_headers_that_extend_the_chain_say_the_peer_has_it_whole() {
        let (chain, headers) = chain();
        let further = branch_after(&headers, CHAIN_BLOCKS, 2);

        assert_eq!(shared_chain_of(&further, &chain), SharedChain::UpTo(10));
    }

    #[test]
    fn derived_an_early_end_is_told_to_every_copy_and_does_not_move() {
        let early_end = EarlyEnd::default();
        let seen_by_the_sync = early_end.clone();
        assert_eq!(seen_by_the_sync.last_height(), None);

        early_end.note(7);
        early_end.note(8);

        assert_eq!(seen_by_the_sync.last_height(), Some(7));
    }
}
