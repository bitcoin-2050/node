//! What each peer is known to have: the best block it announced, by a header, a compact block, an
//! inventory or the block itself.

use std::collections::HashMap;

use bitcoin2050_primitives::BlockHash;

use crate::chain_work::ChainWork;
use crate::peer_pool::PeerId;

/// The best block a peer is known to have, the last one it announced, which another branch may end with, and the last
/// one that the node does not know.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PeerChain {
    best: Option<(BlockHash, ChainWork)>,
    latest: Option<BlockHash>,
    last_unknown: Option<BlockHash>,
}

/// What each peer is known to have.
#[derive(Debug, Default)]
pub(super) struct PeerChains {
    chains: HashMap<PeerId, PeerChain>,
}

impl PeerChains {
    /// `peer` has the block `block_hash`, whose chain has `work` when the node knows it.
    pub(super) fn note(&mut self, peer: PeerId, block_hash: BlockHash, work: Option<ChainWork>) {
        let chain = self.chains.entry(peer).or_default();
        let Some(work) = work else {
            chain.last_unknown = Some(block_hash);
            return;
        };
        chain.take(block_hash, work);
    }

    /// Takes the blocks announced before the node knew them, now that `work_of` knows some; the peers that have them.
    pub(super) fn meet_unknown(
        &mut self,
        work_of: impl Fn(&BlockHash) -> Option<ChainWork>,
    ) -> Vec<PeerId> {
        let mut now_known = Vec::new();
        for (peer, chain) in &mut self.chains {
            let Some(block_hash) = chain.last_unknown else {
                continue;
            };
            if let Some(work) = work_of(&block_hash) {
                chain.last_unknown = None;
                chain.take(block_hash, work);
                now_known.push(*peer);
            }
        }
        now_known
    }

    /// The best block `peer` is known to have.
    pub(super) fn best_of(&self, peer: PeerId) -> Option<BlockHash> {
        let chain = self.chains.get(&peer)?;
        chain.best.map(|(block_hash, _)| block_hash)
    }

    /// The ends of the branches that `peer` is known to have, and that it may be asked for: its best block, then the
    /// last one it announced when that is another.
    pub(super) fn ends_of(&self, peer: PeerId) -> Vec<BlockHash> {
        let Some(chain) = self.chains.get(&peer) else {
            return Vec::new();
        };
        let mut ends = Vec::new();
        ends.extend(chain.best.map(|(block_hash, _)| block_hash));
        ends.extend(chain.latest.filter(|latest| !ends.contains(latest)));
        ends
    }

    /// The work of the best chain `peer` is known to have.
    pub(super) fn best_work_of(&self, peer: PeerId) -> Option<ChainWork> {
        let chain = self.chains.get(&peer)?;
        chain.best.map(|(_, work)| work)
    }

    /// Forgets the peers `is_connected` does not know: strangers come and go without end.
    pub(super) fn keep_connected(&mut self, is_connected: impl Fn(&PeerId) -> bool) {
        self.chains.retain(|peer, _| is_connected(peer));
    }
}

impl PeerChain {
    /// Takes a block that the node knows; of two blocks of equal work, the later is the better.
    fn take(&mut self, block_hash: BlockHash, work: ChainWork) {
        self.latest = Some(block_hash);
        let is_better = self.best.is_none_or(|(_, best_work)| work >= best_work);
        if is_better {
            self.best = Some((block_hash, work));
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::PeerChains;
    use crate::chain_work::ChainWork;
    use crate::peer_pool::PeerId;

    fn block(byte: u8) -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([byte; 32]))
    }

    fn work(amount: u128) -> ChainWork {
        ChainWork::from_u128(amount)
    }

    #[test]
    fn passing_a_peer_has_the_best_block_it_announced() {
        let mut chains = PeerChains::default();
        let peer = PeerId::for_tests(1);

        chains.note(peer, block(1), Some(work(10)));
        chains.note(peer, block(2), Some(work(12)));
        chains.note(peer, block(3), Some(work(11)));

        assert_eq!(chains.best_of(peer), Some(block(2)));
        assert_eq!(chains.best_work_of(peer), Some(work(12)));
    }

    #[test]
    fn passing_a_peer_may_be_asked_for_its_last_block_beside_its_best() {
        let mut chains = PeerChains::default();
        let peer = PeerId::for_tests(1);

        chains.note(peer, block(2), Some(work(12)));
        assert_eq!(chains.ends_of(peer), [block(2)]);
        chains.note(peer, block(3), Some(work(11)));

        assert_eq!(chains.ends_of(peer), [block(2), block(3)]);
    }

    #[test]
    fn breaking_a_block_the_node_does_not_know_says_nothing_of_the_peers_chain() {
        let mut chains = PeerChains::default();
        let peer = PeerId::for_tests(1);

        chains.note(peer, block(9), None);

        assert_eq!(chains.best_of(peer), None);
        assert_eq!(chains.ends_of(peer), []);
        chains.meet_unknown(|_| None);
        assert_eq!(chains.best_of(peer), None);
    }

    #[test]
    fn neutral_a_peer_says_nothing_of_another() {
        let mut chains = PeerChains::default();

        chains.note(PeerId::for_tests(1), block(1), Some(work(10)));

        assert_eq!(chains.best_of(PeerId::for_tests(2)), None);
    }

    #[test]
    fn inverse_a_peer_gone_is_forgotten() {
        let mut chains = PeerChains::default();
        let (gone, stays) = (PeerId::for_tests(1), PeerId::for_tests(2));
        chains.note(gone, block(1), Some(work(10)));
        chains.note(stays, block(1), Some(work(10)));

        chains.keep_connected(|peer| *peer == stays);

        assert_eq!(chains.best_of(gone), None);
        assert_eq!(chains.best_of(stays), Some(block(1)));
        assert_eq!(chains.chains.len(), 1);
    }

    #[test]
    fn derived_an_unknown_block_counts_once_the_node_knows_it() {
        let mut chains = PeerChains::default();
        let peer = PeerId::for_tests(1);
        chains.note(peer, block(1), Some(work(10)));
        chains.note(peer, block(2), None);

        chains.meet_unknown(|met| (*met == block(2)).then(|| work(11)));

        assert_eq!(chains.best_of(peer), Some(block(2)));
    }
}
