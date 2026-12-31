//! Which announcements of a block that the node does not know make it ask for headers.
//!
//! The node asks for headers of each peer that serves blocks when its turn comes ([`super::header_sources`]), and again at
//! each block it announces. One that waits for its turn, or that serves no block and has none, is asked once, and one of
//! these peers at most for each block, or a crowd of them would each be asked for the same headers.

use std::collections::BTreeSet;

use bitcoin2050_primitives::BlockHash;

use crate::peer_pool::PeerId;

/// Whether the turn of a peer to be asked for headers has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HeaderTurn {
    Come,
    Awaited,
}

/// The peers asked for headers before their turn.
#[derive(Debug, Default)]
pub(super) struct AskedAnnouncers {
    peers: BTreeSet<PeerId>,
    /// The last block for which one of them was.
    last_block: Option<BlockHash>,
}

impl AskedAnnouncers {
    /// Whether `peer`, which announced the unknown block `block_hash`, is to be asked for headers;
    /// it then counts as asked.
    pub(super) fn is_to_ask(
        &mut self,
        peer: PeerId,
        turn: HeaderTurn,
        block_hash: BlockHash,
    ) -> bool {
        if turn == HeaderTurn::Come {
            return true;
        }
        if self.peers.contains(&peer) || self.last_block == Some(block_hash) {
            return false;
        }
        self.last_block = Some(block_hash);
        self.peers.insert(peer)
    }

    /// Forgets a peer that left.
    pub(super) fn forget(&mut self, peer: PeerId) {
        self.peers.remove(&peer);
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Hash256;

    use super::*;

    fn block(byte: u8) -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([byte; 32]))
    }

    fn peer(number: u64) -> PeerId {
        PeerId::for_tests(number)
    }

    #[test]
    fn passing_a_peer_that_serves_no_block_is_asked_at_its_first_announcement() {
        let mut asked = AskedAnnouncers::default();
        assert!(asked.is_to_ask(peer(1), HeaderTurn::Awaited, block(1)));
    }

    #[test]
    fn breaking_it_is_not_asked_a_second_time() {
        let mut asked = AskedAnnouncers::default();
        asked.is_to_ask(peer(1), HeaderTurn::Awaited, block(1));
        assert!(!asked.is_to_ask(peer(1), HeaderTurn::Awaited, block(2)));
    }

    #[test]
    fn neutral_a_peer_that_serves_blocks_is_asked_at_each_announcement() {
        let mut asked = AskedAnnouncers::default();
        for byte in 1..4 {
            assert!(asked.is_to_ask(peer(1), HeaderTurn::Come, block(byte)));
        }
        assert!(asked.is_to_ask(peer(2), HeaderTurn::Come, block(3)));
    }

    #[test]
    fn inverse_a_peer_that_left_is_a_new_one_when_it_comes_back() {
        let mut asked = AskedAnnouncers::default();
        asked.is_to_ask(peer(1), HeaderTurn::Awaited, block(1));
        asked.forget(peer(1));
        assert!(asked.is_to_ask(peer(1), HeaderTurn::Awaited, block(2)));
    }

    #[test]
    fn derived_a_crowd_naming_one_block_costs_one_request() {
        let mut asked = AskedAnnouncers::default();
        let crowd = (1..=100).map(peer);
        let asked_count = crowd
            .filter(|peer| asked.is_to_ask(*peer, HeaderTurn::Awaited, block(1)))
            .count();
        assert_eq!(asked_count, 1);
    }
}
