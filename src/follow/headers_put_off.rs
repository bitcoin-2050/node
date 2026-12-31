//! The headers that a full tree left aside. The tree holds some thousands of headers off the active chain
//! ([`crate::header_tree::MAX_TREE_HEADERS`]): on a longer branch, the rest is asked for again once enough of its first blocks have
//! joined the chain, or the node would stop where the tree was full until a peer announces a block.

use std::collections::BTreeMap;

use bitcoin2050_p2p::constants::MAX_HEADERS_PER_MESSAGE;
use bitcoin2050_primitives::BlockHash;

use super::Follower;
use crate::peer_pool::PeerId;
use crate::state::UtxoState;

/// The peers that gave more headers than the tree could hold, each with the last one kept of its branch.
#[derive(Debug, Default)]
pub(super) struct HeadersPutOff {
    last_kept: BTreeMap<PeerId, BlockHash>,
}

impl HeadersPutOff {
    /// `peer` gave headers after `last_kept`, which the tree could not hold.
    pub(super) fn note(&mut self, peer: PeerId, last_kept: BlockHash) {
        self.last_kept.insert(peer, last_kept);
    }

    /// `peer` left.
    pub(super) fn forget(&mut self, peer: PeerId) {
        self.last_kept.remove(&peer);
    }

    /// Whom to ask again, and from which header on, when the tree has `free_places`: nobody before a full message of headers
    /// has its place.
    fn take_due(&mut self, free_places: usize) -> BTreeMap<PeerId, BlockHash> {
        if free_places < MAX_HEADERS_PER_MESSAGE {
            return BTreeMap::new();
        }
        std::mem::take(&mut self.last_kept)
    }
}

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// Asks for the headers left aside, once the tree has room for them.
    pub(super) fn ask_for_headers_put_off(&mut self) {
        for (peer, last_kept) in self.header_intake.put_off.take_due(self.tree.free_places()) {
            self.ask_for_headers_past(peer, last_kept);
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_p2p::constants::MAX_HEADERS_PER_MESSAGE;
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::HeadersPutOff;
    use crate::peer_pool::PeerId;

    fn block(number: u8) -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([number; 32]))
    }

    fn put_off_by(peer_numbers: &[u64]) -> HeadersPutOff {
        let mut put_off = HeadersPutOff::default();
        for number in peer_numbers {
            put_off.note(PeerId::for_tests(*number), block(1));
        }
        put_off
    }

    #[test]
    fn passing_a_peer_is_asked_again_once_from_the_last_header_kept() {
        let mut put_off = put_off_by(&[1]);
        put_off.note(PeerId::for_tests(1), block(2));

        let due = put_off.take_due(MAX_HEADERS_PER_MESSAGE);

        assert_eq!(
            due.into_iter().collect::<Vec<_>>(),
            [(PeerId::for_tests(1), block(2))]
        );
        assert!(put_off.take_due(MAX_HEADERS_PER_MESSAGE).is_empty());
    }

    #[test]
    fn breaking_nobody_is_asked_before_a_full_message_has_its_place() {
        let mut put_off = put_off_by(&[1]);

        assert!(put_off.take_due(MAX_HEADERS_PER_MESSAGE - 1).is_empty());

        assert_eq!(put_off.take_due(MAX_HEADERS_PER_MESSAGE).len(), 1);
    }

    #[test]
    fn neutral_a_peer_that_left_is_not_asked() {
        let mut put_off = put_off_by(&[1, 2]);

        put_off.forget(PeerId::for_tests(1));

        let due = put_off.take_due(MAX_HEADERS_PER_MESSAGE);
        assert_eq!(due.into_keys().collect::<Vec<_>>(), [PeerId::for_tests(2)]);
    }
}
