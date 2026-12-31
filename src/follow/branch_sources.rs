//! Whom to ask for each block of a branch, among the peers known to have it:.

use bitcoin2050_primitives::BlockHash;

use crate::peer_pool::PeerId;
use crate::served_blocks::ServedBlocks;

/// Which of the blocks it has a peer is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Offer {
    /// Those its services promise.
    Serves(ServedBlocks),
    /// It promises none: those it announced, close to the tip.
    ItsAnnouncements,
}

/// A peer, and what it may be asked for of a branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BranchSource {
    pub(super) peer: PeerId,
    pub(super) offer: Offer,
    /// The height of its best block.
    pub(super) best_height: u32,
    /// How many blocks of the branch it is known to have, from the fork on.
    pub(super) blocks_held: usize,
    /// How many more blocks may be asked of it, those lent from it to the background chainstate
    /// counted.
    pub(super) room: usize,
    /// It held a block that the others waited for, and gave none since ([`super::late_block`]).
    pub(super) is_late: bool,
}

/// A block of the branch to ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WantedBlock {
    /// Its position in the branch, from the fork on.
    pub(super) position: usize,
    pub(super) height: u32,
    /// The peer that sent its header first.
    pub(super) announcer: Option<PeerId>,
    /// Whether peers owe it already, all of them late.
    pub(super) is_owed: bool,
}

impl BranchSource {
    pub(super) fn is_busy(&self) -> bool {
        self.room == 0
    }

    /// Whether it gives `block`, now or once it has given what it owes.
    fn offers(&self, block: WantedBlock) -> bool {
        let is_offered = match self.offer {
            Offer::Serves(served) => served.includes(block.height, self.best_height),
            Offer::ItsAnnouncements => block.announcer == Some(self.peer),
        };
        is_offered && self.has_from(block.position)
    }

    /// Whether it has the block of the branch at `position`, and maybe some after it.
    fn has_from(&self, position: usize) -> bool {
        position < self.blocks_held
    }
}

/// The peer of `sources` to ask for `block`, its room taken: the one that announced it, or the
/// first that has room; `None` when none has. A peer that is late is asked for nothing that another
/// offers, were that one busy: it would hold the block back like the ones before. Nor is it asked
/// again for what it owes.
pub(super) fn take_source_of(sources: &mut [BranchSource], block: WantedBlock) -> Option<PeerId> {
    let is_offered_in_time = sources
        .iter()
        .any(|source| !source.is_late && source.offers(block));
    let may_be_asked = |source: &BranchSource| {
        let is_passed_over = source.is_late && (is_offered_in_time || block.is_owed);
        !source.is_busy() && !is_passed_over && source.offers(block)
    };
    let is_announcer = |source: &BranchSource| block.announcer == Some(source.peer);
    let position = sources
        .iter()
        .position(|source| is_announcer(source) && may_be_asked(source))
        .or_else(|| sources.iter().position(may_be_asked))?;
    let source = sources.get_mut(position)?;
    source.room = source.room.saturating_sub(1);
    Some(source.peer)
}

/// Whether one of `sources` may be asked for the block of the branch at `position` or for one after it. When not, the node looks no
/// further along the branch: those that are busy will have room again.
pub(super) fn is_any_to_ask_from(sources: &[BranchSource], position: usize) -> bool {
    let mut is_held_in_time = false;
    let mut is_late_one_free = false;
    for source in sources.iter().filter(|source| source.has_from(position)) {
        match (source.is_late, source.is_busy()) {
            (false, false) => return true,
            (false, true) => is_held_in_time = true,
            (true, false) => is_late_one_free = true,
            (true, true) => {}
        }
    }
    is_late_one_free && !is_held_in_time
}

/// The blocks to ask of each peer, one message a peer: the peers and the blocks of each in the
/// order they were chosen.
#[derive(Debug, Default)]
pub(super) struct BlockRequests {
    by_peer: Vec<(PeerId, Vec<BlockHash>)>,
}

impl BlockRequests {
    pub(super) fn add(&mut self, peer: PeerId, block_hash: BlockHash) {
        let of_peer = self.by_peer.iter_mut().find(|(asked, _)| *asked == peer);
        match of_peer {
            Some((_, block_hashes)) => block_hashes.push(block_hash),
            None => self.by_peer.push((peer, vec![block_hash])),
        }
    }

    pub(super) fn by_peer(&self) -> impl Iterator<Item = (PeerId, &[BlockHash])> {
        self.by_peer
            .iter()
            .map(|(peer, block_hashes)| (*peer, block_hashes.as_slice()))
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{
        BlockRequests, BranchSource, Offer, WantedBlock, is_any_to_ask_from, take_source_of,
    };
    use crate::peer_pool::PeerId;
    use crate::served_blocks::{RECENT_BLOCKS, ServedBlocks};

    const BEST_HEIGHT: u32 = 1_000;

    fn peer(number: u64) -> PeerId {
        PeerId::for_tests(number)
    }

    /// A peer that has the whole branch, and room for two blocks.
    fn source(number: u64, offer: Offer) -> BranchSource {
        BranchSource {
            peer: peer(number),
            offer,
            best_height: BEST_HEIGHT,
            blocks_held: 1_000,
            room: 2,
            is_late: false,
        }
    }

    fn full(number: u64) -> BranchSource {
        source(number, Offer::Serves(ServedBlocks::Every))
    }

    fn pruned(number: u64) -> BranchSource {
        source(number, Offer::Serves(ServedBlocks::Recent))
    }

    /// The block at `height`, on a branch that leaves the chain at the genesis block.
    fn block(height: u32, announcer: Option<u64>) -> WantedBlock {
        WantedBlock {
            position: usize::try_from(height).unwrap() - 1,
            height,
            announcer: announcer.map(peer),
            is_owed: false,
        }
    }

    #[test]
    fn passing_the_peer_that_announced_the_block_is_asked_first() {
        let mut sources = [full(1), pruned(2)];

        assert_eq!(
            take_source_of(&mut sources, block(BEST_HEIGHT, Some(2))),
            Some(peer(2))
        );
        assert_eq!(
            take_source_of(&mut sources, block(BEST_HEIGHT, None)),
            Some(peer(1))
        );
    }

    /// A pruned peer is asked for nothing it does not serve, even what it announced.
    #[test]
    fn breaking_a_pruned_peer_is_not_asked_for_an_old_block() {
        let last_served = BEST_HEIGHT - RECENT_BLOCKS + 1;

        assert_eq!(
            take_source_of(&mut [pruned(1)], block(last_served, None)),
            Some(peer(1))
        );
        assert_eq!(
            take_source_of(&mut [pruned(1)], block(last_served - 1, Some(1))),
            None
        );
    }

    fn late(number: u64) -> BranchSource {
        BranchSource {
            is_late: true,
            ..full(number)
        }
    }

    /// Nor is a peer that holds back what it was asked for, even what it announced, while another has the block, busy or not.
    #[test]
    fn breaking_a_late_peer_is_asked_for_nothing_that_another_has() {
        let mut sources = [late(1), full(2)];
        let mut asked = Vec::new();
        for height in 1..=3 {
            asked.push(take_source_of(&mut sources, block(height, Some(1))));
        }

        assert_eq!(asked, [Some(peer(2)), Some(peer(2)), None]);
        assert!(!is_any_to_ask_from(&sources, 3));
    }

    /// The peers that owe a block are late, or it would not be asked for again: only one that is not gets it.
    #[test]
    fn neutral_a_late_peer_is_never_asked_again_for_what_it_owes() {
        let owed = WantedBlock {
            is_owed: true,
            ..block(1, Some(1))
        };

        assert_eq!(take_source_of(&mut [late(1)], owed), None);
        assert_eq!(take_source_of(&mut [late(1), full(2)], owed), Some(peer(2)));
    }

    /// Late or not, the only peer that has a block is asked for it.
    #[test]
    fn inverse_a_late_peer_is_asked_for_what_nobody_else_has() {
        let behind = BranchSource {
            blocks_held: 5,
            ..full(2)
        };
        let mut sources = [late(1), behind];

        assert_eq!(take_source_of(&mut sources, block(6, None)), Some(peer(1)));
        assert!(is_any_to_ask_from(&sources, 5));
    }

    /// The node looks along the branch as far as a peer with room has blocks.
    #[test]
    fn derived_nobody_is_to_ask_once_those_that_have_the_blocks_are_busy() {
        let busy = BranchSource { room: 0, ..full(1) };
        let behind = BranchSource {
            blocks_held: 5,
            ..full(2)
        };

        assert!(is_any_to_ask_from(&[busy, behind], 4));
        assert!(!is_any_to_ask_from(&[busy, behind], 5));
        assert!(!is_any_to_ask_from(&[], 0));
    }

    /// Nor any peer for a block it is not known to have.
    #[test]
    fn neutral_a_peer_behind_the_block_is_passed_over() {
        let behind = BranchSource {
            blocks_held: 999,
            ..full(1)
        };

        assert_eq!(
            take_source_of(&mut [behind, full(2)], block(1_000, Some(1))),
            Some(peer(2))
        );
    }

    /// A peer that promises no block gives what it announced, and nothing else.
    #[test]
    fn inverse_a_peer_that_promises_nothing_is_asked_for_what_it_announced() {
        let mut sources = [source(1, Offer::ItsAnnouncements)];

        assert_eq!(
            take_source_of(&mut sources, block(BEST_HEIGHT, Some(1))),
            Some(peer(1))
        );
        assert_eq!(
            take_source_of(&mut sources, block(BEST_HEIGHT, Some(2))),
            None
        );
    }

    /// Each block asked takes a place of the peer's room; busy, it leaves the next ones to another.
    #[test]
    fn derived_the_room_of_a_peer_runs_out() {
        let mut sources = [full(1), full(2)];
        let mut asked = Vec::new();
        for height in 1..=5 {
            asked.push(take_source_of(&mut sources, block(height, Some(1))));
        }

        assert_eq!(
            asked,
            [
                Some(peer(1)),
                Some(peer(1)),
                Some(peer(2)),
                Some(peer(2)),
                None
            ]
        );
        assert!(sources.iter().all(BranchSource::is_busy));
    }

    /// The blocks asked of a peer go in one message, in the order chosen.
    #[test]
    fn derived_the_blocks_asked_of_a_peer_are_gathered() {
        let hash = |number: u8| BlockHash::from_hash(Hash256::from_bytes([number; 32]));
        let mut requests = BlockRequests::default();

        for (peer_number, block_number) in [(1, 10), (2, 11), (1, 12)] {
            requests.add(peer(peer_number), hash(block_number));
        }

        let gathered: Vec<(PeerId, Vec<BlockHash>)> = requests
            .by_peer()
            .map(|(asked, block_hashes)| (asked, block_hashes.to_vec()))
            .collect();
        let expected = [
            (peer(1), vec![hash(10), hash(12)]),
            (peer(2), vec![hash(11)]),
        ];
        assert_eq!(gathered, expected);
    }
}
