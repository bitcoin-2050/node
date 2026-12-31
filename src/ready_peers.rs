//! The peers to push the next block to, kept ready by the follower: whichever thread has a block of the node's own tells
//! them at once, even while the follower is busy.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bitcoin2050_primitives::BlockHash;

use crate::flow_control::SendQueue;
use crate::most_recent_block::MostRecentBlockCache;
use crate::peer_pool::PeerId;
use crate::solution_relay::{PaymentsToLookUp, WaitingBlock};

/// How a peer is told of a block just found here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstWord {
    /// It asked for each block as soon as there is one (BIP152, high bandwidth): the short form.
    ShortBlock,
    /// It did not: the header (BIP130), and it asks for the block in the form it wants.
    Header,
}

/// A peer that has the tip, how it is told of the block that follows, and the way to its writer thread.
#[derive(Debug, Clone)]
pub struct ReadyPeer {
    pub peer: PeerId,
    pub first_word: FirstWord,
    pub messages: SendQueue,
}

/// What becomes of a block that extends the tip.
#[derive(Debug)]
pub enum FirstPush {
    /// It is the first at its height: it goes to these peers.
    ToPeers(Vec<ReadyPeer>),
    /// Another block on the same one was pushed: the peers are told of the first alone.
    AlreadyMade,
    /// The follower has not said who is to be told: the node is not at its tip, or its tip just moved.
    NotReady,
}

/// The most blocks that wait for the one under them: a pool finds one or two on a block being checked.
const MOST_WAITING: usize = 8;
/// Past this, the one under a block that waits is refused, lost or beaten.
const LONGEST_WAIT: Duration = Duration::from_mins(1);

/// The peers of the block that follows `parent`.
#[derive(Debug)]
struct NextPush {
    parent: BlockHash,
    /// `None` once a block was pushed to them.
    peers: Option<Vec<ReadyPeer>>,
}

#[derive(Debug, Default)]
struct Readiness {
    next_push: Option<NextPush>,
    /// Where a block pushed is kept for the peers that ask for its transactions.
    most_recent: Option<MostRecentBlockCache>,
    /// The blocks found here on one that was not the tip, the last ones last.
    waiting: VecDeque<WaitingBlock>,
}

/// The next push, shared by the follower that prepares it and the threads that may make it.
#[derive(Debug, Clone, Default)]
pub struct ReadyPeers {
    shared: Arc<Mutex<Readiness>>,
}

impl ReadyPeers {
    fn lock(&self) -> MutexGuard<'_, Readiness> {
        // Each change is one assignment: a thread that panicked left it whole.
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Where the blocks pushed are kept.
    pub fn keep_blocks_in(&self, most_recent: MostRecentBlockCache) {
        self.lock().most_recent = Some(most_recent);
    }

    /// `waiting` is told as soon as the block under it is the tip, by whoever makes it so.
    pub fn let_wait(&self, waiting: WaitingBlock) {
        let mut readiness = self.lock();
        if readiness.waiting.len() == MOST_WAITING {
            readiness.waiting.pop_front();
        }
        readiness.waiting.push_back(waiting);
    }

    /// The blocks that waited for `parent`, but for those whose payments cannot be looked up yet.
    #[must_use]
    pub fn take_waiting(
        &self,
        parent: &BlockHash,
        payments: PaymentsToLookUp,
    ) -> Vec<WaitingBlock> {
        let mut readiness = self.lock();
        let (taken, left) = std::mem::take(&mut readiness.waiting)
            .into_iter()
            .filter(|waiting| waiting.came_at.elapsed() < LONGEST_WAIT)
            .partition(|waiting| waiting.is_ready_on(parent, payments));
        readiness.waiting = left;
        taken.into()
    }

    /// Where the blocks pushed are kept, once it is known.
    #[must_use]
    pub fn most_recent(&self) -> Option<MostRecentBlockCache> {
        self.lock().most_recent.clone()
    }

    /// The next block on `parent` goes to `peers`, unless one was pushed already.
    pub fn prepare(&self, parent: BlockHash, peers: Vec<ReadyPeer>) {
        let mut readiness = self.lock();
        if let Some(next_push) = readiness.next_push.as_mut()
            && next_push.parent == parent
        {
            if next_push.peers.is_some() {
                next_push.peers = Some(peers);
            }
            return;
        }
        readiness.next_push = Some(NextPush {
            parent,
            peers: Some(peers),
        });
    }

    /// `peer` is told of the next block on `parent` as `ready` says from now on, or not at all; the others as before.
    pub fn prepare_one(&self, parent: &BlockHash, peer: PeerId, ready: Option<ReadyPeer>) {
        let mut readiness = self.lock();
        let next_push = readiness.next_push.as_mut();
        let Some(peers) = next_push
            .filter(|next_push| next_push.parent == *parent)
            .and_then(|next_push| next_push.peers.as_mut())
        else {
            return;
        };
        peers.retain(|known| known.peer != peer);
        peers.extend(ready);
    }

    /// Whether a block on `parent` was pushed.
    #[must_use]
    pub fn is_push_made(&self, parent: &BlockHash) -> bool {
        let readiness = self.lock();
        readiness
            .next_push
            .as_ref()
            .is_some_and(|next_push| next_push.parent == *parent && next_push.peers.is_none())
    }

    /// The push of `block_hash`, on `parent`, is the caller's to make if it is the first. Whoever asks the node for the
    /// block waits from now on until it is kept.
    #[must_use]
    pub fn claim(&self, parent: &BlockHash, block_hash: &BlockHash) -> FirstPush {
        let mut readiness = self.lock();
        let Some(next_push) = readiness
            .next_push
            .as_mut()
            .filter(|next_push| next_push.parent == *parent)
        else {
            return FirstPush::NotReady;
        };
        let Some(peers) = next_push.peers.take() else {
            return FirstPush::AlreadyMade;
        };
        if let Some(most_recent) = &readiness.most_recent {
            most_recent.expect(*block_hash);
        }
        FirstPush::ToPeers(peers)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;
    use std::thread;

    use bitcoin2050_primitives::Hash256;

    use super::*;

    fn hash(byte: u8) -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([byte; 32]))
    }

    fn peers(count: u64) -> Vec<ReadyPeer> {
        (0..count)
            .map(|number| ReadyPeer {
                peer: PeerId::for_tests(number),
                first_word: FirstWord::ShortBlock,
                messages: SendQueue::new(channel().0),
            })
            .collect()
    }

    /// The numbers of the peers that the block on `hash(1)` goes to.
    fn numbers_told(ready: &ReadyPeers) -> Vec<u64> {
        let FirstPush::ToPeers(peers) = ready.claim(&hash(1), &hash(2)) else {
            return Vec::new();
        };
        peers.iter().map(|told| told.peer.number()).collect()
    }

    fn pushed_count(push: FirstPush) -> Option<usize> {
        match push {
            FirstPush::ToPeers(peers) => Some(peers.len()),
            FirstPush::AlreadyMade | FirstPush::NotReady => None,
        }
    }

    #[test]
    fn passing_the_first_block_on_the_tip_goes_to_the_peers_prepared() {
        let ready = ReadyPeers::default();
        ready.prepare(hash(1), peers(2));
        ready.prepare(hash(1), peers(3));

        assert_eq!(pushed_count(ready.claim(&hash(1), &hash(2))), Some(3));
        assert!(ready.is_push_made(&hash(1)));
    }

    #[test]
    fn breaking_a_second_block_at_the_same_height_is_not_pushed() {
        let ready = ReadyPeers::default();
        ready.prepare(hash(1), peers(2));
        assert_eq!(pushed_count(ready.claim(&hash(1), &hash(2))), Some(2));

        // The follower prepares its peers again before the tip moves.
        ready.prepare(hash(1), peers(2));

        let second = ready.claim(&hash(1), &hash(3));
        assert!(matches!(second, FirstPush::AlreadyMade));
    }

    #[test]
    fn neutral_a_block_on_another_than_the_tip_leaves_the_next_push_as_it_is() {
        let ready = ReadyPeers::default();
        assert!(matches!(
            ready.claim(&hash(1), &hash(2)),
            FirstPush::NotReady
        ));
        ready.prepare(hash(1), peers(1));

        let elsewhere = ready.claim(&hash(9), &hash(2));

        assert!(matches!(elsewhere, FirstPush::NotReady));
        assert!(!ready.is_push_made(&hash(1)));
        assert_eq!(pushed_count(ready.claim(&hash(1), &hash(2))), Some(1));
    }

    /// A peer that comes, and one that no longer waits: neither moves the others.
    #[test]
    fn passing_one_peer_is_prepared_or_left_out_alone() {
        let ready = ReadyPeers::default();
        ready.prepare(hash(1), peers(3));

        ready.prepare_one(&hash(1), PeerId::for_tests(1), None);
        let late = peers(8).pop();
        ready.prepare_one(&hash(1), PeerId::for_tests(7), late.clone());
        ready.prepare_one(&hash(1), PeerId::for_tests(7), late);

        assert_eq!(numbers_told(&ready), [0, 2, 7]);
    }

    /// What a peer says once the block is pushed, or of another tip, prepares no second push.
    #[test]
    fn breaking_a_peer_prepared_after_the_push_or_for_another_tip_is_told_nothing() {
        let ready = ReadyPeers::default();
        ready.prepare(hash(1), peers(1));
        ready.prepare_one(&hash(9), PeerId::for_tests(5), peers(6).pop());
        assert_eq!(numbers_told(&ready), [0]);

        ready.prepare_one(&hash(1), PeerId::for_tests(5), peers(6).pop());

        let second = ready.claim(&hash(1), &hash(3));
        assert!(matches!(second, FirstPush::AlreadyMade));
    }

    /// A tip that comes back, after a branch that was left, takes a new block.
    #[test]
    fn inverse_a_new_tip_is_ready_again() {
        let ready = ReadyPeers::default();
        ready.prepare(hash(1), peers(1));
        assert_eq!(pushed_count(ready.claim(&hash(1), &hash(2))), Some(1));

        ready.prepare(hash(2), peers(1));

        assert_eq!(pushed_count(ready.claim(&hash(2), &hash(3))), Some(1));
    }

    #[test]
    fn derived_of_many_threads_one_alone_makes_the_push() {
        let ready = ReadyPeers::default();
        ready.prepare(hash(1), peers(1));

        let claims: Vec<_> = (2..10)
            .map(|byte| {
                let ready = ready.clone();
                thread::spawn(move || pushed_count(ready.claim(&hash(1), &hash(byte))))
            })
            .collect();
        let made = claims
            .into_iter()
            .filter_map(|claim| claim.join().unwrap())
            .count();

        assert_eq!(made, 1);
    }
}
