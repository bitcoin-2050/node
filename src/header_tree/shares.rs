//! What each peer takes of a tree of headers: a full one gives up a header of the peer that takes
//! the most.

use std::collections::{BTreeSet, HashMap, HashSet};

use bitcoin2050_primitives::BlockHash;

use crate::chain_work::ChainWork;
use crate::peer_pool::PeerId;

/// Who a header counts for: the peer that announced it, or `None` once that peer has left, as for
/// the headers of the node's own operator.
pub(super) type Holder = Option<PeerId>;

/// A branch's end, a header no other of the tree descends from, by the work it leads to: its own,
/// or none once found invalid.
pub(super) type BranchEnd = (ChainWork, BlockHash);

/// What one holder takes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Share {
    pub(super) headers: HashSet<BlockHash>,
    /// Those of them that end a branch, the one that leads to the least work first.
    pub(super) ends: BTreeSet<BranchEnd>,
}

/// The shares of a tree, and the ends of its branches in all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Shares {
    pub(super) ends: BTreeSet<BranchEnd>,
    of_holder: HashMap<Holder, Share>,
    /// The holders by the number of their headers.
    by_count: BTreeSet<(usize, Holder)>,
}

impl Shares {
    pub(super) fn count_of(&self, holder: Holder) -> usize {
        self.of_holder
            .get(&holder)
            .map_or(0, |share| share.headers.len())
    }

    /// The holder of the most headers, and what it takes.
    pub(super) fn fullest(&self) -> Option<(Holder, &Share)> {
        let (_, holder) = self.by_count.last()?;
        Some((*holder, self.of_holder.get(holder)?))
    }

    pub(super) fn add_header(&mut self, holder: Holder, block_hash: BlockHash) {
        self.change(holder, |share| {
            share.headers.insert(block_hash);
        });
    }

    pub(super) fn remove_header(&mut self, holder: Holder, block_hash: &BlockHash) {
        self.change(holder, |share| {
            share.headers.remove(block_hash);
        });
    }

    /// Notes that `end`, a header of `holder`, ends a branch.
    pub(super) fn add_end(&mut self, holder: Holder, end: BranchEnd) {
        self.ends.insert(end);
        self.change(holder, |share| {
            share.ends.insert(end);
        });
    }

    pub(super) fn remove_end(&mut self, holder: Holder, end: &BranchEnd) {
        self.ends.remove(end);
        self.change(holder, |share| {
            share.ends.remove(end);
        });
    }

    /// The peers that hold a header.
    pub(super) fn peers(&self) -> Vec<PeerId> {
        self.of_holder.keys().flatten().copied().collect()
    }

    /// Counts what `peer` held for nobody from now on; its headers.
    pub(super) fn release(&mut self, peer: PeerId) -> HashSet<BlockHash> {
        let Some(released) = self.of_holder.remove(&Some(peer)) else {
            return HashSet::new();
        };
        self.by_count.remove(&(released.headers.len(), Some(peer)));
        self.change(None, |share| {
            share.headers.extend(&released.headers);
            share.ends.extend(&released.ends);
        });
        released.headers
    }

    /// Applies `change` to the share of `holder`, forgotten once empty.
    fn change(&mut self, holder: Holder, change: impl FnOnce(&mut Share)) {
        let share = self.of_holder.entry(holder).or_default();
        let count_before = share.headers.len();
        change(share);
        let count = share.headers.len();
        let is_empty = share.headers.is_empty() && share.ends.is_empty();
        if count != count_before {
            self.by_count.remove(&(count_before, holder));
            if count > 0 {
                self.by_count.insert((count, holder));
            }
        }
        if is_empty {
            self.of_holder.remove(&holder);
        }
    }
}
