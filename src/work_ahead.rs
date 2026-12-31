//! The blocks announced on the last one checked, while the node checks them: which one the miners may work on.
//!
//! An empty block asks for nothing but the header under it, and checking a full block takes far longer than reading its
//! header, most of it spent waiting for the transactions the node lacks. A header that keeps every rule of headers, its
//! proof of work first, is worth mining on meanwhile: a false one costs its author a real block. What it may cost the
//! miners is bounded here:
//! - several headers are followed at once, each with its own verdict, and the miners are given the last block of the chain
//!   of most work none of whose blocks was refused, the first come of two equal ones;
//! - a block refused, or not checked [`LONGEST_CHECK`] after the miners were given it, takes with it what is built on it:
//!   the next best takes its place at once, the last block checked when none is left;
//! - the peer that announced such a block is not believed ahead any more, unless the block is checked after all; the word of
//!   another peer on what it announces next still counts;
//! - a block beaten by another of its height, checked first, is neither refused nor late: nobody waits for it any more, and it
//!   stays known for the block that may come on it;
//! - [`MOST_HEADERS_AHEAD`] headers are followed at most, the weakest let go first;
//! - where a block may be of the lowest difficulty whatever the chain's, its header costs nothing: one is never followed
//!   on another of its kind.

use std::fmt;
use std::time::Duration;

use bitcoin2050_primitives::{BlockHash, BlockHeader};

use crate::chain_work::ChainWork;
use crate::clock::Instant;
use crate::peer_pool::PeerId;

/// The headers followed at once.
pub const MOST_HEADERS_AHEAD: usize = 8;
/// How long the miners stay on a block that is not checked. Of 189 blocks that came to a node at the tip of the main network, two
/// took longer from their header to the chain, 4.7 and 6.5 s: it lacked thousands of their transactions. Half of the others took
/// less than 0.3 s; with two seconds here, five more would have been left too early. The miners are then on the block before until
/// that one is checked.
pub const LONGEST_CHECK: Duration = Duration::from_secs(4);
/// The blocks remembered against their announcers.
const MOST_BROKEN_PROMISES: usize = 64;

/// What a header costs its author.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderCost {
    /// The work of the chain's own difficulty.
    OwnDifficulty,
    /// Next to nothing: the lowest difficulty of a network that allows it to any block.
    LowestDifficulty,
}

/// A header that kept every rule of headers, whose block is not checked yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderAhead {
    pub header: BlockHeader,
    pub block_hash: BlockHash,
    pub height: u32,
    /// The work of its chain, its own included.
    pub chain_work: ChainWork,
    /// The peer that announced it first; `None` for a block given to the node itself.
    pub announcer: Option<PeerId>,
    pub cost: HeaderCost,
}

/// What the miners are given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkGiven {
    /// The header of the block to work on.
    pub ahead: HeaderAhead,
    /// When it is taken back, unless the block and those under it are checked by then.
    pub until: Instant,
}

/// Why a header is not followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotFollowed {
    /// Its peer announced a block that was refused, or never came.
    AnnouncerNotBelieved,
    /// Its own block was refused, or never came: the word of one more peer gives it no more time.
    RefusedOrNeverCame,
    /// It costs nothing, and stands on another that costs nothing.
    OnAnotherOfNoCost,
    /// The headers followed all have more work, or as much and came first.
    Weakest,
}

impl fmt::Display for NotFollowed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            NotFollowed::AnnouncerNotBelieved => {
                "its peer announced a block that was refused or never came"
            }
            NotFollowed::RefusedOrNeverCame => "its block was refused or never came",
            NotFollowed::OnAnotherOfNoCost => {
                "it is of the lowest difficulty, on another that is too"
            }
            NotFollowed::Weakest => "the headers followed all have more work, or came first",
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct Followed {
    ahead: HeaderAhead,
    /// When its time is over, counted from the moment the miners were given it or a block on it.
    checked_by: Option<Instant>,
}

/// A block announced that was refused, or not checked in time.
#[derive(Debug, Clone, Copy)]
struct BrokenPromise {
    block_hash: BlockHash,
    announcer: PeerId,
}

/// The headers followed, in the order they came.
#[derive(Debug, Default)]
pub struct WorkAhead {
    followed: Vec<Followed>,
    broken_promises: Vec<BrokenPromise>,
}

impl WorkAhead {
    /// Whether the header `block_hash` is followed.
    #[must_use]
    pub fn is_followed(&self, block_hash: &BlockHash) -> bool {
        self.get(block_hash).is_some()
    }

    /// Follows `ahead` from now on. One that is followed already stays as it is.
    ///
    /// # Errors
    ///
    /// [`NotFollowed`]: why it is not.
    pub fn follow(&mut self, ahead: HeaderAhead) -> Result<(), NotFollowed> {
        if self.is_followed(&ahead.block_hash) {
            return Ok(());
        }
        if self.is_refused_or_never_came(&ahead.block_hash) {
            return Err(NotFollowed::RefusedOrNeverCame);
        }
        if !self.is_believed(ahead.announcer) {
            return Err(NotFollowed::AnnouncerNotBelieved);
        }
        let costs_nothing = |cost: HeaderCost| cost == HeaderCost::LowestDifficulty;
        let parent_chain = self.chain_down_from(&ahead.header.previous_block_hash);
        let is_on_one_of_no_cost = parent_chain
            .iter()
            .any(|under| costs_nothing(under.ahead.cost));
        if costs_nothing(ahead.cost) && is_on_one_of_no_cost {
            return Err(NotFollowed::OnAnotherOfNoCost);
        }
        self.followed.push(Followed {
            ahead,
            checked_by: None,
        });
        if self.followed.len() <= MOST_HEADERS_AHEAD {
            return Ok(());
        }
        let weakest = self.let_go_of_the_weakest();
        if weakest == Some(ahead.block_hash) {
            return Err(NotFollowed::Weakest);
        }
        Ok(())
    }

    /// The node refused the block `block_hash`.
    pub fn note_refused(&mut self, block_hash: &BlockHash) {
        self.break_promise_of(block_hash);
    }

    /// The block `block_hash` is checked and in the chain, whose work is `chain_work`: what has less is let go of, and the
    /// peer that announced it is believed again.
    pub fn note_checked(&mut self, block_hash: &BlockHash, chain_work: ChainWork) {
        self.followed.retain(|followed| {
            followed.ahead.block_hash != *block_hash && followed.ahead.chain_work >= chain_work
        });
        self.broken_promises
            .retain(|promise| promise.block_hash != *block_hash);
    }

    /// The block to work on at `now`, better than the last one checked, of work `checked_work`; `is_checked` says whether a
    /// block is in the chain checked. The time of what is given for the first time starts here.
    pub fn choose(
        &mut self,
        now: Instant,
        checked_work: ChainWork,
        is_checked: impl Fn(&BlockHash) -> bool,
    ) -> Option<WorkGiven> {
        self.let_go_of_the_late(now);
        let best = self.best_on_the_checked(checked_work, &is_checked);
        let chain = best.map_or_else(Vec::new, |best| self.chain_down_from(&best.block_hash));
        let given_hashes: Vec<BlockHash> = chain.iter().map(|one| one.ahead.block_hash).collect();
        self.stop_waiting_for_the_beaten(checked_work, &given_hashes);
        let ahead = best?;
        let mut until = now + LONGEST_CHECK;
        for followed in &mut self.followed {
            if given_hashes.contains(&followed.ahead.block_hash) {
                let checked_by = followed.checked_by.get_or_insert(now + LONGEST_CHECK);
                until = until.min(*checked_by);
            }
        }
        Some(WorkGiven { ahead, until })
    }

    /// The header of most work on the chain checked, when it has more than `checked_work`: the first come of two equal ones.
    fn best_on_the_checked(
        &self,
        checked_work: ChainWork,
        is_checked: &impl Fn(&BlockHash) -> bool,
    ) -> Option<HeaderAhead> {
        let mut best: Option<HeaderAhead> = None;
        for followed in &self.followed {
            let is_better =
                followed.ahead.chain_work > best.map_or(checked_work, |best| best.chain_work);
            if is_better && self.stands_on_the_checked(&followed.ahead, is_checked) {
                best = Some(followed.ahead);
            }
        }
        best
    }

    /// The node checks no block that has not more work than its tip, of `checked_work`: the time of one that another beat stops,
    /// for it will not be checked, whatever its peer does. One under a block given, of `given_hashes`, is still waited for.
    fn stop_waiting_for_the_beaten(&mut self, checked_work: ChainWork, given_hashes: &[BlockHash]) {
        for followed in &mut self.followed {
            let is_beaten = followed.ahead.chain_work <= checked_work;
            if is_beaten && !given_hashes.contains(&followed.ahead.block_hash) {
                followed.checked_by = None;
            }
        }
    }

    /// When the first of the blocks given to the miners runs out of time.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.followed
            .iter()
            .filter_map(|followed| followed.checked_by)
            .min()
    }

    fn is_believed(&self, announcer: Option<PeerId>) -> bool {
        announcer.is_none_or(|peer| {
            let has_broken_one = |promise: &BrokenPromise| promise.announcer == peer;
            !self.broken_promises.iter().any(has_broken_one)
        })
    }

    fn is_refused_or_never_came(&self, block_hash: &BlockHash) -> bool {
        self.broken_promises
            .iter()
            .any(|promise| promise.block_hash == *block_hash)
    }

    fn get(&self, block_hash: &BlockHash) -> Option<Followed> {
        self.followed
            .iter()
            .find(|followed| followed.ahead.block_hash == *block_hash)
            .copied()
    }

    /// The header `block_hash` and those it stands on, as far down as they are followed.
    fn chain_down_from(&self, block_hash: &BlockHash) -> Vec<Followed> {
        let mut chain = Vec::new();
        let mut next = self.get(block_hash);
        while let Some(followed) = next {
            chain.push(followed);
            next = self.get(&followed.ahead.header.previous_block_hash);
        }
        chain
    }

    fn stands_on_the_checked(
        &self,
        ahead: &HeaderAhead,
        is_checked: &impl Fn(&BlockHash) -> bool,
    ) -> bool {
        let chain = self.chain_down_from(&ahead.block_hash);
        let lowest = chain.last().map_or(ahead, |lowest| &lowest.ahead);
        is_checked(&lowest.header.previous_block_hash)
    }

    fn let_go_of_the_late(&mut self, now: Instant) {
        loop {
            let late = self
                .followed
                .iter()
                .find(|followed| followed.checked_by.is_some_and(|deadline| deadline <= now))
                .map(|followed| followed.ahead.block_hash);
            let Some(late) = late else {
                return;
            };
            self.break_promise_of(&late);
        }
    }

    /// Lets go of `block_hash`, of what is built on it, and of all else its peer announced.
    fn break_promise_of(&mut self, block_hash: &BlockHash) {
        let Some(broken) = self.get(block_hash) else {
            return;
        };
        self.let_go_with_descendants(block_hash);
        let Some(announcer) = broken.ahead.announcer else {
            return;
        };
        if self.broken_promises.len() >= MOST_BROKEN_PROMISES {
            self.broken_promises.remove(0);
        }
        self.broken_promises.push(BrokenPromise {
            block_hash: *block_hash,
            announcer,
        });
        let is_of_the_peer = |followed: &&Followed| followed.ahead.announcer == Some(announcer);
        while let Some(other) = self.followed.iter().find(is_of_the_peer) {
            let other_hash = other.ahead.block_hash;
            self.let_go_with_descendants(&other_hash);
        }
    }

    fn let_go_with_descendants(&mut self, block_hash: &BlockHash) {
        let mut gone = vec![*block_hash];
        // A block forgotten, then followed again, comes after those that stand on it: one pass may not find them all.
        loop {
            let gone_before = gone.len();
            self.followed.retain(|followed| {
                let is_gone = gone.contains(&followed.ahead.block_hash)
                    || gone.contains(&followed.ahead.header.previous_block_hash);
                if is_gone {
                    gone.push(followed.ahead.block_hash);
                }
                !is_gone
            });
            if gone.len() == gone_before {
                return;
            }
        }
    }

    /// Lets go of the header of least work that no other stands on, the last come of equal ones; which.
    fn let_go_of_the_weakest(&mut self) -> Option<BlockHash> {
        let is_stood_on = |block_hash: &BlockHash| {
            let stands_on_it =
                |other: &Followed| other.ahead.header.previous_block_hash == *block_hash;
            self.followed.iter().any(stands_on_it)
        };
        let mut weakest: Option<HeaderAhead> = None;
        for followed in &self.followed {
            let is_weaker =
                weakest.is_none_or(|weakest| followed.ahead.chain_work <= weakest.chain_work);
            if is_weaker && !is_stood_on(&followed.ahead.block_hash) {
                weakest = Some(followed.ahead);
            }
        }
        let weakest_hash = weakest?.block_hash;
        self.followed
            .retain(|followed| followed.ahead.block_hash != weakest_hash);
        Some(weakest_hash)
    }
}

#[cfg(test)]
#[path = "work_ahead_tests.rs"]
mod tests;
