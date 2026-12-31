//! Of which peers the node asks the headers that it lacks.
//!
//! Close to the present, of each peer that serves blocks as soon as it is connected, and again at each block that it
//! announces. Far from it, of one at a time: together, they would each give the same thousands of headers. Once that one has
//! given what it has, or says nothing for a few seconds, the next that told the height of its chain is asked: it only gives
//! what the others did not, and shows how far its chain goes. One more is asked at each new block announced, and the first one
//! is left for another when it takes too long.
//!
//! The peers of the first download are all asked at its end: they have nothing to give, but for a better chain than the one
//! that the node was given.

use std::collections::{BTreeSet, VecDeque};
use std::time::Duration;

use bitcoin2050_primitives::BlockHash;

use super::Follower;
use super::announced_blocks::{AskedAnnouncers, HeaderTurn};
use crate::clock::Instant;
use crate::header_rules::NodeClock;
use crate::header_sync::HeaderSyncError;
use crate::header_sync_peers::{
    HEADERS_DOWNLOAD_TIMEOUT_BASE, INITIAL_SYNC_HEADER_AGE_SECONDS, headers_download_deadline,
};
use crate::header_tree::TreeHeader;
use crate::logging::LogCategory;
use crate::misbehaviour::DropCause;
use crate::peer_pool::PeerId;
use crate::state::UtxoState;

/// How long the next peer waits for one that does not answer: more than a full message takes on a slow line.
const LONGEST_WAIT_FOR_AN_ANSWER: Duration = Duration::from_secs(5);

/// How far the best header is from the present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Distance {
    /// A day at most: each peer has little to give that the others do not.
    Near,
    Far,
}

impl Distance {
    fn of_header(header_time: u32) -> Distance {
        let day_ago = crate::clock::unix_seconds().saturating_sub(INITIAL_SYNC_HEADER_AGE_SECONDS);
        if u64::from(header_time) > day_ago {
            Distance::Near
        } else {
            Distance::Far
        }
    }
}

/// What the peers that wait are chosen by.
struct Moment<Alone, Told> {
    distance: Distance,
    /// Whether a peer has just been asked, and may still answer soon.
    is_answer_awaited: bool,
    /// Whether a peer may be asked while no other is.
    may_be_alone: Alone,
    /// Whether a peer told the height of its chain.
    has_told_its_height: Told,
}

/// The peers asked for headers, and those to come.
#[derive(Debug, Default)]
pub(super) struct HeaderSources {
    /// Those that wait for their turn, the first come first.
    waiting: VecDeque<PeerId>,
    /// Those asked, and asked again at each block that they announce.
    started: BTreeSet<PeerId>,
    /// Until when the peer asked alone may take.
    deadline: Option<Instant>,
    /// Those asked before their turn for a block that they announced.
    asked_announcers: AskedAnnouncers,
}

impl HeaderSources {
    /// `peer` serves blocks, and waits for its turn.
    pub(super) fn wait_for_its_turn(&mut self, peer: PeerId) {
        self.waiting.push_back(peer);
    }

    /// `peer` is asked now, whatever its turn.
    fn start(&mut self, peer: PeerId) {
        self.started.insert(peer);
    }

    /// Whether the turn of `peer` has come: it is then judged on the headers that it gives.
    pub(super) fn turn_of(&self, peer: PeerId) -> HeaderTurn {
        if self.started.contains(&peer) {
            HeaderTurn::Come
        } else {
            HeaderTurn::Awaited
        }
    }

    /// Whether `peer`, which announced the unknown block `block_hash`, is to be asked for headers; it then counts as asked.
    pub(super) fn is_to_ask_for(&mut self, peer: PeerId, block_hash: BlockHash) -> bool {
        let turn = self.turn_of(peer);
        self.asked_announcers.is_to_ask(peer, turn, block_hash)
    }

    pub(super) fn forget_announcer(&mut self, peer: PeerId) {
        self.asked_announcers.forget(peer);
    }

    /// Those whose turn it is: all of them near the present, one at most far from it.
    fn take_those_whose_turn_it_is(
        &mut self,
        moment: &Moment<impl Fn(PeerId) -> bool, impl Fn(PeerId) -> bool>,
    ) -> Vec<PeerId> {
        let mut waiting = self.waiting.iter();
        let position = match moment.distance {
            Distance::Near => {
                let all: Vec<PeerId> = self.waiting.drain(..).collect();
                self.started.extend(&all);
                return all;
            }
            Distance::Far if self.started.is_empty() => {
                waiting.position(|peer| (moment.may_be_alone)(*peer))
            }
            Distance::Far if moment.is_answer_awaited => None,
            Distance::Far => waiting.position(|peer| (moment.has_told_its_height)(*peer)),
        };
        let next = position.and_then(|position| self.waiting.remove(position));
        self.started.extend(next);
        next.into_iter().collect()
    }

    /// The peer asked alone, once it has had its time.
    fn late_alone(&self, now: Instant) -> Option<PeerId> {
        let is_past = self.deadline.is_some_and(|deadline| now > deadline);
        if !is_past || self.started.len() > 1 {
            return None;
        }
        self.started.first().copied()
    }

    /// `peer` goes back behind the others.
    fn put_back(&mut self, peer: PeerId) {
        self.started.remove(&peer);
        self.waiting.push_back(peer);
        self.deadline = None;
    }

    /// Forgets the peers `is_connected` does not know: another then has its turn.
    pub(super) fn keep_connected(&mut self, is_connected: impl Fn(&PeerId) -> bool) {
        self.waiting.retain(&is_connected);
        self.started.retain(is_connected);
    }
}

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// Asks each peer that the first download leaves for what follows the tip.
    pub(super) fn ask_every_peer_of_the_sync(&mut self) {
        for peer in self.session.pool.block_source_peers() {
            self.header_sources.start(peer);
            self.meet_again(peer);
        }
    }

    /// `peer`, just connected, is asked for headers in its turn when it serves blocks.
    pub(super) fn await_headers_of(&mut self, peer: PeerId) {
        if self.session.pool.blocks_served_by(peer).is_some() {
            self.header_sources.wait_for_its_turn(peer);
        }
    }

    /// Asks for headers of the peers whose turn it is, and leaves the one asked alone when it had its time.
    pub(super) fn tend_header_sources(&mut self) {
        let sources = &self.header_sources;
        if sources.waiting.is_empty() && sources.deadline.is_none() {
            return;
        }
        let pool = &self.session.pool;
        self.header_sources
            .keep_connected(|peer| pool.address_of(*peer).is_some());
        let header_time = self.best_header_time();
        let distance = Distance::of_header(header_time);
        match distance {
            Distance::Near => self.header_sources.deadline = None,
            Distance::Far => self.leave_the_late_source(),
        }
        let chosen = self.next_header_sources(distance);
        for peer in chosen {
            self.start_asking(peer);
            if distance == Distance::Far {
                self.header_sources.deadline = Some(headers_download_deadline(
                    Instant::now(),
                    HEADERS_DOWNLOAD_TIMEOUT_BASE,
                    header_time,
                    NodeClock::System.now(),
                ));
            }
        }
    }

    /// The peers to ask for headers now, from a best header at `distance` from the present.
    fn next_header_sources(&mut self, distance: Distance) -> Vec<PeerId> {
        let pool = &self.session.pool;
        let preferred = pool.preferred_block_sources();
        let no_block_is_awaited = self.in_flight.is_empty();
        let now = Instant::now();
        let mut started = self.header_sources.started.iter();
        let moment = Moment {
            distance,
            is_answer_awaited: started.any(|peer| {
                pool.headers_awaited_for(*peer, now)
                    .is_some_and(|waited| waited <= LONGEST_WAIT_FOR_AN_ANSWER)
            }),
            may_be_alone: |peer| {
                preferred.is_empty() || no_block_is_awaited || preferred.contains(&peer)
            },
            has_told_its_height: |peer| {
                let handshake = pool.handshake_of(peer);
                handshake.is_some_and(|handshake| handshake.their_version.start_height >= 0)
            },
        };
        self.header_sources.take_those_whose_turn_it_is(&moment)
    }

    /// The first request to `peer`, from the block before the header of most work: it then has something to answer, which tells
    /// how far its chain goes, and does not give again the headers whose blocks are awaited.
    fn start_asking(&mut self, peer: PeerId) {
        let tip_height = self.active.tip_height();
        let tip_hash = self.active.tip().map(|tip| tip.block_hash);
        let ahead = self.header_ahead_of_the_tip();
        let best_height = ahead.map_or(tip_height, |entry| entry.height);
        let height = best_height.saturating_sub(1);
        let before_it = ahead.map(|entry| entry.header.previous_block_hash);
        let beyond_the_tip = before_it.filter(|block_hash| tip_hash != Some(*block_hash));
        crate::log_debug!(
            LogCategory::Net,
            "initial getheaders ({height}) to peer={}",
            peer.number()
        );
        if let Some(block_hash) = beyond_the_tip {
            self.ask_for_headers_past(peer, block_hash);
        } else {
            self.ask_for_headers_after(peer, height);
        }
    }

    /// The time of the header of most work.
    fn best_header_time(&self) -> u32 {
        if let Some(entry) = self.header_ahead_of_the_tip() {
            return entry.header.time;
        }
        self.active.tip().map_or(0, |tip| tip.header.time)
    }

    /// The header of most work, when it has more than the tip.
    fn header_ahead_of_the_tip(&self) -> Option<&TreeHeader> {
        let block_hash = self.tree.most_work_above(self.active.tip_work())?;
        self.tree.get(&block_hash)
    }

    /// Leaves the peer asked alone, past its time, when another that the node prefers can be asked. One that the operator never
    /// bans goes behind the others.
    fn leave_the_late_source(&mut self) {
        let Some(late) = self.header_sources.late_alone(Instant::now()) else {
            return;
        };
        let preferred = self.session.pool.preferred_block_sources();
        if preferred.iter().all(|peer| *peer == late) {
            return;
        }
        if self.session.pool.is_never_banned(late) {
            crate::log_info!(
                "Timeout downloading headers from noban peer, not disconnecting peer={}",
                late.number()
            );
            self.header_sources.put_back(late);
            return;
        }
        self.header_sources.deadline = None;
        let cause = DropCause::Headers(HeaderSyncError::HeadersDownloadTimeout {
            chain_height: self.active.tip_height(),
        });
        self.forget_requests_of(late);
        self.session.pool.drop_peer(late, cause);
    }
}

#[cfg(test)]
#[path = "header_sources_tests.rs"]
mod tests;
