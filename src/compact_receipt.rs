//! What the node does with a compact block once its header is accepted, and with the transactions
//! that complete one, decided apart from the node's state so that each rule is tested alone.

use crate::blocks_in_flight::MAX_COMPACT_BLOCK_REQUESTS_PER_BLOCK;

/// Blocks in flight from one peer at most.
pub const MAX_BLOCKS_IN_FLIGHT_PER_PEER: usize = 16;

/// What the handler reads once the compact block's header is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one condition, read once by `start_compact_block`"
)]
pub struct CompactBlockSituation {
    /// Whether the node has the block's data.
    pub has_block_data: bool,
    /// Whether the block has more work than the active tip.
    pub has_more_work_than_tip: bool,
    /// How many peers the block is in flight from.
    pub requests_in_flight: usize,
    /// Whether it is in flight from this peer.
    pub is_requested_from_peer: bool,
    /// How many blocks are in flight from this peer.
    pub peer_requests_in_flight: usize,
    /// Whether we asked this peer to push compact blocks to us.
    pub is_peer_our_announcer: bool,
    /// Whether the tip is recent enough to fetch blocks directly.
    pub can_direct_fetch: bool,
    /// Whether the block is at most two above the tip.
    pub is_within_two_of_tip: bool,
}

/// Why a compact block is ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoredCompactBlock {
    /// The block is at hand already.
    AlreadyHave,
    /// Neither asked of the peer nor pushed by one of our announcers.
    Unsolicited,
    /// Its chain has no more work than the tip, and nobody asked for it.
    LessWork,
    /// The tip is not recent and the block is in flight from nobody: the download in parallel
    /// fetches it.
    NotCloseToTip,
    /// More than two above the tip, unasked: its header was taken as an announcement.
    TakenAsHeader,
}

/// What to do with a compact block before rebuilding it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactBlockStart {
    /// Ignore it.
    Ignore(IgnoredCompactBlock),
    /// Ask the peer for the whole block (`MSG_BLOCK` with witnesses).
    AskWholeBlock,
    /// Rebuild it under a request of this peer.
    Rebuild,
    /// Rebuild it without a request, from the mempool alone; a block then whole is taken as if
    /// asked for, anything else is dropped.
    RebuildOptimistically,
}

/// The handler from the block's availability to the choice of a rebuild.
#[must_use]
pub fn start_compact_block(situation: &CompactBlockSituation) -> CompactBlockStart {
    if situation.has_block_data {
        return CompactBlockStart::Ignore(IgnoredCompactBlock::AlreadyHave);
    }
    if !situation.is_requested_from_peer && !situation.is_peer_our_announcer {
        return CompactBlockStart::Ignore(IgnoredCompactBlock::Unsolicited);
    }
    if !situation.has_more_work_than_tip {
        if situation.is_requested_from_peer {
            return CompactBlockStart::AskWholeBlock;
        }
        return CompactBlockStart::Ignore(IgnoredCompactBlock::LessWork);
    }
    if situation.requests_in_flight == 0 && !situation.can_direct_fetch {
        return CompactBlockStart::Ignore(IgnoredCompactBlock::NotCloseToTip);
    }
    if !situation.is_within_two_of_tip {
        if situation.is_requested_from_peer {
            return CompactBlockStart::AskWholeBlock;
        }
        return CompactBlockStart::Ignore(IgnoredCompactBlock::TakenAsHeader);
    }
    let has_room = situation.requests_in_flight < MAX_COMPACT_BLOCK_REQUESTS_PER_BLOCK
        && situation.peer_requests_in_flight < MAX_BLOCKS_IN_FLIGHT_PER_PEER;
    if has_room || situation.is_requested_from_peer {
        return CompactBlockStart::Rebuild;
    }
    CompactBlockStart::RebuildOptimistically
}

/// How a step of a rebuild ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebuildStatus {
    Done,
    /// Not the peer's fault (a short-id collision, a copy that does not match its header).
    Failed,
    /// The peer's fault.
    Invalid,
}

/// The peer's fault: `Misbehaving`, after its request of the block is forgotten.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Misbehaviour;

/// What the node knows of the block's requests and of the peer, as they stood before this peer's
/// request was added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one condition, read once by `after_init`"
)]
pub struct RaceContext {
    /// Whether this peer is first in line for the block, or nobody was.
    pub is_first_in_flight: bool,
    /// Whether we asked this peer for this block, because those asked before take too long.
    pub is_asked_beside_others: bool,
    /// Whether we asked this peer to push compact blocks to us.
    pub is_peer_our_announcer: bool,
    /// Whether this peer connected to us.
    pub is_peer_inbound: bool,
    /// Whether an outbound peer is asked for the block.
    pub is_requested_from_outbound: bool,
    /// How many peers the block was in flight from.
    pub requests_in_flight: usize,
}

/// The next step of a rebuild once its prefilled transactions are placed and the mempool walked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitStep {
    /// Every transaction is at hand: fill the block with none received.
    Fill,
    /// Ask the missing transactions (`getblocktxn`).
    RequestTransactions,
    /// Ask the whole block, keeping this peer's request.
    AskWholeBlock,
    /// Forget this peer's request and wait for the other peers.
    GiveUp,
}

/// The step after the compact block was read: `status` is its outcome, `has_missing` whether
/// transactions are missing.
///
/// # Errors
///
/// [`Misbehaviour`] when the peer's data is invalid.
pub fn after_init(
    status: RebuildStatus,
    has_missing: bool,
    context: &RaceContext,
) -> Result<InitStep, Misbehaviour> {
    match status {
        RebuildStatus::Invalid => return Err(Misbehaviour),
        RebuildStatus::Failed if context.is_first_in_flight => return Ok(InitStep::AskWholeBlock),
        RebuildStatus::Failed => return Ok(InitStep::GiveUp),
        RebuildStatus::Done => {}
    }
    if !has_missing {
        return Ok(InitStep::Fill);
    }
    // Who may be asked beside the others was decided when it was.
    if context.is_first_in_flight || context.is_asked_beside_others {
        return Ok(InitStep::RequestTransactions);
    }
    let is_last_slot_free_for_outbound =
        context.requests_in_flight < MAX_COMPACT_BLOCK_REQUESTS_PER_BLOCK.saturating_sub(1);
    let may_race = context.is_peer_our_announcer
        && (!context.is_peer_inbound
            || context.is_requested_from_outbound
            || is_last_slot_free_for_outbound);
    if may_race {
        return Ok(InitStep::RequestTransactions);
    }
    Ok(InitStep::GiveUp)
}

/// The next step of a rebuild once its missing transactions came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillStep {
    /// The block is whole: take it, as a block received through a compact block.
    Take,
    /// Ask the whole block, keeping this peer's request, its reconstruction spent.
    AskWholeBlock,
    /// Forget this peer's request and wait for the first download.
    GiveUp,
}

/// The step after the missing transactions came.
///
/// # Errors
///
/// [`Misbehaviour`] when the peer's data is invalid.
pub fn after_fill(
    status: RebuildStatus,
    is_first_in_flight: bool,
) -> Result<FillStep, Misbehaviour> {
    match status {
        RebuildStatus::Invalid => Err(Misbehaviour),
        RebuildStatus::Failed if is_first_in_flight => Ok(FillStep::AskWholeBlock),
        RebuildStatus::Failed => Ok(FillStep::GiveUp),
        RebuildStatus::Done => Ok(FillStep::Take),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CompactBlockSituation, CompactBlockStart, FillStep, IgnoredCompactBlock, InitStep,
        MAX_BLOCKS_IN_FLIGHT_PER_PEER, Misbehaviour, RaceContext, RebuildStatus, after_fill,
        after_init, start_compact_block,
    };
    use crate::blocks_in_flight::MAX_COMPACT_BLOCK_REQUESTS_PER_BLOCK;

    /// A new block on the tip pushed by an announcer, in flight from nobody.
    fn pushed_new_block() -> CompactBlockSituation {
        CompactBlockSituation {
            has_block_data: false,
            has_more_work_than_tip: true,
            requests_in_flight: 0,
            is_requested_from_peer: false,
            peer_requests_in_flight: 0,
            is_peer_our_announcer: true,
            can_direct_fetch: true,
            is_within_two_of_tip: true,
        }
    }

    /// A second peer racing the first.
    fn second_in_line() -> RaceContext {
        RaceContext {
            is_first_in_flight: false,
            is_asked_beside_others: false,
            is_peer_our_announcer: true,
            is_peer_inbound: true,
            is_requested_from_outbound: false,
            requests_in_flight: 1,
        }
    }

    /// A block pushed by an announcer is rebuilt; so is one already in flight from another peer,
    /// under a second request: the parallel download the node allows.
    #[test]
    fn passing_a_pushed_block_is_rebuilt_even_when_in_flight_elsewhere() {
        let in_flight_elsewhere = CompactBlockSituation {
            requests_in_flight: 1,
            ..pushed_new_block()
        };

        assert_eq!(
            start_compact_block(&pushed_new_block()),
            CompactBlockStart::Rebuild
        );
        assert_eq!(
            start_compact_block(&in_flight_elsewhere),
            CompactBlockStart::Rebuild
        );
        assert_eq!(
            after_init(RebuildStatus::Done, true, &second_in_line()),
            Ok(InitStep::RequestTransactions)
        );
    }

    /// Every slot taken, the block is rebuilt from the mempool alone; and the refusals each have
    /// their reason.
    #[test]
    fn breaking_full_slots_rebuild_optimistically_and_refusals_keep_their_reason() {
        let slots_full = CompactBlockSituation {
            requests_in_flight: MAX_COMPACT_BLOCK_REQUESTS_PER_BLOCK,
            ..pushed_new_block()
        };
        let peer_full = CompactBlockSituation {
            peer_requests_in_flight: MAX_BLOCKS_IN_FLIGHT_PER_PEER,
            ..pushed_new_block()
        };
        let unsolicited = CompactBlockSituation {
            is_peer_our_announcer: false,
            ..pushed_new_block()
        };
        let far_ahead = CompactBlockSituation {
            is_within_two_of_tip: false,
            ..pushed_new_block()
        };

        assert_eq!(
            start_compact_block(&slots_full),
            CompactBlockStart::RebuildOptimistically
        );
        assert_eq!(
            start_compact_block(&peer_full),
            CompactBlockStart::RebuildOptimistically
        );
        assert_eq!(
            start_compact_block(&unsolicited),
            CompactBlockStart::Ignore(IgnoredCompactBlock::Unsolicited)
        );
        assert_eq!(
            start_compact_block(&far_ahead),
            CompactBlockStart::Ignore(IgnoredCompactBlock::TakenAsHeader)
        );
        assert_eq!(
            after_init(RebuildStatus::Invalid, true, &second_in_line()),
            Err(Misbehaviour)
        );
        assert_eq!(after_fill(RebuildStatus::Invalid, true), Err(Misbehaviour));
    }

    /// A block at hand, or one of less work nobody asked for, changes nothing; a peer asked for its
    /// block keeps its slot whatever the slots of the others.
    #[test]
    fn neutral_a_block_at_hand_or_of_less_work_is_ignored() {
        let at_hand = CompactBlockSituation {
            has_block_data: true,
            ..pushed_new_block()
        };
        let less_work = CompactBlockSituation {
            has_more_work_than_tip: false,
            ..pushed_new_block()
        };
        let asked_with_full_slots = CompactBlockSituation {
            is_requested_from_peer: true,
            requests_in_flight: MAX_COMPACT_BLOCK_REQUESTS_PER_BLOCK,
            ..pushed_new_block()
        };

        assert_eq!(
            start_compact_block(&at_hand),
            CompactBlockStart::Ignore(IgnoredCompactBlock::AlreadyHave)
        );
        assert_eq!(
            start_compact_block(&less_work),
            CompactBlockStart::Ignore(IgnoredCompactBlock::LessWork)
        );
        assert_eq!(
            start_compact_block(&asked_with_full_slots),
            CompactBlockStart::Rebuild
        );
    }

    /// The first in line falls back to the whole block when its rebuild fails; any other gives up
    /// and waits for it.
    #[test]
    fn inverse_the_first_in_line_falls_back_and_the_others_give_up() {
        let first = RaceContext {
            is_first_in_flight: true,
            ..second_in_line()
        };
        let asked_less_work = CompactBlockSituation {
            is_requested_from_peer: true,
            has_more_work_than_tip: false,
            ..pushed_new_block()
        };

        assert_eq!(
            after_init(RebuildStatus::Failed, true, &first),
            Ok(InitStep::AskWholeBlock)
        );
        assert_eq!(
            after_init(RebuildStatus::Failed, true, &second_in_line()),
            Ok(InitStep::GiveUp)
        );
        assert_eq!(
            after_fill(RebuildStatus::Failed, true),
            Ok(FillStep::AskWholeBlock)
        );
        assert_eq!(
            after_fill(RebuildStatus::Failed, false),
            Ok(FillStep::GiveUp)
        );
        assert_eq!(after_fill(RebuildStatus::Done, false), Ok(FillStep::Take));
        assert_eq!(
            start_compact_block(&asked_less_work),
            CompactBlockStart::AskWholeBlock
        );
    }

    /// The node keeps the last parallel slot for an outbound peer: an inbound announcer that is not
    /// first gets it only while an outbound peer is asked, or a slot remains before the last.
    #[test]
    fn derived_the_last_parallel_slot_is_kept_for_an_outbound_peer() {
        let inbound_on_last_slot = RaceContext {
            requests_in_flight: MAX_COMPACT_BLOCK_REQUESTS_PER_BLOCK - 1,
            ..second_in_line()
        };
        let with_outbound_asked = RaceContext {
            is_requested_from_outbound: true,
            ..inbound_on_last_slot
        };
        let outbound = RaceContext {
            is_peer_inbound: false,
            ..inbound_on_last_slot
        };
        let not_announcer = RaceContext {
            is_peer_our_announcer: false,
            ..second_in_line()
        };

        assert_eq!(
            after_init(RebuildStatus::Done, true, &inbound_on_last_slot),
            Ok(InitStep::GiveUp)
        );
        assert_eq!(
            after_init(RebuildStatus::Done, true, &with_outbound_asked),
            Ok(InitStep::RequestTransactions)
        );
        assert_eq!(
            after_init(RebuildStatus::Done, true, &outbound),
            Ok(InitStep::RequestTransactions)
        );
        assert_eq!(
            after_init(RebuildStatus::Done, true, &not_announcer),
            Ok(InitStep::GiveUp)
        );
        assert_eq!(
            after_init(RebuildStatus::Done, false, &not_announcer),
            Ok(InitStep::Fill)
        );
    }

    /// A peer that pushes nothing, asked because the first one takes too long: what it gives serves.
    #[test]
    fn passing_a_peer_asked_beside_the_first_completes_its_compact_block() {
        let asked_too = RaceContext {
            is_asked_beside_others: true,
            is_peer_our_announcer: false,
            ..second_in_line()
        };

        assert_eq!(
            after_init(RebuildStatus::Done, true, &asked_too),
            Ok(InitStep::RequestTransactions)
        );
    }
}
