//! What peers said of transactions while somebody read the mempool: kept in the order it came, for the turn that may
//! change the mempool again.

use std::collections::VecDeque;

use crate::peer_pool::PeerId;
use crate::tx_relay::TransactionRelayMessage;

/// A message put off.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PutOffMessage {
    pub(super) peer: PeerId,
    pub(super) message: TransactionRelayMessage,
    /// What it counts in the peer's receive buffer meanwhile: a peer that fills it is not read any more.
    pub(super) charge_bytes: usize,
}

#[derive(Debug, Default)]
pub(super) struct PutOffMessages {
    messages: VecDeque<PutOffMessage>,
    /// How many were ever put off.
    put_off_count: u64,
    /// How many were ever taken: the first ones.
    taken_count: u64,
}

/// A place in the line of the messages put off: after those that were there when it was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PlaceInLine(u64);

impl PutOffMessages {
    pub(super) fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    pub(super) fn push(&mut self, message: PutOffMessage) {
        self.put_off_count = self.put_off_count.saturating_add(1);
        self.messages.push_back(message);
    }

    pub(super) fn take_first(&mut self) -> Option<PutOffMessage> {
        let first = self.messages.pop_front()?;
        self.taken_count = self.taken_count.saturating_add(1);
        Some(first)
    }

    /// The place of what comes now.
    pub(super) fn next_place(&self) -> PlaceInLine {
        PlaceInLine(self.put_off_count)
    }

    /// Whether every message before `place` was taken.
    pub(super) fn has_come_to(&self, place: PlaceInLine) -> bool {
        self.taken_count >= place.0
    }

    /// Whether something that `peer` said is still here.
    pub(super) fn holds_some_of(&self, peer: PeerId) -> bool {
        self.messages.iter().any(|put_off| put_off.peer == peer)
    }
}
