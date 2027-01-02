//! Whose event the node's loop takes next. One peer may have sent fifty heavy payments when the block of another comes:
//! each peer has one event taken in its turn, and what is not a payment goes before those that are. The block waits for the
//! payment being judged, and for no other.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::mpsc::Receiver;

use super::{PeerEvent, PeerId};
use crate::tx_relay::TransactionRelayMessage;

/// How many events may go before the payment whose turn it is: whatever the others send, it does not wait for ever.
const MOST_EVENTS_BEFORE_A_PAYMENT: u32 = 16;

/// Who took the last turn.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum LastTurn {
    #[default]
    OfAPeer,
    OfTheNode,
}

/// The events that wait: those of a peer in the order it sent them, and those of the node itself in theirs.
#[derive(Debug, Default)]
pub(super) struct EventTurns {
    of_peers: HashMap<PeerId, VecDeque<PeerEvent>>,
    /// The peers with an event that waits, each once, the next one first.
    next_peers: VecDeque<PeerId>,
    /// The requests of the interfaces, the verdicts of the other threads, the connections that come.
    of_the_node: VecDeque<PeerEvent>,
    /// The peers whose introduction was noted before its turn.
    noted_early: HashSet<PeerId>,
    last_turn: LastTurn,
    /// How many events went before the payment whose turn it is.
    passed_count: u32,
}

impl EventTurns {
    /// Takes in all that `events` holds now.
    pub(super) fn take_in(&mut self, events: &Receiver<PeerEvent>) {
        for event in events.try_iter() {
            self.add(event);
        }
    }

    fn add(&mut self, event: PeerEvent) {
        let Some(peer) = sender_of(&event) else {
            self.of_the_node.push_back(event);
            return;
        };
        let of_this_peer = self.of_peers.entry(peer).or_default();
        if of_this_peer.is_empty() {
            self.next_peers.push_back(peer);
        }
        of_this_peer.push_back(event);
    }

    /// The next event: one of the node and one of a peer by turns, and the peers one after the other.
    pub(super) fn next(&mut self) -> Option<PeerEvent> {
        let is_for_the_node = self.last_turn == LastTurn::OfAPeer || self.next_peers.is_empty();
        if is_for_the_node && let Some(event) = self.of_the_node.pop_front() {
            self.last_turn = LastTurn::OfTheNode;
            return Some(event);
        }
        let peer = self.next_peer()?;
        let of_this_peer = self.of_peers.get_mut(&peer)?;
        let event = of_this_peer.pop_front();
        if of_this_peer.is_empty() {
            self.of_peers.remove(&peer);
        } else {
            self.next_peers.push_back(peer);
        }
        self.last_turn = LastTurn::OfAPeer;
        event
    }

    /// What the peers that have just connected said of themselves, and that waits for its turn, each once: the events keep their
    /// turns. A peer says it before anything else.
    pub(super) fn introductions_to_note(&mut self) -> Vec<&PeerEvent> {
        let mut introductions = Vec::new();
        for peer in &self.next_peers {
            let first = self.of_peers.get(peer).and_then(VecDeque::front);
            if let Some(introduction) = first.filter(|event| is_an_introduction(event))
                && self.noted_early.insert(*peer)
            {
                introductions.push(introduction);
            }
        }
        introductions
    }

    /// Whether the introduction of `peer`, whose turn has come, was among [`EventTurns::introductions_to_note`] before.
    pub(super) fn was_noted_early(&mut self, peer: PeerId) -> bool {
        self.noted_early.remove(&peer)
    }

    /// The peer whose turn it is: the first in line, unless it has a payment to give and another has something else.
    fn next_peer(&mut self) -> Option<PeerId> {
        let has_a_payment = |peer: &PeerId| {
            let first = self.of_peers.get(peer).and_then(VecDeque::front);
            first.is_some_and(is_a_payment)
        };
        if !has_a_payment(self.next_peers.front()?) {
            return self.next_peers.pop_front();
        }
        let first_with_something_else =
            self.next_peers.iter().position(|peer| !has_a_payment(peer));
        if let Some(position) = first_with_something_else
            && self.passed_count < MOST_EVENTS_BEFORE_A_PAYMENT
        {
            self.passed_count = self.passed_count.saturating_add(1);
            return self.next_peers.remove(position);
        }
        self.passed_count = 0;
        self.next_peers.pop_front()
    }

    /// How many wait.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        let of_peers: usize = self.of_peers.values().map(VecDeque::len).sum();
        of_peers.saturating_add(self.of_the_node.len())
    }
}

/// The one kind of event that may take the loop long.
fn is_a_payment(event: &PeerEvent) -> bool {
    matches!(
        event,
        PeerEvent::TransactionRelay {
            message: TransactionRelayMessage::Transaction(_),
            ..
        }
    )
}

/// Whether `event` says that the handshake of a peer is over.
fn is_an_introduction(event: &PeerEvent) -> bool {
    matches!(
        event,
        PeerEvent::Connected { .. } | PeerEvent::InboundConnected { .. }
    )
}

/// The peer whose thread reports `event`, `None` for the node's own.
fn sender_of(event: &PeerEvent) -> Option<PeerId> {
    match event {
        PeerEvent::Connected { peer, .. }
        | PeerEvent::InboundConnected { peer, .. }
        | PeerEvent::ConnectionFailed { peer, .. }
        | PeerEvent::Headers { peer, .. }
        | PeerEvent::Block { peer, .. }
        | PeerEvent::BlocksNotFound { peer, .. }
        | PeerEvent::PrefersHeaders { peer }
        | PeerEvent::BlocksAnnounced { peer, .. }
        | PeerEvent::Addresses { peer, .. }
        | PeerEvent::AddressesRequested { peer }
        | PeerEvent::PingAnswered { peer, .. }
        | PeerEvent::PingInTurn { peer, .. }
        | PeerEvent::CompactBlocksOffered { peer, .. }
        | PeerEvent::CompactBlock { peer, .. }
        | PeerEvent::HeaderAhead { peer, .. }
        | PeerEvent::BlockTransactions { peer, .. }
        | PeerEvent::HeadersServed { peer, .. }
        | PeerEvent::LinkFailed { peer, .. }
        | PeerEvent::TransactionRelay { peer, .. } => Some(*peer),
        PeerEvent::InboundConnection(_)
        | PeerEvent::I2p(_)
        | PeerEvent::CopyChecked(_)
        | PeerEvent::BatchStarted
        | PeerEvent::BlockReadBack(_)
        | PeerEvent::Local(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;
    use crate::handshake::PeerHandshake;
    use crate::peer::PeerError;

    const BUSY: PeerId = PeerId(1);
    const OTHER: PeerId = PeerId(2);

    fn payment(peer: PeerId, marker: u8) -> PeerEvent {
        PeerEvent::TransactionRelay {
            peer,
            message: TransactionRelayMessage::Transaction(vec![marker]),
        }
    }

    fn block(peer: PeerId) -> PeerEvent {
        PeerEvent::Block {
            peer,
            payload: Vec::new(),
        }
    }

    /// What each event is, in the order the loop takes them.
    fn taken(events: Vec<PeerEvent>) -> Vec<String> {
        let (sender, receiver) = mpsc::channel();
        for event in events {
            sender.send(event).unwrap();
        }
        let mut turns = EventTurns::default();
        turns.take_in(&receiver);
        let mut names = Vec::new();
        while let Some(event) = turns.next() {
            names.push(match event {
                PeerEvent::TransactionRelay {
                    peer,
                    message: TransactionRelayMessage::Transaction(payload),
                } => format!("payment {} of {}", payload[0], peer.number()),
                PeerEvent::Block { peer, .. } => format!("block of {}", peer.number()),
                PeerEvent::LinkFailed { peer, .. } => format!("end of {}", peer.number()),
                PeerEvent::BatchStarted => "the node's own".to_owned(),
                other => format!("{other:?}"),
            });
        }
        assert_eq!(turns.len(), 0);
        names
    }

    /// A peer that calls the node is noted as one that the node called, once, and nothing is kept of it after its turn.
    #[test]
    fn derived_a_peer_noted_early_leaves_nothing_behind_once_its_turn_has_come() {
        let (sender, receiver) = mpsc::channel();
        let handshake = PeerHandshake::for_tests(([127, 0, 0, 2], 18_444).into());
        let introduction = PeerEvent::InboundConnected {
            peer: OTHER,
            handshake,
        };
        sender.send(introduction).unwrap();
        let mut turns = EventTurns::default();
        turns.take_in(&receiver);

        assert_eq!(turns.introductions_to_note().len(), 1);
        assert_eq!(turns.introductions_to_note().len(), 0);
        assert!(turns.next().is_some());
        assert!(turns.was_noted_early(OTHER));
        assert!(!turns.was_noted_early(OTHER));
    }

    #[test]
    fn breaking_a_block_does_not_wait_for_the_payments_that_came_before_it() {
        let mut events: Vec<PeerEvent> = (0..5).map(|marker| payment(BUSY, marker)).collect();
        events.push(block(OTHER));

        assert_eq!(taken(events)[0], "block of 2");
    }

    /// Two peers give payments: neither waits for all those of the other.
    #[test]
    fn breaking_a_payment_waits_for_one_of_each_other_peer() {
        let mut events: Vec<PeerEvent> = (0..3).map(|marker| payment(BUSY, marker)).collect();
        events.push(payment(OTHER, 0));

        assert_eq!(taken(events)[1], "payment 0 of 2");
    }

    /// A peer that never stops sending something else does not keep the payments out.
    #[test]
    fn inverse_a_payment_has_its_turn_whatever_the_others_send() {
        let mut events = vec![payment(BUSY, 0), payment(BUSY, 1)];
        events.extend((0..50).map(|_number| block(OTHER)));

        let taken = taken(events);
        let mut positions = Vec::new();
        for (position, name) in taken.iter().enumerate() {
            if name.starts_with("payment") {
                positions.push(position);
            }
        }

        let passed = usize::try_from(MOST_EVENTS_BEFORE_A_PAYMENT).unwrap();
        // Between the two, the other peer has its own turn, then as many events pass again.
        assert_eq!(positions, [passed, passed + 1 + 1 + passed]);
    }

    /// What a peer says is taken in the order it says it, its end after all the rest.
    #[test]
    fn neutral_the_events_of_one_peer_keep_their_order() {
        let gone = PeerEvent::LinkFailed {
            peer: BUSY,
            error: PeerError::PeerClosed,
        };
        let events = vec![payment(BUSY, 0), block(BUSY), payment(BUSY, 1), gone];

        assert_eq!(
            taken(events),
            ["payment 0 of 1", "block of 1", "payment 1 of 1", "end of 1"]
        );
    }

    /// Whoever asks something of the node waits behind one event at most, and does not hold the peers back either.
    #[test]
    fn inverse_the_node_s_own_events_and_those_of_the_peers_take_turns() {
        let events = vec![
            payment(BUSY, 0),
            payment(BUSY, 1),
            PeerEvent::BatchStarted,
            PeerEvent::BatchStarted,
            PeerEvent::BatchStarted,
        ];

        assert_eq!(
            taken(events),
            [
                "the node's own",
                "payment 0 of 1",
                "the node's own",
                "payment 1 of 1",
                "the node's own"
            ]
        );
    }

    #[test]
    fn passing_events_that_come_one_by_one_are_taken_at_once() {
        let (sender, receiver) = mpsc::channel();
        let mut turns = EventTurns::default();
        for marker in 0..3 {
            sender.send(payment(BUSY, marker)).unwrap();
            turns.take_in(&receiver);
            assert!(turns.next().is_some());
            assert!(turns.next().is_none());
        }
    }

    /// Nothing is kept of a peer once its events are taken: peers come and go for months.
    #[test]
    fn derived_a_peer_whose_events_are_taken_leaves_nothing_behind() {
        let mut turns = EventTurns::default();
        for number in 0..100 {
            turns.add(block(PeerId(number)));
        }
        while turns.next().is_some() {}
        assert!(turns.of_peers.is_empty() && turns.next_peers.is_empty());
    }
}
