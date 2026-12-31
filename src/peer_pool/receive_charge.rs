//! What each event a peer's thread hands to the coordinator counts in the peer's receive buffer.

use bitcoin2050_p2p::message::InventoryEntry;
use bitcoin2050_primitives::{BlockHash, BlockHeader};

use super::{PeerEvent, PeerId};
use crate::address::GossipedAddress;
use crate::tx_relay::TransactionRelayMessage;

/// The peer an event counts against and what it counts, in bytes.
pub(super) fn receive_charge(event: &PeerEvent) -> Option<(PeerId, usize)> {
    let (peer, heap_bytes) = match event {
        PeerEvent::Connected { .. }
        | PeerEvent::InboundConnected { .. }
        | PeerEvent::ConnectionFailed { .. }
        | PeerEvent::LinkFailed { .. }
        | PeerEvent::InboundConnection(_)
        | PeerEvent::I2p(_)
        | PeerEvent::CopyChecked(_)
        | PeerEvent::BatchStarted
        | PeerEvent::BlockReadBack(_)
        | PeerEvent::Local(_) => return None,
        PeerEvent::Headers { peer, headers } => {
            (*peer, bytes_of::<BlockHeader>(headers.headers().len()))
        }
        PeerEvent::Block { peer, payload }
        | PeerEvent::CompactBlock { peer, payload }
        | PeerEvent::BlockTransactions { peer, payload } => (*peer, payload.len()),
        PeerEvent::BlocksNotFound { peer, block_hashes }
        | PeerEvent::BlocksAnnounced { peer, block_hashes } => {
            (*peer, bytes_of::<BlockHash>(block_hashes.len()))
        }
        PeerEvent::Addresses {
            peer,
            addresses,
            relayable,
        } => {
            let address_count = addresses.len().saturating_add(relayable.len());
            (*peer, bytes_of::<GossipedAddress>(address_count))
        }
        PeerEvent::PrefersHeaders { peer }
        | PeerEvent::AddressesRequested { peer }
        | PeerEvent::PingAnswered { peer, .. }
        | PeerEvent::PingInTurn { peer, .. }
        | PeerEvent::CompactBlocksOffered { peer, .. }
        | PeerEvent::HeaderAhead { peer, .. }
        | PeerEvent::HeadersServed { peer, .. } => (*peer, 0),
        PeerEvent::TransactionRelay { peer, message } => {
            return Some((*peer, relay_charge(message)));
        }
    };
    Some((peer, size_of::<PeerEvent>().saturating_add(heap_bytes)))
}

/// What an event counts that brings `message`, in bytes.
pub(super) fn relay_charge(message: &TransactionRelayMessage) -> usize {
    size_of::<PeerEvent>().saturating_add(relay_heap_bytes(message))
}

/// The bytes the payload of a relay message holds beside its record.
fn relay_heap_bytes(message: &TransactionRelayMessage) -> usize {
    match message {
        TransactionRelayMessage::Transaction(payload) => payload.len(),
        TransactionRelayMessage::Inventory(entries)
        | TransactionRelayMessage::NotFound(entries)
        | TransactionRelayMessage::GetData(entries) => bytes_of::<InventoryEntry>(entries.len()),
        TransactionRelayMessage::FeeFilter(_)
        | TransactionRelayMessage::MempoolRequest
        | TransactionRelayMessage::FilterChanged(_)
        | TransactionRelayMessage::BloomFilter(_) => 0,
    }
}

/// The bytes of `count` items of `Item`.
fn bytes_of<Item>(count: usize) -> usize {
    count.saturating_mul(size_of::<Item>())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bitcoin2050_p2p::message::InventoryEntry;
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::receive_charge;
    use crate::peer::PeerError;
    use crate::peer_pool::{PeerEvent, PeerId};
    use crate::tx_relay::TransactionRelayMessage;

    const PEER: PeerId = PeerId(3);

    /// A block counts its record and every byte of its payload against its sender.
    #[test]
    fn passing_a_block_counts_its_payload_against_its_sender() {
        let event = PeerEvent::Block {
            peer: PEER,
            payload: vec![0; 1_000],
        };

        assert_eq!(
            receive_charge(&event),
            Some((PEER, size_of::<PeerEvent>() + 1_000))
        );
    }

    /// The life of a connection is no message of the peer: it counts nothing.
    #[test]
    fn breaking_a_link_failure_counts_nothing() {
        let event = PeerEvent::LinkFailed {
            peer: PEER,
            error: PeerError::PeerClosed,
        };

        assert_eq!(receive_charge(&event), None);
    }

    /// A message with no payload still counts its record: a flood of small messages is bounded too.
    #[test]
    fn neutral_a_message_without_payload_counts_its_record() {
        let event = PeerEvent::PingAnswered {
            peer: PEER,
            round_trip: Duration::from_millis(5),
        };

        assert_eq!(receive_charge(&event), Some((PEER, size_of::<PeerEvent>())));
    }

    /// The thread charges an event before sending it and the coordinator releases it once taken,
    /// from the same event: the charge is a function of the event alone, the same on both sides.
    #[test]
    fn inverse_the_charge_released_is_the_charge_added() {
        let event = PeerEvent::TransactionRelay {
            peer: PEER,
            message: TransactionRelayMessage::GetData(vec![
                InventoryEntry::witness_block(
                    BlockHash::from_hash(Hash256::ZERO)
                );
                10
            ]),
        };

        let added = receive_charge(&event);
        let moved = event;
        let released = receive_charge(&moved);

        assert_eq!(added, released);
    }

    /// The entries of a relay message count by their size in memory.
    #[test]
    fn derived_relay_entries_count_by_their_size() {
        let entries = vec![InventoryEntry::witness_block(BlockHash::from_hash(Hash256::ZERO)); 7];
        let event = PeerEvent::TransactionRelay {
            peer: PEER,
            message: TransactionRelayMessage::Inventory(entries),
        };

        assert_eq!(
            receive_charge(&event),
            Some((
                PEER,
                size_of::<PeerEvent>() + 7 * size_of::<InventoryEntry>()
            ))
        );
    }
}
