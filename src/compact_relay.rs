//! Compact blocks (BIP152) both ways: how each peer wants its blocks announced, and which peers
//! announce theirs to us before we ask.

use std::collections::VecDeque;

use bitcoin2050_p2p::command::{CommandName, CommandNameError};
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, SendCompactMessage};
use bitcoin2050_primitives::{Block, IdentifiedBlock, Transaction, Wtxid};

use crate::compact_block::{HeaderAndShortIds, ReceivedTransaction};
use crate::peer_pool::PeerId;

/// The compact-block version the node speaks, with witnesses.
pub const COMPACT_BLOCKS_VERSION: u64 = 2;
/// The most peers asked to push new blocks to us as compact blocks.
pub const MAX_HIGH_BANDWIDTH_ANNOUNCERS: usize = 3;
/// The type name of a `cmpctblock` message.
pub const COMPACT_BLOCK_COMMAND: &str = "cmpctblock";
/// The type name of a `getblocktxn` message.
pub const GET_BLOCK_TRANSACTIONS_COMMAND: &str = "getblocktxn";
/// The type name of a `blocktxn` message.
pub const BLOCK_TRANSACTIONS_COMMAND: &str = "blocktxn";

/// The first byte of `sendcmpct`: low-bandwidth (announce by headers or `inv`).
const LOW_BANDWIDTH_BYTE: u8 = 0;
/// The first byte of `sendcmpct`: high-bandwidth (push new blocks as compact blocks).
const HIGH_BANDWIDTH_BYTE: u8 = 1;
/// The bytes of a compact block's nonce.
const NONCE_SIZE_BYTES: usize = 8;

/// Which mode a `sendcmpct` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BandwidthMode {
    /// New blocks announced by headers or `inv`, sent compact only when asked for.
    Low,
    /// New blocks pushed as compact blocks at once.
    High,
}

impl BandwidthMode {
    /// The `sendcmpct` that asks a peer for this mode, at version 2.
    #[must_use]
    pub fn send_compact_message(self) -> NetworkMessage {
        let high_bandwidth_byte = match self {
            BandwidthMode::Low => LOW_BANDWIDTH_BYTE,
            BandwidthMode::High => HIGH_BANDWIDTH_BYTE,
        };
        NetworkMessage::SendCompact(SendCompactMessage {
            high_bandwidth_byte,
            version: COMPACT_BLOCKS_VERSION,
        })
    }
}

/// What a peer told of compact blocks, and what we asked of it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompactBlockPeer {
    /// Whether it sent a `sendcmpct` of version 2.
    pub provides_compact_blocks: bool,
    /// Whether it asked us to push new blocks as compact blocks.
    pub wants_high_bandwidth: bool,
    /// Whether we asked it to push new blocks to us.
    pub is_our_announcer: bool,
}

/// What became of a peer's `sendcmpct`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendCompactOutcome {
    Recorded,
    /// Another version than 2: ignored.
    OtherVersion {
        /// The version announced.
        version: u64,
    },
    /// A first byte other than 0 or 1: `Misbehaving`.
    InvalidAnnounceField {
        /// The byte received.
        high_bandwidth_byte: u8,
    },
}

impl CompactBlockPeer {
    /// Takes a `sendcmpct` from the peer (module documentation).
    pub fn take_send_compact(&mut self, message: &SendCompactMessage) -> SendCompactOutcome {
        if message.high_bandwidth_byte > HIGH_BANDWIDTH_BYTE {
            return SendCompactOutcome::InvalidAnnounceField {
                high_bandwidth_byte: message.high_bandwidth_byte,
            };
        }
        if message.version != COMPACT_BLOCKS_VERSION {
            return SendCompactOutcome::OtherVersion {
                version: message.version,
            };
        }
        self.provides_compact_blocks = true;
        self.wants_high_bandwidth = message.high_bandwidth_byte == HIGH_BANDWIDTH_BYTE;
        SendCompactOutcome::Recorded
    }
}

/// Whether a peer connected to us or we to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnnouncerDirection {
    /// It connected to us.
    Inbound,
    /// We connected to it.
    Outbound,
}

/// A `sendcmpct` to send for the list of announcers to change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnnouncerChange {
    /// Ask this peer to push new blocks as compact blocks (`sendcmpct` 1).
    Ask(PeerId),
    /// Tell this peer to stop (`sendcmpct` 0).
    Release(PeerId),
}

/// The peers we asked to push new blocks to us as compact blocks, oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HighBandwidthAnnouncers {
    announcers: VecDeque<(PeerId, AnnouncerDirection)>,
}

impl HighBandwidthAnnouncers {
    /// No announcer.
    #[must_use]
    pub fn new() -> HighBandwidthAnnouncers {
        HighBandwidthAnnouncers::default()
    }

    /// The announcers, oldest first.
    #[must_use]
    pub fn peers(&self) -> Vec<PeerId> {
        self.announcers.iter().map(|(peer, _)| *peer).collect()
    }

    /// Makes `peer`, which provides compact blocks, an announcer: one that is already is moved
    /// last, with nothing to send.
    pub fn select(&mut self, peer: PeerId, direction: AnnouncerDirection) -> Vec<AnnouncerChange> {
        if let Some(position) = self.position_of(peer) {
            if let Some(entry) = self.announcers.remove(position) {
                self.announcers.push_back(entry);
            }
            return Vec::new();
        }
        if direction == AnnouncerDirection::Inbound {
            self.keep_last_outbound_announcer();
        }
        self.announcers.push_back((peer, direction));
        let mut changes = vec![AnnouncerChange::Ask(peer)];
        if self.announcers.len() > MAX_HIGH_BANDWIDTH_ANNOUNCERS
            && let Some((released, _)) = self.announcers.pop_front()
        {
            changes.push(AnnouncerChange::Release(released));
        }
        changes
    }

    /// Forgets a peer that left.
    pub fn forget(&mut self, peer: PeerId) {
        self.announcers.retain(|(announcer, _)| *announcer != peer);
    }

    fn position_of(&self, peer: PeerId) -> Option<usize> {
        self.announcers
            .iter()
            .position(|(announcer, _)| *announcer == peer)
    }

    /// The swap: with the list full and one outbound announcer only, that announcer, when first in
    /// line, trades places with the second, so that the oldest released is not it.
    fn keep_last_outbound_announcer(&mut self) {
        let outbound_count = self
            .announcers
            .iter()
            .filter(|(_, direction)| *direction == AnnouncerDirection::Outbound)
            .count();
        let is_full = self.announcers.len() >= MAX_HIGH_BANDWIDTH_ANNOUNCERS;
        let is_first_outbound = self
            .announcers
            .front()
            .is_some_and(|(_, direction)| *direction == AnnouncerDirection::Outbound);
        if is_full && outbound_count == 1 && is_first_outbound {
            self.announcers.swap(0, 1);
        }
    }
}

/// The compact form of `block` under `nonce`: the coinbase whole, every other transaction by its
/// short id; `None` for a block without transactions, which no valid block is.
#[must_use]
pub fn compact_block_from(block: &Block, nonce: u64) -> Option<HeaderAndShortIds> {
    let (coinbase, others) = block.transactions.split_first()?;
    let other_wtxids: Vec<Wtxid> = others.iter().map(Transaction::wtxid).collect();
    let coinbase = ReceivedTransaction::from_transaction(coinbase.clone());
    Some(HeaderAndShortIds::from_block(
        block.header,
        nonce,
        coinbase,
        &other_wtxids,
    ))
}

/// The compact form of a block decoded on receipt, whose wtxids are already hashed: the same
/// message as [`compact_block_from`], without hashing them again.
#[must_use]
pub fn compact_block_of_identified(
    decoded: &IdentifiedBlock,
    nonce: u64,
) -> Option<HeaderAndShortIds> {
    let block = decoded.block();
    let coinbase = block.transactions.first()?;
    let identifiers = decoded.identifiers().get(1..).unwrap_or_default();
    let other_wtxids: Vec<Wtxid> = identifiers.iter().map(|ids| ids.wtxid).collect();
    let coinbase = ReceivedTransaction::from_transaction(coinbase.clone());
    Some(HeaderAndShortIds::from_block(
        block.header,
        nonce,
        coinbase,
        &other_wtxids,
    ))
}

/// A fresh nonce for a compact block, from the operating system's random source.
#[must_use]
pub fn random_compact_nonce() -> Option<u64> {
    let mut nonce_bytes = [0_u8; NONCE_SIZE_BYTES];
    getrandom::fill(&mut nonce_bytes).ok()?;
    Some(u64::from_le_bytes(nonce_bytes))
}

/// A message of type `command_text` carrying `payload`, for the BIP152 messages the `p2p` crate
/// does not decode.
///
/// # Errors
///
/// [`CommandNameError`] for a type name that is not one: a fault of the node.
pub fn bip152_message(
    command_text: &str,
    payload: Vec<u8>,
) -> Result<NetworkMessage, CommandNameError> {
    let command = CommandName::from_text(command_text)?;
    Ok(NetworkMessage::Unknown(MessageFrame { command, payload }))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_p2p::message::{NetworkMessage, SendCompactMessage};
    use bitcoin2050_primitives::{Block, ByteReader};

    use super::{
        AnnouncerChange, AnnouncerDirection, BandwidthMode, CompactBlockPeer,
        HighBandwidthAnnouncers, SendCompactOutcome, compact_block_from,
    };
    use crate::compact_block::HeaderAndShortIds;
    use crate::peer_pool::PeerId;
    use crate::test_blocks::{genesis_header, spend_of_seed};

    fn peer(number: u64) -> PeerId {
        PeerId::for_tests(number)
    }

    #[test]
    fn passing_a_version_2_high_bandwidth_sendcmpct_is_recorded() {
        let mut compact_peer = CompactBlockPeer::default();
        let message = SendCompactMessage {
            high_bandwidth_byte: 1,
            version: 2,
        };

        assert_eq!(
            compact_peer.take_send_compact(&message),
            SendCompactOutcome::Recorded
        );
        assert!(compact_peer.provides_compact_blocks);
        assert!(compact_peer.wants_high_bandwidth);
    }

    #[test]
    fn breaking_an_announce_field_above_one_is_misbehaviour() {
        let mut compact_peer = CompactBlockPeer::default();
        let message = SendCompactMessage {
            high_bandwidth_byte: 2,
            version: 2,
        };

        assert_eq!(
            compact_peer.take_send_compact(&message),
            SendCompactOutcome::InvalidAnnounceField {
                high_bandwidth_byte: 2
            }
        );
        assert_eq!(compact_peer, CompactBlockPeer::default());
    }

    /// Version 1 (without witnesses) is ignored: the peer still provides nothing.
    #[test]
    fn neutral_another_version_changes_nothing() {
        let mut compact_peer = CompactBlockPeer::default();
        let message = SendCompactMessage {
            high_bandwidth_byte: 1,
            version: 1,
        };

        assert_eq!(
            compact_peer.take_send_compact(&message),
            SendCompactOutcome::OtherVersion { version: 1 }
        );
        assert_eq!(compact_peer, CompactBlockPeer::default());
    }

    /// A peer that asked for high bandwidth, then for low, is back to low.
    #[test]
    fn inverse_low_bandwidth_after_high_turns_the_push_off() {
        let mut compact_peer = CompactBlockPeer::default();
        let high = SendCompactMessage {
            high_bandwidth_byte: 1,
            version: 2,
        };
        let low = SendCompactMessage {
            high_bandwidth_byte: 0,
            version: 2,
        };
        compact_peer.take_send_compact(&high);
        compact_peer.take_send_compact(&low);

        assert!(compact_peer.provides_compact_blocks);
        assert!(!compact_peer.wants_high_bandwidth);
        let NetworkMessage::SendCompact(sent) = BandwidthMode::High.send_compact_message() else {
            panic!("a sendcmpct");
        };
        assert_eq!((sent.high_bandwidth_byte, sent.version), (1, 2));
    }

    #[test]
    fn passing_three_announcers_then_the_oldest_is_released() {
        let mut announcers = HighBandwidthAnnouncers::new();
        for number in 1..=3 {
            let changes = announcers.select(peer(number), AnnouncerDirection::Outbound);
            assert_eq!(changes, vec![AnnouncerChange::Ask(peer(number))]);
        }

        let changes = announcers.select(peer(4), AnnouncerDirection::Outbound);

        assert_eq!(
            changes,
            vec![
                AnnouncerChange::Ask(peer(4)),
                AnnouncerChange::Release(peer(1))
            ]
        );
        assert_eq!(announcers.peers(), vec![peer(2), peer(3), peer(4)]);
    }

    /// An announcer selected again is only moved last: nothing is sent.
    #[test]
    fn neutral_an_announcer_selected_again_is_moved_last_without_a_message() {
        let mut announcers = HighBandwidthAnnouncers::new();
        announcers.select(peer(1), AnnouncerDirection::Outbound);
        announcers.select(peer(2), AnnouncerDirection::Outbound);

        assert_eq!(
            announcers.select(peer(1), AnnouncerDirection::Outbound),
            Vec::new()
        );
        assert_eq!(announcers.peers(), vec![peer(2), peer(1)]);
    }

    /// An inbound peer never pushes out the last outbound announcer: the swap.
    #[test]
    fn derived_the_last_outbound_announcer_survives_an_inbound_one() {
        let mut announcers = HighBandwidthAnnouncers::new();
        announcers.select(peer(1), AnnouncerDirection::Outbound);
        announcers.select(peer(2), AnnouncerDirection::Inbound);
        announcers.select(peer(3), AnnouncerDirection::Inbound);

        let changes = announcers.select(peer(4), AnnouncerDirection::Inbound);

        assert_eq!(
            changes,
            vec![
                AnnouncerChange::Ask(peer(4)),
                AnnouncerChange::Release(peer(2))
            ]
        );
        assert_eq!(announcers.peers(), vec![peer(1), peer(3), peer(4)]);
        announcers.forget(peer(1));
        assert_eq!(announcers.peers(), vec![peer(3), peer(4)]);
    }

    /// The compact form names every transaction but the coinbase by its short id, and decodes back
    /// to itself.
    #[test]
    fn derived_the_compact_form_prefills_the_coinbase_and_round_trips() {
        let block = Block {
            header: genesis_header(),
            transactions: vec![spend_of_seed(1), spend_of_seed(2), spend_of_seed(3)],
        };

        let compact = compact_block_from(&block, 42).unwrap();
        let encoded = compact.encode();
        let decoded = HeaderAndShortIds::decode(&mut ByteReader::new(&encoded)).unwrap();

        assert_eq!(compact.prefilled.len(), 1);
        assert_eq!(compact.short_ids.len(), 2);
        assert_eq!(compact.transaction_count(), 3);
        assert_eq!(decoded, compact);
        let empty = Block {
            header: genesis_header(),
            transactions: Vec::new(),
        };
        assert!(compact_block_from(&empty, 42).is_none());
    }
}
