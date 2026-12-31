//! Why the node leaves a peer, and whether it also refuses that peer's address for the rest of the
//! session: the line between a peer that only failed and one that misbehaved.

use std::fmt;

use bitcoin2050_p2p::message::MessageError;
use bitcoin2050_validation::BlockError;
use bitcoin2050_validation::chain::InvalidBlock;
use bitcoin2050_validation::check::CheckError;

use crate::block_download::DownloadError;
use crate::block_reconstruction::InvalidCompactBlock;
use crate::block_rules::ReceiptRefusal;
use crate::header_sync::{HeaderContextRefusal, HeaderSyncError, VerdictPermanence};
use crate::peer::PeerError;
use crate::peer_endpoint::PeerEndpoint;
use crate::peer_pool::{ConnectionError, Discouragement};
use crate::refusal_text::refusal_text;
use crate::tx_relay::RelayDisconnection;

/// Why the node left a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropCause {
    /// The connection or the handshake failed.
    Connection(ConnectionError),
    /// The link failed while the peer took requests: closed, garbage, a message too large, an
    /// address message the node punishes.
    Link(PeerError),
    /// The header sync failed with this peer.
    Headers(HeaderSyncError),
    /// The download failed with this peer.
    Download(DownloadError),
    /// The peer sent a block the validation refuses.
    InvalidBlock(InvalidBlock),
    /// The peer sent a block whose transactions do not match its header: the block may be valid,
    /// the peer's copy is not, found on receipt.
    MutatedBlock(InvalidBlock),
    /// The peer sent a block that breaks a contextual block rule on receipt (BIP113, BIP34): the
    /// block is invalid.
    BlockRuleBroken(ReceiptRefusal),
    /// An inbound peer evicted to make room for a new one, every inbound slot taken: disconnected
    /// only.
    Evicted,
    /// An inbound peer that asks for transactions, past the share of slots for such peers with none
    /// to evict: disconnected only.
    NoTransactionRelaySlot,
    /// A `sendcmpct` whose first byte is neither 0 nor 1: `Misbehaving` ("invalid sendcmpct
    /// announce field").
    InvalidSendCompact {
        /// The byte received.
        high_bandwidth_byte: u8,
    },
    /// A compact block, or the transactions answering our `getblocktxn`, that is the peer's fault:
    /// `Misbehaving` ("invalid compact block").
    InvalidCompactBlock(InvalidCompactBlock),
    /// The peer sent a transaction relay message the node disconnects for, and punishes only for a filter past its bounds:
    /// `mempool` or a BIP37 filter while the node offers no `NODE_BLOOM`, a transaction on a link for blocks alone.
    TransactionRelay(RelayDisconnection),
    /// A peer the node chose, whose chain stayed behind the node's, and that did not show better
    /// when asked.
    OldChain,
    /// A peer the node chose, one too many, that brought the least.
    OneTooMany,
    /// The peer did not answer our `ping` in twenty minutes ("ping timeout").
    PingTimeout,
    /// Nothing was exchanged with the peer for twenty minutes.
    Inactive,
    /// The node's own line fell and came back, and the peer still says nothing: it is called again.
    LineFell,
    /// The peer read so slowly that its send buffer stayed full for twenty minutes without a break
    /// ("send buffer full").
    SendBufferFull,
    /// The messages that peers began and did not end took too much memory, and its own was one of the oldest.
    UnfinishedMessage,
    /// The operator asked (`disconnectnode`): no fault of the peer.
    OperatorRequest,
}

impl DropCause {
    /// Whether the peer is left for a rule it broke, and nothing the node waits for hangs on it: one that
    /// the operator never bans is then kept.
    #[must_use]
    pub fn is_a_punishment(&self) -> bool {
        if let DropCause::TransactionRelay(reason) = self {
            return !reason.is_on_a_blocks_link();
        }
        matches!(
            self,
            DropCause::InvalidBlock(_)
                | DropCause::BlockRuleBroken(_)
                | DropCause::InvalidSendCompact { .. }
                | DropCause::InvalidCompactBlock(_)
        )
    }

    /// Whether the peer's address is discouraged too (module documentation).
    #[must_use]
    pub fn discouragement(&self) -> Discouragement {
        let is_misbehaviour = match self {
            DropCause::Connection(_)
            | DropCause::Evicted
            | DropCause::NoTransactionRelaySlot
            | DropCause::OldChain
            | DropCause::OneTooMany
            | DropCause::PingTimeout
            | DropCause::Inactive
            | DropCause::LineFell
            | DropCause::SendBufferFull
            | DropCause::UnfinishedMessage
            | DropCause::OperatorRequest => false,
            DropCause::TransactionRelay(reason) => {
                matches!(reason, RelayDisconnection::BadFilter(_))
            }
            DropCause::Link(peer_error) => is_link_misbehaviour(peer_error),
            DropCause::Headers(header_error) => is_header_misbehaviour(header_error),
            DropCause::Download(download_error) => is_download_misbehaviour(download_error),
            DropCause::InvalidBlock(_)
            | DropCause::MutatedBlock(_)
            | DropCause::BlockRuleBroken(_)
            | DropCause::InvalidSendCompact { .. }
            | DropCause::InvalidCompactBlock(_) => true,
        };
        if is_misbehaviour {
            Discouragement::Discourage
        } else {
            Discouragement::DisconnectOnly
        }
    }
}

impl fmt::Display for DropCause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DropCause::Connection(ConnectionError::Connect(peer_error)) => {
                write!(formatter, "connection: {peer_error}")
            }
            DropCause::Connection(ConnectionError::Handshake(handshake_error)) => {
                write!(formatter, "handshake: {handshake_error}")
            }
            DropCause::Connection(ConnectionError::AlreadyAPeer(address)) => {
                write!(formatter, "connected to its address already, {address}")
            }
            DropCause::Link(peer_error) => write!(formatter, "link: {peer_error}"),
            DropCause::Headers(header_error) => write!(formatter, "headers: {header_error}"),
            DropCause::Download(download_error) => write!(formatter, "download: {download_error}"),
            DropCause::InvalidBlock(invalid) => write!(
                formatter,
                "invalid block {} at height {}: {}",
                invalid.block_hash,
                invalid.height,
                refusal_text(&invalid.error)
            ),
            DropCause::MutatedBlock(mutated) => write!(
                formatter,
                "mutated copy of block {} at height {}: {}",
                mutated.block_hash,
                mutated.height,
                refusal_text(&mutated.error)
            ),
            DropCause::BlockRuleBroken(refusal) => write!(formatter, "on receipt: {refusal}"),
            DropCause::Evicted => formatter.write_str("evicted to make room for an inbound peer"),
            DropCause::NoTransactionRelaySlot => {
                formatter.write_str("no inbound slot left for a peer relaying transactions")
            }
            DropCause::InvalidSendCompact {
                high_bandwidth_byte,
            } => write!(
                formatter,
                "sendcmpct announce field {high_bandwidth_byte}, neither 0 nor 1"
            ),
            DropCause::InvalidCompactBlock(invalid) => {
                write!(formatter, "invalid compact block: {invalid}")
            }
            DropCause::TransactionRelay(reason) => {
                write!(formatter, "transaction relay: {reason}")
            }
            DropCause::OldChain => formatter.write_str("outbound peer has old chain"),
            DropCause::OneTooMany => formatter.write_str("extra outbound peer"),
            DropCause::PingTimeout => formatter.write_str("ping timeout"),
            DropCause::Inactive => formatter.write_str("nothing exchanged for twenty minutes"),
            DropCause::LineFell => {
                formatter.write_str("the line of the node fell, and the peer still says nothing")
            }
            DropCause::SendBufferFull => formatter.write_str("send buffer full for twenty minutes"),
            DropCause::UnfinishedMessage => {
                formatter.write_str("a message begun and not ended, one of the oldest of too many")
            }
            DropCause::OperatorRequest => {
                formatter.write_str("disconnected at the operator's request")
            }
        }
    }
}

fn is_header_misbehaviour(header_error: &HeaderSyncError) -> bool {
    match header_error {
        HeaderSyncError::Peer(peer_error) => is_link_misbehaviour(peer_error),
        HeaderSyncError::HeaderChain(_) | HeaderSyncError::HeaderOnInvalidChain { .. } => true,
        HeaderSyncError::ContextRefused { refusal, .. } => is_permanent_refusal(refusal),
        HeaderSyncError::Timeout { .. }
        | HeaderSyncError::HeadersDownloadTimeout { .. }
        | HeaderSyncError::PeerChainEndsBeforeTip { .. }
        | HeaderSyncError::TipNotOnPeerChain { .. }
        | HeaderSyncError::HeaderOnBlockRefusedByOrder { .. }
        | HeaderSyncError::NoPeerLeft
        | HeaderSyncError::HeaderPeerLeft
        | HeaderSyncError::StopRequested
        | HeaderSyncError::Presync(_)
        | HeaderSyncError::LowWorkChain { .. } => false,
    }
}

fn is_permanent_refusal(refusal: &HeaderContextRefusal) -> bool {
    match refusal {
        HeaderContextRefusal::RuleBroken { permanence, .. } => {
            *permanence == VerdictPermanence::Permanent
        }
        HeaderContextRefusal::NoVerdict(_) => false,
    }
}

fn is_download_misbehaviour(download_error: &DownloadError) -> bool {
    match download_error {
        DownloadError::Peer(peer_error) => is_link_misbehaviour(peer_error),
        DownloadError::Timeout { .. }
        | DownloadError::Stalling { .. }
        | DownloadError::LaggingRate { .. }
        | DownloadError::BlockNotFound { .. }
        | DownloadError::UnexpectedBlock { .. }
        | DownloadError::UnrequestedBlock { .. }
        | DownloadError::UndecodableBlock { .. }
        | DownloadError::HeightOverflow
        | DownloadError::MissingContext { .. }
        | DownloadError::LostBlock { .. }
        | DownloadError::SpillFault { .. }
        | DownloadError::OwnMessage(_)
        | DownloadError::LoanClosed
        | DownloadError::OwnBlockLost { .. }
        | DownloadError::NoPeerLeft => false,
    }
}

fn is_link_misbehaviour(peer_error: &PeerError) -> bool {
    match peer_error {
        PeerError::AddressMisbehaviour(_) => true,
        // The node disconnects a peer that asks a node without `NODE_BLOOM` for a filtered block,
        // or names no transaction in a `getblocktxn`, without `Misbehaving`.
        PeerError::ServeRefused(refusal) => refusal.is_misbehaviour(),
        PeerError::V2Secrets(_)
        | PeerError::TransportPoisoned
        | PeerError::NoThread { .. }
        | PeerError::NegotiationAfterVerack(_)
        | PeerError::ReconciliationRefused(_)
        | PeerError::Socket { .. }
        | PeerError::PeerClosed
        | PeerError::Transport(_)
        | PeerError::OwnMessage(_)
        | PeerError::OwnCommand(_)
        | PeerError::Proxy(_)
        | PeerError::NoWayToOnions
        | PeerError::NoWayToI2p
        | PeerError::I2p(_)
        | PeerError::NameNotLookedUp => false,
        // `Misbehaving` for a list of headers or of inventory entries past the limit; a locator too
        // long only disconnects.
        PeerError::Message { error, .. } => matches!(
            error,
            MessageError::TooManyHeaders { .. } | MessageError::TooManyInventoryEntries { .. }
        ),
    }
}

/// What a block the validation refused says of the block, rather than of the copy a peer sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockVerdict {
    /// The block itself breaks a rule: it and its descendants are invalid for good.
    Invalid,
    /// The copy's transactions do not match the header (Merkle root, duplicated transactions,
    /// witness commitment): the block named by the header may be valid, and another peer may have
    /// it.
    MutatedCopy,
    /// It breaks a rule, which reads nothing but the block.
    RefusedUnmarked,
}

/// The verdict a refusal gives on the block.
#[must_use]
pub fn verdict_of(refused: &InvalidBlock) -> BlockVerdict {
    let BlockError::Check(check_error) = &refused.error else {
        return BlockVerdict::Invalid;
    };
    match check_error {
        CheckError::MerkleRootMismatch
        | CheckError::MutatedMerkleTree
        | CheckError::WitnessReservedValueSize
        | CheckError::WitnessCommitmentMismatch
        | CheckError::UnexpectedWitness
        | CheckError::SixtyFourByteTransaction { .. } => BlockVerdict::MutatedCopy,
        CheckError::Decode(_)
        | CheckError::ProofOfWork(_)
        | CheckError::LegacySigOpsTooMany { .. }
        | CheckError::SizeLimits
        | CheckError::FirstTransactionNotCoinbase
        | CheckError::SecondCoinbase { .. }
        | CheckError::Transaction { .. } => BlockVerdict::RefusedUnmarked,
        // `ContextualCheckBlock`.
        CheckError::WeightTooHigh { .. } => BlockVerdict::Invalid,
    }
}

/// A peer the node left, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedPeer {
    pub address: PeerEndpoint,
    /// Why it was left.
    pub cause: DropCause,
    /// Whether its address was discouraged.
    pub discouragement: Discouragement,
}

#[cfg(test)]
mod tests {
    use bitcoin2050_p2p::header_chain::HeaderChainError;
    use bitcoin2050_p2p::transport::TransportError;
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use bitcoin2050_validation::BlockError;
    use bitcoin2050_validation::check::CheckError;

    use super::{BlockVerdict, DropCause, verdict_of};
    use crate::address::AddressMessageError;
    use crate::block_download::DownloadError;
    use crate::handshake::HandshakeError;
    use crate::header_sync::{HeaderContextRefusal, HeaderSyncError, VerdictPermanence};
    use crate::peer::{PeerError, SocketOperation};
    use crate::peer_pool::{ConnectionError, Discouragement};

    fn some_hash() -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([7; 32]))
    }

    fn refused_header(permanence: VerdictPermanence) -> DropCause {
        DropCause::Headers(HeaderSyncError::ContextRefused {
            height: 5,
            block_hash: some_hash(),
            refusal: HeaderContextRefusal::RuleBroken {
                rule_identifier: "CONSENSUS-HEADER-007",
                reason: "time-too-old".to_owned(),
                permanence,
            },
        })
    }

    /// The write that fails on a peer gone away: a broken pipe.
    fn write_to_a_departed_peer() -> PeerError {
        PeerError::Socket {
            operation: SocketOperation::Write,
            kind: std::io::ErrorKind::BrokenPipe,
        }
    }

    /// A peer that leaves right after the `verack`s makes the handshake's last writes (`sendcmpct`,
    /// `sendheaders`) fail.
    #[test]
    fn neutral_a_write_to_a_peer_gone_during_the_handshake_only_disconnects() {
        let cause = DropCause::Connection(ConnectionError::Handshake(HandshakeError::Peer(
            write_to_a_departed_peer(),
        )));

        assert_eq!(cause.discouragement(), Discouragement::DisconnectOnly);
    }

    /// The same failed write once the handshake is done, on the peer's link: the same disconnection
    /// without discouragement.
    #[test]
    fn inverse_a_write_to_a_peer_gone_after_the_handshake_only_disconnects() {
        let cause = DropCause::Link(write_to_a_departed_peer());

        assert_eq!(cause.discouragement(), Discouragement::DisconnectOnly);
    }

    /// A spilled copy that does not come back is the local storage's fault: whoever sent the block
    /// is never discouraged for it.
    #[test]
    fn neutral_a_spill_fault_never_discourages_a_peer() {
        let cause = DropCause::Download(DownloadError::SpillFault {
            height: 936_266,
            block_hash: some_hash(),
            cause: crate::block_download::SpillFaultCause::OtherBytes,
        });

        assert_eq!(cause.discouragement(), Discouragement::DisconnectOnly);
    }

    /// A peer left for a rate far below the others' did nothing wrong: it is only disconnected,
    /// never discouraged.
    #[test]
    fn neutral_a_peer_left_for_its_rate_is_only_disconnected() {
        let cause = DropCause::Download(DownloadError::LaggingRate {
            rate_bytes_per_second: 20_000,
            mean_bytes_per_second: 200_000,
        });

        assert_eq!(cause.discouragement(), Discouragement::DisconnectOnly);
    }

    #[test]
    fn passing_a_peer_that_stalls_is_only_disconnected() {
        let cause = DropCause::Download(DownloadError::Stalling {
            height: 3,
            block_hash: some_hash(),
        });

        assert_eq!(cause.discouragement(), Discouragement::DisconnectOnly);
    }

    #[test]
    fn breaking_a_header_a_rule_refuses_for_good_discourages_its_peer() {
        assert_eq!(
            refused_header(VerdictPermanence::Permanent).discouragement(),
            Discouragement::Discourage
        );
    }

    #[test]
    fn breaking_an_oversized_address_message_discourages_its_peer() {
        let cause = DropCause::Download(DownloadError::Peer(PeerError::AddressMisbehaviour(
            AddressMessageError::TooManyAddresses {
                count: 1_001,
                limit: 1_000,
            },
        )));

        assert_eq!(cause.discouragement(), Discouragement::Discourage);
    }

    #[test]
    fn neutral_a_header_ahead_of_the_clock_never_discourages_its_peer() {
        assert_eq!(
            refused_header(VerdictPermanence::MayChangeWithTime).discouragement(),
            Discouragement::DisconnectOnly
        );
    }

    #[test]
    fn inverse_garbage_on_the_wire_disconnects_while_a_header_without_work_discourages() {
        let garbage = DropCause::Headers(HeaderSyncError::Peer(PeerError::Transport(
            TransportError::WrongNetworkMagic {
                expected: bitcoin2050_p2p::network::Network::Regtest.magic(),
                received: [0; 4],
            },
        )));
        let unchained = DropCause::Headers(HeaderSyncError::HeaderChain(
            HeaderChainError::DoesNotExtendTip {
                height: 5,
                previous_block_hash: some_hash(),
                tip_hash: some_hash(),
            },
        ));

        assert_eq!(garbage.discouragement(), Discouragement::DisconnectOnly);
        assert_eq!(unchained.discouragement(), Discouragement::Discourage);
    }

    #[test]
    fn derived_the_display_names_the_cause_and_its_layer() {
        let cause = DropCause::Download(DownloadError::BlockNotFound {
            block_hash: some_hash(),
        });

        assert!(cause.to_string().starts_with("download: "));
    }

    /// A mutated copy discourages its peer as an invalid block does: only the marking of the block
    /// differs, and it is the sync's.
    #[test]
    fn inverse_a_mutated_copy_discourages_as_an_invalid_block_does() {
        let refused = bitcoin2050_validation::chain::InvalidBlock {
            height: 3,
            block_hash: some_hash(),
            error: BlockError::Check(CheckError::MerkleRootMismatch),
        };

        assert_eq!(
            DropCause::MutatedBlock(refused.clone()).discouragement(),
            DropCause::InvalidBlock(refused).discouragement()
        );
    }

    #[test]
    fn breaking_a_merkle_root_that_does_not_match_is_a_mutated_copy_not_an_invalid_block() {
        let refused = bitcoin2050_validation::chain::InvalidBlock {
            height: 3,
            block_hash: some_hash(),
            error: BlockError::Check(CheckError::MerkleRootMismatch),
        };

        assert_eq!(verdict_of(&refused), BlockVerdict::MutatedCopy);
    }

    /// A block too heavy is refused once in the index, where it is marked; one whose first
    /// transaction is no coinbase never gets there.
    #[test]
    fn inverse_only_the_rules_of_check_block_leave_the_block_unmarked() {
        let refused_for = |check_error: CheckError| bitcoin2050_validation::chain::InvalidBlock {
            height: 3,
            block_hash: some_hash(),
            error: BlockError::Check(check_error),
        };
        let too_heavy = CheckError::WeightTooHigh {
            weight_units: 4_000_001,
        };

        assert_eq!(
            verdict_of(&refused_for(CheckError::FirstTransactionNotCoinbase)),
            BlockVerdict::RefusedUnmarked
        );
        assert_eq!(verdict_of(&refused_for(too_heavy)), BlockVerdict::Invalid);
    }
}
