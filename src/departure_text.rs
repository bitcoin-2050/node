//! Why the node leaves a peer, in the words that other nodes write in their log: who reads the log of several nodes, or
//! has a program read it, finds the same line in each.

use std::fmt::Display;
use std::time::Duration;

use bitcoin2050_p2p::header_chain::HeaderChainError;
use bitcoin2050_p2p::message::MessageError;

use crate::block_download::DownloadError;
use crate::block_filter_serving::FilterRequestRefusal;
use crate::block_reconstruction::InvalidCompactBlock;
use crate::handshake::{HandshakeError, REQUIRED_PEER_SERVICES};
use crate::header_sync::{HeaderContextRefusal, HeaderSyncError};
use crate::misbehaviour::DropCause;
use crate::peer::PeerError;
use crate::peer_pool::ConnectionError;
use crate::refusal_text::{detailed_refusal_text, with_detail};
use crate::served_chain::ServeRefusal;
use crate::traffic::PeerTraffic;
use crate::tx_relay::RelayDisconnection;

/// A fault of a peer in those words.
enum Fault {
    /// It broke a rule that no peer breaks by accident.
    Misbehaviour(String),
    /// The node leaves it, and would take it back.
    Departure(String),
    /// What it sent is refused, for a reason that says nothing of the peer.
    Refusal(String),
}

fn misbehaviour(reason: &str) -> Fault {
    Fault::Misbehaviour(reason.to_owned())
}

fn departure(reason: &str) -> Fault {
    Fault::Departure(reason.to_owned())
}

/// The line for `peer`, its number or its number and its address, at fault for `cause`; `None` when other nodes have none of their own, and the node's
/// own line says enough.
#[must_use]
pub fn departure_text(cause: &DropCause, peer: &impl Display) -> Option<String> {
    Some(match fault_of(cause)? {
        Fault::Misbehaviour(reason) => format!("Misbehaving: peer={peer}: {reason}"),
        Fault::Departure(reason) => format!("{reason}, disconnecting peer={peer}"),
        Fault::Refusal(reason) => reason,
    })
}

/// The line for `peer`, told as in [`departure_text`], that did not say who it is within `given`, `traffic` being what was exchanged with it.
#[must_use]
pub fn silence_text(traffic: &PeerTraffic, given: Duration, peer: &impl Display) -> String {
    let (has_received, has_sent) = (traffic.received_bytes() > 0, traffic.sent_bytes() > 0);
    if has_received && has_sent {
        let unfinished = if traffic.transport().is_some() {
            "version"
        } else {
            "V2"
        };
        return format!("{unfinished} handshake timeout, disconnecting peer={peer}");
    }
    let mut line = format!("socket no message in first {} seconds", given.as_secs());
    if !has_received {
        line.push_str(", never received from peer");
    }
    if !has_sent {
        line.push_str(", never sent to peer");
    }
    format!("{line}, disconnecting peer={peer}")
}

/// The line that tells of the block refused with `cause`, when one is: its reason, and what it means.
#[must_use]
pub fn refused_block_text(cause: &DropCause) -> Option<String> {
    match cause {
        DropCause::MutatedBlock(mutated) => Some(format!(
            "Block mutated: {}",
            detailed_refusal_text(&mutated.error)
        )),
        DropCause::InvalidBlock(invalid) => Some(format!(
            "Block validation error: {}",
            detailed_refusal_text(&invalid.error)
        )),
        DropCause::BlockRuleBroken(refusal) => {
            let reason = refusal.reason()?;
            Some(format!("Block validation error: {}", with_detail(reason)))
        }
        _ => None,
    }
}

/// Why the header of a block is refused, as other nodes say it of the block; `None` when they have no word for it.
#[must_use]
pub fn refused_header_reason(error: &HeaderSyncError) -> Option<String> {
    match error {
        HeaderSyncError::HeaderChain(HeaderChainError::InvalidProofOfWork { .. }) => {
            Some(with_detail("high-hash"))
        }
        HeaderSyncError::ContextRefused {
            refusal: HeaderContextRefusal::RuleBroken { reason, .. },
            ..
        } => Some(with_detail(reason)),
        _ => None,
    }
}

fn fault_of(cause: &DropCause) -> Option<Fault> {
    match cause {
        DropCause::Connection(ConnectionError::Handshake(error)) => fault_of_handshake(error),
        DropCause::Link(error) | DropCause::Download(DownloadError::Peer(error)) => {
            fault_of_link(error)
        }
        DropCause::Headers(error) => fault_of_headers(error),
        DropCause::MutatedBlock(_) => Some(misbehaviour("mutated block")),
        DropCause::InvalidSendCompact { .. } => {
            Some(misbehaviour("invalid sendcmpct announce field"))
        }
        DropCause::InvalidCompactBlock(invalid) => Some(fault_of_compact_block(invalid)),
        DropCause::TransactionRelay(RelayDisconnection::MempoolRequestWithoutBloom) => Some(
            departure("the list of what waits asked of a node that does not give it"),
        ),
        DropCause::TransactionRelay(RelayDisconnection::MempoolRequestPastTheUploadLimit) => {
            Some(departure("mempool request with bandwidth limit reached"))
        }
        DropCause::TransactionRelay(RelayDisconnection::BloomFilterWithoutBloom(command)) => {
            Some(Fault::Departure(format!(
                "{command} for a node without the filters of light wallets"
            )))
        }
        DropCause::TransactionRelay(RelayDisconnection::BadFilter(fault)) => {
            Some(misbehaviour(&fault.to_string()))
        }
        DropCause::TransactionRelay(
            violation @ (RelayDisconnection::TransactionOnABlocksLink
            | RelayDisconnection::AnnouncedOnABlocksLink { .. }),
        ) => Some(Fault::Departure(violation.to_string())),
        DropCause::Connection(ConnectionError::Connect(_) | ConnectionError::AlreadyAPeer(_))
        | DropCause::Download(_)
        | DropCause::InvalidBlock(_)
        | DropCause::BlockRuleBroken(_)
        | DropCause::Evicted
        | DropCause::NoTransactionRelaySlot
        | DropCause::OldChain
        | DropCause::OneTooMany
        | DropCause::PingTimeout
        | DropCause::Inactive
        | DropCause::LineFell
        | DropCause::SendBufferFull
        | DropCause::UnfinishedMessage
        | DropCause::OperatorRequest => None,
    }
}

fn fault_of_compact_block(invalid: &InvalidCompactBlock) -> Fault {
    match invalid {
        InvalidCompactBlock::NullHeaderOrEmpty
        | InvalidCompactBlock::TooManyTransactions { .. }
        | InvalidCompactBlock::NullPrefilledTransaction { .. }
        | InvalidCompactBlock::PrefilledIndexOutOfRange { .. } => {
            misbehaviour("invalid compact block")
        }
        InvalidCompactBlock::TooFewMissingTransactions { .. }
        | InvalidCompactBlock::TooManyMissingTransactions { .. } => {
            misbehaviour("invalid compact block/non-matching block transactions")
        }
        InvalidCompactBlock::ReconstructionAlreadyFailed => {
            misbehaviour("previous compact block reconstruction attempt failed")
        }
    }
}

fn fault_of_handshake(error: &HandshakeError) -> Option<Fault> {
    match error {
        HandshakeError::Peer(error) => fault_of_link(error),
        HandshakeError::PeerTooOld {
            protocol_version, ..
        } => Some(Fault::Departure(format!(
            "peer using obsolete version {protocol_version}"
        ))),
        HandshakeError::PeerServesNoBlocks { services } => Some(Fault::Departure(format!(
            "peer does not offer the expected services ({:08x} offered, {:08x} expected)",
            services.bits(),
            REQUIRED_PEER_SERVICES.bits()
        ))),
        HandshakeError::ConnectedToSelf => Some(departure("connected to self")),
        // Told with what was exchanged until then ([`silence_text`]).
        HandshakeError::Timeout
        | HandshakeError::KeysOfAnotherNetwork
        | HandshakeError::RandomSourceFailed
        | HandshakeError::OwnMessage(_)
        | HandshakeError::FeatureRefused(_) => None,
    }
}

fn fault_of_link(error: &PeerError) -> Option<Fault> {
    match error {
        PeerError::Message { command, error } => match error {
            MessageError::TooManyHeaders { count, .. }
            | MessageError::TooManyInventoryEntries { count, .. } => Some(Fault::Misbehaviour(
                format!("{command} message size = {count}"),
            )),
            MessageError::TooManyLocatorHashes { count, limit } => Some(Fault::Departure(format!(
                "{command} locator size {count} > {limit}"
            ))),
            _ => None,
        },
        PeerError::ServeRefused(refusal) => fault_of_request(refusal),
        PeerError::ReconciliationRefused(refusal) => Some(Fault::Departure(refusal.to_string())),
        PeerError::NegotiationAfterVerack(message) => Some(Fault::Departure(format!(
            "{} received after verack",
            message.command_text()
        ))),
        _ => None,
    }
}

fn fault_of_request(refusal: &ServeRefusal) -> Option<Fault> {
    match refusal {
        ServeRefusal::BlockTransactionIndexOutOfRange { .. } => {
            Some(misbehaviour("getblocktxn with out-of-bounds tx indices"))
        }
        ServeRefusal::EmptyBlockTransactionsRequest { .. } => Some(departure(
            "getblocktxn received with no transaction indexes",
        )),
        ServeRefusal::FilteredBlockWithoutBloom => Some(departure(
            "filtered block request received when NODE_BLOOM service disabled",
        )),
        ServeRefusal::BelowNetworkLimitedThreshold { .. } => Some(departure(
            "asks for a block older than those that this node says it keeps",
        )),
        ServeRefusal::UploadTargetReached { .. } => {
            Some(departure("historical block serving limit reached"))
        }
        ServeRefusal::BlockFilterRequest(FilterRequestRefusal::InvalidStartHeight {
            start_height,
            stop_height,
        }) => Some(Fault::Departure(format!(
            "asks for the filters of the blocks from {start_height} to {stop_height}, which is no range"
        ))),
        ServeRefusal::BlockFilterRequest(refusal) => Some(departure(refusal.reason())),
        ServeRefusal::UnreadableBlock { .. } => Some(departure("Cannot load block from disk")),
        ServeRefusal::OwnMessage(_) | ServeRefusal::OwnCommand(_) => None,
    }
}

fn fault_of_headers(error: &HeaderSyncError) -> Option<Fault> {
    match error {
        HeaderSyncError::Peer(error) => fault_of_link(error),
        HeaderSyncError::HeadersDownloadTimeout { .. } => {
            Some(departure("Timeout downloading headers"))
        }
        HeaderSyncError::HeaderChain(HeaderChainError::InvalidProofOfWork { .. }) => {
            Some(misbehaviour("header with invalid proof of work"))
        }
        HeaderSyncError::HeaderChain(HeaderChainError::DoesNotExtendTip { .. }) => {
            Some(misbehaviour("non-continuous headers sequence"))
        }
        HeaderSyncError::ContextRefused {
            block_hash,
            refusal: HeaderContextRefusal::RuleBroken { reason, .. },
            ..
        } => Some(Fault::Refusal(format!(
            "AcceptBlockHeader: {block_hash}, {}",
            with_detail(reason)
        ))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bitcoin2050_p2p::command::CommandName;
    use bitcoin2050_p2p::message::ServiceFlags;
    use bitcoin2050_p2p::transport::TransportKind;
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::*;
    use crate::traffic::{NodeTraffic, SpokenTransport};

    const NUMBER: u64 = 7;

    fn text_of(cause: &DropCause) -> Option<String> {
        departure_text(cause, &NUMBER)
    }

    fn some_block() -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([1; 32]))
    }

    #[test]
    fn passing_a_list_too_long_is_told_with_its_length() {
        let cause = DropCause::Link(PeerError::Message {
            command: CommandName::from_text("inv").unwrap(),
            error: MessageError::TooManyInventoryEntries {
                count: 50_001,
                limit: 50_000,
            },
        });
        let expected = "Misbehaving: peer=7: inv message size = 50001";
        assert_eq!(text_of(&cause).unwrap(), expected);
    }

    #[test]
    fn breaking_a_peer_without_the_blocks_is_left_with_the_services_that_were_expected() {
        let cause = DropCause::Connection(ConnectionError::Handshake(
            HandshakeError::PeerServesNoBlocks {
                services: ServiceFlags::NETWORK,
            },
        ));
        let expected = "peer does not offer the expected services (00000001 offered, 00000009 expected), \
                        disconnecting peer=7";
        assert_eq!(text_of(&cause).unwrap(), expected);
    }

    /// A peer can be silent in four ways, and the line tells which.
    #[test]
    fn derived_the_line_of_a_silent_peer_says_how_far_it_went() {
        let given = Duration::from_secs(60);
        let traffic = PeerTraffic::new(Arc::new(NodeTraffic::default()));
        let nothing = "socket no message in first 60 seconds, never received from peer, never sent to peer, \
                       disconnecting peer=7";
        assert_eq!(silence_text(&traffic, given, &NUMBER), nothing);

        traffic.count_received(1);
        let unanswered =
            "socket no message in first 60 seconds, never sent to peer, disconnecting peer=7";
        assert_eq!(silence_text(&traffic, given, &NUMBER), unanswered);

        traffic.count_sent(1);
        let no_transport = "V2 handshake timeout, disconnecting peer=7";
        assert_eq!(silence_text(&traffic, given, &NUMBER), no_transport);

        traffic.note_transport(SpokenTransport {
            kind: TransportKind::V1Plaintext,
            session_id: None,
        });
        let no_version = "version handshake timeout, disconnecting peer=7";
        assert_eq!(silence_text(&traffic, given, &NUMBER), no_version);
    }

    #[test]
    fn breaking_filters_asked_backwards_are_refused_with_both_heights() {
        let refusal = FilterRequestRefusal::InvalidStartHeight {
            start_height: 1_000,
            stop_height: 999,
        };
        let cause = DropCause::Link(PeerError::ServeRefused(ServeRefusal::BlockFilterRequest(
            refusal,
        )));
        let expected = "asks for the filters of the blocks from 1000 to 999, which is no range, \
                        disconnecting peer=7";
        assert_eq!(text_of(&cause).unwrap(), expected);
    }

    /// The three moments when a compact block can be its sender's fault do not read the same.
    #[test]
    fn derived_a_faulty_compact_block_is_told_by_the_moment_it_failed() {
        let told = [
            (
                InvalidCompactBlock::NullHeaderOrEmpty,
                "invalid compact block",
            ),
            (
                InvalidCompactBlock::TooFewMissingTransactions { received: 0 },
                "invalid compact block/non-matching block transactions",
            ),
            (
                InvalidCompactBlock::ReconstructionAlreadyFailed,
                "previous compact block reconstruction attempt failed",
            ),
        ];
        for (invalid, reason) in told {
            let line = text_of(&DropCause::InvalidCompactBlock(invalid)).unwrap();
            assert_eq!(line, format!("Misbehaving: peer=7: {reason}"));
        }
    }

    /// What was asked could not be served: the peer is left, and nothing is held against it.
    #[test]
    fn breaking_a_request_that_cannot_be_served_is_no_misbehaviour() {
        let cause = DropCause::Link(PeerError::ServeRefused(ServeRefusal::UploadTargetReached {
            block_hash: some_block(),
        }));
        let expected = "historical block serving limit reached, disconnecting peer=7";
        assert_eq!(text_of(&cause).unwrap(), expected);
    }

    #[test]
    fn neutral_a_peer_that_only_leaves_has_no_line_of_this_kind() {
        assert_eq!(text_of(&DropCause::Link(PeerError::PeerClosed)), None);
        assert_eq!(text_of(&DropCause::OperatorRequest), None);
    }

    /// The same fault reads the same during the first download as after it.
    #[test]
    fn inverse_a_fault_met_by_the_download_reads_as_one_of_the_link() {
        let error = PeerError::ServeRefused(ServeRefusal::FilteredBlockWithoutBloom);
        let in_the_download = DropCause::Download(DownloadError::Peer(error.clone()));
        assert_eq!(text_of(&in_the_download), text_of(&DropCause::Link(error)));
    }

    /// Every cause that is a misbehaviour for one is so for the other.
    #[test]
    fn derived_what_is_called_misbehaving_has_its_address_kept_away() {
        let causes = [
            DropCause::InvalidSendCompact {
                high_bandwidth_byte: 2,
            },
            DropCause::Link(PeerError::ServeRefused(
                ServeRefusal::BlockTransactionIndexOutOfRange {
                    block_hash: some_block(),
                    index: 9,
                    transaction_count: 1,
                },
            )),
        ];
        for cause in causes {
            assert!(text_of(&cause).unwrap().starts_with("Misbehaving: "));
            let discouragement = cause.discouragement();
            assert_eq!(discouragement, crate::peer_pool::Discouragement::Discourage);
        }
    }
}
