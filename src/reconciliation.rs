//! The first step of the reconciliation of payments (BIP330, `-txreconciliation`): two nodes that know it say so to each other between
//! their `version` and their `verack`. No payment is reconciled yet: the two only agree that they could, as the other nodes do today.

use std::fmt;

use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, RelayField, VersionMessage};
use bitcoin2050_primitives::{ByteReader, DecodeError};

use crate::logging::LogCategory;
use crate::peer::PeerLink;
use crate::tx_relay::TransactionRelayMode;

/// The message by which a node says that it can.
const RECONCILIATION_COMMAND: &str = "sendtxrcncl";
/// The version of the protocol that the node knows, the first.
const RECONCILIATION_VERSION: u32 = 1;
/// The first version of the messages where payments are named by the hash that reconciliation counts on (BIP339).
const LEAST_PROTOCOL_VERSION: i32 = 70_016;

/// Whether the node offers its peers to reconcile their payments (`-txreconciliation`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ReconciliationMode {
    #[default]
    Off,
    Offered,
}

/// How far the two sides are.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Stage {
    /// The node was not asked to.
    #[default]
    Off,
    /// The node may, and has said nothing.
    Silent,
    /// The node said that it can.
    Offered,
    /// The peer said it too.
    Agreed,
}

/// Which side opened the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenedBy {
    TheNode,
    ThePeer,
}

/// What the two `version` say of the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConnectionTerms {
    pub(crate) opened_by: OpenedBy,
    /// The lower of the two versions of the protocol.
    pub(crate) common_version: i32,
    /// Whether the node takes payments from the peer.
    pub(crate) our_relay: TransactionRelayMode,
    /// Whether the peer takes payments from the node.
    pub(crate) their_relay: RelayField,
}

impl ConnectionTerms {
    pub(crate) fn between(
        opened_by: OpenedBy,
        our_relay: TransactionRelayMode,
        common_version: i32,
        their_version: &VersionMessage,
    ) -> ConnectionTerms {
        ConnectionTerms {
            opened_by,
            common_version,
            our_relay,
            their_relay: their_version.relay,
        }
    }

    fn do_we_take_payments(self) -> bool {
        self.our_relay == TransactionRelayMode::Enabled
    }

    fn do_they_take_payments(self) -> bool {
        self.their_relay.wants_transactions()
    }
}

/// Where a connection stands with the reconciliation of its payments.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Reconciliation {
    stage: Stage,
    terms: Option<ConnectionTerms>,
}

/// Why a peer that offers to reconcile is left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconciliationRefusal {
    /// The node said that it takes no payment from it.
    WeTakeNoPayment,
    /// It said that it takes no payment from the node.
    TheyTakeNoPayment,
    /// It had said it already.
    SaidTwice,
    /// It names a version below the first.
    NoSuchVersion,
    /// It says it once the greetings are over.
    TooLate,
}

impl fmt::Display for ReconciliationRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            ReconciliationRefusal::WeTakeNoPayment => {
                "sendtxrcncl to a node that takes no payment from this peer"
            }
            ReconciliationRefusal::TheyTakeNoPayment => {
                "sendtxrcncl from a peer that wants no payment"
            }
            ReconciliationRefusal::SaidTwice => {
                "txreconciliation protocol violation (sendtxrcncl received from already registered peer)"
            }
            ReconciliationRefusal::NoSuchVersion => "txreconciliation protocol violation",
            ReconciliationRefusal::TooLate => "sendtxrcncl received after verack",
        })
    }
}

impl Reconciliation {
    /// The operator asked for it: the node may offer it on this connection.
    pub(crate) fn allow(&mut self) {
        if self.stage == Stage::Off {
            self.stage = Stage::Silent;
        }
    }

    fn is_off(&self) -> bool {
        self.stage == Stage::Off
    }

    /// Notes what the two `version` say; whether the node offers to reconcile on such a connection.
    fn is_to_offer(&mut self, terms: ConnectionTerms) -> bool {
        self.terms = Some(terms);
        let is_offered = self.stage == Stage::Silent
            && terms.common_version >= LEAST_PROTOCOL_VERSION
            && terms.do_we_take_payments()
            && terms.do_they_take_payments();
        if is_offered {
            self.stage = Stage::Offered;
        }
        is_offered
    }

    /// The peer offers to reconcile in `payload`; whether the two now agree. An offer that the node made none to is passed over.
    fn take_offer(&mut self, payload: &[u8]) -> Result<bool, ReconciliationRefusal> {
        let terms = self.terms;
        if !terms.is_some_and(ConnectionTerms::do_we_take_payments) {
            return Err(ReconciliationRefusal::WeTakeNoPayment);
        }
        if !terms.is_some_and(ConnectionTerms::do_they_take_payments) {
            return Err(ReconciliationRefusal::TheyTakeNoPayment);
        }
        // One that does not read is passed over, as any message that does not.
        let Ok(their_version) = version_offered(payload) else {
            return Ok(false);
        };
        match self.stage {
            Stage::Off | Stage::Silent => Ok(false),
            Stage::Agreed => Err(ReconciliationRefusal::SaidTwice),
            Stage::Offered if their_version < RECONCILIATION_VERSION => {
                Err(ReconciliationRefusal::NoSuchVersion)
            }
            Stage::Offered => {
                self.stage = Stage::Agreed;
                Ok(true)
            }
        }
    }

    /// The greetings are over: without the peer's offer, or its payments named by `wtxid`, nothing is agreed. Whether something is
    /// forgotten.
    fn is_to_forget(&mut self, relays_by_wtxid: bool) -> bool {
        let has_offered = matches!(self.stage, Stage::Offered | Stage::Agreed);
        let is_forgotten = has_offered && !(self.stage == Stage::Agreed && relays_by_wtxid);
        if is_forgotten {
            self.stage = Stage::Silent;
        }
        is_forgotten
    }
}

/// The version in an offer, whose salt comes after it.
fn version_offered(payload: &[u8]) -> Result<u32, DecodeError> {
    let mut reader = ByteReader::new(payload);
    let version = reader.read_u32_le()?;
    reader.read_u64_le()?;
    Ok(version)
}

/// The payload of an offer.
fn offer_payload(version: u32, salt: u64) -> Vec<u8> {
    let mut payload = Vec::with_capacity(size_of::<u32>() + size_of::<u64>());
    payload.extend_from_slice(&version.to_le_bytes());
    payload.extend_from_slice(&salt.to_le_bytes());
    payload
}

/// The offer of the node, for a peer it greets under `terms`; `None` when it makes none.
pub(crate) fn offer_to(link: &mut PeerLink, terms: ConnectionTerms) -> Option<NetworkMessage> {
    if !link.reconciliation().is_to_offer(terms) {
        return None;
    }
    let mut salt = [0_u8; size_of::<u64>()];
    getrandom::fill(&mut salt).ok()?;
    let command = CommandName::from_text(RECONCILIATION_COMMAND).ok()?;
    crate::log_debug!(
        LogCategory::TxReconciliation,
        "Pre-register {}",
        link.name_for_the_log()
    );
    // Nothing counts with the salt before payments are reconciled: it is drawn for the peer, and forgotten.
    Some(NetworkMessage::Unknown(MessageFrame {
        command,
        payload: offer_payload(RECONCILIATION_VERSION, u64::from_le_bytes(salt)),
    }))
}

/// Takes `message` when it is an offer to reconcile, before the peer's `verack`.
///
/// # Errors
///
/// [`ReconciliationRefusal`]: the peer is to be left.
pub(crate) fn take_message(
    link: &mut PeerLink,
    message: &NetworkMessage,
) -> Result<(), ReconciliationRefusal> {
    let Some(payload) = offer_in(message) else {
        return Ok(());
    };
    let who = link.name_for_the_log();
    if link.reconciliation().is_off() {
        tell_of_an_offer_passed_over(&who);
        return Ok(());
    }
    let has_agreed = link.reconciliation().take_offer(payload)?;
    if has_agreed {
        let terms = link.reconciliation().terms;
        let is_inbound = terms.is_some_and(|terms| terms.opened_by == OpenedBy::ThePeer);
        crate::log_debug!(
            LogCategory::TxReconciliation,
            "Register {who} (inbound={})",
            u8::from(is_inbound)
        );
    } else {
        crate::log_debug!(
            LogCategory::Net,
            "Ignore unexpected txreconciliation signal from {who}"
        );
    }
    Ok(())
}

/// The peer's `verack` came: what is agreed stays only between two sides that name payments by `wtxid`.
pub(crate) fn settle(link: &mut PeerLink, relays_by_wtxid: bool) {
    if link.reconciliation().is_to_forget(relays_by_wtxid) {
        crate::log_debug!(
            LogCategory::TxReconciliation,
            "Forget txreconciliation state of {}",
            link.name_for_the_log()
        );
    }
}

/// `message` came once the greetings were over: an offer is then too late, for a node that reconciles.
///
/// # Errors
///
/// [`ReconciliationRefusal::TooLate`]: the peer is to be left.
pub(crate) fn refuse_when_late(
    link: &mut PeerLink,
    message: &NetworkMessage,
) -> Result<(), ReconciliationRefusal> {
    if offer_in(message).is_none() {
        return Ok(());
    }
    if link.reconciliation().is_off() {
        tell_of_an_offer_passed_over(&link.name_for_the_log());
        return Ok(());
    }
    Err(ReconciliationRefusal::TooLate)
}

/// The payload of `message`, when it is an offer to reconcile.
fn offer_in(message: &NetworkMessage) -> Option<&[u8]> {
    match message {
        NetworkMessage::Unknown(frame) if frame.command.as_text() == RECONCILIATION_COMMAND => {
            Some(&frame.payload)
        }
        _other => None,
    }
}

fn tell_of_an_offer_passed_over(who: &str) {
    crate::log_debug!(
        LogCategory::Net,
        "sendtxrcncl from {who} ignored, as our node does not have txreconciliation enabled"
    );
}

#[cfg(test)]
#[path = "reconciliation_tests.rs"]
mod tests;
