//! What is said on a connection that carries one payment. Every node that sends one so says the same words, and nothing of what
//! it is: whoever listens can tell neither which node speaks, nor what software it runs.

use std::fmt;

use bitcoin2050_p2p::constants::MIN_PEER_PROTOCOL_VERSION;
use bitcoin2050_p2p::message::{
    InventoryEntry, InventoryList, MessageError, NetworkMessage, PeerAddress, PingNonce,
    RelayField, ServiceFlags, UserAgent, VersionMessage,
};

use super::PrivatePayment;
use crate::clock::Instant;
use crate::peer::{PeerError, PeerLink, PeerMessage};
use crate::tx_relay::MSG_TX;
use crate::tx_relay::incoming::transaction_message;

/// The protocol said, the first with the identifiers of witnesses: it stays when that of the node moves.
const PROTOCOL_VERSION_SAID: i32 = 70_016;
/// The name said, that of no node: the one that others say on such a connection.
const NAME_SAID: &[u8] = b"/pynode:0.0.1/";

/// Why a payment was not carried to the end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConversationError {
    Link(PeerError),
    /// One of our own messages could not be made.
    OwnMessage(MessageError),
    /// The system gives no random number.
    NoRandomNumber,
    PeerTooOld {
        protocol_version: i32,
    },
    /// The peer wants no payment.
    TakesNoPayment,
    /// It asked for something else than the payment it was told of.
    AskedForSomethingElse,
    TooLong,
}

impl fmt::Display for ConversationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConversationError::Link(error) => write!(formatter, "{error}"),
            ConversationError::OwnMessage(error) => write!(formatter, "our own message: {error}"),
            ConversationError::NoRandomNumber => {
                formatter.write_str("the system gives no random number")
            }
            ConversationError::PeerTooOld { protocol_version } => {
                write!(formatter, "using obsolete version {protocol_version}")
            }
            ConversationError::TakesNoPayment => {
                formatter.write_str("does not support transaction relay (connected in vain)")
            }
            ConversationError::AskedForSomethingElse => {
                formatter.write_str("got an unexpected GETDATA message")
            }
            ConversationError::TooLong => {
                formatter.write_str("did not complete the transaction send in time")
            }
        }
    }
}

impl From<PeerError> for ConversationError {
    fn from(error: PeerError) -> ConversationError {
        ConversationError::Link(error)
    }
}

/// Both sides greet each other before `deadline`; what the peer said of itself.
///
/// # Errors
///
/// [`ConversationError`]: the peer takes no payment, among others.
pub(crate) fn greet(
    link: &mut PeerLink,
    deadline: Instant,
) -> Result<VersionMessage, ConversationError> {
    // Not one of the nonces by which the node knows its own calls: a stranger who sends it back would learn whose call it was.
    let nonce = random_number()?;
    link.send(&NetworkMessage::Version(version_said(nonce)?))?;
    link.begin_handshake();
    let their_version = loop {
        if let NetworkMessage::Version(version) = next_message(link, deadline)? {
            break version;
        }
    };
    let protocol_version = their_version.protocol_version;
    if protocol_version < MIN_PEER_PROTOCOL_VERSION {
        return Err(ConversationError::PeerTooOld { protocol_version });
    }
    if !their_version.relay.wants_transactions() {
        return Err(ConversationError::TakesNoPayment);
    }
    link.send(&NetworkMessage::Verack)?;
    while next_message(link, deadline)? != NetworkMessage::Verack {}
    link.carry_one_payment();
    Ok(their_version)
}

/// Tells the peer of `payment`, gives it when it asks, and waits until it has read it, before `deadline`.
///
/// # Errors
///
/// [`ConversationError`]: the peer left without asking, as one that has the payment already does, among others.
pub(crate) fn give(
    link: &mut PeerLink,
    payment: &PrivatePayment,
    deadline: Instant,
) -> Result<(), ConversationError> {
    let told = InventoryEntry {
        kind: MSG_TX,
        hash: *payment.txid.as_hash(),
    };
    let inventory = InventoryList::new(vec![told]).map_err(ConversationError::OwnMessage)?;
    link.send(&NetworkMessage::Inventory(inventory))?;
    loop {
        if let NetworkMessage::GetData(asked) = next_message(link, deadline)? {
            if asked.entries() != [told] {
                return Err(ConversationError::AskedForSomethingElse);
            }
            break;
        }
    }
    if let Some(message) = transaction_message(payment.payment.raw_bytes.clone()) {
        link.send(&message)?;
    }
    // Answered in its turn: once it is, the payment before it was read.
    let nonce = PingNonce(random_number()?);
    link.send(&NetworkMessage::Ping(nonce))?;
    while next_message(link, deadline)? != NetworkMessage::Pong(nonce) {}
    Ok(())
}

fn next_message(
    link: &mut PeerLink,
    deadline: Instant,
) -> Result<NetworkMessage, ConversationError> {
    loop {
        match link.receive_before(deadline)? {
            Some(PeerMessage::Decoded(message)) => return Ok(message),
            Some(_) => {}
            None => return Err(ConversationError::TooLong),
        }
    }
}

/// No service, no time, no address, no height: nothing that would tell this node from another.
fn version_said(nonce: u64) -> Result<VersionMessage, ConversationError> {
    let user_agent = UserAgent::new(NAME_SAID.to_vec()).map_err(ConversationError::OwnMessage)?;
    Ok(VersionMessage {
        protocol_version: PROTOCOL_VERSION_SAID,
        services: ServiceFlags::NONE,
        timestamp_seconds: 0,
        receiver: PeerAddress::UNSPECIFIED,
        sender: PeerAddress::UNSPECIFIED,
        nonce,
        user_agent,
        start_height: 0,
        relay: RelayField::Present(0),
    })
}

fn random_number() -> Result<u64, ConversationError> {
    getrandom::u64().map_err(|_unavailable| ConversationError::NoRandomNumber)
}
