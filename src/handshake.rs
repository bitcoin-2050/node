//! The version handshake, on both sides: as the side that opens the connection
//! ([`complete_outbound_handshake`]) and as the side a peer connected to
//! ([`complete_inbound_handshake`]).

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bitcoin2050_p2p::constants::MIN_PEER_PROTOCOL_VERSION;
use bitcoin2050_p2p::message::{
    MessageError, NetworkMessage, PeerAddress, RelayField, SendCompactMessage, ServiceFlags,
    UserAgent, VersionMessage,
};
use bitcoin2050_p2p::transport::{TransportError, TransportKind};
use bitcoin2050_p2p::v2_transport::SessionId;
use bitcoin2050_partial_archives::{ArchiveAnnouncement, FEATURE_IDENTIFIER};
use bitcoin2050_swiftsync::SPENT_COINS_FEATURE_ID;

use crate::address_book::is_routable;
use crate::archive::negotiated::{announced_archive, sends_feature_to};
use crate::clock::Instant;
use crate::compact_relay::COMPACT_BLOCKS_VERSION;
use crate::logging::LogCategory;
use crate::negotiation::{
    FEATURE_COMMAND, FEATURE_VERSION, FeatureAdvertisement, FeatureRefusal,
    check_feature_during_handshake,
};
use crate::peer::{PeerError, PeerLink, PeerMessage};
use crate::peer_endpoint::PeerEndpoint;
use crate::reconciliation::{self, ConnectionTerms, OpenedBy};
use crate::served_blocks::BlocksNeeded;
use crate::swiftsync::feature::{SpentCoinsAccess, access_announced_by};
use crate::tx_relay::TransactionRelayMode;
use crate::user_agent::{NAME_AND_VERSION, OwnUserAgent};

/// The node's user agent, in BIP14's `/name:version/` form: the product's name without its space.
pub const NODE_USER_AGENT: &[u8] = NAME_AND_VERSION.as_bytes();

/// The protocol version the node announces, the first that knows the `feature` message of BIP434
/// ([`crate::negotiation`]).
pub const NODE_PROTOCOL_VERSION: i32 = FEATURE_VERSION;

/// The `sendcmpct` byte asking the peer not to push new blocks as compact blocks (BIP152,
/// low-bandwidth mode).
const LOW_BANDWIDTH: u8 = 0;
/// The protocol version from which the node sends `sendcmpct`.
const SHORT_IDS_BLOCKS_VERSION: i32 = 70_014;
/// The protocol version from which the node sends `sendheaders`.
pub(crate) const SENDHEADERS_VERSION: i32 = 70_012;
/// The relay byte of our `version`: no transaction announcements (BIP37), the node's value without
/// a mempool.
const NO_TRANSACTION_RELAY: u8 = 0;
/// The relay byte of a node that relays transactions.
const TRANSACTION_RELAY: u8 = 1;

/// The services the node offers once it stores its blocks.
pub const NODE_SERVICES: ServiceFlags = ServiceFlags::NETWORK
    .union(ServiceFlags::WITNESS)
    .union(ServiceFlags::NETWORK_LIMITED);

/// The services the node offers when it prunes its blocks: the recent blocks only
/// (`NODE_NETWORK_LIMITED`, BIP159), with their witnesses.
pub const PRUNED_NODE_SERVICES: ServiceFlags =
    ServiceFlags::WITNESS.union(ServiceFlags::NETWORK_LIMITED);

/// The services a peer must offer for the node to sync from it from the genesis block: every block
/// (`NODE_NETWORK`), with witnesses (`NODE_WITNESS`, BIP144).
pub const REQUIRED_PEER_SERVICES: ServiceFlags = ServiceFlags::NETWORK.union(ServiceFlags::WITNESS);

/// The first protocol version that announces transactions by wtxid (BIP339).
const WTXID_RELAY_VERSION: i32 = 70_016;

/// Bytes of the random nonce of a `version` message.
const NONCE_SIZE_BYTES: usize = 8;

/// Why the handshake failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    /// The link to the peer failed.
    Peer(PeerError),
    /// The peer did not complete the handshake in time.
    Timeout,
    /// The peer gave its key, then nothing that the keys made from both opens: the network's magic is in
    /// them (BIP324), and the peer has another.
    KeysOfAnotherNetwork,
    /// The peer speaks a protocol older than the node accepts.
    PeerTooOld {
        /// The version it announced.
        protocol_version: i32,
        /// The oldest the node speaks.
        minimum: i32,
    },
    /// The peer does not serve every block with its witnesses.
    PeerServesNoBlocks {
        /// The services it announced.
        services: ServiceFlags,
    },
    /// The peer's `version` carries our own nonce: we connected to ourselves.
    ConnectedToSelf,
    /// The operating system gave no random nonce.
    RandomSourceFailed,
    /// A message we built is refused by its own bounds: a fault of ours.
    OwnMessage(MessageError),
    /// A `feature` message the node leaves the peer for ([`crate::negotiation`]).
    FeatureRefused(FeatureRefusal),
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HandshakeError::Peer(peer_error) => write!(formatter, "{peer_error}"),
            HandshakeError::Timeout => {
                formatter.write_str("the peer did not complete the handshake in time")
            }
            HandshakeError::KeysOfAnotherNetwork => formatter.write_str(
                "nothing of what the peer encrypts can be read here, as when it is on another network",
            ),
            HandshakeError::PeerTooOld {
                protocol_version,
                minimum,
            } => write!(
                formatter,
                "the peer speaks protocol {protocol_version}, older than {minimum}"
            ),
            HandshakeError::PeerServesNoBlocks { services } => write!(
                formatter,
                "the peer's services {:#x} lack every block with witnesses",
                services.bits()
            ),
            HandshakeError::ConnectedToSelf => formatter.write_str("connected to ourselves"),
            HandshakeError::RandomSourceFailed => {
                formatter.write_str("the operating system gave no random nonce")
            }
            HandshakeError::OwnMessage(message_error) => {
                write!(formatter, "our own message is invalid: {message_error}")
            }
            HandshakeError::FeatureRefused(refusal) => write!(formatter, "{refusal}"),
        }
    }
}

impl std::error::Error for HandshakeError {}

impl HandshakeError {
    /// The same failure, or what stands behind it when `link` holds nothing but bytes that cannot be read.
    #[must_use]
    pub fn explained_by(self, link: &PeerLink) -> HandshakeError {
        let is_silence = matches!(
            self,
            HandshakeError::Timeout | HandshakeError::Peer(PeerError::PeerClosed)
        );
        // The garbage before the first message has a length drawn at random: a peer that sent a lot of it is known at once, another
        // only once it has kept silent.
        let has_sent_too_much = matches!(
            self,
            HandshakeError::Peer(PeerError::Transport(
                TransportError::MissingGarbageTerminator { .. }
            ))
        );
        if has_sent_too_much || (is_silence && link.holds_only_unreadable_bytes()) {
            return HandshakeError::KeysOfAnotherNetwork;
        }
        self
    }

    /// Whether it tells a peer of another network.
    #[must_use]
    pub fn tells_another_network(&self) -> bool {
        matches!(
            self,
            HandshakeError::KeysOfAnotherNetwork
                | HandshakeError::Peer(PeerError::Transport(
                    TransportError::WrongNetworkMagic { .. }
                        | TransportError::V1PeerOnAnotherNetwork { .. }
                ))
        )
    }
}

impl From<PeerError> for HandshakeError {
    fn from(peer_error: PeerError) -> HandshakeError {
        HandshakeError::Peer(peer_error)
    }
}

/// What the handshake taught us about the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerHandshake {
    /// The peer's `version`.
    pub their_version: VersionMessage,
    /// Whether it sent `wtxidrelay` before its `verack` (BIP339), on a protocol that knows it
    pub relays_by_wtxid: bool,
    /// Whether it sent `sendaddrv2` before its `verack` (BIP155): addresses go to it as `addrv2`.
    pub wants_addrv2: bool,
    /// The transport the connection speaks.
    pub transport: TransportKind,
    /// The BIP324 session identifier of a v2 connection.
    pub session_id: Option<SessionId>,
    /// Whether a v2 attempt was closed by the peer before its first byte and the connection opened
    /// again in v1.
    pub retried_in_v1: bool,
    /// The archive the peer announced in its `feature` (BIP434), if it sent ours
    /// ([`crate::archive::negotiated`]).
    pub peer_archive: Option<ArchiveAnnouncement>,
    /// Whether the peer sent BIP-455's `feature` ([`crate::swiftsync::feature`]).
    pub peer_spent_coins: SpentCoinsAccess,
}

#[cfg(test)]
impl PeerHandshake {
    /// What a peer at `address` says that wants payments, on a chain without a block.
    pub(crate) fn for_tests(address: SocketAddr) -> PeerHandshake {
        let offer = HandshakeOffer {
            services: REQUIRED_PEER_SERVICES,
            transaction_relay: TransactionRelayMode::Enabled,
            user_agent: OwnUserAgent::default(),
        };
        PeerHandshake {
            their_version: node_version_message_with(address, 0, offer)
                .expect("the version of a peer of the tests"),
            relays_by_wtxid: true,
            wants_addrv2: true,
            transport: TransportKind::V1Plaintext,
            session_id: None,
            retried_in_v1: false,
            peer_archive: None,
            peer_spent_coins: SpentCoinsAccess::NotNegotiated,
        }
    }
}

/// The features (BIP434) the node's side of a handshake announces, each sent between the peer's
/// `version` and our `verack` when the peer is one of our nodes on a protocol that knows BIP434
/// ([`crate::archive::negotiated::sends_feature_to`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct OurFeatures<'feature> {
    /// The archive's ([`crate::archive::negotiated`]).
    pub archive: Option<&'feature NetworkMessage>,
    /// BIP-455's ([`crate::swiftsync::feature`]).
    pub spent_coins: Option<&'feature NetworkMessage>,
}

/// What our `version` offers: the services, whether we relay transactions, and the name we give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeOffer {
    /// The services offered.
    pub services: ServiceFlags,
    /// Whether transactions are relayed.
    pub transaction_relay: TransactionRelayMode,
    /// What the node calls itself.
    pub user_agent: OwnUserAgent,
}

/// Whether the node takes part in address relay with the peer, which decides whether it sends
/// `getaddr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressRelayRole {
    /// An outbound full-relay or manual connection: `getaddr` after the peer's `version`.
    Participates,
    /// A block-relay-only connection: no `getaddr`, no address relay at all.
    Abstains,
}

/// The nonces of the node's own `version` messages whose handshake is under way: a peer connecting
/// to us with one of them is ourselves.
#[derive(Debug, Clone, Default)]
pub struct LocalNonces {
    nonces: Arc<Mutex<HashSet<u64>>>,
}

impl LocalNonces {
    /// No handshake under way.
    #[must_use]
    pub fn new() -> LocalNonces {
        LocalNonces::default()
    }

    /// Whether `nonce` is the nonce of one of our handshakes under way.
    #[must_use]
    pub fn contains(&self, nonce: u64) -> bool {
        self.locked().contains(&nonce)
    }

    fn register(&self, nonce: u64) -> NonceRegistration<'_> {
        self.locked().insert(nonce);
        NonceRegistration {
            nonces: self,
            nonce,
        }
    }

    /// The set; a lock poisoned by a panic still holds whole nonces, since inserting and removing
    /// one cannot be seen half done.
    fn locked(&self) -> MutexGuard<'_, HashSet<u64>> {
        match self.nonces.lock() {
            Ok(nonces) => nonces,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// A nonce registered while its handshake runs, removed when it ends either way.
struct NonceRegistration<'nonces> {
    nonces: &'nonces LocalNonces,
    nonce: u64,
}

impl Drop for NonceRegistration<'_> {
    fn drop(&mut self) {
        self.nonces.locked().remove(&self.nonce);
    }
}

/// What the node's side of a handshake announces and expects.
#[derive(Debug, Clone, Copy)]
pub struct HandshakeSettings<'nonces> {
    /// The height of the node's chain, in its `version`.
    pub start_height: i32,
    /// How long the handshake may take.
    pub timeout: Duration,
    /// What our `version` offers.
    pub offer: HandshakeOffer,
    /// Whether the node takes part in address relay with an outbound peer.
    pub address_relay: AddressRelayRole,
    /// The nonces of the node's own handshakes under way.
    pub local_nonces: &'nonces LocalNonces,
    /// The services the node knows the peer's address offers, which its `version` tells the peer:
    /// those its address book holds for an automatic connection, none for an inbound or manual one.
    pub peer_services: ServiceFlags,
}

/// The node's `version` for a peer at `peer_address`, our chain at `start_height`.
///
/// # Errors
///
/// [`HandshakeError::RandomSourceFailed`] or [`HandshakeError::OwnMessage`].
pub fn node_version_message(
    peer_address: impl Into<PeerEndpoint>,
    start_height: i32,
) -> Result<VersionMessage, HandshakeError> {
    node_version_message_offering(peer_address, start_height, ServiceFlags::NONE)
}

/// The node's `version` for a peer at `peer_address`, our chain at `start_height`, offering
/// `services`.
///
/// # Errors
///
/// [`HandshakeError::RandomSourceFailed`] or [`HandshakeError::OwnMessage`].
pub fn node_version_message_offering(
    peer_address: impl Into<PeerEndpoint>,
    start_height: i32,
    services: ServiceFlags,
) -> Result<VersionMessage, HandshakeError> {
    let offer = HandshakeOffer {
        services,
        transaction_relay: TransactionRelayMode::Disabled,
        user_agent: OwnUserAgent::default(),
    };
    node_version_message_with(peer_address, start_height, offer)
}

/// The node's `version` for a peer at `peer_address`, our chain at `start_height`, with `offer`.
///
/// # Errors
///
/// [`HandshakeError::RandomSourceFailed`] or [`HandshakeError::OwnMessage`].
pub fn node_version_message_with(
    peer_address: impl Into<PeerEndpoint>,
    start_height: i32,
    offer: HandshakeOffer,
) -> Result<VersionMessage, HandshakeError> {
    let recipient = VersionRecipient {
        address: address_to_tell(peer_address.into()),
        known_services: ServiceFlags::NONE,
    };
    node_version_message_to(recipient, start_height, offer)
}

/// The peer a `version` goes to, as the node knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionRecipient {
    pub address: SocketAddr,
    /// The services the node knows its address offers.
    pub known_services: ServiceFlags,
}

/// The node's `version` to `recipient`, our chain at `start_height`, with `offer`, laid out.
///
/// # Errors
///
/// [`HandshakeError::RandomSourceFailed`] or [`HandshakeError::OwnMessage`].
pub fn node_version_message_to(
    recipient: VersionRecipient,
    start_height: i32,
    offer: HandshakeOffer,
) -> Result<VersionMessage, HandshakeError> {
    let services = offer.services;
    let relay_byte = match offer.transaction_relay {
        TransactionRelayMode::Disabled | TransactionRelayMode::OursAlone => NO_TRANSACTION_RELAY,
        TransactionRelayMode::Enabled => TRANSACTION_RELAY,
    };
    let mut nonce_bytes = [0_u8; NONCE_SIZE_BYTES];
    getrandom::fill(&mut nonce_bytes).map_err(|_| HandshakeError::RandomSourceFailed)?;
    let user_agent = UserAgent::new(offer.user_agent.as_str().as_bytes().to_vec())
        .map_err(HandshakeError::OwnMessage)?;
    Ok(VersionMessage {
        protocol_version: NODE_PROTOCOL_VERSION,
        services,
        timestamp_seconds: unix_time_seconds(),
        receiver: receiver_address(recipient),
        sender: PeerAddress {
            services,
            ..PeerAddress::UNSPECIFIED
        },
        nonce: u64::from_le_bytes(nonce_bytes),
        user_agent,
        start_height,
        relay: RelayField::Present(relay_byte),
    })
}

/// The address a `version` tells `peer` it is at: none for an onion service, which the message has
/// no room for.
fn address_to_tell(peer: PeerEndpoint) -> SocketAddr {
    peer.socket_address().unwrap_or(NO_ADDRESS)
}

/// No address, which the message writes as nothing.
const NO_ADDRESS: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);

/// The recipient's address in a `version`, when routable, with the services known of it either way.
fn receiver_address(recipient: VersionRecipient) -> PeerAddress {
    if is_routable(recipient.address.ip()) {
        return PeerAddress::from_socket_address(recipient.address, recipient.known_services);
    }
    PeerAddress {
        services: recipient.known_services,
        ..PeerAddress::UNSPECIFIED
    }
}

/// Seconds since the Unix epoch; zero if the clock is before it. The peer only uses it to estimate
/// our clock offset.
fn unix_time_seconds() -> i64 {
    crate::clock::signed_unix_seconds()
}

/// Whether the peer's `version` was accepted before a handshake failed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TheirVersion {
    /// The handshake failed before the peer's `version`, or refused it.
    #[default]
    NotAccepted,
    /// The peer's `version` passed every check before the handshake failed.
    Accepted,
}

/// A handshake of a connection the node opened that failed: why, and whether the peer's `version`
/// was accepted first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeFailure {
    /// Why the handshake failed.
    pub error: HandshakeError,
    /// Whether the peer's `version` was accepted before.
    pub their_version: TheirVersion,
}

impl HandshakeFailure {
    /// A failure before the peer's `version` was accepted.
    fn before_their_version(error: HandshakeError) -> HandshakeFailure {
        HandshakeFailure {
            error,
            their_version: TheirVersion::NotAccepted,
        }
    }

    /// A failure once the peer's `version` was accepted.
    fn after_their_version(error: HandshakeError) -> HandshakeFailure {
        HandshakeFailure {
            error,
            their_version: TheirVersion::Accepted,
        }
    }
}

/// What the handshake has seen so far.
#[derive(Debug, Default)]
struct HandshakeProgress {
    their_version: Option<VersionMessage>,
    /// Whether the peer's `version` passed every check, kept once the `version` itself is taken by
    /// the handshake's end.
    their_version_status: TheirVersion,
    /// The lower of the two protocol versions, once the peer's `version` is known.
    common_version: i32,
    has_verack: bool,
    wants_addrv2: bool,
    has_wtxid_relay: bool,
    /// The archive the peer announced, if it sent our feature.
    peer_archive: Option<ArchiveAnnouncement>,
    /// Whether the peer sent BIP-455's feature.
    peer_spent_coins: SpentCoinsAccess,
}

impl HandshakeProgress {
    /// A message between the peer's `version` and its `verack` on a connection of `common_version`:
    /// the negotiation messages the node takes there ([`crate::negotiation`]).
    fn take_negotiation(&mut self, message: &NetworkMessage) -> Result<(), HandshakeError> {
        match message {
            NetworkMessage::SendAddrV2 => self.wants_addrv2 = true,
            // The node takes `wtxidrelay` only on a protocol that knows it, checked once the
            // handshake ends.
            NetworkMessage::WtxidRelay => self.has_wtxid_relay = true,
            NetworkMessage::Unknown(frame) if frame.command.as_text() == FEATURE_COMMAND => {
                let advertisement =
                    check_feature_during_handshake(self.common_version, &frame.payload)
                        .map_err(HandshakeError::FeatureRefused)?;
                if self.peer_archive.is_none() {
                    self.peer_archive = announced_archive(&advertisement);
                }
                if access_announced_by(&advertisement) == SpentCoinsAccess::Negotiated {
                    self.peer_spent_coins = SpentCoinsAccess::Negotiated;
                }
                if !is_a_known_feature(&advertisement) {
                    crate::log_debug!(
                        LogCategory::Net,
                        "unknown feature advertised: {}",
                        advertisement.identifier.escape_ascii()
                    );
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The peer's `version` once its `verack` came too, or `None` while either lacks.
    fn take_completed_version(&mut self) -> Option<VersionMessage> {
        if !self.has_verack {
            return None;
        }
        self.their_version.take()
    }
}

/// Sends our `version`, accepts the peer's, exchanges `verack`, then sends `sendheaders`.
///
/// # Errors
///
/// [`HandshakeError`]: a peer too old, without the blocks we need, ourselves, silent past
/// `timeout`, or a link failure.
pub fn complete_handshake(
    link: &mut PeerLink,
    start_height: i32,
    timeout: Duration,
) -> Result<PeerHandshake, HandshakeError> {
    complete_handshake_offering(link, start_height, timeout, ServiceFlags::NONE)
}

/// The handshake of [`complete_handshake`], our `version` offering `services`.
///
/// # Errors
///
/// As [`complete_handshake`].
pub fn complete_handshake_offering(
    link: &mut PeerLink,
    start_height: i32,
    timeout: Duration,
    services: ServiceFlags,
) -> Result<PeerHandshake, HandshakeError> {
    let offer = HandshakeOffer {
        services,
        transaction_relay: TransactionRelayMode::Disabled,
        user_agent: OwnUserAgent::default(),
    };
    complete_handshake_with(link, start_height, timeout, offer)
}

/// The handshake of [`complete_handshake`], our `version` carrying `offer`.
///
/// # Errors
///
/// As [`complete_handshake`].
pub fn complete_handshake_with(
    link: &mut PeerLink,
    start_height: i32,
    timeout: Duration,
    offer: HandshakeOffer,
) -> Result<PeerHandshake, HandshakeError> {
    let local_nonces = LocalNonces::new();
    let settings = HandshakeSettings {
        start_height,
        timeout,
        offer,
        address_relay: AddressRelayRole::Participates,
        local_nonces: &local_nonces,
        peer_services: ServiceFlags::NONE,
    };
    let handshake = complete_outbound_handshake(link, &settings)?;
    link.send(&NetworkMessage::SendHeaders)?;
    Ok(handshake)
}

/// The handshake of a connection the node opened, as [`complete_handshake`] runs it, with
/// `settings`, and without `sendheaders`: the node waits until it knows the peer's chain
/// ([`crate::peer_pool::PeerPool::ask_for_announcements_by_headers`]).
///
/// # Errors
///
/// As [`complete_handshake`].
pub fn complete_outbound_handshake(
    link: &mut PeerLink,
    settings: &HandshakeSettings<'_>,
) -> Result<PeerHandshake, HandshakeError> {
    complete_outbound_handshake_announcing(link, settings, None)
}

/// [`complete_outbound_handshake`], the archive's `feature` (BIP434) sent between the peer's
/// `version` and our `verack` when the peer is one of our nodes ([`crate::archive::negotiated`]).
///
/// # Errors
///
/// As [`complete_handshake`].
pub fn complete_outbound_handshake_announcing(
    link: &mut PeerLink,
    settings: &HandshakeSettings<'_>,
    archive_feature: Option<&NetworkMessage>,
) -> Result<PeerHandshake, HandshakeError> {
    let features = OurFeatures {
        archive: archive_feature,
        spent_coins: None,
    };
    let required = PeerServicesRequired::Blocks(BlocksNeeded::Every);
    outbound_handshake(link, settings, features, required).map_err(|failure| failure.error)
}

/// [`complete_outbound_handshake`], `features` sent between the peer's `version` and our `verack`
/// when the peer is one of our nodes.
///
/// # Errors
///
/// As [`complete_handshake`].
pub fn complete_outbound_handshake_with_features(
    link: &mut PeerLink,
    settings: &HandshakeSettings<'_>,
    features: OurFeatures<'_>,
) -> Result<PeerHandshake, HandshakeError> {
    complete_outbound_handshake_reporting(link, settings, features, BlocksNeeded::Every)
        .map_err(|failure| failure.error)
}

/// [`complete_outbound_handshake_with_features`], saying on failure whether the peer's `version`
/// was accepted first.
///
/// # Errors
///
/// [`HandshakeFailure`]: as [`complete_handshake`], and whether the peer's `version` was accepted
/// before.
pub fn complete_outbound_handshake_reporting(
    link: &mut PeerLink,
    settings: &HandshakeSettings<'_>,
    features: OurFeatures<'_>,
    needed: BlocksNeeded,
) -> Result<PeerHandshake, HandshakeFailure> {
    let required = PeerServicesRequired::Blocks(needed);
    outbound_handshake(link, settings, features, required)
}

/// [`complete_outbound_handshake_reporting`] for a peer the operator named (`-connect`,
/// `-addnode`).
///
/// # Errors
///
/// As [`complete_outbound_handshake_reporting`], a peer without `NODE_NETWORK` excepted.
pub fn complete_manual_handshake_reporting(
    link: &mut PeerLink,
    settings: &HandshakeSettings<'_>,
    features: OurFeatures<'_>,
) -> Result<PeerHandshake, HandshakeFailure> {
    outbound_handshake(link, settings, features, PeerServicesRequired::Any)
}

/// The handshake of an archive sampling connection.
///
/// # Errors
///
/// As [`complete_handshake`], a peer without `NODE_NETWORK` excepted.
pub fn complete_sampling_handshake(
    link: &mut PeerLink,
    settings: &HandshakeSettings<'_>,
    archive_feature: &NetworkMessage,
) -> Result<PeerHandshake, HandshakeError> {
    let features = OurFeatures {
        archive: Some(archive_feature),
        spent_coins: None,
    };
    outbound_handshake(link, settings, features, PeerServicesRequired::Any)
        .map_err(|failure| failure.error)
}

/// The handshake of `SwiftSync`'s BIP-455 client with a server ([`crate::swiftsync::peer_source`]),
/// BIP-455's `feature` sent to one of our nodes.
///
/// # Errors
///
/// As [`complete_handshake`], a peer without `NODE_NETWORK` excepted.
pub fn complete_spent_coins_client_handshake(
    link: &mut PeerLink,
    settings: &HandshakeSettings<'_>,
    spent_coins_feature: &NetworkMessage,
) -> Result<PeerHandshake, HandshakeError> {
    let features = OurFeatures {
        archive: None,
        spent_coins: Some(spent_coins_feature),
    };
    outbound_handshake(link, settings, features, PeerServicesRequired::Any)
        .map_err(|failure| failure.error)
}

/// Our side of an outbound handshake, `features` announced, the peer's services checked as
/// `required` says.
fn outbound_handshake(
    link: &mut PeerLink,
    settings: &HandshakeSettings<'_>,
    features: OurFeatures<'_>,
    required: PeerServicesRequired,
) -> Result<PeerHandshake, HandshakeFailure> {
    let mut progress = HandshakeProgress::default();
    let outcome = run_outbound_handshake(link, settings, features, required, &mut progress);
    outcome.map_err(|error| HandshakeFailure {
        error,
        their_version: progress.their_version_status,
    })
}

/// The steps of [`outbound_handshake`], what they saw kept in `progress`.
fn run_outbound_handshake(
    link: &mut PeerLink,
    settings: &HandshakeSettings<'_>,
    features: OurFeatures<'_>,
    required: PeerServicesRequired,
    progress: &mut HandshakeProgress,
) -> Result<PeerHandshake, HandshakeError> {
    let our_version = version_for(link, settings)?;
    let _registration = settings.local_nonces.register(our_version.nonce);
    link.send(&NetworkMessage::Version(our_version.clone()))?;
    link.begin_handshake();
    let deadline = Instant::now() + settings.timeout;
    let their_version = loop {
        if let Some(their_version) = progress.take_completed_version() {
            break their_version;
        }
        let Some(message) = link.receive_before(deadline)? else {
            return Err(HandshakeError::Timeout);
        };
        let context = OutboundMessageContext {
            our_version: &our_version,
            settings,
            features,
            required,
        };
        handle_handshake_message(link, message, progress, &context)?;
    };
    // The node announces compact blocks in low-bandwidth mode once it has the peer's `verack`.
    link.send(&NetworkMessage::SendCompact(SendCompactMessage {
        high_bandwidth_byte: LOW_BANDWIDTH,
        version: COMPACT_BLOCKS_VERSION,
    }))?;
    completed_handshake(link, their_version, progress)
}

/// The node's `version` to the peer of `link`, as `settings` say.
fn version_for(
    link: &PeerLink,
    settings: &HandshakeSettings<'_>,
) -> Result<VersionMessage, HandshakeError> {
    let recipient = VersionRecipient {
        address: address_to_tell(link.peer_address()),
        known_services: settings.peer_services,
    };
    node_version_message_to(recipient, settings.start_height, settings.offer)
}

/// A feeler's handshake: our `version`, then, on the peer's `version`, `wtxidrelay`, `sendaddrv2`
/// and `verack`.
///
/// # Errors
///
/// [`HandshakeFailure`]: ourselves, a protocol too old, silent past `settings.timeout`, or a link
/// failure, and whether the peer's `version` was accepted before.
pub fn complete_feeler_handshake_reporting(
    link: &mut PeerLink,
    settings: &HandshakeSettings<'_>,
) -> Result<VersionMessage, HandshakeFailure> {
    let their_version =
        receive_feeler_version(link, settings).map_err(HandshakeFailure::before_their_version)?;
    answer_feeler_version(link).map_err(HandshakeFailure::after_their_version)?;
    Ok(their_version)
}

/// A feeler's `version` sent, then the peer's received and checked.
fn receive_feeler_version(
    link: &mut PeerLink,
    settings: &HandshakeSettings<'_>,
) -> Result<VersionMessage, HandshakeError> {
    let our_version = version_for(link, settings)?;
    let _registration = settings.local_nonces.register(our_version.nonce);
    link.send(&NetworkMessage::Version(our_version.clone()))?;
    link.begin_handshake();
    let deadline = Instant::now() + settings.timeout;
    loop {
        let Some(message) = link.receive_before(deadline)? else {
            return Err(HandshakeError::Timeout);
        };
        let PeerMessage::Decoded(NetworkMessage::Version(their_version)) = message else {
            continue;
        };
        if their_version.nonce == our_version.nonce {
            return Err(HandshakeError::ConnectedToSelf);
        }
        if their_version.protocol_version < MIN_PEER_PROTOCOL_VERSION {
            return Err(HandshakeError::PeerTooOld {
                protocol_version: their_version.protocol_version,
                minimum: MIN_PEER_PROTOCOL_VERSION,
            });
        }
        return Ok(their_version);
    }
}

/// A feeler's answer to the peer's `version`, after which the node disconnects.
fn answer_feeler_version(link: &mut PeerLink) -> Result<(), HandshakeError> {
    link.send(&NetworkMessage::WtxidRelay)?;
    link.send(&NetworkMessage::SendAddrV2)?;
    link.send(&NetworkMessage::Verack)?;
    Ok(())
}

/// What the handshake learnt, with the transport the link ended up speaking
fn completed_handshake(
    link: &mut PeerLink,
    their_version: VersionMessage,
    progress: &HandshakeProgress,
) -> Result<PeerHandshake, HandshakeError> {
    let common_version = their_version.protocol_version.min(NODE_PROTOCOL_VERSION);
    let relays_by_wtxid = progress.has_wtxid_relay && common_version >= WTXID_RELAY_VERSION;
    link.end_handshake();
    reconciliation::settle(link, relays_by_wtxid);
    Ok(PeerHandshake {
        their_version,
        relays_by_wtxid,
        wants_addrv2: progress.wants_addrv2,
        transport: link.transport_kind()?,
        session_id: link.session_id()?,
        retried_in_v1: false,
        peer_archive: progress.peer_archive.clone(),
        peer_spent_coins: progress.peer_spent_coins,
    })
}

/// What an outbound handshake answers the peer's messages with.
struct OutboundMessageContext<'context> {
    our_version: &'context VersionMessage,
    settings: &'context HandshakeSettings<'context>,
    features: OurFeatures<'context>,
    required: PeerServicesRequired,
}

fn handle_handshake_message(
    link: &mut PeerLink,
    message: PeerMessage,
    progress: &mut HandshakeProgress,
    context: &OutboundMessageContext<'_>,
) -> Result<(), HandshakeError> {
    let our_version = context.our_version;
    let settings = context.settings;
    match message {
        PeerMessage::Decoded(NetworkMessage::Version(their_version)) => {
            if progress.their_version.is_some() {
                // The node ignores a second `version` too; the first one stands.
                return Ok(());
            }
            match context.required {
                PeerServicesRequired::Blocks(needed) => {
                    accept_their_version(&their_version, our_version, needed)?;
                }
                PeerServicesRequired::Any => accept_their_identity(&their_version, our_version)?,
            }
            // The node counts the address reached here, before its answers are even sent.
            progress.their_version_status = TheirVersion::Accepted;
            link.send(&NetworkMessage::WtxidRelay)?;
            link.send(&NetworkMessage::SendAddrV2)?;
            let common_version = their_version.protocol_version.min(NODE_PROTOCOL_VERSION);
            let terms = ConnectionTerms::between(
                OpenedBy::TheNode,
                settings.offer.transaction_relay,
                common_version,
                &their_version,
            );
            offer_to_reconcile(link, terms)?;
            send_our_features(link, context.features, &their_version)?;
            link.send(&NetworkMessage::Verack)?;
            // The node asks an outbound peer for addresses right after its `verack`: the node fills
            // its address book the same way, but not over a block-relay-only connection.
            if settings.address_relay == AddressRelayRole::Participates {
                link.send_getaddr()?;
            }
            progress.common_version = common_version;
            progress.their_version = Some(their_version);
        }
        // Before the peer's `version`, the node ignores every other message.
        PeerMessage::Decoded(_) if progress.their_version.is_none() => {}
        PeerMessage::Decoded(NetworkMessage::Verack) => progress.has_verack = true,
        PeerMessage::Decoded(other_message) => {
            progress.take_negotiation(&other_message)?;
            take_reconciliation(link, &other_message)?;
        }
        // Anything else before the handshake ends is ignored: the link drops it unread.
        PeerMessage::Block(_)
        | PeerMessage::HeaderAhead(_)
        | PeerMessage::HeadersServed(_)
        | PeerMessage::PingInTurn(_)
        | PeerMessage::FilterChanged(_)
        | PeerMessage::TransactionsRequested(_) => {}
    }
    Ok(())
}

/// The handshake of a connection a peer opened to the node (module documentation).
///
/// # Errors
///
/// [`HandshakeError`]: ourselves, a protocol too old, silent past `settings.timeout`, or a link
/// failure.
pub fn complete_inbound_handshake(
    link: &mut PeerLink,
    settings: &HandshakeSettings<'_>,
) -> Result<PeerHandshake, HandshakeError> {
    complete_inbound_handshake_announcing(link, settings, None)
}

/// [`complete_inbound_handshake`], the archive's `feature` (BIP434) sent before our `verack` when
/// the peer is one of our nodes ([`crate::archive::negotiated`]).
///
/// # Errors
///
/// As [`complete_inbound_handshake`].
pub fn complete_inbound_handshake_announcing(
    link: &mut PeerLink,
    settings: &HandshakeSettings<'_>,
    archive_feature: Option<&NetworkMessage>,
) -> Result<PeerHandshake, HandshakeError> {
    let features = OurFeatures {
        archive: archive_feature,
        spent_coins: None,
    };
    complete_inbound_handshake_with_features(link, settings, features)
}

/// [`complete_inbound_handshake`], `features` sent before our `verack` when the peer is one of our
/// nodes.
///
/// # Errors
///
/// As [`complete_inbound_handshake`].
pub fn complete_inbound_handshake_with_features(
    link: &mut PeerLink,
    settings: &HandshakeSettings<'_>,
    features: OurFeatures<'_>,
) -> Result<PeerHandshake, HandshakeError> {
    link.begin_handshake();
    let deadline = Instant::now() + settings.timeout;
    let their_version = receive_their_version(link, deadline, settings.local_nonces)?;
    let our_version = version_for(link, settings)?;
    let common_version = their_version
        .protocol_version
        .min(our_version.protocol_version);
    link.send(&NetworkMessage::Version(our_version))?;
    if common_version >= WTXID_RELAY_VERSION {
        link.send(&NetworkMessage::WtxidRelay)?;
        link.send(&NetworkMessage::SendAddrV2)?;
    }
    let terms = ConnectionTerms::between(
        OpenedBy::ThePeer,
        settings.offer.transaction_relay,
        common_version,
        &their_version,
    );
    offer_to_reconcile(link, terms)?;
    send_our_features(link, features, &their_version)?;
    link.send(&NetworkMessage::Verack)?;
    let progress = receive_their_verack(link, deadline, common_version)?;
    if common_version >= SHORT_IDS_BLOCKS_VERSION {
        link.send(&NetworkMessage::SendCompact(SendCompactMessage {
            high_bandwidth_byte: LOW_BANDWIDTH,
            version: COMPACT_BLOCKS_VERSION,
        }))?;
    }
    completed_handshake(link, their_version, &progress)
}

/// The peer's first `version`, checked; whatever comes before it is ignored ("non-version message
/// before version handshake").
fn receive_their_version(
    link: &mut PeerLink,
    deadline: Instant,
    local_nonces: &LocalNonces,
) -> Result<VersionMessage, HandshakeError> {
    loop {
        let Some(message) = link.receive_before(deadline)? else {
            return Err(HandshakeError::Timeout);
        };
        let PeerMessage::Decoded(NetworkMessage::Version(their_version)) = message else {
            continue;
        };
        if local_nonces.contains(their_version.nonce) {
            return Err(HandshakeError::ConnectedToSelf);
        }
        if their_version.protocol_version < MIN_PEER_PROTOCOL_VERSION {
            return Err(HandshakeError::PeerTooOld {
                protocol_version: their_version.protocol_version,
                minimum: MIN_PEER_PROTOCOL_VERSION,
            });
        }
        return Ok(their_version);
    }
}

/// Waits for the peer's `verack`; what it sent before it (`sendaddrv2`, `wtxidrelay`).
fn receive_their_verack(
    link: &mut PeerLink,
    deadline: Instant,
    common_version: i32,
) -> Result<HandshakeProgress, HandshakeError> {
    let mut progress = HandshakeProgress {
        common_version,
        ..HandshakeProgress::default()
    };
    loop {
        let Some(message) = link.receive_before(deadline)? else {
            return Err(HandshakeError::Timeout);
        };
        match message {
            PeerMessage::Decoded(NetworkMessage::Verack) => return Ok(progress),
            // A second `version` and the rest of the chatter are ignored.
            PeerMessage::Decoded(other_message) => {
                progress.take_negotiation(&other_message)?;
                take_reconciliation(link, &other_message)?;
            }
            PeerMessage::Block(_)
            | PeerMessage::HeaderAhead(_)
            | PeerMessage::HeadersServed(_)
            | PeerMessage::PingInTurn(_)
            | PeerMessage::FilterChanged(_)
            | PeerMessage::TransactionsRequested(_) => {}
        }
    }
}

/// Tells the peer that the node can reconcile payments, when it is asked to and the connection carries some.
fn offer_to_reconcile(link: &mut PeerLink, terms: ConnectionTerms) -> Result<(), HandshakeError> {
    if let Some(offer) = reconciliation::offer_to(link, terms) {
        link.send(&offer)?;
    }
    Ok(())
}

fn take_reconciliation(
    link: &mut PeerLink,
    message: &NetworkMessage,
) -> Result<(), HandshakeError> {
    reconciliation::take_message(link, message)
        .map_err(|refusal| HandshakeError::Peer(PeerError::ReconciliationRefused(refusal)))
}

/// Whether the node does something of the feature named: the others are passed over, as BIP434 asks.
fn is_a_known_feature(advertisement: &FeatureAdvertisement) -> bool {
    let identifier = advertisement.identifier.as_slice();
    identifier == FEATURE_IDENTIFIER || identifier == SPENT_COINS_FEATURE_ID
}

/// Sends our `features`, the archive's then BIP-455's, to a peer of `their_version` that is one of
/// our nodes on a protocol that knows BIP434 ([`crate::archive::negotiated::sends_feature_to`]).
fn send_our_features(
    link: &mut PeerLink,
    features: OurFeatures<'_>,
    their_version: &VersionMessage,
) -> Result<(), HandshakeError> {
    if !sends_feature_to(their_version) {
        return Ok(());
    }
    for feature in [features.archive, features.spent_coins]
        .into_iter()
        .flatten()
    {
        link.send(feature)?;
    }
    Ok(())
}

/// Checks the peer's `version` against the blocks the node needs of it.
fn accept_their_version(
    their_version: &VersionMessage,
    our_version: &VersionMessage,
    needed: BlocksNeeded,
) -> Result<(), HandshakeError> {
    accept_their_identity(their_version, our_version)?;
    if !needed.are_served_by(their_version.services) {
        return Err(HandshakeError::PeerServesNoBlocks {
            services: their_version.services,
        });
    }
    Ok(())
}

/// Checks the peer's `version` is not ours and speaks a protocol the node knows, whatever its
/// services: what an archive sampling connection asks of a pruned peer of ours.
fn accept_their_identity(
    their_version: &VersionMessage,
    our_version: &VersionMessage,
) -> Result<(), HandshakeError> {
    if their_version.nonce == our_version.nonce {
        return Err(HandshakeError::ConnectedToSelf);
    }
    if their_version.protocol_version < MIN_PEER_PROTOCOL_VERSION {
        return Err(HandshakeError::PeerTooOld {
            protocol_version: their_version.protocol_version,
            minimum: MIN_PEER_PROTOCOL_VERSION,
        });
    }
    Ok(())
}

/// What an outbound connection asks of the peer's services.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerServicesRequired {
    /// The blocks the node needs of its automatic peers: every one, or the recent ones close to the
    /// tip.
    Blocks(BlocksNeeded),
    /// Nothing: a manual connection; an archive sampling connection to a pruned node of ours (the
    /// `partial-archives` crate), which asks only for the blocks of the units it announced;
    /// `SwiftSync`'s client of a BIP-455 server.
    Any,
}

/// The characters of a peer's text that are shown besides letters and digits.
const SHOWN_PUNCTUATION: &[u8] = b" .,;-_/:?@()";

/// A peer's user agent as the node shows it: what is neither a letter, a digit nor one of a few
/// signs is left out.
#[must_use]
pub fn shown_user_agent(user_agent: &UserAgent) -> String {
    let mut shown = String::with_capacity(user_agent.as_bytes().len());
    for byte in user_agent.as_bytes() {
        if byte.is_ascii_alphanumeric() || SHOWN_PUNCTUATION.contains(byte) {
            shown.push(char::from(*byte));
        }
    }
    shown
}

#[cfg(test)]
mod tests {
    use crate::served_blocks::BlocksNeeded;
    use std::net::SocketAddr;

    use bitcoin2050_p2p::constants::MIN_PEER_PROTOCOL_VERSION;
    use bitcoin2050_p2p::message::{RelayField, ServiceFlags, VersionMessage};

    use super::{
        HandshakeError, HandshakeOffer, NODE_PROTOCOL_VERSION, NODE_SERVICES, NODE_USER_AGENT,
        REQUIRED_PEER_SERVICES, VersionRecipient, accept_their_version, node_version_message,
        node_version_message_to, shown_user_agent,
    };
    use crate::tx_relay::TransactionRelayMode;
    use crate::user_agent::OwnUserAgent;
    use bitcoin2050_p2p::message::{NetworkMessage, PeerAddress, UserAgent};

    fn offer_of(services: ServiceFlags) -> HandshakeOffer {
        HandshakeOffer {
            services,
            transaction_relay: TransactionRelayMode::Enabled,
            user_agent: OwnUserAgent::default(),
        }
    }

    fn version_to(address: SocketAddr, known_services: ServiceFlags) -> VersionMessage {
        let recipient = VersionRecipient {
            address,
            known_services,
        };
        node_version_message_to(recipient, 7, offer_of(NODE_SERVICES)).unwrap()
    }

    #[test]
    fn passing_a_routable_peer_is_told_its_address_and_known_services() {
        let peer = SocketAddr::from(([8, 8, 8, 8], 8_333));

        let version = version_to(peer, REQUIRED_PEER_SERVICES);

        assert_eq!(
            version.receiver,
            PeerAddress::from_socket_address(peer, REQUIRED_PEER_SERVICES)
        );
        assert_eq!(
            version.sender,
            PeerAddress {
                services: NODE_SERVICES,
                ..PeerAddress::UNSPECIFIED
            }
        );
    }

    #[test]
    fn breaking_an_unroutable_peer_is_not_told_its_address_but_keeps_its_services() {
        for peer in [
            SocketAddr::from(([127, 0, 0, 1], 18_444)),
            SocketAddr::from(([192, 168, 1, 20], 8_333)),
        ] {
            let version = version_to(peer, REQUIRED_PEER_SERVICES);

            assert_eq!(
                version.receiver,
                PeerAddress {
                    services: REQUIRED_PEER_SERVICES,
                    ..PeerAddress::UNSPECIFIED
                },
                "{peer}"
            );
        }
    }

    #[test]
    fn neutral_a_peer_known_for_no_service_changes_only_the_services_it_is_told() {
        let peer = SocketAddr::from(([8, 8, 4, 4], 8_333));

        let without = version_to(peer, ServiceFlags::NONE);
        let with = version_to(peer, REQUIRED_PEER_SERVICES);

        assert_eq!(without.receiver.ip_address, with.receiver.ip_address);
        assert_eq!(without.receiver.port, with.receiver.port);
        assert_eq!(without.receiver.services, ServiceFlags::NONE);
        assert_eq!(without.sender, with.sender);
    }

    #[test]
    fn inverse_our_version_encoded_then_decoded_keeps_both_addresses() {
        let peer = SocketAddr::from(([8, 8, 8, 8], 8_333));
        let version = version_to(peer, REQUIRED_PEER_SERVICES);

        let frame = NetworkMessage::Version(version.clone()).to_frame();
        let NetworkMessage::Version(decoded) = NetworkMessage::decode(&frame).unwrap() else {
            panic!("a version decodes as a version");
        };

        assert_eq!(decoded, version);
    }

    #[test]
    fn derived_the_node_announces_the_protocol_version_of_bip434() {
        let version = version_to(SocketAddr::from(([8, 8, 8, 8], 8_333)), ServiceFlags::NONE);

        // The protocol versions of the network.
        assert_eq!(NODE_PROTOCOL_VERSION, 70_017);
        assert_eq!(version.protocol_version, NODE_PROTOCOL_VERSION);
        assert_eq!(version.start_height, 7);
        assert_eq!(version.relay, RelayField::Present(1));
    }

    fn peer_address() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 18_444))
    }

    /// A version.
    fn interfaces_version(our_version: &VersionMessage) -> VersionMessage {
        let mut their_version = node_version_message(peer_address(), 0).unwrap();
        their_version.services = REQUIRED_PEER_SERVICES.union(ServiceFlags::NETWORK_LIMITED);
        their_version.nonce = our_version.nonce.wrapping_add(1);
        their_version
    }

    #[test]
    fn passing_a_full_node_of_a_recent_protocol_is_accepted() {
        let our_version = node_version_message(peer_address(), 0).unwrap();

        assert_eq!(
            accept_their_version(
                &interfaces_version(&our_version),
                &our_version,
                BlocksNeeded::Every
            ),
            Ok(())
        );
    }

    #[test]
    fn breaking_a_peer_without_witnesses_is_refused_with_its_services() {
        let our_version = node_version_message(peer_address(), 0).unwrap();
        let mut their_version = interfaces_version(&our_version);
        their_version.services = ServiceFlags::NETWORK;

        assert_eq!(
            accept_their_version(&their_version, &our_version, BlocksNeeded::Every),
            Err(HandshakeError::PeerServesNoBlocks {
                services: ServiceFlags::NETWORK
            })
        );
    }

    #[test]
    fn breaking_a_pruned_peer_is_refused_since_it_lacks_the_old_blocks() {
        let our_version = node_version_message(peer_address(), 0).unwrap();
        let mut their_version = interfaces_version(&our_version);
        their_version.services = ServiceFlags::NETWORK_LIMITED.union(ServiceFlags::WITNESS);

        assert!(matches!(
            accept_their_version(&their_version, &our_version, BlocksNeeded::Every),
            Err(HandshakeError::PeerServesNoBlocks { .. })
        ));
        // Close to the tip, its recent blocks are enough.
        assert_eq!(
            accept_their_version(&their_version, &our_version, BlocksNeeded::Recent),
            Ok(())
        );
    }

    #[test]
    fn breaking_a_protocol_older_than_the_minimum_is_refused() {
        let our_version = node_version_message(peer_address(), 0).unwrap();
        let mut their_version = interfaces_version(&our_version);
        their_version.protocol_version = MIN_PEER_PROTOCOL_VERSION - 1;

        assert_eq!(
            accept_their_version(&their_version, &our_version, BlocksNeeded::Every),
            Err(HandshakeError::PeerTooOld {
                protocol_version: MIN_PEER_PROTOCOL_VERSION - 1,
                minimum: MIN_PEER_PROTOCOL_VERSION,
            })
        );
    }

    #[test]
    fn breaking_our_own_nonce_coming_back_is_a_connection_to_ourselves() {
        let our_version = node_version_message(peer_address(), 0).unwrap();
        let mut their_version = interfaces_version(&our_version);
        their_version.nonce = our_version.nonce;

        assert_eq!(
            accept_their_version(&their_version, &our_version, BlocksNeeded::Every),
            Err(HandshakeError::ConnectedToSelf)
        );
    }

    #[test]
    fn neutral_extra_services_of_the_peer_do_not_matter() {
        let our_version = node_version_message(peer_address(), 0).unwrap();
        let mut their_version = interfaces_version(&our_version);
        their_version.services = their_version.services.union(ServiceFlags::P2P_V2);

        assert_eq!(
            accept_their_version(&their_version, &our_version, BlocksNeeded::Every),
            Ok(())
        );
    }

    #[test]
    fn derived_the_node_presents_itself_as_a_client_that_serves_and_relays_nothing() {
        let our_version = node_version_message(peer_address(), 1_234).unwrap();

        assert_eq!(our_version.protocol_version, NODE_PROTOCOL_VERSION);
        assert_eq!(our_version.services, ServiceFlags::NONE);
        assert_eq!(our_version.relay, RelayField::Present(0));
        assert_eq!(our_version.user_agent.as_bytes(), NODE_USER_AGENT);
        assert_eq!(our_version.start_height, 1_234);
    }

    /// Peers see the node as Bitcoin 2050 in their `getpeerinfo` (`subver`), with the version
    /// `-version` prints.
    #[test]
    fn derived_the_user_agent_names_bitcoin_2050_and_the_crate_version() {
        let expected_user_agent = format!("/Bitcoin2050:{}/", env!("CARGO_PKG_VERSION"));

        assert_eq!(NODE_USER_AGENT, expected_user_agent.as_bytes());
    }

    /// The name in the user agent is the product's name of `-version`, without its space, so a
    /// rename of the product cannot leave the user agent behind.
    #[test]
    fn derived_the_user_agent_name_is_the_product_name_without_its_space() {
        let product_name_without_space = crate::settings::CLIENT_NAME.replace(' ', "");
        let expected_prefix = format!("/{product_name_without_space}:");

        assert!(NODE_USER_AGENT.starts_with(expected_prefix.as_bytes()));
    }

    /// Two versions never share a nonce, or the node would take every peer for itself.
    #[test]
    fn inverse_two_versions_carry_two_different_nonces() {
        let first_version = node_version_message(peer_address(), 0).unwrap();
        let second_version = node_version_message(peer_address(), 0).unwrap();

        assert_ne!(first_version.nonce, second_version.nonce);
    }

    #[test]
    fn neutral_an_ordinary_user_agent_is_shown_as_it_is() {
        for agent in ["/Satoshi:32.1.0/", "/Satoshi:28.0.0(@miner; v2-a_b)/", ""] {
            let user_agent = UserAgent::new(agent.as_bytes().to_vec()).unwrap();

            assert_eq!(shown_user_agent(&user_agent), agent);
        }
    }

    /// A line break, an order to the terminal, bytes that are no text: `getpeerinfo` leaves them
    /// out.
    #[test]
    fn breaking_a_user_agent_brings_no_control_character_to_the_operator() {
        let sent = b"/Sat\noshi:\x1b[2J32.1\xff\xc3\xa9\0\"<>/".to_vec();
        let user_agent = UserAgent::new(sent).unwrap();

        assert_eq!(shown_user_agent(&user_agent), "/Satoshi:2J32.1/");
    }
}
