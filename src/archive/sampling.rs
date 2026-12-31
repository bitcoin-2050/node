//! Sampling the holders of the archive's classes.

use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use crate::random::NodeRandom;
use bitcoin2050_consensus::Network;
use bitcoin2050_p2p::message::{InventoryEntry, InventoryList, NetworkMessage, ServiceFlags};
use bitcoin2050_p2p::network::Network as PeerNetwork;
use bitcoin2050_partial_archives::ArchiveAnnouncement;
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader};

use crate::clock::Instant;
use crate::dialer::{Destination, Dialer};
use crate::handshake::{
    AddressRelayRole, HandshakeError, HandshakeOffer, HandshakeSettings, LocalNonces,
    complete_sampling_handshake,
};
use crate::peer::{LinkStart, PeerError, PeerLink, PeerMessage, TransportChoice};
use crate::receipt_check::check_received_copy;
use crate::services::chain_view::PublishedChain;
use crate::storage::prune::MIN_BLOCKS_TO_KEEP;
use crate::tx_relay::TransactionRelayMode;
use crate::user_agent::OwnUserAgent;

/// The blocks the node adds to BIP159's window for blocks found while the peer asks: deeper than
/// `MIN_BLOCKS_TO_KEEP` and this, only an archive serves.
const RACE_BUFFER_BLOCKS: u32 = 2;

/// The node's own chain, against which every block received is checked.
pub trait TrustedChain {
    /// The height of the tip, if there is one.
    fn tip_height(&self) -> Option<u32>;
    /// The header of the block at `height` of the chain.
    fn header_at(&self, height: u32) -> Option<BlockHeader>;
    /// The hash of the block at `height` of the chain: what a block received is checked against.
    fn hash_at(&self, height: u32) -> Option<BlockHash> {
        self.header_at(height).map(|header| header.block_hash())
    }
    /// Whether the node holds the block at `height` in its active storage already, so that the
    /// archive need not fetch it.
    fn holds_block(&self, height: u32) -> bool;
}

impl TrustedChain for PublishedChain {
    fn tip_height(&self) -> Option<u32> {
        self.tip().map(|entry| entry.height)
    }

    fn header_at(&self, height: u32) -> Option<BlockHeader> {
        self.active_at(height).map(|entry| entry.header)
    }

    fn holds_block(&self, height: u32) -> bool {
        self.active_at(height)
            .is_some_and(|entry| entry.block_position.is_some())
    }
}

impl TrustedChain for [BlockHeader] {
    fn tip_height(&self) -> Option<u32> {
        let length = u32::try_from(self.len()).ok()?;
        length.checked_sub(1)
    }

    fn header_at(&self, height: u32) -> Option<BlockHeader> {
        let index = usize::try_from(height).ok()?;
        self.get(index).copied()
    }

    /// A list of headers holds no block.
    fn holds_block(&self, _height: u32) -> bool {
        false
    }
}

/// What one block request came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleOutcome {
    /// The block came, is the block asked for, and is not mutated.
    Verified,
    /// A block came that is not the one asked for, or is mutated: the peer lies.
    Refuted,
    /// Nothing came in time: the silence for a block it lacks.
    Silent,
    /// The peer closed the connection: the pruned refusal.
    Disconnected,
}

/// What the requests of one class came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClassSample {
    /// The class, in the peer's announcement.
    pub class: u16,
    /// Blocks asked.
    pub asked: usize,
    /// Of them, verified.
    pub verified: usize,
    /// Of them, refuted.
    pub refuted: usize,
    /// Of them, unanswered.
    pub silent: usize,
    /// Of them, answered by a disconnection.
    pub disconnected: usize,
    /// The first height asked whose block did not pass, if any: what a report names.
    pub first_failed_height: Option<u32>,
}

impl ClassSample {
    /// Counts `outcome`, of the block at `height`.
    pub fn record(&mut self, outcome: SampleOutcome, height: u32) {
        self.asked += 1;
        if outcome != SampleOutcome::Verified && self.first_failed_height.is_none() {
            self.first_failed_height = Some(height);
        }
        let count = match outcome {
            SampleOutcome::Verified => &mut self.verified,
            SampleOutcome::Refuted => &mut self.refuted,
            SampleOutcome::Silent => &mut self.silent,
            SampleOutcome::Disconnected => &mut self.disconnected,
        };
        *count += 1;
    }

    /// Whether the peer holds the class, verified: every block asked came and passed.
    #[must_use]
    pub fn is_verified_held(&self) -> bool {
        self.asked > 0 && self.verified == self.asked
    }
}

/// What sampling one peer found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HolderSample {
    /// The peer.
    pub address: SocketAddr,
    /// What it announced, if it sent the archive's feature.
    pub announcement: Option<ArchiveAnnouncement>,
    /// Each announced class's requests.
    pub classes: Vec<ClassSample>,
}

impl HolderSample {
    /// The announced classes the peer holds, verified; none at all from a peer that sent a block
    /// that is not the one asked for, or a mutated one.
    #[must_use]
    pub fn verified_classes(&self) -> BTreeSet<u16> {
        let has_lied = self.classes.iter().any(|class| class.refuted > 0);
        if has_lied {
            return BTreeSet::new();
        }
        let mut verified = BTreeSet::new();
        for class in &self.classes {
            if class.is_verified_held() {
                verified.insert(class.class);
            }
        }
        verified
    }
}

/// How a peer is sampled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SamplingSettings {
    /// The chain's network.
    pub network: PeerNetwork,
    /// The chain whose rules check a block received.
    pub chain: Network,
    /// How long a connection or the handshake may take.
    pub timeout: Duration,
    /// How long one block asked for may take.
    pub block_timeout: Duration,
    /// Blocks asked in each announced class.
    pub samples_per_class: usize,
}

/// Why a peer could not be sampled.
#[derive(Debug)]
pub enum SamplingError {
    /// The connection could not be opened.
    Connect(PeerError),
    /// The handshake failed.
    Handshake(HandshakeError),
}

impl fmt::Display for SamplingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SamplingError::Connect(error) => {
                write!(formatter, "archive sampling, connecting: {error}")
            }
            SamplingError::Handshake(error) => {
                write!(formatter, "archive sampling, handshake: {error}")
            }
        }
    }
}

impl std::error::Error for SamplingError {}

/// The blocks a peer may leave unanswered before its sampling ends. A peer may announce thousands of
/// classes and give nothing: waiting for each would take days.
const MOST_SILENT_BLOCKS: usize = 8;

/// Samples the peer at `address`, announcing `our_feature`: its announcement, then
/// `samples_per_class` blocks drawn in each class it announces, below BIP159's window of `chain`'s
/// tip. After eight blocks without an answer, the classes left are not asked: they are not
/// verified.
///
/// # Errors
///
/// [`SamplingError`]: the peer could not be reached or refused the handshake.
pub fn sample_holder(
    address: SocketAddr,
    our_feature: &NetworkMessage,
    chain: &dyn TrustedChain,
    settings: &SamplingSettings,
    random: &mut NodeRandom,
) -> Result<HolderSample, SamplingError> {
    let dialer = Dialer::direct();
    let holder = Destination {
        dialer: &dialer,
        address,
    };
    sample_holder_through(holder, our_feature, chain, settings, random)
}

/// [`sample_holder`], each connection opened by its dialer.
pub(crate) fn sample_holder_through(
    holder: Destination<'_>,
    our_feature: &NetworkMessage,
    chain: &dyn TrustedChain,
    settings: &SamplingSettings,
    random: &mut NodeRandom,
) -> Result<HolderSample, SamplingError> {
    let address = holder.address;
    let (mut link, announcement) = open_sampling_link(holder, our_feature, settings)?;
    let mut sample = HolderSample {
        address,
        announcement: announcement.clone(),
        classes: Vec::new(),
    };
    let Some(announcement) = announcement else {
        return Ok(sample);
    };
    let tip_height = chain.tip_height().unwrap_or(0);
    let mut silent_blocks = 0;
    for class in &announcement.served_classes {
        if silent_blocks >= MOST_SILENT_BLOCKS {
            break;
        }
        let heights = heights_of_class(
            &announcement,
            *class,
            tip_height,
            settings.samples_per_class,
            random,
        );
        let mut class_sample = ClassSample {
            class: *class,
            ..ClassSample::default()
        };
        for height in heights {
            let outcome = ask_block(&mut link, chain, height, settings);
            class_sample.record(outcome, height);
            match outcome {
                SampleOutcome::Verified | SampleOutcome::Refuted => {}
                SampleOutcome::Disconnected => {
                    (link, _) = open_sampling_link(holder, our_feature, settings)?;
                }
                SampleOutcome::Silent => {
                    silent_blocks += 1;
                    if silent_blocks >= MOST_SILENT_BLOCKS {
                        break;
                    }
                    // Its answer may still come: here, it would be taken for the next one, and for a
                    // lie.
                    link.close().ok();
                    (link, _) = open_sampling_link(holder, our_feature, settings)?;
                }
            }
        }
        sample.classes.push(class_sample);
    }
    // A peer that went away first changes nothing: the sample is taken.
    link.close().ok();
    Ok(sample)
}

/// A sampling connection to `holder`, after a handshake announcing `our_feature`, and the archive
/// the peer announced, if any.
///
/// # Errors
///
/// [`SamplingError`].
pub fn open_sampling_link(
    holder: Destination<'_>,
    our_feature: &NetworkMessage,
    settings: &SamplingSettings,
) -> Result<(PeerLink, Option<ArchiveAnnouncement>), SamplingError> {
    let start = LinkStart {
        network: settings.network,
        connect_timeout: settings.timeout,
        choice: TransportChoice::V1Plaintext,
    };
    let mut link =
        PeerLink::dial(holder.dialer, holder.address, &start).map_err(SamplingError::Connect)?;
    let local_nonces = LocalNonces::new();
    let handshake_settings = HandshakeSettings {
        start_height: 0,
        timeout: settings.timeout,
        offer: HandshakeOffer {
            services: ServiceFlags::NONE,
            transaction_relay: TransactionRelayMode::Disabled,
            user_agent: OwnUserAgent::default(),
        },
        address_relay: AddressRelayRole::Abstains,
        local_nonces: &local_nonces,
        peer_services: ServiceFlags::NONE,
    };
    let handshake = complete_sampling_handshake(&mut link, &handshake_settings, our_feature)
        .map_err(SamplingError::Handshake)?;
    Ok((link, handshake.peer_archive))
}

/// `count` heights drawn at random below BIP159's window of `tip_height`, whose unit belongs to
/// `class` of `announcement`; none when there is no such height.
#[must_use]
pub fn heights_of_class(
    announcement: &ArchiveAnnouncement,
    class: u16,
    tip_height: u32,
    count: usize,
    random: &mut NodeRandom,
) -> Vec<u32> {
    let mut candidates = Vec::new();
    for height in 0..deepest_limited_height(tip_height) {
        if announcement.class_of_height(height) == class {
            candidates.push(height);
        }
    }
    let mut drawn = Vec::with_capacity(count);
    while drawn.len() < count && !candidates.is_empty() {
        let index = random.index_below(candidates.len());
        if let Some(height) = candidates.get(index) {
            drawn.push(*height);
        }
    }
    drawn
}

/// A height at random below BIP159's window of `tip_height`, whose unit belongs to no class
/// `announcement` serves: what a partial archive must refuse.
#[must_use]
pub fn height_outside_classes(
    announcement: &ArchiveAnnouncement,
    tip_height: u32,
    random: &mut NodeRandom,
) -> Option<u32> {
    let mut candidates = Vec::new();
    for height in 0..deepest_limited_height(tip_height) {
        let class = announcement.class_of_height(height);
        if !announcement.served_classes.contains(&class) {
            candidates.push(height);
        }
    }
    let index = random.index_below(candidates.len());
    candidates.get(index).copied()
}

/// The first height a pruned node still serves below a tip at `tip_height`.
#[must_use]
pub fn deepest_limited_height(tip_height: u32) -> u32 {
    let window_blocks = MIN_BLOCKS_TO_KEEP.saturating_add(RACE_BUFFER_BLOCKS);
    tip_height.saturating_sub(window_blocks)
}

/// Asks the peer of `link` for the block of `chain` at `height`, and judges what comes.
pub fn ask_block(
    link: &mut PeerLink,
    chain: &dyn TrustedChain,
    height: u32,
    settings: &SamplingSettings,
) -> SampleOutcome {
    let Some(block_hash) = chain.hash_at(height) else {
        return SampleOutcome::Silent;
    };
    let Ok(request) = InventoryList::new(vec![InventoryEntry::witness_block(block_hash)]) else {
        return SampleOutcome::Silent;
    };
    if link.send(&NetworkMessage::GetData(request)).is_err() {
        return SampleOutcome::Disconnected;
    }
    let deadline = Instant::now() + settings.block_timeout;
    loop {
        match link.receive_before(deadline) {
            Err(_) => return SampleOutcome::Disconnected,
            Ok(None) => return SampleOutcome::Silent,
            Ok(Some(PeerMessage::Block(bytes))) => {
                return judge_block(&bytes, settings.chain, height, block_hash);
            }
            Ok(Some(_)) => {}
        }
    }
}

/// A block received for `block_hash` at `height`: its header must be that block's, and the block
/// not mutated.
#[must_use]
pub fn judge_block(
    bytes: &[u8],
    chain: Network,
    height: u32,
    block_hash: BlockHash,
) -> SampleOutcome {
    let Ok(header) = BlockHeader::decode(&mut ByteReader::new(bytes)) else {
        return SampleOutcome::Refuted;
    };
    if header.block_hash() != block_hash {
        return SampleOutcome::Refuted;
    }
    match check_received_copy(bytes, chain, height, block_hash) {
        Ok(_) => SampleOutcome::Verified,
        Err(_) => SampleOutcome::Refuted,
    }
}
