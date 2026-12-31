//! Fetching the units of a class from a full archive.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use bitcoin2050_consensus::Network;
use bitcoin2050_p2p::message::{
    InventoryEntry, InventoryList, MessageError, NetworkMessage, ServiceFlags,
};
use bitcoin2050_p2p::network::Network as PeerNetwork;
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader};

use crate::archive::ledger::ArchiveLedger;
use crate::archive::sampling::TrustedChain;
use crate::clock::Instant;
use crate::dialer::Destination;
use crate::handshake::{
    AddressRelayRole, HandshakeError, HandshakeOffer, HandshakeSettings, LocalNonces,
    complete_outbound_handshake,
};
use crate::peer::{LinkStart, PeerError, PeerLink, PeerMessage, TransportChoice};
use crate::receipt_check::check_received_copy;
use crate::storage::{NodeStorage, StorageError};
use crate::tx_relay::TransactionRelayMode;
use crate::user_agent::OwnUserAgent;

/// How the blocks are fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchSettings {
    /// The chain's network.
    pub network: PeerNetwork,
    /// The chain whose rules check a block received.
    pub chain: Network,
    /// How long the connection, the handshake, or one batch may take.
    pub timeout: Duration,
    /// Blocks asked at once, then stored and flushed together.
    pub batch_blocks: usize,
    /// Blocks fetched at most in one round.
    pub max_blocks_per_round: usize,
}

/// What a round of fetching did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FetchReport {
    /// Blocks fetched, checked and stored.
    pub fetched: usize,
    /// Blocks still missing after the round.
    pub remaining: usize,
}

/// Why fetching stopped.
#[derive(Debug)]
pub enum FetchError {
    /// The full archive could not be reached.
    Connect(PeerError),
    /// The handshake failed: among others, a node without `NODE_NETWORK`.
    Handshake(HandshakeError),
    /// The request could not be sent.
    Send(PeerError),
    /// A request the node built is refused by its own bounds.
    OwnMessage(MessageError),
    /// The batch did not come in time.
    Timeout {
        /// The blocks of the batch still missing.
        missing: usize,
    },
    /// A block came that is not the one asked for, or is mutated: the source lies.
    Refuted {
        height: u32,
        /// The block asked for.
        block_hash: BlockHash,
    },
    /// The node's chain lacks the header of a height to fetch.
    NoHeader { height: u32 },
    /// The archive's storage refused.
    Storage(StorageError),
}

impl fmt::Display for FetchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::Connect(error) => write!(formatter, "archive fetch, connecting: {error}"),
            FetchError::Handshake(error) => write!(formatter, "archive fetch, handshake: {error}"),
            FetchError::Send(error) => write!(formatter, "archive fetch, sending: {error}"),
            FetchError::OwnMessage(error) => {
                write!(formatter, "archive fetch, our own request: {error}")
            }
            FetchError::Timeout { missing } => {
                write!(
                    formatter,
                    "archive fetch: {missing} blocks of the batch did not come"
                )
            }
            FetchError::Refuted { height, block_hash } => write!(
                formatter,
                "archive fetch: the block received for {block_hash} at height {height} is not it, or is mutated"
            ),
            FetchError::NoHeader { height } => {
                write!(formatter, "archive fetch: no header at height {height}")
            }
            FetchError::Storage(error) => write!(formatter, "archive fetch: {error}"),
        }
    }
}

impl std::error::Error for FetchError {}

/// The heights at or below `last_height` of the units `ledger` keeps whose block neither `storage`
/// nor the node's other storage ([`TrustedChain::holds_block`]) holds.
#[must_use]
pub fn missing_heights(
    storage: &NodeStorage,
    chain: &dyn TrustedChain,
    ledger: &ArchiveLedger,
    last_height: u32,
) -> Vec<u32> {
    let mut missing = Vec::new();
    for height in 0..=last_height {
        if !ledger.keeps_height(height) || chain.holds_block(height) {
            continue;
        }
        let Some(header) = chain.header_at(height) else {
            continue;
        };
        let is_stored = storage
            .index()
            .entry(&header.block_hash())
            .is_some_and(|entry| entry.block_position.is_some());
        if !is_stored {
            missing.push(height);
        }
    }
    missing
}

/// Fetches the blocks at `heights`, in order, from the full archive `source` into
/// `storage`, in batches each stored then flushed, at most `max_blocks_per_round`.
///
/// # Errors
///
/// [`FetchError`]: the first fault; the batches stored before it stay.
pub fn fetch_heights(
    source: Destination<'_>,
    storage: &mut NodeStorage,
    chain: &dyn TrustedChain,
    heights: &[u32],
    settings: &FetchSettings,
) -> Result<FetchReport, FetchError> {
    let mut link = connect_to_archive(source, settings)?;
    let round_count = heights.len().min(settings.max_blocks_per_round);
    let mut report = FetchReport::default();
    for batch in heights
        .get(..round_count)
        .unwrap_or_default()
        .chunks(settings.batch_blocks.max(1))
    {
        fetch_batch(&mut link, storage, chain, batch, settings)?;
        storage.flush().map_err(FetchError::Storage)?;
        report.fetched += batch.len();
    }
    report.remaining = heights.len() - report.fetched;
    // The source going away first changes nothing: the blocks are stored.
    link.close().ok();
    Ok(report)
}

/// A connection to the full archive at `source`, after the handshake: the source must offer
/// `NODE_NETWORK`.
fn connect_to_archive(
    source: Destination<'_>,
    settings: &FetchSettings,
) -> Result<PeerLink, FetchError> {
    let start = LinkStart {
        network: settings.network,
        connect_timeout: settings.timeout,
        choice: TransportChoice::V1Plaintext,
    };
    let mut link =
        PeerLink::dial(source.dialer, source.address, &start).map_err(FetchError::Connect)?;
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
    complete_outbound_handshake(&mut link, &handshake_settings).map_err(FetchError::Handshake)?;
    Ok(link)
}

/// One batch: its headers indexed, its blocks asked, each received block checked and stored.
fn fetch_batch(
    link: &mut PeerLink,
    storage: &mut NodeStorage,
    chain: &dyn TrustedChain,
    batch: &[u32],
    settings: &FetchSettings,
) -> Result<(), FetchError> {
    let mut awaited: BTreeMap<BlockHash, u32> = BTreeMap::new();
    let mut entries = Vec::with_capacity(batch.len());
    for height in batch {
        let header = chain
            .header_at(*height)
            .ok_or(FetchError::NoHeader { height: *height })?;
        storage.add_header(*height, header);
        let block_hash = header.block_hash();
        awaited.insert(block_hash, *height);
        entries.push(InventoryEntry::witness_block(block_hash));
    }
    let request = InventoryList::new(entries).map_err(FetchError::OwnMessage)?;
    link.send(&NetworkMessage::GetData(request))
        .map_err(FetchError::Send)?;
    let deadline = Instant::now() + settings.timeout;
    while !awaited.is_empty() {
        let message = link.receive_before(deadline).map_err(FetchError::Send)?;
        let Some(message) = message else {
            return Err(FetchError::Timeout {
                missing: awaited.len(),
            });
        };
        if let PeerMessage::Block(bytes) = message {
            store_received(storage, &mut awaited, &bytes, settings.chain)?;
        }
    }
    Ok(())
}

/// A block received: one of those awaited, checked, then stored; any other block is ignored.
fn store_received(
    storage: &mut NodeStorage,
    awaited: &mut BTreeMap<BlockHash, u32>,
    bytes: &[u8],
    chain: Network,
) -> Result<(), FetchError> {
    let Ok(header) = BlockHeader::decode(&mut ByteReader::new(bytes)) else {
        return Ok(());
    };
    let block_hash = header.block_hash();
    let Some(height) = awaited.remove(&block_hash) else {
        return Ok(());
    };
    let checked = check_received_copy(bytes, chain, height, block_hash)
        .map_err(|_| FetchError::Refuted { height, block_hash })?;
    let transaction_count = u32::try_from(checked.block().transactions.len()).unwrap_or(u32::MAX);
    storage
        .store_block(&block_hash, bytes, transaction_count)
        .map_err(FetchError::Storage)?;
    Ok(())
}
