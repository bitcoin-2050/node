//! The BIP-455 client: a connection of its own to each server the operator names, and `getbspent`
//! requests sent ahead of the validation by a thread of its own, each answer held until its block
//! connects ([`crate::swiftsync::fetcher`], [`crate::swiftsync::fetch_window`]).

use std::collections::VecDeque;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::constants::{MAX_HEADERS_PER_MESSAGE, PROTOCOL_VERSION};
use bitcoin2050_p2p::message::{BlockLocator, GetHeadersMessage, NetworkMessage};
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_swiftsync::{Cutoff, GET_SPENT_COINS_COMMAND, SpentCoinsMessage};
use bitcoin2050_validation::chain::ChainTip;

use crate::chain::ChainName;
use crate::clock::Instant;
use crate::dialer::Dialer;
use crate::handshake::{
    AddressRelayRole, HandshakeOffer, HandshakeSettings, LocalNonces,
    complete_spent_coins_client_handshake,
};
use crate::peer::{LinkStart, PeerLink, PeerMessage, TransportChoice};
use crate::swiftsync::feature::{SpentCoinsAccess, spent_coins_feature_message};
use crate::swiftsync::fetcher::{FetchPlan, ServerFetcher};
use crate::swiftsync::spent_coins::{SpentCoinsFault, cutoff_for};
use crate::tx_relay::TransactionRelayMode;
use crate::user_agent::OwnUserAgent;

/// How long a connection to a server may take, as the node's other connections.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the handshake may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the client waits for one answer, headers or spent coins, before it drops the server:
/// the longest block download timeout before a stall is noticed.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(60);

/// Where the spent coins of each block come from.
pub trait SpentCoinsSource: Send {
    /// The spent coins of the block `block_hash` at `height`, as `cutoff` asks.
    ///
    /// # Errors
    ///
    /// [`SourceError`]: no server could give them.
    fn spent_coins(
        &mut self,
        height: u32,
        block_hash: &BlockHash,
        cutoff: Cutoff,
    ) -> Result<SpentCoinsMessage, SourceError>;

    /// The last answer did not fit its block: the server that gave it is dropped.
    fn drop_server_for(&mut self, fault: &SpentCoinsFault);

    /// The hashes of our own header chain from the genesis block to the base block, synced and
    /// validated by the session: the requests name them, and no server is asked for its headers.
    fn take_chain_hashes(&mut self, hashes: Arc<Vec<BlockHash>>);

    /// The one door the node's connections leave by, for a source that opens some.
    fn take_dialer(&mut self, _dialer: &Dialer) {}
}

/// Why the spent coins of a block could not be had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceError {
    /// Every server was dropped, each for the reason given.
    NoServerLeft {
        /// The servers dropped, with why.
        dropped: Vec<(SocketAddr, String)>,
    },
    /// The validation asked with a cutoff other than the client's own rule: a fault of the node,
    /// never of a server.
    CutoffMismatch {
        /// The height asked for.
        height: u32,
    },
    /// A height above the base block.
    BeyondBase {
        /// The height asked for.
        height: u32,
    },
    /// The node could not name its own request: a fault of the node.
    OwnCommand {
        /// Why.
        reason: String,
    },
}

impl fmt::Display for SourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SourceError::NoServerLeft { dropped } => {
                write!(formatter, "no BIP-455 server left")?;
                for (address, reason) in dropped {
                    write!(formatter, "; {address}: {reason}")?;
                }
                Ok(())
            }
            SourceError::CutoffMismatch { height } => write!(
                formatter,
                "block {height} asked with another cutoff than the client's"
            ),
            SourceError::BeyondBase { height } => {
                write!(formatter, "block {height} is above the base block")
            }
            SourceError::OwnCommand { reason } => {
                write!(formatter, "the getbspent command cannot be named: {reason}")
            }
        }
    }
}

impl std::error::Error for SourceError {}

/// What made the client leave a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerFault {
    /// It could not be reached, or the handshake failed.
    Unreachable(String),
    /// It stayed silent past [`ANSWER_TIMEOUT`].
    Silent,
    /// Its headers do not lead to the base block at its height.
    OtherChain,
    /// Its chain does not hold the block asked for at its height.
    BlockNotOnItsChain { height: u32 },
    /// A `bspent` that does not read.
    Undecodable(String),
    /// A `bspent` for a block not asked for.
    UnrequestedBlock(BlockHash),
    /// An answer that does not fit its block.
    AnswerDoesNotFit(SpentCoinsFault),
}

impl fmt::Display for ServerFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerFault::Unreachable(reason) => write!(formatter, "unreachable: {reason}"),
            ServerFault::Silent => write!(formatter, "silent for {} s", ANSWER_TIMEOUT.as_secs()),
            ServerFault::OtherChain => formatter.write_str("its headers lead elsewhere"),
            ServerFault::BlockNotOnItsChain { height } => {
                write!(formatter, "its chain lacks the block at height {height}")
            }
            ServerFault::Undecodable(reason) => write!(formatter, "bspent refused: {reason}"),
            ServerFault::UnrequestedBlock(block_hash) => {
                write!(formatter, "bspent for block {block_hash}, never asked for")
            }
            ServerFault::AnswerDoesNotFit(fault) => write!(formatter, "{fault}"),
        }
    }
}

/// The client, over the servers the operator named.
#[derive(Debug)]
pub struct PeerSpentCoins {
    chain: ChainName,
    request_command: CommandName,
    base: ChainTip,
    own_records_window: u32,
    untried: VecDeque<SocketAddr>,
    dropped: Vec<(SocketAddr, String)>,
    /// The hashes of our own header chain to the base block, once the session gives them.
    chain_hashes: Option<Arc<Vec<BlockHash>>>,
    server: Option<ServerFetcher>,
    dialer: Dialer,
}

impl PeerSpentCoins {
    /// A client of `servers`, in this order, for the history of `chain` up to `base`, asking only
    /// for coins older than its last `own_records_window` blocks.
    ///
    /// # Errors
    ///
    /// [`SourceError::OwnCommand`] if the request's name cannot be written.
    pub fn new(
        chain: ChainName,
        base: ChainTip,
        own_records_window: u32,
        servers: &[SocketAddr],
    ) -> Result<PeerSpentCoins, SourceError> {
        let request_command = CommandName::from_text(GET_SPENT_COINS_COMMAND).map_err(|error| {
            SourceError::OwnCommand {
                reason: error.to_string(),
            }
        })?;
        Ok(PeerSpentCoins {
            chain,
            request_command,
            base,
            own_records_window,
            untried: servers.iter().copied().collect(),
            dropped: Vec::new(),
            chain_hashes: None,
            server: None,
            dialer: Dialer::direct(),
        })
    }

    /// The server to ask, connected if need be; the next one when a server fails.
    fn connected_server(&mut self) -> Result<&ServerFetcher, SourceError> {
        while self.server.is_none() {
            let Some(address) = self.untried.pop_front() else {
                return Err(SourceError::NoServerLeft {
                    dropped: self.dropped.clone(),
                });
            };
            match self.open(address) {
                Ok(server) => self.server = Some(server),
                Err(fault) => self.note_dropped(address, &fault),
            }
        }
        self.server.as_ref().ok_or(SourceError::NoServerLeft {
            dropped: self.dropped.clone(),
        })
    }

    /// Connects to `address`, shakes hands, takes the chain's hashes (ours, or the server's headers
    /// to the base block), and starts the server's thread.
    fn open(&self, address: SocketAddr) -> Result<ServerFetcher, ServerFault> {
        let unreachable = |reason: String| ServerFault::Unreachable(reason);
        let start = LinkStart {
            network: self.chain.p2p_network(),
            connect_timeout: CONNECT_TIMEOUT,
            choice: TransportChoice::V1Plaintext,
        };
        let mut link = PeerLink::dial(&self.dialer, address, &start)
            .map_err(|error| unreachable(error.to_string()))?;
        shake_hands_as_client(&mut link, address)?;
        let hashes = self.hashes_for(&mut link, address)?;
        let plan = FetchPlan {
            address,
            request_command: self.request_command,
            hashes,
            own_records_window: self.own_records_window,
        };
        ServerFetcher::start(link, plan)
    }

    /// The hashes the requests to the server at `address` name: our own header chain's when the
    /// session gave them, else the server's headers to the base block.
    fn hashes_for(
        &self,
        link: &mut PeerLink,
        address: SocketAddr,
    ) -> Result<Arc<Vec<BlockHash>>, ServerFault> {
        if let Some(ours) = &self.chain_hashes {
            crate::log_info!(
                "[swiftsync] BIP-455 server {address}: asked by the {} hashes of our own header chain to the base block",
                ours.len()
            );
            return Ok(Arc::clone(ours));
        }
        let genesis_hash = self.chain.p2p_network().genesis_block_hash();
        let theirs = read_hashes_to_base(link, genesis_hash, self.base)?;
        crate::log_info!(
            "[swiftsync] BIP-455 server {address}: {} headers to the base block",
            theirs.len()
        );
        Ok(Arc::new(theirs))
    }

    fn note_dropped(&mut self, address: SocketAddr, fault: &ServerFault) {
        crate::log_warning!("[swiftsync] dropping BIP-455 server {address}: {fault}");
        self.dropped.push((address, fault.to_string()));
    }

    /// Leaves the current server for `fault`: its thread closes the connection.
    fn drop_server(&mut self, fault: &ServerFault) {
        let Some(server) = self.server.take() else {
            return;
        };
        let address = server.address();
        drop(server);
        self.note_dropped(address, fault);
    }

    fn try_once(
        &mut self,
        height: u32,
        block_hash: &BlockHash,
    ) -> Result<Result<SpentCoinsMessage, ServerFault>, SourceError> {
        let server = self.connected_server()?;
        Ok(server.answer_for(height, block_hash))
    }
}

impl SpentCoinsSource for PeerSpentCoins {
    fn spent_coins(
        &mut self,
        height: u32,
        block_hash: &BlockHash,
        cutoff: Cutoff,
    ) -> Result<SpentCoinsMessage, SourceError> {
        if height > self.base.height {
            return Err(SourceError::BeyondBase { height });
        }
        if cutoff != cutoff_for(self.own_records_window, height) {
            return Err(SourceError::CutoffMismatch { height });
        }
        loop {
            match self.try_once(height, block_hash)? {
                Ok(answer) => return Ok(answer),
                Err(fault) => self.drop_server(&fault),
            }
        }
    }

    fn drop_server_for(&mut self, fault: &SpentCoinsFault) {
        self.drop_server(&ServerFault::AnswerDoesNotFit(fault.clone()));
    }

    fn take_chain_hashes(&mut self, hashes: Arc<Vec<BlockHash>>) {
        self.chain_hashes = Some(hashes);
    }

    fn take_dialer(&mut self, dialer: &Dialer) {
        self.dialer = *dialer;
    }
}

/// The handshake with the server at `address`: BIP-455's `feature` sent to one of our nodes, no
/// service asked of it, no address asked either (a client that only queries).
fn shake_hands_as_client(link: &mut PeerLink, address: SocketAddr) -> Result<(), ServerFault> {
    let unreachable = |reason: String| ServerFault::Unreachable(reason);
    let feature = spent_coins_feature_message().map_err(|error| unreachable(error.to_string()))?;
    let local_nonces = LocalNonces::new();
    let settings = HandshakeSettings {
        start_height: 0,
        timeout: HANDSHAKE_TIMEOUT,
        offer: HandshakeOffer {
            services: bitcoin2050_p2p::message::ServiceFlags::NONE,
            transaction_relay: TransactionRelayMode::Disabled,
            user_agent: OwnUserAgent::default(),
        },
        address_relay: AddressRelayRole::Abstains,
        local_nonces: &local_nonces,
        peer_services: bitcoin2050_p2p::message::ServiceFlags::NONE,
    };
    let handshake = complete_spent_coins_client_handshake(link, &settings, &feature)
        .map_err(|error| unreachable(error.to_string()))?;
    if handshake.peer_spent_coins == SpentCoinsAccess::NotNegotiated {
        crate::log_info!(
            "[swiftsync] BIP-455 server {address} did not announce blockspentcoinsv1; asked as the operator named it"
        );
    }
    Ok(())
}

/// The hashes of the server's chain from the genesis block to `base`, read by `getheaders`: each
/// header must name the one before it, and the base block must stand at its height.
fn read_hashes_to_base(
    link: &mut PeerLink,
    genesis_hash: BlockHash,
    base: ChainTip,
) -> Result<Vec<BlockHash>, ServerFault> {
    let base_index = usize::try_from(base.height).unwrap_or(usize::MAX);
    let mut hashes = vec![genesis_hash];
    while hashes.len() <= base_index {
        let Some(last_hash) = hashes.last().copied() else {
            return Err(ServerFault::OtherChain);
        };
        let headers = ask_headers_after(link, last_hash, base.block_hash)?;
        if headers.is_empty() {
            return Err(ServerFault::OtherChain);
        }
        let mut previous_hash = last_hash;
        for header in headers {
            if header.previous_block_hash != previous_hash || hashes.len() > base_index {
                return Err(ServerFault::OtherChain);
            }
            previous_hash = header.block_hash();
            hashes.push(previous_hash);
        }
    }
    if hashes.get(base_index) != Some(&base.block_hash) {
        return Err(ServerFault::OtherChain);
    }
    Ok(hashes)
}

/// One `getheaders` from `last_hash`, stopping at `stop_hash`, and its answer.
fn ask_headers_after(
    link: &mut PeerLink,
    last_hash: BlockHash,
    stop_hash: BlockHash,
) -> Result<Vec<bitcoin2050_primitives::BlockHeader>, ServerFault> {
    let locator = BlockLocator::new(vec![last_hash]).map_err(|_| ServerFault::OtherChain)?;
    let request = GetHeadersMessage {
        locator_version: PROTOCOL_VERSION,
        locator,
        stop_hash,
    };
    link.send(&NetworkMessage::GetHeaders(request))
        .map_err(|error| ServerFault::Unreachable(error.to_string()))?;
    let deadline = Instant::now() + ANSWER_TIMEOUT;
    loop {
        let received = link
            .receive_before(deadline)
            .map_err(|error| ServerFault::Unreachable(error.to_string()))?;
        let Some(message) = received else {
            return Err(ServerFault::Silent);
        };
        if let PeerMessage::Decoded(NetworkMessage::Headers(headers)) = message {
            let headers = headers.headers().to_vec();
            if headers.len() > MAX_HEADERS_PER_MESSAGE {
                return Err(ServerFault::OtherChain);
            }
            return Ok(headers);
        }
    }
}
