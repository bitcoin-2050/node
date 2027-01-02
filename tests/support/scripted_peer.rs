//! A peer the test drives step by step, on one connection of the node.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bitcoin2050::compact_relay::BandwidthMode;
use bitcoin2050::handshake::NODE_SERVICES;
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::constants::{MAX_HEADERS_PER_MESSAGE, PROTOCOL_VERSION};
use bitcoin2050_p2p::message::{
    GetHeadersMessage, HeadersMessage, InventoryKind, InventoryList, MessageFrame, NetworkMessage,
    PeerAddress, PingNonce, RelayField, ServiceFlags, UserAgent, VersionMessage,
};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::{Transport, TransportEvent};
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader};

use super::RegtestChain;

/// How long one read waits, so that a step sees its deadline.
const READ_TIMEOUT: Duration = Duration::from_millis(20);
/// The length of the header that a block starts with.
const HEADER_BYTES: usize = 80;
/// How long a step waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);

/// The `ping` that follows the first headers that a peer gives: its `pong` leaves once the node has taken them.
const AFTER_THE_FIRST_HEADERS: PingNonce = PingNonce(0x6d65_6574);

/// What a peer does when it is asked for blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AskedForBlocks {
    GivesThem,
    SaysNothing,
}

/// What a peer does when it is asked for headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AskedForHeaders {
    GivesThem,
    SaysNothing,
}

/// The peers of one node, two unless told: none gives the last block of its chain before the node has asked them all for headers,
/// which it does as soon as it knows a peer, and has taken their answers. At the tip, it then knows what each of them has, however
/// late one of them came, and asks them all for what follows. At the tip before an answer, it would ask that peer once more from
/// the block before, and never from the tip.
#[derive(Debug, Clone)]
pub(crate) struct Meeting {
    peer_count: usize,
    met_count: Arc<AtomicUsize>,
}

impl Default for Meeting {
    fn default() -> Meeting {
        Meeting::among(2)
    }
}

impl Meeting {
    pub(crate) fn among(peer_count: usize) -> Meeting {
        Meeting {
            peer_count,
            met_count: Arc::default(),
        }
    }

    fn is_complete(&self) -> bool {
        self.met_count.load(Ordering::SeqCst) >= self.peer_count
    }

    fn count_one_more(&self) {
        self.met_count.fetch_add(1, Ordering::SeqCst);
    }
}

/// What a `version` says of the height of the chain of its sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToldHeight {
    OfItsChain,
    /// -1: the sender does not say.
    Unknown,
}

/// Which of the two opened the connection, and so speaks first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenedBy {
    TheNode,
    ThePeer,
}

/// A peer the test drives: it answers the handshake, `ping`, `getheaders` and `getdata` from its
/// chain while a step runs, and keeps what the node sent.
pub(crate) struct ScriptedPeer {
    pub(crate) stream: TcpStream,
    pub(crate) transport: Transport,
    pub(crate) blocks: Vec<Vec<u8>>,
    /// The header of each block as it was when its hash was calculated, and this hash.
    hashed: Vec<(Vec<u8>, BlockHash)>,
    /// The `version` of the node.
    pub(crate) their_version: Option<VersionMessage>,
    /// The command of each message received, in order.
    pub(crate) heard: Vec<String>,
    /// The first hash of each `getheaders` received.
    pub(crate) asked_headers_from: Vec<BlockHash>,
    /// The blocks asked by `getdata`, in order.
    pub(crate) asked_blocks: Vec<BlockHash>,
    /// In which form each of them was asked for.
    pub(crate) asked_forms: Vec<InventoryKind>,
    /// How many blocks each `getdata` asked for.
    pub(crate) getdata_sizes: Vec<usize>,
    /// Each `inv` received.
    pub(crate) inventories: Vec<Vec<BlockHash>>,
    /// Each block the node named to it, by a header, a short form or an `inv`.
    pub(crate) told_blocks: Vec<BlockHash>,
    /// The payload of each `block` received.
    pub(crate) received_blocks: Vec<Vec<u8>>,
    /// Each `merkleblock` and each `tx` received.
    pub(crate) given_to_a_light_wallet: Vec<MessageFrame>,
    /// The payload of each `getblocktxn` received.
    pub(crate) asked_transactions: Vec<Vec<u8>>,
    /// The payload of each `cmpctblock` received.
    pub(crate) short_blocks: Vec<Vec<u8>>,
    /// The payload of each `blocktxn` received.
    pub(crate) given_transactions: Vec<Vec<u8>>,
    /// Whether the node asked it to push its new blocks as compact blocks.
    pub(crate) is_announcer: bool,
    /// Whether it tells the node, once it has greeted it, that it gives compact blocks.
    pub(crate) offers_compact_blocks: bool,
    /// A block of its chain it never gives.
    pub(crate) withheld: Option<BlockHash>,
    /// The other peers that the node must know before it reaches the tip.
    meeting: Option<Meeting>,
    /// The last block of its chain, asked for before they all met.
    put_off: Vec<BlockHash>,
    pub(crate) asked_for_blocks: AskedForBlocks,
    pub(crate) asked_for_headers: AskedForHeaders,
    opened_by: OpenedBy,
    /// What its `version` offers.
    pub(crate) services: ServiceFlags,
    /// Whether its `version` asks for transactions.
    pub(crate) relay: RelayField,
    /// Whether its `version` tells the height of its chain.
    pub(crate) told_height: ToldHeight,
    pub(crate) is_closed: bool,
}

pub(crate) fn header_of(block_bytes: &[u8]) -> BlockHeader {
    BlockHeader::decode(&mut ByteReader::new(block_bytes)).unwrap()
}

impl ScriptedPeer {
    /// The peer at the other end of the node's next connection to `listener`, serving `chain`.
    pub(crate) fn accept(listener: &TcpListener, chain: &RegtestChain) -> ScriptedPeer {
        let (stream, _) = listener.accept().unwrap();
        ScriptedPeer::serving(stream, OpenedBy::TheNode, chain)
    }

    /// [`ScriptedPeer::accept`], of a peer that waits for another at `meeting`.
    pub(crate) fn accept_beside(
        listener: &TcpListener,
        chain: &RegtestChain,
        meeting: &Meeting,
    ) -> ScriptedPeer {
        let mut peer = ScriptedPeer::accept(listener, chain);
        peer.meeting = Some(meeting.clone());
        peer
    }

    /// A peer that calls the node listening at `address`, serving `chain`.
    pub(crate) fn call(address: SocketAddr, chain: &RegtestChain) -> ScriptedPeer {
        ScriptedPeer::call_telling(address, chain, ToldHeight::OfItsChain)
    }

    /// The same, which says of the height of its chain what `told_height` is.
    pub(crate) fn call_telling(
        address: SocketAddr,
        chain: &RegtestChain,
        told_height: ToldHeight,
    ) -> ScriptedPeer {
        let stream = TcpStream::connect(address).unwrap();
        let mut caller = ScriptedPeer::serving(stream, OpenedBy::ThePeer, chain);
        caller.told_height = told_height;
        caller.send_version();
        caller
    }

    fn serving(stream: TcpStream, opened_by: OpenedBy, chain: &RegtestChain) -> ScriptedPeer {
        stream.set_read_timeout(Some(READ_TIMEOUT)).unwrap();
        ScriptedPeer {
            stream,
            transport: Transport::new_v1(Network::Regtest),
            blocks: chain.block_bytes(),
            hashed: Vec::new(),
            their_version: None,
            heard: Vec::new(),
            asked_headers_from: Vec::new(),
            asked_blocks: Vec::new(),
            asked_forms: Vec::new(),
            getdata_sizes: Vec::new(),
            inventories: Vec::new(),
            told_blocks: Vec::new(),
            received_blocks: Vec::new(),
            given_to_a_light_wallet: Vec::new(),
            asked_transactions: Vec::new(),
            short_blocks: Vec::new(),
            given_transactions: Vec::new(),
            is_announcer: false,
            offers_compact_blocks: false,
            withheld: None,
            meeting: None,
            put_off: Vec::new(),
            asked_for_blocks: AskedForBlocks::GivesThem,
            asked_for_headers: AskedForHeaders::GivesThem,
            opened_by,
            services: NODE_SERVICES,
            relay: RelayField::Present(0),
            told_height: ToldHeight::OfItsChain,
            is_closed: false,
        }
    }

    /// Waits until the node has said something, and leaves it unanswered: a node that called or was called holds the connection
    /// from then on, and waits for the rest of the introductions.
    pub(crate) fn hear_without_answering(&mut self, within: Duration) {
        let deadline = Instant::now() + within;
        while self.stream.peek(&mut [0]).is_err() {
            assert!(Instant::now() < deadline, "the node said nothing");
        }
    }

    pub(crate) fn hashes(&self) -> Vec<BlockHash> {
        let headers = self.blocks.iter().map(|bytes| header_of(bytes));
        headers.map(|header| header.block_hash()).collect()
    }

    fn send_version(&mut self) {
        let mut version = VersionMessage {
            relay: self.relay,
            ..version_at(self.blocks.len() - 1, self.services)
        };
        if self.told_height == ToldHeight::Unknown {
            version.start_height = -1;
        }
        self.send(&NetworkMessage::Version(version));
    }

    pub(crate) fn send(&mut self, message: &NetworkMessage) {
        self.send_frame(&message.to_frame());
    }

    pub(crate) fn send_frame(&mut self, frame: &MessageFrame) {
        self.transport.queue_message(frame).unwrap();
        let bytes = self.transport.take_bytes_to_send();
        if self.stream.write_all(&bytes).is_err() {
            self.is_closed = true;
        }
    }

    /// The first `sent_bytes` of a `cmpctblock` that announces `header` and says it is `payload_bytes` long: the rest is
    /// kept. The connection speaks v1.
    pub(crate) fn send_start_of_announcement(
        &mut self,
        header: &BlockHeader,
        payload_bytes: u32,
        sent_bytes: usize,
    ) {
        let mut bytes = Network::Regtest.magic().as_bytes().to_vec();
        let command = CommandName::from_text("cmpctblock").unwrap();
        bytes.extend_from_slice(command.as_field());
        bytes.extend_from_slice(&payload_bytes.to_le_bytes());
        // Nobody reads the checksum before the end.
        bytes.extend_from_slice(&[0; 4]);
        bytes.extend_from_slice(&header.encode());
        bytes.resize(sent_bytes, 0x5a);
        self.send_raw(&bytes);
    }

    /// Bytes as they are, in no message.
    pub(crate) fn send_raw(&mut self, bytes: &[u8]) {
        if self.stream.write_all(bytes).is_err() {
            self.is_closed = true;
        }
    }

    /// A message the node does not know, of `size_bytes`: it counts what it receives, and ignores it.
    pub(crate) fn send_bytes_of_no_use(&mut self, size_bytes: usize) {
        self.send_frame(&MessageFrame {
            command: CommandName::from_text("nothing").unwrap(),
            payload: vec![0; size_bytes],
        });
    }

    pub(crate) fn send_headers(&mut self, headers: Vec<BlockHeader>) {
        let message = HeadersMessage::new(headers).unwrap();
        self.send(&NetworkMessage::Headers(message));
    }

    /// Serves the node until `is_done` holds; `false` past `within`.
    pub(crate) fn serve_until(
        &mut self,
        within: Duration,
        is_done: impl Fn(&ScriptedPeer) -> bool,
    ) -> bool {
        let deadline = Instant::now() + within;
        while !is_done(self) {
            if self.is_closed || Instant::now() >= deadline {
                return is_done(self);
            }
            self.serve_once();
        }
        true
    }

    pub(crate) fn serve_once(&mut self) {
        if self.meeting.as_ref().is_some_and(Meeting::is_complete) {
            for block_hash in std::mem::take(&mut self.put_off) {
                self.give_block(block_hash);
            }
        }
        let mut chunk = vec![0; 64 * 1024];
        let read_size = match self.stream.read(&mut chunk) {
            Ok(read_size) => read_size,
            Err(error) if is_timeout(&error) => return,
            Err(_) => 0,
        };
        if read_size == 0 {
            self.is_closed = true;
            return;
        }
        chunk.truncate(read_size);
        for event in self.transport.receive_bytes(&chunk).events {
            if let TransportEvent::Message(frame) = event {
                self.answer(&frame);
            }
        }
    }

    fn answer(&mut self, frame: &MessageFrame) {
        if let (Some(meeting), Ok(NetworkMessage::Pong(AFTER_THE_FIRST_HEADERS))) =
            (&self.meeting, NetworkMessage::decode(frame))
        {
            meeting.count_one_more();
            return;
        }
        self.heard.push(frame.command.as_text().to_owned());
        if matches!(frame.command.as_text(), "merkleblock" | "tx") {
            self.given_to_a_light_wallet.push(frame.clone());
        }
        let Ok(message) = NetworkMessage::decode(frame) else {
            return;
        };
        match message {
            NetworkMessage::Version(theirs) => {
                self.their_version = Some(theirs);
                if self.opened_by == OpenedBy::TheNode {
                    self.send_version();
                }
                self.send(&NetworkMessage::Verack);
                if self.offers_compact_blocks {
                    self.send(&BandwidthMode::Low.send_compact_message());
                }
            }
            NetworkMessage::SendCompact(sent) => self.is_announcer = sent.high_bandwidth_byte == 1,
            NetworkMessage::Unknown(asked) if asked.command.as_text() == "getblocktxn" => {
                self.asked_transactions.push(asked.payload);
            }
            NetworkMessage::Unknown(short) if short.command.as_text() == "cmpctblock" => {
                self.told_blocks
                    .push(header_of(&short.payload).block_hash());
                self.short_blocks.push(short.payload);
            }
            NetworkMessage::Headers(message) => {
                let hashes = message.headers().iter().map(BlockHeader::block_hash);
                self.told_blocks.extend(hashes);
            }
            NetworkMessage::Unknown(given) if given.command.as_text() == "blocktxn" => {
                self.given_transactions.push(given.payload);
            }
            NetworkMessage::Ping(nonce) => self.send(&NetworkMessage::Pong(nonce)),
            NetworkMessage::GetHeaders(request) => self.answer_getheaders(&request),
            NetworkMessage::GetData(request) => self.answer_getdata(&request),
            NetworkMessage::Inventory(inventory) => {
                let entries = inventory.entries().iter();
                let hashes = entries.map(|entry| BlockHash::from_hash(entry.hash));
                let hashes: Vec<BlockHash> = hashes.collect();
                self.told_blocks.extend(&hashes);
                self.inventories.push(hashes);
            }
            NetworkMessage::Block(_) => self.received_blocks.push(frame.payload.clone()),
            _ => {}
        }
    }

    fn answer_getheaders(&mut self, request: &GetHeadersMessage) {
        let is_first_question = self.asked_headers_from.is_empty();
        let newly_met = self.meeting.clone().filter(|_| is_first_question);
        let locator = request.locator.hashes();
        self.asked_headers_from.extend(locator.first());
        if self.asked_for_headers == AskedForHeaders::SaysNothing {
            // No answer of it is to come.
            if let Some(meeting) = newly_met {
                meeting.count_one_more();
            }
            return;
        }
        let hashes = self.hashes();
        let fork = locator
            .iter()
            .find_map(|asked| hashes.iter().position(|hash| hash == asked));
        let after_fork = self.blocks.iter().skip(fork.unwrap_or(0) + 1);
        let one_message = after_fork.take(MAX_HEADERS_PER_MESSAGE);
        let headers = one_message.map(|bytes| header_of(bytes)).collect();
        self.send_headers(headers);
        if newly_met.is_some() {
            self.send(&NetworkMessage::Ping(AFTER_THE_FIRST_HEADERS));
        }
    }

    /// The place of the block `block_hash`. Only the headers that changed are hashed again: a node asks for its blocks one
    /// by one, and hashing a thousand of them each time takes 50 ms without optimisation.
    fn height_of(&mut self, block_hash: BlockHash) -> Option<usize> {
        self.hashed.truncate(self.blocks.len());
        for (height, block) in self.blocks.iter().enumerate() {
            let header = &block[..HEADER_BYTES];
            match self.hashed.get_mut(height) {
                Some((hashed_header, _)) if hashed_header == header => {}
                Some(changed) => *changed = (header.to_vec(), header_of(block).block_hash()),
                None => {
                    let hash = header_of(block).block_hash();
                    self.hashed.push((header.to_vec(), hash));
                }
            }
        }
        self.hashed.iter().position(|(_, hash)| *hash == block_hash)
    }

    fn answer_getdata(&mut self, request: &InventoryList) {
        self.getdata_sizes.push(request.entries().len());
        for entry in request.entries() {
            let block_hash = BlockHash::from_hash(entry.hash);
            self.asked_blocks.push(block_hash);
            self.asked_forms.push(entry.kind);
            let says_nothing = self.asked_for_blocks == AskedForBlocks::SaysNothing;
            if says_nothing || self.withheld == Some(block_hash) {
                continue;
            }
            let is_alone = self
                .meeting
                .as_ref()
                .is_some_and(|meeting| !meeting.is_complete());
            let height = self.height_of(block_hash);
            let is_the_tip = height.is_some_and(|height| height + 1 == self.blocks.len());
            if is_alone && is_the_tip {
                self.put_off.push(block_hash);
                continue;
            }
            self.give_block(block_hash);
        }
    }

    /// Sends the block of its chain that has this hash, if there is one.
    pub(crate) fn give_block(&mut self, block_hash: BlockHash) {
        let Some(height) = self.height_of(block_hash) else {
            return;
        };
        let payload = self.blocks.get(height).unwrap().clone();
        self.send_frame(&MessageFrame {
            command: CommandName::from_text("block").unwrap(),
            payload,
        });
    }

    /// Serves until the node, at the tip of this peer's chain, asks what comes after it.
    ///
    /// A node that was at the tip before it knew this peer never does: two peers of one node come by
    /// [`ScriptedPeer::accept_beside`].
    pub(crate) fn serve_until_followed(&mut self) {
        let tip = *self.hashes().last().unwrap();
        assert!(self.serve_until(WITHIN, |peer| peer.asked_headers_from.contains(&tip)));
    }
}

fn is_timeout(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

fn version_at(height: usize, services: ServiceFlags) -> VersionMessage {
    VersionMessage {
        protocol_version: PROTOCOL_VERSION,
        services,
        timestamp_seconds: 1_766_000_000,
        receiver: PeerAddress::UNSPECIFIED,
        sender: PeerAddress::UNSPECIFIED,
        nonce: 0x5c41_97ed_5c41_97ed,
        user_agent: UserAgent::new(b"/scripted-peer:0.1/".to_vec()).unwrap(),
        start_height: i32::try_from(height).unwrap(),
        relay: RelayField::Present(0),
    }
}
