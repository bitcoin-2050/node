//! What the node's tests sync from.

#![allow(
    dead_code,
    reason = "each test file includes this module and uses part of it"
)]
pub(crate) mod local_ports;
pub(crate) mod recent_chain;
pub(crate) mod rpc_client;
pub(crate) mod running_node;
pub(crate) mod scripted_peer;
pub(crate) mod scripted_router;
#[path = "../../src/test_folders.rs"]
pub(crate) mod test_folders;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin::block::{Header, Version};
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::hashes::Hash;
use bitcoin::script::Builder;
use bitcoin::{
    Amount, Block, CompactTarget, Network as BitcoinNetwork, OutPoint, ScriptBuf, Sequence,
    Transaction, TxIn, TxOut, Witness, absolute, opcodes, transaction,
};
use bitcoin2050::chain::ChainName;
use bitcoin2050::follow::StopRequest;
use bitcoin2050::sync::{PeerSource, SyncOptions, SyncRequest, SyncTarget};
use bitcoin2050_p2p::constants::PROTOCOL_VERSION;
use bitcoin2050_p2p::message::{
    BlockLocator, GetHeadersMessage, HeadersMessage, InventoryEntry, InventoryKind, InventoryList,
    MessageFrame, MessageKind, NetworkMessage, PeerAddress, PingNonce, RelayField, ServiceFlags,
    UserAgent, VersionMessage,
};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::{Transport, TransportEvent};
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader, Hash256};
use bitcoin2050_swiftsync::{BlockUndo, GetSpentCoins, SpentCoinsMessage};
use bitcoin2050_utxo_store::Coin;
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::chain::{BatchLimits, ChainTip};
use local_ports::unused_local_port;

/// Regtest's easiest target.
const REGTEST_BITS: u32 = 0x207f_ffff;
/// Regtest's subsidy before its first halving at 150.
pub(crate) const SUBSIDY_SATS: u64 = 5_000_000_000;
/// The blocks between two halvings of regtest's subsidy.
const HALVING_INTERVAL_BLOCKS: u32 = 150;
/// Seconds between two blocks of the generated chains.
const BLOCK_SPACING_SECONDS: u32 = 600;
/// BIP9's top bits.
const BLOCK_VERSION: i32 = 0x2000_0000;
/// Blocks before a coinbase may be spent.
pub(crate) const COINBASE_MATURITY_BLOCKS: u32 = 100;
/// The fee each generated spend pays.
pub(crate) const FEE_SATS: u64 = 10_000;
/// The most headers one `headers` message carries.
const MAX_HEADERS_PER_MESSAGE: usize = 2_000;
/// The user agent of the test peer.
const TEST_PEER_USER_AGENT: &[u8] = b"/test-peer:0.1/";
/// Bytes the test peer reads at once.
const READ_CHUNK_BYTES: usize = 64 * 1024;

/// What a coinbase of the chain claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoinbaseClaim {
    /// The subsidy, no more.
    Subsidy,
    /// The subsidy plus one satoshi: `bad-cb-amount` when no fee covers it.
    OneSatoshiTooMany,
}

/// A regtest chain, genesis first, whose coinbases pay `OP_TRUE`: a script the `script` crate does
/// not cover, which the test judge decides, so that spends need no signature.
#[derive(Clone)]
pub(crate) struct RegtestChain {
    pub(crate) blocks: Vec<Block>,
}

impl RegtestChain {
    /// The first `block_count` blocks of this chain, genesis included: the chain of a peer that
    /// lags behind.
    pub(crate) fn first_blocks(&self, block_count: usize) -> RegtestChain {
        RegtestChain {
            blocks: self.blocks[..block_count].to_vec(),
        }
    }

    /// The regtest genesis block alone.
    pub(crate) fn new() -> RegtestChain {
        RegtestChain {
            blocks: vec![genesis_block(BitcoinNetwork::Regtest)],
        }
    }

    /// A chain whose first coinbase is mature, then a block splitting it in two, then a block
    /// spending one half: `COINBASE_MATURITY_BLOCKS + 3` blocks after the genesis.
    pub(crate) fn with_spends() -> RegtestChain {
        let mut chain = RegtestChain::new();
        chain.mine_empty_blocks(COINBASE_MATURITY_BLOCKS + 1);
        let half_sats = (SUBSIDY_SATS - FEE_SATS) / 2;
        let split = spend(
            &[chain.coinbase_outpoint(1)],
            vec![anyone_can_spend(half_sats), anyone_can_spend(half_sats)],
        );
        let split_txid = split.compute_txid();
        chain.mine(vec![split], CoinbaseClaim::Subsidy);
        let second_spend = spend(
            &[OutPoint {
                txid: split_txid,
                vout: 1,
            }],
            vec![anyone_can_spend(half_sats - FEE_SATS)],
        );
        chain.mine(vec![second_spend], CoinbaseClaim::Subsidy);
        chain
    }

    /// How high the chain is.
    pub(crate) fn tip_height(&self) -> u32 {
        u32::try_from(self.blocks.len() - 1).unwrap()
    }

    /// The tip as the node names it.
    pub(crate) fn tip(&self) -> ChainTip {
        self.tip_at(self.tip_height())
    }

    /// The block at `height` as the node names it.
    pub(crate) fn tip_at(&self, height: u32) -> ChainTip {
        let block = &self.blocks[usize::try_from(height).unwrap()];
        ChainTip {
            height,
            block_hash: our_block_hash(block.block_hash()),
        }
    }

    /// The coinbase output of the block at `height`.
    pub(crate) fn coinbase_outpoint(&self, height: u32) -> OutPoint {
        let block = &self.blocks[usize::try_from(height).unwrap()];
        OutPoint {
            txid: block.txdata[0].compute_txid(),
            vout: 0,
        }
    }

    /// Mines `count` blocks of a coinbase alone.
    pub(crate) fn mine_empty_blocks(&mut self, count: u32) {
        for _ in 0..count {
            self.mine(Vec::new(), CoinbaseClaim::Subsidy);
        }
    }

    /// Mines a block of a coinbase then `transactions` on the tip.
    pub(crate) fn mine(&mut self, transactions: Vec<Transaction>, claim: CoinbaseClaim) {
        let height = self.tip_height() + 1;
        let previous = &self.blocks[self.blocks.len() - 1];
        // Nothing any more past the last halving.
        let halvings = height / HALVING_INTERVAL_BLOCKS;
        let subsidy_sats = SUBSIDY_SATS.checked_shr(halvings).unwrap_or(0);
        let reward_sats = match claim {
            CoinbaseClaim::Subsidy => subsidy_sats,
            CoinbaseClaim::OneSatoshiTooMany => subsidy_sats + 1,
        };
        let mut txdata = vec![coinbase(height, reward_sats)];
        txdata.extend(transactions);
        let time = previous.header.time + BLOCK_SPACING_SECONDS;
        let block = build_block(previous.block_hash(), time, txdata);
        self.blocks.push(block);
    }

    /// Mines an empty block on the tip whose coinbase pushes `claimed_height` instead of its own
    /// height: a block BIP34 refuses (`bad-cb-height`).
    pub(crate) fn mine_claiming_height(&mut self, claimed_height: u32) {
        let previous = &self.blocks[self.blocks.len() - 1];
        let time = previous.header.time + BLOCK_SPACING_SECONDS;
        let txdata = vec![coinbase(claimed_height, SUBSIDY_SATS)];
        let block = build_block(previous.block_hash(), time, txdata);
        self.blocks.push(block);
    }

    /// Mines an empty block on the tip, stamped `time` instead of ten minutes after its parent: a
    /// header the time rules may refuse.
    pub(crate) fn mine_at_time(&mut self, time: u32) {
        let height = self.tip_height() + 1;
        let previous_hash = self.blocks[self.blocks.len() - 1].block_hash();
        let txdata = vec![coinbase(height, SUBSIDY_SATS)];
        let block = build_block(previous_hash, time, txdata);
        self.blocks.push(block);
    }

    /// Every block, serialized as a peer sends it.
    pub(crate) fn block_bytes(&self) -> Vec<Vec<u8>> {
        self.blocks
            .iter()
            .map(bitcoin::consensus::serialize)
            .collect()
    }
}

/// An output of `amount_sats` that anyone can spend: `OP_TRUE`.
pub(crate) fn anyone_can_spend(amount_sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(amount_sats),
        script_pubkey: Builder::new().push_opcode(opcodes::OP_TRUE).into_script(),
    }
}

/// A transaction spending `spent` (outputs paying `OP_TRUE`) to `outputs`.
pub(crate) fn spend(spent: &[OutPoint], outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: spent
            .iter()
            .map(|outpoint| TxIn {
                previous_output: *outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs,
    }
}

/// A coinbase at `height` claiming `reward_sats`, with BIP34's height and an `OP_0`.
fn coinbase(height: u32, reward_sats: u64) -> Transaction {
    let script_sig = Builder::new()
        .push_int(i64::from(height))
        .push_opcode(opcodes::OP_0)
        .into_script();
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig,
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![anyone_can_spend(reward_sats)],
    }
}

/// A block of `txdata` on `previous_hash`, with its Merkle root and a nonce that meets regtest's
/// target. No transaction has a witness, so no commitment is needed (BIP141).
fn build_block(previous_hash: bitcoin::BlockHash, time: u32, txdata: Vec<Transaction>) -> Block {
    let mut block = Block {
        header: Header {
            version: Version::from_consensus(BLOCK_VERSION),
            prev_blockhash: previous_hash,
            merkle_root: bitcoin::TxMerkleNode::all_zeros(),
            time,
            bits: CompactTarget::from_consensus(REGTEST_BITS),
            nonce: 0,
        },
        txdata,
    };
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    while !block.header.target().is_met_by(block.block_hash()) {
        block.header.nonce += 1;
    }
    block
}

/// A block hash of the test library as the `primitives` crate's.
pub(crate) fn our_block_hash(block_hash: bitcoin::BlockHash) -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes(block_hash.to_byte_array()))
}

/// A coin as the tests compare them: outpoint, then height, coinbase flag, amount, script.
pub(crate) type CoinEntry = (([u8; 32], u32), (u32, bool, u64, Vec<u8>));

/// The coins the node keeps after `blocks` (genesis first): every output but the genesis
/// coinbase's, less the spent ones, in outpoint order.
pub(crate) fn expected_coins(blocks: &[Block]) -> Vec<CoinEntry> {
    let mut coins = BTreeMap::new();
    for (height, block) in blocks.iter().enumerate().skip(1) {
        for (position, transaction) in block.txdata.iter().enumerate() {
            let is_coinbase = position == 0;
            for input in transaction.input.iter().filter(|_| !is_coinbase) {
                let spent = (
                    input.previous_output.txid.to_byte_array(),
                    input.previous_output.vout,
                );
                coins.remove(&spent).unwrap();
            }
            let txid = transaction.compute_txid().to_byte_array();
            for (vout, output) in transaction.output.iter().enumerate() {
                coins.insert(
                    (txid, u32::try_from(vout).unwrap()),
                    (
                        u32::try_from(height).unwrap(),
                        is_coinbase,
                        output.value.to_sat(),
                        output.script_pubkey.to_bytes(),
                    ),
                );
            }
        }
    }
    coins.into_iter().collect()
}

/// The coins the block at `height` of `blocks` spends, one list per transaction but the coinbase,
/// replayed from the genesis block with the `bitcoin` crate.
pub(crate) fn spent_coins_of_block(blocks: &[Vec<u8>], height: usize) -> BlockUndo {
    let mut coins: BTreeMap<([u8; 32], u32), Coin> = BTreeMap::new();
    let mut spent_by_target = BlockUndo::default();
    for (block_height, bytes) in blocks.iter().enumerate().take(height + 1).skip(1) {
        let block: Block = bitcoin::consensus::deserialize(bytes).unwrap();
        for (position, transaction) in block.txdata.iter().enumerate() {
            let is_coinbase = position == 0;
            let mut spent = Vec::new();
            for input in transaction.input.iter().filter(|_| !is_coinbase) {
                let outpoint = (
                    input.previous_output.txid.to_byte_array(),
                    input.previous_output.vout,
                );
                spent.push(coins.remove(&outpoint).unwrap());
            }
            if block_height == height && !is_coinbase {
                spent_by_target.transactions.push(spent);
            }
            let txid = transaction.compute_txid().to_byte_array();
            for (vout, output) in transaction.output.iter().enumerate() {
                let coin = Coin {
                    height: u32::try_from(block_height).unwrap(),
                    is_coinbase,
                    amount_sats: output.value.to_sat(),
                    script_pubkey: output.script_pubkey.to_bytes().into(),
                };
                coins.insert((txid, u32::try_from(vout).unwrap()), coin);
            }
        }
    }
    spent_by_target
}

/// A peer serving `chain` on the loopback interface for up to `connection_count` connections, one
/// after the other.
pub(crate) fn serve_connections(
    chain: &RegtestChain,
    behaviour: PeerBehaviour,
    connection_count: usize,
) -> (SocketAddr, ServedPeers) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let blocks = chain.block_bytes();
    let is_closing = std::sync::Arc::new(AtomicBool::new(false));
    let closing_seen = std::sync::Arc::clone(&is_closing);
    let handle = thread::spawn(move || {
        let mut records = Vec::new();
        for _ in 0..connection_count {
            let (stream, _) = listener.accept().unwrap();
            if closing_seen.load(Ordering::SeqCst) {
                break;
            }
            records.push(TestPeer::new(stream, blocks.clone(), behaviour).run());
        }
        records
    });
    let peers = ServedPeers {
        address,
        is_closing,
        handle,
    };
    (address, peers)
}

/// Ends the wait of the peer of `thread` for one more connection at `address`. A peer that has ended gave its port back: another
/// test may have it by now, whose peer would take this connection for that of its node.
fn wake_if_waiting<Record>(thread: &JoinHandle<Record>, address: SocketAddr) {
    if thread.is_finished() {
        return;
    }
    if let Ok(waking_connection) = TcpStream::connect(address) {
        drop(waking_connection);
    }
}

/// The thread of a peer serving several connections.
pub(crate) struct ServedPeers {
    address: SocketAddr,
    is_closing: std::sync::Arc<AtomicBool>,
    handle: JoinHandle<Vec<PeerRecord>>,
}

impl ServedPeers {
    /// The record of each connection served, once the node is done: a wait for one more connection
    /// is ended, never served.
    pub(crate) fn join(self) -> Vec<PeerRecord> {
        self.is_closing.store(true, Ordering::SeqCst);
        wake_if_waiting(&self.handle, self.address);
        self.handle.join().unwrap()
    }
}

/// The coins the engine of a state on disk holds, once the state is written, in outpoint order, as
/// [`expected_coins`] gives them.
pub(crate) fn coins_on_disk(state: &bitcoin2050::paged_state::PagedUtxoState) -> Vec<CoinEntry> {
    let mut coins = Vec::new();
    state
        .engine()
        .for_each_coin_in_key_order(|outpoint, coin| {
            coins.push((
                (outpoint.txid, outpoint.output_index),
                (
                    coin.height,
                    coin.is_coinbase,
                    coin.amount_sats,
                    coin.script_pubkey.to_vec(),
                ),
            ));
            Ok(())
        })
        .unwrap();
    coins.sort();
    coins
}

/// The coins of a synced set, in outpoint order, as [`expected_coins`] gives them.
pub(crate) fn synced_coins(synced: &bitcoin2050::sync::SyncedChain) -> Vec<CoinEntry> {
    coins_of_set(&synced.set)
}

/// The coins of `set`, in outpoint order, as [`expected_coins`] gives them.
pub(crate) fn coins_of_set(
    set: &bitcoin2050_validation::prepared_set::PreparedSet,
) -> Vec<CoinEntry> {
    let mut coins = Vec::new();
    for (outpoint, coin) in set.coins() {
        coins.push((
            (outpoint.txid, outpoint.output_index),
            (
                coin.height,
                coin.is_coinbase,
                coin.amount_sats,
                coin.script_pubkey.to_vec(),
            ),
        ));
    }
    coins.sort();
    coins
}

/// Options for the tests: `thread_count` threads, small batches so that a short chain spans several
/// of them, and the node's default timeouts, which a loaded machine must not break.
pub(crate) fn test_options(thread_count: usize) -> SyncOptions {
    let limits = BatchLimits {
        target_bytes: 4_096,
        max_blocks: 16,
    };
    SyncOptions::with_threads(NonZeroUsize::new(thread_count).unwrap(), limits)
}

/// A sync request up to `tip`, from the test peers at `peer_addresses`, in that order.
pub(crate) fn regtest_request_from_peers(
    peer_addresses: Vec<SocketAddr>,
    tip: ChainTip,
) -> SyncRequest {
    SyncRequest {
        chain: ChainName::Regtest,
        peers: PeerSource::Operator(peer_addresses.into_iter().map(Into::into).collect()),
        target: SyncTarget::Tip(tip),
    }
}

/// A sync request for `chain` up to `tip`, from the test peer at `peer_address`.
pub(crate) fn regtest_request(peer_address: SocketAddr, tip: ChainTip) -> SyncRequest {
    SyncRequest {
        chain: ChainName::Regtest,
        peers: PeerSource::Operator(vec![peer_address.into()]),
        target: SyncTarget::Tip(tip),
    }
}

/// Something that one peer does, told to another that waits for it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Moment(&'static AtomicBool);

impl PartialEq for Moment {
    fn eq(&self, other: &Moment) -> bool {
        std::ptr::eq(self.0, other.0)
    }
}

impl Eq for Moment {}

impl Moment {
    pub(crate) fn to_come() -> Moment {
        Moment(Box::leak(Box::new(AtomicBool::new(false))))
    }

    pub(crate) fn tell(self) {
        self.0.store(true, Ordering::SeqCst);
    }

    fn wait(self) {
        let started = std::time::Instant::now();
        while !self.0.load(Ordering::SeqCst) {
            assert!(
                started.elapsed() < MOMENT_PATIENCE,
                "the moment awaited never came"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }
}

/// How long a peer waits for another: far more than a loaded machine needs.
const MOMENT_PATIENCE: Duration = Duration::from_secs(120);

/// The order in which two peers that race for the headers answer, whatever the speed of the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RaceInOrder {
    /// The peer ahead was asked for the end of its chain.
    end_asked: Moment,
    /// The peer behind was asked for what follows a block it does not have, and answered.
    peer_behind_answered: Moment,
}

impl RaceInOrder {
    pub(crate) fn to_come() -> RaceInOrder {
        RaceInOrder {
            end_asked: Moment::to_come(),
            peer_behind_answered: Moment::to_come(),
        }
    }
}

/// What a peer is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AskedFor {
    Headers,
    Blocks,
}

/// Two peers that the node is connected to one after the other, whatever the speed of the machine: the second introduces itself once
/// the first was asked for something, and the first gives it once the second is connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConnectedInOrder {
    first_is_asked_for: AskedFor,
    first_is_asked: Moment,
    second_is_connected: Moment,
}

impl ConnectedInOrder {
    pub(crate) fn once_the_first_is_asked_for(asked_for: AskedFor) -> ConnectedInOrder {
        ConnectedInOrder {
            first_is_asked_for: asked_for,
            first_is_asked: Moment::to_come(),
            second_is_connected: Moment::to_come(),
        }
    }
}

/// How the test peer behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PeerBehaviour {
    /// The first of two peers, and what it does ([`PeerBehaviour::first_of`]).
    FirstOf(ConnectedInOrder, &'static PeerBehaviour),
    /// The second of them, and what it does ([`PeerBehaviour::second_of`]).
    SecondOf(ConnectedInOrder, &'static PeerBehaviour),
    /// Closes the connection when asked for the headers after this height, and tells it.
    LeavesWhenAskedAfter(u32, Moment),
    /// Answers no `getheaders` before the other peer left, then each of them.
    GivesHeadersOnceAnotherLeft(Moment),
    /// Gives its headers at once, but the last ones after the answer of [`PeerBehaviour::BehindInTheRace`].
    AheadInTheRace(RaceInOrder),
    /// Connects after the others, as [`PeerBehaviour::LateHandshake`]. Answers no `getheaders` before
    /// [`PeerBehaviour::AheadInTheRace`] is asked for its last headers, then each of them.
    BehindInTheRace(RaceInOrder),
    /// As [`PeerBehaviour::Honest`], and tells when it has given its headers.
    TellsOnceItGaveItsHeaders(Moment),
    /// Answers our `version` once another peer has told its moment: it connects after it, whatever the speed of the machine.
    ConnectsOnce(Moment),
    /// Every block asked for, in order.
    Honest,
    /// The same, and a `pong` for each `ping`, after all it was asked before.
    AnswersPings,
    /// Answers `notfound` for the block at this height.
    NotFoundAt(u32),
    /// Every block asked for, those of each `getdata` in another order than it asked.
    GivesBlocks(BlockOrder),
    /// Sends the next block in place of the one at this height.
    WrongBlockAt(u32),
    /// Appends bytes after every block, inside the `block` message.
    TrailingBytes,
    /// Sends a `ping` and an unknown message before every block.
    Chatty,
    /// Announces these services in its `version`.
    Services(ServiceFlags),
    /// Speaks this network: sends its `version` at once, then reads until we close.
    OtherNetwork(Network),
    /// Never answers `getdata`.
    SilentOnBlocks,
    /// Sends each block a piece of `bytes_per_piece` at a time, `pause` between two: a slow line.
    SlowLine {
        bytes_per_piece: usize,
        pause: Duration,
    },
    /// Never answers `getheaders`: a header sync that waits on its peer.
    SilentOnHeaders,
    /// Sends this many headers, then answers no `getheaders` any more.
    StopsAfterHeaders(usize),
    /// Answers each `getheaders` after this delay: a slow header peer.
    SlowOnHeaders(Duration),
    /// Closes this long after its handshake, whatever it was asked.
    LeavesAfter(Duration),
    /// Far away until its first block: what comes waits this long on its way, and what came together is
    /// answered together.
    FarAway(Duration),
    /// Answers its first `getheaders` after this delay, and the others at once.
    SlowOnFirstHeaders(Duration),
    /// Answers its first `getheaders` at once, and each of the others after this delay.
    SlowAfterFirstHeaders(Duration),
    /// Answers its first `getheaders` after this delay, then closes the connection.
    ClosesAfterSlowHeaders(Duration),
    /// Answers our `version` after [`LATE_HANDSHAKE_DELAY`], so that it connects after the others;
    /// then, when `announces_tip`, announces its tip block by an `inv`.
    LateHandshake {
        /// Whether it announces its tip once connected.
        announces_tip: bool,
    },
    /// Sends the blocks below this height, and none from it on: a peer that stalls.
    StopsAt(u32),
    /// Closes the connection once it sent this many blocks.
    ClosesAfterBlocks(usize),
    /// Answers the first `getdata` with bytes of another network's magic: garbage.
    GarbageOnBlocks,
    /// Answers the first `getdata` with a message header announcing a payload of one byte more than
    /// any block.
    OversizedMessageOnBlocks,
    /// Sends block 1, never asked for, before its answer to the first `getheaders`.
    UnrequestedBlockBeforeHeaders,
    /// Sends the last block of its chain after each block asked for.
    AddsItsLastBlock,
    /// Sends block 1 without end in place of the first answer of this kind, and nothing else.
    FloodsWithOneBlock(InPlaceOf),
    /// Serves the header at this height with a difficulty it does not meet.
    HeaderWithoutWorkAt(u32),
    /// Its headers end at this height; asked from there, it gives the next one with a difficulty it
    /// does not meet.
    EndsItsHeadersThenLies(u32),
    /// Serves the block at this height with its coinbase altered: the header's Merkle root no
    /// longer matches.
    MutatedBlockAt(u32),
    /// Answers every `getheaders` with 2,000 new headers of its own, each with its proof of work,
    /// up to [`FLOOD_HEADER_COUNT`]: a chain of endless low work.
    LowWorkHeaderFlood,
    /// Honest; and once the node asks for headers from its tip (it follows the tip), asks it in
    /// turn for its headers from the genesis block, then for blocks.
    RequestsOnceFollowedAt(u32),
    /// Honest; and once the node asks for headers from its tip, answers that request, names
    /// [`UNKNOWN_ANNOUNCEMENT_COUNT`] unknown blocks by `inv`, then the header of a new block on
    /// its tip; answers no `getheaders` from then on, counting them, and once the node asks for the
    /// new block, names one more unknown block, counts the `getheaders` it draws and requests its
    /// stop.
    AnnouncesUnknownBlocksOnceFollowed,
    /// Honest with blocks, and answers BIP-455's `getbspent` as `SpentCoinsAnswers` says: a
    /// `SwiftSync` server.
    ServesSpentCoins(SpentCoinsAnswers),
}

impl PeerBehaviour {
    /// The same, of the first of two peers that connect in `order`.
    pub(crate) fn first_of(self, order: ConnectedInOrder) -> PeerBehaviour {
        PeerBehaviour::FirstOf(order, Box::leak(Box::new(self)))
    }

    /// The same, of the second one.
    pub(crate) fn second_of(self, order: ConnectedInOrder) -> PeerBehaviour {
        PeerBehaviour::SecondOf(order, Box::leak(Box::new(self)))
    }
}

/// The answer that a [`PeerBehaviour::FloodsWithOneBlock`] peer never gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InPlaceOf {
    Headers,
    Blocks,
}

/// In which order a [`PeerBehaviour::GivesBlocks`] peer answers one `getdata`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockOrder {
    /// From the last asked to the first.
    Backwards,
    /// The first asked after all the others.
    FirstOneLast,
    /// As their hashes sort: no order of the chain's.
    ByHash,
}

/// How a test peer answers BIP-455's `getbspent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpentCoinsAnswers {
    /// As an honest server: the block's spent coins, as the request's cutoff filters them.
    Honest,
    /// The first coin answered for the block at this height worth one satoshi more: an answer that
    /// fits its block and lies.
    AmountRaisedAt(u32),
    /// The first coin answered for the block at this height left out: an answer that does not fit
    /// its block.
    CoinDroppedAt(u32),
}

/// The unknown blocks a [`PeerBehaviour::AnnouncesUnknownBlocksOnceFollowed`] peer names before the
/// header of its new block.
pub(crate) const UNKNOWN_ANNOUNCEMENT_COUNT: u8 = 5;

/// Where a [`PeerBehaviour::AnnouncesUnknownBlocksOnceFollowed`] peer stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnnouncementStage {
    /// The node syncs: requests are answered.
    Serving,
    /// The unknown blocks are named, then the new header: the node's `getheaders` are counted, not
    /// answered, until it asks for the new block.
    Announced(BlockHash),
    /// The node asked for the new block, which answered its last `getheaders`: one more unknown
    /// block named, the next `getheaders` ends the test.
    AskedForTheNewBlock,
    /// Done: the stop is requested.
    Done,
}

/// How late a [`PeerBehaviour::LateHandshake`] peer answers, and announces its tip.
pub(crate) const LATE_HANDSHAKE_DELAY: Duration = Duration::from_millis(300);

/// The headers a flooding peer is ready to send.
pub(crate) const FLOOD_HEADER_COUNT: usize = 1_000_000;

/// What the test peer saw of us.
#[derive(Debug, Default)]
pub(crate) struct PeerRecord {
    /// Our `version`.
    pub(crate) our_version: Option<VersionMessage>,
    /// `pong` messages received, each answering one of its `ping`.
    pub(crate) pong_count: usize,
    /// Blocks it sent.
    pub(crate) sent_block_count: usize,
    /// Headers it sent.
    pub(crate) sent_header_count: usize,
    /// Its answers to `getheaders`.
    pub(crate) headers_answer_count: usize,
    /// The most of them for requests that came together.
    pub(crate) most_headers_answers_together: usize,
    /// The blocks we announced to it by `inv`, in order.
    pub(crate) announced_blocks: Vec<BlockHash>,
    /// The headers we announced to it, in order.
    pub(crate) announced_headers: Vec<BlockHeader>,
    /// Whether it asked us for headers and blocks ([`PeerBehaviour::RequestsOnceFollowedAt`]).
    pub(crate) has_requested: bool,
    /// The `headers` answers we sent to its requests, in order.
    pub(crate) served_headers: Vec<Vec<BlockHeader>>,
    /// The blocks we sent it, as their payloads, in order.
    pub(crate) served_blocks: Vec<Vec<u8>>,
    /// The `notfound` entries we sent it, in order.
    pub(crate) not_found: Vec<InventoryEntry>,
    /// Bytes read from the connection, as the socket gave them.
    pub(crate) read_bytes: u64,
    /// Bytes written to the connection.
    pub(crate) written_bytes: u64,
    /// The `getheaders` the node sent after the unknown blocks were named and before it asked for
    /// the new block ([`PeerBehaviour::AnnouncesUnknownBlocksOnceFollowed`]).
    pub(crate) getheaders_after_announcements: usize,
    /// The `getheaders` the node sent once its request was answered by a header that connects, for
    /// one more unknown block.
    pub(crate) getheaders_after_connecting_header: usize,
    /// BIP-455 answers it sent.
    pub(crate) spent_coins_answers: usize,
}

/// A peer serving `chain` on the loopback interface, for one connection; its record comes back once
/// we close.
pub(crate) fn serve(chain: &RegtestChain, behaviour: PeerBehaviour) -> (SocketAddr, ServedPeer) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let blocks = chain.block_bytes();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        TestPeer::new(stream, blocks, behaviour).run()
    });
    (address, ServedPeer { address, handle })
}

/// How long the first peers of [`serve_together`] wait for the last one to be asked for a block.
const ALL_ASKED_PATIENCE: Duration = Duration::from_secs(20);

/// The peers of [`serve_together`], and how many were asked for blocks so far.
struct PeersAsked {
    peer_count: usize,
    asked_count: AtomicUsize,
}

impl PeersAsked {
    /// One more was asked: waits for the others to be.
    fn wait_for_all(&self) {
        self.asked_count.fetch_add(1, Ordering::SeqCst);
        let started = std::time::Instant::now();
        while self.asked_count.load(Ordering::SeqCst) < self.peer_count
            && started.elapsed() < ALL_ASKED_PATIENCE
        {
            thread::sleep(Duration::from_millis(1));
        }
    }
}

/// One peer for each of `behaviours`, none of which gives a block before each was asked for some:
/// however late one connects, the others leave it its share.
pub(crate) fn serve_together(
    chain: &RegtestChain,
    behaviours: &[PeerBehaviour],
) -> Vec<(SocketAddr, ServedPeer)> {
    let all = std::sync::Arc::new(PeersAsked {
        peer_count: behaviours.len(),
        asked_count: AtomicUsize::new(0),
    });
    let mut peers = Vec::new();
    for behaviour in behaviours.iter().copied() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let blocks = chain.block_bytes();
        let all = std::sync::Arc::clone(&all);
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut peer = TestPeer::new(stream, blocks, behaviour);
            peer.gives_once_all_are_asked = Some(all);
            peer.run()
        });
        peers.push((address, ServedPeer { address, handle }));
    }
    peers
}

/// [`serve`], the blocks sent counted live in the counter returned: what a test reads while the
/// node still runs.
pub(crate) fn serve_counting_blocks(
    chain: &RegtestChain,
    behaviour: PeerBehaviour,
) -> (SocketAddr, ServedPeer, std::sync::Arc<AtomicUsize>) {
    let (told, may_answer) = channel();
    told.send(Vec::new()).unwrap();
    serve_counting_blocks_once_told(chain, behaviour, may_answer)
}

/// The same, of a peer that says nothing until `may_answer` is told the heights of the blocks that it is never to give.
pub(crate) fn serve_counting_blocks_once_told(
    chain: &RegtestChain,
    behaviour: PeerBehaviour,
    may_answer: Receiver<Vec<u32>>,
) -> (SocketAddr, ServedPeer, std::sync::Arc<AtomicUsize>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let blocks = chain.block_bytes();
    let live_block_count = std::sync::Arc::new(AtomicUsize::new(0));
    let counter = std::sync::Arc::clone(&live_block_count);
    let handle = thread::spawn(move || {
        let kept_heights = may_answer.recv().unwrap();
        let (stream, _) = listener.accept().unwrap();
        let mut peer = TestPeer::new(stream, blocks, behaviour);
        peer.kept_heights = kept_heights;
        peer.live_block_count = Some(counter);
        peer.run()
    });
    (address, ServedPeer { address, handle }, live_block_count)
}

/// A peer that sends `chain`'s first `header_count` headers, then leaves every `getheaders`
/// unanswered, counted live in the counter returned.
pub(crate) fn serve_first_headers(
    chain: &RegtestChain,
    header_count: usize,
) -> (SocketAddr, ServedPeer, std::sync::Arc<AtomicUsize>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let blocks = chain.block_bytes();
    let unanswered_count = std::sync::Arc::new(AtomicUsize::new(0));
    let counter = std::sync::Arc::clone(&unanswered_count);
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let behaviour = PeerBehaviour::StopsAfterHeaders(header_count);
        let mut peer = TestPeer::new(stream, blocks, behaviour);
        peer.unanswered_getheaders = Some(counter);
        peer.run()
    });
    (address, ServedPeer { address, handle }, unanswered_count)
}

/// A peer serving `chain` that, once the node follows the tip, asks it for headers and blocks
/// ([`PeerBehaviour::RequestsOnceFollowedAt`] `asked_height`), then sends a `ping` and requests
/// `stop` when its `pong` comes back.
pub(crate) fn serve_requesting(
    chain: &RegtestChain,
    asked_height: u32,
    stop: StopRequest,
) -> (SocketAddr, ServedPeer) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let blocks = chain.block_bytes();
    let behaviour = PeerBehaviour::RequestsOnceFollowedAt(asked_height);
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut peer = TestPeer::new(stream, blocks, behaviour);
        peer.stop_once_answered = Some(AnswersAwaited {
            stop,
            ping_nonce: None,
        });
        peer.run()
    });
    (address, ServedPeer { address, handle })
}

/// A peer serving `chain` with [`PeerBehaviour::AnnouncesUnknownBlocksOnceFollowed`], which
/// requests `stop` once it counted the node's `getheaders`.
pub(crate) fn serve_announcing_unknown_blocks(
    chain: &RegtestChain,
    stop: StopRequest,
) -> (SocketAddr, ServedPeer) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let blocks = chain.block_bytes();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut peer = TestPeer::new(
            stream,
            blocks,
            PeerBehaviour::AnnouncesUnknownBlocksOnceFollowed,
        );
        peer.stop_once_announced = Some(stop);
        peer.run()
    });
    (address, ServedPeer { address, handle })
}

/// The stop a requesting peer makes once it has every answer: the `ping` sent after its requests,
/// and the stop it requests at its `pong`.
struct AnswersAwaited {
    stop: StopRequest,
    ping_nonce: Option<PingNonce>,
}

/// A peer serving `first` until the node asks it for headers from `first`'s tip, then `second`: a
/// peer whose chain is overtaken by a competing branch once the node follows the tip. A node that was
/// at the tip before it connected asks from the block before: the peer answers, then is overtaken and
/// says so.
pub(crate) fn serve_switching(
    first: &RegtestChain,
    second: &RegtestChain,
) -> (SocketAddr, ServedPeer) {
    serve_switching_as(PeerBehaviour::Honest, first, second)
}

/// [`serve_switching`], of a peer that does what `behaviour` says.
pub(crate) fn serve_switching_as(
    behaviour: PeerBehaviour,
    first: &RegtestChain,
    second: &RegtestChain,
) -> (SocketAddr, ServedPeer) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let first_blocks = first.block_bytes();
    let switch = ChainSwitch {
        after_tip: first.tip().block_hash,
        blocks: second.block_bytes(),
    };
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut peer = TestPeer::new(stream, first_blocks, behaviour);
        peer.switch = Some(switch);
        peer.run()
    });
    (address, ServedPeer { address, handle })
}

/// The chain a switching peer serves once asked for headers from `after_tip`.
struct ChainSwitch {
    after_tip: BlockHash,
    blocks: Vec<Vec<u8>>,
}

/// The thread of a test peer.
pub(crate) struct ServedPeer {
    address: SocketAddr,
    handle: JoinHandle<PeerRecord>,
}

impl ServedPeer {
    /// The peer's record, once the node is done with it.
    pub(crate) fn join(self) -> PeerRecord {
        wake_if_waiting(&self.handle, self.address);
        self.handle.join().unwrap()
    }
}

/// The test peer's state.
struct TestPeer {
    stream: TcpStream,
    transport: Transport,
    blocks: Vec<Vec<u8>>,
    headers: Vec<BlockHeader>,
    hashes: Vec<BlockHash>,
    behaviour: PeerBehaviour,
    record: PeerRecord,
    switch: Option<ChainSwitch>,
    stop_once_answered: Option<AnswersAwaited>,
    /// The stop a [`PeerBehaviour::AnnouncesUnknownBlocksOnceFollowed`] peer requests once it
    /// counted the node's `getheaders`, and where it stands.
    stop_once_announced: Option<StopRequest>,
    announcement_stage: AnnouncementStage,
    /// The blocks sent so far, read while the node still runs ([`serve_counting_blocks`]).
    live_block_count: Option<std::sync::Arc<AtomicUsize>>,
    /// The `getheaders` a [`PeerBehaviour::StopsAfterHeaders`] peer left unanswered, read while the
    /// node still runs ([`serve_first_headers`]).
    unanswered_getheaders: Option<std::sync::Arc<AtomicUsize>>,
    /// The peers it waits for before its first block ([`serve_together`]).
    gives_once_all_are_asked: Option<std::sync::Arc<PeersAsked>>,
    /// The heights of the blocks that it leaves unanswered, however often they are asked.
    kept_heights: Vec<u32>,
    /// The order in which it connects with another, when it is the first of the two, or the second.
    first_of: Option<ConnectedInOrder>,
    second_of: Option<ConnectedInOrder>,
}

static NEXT_PING_NONCE: AtomicUsize = AtomicUsize::new(1);

impl TestPeer {
    fn new(stream: TcpStream, blocks: Vec<Vec<u8>>, behaviour: PeerBehaviour) -> TestPeer {
        let (behaviour, first_of, second_of) = match behaviour {
            PeerBehaviour::FirstOf(order, its_own) => (*its_own, Some(order), None),
            PeerBehaviour::SecondOf(order, its_own) => (*its_own, None, Some(order)),
            its_own => (its_own, None, None),
        };
        let network = match behaviour {
            PeerBehaviour::OtherNetwork(network) => network,
            _ => Network::Regtest,
        };
        let headers: Vec<BlockHeader> = blocks
            .iter()
            .map(|bytes| BlockHeader::decode(&mut ByteReader::new(bytes)).unwrap())
            .collect();
        let hashes = headers.iter().map(BlockHeader::block_hash).collect();
        TestPeer {
            stream,
            transport: Transport::new_v1(network),
            blocks,
            headers,
            hashes,
            behaviour,
            record: PeerRecord::default(),
            switch: None,
            stop_once_answered: None,
            stop_once_announced: None,
            announcement_stage: AnnouncementStage::Serving,
            live_block_count: None,
            unanswered_getheaders: None,
            gives_once_all_are_asked: None,
            kept_heights: Vec::new(),
            first_of,
            second_of,
        }
    }

    /// One more block sent: counted in the record and, when read live, in the counter.
    fn count_block_sent(&mut self) {
        self.record.sent_block_count += 1;
        if let Some(live) = &self.live_block_count {
            live.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Serves `blocks` from now on.
    fn serve_blocks(&mut self, blocks: Vec<Vec<u8>>) {
        self.headers = blocks
            .iter()
            .map(|bytes| BlockHeader::decode(&mut ByteReader::new(bytes)).unwrap())
            .collect();
        self.hashes = self.headers.iter().map(BlockHeader::block_hash).collect();
        self.blocks = blocks;
    }

    /// Serves until we close the connection; a transport failure of its own ends it.
    fn run(mut self) -> PeerRecord {
        if let PeerBehaviour::OtherNetwork(_) = self.behaviour {
            self.send(&NetworkMessage::Version(self.version_message()));
            self.drain_until_closed();
            return self.record;
        }
        let mut chunk = vec![0; READ_CHUNK_BYTES];
        loop {
            if let PeerBehaviour::FarAway(delay) = self.behaviour
                && self.record.sent_block_count == 0
            {
                // Once the first byte is there: what the node sends right after it is on its way too.
                if self.stream.peek(&mut [0]).is_err() {
                    return self.record;
                }
                thread::sleep(delay);
            }
            let Ok(read_size) = self.stream.read(&mut chunk) else {
                return self.record;
            };
            if read_size == 0 {
                return self.record;
            }
            self.record.read_bytes += u64::try_from(read_size).unwrap();
            let outcome = self.transport.receive_bytes(&chunk[..read_size]);
            let answers_before = self.record.headers_answer_count;
            for event in outcome.events {
                if let TransportEvent::Message(frame) = event {
                    self.handle(&frame);
                }
            }
            let answered_together = self.record.headers_answer_count - answers_before;
            let most_before = self.record.most_headers_answers_together;
            self.record.most_headers_answers_together = most_before.max(answered_together);
            if outcome.failure.is_some() || self.flush().is_err() {
                return self.record;
            }
            let has_closing_behaviour = match self.behaviour {
                PeerBehaviour::LeavesAfter(delay) => {
                    thread::sleep(delay);
                    true
                }
                PeerBehaviour::ClosesAfterBlocks(limit) => self.record.sent_block_count >= limit,
                PeerBehaviour::ClosesAfterSlowHeaders(_) => self.record.sent_header_count > 0,
                _ => false,
            };
            if has_closing_behaviour {
                let _closed = self.stream.shutdown(std::net::Shutdown::Both);
                return self.record;
            }
        }
    }

    fn drain_until_closed(&mut self) {
        let mut chunk = vec![0; READ_CHUNK_BYTES];
        while let Ok(read_size) = self.stream.read(&mut chunk) {
            if read_size == 0 {
                return;
            }
        }
    }

    /// The node's `version` recorded, then the peer's own handshake, late and announcing its tip
    /// when its behaviour says so.
    fn answer_version(&mut self, our_version: VersionMessage) {
        self.record.our_version = Some(our_version);
        if let PeerBehaviour::LateHandshake { .. } | PeerBehaviour::BehindInTheRace(_) =
            self.behaviour
        {
            thread::sleep(LATE_HANDSHAKE_DELAY);
        }
        if let PeerBehaviour::ConnectsOnce(moment) = self.behaviour {
            moment.wait();
        }
        if let Some(order) = self.second_of {
            order.first_is_asked.wait();
        }
        self.send(&NetworkMessage::Version(self.version_message()));
        self.send(&NetworkMessage::WtxidRelay);
        self.send(&NetworkMessage::SendAddrV2);
        self.send(&NetworkMessage::Verack);
        if let PeerBehaviour::LateHandshake {
            announces_tip: true,
        } = self.behaviour
        {
            self.announce_tip();
        }
    }

    fn handle(&mut self, frame: &MessageFrame) {
        let Ok(message) = NetworkMessage::decode(frame) else {
            return;
        };
        // The node pings a peer once their introductions are over.
        if let (Some(order), NetworkMessage::Ping(_)) = (self.second_of, &message) {
            order.second_is_connected.tell();
        }
        match message {
            NetworkMessage::Version(our_version) => self.answer_version(our_version),
            NetworkMessage::GetHeaders(request) => {
                if self.counts_getheaders() {
                    return;
                }
                self.answer_getheaders(&request);
                self.request_once_followed(&request);
                self.announce_once_followed(&request);
            }
            NetworkMessage::Block(_) => self.record.served_blocks.push(frame.payload.clone()),
            NetworkMessage::NotFound(entries) => {
                self.record.not_found.extend_from_slice(entries.entries());
            }
            NetworkMessage::GetData(request) => {
                if self.takes_the_new_block_request(&request) {
                    return;
                }
                self.answer_getdata(&request);
            }
            NetworkMessage::Pong(nonce) => self.take_pong(nonce),
            NetworkMessage::Ping(nonce) if self.behaviour == PeerBehaviour::AnswersPings => {
                self.send(&NetworkMessage::Pong(nonce));
            }
            NetworkMessage::Inventory(entries) => {
                for entry in entries.entries() {
                    self.record
                        .announced_blocks
                        .push(BlockHash::from_hash(entry.hash));
                }
            }
            NetworkMessage::Headers(headers) if self.record.has_requested => {
                self.record.served_headers.push(headers.headers().to_vec());
            }
            NetworkMessage::Headers(headers) => {
                self.record
                    .announced_headers
                    .extend_from_slice(headers.headers());
            }
            NetworkMessage::Unknown(request) if request.command.as_text() == "getbspent" => {
                if let PeerBehaviour::ServesSpentCoins(answers) = self.behaviour {
                    self.answer_getbspent(&request.payload, answers);
                }
            }
            _ => {}
        }
    }

    /// An `inv` of its tip block, once the node had time to finish its handshake.
    fn announce_tip(&mut self) {
        thread::sleep(LATE_HANDSHAKE_DELAY);
        let tip = self.hashes[self.hashes.len() - 1];
        let entry = InventoryEntry {
            kind: InventoryKind::BLOCK,
            hash: *tip.as_hash(),
        };
        let announcement = InventoryList::new(vec![entry]).unwrap();
        self.send(&NetworkMessage::Inventory(announcement));
    }

    /// The wait of a peer slow on headers, or of one that lets another go first.
    fn wait_before_headers(&self, request: &GetHeadersMessage) {
        let is_first_answer = self.record.sent_header_count == 0;
        match self.behaviour {
            PeerBehaviour::SlowOnHeaders(delay) | PeerBehaviour::ClosesAfterSlowHeaders(delay) => {
                thread::sleep(delay);
            }
            PeerBehaviour::SlowOnFirstHeaders(delay) if is_first_answer => thread::sleep(delay),
            PeerBehaviour::SlowAfterFirstHeaders(delay) if !is_first_answer => {
                thread::sleep(delay);
            }
            PeerBehaviour::GivesHeadersOnceAnotherLeft(departure) => departure.wait(),
            PeerBehaviour::AheadInTheRace(race) if self.is_asked_for_its_last_headers(request) => {
                race.end_asked.tell();
                race.peer_behind_answered.wait();
                // The node has read the longer answer by then.
                thread::sleep(LATE_HANDSHAKE_DELAY);
            }
            PeerBehaviour::BehindInTheRace(race) => race.end_asked.wait(),
            // The other peers are connected by then.
            PeerBehaviour::EndsItsHeadersThenLies(_) if is_first_answer => {
                thread::sleep(LATE_HANDSHAKE_DELAY * 3);
            }
            _ => {}
        }
    }

    fn is_asked_for_its_last_headers(&self, request: &GetHeadersMessage) -> bool {
        self.headers.len() - self.position_asked(request) < MAX_HEADERS_PER_MESSAGE
    }

    /// Tells the peer ahead that this one, behind, answered a request for what follows a block it does not have.
    fn tell_the_peer_ahead(&self, request: &GetHeadersMessage) {
        if let PeerBehaviour::TellsOnceItGaveItsHeaders(given) = self.behaviour {
            given.tell();
        }
        let PeerBehaviour::BehindInTheRace(race) = self.behaviour else {
            return;
        };
        let has_the_block = |asked: &BlockHash| self.hashes.contains(asked);
        if !request.locator.hashes().first().is_some_and(has_the_block) {
            race.peer_behind_answered.tell();
        }
    }

    /// Where the headers asked for start: after the first locator hash it knows.
    fn position_asked(&self, request: &GetHeadersMessage) -> usize {
        let mut asked = request.locator.hashes().iter();
        asked
            .find_map(|hash| self.hashes.iter().position(|known| known == hash))
            .map_or(0, |position| position + 1)
    }

    /// Whether it closed the connection, asked for the headers from `start` on.
    fn leaves_rather_than_answer(&self, start: usize) -> bool {
        let PeerBehaviour::LeavesWhenAskedAfter(height, departure) = self.behaviour else {
            return false;
        };
        if start <= usize::try_from(height).unwrap() {
            return false;
        }
        self.stream.shutdown(std::net::Shutdown::Both).ok();
        departure.tell();
        true
    }

    /// The first of two peers, asked for what the second waits for, gives nothing before that one is connected.
    fn let_the_second_connect(&self, asked_for: AskedFor) {
        if let Some(order) = self.first_of
            && order.first_is_asked_for == asked_for
        {
            order.first_is_asked.tell();
            order.second_is_connected.wait();
        }
    }

    /// The headers after the first locator hash it knows, up to the stop hash or 2,000.
    fn answer_getheaders(&mut self, request: &GetHeadersMessage) {
        self.let_the_second_connect(AskedFor::Headers);
        self.wait_before_headers(request);
        let asks_after_switch_point = self
            .switch
            .as_ref()
            .is_some_and(|switch| request.locator.hashes().first() == Some(&switch.after_tip));
        if asks_after_switch_point && let Some(switch) = self.switch.take() {
            self.serve_blocks(switch.blocks);
        }
        if self.behaviour == PeerBehaviour::LowWorkHeaderFlood {
            self.flood_headers();
            return;
        }
        if self.behaviour == PeerBehaviour::SilentOnHeaders {
            return;
        }
        if self.behaviour == PeerBehaviour::FloodsWithOneBlock(InPlaceOf::Headers) {
            self.flood_with_one_block();
            return;
        }
        if let PeerBehaviour::StopsAfterHeaders(limit) = self.behaviour
            && self.record.sent_header_count >= limit
        {
            if let Some(unanswered) = &self.unanswered_getheaders {
                unanswered.fetch_add(1, Ordering::SeqCst);
            }
            return;
        }
        if self.behaviour == PeerBehaviour::UnrequestedBlockBeforeHeaders
            && self.record.sent_block_count == 0
        {
            let block = self.block_message(1);
            self.send_frame(&block);
            self.count_block_sent();
        }
        let start = self.position_asked(request);
        if self.leaves_rather_than_answer(start) {
            return;
        }
        let (headers_end, height_without_work) = self.headers_offered_from(start);
        let mut headers = Vec::new();
        for position in start..headers_end {
            if headers.len() == MAX_HEADERS_PER_MESSAGE {
                break;
            }
            let mut header = self.headers[position];
            if height_without_work == Some(position) {
                header.bits = MAINNET_GENESIS_BITS;
            }
            headers.push(header);
            if self.hashes[position] == request.stop_hash {
                break;
            }
        }
        self.record.sent_header_count += headers.len();
        self.record.headers_answer_count += 1;
        let message = HeadersMessage::new(headers).unwrap();
        self.send(&NetworkMessage::Headers(message));
        self.tell_the_peer_ahead(request);
        self.be_overtaken_if_asked_from_before_the_tip(request);
    }

    /// The switch of a peer that connected once the node was at the tip, which it then announces.
    fn be_overtaken_if_asked_from_before_the_tip(&mut self, request: &GetHeadersMessage) {
        let first_known = request.locator.hashes().first();
        let asks_from_before = self.switch.as_ref().is_some_and(|switch| {
            let tip_position = self
                .hashes
                .iter()
                .position(|hash| *hash == switch.after_tip);
            let before_tip = tip_position.and_then(|position| position.checked_sub(1));
            before_tip.is_some_and(|position| first_known == Some(&self.hashes[position]))
        });
        if asks_from_before && let Some(switch) = self.switch.take() {
            self.serve_blocks(switch.blocks);
            self.announce_tip();
        }
    }

    /// Where the headers offered to a request that starts at `start` end, and the height of the one
    /// without its work, if any.
    fn headers_offered_from(&self, start: usize) -> (usize, Option<usize>) {
        let whole_chain = self.headers.len();
        match self.behaviour {
            PeerBehaviour::HeaderWithoutWorkAt(height) => {
                (whole_chain, Some(usize::try_from(height).unwrap()))
            }
            PeerBehaviour::EndsItsHeadersThenLies(height) => {
                let after_its_end = usize::try_from(height).unwrap() + 1;
                if start < after_its_end {
                    return (after_its_end, None);
                }
                (whole_chain, Some(after_its_end))
            }
            _ => (whole_chain, None),
        }
    }

    /// Once the node asks for headers from the tip of the chain served (it follows the tip), asks
    /// it for its headers from the genesis block, then for blocks, once.
    fn request_once_followed(&mut self, request: &GetHeadersMessage) {
        let PeerBehaviour::RequestsOnceFollowedAt(height) = self.behaviour else {
            return;
        };
        let tip_hash = self.hashes.last().copied();
        let asks_from_tip = request.locator.hashes().first().copied() == tip_hash;
        if !asks_from_tip || self.record.has_requested {
            return;
        }
        self.record.has_requested = true;
        let from_genesis = GetHeadersMessage {
            locator_version: PROTOCOL_VERSION,
            locator: BlockLocator::new(vec![self.hashes[0]]).unwrap(),
            stop_hash: BlockHash::from_hash(Hash256::ZERO),
        };
        self.send(&NetworkMessage::GetHeaders(from_genesis));
        let asked = self.hashes[usize::try_from(height).unwrap()];
        let unknown = BlockHash::from_hash(Hash256::from_bytes([0x5a; 32]));
        let entries = vec![
            InventoryEntry::witness_block(asked),
            InventoryEntry {
                kind: InventoryKind::BLOCK,
                hash: *asked.as_hash(),
            },
            InventoryEntry::witness_block(unknown),
            InventoryEntry {
                kind: InventoryKind::TRANSACTION,
                hash: Hash256::from_bytes([0x7e; 32]),
            },
        ];
        self.send(&NetworkMessage::GetData(
            InventoryList::new(entries).unwrap(),
        ));
        self.ping_after_requests();
    }

    /// Counts a `getheaders` once the unknown blocks are named, leaving it unanswered; `false`
    /// while the peer still serves the node's requests.
    fn counts_getheaders(&mut self) -> bool {
        match self.announcement_stage {
            AnnouncementStage::Serving => false,
            AnnouncementStage::Announced(_) => {
                self.record.getheaders_after_announcements += 1;
                true
            }
            AnnouncementStage::AskedForTheNewBlock => {
                self.record.getheaders_after_connecting_header += 1;
                self.announcement_stage = AnnouncementStage::Done;
                if let Some(stop) = &self.stop_once_announced {
                    stop.request();
                }
                true
            }
            AnnouncementStage::Done => true,
        }
    }

    /// Once the node asks for headers from the tip (it follows the tip), names the unknown blocks,
    /// then the header of a new block on the tip, once.
    fn announce_once_followed(&mut self, request: &GetHeadersMessage) {
        if self.behaviour != PeerBehaviour::AnnouncesUnknownBlocksOnceFollowed {
            return;
        }
        let tip_hash = self.hashes.last().copied();
        if request.locator.hashes().first().copied() != tip_hash {
            return;
        }
        for marker in 1..=UNKNOWN_ANNOUNCEMENT_COUNT {
            self.send(&unknown_block_announcement(marker));
        }
        let new_header = mine_header_on(&self.headers[self.headers.len() - 1]);
        let announcement = HeadersMessage::new(vec![new_header]).unwrap();
        self.send(&NetworkMessage::Headers(announcement));
        self.announcement_stage = AnnouncementStage::Announced(new_header.block_hash());
    }

    /// The node's request for the new block: the header that connects answered its `getheaders`, so
    /// one more unknown block is named.
    fn takes_the_new_block_request(&mut self, request: &InventoryList) -> bool {
        let AnnouncementStage::Announced(new_block) = self.announcement_stage else {
            return false;
        };
        let names_new_block = request
            .entries()
            .iter()
            .any(|entry| entry.hash == *new_block.as_hash());
        if !names_new_block {
            return false;
        }
        self.announcement_stage = AnnouncementStage::AskedForTheNewBlock;
        self.send(&unknown_block_announcement(UNKNOWN_ANNOUNCEMENT_COUNT + 1));
        true
    }

    /// Sends a `ping` after the requests, when a stop awaits their answers.
    fn ping_after_requests(&mut self) {
        let Some(awaited) = self.stop_once_answered.as_mut() else {
            return;
        };
        let counter = NEXT_PING_NONCE.fetch_add(1, Ordering::Relaxed);
        let nonce = PingNonce(u64::try_from(counter).unwrap());
        awaited.ping_nonce = Some(nonce);
        self.send(&NetworkMessage::Ping(nonce));
    }

    /// Counts a `pong`; the one answering the `ping` sent after the requests means every answer to
    /// them came: the stop awaiting them is requested.
    fn take_pong(&mut self, nonce: PingNonce) {
        self.record.pong_count += 1;
        let Some(awaited) = self.stop_once_answered.as_ref() else {
            return;
        };
        if awaited.ping_nonce == Some(nonce) {
            awaited.stop.request();
        }
    }

    /// The next 2,000 headers of the flood, mined on the last one sent.
    fn flood_headers(&mut self) {
        let mut headers = Vec::new();
        while headers.len() < MAX_HEADERS_PER_MESSAGE
            && self.record.sent_header_count < FLOOD_HEADER_COUNT
        {
            let parent = self.headers[self.headers.len() - 1];
            let header = mine_header_on(&parent);
            self.headers.push(header);
            self.hashes.push(header.block_hash());
            headers.push(header);
            self.record.sent_header_count += 1;
        }
        let message = HeadersMessage::new(headers).unwrap();
        self.send(&NetworkMessage::Headers(message));
    }

    /// The `block` message of the block at `height`.
    fn block_message(&self, height: usize) -> MessageFrame {
        MessageFrame {
            command: MessageKind::Block.command(),
            payload: self.blocks[height].clone(),
        }
    }

    /// Sends block 1 until the node closes the connection.
    fn flood_with_one_block(&mut self) {
        let block = self.block_message(1);
        while self.transport.queue_message(&block).is_ok() && self.flush().is_ok() {
            self.count_block_sent();
        }
    }

    fn answer_getdata(&mut self, request: &InventoryList) {
        self.let_the_second_connect(AskedFor::Blocks);
        if let Some(all) = self.gives_once_all_are_asked.take() {
            all.wait_for_all();
        }
        match self.behaviour {
            PeerBehaviour::SilentOnBlocks => return,
            PeerBehaviour::FloodsWithOneBlock(InPlaceOf::Blocks) => {
                self.flood_with_one_block();
                return;
            }
            PeerBehaviour::GarbageOnBlocks => {
                // Bytes under another network's magic: the node's transport refuses them.
                let garbage = [0xde, 0xad, 0xbe, 0xef].repeat(8);
                let _closed = self.stream.write_all(&garbage);
                return;
            }
            PeerBehaviour::OversizedMessageOnBlocks => {
                let _closed = self.stream.write_all(&oversized_block_header());
                return;
            }
            _ => {}
        }
        let mut entries = request.entries().to_vec();
        match self.behaviour {
            PeerBehaviour::GivesBlocks(BlockOrder::Backwards) => entries.reverse(),
            PeerBehaviour::GivesBlocks(BlockOrder::FirstOneLast) => entries.rotate_left(1),
            PeerBehaviour::GivesBlocks(BlockOrder::ByHash) => {
                entries.sort_by_key(|entry| *entry.hash.as_bytes());
            }
            _ => {}
        }
        for entry in entries {
            let block_hash = BlockHash::from_hash(entry.hash);
            let Some(height) = self.hashes.iter().position(|known| *known == block_hash) else {
                continue;
            };
            self.answer_block_request(height, entry);
        }
    }

    fn answer_block_request(&mut self, height: usize, entry: InventoryEntry) {
        let height_u32 = u32::try_from(height).unwrap();
        if self.kept_heights.contains(&height_u32) {
            return;
        }
        let mut payload = self.blocks[height].clone();
        match self.behaviour {
            PeerBehaviour::NotFoundAt(missing) if missing == height_u32 => {
                let not_found = InventoryList::new(vec![entry]).unwrap();
                self.send(&NetworkMessage::NotFound(not_found));
                return;
            }
            PeerBehaviour::StopsAt(first_withheld) if height_u32 >= first_withheld => return,
            PeerBehaviour::ClosesAfterBlocks(limit) if self.record.sent_block_count >= limit => {
                return;
            }
            PeerBehaviour::WrongBlockAt(wrong) if wrong == height_u32 => {
                payload.clone_from(&self.blocks[height + 1]);
            }
            PeerBehaviour::TrailingBytes => payload.extend_from_slice(b"appended by the peer"),
            PeerBehaviour::MutatedBlockAt(mutated) if mutated == height_u32 => {
                payload = mutated_copy(&payload);
            }
            PeerBehaviour::Chatty => self.chatter(),
            _ => {}
        }
        let frame = MessageFrame {
            command: MessageKind::Block.command(),
            payload,
        };
        if let PeerBehaviour::SlowLine {
            bytes_per_piece,
            pause,
        } = self.behaviour
        {
            self.send_frame_slowly(&frame, bytes_per_piece, pause);
        } else {
            self.send_frame(&frame);
        }
        self.count_block_sent();
        if self.behaviour == PeerBehaviour::AddsItsLastBlock {
            let last_block = self.block_message(self.blocks.len() - 1);
            self.send_frame(&last_block);
        }
    }

    fn send_frame_slowly(&mut self, frame: &MessageFrame, bytes_per_piece: usize, pause: Duration) {
        self.transport.queue_message(frame).unwrap();
        let bytes = self.transport.take_bytes_to_send();
        for piece in bytes.chunks(bytes_per_piece) {
            // A write to a closed connection ends the peer at its next read: not an error.
            let _closed = self.stream.write_all(piece);
            self.record.written_bytes += u64::try_from(piece.len()).unwrap();
            thread::sleep(pause);
        }
    }

    /// A `ping` and a message of a type nobody knows.
    fn chatter(&mut self) {
        let nonce = NEXT_PING_NONCE.fetch_add(1, Ordering::Relaxed);
        self.send(&NetworkMessage::Ping(PingNonce(
            u64::try_from(nonce).unwrap(),
        )));
        let unknown = MessageFrame {
            command: bitcoin2050_p2p::command::CommandName::from_text("futuremsg").unwrap(),
            payload: vec![1, 2, 3],
        };
        self.send_frame(&unknown);
    }

    fn version_message(&self) -> VersionMessage {
        let services = match self.behaviour {
            PeerBehaviour::Services(services) => services,
            _ => ServiceFlags::NETWORK
                .union(ServiceFlags::WITNESS)
                .union(ServiceFlags::NETWORK_LIMITED),
        };
        VersionMessage {
            protocol_version: PROTOCOL_VERSION,
            services,
            timestamp_seconds: 1_766_000_000,
            receiver: PeerAddress::UNSPECIFIED,
            sender: PeerAddress::UNSPECIFIED,
            nonce: 0x7e57_7e57_7e57_7e57,
            user_agent: UserAgent::new(TEST_PEER_USER_AGENT.to_vec()).unwrap(),
            start_height: i32::try_from(self.blocks.len() - 1).unwrap(),
            relay: RelayField::Present(0),
        }
    }

    fn send(&mut self, message: &NetworkMessage) {
        self.send_frame(&message.to_frame());
    }

    /// BIP-455's answer for the block a `getbspent` names, replayed from the chain served with
    /// another library than the node's; nothing for a block it does not serve.
    fn answer_getbspent(&mut self, payload: &[u8], answers: SpentCoinsAnswers) {
        let request = GetSpentCoins::decode(payload).unwrap();
        let Some(height) = self
            .hashes
            .iter()
            .position(|hash| *hash == request.block_hash)
        else {
            return;
        };
        let undo = spent_coins_of_block(&self.blocks, height);
        let mut answer =
            SpentCoinsMessage::of_block_undo(request.block_hash, &undo, request.cutoff);
        let height = u32::try_from(height).unwrap();
        match answers {
            SpentCoinsAnswers::Honest => {}
            SpentCoinsAnswers::AmountRaisedAt(lying_height) => {
                if lying_height == height
                    && let Some(first) = answer.coins.first_mut()
                {
                    first.coin.amount_sats += 1;
                }
            }
            SpentCoinsAnswers::CoinDroppedAt(lying_height) => {
                if lying_height == height && !answer.coins.is_empty() {
                    answer.coins.remove(0);
                }
            }
        }
        self.record.spent_coins_answers += 1;
        self.send_frame(&MessageFrame {
            command: bitcoin2050_p2p::command::CommandName::from_text("bspent").unwrap(),
            payload: answer.encode().unwrap(),
        });
    }

    fn send_frame(&mut self, frame: &MessageFrame) {
        self.transport.queue_message(frame).unwrap();
        // A write to a closed connection ends the peer at its next read: not an error.
        let _closed = self.flush();
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let bytes = self.transport.take_bytes_to_send();
        self.stream.write_all(&bytes)?;
        self.record.written_bytes += u64::try_from(bytes.len()).unwrap();
        Ok(())
    }
}

/// A regtest chain of `count` headers after the genesis block, each mined on the one before.
pub(crate) fn mined_regtest_headers(count: usize) -> Vec<BlockHeader> {
    let mut headers = Vec::with_capacity(count);
    let mut parent = Network::Regtest.genesis_header();
    for _ in 0..count {
        let header = mine_header_on(&parent);
        headers.push(header);
        parent = header;
    }
    headers
}

/// A regtest header on `parent`, one second after it, with its proof of work: the cheapest header
/// the rules accept.
fn mine_header_on(parent: &BlockHeader) -> BlockHeader {
    let mut header = Header {
        version: Version::from_consensus(BLOCK_VERSION),
        prev_blockhash: bitcoin::BlockHash::from_byte_array(
            *parent.block_hash().as_hash().as_bytes(),
        ),
        merkle_root: bitcoin::TxMerkleNode::from_byte_array(
            *parent.block_hash().as_hash().as_bytes(),
        ),
        time: parent.time + 1,
        bits: CompactTarget::from_consensus(REGTEST_BITS),
        nonce: 0,
    };
    while !header.target().is_met_by(header.block_hash()) {
        header.nonce += 1;
    }
    let header_bytes = bitcoin::consensus::serialize(&header);
    BlockHeader::decode(&mut ByteReader::new(&header_bytes)).unwrap()
}

/// An `inv` naming the unknown block of `marker`.
fn unknown_block_announcement(marker: u8) -> NetworkMessage {
    let entry = InventoryEntry {
        kind: InventoryKind::BLOCK,
        hash: Hash256::from_bytes([marker; 32]),
    };
    NetworkMessage::Inventory(InventoryList::new(vec![entry]).unwrap())
}

/// The difficulty of mainnet's genesis block: far above what a regtest header meets.
const MAINNET_GENESIS_BITS: u32 = 0x1d00_ffff;

/// A v1 message header for a `block` of one byte more than the node accepts, on regtest's magic.
fn oversized_block_header() -> Vec<u8> {
    let mut header = Network::Regtest.magic().as_bytes().to_vec();
    header.extend_from_slice(MessageKind::Block.command().as_field());
    header.extend_from_slice(&4_000_001_u32.to_le_bytes());
    header.extend_from_slice(&[0; 4]);
    header
}

/// The block of `block_bytes` with one satoshi more in its coinbase's first output, its header
/// unchanged: the same block hash, transactions that no longer match it.
fn mutated_copy(block_bytes: &[u8]) -> Vec<u8> {
    let mut block: Block = bitcoin::consensus::deserialize(block_bytes).unwrap();
    let output = &mut block.txdata[0].output[0];
    output.value += Amount::from_sat(1);
    bitcoin::consensus::serialize(&block)
}

/// Copies the files of `source` into `destination`; fails when its node deletes one meanwhile.
pub(crate) fn copy_directory(source: &Path, destination: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(destination)?;
    for entry in std::fs::read_dir(source)? {
        let path = entry?.path();
        let copy = destination.join(path.file_name().unwrap());
        if path.is_dir() {
            copy_directory(&path, &copy)?;
        } else {
            std::fs::copy(&path, &copy)?;
        }
    }
    Ok(())
}

/// Copies into `copy` the files of `source`, whose node waits for ever: those a kill would leave.
///
/// A node goes on tidying once its state is written, and a file may go, or change, while the others are copied: a copy is
/// kept when the next one holds the same files and the same bytes, which then all stood on the disk between the two.
pub(crate) fn copy_once_at_rest(source: &Path, copy: &Path, patience: Duration) {
    let next = TestDirectory::new("next-copy");
    let deadline = std::time::Instant::now() + patience;
    loop {
        let files = files_copied(source, copy);
        if files.is_some() && files == files_copied(source, &next.path) {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the files of {} never stay as they are",
            source.display()
        );
        thread::sleep(AT_REST_POLL);
    }
}

const AT_REST_POLL: Duration = Duration::from_millis(20);

/// The files of a new copy of `source`, each with its bytes; `None` when one went, or was held, meanwhile.
fn files_copied(source: &Path, copy: &Path) -> Option<BTreeMap<PathBuf, Vec<u8>>> {
    if copy.exists() {
        std::fs::remove_dir_all(copy).ok()?;
    }
    copy_directory(source, copy).ok()?;
    let mut files = BTreeMap::new();
    collect_files(copy, copy, &mut files);
    Some(files)
}

fn collect_files(directory: &Path, root: &Path, files: &mut BTreeMap<PathBuf, Vec<u8>>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_files(&path, root, files);
        } else {
            let name = path.strip_prefix(root).unwrap().to_path_buf();
            files.insert(name, std::fs::read(&path).unwrap());
        }
    }
}

/// A directory removed when dropped.
pub(crate) struct TestDirectory {
    pub(crate) path: PathBuf,
}

static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

impl TestDirectory {
    pub(crate) fn new(name: &str) -> TestDirectory {
        let number = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = test_folders::own_folder().join(format!("{name}-{number}"));
        // A directory left by an earlier run of the same process number is stale.
        let _stale = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        TestDirectory { path }
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        // A temporary directory that cannot be removed fails no test: the system's temporary space
        // is cleaned anyway.
        let _left_behind = std::fs::remove_dir_all(&self.path);
    }
}

/// A snapshot of `chain`'s set at `base_height` in the format, written in `directory`, and the
/// anchor of what it holds.
pub(crate) fn write_regtest_snapshot(
    chain: &RegtestChain,
    directory: &TestDirectory,
    base_height: u32,
) -> (PathBuf, bitcoin2050_snapshot::SnapshotAnchor) {
    use bitcoin2050_snapshot::{
        Network as SnapshotNetwork, SnapshotAnchor, SnapshotCoin, SnapshotMetadata,
        write_sorted_snapshot,
    };
    use bitcoin2050_validation::prepared_set::PreparedSet;

    let base_index = usize::try_from(base_height).unwrap();
    let mut snapshot_coins = Vec::new();
    for ((txid, output_index), (height, is_coinbase, amount_sats, script_pubkey)) in
        expected_coins(&chain.blocks[..=base_index])
    {
        let outpoint = bitcoin2050_utxo_store::OutPoint { txid, output_index };
        let coin = Coin {
            height,
            is_coinbase,
            amount_sats,
            script_pubkey: script_pubkey.into(),
        };
        snapshot_coins.push(SnapshotCoin { outpoint, coin });
    }
    let mut pairs = Vec::new();
    for snapshot_coin in &snapshot_coins {
        pairs.push((snapshot_coin.outpoint, snapshot_coin.coin.clone()));
    }
    let set = PreparedSet::holding(&pairs).unwrap();
    let (hash_serialized, _count) = bitcoin2050::snapshot_load::utxo_state_hash(&set).unwrap();
    let base = chain.tip_at(base_height);
    let metadata = SnapshotMetadata {
        network: SnapshotNetwork::Regtest,
        base_block_hash: base.block_hash,
        coin_count: u64::try_from(snapshot_coins.len()).unwrap(),
    };
    let path = directory.path.join("utxos.dat");
    let file = std::fs::File::create(&path).unwrap();
    write_sorted_snapshot(file, &metadata, &mut snapshot_coins).unwrap();
    let anchor = SnapshotAnchor::from_trusted_values(
        SnapshotNetwork::Regtest,
        base_height,
        base.block_hash,
        hash_serialized,
    );
    (path, anchor)
}

/// How long one of our serving nodes may take to sync its test chain before a test gives up: a
/// bound against hanging only.
const OUR_NODE_SYNC_PATIENCE: Duration = Duration::from_secs(120);
/// How long one of our serving nodes follows the tip at most: it is stopped long before.
const OUR_NODE_FOLLOW_AT_MOST: Duration = Duration::from_secs(600);

/// One of our nodes: synced from a test peer serving `chain`, its blocks and undo data stored,
/// following the tip with its interfaces' chain published, and listening on the loopback, where it
/// serves its peers (blocks, and the spent coins of BIP-455 to the peers that negotiated the
/// feature).
pub(crate) struct OurServingNode {
    /// Where it listens.
    pub(crate) address: SocketAddr,
    stop: StopRequest,
    follower:
        JoinHandle<Result<bitcoin2050::follow::FollowReport, bitcoin2050::follow::FollowError>>,
    directory: TestDirectory,
}

impl OurServingNode {
    /// Starts the node on `chain` and waits until its published tip is the chain's tip.
    pub(crate) fn start(chain: &RegtestChain, name: &str) -> OurServingNode {
        let directory = TestDirectory::new(name);
        let address = SocketAddr::from(([127, 0, 0, 1], unused_local_port()));
        let published =
            bitcoin2050::services::chain_view::PublishedChain::new(ChainName::Regtest, None);
        let stop = StopRequest::new();
        let (peer_address, _peer) = serve(chain, PeerBehaviour::Honest);
        let following = serving_node_following(address, &published, &stop);
        let persistence = bitcoin2050::sync::Persistence {
            blocks_root: None,
            state_file: directory.path.join("utxo-set.bin"),
            checkpoint_interval_blocks: NonZeroUsize::new(40).unwrap(),
            checkpoint_heavy_bytes: 0,
        };
        let request = SyncRequest {
            chain: ChainName::Regtest,
            peers: PeerSource::Operator(vec![peer_address.into()]),
            target: SyncTarget::BestChain,
        };
        let follower = thread::spawn(move || {
            let verifier = ScriptVerifier::new();
            bitcoin2050::follow::sync_and_follow_with(
                &request,
                &persistence,
                &verifier,
                test_options(2),
                following,
            )
        });
        wait_for_published_height(&published, chain.tip_height());
        OurServingNode {
            address,
            stop,
            follower,
            directory,
        }
    }

    /// Stops the node and waits for its end.
    pub(crate) fn stop(self) {
        drop(self.stop_keeping_storage());
    }

    /// Stops the node and waits for its end; its data directory is kept, with the store of its
    /// blocks in [`StoppedNode::storage_directory`].
    pub(crate) fn stop_keeping_storage(self) -> StoppedNode {
        self.stop.request();
        self.follower.join().unwrap().unwrap();
        let persistence = bitcoin2050::sync::Persistence {
            blocks_root: None,
            state_file: self.directory.path.join("utxo-set.bin"),
            checkpoint_interval_blocks: NonZeroUsize::new(40).unwrap(),
            checkpoint_heavy_bytes: 0,
        };
        StoppedNode {
            storage_directory: persistence.storage_directory(),
            _directory: self.directory,
        }
    }
}

/// One of our serving nodes, stopped, its data directory kept until this is dropped.
pub(crate) struct StoppedNode {
    /// The store of its blocks and undo data.
    pub(crate) storage_directory: PathBuf,
    _directory: TestDirectory,
}

impl StoppedNode {
    /// Opens the store of its blocks again, as written.
    pub(crate) fn open_storage(&self) -> bitcoin2050::storage::NodeStorage {
        bitcoin2050::storage::NodeStorage::open(
            &self.storage_directory,
            bitcoin2050_block_files::NetworkMagic::REGTEST,
        )
        .unwrap()
    }
}

/// How a serving node follows: until `stop`, listening on `address`, its interfaces' chain
/// `published`.
fn serving_node_following(
    address: SocketAddr,
    published: &bitcoin2050::services::chain_view::PublishedChain,
    stop: &StopRequest,
) -> bitcoin2050::follow::Following {
    let interfaces = bitcoin2050::follow::NodeInterfaces {
        chain: published.clone(),
        requests: bitcoin2050::services::requests::LocalRequests::new(),
        mining: None,
        notifications: Vec::new(),
    };
    bitcoin2050::follow::Following {
        follow: bitcoin2050::follow::FollowOptions {
            until: bitcoin2050::follow::FollowUntil::StopRequested {
                stop: stop.clone(),
                within: OUR_NODE_FOLLOW_AT_MOST,
            },
            state_write_interval: OUR_NODE_FOLLOW_AT_MOST,
        },
        mempool: None,
        binds: vec![address],
        interfaces: Some(interfaces),
    }
}

/// Waits until `published` has its tip at `height`.
fn wait_for_published_height(
    published: &bitcoin2050::services::chain_view::PublishedChain,
    height: u32,
) {
    let started = std::time::Instant::now();
    while published.tip().map(|tip| tip.height) != Some(height) {
        assert!(
            started.elapsed() < OUR_NODE_SYNC_PATIENCE,
            "our serving node never reached height {height}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

/// The BIP-456 hintsfile of `chain` at `base_height`.
pub(crate) fn bip456_hints_at(chain: &RegtestChain, base_height: u32) -> Vec<u8> {
    use bitcoin2050_swiftsync::{HintsfileWriter, UnspentIndices};
    let base_index = usize::try_from(base_height).unwrap();
    let unspent: std::collections::HashSet<([u8; 32], u32)> =
        expected_coins(&chain.blocks[..=base_index])
            .into_iter()
            .map(|(outpoint, _)| outpoint)
            .collect();
    let mut writer = HintsfileWriter::new(base_height);
    for block in chain.blocks.iter().take(base_index + 1).skip(1) {
        let mut indices = Vec::new();
        let mut position = 0_u32;
        for transaction in &block.txdata {
            let txid = Hash::to_byte_array(transaction.compute_txid());
            for (vout, output) in (0_u32..).zip(&transaction.output) {
                let script = output.script_pubkey.as_bytes();
                let is_unspendable = script.first() == Some(&0x6a) || script.len() > 10_000;
                if is_unspendable {
                    continue;
                }
                if unspent.contains(&(txid, vout)) {
                    indices.push(position);
                }
                position += 1;
            }
        }
        writer
            .add_block(&UnspentIndices::new(indices).unwrap())
            .unwrap();
    }
    writer.finish().unwrap()
}
