//! The mempool and the transaction relay inside the node's loop.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use bitcoin2050_consensus::{BlockHeight, HeaderContext, UnixTimeSeconds};
use bitcoin2050_primitives::{
    Block, BlockHash, IdentifiedBlock, OutPoint, TransactionEncoding, Wtxid,
    weight_units_from_sizes,
};
use bitcoin2050_script::ScriptFlags;
use bitcoin2050_utxo_store::{OutPoint as CoinOutPoint, UtxoStore};

use self::private_retries::PrivateRetries;
use self::put_off::{PlaceInLine, PutOffMessage, PutOffMessages};
use crate::active_chain::ActiveChain;
use crate::address_book::random_below;
use crate::chain::ChainName;
use crate::clock::Instant;
use crate::fee_estimation::{
    AdmissionFacts, ChainCurrency, ConnectedBlockFacts, FEE_FLUSH_INTERVAL, MempoolLoadOutcome,
    NewTransactionInfo, RemovedTransactionInfo, SharedFeeEstimator,
};
use crate::flow_control::PeerBuffers;
use crate::handshake::PeerHandshake;
use crate::header_rules::network_parameters_of;
use crate::mempool::accept::AcceptContext;
use crate::mempool::arguments::MempoolFile;
use crate::mempool::chain_update::Resurrection;
use crate::mempool::chain_view::{ChainCoin, ChainTip, ChainView};
use crate::mempool::disconnected::{DisconnectedTransaction, DisconnectedTransactions};
use crate::mempool::events::{EstimationNote, MempoolEvent};
use crate::mempool::options::MempoolOptions;
use crate::mempool::persistence::PersistenceError;
use crate::mempool::script_cache::BlockScripts;
use crate::mempool::service::{MempoolRequest, SharedMempool, serve_request};
use crate::mempool::{Mempool, MempoolFault};
use crate::misbehaviour::DropCause;
use crate::peer_pool::{ConnectionKind, PeerId, PeerPool};
use crate::self_check::stop_if_broken;
use crate::tx_relay::incoming::{RelayContext, RelayReading};
use crate::tx_relay::random::RelayRandom;
use crate::tx_relay::{
    LinkPurpose, RelayAction, RelayPeerInfo, RelaySettings, TransactionRelay,
    TransactionRelayMessage, TransactionRelayMode,
};

mod kept_file;
mod payments_back;
mod private_retries;
mod put_off;
mod unheard_file;

use kept_file::FileKeeping;
pub use kept_file::MEMPOOL_KEEP_INTERVAL;
pub use payments_back::LoopTurn;
use payments_back::PaymentsBack;
use unheard_file::UnheardFile;

/// How long one turn may take in what was put off: a block that comes meanwhile waits no longer.
const PUT_OFF_TIME_PER_TURN: Duration = Duration::from_millis(2);
/// How many messages put off each turn takes at least, however long they last: more than the one that may come in a turn, or
/// the line would never shorten.
const FEWEST_TAKEN_PER_TURN: usize = 2;
/// How soon the loop looks again at a mempool that somebody reads, should nobody wake it.
const LOOK_AGAIN_AFTER: Duration = Duration::from_millis(5);
/// The most requests of the RPC answered in one turn of the loop, so that peers are never starved
/// by a flood of submissions.
const MAX_REQUESTS_PER_TURN: usize = 64;
/// The shortest time before the payments that nobody asked for are announced again.
const SHORTEST_REPEAT_INTERVAL: Duration = Duration::from_mins(10);
/// What chance adds to it at most, in milliseconds: at regular times, a payment told again would show where it was made.
const REPEAT_INTERVAL_SPREAD_MS: usize = 5 * 60 * 1_000;

/// The chain under the mempool, read from the follower's state.
pub struct FollowerChainView<'state> {
    /// The coins after the active tip: the set in memory or the state on disk, through the
    /// `utxo-store` crate's contract.
    pub set: &'state dyn UtxoStore,
    /// The active chain.
    pub active: &'state ActiveChain,
    /// Which chain.
    pub chain: ChainName,
}

impl ChainView for FollowerChainView<'_> {
    fn coin(&self, outpoint: &OutPoint) -> Option<ChainCoin> {
        let key = CoinOutPoint {
            txid: *outpoint.txid.as_hash().as_bytes(),
            output_index: outpoint.output_index,
        };
        // A set that fails to read a coin is treated as not holding it: the transaction is then
        // refused as missing an input, never accepted on a coin not read.
        let coin = self.set.coin(&key).ok().flatten()?;
        Some(ChainCoin {
            amount_sats: coin.amount_sats,
            script_pubkey: coin.script_pubkey.into(),
            height: coin.height,
            is_coinbase: coin.is_coinbase,
        })
    }

    fn tip(&self) -> ChainTip {
        let height = self.active.tip_height();
        let block_hash = self
            .active
            .tip()
            .map_or_else(BlockHash::default, |tip| tip.block_hash);
        ChainTip {
            height,
            block_hash,
            median_time_past_seconds: self.median_time_past_at(height).unwrap_or(0),
        }
    }

    fn median_time_past_at(&self, height: u32) -> Option<i64> {
        if height > self.active.tip_height() {
            return None;
        }
        let context = HeaderContext {
            network: network_parameters_of(self.chain),
            parent_height: BlockHeight::new(height),
            ancestry: self.active,
            current_time: UnixTimeSeconds::new(0),
        };
        let median = bitcoin2050_consensus::median_time_past(&context).ok()?;
        Some(i64::from(median))
    }

    fn block_hash_at(&self, height: u32) -> Option<BlockHash> {
        self.active.hash_at(height)
    }

    fn tip_script_flags(&self) -> ScriptFlags {
        let tip = self.tip();
        let height = BlockHeight::new(tip.height);
        ScriptFlags::for_block(self.chain.rule_chain(), height, &tip.block_hash)
    }
}

/// The clock, in seconds since the Unix epoch.
#[must_use]
pub fn unix_now_seconds() -> i64 {
    crate::clock::signed_unix_seconds()
}

/// What the follower lends the runtime for one call: the chain and the peers.
pub struct NodeState<'state> {
    pub chain: &'state dyn ChainView,
    /// The peers.
    pub pool: &'state mut PeerPool,
}

/// The mempool and the relay of the node's loop.
#[derive(Debug)]
pub struct MempoolRuntime {
    shared: SharedMempool,
    relay: TransactionRelay,
    requests: Option<Receiver<MempoolRequest>>,
    /// The first of the requests, taken to know that there is one, and its place among the messages put off: a payment given
    /// here may spend one that a peer gave before.
    next_request: Option<(MempoolRequest, PlaceInLine)>,
    put_off: PutOffMessages,
    /// How long one turn may take in what was put off: [`PUT_OFF_TIME_PER_TURN`].
    put_off_time_per_turn: Duration,
    /// Since when the loop would change the mempool and does not, because somebody reads it.
    kept_out_since: Option<Instant>,
    /// What the mempool noted of its last changes, not yet handed to the fee estimator and to the listeners.
    notes: Vec<EstimationNote>,
    events: Vec<MempoolEvent>,
    disconnected: DisconnectedTransactions,
    registered_peers: BTreeSet<PeerId>,
    /// Who hears of each change of the mempool (ZMQ's `sequence`, `hashtx`, `rawtx`).
    listeners: Vec<Sender<MempoolEvent>>,
    /// Whether each change is written to the standard output.
    logging: EventLogging,
    /// The fee estimators the mempool feeds, when the node estimates fees.
    fee_estimator: Option<SharedFeeEstimator>,
    /// Whether the chain is current for fee estimation, as the follower last said.
    chain_currency: ChainCurrency,
    /// When the estimators' files were last written.
    last_fee_flush: Instant,
    /// When the payments given here that no peer asked for are announced again.
    next_repeat_at: Instant,
    private_retries: PrivateRetries,
    file: MempoolFile,
    file_keeping: FileKeeping,
    payments_back: Option<PaymentsBack>,
    unheard_file: UnheardFile,
}

/// Whether the runtime writes each change of the mempool to the standard output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventLogging {
    Silent,
    /// One line per transaction added or removed.
    Lines,
}

/// When the payments that nobody asked for are announced again, after `now`.
fn next_repeat_after(now: Instant) -> Instant {
    let spread_ms = u64::try_from(random_below(REPEAT_INTERVAL_SPREAD_MS)).unwrap_or(0);
    now + SHORTEST_REPEAT_INTERVAL + Duration::from_millis(spread_ms)
}

impl MempoolRuntime {
    /// A runtime with an empty mempool of `options`, sharing it as `shared` would, and answering
    /// the requests of `requests` when given.
    #[must_use]
    pub fn new(
        shared: SharedMempool,
        requests: Option<Receiver<MempoolRequest>>,
    ) -> MempoolRuntime {
        MempoolRuntime {
            shared,
            relay: TransactionRelay::new(RelayRandom::from_entropy()),
            requests,
            next_request: None,
            put_off: PutOffMessages::default(),
            put_off_time_per_turn: PUT_OFF_TIME_PER_TURN,
            kept_out_since: None,
            notes: Vec::new(),
            events: Vec::new(),
            disconnected: DisconnectedTransactions::new(),
            registered_peers: BTreeSet::new(),
            listeners: Vec::new(),
            logging: EventLogging::Silent,
            fee_estimator: None,
            chain_currency: ChainCurrency::Behind,
            last_fee_flush: Instant::now(),
            next_repeat_at: next_repeat_after(Instant::now()),
            private_retries: PrivateRetries::default(),
            file: MempoolFile::Kept,
            file_keeping: FileKeeping::every(MEMPOOL_KEEP_INTERVAL),
            payments_back: None,
            unheard_file: UnheardFile::default(),
        }
    }

    /// The runtime of the next session in the same program: the mempool, those who ask it, how it relays and what it keeps stay. What it knew of the
    /// peers and of the blocks goes with the session that ended.
    #[must_use]
    pub fn for_another_session(self) -> MempoolRuntime {
        let broadcast = self.private_broadcast().cloned();
        let mut fresh = MempoolRuntime::new(self.shared, self.requests)
            .keeping(self.file)
            .relaying(self.relay.settings())
            .sending_privately(broadcast)
            .with_fee_estimator(self.fee_estimator);
        fresh.logging = self.logging;
        fresh.unheard_file = self.unheard_file;
        // Nothing is put off before it any more.
        let place = fresh.put_off.next_place();
        fresh.next_request = self.next_request.map(|(request, _)| (request, place));
        fresh
    }

    /// Keeps its payments in a file while the node is stopped, or not.
    #[must_use]
    pub fn keeping(self, file: MempoolFile) -> MempoolRuntime {
        MempoolRuntime { file, ..self }
    }

    /// Relays the payments as `settings` say.
    #[must_use]
    pub fn relaying(mut self, settings: RelaySettings) -> MempoolRuntime {
        self.relay.configure(settings);
        self
    }

    /// How it relays payments.
    #[must_use]
    pub const fn relay_mode(&self) -> TransactionRelayMode {
        self.relay.mode()
    }

    /// Whether its payments are in a file while the node is stopped.
    #[must_use]
    pub const fn file(&self) -> MempoolFile {
        self.file
    }

    /// Feeds `fee_estimator` with every change of the mempool from now on, if the node has one.
    #[must_use]
    pub fn with_fee_estimator(self, fee_estimator: Option<SharedFeeEstimator>) -> MempoolRuntime {
        MempoolRuntime {
            fee_estimator,
            ..self
        }
    }

    /// Whether the chain is current for fee estimation, read for the transactions that enter from
    /// now on.
    pub fn set_chain_currency(&mut self, currency: ChainCurrency) {
        self.chain_currency = currency;
    }

    /// Takes what the mempool `held` noted of the changes just made: nobody has to hold it again for that.
    fn collect_from(&mut self, held: &mut Mempool) {
        self.notes.extend(held.take_estimation_notes());
        self.events.extend(held.take_events());
    }

    /// Hands the estimators what the mempool noted since the last call, in order.
    fn feed_fee_estimator(&mut self) {
        let notes = std::mem::take(&mut self.notes);
        let Some(estimator) = self.fee_estimator.as_ref() else {
            return;
        };
        for note in notes {
            match note {
                EstimationNote::Added(added) => {
                    let info = NewTransactionInfo {
                        txid: added.txid,
                        fee_sats: added.fee_sats,
                        vsize_vbytes: i64::try_from(added.vsize_vbytes).unwrap_or(i64::MAX),
                        entry_height: added.entry_height,
                        admission: AdmissionFacts {
                            limits: added.limits,
                            submission: added.submission,
                            chain: self.chain_currency,
                            parents: added.parents,
                        },
                    };
                    estimator.transaction_added(&info);
                }
                EstimationNote::Removed { txid } => estimator.transaction_removed(&txid),
            }
        }
    }

    /// The estimators' files written once an hour; a failure is logged.
    fn flush_fee_estimates_when_due(&mut self) {
        let Some(estimator) = self.fee_estimator.as_ref() else {
            return;
        };
        if self.last_fee_flush.elapsed() < FEE_FLUSH_INTERVAL {
            return;
        }
        self.last_fee_flush = Instant::now();
        if let Err(error) = estimator.flush() {
            crate::log_error!(
                "estimatefee: Failed to write fee estimates: {error}. Continue anyway."
            );
        }
    }

    /// The tracked transactions counted as unconfirmed, then the files.
    pub fn flush_fee_estimates_at_shutdown(&self) {
        let Some(estimator) = self.fee_estimator.as_ref() else {
            return;
        };
        if let Err(error) = estimator.shutdown_flush() {
            crate::log_error!(
                "estimatefee: Failed to write fee estimates: {error}. Continue anyway."
            );
        }
    }

    /// The mempool estimator's file is read now, the tip known.
    fn read_the_estimator_file(&self, tip_height: u32, tip: &BlockHash) {
        let Some(estimator) = self.fee_estimator.as_ref() else {
            return;
        };
        if let Some(refusal) = estimator.mempool_estimator_file_checked(tip_height, tip) {
            crate::log_info!("estimatefee: {refusal}");
        }
    }

    /// The node tried to load `mempool.dat`.
    fn note_load_tried(&self, outcome: MempoolLoadOutcome) {
        if let Some(estimator) = self.fee_estimator.as_ref() {
            estimator.mempool_load_tried(outcome);
        }
    }

    /// Writes each change of the mempool to the standard output, or not.
    pub fn set_logging(&mut self, logging: EventLogging) {
        self.logging = logging;
    }

    /// A receiver of every change of the mempool from now on, with the mempool sequence numbers.
    pub fn subscribe(&mut self) -> Receiver<MempoolEvent> {
        let (sender, receiver) = mpsc::channel();
        self.listeners.push(sender);
        receiver
    }

    /// Hands the mempool's changes to the listeners, and writes them when logging; a listener gone
    /// is forgotten.
    fn publish_events(&mut self) {
        self.feed_fee_estimator();
        let events = std::mem::take(&mut self.events);
        self.tell_listeners(events);
    }

    /// Tells the listeners what a block just connected threw out of the mempool, and what changed there before it: the block is told next, and
    /// whoever counts the changes by their sequence numbers takes them in order. What the block confirmed waits for the end of the turn: there is
    /// a lot of it, and the miners come first.
    pub(crate) fn tell_changes_before_the_block(&mut self) {
        let is_told_before = |event: &mut MempoolEvent| !event.is_confirmation();
        let told_before: Vec<MempoolEvent> = self.events.extract_if(.., is_told_before).collect();
        self.tell_listeners(told_before);
    }

    fn tell_listeners(&mut self, events: Vec<MempoolEvent>) {
        for event in events {
            if self.logging == EventLogging::Lines {
                log_event(&event);
            }
            self.listeners
                .retain(|listener| listener.send(event).is_ok());
        }
    }

    /// A runtime of its own, with a mempool of `options`, nobody else reading it.
    #[must_use]
    pub fn with_options(options: MempoolOptions) -> MempoolRuntime {
        MempoolRuntime::new(SharedMempool::new(Mempool::new(options)), None)
    }

    /// The mempool, shared.
    #[must_use]
    pub fn shared(&self) -> &SharedMempool {
        &self.shared
    }

    /// The relay, for its readers.
    #[must_use]
    pub fn relay(&self) -> &TransactionRelay {
        &self.relay
    }

    /// Serves the transactions of the follower's most recent block to `getdata` once they left the
    /// mempool.
    pub fn use_most_recent_block(&mut self, cache: crate::most_recent_block::MostRecentBlockCache) {
        self.relay.use_most_recent_block(cache);
    }

    /// Whether the node is in its initial download.
    pub fn set_initial_download(&mut self, is_in_initial_download: bool) {
        self.relay.set_initial_download(is_in_initial_download);
    }

    /// A peer of `kind` completed its handshake: inbound peers relay transactions too; its requests
    /// for transactions are answered within `buffers`, the pool's ([`crate::flow_control`]).
    fn register_peer(
        &mut self,
        peer: PeerId,
        handshake: &PeerHandshake,
        kind: ConnectionKind,
        buffers: PeerBuffers,
    ) {
        if !self.registered_peers.insert(peer) {
            return;
        }
        let version = &handshake.their_version;
        let common_version = version
            .protocol_version
            .min(crate::handshake::NODE_PROTOCOL_VERSION);
        let purpose = if kind.carries_transactions() {
            LinkPurpose::BlocksAndTransactions
        } else {
            LinkPurpose::BlocksAlone
        };
        let info = RelayPeerInfo {
            purpose,
            wants_transactions: version.relay.wants_transactions(),
            relays_by_wtxid: handshake.relays_by_wtxid,
            is_inbound: !kind.is_outbound(),
            services: version.services,
            common_version,
            network_key: 0,
        };
        self.relay.peer_connected(peer, info);
        self.relay.use_buffers(peer, buffers);
    }

    /// Registers the peers connected before the runtime started, and forgets those gone.
    pub fn sync_peers(&mut self, pool: &PeerPool) {
        let connected: BTreeSet<PeerId> = pool.all_connected_peers().into_iter().collect();
        let gone: Vec<PeerId> = self
            .registered_peers
            .difference(&connected)
            .copied()
            .collect();
        for peer in gone {
            // What it said before it left counts all the same.
            if self.put_off.holds_some_of(peer) {
                continue;
            }
            self.registered_peers.remove(&peer);
            self.relay.peer_disconnected(peer);
        }
        self.relay.note_upload_standing(pool.upload_standing());
        for peer in connected {
            let (Some(handshake), Some(kind), Some(buffers)) = (
                pool.handshake_of(peer),
                pool.kind_of(peer),
                pool.buffers_of(peer),
            ) else {
                continue;
            };
            self.register_peer(peer, handshake, kind, buffers);
            self.relay.grant(peer, pool.permissions_of(peer));
            if let Some(filter) = pool.filter_of(peer) {
                self.relay.use_filter(peer, filter);
            }
        }
    }

    /// A relay message from `peer`, which waits for its turn when somebody reads the mempool that it may change, or when
    /// others wait already.
    pub fn take_message(
        &mut self,
        peer: PeerId,
        message: TransactionRelayMessage,
        state: &mut NodeState<'_>,
    ) {
        if !self.put_off.is_empty() {
            self.put_message_off(peer, message, state);
            return;
        }
        if !matches!(message, TransactionRelayMessage::Transaction(_)) {
            let mempool = self.shared.read_in_a_turn();
            let reading = reading_of(&mempool);
            let actions = self
                .relay
                .take_what_changes_nothing(peer, message, &reading);
            drop(mempool);
            apply_actions(state.pool, actions);
            return;
        }
        let shared = self.shared.clone();
        let Some(mut mempool) = shared.write_unless_read(Duration::ZERO) else {
            self.kept_out_since.get_or_insert_with(Instant::now);
            self.put_message_off(peer, message, state);
            return;
        };
        let mut context = RelayContext {
            mempool: &mut mempool,
            accept: accept_context(state.chain),
            now: Instant::now(),
        };
        let actions = self.relay.take_message(peer, message, &mut context);
        self.collect_from(&mut mempool);
        drop(mempool);
        apply_actions(state.pool, actions);
    }

    fn put_message_off(
        &mut self,
        peer: PeerId,
        message: TransactionRelayMessage,
        state: &NodeState<'_>,
    ) {
        let charge_bytes = state.pool.put_message_off(peer, &message);
        self.put_off.push(PutOffMessage {
            peer,
            message,
            charge_bytes,
        });
    }

    /// Announces again, when it is time, the payments given to this node that no peer has asked for: the node may have
    /// been alone when they came, and the peers it has now were told nothing. Those who were are not told twice.
    fn repeat_unheard_payments_when_due(&mut self, pool: &mut PeerPool) {
        let now = Instant::now();
        if now < self.next_repeat_at {
            return;
        }
        self.next_repeat_at = next_repeat_after(now);
        let mempool = self.shared.read_in_a_turn();
        let mut unheard = Vec::new();
        for txid in mempool.unbroadcast_txids() {
            unheard.extend(mempool.entry(&txid).map(|entry| entry.wtxid));
        }
        drop(mempool);
        self.announce_ours(&unheard, pool);
    }

    /// Announces the payments given to this node, to every peer that is connected. One may be since this turn began, and have had
    /// answers already: whoever saw it there and then gave a payment expects it to be told, and this is the only time it is, but for
    /// a repeat ten minutes later at the soonest.
    fn announce_ours(&mut self, wtxids: &[Wtxid], pool: &mut PeerPool) {
        if wtxids.is_empty() {
            return;
        }
        pool.note_who_just_connected();
        self.sync_peers(pool);
        self.relay.announce(wtxids);
    }

    /// One turn: what changes the mempool, unless somebody reads it, then the relay's sends, which only read it too.
    pub fn tick(&mut self, state: &mut NodeState<'_>) {
        self.sync_peers(state.pool);
        self.private_retries.look_when_due();
        self.make_changes(state);
        self.repeat_unheard_payments_when_due(state.pool);
        let shared = self.shared.clone();
        let mempool = shared.read_in_a_turn();
        let actions = self.relay.send_what_is_due(&reading_of(&mempool));
        self.keep_unheard_file(&mempool);
        drop(mempool);
        apply_actions(state.pool, actions);
        self.publish_events();
        self.flush_fee_estimates_when_due();
    }

    /// When the loop goes on without an event: at once while something put off or an orphan to try remains, soon while somebody reads the
    /// mempool that waits for a change, or payments of the last run come back.
    #[must_use]
    pub fn next_turn_at(&self) -> Option<Instant> {
        let now = Instant::now();
        if self.kept_out_since.is_some() {
            return Some(now + LOOK_AGAIN_AFTER);
        }
        let has_more_to_do = !self.put_off.is_empty() || self.relay.has_orphans_to_try();
        if has_more_to_do {
            return Some(now);
        }
        self.payments_back.as_ref().map(PaymentsBack::next_turn_at)
    }

    /// What was put off, the requests, then what the relay has to change. The mempool is not even asked for when there is
    /// nothing of the kind.
    fn make_changes(&mut self, state: &mut NodeState<'_>) {
        if !self.has_changes_to_make() {
            self.kept_out_since = None;
            return;
        }
        let kept_out_for = self
            .kept_out_since
            .map_or(Duration::ZERO, |since| since.elapsed());
        let shared = self.shared.clone();
        let Some(mut mempool) = shared.write_unless_read(kept_out_for) else {
            self.kept_out_since.get_or_insert_with(Instant::now);
            return;
        };
        self.kept_out_since = None;
        let actions = self.take_what_was_put_off(&mut mempool, state);
        let to_announce = self.serve_requests(&mut mempool, state.chain);
        self.private_retries
            .judge_some(&mut mempool, accept_context(state.chain));
        self.relay.make_changes(&mut RelayContext {
            mempool: &mut mempool,
            accept: accept_context(state.chain),
            now: Instant::now(),
        });
        let outcome = self.bring_some_back(&mut mempool, state.chain);
        self.mark_unheard_payments(&mut mempool);
        self.collect_from(&mut mempool);
        check_when_due(&mempool, state.chain);
        drop(mempool);
        if let Some(outcome) = outcome {
            self.end_payments_back(outcome);
        }
        self.announce_ours(&to_announce, state.pool);
        apply_actions(state.pool, actions);
    }

    fn has_changes_to_make(&mut self) -> bool {
        self.look_at_the_next_request();
        self.next_request.is_some()
            || !self.put_off.is_empty()
            || self.private_retries.has_some_to_judge()
            || self.relay.has_changes_to_make()
            || self
                .payments_back
                .as_ref()
                .is_some_and(PaymentsBack::is_due)
    }

    /// Some of the payments that the last run left, last of all in the turn; how it ended, once it has.
    fn bring_some_back(
        &mut self,
        held: &mut Mempool,
        chain: &dyn ChainView,
    ) -> Option<MempoolLoadOutcome> {
        let payments_back = self.payments_back.as_mut()?;
        if !payments_back.is_due() {
            return None;
        }
        payments_back.go_on(held, chain)
    }

    /// The messages put off, in their order, as many as one turn has time for.
    fn take_what_was_put_off(
        &mut self,
        held: &mut Mempool,
        state: &NodeState<'_>,
    ) -> Vec<RelayAction> {
        let started_at = Instant::now();
        let mut actions = Vec::new();
        let mut taken_count: usize = 0;
        while let Some(put_off) = self.put_off.take_first() {
            taken_count = taken_count.saturating_add(1);
            let mut context = RelayContext {
                mempool: &mut *held,
                accept: accept_context(state.chain),
                now: Instant::now(),
            };
            actions.extend(
                self.relay
                    .take_message(put_off.peer, put_off.message, &mut context),
            );
            state
                .pool
                .take_message_put_off(put_off.peer, put_off.charge_bytes);
            let has_no_time_left = started_at.elapsed() >= self.put_off_time_per_turn;
            if has_no_time_left && taken_count >= FEWEST_TAKEN_PER_TURN {
                break;
            }
        }
        actions
    }

    fn look_at_the_next_request(&mut self) {
        if self.next_request.is_none() {
            let request = self
                .requests
                .as_ref()
                .and_then(|waiting| waiting.try_recv().ok());
            self.next_request = request.map(|request| (request, self.put_off.next_place()));
        }
    }

    /// The requests waiting, each once what was put off before it is taken, at most [`MAX_REQUESTS_PER_TURN`]; the payments to
    /// announce for them.
    fn serve_requests(&mut self, held: &mut Mempool, chain: &dyn ChainView) -> Vec<Wtxid> {
        let mut to_announce = Vec::new();
        for _ in 0..MAX_REQUESTS_PER_TURN {
            self.look_at_the_next_request();
            let is_its_turn =
                |(_, place): &mut (MempoolRequest, PlaceInLine)| self.put_off.has_come_to(*place);
            let Some((request, _place)) = self.next_request.take_if(is_its_turn) else {
                break;
            };
            let effects = serve_request(held, request, accept_context(chain));
            to_announce.extend(effects.to_announce);
        }
        to_announce
    }

    /// A block left the active chain, with what is known of its `scripts`: its transactions wait to come back, and the mempool
    /// loses what spends those the wait's memory bound evicts.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] from the mempool's bookkeeping.
    pub fn block_disconnected(
        &mut self,
        block: &IdentifiedBlock,
        scripts: BlockScripts,
    ) -> Result<(), MempoolFault> {
        self.wait_to_come_back(block, scripts, None)
    }

    /// The same for a block that the operator refuses, the last of a chain that ends at `height_under_it` without it: its transactions come back with that
    /// height, whatever blocks leave after it.
    ///
    /// # Errors
    ///
    /// Those of [`MempoolRuntime::block_disconnected`].
    pub fn block_refused(
        &mut self,
        block: &IdentifiedBlock,
        scripts: BlockScripts,
        height_under_it: u32,
    ) -> Result<(), MempoolFault> {
        self.wait_to_come_back(block, scripts, Some(height_under_it))
    }

    fn wait_to_come_back(
        &mut self,
        block: &IdentifiedBlock,
        scripts: BlockScripts,
        entry_height: Option<u32>,
    ) -> Result<(), MempoolFault> {
        let mut transactions = Vec::with_capacity(block.identifiers().len());
        for (transaction, identifiers) in block.block().transactions.iter().zip(block.identifiers())
        {
            transactions.push(DisconnectedTransaction {
                transaction: transaction.clone(),
                raw_bytes: transaction.encode(TransactionEncoding::WithWitness),
                txid: identifiers.txid,
                entry_height,
            });
        }
        let evicted = self.disconnected.add_block(transactions);
        self.relay.block_disconnected();
        // The coins the block's transactions created leave the chain: no coin the mempool kept from
        // it may be read as confirmed any more ([`Mempool::release_confirmed_coins`]).
        let shared = self.shared.clone();
        let mut mempool = shared.write();
        mempool.release_confirmed_coins();
        mempool
            .shared_script_cache()
            .note_block_left(block, scripts);
        if evicted.is_empty() {
            return Ok(());
        }
        mempool.remove_spenders_of_evicted(&evicted)?;
        self.collect_from(&mut mempool);
        drop(mempool);
        self.publish_events();
        Ok(())
    }

    /// A block left the active chain, and its transactions do not come back: the mempool loses what
    /// spends their outputs.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] from the mempool's bookkeeping.
    pub fn block_left_for_good(&mut self, block: &IdentifiedBlock) -> Result<(), MempoolFault> {
        self.relay.block_disconnected();
        let mut lost = Vec::with_capacity(block.identifiers().len());
        for identifiers in block.identifiers() {
            lost.push(identifiers.txid);
        }
        let shared = self.shared.clone();
        let mut mempool = shared.write();
        mempool.release_confirmed_coins();
        mempool.remove_spenders_of_evicted(&lost)?;
        self.collect_from(&mut mempool);
        drop(mempool);
        self.publish_events();
        Ok(())
    }

    /// A block joined the active chain at `height`.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] from the mempool's bookkeeping.
    pub fn block_connected(
        &mut self,
        block: &IdentifiedBlock,
        height: u32,
    ) -> Result<(), MempoolFault> {
        let follow_up = self.remove_for_block(block, height)?;
        self.finish_block_connected(block, &follow_up);
        Ok(())
    }

    /// The part of [`MempoolRuntime::block_connected`] done before the new tip is told.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] from the mempool's bookkeeping.
    pub fn remove_for_block(
        &mut self,
        block: &IdentifiedBlock,
        height: u32,
    ) -> Result<BlockFollowUp, MempoolFault> {
        let shared = self.shared.clone();
        self.remove_for_block_from(&mut shared.write(), block, height)
    }

    /// [`MempoolRuntime::remove_for_block`] on the mempool already `held` for the change: nobody has read it since
    /// the block was made the tip.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] from the mempool's bookkeeping.
    pub fn remove_for_block_from(
        &mut self,
        held: &mut Mempool,
        block: &IdentifiedBlock,
        height: u32,
    ) -> Result<BlockFollowUp, MempoolFault> {
        // The txids the block's decoding hashed: none is hashed again here.
        let mut txids = Vec::with_capacity(block.identifiers().len());
        for identifiers in block.identifiers() {
            txids.push(identifiers.txid);
        }
        let transactions = &block.block().transactions;
        let pairs = transactions.iter().zip(txids.iter().copied());
        let removal = held.remove_for_block(pairs, height, unix_now_seconds())?;
        held.count_new_tip();
        self.forget_unheard_payments(&txids);
        self.collect_from(held);
        if self.has_payments_to_return() {
            self.disconnected.remove_for_block(&txids);
            held.shared_script_cache().forget_block(block);
        }
        Ok(BlockFollowUp {
            height,
            confirmed_entries: removal.confirmed_entries,
        })
    }

    /// What the validation queue tells its subscribers once the tip is notified.
    pub fn finish_block_connected(&mut self, block: &IdentifiedBlock, follow_up: &BlockFollowUp) {
        self.feed_fee_estimator();
        self.tell_fee_estimator_of_block(
            block.block(),
            follow_up.height,
            &follow_up.confirmed_entries,
        );
        self.relay.block_connected_identified(block);
        self.relay.tip_changed();
    }

    fn tell_fee_estimator_of_block(
        &self,
        block: &Block,
        height: u32,
        confirmed: &[std::sync::Arc<crate::mempool::entry::MempoolEntry>],
    ) {
        let Some(estimator) = self.fee_estimator.as_ref() else {
            return;
        };
        let mut removed = Vec::with_capacity(confirmed.len());
        for entry in confirmed {
            removed.push(RemovedTransactionInfo {
                txid: entry.txid,
                fee_sats: entry.fee_sats,
                vsize_vbytes: i64::try_from(entry.vsize_vbytes).unwrap_or(i64::MAX),
                entry_height: entry.entry_height,
                weight_units: entry.weight_units,
            });
        }
        let facts = ConnectedBlockFacts {
            block_hash: block.header.block_hash(),
            height,
            weight_without_coinbase_units: weight_without_coinbase(block),
        };
        estimator.block_connected(facts, &removed);
        crate::log_debug!(
            crate::logging::LogCategory::EstimateFee,
            "estimatefee: block {height}: {} of its {} transactions came from the mempool",
            removed.len(),
            block.transactions.len().saturating_sub(1)
        );
    }

    /// Whether blocks were disconnected whose transactions are still to come back.
    #[must_use]
    pub fn has_payments_to_return(&self) -> bool {
        !self.disconnected.is_empty()
    }

    /// The end of a chain activation: if blocks were disconnected, their transactions come back.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] from the mempool's bookkeeping.
    pub fn after_activation(&mut self, chain: &dyn ChainView) -> Result<(), MempoolFault> {
        if self.disconnected.is_empty() {
            return Ok(());
        }
        let shared = self.shared.clone();
        let mut mempool = shared.write();
        let context = accept_context(chain);
        let updated = mempool.update_for_reorganisation(
            &mut self.disconnected,
            Resurrection::AddBack,
            context,
        );
        self.collect_from(&mut mempool);
        check_when_due(&mempool, chain);
        updated
    }
}

impl MempoolRuntime {
    /// Compares the mempool with itself and with the coins of `chain` after blocks that only came: none of its payments has to come back.
    pub fn check_after_blocks(&self, chain: &dyn ChainView) {
        check_when_due(&self.shared.read_in_a_turn(), chain);
    }
}

/// Compares `mempool` with itself and with the coins of `chain`, as often as `-checkmempool` asks; the node stops when it is broken.
fn check_when_due(mempool: &Mempool, chain: &dyn ChainView) {
    if mempool.options().check_pace.is_due() {
        stop_if_broken("MEMPOOL", mempool.check(chain));
    }
}

/// What a block's connection leaves for after the tip is notified
/// ([`MempoolRuntime::finish_block_connected`]).
#[derive(Debug, Clone)]
pub struct BlockFollowUp {
    height: u32,
    confirmed_entries: Vec<std::sync::Arc<crate::mempool::entry::MempoolEntry>>,
}

impl MempoolRuntime {
    /// Writes the mempool to the file at `path`.
    ///
    /// # Errors
    ///
    /// [`PersistenceError`].
    pub fn write_file(&self, path: &Path) -> Result<(), PersistenceError> {
        self.shared.write_file(path)
    }
}

/// One line for a change of the mempool.
fn log_event(event: &MempoolEvent) {
    match event {
        MempoolEvent::Added {
            txid,
            wtxid,
            sequence,
        } => crate::log_debug!(
            crate::logging::LogCategory::Mempool,
            "added {txid} (wtxid {wtxid}), sequence {sequence}"
        ),
        MempoolEvent::Removed {
            txid,
            reason,
            sequence,
            ..
        } => crate::log_debug!(
            crate::logging::LogCategory::Mempool,
            "removed {txid} ({}), sequence {sequence}",
            reason.name()
        ),
    }
}

/// What the relay needs of the mempool it only reads.
fn reading_of(mempool: &Mempool) -> RelayReading<'_> {
    RelayReading {
        mempool,
        now: Instant::now(),
        now_seconds: unix_now_seconds(),
    }
}

/// The acceptance context at the clock's present.
fn accept_context(chain: &dyn ChainView) -> AcceptContext<'_> {
    AcceptContext {
        chain,
        now_seconds: unix_now_seconds(),
    }
}

/// Sends what the relay asks to the pool, and leaves the peers it asks to leave.
fn apply_actions(pool: &mut PeerPool, actions: Vec<RelayAction>) {
    for action in actions {
        match action {
            RelayAction::Send { peer, message } => {
                // A peer gone meanwhile is reported by its own event.
                let _was_sent = pool.send(peer, message);
            }
            RelayAction::Disconnect { peer, reason } => {
                pool.drop_peer(peer, DropCause::TransactionRelay(reason));
            }
            RelayAction::NoteTransaction { peer } => pool.record_novel_transaction(peer),
        }
    }
}

/// The weight of `block`'s transactions after the coinbase, by the `primitives` crate's one rule of
/// weight (BIP141).
fn weight_without_coinbase(block: &Block) -> u64 {
    let mut weight_units: u64 = 0;
    for transaction in block.transactions.iter().skip(1) {
        let base = transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness);
        let total = transaction.encoded_size_bytes(TransactionEncoding::WithWitness);
        let transaction_weight = weight_units_from_sizes(base, total);
        weight_units = weight_units.saturating_add(transaction_weight);
    }
    weight_units
}

#[cfg(test)]
#[path = "mempool_runtime/kept_file_tests.rs"]
mod kept_file_tests;
#[cfg(test)]
#[path = "mempool_runtime/payments_back_tests.rs"]
mod payments_back_tests;
#[cfg(test)]
#[path = "mempool_runtime/turns_tests.rs"]
mod turns_tests;
#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{IdentifiedBlock, OutPoint, Transaction};
    use bitcoin2050_script::ScriptFlags;

    use super::MempoolRuntime;
    use crate::mempool::accept::AcceptArguments;
    use crate::mempool::options::MempoolOptions;
    use crate::mempool::script_cache::BlockScripts;
    use crate::test_blocks::genesis_header;
    use crate::test_mempool::{
        FEE_SATS, NOW_SECONDS, TEST_COIN_VALUE_SATS, TIP_HEIGHT, TestChain, bytes_of,
        confirmed_outpoint, context_on, spending,
    };
    use crate::tx_relay::GenTxid;
    use crate::tx_relay::download::ReconsiderableRefusals;

    /// `transactions` in a block with the identifiers its decoding would hash.
    pub(super) fn identified_block_of(transactions: Vec<Transaction>) -> IdentifiedBlock {
        let mut identifiers = Vec::with_capacity(transactions.len());
        for transaction in &transactions {
            identifiers.push(transaction.identifiers());
        }
        let block = bitcoin2050_primitives::Block {
            header: genesis_header(),
            transactions,
        };
        IdentifiedBlock::from_parts(block, identifiers).unwrap()
    }

    /// A runtime whose mempool holds `held`, accepted on `chain`.
    fn runtime_holding(chain: &TestChain, held: &[&Transaction]) -> MempoolRuntime {
        let runtime = MempoolRuntime::with_options(MempoolOptions::default());
        for transaction in held {
            runtime
                .shared()
                .write()
                .accept_transaction(
                    (*transaction).clone(),
                    bytes_of(transaction),
                    context_on(chain),
                    &AcceptArguments::single(NOW_SECONDS),
                )
                .unwrap();
        }
        runtime
    }

    /// Whether the relay would leave an announcement of `transaction` unrequested, as one it
    /// already has.
    fn relay_has(runtime: &MempoolRuntime, transaction: &Transaction) -> bool {
        let mempool = runtime.shared().read();
        let txid = transaction.identifiers().txid;
        runtime.relay().download.already_have(
            GenTxid::Txid(txid),
            ReconsiderableRefusals::Ignored,
            &mempool,
        )
    }

    /// The block's transactions leave the mempool at once, before its subscribers hear of the
    /// block.
    #[test]
    fn passing_the_blocks_transactions_leave_the_mempool_at_once() {
        let chain = TestChain::with_coins(1);
        let confirmed = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let mut runtime = runtime_holding(&chain, &[&confirmed]);

        runtime
            .remove_for_block(&identified_block_of(vec![confirmed.clone()]), 501)
            .unwrap();

        let txid = confirmed.identifiers().txid;
        assert!(!runtime.shared().read().contains_txid(&txid));
    }

    /// A mempool transaction in conflict with the block leaves at once too.
    #[test]
    fn breaking_a_transaction_in_conflict_with_the_block_leaves_at_once() {
        let chain = TestChain::with_coins(1);
        let held = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let rival = spending(
            &[confirmed_outpoint(0)],
            &[TEST_COIN_VALUE_SATS - 2 * FEE_SATS],
        );
        let mut runtime = runtime_holding(&chain, &[&held]);

        runtime
            .remove_for_block(&identified_block_of(vec![rival]), 501)
            .unwrap();

        assert!(runtime.shared().read().is_empty());
    }

    /// Before the follow-up, the relay has not heard of the block: a transaction the block
    /// confirmed is not yet known to it as confirmed.
    #[test]
    fn neutral_the_relay_hears_of_the_block_only_with_the_follow_up() {
        let chain = TestChain::with_coins(1);
        let confirmed = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let mut runtime = runtime_holding(&chain, &[&confirmed]);
        let block = identified_block_of(vec![confirmed.clone()]);

        let follow_up = runtime.remove_for_block(&block, 501).unwrap();
        let before_follow_up = relay_has(&runtime, &confirmed);
        runtime.finish_block_connected(&block, &follow_up);

        assert!(!before_follow_up);
        assert!(relay_has(&runtime, &confirmed));
    }

    /// The other way: the block disconnected after its connection puts its transaction back once
    /// the activation ends, and the relay forgets it as confirmed.
    #[test]
    fn inverse_a_block_disconnected_after_its_connection_brings_its_transaction_back() {
        let chain = TestChain::with_coins(1);
        let confirmed = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let mut runtime = runtime_holding(&chain, &[&confirmed]);
        let block = identified_block_of(vec![confirmed.clone()]);
        runtime.block_connected(&block, 501).unwrap();

        runtime
            .block_disconnected(&block, BlockScripts::Unknown)
            .unwrap();
        runtime.after_activation(&chain).unwrap();

        let txid = confirmed.identifiers().txid;
        assert!(runtime.shared().read().contains_txid(&txid));
    }

    /// Two blocks refused by the operator, one after the other: each payment comes back with the height of the chain that its own block left. After a
    /// change of branch, all have that of the chain at the end.
    #[test]
    fn derived_a_payment_of_a_refused_block_has_the_height_under_that_block() {
        let chain = TestChain::with_coins(2);
        let payments = [0_u8, 1].map(|coin| {
            let amount_sats = TEST_COIN_VALUE_SATS - FEE_SATS;
            spending(&[confirmed_outpoint(coin)], &[amount_sats])
        });
        let blocks = payments
            .clone()
            .map(|payment| identified_block_of(vec![payment]));
        let heights_of = |runtime: &MempoolRuntime| {
            let mempool = runtime.shared().read();
            payments.clone().map(|payment| {
                mempool
                    .entry(&payment.identifiers().txid)
                    .unwrap()
                    .entry_height
            })
        };

        let mut after_refusals = runtime_holding(&chain, &[]);
        for (block, height_under_it) in [(&blocks[1], 501), (&blocks[0], 500)] {
            after_refusals
                .block_refused(block, BlockScripts::Unknown, height_under_it)
                .unwrap();
        }
        after_refusals.after_activation(&chain).unwrap();
        let mut after_a_branch = runtime_holding(&chain, &[]);
        for block in [&blocks[1], &blocks[0]] {
            after_a_branch
                .block_disconnected(block, BlockScripts::Unknown)
                .unwrap();
        }
        after_a_branch.after_activation(&chain).unwrap();

        assert_eq!(heights_of(&after_refusals), [500, 501]);
        assert_eq!(heights_of(&after_a_branch), [TIP_HEIGHT; 2]);
    }

    /// From one branch to the other: the scripts of the block that leaves are known to the block that takes its place, and to
    /// no other once that one is connected.
    #[test]
    fn derived_the_scripts_of_a_block_that_left_are_known_until_its_payments_are_confirmed_again() {
        let chain = TestChain::with_coins(2);
        let coinbase = spending(&[confirmed_outpoint(1)], &[TEST_COIN_VALUE_SATS]);
        let payment = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let block = identified_block_of(vec![coinbase, payment.clone()]);
        let mut runtime = runtime_holding(&chain, &[]);
        let cache = runtime.shared().read().shared_script_cache();
        let rules = ScriptFlags::POST_TAPROOT;
        let is_known = || cache.read().contains(payment.identifiers().wtxid, rules);
        runtime.block_connected(&block, 501).unwrap();
        assert!(!is_known());

        runtime
            .block_disconnected(&block, BlockScripts::PassedUnder(rules))
            .unwrap();
        assert!(is_known());
        runtime.block_connected(&block, 501).unwrap();

        assert!(!is_known());
    }

    /// The transactions of a block left for good do not come back, and take with them what spends
    /// their outputs.
    #[test]
    fn breaking_a_block_left_for_good_takes_the_spenders_of_its_transactions() {
        let chain = TestChain::with_coins(1);
        let parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let parent_output = OutPoint {
            txid: parent.identifiers().txid,
            output_index: 0,
        };
        let child = spending(&[parent_output], &[TEST_COIN_VALUE_SATS - 2 * FEE_SATS]);
        let mut runtime = runtime_holding(&chain, &[&parent, &child]);
        let block = identified_block_of(vec![parent]);
        runtime.block_connected(&block, 501).unwrap();
        assert_eq!(runtime.shared().read().len(), 1);

        runtime.block_left_for_good(&block).unwrap();
        runtime.after_activation(&chain).unwrap();

        assert!(runtime.shared().read().is_empty());
    }

    /// Done in two parts, the connection leaves the mempool and the relay as the whole hook leaves
    /// them.
    #[test]
    fn derived_the_two_parts_leave_the_state_the_whole_hook_leaves() {
        let chain = TestChain::with_coins(2);
        let confirmed = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let staying = spending(&[confirmed_outpoint(1)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let block = identified_block_of(vec![confirmed.clone()]);
        let mut whole = runtime_holding(&chain, &[&confirmed, &staying]);
        let mut in_parts = runtime_holding(&chain, &[&confirmed, &staying]);

        whole.block_connected(&block, 501).unwrap();
        let follow_up = in_parts.remove_for_block(&block, 501).unwrap();
        in_parts.finish_block_connected(&block, &follow_up);

        assert_eq!(
            whole.shared().read().txids(),
            in_parts.shared().read().txids()
        );
        assert_eq!(
            relay_has(&whole, &confirmed),
            relay_has(&in_parts, &confirmed)
        );
    }
}
