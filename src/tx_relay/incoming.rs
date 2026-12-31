//! The transaction messages a peer sends, handled.

use crate::compact_receipt::MAX_BLOCKS_IN_FLIGHT_PER_PEER;
use bitcoin2050_primitives::constants::MAX_MONEY_SATS;
use std::collections::HashSet;
use std::sync::Arc;

use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::constants::MAX_INVENTORY_ENTRIES;
use bitcoin2050_p2p::message::{InventoryEntry, InventoryList, MessageFrame, NetworkMessage};
use bitcoin2050_primitives::{ByteReader, Hash256, Transaction, TransactionEncoding, Txid};

use super::download::{
    Attempt, MAX_PEER_TX_ANNOUNCEMENTS, OneParentOneChild, ReceivedTransaction, Refusal,
};
use super::{
    ExtraTransaction, GenTxid, MSG_TX, MSG_WITNESS_TX, MSG_WTX, RelayAction, RelayDisconnection,
    TransactionRelay, TransactionRelayMessage, is_transaction_inventory,
};
use crate::clock::Instant;
use crate::flow_control::queued_size_bytes;
use crate::logging::LogCategory;
use crate::mempool::Mempool;
use crate::mempool::accept::{AcceptArguments, AcceptContext, AcceptFailure, Rejection};
use crate::mempool::entry::MempoolEntry;
use crate::mempool::package::{PackageTransaction, PackageTransactionResult};
use crate::mempool::reject::RejectClass;
use crate::message_log::{line_of_unread_message, reason_not_to_read};
use crate::peer_pool::PeerId;

/// The `tx` message's type name.
pub const TX_COMMAND: &str = "tx";
/// What one transaction entry of a `getdata` counts in the peer's receive buffer while it waits for
/// its answer: its size in memory.
const QUEUED_ENTRY_BYTES: usize = size_of::<InventoryEntry>();
/// The memory above which a refused transaction is not kept for compact blocks.
const MAX_EXTRA_TRANSACTION_USAGE_BYTES: u64 = 100_000;

/// What message handling reads and changes besides the relay.
pub struct RelayContext<'context> {
    pub mempool: &'context mut Mempool,
    /// The chain, the verifier and the clock of acceptance.
    pub accept: AcceptContext<'context>,
    /// The relay's clock.
    pub now: Instant,
}

impl RelayContext<'_> {
    /// The same, for what only reads.
    pub(super) fn reading(&self) -> RelayReading<'_> {
        RelayReading {
            mempool: self.mempool,
            now: self.now,
            now_seconds: self.accept.now_seconds,
        }
    }
}

/// What the relay needs where it changes nothing in the mempool: somebody else may read it meanwhile.
pub struct RelayReading<'reading> {
    pub mempool: &'reading Mempool,
    /// The relay's clock.
    pub now: Instant,
    /// The clock of acceptance, in seconds since 1970.
    pub now_seconds: i64,
}

impl TransactionRelay {
    /// Handles one message of `peer`; returns what to send and whom to leave.
    pub fn take_message(
        &mut self,
        peer: PeerId,
        message: TransactionRelayMessage,
        context: &mut RelayContext<'_>,
    ) -> Vec<RelayAction> {
        if !matches!(message, TransactionRelayMessage::Transaction(_)) {
            let actions = self.take_what_changes_nothing(peer, message, &context.reading());
            self.forget_those_asked_for(context.mempool);
            return actions;
        }
        if let Some(refusal) = self.refusal_of(peer, &message) {
            return refusal;
        }
        let mut actions = Vec::new();
        if let TransactionRelayMessage::Transaction(payload) = message {
            if self.take_transaction(peer, payload, context) {
                actions.push(RelayAction::NoteTransaction { peer });
            }
            self.try_orphans_after_a_transaction(peer, context);
        }
        actions
    }

    /// What is done of `message` instead of taking it: nothing for a peer that left, and a peer that says what its link is
    /// not for is left.
    fn refusal_of(
        &self,
        peer: PeerId,
        message: &TransactionRelayMessage,
    ) -> Option<Vec<RelayAction>> {
        if !self.has_peer(peer) {
            return Some(Vec::new());
        }
        let reason = self.breach_of_a_blocks_link(peer, message)?;
        crate::log_debug!(
            LogCategory::Net,
            "{reason}, disconnecting peer={}",
            peer.number()
        );
        Some(vec![RelayAction::Disconnect { peer, reason }])
    }

    /// [`TransactionRelay::take_message`] for every message but a transaction, which alone changes the mempool: that a peer
    /// asked for a payment is noted, for [`TransactionRelay::make_changes`].
    pub(crate) fn take_what_changes_nothing(
        &mut self,
        peer: PeerId,
        message: TransactionRelayMessage,
        reading: &RelayReading<'_>,
    ) -> Vec<RelayAction> {
        if let Some(refusal) = self.refusal_of(peer, &message) {
            return refusal;
        }
        let mut actions = Vec::new();
        match message {
            TransactionRelayMessage::Inventory(entries) => {
                self.take_inventory(peer, &entries, reading);
            }
            TransactionRelayMessage::Transaction(_) => {}
            TransactionRelayMessage::NotFound(entries) => self.take_not_found(peer, &entries),
            TransactionRelayMessage::FeeFilter(rate) => self.take_fee_filter(peer, rate),
            TransactionRelayMessage::GetData(entries) => {
                self.queue_get_data(peer, &entries);
                actions.extend(self.answer_queued_get_data(peer, reading.mempool));
            }
            TransactionRelayMessage::MempoolRequest => {
                actions.extend(self.answer_mempool_request(peer, reading.mempool));
            }
            TransactionRelayMessage::FilterChanged(Ok(())) => {
                if let Some(relay_peer) = self.peers.get_mut(&peer) {
                    // One that wanted no payment waited for this.
                    relay_peer.info.wants_transactions = true;
                }
            }
            TransactionRelayMessage::FilterChanged(Err(fault)) => {
                actions.push(RelayAction::Disconnect {
                    peer,
                    reason: RelayDisconnection::BadFilter(fault),
                });
            }
            TransactionRelayMessage::BloomFilter(command) => {
                actions.push(RelayAction::Disconnect {
                    peer,
                    reason: RelayDisconnection::BloomFilterWithoutBloom(command),
                });
            }
        }
        actions
    }

    /// Tells `peer` of all the payments that wait (BIP35), when it may ask for them.
    fn answer_mempool_request(&mut self, peer: PeerId, mempool: &Mempool) -> Vec<RelayAction> {
        match self.refusal_of_a_mempool_request(peer) {
            Some(reason) => vec![RelayAction::Disconnect { peer, reason }],
            None => self.announce_the_mempool_to(peer, mempool),
        }
    }

    /// Why `peer` may not ask for all the payments that wait. One that the operator lets may at any time; one that may give a
    /// filter, as long as the node sends less than it may in a day.
    fn refusal_of_a_mempool_request(&self, peer: PeerId) -> Option<RelayDisconnection> {
        let relay_peer = self.peers.get(&peer);
        if relay_peer.is_some_and(|known| known.permissions.may_ask_for_the_mempool()) {
            return None;
        }
        let may_give_a_filter = relay_peer.is_some_and(|known| known.filter.is_some());
        if !may_give_a_filter {
            return Some(RelayDisconnection::MempoolRequestWithoutBloom);
        }
        self.is_upload_limit_reached
            .then_some(RelayDisconnection::MempoolRequestPastTheUploadLimit)
    }

    /// What `message` says of a transaction, when none is taken from `peer`.
    fn breach_of_a_blocks_link(
        &self,
        peer: PeerId,
        message: &TransactionRelayMessage,
    ) -> Option<RelayDisconnection> {
        let relay_peer = self.peers.get(&peer)?;
        if !self.takes_nothing_from(relay_peer) {
            return None;
        }
        match message {
            TransactionRelayMessage::Transaction(_) => {
                Some(RelayDisconnection::TransactionOnABlocksLink)
            }
            TransactionRelayMessage::Inventory(entries) => {
                let relays_by_wtxid = relay_peer.info.relays_by_wtxid;
                let mut named = entries.iter();
                let named = named.find(|entry| is_announcement(entry, relays_by_wtxid))?;
                Some(RelayDisconnection::AnnouncedOnABlocksLink { hash: named.hash })
            }
            TransactionRelayMessage::NotFound(_)
            | TransactionRelayMessage::FeeFilter(_)
            | TransactionRelayMessage::GetData(_)
            | TransactionRelayMessage::MempoolRequest
            | TransactionRelayMessage::FilterChanged(_)
            | TransactionRelayMessage::BloomFilter(_) => None,
        }
    }

    /// `inv`: each transaction entry of the kind the peer relays by, once, marked known, then
    /// announced to the download, outside the initial download.
    fn take_inventory(
        &mut self,
        peer: PeerId,
        entries: &[InventoryEntry],
        reading: &RelayReading<'_>,
    ) {
        let Some(relays_by_wtxid) = self
            .peers
            .get(&peer)
            .map(|relay_peer| relay_peer.info.relays_by_wtxid)
        else {
            return;
        };
        let mut seen: HashSet<(bool, Hash256)> = HashSet::new();
        for entry in entries {
            if !is_announcement(entry, relays_by_wtxid)
                || !seen.insert((entry.kind == MSG_WTX, entry.hash))
            {
                continue;
            }
            self.add_known(peer, entry.hash);
            if !self.is_in_initial_download {
                let announced = GenTxid::of_inventory(entry);
                let is_known =
                    self.download
                        .add_announcement(peer, announced, reading.now, reading.mempool);
                log_announcement(peer, entry, is_known);
            }
        }
    }

    /// `tx`: decoded, marked known, then judged alone, or with a child as a package. Whether the
    /// mempool took it, judged alone.
    fn take_transaction(
        &mut self,
        peer: PeerId,
        mut payload: Vec<u8>,
        context: &mut RelayContext<'_>,
    ) -> bool {
        if self.is_in_initial_download {
            return false;
        }
        let mut reader = ByteReader::new(&payload);
        let transaction = match Transaction::decode(&mut reader) {
            Ok(transaction) => transaction,
            Err(error) => {
                let reason = reason_not_to_read(&error);
                let who = format!("peer={}", peer.number());
                let line = line_of_unread_message(TX_COMMAND, payload.len(), &reason, &who);
                crate::log_debug!(LogCategory::Net, "{line}");
                return false;
            }
        };
        // Nodes ignore what follows the last field of a message: it is neither a fault nor a part of the transaction. It goes no further, and its
        // memory is given back: these bytes are kept as long as the transaction waits.
        let transaction_size_bytes = reader.consumed_bytes();
        if transaction_size_bytes < payload.len() {
            payload.truncate(transaction_size_bytes);
            payload.shrink_to_fit();
        }
        let identifiers = transaction.identifiers();
        let received = ReceivedTransaction {
            transaction: Arc::new(transaction),
            raw_bytes: Arc::new(payload),
            txid: identifiers.txid,
            wtxid: identifiers.wtxid,
        };
        let relays_by_wtxid = self
            .peers
            .get(&peer)
            .is_some_and(|relay_peer| relay_peer.info.relays_by_wtxid);
        let known_hash = if relays_by_wtxid {
            *received.wtxid.as_hash()
        } else {
            *received.txid.as_hash()
        };
        self.add_known(peer, known_hash);
        self.note_come_back(peer, &received);
        let (should_validate, package) =
            self.download
                .received_transaction(peer, &received, context.mempool);
        if !should_validate {
            if let Some(package) = package {
                self.try_package(&package, context);
            }
            self.relay_again(peer, &received, context.mempool);
            return false;
        }
        self.judge_alone(peer, &received, context, Attempt::FirstReceipt);
        context.mempool.entry_by_wtxid(&received.wtxid).is_some()
    }

    /// A payment that the node had already is told to its peers again when it comes from one with the
    /// `forcerelay` permission: the node is its way to the others.
    fn relay_again(&mut self, peer: PeerId, received: &ReceivedTransaction, mempool: &Mempool) {
        if !self.permissions_of(peer).relays_again() {
            return;
        }
        let (txid, wtxid, number) = (received.txid, received.wtxid, peer.number());
        if mempool.entry_by_wtxid(&wtxid).is_some() {
            crate::log_info!("Force relaying tx {txid} (wtxid={wtxid}) from peer={number}");
            self.announce(&[wtxid]);
        } else {
            crate::log_info!(
                "Not relaying non-mempool transaction {txid} (wtxid={wtxid}) from forcerelay peer={number}"
            );
        }
    }

    /// Judges a transaction, and returns whether it was decided (accepted, or refused for another
    /// reason than missing inputs).
    pub(crate) fn judge_alone(
        &mut self,
        peer: PeerId,
        received: &ReceivedTransaction,
        context: &mut RelayContext<'_>,
        attempt: Attempt,
    ) -> bool {
        let arguments = AcceptArguments::single(context.accept.now_seconds);
        let outcome = context.mempool.accept_transaction(
            Transaction::clone(&received.transaction),
            Vec::clone(&received.raw_bytes),
            context.accept,
            &arguments,
        );
        match outcome {
            Ok(accepted) => {
                self.on_accepted(received, &accepted.replaced);
                true
            }
            Err(AcceptFailure::Rejected(rejection)) => {
                log_refusal(peer, &rejection);
                let class = rejection.reason.class();
                let refusal = Refusal {
                    received,
                    class,
                    peer,
                    attempt,
                };
                if let Some(package) = self.on_refused(refusal, context) {
                    self.try_package(&package, context);
                }
                class != RejectClass::MissingInputs
            }
            Err(AcceptFailure::Fault(fault)) => {
                // A fault of the node's own, never the peer's: said, not swallowed.
                crate::log_warning!("mempool fault on transaction {}: {fault}", received.wtxid);
                false
            }
        }
    }

    /// The download forgets it, its orphans are retried, it is announced, and what it replaced is
    /// kept for compact blocks.
    fn on_accepted(&mut self, received: &ReceivedTransaction, replaced: &[Arc<MempoolEntry>]) {
        self.download.mempool_accepted(&received.transaction);
        self.announce(&[received.wtxid]);
        for entry in replaced {
            self.keep_for_compact_blocks(ExtraTransaction::Replaced(Arc::clone(entry)));
        }
    }

    /// The download's verdict on the refusal; returns the package to try, if any.
    fn on_refused(
        &mut self,
        refusal: Refusal<'_>,
        context: &RelayContext<'_>,
    ) -> Option<OneParentOneChild> {
        let after = self
            .download
            .mempool_rejected(refusal, context.now, context.mempool);
        let received = refusal.received;
        let usage = crate::mempool::usage::transaction_inner_usage(&received.transaction);
        if after.keep_for_compact_blocks && usage < MAX_EXTRA_TRANSACTION_USAGE_BYTES {
            self.keep_for_compact_blocks(ExtraTransaction::Refused(received.clone()));
        }
        for parent in &after.unique_parents {
            self.add_known(refusal.peer, *parent.as_hash());
        }
        after.package
    }

    /// Judges a parent and its child together, then acts on the result.
    fn try_package(&mut self, package: &OneParentOneChild, context: &mut RelayContext<'_>) {
        let members = [
            package_member(&package.parent),
            package_member(&package.child),
        ];
        let result = match context
            .mempool
            .accept_package(&members, context.accept, None)
        {
            Ok(result) => result,
            Err(fault) => {
                // A fault of the node's own, never the peers': said, not swallowed.
                crate::log_warning!(
                    "mempool fault on the package of {} and {}: {fault}",
                    package.parent.wtxid,
                    package.child.wtxid
                );
                return;
            }
        };
        if result.package_error.is_some() {
            self.download
                .mempool_rejected_package(&package.parent.wtxid, &package.child.wtxid);
        }
        let in_reverse = [
            (&package.child, package.child_sender),
            (&package.parent, package.parent_sender),
        ];
        for (received, sender) in in_reverse {
            match result.results.get(&received.wtxid) {
                Some(PackageTransactionResult::Accepted(accepted)) => {
                    self.on_accepted(received, &accepted.replaced);
                }
                Some(PackageTransactionResult::Rejected(rejection)) => {
                    log_refusal(sender, rejection);
                    let refusal = Refusal {
                        received,
                        class: rejection.reason.class(),
                        peer: sender,
                        attempt: Attempt::Retry,
                    };
                    self.on_refused(refusal, context);
                }
                Some(PackageTransactionResult::DifferentWitnessInMempool { .. }) => {
                    self.download.mempool_has_different_witness(received);
                }
                Some(PackageTransactionResult::AlreadyInMempool { .. }) | None => {}
            }
        }
    }

    /// `notfound`: each transaction entry completes its request, unless the message is longer than
    /// the node reads.
    fn take_not_found(&mut self, peer: PeerId, entries: &[InventoryEntry]) {
        if entries.len() > MAX_PEER_TX_ANNOUNCEMENTS.saturating_add(MAX_BLOCKS_IN_FLIGHT_PER_PEER) {
            return;
        }
        let not_found: Vec<GenTxid> = entries
            .iter()
            .filter(|entry| is_transaction_inventory(entry.kind))
            .map(GenTxid::of_inventory)
            .collect();
        self.download.received_not_found(peer, &not_found);
    }

    /// `feefilter`: kept when in `[0, MAX_MONEY]` and the node keeps relay state for the peer.
    fn take_fee_filter(&mut self, peer: PeerId, rate_sats_per_kilo_vbyte: i64) {
        if !(0..=MAX_MONEY_SATS).contains(&rate_sats_per_kilo_vbyte) {
            return;
        }
        let Some(relay_peer) = self.peers.get_mut(&peer) else {
            return;
        };
        if relay_peer.has_transaction_relay() {
            relay_peer.fee_filter_received = rate_sats_per_kilo_vbyte;
        }
    }

    /// Queues the transaction entries of a `getdata` behind the peer's earlier ones: a peer that
    /// sends `getdata` without reading its answers is paused.
    fn queue_get_data(&mut self, peer: PeerId, entries: &[InventoryEntry]) {
        let Some(relay_peer) = self.peers.get_mut(&peer) else {
            return;
        };
        if !relay_peer.has_transaction_relay() {
            return;
        }
        for entry in entries {
            if !is_transaction_inventory(entry.kind) {
                continue;
            }
            relay_peer.pending_get_data.push_back(*entry);
            relay_peer.buffers.hold_received(QUEUED_ENTRY_BYTES);
        }
    }

    /// Answers the requests for transactions queued.
    pub(crate) fn answer_queued_get_data(
        &mut self,
        peer: PeerId,
        mempool: &Mempool,
    ) -> Vec<RelayAction> {
        let Some(relay_peer) = self.peers.get_mut(&peer) else {
            return Vec::new();
        };
        if relay_peer.pending_get_data.is_empty() {
            return Vec::new();
        }
        let mut queued = std::mem::take(&mut relay_peer.pending_get_data);
        let buffers = relay_peer.buffers.clone();
        let last_inventory_sequence = relay_peer.last_inventory_sequence;
        let mut answers = GetDataAnswers::default();
        while answers.entry_count < MAX_INVENTORY_ENTRIES {
            if buffers.is_send_full_with(answers.queued_bytes) {
                break;
            }
            let Some(entry) = queued.pop_front() else {
                break;
            };
            buffers.release_received(QUEUED_ENTRY_BYTES);
            let found = self.find_for_get_data(
                GenTxid::of_inventory(&entry),
                last_inventory_sequence,
                mempool,
            );
            if let Some(txid) = answers.take(peer, entry, found.as_deref())
                && mempool.is_unbroadcast(&txid)
            {
                self.asked_for.insert(txid);
            }
        }
        if let Some(still_connected) = self.peers.get_mut(&peer) {
            still_connected.pending_get_data = queued;
        }
        answers.into_actions(peer)
    }

    fn find_for_get_data(
        &self,
        requested: GenTxid,
        last_inventory_sequence: u64,
        mempool: &Mempool,
    ) -> Option<Arc<Transaction>> {
        let held = match requested {
            GenTxid::Txid(txid) => mempool.entry(&txid),
            GenTxid::Wtxid(wtxid) => mempool.entry_by_wtxid(&wtxid),
        };
        if let Some(entry) = held
            && entry.entry_sequence < last_inventory_sequence
        {
            return Some(Arc::clone(&entry.transaction));
        }
        let recent = self.most_recent_block.current()?;
        let raw_transaction = match requested {
            GenTxid::Txid(txid) => recent.transaction_by_txid(&txid),
            GenTxid::Wtxid(wtxid) => recent.transaction_by_wtxid(&wtxid),
        }?;
        // These bytes decoded when the block was received: bytes that would not decode again are
        // answered as a transaction not found.
        Transaction::decode_exact(raw_transaction)
            .ok()
            .map(Arc::new)
    }
}

/// What one call answered: the transactions found, the entries not found, and what the answers
/// count in the peer's send buffer.
#[derive(Debug, Default)]
struct GetDataAnswers {
    actions: Vec<RelayAction>,
    not_found: Vec<InventoryEntry>,
    entry_count: usize,
    queued_bytes: usize,
}

impl GetDataAnswers {
    /// The answer to `entry`: `found`, with or without its witnesses as the entry asks, whose txid is given back; a
    /// `notfound` entry otherwise.
    fn take(
        &mut self,
        peer: PeerId,
        entry: InventoryEntry,
        found: Option<&Transaction>,
    ) -> Option<Txid> {
        self.entry_count = self.entry_count.saturating_add(1);
        let Some(transaction) = found else {
            self.not_found.push(entry);
            return None;
        };
        let payload = if entry.kind == MSG_TX {
            transaction.encode(TransactionEncoding::WithoutWitness)
        } else {
            transaction.encode(TransactionEncoding::WithWitness)
        };
        if let Some(message) = transaction_message(payload) {
            self.queued_bytes = self
                .queued_bytes
                .saturating_add(queued_size_bytes(&message));
            self.actions.push(RelayAction::Send { peer, message });
        }
        Some(transaction.identifiers().txid)
    }

    /// The sends: the transactions, then one `notfound`.
    fn into_actions(mut self, peer: PeerId) -> Vec<RelayAction> {
        if self.not_found.is_empty() {
            return self.actions;
        }
        // At most `MAX_INVENTORY_ENTRIES` entries were taken, the list's own bound.
        if let Ok(list) = InventoryList::new(self.not_found) {
            self.actions.push(RelayAction::Send {
                peer,
                message: NetworkMessage::NotFound(list),
            });
        }
        self.actions
    }
}

/// Whether `entry` names a transaction in the way that the peer said it would (BIP339): the others are passed over.
fn is_announcement(entry: &InventoryEntry, relays_by_wtxid: bool) -> bool {
    let other_way = if relays_by_wtxid { MSG_TX } else { MSG_WTX };
    is_transaction_inventory(entry.kind) && entry.kind != other_way
}

fn log_announcement(peer: PeerId, entry: &InventoryEntry, is_known: bool) {
    let kind = match entry.kind {
        MSG_WTX => "wtx",
        MSG_WITNESS_TX => "witness-tx",
        _ => "tx",
    };
    crate::log_debug!(
        LogCategory::Net,
        "got inv: {kind} {} {} peer={}",
        entry.hash,
        if is_known { "have" } else { "new" },
        peer.number()
    );
}

/// A received transaction as a package member.
fn package_member(received: &ReceivedTransaction) -> PackageTransaction {
    PackageTransaction {
        transaction: Transaction::clone(&received.transaction),
        raw_bytes: Vec::clone(&received.raw_bytes),
    }
}

/// The line of a transaction refused, with why.
fn log_refusal(peer: PeerId, rejection: &Rejection) {
    let Rejection {
        txid,
        wtxid,
        reason,
        ..
    } = rejection;
    let detail = reason
        .debug_message()
        .map_or_else(String::new, |message| format!(", {message}"));
    crate::log_debug!(
        LogCategory::MempoolRej,
        "{txid} (wtxid={wtxid}) from peer={} was not accepted: {reason}{detail}",
        peer.number()
    );
}

/// A `tx` message carrying `payload`; `None` only if the type name were refused, which a valid
/// constant never is.
#[must_use]
pub fn transaction_message(payload: Vec<u8>) -> Option<NetworkMessage> {
    let command = CommandName::from_text(TX_COMMAND).ok()?;
    Some(NetworkMessage::Unknown(MessageFrame { command, payload }))
}
