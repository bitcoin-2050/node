//! What the node sends without being asked, at each turn of its loop.

use bitcoin2050_p2p::constants::MAX_INVENTORY_ENTRIES;
use bitcoin2050_primitives::constants::MAX_MONEY_SATS;
use std::time::Duration;

use bitcoin2050_p2p::message::{
    FeeFilterMessage, InventoryEntry, InventoryKind, InventoryList, NetworkMessage, ServiceFlags,
};
use bitcoin2050_primitives::Wtxid;

use super::announcement::{
    AVERAGE_FEE_FILTER_BROADCAST_INTERVAL, INBOUND_INVENTORY_BROADCAST_INTERVAL,
    INVENTORY_BUCKET_CHECK_DELAY, MAX_FEE_FILTER_CHANGE_DELAY,
    OUTBOUND_INVENTORY_BROADCAST_INTERVAL,
};
use super::incoming::{RelayContext, RelayReading};
use super::{
    GenTxid, MSG_TX, MSG_WITNESS_TX, MSG_WTX, RelayAction, TransactionRelay, TransactionRelayMode,
};
use crate::clock::{Instant, stands_since};
use crate::mempool::Mempool;
use crate::mempool::fee_rate::FeeRate;
use crate::peer_pool::PeerId;

const MAX_GETDATA_ENTRIES: usize = 1_000;
const FEE_FILTER_VERSION: i32 = 70_013;

impl TransactionRelay {
    /// One turn, the mempool held for a change: what changes it, then what is due.
    pub fn tick(&mut self, context: &mut RelayContext<'_>) -> Vec<RelayAction> {
        self.make_changes(context);
        let actions = self.send_what_is_due(&context.reading());
        self.forget_those_asked_for(context.mempool);
        actions
    }

    /// Whether [`TransactionRelay::make_changes`] has something to do.
    #[must_use]
    pub(crate) fn has_changes_to_make(&self) -> bool {
        !self.asked_for.is_empty() || self.has_orphans_to_try()
    }

    /// An orphan of each peer tried again, and the payments that a peer asked for no longer said unheard of.
    pub(crate) fn make_changes(&mut self, context: &mut RelayContext<'_>) {
        self.try_orphans_in_turn(context);
        self.forget_those_asked_for(context.mempool);
    }

    pub(super) fn forget_those_asked_for(&mut self, mempool: &mut Mempool) {
        for txid in std::mem::take(&mut self.asked_for) {
            mempool.remove_unbroadcast(&txid);
        }
    }

    /// The backlog, then for each peer the rest of its `getdata` as far as its send buffer takes it, its announcements,
    /// requests and fee filter.
    pub(crate) fn send_what_is_due(&mut self, reading: &RelayReading<'_>) -> Vec<RelayAction> {
        let mut actions = Vec::new();
        let peers: Vec<PeerId> = self.peers.keys().copied().collect();
        self.start_the_timers_of_new_peers(&peers, reading.now);
        self.process_backlog(reading.now, reading.mempool);
        for peer in peers {
            actions.extend(self.answer_queued_get_data(peer, reading.mempool));
            actions.extend(self.send_announcements(peer, reading.now, reading.mempool));
            actions.extend(self.send_requests(peer, reading.now, reading.mempool));
            actions.extend(self.send_fee_filter(peer, reading));
        }
        actions
    }

    /// Draws when each peer that has just connected is first told of payments. One that comes in the same turn waits for that
    /// time as for any peer: told at once, it would show when it came; not queued at all, it would never be told.
    fn start_the_timers_of_new_peers(&mut self, peers: &[PeerId], now: Instant) {
        for peer in peers {
            let new_peer = self.peers.get(peer);
            let new_peer = new_peer.filter(|known| known.next_announcement_at.is_none());
            let Some(is_inbound) = new_peer.map(|known| known.info.is_inbound) else {
                continue;
            };
            let first = self.next_announcement_time(*peer, is_inbound, now);
            if let Some(relay_peer) = self.peers.get_mut(peer) {
                relay_peer.next_announcement_at = Some(first);
            }
        }
    }

    /// At most every 100 ms, unless something was just announced, the buckets release their share
    /// of the backlog, best first, to each peer's queue.
    fn process_backlog(&mut self, now: Instant, mempool: &Mempool) {
        if self.next_bucket_check_at.is_some_and(|next| now <= next) {
            return;
        }
        self.next_bucket_check_at = Some(now + INVENTORY_BUCKET_CHECK_DELAY);
        // While the clock of a test stands, no time goes by, and nothing is earned.
        let earned_until = stands_since().map_or(now, |stop| stop.min(now));
        self.inbound_bucket.refill(earned_until);
        self.outbound_bucket.refill(earned_until);
        let for_inbound = take_from_bucket(&mut self.inbound_bucket, mempool);
        let for_outbound = take_from_bucket(&mut self.outbound_bucket, mempool);
        if for_inbound.is_empty() && for_outbound.is_empty() {
            return;
        }
        let mut has_inbound = false;
        let mut has_outbound = false;
        for relay_peer in self.peers.values_mut() {
            let queue = if relay_peer.info.is_inbound {
                has_inbound = true;
                &for_inbound
            } else {
                has_outbound = true;
                &for_outbound
            };
            relay_peer.to_announce.extend_from_slice(queue);
        }
        if !has_inbound {
            self.inbound_bucket.clear_backlog();
        }
        if !has_outbound {
            self.outbound_bucket.clear_backlog();
        }
    }

    /// Each peer's `inv` of transactions, on its timer.
    fn send_announcements(
        &mut self,
        peer: PeerId,
        now: Instant,
        mempool: &Mempool,
    ) -> Vec<RelayAction> {
        let Some(is_inbound) = self
            .peers
            .get(&peer)
            .map(|relay_peer| relay_peer.info.is_inbound)
        else {
            return Vec::new();
        };
        let is_due = self.peers.get(&peer).is_some_and(|relay_peer| {
            // The delay hides from strangers where a payment comes from.
            let is_told_at_once = relay_peer.permissions.is_never_banned();
            let next = relay_peer.next_announcement_at;
            is_told_at_once || next.is_none_or(|next| next < now)
        });
        if !is_due {
            return Vec::new();
        }
        let next = self.next_announcement_time(peer, is_inbound, now);
        let Some(relay_peer) = self.peers.get_mut(&peer) else {
            return Vec::new();
        };
        relay_peer.next_announcement_at = Some(next);
        if !relay_peer.has_transaction_relay() {
            relay_peer.to_announce.clear();
            return Vec::new();
        }
        let entries = announcement_entries(relay_peer, mempool);
        inventory_messages(peer, &entries)
    }

    /// Every payment that waits, told to `peer`, which asked for them (BIP35).
    pub(super) fn announce_the_mempool_to(
        &mut self,
        peer: PeerId,
        mempool: &Mempool,
    ) -> Vec<RelayAction> {
        let Some(relay_peer) = self.peers.get_mut(&peer) else {
            return Vec::new();
        };
        if !relay_peer.has_transaction_relay() {
            return Vec::new();
        }
        relay_peer.to_announce = mempool.entries().map(|entry| entry.wtxid).collect();
        let entries = announcement_entries(relay_peer, mempool);
        inventory_messages(peer, &entries)
    }

    /// The next announcement time: shared by the inbound peers of one network, the peer's own
    /// Poisson draw for an outbound one.
    fn next_announcement_time(&mut self, peer: PeerId, is_inbound: bool, now: Instant) -> Instant {
        if !is_inbound {
            return now
                + self
                    .random
                    .exponential_duration(OUTBOUND_INVENTORY_BROADCAST_INTERVAL);
        }
        let network_key = self
            .peers
            .get(&peer)
            .map_or(0, |relay_peer| relay_peer.info.network_key);
        let current = self.next_inbound_announcement_at.get(&network_key).copied();
        if let Some(timer) = current
            && timer >= now
        {
            return timer;
        }
        let timer = now
            + self
                .random
                .exponential_duration(INBOUND_INVENTORY_BROADCAST_INTERVAL);
        self.next_inbound_announcement_at.insert(network_key, timer);
        timer
    }

    /// The `getdata` of the transactions due from `peer`: wtxids as `MSG_WTX`, txids with the
    /// witness flag when it has witnesses.
    fn send_requests(&mut self, peer: PeerId, now: Instant, mempool: &Mempool) -> Vec<RelayAction> {
        let requests = self.download.requests_to_send(peer, now, mempool);
        let serves_witnesses = self
            .peers
            .get(&peer)
            .is_none_or(|relay_peer| relay_peer.info.services.contains(ServiceFlags::WITNESS));
        let by_txid = if serves_witnesses {
            MSG_WITNESS_TX
        } else {
            MSG_TX
        };
        let mut actions = Vec::new();
        for chunk in requests.chunks(MAX_GETDATA_ENTRIES) {
            let entries: Vec<InventoryEntry> = chunk
                .iter()
                .map(|requested| request_entry(*requested, by_txid))
                .collect();
            if let Ok(list) = InventoryList::new(entries) {
                actions.push(RelayAction::Send {
                    peer,
                    message: NetworkMessage::GetData(list),
                });
            }
        }
        actions
    }

    fn send_fee_filter(&mut self, peer: PeerId, reading: &RelayReading<'_>) -> Vec<RelayAction> {
        if self.settings.mode != TransactionRelayMode::Enabled {
            return Vec::new();
        }
        let takes_a_filter = self.peers.get(&peer).is_some_and(|relay_peer| {
            // Nothing to filter where no transaction may come, nor of a peer whose transactions are all relayed.
            !relay_peer.is_for_blocks_alone()
                && !relay_peer.permissions.relays_again()
                && relay_peer.info.common_version >= FEE_FILTER_VERSION
        });
        if !takes_a_filter {
            return Vec::new();
        }
        let now = reading.now;
        let current = self.current_filter(reading);
        let top_of_ladder = self
            .fee_filter_rounder
            .round(MAX_MONEY_SATS, &mut self.random);
        let min_relay = reading
            .mempool
            .options()
            .min_relay_fee_rate
            .sats_per_kilo_vbyte();
        let rounded = self
            .fee_filter_rounder
            .round(current, &mut self.random)
            .max(min_relay);
        let change_delay = self.random.uniform_duration(MAX_FEE_FILTER_CHANGE_DELAY);
        let broadcast_delay = self
            .random
            .exponential_duration(AVERAGE_FEE_FILTER_BROADCAST_INTERVAL);
        let Some(relay_peer) = self.peers.get_mut(&peer) else {
            return Vec::new();
        };
        if !self.is_in_initial_download && relay_peer.fee_filter_sent == top_of_ladder {
            relay_peer.next_fee_filter_at = None;
        }
        let is_due = relay_peer.next_fee_filter_at.is_none_or(|next| now > next);
        if is_due {
            relay_peer.next_fee_filter_at = Some(now + broadcast_delay);
            if rounded == relay_peer.fee_filter_sent {
                return Vec::new();
            }
            relay_peer.fee_filter_sent = rounded;
            let message = NetworkMessage::FeeFilter(FeeFilterMessage {
                fee_rate_sats_per_kilo_vbyte: rounded,
            });
            return vec![RelayAction::Send { peer, message }];
        }
        reschedule_on_change(relay_peer, current, now, change_delay);
        Vec::new()
    }

    /// The filter to send: the mempool's minimum rate, or the most money there is during the
    /// initial download.
    fn current_filter(&self, reading: &RelayReading<'_>) -> i64 {
        if self.is_in_initial_download {
            return MAX_MONEY_SATS;
        }
        reading
            .mempool
            .minimum_fee_rate_at(reading.now_seconds)
            .sats_per_kilo_vbyte()
    }
}

/// When the filter moved by a quarter or a third and the next broadcast is more than five minutes
/// away, it is brought within five minutes.
fn reschedule_on_change(
    relay_peer: &mut super::RelayPeer,
    current: i64,
    now: Instant,
    change_delay: Duration,
) {
    let Some(next) = relay_peer.next_fee_filter_at else {
        return;
    };
    let sent = relay_peer.fee_filter_sent;
    let has_moved = current < sent.saturating_mul(3) / 4 || current > sent.saturating_mul(4) / 3;
    if now + MAX_FEE_FILTER_CHANGE_DELAY < next && has_moved {
        relay_peer.next_fee_filter_at = Some(now + change_delay);
    }
}

/// The best of the backlog, as many as the count bucket allows, taken while tokens last; the rest stays in the backlog.
fn take_from_bucket(
    bucket: &mut super::announcement::InventoryBucket,
    mempool: &Mempool,
) -> Vec<Wtxid> {
    if !bucket.is_available() {
        return Vec::new();
    }
    let count_to_take = bucket.count_to_take();
    let mut best = Vec::new();
    for entry in mempool.take_best(bucket.backlog_mut(), count_to_take) {
        let size_bytes = u64::try_from(entry.raw_bytes.len()).unwrap_or(u64::MAX);
        best.push((entry.wtxid, size_bytes));
    }
    bucket.take_while_tokens_last(best)
}

/// The peer's queue, sorted best first, filtered by its fee filter and what it knows, each entry
/// then known; the sequence of the announcement recorded.
fn announcement_entries(
    relay_peer: &mut super::RelayPeer,
    mempool: &Mempool,
) -> Vec<InventoryEntry> {
    let queue = std::mem::take(&mut relay_peer.to_announce);
    if queue.is_empty() {
        return Vec::new();
    }
    let filter = FeeRate::per_kilo_vbyte(relay_peer.fee_filter_received);
    let sorted = mempool.best_by_mining_score(&queue);
    relay_peer.last_inventory_sequence = mempool.sequence();
    let mut entries = Vec::new();
    for entry in sorted {
        let vsize = i64::try_from(entry.vsize_vbytes).unwrap_or(i64::MAX);
        if entry.fee_sats < filter.fee_for(vsize) {
            continue;
        }
        let (kind, hash) = if relay_peer.info.relays_by_wtxid {
            (MSG_WTX, *entry.wtxid.as_hash())
        } else {
            (MSG_TX, *entry.txid.as_hash())
        };
        if relay_peer.known.contains(&hash) {
            continue;
        }
        let light_wallet = relay_peer.filter.as_ref();
        let is_let_through =
            light_wallet.is_none_or(|wallet| wallet.lets_through(&entry.txid, &entry.transaction));
        if !is_let_through {
            continue;
        }
        relay_peer.known.insert(hash);
        entries.push(InventoryEntry { kind, hash });
    }
    entries
}

/// `inv` messages of at most 50,000 entries.
fn inventory_messages(peer: PeerId, entries: &[InventoryEntry]) -> Vec<RelayAction> {
    let mut actions = Vec::new();
    for chunk in entries.chunks(MAX_INVENTORY_ENTRIES) {
        if let Ok(list) = InventoryList::new(chunk.to_vec()) {
            actions.push(RelayAction::Send {
                peer,
                message: NetworkMessage::Inventory(list),
            });
        }
    }
    actions
}

/// The `getdata` entry of a request, of the kind `by_txid` when the transaction is known by its txid.
fn request_entry(requested: GenTxid, by_txid: InventoryKind) -> InventoryEntry {
    match requested {
        GenTxid::Wtxid(wtxid) => InventoryEntry {
            kind: MSG_WTX,
            hash: *wtxid.as_hash(),
        },
        GenTxid::Txid(txid) => InventoryEntry {
            kind: by_txid,
            hash: *txid.as_hash(),
        },
    }
}
