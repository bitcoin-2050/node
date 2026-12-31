//! Transactions whose parents are missing, kept until the parents come.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::RangeInclusive;
use std::sync::Arc;

use bitcoin2050_primitives::{Hash256, OutPoint, Transaction, Txid, Wtxid};

use super::random::RelayRandom;
use crate::logging::LogCategory;
use crate::mempool::policy::{MAX_STANDARD_TRANSACTION_WEIGHT_UNITS, transaction_weight_units};
use crate::peer_pool::PeerId;

/// How much work the orphans may ask in all: one for each, one more for every ten inputs.
pub const DEFAULT_MAX_LATENCY_SCORE: u64 = 3_000;
/// The weight of orphans every peer may have kept.
pub const DEFAULT_RESERVED_WEIGHT_PER_PEER: u64 = 404_000;
/// An orphan's latency score grows by one per this many inputs.
const INPUTS_PER_LATENCY_POINT: u64 = 10;

/// An orphan, decoded, with its bytes and ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanTransaction {
    pub transaction: Arc<Transaction>,
    /// Its bytes with witness.
    pub raw_bytes: Arc<Vec<u8>>,
    pub txid: Txid,
    pub wtxid: Wtxid,
    /// Its weight: the memory the node counts for it.
    weight_units: u64,
}

impl OrphanTransaction {
    /// The orphan `transaction`, of bytes `raw_bytes` and ids `txid` and `wtxid`.
    #[must_use]
    pub fn new(
        transaction: Arc<Transaction>,
        raw_bytes: Arc<Vec<u8>>,
        txid: Txid,
        wtxid: Wtxid,
    ) -> OrphanTransaction {
        let weight_units = transaction_weight_units(&transaction, raw_bytes.len());
        OrphanTransaction {
            transaction,
            raw_bytes,
            txid,
            wtxid,
            weight_units,
        }
    }

    /// Its weight: the memory the node counts for it.
    #[must_use]
    pub fn weight_units(&self) -> u64 {
        self.weight_units
    }

    /// One, plus one per ten inputs.
    fn latency_score(&self) -> u64 {
        let inputs = u64::try_from(self.transaction.inputs.len()).unwrap_or(u64::MAX);
        1_u64.saturating_add(inputs / INPUTS_PER_LATENCY_POINT)
    }
}

/// A key of the announcements by peer: the peer, whether reconsiderable, the sequence, the wtxid.
type ByPeerKey = (PeerId, bool, u64, Wtxid);

/// Every announcement of `peer` in the index by peer, a range of it.
fn announcements_of_peer(peer: PeerId) -> RangeInclusive<ByPeerKey> {
    (peer, false, 0, lowest_wtxid())..=(peer, true, u64::MAX, highest_wtxid())
}

/// `peer`'s announcements marked for another try, oldest first.
fn reconsiderable_announcements_of_peer(peer: PeerId) -> RangeInclusive<ByPeerKey> {
    (peer, true, 0, lowest_wtxid())..=(peer, true, u64::MAX, highest_wtxid())
}

/// The first wtxid in the index's order.
fn lowest_wtxid() -> Wtxid {
    Wtxid::from_hash(Hash256::from_bytes([u8::MIN; 32]))
}

/// The last wtxid in the index's order.
fn highest_wtxid() -> Wtxid {
    Wtxid::from_hash(Hash256::from_bytes([u8::MAX; 32]))
}

/// One announcement of an orphan.
#[derive(Debug, Clone)]
struct Announcement {
    orphan: Arc<OrphanTransaction>,
    sequence: u64,
    is_reconsiderable: bool,
}

/// One peer's use of the orphanage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PeerUsage {
    usage: u64,
    announcement_count: u64,
    latency_score: u64,
}

/// The orphanage.
#[derive(Debug)]
pub struct Orphanage {
    announcements: BTreeMap<(Wtxid, PeerId), Announcement>,
    /// The announcements by peer, then by whether reconsiderable, then by age.
    by_peer: BTreeSet<ByPeerKey>,
    outpoint_to_wtxids: HashMap<OutPoint, BTreeSet<Wtxid>>,
    reconsiderable_wtxids: BTreeSet<Wtxid>,
    peer_usage: HashMap<PeerId, PeerUsage>,
    unique_count: u64,
    unique_usage: u64,
    unique_input_scores: u64,
    next_sequence: u64,
    max_latency_score: u64,
    reserved_usage_per_peer: u64,
}

/// An orphan, and the peers that announced it.
#[derive(Debug, Clone)]
pub struct AnnouncedOrphan {
    pub orphan: Arc<OrphanTransaction>,
    pub announcers: Vec<PeerId>,
}

impl Default for Orphanage {
    fn default() -> Orphanage {
        Orphanage::new(DEFAULT_MAX_LATENCY_SCORE, DEFAULT_RESERVED_WEIGHT_PER_PEER)
    }
}

impl Orphanage {
    /// An empty orphanage with these bounds.
    #[must_use]
    pub fn new(max_latency_score: u64, reserved_usage_per_peer: u64) -> Orphanage {
        Orphanage {
            announcements: BTreeMap::new(),
            by_peer: BTreeSet::new(),
            outpoint_to_wtxids: HashMap::new(),
            reconsiderable_wtxids: BTreeSet::new(),
            peer_usage: HashMap::new(),
            unique_count: 0,
            unique_usage: 0,
            unique_input_scores: 0,
            next_sequence: 0,
            max_latency_score,
            reserved_usage_per_peer,
        }
    }

    /// Every orphan with its announcers, in the order of the wtxids.
    #[must_use]
    pub fn announced_orphans(&self) -> Vec<AnnouncedOrphan> {
        let mut orphans: Vec<AnnouncedOrphan> = Vec::new();
        for ((wtxid, peer), announcement) in &self.announcements {
            match orphans.last_mut() {
                Some(last) if last.orphan.wtxid == *wtxid => last.announcers.push(*peer),
                Some(_) | None => orphans.push(AnnouncedOrphan {
                    orphan: Arc::clone(&announcement.orphan),
                    announcers: vec![*peer],
                }),
            }
        }
        orphans
    }

    /// Keeps `orphan` as announced by `peer`. Returns whether it is new to the orphanage.
    pub fn add(&mut self, orphan: OrphanTransaction, peer: PeerId) -> bool {
        self.add_shared(Arc::new(orphan), peer)
    }

    /// [`Orphanage::add`] of an orphan shared with the caller.
    pub fn add_shared(&mut self, orphan: Arc<OrphanTransaction>, peer: PeerId) -> bool {
        if orphan.weight_units() > MAX_STANDARD_TRANSACTION_WEIGHT_UNITS {
            return false;
        }
        let wtxid = orphan.wtxid;
        if self.announcements.contains_key(&(wtxid, peer)) {
            return false;
        }
        let kept = self.get(&wtxid);
        let is_new = kept.is_none();
        let orphan = kept.unwrap_or(orphan);
        if is_new {
            for input in &orphan.transaction.inputs {
                self.outpoint_to_wtxids
                    .entry(input.previous_output)
                    .or_default()
                    .insert(wtxid);
            }
            self.unique_count = self.unique_count.saturating_add(1);
            self.unique_usage = self.unique_usage.saturating_add(orphan.weight_units());
            let input_score = orphan.latency_score().saturating_sub(1);
            self.unique_input_scores = self.unique_input_scores.saturating_add(input_score);
        }
        self.insert_announcement(orphan, peer);
        self.limit();
        is_new
    }

    /// `peer` announced an orphan already kept. Returns whether it was added.
    pub fn add_announcer(&mut self, wtxid: &Wtxid, peer: PeerId) -> bool {
        let Some(orphan) = self.get(wtxid) else {
            return false;
        };
        if self.announcements.contains_key(&(*wtxid, peer)) {
            return false;
        }
        self.insert_announcement(orphan, peer);
        self.limit();
        true
    }

    fn insert_announcement(&mut self, orphan: Arc<OrphanTransaction>, peer: PeerId) {
        let wtxid = orphan.wtxid;
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        let usage = self.peer_usage.entry(peer).or_default();
        usage.usage = usage.usage.saturating_add(orphan.weight_units());
        usage.latency_score = usage.latency_score.saturating_add(orphan.latency_score());
        usage.announcement_count = usage.announcement_count.saturating_add(1);
        self.by_peer.insert((peer, false, sequence, wtxid));
        let announcement = Announcement {
            orphan,
            sequence,
            is_reconsiderable: false,
        };
        self.announcements.insert((wtxid, peer), announcement);
    }

    /// The orphan `wtxid`, if kept.
    #[must_use]
    pub fn get(&self, wtxid: &Wtxid) -> Option<Arc<OrphanTransaction>> {
        let (_key, announcement) = self.announcements_of(wtxid).next()?;
        Some(Arc::clone(&announcement.orphan))
    }

    /// Whether `wtxid` is kept.
    #[must_use]
    pub fn has(&self, wtxid: &Wtxid) -> bool {
        self.announcements_of(wtxid).next().is_some()
    }

    /// Whether `peer` announced `wtxid`.
    #[must_use]
    pub fn has_from_peer(&self, wtxid: &Wtxid, peer: PeerId) -> bool {
        self.announcements.contains_key(&(*wtxid, peer))
    }

    fn announcements_of<'orphanage>(
        &'orphanage self,
        wtxid: &Wtxid,
    ) -> impl Iterator<Item = (&'orphanage (Wtxid, PeerId), &'orphanage Announcement)> {
        let start = (*wtxid, PeerId::lowest());
        let wtxid = *wtxid;
        self.announcements
            .range(start..)
            .take_while(move |((announced, _peer), _announcement)| *announced == wtxid)
    }

    /// Every announcement of `wtxid`. Returns whether it was kept.
    pub fn erase(&mut self, wtxid: &Wtxid) -> bool {
        let erased = self.erase_without_limit(wtxid);
        self.limit();
        erased
    }

    fn erase_without_limit(&mut self, wtxid: &Wtxid) -> bool {
        let keys: Vec<(Wtxid, PeerId)> =
            self.announcements_of(wtxid).map(|(key, _)| *key).collect();
        for key in &keys {
            self.erase_announcement(*key);
        }
        !keys.is_empty()
    }

    /// Every announcement of `peer`.
    pub fn erase_for_peer(&mut self, peer: PeerId) {
        let keys: Vec<(Wtxid, PeerId)> = self
            .by_peer
            .range(announcements_of_peer(peer))
            .map(|(_peer, _reconsider, _sequence, wtxid)| (*wtxid, peer))
            .collect();
        if !keys.is_empty() {
            crate::log_debug!(
                LogCategory::TxPackages,
                "Erased {} orphan transaction(s) from peer={}",
                keys.len(),
                peer.number()
            );
        }
        for key in keys {
            self.erase_announcement(key);
        }
        self.limit();
    }

    /// Every orphan spending an output a block's transaction spends.
    pub fn erase_for_block(&mut self, block_transactions: &[Transaction]) {
        let mut to_erase = BTreeSet::new();
        for transaction in block_transactions {
            for input in &transaction.inputs {
                if let Some(wtxids) = self.outpoint_to_wtxids.get(&input.previous_output) {
                    to_erase.extend(wtxids.iter().copied());
                }
            }
        }
        for wtxid in &to_erase {
            self.erase_without_limit(wtxid);
        }
        if !to_erase.is_empty() {
            crate::log_debug!(
                LogCategory::TxPackages,
                "Erased {} orphan transaction(s) included or conflicted by block",
                to_erase.len()
            );
        }
        self.limit();
    }

    /// Takes one announcement out, and its orphan's links once it was the last.
    fn erase_announcement(&mut self, key: (Wtxid, PeerId)) {
        let Some(announcement) = self.announcements.remove(&key) else {
            return;
        };
        let (wtxid, peer) = key;
        self.by_peer.remove(&(
            peer,
            announcement.is_reconsiderable,
            announcement.sequence,
            wtxid,
        ));
        if let Some(usage) = self.peer_usage.get_mut(&peer) {
            let orphan = &announcement.orphan;
            usage.usage = usage.usage.saturating_sub(orphan.weight_units());
            usage.latency_score = usage.latency_score.saturating_sub(orphan.latency_score());
            usage.announcement_count = usage.announcement_count.saturating_sub(1);
            if usage.announcement_count == 0 {
                self.peer_usage.remove(&peer);
            }
        }
        if announcement.is_reconsiderable {
            self.reconsiderable_wtxids.remove(&wtxid);
        }
        if !self.has(&wtxid) {
            self.forget_orphan(&announcement.orphan);
        }
    }

    fn forget_orphan(&mut self, orphan: &OrphanTransaction) {
        self.unique_count = self.unique_count.saturating_sub(1);
        self.unique_usage = self.unique_usage.saturating_sub(orphan.weight_units());
        let input_score = orphan.latency_score().saturating_sub(1);
        self.unique_input_scores = self.unique_input_scores.saturating_sub(input_score);
        for input in &orphan.transaction.inputs {
            let outpoint = input.previous_output;
            if let Some(wtxids) = self.outpoint_to_wtxids.get_mut(&outpoint) {
                wtxids.remove(&orphan.wtxid);
                if wtxids.is_empty() {
                    self.outpoint_to_wtxids.remove(&outpoint);
                }
            }
        }
    }

    /// Each orphan spending an output of `parent` is handed to one of its announcers, at random, to
    /// be tried again. Returns them.
    pub fn add_children_to_work_set(
        &mut self,
        parent: &Transaction,
        random: &mut RelayRandom,
    ) -> Vec<(Wtxid, PeerId)> {
        let parent_txid = parent.identifiers().txid;
        self.add_children_of(parent_txid, parent.outputs.len(), random)
    }

    /// The same, for the parent `parent_txid` of `output_count` outputs.
    pub(crate) fn add_children_of(
        &mut self,
        parent_txid: Txid,
        output_count: usize,
        random: &mut RelayRandom,
    ) -> Vec<(Wtxid, PeerId)> {
        let output_count = u32::try_from(output_count).unwrap_or(u32::MAX);
        let mut handed = Vec::new();
        for output_index in 0..output_count {
            let outpoint = OutPoint {
                txid: parent_txid,
                output_index,
            };
            let Some(wtxids) = self.outpoint_to_wtxids.get(&outpoint).cloned() else {
                continue;
            };
            for wtxid in wtxids {
                if let Some(peer) = self.mark_reconsiderable(wtxid, random) {
                    handed.push((wtxid, peer));
                }
            }
        }
        handed
    }

    /// Marks one announcer's announcement of `wtxid` for another try.
    fn mark_reconsiderable(&mut self, wtxid: Wtxid, random: &mut RelayRandom) -> Option<PeerId> {
        if self.reconsiderable_wtxids.contains(&wtxid) {
            return None;
        }
        let announcers: Vec<PeerId> = self
            .announcements_of(&wtxid)
            .map(|((_, peer), _)| *peer)
            .collect();
        let count = u64::try_from(announcers.len()).ok()?;
        let chosen_index = usize::try_from(random.below(count)).ok()?;
        let peer = *announcers.get(chosen_index)?;
        let announcement = self.announcements.get_mut(&(wtxid, peer))?;
        let sequence = announcement.sequence;
        announcement.is_reconsiderable = true;
        self.by_peer.remove(&(peer, false, sequence, wtxid));
        self.by_peer.insert((peer, true, sequence, wtxid));
        self.reconsiderable_wtxids.insert(wtxid);
        Some(peer)
    }

    /// Whether an orphan of any peer is to be tried again.
    #[must_use]
    pub fn has_some_to_reconsider(&self) -> bool {
        !self.reconsiderable_wtxids.is_empty()
    }

    /// An orphan of `peer` to try again, its mark cleared.
    pub fn take_to_reconsider(&mut self, peer: PeerId) -> Option<Arc<OrphanTransaction>> {
        let key = self
            .by_peer
            .range(reconsiderable_announcements_of_peer(peer))
            .next()
            .copied()?;
        let (_peer, _reconsiderable, sequence, wtxid) = key;
        self.by_peer.remove(&key);
        self.by_peer.insert((peer, false, sequence, wtxid));
        self.reconsiderable_wtxids.remove(&wtxid);
        let announcement = self.announcements.get_mut(&(wtxid, peer))?;
        announcement.is_reconsiderable = false;
        Some(Arc::clone(&announcement.orphan))
    }

    /// The orphans `peer` announced that spend `parent`, the newest first.
    #[must_use]
    pub fn children_from_same_peer(
        &self,
        parent: &Txid,
        peer: PeerId,
    ) -> Vec<Arc<OrphanTransaction>> {
        let mut children = Vec::new();
        for (_peer, _reconsiderable, _sequence, wtxid) in
            self.by_peer.range(announcements_of_peer(peer)).rev()
        {
            let Some(announcement) = self.announcements.get(&(*wtxid, peer)) else {
                continue;
            };
            let spends_parent = announcement
                .orphan
                .transaction
                .inputs
                .iter()
                .any(|input| input.previous_output.txid == *parent);
            if spends_parent {
                children.push(Arc::clone(&announcement.orphan));
            }
        }
        children
    }

    /// How many distinct orphans are kept.
    #[must_use]
    pub fn unique_count(&self) -> u64 {
        self.unique_count
    }

    /// How many announcements are kept.
    #[must_use]
    pub fn announcement_count(&self) -> usize {
        self.announcements.len()
    }

    /// The total latency score: the unique orphans' input scores and one per announcement.
    fn total_latency_score(&self) -> u64 {
        let announcements = u64::try_from(self.announcements.len()).unwrap_or(u64::MAX);
        self.unique_input_scores.saturating_add(announcements)
    }

    fn peer_count(&self) -> u64 {
        u64::try_from(self.peer_usage.len())
            .unwrap_or(u64::MAX)
            .max(1)
    }

    fn max_peer_latency_score(&self) -> u64 {
        self.max_latency_score / self.peer_count()
    }

    fn max_global_usage(&self) -> u64 {
        self.reserved_usage_per_peer
            .saturating_mul(self.peer_count())
    }

    fn needs_trim(&self) -> bool {
        self.total_latency_score() > self.max_latency_score
            || self.unique_usage > self.max_global_usage()
    }

    /// While past a global bound, the peer most over its share loses its oldest announcements,
    /// those not marked for another try first.
    fn limit(&mut self) {
        if !self.needs_trim() {
            return;
        }
        let max_latency = self.max_peer_latency_score().max(1);
        let max_usage = self.reserved_usage_per_peer.max(1);
        while self.needs_trim() {
            let Some(worst_peer) = self.worst_peer(max_latency, max_usage) else {
                return;
            };
            let next_threshold = self.second_worst_score(worst_peer, max_latency, max_usage);
            self.trim_peer(worst_peer, max_latency, max_usage, next_threshold);
        }
    }

    /// The peer of highest `DoS` score above one; at equal scores, the later peer.
    fn worst_peer(&self, max_latency: u64, max_usage: u64) -> Option<PeerId> {
        let mut worst: Option<(DosScore, PeerId)> = None;
        for (peer, usage) in &self.peer_usage {
            let score = DosScore::of_usage(usage, max_latency, max_usage);
            if !score.is_above_one() {
                continue;
            }
            let is_worse = match worst {
                None => true,
                Some((worst_score, worst_peer)) => {
                    (score, *peer).cmp(&(worst_score, worst_peer)) == Ordering::Greater
                }
            };
            if is_worse {
                worst = Some((score, *peer));
            }
        }
        worst.map(|(_score, peer)| peer)
    }

    /// The score the worst peer is trimmed down to: the next worst's, or one.
    fn second_worst_score(&self, worst_peer: PeerId, max_latency: u64, max_usage: u64) -> DosScore {
        let mut threshold = DosScore::ONE;
        for (peer, usage) in &self.peer_usage {
            if *peer == worst_peer {
                continue;
            }
            let score = DosScore::of_usage(usage, max_latency, max_usage);
            if score > threshold {
                threshold = score;
            }
        }
        threshold
    }

    /// Erases `peer`'s oldest announcements until the orphanage fits, or the peer's score is down
    /// to `threshold`.
    fn trim_peer(&mut self, peer: PeerId, max_latency: u64, max_usage: u64, threshold: DosScore) {
        while self.needs_trim() {
            let Some(&(_peer, _reconsider, _sequence, wtxid)) =
                self.by_peer.range(announcements_of_peer(peer)).next()
            else {
                return;
            };
            self.erase_announcement((wtxid, peer));
            let Some(usage) = self.peer_usage.get(&peer) else {
                return;
            };
            if DosScore::of_usage(usage, max_latency, max_usage) <= threshold {
                return;
            }
        }
    }

    /// The txids an orphan waits for, deduplicated.
    #[must_use]
    pub fn unique_parents(transaction: &Transaction) -> Vec<Txid> {
        let mut parents: Vec<Txid> = transaction
            .inputs
            .iter()
            .map(|input| input.previous_output.txid)
            .collect();
        parents.sort_unstable();
        parents.dedup();
        parents
    }

    /// Whether any announcement remains.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.announcements.is_empty()
    }
}

/// A peer's `DoS` score: the larger of its latency and memory ratios to its shares, compared as
/// exact fractions; at equal ratios, the smaller denominator is worse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DosScore {
    numerator: u64,
    denominator: u64,
}

impl DosScore {
    const ONE: DosScore = DosScore {
        numerator: 1,
        denominator: 1,
    };

    fn of_usage(usage: &PeerUsage, max_latency: u64, max_usage: u64) -> DosScore {
        let latency = DosScore {
            numerator: usage.latency_score,
            denominator: max_latency,
        };
        let memory = DosScore {
            numerator: usage.usage,
            denominator: max_usage,
        };
        latency.max(memory)
    }

    fn is_above_one(self) -> bool {
        self.numerator > self.denominator
    }
}

impl Ord for DosScore {
    fn cmp(&self, other: &Self) -> Ordering {
        let left = u128::from(self.numerator) * u128::from(other.denominator);
        let right = u128::from(other.numerator) * u128::from(self.denominator);
        left.cmp(&right)
            .then_with(|| other.denominator.cmp(&self.denominator))
    }
}

impl PartialOrd for DosScore {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
#[path = "known_orphans_tests.rs"]
mod known_orphans_tests;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bitcoin2050_primitives::{
        Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput,
        Txid, Witness, Wtxid,
    };

    use super::{OrphanTransaction, Orphanage};
    use crate::peer_pool::PeerId;
    use crate::tx_relay::random::RelayRandom;

    fn spending(parent_byte: u8, inputs: u32) -> OrphanTransaction {
        let parent = Txid::from_hash(Hash256::from_bytes([parent_byte; 32]));
        let transaction = Transaction {
            version: 2,
            inputs: (0..inputs)
                .map(|output_index| TransactionInput {
                    previous_output: OutPoint {
                        txid: parent,
                        output_index,
                    },
                    script_sig: Vec::new(),
                    sequence: 0,
                    witness: Witness::default(),
                })
                .collect(),
            outputs: vec![TransactionOutput {
                value: SerializedAmount(1_000),
                script_pubkey: vec![0x51].into(),
            }],
            lock_time: 0,
        };
        let identifiers = transaction.identifiers();
        let raw_bytes =
            transaction.encode(bitcoin2050_primitives::TransactionEncoding::WithWitness);
        OrphanTransaction::new(
            Arc::new(transaction),
            Arc::new(raw_bytes),
            identifiers.txid,
            identifiers.wtxid,
        )
    }

    #[test]
    fn passing_an_orphan_kept_comes_back_when_its_parent_arrives() {
        let mut orphanage = Orphanage::default();
        let orphan = spending(1, 1);
        let peer = PeerId::for_tests(3);
        assert!(orphanage.add(orphan.clone(), peer));
        let parent_txid = orphan.transaction.inputs[0].previous_output.txid;
        let mut random = RelayRandom::seeded(1);
        let handed = orphanage.add_children_of(parent_txid, 1, &mut random);

        assert_eq!(handed, vec![(orphan.wtxid, peer)]);
        assert_eq!(
            orphanage.take_to_reconsider(peer).map(|found| found.wtxid),
            Some(orphan.wtxid)
        );
    }

    #[test]
    fn breaking_past_the_global_latency_score_the_worst_peer_loses_its_oldest() {
        let mut orphanage = Orphanage::new(3, 404_000);
        let peer = PeerId::for_tests(1);
        let first = spending(1, 1);
        for parent_byte in 1..=4_u8 {
            orphanage.add(spending(parent_byte, 1), peer);
        }

        assert_eq!(orphanage.unique_count(), 3);
        assert!(!orphanage.has(&first.wtxid));
    }

    #[test]
    fn neutral_a_second_announcer_shares_the_orphan_without_a_copy() {
        let mut orphanage = Orphanage::default();
        let orphan = spending(1, 1);
        assert!(orphanage.add(orphan.clone(), PeerId::for_tests(1)));
        assert!(!orphanage.add(orphan.clone(), PeerId::for_tests(2)));

        assert_eq!(orphanage.unique_count(), 1);
        assert_eq!(orphanage.announcement_count(), 2);
    }

    #[test]
    fn inverse_erasing_a_peer_keeps_the_orphans_others_announced() {
        let mut orphanage = Orphanage::default();
        let shared = spending(1, 1);
        let own = spending(2, 1);
        orphanage.add(shared.clone(), PeerId::for_tests(1));
        orphanage.add(shared.clone(), PeerId::for_tests(2));
        orphanage.add(own.clone(), PeerId::for_tests(1));
        orphanage.erase_for_peer(PeerId::for_tests(1));

        assert!(orphanage.has(&shared.wtxid));
        assert!(!orphanage.has(&own.wtxid));
    }

    #[test]
    fn derived_a_block_spending_an_orphans_input_erases_it() {
        let mut orphanage = Orphanage::default();
        let orphan = spending(1, 1);
        orphanage.add(orphan.clone(), PeerId::for_tests(1));
        let conflicting = Transaction::clone(&spending(1, 1).transaction);
        orphanage.erase_for_block(&[conflicting]);

        assert!(orphanage.is_empty());
        assert_eq!(orphanage.unique_count(), 0);
    }

    /// A second announcer of an orphan already kept shares the copy kept.
    #[test]
    fn breaking_a_second_announcer_of_a_kept_orphan_shares_its_copy() {
        let mut orphanage = Orphanage::default();
        let orphan = spending(1, 1);

        orphanage.add(orphan.clone(), PeerId::for_tests(1));
        orphanage.add(orphan, PeerId::for_tests(2));

        let copies: Vec<Arc<OrphanTransaction>> = orphanage
            .announcements
            .values()
            .map(|announcement| Arc::clone(&announcement.orphan))
            .collect();
        assert_eq!(copies.len(), 2);
        assert!(Arc::ptr_eq(&copies[0], &copies[1]));
    }

    /// The queries by peer read a range of the index by peer, and give what a walk of every
    /// announcement gave.
    #[test]
    fn derived_per_peer_range_queries_match_full_scans() {
        let mut orphanage = Orphanage::default();
        let peers = [
            PeerId::for_tests(1),
            PeerId::for_tests(2),
            PeerId::for_tests(3),
        ];
        for (index, peer) in peers.iter().cycle().take(12).enumerate() {
            let orphan = spending(1, u32::try_from(index + 1).unwrap());
            orphanage.add(orphan, *peer);
        }
        let parent = Txid::from_hash(Hash256::from_bytes([1; 32]));

        for peer in peers {
            let from_range: Vec<Wtxid> = orphanage
                .children_from_same_peer(&parent, peer)
                .iter()
                .map(|orphan| orphan.wtxid)
                .collect();
            let from_scan: Vec<Wtxid> = orphanage
                .by_peer
                .iter()
                .rev()
                .filter(|(announcer, ..)| *announcer == peer)
                .map(|(_, _, _, wtxid)| *wtxid)
                .collect();
            assert_eq!(from_range, from_scan);
        }
        let others_before: usize = orphanage
            .by_peer
            .iter()
            .filter(|(announcer, ..)| *announcer != peers[0])
            .count();
        orphanage.erase_for_peer(peers[0]);
        assert_eq!(orphanage.by_peer.len(), others_before);
    }
}
