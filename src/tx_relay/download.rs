//! What the node fetches of the transactions its peers announce, and what it does with the ones it
//! refused.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use bitcoin2050_primitives::{Hash256, Sha256, Transaction, TransactionIdentifiers, Txid, Wtxid};

use super::GenTxid;
use super::orphanage::{OrphanTransaction, Orphanage};
use super::random::RelayRandom;
use super::recent_set::RecentHashes;
use super::request_tracker::RequestTracker;
use crate::clock::Instant;
use crate::logging::LogCategory;
use crate::mempool::Mempool;
use crate::mempool::reject::RejectClass;
use crate::peer_pool::PeerId;

/// Past this many requests without an answer, a peer waits longer for the next.
pub const MAX_PEER_TX_REQUEST_IN_FLIGHT: usize = 100;
/// The announcements of one peer kept at a time.
pub const MAX_PEER_TX_ANNOUNCEMENTS: usize = 5_000;
/// What an announcement by txid waits, for one by wtxid to come.
pub const TXID_RELAY_DELAY: Duration = Duration::from_secs(2);
/// What an announcement of a peer that dialled us waits.
pub const NON_PREFERRED_PEER_TX_DELAY: Duration = Duration::from_secs(2);
/// What an announcement of a peer with too many requests waits.
pub const OVERLOADED_PEER_TX_DELAY: Duration = Duration::from_secs(2);
/// How long a peer has to send what it was asked, before another is asked.
pub const GETDATA_TX_INTERVAL: Duration = Duration::from_secs(60);
/// The capacities of the recent filters.
const RECENT_REJECTS_CAPACITY: u32 = 120_000;
const RECENT_CONFIRMED_CAPACITY: u32 = 48_000;

/// Whether the transactions refused on fees count as had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconsiderableRefusals {
    /// Refused on fees counts as had.
    Counted,
    /// Refused on fees does not count.
    Ignored,
}

/// What the download knows of a connected peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadPeer {
    /// Outbound.
    pub is_preferred: bool,
    /// It sent `wtxidrelay` (BIP339).
    pub relays_by_wtxid: bool,
}

/// A transaction received or refused, with its ids and bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedTransaction {
    pub transaction: Arc<Transaction>,
    /// Its bytes with witness.
    pub raw_bytes: Arc<Vec<u8>>,
    pub txid: Txid,
    pub wtxid: Wtxid,
}

impl ReceivedTransaction {
    fn as_orphan(&self) -> OrphanTransaction {
        OrphanTransaction::new(
            Arc::clone(&self.transaction),
            Arc::clone(&self.raw_bytes),
            self.txid,
            self.wtxid,
        )
    }

    /// Whether it carries a witness (txid differs from wtxid).
    #[must_use]
    pub fn has_witness(&self) -> bool {
        self.txid.as_hash() != self.wtxid.as_hash()
    }
}

/// A parent and its child to try as a package, each with the peer it came from.
#[derive(Debug, Clone)]
pub struct OneParentOneChild {
    pub parent: ReceivedTransaction,
    pub child: ReceivedTransaction,
    /// The peer that sent the parent.
    pub parent_sender: PeerId,
    /// The peer that sent the child.
    pub child_sender: PeerId,
}

/// What the relay does after a refusal.
#[derive(Debug, Clone, Default)]
pub struct AfterRejection {
    /// Keep it for compact block reconstruction.
    pub keep_for_compact_blocks: bool,
    /// The parents now asked for, to mark as known to the sender.
    pub unique_parents: Vec<Txid>,
    /// A package to try.
    pub package: Option<OneParentOneChild>,
}

/// The download manager.
#[derive(Debug)]
pub struct TransactionDownload {
    tracker: RequestTracker,
    orphanage: Orphanage,
    recent_rejects: RecentHashes,
    recent_rejects_reconsiderable: RecentHashes,
    recent_confirmed: RecentHashes,
    peers: HashMap<PeerId, DownloadPeer>,
    /// Those whose payments are asked for however many they announce (the `relay` permission).
    unlimited_peers: HashSet<PeerId>,
    wtxid_peer_count: usize,
    random: RelayRandom,
}

impl TransactionDownload {
    /// An empty manager, its random choices drawn from `random`.
    #[must_use]
    pub fn new(random: RelayRandom) -> TransactionDownload {
        TransactionDownload {
            tracker: RequestTracker::new(),
            orphanage: Orphanage::default(),
            recent_rejects: RecentHashes::new(RECENT_REJECTS_CAPACITY),
            recent_rejects_reconsiderable: RecentHashes::new(RECENT_REJECTS_CAPACITY),
            recent_confirmed: RecentHashes::new(RECENT_CONFIRMED_CAPACITY),
            peers: HashMap::new(),
            unlimited_peers: HashSet::new(),
            wtxid_peer_count: 0,
            random,
        }
    }

    /// The orphanage, for its readers.
    #[must_use]
    pub fn orphanage(&self) -> &Orphanage {
        &self.orphanage
    }

    /// Refusals may no longer hold on a new tip.
    pub fn active_tip_changed(&mut self) {
        self.recent_rejects.clear();
        self.recent_rejects_reconsiderable.clear();
    }

    /// `BlockConnected`: the block's orphans out, its children tried again, its transactions
    /// remembered as confirmed and no longer requested.
    pub(crate) fn block_connected(
        &mut self,
        block_transactions: &[Transaction],
        identifiers: &[TransactionIdentifiers],
    ) {
        self.orphanage.erase_for_block(block_transactions);
        for (transaction, transaction_identifiers) in block_transactions.iter().zip(identifiers) {
            let TransactionIdentifiers { txid, wtxid } = *transaction_identifiers;
            self.orphanage
                .add_children_of(txid, transaction.outputs.len(), &mut self.random);
            self.recent_confirmed.insert(*txid.as_hash());
            if transaction.has_witness() {
                self.recent_confirmed.insert(*wtxid.as_hash());
            }
            self.tracker.forget(txid.as_hash());
            self.tracker.forget(wtxid.as_hash());
        }
    }

    /// `BlockDisconnected`: the recently confirmed are forgotten.
    pub fn block_disconnected(&mut self) {
        self.forget_the_confirmed();
    }

    pub(crate) fn forget_the_confirmed(&mut self) {
        self.recent_confirmed.clear();
    }

    pub fn connected_peer(&mut self, peer: PeerId, info: DownloadPeer) {
        if self.peers.contains_key(&peer) {
            return;
        }
        self.peers.insert(peer, info);
        if info.relays_by_wtxid {
            self.wtxid_peer_count = self.wtxid_peer_count.saturating_add(1);
        }
    }

    /// Asks `peer` at once for what it announces, as if the node had called it: the operator trusts it.
    pub fn prefer(&mut self, peer: PeerId) {
        if let Some(info) = self.peers.get_mut(&peer) {
            info.is_preferred = true;
        }
    }

    /// Asks `peer` for all it announces, however many wait already.
    pub fn lift_limits_of(&mut self, peer: PeerId) {
        self.unlimited_peers.insert(peer);
    }

    /// Whether what `peer` announces is counted: not for one that the operator lets relay as it wants.
    fn is_limited(&self, peer: PeerId) -> bool {
        !self.unlimited_peers.contains(&peer)
    }

    pub fn disconnected_peer(&mut self, peer: PeerId) {
        self.unlimited_peers.remove(&peer);
        self.orphanage.erase_for_peer(peer);
        self.tracker.disconnected_peer(peer);
        if let Some(info) = self.peers.remove(&peer)
            && info.relays_by_wtxid
        {
            self.wtxid_peer_count = self.wtxid_peer_count.saturating_sub(1);
        }
    }

    /// In the orphanage (by the hash read as a wtxid), refused on fees when `reconsiderable` says
    /// to count those, recently confirmed, recently refused, or held.
    #[must_use]
    pub fn already_have(
        &self,
        announced: GenTxid,
        reconsiderable: ReconsiderableRefusals,
        mempool: &Mempool,
    ) -> bool {
        let hash = announced.hash();
        if self.orphanage.has(&Wtxid::from_hash(hash)) {
            return true;
        }
        let counts_reconsiderable = reconsiderable == ReconsiderableRefusals::Counted;
        if counts_reconsiderable && self.recent_rejects_reconsiderable.contains(&hash) {
            return true;
        }
        if self.recent_confirmed.contains(&hash) || self.recent_rejects.contains(&hash) {
            return true;
        }
        match announced {
            GenTxid::Txid(txid) => mempool.contains_txid(&txid),
            GenTxid::Wtxid(wtxid) => mempool.contains_wtxid(&wtxid),
        }
    }

    /// Whether the node already has it; otherwise it waits to be requested.
    pub fn add_announcement(
        &mut self,
        peer: PeerId,
        announced: GenTxid,
        now: Instant,
        mempool: &Mempool,
    ) -> bool {
        if let GenTxid::Wtxid(wtxid) = announced
            && let Some(orphan) = self.orphanage.get(&wtxid)
        {
            self.add_orphan_resolution_candidate_for(&orphan, peer, now, mempool);
            return true;
        }
        if self.already_have(announced, ReconsiderableRefusals::Counted, mempool) {
            return true;
        }
        let Some(info) = self.peers.get(&peer).copied() else {
            return false;
        };
        let is_limited = self.is_limited(peer);
        if is_limited && self.tracker.count(peer) >= MAX_PEER_TX_ANNOUNCEMENTS {
            return false;
        }
        let mut delay = Duration::ZERO;
        if !info.is_preferred {
            delay += NON_PREFERRED_PEER_TX_DELAY;
        }
        if !announced.is_wtxid() && self.wtxid_peer_count > 0 {
            delay += TXID_RELAY_DELAY;
        }
        if is_limited && self.tracker.count_in_flight(peer) >= MAX_PEER_TX_REQUEST_IN_FLIGHT {
            delay += OVERLOADED_PEER_TX_DELAY;
        }
        self.tracker
            .received_inventory(peer, announced, info.is_preferred, now + delay);
        false
    }

    /// An orphan announced again by `peer`: its missing parents are asked of that peer.
    fn add_orphan_resolution_candidate_for(
        &mut self,
        orphan: &OrphanTransaction,
        peer: PeerId,
        now: Instant,
        mempool: &Mempool,
    ) {
        let missing: Vec<Txid> = Orphanage::unique_parents(&orphan.transaction)
            .into_iter()
            .filter(|parent| {
                !self.already_have(
                    GenTxid::Txid(*parent),
                    ReconsiderableRefusals::Ignored,
                    mempool,
                )
            })
            .collect();
        if missing.is_empty() {
            return;
        }
        if self.add_orphan_resolution_candidate(&missing, &orphan.wtxid, peer, now) {
            self.orphanage.add_announcer(&orphan.wtxid, peer);
        }
    }

    /// `peer` is asked for the missing parents, as if it had announced them; whether it was.
    fn add_orphan_resolution_candidate(
        &mut self,
        missing_parents: &[Txid],
        orphan: &Wtxid,
        peer: PeerId,
        now: Instant,
    ) -> bool {
        let Some(info) = self.peers.get(&peer).copied() else {
            return false;
        };
        if self.orphanage.has_from_peer(orphan, peer) {
            return false;
        }
        let is_limited = self.is_limited(peer);
        let tracked = self
            .tracker
            .count(peer)
            .saturating_add(missing_parents.len());
        if is_limited && tracked > MAX_PEER_TX_ANNOUNCEMENTS {
            return false;
        }
        let mut delay = Duration::ZERO;
        if !info.is_preferred {
            delay += NON_PREFERRED_PEER_TX_DELAY;
        }
        if self.wtxid_peer_count > 0 {
            delay += TXID_RELAY_DELAY;
        }
        if is_limited && self.tracker.count_in_flight(peer) >= MAX_PEER_TX_REQUEST_IN_FLIGHT {
            delay += OVERLOADED_PEER_TX_DELAY;
        }
        for parent in missing_parents {
            self.tracker.received_inventory(
                peer,
                GenTxid::Txid(*parent),
                info.is_preferred,
                now + delay,
            );
        }
        true
    }

    /// What to ask `peer` for now; each request marked, with its expiry 60 seconds on.
    pub fn requests_to_send(
        &mut self,
        peer: PeerId,
        now: Instant,
        mempool: &Mempool,
    ) -> Vec<GenTxid> {
        let mut expired = Vec::new();
        let requestable = self.tracker.requestable(peer, now, &mut expired);
        let mut requests = Vec::new();
        for announced in requestable {
            if self.already_have(announced, ReconsiderableRefusals::Ignored, mempool) {
                self.tracker.forget(&announced.hash());
                continue;
            }
            requests.push(announced);
            self.tracker
                .requested(peer, &announced.hash(), now + GETDATA_TX_INTERVAL);
        }
        requests
    }

    pub fn received_not_found(&mut self, peer: PeerId, announced: &[GenTxid]) {
        for not_found in announced {
            self.tracker.received_response(peer, &not_found.hash());
        }
    }

    /// No more requests for it, its orphan children tried again.
    pub fn mempool_accepted(&mut self, accepted: &Transaction) {
        let identifiers = accepted.identifiers();
        self.tracker.forget(identifiers.txid.as_hash());
        self.tracker.forget(identifiers.wtxid.as_hash());
        self.orphanage
            .add_children_to_work_set(accepted, &mut self.random);
        self.orphanage.erase(&identifiers.wtxid);
    }

    /// Whether to validate it, or the package to try instead.
    pub fn received_transaction(
        &mut self,
        peer: PeerId,
        received: &ReceivedTransaction,
        mempool: &Mempool,
    ) -> (bool, Option<OneParentOneChild>) {
        self.tracker
            .received_response(peer, received.txid.as_hash());
        if received.has_witness() {
            self.tracker
                .received_response(peer, received.wtxid.as_hash());
        }
        if self.already_have(
            GenTxid::Wtxid(received.wtxid),
            ReconsiderableRefusals::Ignored,
            mempool,
        ) {
            return (false, None);
        }
        if self
            .recent_rejects_reconsiderable
            .contains(received.wtxid.as_hash())
        {
            return (false, self.find_one_parent_one_child(received, peer));
        }
        (true, None)
    }

    /// The next orphan whose parent came, for the peer that announced it.
    pub fn orphan_to_reconsider(&mut self, peer: PeerId) -> Option<ReceivedTransaction> {
        let orphan = self.orphanage.take_to_reconsider(peer)?;
        Some(ReceivedTransaction {
            transaction: Arc::clone(&orphan.transaction),
            raw_bytes: Arc::clone(&orphan.raw_bytes),
            txid: orphan.txid,
            wtxid: orphan.wtxid,
        })
    }

    /// A package member whose txid the mempool holds under another witness.
    pub fn mempool_has_different_witness(&mut self, received: &ReceivedTransaction) {
        self.recent_rejects.insert(*received.wtxid.as_hash());
        self.tracker.forget(received.wtxid.as_hash());
        self.orphanage.erase(&received.wtxid);
    }

    /// The package is not tried again.
    pub fn mempool_rejected_package(&mut self, parent: &Wtxid, child: &Wtxid) {
        self.recent_rejects_reconsiderable
            .insert(package_hash(&[*parent, *child]));
    }

    /// A child of `parent` from the same peer, not already refused with it, newest first.
    fn find_one_parent_one_child(
        &self,
        parent: &ReceivedTransaction,
        peer: PeerId,
    ) -> Option<OneParentOneChild> {
        let children = self.orphanage.children_from_same_peer(&parent.txid, peer);
        for child in children {
            let pair_hash = package_hash(&[parent.wtxid, child.wtxid]);
            let was_refused_together = self.recent_rejects_reconsiderable.contains(&pair_hash);
            let is_child_refused = self.recent_rejects.contains(child.txid.as_hash());
            if was_refused_together || is_child_refused {
                continue;
            }
            let child = ReceivedTransaction {
                transaction: Arc::clone(&child.transaction),
                raw_bytes: Arc::clone(&child.raw_bytes),
                txid: child.txid,
                wtxid: child.wtxid,
            };
            return Some(OneParentOneChild {
                parent: parent.clone(),
                child,
                parent_sender: peer,
                child_sender: peer,
            });
        }
        None
    }
}

/// What a refusal leaves to the download manager.
#[derive(Debug, Clone, Copy)]
pub struct Refusal<'received> {
    /// The transaction.
    pub received: &'received ReceivedTransaction,
    /// Its reject class.
    pub class: RejectClass,
    /// The peer it came from.
    pub peer: PeerId,
    /// Which try refused it.
    pub attempt: Attempt,
}

/// Which try of a transaction a verdict is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempt {
    /// Received from a peer and judged for the first time.
    FirstReceipt,
    /// Judged again: an orphan whose parents came, or a member of a package.
    Retry,
}

impl TransactionDownload {
    pub fn mempool_rejected(
        &mut self,
        refusal: Refusal<'_>,
        now: Instant,
        mempool: &Mempool,
    ) -> AfterRejection {
        let mut after = AfterRejection {
            keep_for_compact_blocks: refusal.attempt == Attempt::FirstReceipt,
            ..AfterRejection::default()
        };
        match refusal.class {
            RejectClass::MissingInputs => {
                self.rejected_as_orphan(refusal, now, mempool, &mut after);
            }
            RejectClass::WitnessStripped => after.keep_for_compact_blocks = false,
            RejectClass::Reconsiderable => {
                let wtxid = refusal.received.wtxid;
                self.recent_rejects_reconsiderable.insert(*wtxid.as_hash());
                if refusal.attempt == Attempt::FirstReceipt {
                    after.package = self.find_one_parent_one_child(refusal.received, refusal.peer);
                }
                self.tracker.forget(wtxid.as_hash());
            }
            RejectClass::Consensus
            | RejectClass::InputsNotStandard
            | RejectClass::NotStandard
            | RejectClass::PrematureSpend
            | RejectClass::WitnessMutated
            | RejectClass::Conflict
            | RejectClass::MempoolPolicy => self.rejected_for_good(refusal.received, refusal.class),
        }
        if refusal.class != RejectClass::MissingInputs {
            self.orphanage.erase(&refusal.received.wtxid);
        }
        after
    }

    /// A refusal that no package can change: the wtxid remembered, and the txid too when the inputs
    /// are what was refused.
    fn rejected_for_good(&mut self, received: &ReceivedTransaction, class: RejectClass) {
        self.recent_rejects.insert(*received.wtxid.as_hash());
        self.tracker.forget(received.wtxid.as_hash());
        if class == RejectClass::InputsNotStandard && received.has_witness() {
            self.recent_rejects.insert(*received.txid.as_hash());
            self.tracker.forget(received.txid.as_hash());
        }
    }

    /// A transaction missing inputs: an orphan when its parents may come, refused for good when a
    /// parent was refused.
    fn rejected_as_orphan(
        &mut self,
        refusal: Refusal<'_>,
        now: Instant,
        mempool: &Mempool,
        after: &mut AfterRejection,
    ) {
        let received = refusal.received;
        let is_known_reject = self.recent_rejects.contains(received.wtxid.as_hash());
        if refusal.attempt == Attempt::Retry || is_known_reject {
            return;
        }
        let parents = Orphanage::unique_parents(&received.transaction);
        if self.has_rejected_parents(&parents, mempool) {
            self.recent_rejects.insert(*received.txid.as_hash());
            self.recent_rejects.insert(*received.wtxid.as_hash());
            self.tracker.forget(received.txid.as_hash());
            self.tracker.forget(received.wtxid.as_hash());
            crate::log_debug!(
                LogCategory::Mempool,
                "not keeping orphan with rejected parents {} (wtxid={})",
                received.txid,
                received.wtxid
            );
            return;
        }
        let missing: Vec<Txid> = parents
            .into_iter()
            .filter(|parent| {
                !self.already_have(
                    GenTxid::Txid(*parent),
                    ReconsiderableRefusals::Ignored,
                    mempool,
                )
            })
            .collect();
        // An orphan already kept is not kept a second time for compact blocks.
        if self.orphanage.has(&received.wtxid) {
            after.keep_for_compact_blocks = false;
        }
        let mut candidates = vec![refusal.peer];
        candidates.extend(self.tracker.candidate_peers(received.txid.as_hash()));
        if received.has_witness() {
            candidates.extend(self.tracker.candidate_peers(received.wtxid.as_hash()));
        }
        // One copy for every candidate, which the orphanage shares.
        let orphan = Arc::new(received.as_orphan());
        for candidate in candidates {
            if self.add_orphan_resolution_candidate(&missing, &received.wtxid, candidate, now) {
                self.orphanage.add_shared(Arc::clone(&orphan), candidate);
            }
        }
        self.tracker.forget(received.txid.as_hash());
        self.tracker.forget(received.wtxid.as_hash());
        after.unique_parents = missing;
    }

    /// Whether a parent was refused for good, or more than one on fees (a 1p1c package could not
    /// bring them all).
    fn has_rejected_parents(&self, parents: &[Txid], mempool: &Mempool) -> bool {
        let mut reconsiderable_parent_seen = false;
        for parent in parents {
            if self.recent_rejects.contains(parent.as_hash()) {
                return true;
            }
            let is_reconsiderable = self
                .recent_rejects_reconsiderable
                .contains(parent.as_hash())
                && !mempool.contains_txid(parent);
            if is_reconsiderable {
                if reconsiderable_parent_seen {
                    return true;
                }
                reconsiderable_parent_seen = true;
            }
        }
        false
    }
}

/// SHA-256 of the wtxids, sorted as numbers.
pub(crate) fn package_hash(wtxids: &[Wtxid]) -> Hash256 {
    let mut sorted = wtxids.to_vec();
    sorted.sort_by(|left, right| {
        let left_bytes = left.as_hash().as_bytes();
        let right_bytes = right.as_hash().as_bytes();
        left_bytes.iter().rev().cmp(right_bytes.iter().rev())
    });
    let mut hasher = Sha256::new();
    for wtxid in &sorted {
        hasher.update(wtxid.as_hash().as_bytes());
    }
    Hash256::from_bytes(hasher.finalize())
}

#[cfg(test)]
#[path = "known_verdicts_tests.rs"]
mod known_verdicts_tests;

#[cfg(test)]
mod tests {
    use crate::clock::Instant;

    use bitcoin2050_primitives::{Hash256, Wtxid};

    use std::sync::Arc;

    use super::{
        DownloadPeer, MAX_PEER_TX_ANNOUNCEMENTS, ReceivedTransaction, TransactionDownload,
    };
    use crate::mempool::Mempool;
    use crate::mempool::options::MempoolOptions;
    use crate::peer_pool::PeerId;
    use crate::tx_relay::GenTxid;
    use crate::tx_relay::random::RelayRandom;

    fn announced(index: u32) -> GenTxid {
        let mut bytes = [0_u8; 32];
        bytes[..4].copy_from_slice(&index.to_le_bytes());
        GenTxid::Wtxid(Wtxid::from_hash(Hash256::from_bytes(bytes)))
    }

    /// A peer at the 5,000 announcements gets no more tracked.
    #[test]
    fn breaking_a_peer_at_five_thousand_announcements_gets_no_more_tracked() {
        let mut download = TransactionDownload::new(RelayRandom::seeded(2_050));
        let peer = PeerId::for_tests(1);
        download.connected_peer(
            peer,
            DownloadPeer {
                is_preferred: true,
                relays_by_wtxid: true,
            },
        );
        let mempool = Mempool::new(MempoolOptions::default());
        let now = Instant::now();

        let limit = u32::try_from(MAX_PEER_TX_ANNOUNCEMENTS).unwrap();
        for index in 0..limit {
            download.add_announcement(peer, announced(index), now, &mempool);
        }
        let count_at_the_limit = download.tracker.count(peer);
        let one_more_was_had = download.add_announcement(peer, announced(limit), now, &mempool);

        assert_eq!(count_at_the_limit, MAX_PEER_TX_ANNOUNCEMENTS);
        assert!(!one_more_was_had);
        assert_eq!(download.tracker.count(peer), MAX_PEER_TX_ANNOUNCEMENTS);
    }

    /// An orphan shares the received transaction and its bytes, where the node copied both, and its
    /// weight is the one the policy computes.
    #[test]
    fn derived_an_orphan_shares_the_received_transaction() {
        let transaction =
            crate::test_mempool::spending(&[crate::test_mempool::confirmed_outpoint(0)], &[1_000]);
        let raw_bytes = crate::test_mempool::bytes_of(&transaction);
        let identifiers = transaction.identifiers();
        let received = ReceivedTransaction {
            transaction: Arc::new(transaction),
            raw_bytes: Arc::new(raw_bytes.clone()),
            txid: identifiers.txid,
            wtxid: identifiers.wtxid,
        };

        let orphan = received.as_orphan();

        assert!(Arc::ptr_eq(&orphan.transaction, &received.transaction));
        assert!(Arc::ptr_eq(&orphan.raw_bytes, &received.raw_bytes));
        assert_eq!(*orphan.raw_bytes, raw_bytes);
    }
}
