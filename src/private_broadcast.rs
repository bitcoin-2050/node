//! The payments that the node sends for its operator without showing that they come from here (`-privatebroadcast`): each is
//! given to a few peers, over connections through Tor that carry it alone and are closed at once. It waits here, not in the
//! mempool, where it enters when it comes back from the network like that of anybody else.

pub(crate) mod conversation;
pub mod start;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use bitcoin2050_primitives::{Hash256, Txid, Wtxid};

use crate::mempool::package::PackageTransaction;
use crate::peer_endpoint::PeerEndpoint;
use crate::peer_pool::PeerId;

/// To how many peers a payment is given at first.
pub const FIRST_PEERS: usize = 3;
/// A payment that no peer took for so long is given to one more.
const PATIENCE_BEFORE_A_PEER_TAKES_IT: Duration = Duration::from_mins(5);
/// A payment that a peer took and that did not come back for so long is given to one more.
const PATIENCE_BEFORE_IT_COMES_BACK: Duration = Duration::from_mins(1);
/// The most payments followed at once: past them, one more is refused rather than another forgotten.
pub const MOST_PAYMENTS: usize = 10_000;
/// The most peers a payment is given to, unless it is given to the node again.
pub const MOST_PEERS: usize = 1_000;

/// A payment sent this way.
#[derive(Debug)]
pub struct PrivatePayment {
    pub txid: Txid,
    pub wtxid: Wtxid,
    pub payment: PackageTransaction,
}

/// A peer that a payment was given to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    pub address: PeerEndpoint,
    /// When the payment was picked for it.
    pub told_at: SystemTime,
    /// When it said that it had read it.
    pub taken_at: Option<SystemTime>,
}

/// How far a payment is.
#[derive(Debug, Clone)]
pub struct PaymentProgress {
    pub payment: Arc<PrivatePayment>,
    pub added_at: SystemTime,
    pub recipients: Vec<Recipient>,
}

impl PrivatePayment {
    #[must_use]
    pub fn new(payment: PackageTransaction) -> PrivatePayment {
        let identifiers = payment.transaction.identifiers();
        PrivatePayment {
            txid: identifiers.txid,
            wtxid: identifiers.wtxid,
            payment,
        }
    }
}

impl PaymentProgress {
    /// To how many more peers it may be given.
    #[must_use]
    pub fn attempts_left(&self) -> usize {
        MOST_PEERS.saturating_sub(self.recipients.len())
    }
}

/// What came of a payment given to the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Addition {
    Added,
    /// It is being sent already.
    AlreadyThere,
    /// [`MOST_PAYMENTS`] are.
    NoRoom,
}

/// A payment, and those it was given to.
#[derive(Debug)]
struct Followed {
    payment: Arc<PrivatePayment>,
    added_at: SystemTime,
    given: Vec<Given>,
    /// To how many peers it is to be given, those of `given` included.
    planned_count: usize,
    /// Whether nothing more is to be done past `planned_count`: it came back, or no node would take it any more.
    is_settled: bool,
}

#[derive(Debug)]
struct Given {
    peer: PeerId,
    recipient: Recipient,
    is_over: bool,
}

impl Followed {
    fn new(payment: Arc<PrivatePayment>, now: SystemTime) -> Followed {
        Followed {
            payment,
            added_at: now,
            given: Vec::new(),
            planned_count: FIRST_PEERS,
            is_settled: false,
        }
    }

    /// Settled or not: the peers planned are all told, so that the first one's quick answer shows nothing.
    fn awaits_a_peer(&self) -> bool {
        self.given.len() < self.planned_count.min(MOST_PEERS)
    }

    fn is_over(&self) -> bool {
        self.is_settled && !self.awaits_a_peer() && self.given.iter().all(|given| given.is_over)
    }

    /// Whether it should have come back by `now`.
    fn is_late(&self, now: SystemTime) -> bool {
        if self.is_settled || self.planned_count >= MOST_PEERS {
            return false;
        }
        let last_taken_at = self
            .given
            .iter()
            .filter_map(|given| given.recipient.taken_at)
            .max();
        let (since, patience) = match last_taken_at {
            Some(taken_at) => (taken_at, PATIENCE_BEFORE_IT_COMES_BACK),
            None => (self.added_at, PATIENCE_BEFORE_A_PEER_TAKES_IT),
        };
        now.duration_since(since)
            .is_ok_and(|waited| waited > patience)
    }

    /// Those given to the fewest peers come first, then those the fewest took, then those told the longest ago.
    fn urgency(&self) -> (usize, usize, Option<SystemTime>, Option<SystemTime>) {
        let recipients = || self.given.iter().map(|given| &given.recipient);
        (
            self.given.len(),
            recipients()
                .filter(|recipient| recipient.taken_at.is_some())
                .count(),
            recipients().map(|recipient| recipient.told_at).max(),
            recipients()
                .filter_map(|recipient| recipient.taken_at)
                .max(),
        )
    }

    fn progress(&self) -> PaymentProgress {
        PaymentProgress {
            payment: Arc::clone(&self.payment),
            added_at: self.added_at,
            recipients: self
                .given
                .iter()
                .map(|given| given.recipient.clone())
                .collect(),
        }
    }
}

#[derive(Debug, Default)]
struct Queue {
    by_wtxid: BTreeMap<Wtxid, Followed>,
    /// How many connections are still to be opened.
    wanted_connections: usize,
    is_hidden_way_there: bool,
}

/// The payments sent this way, shared by who gives them, who carries them and who sees them come back.
#[derive(Debug, Clone, Default)]
pub struct PrivateBroadcast(Arc<Mutex<Queue>>);

impl PrivateBroadcast {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        // Each change is whole: a thread that panicked leaves nothing half done.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether peers of Tor or of I2P can be called, as the pool last said.
    #[must_use]
    pub fn is_hidden_way_there(&self) -> bool {
        self.lock().is_hidden_way_there
    }

    pub(crate) fn note_whether_a_hidden_way_is_there(&self, is_reached: bool) {
        self.lock().is_hidden_way_there = is_reached;
    }

    /// Sends `payment`, given at `now`. One given to as many peers as may be starts again.
    #[must_use]
    pub fn add(&self, payment: PrivatePayment, now: SystemTime) -> Addition {
        let mut queue = self.lock();
        queue.by_wtxid.retain(|_, followed| !followed.is_over());
        let wtxid = payment.wtxid;
        match queue.by_wtxid.get(&wtxid) {
            Some(followed) if followed.given.len() < MOST_PEERS => return Addition::AlreadyThere,
            None if queue.by_wtxid.len() >= MOST_PAYMENTS => return Addition::NoRoom,
            Some(_) | None => {}
        }
        let followed = Followed::new(Arc::new(payment), now);
        queue.by_wtxid.insert(wtxid, followed);
        queue.wanted_connections = queue.wanted_connections.saturating_add(FIRST_PEERS);
        Addition::Added
    }

    /// Stops sending the payments that `hash` names, by their txid or their wtxid; those it stopped.
    #[must_use]
    pub fn abort(&self, hash: &Hash256) -> Vec<Arc<PrivatePayment>> {
        let mut queue = self.lock();
        let is_named = |followed: &Followed| {
            let payment = &followed.payment;
            payment.txid.as_hash() == hash || payment.wtxid.as_hash() == hash
        };
        let named = queue
            .by_wtxid
            .extract_if(.., |_, followed| is_named(followed));
        let stopped: Vec<Followed> = named.map(|(_, followed)| followed).collect();
        for followed in &stopped {
            let spared = followed.planned_count.saturating_sub(followed.given.len());
            queue.wanted_connections = queue.wanted_connections.saturating_sub(spared);
        }
        stopped
            .into_iter()
            .map(|followed| followed.payment)
            .collect()
    }

    /// The payments on their way, but those that came back.
    #[must_use]
    pub fn progress(&self) -> Vec<PaymentProgress> {
        let queue = self.lock();
        let on_their_way = queue
            .by_wtxid
            .values()
            .filter(|followed| !followed.is_settled);
        on_their_way.map(Followed::progress).collect()
    }

    /// The payment `wtxid` came back from the network, or no node would take it any more; `false` for one of nobody here.
    pub(crate) fn settle(&self, wtxid: &Wtxid) -> bool {
        let mut queue = self.lock();
        let followed = queue.by_wtxid.get_mut(wtxid);
        followed
            .map(|followed| followed.is_settled = true)
            .is_some()
    }

    /// Those that should have come back by `now`.
    pub(crate) fn late_payments(&self, now: SystemTime) -> Vec<Arc<PrivatePayment>> {
        let queue = self.lock();
        let late = queue
            .by_wtxid
            .values()
            .filter(|followed| followed.is_late(now));
        late.map(|followed| Arc::clone(&followed.payment)).collect()
    }

    /// One more peer is told of the payment `wtxid`; `false` when some are still to be.
    pub(crate) fn plan_one_more_peer(&self, wtxid: &Wtxid) -> bool {
        let mut queue = self.lock();
        let Some(followed) = queue.by_wtxid.get_mut(wtxid) else {
            return false;
        };
        let has_all_it_may = followed.planned_count >= MOST_PEERS;
        if followed.is_settled || followed.awaits_a_peer() || has_all_it_may {
            return false;
        }
        followed.planned_count = followed.planned_count.saturating_add(1);
        queue.wanted_connections = queue.wanted_connections.saturating_add(1);
        true
    }

    /// How many connections are still to be opened.
    pub(crate) fn wanted_connections(&self) -> usize {
        self.lock().wanted_connections
    }

    /// One of them is open; how many are left.
    pub(crate) fn note_connection_open(&self) -> usize {
        let mut queue = self.lock();
        queue.wanted_connections = queue.wanted_connections.saturating_sub(1);
        queue.wanted_connections
    }

    /// A connection ended before the peer said who it is: another takes its place, if a payment waits for it.
    pub(crate) fn replace_connection(&self) {
        let mut queue = self.lock();
        if queue.by_wtxid.values().any(Followed::awaits_a_peer) {
            queue.wanted_connections = queue.wanted_connections.saturating_add(1);
        }
    }

    /// The payment that `peer`, at `address`, is told of: one alone, or it would learn that two come from the same node.
    pub(crate) fn pick_for(
        &self,
        peer: PeerId,
        address: PeerEndpoint,
        now: SystemTime,
    ) -> Option<Arc<PrivatePayment>> {
        let mut queue = self.lock();
        let waiting = queue
            .by_wtxid
            .values_mut()
            .filter(|followed| followed.awaits_a_peer());
        let followed = waiting.min_by_key(|followed| followed.urgency())?;
        followed.given.push(Given {
            peer,
            recipient: Recipient {
                address,
                told_at: now,
                taken_at: None,
            },
            is_over: false,
        });
        Some(Arc::clone(&followed.payment))
    }

    /// `peer` answered after the payment: it has read it.
    pub(crate) fn note_taken_by(&self, peer: PeerId, now: SystemTime) {
        self.change_what_was_given_to(peer, |given| given.recipient.taken_at = Some(now));
    }

    /// The connection with `peer` is over.
    pub(crate) fn note_left(&self, peer: PeerId) {
        self.change_what_was_given_to(peer, |given| given.is_over = true);
    }

    fn change_what_was_given_to(&self, peer: PeerId, change: impl FnOnce(&mut Given)) {
        let mut queue = self.lock();
        let mut every_one = queue
            .by_wtxid
            .values_mut()
            .flat_map(|followed| &mut followed.given);
        if let Some(given) = every_one.find(|given| given.peer == peer) {
            change(given);
        }
    }
}

#[cfg(test)]
mod tests;
