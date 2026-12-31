//! What nodes remember of a payment refused for each reason, and what they do with the child that comes without its parent.
//! Where these cases come from is in the `NOTICE` file at the root.

use std::sync::Arc;

use bitcoin2050_primitives::{Hash256, OutPoint, Transaction, Txid, Witness};

use super::{
    AfterRejection, Attempt, DownloadPeer, GenTxid, ReceivedTransaction, Refusal,
    TransactionDownload,
};
use crate::clock::Instant;
use crate::mempool::Mempool;
use crate::mempool::options::MempoolOptions;
use crate::mempool::reject::RejectClass;
use crate::peer_pool::PeerId;
use crate::test_mempool::{
    FEE_SATS, TEST_COIN_VALUE_SATS, TestChain, accept, bytes_of, confirmed_outpoint, output_of,
    spending,
};
use crate::tx_relay::random::RelayRandom;

/// What is known of a payment after its refusal, in this order: its txid is refused, its wtxid is; its txid may pass in a package, its
/// wtxid may; it is kept for the blocks that come short; its txid is not asked for again, nor its wtxid.
type Memory = [bool; 7];

/// What nodes remember of a payment with a witness, for each reason.
const KNOWN_MEMORIES: [(RejectClass, [u8; 7]); 10] = [
    (RejectClass::Consensus, [0, 1, 0, 0, 1, 0, 1]),
    (RejectClass::InputsNotStandard, [1, 1, 0, 0, 1, 1, 1]),
    (RejectClass::NotStandard, [0, 1, 0, 0, 1, 0, 1]),
    (RejectClass::MissingInputs, [0, 0, 0, 0, 1, 0, 1]),
    (RejectClass::PrematureSpend, [0, 1, 0, 0, 1, 0, 1]),
    (RejectClass::WitnessMutated, [0, 1, 0, 0, 1, 0, 1]),
    (RejectClass::WitnessStripped, [0, 0, 0, 0, 0, 0, 0]),
    (RejectClass::Conflict, [0, 1, 0, 0, 1, 0, 1]),
    (RejectClass::MempoolPolicy, [0, 1, 0, 0, 1, 0, 1]),
    (RejectClass::Reconsiderable, [0, 0, 0, 1, 1, 0, 1]),
];
/// The places of a memory that say something of a payment without a witness, whose two identifiers are one.
const KNOWN_WITHOUT_WITNESS: [usize; 4] = [1, 3, 4, 6];
const MANY_PARENTS: u8 = 24;

/// A node with one peer, which announces by wtxid.
struct Scene {
    download: TransactionDownload,
    mempool: Mempool,
    peer: PeerId,
    now: Instant,
}

impl Scene {
    fn new() -> Scene {
        let mut download = TransactionDownload::new(RelayRandom::seeded(1));
        let peer = PeerId::for_tests(1);
        let info = DownloadPeer {
            is_preferred: false,
            relays_by_wtxid: true,
        };
        download.connected_peer(peer, info);
        Scene {
            download,
            mempool: Mempool::new(MempoolOptions::default()),
            peer,
            now: Instant::now(),
        }
    }

    /// The payment is refused for `class`, the first time that it comes.
    fn refuse(&mut self, received: &ReceivedTransaction, class: RejectClass) -> AfterRejection {
        let refusal = Refusal {
            received,
            class,
            peer: self.peer,
            attempt: Attempt::FirstReceipt,
        };
        self.download
            .mempool_rejected(refusal, self.now, &self.mempool)
    }

    fn is_had(&mut self, announced: GenTxid) -> bool {
        self.download
            .add_announcement(self.peer, announced, self.now, &self.mempool)
    }

    fn memory_of(&mut self, refused: &ReceivedTransaction, is_kept: bool) -> Memory {
        let [txid, wtxid] = [*refused.txid.as_hash(), *refused.wtxid.as_hash()];
        let rejects = &self.download.recent_rejects;
        let on_fees = &self.download.recent_rejects_reconsiderable;
        let [txid_refused, wtxid_refused] = [txid, wtxid].map(|hash| rejects.contains(&hash));
        let [txid_on_fees, wtxid_on_fees] = [txid, wtxid].map(|hash| on_fees.contains(&hash));
        [
            txid_refused,
            wtxid_refused,
            txid_on_fees,
            wtxid_on_fees,
            is_kept,
            self.is_had(GenTxid::Txid(refused.txid)),
            self.is_had(GenTxid::Wtxid(refused.wtxid)),
        ]
    }
}

fn received(transaction: &Transaction) -> ReceivedTransaction {
    let identifiers = transaction.identifiers();
    ReceivedTransaction {
        transaction: Arc::new(transaction.clone()),
        raw_bytes: Arc::new(bytes_of(transaction)),
        txid: identifiers.txid,
        wtxid: identifiers.wtxid,
    }
}

/// A payment that spends `spent`, with a witness or without.
fn payment(spent: &[OutPoint], has_witness: bool) -> Transaction {
    let mut transaction = spending(spent, &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    if !has_witness {
        for input in &mut transaction.inputs {
            input.witness = Witness::default();
        }
    }
    transaction
}

#[test]
fn passing_every_known_reason_leaves_its_known_memory() {
    let forms = [(true, true), (true, false), (false, true), (false, false)];
    for (parent_has_witness, child_has_witness) in forms {
        let parent_transaction = payment(&[confirmed_outpoint(0)], parent_has_witness);
        let child_outpoint = output_of(&parent_transaction, 0);
        let parent = received(&parent_transaction);
        let child = received(&payment(&[child_outpoint], child_has_witness));
        for (class, known) in KNOWN_MEMORIES {
            let known = known.map(|flag| flag == 1);
            let mut scene = Scene::new();
            let is_kept = scene.refuse(&parent, class).keep_for_compact_blocks;
            let memory = scene.memory_of(&parent, is_kept);
            if parent_has_witness {
                assert_eq!(memory, known, "{class:?}");
            }
            for place in KNOWN_WITHOUT_WITNESS {
                assert_eq!(memory[place], known[place], "{class:?}, {place}");
            }

            // A child that names a parent refused is refused with it; any other waits for its parent.
            let is_parent_refused = if parent_has_witness {
                known[0]
            } else {
                known[1]
            };
            scene.refuse(&child, RejectClass::MissingInputs);
            for hash in [child.txid.as_hash(), child.wtxid.as_hash()] {
                let is_refused = scene.download.recent_rejects.contains(hash);
                assert_eq!(is_refused, is_parent_refused, "{class:?}");
            }
            let is_waiting = scene.download.orphanage.has(&child.wtxid);
            assert_eq!(is_waiting, !is_parent_refused, "{class:?}");
        }
    }
}

/// What a parent already is for the node: refused, refused on its fees, in a block, in the mempool; and every mix of these.
#[test]
fn neutral_a_child_waits_unless_its_parent_was_refused_for_good() {
    let chain = TestChain::with_coins(1);
    let parent = payment(&[confirmed_outpoint(0)], true);
    let child = received(&payment(&[output_of(&parent, 0)], true));
    let parent_hash = *parent.identifiers().txid.as_hash();
    for mix in 0..16_u8 {
        let [is_refused, is_refused_on_fees, is_confirmed, is_held] =
            [0, 1, 2, 3].map(|bit| (mix >> bit) & 1 == 1);
        let mut scene = Scene::new();
        if is_refused {
            scene.download.recent_rejects.insert(parent_hash);
        }
        if is_refused_on_fees {
            scene
                .download
                .recent_rejects_reconsiderable
                .insert(parent_hash);
        }
        if is_confirmed {
            scene.download.recent_confirmed.insert(parent_hash);
        }
        if is_held {
            accept(&mut scene.mempool, &chain, &parent).unwrap();
        }

        let after = scene.refuse(&child, RejectClass::MissingInputs);

        assert!(after.package.is_none(), "{mix}");
        assert!(after.keep_for_compact_blocks, "{mix}");
        assert_eq!(
            scene.download.orphanage.has(&child.wtxid),
            !is_refused,
            "{mix}"
        );
        let is_asked_for = !is_refused && !is_confirmed && !is_held;
        assert_eq!(
            after.unique_parents.len(),
            usize::from(is_asked_for),
            "{mix}"
        );
    }
}

fn invented_outpoint(number: u8, output_index: u32) -> OutPoint {
    OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes([number; 32])),
        output_index,
    }
}

/// One parent refused on its fees may come in a package with its child; a second one, or one refused for good, may not.
#[test]
fn breaking_a_child_of_two_refused_parents_does_not_wait() {
    let outpoints: Vec<OutPoint> = (1..=MANY_PARENTS)
        .map(|number| invented_outpoint(number, 0))
        .collect();
    let [first, second] = [1, 2].map(|number| *invented_outpoint(number, 0).txid.as_hash());
    let child = received(&payment(&outpoints, true));

    let mut scene = Scene::new();
    scene.download.recent_rejects_reconsiderable.insert(first);
    let after = scene.refuse(&child, RejectClass::MissingInputs);
    assert_eq!(after.unique_parents.len(), usize::from(MANY_PARENTS));
    assert!(scene.download.orphanage.has(&child.wtxid));

    let mut others_confirmed = Scene::new();
    others_confirmed
        .download
        .recent_rejects_reconsiderable
        .insert(first);
    for outpoint in &outpoints[1..] {
        let confirmed = &mut others_confirmed.download.recent_confirmed;
        confirmed.insert(*outpoint.txid.as_hash());
    }
    let last_parent = others_confirmed.refuse(&child, RejectClass::MissingInputs);
    assert_eq!(last_parent.unique_parents, [outpoints[0].txid]);
    assert!(others_confirmed.download.orphanage.has(&child.wtxid));

    for is_first_refused_for_good in [false, true] {
        let mut two_refused = Scene::new();
        two_refused
            .download
            .recent_rejects_reconsiderable
            .insert(second);
        let first_refusals = if is_first_refused_for_good {
            &mut two_refused.download.recent_rejects
        } else {
            &mut two_refused.download.recent_rejects_reconsiderable
        };
        first_refusals.insert(first);
        let refused = two_refused.refuse(&child, RejectClass::MissingInputs);
        assert_eq!(refused.unique_parents, Vec::<Txid>::new());
        assert!(refused.keep_for_compact_blocks);
        assert!(!two_refused.download.orphanage.has(&child.wtxid));
    }
}

/// Two outputs of the same parent are one parent.
#[test]
fn derived_a_parent_spent_twice_counts_once() {
    let child = received(&payment(
        &[invented_outpoint(1, 0), invented_outpoint(1, 1)],
        true,
    ));
    let mut scene = Scene::new();
    let parent = invented_outpoint(1, 0).txid;
    scene
        .download
        .recent_rejects_reconsiderable
        .insert(*parent.as_hash());

    let after = scene.refuse(&child, RejectClass::MissingInputs);

    assert_eq!(after.unique_parents, [parent]);
    assert!(scene.download.orphanage.has(&child.wtxid));
}
