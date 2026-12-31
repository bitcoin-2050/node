//! Which payments without their parent nodes keep, for whom, and which they let go first: the scenes that they check it on.
//! Where they come from is in the `NOTICE` file at the root.

use std::sync::Arc;

use bitcoin2050_primitives::{
    Hash256, OutPoint, Transaction, TransactionEncoding, Txid, Witness, Wtxid,
};

use super::{
    DEFAULT_MAX_LATENCY_SCORE, DEFAULT_RESERVED_WEIGHT_PER_PEER, OrphanTransaction, Orphanage,
};
use crate::peer_pool::PeerId;
use crate::test_mempool::spending;
use crate::tx_relay::random::RelayRandom;

const OUTPUT_SATS: u64 = 1_000;
/// A weight that no scene reaches.
const ROOM_FOR_ALL: u64 = 10_000_000;

fn invented_outpoint(number: u64, output_index: u32) -> OutPoint {
    let mut bytes = [0xee; 32];
    bytes[..8].copy_from_slice(&number.to_le_bytes());
    OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes(bytes)),
        output_index,
    }
}

fn orphan_of(transaction: Transaction) -> OrphanTransaction {
    let identifiers = transaction.identifiers();
    let raw_bytes = transaction.encode(TransactionEncoding::WithWitness);
    OrphanTransaction::new(
        Arc::new(transaction),
        Arc::new(raw_bytes),
        identifiers.txid,
        identifiers.wtxid,
    )
}

fn orphan_spending(spent: &[OutPoint]) -> OrphanTransaction {
    orphan_of(spending(spent, &[OUTPUT_SATS, OUTPUT_SATS]))
}

/// `count` orphans of the same weight, each with a parent of its own.
fn orphans(count: u64) -> Vec<OrphanTransaction> {
    (0..count)
        .map(|number| orphan_spending(&[invented_outpoint(number, 0)]))
        .collect()
}

/// The same payment with another witness.
fn with_another_witness(orphan: &OrphanTransaction) -> OrphanTransaction {
    let mut transaction = Transaction::clone(&orphan.transaction);
    transaction.inputs[0].witness = Witness::from_items(vec![vec![0x51], vec![5]]);
    let mutated = orphan_of(transaction);
    assert_eq!(mutated.txid, orphan.txid);
    assert_ne!(mutated.wtxid, orphan.wtxid);
    mutated
}

fn peer(number: u64) -> PeerId {
    PeerId::for_tests(number)
}

/// Which of `candidates` are kept.
fn kept(orphanage: &Orphanage, candidates: &[&OrphanTransaction]) -> Vec<bool> {
    candidates
        .iter()
        .map(|orphan| orphanage.has(&orphan.wtxid))
        .collect()
}

fn announced_by(orphanage: &Orphanage, number: u64) -> u64 {
    orphanage
        .peer_usage
        .get(&peer(number))
        .map_or(0, |usage| usage.announcement_count)
}

fn latency_of(orphanage: &Orphanage, number: u64) -> u64 {
    orphanage.peer_usage[&peer(number)].latency_score
}

/// One orphan too many for the count, or for the weight: the older one goes. Forty-five inputs count for five orphans.
#[test]
fn breaking_past_either_limit_the_oldest_orphan_leaves() {
    let [first, second] = <[OrphanTransaction; 2]>::try_from(orphans(2)).unwrap();
    let weight = first.weight_units();
    for (max_latency, reserved_weight) in [(1, weight * 10), (10, weight)] {
        let mut orphanage = Orphanage::new(max_latency, reserved_weight);
        orphanage.add(first.clone(), peer(8));
        orphanage.add(second.clone(), peer(8));
        assert_eq!(kept(&orphanage, &[&first, &second]), [false, true]);
    }

    let outpoints: Vec<OutPoint> = (0..45).map(|index| invented_outpoint(100, index)).collect();
    let of_many_inputs = orphan_spending(&outpoints);
    let mut orphanage = Orphanage::new(5, ROOM_FOR_ALL);
    orphanage.add(first.clone(), peer(10));
    orphanage.add(of_many_inputs.clone(), peer(10));
    assert_eq!(kept(&orphanage, &[&first, &of_many_inputs]), [false, true]);
}

fn add_all_of(orphanage: &mut Orphanage, orphans_of_peer: &[OrphanTransaction], number: u64) {
    for orphan in orphans_of_peer {
        orphanage.add(orphan.clone(), peer(number));
    }
}

/// The oldest goes first among those that wait; those whose parent has come go last, and are given back the oldest first.
#[test]
fn inverse_an_orphan_whose_parent_has_come_is_the_last_to_leave() {
    let all = orphans(7);
    let mut random = RelayRandom::seeded(1);
    let mut parent_comes = |orphanage: &mut Orphanage, number: usize| {
        let parent = all[number].transaction.inputs[0].previous_output.txid;
        let handed = orphanage.add_children_of(parent, 1, &mut random);
        assert_eq!(handed, [(all[number].wtxid, peer(9))]);
    };
    let kept_numbers = |orphanage: &Orphanage| -> Vec<usize> {
        (0..all.len())
            .filter(|number| orphanage.has(&all[*number].wtxid))
            .collect()
    };
    let mut orphanage = Orphanage::new(3, ROOM_FOR_ALL);
    add_all_of(&mut orphanage, &all[..3], 9);
    parent_comes(&mut orphanage, 0);
    orphanage.add(all[3].clone(), peer(9));
    assert_eq!(kept_numbers(&orphanage), [0, 2, 3]);
    orphanage.add(all[4].clone(), peer(9));
    assert_eq!(kept_numbers(&orphanage), [0, 3, 4]);

    parent_comes(&mut orphanage, 4);
    parent_comes(&mut orphanage, 3);
    orphanage.add(all[5].clone(), peer(9));
    assert_eq!(kept_numbers(&orphanage), [0, 3, 4]);

    let given_back = |held: &mut Orphanage| held.take_to_reconsider(peer(9)).unwrap().wtxid;
    assert_eq!(given_back(&mut orphanage), all[0].wtxid);
    orphanage.add(all[6].clone(), peer(9));
    assert_eq!(kept_numbers(&orphanage), [3, 4, 6]);
    assert_eq!(given_back(&mut orphanage), all[3].wtxid);
    assert_eq!(given_back(&mut orphanage), all[4].wtxid);
}

/// One peer fills the room; ten orphans of each other one push out as many of its own, the oldest first, and nobody else's.
#[test]
fn breaking_the_peer_that_fills_the_room_is_the_only_one_to_lose_its_orphans() {
    const ROOM: u64 = 60;
    const SHARE: u64 = 10;
    let all = orphans(ROOM + SHARE);
    let number_of = |number: u64| usize::try_from(number).unwrap();
    let mut orphanage = Orphanage::new(ROOM, ROOM_FOR_ALL);
    add_all_of(&mut orphanage, &all[..number_of(ROOM)], 0);
    assert_eq!(announced_by(&orphanage, 0), ROOM);

    for added in 0..SHARE {
        orphanage.add(all[number_of(ROOM + added)].clone(), peer(1));
        assert_eq!(announced_by(&orphanage, 1), added + 1);
        assert_eq!(announced_by(&orphanage, 0), ROOM - added - 1);
        assert!(!orphanage.has(&all[number_of(added)].wtxid));
    }
    for added in 0..SHARE {
        // The first peer has this one too, and loses it.
        let shared = &all[number_of(SHARE + added)];
        assert!(orphanage.has_from_peer(&shared.wtxid, peer(0)));
        orphanage.add(shared.clone(), peer(2));
        assert_eq!(announced_by(&orphanage, 2), added + 1);
        assert_eq!(announced_by(&orphanage, 0), ROOM - SHARE - added - 1);
        assert!(!orphanage.has_from_peer(&shared.wtxid, peer(0)));
        assert!(orphanage.has(&shared.wtxid));
    }
    for number in 3 * SHARE..ROOM {
        orphanage.add(all[number_of(number)].clone(), peer(number / SHARE));
        assert_eq!(orphanage.announcement_count(), number_of(ROOM));
    }
    let shares: Vec<u64> = (0..6)
        .map(|number| announced_by(&orphanage, number))
        .collect();
    assert_eq!(shares, [SHARE; 6]);
}

/// The weight allowed grows with the peers that have an orphan, and the share of each in the count falls.
#[test]
fn derived_the_limits_follow_the_number_of_peers() {
    let all = orphans(4);
    let limits = |orphanage: &Orphanage| {
        let weight_shares = orphanage.max_global_usage() / DEFAULT_RESERVED_WEIGHT_PER_PEER;
        (weight_shares, orphanage.max_peer_latency_score())
    };
    let for_peers = |count: u64| (count, DEFAULT_MAX_LATENCY_SCORE / count);
    let mut orphanage = Orphanage::default();
    assert_eq!(limits(&orphanage), for_peers(1));
    for (number, orphan) in (0..3).zip(&all) {
        orphanage.add(orphan.clone(), peer(number));
        assert_eq!(limits(&orphanage), for_peers(number + 1));
    }
    orphanage.add(all[3].clone(), peer(2));
    assert_eq!(limits(&orphanage), for_peers(3));
    orphanage.erase_for_peer(peer(2));
    assert_eq!(limits(&orphanage), for_peers(2));
    orphanage.erase(&all[0].wtxid);
    assert_eq!(limits(&orphanage), for_peers(1));
}

/// A payment of as many outputs as it takes to weigh `weight_units` or a little more.
fn heavy_orphan(weight_units: u64) -> OrphanTransaction {
    let mut output_count = 1;
    loop {
        let outputs = vec![OUTPUT_SATS; output_count];
        let orphan = orphan_of(spending(&[invented_outpoint(1_000, 0)], &outputs));
        if orphan.weight_units() >= weight_units {
            return orphan;
        }
        output_count += 1;
    }
}

/// One large orphan of a peer pushes out all that it sent before, and nothing of the others.
#[test]
fn neutral_a_large_orphan_costs_its_own_peer_alone() {
    let all = orphans(20);
    let large = heavy_orphan(all[0].weight_units() * 10);
    let mut orphanage = Orphanage::new(20, large.weight_units());
    for (place, orphan) in all.iter().enumerate() {
        orphanage.add(orphan.clone(), peer(u64::from(place >= 10)));
    }
    assert_eq!(orphanage.announcement_count(), 20);

    orphanage.add(large.clone(), peer(1));

    assert_eq!(announced_by(&orphanage, 0), 10);
    assert_eq!(announced_by(&orphanage, 1), 1);
    assert!(orphanage.has_from_peer(&large.wtxid, peer(1)));
}

/// Ten orphans of nine inputs, ten of fifty, of which five are announced twice: each announcement counts one, and the inputs of an orphan
/// once in all, and once for each of its peers.
#[test]
fn derived_the_inputs_of_an_orphan_count_once_for_all_and_once_for_each_peer() {
    let mut orphanage = Orphanage::default();
    let of_inputs = |number: u64, input_count: u32| {
        let outpoints: Vec<OutPoint> = (0..input_count)
            .map(|index| invented_outpoint(number, index))
            .collect();
        orphan_spending(&outpoints)
    };
    for number in 0..10 {
        orphanage.add(of_inputs(number, 9), peer(0));
    }
    assert_eq!(orphanage.announcement_count(), 10);
    assert_eq!(orphanage.total_latency_score(), 10);
    for number in 10..20 {
        let orphan = of_inputs(number, 50);
        assert!(orphanage.add(orphan.clone(), peer(0)));
        if number < 15 {
            assert!(!orphanage.add(orphan, peer(1)));
        }
    }
    assert_eq!(orphanage.announcement_count(), 25);
    assert_eq!(orphanage.total_latency_score(), 25 + 50);
    assert_eq!(
        (announced_by(&orphanage, 0), latency_of(&orphanage, 0)),
        (20, 70)
    );
    assert_eq!(
        (announced_by(&orphanage, 1), latency_of(&orphanage, 1)),
        (5, 30)
    );
}

/// Two payments that differ by their witness are two orphans, with the same parent.
#[test]
fn neutral_an_orphan_with_another_witness_is_another_orphan() {
    let usual = orphan_spending(&[invented_outpoint(1, 0)]);
    let mutated = with_another_witness(&usual);
    let parent = invented_outpoint(1, 0).txid;
    let mut orphanage = Orphanage::default();
    assert!(orphanage.add(usual.clone(), peer(0)));
    assert!(!orphanage.erase(&mutated.wtxid));
    assert!(orphanage.get(&mutated.wtxid).is_none());

    assert!(orphanage.add(mutated.clone(), peer(0)));
    assert_eq!(kept(&orphanage, &[&usual, &mutated]), [true, true]);
    assert_eq!(orphanage.children_from_same_peer(&parent, peer(0)).len(), 2);

    assert!(orphanage.erase(&mutated.wtxid));
    assert_eq!(kept(&orphanage, &[&usual, &mutated]), [true, false]);
    assert!(orphanage.erase(&usual.wtxid));
    assert!(orphanage.is_empty());
}

/// The children of a parent that one peer sent, the newest first, each once however many of its outputs it spends.
#[test]
fn passing_the_children_of_a_parent_are_those_of_the_same_peer() {
    let of_first = |index: u32| invented_outpoint(1, index);
    let of_second = |index: u32| invented_outpoint(2, index);
    let family = [
        orphan_spending(&[of_first(0)]),
        orphan_spending(&[of_second(1)]),
        orphan_spending(&[of_first(0), of_first(1)]),
        orphan_spending(&[of_first(0), of_second(0)]),
    ];
    let children = |orphanage: &Orphanage, parent: OutPoint, number: u64| -> Vec<usize> {
        let found = orphanage.children_from_same_peer(&parent.txid, peer(number));
        let place_of = |wtxid: Wtxid| family.iter().position(|orphan| orphan.wtxid == wtxid);
        found
            .iter()
            .map(|orphan| place_of(orphan.wtxid).unwrap())
            .collect()
    };
    let nobody = Vec::<usize>::new();

    let mut from_one = Orphanage::default();
    for orphan in &family {
        assert!(from_one.add(orphan.clone(), peer(1)));
    }
    for (place, number) in [(2, 0), (1, 0), (0, 3)] {
        assert!(!from_one.add(family[place].clone(), peer(number)));
    }
    assert_eq!(children(&from_one, of_first(0), 1), [3, 2, 0]);
    assert_eq!(children(&from_one, of_second(0), 1), [3, 1]);
    for parent in [of_first(0), of_second(0)] {
        assert_eq!(children(&from_one, parent, 2), nobody);
    }

    let mut from_two = Orphanage::default();
    for (orphan, number) in family.iter().zip([1, 1, 2, 2]) {
        assert!(from_two.add(orphan.clone(), peer(number)));
    }
    assert_eq!(children(&from_two, of_first(0), 1), [0]);
    assert_eq!(children(&from_two, of_second(0), 1), [1]);
    assert_eq!(children(&from_two, of_first(0), 2), [3, 2]);
    assert_eq!(children(&from_two, of_second(0), 2), [3]);
}

/// A block takes away the orphans that it holds, those that it holds with another witness, and those that spend what it spends.
#[test]
fn inverse_a_block_takes_away_every_orphan_that_spends_what_it_spends() {
    let outpoint = |index: u32| invented_outpoint(u64::from(index), index);
    let untouched = orphan_spending(&[invented_outpoint(50, 0)]);
    let held = orphan_spending(&[outpoint(0)]);
    let with_a_witness = orphan_spending(&[outpoint(1)]);
    let with_another = with_another_witness(&with_a_witness);
    let in_conflict = orphan_of(spending(&[outpoint(2)], &[OUTPUT_SATS]));
    let half_in_conflict = orphan_spending(&[outpoint(4), outpoint(5)]);
    let mut orphanage = Orphanage::default();
    for orphan in [
        &untouched,
        &held,
        &with_another,
        &in_conflict,
        &half_in_conflict,
    ] {
        assert!(orphanage.add(orphan.clone(), peer(0)));
    }
    assert!(!orphanage.add(held.clone(), peer(1)));

    let block: Vec<Transaction> = [
        held.clone(),
        with_a_witness,
        orphan_spending(&[outpoint(2)]),
        orphan_spending(&[outpoint(3), outpoint(4)]),
    ]
    .iter()
    .map(|orphan| Transaction::clone(&orphan.transaction))
    .collect();
    orphanage.erase_for_block(&block);

    assert_eq!(orphanage.unique_count(), 1);
    assert!(orphanage.has(&untouched.wtxid));
}

/// An orphan leaves with the last peer that announced it, and one of its peers alone is asked to try it again.
#[test]
fn passing_an_orphan_stays_as_long_as_one_peer_announces_it() {
    let orphan = orphan_spending(&[invented_outpoint(1, 0)]);
    let mut orphanage = Orphanage::default();
    assert!(orphanage.add(orphan.clone(), peer(0)));
    assert!(!orphanage.add(orphan.clone(), peer(0)));
    assert!(orphanage.add_announcer(&orphan.wtxid, peer(2)));
    assert!(!orphanage.add_announcer(&orphan.wtxid, peer(2)));
    assert!(!orphanage.add(orphan.clone(), peer(1)));
    assert_eq!(orphanage.unique_count(), 1);

    let mut random = RelayRandom::seeded(3);
    let handed = orphanage.add_children_of(invented_outpoint(1, 0).txid, 1, &mut random);
    let [(_, asked)] = handed.as_slice() else {
        panic!("{handed:?}");
    };
    orphanage.erase_for_peer(*asked);
    for number in 0..3 {
        assert!(orphanage.take_to_reconsider(peer(number)).is_none());
    }
    assert!(orphanage.has(&orphan.wtxid));
    for number in 0..3 {
        orphanage.erase_for_peer(peer(number));
    }
    assert!(orphanage.is_empty());
}

/// The heaviest payment that is standard is kept, and one a little heavier is not.
#[test]
fn breaking_an_orphan_heavier_than_a_standard_payment_is_not_kept() {
    const MOST_UNITS: u64 = 400_000;
    let mut transaction = spending(&[invented_outpoint(1, 0)], &[OUTPUT_SATS]);
    let mut script_bytes = 90_000;
    let mut of_script = |bytes: usize| {
        transaction.outputs[0].script_pubkey = vec![0x51; bytes].into();
        orphan_of(transaction.clone())
    };
    let missing_units = MOST_UNITS - of_script(script_bytes).weight_units();
    script_bytes += usize::try_from(missing_units / 4).unwrap();
    let too_heavy = of_script(script_bytes + 1);
    assert!((MOST_UNITS + 1..=MOST_UNITS + 4).contains(&too_heavy.weight_units()));
    assert!(!Orphanage::default().add(too_heavy, peer(0)));
    assert!(Orphanage::default().add(of_script(script_bytes), peer(0)));
}
