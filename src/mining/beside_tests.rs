//! The template made beside the follower, against the one that the follower makes from its state.

use std::sync::Arc;
use std::time::Duration;

use bitcoin2050_consensus::UnixTimeSeconds;
use bitcoin2050_primitives::{BlockHeader, OutPoint};
use bitcoin2050_validation::test_support::SeededRandom;

use super::after_block_tests::{Scene, scene};
use super::{MadeBeside, NodeTemplateChain};
use crate::chain::ChainName;
use crate::services::chain_view::{ChainEntry, ChainPlace, PublishedChain};
use crate::test_mempool::NOW_SECONDS;

const RANDOM_MEMPOOLS: u64 = 300;
const NOW: UnixTimeSeconds = UnixTimeSeconds::new(NOW_SECONDS);
/// Past the seconds for which a template is served despite the payments that come.
const LATER: UnixTimeSeconds = UnixTimeSeconds::new(NOW_SECONDS + 60);

/// The chain of `scene` as the interfaces read it.
fn published(scene: &Scene) -> PublishedChain {
    let chain = PublishedChain::new(ChainName::Regtest, None);
    let heights = 0..=scene.active.tip_height();
    let entries: Vec<ChainEntry> = heights
        .map(|height| {
            let block = scene.active.block_at(height).unwrap();
            ChainEntry {
                block_hash: block.block_hash,
                header: block.header,
                height,
                chain_work: block.chain_work,
                transaction_count: 1,
                block_position: None,
                undo_position: None,
                place: ChainPlace::Active,
            }
        })
        .collect();
    chain.publish_all(&entries, Vec::new());
    chain
}

fn all_absent(_outpoints: &[OutPoint]) -> bool {
    true
}

#[test]
fn passing_the_template_made_beside_is_the_one_of_the_follower_on_random_mempools() {
    let mut taken_count = 0;
    for seed in 0..RANDOM_MEMPOOLS {
        let scene = scene(&mut SeededRandom::new(seed));
        let chain = published(&scene);

        let made = scene.service.make_template_beside(&chain, NOW, all_absent);

        assert_eq!(made, MadeBeside::Kept, "seed {seed}");
        let work = scene.service.last_work().unwrap();
        let of_the_follower = scene.computed_on(&scene.state());
        assert_eq!(*work.template(), of_the_follower, "seed {seed}");
        assert_eq!(work.coinbase_branch(), of_the_follower.coinbase_branch());
        taken_count += of_the_follower.transactions.len();
    }
    // The comparison is of templates that hold something.
    assert!(taken_count > 2_000, "{taken_count} transactions in all");
}

/// The version that the operator of a test chain chose is in the template, wherever it is made.
#[test]
fn derived_the_version_asked_for_is_in_a_template_made_beside() {
    const ASKED: i32 = 1_337;
    let mut scene = scene(&mut SeededRandom::new(1));
    scene.service = scene.service.with_block_version(Some(ASKED));
    let chain = published(&scene);

    let made = scene.service.make_template_beside(&chain, NOW, all_absent);

    assert_eq!(made, MadeBeside::Kept);
    let beside = scene.service.last_work().unwrap();
    assert_eq!(beside.template().header.version, ASKED);
}

/// A block is told while the template is made: nobody is ever given work on the block before it.
#[test]
fn breaking_a_template_of_the_block_before_is_never_kept() {
    let scene = scene(&mut SeededRandom::new(1));
    let chain = published(&scene);
    let told_meanwhile = |_outpoints: &[OutPoint]| {
        scene.service.tip_changed();
        true
    };

    let made = scene
        .service
        .make_template_beside(&chain, NOW, told_meanwhile);

    assert_eq!(made, MadeBeside::LeftToTheFollower);
    assert!(scene.service.last_work().is_none());
}

/// The template on the block told is there first: the late one does not take its place.
#[test]
fn breaking_a_late_template_does_not_replace_the_one_on_the_block_just_told() {
    let scene = scene(&mut SeededRandom::new(1));
    let chain = published(&scene);
    let state = scene.state();
    let told_and_served_meanwhile = |_outpoints: &[OutPoint]| {
        scene.service.tip_changed();
        let mut longer = crate::active_chain::ActiveChain::default();
        for height in 0..=scene.active.tip_height() {
            longer.push(*scene.active.header_at(height).unwrap());
        }
        let tip = longer.tip().unwrap();
        longer.push(BlockHeader {
            previous_block_hash: tip.block_hash,
            time: tip.header.time + 600,
            ..tip.header
        });
        let parameters = scene.service.parameters();
        let on_the_new_tip = NodeTemplateChain::new(parameters, &longer, &state);
        scene
            .service
            .refresh_template(&on_the_new_tip, NOW)
            .unwrap();
        true
    };

    let made = scene
        .service
        .make_template_beside(&chain, NOW, told_and_served_meanwhile);

    assert_eq!(made, MadeBeside::LeftToTheFollower);
    let served = scene.service.last_work().unwrap();
    assert_eq!(
        served.template().height.value(),
        scene.active.tip_height() + 2
    );
}

/// Only the follower reads the state: what the memory cannot tell is left to it.
#[test]
fn breaking_what_the_memory_cannot_tell_is_left_to_the_follower() {
    let without_coins = scene(&mut SeededRandom::new(1));
    without_coins.mempool.write().release_confirmed_coins();
    let chain = published(&without_coins);
    let made = without_coins
        .service
        .make_template_beside(&chain, NOW, all_absent);
    assert_eq!(made, MadeBeside::LeftToTheFollower);

    // An output of the template stands already: BIP30.
    let repeated = scene(&mut SeededRandom::new(1));
    let made_twice = repeated
        .service
        .make_template_beside(&chain, NOW, |_outpoints| false);
    assert_eq!(made_twice, MadeBeside::LeftToTheFollower);
    assert!(repeated.service.last_work().is_none());
}

#[test]
fn neutral_a_template_still_fresh_is_not_made_again() {
    let scene = scene(&mut SeededRandom::new(1));
    let chain = published(&scene);
    let make = || scene.service.make_template_beside(&chain, NOW, all_absent);

    assert_eq!(make(), MadeBeside::Kept);
    let first = scene.service.last_work().unwrap();
    assert_eq!(make(), MadeBeside::Kept);

    assert!(Arc::ptr_eq(&first, &scene.service.last_work().unwrap()));
}

#[test]
fn inverse_a_payment_that_comes_is_in_the_next_template() {
    let mut scene = scene(&mut SeededRandom::new(1));
    let chain = published(&scene);
    let holds = |looked_at: &Scene, txid| {
        let work = looked_at.service.last_work().unwrap();
        let mut taken = work.template().transactions.iter();
        taken.any(|entry| entry.identifiers.txid == txid)
    };
    let _first = scene.service.make_template_beside(&chain, NOW, all_absent);

    let txid = scene.take_a_payment();
    assert!(!holds(&scene, txid));
    let made = scene
        .service
        .make_template_beside(&chain, LATER, all_absent);

    assert_eq!(made, MadeBeside::Kept);
    assert!(holds(&scene, txid));
}

/// Once the transactions are chosen, the mempool is anybody's: the follower changes it while the block is checked.
#[test]
fn derived_the_mempool_is_given_back_before_the_template_is_made() {
    let scene = scene(&mut SeededRandom::new(1));
    let chain = published(&scene);
    let changed_meanwhile = |_outpoints: &[OutPoint]| {
        assert!(scene.mempool.write_unless_read(Duration::ZERO).is_some());
        scene.mempool.write().count_new_tip();
        true
    };

    let made = scene
        .service
        .make_template_beside(&chain, NOW, changed_meanwhile);

    assert_eq!(made, MadeBeside::Kept);
}

/// Two of the ways that a template on the tip is made again: beside the follower, or by it.
#[derive(Debug, Clone, Copy)]
enum Maker {
    Beside,
    Follower,
}

impl Maker {
    const BOTH: [Maker; 2] = [Maker::Beside, Maker::Follower];

    /// Has the template on the tip of `scene` made at `now` for a pool, unless the one kept is fresh.
    fn make(self, scene: &Scene, now: UnixTimeSeconds) {
        scene.service.let_go_of_what_is_old_for_a_pool(now);
        match self {
            Maker::Beside => {
                let chain = published(scene);
                let made = scene.service.make_template_beside(&chain, now, all_absent);
                assert_eq!(made, MadeBeside::Kept);
            }
            Maker::Follower => {
                let state = scene.state();
                let parameters = scene.service.parameters();
                let chain = NodeTemplateChain::new(parameters, &scene.active, &state);
                let _script_counts = scene.service.refresh_template(&chain, now).unwrap();
            }
        }
    }
}

/// On random mempools, over payments that spend one another: nothing young is taken, whoever makes the template, and what is
/// taken has all that it spends.
#[test]
fn passing_a_template_made_again_leaves_out_the_young_payments_and_stays_mineable() {
    const SCENES: u64 = 200;
    for maker in Maker::BOTH {
        let (mut taken_count, mut young_count) = (0, 0);
        for seed in 0..SCENES {
            let mut random = SeededRandom::new(seed);
            let scene = scene(&mut random).leaving_young_payments();
            let young = scene.age_the_payments(&mut random);

            maker.make(&scene, NOW);

            let work = scene.service.last_work().unwrap();
            let nothing_mined = scene.block_of(Vec::new());
            scene.assert_mineable(work.template(), &nothing_mined);
            let taken = work.template().transactions.iter();
            let young_taken = taken.filter(|entry| young.contains(&entry.identifiers.txid));
            assert_eq!(young_taken.count(), 0, "{maker:?}, seed {seed}");
            taken_count += work.template().transactions.len();
            young_count += young.len();
        }
        // Templates that hold something, of mempools where something was young.
        assert!(taken_count > 500, "{taken_count} transactions in all");
        assert!(young_count > 500, "{young_count} young payments in all");
    }
}

/// Nothing else comes: what was left out is taken by the next template all the same, and then the template is fresh for as
/// long as nothing comes.
#[test]
fn derived_young_payments_are_taken_later_from_a_mempool_where_nothing_more_comes() {
    for maker in Maker::BOTH {
        let mut random = SeededRandom::new(5);
        let scene = scene(&mut random).leaving_young_payments();
        let young = scene.age_the_payments(&mut random);
        assert_ne!(young, [], "{maker:?}");
        let transaction_count = || {
            scene
                .service
                .last_template_counts()
                .unwrap()
                .transaction_count
        };
        maker.make(&scene, NOW);
        let without_the_young = transaction_count();

        scene.let_the_payments_grow_old();
        maker.make(&scene, LATER);

        let with_all = scene.service.last_work().unwrap();
        assert!(transaction_count() > without_the_young, "{maker:?}");
        let much_later = UnixTimeSeconds::new(LATER.seconds() + 60);
        maker.make(&scene, much_later);
        let served = scene.service.last_work().unwrap();
        assert!(Arc::ptr_eq(&with_all, &served), "{maker:?}");
    }
}
