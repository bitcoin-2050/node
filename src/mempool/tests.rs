//! The mempool's rules, end to end over a chain in memory (`crate::test_mempool`).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bitcoin2050_block_template::ChunkSource;
use bitcoin2050_mempool_cluster::FeeAndWeight;
use bitcoin2050_primitives::{Hash256, OutPoint, Transaction, Txid, Witness};

use super::Mempool;
use super::accept::{AcceptArguments, AcceptFailure};
use super::chain_update::Resurrection;
use super::chain_view::ChainCoin;
use super::disconnected::{DisconnectedTransaction, DisconnectedTransactions};
use super::events::{MempoolEvent, RemovalReason};
use super::fee_rate::FeeRate;
use super::options::MempoolOptions;
use super::package::{PackageTransaction, PackageTransactionResult};
use super::persistence::{contents_of, decode_mempool_file, encode_mempool_file};
use super::reject::{RejectClass, RejectReason};
use super::replacement::{StagedAddition, StagingError};
use crate::seen_items::check_each_is_looked_up;
use crate::storage::obfuscation::ObfuscationKey;
use crate::test_mempool::{
    FEE_SATS, NOW_SECONDS, TEST_COIN_VALUE_SATS, TIP_HEIGHT, TestChain, accept, add_coinbase_coin,
    bytes_of, confirmed_outpoint, context_on, output_of, spending, witness_script_hash_output,
};

fn rejection_of(failure: AcceptFailure) -> RejectReason {
    match failure {
        AcceptFailure::Rejected(rejection) => rejection.reason,
        AcceptFailure::Fault(fault) => panic!("fault: {fault:?}"),
    }
}

fn txid_set(mempool: &Mempool) -> HashSet<Txid> {
    mempool.txids().into_iter().collect()
}

#[test]
fn passing_a_spend_of_a_confirmed_coin_is_accepted_with_its_fee_and_size() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);

    let accepted = accept(&mut mempool, &chain, &transaction).unwrap();

    assert_eq!(accepted.fee_sats, 1_000);
    assert_eq!(accepted.vsize_vbytes, 96);
    assert!(mempool.contains_txid(&transaction.identifiers().txid));
}

#[test]
fn passing_a_child_of_a_mempool_parent_is_accepted() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let child = spending(
        &[output_of(&parent, 0)],
        &[TEST_COIN_VALUE_SATS - 2 * FEE_SATS],
    );

    accept(&mut mempool, &chain, &parent).unwrap();
    accept(&mut mempool, &chain, &child).unwrap();

    assert_eq!(mempool.len(), 2);
    assert_eq!(
        mempool.parents_of(&child.identifiers().txid),
        vec![parent.identifiers().txid]
    );
}

#[test]
fn breaking_a_missing_input_is_refused_as_missing_inputs() {
    let chain = TestChain::with_coins(0);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let transaction = spending(&[confirmed_outpoint(7)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);

    let reason = rejection_of(accept(&mut mempool, &chain, &transaction).unwrap_err());

    assert_eq!(
        reason,
        RejectReason::MissingInputs {
            outpoint: confirmed_outpoint(7)
        }
    );
    assert_eq!(reason.reason(), "bad-txns-inputs-missingorspent");
    assert_eq!(reason.class(), RejectClass::MissingInputs);
}

/// A coinbase is valid in its block alone.
#[test]
fn breaking_a_coinbase_on_its_own_is_refused() {
    let chain = TestChain::with_coins(0);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let mut coinbase = spending(&[OutPoint::NULL], &[TEST_COIN_VALUE_SATS]);
    coinbase.inputs[0].script_sig = vec![0x51; 2];

    let reason = rejection_of(accept(&mut mempool, &chain, &coinbase).unwrap_err());

    assert_eq!(reason, RejectReason::Coinbase);
}

#[test]
fn breaking_a_transaction_already_held_is_refused_even_with_another_witness() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let held = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let mut other_witness = held.clone();
    other_witness.inputs[0]
        .witness
        .edit(|items| items.insert(0, vec![0x01]));
    accept(&mut mempool, &chain, &held).unwrap();

    let again = rejection_of(accept(&mut mempool, &chain, &held).unwrap_err());
    let changed = rejection_of(accept(&mut mempool, &chain, &other_witness).unwrap_err());

    assert_eq!(again, RejectReason::AlreadyInMempool);
    assert_eq!(changed, RejectReason::SameNonWitnessDataInMempool);
}

/// The next block is at `TIP_HEIGHT + 1`: a lock at that height has not passed, one before has.
#[test]
fn breaking_a_transaction_locked_past_the_next_block_is_refused_as_not_final() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let mut transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);

    transaction.lock_time = TIP_HEIGHT + 1;
    let reason = rejection_of(accept(&mut mempool, &chain, &transaction).unwrap_err());
    transaction.lock_time = TIP_HEIGHT;
    let accepted = accept(&mut mempool, &chain, &transaction);

    assert_eq!(reason, RejectReason::NonFinal);
    assert!(accepted.is_ok());
}

/// The coin is at height 1, so `TIP_HEIGHT` blocks old in the next block and no more.
#[test]
fn breaking_a_coin_one_block_too_young_for_its_relative_lock_is_refused() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let mut transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);

    transaction.inputs[0].sequence = TIP_HEIGHT + 1;
    let reason = rejection_of(accept(&mut mempool, &chain, &transaction).unwrap_err());
    transaction.inputs[0].sequence = TIP_HEIGHT;
    let accepted = accept(&mut mempool, &chain, &transaction);

    assert_eq!(reason, RejectReason::NonBip68Final);
    assert!(accepted.is_ok());
}

/// 64 bytes also read as two hashes of the Merkle tree.
#[test]
fn breaking_a_transaction_of_64_bytes_is_refused_and_one_of_65_accepted() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let mut transaction = spending(&[confirmed_outpoint(0)], &[0]);

    transaction.outputs[0].script_pubkey = vec![0x6a, 2, 0, 0].into();
    let reason = rejection_of(accept(&mut mempool, &chain, &transaction).unwrap_err());
    transaction.outputs[0].script_pubkey = vec![0x6a, 3, 0, 0, 0].into();
    let accepted = accept(&mut mempool, &chain, &transaction);

    assert_eq!(reason, RejectReason::TooSmall);
    assert!(accepted.is_ok(), "{accepted:?}");
}

/// Its inputs are gone because it spent them itself.
#[test]
fn breaking_a_transaction_already_in_a_block_is_refused_as_known() {
    let mut chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    chain.confirm(&transaction);

    let reason = rejection_of(accept(&mut mempool, &chain, &transaction).unwrap_err());

    assert_eq!(reason, RejectReason::AlreadyKnown);
}

/// A peer sends again, its witness changed, a mined transaction of thousands of outputs: each look
/// for a coin may read the disk.
#[test]
fn breaking_a_missing_input_does_not_look_for_every_output() {
    const OUTPUT_COUNT: usize = 2_000;
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let unknown = confirmed_outpoint(9);
    let transaction = spending(&[unknown], &[1_000; OUTPUT_COUNT]);

    let reason = rejection_of(accept(&mut mempool, &chain, &transaction).unwrap_err());

    assert_eq!(reason, RejectReason::MissingInputs { outpoint: unknown });
    assert!(chain.lookup_count.get() < 20, "{:?}", chain.lookup_count);
}

/// A replacement may name thousands of parents, each in a cluster of its own, and pays nothing when
/// it is refused: it is before any cluster is looked into.
#[test]
fn breaking_a_replacement_that_joins_too_many_clusters_is_refused_first() {
    let chain = TestChain::with_coins(70);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let mut parents = Vec::new();
    for number in 0..65 {
        let parent = spending(
            &[confirmed_outpoint(number)],
            &[TEST_COIN_VALUE_SATS - FEE_SATS],
        );
        accept(&mut mempool, &chain, &parent).unwrap();
        parents.push(parent.identifiers().txid);
    }
    let addition = StagedAddition {
        txid: Txid::from_hash(Hash256::from_bytes([0xee; 32])),
        fee_and_weight: FeeAndWeight::transaction(50_000, 4_000).unwrap(),
        parents: parents.clone(),
    };
    let nothing_removed = HashSet::new();
    let first_removed = HashSet::from([parents[0], parents[1]]);

    assert!(mempool.joins_too_many_clusters(&nothing_removed, &addition));
    assert!(!mempool.joins_too_many_clusters(&first_removed, &addition));
    assert_eq!(
        mempool.improves_fee_rate_diagram(&nothing_removed, &[addition]),
        Err(StagingError::ClusterTooLarge)
    );
}

#[test]
fn breaking_a_fee_under_the_minimum_relay_rate_is_refused_with_both_amounts() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 9]);

    let reason = rejection_of(accept(&mut mempool, &chain, &transaction).unwrap_err());

    assert_eq!(
        reason,
        RejectReason::MinRelayFeeNotMet {
            fee_sats: 9,
            required_sats: 10
        }
    );
    assert_eq!(reason.to_string(), "min relay fee not met, 9 < 10");
}

#[test]
fn breaking_a_failing_script_is_refused_with_the_text() {
    let mut chain = TestChain::with_coins(0);
    let outpoint = confirmed_outpoint(9);
    let false_coin = ChainCoin {
        amount_sats: TEST_COIN_VALUE_SATS,
        script_pubkey: witness_script_hash_output(&[0x00]),
        height: 1,
        is_coinbase: false,
    };
    chain.coins.insert(outpoint, false_coin);
    let mut transaction = spending(&[outpoint], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    transaction.inputs[0].witness = Witness::from_items(vec![vec![0x00]]);
    let mut mempool = Mempool::new(MempoolOptions::default());

    let reason = rejection_of(accept(&mut mempool, &chain, &transaction).unwrap_err());

    assert!(matches!(
        reason,
        RejectReason::PolicyScript { input_index: 0, .. }
    ));
    assert_eq!(
        reason.reason(),
        "mempool-script-verify-flag-failed (Script evaluated without error but finished with a false/empty top stack element)"
    );
    // The refusal names the input.
    let identifiers = transaction.identifiers();
    assert_eq!(
        reason.debug_message(),
        Some(format!(
            "input 0 of {} (wtxid {}), spending {}:{}",
            identifiers.txid, identifiers.wtxid, outpoint.txid, outpoint.output_index
        ))
    );
}

#[test]
fn breaking_a_premature_coinbase_spend_is_refused() {
    let mut chain = TestChain::with_coins(0);
    let young = add_coinbase_coin(&mut chain, 1, TIP_HEIGHT - 50);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let transaction = spending(&[young], &[TEST_COIN_VALUE_SATS - FEE_SATS]);

    let reason = rejection_of(accept(&mut mempool, &chain, &transaction).unwrap_err());

    assert_eq!(reason.reason(), "bad-txns-premature-spend-of-coinbase");
    assert_eq!(reason.class(), RejectClass::PrematureSpend);
    // The block after the tip would spend it.
    assert_eq!(
        reason.debug_message(),
        Some("tried to spend coinbase at depth 51".to_owned())
    );
}

#[test]
fn breaking_a_replacement_paying_less_is_refused_as_insufficient_fee() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let original = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 2_000]);
    let cheaper = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 1_500]);
    accept(&mut mempool, &chain, &original).unwrap();

    let reason = rejection_of(accept(&mut mempool, &chain, &cheaper).unwrap_err());

    assert!(matches!(
        reason,
        RejectReason::InsufficientFee {
            with_sibling_eviction: false,
            ..
        }
    ));
    assert_eq!(reason.reason(), "insufficient fee");
}

#[test]
fn breaking_the_sixty_fifth_transaction_of_a_chain_is_refused_as_too_large_cluster() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let mut spent = confirmed_outpoint(0);
    let mut value = TEST_COIN_VALUE_SATS;
    for _ in 0..64 {
        value -= FEE_SATS;
        let link = spending(&[spent], &[value]);
        accept(&mut mempool, &chain, &link).unwrap();
        spent = output_of(&link, 0);
    }
    let last = spending(&[spent], &[value - FEE_SATS]);

    let reason = rejection_of(accept(&mut mempool, &chain, &last).unwrap_err());

    assert_eq!(reason, RejectReason::TooLargeCluster);
    assert_eq!(mempool.len(), 64);
}

#[test]
fn breaking_a_version_three_child_of_a_version_two_parent_is_a_truc_violation() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let mut child = spending(
        &[output_of(&parent, 0)],
        &[TEST_COIN_VALUE_SATS - 2 * FEE_SATS],
    );
    child.version = 3;
    accept(&mut mempool, &chain, &parent).unwrap();

    let reason = rejection_of(accept(&mut mempool, &chain, &child).unwrap_err());

    assert!(matches!(reason, RejectReason::TrucViolation { .. }));
    assert!(reason.debug_message().unwrap().starts_with("version=3 tx"));
}

#[test]
fn inverse_a_replacement_paying_more_evicts_the_original_and_its_child() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let original = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 2_000]);
    let child = spending(&[output_of(&original, 0)], &[TEST_COIN_VALUE_SATS - 3_000]);
    let better = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 5_000]);
    accept(&mut mempool, &chain, &original).unwrap();
    accept(&mut mempool, &chain, &child).unwrap();

    let accepted = accept(&mut mempool, &chain, &better).unwrap();

    let replaced: HashSet<Txid> = accepted.replaced.iter().map(|entry| entry.txid).collect();
    assert_eq!(
        replaced,
        HashSet::from([original.identifiers().txid, child.identifiers().txid])
    );
    assert_eq!(
        txid_set(&mempool),
        HashSet::from([better.identifiers().txid])
    );
}

#[test]
fn inverse_a_block_confirming_a_transaction_removes_it_and_its_conflicts() {
    let mut chain = TestChain::with_coins(2);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let held = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let conflict_held = spending(&[confirmed_outpoint(1)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let conflict_child = spending(
        &[output_of(&conflict_held, 0)],
        &[TEST_COIN_VALUE_SATS - 2 * FEE_SATS],
    );
    for transaction in [&held, &conflict_held, &conflict_child] {
        accept(&mut mempool, &chain, transaction).unwrap();
    }
    let confirmed_conflict = spending(
        &[confirmed_outpoint(1)],
        &[TEST_COIN_VALUE_SATS - 3 * FEE_SATS],
    );
    chain.confirm(&held);
    chain.confirm(&confirmed_conflict);

    let block = [held.clone(), confirmed_conflict.clone()];
    let pairs = block
        .iter()
        .map(|transaction| (transaction, transaction.identifiers().txid));
    let removal = mempool
        .remove_for_block(pairs, TIP_HEIGHT + 1, NOW_SECONDS)
        .unwrap();

    assert_eq!(removal.confirmed, vec![held.identifiers().txid]);
    assert_eq!(removal.conflicted.len(), 2);
    assert!(mempool.is_empty());
}

#[test]
fn inverse_a_disconnected_block_puts_its_transactions_back() {
    let mut chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let before_block = chain.clone();
    chain.confirm(&transaction);
    let mut disconnected = DisconnectedTransactions::new();
    let evicted = disconnected.add_block(vec![DisconnectedTransaction {
        transaction: transaction.clone(),
        raw_bytes: bytes_of(&transaction),
        txid: transaction.identifiers().txid,
        entry_height: None,
    }]);
    assert_eq!(evicted, Vec::new());

    mempool
        .update_for_reorganisation(
            &mut disconnected,
            Resurrection::AddBack,
            context_on(&before_block),
        )
        .unwrap();

    assert_eq!(
        txid_set(&mempool),
        HashSet::from([transaction.identifiers().txid])
    );
    assert!(disconnected.is_empty());
}

/// A payment may spend a thousand coins of as many payments: each of those is looked up among the others.
#[test]
fn derived_the_parents_of_a_payment_are_not_compared_with_one_another() {
    const PARENT_COUNT: u16 = 500;
    let parents: Vec<OutPoint> = (0..PARENT_COUNT)
        .map(|number| {
            let mut txid_bytes = [0; 32];
            txid_bytes[..2].copy_from_slice(&number.to_le_bytes());
            OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes(txid_bytes)),
                output_index: 0,
            }
        })
        .collect();
    let payment = spending(&parents, &[TEST_COIN_VALUE_SATS]);
    let mempool = Mempool::new(MempoolOptions::default());

    check_each_is_looked_up(usize::from(PARENT_COUNT), || {
        let checked = mempool.check_ephemeral_spends(&payment, payment.txid(), &HashMap::new());
        assert_eq!(checked, Ok(()));
    });
}

/// The last block is undone: the next one comes a block earlier than it did, and is too low for the payments that waited for the
/// one after it.
#[test]
fn breaking_the_payments_locked_past_the_next_block_leave_once_the_last_one_is_undone() {
    let chain = TestChain::with_coins(4);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let payment_of = |coin: u8| {
        let spent = confirmed_outpoint(coin);
        spending(&[spent], &[TEST_COIN_VALUE_SATS - FEE_SATS])
    };
    let locked_until = |lock_time: u32, coin: u8| Transaction {
        lock_time,
        ..payment_of(coin)
    };
    let of_a_coin_old_of = |blocks: u32, coin: u8| {
        let mut payment = payment_of(coin);
        payment.inputs[0].sequence = blocks;
        payment
    };
    // The next block is at `TIP_HEIGHT + 1`, and the coins at height 1.
    let stay = [
        locked_until(TIP_HEIGHT - 1, 0),
        of_a_coin_old_of(TIP_HEIGHT - 1, 1),
    ];
    let leave = [locked_until(TIP_HEIGHT, 2), of_a_coin_old_of(TIP_HEIGHT, 3)];
    for payment in stay.iter().chain(&leave) {
        accept(&mut mempool, &chain, payment).unwrap();
    }
    let mut a_block_less = chain;
    a_block_less.tip_height -= 1;

    mempool
        .update_for_reorganisation(
            &mut DisconnectedTransactions::new(),
            Resurrection::AddBack,
            context_on(&a_block_less),
        )
        .unwrap();

    let expected: HashSet<Txid> = stay.iter().map(Transaction::txid).collect();
    assert_eq!(txid_set(&mempool), expected);
}

/// Tens of thousands may wait: the chain is asked its tip and the hash of a block once for them all, not for each.
#[test]
fn derived_a_reorganisation_asks_the_chain_no_more_for_many_waiting_than_for_one() {
    let asked_with = |waiting_count: u8| {
        let chain = TestChain::with_coins(waiting_count);
        let mut mempool = Mempool::new(MempoolOptions::default());
        for index in 0..waiting_count {
            let spent = confirmed_outpoint(index);
            let payment = spending(&[spent], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
            accept(&mut mempool, &chain, &payment).unwrap();
        }
        chain.hash_count.set(0);

        mempool
            .update_for_reorganisation(
                &mut DisconnectedTransactions::new(),
                Resurrection::AddBack,
                context_on(&chain),
            )
            .unwrap();

        assert_eq!(mempool.len(), usize::from(waiting_count));
        chain.hash_count.get()
    };

    assert_eq!(asked_with(100), asked_with(1));
}

/// A transaction of a hundred outputs, each spent by a mempool transaction, one of those spent in
/// turn, comes back from a disconnected block.
#[test]
fn derived_a_transaction_given_back_keeps_no_more_children_than_a_cluster_holds() {
    const OUTPUT_COUNT: u32 = 100;
    const CLUSTER_COUNT_LIMIT: usize = 64;
    const OUTPUT_SATS: u64 = TEST_COIN_VALUE_SATS / 200;
    const CHILD_FEE_SATS: u64 = 50;
    let mut chain = TestChain::with_coins(1);
    let before_block = chain.clone();
    let outputs = vec![OUTPUT_SATS; usize::try_from(OUTPUT_COUNT).unwrap()];
    let wide = spending(&[confirmed_outpoint(0)], &outputs);
    chain.confirm(&wide);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let mut spends = Vec::new();
    for output_index in 0..OUTPUT_COUNT {
        spends.push(spending(
            &[output_of(&wide, output_index)],
            &[OUTPUT_SATS - CHILD_FEE_SATS],
        ));
    }
    let grandchild = spending(
        &[output_of(&spends[0], 0)],
        &[OUTPUT_SATS - 2 * CHILD_FEE_SATS],
    );
    for transaction in spends.iter().chain([&grandchild]) {
        accept(&mut mempool, &chain, transaction).unwrap();
    }
    let held_before = mempool.len();
    mempool.take_events();
    let mut disconnected = DisconnectedTransactions::new();
    let evicted = disconnected.add_block(vec![DisconnectedTransaction {
        transaction: wide.clone(),
        raw_bytes: bytes_of(&wide),
        txid: wide.identifiers().txid,
        entry_height: None,
    }]);
    assert_eq!(evicted, []);

    mempool
        .update_for_reorganisation(
            &mut disconnected,
            Resurrection::AddBack,
            context_on(&before_block),
        )
        .unwrap();

    let mut left = HashSet::new();
    for event in mempool.take_events() {
        if let MempoolEvent::Removed { txid, reason, .. } = event {
            assert_eq!(reason, RemovalReason::SizeLimit);
            assert!(left.insert(txid), "{txid} left twice");
        }
    }
    let wide_txid = wide.identifiers().txid;
    assert!(mempool.contains_txid(&wide_txid));
    assert_eq!(mempool.len(), CLUSTER_COUNT_LIMIT);
    assert_eq!(left.len(), held_before + 1 - CLUSTER_COUNT_LIMIT);
    assert_eq!(
        mempool.descendants_of(&wide_txid).len(),
        CLUSTER_COUNT_LIMIT
    );
}

/// `count` transactions from a coin of `coin_sats` at `coin`, each spending an output of every one
/// before it.
fn woven_transactions(coin: OutPoint, coin_sats: u64, count: usize) -> Vec<Transaction> {
    const FEE_EACH_SATS: u64 = 20_000;
    let mut woven: Vec<Transaction> = Vec::with_capacity(count);
    for position in 0..count {
        let mut spent = Vec::new();
        let mut spent_sats = 0;
        for (before, parent) in woven.iter().enumerate() {
            let output_index = position - before - 1;
            spent.push(output_of(parent, u32::try_from(output_index).unwrap()));
            spent_sats += u64::try_from(parent.outputs[output_index].value.0).unwrap();
        }
        if woven.is_empty() {
            spent.push(coin);
            spent_sats = coin_sats;
        }
        let output_count = (count - position - 1).max(1);
        let each_sats = (spent_sats - FEE_EACH_SATS) / u64::try_from(output_count).unwrap();
        woven.push(spending(&spent, &vec![each_sats; output_count]));
    }
    woven
}

/// Sixty-four transactions, each spending an output of every one before it: two blocks give back
/// the first fifty, the mempool holds the last fourteen.
#[test]
fn inverse_a_whole_cluster_given_back_by_two_blocks_loses_nothing() {
    const CLUSTER_COUNT: usize = 64;
    const BLOCK_ENDS: [usize; 2] = [25, 50];
    const COIN_SATS: u64 = 5_000_000_000;
    let mut chain = TestChain::with_coins(1);
    chain
        .coins
        .get_mut(&confirmed_outpoint(0))
        .unwrap()
        .amount_sats = COIN_SATS;
    let before_blocks = chain.clone();
    let woven = woven_transactions(confirmed_outpoint(0), COIN_SATS, CLUSTER_COUNT);
    let mut mempool = Mempool::new(MempoolOptions {
        cluster_size_limit_vbytes: 1_000_000,
        ..MempoolOptions::default()
    });
    let mut disconnected = DisconnectedTransactions::new();
    let blocks = [
        &woven[..BLOCK_ENDS[0]],
        &woven[BLOCK_ENDS[0]..BLOCK_ENDS[1]],
    ];
    for transaction in blocks.into_iter().flatten() {
        chain.confirm(transaction);
    }
    for block in blocks.into_iter().rev() {
        let rendered = block.iter().map(|transaction| DisconnectedTransaction {
            transaction: transaction.clone(),
            raw_bytes: bytes_of(transaction),
            txid: transaction.identifiers().txid,
            entry_height: None,
        });
        assert_eq!(disconnected.add_block(rendered.collect()), []);
    }
    for transaction in &woven[BLOCK_ENDS[1]..] {
        accept(&mut mempool, &chain, transaction).unwrap();
    }

    mempool
        .update_for_reorganisation(
            &mut disconnected,
            Resurrection::AddBack,
            context_on(&before_blocks),
        )
        .unwrap();

    let every_one: HashSet<Txid> = woven
        .iter()
        .map(|transaction| transaction.identifiers().txid)
        .collect();
    assert_eq!(txid_set(&mempool), every_one);
    let first = woven[0].identifiers().txid;
    assert_eq!(mempool.descendants_of(&first).len(), CLUSTER_COUNT);
}

#[test]
fn neutral_a_test_acceptance_leaves_the_mempool_unchanged() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let arguments = AcceptArguments::test_only(NOW_SECONDS);

    let accepted = mempool
        .accept_transaction(
            transaction.clone(),
            bytes_of(&transaction),
            context_on(&chain),
            &arguments,
        )
        .unwrap();

    assert_eq!(accepted.fee_sats, 1_000);
    assert!(mempool.is_empty());
    assert_eq!(mempool.take_events(), Vec::new());
}

#[test]
fn neutral_a_refused_transaction_leaves_the_mempool_unchanged() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let held = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 2_000]);
    accept(&mut mempool, &chain, &held).unwrap();
    let before = txid_set(&mempool);
    let sequence_before = mempool.sequence();
    let cheaper = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 1_000]);

    accept(&mut mempool, &chain, &cheaper).unwrap_err();

    assert_eq!(txid_set(&mempool), before);
    assert_eq!(mempool.sequence(), sequence_before);
}

#[test]
fn derived_events_carry_the_sequence_numbers_in_order() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let original = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 2_000]);
    let better = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 5_000]);
    accept(&mut mempool, &chain, &original).unwrap();
    accept(&mut mempool, &chain, &better).unwrap();

    let events = mempool.take_events();

    let expected = vec![
        MempoolEvent::Added {
            txid: original.identifiers().txid,
            wtxid: original.identifiers().wtxid,
            sequence: 1,
        },
        MempoolEvent::Removed {
            txid: original.identifiers().txid,
            wtxid: original.identifiers().wtxid,
            reason: RemovalReason::Replaced,
            sequence: 2,
        },
        MempoolEvent::Added {
            txid: better.identifiers().txid,
            wtxid: better.identifiers().wtxid,
            sequence: 3,
        },
    ];
    assert_eq!(events, expected);
    assert_eq!(mempool.sequence(), 4);
}

#[test]
fn derived_the_size_limit_evicts_the_lowest_fee_rate_and_raises_the_minimum() {
    let chain = TestChain::with_coins(3);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let fees = [3_000_u64, 1_000, 2_000];
    for (index, fee) in fees.iter().enumerate() {
        let transaction = spending(
            &[confirmed_outpoint(u8::try_from(index).unwrap())],
            &[TEST_COIN_VALUE_SATS - fee],
        );
        accept(&mut mempool, &chain, &transaction).unwrap();
    }
    let cheapest = spending(&[confirmed_outpoint(1)], &[TEST_COIN_VALUE_SATS - 1_000])
        .identifiers()
        .txid;
    let limit = mempool.usage_bytes() - 1;

    let evicted = mempool.trim_to_size(limit).unwrap();

    assert_eq!(evicted, vec![cheapest]);
    let minimum = mempool.minimum_fee_rate(NOW_SECONDS);
    assert!(minimum > FeeRate::from_fee_and_size(1_000, 96), "{minimum}");
}

/// Whoever asks what a payment must pay to wait here is told of what the mempool turned away, not only of the least that it ever takes.
#[test]
fn derived_a_mempool_that_was_full_says_what_it_asks_from_now_on() {
    let chain = TestChain::with_coins(2);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let before = mempool.summary(NOW_SECONDS);
    assert_eq!(before.minimum_fee_rate, before.min_relay_fee_rate);
    for (index, fee) in [3_000_u64, 1_000].iter().enumerate() {
        let coin = confirmed_outpoint(u8::try_from(index).unwrap());
        let transaction = spending(&[coin], &[TEST_COIN_VALUE_SATS - fee]);
        accept(&mut mempool, &chain, &transaction).unwrap();
    }
    let limit = mempool.usage_bytes() - 1;

    mempool.trim_to_size(limit).unwrap();

    let after = mempool.summary(NOW_SECONDS);
    assert!(after.minimum_fee_rate > after.min_relay_fee_rate);
    assert_eq!(
        after.minimum_fee_rate,
        mempool.minimum_fee_rate(NOW_SECONDS)
    );
}

#[test]
fn derived_expiry_removes_old_transactions_with_their_descendants() {
    let chain = TestChain::with_coins(2);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let child = spending(
        &[output_of(&parent, 0)],
        &[TEST_COIN_VALUE_SATS - 2 * FEE_SATS],
    );
    let unrelated = spending(&[confirmed_outpoint(1)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    accept(&mut mempool, &chain, &parent).unwrap();
    accept(&mut mempool, &chain, &child).unwrap();
    let later = AcceptArguments::single(NOW_SECONDS + 100);
    mempool
        .accept_transaction(
            unrelated.clone(),
            bytes_of(&unrelated),
            context_on(&chain),
            &later,
        )
        .unwrap();

    let expired = mempool.expire_before(NOW_SECONDS + 1).unwrap();

    assert_eq!(expired.len(), 2);
    assert_eq!(
        txid_set(&mempool),
        HashSet::from([unrelated.identifiers().txid])
    );
}

#[test]
fn passing_a_zero_fee_parent_enters_with_its_child_as_a_package() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let mut parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS]);
    parent.version = 3;
    let mut child = spending(&[output_of(&parent, 0)], &[TEST_COIN_VALUE_SATS - 5_000]);
    child.version = 3;
    let package = vec![
        PackageTransaction {
            transaction: parent.clone(),
            raw_bytes: bytes_of(&parent),
        },
        PackageTransaction {
            transaction: child.clone(),
            raw_bytes: bytes_of(&child),
        },
    ];

    let alone = rejection_of(accept(&mut mempool, &chain, &parent).unwrap_err());
    let result = mempool
        .accept_package(&package, context_on(&chain), None)
        .unwrap();

    assert_eq!(alone.reason(), "min relay fee not met");
    assert_eq!(result.package_error, None);
    let child_result = result.results.get(&child.identifiers().wtxid).unwrap();
    assert!(matches!(
        child_result,
        PackageTransactionResult::Accepted(_)
    ));
    assert_eq!(mempool.len(), 2);
}

#[test]
fn inverse_a_mempool_written_then_read_back_holds_the_same_transactions() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let child = spending(
        &[output_of(&parent, 0)],
        &[TEST_COIN_VALUE_SATS - 2 * FEE_SATS],
    );
    accept(&mut mempool, &chain, &parent).unwrap();
    accept(&mut mempool, &chain, &child).unwrap();
    let bytes = encode_mempool_file(&contents_of(&mempool), ObfuscationKey::from_bytes([7; 8]));

    let stored = decode_mempool_file(bytes).unwrap();
    let mut restored = Mempool::new(MempoolOptions::default());
    for transaction in &stored.transactions {
        accept(&mut restored, &chain, &transaction.transaction).unwrap();
    }

    assert_eq!(txid_set(&restored), txid_set(&mempool));
    assert_eq!(*stored.transactions[0].transaction, parent);
}

#[test]
fn derived_a_spent_outpoint_names_its_spender() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    accept(&mut mempool, &chain, &transaction).unwrap();

    assert_eq!(
        mempool.spender_of(&confirmed_outpoint(0)),
        Some(transaction.identifiers().txid)
    );
    let unspent = OutPoint {
        txid: transaction.identifiers().txid,
        output_index: 0,
    };
    assert_eq!(mempool.spender_of(&unspent), None);
}

/// The removal reasons among `events`, in order.
fn removal_reasons(events: Vec<MempoolEvent>) -> Vec<RemovalReason> {
    let mut reasons = Vec::new();
    for event in events {
        match event {
            MempoolEvent::Removed { reason, .. } => reasons.push(reason),
            MempoolEvent::Added { .. } => {}
        }
    }
    reasons
}

#[test]
fn derived_the_graph_memory_kept_by_each_change_equals_a_full_recount() {
    let mut chain = TestChain::with_coins(2);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let half_sats = TEST_COIN_VALUE_SATS / 2;
    let parent = spending(&[confirmed_outpoint(0)], &[half_sats, half_sats - FEE_SATS]);
    let child = spending(&[output_of(&parent, 0)], &[half_sats - FEE_SATS]);
    let grandchild = spending(
        &[output_of(&child, 0), output_of(&parent, 1)],
        &[TEST_COIN_VALUE_SATS - 4 * FEE_SATS],
    );
    let lone = spending(&[confirmed_outpoint(1)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let replacement = spending(&[output_of(&parent, 0)], &[half_sats - 10 * FEE_SATS]);
    let mut kept_and_recounted = Vec::new();
    for transaction in [&parent, &child, &grandchild, &lone, &replacement] {
        accept(&mut mempool, &chain, transaction).unwrap();
        kept_and_recounted.push((mempool.graph_usage_kept(), mempool.graph_usage_recounted()));
    }
    chain.confirm(&parent);
    let confirmed = [(&parent, parent.identifiers().txid)];
    mempool
        .remove_for_block(confirmed, TIP_HEIGHT + 1, NOW_SECONDS)
        .unwrap();
    kept_and_recounted.push((mempool.graph_usage_kept(), mempool.graph_usage_recounted()));

    for (kept, recounted) in kept_and_recounted {
        assert_eq!(kept, recounted);
    }
    assert_eq!(mempool.len(), 2);
}

#[test]
fn inverse_a_mempool_emptied_after_two_transactions_counts_96_bytes() {
    // An emptied mempool: one vector's capacity of two remains.
    const EMPTIED_AFTER_TWO_USAGE_BYTES: u64 = 96;
    let mut chain = TestChain::with_coins(2);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let first = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let second = spending(&[confirmed_outpoint(1)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    accept(&mut mempool, &chain, &first).unwrap();
    accept(&mut mempool, &chain, &second).unwrap();
    chain.confirm(&first);
    chain.confirm(&second);

    let block = [
        (&first, first.identifiers().txid),
        (&second, second.identifiers().txid),
    ];
    mempool
        .remove_for_block(block, TIP_HEIGHT + 1, NOW_SECONDS)
        .unwrap();

    assert_eq!(mempool.len(), 0);
    assert_eq!(mempool.usage_bytes(), EMPTIED_AFTER_TWO_USAGE_BYTES);
}

/// A transaction of a disconnected block whose witness carries `filler_bytes` more.
fn heavy_disconnected(index: u8, filler_bytes: usize) -> DisconnectedTransaction {
    let mut transaction = spending(
        &[confirmed_outpoint(index)],
        &[TEST_COIN_VALUE_SATS - FEE_SATS],
    );
    transaction.inputs[0]
        .witness
        .edit(|items| items.push(vec![0; filler_bytes]));
    DisconnectedTransaction {
        raw_bytes: bytes_of(&transaction),
        txid: transaction.identifiers().txid,
        entry_height: None,
        transaction,
    }
}

#[test]
fn breaking_past_the_memory_bound_the_most_recently_confirmed_leave_first() {
    // Each transaction counts 990,616 bytes: twenty fit in the 20 MB bound, so of the twenty-four
    // waiting, four leave.
    const FILLER_BYTES: usize = 990_000;
    const TRANSACTIONS_PER_BLOCK: u8 = 12;
    const EVICTED_COUNT: usize = 4;
    let tip_block: Vec<DisconnectedTransaction> = (0..TRANSACTIONS_PER_BLOCK)
        .map(|index| heavy_disconnected(index, FILLER_BYTES))
        .collect();
    let lower_block: Vec<DisconnectedTransaction> = (TRANSACTIONS_PER_BLOCK
        ..2 * TRANSACTIONS_PER_BLOCK)
        .map(|index| heavy_disconnected(index, FILLER_BYTES))
        .collect();
    let tip_txids: Vec<Txid> = tip_block.iter().map(|waiting| waiting.txid).collect();
    let mut disconnected = DisconnectedTransactions::new();

    let evicted_by_tip = disconnected.add_block(tip_block);
    let evicted_by_lower = disconnected.add_block(lower_block);

    assert_eq!(evicted_by_tip, Vec::new());
    let last_of_tip_block: Vec<Txid> = tip_txids
        .iter()
        .rev()
        .take(EVICTED_COUNT)
        .copied()
        .collect();
    assert_eq!(evicted_by_lower, last_of_tip_block);
    assert!(disconnected.usage_bytes() <= 20_000_000);
}

#[test]
fn inverse_the_spenders_of_an_evicted_transaction_leave_with_their_descendants() {
    let mut chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let confirmed = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    chain.confirm(&confirmed);
    let child = spending(
        &[output_of(&confirmed, 0)],
        &[TEST_COIN_VALUE_SATS - 2 * FEE_SATS],
    );
    let grandchild = spending(
        &[output_of(&child, 0)],
        &[TEST_COIN_VALUE_SATS - 3 * FEE_SATS],
    );
    accept(&mut mempool, &chain, &child).unwrap();
    accept(&mut mempool, &chain, &grandchild).unwrap();
    mempool.take_events();

    mempool
        .remove_spenders_of_evicted(&[confirmed.identifiers().txid])
        .unwrap();

    assert_eq!(mempool.len(), 0);
    let reasons = removal_reasons(mempool.take_events());
    assert_eq!(reasons, vec![RemovalReason::Reorg, RemovalReason::Reorg]);
}

/// The randomized list holds every entry once, the very entry of the map, with its wtxid.
fn assert_randomized_list_matches(mempool: &Mempool) {
    let listed = mempool.randomized_entries();
    assert_eq!(listed.len(), mempool.len());
    let mut seen = HashSet::new();
    for (wtxid, entry) in listed {
        assert_eq!(*wtxid, entry.wtxid);
        assert!(Arc::ptr_eq(entry, mempool.entry(&entry.txid).unwrap()));
        assert!(seen.insert(entry.txid));
    }
}

/// Additions, a replacement evicting a transaction and its child, then a block: after each, the
/// list compact block reconstruction walks holds exactly the mempool's entries.
#[test]
fn derived_the_randomized_list_follows_every_change_of_the_mempool() {
    let mut chain = TestChain::with_coins(3);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let mut lone_spends = Vec::new();
    for index in 0..3 {
        lone_spends.push(spending(
            &[confirmed_outpoint(index)],
            &[TEST_COIN_VALUE_SATS - FEE_SATS],
        ));
    }
    let child = spending(
        &[output_of(&lone_spends[0], 0)],
        &[TEST_COIN_VALUE_SATS - 2 * FEE_SATS],
    );
    for transaction in lone_spends.iter().chain([&child]) {
        accept(&mut mempool, &chain, transaction).unwrap();
        assert_randomized_list_matches(&mempool);
    }

    let replacement = spending(
        &[confirmed_outpoint(0)],
        &[TEST_COIN_VALUE_SATS - 5 * FEE_SATS],
    );
    accept(&mut mempool, &chain, &replacement).unwrap();
    assert_randomized_list_matches(&mempool);
    chain.confirm(&lone_spends[1]);
    let confirmed = [(&lone_spends[1], lone_spends[1].identifiers().txid)];
    mempool
        .remove_for_block(confirmed, TIP_HEIGHT + 1, NOW_SECONDS)
        .unwrap();

    assert_randomized_list_matches(&mempool);
    assert_eq!(mempool.len(), 2);
}

/// A reorganisation that moves the block of a transaction's input refreshes its lock points, which
/// makes a new entry: the randomized list holds the new one, not the old.
#[test]
fn derived_a_refreshed_entry_replaces_the_old_one_in_the_randomized_list() {
    let mut chain = TestChain::with_coins(1);
    let funding = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    chain.confirm(&funding);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let spend = spending(
        &[output_of(&funding, 0)],
        &[TEST_COIN_VALUE_SATS - 2 * FEE_SATS],
    );
    accept(&mut mempool, &chain, &spend).unwrap();
    let spend_txid = spend.identifiers().txid;
    let before = Arc::clone(mempool.entry(&spend_txid).unwrap());
    let mut reorganised = chain.clone();
    reorganised.tip_height -= 1;
    reorganised
        .coins
        .get_mut(&output_of(&funding, 0))
        .unwrap()
        .height = 1;

    mempool
        .update_for_reorganisation(
            &mut DisconnectedTransactions::new(),
            Resurrection::AddBack,
            context_on(&reorganised),
        )
        .unwrap();

    let after = mempool.entry(&spend_txid).unwrap();
    assert!(!Arc::ptr_eq(&before, after));
    assert_ne!(after.lock_points, before.lock_points);
    assert_randomized_list_matches(&mempool);
}

/// The script execution cache the mempool fills once a transaction's consensus scripts pass, which
/// the template's validity check reads.
mod script_execution_cache {
    use bitcoin2050_primitives::Witness;

    use crate::mempool::Mempool;
    use crate::mempool::accept::AcceptArguments;
    use crate::mempool::chain_view::{ChainCoin, ChainView};
    use crate::mempool::options::MempoolOptions;
    use crate::mempool::reject::RejectReason;
    use crate::test_mempool::{
        FEE_SATS, NOW_SECONDS, TEST_COIN_VALUE_SATS, TIP_HEIGHT, TestChain, accept, bytes_of,
        confirmed_outpoint, context_on, spending, witness_script_hash_output,
    };

    /// An admitted transaction is held under the tip's flags, which its scripts passed under.
    #[test]
    fn passing_an_admitted_transaction_is_held_under_the_tips_flags() {
        let chain = TestChain::with_coins(1);
        let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let mut mempool = Mempool::new(MempoolOptions::default());

        accept(&mut mempool, &chain, &transaction).unwrap();

        let wtxid = transaction.identifiers().wtxid;
        assert!(
            mempool
                .script_cache()
                .contains(wtxid, chain.tip_script_flags())
        );
    }

    /// `-maxsigcachesize=0`: the payment is taken all the same, and nothing is remembered of its scripts, which its block runs again.
    #[test]
    fn neutral_without_room_for_its_scripts_a_payment_is_taken_and_not_held() {
        let chain = TestChain::with_coins(1);
        let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let mut mempool = Mempool::new(MempoolOptions {
            script_cache_bytes: 0,
            ..MempoolOptions::default()
        });

        accept(&mut mempool, &chain, &transaction).unwrap();

        assert!(mempool.script_cache().is_empty());
        assert_eq!(mempool.script_cache().capacity_entries(), 0);
    }

    /// A transaction whose scripts fail is refused and never held: the cache says only what a full
    /// verification said.
    #[test]
    fn breaking_a_transaction_whose_scripts_fail_is_never_held() {
        let mut chain = TestChain::with_coins(0);
        let outpoint = confirmed_outpoint(9);
        let false_coin = ChainCoin {
            amount_sats: TEST_COIN_VALUE_SATS,
            script_pubkey: witness_script_hash_output(&[0x00]),
            height: 1,
            is_coinbase: false,
        };
        chain.coins.insert(outpoint, false_coin);
        let mut transaction = spending(&[outpoint], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        transaction.inputs[0].witness = Witness::from_items(vec![vec![0x00]]);
        let mut mempool = Mempool::new(MempoolOptions::default());

        let reason = super::rejection_of(accept(&mut mempool, &chain, &transaction).unwrap_err());

        assert!(matches!(
            reason,
            RejectReason::PolicyScript { input_index: 0, .. }
        ));
        assert!(mempool.script_cache().is_empty());
    }

    /// A transaction refused before its scripts run (its fee under the minimum relay rate) leaves
    /// the cache as it was.
    #[test]
    fn neutral_a_transaction_refused_before_its_scripts_leaves_the_cache_unchanged() {
        let chain = TestChain::with_coins(2);
        let admitted = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let too_cheap = spending(&[confirmed_outpoint(1)], &[TEST_COIN_VALUE_SATS - 1]);
        let mut mempool = Mempool::new(MempoolOptions::default());
        accept(&mut mempool, &chain, &admitted).unwrap();

        let refused = accept(&mut mempool, &chain, &too_cheap);

        assert!(refused.is_err());
        assert_eq!(mempool.script_cache().len(), 1);
    }

    /// The other way: a block confirming the transaction forgets it.
    #[test]
    fn inverse_a_block_confirming_the_transaction_forgets_it() {
        let mut chain = TestChain::with_coins(1);
        let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let mut mempool = Mempool::new(MempoolOptions::default());
        accept(&mut mempool, &chain, &transaction).unwrap();
        let flags = chain.tip_script_flags();
        chain.confirm(&transaction);

        let block = [transaction.clone()];
        let pairs = block
            .iter()
            .map(|confirmed| (confirmed, confirmed.identifiers().txid));
        mempool
            .remove_for_block(pairs, TIP_HEIGHT + 1, NOW_SECONDS)
            .unwrap();

        let wtxid = transaction.identifiers().wtxid;
        assert!(!mempool.script_cache().contains(wtxid, flags));
        assert!(mempool.script_cache().is_empty());
    }

    /// A test-only acceptance (`testmempoolaccept`) fills the cache too; the mempool itself stays
    /// empty.
    #[test]
    fn derived_a_test_only_acceptance_fills_the_cache_and_not_the_mempool() {
        let chain = TestChain::with_coins(1);
        let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let mut mempool = Mempool::new(MempoolOptions::default());

        mempool
            .accept_transaction(
                transaction.clone(),
                bytes_of(&transaction),
                context_on(&chain),
                &AcceptArguments::test_only(NOW_SECONDS),
            )
            .unwrap();

        assert!(mempool.is_empty());
        let wtxid = transaction.identifiers().wtxid;
        assert!(
            mempool
                .script_cache()
                .contains(wtxid, chain.tip_script_flags())
        );
    }
}

/// A package the size limit evicts right after it entered is refused as "mempool full" of class
/// mempool policy, where the single path files it as reconsiderable.
#[test]
fn breaking_a_package_evicted_by_the_size_limit_is_refused_as_mempool_policy() {
    let chain = TestChain::with_coins(1);
    let options = MempoolOptions {
        max_size_bytes: 1,
        ..MempoolOptions::default()
    };
    let mut mempool = Mempool::new(options);
    let mut parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS]);
    parent.version = 3;
    let mut child = spending(&[output_of(&parent, 0)], &[TEST_COIN_VALUE_SATS - 5_000]);
    child.version = 3;
    let package = vec![
        PackageTransaction {
            transaction: parent.clone(),
            raw_bytes: bytes_of(&parent),
        },
        PackageTransaction {
            transaction: child.clone(),
            raw_bytes: bytes_of(&child),
        },
    ];

    let result = mempool
        .accept_package(&package, context_on(&chain), None)
        .unwrap();

    let child_result = result.results.get(&child.identifiers().wtxid).unwrap();
    let PackageTransactionResult::Rejected(rejection) = child_result else {
        panic!("not refused: {child_result:?}");
    };
    assert_eq!(rejection.reason.reason(), "mempool full");
    assert_eq!(rejection.reason.class(), RejectClass::MempoolPolicy);
}

/// A transaction the size limit evicts right after it entered stays reconsiderable.
#[test]
fn neutral_a_single_transaction_evicted_after_acceptance_stays_reconsiderable() {
    let chain = TestChain::with_coins(1);
    let options = MempoolOptions {
        max_size_bytes: 1,
        ..MempoolOptions::default()
    };
    let mut mempool = Mempool::new(options);
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);

    let reason = rejection_of(accept(&mut mempool, &chain, &transaction).unwrap_err());

    assert_eq!(reason.reason(), "mempool full");
    assert_eq!(reason.class(), RejectClass::Reconsiderable);
}

/// A replacement takes its conflicts out by txid, not in the order of a hash set drawn anew at each
/// run.
#[test]
fn derived_a_replacement_removes_its_conflicts_in_txid_order() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS / 8; 5]);
    accept(&mut mempool, &chain, &parent).unwrap();
    for output_index in 0..5 {
        let child = spending(
            &[output_of(&parent, output_index)],
            &[TEST_COIN_VALUE_SATS / 8 - FEE_SATS],
        );
        accept(&mut mempool, &chain, &child).unwrap();
    }
    mempool.take_events();
    let replacement = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS / 4]);

    let accepted = accept(&mut mempool, &chain, &replacement).unwrap();

    let replaced: Vec<Txid> = accepted.replaced.iter().map(|entry| entry.txid).collect();
    let mut in_txid_order = replaced.clone();
    in_txid_order.sort_unstable();
    assert_eq!(replaced.len(), 6);
    assert_eq!(replaced, in_txid_order);
}

/// A package's transactions run their policy scripts once each.
#[test]
fn derived_a_package_transaction_runs_its_policy_scripts_once() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let mut parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS]);
    parent.version = 3;
    let mut child = spending(&[output_of(&parent, 0)], &[TEST_COIN_VALUE_SATS - 5_000]);
    child.version = 3;
    let package = vec![
        PackageTransaction {
            transaction: parent.clone(),
            raw_bytes: bytes_of(&parent),
        },
        PackageTransaction {
            transaction: child.clone(),
            raw_bytes: bytes_of(&child),
        },
    ];

    let result = mempool
        .accept_package(&package, context_on(&chain), None)
        .unwrap();

    assert_eq!(result.package_error, None);
    assert_eq!(mempool.len(), 2);
    let runs = mempool
        .policy_script_runs
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(runs, 2);
}

/// The package of `transactions`, each with its bytes.
fn package_of(transactions: &[Transaction]) -> Vec<PackageTransaction> {
    transactions
        .iter()
        .map(|transaction| PackageTransaction {
            transaction: transaction.clone(),
            raw_bytes: bytes_of(transaction),
        })
        .collect()
}

/// A package tested whose child fails on its script says of its parent that it is accepted, which
/// judged it first; the child is refused, and nothing enters.
#[test]
fn breaking_a_childs_script_leaves_its_parents_verdict_in_a_tested_package() {
    let mut chain = TestChain::with_coins(1);
    let false_outpoint = confirmed_outpoint(9);
    let false_coin = ChainCoin {
        amount_sats: TEST_COIN_VALUE_SATS,
        script_pubkey: witness_script_hash_output(&[0x00]),
        height: 1,
        is_coinbase: false,
    };
    chain.coins.insert(false_outpoint, false_coin);
    let parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let mut child = spending(
        &[output_of(&parent, 0), false_outpoint],
        &[TEST_COIN_VALUE_SATS],
    );
    child.inputs[1].witness = Witness::from_items(vec![vec![0x00]]);
    let mut mempool = Mempool::new(MempoolOptions::default());

    let tested = mempool
        .test_accept_package(
            &package_of(&[parent.clone(), child.clone()]),
            context_on(&chain),
        )
        .unwrap();

    let verdict_on = |transaction: &Transaction| &tested.results[&transaction.identifiers().wtxid];
    assert!(matches!(
        verdict_on(&parent),
        PackageTransactionResult::Accepted(_)
    ));
    let PackageTransactionResult::Rejected(refusal) = verdict_on(&child) else {
        panic!("the child is refused: {tested:?}");
    };
    assert!(matches!(
        refusal.reason,
        RejectReason::PolicyScript { input_index: 1, .. }
    ));
    assert_eq!(mempool.len(), 0);
}

/// A 26th transaction makes the package too many, `package-too-many-transactions`.
#[test]
fn breaking_a_twenty_sixth_transaction_makes_the_package_too_many_transactions() {
    let mut transactions = Vec::new();
    for index in 0..=u8::try_from(super::package::MAX_PACKAGE_COUNT).unwrap() {
        transactions.push(spending(
            &[confirmed_outpoint(index)],
            &[TEST_COIN_VALUE_SATS - FEE_SATS],
        ));
    }

    let checked = super::package::check_well_formed(&package_of(&transactions));

    assert_eq!(
        checked.map_err(|error| error.reason()),
        Err("package-too-many-transactions".to_owned())
    );
}

/// A child before its parent is `package-not-sorted`, and the same two in order are well formed.
#[test]
fn breaking_a_child_before_its_parent_is_package_not_sorted() {
    let parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let child = spending(
        &[output_of(&parent, 0)],
        &[TEST_COIN_VALUE_SATS - 2 * FEE_SATS],
    );

    let reversed = super::package::check_well_formed(&package_of(&[child.clone(), parent.clone()]));
    let in_order = super::package::check_well_formed(&package_of(&[parent, child]));

    assert_eq!(
        reversed.map_err(|error| error.reason()),
        Err("package-not-sorted".to_owned())
    );
    assert_eq!(in_order.map_err(|error| error.reason()), Ok(()));
}

/// A TRUC violation across a package is shown, where the node dropped the message.
#[test]
fn breaking_a_package_truc_violation_reports_the_reason_and_detail() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    // A parent paying nothing, so that only the package can carry it.
    let mut parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS]);
    parent.version = 3;
    let child = spending(&[output_of(&parent, 0)], &[TEST_COIN_VALUE_SATS - 5_000]);

    let result = mempool
        .accept_package(&package_of(&[parent, child]), context_on(&chain), None)
        .unwrap();

    let error = result.package_error.unwrap();
    assert_eq!(error.class(), super::package::PackageErrorClass::Policy);
    let text = error.state_text();
    assert!(
        text.starts_with("TRUC-violation, non-version=3 tx "),
        "{text}"
    );
    assert!(text.contains(" cannot spend from version=3 tx "), "{text}");
}

/// "transaction failed" and "unspent-dust" are not shown as the package's error; their text is
/// their reason alone.
#[test]
fn derived_unspent_dust_is_a_transaction_failure_not_a_package_policy_error() {
    use super::package::{PackageError, PackageErrorClass};

    for error in [PackageError::UnspentDust, PackageError::TransactionFailed] {
        assert_eq!(error.class(), PackageErrorClass::Transaction);
        assert_eq!(error.state_text(), error.reason());
    }
}

/// A rate in the messages reads, eight decimals of bitcoin per 1,000 virtual bytes.
#[test]
fn neutral_a_fee_rate_in_a_message_keeps_its_unit() {
    assert_eq!(FeeRate::per_kilo_vbyte(1_000).text(), "0.00001000 BTC/kvB");
    assert_eq!(
        FeeRate::per_kilo_vbyte(250_000_000).text(),
        "2.50000000 BTC/kvB"
    );
}

/// A replacement whose conflicts reach 101 clusters is the rule 5 refusal.
#[test]
fn breaking_a_replacement_of_101_clusters_is_too_many_potential_replacements() {
    let coin_count: u8 = 101;
    let chain = TestChain::with_coins(coin_count);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let mut spent = Vec::new();
    for index in 0..coin_count {
        let held = spending(
            &[confirmed_outpoint(index)],
            &[TEST_COIN_VALUE_SATS - FEE_SATS],
        );
        accept(&mut mempool, &chain, &held).unwrap();
        spent.push(confirmed_outpoint(index));
    }
    let total_sats = TEST_COIN_VALUE_SATS * u64::from(coin_count);
    let replacement = spending(&spent, &[total_sats / 2]);

    let reason = rejection_of(accept(&mut mempool, &chain, &replacement).unwrap_err());

    assert_eq!(reason.reason(), "too many potential replacements");
    assert_eq!(mempool.len(), usize::from(coin_count));
}

/// A package that would replace a mempool transaction while its parent spends another one is the
/// package RBF refusal.
#[test]
fn breaking_a_package_replacement_with_a_mempool_parent_is_refused() {
    let chain = TestChain::with_coins(2);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let in_mempool = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let conflicting = spending(&[confirmed_outpoint(1)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    accept(&mut mempool, &chain, &in_mempool).unwrap();
    accept(&mut mempool, &chain, &conflicting).unwrap();
    let parent = spending(
        &[output_of(&in_mempool, 0), confirmed_outpoint(1)],
        &[2 * TEST_COIN_VALUE_SATS - FEE_SATS],
    );
    let child = spending(&[output_of(&parent, 0)], &[TEST_COIN_VALUE_SATS]);

    let result = mempool
        .accept_package(&package_of(&[parent, child]), context_on(&chain), None)
        .unwrap();

    let error = result.package_error.unwrap();
    assert_eq!(
        error.state_text(),
        "package RBF failed: new transaction cannot have mempool ancestors"
    );
}

/// A replacement's staged clusters keep within the configured limits; the staged graph once took
/// the default limits whatever the options said.
#[test]
fn breaking_a_replacement_growing_a_cluster_past_the_configured_count_is_too_large_cluster() {
    let chain = TestChain::with_coins(2);
    let options = MempoolOptions {
        cluster_count_limit: 2,
        ..MempoolOptions::default()
    };
    let mut mempool = Mempool::new(options);
    let half_sats = TEST_COIN_VALUE_SATS / 2;
    let parent = spending(&[confirmed_outpoint(0)], &[half_sats, half_sats - FEE_SATS]);
    let child = spending(&[output_of(&parent, 0)], &[half_sats - FEE_SATS]);
    let conflicting = spending(&[confirmed_outpoint(1)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    for transaction in [&parent, &child, &conflicting] {
        accept(&mut mempool, &chain, transaction).unwrap();
    }
    let replacement_input_sats = half_sats - FEE_SATS + TEST_COIN_VALUE_SATS;
    let replacement = spending(
        &[output_of(&parent, 1), confirmed_outpoint(1)],
        &[replacement_input_sats - 10 * FEE_SATS],
    );

    let reason = rejection_of(accept(&mut mempool, &chain, &replacement).unwrap_err());

    assert_eq!(reason, RejectReason::TooLargeCluster);
    assert!(mempool.contains_txid(&conflicting.identifiers().txid));
}

/// The same replacement under the default limits is accepted: only the configured limit refused it.
#[test]
fn neutral_the_same_replacement_under_the_default_limits_is_accepted() {
    let chain = TestChain::with_coins(2);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let half_sats = TEST_COIN_VALUE_SATS / 2;
    let parent = spending(&[confirmed_outpoint(0)], &[half_sats, half_sats - FEE_SATS]);
    let child = spending(&[output_of(&parent, 0)], &[half_sats - FEE_SATS]);
    let conflicting = spending(&[confirmed_outpoint(1)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    for transaction in [&parent, &child, &conflicting] {
        accept(&mut mempool, &chain, transaction).unwrap();
    }
    let replacement_input_sats = half_sats - FEE_SATS + TEST_COIN_VALUE_SATS;
    let replacement = spending(
        &[output_of(&parent, 1), confirmed_outpoint(1)],
        &[replacement_input_sats - 10 * FEE_SATS],
    );

    let accepted = accept(&mut mempool, &chain, &replacement).unwrap();

    assert_eq!(accepted.replaced.len(), 1);
    assert!(!mempool.contains_txid(&conflicting.identifiers().txid));
}

/// An empty package is a fault of the caller, never an empty verdict.
#[test]
fn breaking_an_empty_package_is_a_fault_of_the_caller() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());

    let tested = mempool.test_accept_package(&[], context_on(&chain));
    let submitted = mempool.accept_package(&[], context_on(&chain), None);

    assert_eq!(tested.unwrap_err(), super::MempoolFault::EmptyPackage);
    assert_eq!(submitted.unwrap_err(), super::MempoolFault::EmptyPackage);
}

/// The consensus scripts failing after the policy ones, while a package is submitted, is the
/// mempool error with its words, shown by `submitpackage` as an error of the call, not as a package
/// policy refusal.
#[test]
fn derived_consensus_scripts_failing_after_policy_read_as_a_mempool_error() {
    let txid = Txid::default();
    let error = super::package::PackageError::ConsensusScriptsAfterPolicy { txid };

    assert_eq!(
        error.state_text(),
        format!("BUG! PolicyScriptChecks succeeded but ConsensusScriptChecks failed: {txid}")
    );
    assert_eq!(
        error.class(),
        super::package::PackageErrorClass::MempoolError
    );
}

/// The confirmed coin an accepted transaction spends is kept in memory, whole, as the coins cache
/// keeps the coins read on admission (`super::confirmed_coins`).
#[test]
fn passing_an_accepted_transaction_holds_the_confirmed_coin_it_spends() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);

    accept(&mut mempool, &chain, &transaction).unwrap();

    let held = mempool.confirmed_coin(&confirmed_outpoint(0)).unwrap();
    assert_eq!(held.amount_sats, TEST_COIN_VALUE_SATS);
    assert_eq!(Some(held), chain.coins.get(&confirmed_outpoint(0)));
    assert!(mempool.confirmed_coins_usage_bytes() > 0);
}

/// A refused transaction leaves no coin behind, as the node uncaches a refused transaction's coins.
#[test]
fn breaking_a_refused_transaction_holds_no_coin() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 9]);

    let reason = rejection_of(accept(&mut mempool, &chain, &transaction).unwrap_err());

    assert_eq!(
        reason,
        RejectReason::MinRelayFeeNotMet {
            fee_sats: 9,
            required_sats: 10
        }
    );
    assert_eq!(mempool.confirmed_coin(&confirmed_outpoint(0)), None);
    assert_eq!(mempool.confirmed_coins_usage_bytes(), 0);
}

/// The coins kept count in the `-dbcache` bound, never in the mempool's own usage, which decides
/// what the mempool keeps: letting them go leaves that usage as it was.
#[test]
fn neutral_the_confirmed_coins_leave_the_mempool_usage_unchanged() {
    let chain = TestChain::with_coins(2);
    let mut mempool = Mempool::new(MempoolOptions::default());
    for index in 0..2 {
        let transaction = spending(
            &[confirmed_outpoint(index)],
            &[TEST_COIN_VALUE_SATS - FEE_SATS],
        );
        accept(&mut mempool, &chain, &transaction).unwrap();
    }
    let usage_with_coins = mempool.usage_bytes();

    mempool.release_confirmed_coins();

    assert_eq!(mempool.usage_bytes(), usage_with_coins);
    assert_eq!(mempool.confirmed_coins_usage_bytes(), 0);
    assert_eq!(mempool.len(), 2);
}

/// The other way: a block confirming the transaction takes it out, and its coin with it, so that a
/// coin a block spent is never read from memory.
#[test]
fn inverse_a_block_confirming_the_transaction_releases_its_coin() {
    let mut chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let held = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    accept(&mut mempool, &chain, &held).unwrap();
    chain.confirm(&held);

    let block = [held.clone()];
    let pairs = block
        .iter()
        .map(|transaction| (transaction, transaction.identifiers().txid));
    mempool
        .remove_for_block(pairs, TIP_HEIGHT + 1, NOW_SECONDS)
        .unwrap();

    assert_eq!(mempool.confirmed_coin(&confirmed_outpoint(0)), None);
    assert_eq!(mempool.confirmed_coins_usage_bytes(), 0);
}

/// A child of a mempool parent spends no confirmed coin: only the parent's is kept, and a
/// replacement takes the replaced transaction's coin over without counting it twice.
#[test]
fn derived_only_confirmed_inputs_are_kept_and_a_replacement_takes_the_coin_over() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 2_000]);
    let child = spending(&[output_of(&parent, 0)], &[TEST_COIN_VALUE_SATS - 3_000]);
    accept(&mut mempool, &chain, &parent).unwrap();
    accept(&mut mempool, &chain, &child).unwrap();
    assert_eq!(mempool.confirmed_coin(&output_of(&parent, 0)), None);
    let usage_one_coin = mempool.confirmed_coins_usage_bytes();

    let replacement = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 5_000]);
    accept(&mut mempool, &chain, &replacement).unwrap();

    assert!(mempool.confirmed_coin(&confirmed_outpoint(0)).is_some());
    assert_eq!(mempool.confirmed_coins_usage_bytes(), usage_one_coin);
}

/// A block confirms the parent alone. The next blocks are checked with the coin that its child spends, as the mempool knows it
/// from then on: known one block too low, it would let through a payment that is still locked.
#[test]
fn breaking_a_coin_confirmed_while_it_is_spent_has_the_height_of_its_block() {
    let mut chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let parent_value = TEST_COIN_VALUE_SATS - 2_000;
    let parent = spending(&[confirmed_outpoint(0)], &[parent_value]);
    let child = spending(&[output_of(&parent, 0)], &[TEST_COIN_VALUE_SATS - 3_000]);
    accept(&mut mempool, &chain, &parent).unwrap();
    accept(&mut mempool, &chain, &child).unwrap();
    chain.confirm(&parent);

    let block = [(&parent, parent.identifiers().txid)];
    mempool
        .remove_for_block(block, TIP_HEIGHT + 1, NOW_SECONDS)
        .unwrap();

    let known = mempool.confirmed_coin(&output_of(&parent, 0)).unwrap();
    assert_eq!(known.height, TIP_HEIGHT + 1);
    assert_eq!(known.amount_sats, parent_value);
    assert!(!known.is_coinbase);
}

/// A template of a full block would otherwise copy megabytes each time it is asked for.
#[test]
fn derived_a_template_shares_the_transactions_of_the_mempool() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    accept(&mut mempool, &chain, &transaction).unwrap();
    let held = mempool.entry(&transaction.identifiers().txid).unwrap();

    let chunk = ChunkSource::chunks_in_mining_order(&mempool)
        .next()
        .unwrap()
        .unwrap();

    let lent = &chunk.entries[0];
    assert!(Arc::ptr_eq(&lent.transaction, &held.transaction));
    assert!(Arc::ptr_eq(&lent.raw_bytes, &held.raw_bytes));
}
