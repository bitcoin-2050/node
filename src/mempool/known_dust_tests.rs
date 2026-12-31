//! Which payments may follow one that pays no fee and leaves dust: those that spend the dust, whatever the order of the package and wherever
//! the parent is. Where these cases come from is in the `NOTICE` file at the root.

use std::collections::HashMap;

use bitcoin2050_primitives::{OutPoint, Transaction, Txid};

use super::Mempool;
use super::fee_rate::FeeRate;
use super::options::MempoolOptions;
use super::reject::RejectReason;
use crate::test_mempool::{TestChain, accept, confirmed_outpoint, output_of, spending};

const OUTPUT_SATS: u64 = 10_000;
/// The place of the dust, after two outputs that are worth spending.
const DUST_INDEX: u32 = 2;

/// Three outputs, of which the last one is dust.
fn leaving_dust(spent: &[OutPoint]) -> Transaction {
    spending(spent, &[OUTPUT_SATS, OUTPUT_SATS, 0])
}

fn leaving_none(spent: &[OutPoint]) -> Transaction {
    spending(spent, &[OUTPUT_SATS])
}

/// The first payment of `package` that leaves the dust of a parent, and what is said of it.
fn first_refused(mempool: &Mempool, package: &[&Transaction]) -> Option<(Txid, RejectReason)> {
    let by_txid: HashMap<Txid, Transaction> = package
        .iter()
        .map(|transaction| (transaction.txid(), Transaction::clone(transaction)))
        .collect();
    package.iter().find_map(|transaction| {
        let txid = transaction.txid();
        let checked = mempool.check_ephemeral_spends(transaction, txid, &by_txid);
        checked.err().map(|reason| (txid, reason))
    })
}

fn refusal_of(transaction: &Transaction) -> (Txid, RejectReason) {
    let txid = transaction.txid();
    let wtxid = transaction.wtxid();
    let detail = format!("tx {txid} (wtxid={wtxid}) did not spend parent's ephemeral dust");
    (txid, RejectReason::MissingEphemeralSpends { detail })
}

/// Two payments that leave dust, and those that spend some of their outputs.
struct Family {
    first: Transaction,
    second: Transaction,
    spends_dust: Transaction,
    leaves_dust: Transaction,
    leaves_dust_of_the_second: Transaction,
    spends_both: Transaction,
}

impl Family {
    fn new() -> Family {
        let first = leaving_dust(&[confirmed_outpoint(0)]);
        let second = leaving_dust(&[confirmed_outpoint(1)]);
        let [first_dust, second_dust] =
            [&first, &second].map(|parent| output_of(parent, DUST_INDEX));
        let beside_the_dust = |parent: &Transaction| output_of(parent, DUST_INDEX - 1);
        Family {
            spends_dust: leaving_none(&[first_dust]),
            leaves_dust: leaving_none(&[beside_the_dust(&first)]),
            leaves_dust_of_the_second: leaving_none(&[first_dust, beside_the_dust(&second)]),
            // A confirmed coin pays for what it leaves.
            spends_both: leaving_dust(&[first_dust, second_dust, confirmed_outpoint(2)]),
            first,
            second,
        }
    }
}

#[test]
fn passing_a_package_that_spends_the_dust_of_its_parents_is_taken() {
    let family = Family::new();
    let mempool = Mempool::new(MempoolOptions::default());
    let every_output: Vec<OutPoint> = [&family.first, &family.second]
        .into_iter()
        .flat_map(|parent| [0, 1, DUST_INDEX].map(|index| output_of(parent, index)))
        .collect();
    let spends_all = leaving_none(&every_output);
    let grandchild_outpoint = output_of(&family.spends_both, DUST_INDEX);
    let [grandchild, grandchild_with_dust] =
        [leaving_none, leaving_dust].map(|made| made(&[grandchild_outpoint]));
    let (first, second) = (&family.first, &family.second);
    let packages: [&[&Transaction]; 9] = [
        &[&family.spends_dust],
        &[first],
        &[first, &family.spends_dust],
        &[first, second, &family.spends_dust],
        &[first, second, &spends_all],
        &[first, second, &family.spends_both],
        &[first, second, &family.spends_both, &grandchild],
        &[first, second, &family.spends_both, &grandchild_with_dust],
        &[second, first, &family.spends_both],
    ];
    for (place, package) in packages.into_iter().enumerate() {
        assert_eq!(first_refused(&mempool, package), None, "{place}");
    }
}

#[test]
fn breaking_a_payment_that_leaves_the_dust_of_a_parent_is_named() {
    let family = Family::new();
    let mempool = Mempool::new(MempoolOptions::default());
    let (first, second) = (&family.first, &family.second);
    let packages: [&[&Transaction]; 3] = [
        &[first, &family.leaves_dust, &family.spends_dust],
        &[first, &family.spends_dust, &family.leaves_dust],
        &[first, &family.leaves_dust],
    ];
    for package in packages {
        let refused = first_refused(&mempool, package);
        assert_eq!(refused, Some(refusal_of(&family.leaves_dust)));
    }
    let of_both = [first, second, &family.leaves_dust_of_the_second];
    assert_eq!(
        first_refused(&mempool, &of_both),
        Some(refusal_of(&family.leaves_dust_of_the_second))
    );
}

/// Where nothing is dust, everything may be left.
#[test]
fn neutral_without_a_rate_for_dust_no_output_has_to_be_spent() {
    let family = Family::new();
    let options = MempoolOptions {
        dust_relay_fee_rate: FeeRate::per_kilo_vbyte(0),
        ..MempoolOptions::default()
    };
    let mempool = Mempool::new(options);
    for child in [&family.spends_dust, &family.leaves_dust] {
        assert_eq!(first_refused(&mempool, &[&family.first, child]), None);
    }
}

/// The parents that the mempool holds count as those of the package, and the parents of the parents do not.
#[test]
fn inverse_the_dust_of_a_parent_already_held_has_to_be_spent_too() {
    let family = Family::new();
    let chain = TestChain::with_coins(3);
    let usual = MempoolOptions::default();
    let dust_rate = usual.dust_relay_fee_rate;
    let mut mempool = Mempool::new(usual);
    let hold = |held: &mut Mempool, transaction: &Transaction| {
        // Alone, it would be refused for its dust.
        held.options.dust_relay_fee_rate = FeeRate::per_kilo_vbyte(0);
        accept(held, &chain, transaction).unwrap();
        held.options.dust_relay_fee_rate = dust_rate;
    };
    let grandchild = leaving_none(&[output_of(&family.spends_both, DUST_INDEX)]);

    hold(&mut mempool, &family.first);
    let taken: [&[&Transaction]; 4] = [
        &[&grandchild],
        &[&family.spends_both],
        &[&family.spends_both, &family.second],
        &[&family.second, &family.spends_both],
    ];
    for package in taken {
        assert_eq!(first_refused(&mempool, package), None);
    }

    hold(&mut mempool, &family.second);
    let leaves_dust = &family.leaves_dust_of_the_second;
    assert_eq!(
        first_refused(&mempool, &[leaves_dust]),
        Some(refusal_of(leaves_dust))
    );
    assert_eq!(first_refused(&mempool, &[&family.spends_both]), None);

    hold(&mut mempool, &family.spends_both);
    assert_eq!(first_refused(&mempool, &[&grandchild]), None);
}
