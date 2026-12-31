//! The work of a write on every core, against plain maps, on sets of a few coins, which one thread goes
//! through, and on sets large enough for several.

use std::collections::{BTreeMap, HashSet};

use bitcoin2050_utxo_store::{Coin, OutPoint};
use bitcoin2050_validation::prepared_set::{OutPointSet, PreparedSet, script_heap_bytes_of};

use super::{coins_held_by_height, keep_from_height, keep_written_coins, part_clean_coins};

const FEW_COINS: u32 = 200;
/// Many times what sends a set into the tables that several threads share.
const MANY_COINS: u32 = 20_000;
const HEIGHTS: u32 = 97;

type Coins = BTreeMap<OutPoint, Coin>;

fn outpoint(number: u32) -> OutPoint {
    let mut txid = [0; 32];
    txid[..4].copy_from_slice(&number.to_le_bytes());
    OutPoint {
        txid,
        output_index: number % 3,
    }
}

/// Coin `number`, one in five with a script too long to be kept in place.
fn coin(number: u32) -> Coin {
    let script_bytes = if number.is_multiple_of(5) { 70 } else { 25 };
    Coin {
        height: number % HEIGHTS,
        is_coinbase: false,
        amount_sats: u64::from(number),
        script_pubkey: vec![0x51; script_bytes].into(),
    }
}

fn coins(numbers: impl Iterator<Item = u32>) -> Coins {
    numbers
        .map(|number| (outpoint(number), coin(number)))
        .collect()
}

fn fill(set: &mut PreparedSet, coins: &Coins) {
    for (outpoint, coin) in coins {
        set.take_in(outpoint, coin.clone()).unwrap();
    }
}

fn coins_of(set: &PreparedSet) -> Coins {
    let coins = set.coins();
    coins
        .map(|(outpoint, coin)| (*outpoint, coin.clone()))
        .collect()
}

/// `outpoints`, under the salt of `set`.
fn keyed<'one>(set: &PreparedSet, outpoints: impl Iterator<Item = &'one OutPoint>) -> OutPointSet {
    let mut keyed = OutPointSet::default();
    for outpoint in outpoints {
        assert!(keyed.insert(set.key_of(outpoint)));
    }
    keyed
}

fn assert_scripts_are_counted(set: &PreparedSet) {
    let recounted: u64 = set
        .coins()
        .map(|(_, coin)| script_heap_bytes_of(coin))
        .sum();
    assert_eq!(set.script_heap_bytes(), recounted);
}

/// Of `count` coins in the memory, one in three came from the engine; of the others it gave, half are
/// spent. The clean ones go to those kept, and only the spent ones are left to delete.
#[test]
fn passing_the_clean_coins_go_to_those_kept_and_the_spent_ones_stay_to_be_deleted() {
    for count in [FEW_COINS, MANY_COINS] {
        let mut created = PreparedSet::new_in_shards();
        let mut kept = created.empty_with_same_salt_in_shards();
        fill(&mut created, &coins(0..count));
        fill(&mut kept, &coins(count..count + count / 2));
        let clean = coins((0..count).step_by(3));
        let spent = coins(2 * count..2 * count + count / 3);
        let mut from_engine = keyed(&created, clean.keys().chain(spent.keys()));

        part_clean_coins(&mut created, &mut from_engine, &HashSet::new(), &mut kept);

        let left: HashSet<OutPoint> = from_engine.iter().map(|key| *key.outpoint()).collect();
        assert_eq!(left, spent.keys().copied().collect(), "{count} coins");
        let not_clean = coins((0..count).filter(|number| number % 3 != 0));
        assert_eq!(coins_of(&created), not_clean, "{count} coins");
        let mut expected_kept = coins(count..count + count / 2);
        expected_kept.extend(clean);
        assert!(coins_of(&kept) == expected_kept, "{count} coins");
        assert_scripts_are_counted(&created);
        assert_scripts_are_counted(&kept);
    }
}

/// A coin of the engine that a creation replaced is written new and deleted old: it stays in both, and
/// is not kept as clean.
#[test]
fn breaking_a_replaced_coin_is_both_written_and_deleted() {
    for count in [FEW_COINS, MANY_COINS] {
        let mut created = PreparedSet::new_in_shards();
        let mut kept = created.empty_with_same_salt_in_shards();
        let all = coins(0..count);
        fill(&mut created, &all);
        let replaced: HashSet<OutPoint> = [7, 8, count - 1].map(outpoint).into();
        let mut from_engine = keyed(&created, replaced.iter());

        part_clean_coins(&mut created, &mut from_engine, &replaced, &mut kept);

        assert!(coins_of(&created) == all, "{count} coins");
        assert_eq!(from_engine.len(), replaced.len(), "{count} coins");
        assert_eq!(kept.coin_count(), 0, "{count} coins");
    }
}

/// Few coins stay in one table: in as many tables as for millions, they would take several times their
/// place, in the smallest cache.
#[test]
fn neutral_few_coins_stay_in_one_table() {
    let mut created = PreparedSet::new_in_shards();
    let mut kept = created.empty_with_same_salt_in_shards();
    fill(&mut created, &coins(0..FEW_COINS));
    let mut from_engine = keyed(&created, coins(0..FEW_COINS / 2).keys());

    part_clean_coins(&mut created, &mut from_engine, &HashSet::new(), &mut kept);
    keep_from_height(&mut kept, HEIGHTS / 2);
    keep_written_coins(created, &OutPointSet::default(), 0, &mut kept);

    assert!(!kept.is_split());
    let expected = coins(0..FEW_COINS).into_iter().filter(|(_, coin)| {
        let is_clean = coin.amount_sats < u64::from(FEW_COINS / 2);
        !is_clean || coin.height >= HEIGHTS / 2
    });
    assert_eq!(coins_of(&kept), expected.collect::<Coins>());
}

/// The coins of a write come back among those kept once it is done, but those the blocks since brought
/// back into the memory, and those created too long ago. Whichever side is large.
#[test]
fn inverse_the_coins_written_are_kept_again_but_those_brought_since() {
    for (written_count, kept_count) in [
        (FEW_COINS, FEW_COINS),
        (MANY_COINS, FEW_COINS),
        (FEW_COINS, MANY_COINS),
        (MANY_COINS, MANY_COINS),
    ] {
        for first_height in [0, HEIGHTS / 2] {
            let mut written = PreparedSet::new_in_shards();
            let mut kept = written.empty_with_same_salt_in_shards();
            fill(&mut written, &coins(0..written_count));
            let already_kept = coins(MANY_COINS..MANY_COINS + kept_count);
            fill(&mut kept, &already_kept);
            let brought = keyed(&written, coins((0..written_count).step_by(4)).keys());

            keep_written_coins(written, &brought, first_height, &mut kept);

            let mut expected = already_kept;
            expected
                .extend(coins((0..written_count).filter(|number| {
                    number % 4 != 0 && number % HEIGHTS >= first_height
                })));
            assert!(coins_of(&kept) == expected, "{written_count}, {kept_count}");
            assert_scripts_are_counted(&kept);
        }
    }
}

/// The coins counted by height are all of those of both sets, each once, with their scripts; and
/// keeping those of a height and after leaves as many as were counted there.
#[test]
fn derived_the_coins_counted_by_height_are_those_the_keeping_leaves() {
    for count in [FEW_COINS, MANY_COINS] {
        let mut memory = PreparedSet::new_in_shards();
        let mut kept = memory.empty_with_same_salt_in_shards();
        fill(&mut memory, &coins(0..count / 4));
        fill(&mut kept, &coins(count / 4..count));

        let held = coins_held_by_height(&memory, &kept);

        let coin_count: usize = held.values().map(|held| held.coin_count).sum();
        let script_bytes: u64 = held.values().map(|held| held.script_heap_bytes).sum();
        assert_eq!(coin_count, memory.coin_count() + kept.coin_count());
        let counted_bytes = memory.script_heap_bytes() + kept.script_heap_bytes();
        assert_eq!(script_bytes, counted_bytes);

        let nothing = PreparedSet::new_in_shards();
        let of_kept = coins_held_by_height(&nothing, &kept);
        let from_middle = of_kept.range(HEIGHTS / 2..);
        let expected: usize = from_middle.map(|(_, at_height)| at_height.coin_count).sum();
        keep_from_height(&mut kept, HEIGHTS / 2);
        assert_eq!(kept.coin_count(), expected);
        assert_scripts_are_counted(&kept);
    }
}
