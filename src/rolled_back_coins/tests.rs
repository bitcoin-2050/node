//! Blocks applied to a store, then undone beside it: the coins are those from before.

#![allow(
    clippy::unwrap_used,
    reason = "tests: a failure is the test failure, with its location"
)]

use std::path::PathBuf;
use std::{fs, io};

use bitcoin2050_utxo_store::{
    BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, ReferenceStore, SpentCoins,
    TransactionChanges, UtxoStore,
};

use super::{HeldThen, Place, RolledBackCoins};

const IN_MEMORY: usize = 1_000;

type Coins = Vec<(OutPoint, Coin)>;

fn outpoint(transaction: u8, output_index: u32) -> OutPoint {
    OutPoint {
        txid: [transaction; 32],
        output_index,
    }
}

fn coin(amount_sats: u64) -> Coin {
    Coin {
        height: 7,
        is_coinbase: amount_sats.is_multiple_of(2),
        amount_sats,
        script_pubkey: vec![0x51; usize::try_from(amount_sats % 90).unwrap()].into(),
    }
}

/// A transaction that spends `spent` and creates `created`.
fn transaction(spent: &[OutPoint], created: &[(OutPoint, u64)]) -> TransactionChanges {
    let creations = created.iter().map(|(outpoint, amount_sats)| CoinCreation {
        outpoint: *outpoint,
        coin: coin(*amount_sats),
        rule: CreationRule::MustBeNew,
    });
    TransactionChanges {
        spent: spent.to_vec(),
        created: creations.collect(),
    }
}

/// Every place that a coin of these tests may have.
fn every_place() -> impl Iterator<Item = OutPoint> {
    (0..=9).flat_map(|transaction| [0, 1, 200].map(|index| outpoint(transaction, index)))
}

fn coins_of(set: &ReferenceStore) -> Coins {
    let mut coins = Vec::new();
    for place in every_place() {
        if let Some(coin) = set.coin(&place).unwrap() {
            coins.push((place, coin));
        }
    }
    coins.sort_by_key(|(outpoint, _)| Place(*outpoint));
    coins
}

/// The coins of `today` with `changes` beside them, as the walk of a store gives them.
fn coins_then(today: &ReferenceStore, changes: &RolledBackCoins) -> Coins {
    let mut then = Vec::new();
    let mut sorted = changes.sorted().unwrap();
    for (outpoint, coin) in coins_of(today) {
        let mut before = Vec::new();
        let held = sorted
            .up_to(&outpoint, &mut |earlier_place, earlier_coin| {
                before.push((*earlier_place, earlier_coin.clone()));
                Ok(())
            })
            .unwrap();
        then.extend(before);
        match held {
            HeldThen::AsToday => then.push((outpoint, coin)),
            HeldThen::Nothing => {}
            HeldThen::Coin(earlier) => then.push((outpoint, earlier)),
        }
    }
    sorted
        .rest(&mut |outpoint, coin| {
            then.push((*outpoint, coin.clone()));
            Ok(())
        })
        .unwrap();
    then
}

fn scratch(name: &str) -> PathBuf {
    let folder = format!("rolled-back-{}-{name}", std::process::id());
    let directory = crate::test_folders::own_folder().join(folder);
    fs::remove_dir_all(&directory).ok();
    fs::create_dir_all(&directory).unwrap();
    directory
}

/// Three blocks: coins spent, one made and spent in the same block, one made in a block and spent in
/// the next.
fn blocks() -> [BlockChanges; 3] {
    let first = [
        transaction(&[], &[(outpoint(1, 0), 50), (outpoint(1, 200), 51)]),
        transaction(&[], &[(outpoint(9, 0), 52)]),
    ];
    let second = [
        transaction(&[], &[(outpoint(2, 0), 60)]),
        transaction(
            &[outpoint(1, 0)],
            &[(outpoint(3, 0), 40), (outpoint(3, 1), 9)],
        ),
        transaction(&[outpoint(3, 0), outpoint(9, 0)], &[(outpoint(4, 0), 91)]),
    ];
    let third = [
        transaction(&[], &[(outpoint(5, 0), 70)]),
        transaction(&[outpoint(4, 0), outpoint(2, 0)], &[(outpoint(0, 0), 150)]),
    ];
    [first.to_vec(), second.to_vec(), third.to_vec()]
        .map(|transactions| BlockChanges { transactions })
}

/// The set after each block, the first before any, and what each block spent.
fn history(blocks: &[BlockChanges]) -> (ReferenceStore, Vec<Coins>, Vec<SpentCoins>) {
    let mut set = ReferenceStore::new();
    let mut after = vec![coins_of(&set)];
    let mut spent = Vec::new();
    for block in blocks {
        spent.push(set.apply_block(block).unwrap());
        after.push(coins_of(&set));
    }
    (set, after, spent)
}

#[test]
fn passing_the_coins_are_those_after_each_earlier_block() {
    let blocks = blocks();
    let (today, after, spent) = history(&blocks);
    let directory = scratch("memory");
    let mut changes = RolledBackCoins::new(directory.join("run"), IN_MEMORY);

    assert_eq!(coins_then(&today, &changes), after[3]);
    for height in (0..blocks.len()).rev() {
        changes.undo_block(&blocks[height], &spent[height]).unwrap();
        assert_eq!(
            coins_then(&today, &changes),
            after[height],
            "after {height}"
        );
    }
}

/// One change in memory at most, the others in files: the coins are the same, and the files go.
#[test]
fn derived_what_does_not_fit_in_memory_goes_through_files() {
    let blocks = blocks();
    let (today, after, spent) = history(&blocks);
    let directory = scratch("files");
    let mut changes = RolledBackCoins::new(directory.join("run"), 1);

    for height in (0..blocks.len()).rev() {
        changes.undo_block(&blocks[height], &spent[height]).unwrap();
        assert_eq!(
            coins_then(&today, &changes),
            after[height],
            "after {height}"
        );
    }

    assert_eq!(fs::read_dir(&directory).unwrap().count(), 3);
    drop(changes);
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
}

/// Twice, on the main network, a block made the coins of an earlier one again, before they were spent: undone, it gives back
/// the earlier ones, with their height.
#[test]
fn inverse_the_coins_that_a_block_replaced_come_back() {
    let made_again = outpoint(1, 0);
    let first = BlockChanges {
        transactions: vec![transaction(&[], &[(made_again, 50), (outpoint(2, 0), 60)])],
    };
    let mut second = BlockChanges {
        transactions: vec![transaction(&[], &[(made_again, 70)])],
    };
    second.transactions[0].created[0].rule = CreationRule::MayReplaceExisting;
    let blocks = [first, second];
    let (today, after, spent) = history(&blocks);
    assert_ne!(after[1], after[2]);
    let directory = scratch("replaced");
    let mut changes = RolledBackCoins::new(directory.join("run"), IN_MEMORY);

    changes.undo_block(&blocks[1], &spent[1]).unwrap();

    assert_eq!(coins_then(&today, &changes), after[1]);
}

/// A file cut short is an error, never a set of fewer coins.
#[test]
fn breaking_a_file_cut_short_is_an_error() {
    let blocks = blocks();
    let (_, _, spent) = history(&blocks);
    let directory = scratch("cut");
    let mut changes = RolledBackCoins::new(directory.join("run"), 1);
    changes.undo_block(&blocks[2], &spent[2]).unwrap();
    let file = directory.join("run.0");
    let whole = fs::read(&file).unwrap();
    fs::write(&file, &whole[..whole.len() - 1]).unwrap();

    let mut sorted = changes.sorted().unwrap();

    let error = sorted.rest(&mut |_, _| Ok(())).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn neutral_no_block_undone_changes_nothing() {
    let (today, after, _) = history(&blocks());
    let changes = RolledBackCoins::new(scratch("nothing").join("run"), IN_MEMORY);

    assert_eq!(coins_then(&today, &changes), after[3]);
}
