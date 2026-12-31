//! The state of a fast sync, fed block after block: it gives the coins of the chain, and nothing at all when a hint, a
//! spent coin, a block or its order is not the right one.

mod support;

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;

use bitcoin2050::chain::ChainName;
use bitcoin2050::coins_cache::WriteCause;
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::state::UtxoState;
use bitcoin2050::swiftsync::hints::LoadedHints;
use bitcoin2050::swiftsync::peer_source::{SourceError, SpentCoinsSource};
use bitcoin2050::swiftsync::spent_coins::SpentCoinsFault;
use bitcoin2050::swiftsync::state::{SwiftSyncFault, SwiftSyncSetup, SwiftSyncState};
use bitcoin2050::sync::Persistence;
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_swiftsync::{Cutoff, Salt, SpentCoinsMessage};
use bitcoin2050_utxo_store::{BlockChanges, SpentCoins, UtxoStore};
use bitcoin2050_validation::OrderedSet;
use bitcoin2050_validation::check::{BlockPlace, CheckedBlock, check_block_at};
use bitcoin2050_validation::verify::ConnectedBlock;
use support::{
    RegtestChain, TestDirectory, bip456_hints_at, coins_on_disk, expected_coins,
    spent_coins_of_block,
};

/// What the source of the spent coins does of its answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answers {
    Honest,
    /// The first coin spent by the block at this height is worth one satoshi more.
    AmountRaisedAt(u32),
    /// The first coin spent by the block at this height is left out.
    CoinDroppedAt(u32),
    /// No server is left from this height on.
    NoneFrom(u32),
}

/// Spent coins read from the chain itself.
struct ChainSource {
    blocks: Vec<Vec<u8>>,
    answers: Answers,
}

impl SpentCoinsSource for ChainSource {
    fn spent_coins(
        &mut self,
        height: u32,
        block_hash: &BlockHash,
        cutoff: Cutoff,
    ) -> Result<SpentCoinsMessage, SourceError> {
        if let Answers::NoneFrom(first) = self.answers
            && height >= first
        {
            let server = SocketAddr::from(([127, 0, 0, 1], 1));
            let dropped = vec![(server, "it left".to_owned())];
            return Err(SourceError::NoServerLeft { dropped });
        }
        let undo = spent_coins_of_block(&self.blocks, usize::try_from(height).unwrap());
        let mut answer = SpentCoinsMessage::of_block_undo(*block_hash, &undo, cutoff);
        if self.answers == Answers::AmountRaisedAt(height) {
            answer.coins.first_mut().unwrap().coin.amount_sats += 1;
        }
        if self.answers == Answers::CoinDroppedAt(height) {
            answer.coins.remove(0);
        }
        Ok(answer)
    }

    fn drop_server_for(&mut self, _fault: &SpentCoinsFault) {}

    fn take_chain_hashes(&mut self, _hashes: Arc<Vec<BlockHash>>) {}
}

fn persistence_in(directory: &TestDirectory) -> Persistence {
    Persistence {
        blocks_root: None,
        state_file: directory.path.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(1_000).unwrap(),
        checkpoint_heavy_bytes: 0,
    }
}

/// A chain that spends, and the state of a fast sync of it, up to its tip.
struct Scene {
    chain: RegtestChain,
    state: SwiftSyncState,
    directory: TestDirectory,
}

impl Scene {
    fn new(name: &str, answers: Answers) -> Scene {
        Scene::hinted_by(name, answers, |chain| {
            bip456_hints_at(chain, chain.tip_height())
        })
    }

    fn hinted_by(
        name: &str,
        answers: Answers,
        hints_of: impl Fn(&RegtestChain) -> Vec<u8>,
    ) -> Scene {
        let chain = RegtestChain::with_spends();
        let directory = TestDirectory::new(name);
        let hints_file: PathBuf = directory.path.join("hints");
        std::fs::write(&hints_file, hints_of(&chain)).unwrap();
        let persistence = persistence_in(&directory);
        let final_set =
            PagedUtxoState::empty_after_genesis(Some(&persistence), ChainName::Regtest, 1_000)
                .unwrap();
        let setup = SwiftSyncSetup {
            chain: ChainName::Regtest,
            base: chain.tip(),
            hints: LoadedHints::load(&hints_file, chain.tip_height()).unwrap(),
            own_records_window: 0,
            source: Box::new(ChainSource {
                blocks: chain.block_bytes(),
                answers,
            }),
            salt: Salt::from_bytes([7; 64]),
        };
        Scene {
            chain,
            state: SwiftSyncState::new(final_set, setup),
            directory,
        }
    }

    fn checked(&self, height: u32) -> CheckedBlock {
        let place = BlockPlace::new(ChainName::Regtest.rule_chain(), height);
        let position = usize::try_from(height).unwrap();
        check_block_at(place, &self.chain.block_bytes()[position], None).unwrap()
    }

    /// Every block up to `last_height`, or to the first one refused, whose height is given.
    fn connect_up_to(&mut self, last_height: u32) -> Option<u32> {
        for height in 1..=last_height {
            let mut block = self.checked(height);
            if self.state.connect_checked(&mut block).is_err() {
                return Some(height);
            }
        }
        None
    }

    /// The first height whose block spends a coin.
    fn first_spending_height(&self) -> u32 {
        let spends = |height: &u32| self.checked(*height).changes().transactions.len() > 1;
        (1..=self.chain.tip_height()).find(spends).unwrap()
    }
}

#[test]
fn passing_every_block_gives_the_coins_of_the_chain() {
    let mut scene = Scene::new("fast-state", Answers::Honest);

    let refused_at = scene.connect_up_to(scene.chain.tip_height());
    let count_before_the_end = scene.state.coin_count();
    let mut set = scene.state.conclude().unwrap();
    let persistence = persistence_in(&scene.directory);
    let tip = scene.chain.tip();
    set.write_checkpoint(
        &persistence,
        ChainName::Regtest,
        tip,
        WriteCause::Checkpoint,
    )
    .unwrap();

    assert_eq!(refused_at, None);
    let expected = expected_coins(&scene.chain.blocks);
    assert_eq!(count_before_the_end, expected.len());
    assert_eq!(coins_on_disk(&set), expected);
}

/// A server that lies on an amount is seen once every block is in: what was made and what was spent
/// no longer agree.
#[test]
fn breaking_a_wrong_amount_leaves_no_state() {
    let honest = Scene::new("fast-state-amount-height", Answers::Honest);
    let height = honest.first_spending_height();
    let mut scene = Scene::new("fast-state-amount", Answers::AmountRaisedAt(height));

    let refused_at = scene.connect_up_to(scene.chain.tip_height());

    assert_eq!(refused_at, None);
    assert_eq!(
        scene.state.conclude().err(),
        Some(SwiftSyncFault::AggregatesDiffer)
    );
}

/// Hints that keep a coin the chain spends, or drop one it keeps, are seen in the same way.
#[test]
fn breaking_wrong_hints_leave_no_state() {
    let mut scene = Scene::hinted_by("fast-state-hints", Answers::Honest, |chain| {
        // The hints of a chain whose last blocks spent nothing yet.
        let shorter = chain.first_blocks(chain.block_bytes().len() - 1);
        let mut other = shorter.clone();
        other.mine_empty_blocks(1);
        bip456_hints_at(&other, other.tip_height())
    });

    scene.connect_up_to(scene.chain.tip_height());

    let fault = scene.state.conclude().err();
    assert_eq!(fault, Some(SwiftSyncFault::AggregatesDiffer));
}

#[test]
fn breaking_each_fault_of_a_block_stops_the_state_where_it_is() {
    let honest = Scene::new("fast-state-height", Answers::Honest);
    let height = honest.first_spending_height();
    let mut dropped = Scene::new("fast-state-dropped", Answers::CoinDroppedAt(height));
    let mut left = Scene::new("fast-state-left", Answers::NoneFrom(5));
    let mut skipped = Scene::new("fast-state-skipped", Answers::Honest);

    let tip_height = honest.chain.tip_height();
    assert_eq!(dropped.connect_up_to(tip_height), Some(height));
    assert_eq!(left.connect_up_to(tip_height), Some(5));
    let mut second = skipped.checked(2);
    skipped.state.connect_checked(&mut second).unwrap_err();

    let fault_of = |scene: &Scene| scene.state.fault().unwrap().to_string();
    assert!(fault_of(&dropped).starts_with(&format!("block {height}: ")));
    assert!(fault_of(&left).contains("it left"), "{}", fault_of(&left));
    assert_eq!(
        skipped.state.conclude().err(),
        Some(SwiftSyncFault::OutOfOrder {
            expected_height: 1,
            given_height: 2,
        })
    );
}

/// Only the first fault is kept, and no block is taken after it.
#[test]
fn neutral_nothing_after_the_first_fault_changes_it() {
    let mut scene = Scene::new("fast-state-first", Answers::Honest);
    let mut second = scene.checked(2);
    scene.state.connect_checked(&mut second).unwrap_err();
    let first_fault = scene.state.fault().cloned();

    let refused_at = scene.connect_up_to(1);
    let changes = BlockChanges {
        transactions: Vec::new(),
    };
    scene.state.apply_block(&changes).unwrap_err();

    assert_eq!(refused_at, Some(1));
    assert_eq!(scene.state.fault().cloned(), first_fault);
}

/// The validation refuses a block it had connected, or applies one by itself: the state is lost,
/// and the validation in order takes over.
#[test]
fn inverse_a_block_taken_back_leaves_no_state() {
    let mut taken_back = Scene::new("fast-state-back", Answers::Honest);
    assert_eq!(taken_back.connect_up_to(2), None);
    let empty = SpentCoins::default();
    let connected = ConnectedBlock::new(taken_back.checked(2), empty).unwrap();
    taken_back.state.disconnect_connected(&connected).unwrap();
    let mut used = Scene::new("fast-state-used", Answers::Honest);
    let changes = BlockChanges {
        transactions: Vec::new(),
    };
    let spent = SpentCoins::default();
    used.state.undo_block(&changes, &spent).unwrap_err();

    assert_eq!(
        taken_back.state.conclude().err(),
        Some(SwiftSyncFault::BlockTakenBack {
            connected_block_count: 2,
        })
    );
    assert_eq!(
        used.state.conclude().err(),
        Some(SwiftSyncFault::UsedOutsideTheValidation)
    );
}

/// A chain cut before its base gives nothing, and what is printed of a state never holds its
/// secret.
#[test]
fn derived_a_chain_cut_short_gives_nothing() {
    let mut scene = Scene::new("fast-state-short", Answers::Honest);
    let base_height = scene.chain.tip_height();

    scene.connect_up_to(3);
    let printed = format!("{:?}", scene.state);
    let fault = scene.state.conclude().err().unwrap();

    assert!(printed.starts_with("SwiftSyncState { base: "));
    assert!(
        printed.ends_with("next_height: 4, fault: None, .. }"),
        "{printed}"
    );
    assert_eq!(
        fault.to_string(),
        format!("the state stops at 3, before the base block {base_height}")
    );
}
