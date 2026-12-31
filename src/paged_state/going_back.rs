//! The state taken back to an earlier block in one write, without the blocks after it: the coins created since go, which
//! their height tells, and the coins spent since come back, which the storage kept ([`crate::storage::spent_logs`]).

use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::sync::Arc;

use bitcoin2050_utxo_store::{Coin, OutPoint, RunCounts, RunSource, WalkedCoins};
use bitcoin2050_validation::chain::ChainTip;

use super::{PagedStateError, PagedUtxoState, engine_error, tag_of};

/// The change that takes the set back: what a run writes and deletes.
struct Return {
    /// In key order.
    coming_back: Vec<(OutPoint, Coin)>,
    going: Vec<OutPoint>,
}

impl RunSource for Return {
    fn for_each_coin<'source>(
        &'source self,
        visit: &mut dyn FnMut(&'source OutPoint, &'source Coin),
    ) {
        for (outpoint, coin) in &self.coming_back {
            visit(outpoint, coin);
        }
    }

    fn for_each_deletion<'source>(&'source self, visit: &mut dyn FnMut(&'source OutPoint)) {
        for outpoint in &self.going {
            visit(outpoint);
        }
    }

    fn counts(&self) -> RunCounts {
        RunCounts {
            coins: u64::try_from(self.coming_back.len()).unwrap_or(u64::MAX),
            deletions: u64::try_from(self.going.len()).unwrap_or(u64::MAX),
        }
    }
}

/// What a part of the set says of the return.
struct PartOfTheSet<'coins> {
    base_height: u32,
    coming_back: &'coins [(OutPoint, Coin)],
    /// The coins created after the base.
    going: Vec<OutPoint>,
    /// A coin of the base that is to come back and never left.
    never_left: Option<OutPoint>,
}

impl WalkedCoins for PartOfTheSet<'_> {
    fn add(&mut self, outpoint: &OutPoint, coin: &Coin) {
        if coin.height > self.base_height {
            self.going.push(*outpoint);
            return;
        }
        let found = self
            .coming_back
            .binary_search_by_key(outpoint, |(spent, _)| *spent);
        if found.is_ok() {
            self.never_left = Some(*outpoint);
        }
    }
}

impl PagedUtxoState {
    /// Takes the state back to the one after `base`, given the coins of that state spent since. Written once this
    /// returns; a cut before leaves the state as it was.
    ///
    /// # Errors
    ///
    /// [`PagedStateError::WriteUnderWay`] while the state has changes that are not written;
    /// [`PagedStateError::NotSpentSince`] when the coins given are not those of this state, which is unchanged; the
    /// engine's failure.
    pub fn go_back_to(
        &mut self,
        base: ChainTip,
        mut spent_since: Vec<(OutPoint, Coin)>,
    ) -> Result<(), PagedStateError> {
        if self.has_unwritten_changes() {
            return Err(PagedStateError::WriteUnderWay);
        }
        spent_since.sort_unstable_by_key(|(outpoint, _)| *outpoint);
        let going = self.coins_created_after(base.height, &spent_since)?;
        let change = Return {
            coming_back: spent_since,
            going,
        };
        self.read_ahead.clear();
        self.kept = self.memory.empty_with_same_salt_in_shards();
        self.engine
            .write_run_at(Arc::new(change), tag_of(base))
            .map_err(|error| engine_error(&error))
    }

    /// The coins of the set created after `base_height`, none of `coming_back` being there from before it.
    fn coins_created_after(
        &self,
        base_height: u32,
        coming_back: &[(OutPoint, Coin)],
    ) -> Result<Vec<OutPoint>, PagedStateError> {
        let thread_count = std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
        let new_part = || PartOfTheSet {
            base_height,
            coming_back,
            going: Vec::new(),
            never_left: None,
        };
        let mut going = Vec::new();
        let mut never_left = None;
        let to_the_end = self
            .coin_walk_snapshot()?
            .walk_in_parts(thread_count, &new_part, &mut |part: PartOfTheSet<'_>| {
                going.extend(part.going);
                never_left = part.never_left;
                match never_left {
                    Some(_) => ControlFlow::Break(()),
                    None => ControlFlow::Continue(()),
                }
            })
            .map_err(|error| engine_error(&error))?;
        match (never_left, to_the_end) {
            (Some(outpoint), _) => Err(PagedStateError::NotSpentSince { outpoint }),
            (None, _) => Ok(going),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use bitcoin2050_primitives::{BlockHash, Hash256};
    use bitcoin2050_utxo_store::{
        BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, TransactionChanges, UtxoStore,
    };
    use bitcoin2050_validation::chain::ChainTip;

    use crate::paged_state::{PagedStateError, PagedUtxoState};

    const BASE_HEIGHT: u32 = 2;

    fn tip(height: u32) -> ChainTip {
        ChainTip {
            height,
            block_hash: BlockHash::from_hash(Hash256::from_bytes(
                [u8::try_from(height).unwrap(); 32],
            )),
        }
    }

    fn outpoint(seed: u8) -> OutPoint {
        OutPoint {
            txid: [seed; 32],
            output_index: 0,
        }
    }

    fn coin(height: u32) -> Coin {
        Coin {
            height,
            is_coinbase: true,
            amount_sats: 1_000 + u64::from(height),
            script_pubkey: vec![0x51].into(),
        }
    }

    /// The block at `height`, which spends `spent` and creates the coin `created`, in place of the one there if it may.
    fn block(height: u32, spent: &[u8], created: u8, rule: CreationRule) -> BlockChanges {
        BlockChanges {
            transactions: vec![TransactionChanges {
                spent: spent.iter().map(|seed| outpoint(*seed)).collect(),
                created: vec![CoinCreation {
                    outpoint: outpoint(created),
                    coin: coin(height),
                    rule,
                }],
            }],
        }
    }

    /// A state whose blocks 1 and 2 made the coins 1 and 2; block 3 spent the coin 1 and made the coin 3, and block 4 made
    /// the coin 2 again.
    struct MovedOn {
        directory: PathBuf,
        state: PagedUtxoState,
    }

    impl MovedOn {
        fn new(name: &str) -> MovedOn {
            let directory = crate::test_folders::own_folder()
                .join(format!("node-going-back-{}-{name}", std::process::id()));
            std::fs::remove_dir_all(&directory).ok();
            let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
            for (height, spent, created, rule) in [
                (1, &[][..], 1, CreationRule::MustBeNew),
                (2, &[], 2, CreationRule::MustBeNew),
                (3, &[1], 3, CreationRule::MustBeNew),
                (4, &[], 2, CreationRule::MayReplaceExisting),
            ] {
                let changes = block(height, spent, created, rule);
                state.apply_block(&changes).unwrap();
                state.write_at(tip(height)).unwrap();
            }
            MovedOn { directory, state }
        }

        fn coins(&self) -> [Option<Coin>; 3] {
            [1, 2, 3].map(|seed| self.state.coin(&outpoint(seed)).unwrap())
        }
    }

    impl Drop for MovedOn {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.directory).ok();
        }
    }

    /// The coin spent comes back, the one replaced too, and the one created since goes.
    #[test]
    fn passing_the_state_is_the_one_of_the_base() {
        let mut moved_on = MovedOn::new("base");
        let spent_since = vec![(outpoint(2), coin(2)), (outpoint(1), coin(1))];

        moved_on
            .state
            .go_back_to(tip(BASE_HEIGHT), spent_since)
            .unwrap();

        assert_eq!(moved_on.coins(), [Some(coin(1)), Some(coin(2)), None]);
        assert_eq!(moved_on.state.coin_count(), 2);
        assert_eq!(moved_on.state.written_tip(), tip(BASE_HEIGHT));
    }

    /// Written once: a node that starts again finds the state of the base.
    #[test]
    fn derived_the_state_reopens_at_the_base() {
        let mut moved_on = MovedOn::new("reopened");
        let spent_since = vec![(outpoint(1), coin(1)), (outpoint(2), coin(2))];
        moved_on
            .state
            .go_back_to(tip(BASE_HEIGHT), spent_since)
            .unwrap();
        // The engine lets go of its directory with the state.
        let elsewhere = MovedOn::new("elsewhere");
        let other_directory = elsewhere.directory.join("empty");
        let other = PagedUtxoState::create_empty(&other_directory, tip(0)).unwrap();
        drop(std::mem::replace(&mut moved_on.state, other));

        let reopened = PagedUtxoState::open(&moved_on.directory).unwrap().unwrap();
        assert_eq!(reopened.written_tip(), tip(BASE_HEIGHT));
        assert_eq!(reopened.coin(&outpoint(1)).unwrap(), Some(coin(1)));
        assert_eq!(reopened.coin_count(), 2);
    }

    /// A coin kept as spent that the state still holds: the coins are those of another state, and nothing changes.
    #[test]
    fn breaking_coins_that_were_not_spent_are_refused() {
        let mut moved_on = MovedOn::new("not-spent");
        let before = moved_on.coins();
        let refusal = moved_on
            .state
            .go_back_to(tip(3), vec![(outpoint(3), coin(3))])
            .unwrap_err();
        assert_eq!(
            refusal,
            PagedStateError::NotSpentSince {
                outpoint: outpoint(3)
            }
        );
        assert_eq!(moved_on.coins(), before);
        assert_eq!(moved_on.state.written_tip(), tip(4));
    }

    /// Blocks connected and not written are not the state's yet: it does not go back over them.
    #[test]
    fn breaking_a_state_with_unwritten_blocks_does_not_go_back() {
        let mut moved_on = MovedOn::new("unwritten");
        let changes = block(5, &[3], 5, CreationRule::MustBeNew);
        moved_on.state.apply_block(&changes).unwrap();
        let refusal = moved_on.state.go_back_to(tip(BASE_HEIGHT), Vec::new());
        assert_eq!(refusal, Err(PagedStateError::WriteUnderWay));
    }

    /// The same blocks again give the same coins.
    #[test]
    fn inverse_the_blocks_after_the_base_connect_again() {
        let mut moved_on = MovedOn::new("again");
        let before = moved_on.coins();
        let spent_since = vec![(outpoint(1), coin(1)), (outpoint(2), coin(2))];
        moved_on
            .state
            .go_back_to(tip(BASE_HEIGHT), spent_since)
            .unwrap();
        for changes in [
            block(3, &[1], 3, CreationRule::MustBeNew),
            block(4, &[], 2, CreationRule::MayReplaceExisting),
        ] {
            moved_on.state.apply_block(&changes).unwrap();
        }
        moved_on.state.write_at(tip(4)).unwrap();
        assert_eq!(moved_on.coins(), before);
    }

    #[test]
    fn neutral_a_state_at_its_base_goes_nowhere() {
        let mut moved_on = MovedOn::new("same");
        let before = moved_on.coins();
        moved_on.state.go_back_to(tip(4), Vec::new()).unwrap();
        assert_eq!(moved_on.coins(), before);
        assert_eq!(moved_on.state.written_tip(), tip(4));
    }
}
