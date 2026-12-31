//! What coin selection works on and gives back.

use bitcoin2050_primitives::constants::WITNESS_SCALE_FACTOR;
use std::collections::BTreeMap;

use bitcoin2050_primitives::OutPoint;

use crate::mempool::fee_rate::FeeRate;
use crate::random::NodeRandom;
use crate::wallet::model::coins::WalletCoin;

/// The smallest change the node aims for.
pub const CHANGE_LOWER_SATS: i64 = 50_000;
/// The largest change the node aims for.
pub const CHANGE_UPPER_SATS: i64 = 1_000_000;
/// Weight units per virtual byte (`WITNESS_SCALE_FACTOR`, BIP141), signed as the wallet's sizes:
/// the `primitives` crate's one definition.
pub const WEIGHT_UNITS_PER_VIRTUAL_BYTE: i64 = WITNESS_SCALE_FACTOR.cast_signed();
/// The depth an empty group starts from.
const EMPTY_GROUP_DEPTH: i32 = 999;

/// A coin the selection may spend, with its fees at the transaction's rate and at the long-term
/// rate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateCoin {
    /// The wallet's coin.
    pub coin: WalletCoin,
    /// Its input's virtual size once signed, -1 when unknown.
    pub input_vbytes: i64,
    /// The fee its input costs at the transaction's rate, that of its parents included.
    pub fee_sats: i64,
    /// What is missing to the fees of its unconfirmed parents, when it is spent alone.
    pub parent_fee_sats: i64,
    /// The fee its input would cost at the long-term rate.
    pub long_term_fee_sats: i64,
    /// Its amount less its input's fee.
    pub effective_value_sats: i64,
}

impl CandidateCoin {
    /// `coin` priced at `effective_rate` and `long_term_rate`; an input of unknown size costs
    /// nothing.
    #[must_use]
    pub fn new(
        coin: WalletCoin,
        input_vbytes: i64,
        effective_rate: FeeRate,
        long_term_rate: FeeRate,
    ) -> CandidateCoin {
        let fee_at = |rate: FeeRate| {
            if input_vbytes < 0 {
                0
            } else {
                rate.fee_for(input_vbytes)
            }
        };
        let fee_sats = fee_at(effective_rate);
        let long_term_fee_sats = fee_at(long_term_rate);
        let effective_value_sats = coin.output.value.0.saturating_sub(fee_sats);
        CandidateCoin {
            coin,
            input_vbytes,
            fee_sats,
            parent_fee_sats: 0,
            long_term_fee_sats,
            effective_value_sats,
        }
    }

    /// The coin's amount.
    #[must_use]
    pub fn amount_sats(&self) -> i64 {
        self.coin.output.value.0
    }

    /// Its input's weight, 0 when unknown.
    #[must_use]
    pub fn weight(&self) -> i64 {
        self.input_vbytes
            .max(0)
            .saturating_mul(WEIGHT_UNITS_PER_VIRTUAL_BYTE)
    }
}

/// Whether the recipients pay the fee out of their amounts: the selection then counts coins at
/// their full amount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FeePayer {
    /// The sender pays: coins count at their effective value.
    #[default]
    Sender,
    /// The recipients pay: coins count at their amount.
    Recipients,
}

/// Coins spent together (`OutputGroup`): by default one coin, or every coin of one address when
/// partial spends are avoided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputGroup {
    pub coins: Vec<CandidateCoin>,
    /// Whether every coin comes from the wallet's own transactions.
    pub is_from_me: bool,
    /// The sum of the amounts.
    pub value_sats: i64,
    /// The fewest confirmations among the coins.
    pub depth: i32,
    /// The mempool ancestors of the coins' transactions, added up.
    pub ancestors: usize,
    /// The largest mempool cluster among the coins' transactions.
    pub max_cluster_count: usize,
    /// The sum of the effective values.
    pub effective_value_sats: i64,
    /// The sum of the inputs' fees.
    pub fee_sats: i64,
    /// The sum of the inputs' long-term fees.
    pub long_term_fee_sats: i64,
    /// Who pays the fee.
    pub fee_payer: FeePayer,
    /// The inputs' weight.
    pub weight: i64,
}

impl OutputGroup {
    /// An empty group.
    #[must_use]
    pub fn new(fee_payer: FeePayer) -> OutputGroup {
        OutputGroup {
            coins: Vec::new(),
            is_from_me: true,
            value_sats: 0,
            depth: EMPTY_GROUP_DEPTH,
            ancestors: 0,
            max_cluster_count: 0,
            effective_value_sats: 0,
            fee_sats: 0,
            long_term_fee_sats: 0,
            fee_payer,
            weight: 0,
        }
    }

    /// A group of one coin.
    #[must_use]
    pub fn single(
        coin: CandidateCoin,
        fee_payer: FeePayer,
        mempool: MempoolFootprint,
    ) -> OutputGroup {
        let mut group = OutputGroup::new(fee_payer);
        group.insert(coin, mempool);
        group
    }

    /// Adds `coin` (`OutputGroup::Insert`).
    pub fn insert(&mut self, coin: CandidateCoin, mempool: MempoolFootprint) {
        self.fee_sats = self.fee_sats.saturating_add(coin.fee_sats);
        self.long_term_fee_sats = self
            .long_term_fee_sats
            .saturating_add(coin.long_term_fee_sats);
        self.effective_value_sats = self
            .effective_value_sats
            .saturating_add(coin.effective_value_sats);
        self.is_from_me &= coin.coin.is_from_me;
        self.value_sats = self.value_sats.saturating_add(coin.amount_sats());
        self.depth = self.depth.min(coin.coin.depth);
        self.ancestors = self.ancestors.saturating_add(mempool.ancestors);
        self.max_cluster_count = self.max_cluster_count.max(mempool.cluster_count);
        self.weight = self.weight.saturating_add(coin.weight());
        self.coins.push(coin);
    }

    /// Whether the group passes `filter`.
    #[must_use]
    pub fn is_eligible(&self, filter: &EligibilityFilter) -> bool {
        let confirmations_needed = if self.is_from_me {
            filter.confirmations_from_me
        } else {
            filter.confirmations_from_others
        };
        self.depth >= confirmations_needed
            && self.ancestors <= filter.max_ancestors
            && self.max_cluster_count <= filter.max_cluster_count
    }

    /// What the group brings to the selection: its effective value, or its amount when the
    /// recipients pay the fee.
    #[must_use]
    pub fn selection_amount_sats(&self) -> i64 {
        match self.fee_payer {
            FeePayer::Sender => self.effective_value_sats,
            FeePayer::Recipients => self.value_sats,
        }
    }

    /// The group's waste at the long-term rate: its fees less their long-term cost.
    #[must_use]
    pub fn fee_waste_sats(&self) -> i64 {
        self.fee_sats.saturating_sub(self.long_term_fee_sats)
    }
}

/// What the mempool says of a coin's unconfirmed transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MempoolFootprint {
    /// Its ancestors, itself included; 0 when confirmed.
    pub ancestors: usize,
    /// Its cluster's transaction count; 0 when confirmed.
    pub cluster_count: usize,
}

/// Which groups a selection round may spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EligibilityFilter {
    /// Fewest confirmations of a group from the wallet itself.
    pub confirmations_from_me: i32,
    /// Fewest confirmations of a group from others.
    pub confirmations_from_others: i32,
    /// Most mempool ancestors.
    pub max_ancestors: usize,
    /// Largest mempool cluster.
    pub max_cluster_count: usize,
    /// Whether groups of one address that leave coins behind may be spent.
    pub partial_groups: PartialGroups,
}

/// Whether partial address groups are eligible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PartialGroups {
    /// Only full groups.
    Excluded,
    /// Partial groups too.
    Included,
}

/// Which algorithm found a selection (`SelectionAlgorithm`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionAlgorithm {
    /// Branch and bound, a changeless selection (`BNB`).
    BranchAndBound,
    /// The knapsack solver (`KNAPSACK`).
    Knapsack,
    /// Single random draw (`SRD`).
    SingleRandomDraw,
    /// Coin grinder, the lightest selection with change (`CG`).
    CoinGrinder,
    /// The coins the caller chose (`MANUAL`).
    Manual,
}

impl SelectionAlgorithm {
    /// The name of the algorithm.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            SelectionAlgorithm::BranchAndBound => "bnb",
            SelectionAlgorithm::Knapsack => "knapsack",
            SelectionAlgorithm::SingleRandomDraw => "srd",
            SelectionAlgorithm::CoinGrinder => "cg",
            SelectionAlgorithm::Manual => "manual",
        }
    }
}

/// Why an algorithm found nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionFailure {
    /// No selection reaches the target.
    NoSolution,
    /// Every selection that reaches it is too heavy.
    MaxWeightExceeded,
}

/// The text when every selection is too heavy.
pub const MAX_WEIGHT_EXCEEDED: &str = "The inputs size exceeds the maximum weight. Please try sending a smaller amount or manually consolidating your wallet's UTXOs";

/// Why two selections could not be merged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedCoins;

/// The coins chosen to fund a transaction (`SelectionResult`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionResult {
    /// The coins, by outpoint.
    inputs: BTreeMap<OutPoint, CandidateCoin>,
    target_sats: i64,
    algorithm: SelectionAlgorithm,
    uses_effective_value: bool,
    /// What its coins count twice of the fees of the parents that they share.
    shared_parent_fee_sats: i64,
    waste_sats: Option<i64>,
    is_algorithm_completed: bool,
    selections_evaluated: usize,
    weight: i64,
}

impl SelectionResult {
    /// An empty selection aiming at `target_sats`.
    #[must_use]
    pub fn new(target_sats: i64, algorithm: SelectionAlgorithm) -> SelectionResult {
        SelectionResult {
            inputs: BTreeMap::new(),
            target_sats,
            algorithm,
            uses_effective_value: false,
            shared_parent_fee_sats: 0,
            waste_sats: None,
            is_algorithm_completed: true,
            selections_evaluated: 0,
            weight: 0,
        }
    }

    /// Adds every coin of `group`.
    pub fn add_group(&mut self, group: &OutputGroup) {
        for coin in &group.coins {
            self.inputs.insert(coin.coin.outpoint, coin.clone());
        }
        self.uses_effective_value = group.fee_payer == FeePayer::Sender;
        self.weight = self.weight.saturating_add(group.weight);
    }

    /// Adds coins chosen by the caller.
    pub fn add_coins(&mut self, coins: &[CandidateCoin], fee_payer: FeePayer) {
        for coin in coins {
            self.inputs.insert(coin.coin.outpoint, coin.clone());
            self.weight = self.weight.saturating_add(coin.weight());
        }
        self.uses_effective_value = fee_payer == FeePayer::Sender;
    }

    /// Adds `other`'s coins and target (`Merge`).
    ///
    /// # Errors
    ///
    /// [`SharedCoins`] when both hold one coin.
    pub fn merge(&mut self, other: &SelectionResult) -> Result<(), SharedCoins> {
        if other
            .inputs
            .keys()
            .any(|outpoint| self.inputs.contains_key(outpoint))
        {
            return Err(SharedCoins);
        }
        for (outpoint, coin) in &other.inputs {
            self.inputs.insert(*outpoint, coin.clone());
        }
        self.target_sats = self.target_sats.saturating_add(other.target_sats);
        self.uses_effective_value |= other.uses_effective_value;
        if self.algorithm == SelectionAlgorithm::Manual {
            self.algorithm = other.algorithm;
        }
        self.weight = self.weight.saturating_add(other.weight);
        Ok(())
    }

    /// Empties the selection (`Clear`).
    pub fn clear(&mut self) {
        self.inputs.clear();
        self.shared_parent_fee_sats = 0;
        self.waste_sats = None;
        self.weight = 0;
    }

    /// The sum of the coins' amounts.
    #[must_use]
    pub fn selected_value_sats(&self) -> i64 {
        self.inputs
            .values()
            .fold(0_i64, |sum, coin| sum.saturating_add(coin.amount_sats()))
    }

    /// The sum of the coins' effective values, a parent that several share paid for once.
    #[must_use]
    pub fn selected_effective_value_sats(&self) -> i64 {
        let sum_sats = self.inputs.values().fold(0_i64, |sum, coin| {
            sum.saturating_add(coin.effective_value_sats)
        });
        sum_sats.saturating_add(self.shared_parent_fee_sats)
    }

    /// Counts once the parents that several of the coins share: `missing_fee_of_all` says what the coins
    /// owe for their parents when they are spent together.
    pub fn share_parent_fees(&mut self, missing_fee_of_all: &dyn Fn(&[OutPoint]) -> i64) {
        let mut with_parents = Vec::new();
        let mut counted_sats: i64 = 0;
        for (outpoint, coin) in &self.inputs {
            if coin.parent_fee_sats > 0 {
                with_parents.push(*outpoint);
                counted_sats = counted_sats.saturating_add(coin.parent_fee_sats);
            }
        }
        if with_parents.len() < 2 {
            return;
        }
        let owed_sats = missing_fee_of_all(&with_parents);
        // The mempool may have changed since each coin was counted: they never owe more together.
        self.shared_parent_fee_sats = counted_sats.saturating_sub(owed_sats).max(0);
    }

    /// The change this selection leaves: below `min_viable_change_sats`, none.
    #[must_use]
    pub fn change_sats(&self, min_viable_change_sats: i64, change_fee_sats: i64) -> i64 {
        let change_sats = if self.uses_effective_value {
            self.selected_effective_value_sats()
                .saturating_sub(self.target_sats)
                .saturating_sub(change_fee_sats)
        } else {
            self.selected_value_sats().saturating_sub(self.target_sats)
        };
        if change_sats < min_viable_change_sats {
            return 0;
        }
        change_sats
    }

    /// The selection's waste: its inputs' fees less their long-term cost, plus the cost of the
    /// change when there is one, or the excess when there is none.
    pub fn recalculate_waste(
        &mut self,
        min_viable_change_sats: i64,
        change_cost_sats: i64,
        change_fee_sats: i64,
    ) {
        let mut waste_sats: i64 = 0;
        for coin in self.inputs.values() {
            waste_sats = waste_sats
                .saturating_add(coin.fee_sats)
                .saturating_sub(coin.long_term_fee_sats);
        }
        waste_sats = waste_sats.saturating_sub(self.shared_parent_fee_sats);
        if self.change_sats(min_viable_change_sats, change_fee_sats) > 0 {
            waste_sats = waste_sats.saturating_add(change_cost_sats);
        } else {
            let selected_sats = if self.uses_effective_value {
                self.selected_effective_value_sats()
            } else {
                self.selected_value_sats()
            };
            let excess_sats = selected_sats.saturating_sub(self.target_sats);
            waste_sats = waste_sats.saturating_add(excess_sats);
        }
        self.waste_sats = Some(waste_sats);
    }

    /// Whether this selection is better than `other`: less waste, then more inputs (`operator<`). A
    /// selection without a computed waste is never better.
    #[must_use]
    pub fn is_better_than(&self, other: &SelectionResult) -> bool {
        let (Some(own_waste), Some(other_waste)) = (self.waste_sats, other.waste_sats) else {
            return false;
        };
        own_waste < other_waste
            || (own_waste == other_waste && self.inputs.len() > other.inputs.len())
    }

    /// The coins, by outpoint.
    #[must_use]
    pub fn coins(&self) -> Vec<&CandidateCoin> {
        self.inputs.values().collect()
    }

    /// The coins in a random order, which says nothing of the wallet.
    #[must_use]
    pub fn shuffled_coins(&self, random: &mut NodeRandom) -> Vec<CandidateCoin> {
        let mut coins: Vec<CandidateCoin> = self.inputs.values().cloned().collect();
        random.shuffle(&mut coins);
        coins
    }

    #[must_use]
    pub const fn target_sats(&self) -> i64 {
        self.target_sats
    }

    #[must_use]
    pub const fn algorithm(&self) -> SelectionAlgorithm {
        self.algorithm
    }

    /// The waste, once computed.
    #[must_use]
    pub const fn waste_sats(&self) -> Option<i64> {
        self.waste_sats
    }

    /// The inputs' weight.
    #[must_use]
    pub const fn weight(&self) -> i64 {
        self.weight
    }

    /// How many coins.
    #[must_use]
    pub fn input_count(&self) -> usize {
        self.inputs.len()
    }

    /// Records whether the algorithm searched its whole space, and how many selections it
    /// evaluated.
    pub fn note_search(&mut self, is_completed: bool, selections_evaluated: usize) {
        self.is_algorithm_completed = is_completed;
        self.selections_evaluated = selections_evaluated;
    }

    /// Whether the algorithm searched its whole space.
    #[must_use]
    pub const fn is_algorithm_completed(&self) -> bool {
        self.is_algorithm_completed
    }

    /// How many selections the algorithm evaluated.
    #[must_use]
    pub const fn selections_evaluated(&self) -> usize {
        self.selections_evaluated
    }
}

/// The change aimed for: a fixed amount for a small payment, else a random one, up to twice the
/// payment.
#[must_use]
pub fn change_target_sats(payment_sats: i64, change_fee_sats: i64, random: &mut NodeRandom) -> i64 {
    if payment_sats <= CHANGE_LOWER_SATS / 2 {
        return change_fee_sats.saturating_add(CHANGE_LOWER_SATS);
    }
    let upper_bound_sats = payment_sats.saturating_mul(2).min(CHANGE_UPPER_SATS);
    let span = u64::try_from(upper_bound_sats.saturating_sub(CHANGE_LOWER_SATS)).unwrap_or(0);
    let drawn_sats = i64::try_from(random.random_range(span)).unwrap_or(0);
    change_fee_sats
        .saturating_add(drawn_sats)
        .saturating_add(CHANGE_LOWER_SATS)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Hash256, SerializedAmount, TransactionOutput, Txid};

    use super::*;

    fn candidate(amount_sats: i64, index: u8, rate: FeeRate, long_term: FeeRate) -> CandidateCoin {
        let coin = WalletCoin {
            outpoint: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([index; 32])),
                output_index: 0,
            },
            output: TransactionOutput {
                value: SerializedAmount(amount_sats),
                script_pubkey: vec![0x51].into(),
            },
            depth: 3,
            is_safe: true,
            time: 0,
            is_from_me: true,
        };
        CandidateCoin::new(coin, 68, rate, long_term)
    }

    /// Two coins that each owe 3,000 for a parent, chosen together for a payment of 10,000.
    fn two_with_a_parent() -> SelectionResult {
        let rate = FeeRate::per_kilo_vbyte(10_000);
        let mut selection = SelectionResult::new(10_000, SelectionAlgorithm::Knapsack);
        for index in [1, 2] {
            let mut coin = candidate(10_000, index, rate, rate);
            coin.parent_fee_sats = 3_000;
            coin.fee_sats += 3_000;
            coin.effective_value_sats -= 3_000;
            selection.add_coins(&[coin], FeePayer::Sender);
        }
        selection
    }

    /// The parent counted once leaves 3,000 more to the change, and as much less wasted.
    #[test]
    fn derived_a_shared_parent_counted_once_goes_back_to_the_change() {
        let mut selection = two_with_a_parent();
        selection.recalculate_waste(0, 500, 100);
        let (change_before, waste_before) = (selection.change_sats(0, 100), selection.waste_sats());

        selection.share_parent_fees(&|_together| 3_000);
        selection.recalculate_waste(0, 500, 100);

        assert_eq!((change_before, waste_before), (2_540, Some(6_500)));
        assert_eq!(selection.change_sats(0, 100), 5_540);
        assert_eq!(selection.waste_sats(), Some(3_500));
    }

    /// Parents of their own are paid for one by one; and a mempool that changed in between, where the
    /// coins now owe more, takes nothing back from what each of them counts.
    #[test]
    fn neutral_coins_that_share_no_parent_count_as_before() {
        for owed_together in [6_000, 7_000] {
            let mut selection = two_with_a_parent();
            let before_sats = selection.selected_effective_value_sats();

            selection.share_parent_fees(&|_together| owed_together);

            assert_eq!(selection.selected_effective_value_sats(), before_sats);
        }
    }

    #[test]
    fn passing_a_candidate_pays_its_input_at_the_transactions_rate() {
        let coin = candidate(
            100_000,
            1,
            FeeRate::per_kilo_vbyte(10_000),
            FeeRate::per_kilo_vbyte(1_000),
        );

        assert_eq!(coin.fee_sats, 680);
        assert_eq!(coin.long_term_fee_sats, 68);
        assert_eq!(coin.effective_value_sats, 99_320);
        assert_eq!(coin.weight(), 272);
    }

    #[test]
    fn breaking_merging_two_selections_of_one_coin_is_refused() {
        let coin = candidate(50_000, 2, FeeRate::ZERO, FeeRate::ZERO);
        let mut first = SelectionResult::new(10_000, SelectionAlgorithm::Manual);
        first.add_coins(std::slice::from_ref(&coin), FeePayer::Sender);
        let mut second = SelectionResult::new(10_000, SelectionAlgorithm::Knapsack);
        second.add_coins(&[coin], FeePayer::Sender);

        assert_eq!(first.merge(&second), Err(SharedCoins));
    }

    #[test]
    fn neutral_a_change_below_the_viable_minimum_is_no_change() {
        let mut result = SelectionResult::new(49_000, SelectionAlgorithm::BranchAndBound);
        result.add_coins(
            &[candidate(50_000, 3, FeeRate::ZERO, FeeRate::ZERO)],
            FeePayer::Sender,
        );

        assert_eq!(result.change_sats(1_001, 0), 0);
        assert_eq!(result.change_sats(1_000, 0), 1_000);
    }

    #[test]
    fn inverse_waste_counts_the_change_cost_with_change_and_the_excess_without() {
        let rate = FeeRate::per_kilo_vbyte(2_000);
        let long_term = FeeRate::per_kilo_vbyte(1_000);
        let mut with_change = SelectionResult::new(30_000, SelectionAlgorithm::Knapsack);
        with_change.add_coins(&[candidate(50_000, 4, rate, long_term)], FeePayer::Sender);
        with_change.recalculate_waste(1_000, 300, 100);
        let mut changeless = SelectionResult::new(49_800, SelectionAlgorithm::BranchAndBound);
        changeless.add_coins(&[candidate(50_000, 5, rate, long_term)], FeePayer::Sender);
        changeless.recalculate_waste(1_000, 300, 100);

        // Input waste: 136 - 68 = 68; with change, plus its cost 300; without, plus the excess 49
        // 864 - 49 800 = 64.
        assert_eq!(with_change.waste_sats(), Some(368));
        assert_eq!(changeless.waste_sats(), Some(132));
        assert!(changeless.is_better_than(&with_change));
    }

    #[test]
    fn derived_the_change_target_stays_within_the_bounds() {
        let mut random = NodeRandom::seeded(9);
        assert_eq!(change_target_sats(20_000, 150, &mut random), 50_150);
        for _ in 0..200 {
            let target = change_target_sats(300_000, 150, &mut random);
            assert!((50_150..600_150).contains(&target), "{target}");
        }
        for _ in 0..200 {
            let target = change_target_sats(5_000_000, 150, &mut random);
            assert!((50_150..1_000_150).contains(&target), "{target}");
        }
    }
}
