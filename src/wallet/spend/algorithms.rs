//! The four coin selection algorithms, rewritten from their description and source: the same
//! orders, the same cuts and the same limits.

use std::cmp::Ordering;

use super::selection::{
    CHANGE_LOWER_SATS, OutputGroup, SelectionAlgorithm, SelectionFailure, SelectionResult,
};
use crate::random::NodeRandom;

/// The selections a tree search evaluates before it stops (`TOTAL_TRIES`).
const TOTAL_TRIES: usize = 100_000;
/// The random rounds of the knapsack's subset search.
const KNAPSACK_ITERATIONS: usize = 1_000;

/// Branch and bound's order: largest selection amount first, then the smaller fee waste.
fn order_by_amount_then_waste(pool: &mut [OutputGroup]) {
    pool.sort_by(larger_then_less_wasteful);
}

fn larger_then_less_wasteful(first: &OutputGroup, second: &OutputGroup) -> Ordering {
    second
        .selection_amount_sats()
        .cmp(&first.selection_amount_sats())
        .then_with(|| first.fee_waste_sats().cmp(&second.fee_waste_sats()))
}

/// Coin grinder's and the single random draw's order: largest selection amount first, then the
/// lighter.
fn order_by_amount_then_weight(pool: &mut [OutputGroup]) {
    pool.sort_by(|first, second| {
        second
            .selection_amount_sats()
            .cmp(&first.selection_amount_sats())
            .then_with(|| first.weight.cmp(&second.weight))
    });
}

/// For each position, the selection amount of every group after it (the lookahead).
fn amounts_after(pool: &[OutputGroup]) -> (Vec<i64>, i64) {
    let mut lookahead = vec![0_i64; pool.len()];
    let mut total_sats: i64 = 0;
    for (position, group) in pool.iter().enumerate().rev() {
        if let Some(slot) = lookahead.get_mut(position) {
            *slot = total_sats;
        }
        total_sats = total_sats.saturating_add(group.selection_amount_sats());
    }
    (lookahead, total_sats)
}

/// What a tree search does after judging a selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Move {
    /// Add the next group.
    Explore,
    /// Replace the last group by the one after it.
    Shift,
    /// Drop the last group, then shift the one before it.
    Cut,
}

/// The state of a walk of the inclusion tree.
struct TreeSearch<'pool> {
    pool: &'pool [OutputGroup],
    selection: Vec<usize>,
    amount_sats: i64,
    weight: i64,
    fee_waste_sats: i64,
    next: usize,
    tries: usize,
}

impl<'pool> TreeSearch<'pool> {
    fn new(pool: &'pool [OutputGroup]) -> TreeSearch<'pool> {
        TreeSearch {
            pool,
            selection: Vec::new(),
            amount_sats: 0,
            weight: 0,
            fee_waste_sats: 0,
            next: 0,
            tries: 0,
        }
    }

    fn group_at(&self, position: usize) -> Option<&'pool OutputGroup> {
        self.pool.get(position)
    }

    /// Adds the next group; `false` when there is none.
    fn include_next(&mut self) -> bool {
        let Some(group) = self.group_at(self.next) else {
            return false;
        };
        self.amount_sats = self
            .amount_sats
            .saturating_add(group.selection_amount_sats());
        self.weight = self.weight.saturating_add(group.weight);
        self.fee_waste_sats = self.fee_waste_sats.saturating_add(group.fee_waste_sats());
        self.selection.push(self.next);
        self.next = self.next.saturating_add(1);
        self.tries = self.tries.saturating_add(1);
        true
    }

    fn deselect_last(&mut self) {
        let Some(position) = self.selection.pop() else {
            return;
        };
        if let Some(group) = self.group_at(position) {
            self.amount_sats = self
                .amount_sats
                .saturating_sub(group.selection_amount_sats());
            self.weight = self.weight.saturating_sub(group.weight);
            self.fee_waste_sats = self.fee_waste_sats.saturating_sub(group.fee_waste_sats());
        }
    }

    /// The last group chosen.
    fn tail(&self) -> Option<usize> {
        self.selection.last().copied()
    }

    /// Whether the groups at `first` and `second` bring the same amount: the second is then skipped
    /// once the first was omitted.
    fn is_same_amount(&self, first: usize, second: usize) -> bool {
        match (self.group_at(first), self.group_at(second)) {
            (Some(earlier), Some(later)) => {
                earlier.selection_amount_sats() == later.selection_amount_sats()
            }
            (Some(_) | None, None) | (None, Some(_)) => false,
        }
    }

    /// Moves to the omission branch of the last group, skipping groups of the same amount as the
    /// one omitted; `false` when the tree is exhausted.
    fn shift(&mut self) -> bool {
        loop {
            let Some(tail) = self.tail() else {
                return false;
            };
            self.next = tail.saturating_add(1);
            self.deselect_last();
            let mut must_shift_again = false;
            while self.is_same_amount(self.next.saturating_sub(1), self.next) {
                if self.next >= self.pool.len().saturating_sub(1) {
                    must_shift_again = true;
                    break;
                }
                self.next = self.next.saturating_add(1);
            }
            if !must_shift_again {
                return true;
            }
        }
    }

    /// Applies `chosen`, cutting at the end of the pool; `false` when the walk is over.
    fn advance(&mut self, chosen: Move) -> bool {
        let mut decision = chosen;
        if self.next == self.pool.len() {
            decision = Move::Cut;
        }
        match decision {
            Move::Explore => true,
            Move::Cut => {
                self.deselect_last();
                self.shift()
            }
            Move::Shift => self.shift(),
        }
    }

    /// The selection of the groups at `positions`.
    fn result_of(
        &self,
        positions: &[usize],
        target_sats: i64,
        algorithm: SelectionAlgorithm,
    ) -> SelectionResult {
        let mut result = SelectionResult::new(target_sats, algorithm);
        for position in positions {
            if let Some(group) = self.group_at(*position) {
                result.add_group(group);
            }
        }
        result
    }
}

/// The best selection a branch and bound search has found.
struct BestChangeless {
    positions: Vec<usize>,
    waste_sats: i64,
}

/// Branch and bound: the selection without change whose amount lies between the target and the
/// target plus the cost of change, of least waste.
///
/// # Errors
///
/// [`SelectionFailure`].
pub fn branch_and_bound(
    pool: &mut [OutputGroup],
    target_sats: i64,
    cost_of_change_sats: i64,
    max_weight: i64,
) -> Result<SelectionResult, SelectionFailure> {
    order_by_amount_then_waste(pool);
    let (lookahead, total_sats) = amounts_after(pool);
    let Some(first) = pool.first() else {
        return Err(SelectionFailure::NoSolution);
    };
    if total_sats < target_sats {
        return Err(SelectionFailure::NoSolution);
    }
    let is_fee_rate_high = first.fee_sats > first.long_term_fee_sats;
    let mut search = TreeSearch::new(pool);
    let mut best = BestChangeless {
        positions: Vec::new(),
        waste_sats: crate::rpc::amount::MAX_MONEY_SATS,
    };
    let mut is_weight_exceeded = false;
    let mut is_completed = false;
    while search.include_next() {
        let tail = search.tail().unwrap_or(0);
        let reachable_sats = search
            .amount_sats
            .saturating_add(lookahead.get(tail).copied().unwrap_or(0));
        let chosen = if reachable_sats < target_sats {
            Move::Cut
        } else if search.weight > max_weight {
            is_weight_exceeded = true;
            Move::Shift
        } else if search.amount_sats > target_sats.saturating_add(cost_of_change_sats)
            || (is_fee_rate_high && search.fee_waste_sats > best.waste_sats)
        {
            Move::Shift
        } else if search.amount_sats >= target_sats {
            note_changeless(&search, target_sats, &mut best);
            Move::Shift
        } else {
            Move::Explore
        };
        if search.tries >= TOTAL_TRIES {
            break;
        }
        if !search.advance(chosen) {
            is_completed = true;
            break;
        }
    }
    finish_search(
        &search,
        &best.positions,
        (target_sats, SelectionAlgorithm::BranchAndBound),
        is_completed,
        is_weight_exceeded,
    )
}

/// Keeps the current selection when its waste is no worse than the best's.
fn note_changeless(search: &TreeSearch<'_>, target_sats: i64, best: &mut BestChangeless) {
    let excess_sats = search.amount_sats.saturating_sub(target_sats);
    let waste_sats = search.fee_waste_sats.saturating_add(excess_sats);
    if waste_sats <= best.waste_sats {
        best.positions.clone_from(&search.selection);
        best.waste_sats = waste_sats;
    }
}

/// The selection a tree search found, or why it found none.
fn finish_search(
    search: &TreeSearch<'_>,
    best_positions: &[usize],
    (target_sats, algorithm): (i64, SelectionAlgorithm),
    is_completed: bool,
    is_weight_exceeded: bool,
) -> Result<SelectionResult, SelectionFailure> {
    if best_positions.is_empty() {
        return Err(if is_weight_exceeded {
            SelectionFailure::MaxWeightExceeded
        } else {
            SelectionFailure::NoSolution
        });
    }
    let mut result = search.result_of(best_positions, target_sats, algorithm);
    result.note_search(is_completed, search.tries);
    Ok(result)
}

/// The lightest selection a coin grinder search has found, and the weight limit.
struct BestLightest {
    positions: Vec<usize>,
    weight: i64,
    amount_sats: i64,
    max_weight: i64,
    is_weight_exceeded: bool,
}

/// For each position, the lightest group after it.
fn lightest_after(pool: &[OutputGroup]) -> Vec<i64> {
    let mut lightest = vec![i64::MAX; pool.len()];
    let mut lightest_so_far = i64::MAX;
    for (position, group) in pool.iter().enumerate().rev() {
        if let Some(slot) = lightest.get_mut(position) {
            *slot = lightest_so_far;
        }
        lightest_so_far = lightest_so_far.min(group.weight);
    }
    lightest
}

/// Coin grinder (`CoinGrinder`): the lightest selection that pays the target and leaves at least
/// `change_target_sats` of change.
///
/// # Errors
///
/// [`SelectionFailure`].
pub fn coin_grinder(
    pool: &mut [OutputGroup],
    target_sats: i64,
    change_target_sats: i64,
    max_weight: i64,
) -> Result<SelectionResult, SelectionFailure> {
    order_by_amount_then_weight(pool);
    let (lookahead, total_sats) = amounts_after(pool);
    let lightest = lightest_after(pool);
    let total_target_sats = target_sats.saturating_add(change_target_sats);
    if pool.is_empty() || total_sats < total_target_sats {
        return Err(SelectionFailure::NoSolution);
    }
    let mut search = TreeSearch::new(pool);
    let mut best = BestLightest {
        positions: Vec::new(),
        weight: max_weight,
        amount_sats: crate::rpc::amount::MAX_MONEY_SATS,
        max_weight,
        is_weight_exceeded: false,
    };
    let mut is_completed = false;
    while search.include_next() {
        let tail = search.tail().unwrap_or(0);
        let tail_view = GrinderTail {
            reachable_sats: search
                .amount_sats
                .saturating_add(lookahead.get(tail).copied().unwrap_or(0)),
            lightest_after: lightest.get(tail).copied().unwrap_or(i64::MAX),
            group: search.group_at(tail),
        };
        let chosen = grinder_move(&search, &tail_view, total_target_sats, &mut best);
        if search.tries >= TOTAL_TRIES {
            break;
        }
        if !search.advance(chosen) {
            is_completed = true;
            break;
        }
    }
    finish_search(
        &search,
        &best.positions,
        (target_sats, SelectionAlgorithm::CoinGrinder),
        is_completed,
        best.is_weight_exceeded,
    )
}

/// What coin grinder knows of the last group chosen.
struct GrinderTail<'pool> {
    reachable_sats: i64,
    lightest_after: i64,
    group: Option<&'pool OutputGroup>,
}

/// Coin grinder's judgement of the current selection.
fn grinder_move(
    search: &TreeSearch<'_>,
    tail: &GrinderTail<'_>,
    total_target_sats: i64,
    best: &mut BestLightest,
) -> Move {
    let tail_weight = tail.group.map_or(0, |group| group.weight);
    // Cutting skips the omission branch too when no lighter group follows the tail.
    let cut_or_shift = if tail_weight <= tail.lightest_after {
        Move::Cut
    } else {
        Move::Shift
    };
    if tail.reachable_sats < total_target_sats {
        return Move::Cut;
    }
    if search.weight > best.weight {
        if search.weight > best.max_weight {
            best.is_weight_exceeded = true;
        }
        return cut_or_shift;
    }
    if search.amount_sats >= total_target_sats {
        let is_lighter = search.weight < best.weight
            || (search.weight == best.weight && search.amount_sats < best.amount_sats);
        if is_lighter {
            best.positions.clone_from(&search.selection);
            best.weight = search.weight;
            best.amount_sats = search.amount_sats;
        }
        return Move::Shift;
    }
    if !best.positions.is_empty() && cannot_beat_best(search, tail, total_target_sats, best.weight)
    {
        return cut_or_shift;
    }
    Move::Explore
}

/// Whether even the lightest remaining groups, each worth no more than the tail, would make the
/// selection heavier than the best before it pays the target.
fn cannot_beat_best(
    search: &TreeSearch<'_>,
    tail: &GrinderTail<'_>,
    total_target_sats: i64,
    best_weight: i64,
) -> bool {
    let tail_amount_sats = tail
        .group
        .map_or(1, OutputGroup::selection_amount_sats)
        .max(1);
    let missing_sats = total_target_sats.saturating_sub(search.amount_sats);
    let groups_needed = missing_sats
        .saturating_add(tail_amount_sats)
        .saturating_sub(1)
        / tail_amount_sats;
    let lightest_completion = tail.lightest_after.saturating_mul(groups_needed);
    search.weight.saturating_add(lightest_completion) > best_weight
}

/// Single random draw: groups in a random order until they pay the target, the least change and its
/// fee; when too heavy, the smallest groups are dropped first.
///
/// # Errors
///
/// [`SelectionFailure`].
pub fn single_random_draw(
    pool: &[OutputGroup],
    target_sats: i64,
    change_fee_sats: i64,
    random: &mut NodeRandom,
    max_weight: i64,
) -> Result<SelectionResult, SelectionFailure> {
    let needed_sats = target_sats
        .saturating_add(CHANGE_LOWER_SATS)
        .saturating_add(change_fee_sats);
    let mut order: Vec<usize> = (0..pool.len()).collect();
    random.shuffle(&mut order);
    let mut drawn: Vec<&OutputGroup> = Vec::new();
    let mut drawn_sats: i64 = 0;
    let mut weight: i64 = 0;
    let mut is_weight_exceeded = false;
    for position in order {
        let Some(group) = pool.get(position) else {
            continue;
        };
        drawn.push(group);
        drawn_sats = drawn_sats.saturating_add(group.selection_amount_sats());
        weight = weight.saturating_add(group.weight);
        while weight > max_weight && !drawn.is_empty() {
            is_weight_exceeded = true;
            let removed = remove_smallest(&mut drawn);
            drawn_sats = drawn_sats.saturating_sub(removed.selection_amount_sats());
            weight = weight.saturating_sub(removed.weight);
        }
        if drawn_sats >= needed_sats {
            let mut result =
                SelectionResult::new(target_sats, SelectionAlgorithm::SingleRandomDraw);
            for drawn_group in drawn {
                result.add_group(drawn_group);
            }
            return Ok(result);
        }
    }
    Err(if is_weight_exceeded {
        SelectionFailure::MaxWeightExceeded
    } else {
        SelectionFailure::NoSolution
    })
}

/// Removes the group the heap would give first: the smallest amount, the heaviest among equals.
fn remove_smallest<'pool>(drawn: &mut Vec<&'pool OutputGroup>) -> &'pool OutputGroup {
    let mut smallest_position = 0;
    for (position, group) in drawn.iter().enumerate() {
        let Some(smallest) = drawn.get(smallest_position) else {
            break;
        };
        let is_smaller = group.selection_amount_sats() < smallest.selection_amount_sats()
            || (group.selection_amount_sats() == smallest.selection_amount_sats()
                && group.weight > smallest.weight);
        if is_smaller {
            smallest_position = position;
        }
    }
    drawn.swap_remove(smallest_position)
}

/// The knapsack's view of the groups: exact matches, smaller groups, and the smallest larger one. The
/// groups stay where they are: a wallet has thousands of them, and each payment looks at them several times.
struct KnapsackPool<'groups> {
    applicable: Vec<&'groups OutputGroup>,
    total_lower_sats: i64,
    lowest_larger: Option<&'groups OutputGroup>,
    is_weight_exceeded: bool,
}

/// Knapsack: an exact match, else the smaller groups' subset nearest above the target, or the
/// smallest larger group.
///
/// # Errors
///
/// [`SelectionFailure`].
pub fn knapsack(
    groups: &mut [OutputGroup],
    target_sats: i64,
    change_target_sats: i64,
    random: &mut NodeRandom,
    max_weight: i64,
) -> Result<SelectionResult, SelectionFailure> {
    random.shuffle(groups);
    let mut result = SelectionResult::new(target_sats, SelectionAlgorithm::Knapsack);
    let mut sorted = KnapsackPool {
        applicable: Vec::new(),
        total_lower_sats: 0,
        lowest_larger: None,
        is_weight_exceeded: false,
    };
    for group in groups.iter() {
        if group.weight > max_weight {
            sorted.is_weight_exceeded = true;
            continue;
        }
        if group.selection_amount_sats() == target_sats {
            result.add_group(group);
            return Ok(result);
        }
        if group.selection_amount_sats() < target_sats.saturating_add(change_target_sats) {
            sorted.total_lower_sats = sorted
                .total_lower_sats
                .saturating_add(group.selection_amount_sats());
            sorted.applicable.push(group);
            continue;
        }
        let is_lower = sorted
            .lowest_larger
            .as_ref()
            .is_none_or(|lowest| group.selection_amount_sats() < lowest.selection_amount_sats());
        if is_lower {
            sorted.lowest_larger = Some(group);
        }
    }
    knapsack_from_pool(
        sorted,
        result,
        (target_sats, change_target_sats),
        random,
        max_weight,
    )
}

fn knapsack_from_pool(
    mut sorted: KnapsackPool<'_>,
    mut result: SelectionResult,
    (target_sats, change_target_sats): (i64, i64),
    random: &mut NodeRandom,
    max_weight: i64,
) -> Result<SelectionResult, SelectionFailure> {
    if sorted.total_lower_sats == target_sats {
        for group in &sorted.applicable {
            result.add_group(group);
        }
        if result.weight() <= max_weight {
            return Ok(result);
        }
        sorted.is_weight_exceeded = true;
        result.clear();
    }
    if sorted.total_lower_sats < target_sats {
        return match &sorted.lowest_larger {
            Some(lowest) => {
                result.add_group(lowest);
                Ok(result)
            }
            None if sorted.is_weight_exceeded => Err(SelectionFailure::MaxWeightExceeded),
            None => Err(SelectionFailure::NoSolution),
        };
    }
    sorted
        .applicable
        .sort_by(|first, second| larger_then_less_wasteful(first, second));
    let mut best = approximate_best_subset(random, &sorted, target_sats, max_weight);
    let with_change_sats = target_sats.saturating_add(change_target_sats);
    if best.total_sats != target_sats && sorted.total_lower_sats >= with_change_sats {
        best = approximate_best_subset(random, &sorted, with_change_sats, max_weight);
    }
    choose_knapsack_result(
        &sorted,
        &best,
        (target_sats, change_target_sats),
        result,
        max_weight,
    )
}

fn choose_knapsack_result(
    sorted: &KnapsackPool<'_>,
    best: &SubsetChoice,
    (target_sats, change_target_sats): (i64, i64),
    mut result: SelectionResult,
    max_weight: i64,
) -> Result<SelectionResult, SelectionFailure> {
    let with_change_sats = target_sats.saturating_add(change_target_sats);
    if let Some(lowest) = &sorted.lowest_larger {
        let is_subset_poor = best.total_sats != target_sats && best.total_sats < with_change_sats;
        if is_subset_poor || lowest.selection_amount_sats() <= best.total_sats {
            result.add_group(lowest);
            return Ok(result);
        }
    }
    for (group, is_included) in sorted.applicable.iter().zip(&best.included) {
        if *is_included {
            result.add_group(group);
        }
    }
    if result.weight() > max_weight {
        let Some(lowest) = &sorted.lowest_larger else {
            return Err(SelectionFailure::MaxWeightExceeded);
        };
        result.clear();
        result.add_group(lowest);
    }
    Ok(result)
}

/// The best subset of the knapsack's random rounds.
struct SubsetChoice {
    included: Vec<bool>,
    total_sats: i64,
}

/// What the random rounds read of a group, a thousand times each: side by side, away from its coins.
struct GroupMeasure {
    amount_sats: i64,
    weight: i64,
}

/// Random rounds, each including each group with probability one half then the rest in order,
/// keeping the smallest total at or above `target_sats` within `max_weight`.
fn approximate_best_subset(
    random: &mut NodeRandom,
    sorted: &KnapsackPool<'_>,
    target_sats: i64,
    max_weight: i64,
) -> SubsetChoice {
    let groups = sorted.applicable.iter().map(|group| GroupMeasure {
        amount_sats: group.selection_amount_sats(),
        weight: group.weight,
    });
    let groups: Vec<GroupMeasure> = groups.collect();
    let mut best = SubsetChoice {
        included: vec![true; groups.len()],
        total_sats: sorted.total_lower_sats,
    };
    let mut included = vec![false; groups.len()];
    let mut round = 0;
    while round < KNAPSACK_ITERATIONS && best.total_sats != target_sats {
        included.fill(false);
        let mut total_sats: i64 = 0;
        let mut weight: i64 = 0;
        let mut has_reached_target = false;
        for pass in 0..2 {
            if has_reached_target {
                break;
            }
            for (position, group) in groups.iter().enumerate() {
                let Some(is_in) = included.get_mut(position) else {
                    break;
                };
                let takes_it = if pass == 0 {
                    random.random_bool()
                } else {
                    !*is_in
                };
                if !takes_it {
                    continue;
                }
                let with_it_sats = total_sats.saturating_add(group.amount_sats);
                let weight_with_it = weight.saturating_add(group.weight);
                *is_in = true;
                if with_it_sats < target_sats || weight_with_it > max_weight {
                    total_sats = with_it_sats;
                    weight = weight_with_it;
                    continue;
                }
                // Enough: noted if it is the nearest, then a smaller group is tried in its place.
                has_reached_target = true;
                if with_it_sats < best.total_sats {
                    best.total_sats = with_it_sats;
                    best.included.clone_from(&included);
                }
                if let Some(tried) = included.get_mut(position) {
                    *tried = false;
                }
            }
        }
        round += 1;
    }
    best
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Hash256, OutPoint, SerializedAmount, TransactionOutput, Txid};

    use super::*;
    use crate::mempool::fee_rate::FeeRate;
    use crate::wallet::model::coins::WalletCoin;
    use crate::wallet::spend::selection::{
        CandidateCoin, FeePayer, MempoolFootprint, WEIGHT_UNITS_PER_VIRTUAL_BYTE,
    };

    const NO_WEIGHT_LIMIT: i64 = 400_000;

    /// A group of one coin of `amount_sats` and `weight`, at a zero fee rate.
    fn group(amount_sats: i64, weight: i64, index: u8) -> OutputGroup {
        let coin = WalletCoin {
            outpoint: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([index; 32])),
                output_index: 0,
            },
            output: TransactionOutput {
                value: SerializedAmount(amount_sats),
                script_pubkey: vec![0x51].into(),
            },
            depth: 6,
            is_safe: true,
            time: 0,
            is_from_me: false,
        };
        let candidate = CandidateCoin::new(
            coin,
            weight / WEIGHT_UNITS_PER_VIRTUAL_BYTE,
            FeeRate::ZERO,
            FeeRate::ZERO,
        );
        OutputGroup::single(candidate, FeePayer::Sender, MempoolFootprint::default())
    }

    fn selected_indexes(result: &SelectionResult) -> Vec<u8> {
        result
            .coins()
            .iter()
            .map(|coin| coin.coin.outpoint.txid.as_hash().as_bytes()[0])
            .collect()
    }

    #[test]
    fn passing_branch_and_bound_finds_an_exact_changeless_match() {
        let mut pool: Vec<OutputGroup> = [1_000, 2_000, 3_000, 5_000, 8_000]
            .iter()
            .zip(1..)
            .map(|(amount, index)| group(*amount, 272, index))
            .collect();

        let result = branch_and_bound(&mut pool, 10_000, 0, NO_WEIGHT_LIMIT).unwrap();

        assert_eq!(result.selected_value_sats(), 10_000);
        assert_eq!(result.algorithm(), SelectionAlgorithm::BranchAndBound);
        assert!(result.is_algorithm_completed());
    }

    #[test]
    fn passing_coin_grinder_finds_the_documented_lightest_selection() {
        // The example: A=[10/2], B=[7/1], C=[5/1], D=[4/2], target 11: {_BC}.
        let mut pool = vec![
            group(10, 8, 0xa),
            group(7, 4, 0xb),
            group(5, 4, 0xc),
            group(4, 8, 0xd),
        ];

        let result = coin_grinder(&mut pool, 11, 0, NO_WEIGHT_LIMIT).unwrap();

        let mut chosen = selected_indexes(&result);
        chosen.sort_unstable();
        assert_eq!(chosen, vec![0xb, 0xc]);
        assert_eq!(result.weight(), 8);
    }

    #[test]
    fn breaking_too_little_or_too_heavy_gives_the_two_failures() {
        let mut small = vec![group(1_000, 272, 1), group(2_000, 272, 2)];
        let mut heavy = vec![group(50_000, 4_000, 3), group(60_000, 4_000, 4)];

        assert_eq!(
            branch_and_bound(&mut small, 10_000, 0, NO_WEIGHT_LIMIT),
            Err(SelectionFailure::NoSolution)
        );
        assert_eq!(
            coin_grinder(&mut heavy, 100_000, 0, 6_000),
            Err(SelectionFailure::MaxWeightExceeded)
        );
        assert_eq!(
            knapsack(
                &mut small,
                10_000,
                0,
                &mut NodeRandom::seeded(1),
                NO_WEIGHT_LIMIT
            ),
            Err(SelectionFailure::NoSolution)
        );
    }

    #[test]
    fn neutral_the_pools_order_does_not_change_branch_and_bound() {
        let amounts = [4_000, 9_000, 2_000, 7_000, 3_000];
        let mut forward: Vec<OutputGroup> = amounts
            .iter()
            .zip(1..)
            .map(|(amount, index)| group(*amount, 272, index))
            .collect();
        let mut backward: Vec<OutputGroup> = forward.iter().rev().cloned().collect();

        let first = branch_and_bound(&mut forward, 11_000, 500, NO_WEIGHT_LIMIT).unwrap();
        let second = branch_and_bound(&mut backward, 11_000, 500, NO_WEIGHT_LIMIT).unwrap();

        assert_eq!(selected_indexes(&first), selected_indexes(&second));
    }

    #[test]
    fn inverse_knapsack_takes_an_exact_match_and_else_the_smallest_larger_coin() {
        let mut exact = vec![
            group(3_000, 272, 1),
            group(10_000, 272, 2),
            group(40_000, 272, 3),
        ];
        let mut larger_only = vec![group(40_000, 272, 4), group(25_000, 272, 5)];

        let exact_result = knapsack(
            &mut exact,
            10_000,
            0,
            &mut NodeRandom::seeded(2),
            NO_WEIGHT_LIMIT,
        )
        .unwrap();
        let larger_result = knapsack(
            &mut larger_only,
            10_000,
            0,
            &mut NodeRandom::seeded(3),
            NO_WEIGHT_LIMIT,
        )
        .unwrap();

        assert_eq!(selected_indexes(&exact_result), vec![2]);
        assert_eq!(selected_indexes(&larger_result), vec![5]);
    }

    #[test]
    fn derived_single_random_draw_always_covers_the_target_and_the_lowest_change() {
        let pool: Vec<OutputGroup> = (1..=20)
            .map(|index| group(i64::from(index) * 10_000, 272, index))
            .collect();
        for seed in 0..20 {
            let result = single_random_draw(
                &pool,
                70_000,
                500,
                &mut NodeRandom::seeded(seed),
                NO_WEIGHT_LIMIT,
            )
            .unwrap();

            assert!(result.selected_value_sats() >= 70_000 + CHANGE_LOWER_SATS + 500);
        }
    }
}

#[cfg(test)]
#[path = "known_selections_tests.rs"]
mod known_selections_tests;

#[cfg(test)]
#[path = "algorithms_search_tests.rs"]
mod search_tests;
