//! The selection rounds: the wallet's coins grouped, then tried under filters from the strictest
//! (six confirmations for coins from others) to the loosest.

use std::collections::BTreeMap;

use bitcoin2050_primitives::OutPoint;

use super::algorithms::{branch_and_bound, coin_grinder, knapsack, single_random_draw};
use super::selection::{
    CandidateCoin, EligibilityFilter, FeePayer, MAX_WEIGHT_EXCEEDED, MempoolFootprint, OutputGroup,
    PartialGroups, SelectionFailure, SelectionResult, WEIGHT_UNITS_PER_VIRTUAL_BYTE,
};
use super::sizes::{CoinGroup, SpendKind};
use crate::mempool::fee_rate::FeeRate;
use crate::random::NodeRandom;
use crate::wallet::options::LongChains;

/// The most coins in one address group (`OUTPUT_GROUP_MAX_ENTRIES`).
pub const OUTPUT_GROUP_MAX_ENTRIES: usize = 100;
/// The largest standard transaction.
pub const MAX_STANDARD_TX_WEIGHT: i64 = 400_000;

/// Everything the rounds need from the transaction being built.
#[derive(Debug, Clone, Copy)]
pub struct SelectionParameters {
    /// The size of the change output.
    pub change_output_vbytes: i64,
    /// The change the algorithms aim for.
    pub min_change_target_sats: i64,
    /// The smallest change worth making.
    pub min_viable_change_sats: i64,
    /// The fee of the change output.
    pub change_fee_sats: i64,
    /// The fee of making and later spending change.
    pub cost_of_change_sats: i64,
    /// The transaction's rate.
    pub effective_rate: FeeRate,
    pub long_term_rate: FeeRate,
    /// The size of the transaction without inputs.
    pub no_inputs_vbytes: i64,
    /// Who pays the fee.
    pub fee_payer: FeePayer,
    /// Whether coins of one address are spent together.
    pub groups_by_address: bool,
    /// Whether unsafe coins may be spent.
    pub includes_unsafe: bool,
    /// The heaviest transaction allowed.
    pub max_transaction_weight: i64,
    /// The heaviest that may spend an unconfirmed coin.
    pub max_weight_on_unconfirmed: i64,
    /// Whether the wallet spends its unconfirmed change.
    pub spends_unconfirmed_change: bool,
    /// The mempool's ancestor and descendant limits.
    pub package_limits: (usize, usize),
    /// What becomes of a coin past these limits when nothing else pays.
    pub long_chains: LongChains,
}

/// What the rounds know of the payment, and of the parents of its coins.
#[derive(Clone, Copy)]
pub struct SelectionRules<'rules> {
    pub parameters: &'rules SelectionParameters,
    /// What coins owe for their unconfirmed parents when they are spent together: a parent that two of
    /// them share is paid for once.
    pub missing_parent_fee_of_all: &'rules dyn Fn(&[OutPoint]) -> i64,
}

/// Why the rounds found no selection; `Insufficient` is the empty error, which the builder turns
/// into "Insufficient funds" or the fee message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoundsFailure {
    /// No selection pays the target.
    Insufficient,
    /// A message the node reports as it is.
    Message(String),
}

/// One filter of the rounds and whether it may mix output types.
#[derive(Debug, Clone, Copy)]
struct RoundFilter {
    filter: EligibilityFilter,
    allows_mixed_types: bool,
}

impl RoundFilter {
    /// Whether a coin that is in no block yet may pass it.
    fn takes_unconfirmed(&self) -> bool {
        self.filter.confirmations_from_me == 0 || self.filter.confirmations_from_others == 0
    }
}

fn eligibility(
    confirmations_from_me: i32,
    confirmations_from_others: i32,
    limits: (usize, usize),
    partial_groups: PartialGroups,
) -> EligibilityFilter {
    EligibilityFilter {
        confirmations_from_me,
        confirmations_from_others,
        max_ancestors: limits.0,
        max_cluster_count: limits.1,
        partial_groups,
    }
}

/// The filters, strictest first.
fn ordered_filters(parameters: &SelectionParameters) -> Vec<RoundFilter> {
    let max_ancestors = parameters.package_limits.0.max(1);
    let max_cluster = parameters.package_limits.1.max(1);
    let mut filters = vec![
        RoundFilter {
            filter: eligibility(1, 6, (0, 0), PartialGroups::Excluded),
            allows_mixed_types: false,
        },
        RoundFilter {
            filter: eligibility(1, 1, (0, 0), PartialGroups::Excluded),
            allows_mixed_types: true,
        },
    ];
    if !parameters.spends_unconfirmed_change {
        return filters;
    }
    let loose = [
        (0, 1, (2, 2), PartialGroups::Excluded),
        (
            0,
            1,
            (4.min(max_ancestors / 3), 4.min(max_cluster / 3)),
            PartialGroups::Excluded,
        ),
        (
            0,
            1,
            (max_ancestors / 2, max_cluster / 2),
            PartialGroups::Excluded,
        ),
        (
            0,
            1,
            (max_ancestors - 1, max_cluster - 1),
            PartialGroups::Included,
        ),
    ];
    for (from_me, from_others, limits, partial) in loose {
        filters.push(RoundFilter {
            filter: eligibility(from_me, from_others, limits, partial),
            allows_mixed_types: true,
        });
    }
    if parameters.includes_unsafe {
        filters.push(RoundFilter {
            filter: eligibility(
                0,
                0,
                (max_ancestors - 1, max_cluster - 1),
                PartialGroups::Included,
            ),
            allows_mixed_types: true,
        });
    }
    if parameters.long_chains == LongChains::Allowed {
        filters.push(filter_without_limits());
    }
    filters
}

/// The last resort: any coin of the wallet itself, whatever waits before it.
fn filter_without_limits() -> RoundFilter {
    let no_limit = (usize::MAX, usize::MAX);
    RoundFilter {
        filter: eligibility(0, 1, no_limit, PartialGroups::Included),
        allows_mixed_types: true,
    }
}

/// The groups that pass one filter: by output type and all together, the positive ones (for the
/// algorithms that need an effective value above zero) and every one.
#[derive(Debug, Default, Clone)]
struct TypedGroups {
    by_kind: BTreeMap<CoinGroup, (Vec<OutputGroup>, Vec<OutputGroup>)>,
    all_positive: Vec<OutputGroup>,
    all_mixed: Vec<OutputGroup>,
}

impl TypedGroups {
    fn push(&mut self, group: &OutputGroup, kind: SpendKind, positive: bool, mixed: bool) {
        if group.coins.is_empty() {
            return;
        }
        let entry = self.by_kind.entry(kind.group()).or_default();
        if positive && group.selection_amount_sats() > 0 {
            entry.0.push(group.clone());
            self.all_positive.push(group.clone());
        }
        if mixed {
            entry.1.push(group.clone());
            self.all_mixed.push(group.clone());
        }
    }
}

/// A coin with its kind and mempool footprint, ready to group.
#[derive(Debug, Clone)]
pub struct GroupableCoin {
    /// The priced coin.
    pub candidate: CandidateCoin,
    pub kind: SpendKind,
    /// Its transaction's mempool ancestry.
    pub mempool: MempoolFootprint,
}

/// Groups the coins and sorts the groups into the filters they pass; returns the filtered groups
/// and the groups no filter took.
fn group_outputs(
    coins: &[GroupableCoin],
    parameters: &SelectionParameters,
    filters: &[RoundFilter],
) -> (Vec<TypedGroups>, Vec<OutputGroup>) {
    let mut filtered = vec![TypedGroups::default(); filters.len()];
    let mut discarded = Vec::new();
    if !parameters.groups_by_address {
        for coin in coins {
            let group =
                OutputGroup::single(coin.candidate.clone(), parameters.fee_payer, coin.mempool);
            let mut is_accepted = false;
            for (position, round) in filters.iter().enumerate() {
                if !group.is_eligible(&round.filter) {
                    continue;
                }
                if let Some(typed) = filtered.get_mut(position) {
                    typed.push(&group, coin.kind, true, true);
                    is_accepted = true;
                }
            }
            if !is_accepted {
                discarded.push(group);
            }
        }
        return (filtered, discarded);
    }
    group_by_address(coins, parameters, filters, &mut filtered, &mut discarded);
    (filtered, discarded)
}

/// Each address (script and kind) and its groups of coins.
type AddressGroups = BTreeMap<(Vec<u8>, CoinGroup), (SpendKind, Vec<OutputGroup>)>;

/// The address groups when partial spends are avoided.
fn group_by_address(
    coins: &[GroupableCoin],
    parameters: &SelectionParameters,
    filters: &[RoundFilter],
    filtered: &mut [TypedGroups],
    discarded: &mut Vec<OutputGroup>,
) {
    let mut every_coin: AddressGroups = BTreeMap::new();
    let mut positive_coins: AddressGroups = BTreeMap::new();
    for coin in coins {
        let key = (
            coin.candidate.coin.output.script_pubkey.to_vec(),
            coin.kind.group(),
        );
        if coin.candidate.effective_value_sats > 0 {
            insert_into_groups(&mut positive_coins, &key, coin, parameters.fee_payer);
        }
        insert_into_groups(&mut every_coin, &key, coin, parameters.fee_payer);
    }
    push_address_groups(&every_coin, filters, filtered, discarded, false);
    push_address_groups(&positive_coins, filters, filtered, discarded, true);
}

fn insert_into_groups(
    groups: &mut AddressGroups,
    key: &(Vec<u8>, CoinGroup),
    coin: &GroupableCoin,
    fee_payer: FeePayer,
) {
    let (_, address_groups) = groups
        .entry(key.clone())
        .or_insert_with(|| (coin.kind, Vec::new()));
    let needs_new_group = address_groups
        .last()
        .is_none_or(|last| last.coins.len() >= OUTPUT_GROUP_MAX_ENTRIES);
    if needs_new_group {
        address_groups.push(OutputGroup::new(fee_payer));
    }
    if let Some(last) = address_groups.last_mut() {
        last.insert(coin.candidate.clone(), coin.mempool);
    }
}

fn push_address_groups(
    groups: &AddressGroups,
    filters: &[RoundFilter],
    filtered: &mut [TypedGroups],
    discarded: &mut Vec<OutputGroup>,
    positive_only: bool,
) {
    for (kind, address_groups) in groups.values() {
        let group_count = address_groups.len();
        for (position_from_last, group) in address_groups.iter().rev().enumerate() {
            let is_partial = position_from_last == 0 && group_count > 1;
            let mut is_accepted = false;
            for (position, round) in filters.iter().enumerate() {
                if !group.is_eligible(&round.filter) {
                    continue;
                }
                if is_partial && round.filter.partial_groups == PartialGroups::Excluded {
                    continue;
                }
                if let Some(typed) = filtered.get_mut(position) {
                    typed.push(group, *kind, positive_only, !positive_only);
                    is_accepted = true;
                }
            }
            if !is_accepted {
                discarded.push(group.clone());
            }
        }
    }
}

/// Every algorithm on `positive` and `mixed` groups, the least wasteful selection kept. The algorithms
/// count a parent for each of the coins that share it; the selections are compared once it is counted
/// once.
fn choose_selection(
    target_sats: i64,
    (positive, mixed): (&[OutputGroup], &[OutputGroup]),
    rules: &SelectionRules<'_>,
    random: &mut NodeRandom,
) -> Result<SelectionResult, RoundsFailure> {
    let parameters = rules.parameters;
    let no_inputs_weight = parameters
        .no_inputs_vbytes
        .saturating_mul(WEIGHT_UNITS_PER_VIRTUAL_BYTE);
    let mut budget = Budget {
        target_sats,
        max_selection_weight: parameters
            .max_transaction_weight
            .saturating_sub(no_inputs_weight),
    };
    if budget.max_selection_weight <= 0 {
        return Err(RoundsFailure::Message(
            "Maximum transaction weight is less than transaction weight without inputs".to_owned(),
        ));
    }
    let mut attempts = Attempts::default();
    if parameters.fee_payer == FeePayer::Sender {
        let mut pool = positive.to_vec();
        attempts.note(branch_and_bound(
            &mut pool,
            target_sats,
            parameters.cost_of_change_sats,
            budget.max_selection_weight,
        ));
    }
    let change_weight = parameters
        .change_output_vbytes
        .saturating_mul(WEIGHT_UNITS_PER_VIRTUAL_BYTE);
    budget.max_selection_weight = budget.max_selection_weight.saturating_sub(change_weight);
    if budget.max_selection_weight < 0 && attempts.results.is_empty() {
        return Err(RoundsFailure::Message(
            "Maximum transaction weight is too low, can not accommodate change output".to_owned(),
        ));
    }
    run_change_algorithms(
        &budget,
        (positive, mixed),
        parameters,
        random,
        &mut attempts,
    );
    pick_least_waste(attempts, rules)
}

/// What a round aims for and the weight its inputs may take.
struct Budget {
    target_sats: i64,
    max_selection_weight: i64,
}

/// The selections the algorithms found, and why the others found none.
#[derive(Default)]
struct Attempts {
    results: Vec<SelectionResult>,
    errors: Vec<SelectionFailure>,
}

impl Attempts {
    /// Keeps a selection, or a failure that carries a message.
    fn note(&mut self, outcome: Result<SelectionResult, SelectionFailure>) {
        match outcome {
            Ok(result) => self.results.push(result),
            Err(SelectionFailure::MaxWeightExceeded) => {
                self.errors.push(SelectionFailure::MaxWeightExceeded);
            }
            Err(SelectionFailure::NoSolution) => {}
        }
    }
}

/// The algorithms that make change: knapsack, coin grinder at high rates, single random draw.
fn run_change_algorithms(
    budget: &Budget,
    (positive, mixed): (&[OutputGroup], &[OutputGroup]),
    parameters: &SelectionParameters,
    random: &mut NodeRandom,
    attempts: &mut Attempts,
) {
    let mut knapsack_pool = mixed.to_vec();
    attempts.note(knapsack(
        &mut knapsack_pool,
        budget.target_sats,
        parameters.min_change_target_sats,
        random,
        budget.max_selection_weight,
    ));
    // The node minimizes the input set at three times the long-term rate (30 sat/vB by default).
    let triple_long_term = FeeRate::per_kilo_vbyte(
        parameters
            .long_term_rate
            .sats_per_kilo_vbyte()
            .saturating_mul(3),
    );
    if parameters.effective_rate > triple_long_term {
        let mut grinder_pool = positive.to_vec();
        attempts.note(coin_grinder(
            &mut grinder_pool,
            budget.target_sats,
            parameters.min_change_target_sats,
            budget.max_selection_weight,
        ));
    }
    attempts.note(single_random_draw(
        positive,
        budget.target_sats,
        parameters.change_fee_sats,
        random,
        budget.max_selection_weight,
    ));
}

fn pick_least_waste(
    attempts: Attempts,
    rules: &SelectionRules<'_>,
) -> Result<SelectionResult, RoundsFailure> {
    let parameters = rules.parameters;
    let Attempts {
        mut results,
        errors,
    } = attempts;
    if results.is_empty() {
        return match errors.first() {
            Some(SelectionFailure::MaxWeightExceeded) => {
                Err(RoundsFailure::Message(MAX_WEIGHT_EXCEEDED.to_owned()))
            }
            Some(SelectionFailure::NoSolution) | None => Err(RoundsFailure::Insufficient),
        };
    }
    for result in &mut results {
        result.share_parent_fees(rules.missing_parent_fee_of_all);
        result.recalculate_waste(
            parameters.min_viable_change_sats,
            parameters.cost_of_change_sats,
            parameters.change_fee_sats,
        );
    }
    let mut best = results.remove(0);
    for candidate in results {
        if candidate.is_better_than(&best) {
            best = candidate;
        }
    }
    Ok(best)
}

/// One output type at a time, the best of them; else, when allowed and there are several, every
/// type mixed.
fn attempt_selection(
    target_sats: i64,
    groups: &TypedGroups,
    rules: &SelectionRules<'_>,
    random: &mut NodeRandom,
    allows_mixed_types: bool,
) -> Result<SelectionResult, RoundsFailure> {
    let mut results: Vec<SelectionResult> = Vec::new();
    for (positive, mixed) in groups.by_kind.values() {
        match choose_selection(target_sats, (positive, mixed), rules, random) {
            Ok(result) => results.push(result),
            Err(RoundsFailure::Message(message)) => return Err(RoundsFailure::Message(message)),
            Err(RoundsFailure::Insufficient) => {}
        }
    }
    if !results.is_empty() {
        let mut best = results.remove(0);
        for candidate in results {
            if candidate.is_better_than(&best) {
                best = candidate;
            }
        }
        return Ok(best);
    }
    if allows_mixed_types && groups.by_kind.len() > 1 {
        return choose_selection(
            target_sats,
            (&groups.all_positive, &groups.all_mixed),
            rules,
            random,
        );
    }
    Err(RoundsFailure::Insufficient)
}

/// The rounds: the coins grouped once, then each filter in order until one gives a selection.
///
/// # Errors
///
/// [`RoundsFailure`]: the message, or its empty "insufficient" error.
pub fn select_coins(
    coins: &mut [GroupableCoin],
    target_sats: i64,
    rules: &SelectionRules<'_>,
    random: &mut NodeRandom,
) -> Result<SelectionResult, RoundsFailure> {
    let parameters = rules.parameters;
    let available_sats = coins.iter().fold(0_i64, |sum, coin| {
        sum.saturating_add(selection_value(coin, parameters.fee_payer))
    });
    if target_sats > available_sats {
        return Err(RoundsFailure::Insufficient);
    }
    if parameters.groups_by_address && coins.len() > OUTPUT_GROUP_MAX_ENTRIES {
        random.shuffle(coins);
    }
    let filters = ordered_filters(parameters);
    let (filtered, discarded) = group_outputs(coins, parameters, &filters);
    check_discarded(coins, &discarded, target_sats, parameters)?;
    let on_unconfirmed = SelectionParameters {
        max_transaction_weight: parameters
            .max_transaction_weight
            .min(parameters.max_weight_on_unconfirmed),
        ..*parameters
    };
    let rules_on_unconfirmed = SelectionRules {
        parameters: &on_unconfirmed,
        ..*rules
    };
    let mut detailed_errors = Vec::new();
    for (round, groups) in filters.iter().zip(&filtered) {
        if groups.by_kind.is_empty() {
            continue;
        }
        let rules = if round.takes_unconfirmed() {
            &rules_on_unconfirmed
        } else {
            rules
        };
        match attempt_selection(target_sats, groups, rules, random, round.allows_mixed_types) {
            Ok(result) => return Ok(result),
            Err(RoundsFailure::Message(message)) => detailed_errors.push(message),
            Err(RoundsFailure::Insufficient) => {}
        }
    }
    match detailed_errors.into_iter().next() {
        Some(message) => Err(RoundsFailure::Message(message)),
        None => Err(RoundsFailure::Insufficient),
    }
}

/// What a coin brings to the selection: its effective value, or its amount when the recipients pay
/// the fee.
fn selection_value(coin: &GroupableCoin, fee_payer: FeePayer) -> i64 {
    match fee_payer {
        FeePayer::Sender => coin.candidate.effective_value_sats,
        FeePayer::Recipients => coin.candidate.amount_sats(),
    }
}

/// Refuses early when the coins no filter took leave too little: the long-chain message when
/// chained coins would have covered it, its empty error otherwise.
fn check_discarded(
    coins: &[GroupableCoin],
    discarded: &[OutputGroup],
    target_sats: i64,
    parameters: &SelectionParameters,
) -> Result<(), RoundsFailure> {
    let total_sats = coins.iter().fold(0_i64, |sum, coin| {
        sum.saturating_add(coin.candidate.amount_sats())
    });
    let mut discarded_sats: i64 = 0;
    let mut long_chain_sats: i64 = 0;
    let (max_ancestors, max_cluster) = parameters.package_limits;
    for group in discarded {
        discarded_sats = discarded_sats.saturating_add(group.selection_amount_sats());
        if group.ancestors >= max_ancestors.max(1) || group.max_cluster_count >= max_cluster.max(1)
        {
            long_chain_sats = long_chain_sats.saturating_add(group.selection_amount_sats());
        }
    }
    let usable_sats = total_sats.saturating_sub(discarded_sats);
    if usable_sats >= target_sats {
        return Ok(());
    }
    if usable_sats.saturating_add(long_chain_sats) > target_sats {
        return Err(RoundsFailure::Message(
            "Unconfirmed UTXOs are available, but spending them creates a chain of transactions that will be rejected by the mempool".to_owned(),
        ));
    }
    Err(RoundsFailure::Insufficient)
}

#[cfg(test)]
#[path = "rounds_tests.rs"]
mod tests;
