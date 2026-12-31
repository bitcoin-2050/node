//! `listaddressgroupings`: the addresses that the chain already ties together, spent in one
//! transaction or paid its change.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin2050_primitives::OutPoint;

use super::{lock_synced, wallet_for_request};
use crate::rpc::addresses::encode_destination;
use crate::rpc::answers::{Answer, amount, fixed, list, text};
use crate::rpc::destination_order::OrderedDestination;
use crate::rpc::json::Json;
use crate::rpc::protocol::RpcError;
use crate::rpc::script_display::extract_destination;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::wallet::model::Wallet;
use crate::wallet::model::transaction::WalletTransaction;

const LISTADDRESSGROUPINGS_ANSWERS: &[Answer] = &[list(
    "",
    &[list(
        "",
        &[fixed(
            "",
            &[text("", ""), amount("", ""), text("", "").if_any()],
            "",
        )],
        "",
    )],
    "",
)];

/// `listaddressgroupings`.
pub const LIST_ADDRESS_GROUPINGS: MethodSpec = MethodSpec {
    name: "listaddressgroupings",
    category: Category::Wallet,
    params: &[],
    answers: LISTADDRESSGROUPINGS_ANSWERS,
    summary: "Lists the addresses of the wallet in groups: those that a transaction shows to belong to the same person,\nbecause it spends from them together, or gives the change to one of them",
    handler: listaddressgroupings,
};

/// Addresses that belong to one owner, as anyone can see.
type AddressGroup = BTreeSet<OrderedDestination>;

fn listaddressgroupings(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let wallet = lock_synced(scope, &loaded)?;
    let balances = trusted_balances(&wallet);
    let mut groups_json = Vec::new();
    for group in merged(groups_of_each_transaction(&wallet)) {
        let addresses = group
            .iter()
            .map(|address| address_json(&wallet, address, &balances));
        groups_json.push(Json::Array(addresses.collect()));
    }
    Ok(Json::Array(groups_json))
}

/// An address, its balance, and its label when it has one.
fn address_json(
    wallet: &Wallet,
    address: &OrderedDestination,
    balances: &BTreeMap<OrderedDestination, i64>,
) -> Json {
    let text = encode_destination(&address.0, wallet.chain());
    let balance_sats = balances.get(address).copied().unwrap_or(0);
    let mut facts = vec![Json::string(&text), Json::amount(balance_sats)];
    let label = wallet
        .address_book()
        .get(&text)
        .and_then(|entry| entry.label.as_deref());
    if let Some(label) = label {
        facts.push(Json::string(label));
    }
    Json::Array(facts)
}

/// The trusted, mature and unspent coins of each address of the wallet, added up.
fn trusted_balances(wallet: &Wallet) -> BTreeMap<OrderedDestination, i64> {
    let mut balances: BTreeMap<OrderedDestination, i64> = BTreeMap::new();
    let mut trusted_parents = BTreeSet::new();
    for transaction in wallet.transactions().values() {
        let is_from_me = wallet.is_from_me(&transaction.transaction);
        let depth_needed = i32::from(!is_from_me);
        let is_counted = wallet.is_trusted(transaction, &mut trusted_parents)
            && !wallet.is_immature_coinbase(transaction)
            && wallet.depth_of(transaction) >= depth_needed;
        if !is_counted {
            continue;
        }
        add_unspent_outputs(wallet, transaction, &mut balances);
    }
    balances
}

fn add_unspent_outputs(
    wallet: &Wallet,
    transaction: &WalletTransaction,
    balances: &mut BTreeMap<OrderedDestination, i64>,
) {
    for (index, output) in transaction.transaction.outputs.iter().enumerate() {
        let outpoint = OutPoint {
            txid: transaction.txid,
            output_index: u32::try_from(index).unwrap_or(u32::MAX),
        };
        if !wallet.is_mine(&output.script_pubkey) || wallet.is_spent(&outpoint) {
            continue;
        }
        if let Some(destination) = extract_destination(&output.script_pubkey) {
            let balance_sats = balances.entry(OrderedDestination(destination)).or_default();
            *balance_sats = balance_sats.saturating_add(output.value.0);
        }
    }
}

/// For each transaction, the group of what it spends with its change, then each address of the
/// wallet it pays, alone.
fn groups_of_each_transaction(wallet: &Wallet) -> BTreeSet<AddressGroup> {
    let mut groups = BTreeSet::new();
    for transaction in wallet.transactions().values() {
        let spending = spending_group(wallet, transaction);
        if !spending.is_empty() {
            groups.insert(spending);
        }
        for output in &transaction.transaction.outputs {
            if !wallet.is_mine(&output.script_pubkey) {
                continue;
            }
            if let Some(destination) = extract_destination(&output.script_pubkey) {
                groups.insert(BTreeSet::from([OrderedDestination(destination)]));
            }
        }
    }
    groups
}

/// The wallet's addresses `transaction` spends from, and those of its change.
fn spending_group(wallet: &Wallet, transaction: &WalletTransaction) -> AddressGroup {
    let mut group = AddressGroup::new();
    let mut spends_own_coins = false;
    for input in &transaction.transaction.inputs {
        let spent = wallet.own_output_at(&input.previous_output);
        let destination = spent.and_then(|output| extract_destination(&output.script_pubkey));
        if let Some(destination) = destination {
            group.insert(OrderedDestination(destination));
            spends_own_coins = true;
        }
    }
    if !spends_own_coins {
        return group;
    }
    for output in &transaction.transaction.outputs {
        if !wallet.is_change_script(&output.script_pubkey) {
            continue;
        }
        if let Some(destination) = extract_destination(&output.script_pubkey) {
            group.insert(OrderedDestination(destination));
        }
    }
    group
}

/// The groups that share an address made one, until none does. No address is moved from one group to
/// another as they join: a wallet whose payments all end up tied would have its addresses copied once for
/// each of its transactions.
fn merged(groups: BTreeSet<AddressGroup>) -> BTreeSet<AddressGroup> {
    let mut place_of: BTreeMap<OrderedDestination, usize> = BTreeMap::new();
    let mut ties = Ties::default();
    for group in groups {
        let mut first_place = None;
        for address in group {
            let place = *place_of.entry(address).or_insert_with(|| ties.add_alone());
            let first_place = *first_place.get_or_insert(place);
            ties.tie(first_place, place);
        }
    }
    let mut group_at: BTreeMap<usize, AddressGroup> = BTreeMap::new();
    for (address, place) in place_of {
        group_at
            .entry(ties.head_of(place))
            .or_default()
            .insert(address);
    }
    group_at.into_values().collect()
}

/// Which places are tied together: each points to another of its group, up to the head of the group,
/// which points to itself.
#[derive(Debug, Default)]
struct Ties {
    towards_head: Vec<usize>,
}

impl Ties {
    /// A new place, tied to no other.
    fn add_alone(&mut self) -> usize {
        let place = self.towards_head.len();
        self.towards_head.push(place);
        place
    }

    /// The head of the group of `place`. The places passed on the way are brought nearer to it.
    fn head_of(&mut self, place: usize) -> usize {
        let mut current = place;
        while self.next_of(current) != current {
            let after_next = self.next_of(self.next_of(current));
            if let Some(next) = self.towards_head.get_mut(current) {
                *next = after_next;
            }
            current = after_next;
        }
        current
    }

    fn next_of(&self, place: usize) -> usize {
        self.towards_head.get(place).copied().unwrap_or(place)
    }

    fn tie(&mut self, left: usize, right: usize) {
        let (left_head, right_head) = (self.head_of(left), self.head_of(right));
        if let Some(next) = self.towards_head.get_mut(right_head) {
            *next = left_head;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::addresses::Destination;

    fn group(names: &[u8]) -> AddressGroup {
        names
            .iter()
            .map(|name| OrderedDestination(Destination::WitnessV0KeyHash([*name; 20])))
            .collect()
    }

    #[test]
    fn passing_groups_that_share_an_address_become_one() {
        let groups = BTreeSet::from([group(&[1, 2]), group(&[3, 4]), group(&[2, 3]), group(&[9])]);

        assert_eq!(
            merged(groups),
            BTreeSet::from([group(&[1, 2, 3, 4]), group(&[9])])
        );
    }

    #[test]
    fn neutral_groups_that_share_nothing_stay_apart() {
        let groups = BTreeSet::from([group(&[1, 2]), group(&[3])]);

        assert_eq!(merged(groups.clone()), groups);
    }

    /// Every payment is spent with the one before it: all the addresses end up in one group, which grows
    /// by one at each transaction.
    fn comparisons_to_merge_a_chain_of(group_count: u32) -> usize {
        let address = |number: u32| {
            let mut key_hash = [0; 20];
            key_hash[..4].copy_from_slice(&number.to_be_bytes());
            OrderedDestination(Destination::WitnessV0KeyHash(key_hash))
        };
        let chain = (0..group_count)
            .map(|number| BTreeSet::from([address(number), address(number + 1)]))
            .collect();
        let before = OrderedDestination::comparisons_made();

        let groups = merged(chain);

        assert_eq!(groups.len(), 1);
        OrderedDestination::comparisons_made() - before
    }

    /// Four times the transactions may take four times the work and a few comparisons more for each, never
    /// sixteen times.
    #[test]
    fn derived_the_work_to_merge_grows_as_the_transactions() {
        let few = comparisons_to_merge_a_chain_of(500);
        let many = comparisons_to_merge_a_chain_of(2_000);

        assert!(many < few * 6, "{few} comparisons, then {many}");
    }
}
