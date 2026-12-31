//! Which mempool transaction spends each outpoint: an ordered map, so that the spenders of a
//! transaction stand side by side.

use std::collections::BTreeMap;
use std::collections::hash_map::Entry;

use bitcoin2050_block_template::identifier_tables::IdentifierMap;
use bitcoin2050_primitives::{OutPoint, Txid};

/// The mempool transactions by the outpoint they spend.
#[derive(Debug, Clone, Default)]
pub(super) struct Spenders {
    by_spent_transaction: IdentifierMap<Txid, SpentOutputs>,
}

/// The outputs of one transaction that the mempool spends, each with its spender.
#[derive(Debug, Clone)]
enum SpentOutputs {
    /// One output, as of most transactions: nothing allocated for it.
    One { output_index: u32, spender: Txid },
    /// Several, by their index.
    Several(BTreeMap<u32, Txid>),
}

impl SpentOutputs {
    fn spender_of(&self, wanted_index: u32) -> Option<Txid> {
        match self {
            SpentOutputs::One {
                output_index,
                spender,
            } => (*output_index == wanted_index).then_some(*spender),
            SpentOutputs::Several(spenders) => spenders.get(&wanted_index).copied(),
        }
    }

    fn insert(&mut self, new_index: u32, new_spender: Txid) {
        match self {
            SpentOutputs::One {
                output_index,
                spender,
            } => {
                let both = [(*output_index, *spender), (new_index, new_spender)];
                *self = SpentOutputs::Several(BTreeMap::from(both));
            }
            SpentOutputs::Several(spenders) => {
                spenders.insert(new_index, new_spender);
            }
        }
    }

    /// Forgets the spender of `spent_index`; whether an output is left spent.
    fn remove(&mut self, spent_index: u32) -> bool {
        match self {
            SpentOutputs::One { output_index, .. } => *output_index != spent_index,
            SpentOutputs::Several(spenders) => {
                spenders.remove(&spent_index);
                !spenders.is_empty()
            }
        }
    }
}

impl Spenders {
    /// Notes that `spender` spends `outpoint`.
    pub(super) fn insert(&mut self, outpoint: OutPoint, spender: Txid) {
        self.by_spent_transaction
            .entry(outpoint.txid)
            .and_modify(|spent| spent.insert(outpoint.output_index, spender))
            .or_insert(SpentOutputs::One {
                output_index: outpoint.output_index,
                spender,
            });
    }

    /// Forgets the spender of `outpoint`, if there is one.
    pub(super) fn remove(&mut self, outpoint: &OutPoint) {
        let Entry::Occupied(mut spent) = self.by_spent_transaction.entry(outpoint.txid) else {
            return;
        };
        let is_any_left = spent.get_mut().remove(outpoint.output_index);
        if !is_any_left {
            spent.remove();
        }
    }

    /// How many outputs are spent.
    pub(super) fn count(&self) -> usize {
        let spent = self.by_spent_transaction.values();
        spent
            .map(|outputs| match outputs {
                SpentOutputs::One { .. } => 1,
                SpentOutputs::Several(spenders) => spenders.len(),
            })
            .sum()
    }

    /// The transaction that spends `outpoint`.
    pub(super) fn spender_of(&self, outpoint: &OutPoint) -> Option<Txid> {
        self.by_spent_transaction
            .get(&outpoint.txid)?
            .spender_of(outpoint.output_index)
    }

    /// The outputs of `txid` that the mempool spends, by their index.
    pub(super) fn spent_outputs_of(&self, txid: &Txid) -> Vec<u32> {
        match self.by_spent_transaction.get(txid) {
            None => Vec::new(),
            Some(SpentOutputs::One { output_index, .. }) => vec![*output_index],
            Some(SpentOutputs::Several(spenders)) => spenders.keys().copied().collect(),
        }
    }

    /// The transactions that spend an output of `txid`, each once, in the order of their txids.
    pub(super) fn of_outputs_of(&self, txid: &Txid) -> Vec<Txid> {
        let mut spenders = match self.by_spent_transaction.get(txid) {
            None => Vec::new(),
            Some(SpentOutputs::One { spender, .. }) => vec![*spender],
            Some(SpentOutputs::Several(spenders)) => spenders.values().copied().collect(),
        };
        spenders.sort_unstable();
        spenders.dedup();
        spenders
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Hash256, OutPoint, Txid};

    use super::Spenders;

    fn txid(number: u8) -> Txid {
        Txid::from_hash(Hash256::from_bytes([number; 32]))
    }

    fn output(transaction_number: u8, output_index: u32) -> OutPoint {
        OutPoint {
            txid: txid(transaction_number),
            output_index,
        }
    }

    /// Transaction 1 has its outputs 0, 2 and 7 spent, by 12, 11 and 12; 2 its output 0.
    fn spenders() -> Spenders {
        let mut spenders = Spenders::default();
        spenders.insert(output(1, 0), txid(12));
        spenders.insert(output(1, 2), txid(11));
        spenders.insert(output(1, 7), txid(12));
        spenders.insert(output(2, 0), txid(13));
        spenders
    }

    #[test]
    fn passing_the_spenders_are_found_by_outpoint_and_by_transaction() {
        let spenders = spenders();

        assert_eq!(spenders.spender_of(&output(1, 2)), Some(txid(11)));
        assert_eq!(spenders.spender_of(&output(2, 0)), Some(txid(13)));
        assert_eq!(spenders.of_outputs_of(&txid(1)), [txid(11), txid(12)]);
        assert_eq!(spenders.of_outputs_of(&txid(2)), [txid(13)]);
    }

    #[test]
    fn breaking_an_output_nobody_spends_has_no_spender() {
        let spenders = spenders();

        assert_eq!(spenders.spender_of(&output(1, 1)), None);
        assert_eq!(spenders.spender_of(&output(2, 1)), None);
        assert_eq!(spenders.spender_of(&output(3, 0)), None);
        assert_eq!(spenders.of_outputs_of(&txid(3)), []);
    }

    /// An outpoint not spent, of a transaction with one output spent, with several, and with none.
    #[test]
    fn neutral_forgetting_an_output_nobody_spends_changes_nothing() {
        let mut spenders = spenders();

        for outpoint in [output(1, 1), output(2, 1), output(3, 0)] {
            spenders.remove(&outpoint);
        }

        assert_eq!(spenders.of_outputs_of(&txid(1)), [txid(11), txid(12)]);
        assert_eq!(spenders.spender_of(&output(2, 0)), Some(txid(13)));
    }

    #[test]
    fn inverse_spenders_removed_leave_nothing_behind() {
        let mut spenders = spenders();

        spenders.remove(&output(1, 0));
        assert_eq!(spenders.of_outputs_of(&txid(1)), [txid(11), txid(12)]);
        spenders.remove(&output(1, 7));
        assert_eq!(spenders.of_outputs_of(&txid(1)), [txid(11)]);
        spenders.remove(&output(1, 2));
        spenders.remove(&output(2, 0));

        assert!(spenders.by_spent_transaction.is_empty());
    }

    /// The order the outputs were spent in does not show in the answer.
    #[test]
    fn derived_the_spenders_of_a_transaction_come_in_the_order_of_their_txids() {
        let mut backwards = Spenders::default();
        backwards.insert(output(1, 7), txid(12));
        backwards.insert(output(1, 2), txid(11));
        backwards.insert(output(1, 0), txid(12));

        assert_eq!(
            backwards.of_outputs_of(&txid(1)),
            spenders().of_outputs_of(&txid(1))
        );
    }
}
