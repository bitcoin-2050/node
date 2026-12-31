//! The transactions that the inputs of a PSBT spend from. Hundreds of inputs may spend the outputs of one of them: it is looked for once, and they
//! all share it.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::sync::Arc;

use bitcoin2050_primitives::{Transaction, TransactionEncoding, Txid};

use super::{Psbt, PsbtInput};

/// The longest PSBT that a wallet reads from a file. A few megabytes that name one large transaction again and again would otherwise become as many
/// gigabytes.
pub const MAX_PSBT_BYTES: usize = 100_000_000;

/// The transactions that inputs spend from make a PSBT longer than [`MAX_PSBT_BYTES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLarge {
    /// How long it would be, those transactions alone.
    pub size_bytes: usize,
}

impl Psbt {
    /// Gives the transaction that it spends from to each input that `is_wanting`, as `find` knows it. Each transaction is looked for once.
    ///
    /// # Errors
    ///
    /// [`TooLarge`], when they are too many to be held.
    pub(crate) fn add_previous_transactions(
        &mut self,
        is_wanting: impl Fn(&PsbtInput) -> bool,
        find: impl Fn(&Txid) -> Option<Transaction>,
    ) -> Result<(), TooLarge> {
        let mut found: BTreeMap<Txid, Option<Arc<Transaction>>> = BTreeMap::new();
        let mut held_bytes: usize = 0;
        for input in self.inputs.iter_mut().filter(|input| is_wanting(input)) {
            let txid = input.previous_output.txid;
            let previous = match found.entry(txid) {
                Entry::Occupied(known) => known.into_mut(),
                Entry::Vacant(place) => {
                    // What an input holds is always the transaction that it names.
                    let named = find(&txid).filter(|transaction| transaction.txid() == txid);
                    held_bytes = held_bytes.saturating_add(named.as_ref().map_or(0, size_bytes));
                    place.insert(named.map(Arc::new))
                }
            };
            if held_bytes > MAX_PSBT_BYTES {
                return Err(TooLarge {
                    size_bytes: held_bytes,
                });
            }
            input.previous_transaction.clone_from(previous);
        }
        Ok(())
    }

    /// Whether the PSBT can be written: each input is written with the whole transaction that it spends from, shared or not.
    ///
    /// # Errors
    ///
    /// [`TooLarge`].
    pub(crate) fn check_size(&self) -> Result<(), TooLarge> {
        let mut sizes: BTreeMap<Txid, usize> = BTreeMap::new();
        let mut written_bytes: usize = 0;
        for input in &self.inputs {
            let Some(transaction) = &input.previous_transaction else {
                continue;
            };
            let size = sizes
                .entry(input.previous_output.txid)
                .or_insert_with(|| size_bytes(transaction));
            written_bytes = written_bytes.saturating_add(*size);
        }
        if written_bytes > MAX_PSBT_BYTES {
            return Err(TooLarge {
                size_bytes: written_bytes,
            });
        }
        Ok(())
    }
}

/// The size of `transaction` in a PSBT, where it has no witness.
fn size_bytes(transaction: &Transaction) -> usize {
    transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use bitcoin2050_primitives::{
        Hash256, OutPoint, SerializedAmount, TransactionInput, TransactionOutput, Witness,
    };

    use super::*;
    use crate::psbt::PsbtVersion;
    use crate::wallet::script::{pay_to_taproot, pay_to_witness_public_key_hash};

    const OUTPUT_SATS: i64 = 1_000;

    fn transaction(spent: &[OutPoint], scripts: Vec<Vec<u8>>) -> Transaction {
        let input = |outpoint: &OutPoint| TransactionInput {
            previous_output: *outpoint,
            script_sig: Vec::new(),
            sequence: 0,
            witness: Witness::default(),
        };
        let output = |script: Vec<u8>| TransactionOutput {
            value: SerializedAmount(OUTPUT_SATS),
            script_pubkey: script.into(),
        };
        Transaction {
            version: 2,
            inputs: spent.iter().map(input).collect(),
            outputs: scripts.into_iter().map(output).collect(),
            lock_time: 0,
        }
    }

    /// A transaction of `count` outputs of `script`, which nobody can tell from another one but by `number`.
    fn funding(number: u8, script: &[u8], count: usize) -> Transaction {
        let spent = OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes([number; 32])),
            output_index: 0,
        };
        transaction(&[spent], vec![script.to_vec(); count])
    }

    /// Transactions by their hash, calculated once: that of a large one takes seconds without optimisation.
    fn by_txid(sources: &[&Transaction]) -> Vec<(Txid, Transaction)> {
        let named = |source: &&Transaction| (source.txid(), (*source).clone());
        sources.iter().map(named).collect()
    }

    /// A payment that spends every output of `sources`.
    fn spending_all(sources: &[(Txid, Transaction)]) -> Psbt {
        let mut spent = Vec::new();
        for (txid, source) in sources {
            for output_index in 0..u32::try_from(source.outputs.len()).unwrap() {
                spent.push(OutPoint {
                    txid: *txid,
                    output_index,
                });
            }
        }
        let paid = vec![pay_to_taproot(&[2; 32])];
        Psbt::from_transaction(&transaction(&spent, paid), PsbtVersion::Two)
    }

    /// Gives `psbt` those of `sources` that it asks for, and tells which ones it asked for.
    fn add_from(
        sources: &[(Txid, Transaction)],
        psbt: &mut Psbt,
    ) -> (Result<(), TooLarge>, Vec<Txid>) {
        let asked = RefCell::new(Vec::new());
        let added = psbt.add_previous_transactions(
            |input| input.previous_transaction.is_none(),
            |txid| {
                asked.borrow_mut().push(*txid);
                let (_, known) = sources.iter().find(|(named, _)| named == txid)?;
                Some(known.clone())
            },
        );
        (added, asked.into_inner())
    }

    /// Someone who cut a coin in two thousand spends them all: the transaction is looked for and held once. Taproot coins do without it once they are
    /// known, and the PSBT is short.
    #[test]
    fn passing_two_thousand_outputs_of_one_transaction_share_it() {
        let source = funding(1, &pay_to_taproot(&[3; 32]), 2_000);
        let sources = by_txid(&[&source]);
        let mut psbt = spending_all(&sources);

        let (added, asked) = add_from(&sources, &mut psbt);

        assert_eq!(added, Ok(()));
        assert_eq!(asked, [source.txid()]);
        let held = psbt.inputs[0].previous_transaction.clone().unwrap();
        for (input, output) in psbt.inputs.iter_mut().zip(&source.outputs) {
            assert_eq!(input.spent_output(), Some(output));
            let previous = input.previous_transaction.as_ref();
            assert!(previous.is_some_and(|previous| Arc::ptr_eq(previous, &held)));
            input.witness_utxo = Some(output.clone());
        }
        psbt.drop_needless_transactions();
        assert_eq!(psbt.check_size(), Ok(()));
        assert!(psbt.encode().unwrap().len() < 300_000);
    }

    /// The other coins are written with their transaction, once for each input: these make more than a wallet reads.
    #[test]
    fn breaking_a_psbt_longer_than_a_wallet_reads_is_not_written() {
        let source = funding(1, &pay_to_witness_public_key_hash(&[3; 20]), 2_000);
        let sources = by_txid(&[&source]);
        let mut psbt = spending_all(&sources);

        let (added, _asked) = add_from(&sources, &mut psbt);

        assert_eq!(added, Ok(()));
        let size_bytes = 2_000 * source.encode(TransactionEncoding::WithoutWitness).len();
        assert!(size_bytes > MAX_PSBT_BYTES);
        assert_eq!(psbt.check_size(), Err(TooLarge { size_bytes }));
        psbt.inputs.truncate(1_500);
        assert_eq!(psbt.check_size(), Ok(()));
    }

    /// Different transactions are held one beside the other: no more of them is looked for once they are too many.
    #[test]
    fn breaking_transactions_too_large_to_be_held_stop_the_search() {
        let huge_script = vec![0x51; MAX_PSBT_BYTES / 3 + 1];
        let huge = [1, 2, 3].map(|number| funding(number, &huge_script, 1));
        let never_asked = funding(4, &[0x51], 1);
        let [first, second, third] = huge.each_ref();
        let sources = by_txid(&[first, second, third, &never_asked]);
        let mut psbt = spending_all(&sources);

        let (added, asked) = add_from(&sources, &mut psbt);

        assert!(added.is_err_and(|refusal| refusal.size_bytes > MAX_PSBT_BYTES));
        assert_eq!(asked.len(), 3);
    }

    /// What nobody knows stays unknown, and another transaction than the one named is not taken for it.
    #[test]
    fn neutral_an_input_whose_transaction_is_not_found_stays_as_it_was() {
        let script = pay_to_taproot(&[3; 32]);
        let (known, unknown) = (funding(1, &script, 1), funding(2, &script, 1));
        let sources = by_txid(&[&known, &unknown]);
        let mut psbt = spending_all(&sources);

        let (added, asked) = add_from(&sources[..1], &mut psbt);
        assert_eq!((added, asked.len()), (Ok(()), 2));
        assert!(psbt.inputs[0].previous_transaction.is_some());
        assert_eq!(psbt.inputs[1].previous_transaction, None);

        let another = psbt.add_previous_transactions(
            |input| input.previous_transaction.is_none(),
            |_txid| Some(known.clone()),
        );
        assert_eq!(another, Ok(()));
        assert_eq!(psbt.inputs[1].previous_transaction, None);
    }
}
