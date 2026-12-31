//! The blocks that nodes rebuild from a compact one in their tests: which transaction comes whole, which the mempool has, and two transactions for one short id.
//! Where these cases come from is in the `NOTICE` file at the root.

use std::sync::Arc;

use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::{
    Block, ByteReader, Transaction, TransactionEncoding, Wtxid, compute_merkle_root,
};

use super::{
    CandidateRef, CandidateSource, CompactBlockMempool, MempoolCandidates, PartialBlock,
    RebuildContext, ReconstructionError, ReconstructionFailure, WalkStep,
};
use crate::compact_block::{HeaderAndShortIds, PrefilledTransaction, ReceivedTransaction};
use crate::compact_relay::compact_block_from;
use crate::mempool::Mempool;
use crate::mempool::entry::MempoolEntry;
use crate::mempool::options::MempoolOptions;
use crate::test_blocks::{genesis_header, spend_of_seed};
use crate::test_mempool::{
    FEE_SATS, TEST_COIN_VALUE_SATS, TestChain, accept, confirmed_outpoint, spending,
};

const NONCE: u64 = 42;
const CONTEXT: RebuildContext = RebuildContext {
    chain: Network::Regtest,
    height: 1,
};

fn block_with(transactions: Vec<Transaction>) -> Block {
    let txids: Vec<_> = transactions.iter().map(Transaction::txid).collect();
    let mut header = genesis_header();
    header.merkle_root = compute_merkle_root(&txids).root();
    Block {
        header,
        transactions,
    }
}

fn block_of_three() -> Block {
    block_with((0..3).map(spend_of_seed).collect())
}

fn received(transaction: &Transaction) -> ReceivedTransaction {
    ReceivedTransaction::from_transaction(transaction.clone())
}

fn mempool_with(transaction: &Transaction) -> MempoolCandidates {
    MempoolCandidates::holding(vec![Arc::new(received(transaction))])
}

/// The compact form of `block` in which the transactions at `whole` are whole, read back from its bytes.
fn compact_with_whole(block: &Block, whole: &[usize]) -> HeaderAndShortIds {
    let mut compact = compact_block_from(block, NONCE).unwrap();
    compact.short_ids.clear();
    compact.prefilled.clear();
    let key = compact.short_id_key();
    let mut next_index = 0;
    for (index, transaction) in block.transactions.iter().enumerate() {
        if whole.contains(&index) {
            compact.prefilled.push(PrefilledTransaction {
                differential_index: u16::try_from(index - next_index).unwrap(),
                transaction: Arc::new(received(transaction)),
            });
            next_index = index + 1;
        } else {
            compact.short_ids.push(key.short_id(&transaction.wtxid()));
        }
    }
    let bytes = compact.encode();
    let mut reader = ByteReader::new(&bytes);
    let decoded = HeaderAndShortIds::decode(&mut reader).unwrap();
    assert_eq!(decoded, compact);
    decoded
}

fn encoded(block: &Block) -> Vec<u8> {
    block.encode(TransactionEncoding::WithWitness)
}

/// The coinbase comes whole and one transaction is in the mempool: the other one is asked for, and no other does.
#[test]
fn passing_the_transaction_asked_for_ends_the_block_and_another_does_not() {
    let block = block_of_three();
    let compact = compact_with_whole(&block, &[0]);
    let partial =
        PartialBlock::from_compact_block(&compact, &mempool_with(&block.transactions[2])).unwrap();
    assert_eq!(partial.missing_indexes(), [1]);

    let wrong = partial
        .clone()
        .fill(vec![received(&block.transactions[2])], CONTEXT);
    let Err(ReconstructionError::Failed(ReconstructionFailure::Mutated(refused))) = wrong else {
        panic!("{wrong:?}");
    };
    assert_eq!(refused.error.reject_reason(), Some("bad-txnmrklroot"));

    let rebuilt = partial.fill(vec![received(&block.transactions[1])], CONTEXT);
    assert_eq!(rebuilt, Ok(encoded(&block)));
}

/// A peer may send another transaction whole than the coinbase, which is asked for then.
#[test]
fn inverse_a_coinbase_that_does_not_come_whole_is_asked_for() {
    let block = block_of_three();
    let compact = compact_with_whole(&block, &[1]);
    let partial =
        PartialBlock::from_compact_block(&compact, &mempool_with(&block.transactions[2])).unwrap();
    assert_eq!(partial.missing_indexes(), [0]);

    let rebuilt = partial.fill(vec![received(&block.transactions[0])], CONTEXT);
    assert_eq!(rebuilt, Ok(encoded(&block)));
}

/// With two transactions whole and the last one in the mempool, or with a coinbase alone, nothing is asked for.
#[test]
fn neutral_a_block_that_lacks_nothing_is_rebuilt_without_a_question() {
    let block = block_of_three();
    let lone_coinbase = block_with(vec![spend_of_seed(0)]);
    let mempool = mempool_with(&block.transactions[1]);
    let cases = [
        (&block, compact_with_whole(&block, &[0, 2])),
        (&lone_coinbase, compact_with_whole(&lone_coinbase, &[0])),
    ];

    for (expected, compact) in cases {
        let partial = PartialBlock::from_compact_block(&compact, &mempool).unwrap();
        assert_eq!(partial.missing_indexes(), Vec::<u16>::new());
        assert_eq!(partial.fill(Vec::new(), CONTEXT), Ok(encoded(expected)));
    }
}

/// Transactions under the witness ids that they are said to have: two different ones under the same id stand for two short ids that are equal by chance.
#[derive(Default)]
struct ClaimedCandidates {
    mempool: Vec<(Wtxid, Arc<MempoolEntry>)>,
    extra: Vec<(Wtxid, Arc<MempoolEntry>)>,
}

impl CompactBlockMempool for ClaimedCandidates {
    fn walk(&self, source: CandidateSource, visit: &mut dyn FnMut(CandidateRef<'_>) -> WalkStep) {
        let claimed = match source {
            CandidateSource::Mempool => &self.mempool,
            CandidateSource::ExtraPool => &self.extra,
        };
        for (wtxid, entry) in claimed {
            if visit(CandidateRef::Mempool { wtxid, entry }) == WalkStep::Stop {
                return;
            }
        }
    }
}

/// How many transactions are found, how many of them were not in the mempool, and which are asked for.
fn found_in(
    compact: &HeaderAndShortIds,
    candidates: &ClaimedCandidates,
) -> (usize, usize, Vec<u16>) {
    let partial = PartialBlock::from_compact_block(compact, candidates).unwrap();
    let counts = (partial.found_count(), partial.extra_count());
    (counts.0, counts.1, partial.missing_indexes())
}

/// A place that two transactions claim is asked for, is counted no more, and no other transaction takes it, not even the right one.
#[test]
fn breaking_two_transactions_for_one_short_id_leave_its_place_to_be_asked_for() {
    let chain = TestChain::with_coins(4);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let entries: Vec<Arc<MempoolEntry>> = (0..4)
        .map(|index| {
            let outpoints = [confirmed_outpoint(index)];
            let spend = spending(&outpoints, &[TEST_COIN_VALUE_SATS - FEE_SATS]);
            accept(&mut mempool, &chain, &spend).unwrap();
            Arc::clone(mempool.entry(&spend.txid()).unwrap())
        })
        .collect();
    let [first, second, missing, stranger] = entries.as_slice() else {
        panic!("four entries");
    };
    let mut transactions = vec![spend_of_seed(0)];
    transactions.extend([first, second, missing].map(|entry| entry.transaction.as_ref().clone()));
    let compact = compact_with_whole(&block_with(transactions), &[0]);
    let genuine = |entry: &Arc<MempoolEntry>| (entry.wtxid, Arc::clone(entry));
    let stranger_as = |entry: &Arc<MempoolEntry>| (entry.wtxid, Arc::clone(stranger));

    let mut candidates = ClaimedCandidates {
        mempool: vec![genuine(second)],
        extra: Vec::new(),
    };
    assert_eq!(found_in(&compact, &candidates), (1, 0, vec![1, 3]));
    candidates.extra = vec![genuine(stranger), genuine(first)];
    assert_eq!(found_in(&compact, &candidates), (2, 1, vec![3]));

    candidates.mempool = vec![stranger_as(second)];
    candidates.extra.push(genuine(second));
    assert_eq!(found_in(&compact, &candidates), (1, 1, vec![2, 3]));

    candidates.extra = vec![stranger_as(first), genuine(second), genuine(first)];
    assert_eq!(found_in(&compact, &candidates), (0, 0, vec![1, 2, 3]));
    candidates.extra.extend([genuine(second), genuine(first)]);
    assert_eq!(found_in(&compact, &candidates), (0, 0, vec![1, 2, 3]));
}
