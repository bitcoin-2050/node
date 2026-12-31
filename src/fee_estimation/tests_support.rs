//! Estimators in known states, for the tests of the interfaces.

use bitcoin2050_primitives::{BlockHash, Hash256, Txid};

use super::{
    AdmissionFacts, ChainCurrency, ConnectedBlockFacts, MempoolLimits, MempoolParents,
    NewTransactionInfo, RemovedTransactionInfo, SharedFeeEstimator, SubmissionKind,
};

/// A transaction that counts for fee estimation, entered at `entry_height`.
pub(crate) fn tracked_transaction(
    byte: u8,
    fee_sats: i64,
    entry_height: u32,
) -> NewTransactionInfo {
    NewTransactionInfo {
        txid: Txid::from_hash(Hash256::from_bytes([byte; 32])),
        fee_sats,
        vsize_vbytes: 200,
        entry_height,
        admission: AdmissionFacts {
            limits: MempoolLimits::Applied,
            submission: SubmissionKind::Single,
            chain: ChainCurrency::Current,
            parents: MempoolParents::None,
        },
    }
}

/// The block at `height`, confirming `transactions`.
pub(crate) fn connect(
    estimator: &SharedFeeEstimator,
    height: u32,
    transactions: &[NewTransactionInfo],
) {
    let removed: Vec<RemovedTransactionInfo> = transactions
        .iter()
        .map(|transaction| RemovedTransactionInfo {
            txid: transaction.txid,
            fee_sats: transaction.fee_sats,
            vsize_vbytes: transaction.vsize_vbytes,
            entry_height: transaction.entry_height,
            weight_units: 800,
        })
        .collect();
    let facts = ConnectedBlockFacts {
        block_hash: BlockHash::from_hash(Hash256::from_bytes(
            [u8::try_from(height % 251).unwrap_or(0); 32],
        )),
        height,
        weight_without_coinbase_units: 800,
    };
    estimator.block_connected(facts, &removed);
}

/// An estimator that saw blocks 1 to 3, a tracked transaction confirmed in the first.
pub(crate) fn estimator_after_three_blocks() -> SharedFeeEstimator {
    let estimator = SharedFeeEstimator::in_memory(None);
    let transaction = tracked_transaction(1, 1_000, 0);
    estimator.transaction_added(&transaction);
    connect(&estimator, 1, &[transaction]);
    connect(&estimator, 2, &[]);
    connect(&estimator, 3, &[]);
    estimator
}
