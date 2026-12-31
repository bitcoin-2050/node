//! What the mempool's and the relay's tests share.

use std::cell::Cell;
use std::collections::HashMap;

use bitcoin2050_consensus::{BlockHeight, Network};
use bitcoin2050_primitives::{
    BlockHash, Hash256, OutPoint, SerializedAmount, Sha256, Transaction, TransactionEncoding,
    TransactionInput, TransactionOutput, Txid, Witness,
};
use bitcoin2050_script::ScriptFlags;

use crate::mempool::Mempool;
use crate::mempool::accept::{AcceptArguments, AcceptContext, AcceptFailure, Accepted};
use crate::mempool::chain_view::{ChainCoin, ChainTip, ChainView};

/// `OP_TRUE`, the witness script of every test output.
const OP_TRUE: u8 = 0x51;
/// The height of the test chain's tip: far past every activation on regtest.
pub(crate) const TIP_HEIGHT: u32 = 500;
/// The median time past of every block of the test chain.
pub(crate) const MEDIAN_TIME_PAST_SECONDS: i64 = 1_766_000_000;
/// The clock of the tests: a minute past the median time.
pub(crate) const NOW_SECONDS: i64 = MEDIAN_TIME_PAST_SECONDS + 60;
/// The value of each confirmed coin.
pub(crate) const TEST_COIN_VALUE_SATS: u64 = 100_000;
/// A fee well above the minimum relay rate for these small transactions.
pub(crate) const FEE_SATS: u64 = 1_000;

/// A chain in memory.
#[derive(Debug, Clone)]
pub(crate) struct TestChain {
    pub(crate) coins: HashMap<OutPoint, ChainCoin>,
    pub(crate) tip_height: u32,
    /// How many coins were looked for.
    pub(crate) lookup_count: Cell<usize>,
    /// How many times the tip, or the hash of a block, was asked: the node hashes a header for each.
    pub(crate) hash_count: Cell<usize>,
}

impl TestChain {
    /// A chain at [`TIP_HEIGHT`] holding `count` confirmed coins of [`TEST_COIN_VALUE_SATS`] on the
    /// witness script `OP_TRUE`, at height 1.
    pub(crate) fn with_coins(count: u8) -> TestChain {
        let mut coins = HashMap::new();
        for index in 0..count {
            coins.insert(
                confirmed_outpoint(index),
                true_coin(TEST_COIN_VALUE_SATS, 1, false),
            );
        }
        TestChain {
            coins,
            tip_height: TIP_HEIGHT,
            lookup_count: Cell::new(0),
            hash_count: Cell::new(0),
        }
    }

    /// Takes `transaction` into the chain: its inputs spent, its outputs created at the next
    /// height, the tip one higher.
    pub(crate) fn confirm(&mut self, transaction: &Transaction) {
        for input in &transaction.inputs {
            self.coins.remove(&input.previous_output);
        }
        let txid = transaction.identifiers().txid;
        let height = self.tip_height + 1;
        for (index, output) in transaction.outputs.iter().enumerate() {
            let outpoint = OutPoint {
                txid,
                output_index: u32::try_from(index).unwrap(),
            };
            let coin = ChainCoin {
                amount_sats: u64::try_from(output.value.0).unwrap(),
                script_pubkey: output.script_pubkey.to_vec(),
                height,
                is_coinbase: false,
            };
            self.coins.insert(outpoint, coin);
        }
        self.tip_height = height;
    }
}

impl ChainView for TestChain {
    fn coin(&self, outpoint: &OutPoint) -> Option<ChainCoin> {
        self.lookup_count.set(self.lookup_count.get() + 1);
        self.coins.get(outpoint).cloned()
    }

    fn tip(&self) -> ChainTip {
        self.hash_count.set(self.hash_count.get() + 1);
        ChainTip {
            height: self.tip_height,
            block_hash: block_hash_at(self.tip_height),
            median_time_past_seconds: MEDIAN_TIME_PAST_SECONDS,
        }
    }

    fn median_time_past_at(&self, height: u32) -> Option<i64> {
        (height <= self.tip_height).then_some(MEDIAN_TIME_PAST_SECONDS)
    }

    fn block_hash_at(&self, height: u32) -> Option<BlockHash> {
        self.hash_count.set(self.hash_count.get() + 1);
        (height <= self.tip_height).then(|| block_hash_at(height))
    }

    fn tip_script_flags(&self) -> ScriptFlags {
        let height = BlockHeight::new(self.tip_height);
        ScriptFlags::for_block(Network::Regtest, height, &block_hash_at(self.tip_height))
    }
}

/// A block hash made from its height.
fn block_hash_at(height: u32) -> BlockHash {
    let mut bytes = [0_u8; 32];
    bytes[..4].copy_from_slice(&height.to_le_bytes());
    bytes[31] = 0xbb;
    BlockHash::from_hash(Hash256::from_bytes(bytes))
}

/// The confirmed coin number `index` of [`TestChain::with_coins`].
pub(crate) fn confirmed_outpoint(index: u8) -> OutPoint {
    OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes([index.wrapping_add(1); 32])),
        output_index: 0,
    }
}

/// The P2WSH output script of the witness script `witness_script`.
pub(crate) fn witness_script_hash_output(witness_script: &[u8]) -> Vec<u8> {
    let mut script = vec![0x00, 0x20];
    script.extend(Sha256::digest(witness_script));
    script
}

/// A coin locked by the witness script `OP_TRUE`.
fn true_coin(amount_sats: u64, height: u32, is_coinbase: bool) -> ChainCoin {
    ChainCoin {
        amount_sats,
        script_pubkey: witness_script_hash_output(&[OP_TRUE]),
        height,
        is_coinbase,
    }
}

/// A coinbase coin at `height`, in `chain`, returned as the outpoint to spend.
pub(crate) fn add_coinbase_coin(chain: &mut TestChain, index: u8, height: u32) -> OutPoint {
    let outpoint = OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes([0xc0 ^ index; 32])),
        output_index: 0,
    };
    chain
        .coins
        .insert(outpoint, true_coin(TEST_COIN_VALUE_SATS, height, true));
    outpoint
}

/// A version 2 transaction spending `spent` (each with the witness `OP_TRUE`) into `output_values`
/// outputs on the witness script `OP_TRUE`.
pub(crate) fn spending(spent: &[OutPoint], output_values: &[u64]) -> Transaction {
    let inputs = spent
        .iter()
        .map(|outpoint| TransactionInput {
            previous_output: *outpoint,
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
            witness: Witness::from_items(vec![vec![OP_TRUE]]),
        })
        .collect();
    let outputs = output_values
        .iter()
        .map(|value| TransactionOutput {
            value: SerializedAmount(i64::try_from(*value).unwrap()),
            script_pubkey: witness_script_hash_output(&[OP_TRUE]).into(),
        })
        .collect();
    Transaction {
        version: 2,
        inputs,
        outputs,
        lock_time: 0,
    }
}

/// The output `output_index` of `transaction`.
pub(crate) fn output_of(transaction: &Transaction, output_index: u32) -> OutPoint {
    OutPoint {
        txid: transaction.identifiers().txid,
        output_index,
    }
}

/// `transaction`'s bytes with witness.
pub(crate) fn bytes_of(transaction: &Transaction) -> Vec<u8> {
    transaction.encode(TransactionEncoding::WithWitness)
}

/// Accepts `transaction` into `mempool` on `chain`, as a transaction from a peer.
pub(crate) fn accept(
    mempool: &mut Mempool,
    chain: &TestChain,
    transaction: &Transaction,
) -> Result<Accepted, AcceptFailure> {
    let context = AcceptContext {
        chain,
        now_seconds: NOW_SECONDS,
    };
    let arguments = AcceptArguments::single(NOW_SECONDS);
    let outcome = mempool.accept_transaction(
        transaction.clone(),
        bytes_of(transaction),
        context,
        &arguments,
    );
    // Whatever a test looks at, the mempool holds together after each payment. The coins it reads for that are not counted.
    let lookup_count = chain.lookup_count.get();
    assert_eq!(mempool.check(chain), Ok(()));
    chain.lookup_count.set(lookup_count);
    outcome
}

/// The context of acceptance on `chain`.
pub(crate) fn context_on(chain: &TestChain) -> AcceptContext<'_> {
    AcceptContext {
        chain,
        now_seconds: NOW_SECONDS,
    }
}
