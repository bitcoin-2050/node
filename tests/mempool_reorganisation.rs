//! What a reorganisation costs the mempool.

use std::time::Instant;

use bitcoin2050::mempool::Mempool;
use bitcoin2050::mempool::accept::{AcceptArguments, AcceptContext};
use bitcoin2050::mempool::chain_view::{ChainCoin, ChainTip, ChainView};
use bitcoin2050::mempool::options::MempoolOptions;
use bitcoin2050_consensus::{BlockHeight, Network};
use bitcoin2050_primitives::{
    BlockHash, Hash256, OutPoint, SerializedAmount, Sha256, Transaction, TransactionEncoding,
    TransactionInput, TransactionOutput, Txid, Witness,
};
use bitcoin2050_script::ScriptFlags;

const TIP_HEIGHT: u32 = 500;
const MEDIAN_TIME_PAST_SECONDS: i64 = 1_766_000_000;
const NOW_SECONDS: i64 = MEDIAN_TIME_PAST_SECONDS + 60;
const COIN_SATS: u64 = 100_000;
const FEE_SATS: u64 = 1_000;
const OP_TRUE: u8 = 0x51;
/// What a test holds, and the transactions that leave the chain, of which it holds no spender: as
/// many looks as a reorganisation of a few full blocks makes.
const HELD: u32 = 4_000;
const TRANSACTIONS_THAT_LEFT: u32 = 40_000;

/// The txid number `number` of a family of txids that no other shares.
fn txid_of(family: u8, number: u32) -> Txid {
    let mut bytes = [family; 32];
    bytes[..4].copy_from_slice(&number.to_le_bytes());
    Txid::from_hash(Hash256::from_bytes(bytes))
}

fn block_hash_at(height: u32) -> BlockHash {
    BlockHash::from_hash(*txid_of(0xbb, height).as_hash())
}

/// The output that a witness script of `OP_TRUE` spends.
fn spendable_script() -> Vec<u8> {
    let mut script = vec![0x00, 0x20];
    script.extend(Sha256::digest(&[OP_TRUE]));
    script
}

/// A chain that holds every coin it is asked for.
struct EndlessChain;

impl ChainView for EndlessChain {
    fn coin(&self, _outpoint: &OutPoint) -> Option<ChainCoin> {
        Some(ChainCoin {
            amount_sats: COIN_SATS,
            script_pubkey: spendable_script(),
            height: 1,
            is_coinbase: false,
        })
    }

    fn tip(&self) -> ChainTip {
        ChainTip {
            height: TIP_HEIGHT,
            block_hash: block_hash_at(TIP_HEIGHT),
            median_time_past_seconds: MEDIAN_TIME_PAST_SECONDS,
        }
    }

    fn median_time_past_at(&self, height: u32) -> Option<i64> {
        (height <= TIP_HEIGHT).then_some(MEDIAN_TIME_PAST_SECONDS)
    }

    fn block_hash_at(&self, height: u32) -> Option<BlockHash> {
        (height <= TIP_HEIGHT).then(|| block_hash_at(height))
    }

    fn tip_script_flags(&self) -> ScriptFlags {
        let height = BlockHeight::new(TIP_HEIGHT);
        ScriptFlags::for_block(Network::Regtest, height, &block_hash_at(TIP_HEIGHT))
    }
}

fn spend_of(previous_output: OutPoint) -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output,
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: Witness::from_items(vec![vec![OP_TRUE]]),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(i64::try_from(COIN_SATS - FEE_SATS).unwrap()),
            script_pubkey: spendable_script().into(),
        }],
        lock_time: 0,
    }
}

fn add(mempool: &mut Mempool, transaction: Transaction) {
    let raw_bytes = transaction.encode(TransactionEncoding::WithWitness);
    let context = AcceptContext {
        chain: &EndlessChain,
        now_seconds: NOW_SECONDS,
    };
    let arguments = AcceptArguments::single(NOW_SECONDS);
    mempool
        .accept_transaction(transaction, raw_bytes, context, &arguments)
        .unwrap();
}

/// A mempool of `count` transactions, each spending a coin of its own.
fn mempool_of(count: u32) -> Mempool {
    let mut mempool = Mempool::new(MempoolOptions::default());
    for number in 0..count {
        let coin = OutPoint {
            txid: txid_of(0xc0, number),
            output_index: 0,
        };
        add(&mut mempool, spend_of(coin));
    }
    mempool
}

/// The control: the spenders of a transaction that left are found, and leave with it.
#[test]
fn passing_the_spenders_of_a_transaction_that_left_leave_too() {
    let mut mempool = mempool_of(10);
    let left = txid_of(0xaa, 1);
    let outpoint = OutPoint {
        txid: left,
        output_index: 3,
    };
    add(&mut mempool, spend_of(outpoint));
    assert_eq!(mempool.len(), 11);

    mempool.remove_spenders_of_evicted(&[left]).unwrap();

    assert_eq!(mempool.len(), 10);
    assert_eq!(mempool.spender_of(&outpoint), None);
}

/// The node finds the spenders of a transaction by its place in an ordered map, whatever the
/// mempool holds.
#[test]
fn breaking_the_look_for_spenders_does_not_read_the_whole_mempool() {
    let started = Instant::now();
    let mut mempool = mempool_of(HELD);
    let filling = started.elapsed();
    let left: Vec<Txid> = (0..TRANSACTIONS_THAT_LEFT)
        .map(|number| txid_of(0xaa, number))
        .collect();

    let started_looking = Instant::now();
    mempool.remove_spenders_of_evicted(&left).unwrap();
    let looking = started_looking.elapsed();

    assert_eq!(mempool.len(), usize::try_from(HELD).unwrap());
    assert!(
        looking < filling,
        "{HELD} held, filled in {filling:?}; {TRANSACTIONS_THAT_LEFT} looks in {looking:?}"
    );
}
