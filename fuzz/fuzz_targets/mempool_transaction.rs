//! A `tx` payload from a peer, decoded, then judged by the whole acceptance of the mempool.

#![no_main]

use bitcoin2050::mempool::Mempool;
use bitcoin2050::mempool::accept::{AcceptArguments, AcceptContext};
use bitcoin2050::mempool::chain_view::{ChainCoin, ChainTip, ChainView};
use bitcoin2050::mempool::options::MempoolOptions;
use bitcoin2050_consensus::{BlockHeight, Network};
use bitcoin2050_primitives::{
    BlockHash, Hash256, OutPoint, Sha256, Transaction, TransactionEncoding,
};
use bitcoin2050_script::ScriptFlags;
use libfuzzer_sys::fuzz_target;

/// The tip's height: past every activation on regtest.
const TIP_HEIGHT: u32 = 500;
/// The median time past of every block.
const MEDIAN_TIME_PAST_SECONDS: i64 = 1_766_000_000;
/// Each coin's value.
const COIN_SATS: u64 = 100_000;
const MAX_MONEY_SATS: i64 = 2_100_000_000_000_000;

/// A chain where every outpoint is a coin on the witness script `OP_TRUE`.
struct GenerousChain;

impl ChainView for GenerousChain {
    fn coin(&self, _outpoint: &OutPoint) -> Option<ChainCoin> {
        let mut script_pubkey = vec![0x00, 0x20];
        script_pubkey.extend(Sha256::digest(&[0x51]));
        Some(ChainCoin {
            amount_sats: COIN_SATS,
            script_pubkey,
            height: 1,
            is_coinbase: false,
        })
    }

    fn tip(&self) -> ChainTip {
        ChainTip {
            height: TIP_HEIGHT,
            block_hash: BlockHash::from_hash(Hash256::ZERO),
            median_time_past_seconds: MEDIAN_TIME_PAST_SECONDS,
        }
    }

    fn median_time_past_at(&self, _height: u32) -> Option<i64> {
        Some(MEDIAN_TIME_PAST_SECONDS)
    }

    fn block_hash_at(&self, _height: u32) -> Option<BlockHash> {
        Some(BlockHash::from_hash(Hash256::ZERO))
    }

    fn tip_script_flags(&self) -> ScriptFlags {
        ScriptFlags::for_block(
            Network::Regtest,
            BlockHeight::new(TIP_HEIGHT),
            &BlockHash::from_hash(Hash256::ZERO),
        )
    }
}

fuzz_target!(|payload: &[u8]| {
    let Ok(transaction) = Transaction::decode_exact(payload) else {
        return;
    };
    assert_eq!(
        transaction.encode(TransactionEncoding::WithWitness),
        payload,
        "a decoded transaction encodes back to its bytes"
    );
    judge(transaction, payload.to_vec());
});

/// The acceptance, tested only, and the properties of an acceptance.
fn judge(transaction: Transaction, raw_bytes: Vec<u8>) {
    let mut mempool = Mempool::new(MempoolOptions::default());
    let context = AcceptContext {
        chain: &GenerousChain,
        now_seconds: MEDIAN_TIME_PAST_SECONDS + 60,
    };
    let arguments = AcceptArguments::test_only(context.now_seconds);
    let Ok(accepted) = mempool.accept_transaction(transaction, raw_bytes, context, &arguments)
    else {
        return;
    };
    assert!(accepted.vsize_vbytes > 0, "a positive size");
    assert!(
        (0..=MAX_MONEY_SATS).contains(&accepted.fee_sats),
        "a fee within MAX_MONEY"
    );
    assert!(mempool.is_empty(), "a test adds nothing");
}
