//! Coins that anyone may spend, on a real daemon, and the payments that spend them.

use std::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    Witness,
};
use serde_json::json;

use crate::daemon::Daemon;

/// What each coin holds.
pub(crate) const COIN_SATS: u64 = 5_000_000_000;
/// `OP_DROP OP_TRUE`: whoever shows any one item spends it, so one payment has many witnesses.
pub(crate) fn free_script() -> ScriptBuf {
    ScriptBuf::from_bytes(vec![0x75, 0x51])
}

pub(crate) fn free_output(value_sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(value_sats),
        script_pubkey: ScriptBuf::new_p2wsh(&free_script().wscript_hash()),
    }
}

/// A payment that spends free outputs, or anchors, showing `shown` for each of the first.
pub(crate) fn payment(
    version: i32,
    spent: &[(OutPoint, bool)],
    shown: u8,
    outputs: Vec<TxOut>,
) -> Transaction {
    let input = spent
        .iter()
        .map(|(outpoint, is_anchor)| TxIn {
            previous_output: *outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: if *is_anchor {
                Witness::new()
            } else {
                Witness::from_slice(&[vec![shown], free_script().into_bytes()])
            },
        })
        .collect();
    Transaction {
        version: Version(version),
        lock_time: LockTime::ZERO,
        input,
        output: outputs,
    }
}

/// One coin spent to one output, less `fee_sats`.
pub(crate) fn simple(version: i32, spent: OutPoint, value_sats: u64, fee_sats: u64) -> Transaction {
    payment(
        version,
        &[(spent, false)],
        1,
        vec![free_output(value_sats - fee_sats)],
    )
}

pub(crate) fn output_of(transaction: &Transaction, vout: u32) -> OutPoint {
    OutPoint {
        txid: transaction.compute_txid(),
        vout,
    }
}

/// A daemon with coins that anyone may spend, mature.
pub(crate) struct FreeCoins {
    pub(crate) daemon: Daemon,
    pub(crate) coins: Vec<OutPoint>,
}

impl FreeCoins {
    pub(crate) fn start(name: &str) -> FreeCoins {
        let mut daemon = Daemon::start(name);
        let address = Address::p2wsh(&free_script(), Network::Regtest).to_string();
        let hashes = daemon.expect("generatetoaddress", &json!([105, address]));
        let mut coins = Vec::new();
        for hash in &hashes.as_array().unwrap()[..5] {
            let block = daemon.expect("getblock", &json!([hash]));
            coins.push(OutPoint {
                txid: Txid::from_str(block["tx"][0].as_str().unwrap()).unwrap(),
                vout: 0,
            });
        }
        FreeCoins { daemon, coins }
    }

    /// How many payments wait.
    pub(crate) fn waiting_count(&mut self) -> usize {
        let waiting = self.daemon.expect("getrawmempool", &json!([]));
        waiting.as_array().unwrap().len()
    }
}
