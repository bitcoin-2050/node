//! The whole mempool described on a node that a pool works with: payments still come in meanwhile.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/free_coins.rs"]
mod free_coins;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{OutPoint, Transaction};
use free_coins::{COIN_SATS, FreeCoins, free_output, output_of, payment, simple};
use rpc_client::RpcClient;
use serde_json::json;

const FEE_SATS: u64 = 2_000;
const SPLIT_FEE_SATS: u64 = 200_000;
/// The outputs of one transaction that nodes still relay.
const OUTPUTS_PER_SPLIT: usize = 2_000;
const OUTPUT_SATS: u64 = (COIN_SATS - SPLIT_FEE_SATS) / OUTPUTS_PER_SPLIT as u64;
/// Enough for the description of them all to last much longer than any other answer.
const WAITING_PAYMENTS: usize = 8_000;
/// How many times shorter the acceptance of a payment is than the description beside it, at least.
const PAYMENTS_IN_A_DESCRIPTION: u32 = 4;
const DESCRIPTIONS_TRIED: usize = 5;
const PATIENCE: Duration = Duration::from_secs(600);

/// A node with many payments waiting, and coins left for more.
struct BusyNode {
    free: FreeCoins,
    unspent: Vec<OutPoint>,
}

impl BusyNode {
    fn start(name: &str, waiting_count: usize) -> BusyNode {
        let mut free = FreeCoins::start(name);
        let mut unspent = Vec::new();
        for coin in &free.coins[..=waiting_count / OUTPUTS_PER_SPLIT] {
            let outputs = vec![free_output(OUTPUT_SATS); OUTPUTS_PER_SPLIT];
            let split = payment(2, &[(*coin, false)], 1, outputs);
            free.daemon
                .expect("sendrawtransaction", &json!([serialize_hex(&split), 0]));
            let first = output_of(&split, 0);
            let places = 0..u32::try_from(OUTPUTS_PER_SPLIT).unwrap();
            unspent.extend(places.map(|vout| OutPoint { vout, ..first }));
        }
        let paid_to = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
        while free.waiting_count() > 0 {
            free.daemon
                .expect("generatetoaddress", &json!([1, paid_to]));
        }
        let mut node = BusyNode { free, unspent };
        for _ in 0..waiting_count {
            let payment = node.next_payment();
            node.free
                .daemon
                .expect("sendrawtransaction", &json!([serialize_hex(&payment)]));
        }
        node
    }

    fn next_payment(&mut self) -> Transaction {
        simple(2, self.unspent.pop().unwrap(), OUTPUT_SATS, FEE_SATS)
    }
}

/// How long the node takes to accept a payment: it waits for whoever reads the mempool, and all who
/// come after wait for it, the pool among them.
fn acceptance_of(payment: &Transaction, caller: &mut RpcClient) -> Duration {
    let sent = json!([serialize_hex(payment)]);
    let started = Instant::now();
    caller.call("sendrawtransaction", &sent, PATIENCE).unwrap();
    started.elapsed()
}

/// How long the description of the whole mempool takes, and the longest acceptance meanwhile.
#[derive(Debug)]
struct Waits {
    description: Duration,
    longest_acceptance: Duration,
}

fn waits_beside_a_description(node: &mut BusyNode) -> Waits {
    let mut reader = node.free.daemon.another_caller();
    let mut payer = node.free.daemon.another_caller();
    let is_described = AtomicBool::new(false);
    let mut longest_acceptance = Duration::ZERO;
    let description = thread::scope(|scope| {
        let describing = scope.spawn(|| {
            let started = Instant::now();
            let described = reader.call("getrawmempool", &json!([true]), PATIENCE);
            is_described.store(true, Ordering::Release);
            assert!(described.unwrap().as_object().unwrap().len() >= WAITING_PAYMENTS);
            started.elapsed()
        });
        while !is_described.load(Ordering::Acquire) {
            let payment = node.next_payment();
            longest_acceptance = longest_acceptance.max(acceptance_of(&payment, &mut payer));
        }
        describing.join().unwrap()
    });
    Waits {
        description,
        longest_acceptance,
    }
}

/// Whoever holds the mempool while it describes it makes a payment wait as long as that, at each
/// description. One where every payment is quick is enough: a busy machine may slow the others.
#[test]
fn passing_payments_come_in_while_the_whole_mempool_is_described() {
    let mut node = BusyNode::start("payments-beside-a-description", WAITING_PAYMENTS);
    let mut told = Vec::new();
    for _ in 0..DESCRIPTIONS_TRIED {
        let waits = waits_beside_a_description(&mut node);
        if waits.longest_acceptance * PAYMENTS_IN_A_DESCRIPTION < waits.description {
            return;
        }
        told.push(waits);
    }
    panic!("no description let every payment in at once: {told:?}");
}
