//! What the judges of a transaction's inputs hold in memory.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;

use bitcoin2050_primitives::{
    Hash256, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid, Witness,
};
use bitcoin2050_script::ScriptFlags;
use bitcoin2050_utxo_store::{Coin, OutPoint};
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::verify::{InputRange, InputVerifier, TransactionToVerify};

#[global_allocator]
static RECORDING_ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// The profiler counts the allocations of every thread: one test at a time.
static EXCLUSIVE_HEAP: Mutex<()> = Mutex::new(());

const INPUTS: usize = 1_000;
const SPENT_TXID: [u8; 32] = [3; 32];
const PUSHES_PER_SCRIPT: usize = 19;
const LARGEST_PUSH: usize = 520;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_DROP: u8 = 0x75;
const OP_1: u8 = 0x51;
const THREADS: usize = 8;
const HEIGHT: u32 = 900_000;

fn exclusive_heap() -> MutexGuard<'static, ()> {
    EXCLUSIVE_HEAP
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Nearly ten kilobytes, the most a script may have, that anybody can spend at once.
fn long_script() -> Vec<u8> {
    let mut script = Vec::new();
    for _ in 0..PUSHES_PER_SCRIPT {
        script.push(OP_PUSHDATA2);
        script.extend(u16::try_from(LARGEST_PUSH).unwrap().to_le_bytes());
        script.extend(vec![0x5a; LARGEST_PUSH]);
        script.push(OP_DROP);
    }
    script.push(OP_1);
    script
}

struct LargeSpend {
    transaction: Transaction,
    spent: Vec<(OutPoint, Coin)>,
}

impl LargeSpend {
    fn new(script_pubkey: &[u8]) -> LargeSpend {
        let mut inputs = Vec::new();
        let mut spent = Vec::new();
        for output_index in 0..INPUTS {
            let output_index = u32::try_from(output_index).unwrap();
            inputs.push(TransactionInput {
                previous_output: bitcoin2050_primitives::OutPoint {
                    txid: Txid::from_hash(Hash256::from_bytes(SPENT_TXID)),
                    output_index,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: Witness::default(),
            });
            let coin = Coin {
                height: 1,
                is_coinbase: false,
                amount_sats: 0,
                script_pubkey: script_pubkey.to_vec().into(),
            };
            let outpoint = OutPoint {
                txid: SPENT_TXID,
                output_index,
            };
            spent.push((outpoint, coin));
        }
        let transaction = Transaction {
            version: 1,
            inputs,
            outputs: vec![TransactionOutput {
                value: SerializedAmount(0),
                script_pubkey: vec![OP_1].into(),
            }],
            lock_time: 0,
        };
        LargeSpend { transaction, spent }
    }

    fn spent_bytes(&self) -> usize {
        let scripts = self.spent.iter().map(|(_, coin)| coin.script_pubkey.len());
        scripts.sum()
    }

    /// Judges the inputs from `start` to `end`, all valid.
    fn judge(&self, verifier: &ScriptVerifier, start: usize, end: usize) {
        let share = TransactionToVerify {
            transaction: &self.transaction,
            spent: &self.spent,
            inputs: InputRange { start, end },
            height: HEIGHT,
            rules: ScriptFlags::POST_TAPROOT,
            wtxid: None,
            shared_hashes: None,
        };
        let counts = verifier.verify_inputs(&share);
        assert_eq!(
            counts.unwrap().verified_inputs,
            u64::try_from(end - start).unwrap()
        );
    }
}

/// The most heap bytes live at once while `work` runs, those before it left out.
fn peak_bytes_of(work: impl FnOnce()) -> usize {
    let profiler = dhat::Profiler::builder().testing().build();
    work();
    let peak = dhat::HeapStats::get().max_bytes;
    drop(profiler);
    peak
}

#[test]
fn passing_every_input_of_a_large_spend_is_judged_valid() {
    let _alone = exclusive_heap();
    let spend = LargeSpend::new(&long_script());
    let verifier = ScriptVerifier::new();

    spend.judge(&verifier, 0, INPUTS);

    assert_eq!(
        verifier.counts().interpreted_inputs,
        u64::try_from(INPUTS).unwrap()
    );
}

/// One input judged alone: the coins of the thousand others are read, not copied.
#[test]
fn breaking_a_share_of_the_inputs_copies_no_coin_of_the_others() {
    let _alone = exclusive_heap();
    let spend = LargeSpend::new(&long_script());
    let verifier = ScriptVerifier::new();

    let peak = peak_bytes_of(|| spend.judge(&verifier, 0, 1));

    println!(
        "one input of {INPUTS}, {} bytes spent: {peak} bytes held",
        spend.spent_bytes()
    );
    assert!(peak < spend.spent_bytes() / 10);
}

/// Every thread takes a share of the transaction at once.
#[test]
fn derived_the_memory_held_does_not_grow_with_the_threads() {
    let _alone = exclusive_heap();
    let spend = LargeSpend::new(&long_script());
    let verifier = ScriptVerifier::new();
    let share = INPUTS / THREADS;

    let peak = peak_bytes_of(|| {
        thread::scope(|scope| {
            for number in 0..THREADS {
                let (spend, verifier) = (&spend, &verifier);
                scope.spawn(move || spend.judge(verifier, number * share, (number + 1) * share));
            }
        });
    });

    println!(
        "{THREADS} threads, {} bytes spent: {peak} bytes held",
        spend.spent_bytes()
    );
    assert!(peak < 2 * spend.spent_bytes());
}

/// Small coins: what a share holds stays small, whatever the number of inputs.
#[test]
fn neutral_a_spend_of_short_scripts_holds_little() {
    let _alone = exclusive_heap();
    let spend = LargeSpend::new(&[OP_1]);
    let verifier = ScriptVerifier::new();

    let peak = peak_bytes_of(|| spend.judge(&verifier, 0, 1));

    println!("one input of {INPUTS}, one byte each: {peak} bytes held");
    assert!(peak < 1 << 20);
}

/// The other way: nothing stays once the judging is over.
#[test]
fn inverse_nothing_is_held_once_the_inputs_are_judged() {
    let _alone = exclusive_heap();
    let spend = LargeSpend::new(&long_script());
    let verifier = ScriptVerifier::new();
    let profiler = dhat::Profiler::builder().testing().build();

    spend.judge(&verifier, 0, INPUTS);

    let left = dhat::HeapStats::get().curr_bytes;
    drop(profiler);
    assert!(left < 1 << 16, "{left}");
}
