//! A wallet kept busy by one call, on a real daemon: the chain, the payments and the other wallets go on, and the wallet knows
//! afterwards what it was not told.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use daemon::Daemon;
use serde_json::{Value, json};

const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const OPTIONS: [&str; 2] = ["-connect=0", "-fallbackfee=0.0002"];
/// The keys that the call makes, each of several kinds: many seconds of work, the wallet held to the end.
const KEYS_TO_MAKE: u32 = 20_000;
/// Long enough for the call to have the wallet, on a loaded machine too.
const TIME_TO_TAKE_THE_WALLET: Duration = Duration::from_secs(1);
/// Far more than a block takes by itself, far less than the call.
const PROMPT: Duration = Duration::from_secs(2);
const LONGEST_CALL: Duration = Duration::from_secs(600);
const POLL: Duration = Duration::from_millis(100);
/// More than the box of a wallet keeps.
const MANY_BLOCKS: u32 = 25;
/// So many that a wallet still reads them when the call comes, right after the last.
const BLOCKS_LONG_TO_READ: u32 = 300;
/// Blocks after which a reward may be spent.
const MATURE: u32 = 101;

/// What the node writes when the box of a wallet overflowed.
const FELL_BEHIND: &str = "Busy for too long";

/// A node with two wallets that have the same keys, `busy` and `free`, and blocks mined for them.
struct TwinWallets {
    node: Daemon,
    /// An address of both.
    address: Value,
}

impl TwinWallets {
    /// Both wallets know all the blocks, up to the first rewards to spend.
    fn start(name: &str) -> TwinWallets {
        let mut twins = TwinWallets::start_behind(name, MATURE);
        for wallet in ["busy", "free"] {
            twins.account_of(wallet);
        }
        twins
    }

    /// The blocks, `block_count` of them, came at once: the wallets have only begun to read them.
    fn start_behind(name: &str, block_count: u32) -> TwinWallets {
        let mut node = Daemon::start_with(name, &OPTIONS);
        node.expect("createwallet", &json!(["busy"]));
        let address = node.expect("getnewaddress", &json!([]));
        let keys = node.expect("listdescriptors", &json!([true]));
        node.expect("createwallet", &json!(["free", false, true]));
        let descriptors = keys["descriptors"].as_array().unwrap();
        let imported = descriptors.iter().map(|descriptor| {
            let mut asked = descriptor.clone();
            asked["timestamp"] = json!("now");
            asked
        });
        let request = json!([imported.collect::<Vec<Value>>()]);
        of_wallet(&mut node, "free", "importdescriptors", &request);
        // As the wallet that gave the address knows it.
        of_wallet(&mut node, "free", "setlabel", &json!([address, ""]));
        node.expect("generatetoaddress", &json!([block_count, address]));
        TwinWallets { node, address }
    }

    /// Has one call hold the wallet `busy`, from now on and for long.
    fn keep_busy(&mut self) -> JoinHandle<()> {
        let mut caller = self.node.another_caller();
        let call = thread::spawn(move || {
            let request = json!([KEYS_TO_MAKE]);
            caller
                .call_at("/wallet/busy", "keypoolrefill", &request, LONGEST_CALL)
                .ok();
        });
        thread::sleep(TIME_TO_TAKE_THE_WALLET);
        assert!(!call.is_finished(), "the call is too short for this test");
        call
    }

    /// Mines `count` blocks for the wallets, one by one, and says how long the slowest took.
    fn mine_promptly(&mut self, count: u32) -> Duration {
        let mut slowest = Duration::ZERO;
        for _ in 0..count {
            let started = Instant::now();
            let request = json!([1, self.address]);
            self.node.expect("generatetoaddress", &request);
            slowest = slowest.max(started.elapsed());
        }
        slowest
    }

    /// The blocks of the chain, but the first, which every node has.
    fn blocks(&mut self) -> Vec<Value> {
        let block_count = self.node.expect("getblockcount", &json!([]));
        let heights = 1..=block_count.as_u64().unwrap();
        let blocks = heights.map(|height| {
            let block_hash = self.node.expect("getblockhash", &json!([height]));
            self.node.expect("getblock", &json!([block_hash, 0]))
        });
        blocks.collect()
    }

    /// The payment that the last block gives its miner.
    fn last_reward(&mut self) -> String {
        let block_hash = self.node.expect("getbestblockhash", &json!([]));
        let block = self.node.expect("getblock", &json!([block_hash]));
        block["tx"][0].as_str().unwrap().to_owned()
    }

    /// What `wallet` says of its money, its last block and its payments.
    fn account_of(&mut self, wallet: &str) -> [Value; 3] {
        let node = &mut self.node;
        let balances = of_wallet(node, wallet, "getbalances", &json!([]));
        let info = of_wallet(node, wallet, "getwalletinfo", &json!([]));
        let mut payments = of_wallet(node, wallet, "listtransactions", &json!(["*", 1_000]));
        for payment in payments.as_array_mut().unwrap() {
            // Each wallet was told at a second of its own.
            let payment = payment.as_object_mut().unwrap();
            payment.remove("time");
            payment.remove("timereceived");
        }
        [balances, info["lastprocessedblock"].clone(), payments]
    }
}

fn of_wallet(node: &mut Daemon, wallet: &str, method: &str, request: &Value) -> Value {
    let mut caller = node.another_caller();
    let path = format!("/wallet/{wallet}");
    caller
        .call_at(&path, method, request, LONGEST_CALL)
        .unwrap()
}

/// Blocks, payments given to the node and the other wallet: nothing waits for the one that is busy.
#[test]
fn passing_a_busy_wallet_holds_up_nobody_else() {
    let mut twins = TwinWallets::start("busy-wallet");
    let call = twins.keep_busy();

    let slowest_block = twins.mine_promptly(MANY_BLOCKS);
    let started = Instant::now();
    let pay = json!([FOREIGN_ADDRESS, 1]);
    let sent = of_wallet(&mut twins.node, "free", "sendtoaddress", &pay);
    let waiting = twins.node.expect("getrawmempool", &json!([]));
    let payment_took = started.elapsed();

    println!("a block took {slowest_block:?} at most, a payment {payment_took:?}");
    assert!(slowest_block < PROMPT, "a block took {slowest_block:?}");
    assert!(payment_took < PROMPT, "a payment took {payment_took:?}");
    assert_eq!(waiting, json!([sent]));
    assert!(!call.is_finished(), "the call is too short for this test");
}

/// A call takes the wallet while it reads the blocks it missed, more than its box keeps: the other wallet, which missed them too, is
/// told of them all the same, and nobody asks it anything.
#[test]
fn neutral_a_wallet_taken_while_it_reads_what_it_missed_leaves_the_other_told() {
    let mut twins = TwinWallets::start_behind("busy-wallet-reading", BLOCKS_LONG_TO_READ);
    let call = twins.keep_busy();

    let last_reward = format!("[free] AddToWallet {}", twins.last_reward());
    let started = Instant::now();
    while !twins.node.log().contains(&last_reward) {
        assert!(!call.is_finished(), "told once the other was free");
        assert!(started.elapsed() < LONGEST_CALL, "never told");
        thread::sleep(POLL);
    }
}

/// More came than its box keeps: the wallet ends up as its twin, which was told of each block and payment as it came.
#[test]
fn derived_a_wallet_told_too_late_ends_as_one_told_at_once() {
    let mut twins = TwinWallets::start("busy-wallet-late");
    let length_before = twins.node.log().len();
    let call = twins.keep_busy();
    twins.mine_promptly(MANY_BLOCKS);
    let pay = json!([FOREIGN_ADDRESS, 1]);
    of_wallet(&mut twins.node, "free", "sendtoaddress", &pay);
    assert!(!call.is_finished(), "the call is too short for this test");

    call.join().unwrap();

    assert!(twins.node.log()[length_before..].contains(FELL_BEHIND));
    assert_eq!(twins.account_of("busy"), twins.account_of("free"));
}

/// The same for a few blocks and a payment, that its box keeps.
#[test]
fn inverse_a_wallet_knows_once_it_is_free_what_its_box_kept() {
    let mut twins = TwinWallets::start("busy-wallet-box");
    let length_before = twins.node.log().len();
    let call = twins.keep_busy();
    twins.mine_promptly(3);
    let pay = json!([FOREIGN_ADDRESS, 1]);
    of_wallet(&mut twins.node, "free", "sendtoaddress", &pay);
    assert!(!call.is_finished(), "the call is too short for this test");

    call.join().unwrap();

    assert!(!twins.node.log()[length_before..].contains(FELL_BEHIND));
    assert_eq!(twins.account_of("busy"), twins.account_of("free"));
}

/// The node dies before the wallet knew. Its chain comes back from the others, and both wallets with it: the one that knew the
/// blocks, and the one that did not.
#[test]
fn breaking_a_node_killed_before_its_wallet_was_told_loses_nothing() {
    let mut twins = TwinWallets::start("busy-wallet-killed");
    let _call = twins.keep_busy();
    twins.mine_promptly(MANY_BLOCKS);
    let blocks = twins.blocks();

    twins
        .node
        .restart_after_a_kill(&["-connect=0", "-wallet=busy", "-wallet=free"]);
    for block in &blocks {
        twins.node.expect("submitblock", &json!([block]));
    }

    let accounts = [twins.account_of("busy"), twins.account_of("free")];
    assert_eq!(accounts[0], accounts[1]);
    assert_eq!(accounts[0][1]["height"], json!(blocks.len()));
}
