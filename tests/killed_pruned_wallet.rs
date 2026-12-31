//! A wallet opened while a node that prunes is far from the tip, and the node killed: the wallet, ahead of its node after
//! that, ends with every payment, each one once.

mod support;

use std::fs::{self, File};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::{Amount, ScriptBuf, TxOut, Txid};
use bitcoin2050::arguments::PruneTarget;
use bitcoin2050::chain::ChainName;
use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::coins_cache::CoinsCacheBudget;
use bitcoin2050::follow::{FollowOptions, FollowUntil, Following, sync_and_follow_with_state};
use bitcoin2050::interface_options::InterfaceOptions;
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::rpc::script_display::descriptor_checksum;
use bitcoin2050::services::launch::launch_interfaces;
use bitcoin2050::sync::{
    BlockFileSize, PeerSource, Persistence, SyncOptions, SyncRequest, SyncTarget,
};
use bitcoin2050_validation::ScriptVerifier;
use serde_json::{Value, json};
use support::rpc_client::{RpcClient, RpcCookie, RpcError};
use support::{
    CoinbaseClaim, PeerBehaviour, RegtestChain, TestDirectory, anyone_can_spend, copy_directory,
    serve, spend, test_options,
};

const CHILD_PEER_VARIABLE: &str = "NODE_KILLED_WALLET_CHILD_PEER";
const CHILD_DIRECTORY_VARIABLE: &str = "NODE_KILLED_WALLET_CHILD_DIRECTORY";
const CHILD_CACHE_VARIABLE: &str = "NODE_KILLED_WALLET_CHILD_CACHE";
/// The test the child runs, by its exact name.
const CHILD_TEST_NAME: &str =
    "derived_a_wallet_ahead_of_its_killed_node_ends_with_every_payment_once";
/// The file, in the child's directory, where it writes the port its RPC bound.
const CHILD_PORT_FILE_NAME: &str = "rpc-port";
/// Any free port, which the system chooses.
const ANY_FREE_PORT: u16 = 0;
const PATIENCE: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(50);
const FOLLOW_DURATION: Duration = Duration::from_secs(3_600);
/// The code of a node that is still starting.
const RPC_IN_WARMUP: i64 = -28;

/// Far above the rest: every block here is among those the node leaves out unless somebody wants them.
const TIP_HEIGHT: u32 = 4_000;
const WALLET_OPENED_AT: u32 = 1_200;
/// The last state written.
const LAST_STATE_AT: u32 = 1_300;
/// Where the node is killed, the blocks since its last state connected and seen by the wallet.
const KILLED_AT: u32 = 1_400;
const ENDS_AT: u32 = 1_500;
/// Where the node of a wallet that nobody asks is killed.
const HALF_WAY: u32 = 2_500;
/// `OP_2`, which anyone can spend and no other output of the chain pays.
const WALLET_SCRIPT: u8 = 0x52;
/// Few enough for the sync to wait for the wallet.
const MOST_UNREAD_BYTES: u64 = 0;
const NO_CACHE_BYTES: u64 = 0;
const LARGE_CACHE_BYTES: u64 = 64 << 20;
const SATS_PER_BITCOIN: u64 = 100_000_000;

/// The payments to the wallet: before the last state, after it, and after the kill.
struct PaidChain {
    chain: RegtestChain,
    payments: [Txid; 3],
}

const PAID_SATS: [u64; 3] = [10_000, 20_000, 40_000];
const PAID_AT: [u32; 3] = [1_250, 1_350, 1_450];
/// The first payment is spent, to somebody else, between the last state and the kill.
const FIRST_SPENT_AT: u32 = 1_360;

impl PaidChain {
    fn new() -> PaidChain {
        let mut chain = RegtestChain::new();
        let mut payments = Vec::new();
        while chain.tip_height() < TIP_HEIGHT {
            let height = chain.tip_height() + 1;
            let mut transactions = Vec::new();
            if let Some(position) = PAID_AT.iter().position(|paid_at| *paid_at == height) {
                let output = TxOut {
                    value: Amount::from_sat(PAID_SATS[position]),
                    script_pubkey: ScriptBuf::from_bytes(vec![WALLET_SCRIPT]),
                };
                let payment = spend(&[chain.coinbase_outpoint(height - 200)], vec![output]);
                payments.push(payment.compute_txid());
                transactions.push(payment);
            }
            if height == FIRST_SPENT_AT {
                let first_payment = bitcoin::OutPoint {
                    txid: payments[0],
                    vout: 0,
                };
                transactions.push(spend(&[first_payment], vec![anyone_can_spend(1)]));
            }
            chain.mine(transactions, CoinbaseClaim::Subsidy);
        }
        PaidChain {
            chain,
            payments: payments.try_into().unwrap(),
        }
    }
}

/// A node in a process of its own, killed when dropped.
struct ChildNode {
    child: Child,
    rpc: RpcClient,
}

impl ChildNode {
    /// The node of `directory`, given the blocks of `chain` up to `last_height`, its state written after each batch without
    /// a cache.
    fn start(
        directory: &Path,
        chain: &RegtestChain,
        last_height: u32,
        cache_bytes: u64,
    ) -> ChildNode {
        let (peer_address, _peer) = serve(chain, PeerBehaviour::StopsAt(last_height + 1));
        // Those of an earlier child name what this one does not use.
        fs::remove_file(directory.join(".cookie")).ok();
        fs::remove_file(directory.join(CHILD_PORT_FILE_NAME)).ok();
        let stderr_file = File::create(directory.join("child-stderr.log")).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([CHILD_TEST_NAME, "--exact", "--test-threads", "1"])
            .env(CHILD_PEER_VARIABLE, peer_address.to_string())
            .env(CHILD_DIRECTORY_VARIABLE, directory)
            .env(CHILD_CACHE_VARIABLE, cache_bytes.to_string())
            .stdout(Stdio::null())
            .stderr(stderr_file)
            .spawn()
            .unwrap();
        let deadline = Instant::now() + PATIENCE;
        let rpc = loop {
            let cookie = RpcCookie::read_from_file(&directory.join(".cookie")).ok();
            let port = fs::read_to_string(directory.join(CHILD_PORT_FILE_NAME))
                .ok()
                .and_then(|text| text.trim().parse::<u16>().ok());
            if let (Some(cookie), Some(port)) = (cookie, port) {
                break RpcClient::new(SocketAddr::from(([127, 0, 0, 1], port)), cookie);
            }
            assert!(Instant::now() < deadline, "the node never opened its RPC");
            thread::sleep(POLL);
        };
        ChildNode { child, rpc }
    }

    fn call(&mut self, method: &str, params: &Value) -> Value {
        self.rpc.call(method, params, PATIENCE).unwrap()
    }

    /// The first height the node says, then its height once it is `height`.
    fn wait_for_height(&mut self, height: u32) -> u64 {
        let deadline = Instant::now() + PATIENCE;
        let mut first_height = None;
        loop {
            match self.rpc.call("getblockcount", &json!([]), PATIENCE) {
                Ok(answer) => {
                    let current = answer.as_u64().unwrap();
                    let first = *first_height.get_or_insert(current);
                    if current == u64::from(height) {
                        return first;
                    }
                }
                Err(RpcError::Remote {
                    code: RPC_IN_WARMUP,
                    ..
                }) => {}
                Err(other) => panic!("getblockcount failed: {other}"),
            }
            assert!(
                Instant::now() < deadline,
                "the node never stood at {height}"
            );
            thread::sleep(POLL);
        }
    }

    /// Stops it as its user does: its state is written after its last block.
    fn stop(mut self) {
        self.call("stop", &json!([]));
        self.child.wait().unwrap();
    }

    /// The wallet's balance, in satoshis.
    fn balance_sats(&mut self) -> u64 {
        let balances = self.call("getbalances", &json!([]));
        let bitcoins = balances["mine"]["trusted"].as_f64().unwrap();
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss,
            reason = "a few thousand satoshis"
        )]
        let sats = (bitcoins * SATS_PER_BITCOIN as f64).round() as u64;
        sats
    }

    /// The payments the wallet lists, each with its confirmations, in order.
    fn payments_received(&mut self) -> Vec<(String, u64)> {
        let listed = self.call("listtransactions", &json!(["*", 100]));
        let mut received = Vec::new();
        for entry in listed.as_array().unwrap() {
            if entry["category"] == json!("receive") {
                let txid = entry["txid"].as_str().unwrap().to_owned();
                received.push((txid, entry["confirmations"].as_u64().unwrap()));
            }
        }
        received.sort();
        received
    }
}

impl Drop for ChildNode {
    /// `kill -9`.
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

fn persistence_in(directory: &Path) -> Persistence {
    Persistence {
        blocks_root: None,
        state_file: directory.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(250).unwrap(),
        checkpoint_heavy_bytes: 0,
    }
}

/// The child: a node that prunes, its wallets and its RPC, among the blocks that `peer` gives.
fn run_child_node(peer: &str, directory: &Path, cache_bytes: u64) {
    let persistence = persistence_in(directory);
    let options = InterfaceOptions {
        rpc_port: Some(ANY_FREE_PORT),
        ..InterfaceOptions::default()
    };
    let launched = launch_interfaces(
        &options,
        ChainName::Regtest,
        ChainWork::ZERO,
        &persistence.state_file,
    )
    .unwrap();
    let port = launched.running.rpc_address.unwrap().port();
    let partial_path = directory.join("rpc-port.partial");
    fs::write(&partial_path, port.to_string()).unwrap();
    fs::rename(&partial_path, directory.join(CHILD_PORT_FILE_NAME)).unwrap();
    let request = SyncRequest {
        chain: ChainName::Regtest,
        peers: PeerSource::Operator(vec![peer.parse().unwrap()]),
        target: SyncTarget::BestChain,
    };
    let sync_options = SyncOptions {
        prune: Some(PruneTarget::of_bytes(150_000)),
        block_file_size: BlockFileSize::FastPrune,
        coins_cache: CoinsCacheBudget::of_bytes(cache_bytes),
        most_unread_bytes: MOST_UNREAD_BYTES,
        ..test_options(2)
    };
    let following = Following {
        follow: FollowOptions {
            until: FollowUntil::Elapsed(FOLLOW_DURATION),
            state_write_interval: FOLLOW_DURATION,
        },
        mempool: Some(launched.mempool),
        binds: Vec::new(),
        interfaces: Some(launched.interfaces),
    };
    let verifier = ScriptVerifier::new();
    // It ends only when killed; an early end fails the parent's waits.
    sync_and_follow_with_state::<PagedUtxoState>(
        &request,
        &persistence,
        &verifier,
        sync_options,
        following,
    )
    .ok();
}

/// A wallet that watches [`WALLET_SCRIPT`] from now on, in the middle of the sync.
fn open_wallet(node: &mut ChildNode) {
    // Without private keys, blank, no passphrase, no reuse, by descriptors, and loaded at each start.
    let created = json!(["watcher", true, true, "", false, true, true]);
    node.call("createwallet", &created);
    let descriptor = format!("raw({WALLET_SCRIPT:x})");
    let checksum = descriptor_checksum(&descriptor);
    let request = json!([[{"desc": format!("{descriptor}#{checksum}"), "timestamp": "now"}]]);
    let imported = node.call("importdescriptors", &request);
    assert_eq!(imported[0]["success"], json!(true), "{imported}");
}

fn height_of_state(directory: &Path) -> u32 {
    let state = PagedUtxoState::open(&persistence_in(directory).chainstate_directory());
    state.unwrap().unwrap().written_tip().height
}

/// The payments `txids`, each once, as a wallet at `tip_height` lists them.
fn expected_payments(txids: &[Txid], tip_height: u32) -> Vec<(String, u64)> {
    let mut expected: Vec<(String, u64)> = txids
        .iter()
        .zip(PAID_AT)
        .map(|(txid, paid_at)| (txid.to_string(), u64::from(tip_height - paid_at + 1)))
        .collect();
    expected.sort();
    expected
}

#[test]
fn derived_a_wallet_ahead_of_its_killed_node_ends_with_every_payment_once() {
    if let (Ok(peer), Ok(directory), Ok(cache_bytes)) = (
        std::env::var(CHILD_PEER_VARIABLE),
        std::env::var(CHILD_DIRECTORY_VARIABLE),
        std::env::var(CHILD_CACHE_VARIABLE),
    ) {
        run_child_node(&peer, Path::new(&directory), cache_bytes.parse().unwrap());
        return;
    }
    let PaidChain { chain, payments } = PaidChain::new();
    let owned = TestDirectory::new("killed-pruned-wallet");
    let directory = owned.path.as_path();
    fs::create_dir_all(directory).unwrap();

    let mut opening = ChildNode::start(directory, &chain, WALLET_OPENED_AT, NO_CACHE_BYTES);
    opening.wait_for_height(WALLET_OPENED_AT);
    open_wallet(&mut opening);
    assert_eq!(opening.balance_sats(), 0);
    drop(opening);

    let mut writing = ChildNode::start(directory, &chain, LAST_STATE_AT, NO_CACHE_BYTES);
    writing.wait_for_height(LAST_STATE_AT);
    assert_eq!(writing.balance_sats(), PAID_SATS[0]);
    writing.stop();
    assert_eq!(height_of_state(directory), LAST_STATE_AT);

    // The state stays there while the wallet follows the blocks.
    let mut ahead = ChildNode::start(directory, &chain, KILLED_AT, LARGE_CACHE_BYTES);
    ahead.wait_for_height(KILLED_AT);
    assert_eq!(ahead.balance_sats(), PAID_SATS[1]);
    drop(ahead);
    assert_eq!(height_of_state(directory), LAST_STATE_AT);

    // Started again, the node stands under its wallet, which one of the two is asked about meanwhile.
    let asked = TestDirectory::new("killed-pruned-wallet-asked");
    copy_directory(directory, &asked.path).unwrap();
    let mut behind = ChildNode::start(&asked.path, &chain, 0, LARGE_CACHE_BYTES);
    let first_height = behind.wait_for_height(LAST_STATE_AT);
    assert_eq!(first_height, u64::from(LAST_STATE_AT));
    assert_eq!(behind.balance_sats(), PAID_SATS[0]);
    drop(behind);

    let expected = expected_payments(&payments, ENDS_AT);
    for started_again in [directory, asked.path.as_path()] {
        let mut caught_up = ChildNode::start(started_again, &chain, ENDS_AT, LARGE_CACHE_BYTES);
        caught_up.wait_for_height(ENDS_AT);
        assert_eq!(caught_up.balance_sats(), PAID_SATS[1] + PAID_SATS[2]);
        assert_eq!(caught_up.payments_received(), expected);
    }
}

/// Nobody asks the wallet anything until the node is at the tip, killed once on the way: the blocks that pay it are
/// pruned long before.
#[test]
fn breaking_a_wallet_nobody_asks_during_the_first_sync_misses_no_payment() {
    let PaidChain { chain, payments } = PaidChain::new();
    let owned = TestDirectory::new("wallet-not-asked");
    let directory = owned.path.as_path();
    let mut opening = ChildNode::start(directory, &chain, WALLET_OPENED_AT, NO_CACHE_BYTES);
    opening.wait_for_height(WALLET_OPENED_AT);
    open_wallet(&mut opening);
    drop(opening);

    let mut on_its_way = ChildNode::start(directory, &chain, HALF_WAY, NO_CACHE_BYTES);
    on_its_way.wait_for_height(HALF_WAY);
    drop(on_its_way);

    let mut arrived = ChildNode::start(directory, &chain, TIP_HEIGHT, NO_CACHE_BYTES);
    arrived.wait_for_height(TIP_HEIGHT);
    assert_eq!(arrived.balance_sats(), PAID_SATS[1] + PAID_SATS[2]);
    assert_eq!(
        arrived.payments_received(),
        expected_payments(&payments, TIP_HEIGHT)
    );
}
