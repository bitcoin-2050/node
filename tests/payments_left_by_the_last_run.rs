//! A node whose coins are older than its block files connects its own blocks first, then takes back the payments that waited when it
//! stopped: one of them may spend the coins of those blocks, a reward of its wallet for instance.

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bitcoin2050::archive::served_history::ServedHistory;
use bitcoin2050::chain::ChainName;
use bitcoin2050::follow::{
    FollowOptions, FollowSetup, FollowUntil, Following, NodeInterfaces, StopRequest,
    sync_and_follow_with_local_addresses,
};
use bitcoin2050::local_address::LocalAddressPolicy;
use bitcoin2050::mempool::Mempool;
use bitcoin2050::mempool::options::MempoolOptions;
use bitcoin2050::mempool::persistence::{StoredTransaction, read_mempool_file, write_mempool_file};
use bitcoin2050::mempool::service::SharedMempool;
use bitcoin2050::mempool_runtime::MempoolRuntime;
use bitcoin2050::mining::{MiningService, TemplateRequest};
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::services::chain_view::PublishedChain;
use bitcoin2050::services::requests::LocalRequests;
use bitcoin2050::sync::{PeerSource, Persistence, SyncRequest, SyncTarget};
use bitcoin2050_consensus::{AncestorHeader, UnixTimeSeconds};
use bitcoin2050_primitives::{Transaction, TransactionEncoding};
use bitcoin2050_validation::ScriptVerifier;
use daemon::Daemon;
use serde_json::{Value, json};
use support::{rpc_client, test_options};

const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// A reward for each of the two wallets, then what makes them old enough to be spent.
const BLOCK_COUNT: u32 = 102;
const WAIT_MS: u64 = 60_000;
const PATIENCE: Duration = Duration::from_secs(60);
/// Each look is a connection, that the system keeps for half a minute once it is over.
const POLL: Duration = Duration::from_millis(200);
/// Refused, each after a look at its signature: together, they keep a node busy for some seconds, much longer than a call or two.
const REFUSED_PAYMENTS: usize = 5_000;
/// Long enough for a writing that should not be to be seen.
const A_WHILE: Duration = Duration::from_millis(500);
const COINS_IN_MEMORY: [&str; 3] = ["-connect=0", "-fallbackfee=0.0002", "-utxo-state=memory"];
/// The node of a pool: with a wallet, the command that makes a block first waits for the payments that this wallet may have to send again.
const COINS_IN_MEMORY_WITHOUT_A_WALLET: [&str; 3] =
    ["-connect=0", "-nowallet", "-utxo-state=memory"];
/// The node has none in this form: it makes its chain again from the first block, from its own files.
const COINS_ON_DISK: [&str; 3] = ["-connect=0", "-fallbackfee=0.0002", "-utxo-state=disk"];
const COINS_ON_DISK_WITHOUT_THE_FILE_OF_PAYMENTS: [&str; 4] = [
    "-connect=0",
    "-fallbackfee=0.0002",
    "-utxo-state=disk",
    "-persistmempool=0",
];

/// A new wallet of `node`, the only one open, that is given the reward of a block.
fn wallet_with_a_reward(node: &mut Daemon, wallet: &str) {
    node.expect("createwallet", &json!([wallet]));
    let address = node.expect("getnewaddress", &json!([]));
    node.expect("generatetoaddress", &json!([1, address]));
}

/// A payment that the only wallet open in `node` makes with its reward.
fn payment_of_the_reward(node: &mut Daemon) -> String {
    let sent = node.expect("sendtoaddress", &json!([ANYBODY, 1.5]));
    sent.as_str().unwrap().to_owned()
}

/// A node with two payments that wait for a block: that of its wallet, and that of a wallet it does not open.
struct TwoPayments {
    node: Daemon,
    own: String,
    of_a_stranger: String,
}

fn node_with_two_payments(name: &str) -> TwoPayments {
    let mut node = Daemon::start_with(name, &COINS_IN_MEMORY);
    wallet_with_a_reward(&mut node, "stranger");
    node.expect("unloadwallet", &json!(["stranger"]));
    wallet_with_a_reward(&mut node, "miner");
    node.expect("generatetoaddress", &json!([100, ANYBODY]));
    let own = payment_of_the_reward(&mut node);
    node.expect("unloadwallet", &json!(["miner"]));
    node.expect("loadwallet", &json!(["stranger"]));
    let of_a_stranger = payment_of_the_reward(&mut node);
    node.expect("unloadwallet", &json!(["stranger"]));
    node.expect("loadwallet", &json!(["miner", true]));
    TwoPayments {
        node,
        own,
        of_a_stranger,
    }
}

/// Waits until `node` has its whole chain again and says that its payments are back.
fn wait_for_the_last_run(node: &mut Daemon) {
    wait_for_the_last_run_at(node, BLOCK_COUNT);
}

fn wait_for_the_last_run_at(node: &mut Daemon, height: u32) {
    let reached = node.expect("waitforblockheight", &json!([height, WAIT_MS]));
    assert_eq!(reached["height"], height);
    let started = Instant::now();
    while node.expect("getmempoolinfo", &json!([]))["loaded"] != json!(true) {
        assert!(started.elapsed() < PATIENCE, "the payments never came back");
        std::thread::sleep(POLL);
    }
}

fn is_waiting(node: &mut Daemon, txid: &str) -> bool {
    let waiting = node.expect("getrawmempool", &json!([]));
    waiting.as_array().unwrap().contains(&json!(txid))
}

/// The first line of what the wallet says of the payment `txid`.
fn said_of(node: &mut Daemon, txid: &str) -> Value {
    node.expect("gettransaction", &json!([txid]))["details"][0].clone()
}

/// How many coins the wallet offers to spend.
fn coins_offered(node: &mut Daemon) -> usize {
    let offered = node.expect("listunspent", &json!([0]));
    offered.as_array().unwrap().len()
}

/// Both payments wait again, and the wallet still holds its own for sent: its coin is offered to nobody else.
#[test]
fn passing_the_payments_of_rewards_wait_again_once_the_chain_is_made_again() {
    let mut left = node_with_two_payments("last-run-back");
    let node = &mut left.node;

    node.restart(&COINS_ON_DISK);
    wait_for_the_last_run(node);

    assert!(is_waiting(node, &left.own));
    assert!(is_waiting(node, &left.of_a_stranger));
    assert_eq!(said_of(node, &left.own)["abandoned"], json!(false));
    assert_eq!(
        coins_offered(node),
        1,
        "the change of the payment, and it alone"
    );
    assert!(
        node.log().contains("2 succeeded, 0 failed"),
        "{}",
        node.log()
    );
}

/// The next block takes them, and the wallet sees its own there.
#[test]
fn inverse_the_payments_brought_back_enter_the_next_block() {
    let mut left = node_with_two_payments("last-run-mined");
    let node = &mut left.node;
    node.restart(&COINS_ON_DISK);
    wait_for_the_last_run(node);

    node.expect("generatetoaddress", &json!([1, ANYBODY]));

    assert_eq!(node.expect("getmempoolinfo", &json!([]))["size"], json!(0));
    let own = node.expect("gettransaction", &json!([left.own]));
    assert_eq!(own["confirmations"], json!(1));
}

/// Nobody kept the payments: that of the stranger is gone. The wallet gives its own to the mempool again, or gives it up when it looked at the chain
/// before the reward was back in it: never both, and never neither.
#[test]
fn neutral_without_their_file_the_payment_of_the_wallet_is_sent_or_given_up() {
    let mut left = node_with_two_payments("last-run-not-kept");
    let node = &mut left.node;

    node.restart(&COINS_ON_DISK_WITHOUT_THE_FILE_OF_PAYMENTS);
    wait_for_the_last_run(node);

    let is_given_up = said_of(node, &left.own)["abandoned"] == json!(true);
    assert_ne!(is_given_up, is_waiting(node, &left.own));
    assert!(!is_waiting(node, &left.of_a_stranger));
    assert_eq!(
        coins_offered(node),
        1,
        "the change of the payment, or the reward"
    );
}

/// A node on the directory of another, its coins to be made again on the disk.
struct Rerun<'directory> {
    directory: &'directory Path,
    mempool: MempoolRuntime,
    mining: Option<Arc<MiningService>>,
    until: FollowUntil,
}

/// Runs it; the height where it stops.
fn run(rerun: Rerun<'_>) -> u32 {
    let Rerun {
        directory,
        mempool,
        mining,
        until,
    } = rerun;
    let interfaces = NodeInterfaces {
        chain: PublishedChain::new(ChainName::Regtest, None),
        requests: LocalRequests::new(),
        mining,
        notifications: Vec::new(),
    };
    let request = SyncRequest {
        chain: ChainName::Regtest,
        peers: PeerSource::Operator(Vec::new()),
        target: SyncTarget::BestChain,
    };
    let persistence = Persistence {
        blocks_root: None,
        state_file: directory.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(250).unwrap(),
        checkpoint_heavy_bytes: 0,
    };
    let setup = FollowSetup {
        following: Following {
            follow: FollowOptions {
                until,
                state_write_interval: PATIENCE,
            },
            mempool: Some(mempool),
            binds: Vec::new(),
            interfaces: Some(interfaces),
        },
        local_addresses: LocalAddressPolicy::default(),
        chainstate_share: None,
        served_history: ServedHistory::default(),
        pending_state: None,
    };
    let verifier = ScriptVerifier::new();
    let report = sync_and_follow_with_local_addresses::<PagedUtxoState>(
        &request,
        &persistence,
        &verifier,
        test_options(2),
        setup,
    );
    report.unwrap().tip.height
}

/// A node that stops as soon as it looks whether to: the height that it had reached.
fn start_and_stop_at_once(directory: &Path) -> u32 {
    run(Rerun {
        directory,
        mempool: MempoolRuntime::with_options(MempoolOptions::default()),
        mining: None,
        until: FollowUntil::Elapsed(Duration::ZERO),
    })
}

/// Asks `mining` for work, as a pool does; what it answers changes nothing here.
fn ask_for_work(mining: &MiningService) {
    let request = TemplateRequest {
        now: UnixTimeSeconds::new(0),
        client_rules: vec!["segwit".to_owned()],
    };
    let nobody_before: Vec<AncestorHeader> = Vec::new();
    mining.template_json(&request, &nobody_before).ok();
}

/// It does not stop: one that is killed would find them all the same. Nobody asks for work at first, and the disk is left alone.
#[test]
fn passing_a_node_that_is_mined_on_writes_its_payments_while_it_runs() {
    let mut left = node_with_two_payments("last-run-written");
    let directory = left.node.directory.join("regtest");
    let file = directory.join("mempool.dat");

    left.node.restart_after(&COINS_ON_DISK, || {
        let written_by_the_last_run = std::fs::read(&file).unwrap();
        // Each writing has a key of its own: the same payments never give the same bytes.
        let is_written_again = || std::fs::read(&file).unwrap() != written_by_the_last_run;
        let shared = SharedMempool::new(Mempool::new(MempoolOptions::default()));
        let mining = Arc::new(MiningService::new(ChainName::Regtest, Some(shared.clone())));
        let stop = StopRequest::new();
        let rerun = Rerun {
            directory: &directory,
            mempool: MempoolRuntime::new(shared.clone(), None).written_every(Duration::ZERO),
            mining: Some(Arc::clone(&mining)),
            until: FollowUntil::StopRequested {
                stop: stop.clone(),
                within: PATIENCE,
            },
        };
        std::thread::scope(|scope| {
            let running = scope.spawn(|| run(rerun));
            wait_until("the payments are back", || shared.read().len() == 2);
            std::thread::sleep(A_WHILE);
            assert!(!is_written_again());

            ask_for_work(&mining);

            wait_until("the file is written again", is_written_again);
            let kept = read_mempool_file(&file).unwrap().unwrap();
            assert_eq!(kept.transactions.len(), 2);
            stop.request();
            running.join().unwrap();
        });
    });
    wait_for_the_last_run(&mut left.node);

    assert!(is_waiting(&mut left.node, &left.own));
}

fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let give_up_at = Instant::now() + PATIENCE;
    while !condition() {
        assert!(Instant::now() < give_up_at, "{what}");
        std::thread::sleep(POLL);
    }
}

/// The node is stopped before all its blocks are connected again: the file of the payments is left as it was, for the next start.
#[test]
fn breaking_a_node_stopped_before_its_blocks_are_back_leaves_the_file_of_payments() {
    const MOST_STARTS: usize = 10;
    let mut left = node_with_two_payments("last-run-stopped");
    let directory = left.node.directory.join("regtest");
    let file = directory.join("mempool.dat");

    left.node.restart_after(&COINS_ON_DISK, || {
        let written = std::fs::read(&file).unwrap();
        let is_stopped_before = (0..MOST_STARTS).any(|_| {
            let height = start_and_stop_at_once(&directory);
            if height == BLOCK_COUNT {
                // Its disk was faster than its first look: it is put back as it was, and starts once more.
                std::fs::remove_dir_all(directory.join("chainstate")).unwrap();
                std::fs::write(&file, &written).unwrap();
            }
            height < BLOCK_COUNT
        });
        assert!(is_stopped_before, "it had every block at each stop");
        assert_eq!(std::fs::read(&file).unwrap(), written);
    });
    wait_for_the_last_run(&mut left.node);

    assert!(is_waiting(&mut left.node, &left.own));
    assert!(is_waiting(&mut left.node, &left.of_a_stranger));
}

/// `payment` with a satoshi less to who is paid: the signature is that of another payment.
fn altered(payment: &StoredTransaction) -> StoredTransaction {
    let mut transaction = Transaction::clone(&payment.transaction);
    transaction.outputs[0].value.0 -= 1;
    let raw_bytes = transaction.encode(TransactionEncoding::WithWitness);
    StoredTransaction {
        transaction: Arc::new(transaction),
        raw_bytes: Arc::new(raw_bytes),
        ..payment.clone()
    }
}

/// Makes the way back of the two payments in `file` a long one: the second comes behind many that the node refuses.
fn put_refused_payments_between(file: &Path) {
    let mut stored = read_mempool_file(file).unwrap().unwrap();
    let last = stored.transactions.pop().unwrap();
    let refused = altered(&last);
    let many = std::iter::repeat_n(refused, REFUSED_PAYMENTS);
    stored.transactions.extend(many);
    stored.transactions.push(last);
    write_mempool_file(&stored, file).unwrap();
}

/// A node that started again and has one of its two payments: the other is on its way.
fn node_with_one_payment_back(name: &str, options: &[&str]) -> TwoPayments {
    let mut left = node_with_two_payments(name);
    let file = left.node.directory.join("regtest").join("mempool.dat");
    let node = &mut left.node;
    node.restart_after(options, || put_refused_payments_between(&file));
    let started = Instant::now();
    while node.expect("getmempoolinfo", &json!([]))["size"] == json!(0) {
        assert!(started.elapsed() < PATIENCE, "no payment came back");
        std::thread::sleep(POLL);
    }
    left
}

fn has_them_all_back(node: &mut Daemon) -> bool {
    node.expect("getmempoolinfo", &json!([]))["loaded"] == json!(true)
}

/// A pool gives its block to a node that has just started: its miners do not wait for the payments.
#[test]
fn passing_a_block_is_taken_while_the_payments_are_on_their_way_back() {
    let mut left = node_with_one_payment_back("last-run-block", &COINS_IN_MEMORY_WITHOUT_A_WALLET);
    let node = &mut left.node;

    let found = node.expect("generatetoaddress", &json!([1, ANYBODY]));

    assert_eq!(
        node.expect("getblockcount", &json!([])),
        json!(BLOCK_COUNT + 1)
    );
    assert!(
        !has_them_all_back(node),
        "the block waited for the payments"
    );
    wait_for_the_last_run_at(node, BLOCK_COUNT + 1);
    // The work of the block may be older than the first payment that came back.
    let block = node.expect("getblock", &json!([found[0]]));
    let in_the_block = block["tx"].as_array().unwrap();
    for payment in [&left.own, &left.of_a_stranger] {
        assert!(is_waiting(node, payment) || in_the_block.contains(&json!(payment)));
    }
}

/// The node is stopped in the middle: the payments that were still to come are not lost.
#[test]
fn breaking_a_node_stopped_while_its_payments_come_back_loses_none() {
    let mut left = node_with_one_payment_back("last-run-cut", &COINS_IN_MEMORY);
    let file = left.node.directory.join("regtest").join("mempool.dat");
    let written = std::fs::read(&file).unwrap();
    assert!(!has_them_all_back(&mut left.node));

    left.node.restart_after(&COINS_IN_MEMORY, || {
        assert!(std::fs::read(&file).unwrap() == written, "the file changed");
    });
    wait_for_the_last_run(&mut left.node);

    assert!(is_waiting(&mut left.node, &left.own));
    assert!(is_waiting(&mut left.node, &left.of_a_stranger));
}

/// A wallet put back from an older copy may have a payment that its owner replaced since: the file has the other one, and speaks first.
#[test]
fn breaking_a_wallet_gives_nothing_again_before_the_payments_are_back() {
    let mut left = node_with_one_payment_back("last-run-wallet", &COINS_IN_MEMORY);
    let node = &mut left.node;

    // The wallet gives its payments before it says what it has.
    node.expect("getbalance", &json!([]));
    wait_for_the_last_run(node);

    assert!(is_waiting(node, &left.own));
    let log = node.log();
    let came_back = log.lines().find(|line| line.contains("Imported mempool"));
    let came_back = came_back.unwrap_or(&log);
    assert!(came_back.contains(" 0 already there"), "{came_back}");
}

/// A few payments are all there at the first answer of the node: whoever asks it for a block at once finds them in it.
#[test]
fn neutral_the_first_block_asked_after_a_start_holds_the_few_payments_that_waited() {
    let mut left = node_with_two_payments("last-run-few");
    let node = &mut left.node;

    node.restart(&COINS_IN_MEMORY);
    node.expect("generatetoaddress", &json!([1, ANYBODY]));

    let waiting = node.expect("getrawmempool", &json!([]));
    assert_eq!(waiting, json!([]));
}
