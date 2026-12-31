//! A node that starts again in front of a longer branch: it leaves its chain for the blocks of a better one, never for their headers.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::net::TcpListener;
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin2050_primitives::BlockHash;
use daemon::Daemon;
use serde_json::{Value, json};
use support::rpc_client;
use support::running_node::listener;
use support::scripted_peer::ScriptedPeer;
use support::{CoinbaseClaim, Moment, PeerBehaviour, RegtestChain, serve};

const WITHIN: Duration = Duration::from_secs(120);
/// How long the node is looked at while nothing should change: a start takes it under its tip in a tenth of a second.
const WATCHED: Duration = Duration::from_secs(4);
const POLL: Duration = Duration::from_millis(10);
const SHARED_BLOCKS: u32 = 20;
const OWN_BLOCKS: u32 = 10;
const BRANCH_BLOCKS: u32 = 15;
const OWN_HEIGHT: u32 = SHARED_BLOCKS + OWN_BLOCKS;
/// Beyond a week of missing blocks, the node downloads them as at its first synchronization.
const A_WEEK_OF_BLOCKS: u32 = 1_008;
/// The blocks of these chains are of 2011: the node counts itself as having left its first download all the same.
const ANY_AGE: &str = "-maxtipage=999999999";
/// Each peer of these tests takes one connection.
const FIRST_CALL_IN_V1: &str = "-v2transport=0";
/// What a node says when it heard no peer within the ten seconds that it gives them on a chain for tests: it goes on with its own chain.
const ON_ITS_OWN: &str = "nobody to ask for the chain";
/// What a node says when it goes back from its chain at a start, before it has the blocks of the better one.
const BACK_BEFORE_THE_BLOCKS: &str = "the node goes back there from height";
/// What each start writes first in the log.
const A_START: &str = "bitcoin2050d version";
/// What a node says when it begins to wait for the headers of a peer.
const WAIT_BEGINS: &str = "headers: if no peer gives any";
/// How long it waits for one on a chain for tests before it goes on alone.
const LEAST_SECONDS_ALONE: u64 = 10;
/// What a node says once a peer has answered its greeting.
const PEER_HEARD: &str = "peer connected: version";
/// How long a node that has heard a peer of a better chain may take to go back from its own: it takes less than one second.
const MOST_SECONDS_TO_GO_BACK: u64 = 10;
/// How many times a node is started whose peer is heard too late: on a machine at work, ten seconds may be too short.
const MOST_STARTS: usize = 5;
/// How much a red test shows of the log of its node, and what it leaves out: the calls that it made itself.
const LOG_LINES_SHOWN: usize = 60;
const CALLS_IN_THE_LOG: [&str; 2] = ["[rpc]", "[http]"];

fn shared_chain() -> RegtestChain {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(SHARED_BLOCKS);
    chain
}

fn own_chain() -> RegtestChain {
    let mut chain = shared_chain();
    chain.mine_empty_blocks(OWN_BLOCKS);
    chain
}

/// A branch longer than the chain of the node, whose third block claims what `claim` says.
fn branch_claiming(claim: CoinbaseClaim) -> RegtestChain {
    let mut chain = shared_chain();
    let last_time = chain.blocks.last().unwrap().header.time;
    chain.mine_at_time(last_time + 601);
    chain.mine_empty_blocks(1);
    chain.mine(Vec::new(), claim);
    chain.mine_empty_blocks(BRANCH_BLOCKS - 3);
    chain
}

fn tip_of(chain: &RegtestChain) -> Value {
    json!(chain.tip().block_hash.to_string())
}

/// Starts a node whose only peer is one of `chain` that behaves as `behaviour`.
fn options_with(chain: &RegtestChain, behaviour: PeerBehaviour) -> [String; 3] {
    let (place, _served) = serve(chain, behaviour);
    let connect = format!("-connect={place}");
    [connect, ANY_AGE.to_owned(), FIRST_CALL_IN_V1.to_owned()]
}

fn as_words(options: &[String; 3]) -> [&str; 3] {
    options.each_ref().map(String::as_str)
}

/// A node that has the whole of its own chain.
fn node_on_its_chain(name: &str) -> Daemon {
    let own = own_chain();
    let options = options_with(&own, PeerBehaviour::AnswersPings);
    let mut node = Daemon::start_with(name, &as_words(&options));
    let reached = watch_until(&mut node, WITHIN, &tip_of(&own));
    assert!(reached.has_come);
    node
}

/// What was told of a node while it was looked at.
struct Watched {
    has_come: bool,
    lowest_height: u32,
}

/// Looks at `node` without a rest until it stands on `tip`, or for `longest`.
fn watch_until(node: &mut Daemon, longest: Duration, tip: &Value) -> Watched {
    let deadline = Instant::now() + longest;
    let mut lowest_height = u32::MAX;
    while Instant::now() < deadline {
        let height = node.expect("getblockcount", &json!([])).as_u64().unwrap();
        lowest_height = lowest_height.min(u32::try_from(height).unwrap());
        if node.expect("getbestblockhash", &json!([])) == *tip {
            return Watched {
                has_come: true,
                lowest_height,
            };
        }
        thread::sleep(POLL);
    }
    Watched {
        has_come: false,
        lowest_height,
    }
}

fn times_on_its_own(node: &Daemon) -> usize {
    node.log().matches(ON_ITS_OWN).count()
}

fn wait_for_line(node: &Daemon, line: &str) {
    let deadline = Instant::now() + WITHIN;
    while !node.log().contains(line) {
        assert!(Instant::now() < deadline, "never told: {line}");
        thread::sleep(POLL);
    }
}

/// The end of the log of `node`: why it did not do what was awaited.
fn end_of_log(node: &Daemon) -> String {
    let log = node.log();
    let is_a_call = |line: &&str| CALLS_IN_THE_LOG.iter().any(|call| line.contains(call));
    let told: Vec<&str> = log.lines().filter(|line| !is_a_call(line)).collect();
    let first_shown = told.len().saturating_sub(LOG_LINES_SHOWN);
    told[first_shown..].join("\n")
}

/// The log of `node` since its last start.
fn log_of_last_start(node: &Daemon) -> String {
    let log = node.log();
    let last_start = log.rfind(A_START).unwrap_or(0);
    log[last_start..].to_owned()
}

/// The time of day, in seconds, that the line of the log starts with: `2027-01-31T23:59:59Z`.
fn time_of_day_of(line: &str) -> u64 {
    let (_day, time) = line.split_once('T').unwrap();
    let clock = time.split_once('Z').unwrap().0.split(':');
    clock.fold(0, |seconds, part| {
        seconds * 60 + part.parse::<u64>().unwrap()
    })
}

/// The seconds from the time of day `earlier` to `later`, less than one day after it, whose whole days do not count.
fn seconds_between(earlier: u64, later: u64) -> u64 {
    const SECONDS_OF_A_DAY: u64 = 24 * 60 * 60;
    (later + SECONDS_OF_A_DAY - earlier) % SECONDS_OF_A_DAY
}

/// Checks that `node`, which has just gone back from its chain, did it soon after it heard a peer. Its start is not counted, nor the time that the peer took: both are long
/// on a machine at work.
fn assert_went_back_at_once(node: &Daemon) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let log = log_of_last_start(node);
    let Some(heard) = log.lines().find(|line| line.contains(PEER_HEARD)) else {
        // It went back without a peer.
        return;
    };
    let seconds_taken = seconds_between(time_of_day_of(heard), now.as_secs());
    assert!(
        seconds_taken <= MOST_SECONDS_TO_GO_BACK,
        "the node went back {seconds_taken} seconds after it heard its peer:\n{}",
        end_of_log(node)
    );
}

/// Checks that `node`, which goes on with its own chain, had heard no peer when it said so, and had waited for one as long as it should: by its own log, whose lines are of
/// the seconds when they were written.
fn assert_was_alone(node: &Daemon) {
    let log = log_of_last_start(node);
    let time_of = |said: &str| {
        let line = log.lines().find(|line| line.contains(said));
        time_of_day_of(line.unwrap_or_else(|| panic!("never told: {said}:\n{log}")))
    };
    let seconds_waited = seconds_between(time_of(WAIT_BEGINS), time_of(ON_ITS_OWN));
    assert!(
        seconds_waited >= LEAST_SECONDS_ALONE,
        "the node went on alone after {seconds_waited} seconds:\n{}",
        end_of_log(node)
    );
    let until_alone = log.split(ON_ITS_OWN).next().unwrap_or_default();
    assert!(
        !until_alone.contains(PEER_HEARD),
        "the node went on alone, and it had heard a peer:\n{}",
        end_of_log(node)
    );
}

/// Whether `node` leaves its own chain, which it does at once; not when it goes on with it for want of a peer, as it said `times_alone_before` times until its
/// last start.
fn goes_back(node: &mut Daemon, times_alone_before: usize) -> bool {
    let deadline = Instant::now() + WITHIN;
    while node.expect("getblockcount", &json!([])).as_u64().unwrap() >= u64::from(OWN_HEIGHT) {
        if times_on_its_own(node) > times_alone_before {
            assert_was_alone(node);
            return false;
        }
        assert!(
            Instant::now() < deadline,
            "the node never went back:\n{}",
            end_of_log(node)
        );
        thread::sleep(POLL);
    }
    assert_went_back_at_once(node);
    true
}

/// Starts `node` again on its files changed by `change`, in front of a peer that keeps the blocks of `branch` back but the first two, and
/// waits until it goes back from its own chain. When that peer is heard too late, the node keeps its chain: it is started once more.
fn restart_until_it_goes_back(node: &mut Daemon, branch: &RegtestChain, change: impl Fn()) {
    for _start in 0..MOST_STARTS {
        let times_alone_before = times_on_its_own(node);
        let keeper = options_with(branch, PeerBehaviour::StopsAt(SHARED_BLOCKS + 3));
        node.restart_after(&as_words(&keeper), &change);
        if goes_back(node, times_alone_before) {
            return;
        }
    }
    panic!("no peer was heard in time in {MOST_STARTS} starts");
}

/// That `node` stands on its own chain for as long as it is looked at.
fn assert_keeps_its_chain(node: &mut Daemon) {
    let nothing_else = json!("no block");
    let watched = watch_until(node, WATCHED, &nothing_else);
    assert_eq!(watched.lowest_height, OWN_HEIGHT);
    assert_eq!(
        node.expect("getbestblockhash", &json!([])),
        tip_of(&own_chain())
    );
}

/// Its only peer gives the first two blocks of the branch and keeps the others: that is no better chain. Another peer gives them
/// all, and the node goes over in one go.
#[test]
fn breaking_a_branch_whose_blocks_are_kept_back_takes_nothing_off_the_chain() {
    let branch = branch_claiming(CoinbaseClaim::Subsidy);
    let mut node = node_on_its_chain("start-withheld");

    let keeper = options_with(&branch, PeerBehaviour::StopsAt(SHARED_BLOCKS + 3));
    node.restart(&as_words(&keeper));

    assert_keeps_its_chain(&mut node);
    let (giver, _served) = serve(&branch, PeerBehaviour::AnswersPings);
    node.expect("addnode", &json!([giver.to_string(), "onetry"]));
    let watched = watch_until(&mut node, WITHIN, &tip_of(&branch));
    assert!(watched.has_come);
    assert_eq!(watched.lowest_height, OWN_HEIGHT);
}

/// Killed between the headers of the branch and its blocks, the node has lost none of its own.
#[test]
fn derived_a_node_killed_in_front_of_the_branch_still_has_its_chain() {
    let branch = branch_claiming(CoinbaseClaim::Subsidy);
    let mut node = node_on_its_chain("start-killed");
    let first = options_with(&branch, PeerBehaviour::StopsAt(SHARED_BLOCKS + 3));
    node.restart(&as_words(&first));
    let second = options_with(&branch, PeerBehaviour::StopsAt(SHARED_BLOCKS + 3));

    node.restart_after_a_kill(&as_words(&second));

    assert_keeps_its_chain(&mut node);
}

/// Gives the blocks of `branch` to whoever calls `listener`, and the one of `false_block` once told to.
fn give_the_false_block_when_told(
    listener: &TcpListener,
    branch: &RegtestChain,
    false_block: BlockHash,
    told: &Receiver<()>,
) {
    let mut peer = ScriptedPeer::accept(listener, branch);
    peer.withheld = Some(false_block);
    while told.try_recv().is_err() {
        peer.serve_once();
    }
    peer.withheld = None;
    peer.give_block(false_block);
    peer.serve_until(WITHIN, |peer| peer.is_closed);
}

/// The branch has more work and a false block under its end: the chain of the node stays as it was while that block is awaited, and
/// once it is judged.
#[test]
fn breaking_a_false_block_in_the_branch_takes_nothing_off_the_chain() {
    let branch = branch_claiming(CoinbaseClaim::OneSatoshiTooMany);
    let false_block = branch.tip_at(SHARED_BLOCKS + 3).block_hash;
    let mut node = node_on_its_chain("start-false-branch");
    let (listener, liar) = listener();
    let (may_give, told) = channel();
    // It ends with the node, or with the program of the tests.
    thread::spawn(move || give_the_false_block_when_told(&listener, &branch, false_block, &told));

    let connect = format!("-connect={liar}");
    node.restart(&[connect.as_str(), ANY_AGE, FIRST_CALL_IN_V1]);

    assert_keeps_its_chain(&mut node);
    may_give.send(()).unwrap();
    wait_for_line(&node, "bad-cb-amount");
    assert_keeps_its_chain(&mut node);
}

/// The blocks of the branch are all given: the node goes over, from its own tip to the other.
#[test]
fn passing_a_branch_that_is_given_whole_is_followed() {
    let branch = branch_claiming(CoinbaseClaim::Subsidy);
    let mut node = node_on_its_chain("start-given");

    let giver = options_with(&branch, PeerBehaviour::AnswersPings);
    node.restart(&as_words(&giver));

    let watched = watch_until(&mut node, WITHIN, &tip_of(&branch));
    assert!(watched.has_come);
    assert!(watched.lowest_height >= OWN_HEIGHT);
}

/// The list of the orders names a block of its own chain that is still in its coins, as after a copy put back: the node goes back from the
/// chain refused, though the blocks of the other branch are kept from it.
#[test]
fn neutral_a_node_goes_back_at_once_from_a_chain_that_its_orders_refuse() {
    let branch = branch_claiming(CoinbaseClaim::Subsidy);
    let mut node = node_on_its_chain("start-refused");
    let first_refused = own_chain().tip_at(SHARED_BLOCKS + 5).block_hash;
    let list = node.directory.join("regtest/invalidated-blocks.json");
    let orders = json!({ "invalidated_blocks": [first_refused.to_string()] });

    restart_until_it_goes_back(&mut node, &branch, || {
        std::fs::write(&list, orders.to_string()).unwrap();
    });

    let watched = watch_until(&mut node, WATCHED, &json!("no block"));
    assert!(watched.lowest_height >= SHARED_BLOCKS);
    let height = node.expect("getblockcount", &json!([])).as_u64().unwrap();
    assert!(height < u64::from(SHARED_BLOCKS + 5));
}

/// The same list, on a node that has nobody to ask: it goes back under the block refused all the same, and has its chain again once the order is taken back.
#[test]
fn breaking_a_node_alone_goes_back_under_a_block_that_its_orders_refuse() {
    let mut node = node_on_its_chain("start-refused-alone");
    let own = own_chain();
    let refused_height = SHARED_BLOCKS + 5;
    let refused = json!(own.tip_at(refused_height).block_hash.to_string());
    let under_it = json!(own.tip_at(refused_height - 1).block_hash.to_string());
    let list = node.directory.join("regtest/invalidated-blocks.json");
    let orders = json!({ "invalidated_blocks": [refused] });

    node.restart_after(&["-connect=0", ANY_AGE], || {
        std::fs::write(&list, orders.to_string()).unwrap();
    });

    assert!(watch_until(&mut node, WITHIN, &under_it).has_come);
    let tips = node.expect("getchaintips", &json!([]));
    let refused_tip = json!(own.tip().block_hash.to_string());
    let of_the_refused = tips
        .as_array()
        .unwrap()
        .iter()
        .find(|tip| tip["hash"] == refused_tip);
    assert_eq!(of_the_refused.unwrap()["status"], "invalid");
    node.expect("reconsiderblock", &json!([refused]));
    assert!(watch_until(&mut node, WITHIN, &refused_tip).has_come);
}

fn is_in_its_initial_download(node: &mut Daemon) -> bool {
    let chain = node.expect("getblockchaininfo", &json!([]));
    chain["initialblockdownload"].as_bool().unwrap()
}

/// A branch of `missing_blocks` above the blocks that the node shares with it.
fn branch_missing(missing_blocks: u32) -> RegtestChain {
    let mut chain = shared_chain();
    let last_time = chain.blocks.last().unwrap().header.time;
    chain.mine_at_time(last_time + 601);
    chain.mine_empty_blocks(missing_blocks - 1);
    chain
}

/// A week of blocks is missing, and they are kept back: the node keeps its chain.
#[test]
fn derived_a_week_of_missing_blocks_takes_nothing_off_the_chain() {
    let branch = branch_missing(A_WEEK_OF_BLOCKS);
    let mut node = node_on_its_chain("start-week");

    let keeper = options_with(&branch, PeerBehaviour::StopsAt(SHARED_BLOCKS + 3));
    node.restart(&as_words(&keeper));

    assert_keeps_its_chain(&mut node);
    assert!(!is_in_its_initial_download(&mut node));
}

/// One more block is missing: the node goes back at once, to download them as fast as at its first synchronization. It says so to
/// whoever asks, until it has as much work as before.
#[test]
fn inverse_a_node_that_lacks_more_than_a_week_goes_back_and_says_that_it_downloads() {
    let branch = branch_missing(A_WEEK_OF_BLOCKS + 1);
    let mut node = node_on_its_chain("start-more-than-a-week");
    assert!(!is_in_its_initial_download(&mut node));

    restart_until_it_goes_back(&mut node, &branch, || {});

    assert!(node.log().contains(BACK_BEFORE_THE_BLOCKS));
    assert!(is_in_its_initial_download(&mut node));
    let (giver, _served) = serve(&branch, PeerBehaviour::AnswersPings);
    node.expect("addnode", &json!([giver.to_string(), "onetry"]));
    let watched = watch_until(&mut node, WITHIN, &tip_of(&branch));
    assert!(watched.has_come);
    assert!(!is_in_its_initial_download(&mut node));
}

/// Its peer takes the call and says nothing: at every start, the node gives it all its time before it goes on alone. Several nodes at once, for one that would wait at some of
/// its starts only.
#[test]
fn breaking_no_start_goes_on_alone_before_the_time_of_its_peers() {
    const STARTS: usize = 6;
    let own = own_chain();
    thread::scope(|scope| {
        for number in 0..STARTS {
            let own = &own;
            scope.spawn(move || {
                let mut node = node_on_its_chain(&format!("start-patient-{number}"));
                let times_alone_before = times_on_its_own(&node);
                let is_alone = Moment::to_come();
                let silent = options_with(own, PeerBehaviour::ConnectsOnce(is_alone));
                node.restart(&as_words(&silent));

                assert!(!goes_back(&mut node, times_alone_before));
                is_alone.tell();
            });
        }
    });
}

/// The same blocks are missing, and their peer says a word only once the node went on without it: the node keeps its chain until it has
/// the blocks of a better one.
#[test]
fn neutral_a_peer_heard_too_late_takes_nothing_off_the_chain() {
    let branch = branch_missing(A_WEEK_OF_BLOCKS + 1);
    let mut node = node_on_its_chain("start-heard-late");
    let times_alone_before = times_on_its_own(&node);
    let is_alone = Moment::to_come();
    let late = options_with(&branch, PeerBehaviour::ConnectsOnce(is_alone));
    node.restart(&as_words(&late));

    assert!(!goes_back(&mut node, times_alone_before));
    is_alone.tell();

    let first_height = SHARED_BLOCKS + 1;
    let first_of_the_branch = json!(branch.tip_at(first_height).block_hash.to_string());
    let deadline = Instant::now() + WITHIN;
    while node.expect("getblockhash", &json!([first_height])) != first_of_the_branch {
        assert!(Instant::now() < deadline, "the node never went over");
        thread::sleep(POLL);
    }
    assert!(!node.log().contains(BACK_BEFORE_THE_BLOCKS));
}
