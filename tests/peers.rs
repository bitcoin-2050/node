//! The node syncing from several peers at once.

mod support;

use std::num::NonZeroUsize;
use std::time::Duration;

use bitcoin2050::block_download::{DownloadError, DownloadOptions};
use bitcoin2050::chain_work::{ChainWork, LowWorkGuard};
use bitcoin2050::header_sync::HeaderSyncError;
use bitcoin2050::misbehaviour::DropCause;
use bitcoin2050::peer::PeerError;
use bitcoin2050::peer_endpoint::PeerEndpoint;
use bitcoin2050::peer_pool::Discouragement;
use bitcoin2050::sync::{SyncError, SyncOptions, SyncTarget, SyncedChain, sync_from_peer};
use bitcoin2050_p2p::constants::MAX_HEADERS_PER_MESSAGE;
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_validation::ScriptVerifier;
use support::{
    AskedFor, ConnectedInOrder, Moment, PeerBehaviour, PeerRecord, RaceInOrder, RegtestChain,
    expected_coins, regtest_request_from_peers, serve, serve_together, synced_coins, test_options,
};

/// Syncs `chain` up to `tip` from one test peer per behaviour, offered in that order; the first may
/// serve another chain.
fn sync_from_peers(
    chain: &RegtestChain,
    first_peer_chain: Option<&RegtestChain>,
    behaviours: &[PeerBehaviour],
    options: &SyncOptions,
) -> (Result<SyncedChain, SyncError>, Vec<PeerRecord>) {
    let mut addresses = Vec::new();
    let mut served = Vec::new();
    for (index, behaviour) in behaviours.iter().enumerate() {
        let served_chain = match first_peer_chain {
            Some(lagging) if index == 0 => lagging,
            _ => chain,
        };
        let (address, peer) = serve(served_chain, *behaviour);
        addresses.push(address);
        served.push(peer);
    }
    let verifier = ScriptVerifier::new();
    let request = regtest_request_from_peers(addresses, chain.tip());
    let synced = sync_from_peer(&request, None, &verifier, *options);
    let records = served.into_iter().map(support::ServedPeer::join).collect();
    (synced, records)
}

/// A small window, so that one peer holding a block back fills it: four blocks per peer, eight in
/// all.
fn small_window_options() -> SyncOptions {
    let mut options = test_options(2);
    options.download = DownloadOptions::new(
        NonZeroUsize::new(8).unwrap(),
        NonZeroUsize::new(4).unwrap(),
        Duration::from_secs(60),
    );
    options
}

#[test]
fn passing_three_peers_share_the_blocks_and_the_set_is_the_chains() {
    let chain = RegtestChain::with_spends();
    let (addresses, served): (Vec<_>, Vec<_>) = serve_together(&chain, &[PeerBehaviour::Honest; 3])
        .into_iter()
        .unzip();
    let request = regtest_request_from_peers(addresses, chain.tip());

    let synced = sync_from_peer(&request, None, &ScriptVerifier::new(), test_options(4)).unwrap();

    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    for peer in served {
        let record = peer.join();
        assert!(record.sent_block_count > 0, "every peer serves some blocks");
    }
    assert_eq!(synced.dropped_peers, Vec::new());
}

/// The second peer stops sending at block 20 and holds the window back: the first peer brings its
/// blocks. Two waits run: past one its blocks are asked of the first peer, past the other it is
/// left, without discouragement; whichever ends first, the download goes on.
#[test]
fn breaking_a_peer_that_stalls_the_window_has_its_blocks_brought_by_another() {
    let chain = RegtestChain::with_spends();
    let behaviours = [PeerBehaviour::Honest, PeerBehaviour::StopsAt(20)];

    let (synced, _) = sync_from_peers(&chain, None, &behaviours, &small_window_options());

    let synced = synced.unwrap();
    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    assert!(synced.dropped_peers.len() <= 1);
    for dropped in &synced.dropped_peers {
        assert!(matches!(
            dropped.cause,
            DropCause::Download(DownloadError::Stalling { .. })
        ));
        assert_eq!(dropped.discouragement, Discouragement::DisconnectOnly);
    }
}

/// The first peer's chain ends at block 40, below the tip: the headers come from the second peer,
/// and the first is left for it.
#[test]
fn breaking_a_header_peer_whose_chain_falls_short_is_replaced_by_the_next_one() {
    let chain = RegtestChain::with_spends();
    let lagging = chain.first_blocks(41);
    let behaviours = [PeerBehaviour::Honest, PeerBehaviour::Honest];
    let mut options = test_options(2);
    options.outbound_peers = NonZeroUsize::MIN;

    let (synced, _) = sync_from_peers(&chain, Some(&lagging), &behaviours, &options);

    let synced = synced.unwrap();
    assert_eq!(synced.tip, chain.tip());
    assert!(matches!(
        synced.dropped_peers[0].cause,
        DropCause::Headers(HeaderSyncError::PeerChainEndsBeforeTip {
            peer_height: 40,
            ..
        })
    ));
}

/// A peer that closes the connection after a few blocks changes nothing to the set.
#[test]
fn neutral_a_peer_closing_mid_download_does_not_change_the_set() {
    let chain = RegtestChain::with_spends();
    let behaviours = [PeerBehaviour::ClosesAfterBlocks(5), PeerBehaviour::Honest];
    let (addresses, _served): (Vec<_>, Vec<_>) =
        serve_together(&chain, &behaviours).into_iter().unzip();
    let request = regtest_request_from_peers(addresses, chain.tip());

    let synced = sync_from_peer(&request, None, &ScriptVerifier::new(), test_options(2)).unwrap();

    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    // A peer that closes with our requests unread resets the connection: the read then fails with a
    // reset rather than an end of stream. Both are the peer closing.
    let cause = &synced.dropped_peers[0].cause;
    let is_closed_by_peer = matches!(
        cause,
        DropCause::Link(
            PeerError::PeerClosed
                | PeerError::Socket {
                    kind: std::io::ErrorKind::ConnectionReset,
                    ..
                }
        )
    );
    assert!(is_closed_by_peer, "{cause:?}");
}

/// What stops a sync from one peer, a block it does not have, is taken from another peer when there
/// is one.
#[test]
fn inverse_a_block_one_peer_lacks_is_taken_from_the_other() {
    let chain = RegtestChain::with_spends();
    let behaviours = [PeerBehaviour::NotFoundAt(30), PeerBehaviour::Honest];

    let (synced, records) = sync_from_peers(&chain, None, &behaviours, &small_window_options());

    let synced = synced.unwrap();
    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    assert!(records[1].sent_block_count > 0);
}

/// Honest peers each send a block once: the blocks sent add up to the chain, and one peer or three
/// reach the same set.
#[test]
fn derived_every_block_is_sent_once_and_the_peer_count_does_not_change_the_set() {
    let chain = RegtestChain::with_spends();

    let (three_peers, records) =
        sync_from_peers(&chain, None, &[PeerBehaviour::Honest; 3], &test_options(2));
    let (one_peer, _) = sync_from_peers(&chain, None, &[PeerBehaviour::Honest], &test_options(2));

    let sent_block_count: usize = records.iter().map(|record| record.sent_block_count).sum();
    // Every block but the genesis block, which the node holds.
    assert_eq!(sent_block_count, chain.blocks.len() - 1);
    assert_eq!(
        synced_coins(&three_peers.unwrap()),
        synced_coins(&one_peer.unwrap())
    );
}

/// No peer address at all: the sync refuses at once, without a connection.
#[test]
fn breaking_no_peer_at_all_is_refused_before_any_connection() {
    let chain = RegtestChain::new();
    let verifier = ScriptVerifier::new();
    let request = regtest_request_from_peers(Vec::new(), chain.tip());

    let refusal = sync_from_peer(&request, None, &verifier, test_options(1)).unwrap_err();

    assert_eq!(refusal, SyncError::NoPeerAddress);
}

/// Seconds since the Unix epoch, now.
fn seconds_now() -> u32 {
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    u32::try_from(since_epoch.as_secs()).unwrap()
}

/// A chain whose last block is a minute old: reaching it, the node leaves its initial download.
fn chain_with_a_recent_tip() -> RegtestChain {
    let mut chain = RegtestChain::with_spends();
    chain.mine_at_time(seconds_now() - 60);
    chain
}

/// Out of its initial download, the node tells a peer that never announced the chain of the new
/// tip, by `inv` since the peer never asked for headers.
#[test]
fn passing_out_of_the_initial_download_the_tip_is_announced_to_the_peer_lacking_it() {
    let chain = chain_with_a_recent_tip();

    let (synced, records) = sync_from_peers(
        &chain,
        None,
        &[PeerBehaviour::Honest, PeerBehaviour::Honest],
        &test_options(2),
    );

    let synced = synced.unwrap();
    let tip_hash = chain.tip().block_hash;
    let announced: Vec<_> = records
        .iter()
        .map(|record| record.announced_blocks.clone())
        .collect();
    assert!(announced.contains(&vec![tip_hash]), "{announced:?}");
    assert!(announced.contains(&Vec::new()), "{announced:?}");
    assert_eq!(synced.announcement_count, 1);
}

/// In the initial download, as for a chain whose tip is years old, nothing is announced to any
/// peer.
#[test]
fn neutral_in_the_initial_download_nothing_is_announced() {
    let chain = RegtestChain::with_spends();

    let (synced, records) = sync_from_peers(
        &chain,
        None,
        &[PeerBehaviour::Honest, PeerBehaviour::Honest],
        &test_options(2),
    );

    assert_eq!(synced.unwrap().announcement_count, 0);
    for record in records {
        assert_eq!(record.announced_blocks, Vec::new());
        assert_eq!(record.announced_headers, Vec::new());
    }
}

/// How long the slow header peer waits before each answer: far longer than a header sync through a
/// peer that answers at once.
const SLOW_HEADERS_DELAY: Duration = Duration::from_secs(5);

/// A slow header peer, then a peer that connects later and announces a block the node lacks
#[test]
fn passing_a_slow_header_peer_is_overtaken_by_a_peer_announcing_a_block() {
    let chain = RegtestChain::with_spends();
    let behaviours = [
        PeerBehaviour::SlowOnHeaders(SLOW_HEADERS_DELAY),
        PeerBehaviour::LateHandshake {
            announces_tip: true,
        },
    ];

    let (synced, records) = sync_from_peers(&chain, None, &behaviours, &test_options(2));

    let synced = synced.unwrap();
    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    assert!(
        synced.wall_times.headers < SLOW_HEADERS_DELAY,
        "{:?}",
        synced.wall_times.headers
    );
    assert!(
        records[1].sent_header_count > 0,
        "the announcing peer served the headers"
    );
}

/// Without an announcement, a slow first peer is raced once a request stays unanswered two seconds:
/// the other peer brings the headers well before the slow one answers.
#[test]
fn passing_a_slow_header_peer_is_raced_and_the_other_peer_brings_the_headers() {
    let chain = RegtestChain::with_spends();
    let behaviours = [
        PeerBehaviour::SlowOnHeaders(SLOW_HEADERS_DELAY),
        PeerBehaviour::LateHandshake {
            announces_tip: false,
        },
    ];

    let (synced, records) = sync_from_peers(&chain, None, &behaviours, &test_options(2));

    let synced = synced.unwrap();
    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    assert!(
        synced.wall_times.headers < SLOW_HEADERS_DELAY,
        "{:?}",
        synced.wall_times.headers
    );
    assert!(
        records[1].sent_header_count > 0,
        "the raced peer served the headers"
    );
}

/// A first peer that answers at once is not raced: the peer that connects later serves no header,
/// as before.
#[test]
fn neutral_a_header_peer_answering_at_once_is_not_raced() {
    let chain = RegtestChain::with_spends();
    let headers_given = Moment::to_come();
    let behaviours = [
        PeerBehaviour::TellsOnceItGaveItsHeaders(headers_given),
        PeerBehaviour::ConnectsOnce(headers_given),
    ];

    let (synced, records) = sync_from_peers(&chain, None, &behaviours, &test_options(2));

    let synced = synced.unwrap();
    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    assert!(
        records[0].sent_header_count > 0,
        "the first peer served the headers"
    );
    assert_eq!(
        records[1].sent_header_count, 0,
        "the later peer was not asked"
    );
}

/// How late the peer that closes answers. A request is raced at once, or after two seconds.
const CLOSING_HEADERS_DELAY: Duration = Duration::from_millis(2_500);
/// How late the other one is: whichever is asked first, and the other one two seconds later, it answers last.
const OWED_HEADERS_DELAY: Duration = Duration::from_secs(6);

/// The first peer closes after its first answer, while the raced one still owes the same answer. More headers
/// than one message holds: a second request follows the first answer.
fn sync_past_an_owed_answer(low_work: Option<LowWorkGuard>) {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(2_050);
    let behaviours = [
        PeerBehaviour::ClosesAfterSlowHeaders(CLOSING_HEADERS_DELAY),
        PeerBehaviour::SlowOnFirstHeaders(OWED_HEADERS_DELAY),
    ];
    let mut options = test_options(2);
    options.low_work = low_work;

    let (synced, records) = sync_from_peers(&chain, None, &behaviours, &options);

    let synced = synced.unwrap();
    assert_eq!(synced.tip, chain.tip());
    assert!(records[0].sent_header_count > 0, "the first peer answered");
    assert_eq!(synced.dropped_peers.len(), 1, "{:?}", synced.dropped_peers);
}

/// The late answer to a request of the sync before is no fault of its peer, which gives the other headers.
#[test]
fn breaking_an_answer_owed_to_an_earlier_header_sync_does_not_cost_its_peer() {
    sync_past_an_owed_answer(None);
}

/// The same while the headers are read a first time, only to count their work.
#[test]
fn breaking_an_owed_answer_does_not_cost_its_peer_below_the_minimum_work() {
    // Every regtest header proves a work of 2: the minimum is reached in the second message.
    sync_past_an_owed_answer(Some(LowWorkGuard {
        minimum_chain_work: ChainWork::from_u128(4_080),
        budget_headers: 10_000,
        known_message_ends: &[],
    }));
}

/// The most requests for headers a peer far away gets at once, and the headers it sends, in a sync of
/// five messages of headers.
fn requests_of_a_far_peer(low_work: Option<LowWorkGuard>) -> (usize, usize) {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(FAR_PEER_BLOCKS);
    let behaviours = [PeerBehaviour::FarAway(Duration::from_millis(100))];
    let mut options = test_options(2);
    options.low_work = low_work;

    let (synced, records) = sync_from_peers(&chain, None, &behaviours, &options);

    assert_eq!(synced.unwrap().tip, chain.tip());
    let record = &records[0];
    (
        record.most_headers_answers_together,
        record.sent_header_count,
    )
}

/// Four whole messages of 2,000 headers, and one more.
const FAR_PEER_BLOCKS: u32 = 8_050;

/// The second walk of the headers asks for several messages at once: it knows where they start from
/// the first.
#[test]
fn passing_the_second_walk_of_the_headers_does_not_wait_for_each_answer() {
    // Every regtest header proves a work of 2: the minimum is reached in the last message.
    let minimum = u128::from(FAR_PEER_BLOCKS - 10) * 2;
    let (requests_at_once, sent_headers) = requests_of_a_far_peer(Some(LowWorkGuard {
        minimum_chain_work: ChainWork::from_u128(minimum),
        budget_headers: 20_000,
        known_message_ends: &[],
    }));

    assert!(requests_at_once >= 3, "{requests_at_once} at once");
    // Two walks, and at most one answer asked for twice between them.
    let two_walks = 2 * usize::try_from(FAR_PEER_BLOCKS).unwrap();
    assert!(
        sent_headers <= two_walks + 2_000,
        "{sent_headers} headers sent"
    );
}

/// A chain walked for the first time tells nothing of where the next message starts: one request at a
/// time.
#[test]
fn neutral_a_first_walk_of_the_headers_asks_for_one_message_at_a_time() {
    let (requests_at_once, sent_headers) = requests_of_a_far_peer(None);

    assert_eq!(requests_at_once, 1);
    assert_eq!(sent_headers, usize::try_from(FAR_PEER_BLOCKS).unwrap());
}

/// A peer whose line is narrow answers soon enough for no request to wait two seconds, and slowly all the
/// same: a faster one that connects later races with it before long, and gives the rest.
#[test]
fn passing_a_faster_peer_that_connects_later_takes_the_headers_over() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(FAR_PEER_BLOCKS);
    let behaviours = [
        PeerBehaviour::SlowOnHeaders(Duration::from_millis(250)),
        PeerBehaviour::LateHandshake {
            announces_tip: false,
        },
    ];
    let mut options = test_options(2);
    // Two walks of five messages: the ninth request is raced for.
    options.low_work = Some(LowWorkGuard {
        minimum_chain_work: ChainWork::from_u128(u128::from(FAR_PEER_BLOCKS - 10) * 2),
        budget_headers: 20_000,
        known_message_ends: &[],
    });

    let (synced, records) = sync_from_peers(&chain, None, &behaviours, &options);

    assert_eq!(synced.unwrap().tip, chain.tip());
    let given_later = records[1].sent_header_count;
    assert!(given_later >= 2_000, "{given_later} headers");
}

/// The most requests for headers a peer far away gets at once in a first walk alone: the work asked for
/// is never reached, and no second walk follows. `message_ends` is what the node knows before it starts.
fn requests_of_a_first_walk(
    chain: &RegtestChain,
    message_ends: &'static [BlockHash],
) -> (usize, HeaderSyncError) {
    let behaviours = [PeerBehaviour::FarAway(Duration::from_millis(100))];
    let mut options = test_options(2);
    options.low_work = Some(LowWorkGuard {
        minimum_chain_work: ChainWork::from_u128(u128::from(FAR_PEER_BLOCKS) * 4),
        budget_headers: 20_000,
        known_message_ends: message_ends,
    });

    let (synced, records) = sync_from_peers(chain, None, &behaviours, &options);

    let refusal = match synced {
        Err(SyncError::Headers(refusal)) => refusal,
        other => panic!("the chain has too little work: {other:?}"),
    };
    (records[0].most_headers_answers_together, refusal)
}

/// The hash of every 2,000th block of `chain`, as the node keeps those of mainnet.
fn message_ends_of(chain: &RegtestChain) -> &'static [BlockHash] {
    let mut block_hashes = Vec::new();
    for height in (2_000..=FAR_PEER_BLOCKS).step_by(2_000) {
        block_hashes.push(chain.tip_at(height).block_hash);
    }
    Box::leak(block_hashes.into_boxed_slice())
}

/// Where the messages end is known before the first walk: it asks for several at once too, and still
/// counts the work of every header.
#[test]
fn passing_a_first_walk_with_known_message_ends_does_not_wait_for_each_answer() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(FAR_PEER_BLOCKS);

    let (requests_at_once, refusal) = requests_of_a_first_walk(&chain, message_ends_of(&chain));

    assert!(requests_at_once >= 3, "{requests_at_once} at once");
    let HeaderSyncError::LowWorkChain { height, .. } = refusal else {
        panic!("the work was not counted: {refusal:?}");
    };
    assert_eq!(height, FAR_PEER_BLOCKS);
}

/// The peer's chain does not pass by the known ends: they are of no use, and of no harm.
#[test]
fn breaking_message_ends_of_another_chain_are_not_asked_for() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(FAR_PEER_BLOCKS);
    let other_chain = [BlockHash::from_hash(Hash256::from_bytes([7; 32]))];

    let (requests_at_once, refusal) =
        requests_of_a_first_walk(&chain, Box::leak(Box::new(other_chain)));

    assert_eq!(requests_at_once, 1);
    let HeaderSyncError::LowWorkChain { height, .. } = refusal else {
        panic!("the work was not counted: {refusal:?}");
    };
    assert_eq!(height, FAR_PEER_BLOCKS);
}

/// The peer that gave the first headers races for those of the next peer, and lies: the next one is not at fault.
#[test]
fn breaking_a_racers_bad_header_costs_the_racer_its_place_and_not_the_peer_asked() {
    let chain = RegtestChain::with_spends();
    let order = ConnectedInOrder::once_the_first_is_asked_for(AskedFor::Headers);
    let lies = PeerBehaviour::EndsItsHeadersThenLies(10);
    let (liar, _liar_served) = serve(&chain, lies.first_of(order));
    // Later than the time a longer answer is awaited: the liar's end is believed first.
    let slow = PeerBehaviour::SlowOnHeaders(Duration::from_millis(2_500));
    let (honest, _honest_served) = serve(&chain, slow.second_of(order));
    let mut request = regtest_request_from_peers(vec![liar, honest], chain.tip());
    request.target = SyncTarget::BestChain;

    let synced = sync_from_peer(&request, None, &ScriptVerifier::new(), test_options(2)).unwrap();

    let dropped: Vec<_> = synced
        .dropped_peers
        .iter()
        .map(|dropped| dropped.address)
        .collect();
    assert_eq!(dropped, [liar]);
    assert_eq!(synced.tip, chain.tip());
}

/// A peer that lags answers first, by the short end of its chain: the first pass goes on with the peer that has
/// more, and does not start again from the genesis block.
#[test]
fn breaking_a_short_answer_does_not_start_the_first_pass_again() {
    const BLOCKS: u32 = 2_050;
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(BLOCKS);
    let lagging = chain.first_blocks(2_010);
    // The first to be asked, and the other one connected by its answer.
    let order = ConnectedInOrder::once_the_first_is_asked_for(AskedFor::Headers);
    let behaviours = [
        PeerBehaviour::SlowOnFirstHeaders(Duration::from_secs(1)).first_of(order),
        PeerBehaviour::Honest.second_of(order),
    ];
    let mut options = test_options(2);
    // Every regtest header proves a work of 2: only the second peer's chain reaches it.
    options.low_work = Some(LowWorkGuard {
        minimum_chain_work: ChainWork::from_u128(4_080),
        budget_headers: 10_000,
        known_message_ends: &[],
    });

    let (synced, records) = sync_from_peers(&chain, Some(&lagging), &behaviours, &options);

    assert_eq!(synced.unwrap().tip, chain.tip());
    let two_passes = 2 * usize::try_from(BLOCKS).unwrap();
    assert!(
        records[1].sent_header_count < two_passes,
        "{} headers",
        records[1].sent_header_count
    );
}

/// Two peers at a time. The first falls silent in the middle of the headers and the second leaves: the
/// third takes its place at once, and gives what the first does not.
#[test]
fn breaking_a_peer_that_leaves_during_the_headers_is_replaced_before_their_end() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(2_050);
    let behaviours = [
        PeerBehaviour::StopsAfterHeaders(2_000),
        PeerBehaviour::LeavesAfter(Duration::from_millis(500)),
        PeerBehaviour::Honest,
    ];
    let mut options = test_options(2);
    options.outbound_peers = NonZeroUsize::new(2).unwrap();

    let (synced, records) = sync_from_peers(&chain, None, &behaviours, &options);

    assert_eq!(synced.unwrap().tip, chain.tip());
    assert!(records[2].sent_header_count > 0);
    // Without another peer, the sync would have waited for the first until its time was over.
    let still_there = records[0].sent_block_count;
    assert!(still_there > 0, "the first peer was left");
}

/// Three peers never answer: those that race hold no place for ever, and the fourth is asked in its turn.
#[test]
fn breaking_silent_racers_do_not_keep_the_other_peers_from_being_asked() {
    /// Two waits of two seconds, and time for a loaded machine.
    const PATIENCE: Duration = Duration::from_secs(12);
    let chain = RegtestChain::with_spends();
    let behaviours = [
        PeerBehaviour::SilentOnHeaders,
        PeerBehaviour::SilentOnHeaders,
        PeerBehaviour::SilentOnHeaders,
        PeerBehaviour::LateHandshake {
            announces_tip: false,
        },
    ];

    let (synced, records) = sync_from_peers(&chain, None, &behaviours, &test_options(2));

    let synced = synced.unwrap();
    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    assert!(
        synced.wall_times.headers < PATIENCE,
        "{:?}",
        synced.wall_times.headers
    );
    assert!(records[3].sent_header_count > 0);
}

/// More headers than three messages hold.
const SHARED_HEADERS_BLOCKS: u32 = 6_050;

/// Syncs a chain of [`SHARED_HEADERS_BLOCKS`] from peers of these behaviours, the ends of its messages known from the start: both
/// walks ask every peer. The first peer may serve another chain.
fn sync_known_messages(
    first_peer_chain: Option<&RegtestChain>,
    chain: &RegtestChain,
    behaviours: &[PeerBehaviour],
) -> (SyncedChain, Vec<PeerRecord>) {
    let options = known_messages_options(chain);
    let (synced, records) = sync_from_peers(chain, first_peer_chain, behaviours, &options);
    (synced.unwrap(), records)
}

/// The options of a sync that knows where each message of `chain` ends.
fn known_messages_options(chain: &RegtestChain) -> SyncOptions {
    let mut message_ends = Vec::new();
    for height in (2_000..=SHARED_HEADERS_BLOCKS).step_by(2_000) {
        message_ends.push(chain.tip_at(height).block_hash);
    }
    let mut options = test_options(2);
    // Every regtest header proves a work of 2: that of the whole chain, but for a few blocks.
    options.low_work = Some(LowWorkGuard {
        minimum_chain_work: ChainWork::from_u128(u128::from(SHARED_HEADERS_BLOCKS - 20) * 2),
        budget_headers: 10_000,
        known_message_ends: Box::leak(message_ends.into_boxed_slice()),
    });
    options
}

fn chain_of_known_messages() -> RegtestChain {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(SHARED_HEADERS_BLOCKS);
    chain
}

/// Three peers that take nearly half a second for each answer: the messages come from several of them.
#[test]
fn passing_the_messages_of_a_known_chain_come_from_several_peers() {
    let chain = chain_of_known_messages();
    let slow = PeerBehaviour::SlowOnHeaders(Duration::from_millis(400));

    let (synced, records) = sync_known_messages(None, &chain, &[slow, slow, slow]);

    assert_eq!(synced.tip, chain.tip());
    let sent: Vec<_> = records
        .iter()
        .map(|record| record.sent_header_count)
        .collect();
    let givers = sent.iter().filter(|count| **count >= 2_000).count();
    assert!(givers >= 2, "{sent:?}");
}

/// The first peer lags behind: its short answers are not taken, the others give the messages, and it is not dropped for it.
#[test]
fn breaking_a_peer_that_lags_does_not_hold_the_known_messages_back() {
    let chain = chain_of_known_messages();
    let lagging = chain.first_blocks(3_000);

    let (synced, _) = sync_known_messages(
        Some(&lagging),
        &chain,
        &[PeerBehaviour::Honest, PeerBehaviour::Honest],
    );

    assert_eq!(synced.tip, chain.tip());
    assert_eq!(synced.dropped_peers.len(), 0);
}

/// The peer that lags is the only one there at first, the other one still saying who it is: the rest of the messages waits for that
/// one, and the first is not asked alone for a chain that it does not have, nor dropped for it.
#[test]
fn breaking_a_peer_that_lags_alone_is_kept_while_another_one_is_on_its_way() {
    let chain = chain_of_known_messages();
    let lagging = chain.first_blocks(3_000);
    let on_its_way = PeerBehaviour::LateHandshake {
        announces_tip: false,
    };

    let (synced, _) =
        sync_known_messages(Some(&lagging), &chain, &[PeerBehaviour::Honest, on_its_way]);

    assert_eq!(synced.tip, chain.tip());
    assert_eq!(synced.dropped_peers, Vec::new());
}

/// Both places are taken, by a peer that lags and by one that answers the call, then never says who it is: the one that lags is left
/// for the next in line, which has the whole chain. The silent one is still there at the end: nobody waited for it.
#[test]
fn breaking_a_peer_that_never_says_who_it_is_does_not_hold_the_sync() {
    let chain = chain_of_known_messages();
    let sync_is_over = Moment::to_come();
    let (lagging, _) = serve(&chain.first_blocks(3_000), PeerBehaviour::Honest);
    let (silent, _) = serve(&chain, PeerBehaviour::ConnectsOnce(sync_is_over));
    let (whole, _) = serve(&chain, PeerBehaviour::Honest);
    let mut options = known_messages_options(&chain);
    options.outbound_peers = NonZeroUsize::new(2).unwrap();
    let request = regtest_request_from_peers(vec![lagging, silent, whole], chain.tip());

    let synced = sync_from_peer(&request, None, &ScriptVerifier::new(), options).unwrap();
    sync_is_over.tell();

    assert_eq!(synced.tip, chain.tip());
    let dropped = synced.dropped_peers.iter().map(|peer| peer.address);
    assert_eq!(dropped.collect::<Vec<_>>(), [PeerEndpoint::from(lagging)]);
}

/// The first peer lags behind, and is the fastest as far as the node knows: it gave at once the one message it has, and the
/// other peer gave the rest before it said that it has no more. Nobody asks it for the end of a chain that it said it does not
/// have, and it is not dropped for it.
#[test]
fn breaking_a_fast_peer_that_lags_is_not_asked_for_the_end_of_the_chain() {
    let chain = chain_of_known_messages();
    let lagging = chain.first_blocks(3_000);
    // Longer than the node waits before it asks another peer for a message, shorter than before others race for the end.
    let quick_then_late = PeerBehaviour::SlowAfterFirstHeaders(Duration::from_millis(500));
    let steady = PeerBehaviour::SlowOnHeaders(Duration::from_millis(100));

    let (synced, _) = sync_known_messages(Some(&lagging), &chain, &[quick_then_late, steady]);

    assert_eq!(synced.tip, chain.tip());
    assert_eq!(synced.dropped_peers, Vec::new());
}

/// Two peers never answer: the third gives every message, long before the wait for a message that never comes. How long
/// each silent one costs is judged with a clock of its own, in `src/header_shares.rs`.
#[test]
fn breaking_silent_peers_cost_half_a_second_each_and_not_one_for_each_message() {
    let chain = chain_of_known_messages();
    let silent = PeerBehaviour::SilentOnHeaders;

    let (synced, records) =
        sync_known_messages(None, &chain, &[silent, silent, PeerBehaviour::Honest]);

    assert_eq!(synced.tip, chain.tip());
    assert_eq!(records[0].sent_header_count, 0);
    // Half a second for each silent peer, and time for a loaded machine: far below the wait for a message that never comes.
    let headers_time = synced.wall_times.headers;
    assert!(headers_time < Duration::from_secs(20), "{headers_time:?}");
}

/// The peer that was asked first closes in the middle: the others go on, and nothing starts again from the first block.
#[test]
fn inverse_the_first_peer_leaves_and_the_walk_goes_on() {
    let chain = chain_of_known_messages();
    let closing = PeerBehaviour::ClosesAfterSlowHeaders(Duration::from_millis(100));

    let (synced, records) = sync_known_messages(
        None,
        &chain,
        &[closing, PeerBehaviour::Honest, PeerBehaviour::Honest],
    );

    assert_eq!(synced.tip, chain.tip());
    // On a machine so slow that each message is late, each is asked of a second peer. But no peer gives one twice in a walk:
    // two walks at most each, and what is asked for the end of the chain, past the last known message.
    let two_walks = 2 * usize::try_from(SHARED_HEADERS_BLOCKS).unwrap();
    let most_of_one_peer = two_walks + MAX_HEADERS_PER_MESSAGE;
    for record in &records {
        let sent = record.sent_header_count;
        assert!(sent <= most_of_one_peer, "{sent} headers from one peer");
    }
}

/// The peer asked alone for the end of the chain, past the last known message, leaves instead: the other, which was silent so far,
/// goes on from there. It gives what it was asked at first, one message or all of them, then the end of the first walk, and the
/// second one: a walk that started again from the first block would ask for a whole one more.
#[test]
fn inverse_the_peer_asked_for_the_end_leaves_and_the_walk_goes_on() {
    let chain = chain_of_known_messages();
    let departure = Moment::to_come();
    let last_known = SHARED_HEADERS_BLOCKS - SHARED_HEADERS_BLOCKS % 2_000;

    let (synced, records) = sync_known_messages(
        None,
        &chain,
        &[
            PeerBehaviour::LeavesWhenAskedAfter(last_known, departure),
            PeerBehaviour::GivesHeadersOnceAnotherLeft(departure),
        ],
    );

    assert_eq!(synced.tip, chain.tip());
    let two_walks = 2 * usize::try_from(SHARED_HEADERS_BLOCKS).unwrap();
    let sent = records[1].sent_header_count;
    assert!(
        sent <= two_walks,
        "{sent} headers from the peer that stayed"
    );
}

/// The peer that has the whole chain is late for its last headers: another one races for them, whose chain ends far below. Asked for what
/// comes after a block it does not have, it answers from the first block on, more headers than there are left: that is no answer, and
/// the walk does not start again.
#[test]
fn breaking_a_racer_that_lags_does_not_send_the_walk_back_to_the_first_block() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(4_050);
    let lagging = chain.first_blocks(1_500);
    let race = RaceInOrder::to_come();
    let behaviours = [
        PeerBehaviour::BehindInTheRace(race),
        PeerBehaviour::AheadInTheRace(race),
    ];
    let mut options = test_options(2);
    options.low_work = Some(LowWorkGuard {
        minimum_chain_work: ChainWork::from_u128(8_080),
        budget_headers: 10_000,
        known_message_ends: &[],
    });

    let (synced, records) = sync_from_peers(&chain, Some(&lagging), &behaviours, &options);

    let synced = synced.unwrap();
    assert_eq!(synced.tip, chain.tip());
    let dropped: Vec<_> = synced
        .dropped_peers
        .iter()
        .map(|peer| &peer.cause)
        .collect();
    // A walk that starts again drops the peer whose answer broke it.
    assert!(dropped.is_empty(), "{dropped:?}");
    assert!(records[1].sent_header_count >= 2 * 4_050);
}
