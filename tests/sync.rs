//! The node syncing small regtest chains from a peer on the loopback interface: the set it reaches,
//! the peers and blocks it refuses (with the exact cause), and what does not change the result.

mod support;

use std::num::NonZeroUsize;
use std::time::Duration;

use bitcoin2050::block_download::{DownloadError, DownloadOptions};
use bitcoin2050::final_state::{read_final_state, write_final_state};
use bitcoin2050::handshake::{
    HandshakeError, NODE_PROTOCOL_VERSION, NODE_USER_AGENT, complete_handshake,
};
use bitcoin2050::header_rules::{ConsensusHeaderRules, NodeClock};
use bitcoin2050::header_sync::{
    HeaderContextCheck, HeaderContextRefusal, HeaderSyncError, HeaderSyncReport, NoContextualRules,
    VerdictPermanence, sync_headers_to,
};
use bitcoin2050::peer::{PeerError, PeerLink};
use bitcoin2050::sync::{
    CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, HEADERS_MESSAGE_TIMEOUT, SyncError, SyncedChain,
    sync_from_peer,
};
use bitcoin2050_block_files::{BlockDirectory, NetworkMagic, encode_record};
use bitcoin2050_consensus::UnixTimeSeconds;
use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_p2p::message::{RelayField, ServiceFlags};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::TransportError;
use bitcoin2050_primitives::BlockHeader;
use bitcoin2050_validation::chain::{BatchLimits, ChainError, ChainTip};
use bitcoin2050_validation::from_files::{ChainEnd, FilesToValidate, validate_block_files};
use bitcoin2050_validation::{PipelineOptions, ScriptVerifier};
use support::{
    BlockOrder, CoinEntry, CoinbaseClaim, InPlaceOf, PeerBehaviour, RegtestChain, TestDirectory,
    expected_coins, our_block_hash, regtest_request, serve, test_options,
};

/// The coins of a synced set, in outpoint order.
fn synced_coins(synced: &SyncedChain) -> Vec<CoinEntry> {
    let mut coins = Vec::new();
    for (outpoint, coin) in synced.set.coins() {
        coins.push((
            (outpoint.txid, outpoint.output_index),
            (
                coin.height,
                coin.is_coinbase,
                coin.amount_sats,
                coin.script_pubkey.to_vec(),
            ),
        ));
    }
    coins.sort();
    coins
}

/// Syncs `chain` up to `tip` from a peer behaving as `behaviour`, with `options`.
fn sync_with(
    chain: &RegtestChain,
    tip: ChainTip,
    behaviour: PeerBehaviour,
    options: &bitcoin2050::sync::SyncOptions,
) -> (Result<SyncedChain, SyncError>, support::PeerRecord) {
    let (peer_address, peer) = serve(chain, behaviour);
    let verifier = ScriptVerifier::new();
    let synced = sync_from_peer(
        &regtest_request(peer_address, tip),
        None,
        &verifier,
        *options,
    );
    // The link is closed once the sync returns: the peer sees the end and stops.
    let record = peer.join();
    (synced, record)
}

fn sync_to_tip(chain: &RegtestChain, behaviour: PeerBehaviour) -> Result<SyncedChain, SyncError> {
    sync_with(chain, chain.tip(), behaviour, &test_options(4)).0
}

#[test]
fn passing_a_regtest_chain_is_synced_from_a_peer_to_its_tip_with_exactly_the_expected_coins() {
    let chain = RegtestChain::with_spends();

    let synced = sync_to_tip(&chain, PeerBehaviour::Honest).unwrap();

    assert_eq!(synced.tip, chain.tip());
    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    assert_eq!(synced.tally.verified_inputs, 2);
    assert_eq!(synced.tally.uncovered_inputs, 0);
}

/// A node asks for blocks many at a time, and a peer may give them as it finds them.
#[test]
fn passing_a_peer_that_gives_the_blocks_in_another_order_gives_the_whole_chain() {
    let chain = RegtestChain::with_spends();
    let orders = [
        BlockOrder::Backwards,
        BlockOrder::FirstOneLast,
        BlockOrder::ByHash,
    ];
    for order in orders {
        let synced = sync_to_tip(&chain, PeerBehaviour::GivesBlocks(order)).unwrap();

        assert_eq!(synced.tip, chain.tip(), "{order:?}");
        assert_eq!(
            synced_coins(&synced),
            expected_coins(&chain.blocks),
            "{order:?}"
        );
        assert!(synced.dropped_peers.is_empty(), "{order:?}");
    }
}

/// A tip below the peer's own: the node stops there, and the set is the one of the chain cut at
/// that height.
#[test]
fn passing_a_tip_below_the_peers_is_where_the_sync_stops() {
    let chain = RegtestChain::with_spends();
    let tip = chain.tip_at(50);

    let synced = sync_with(&chain, tip, PeerBehaviour::Honest, &test_options(2))
        .0
        .unwrap();

    assert_eq!(synced.tip, tip);
    assert_eq!(synced.header_count, 51);
    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks[..=50]));
}

#[test]
fn breaking_a_tip_above_the_peers_chain_stops_the_header_sync_at_its_last_header() {
    let chain = RegtestChain::with_spends();
    let mut longer_chain = RegtestChain::with_spends();
    longer_chain.mine_empty_blocks(1);
    let unknown_tip = longer_chain.tip();

    let refusal = sync_with(&chain, unknown_tip, PeerBehaviour::Honest, &test_options(2))
        .0
        .unwrap_err();

    assert_eq!(
        refusal,
        SyncError::Headers(HeaderSyncError::PeerChainEndsBeforeTip {
            peer_height: chain.tip_height(),
            tip: unknown_tip,
        })
    );
}

#[test]
fn breaking_a_tip_hash_off_the_peers_chain_is_refused_with_the_hash_found_there() {
    let chain = RegtestChain::with_spends();
    // The same first nine blocks, then another tenth: its coinbase claims one satoshi more, which
    // the headers never show.
    let mut other_chain = RegtestChain::new();
    other_chain.mine_empty_blocks(9);
    other_chain.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    let foreign_tip = other_chain.tip_at(10);
    assert_ne!(foreign_tip, chain.tip_at(10));

    let refusal = sync_with(&chain, foreign_tip, PeerBehaviour::Honest, &test_options(2))
        .0
        .unwrap_err();

    assert_eq!(
        refusal,
        SyncError::Headers(HeaderSyncError::TipNotOnPeerChain {
            tip: foreign_tip,
            found: chain.tip_at(10).block_hash,
        })
    );
}

#[test]
fn breaking_a_block_the_peer_does_not_have_stops_the_sync_with_its_hash() {
    let chain = RegtestChain::with_spends();

    let refusal = sync_to_tip(&chain, PeerBehaviour::NotFoundAt(40)).unwrap_err();

    assert_eq!(
        refusal,
        SyncError::Download(DownloadError::BlockNotFound {
            block_hash: chain.tip_at(40).block_hash,
        })
    );
}

/// The peer still owes the block that it was asked for, and is left once it is late.
#[test]
fn breaking_another_block_than_the_one_asked_for_does_not_stand_for_it() {
    let chain = RegtestChain::with_spends();
    let mut options = test_options(4);
    options.download = late_after(Duration::from_millis(500));

    let refusal = sync_with(
        &chain,
        chain.tip(),
        PeerBehaviour::WrongBlockAt(30),
        &options,
    )
    .0
    .unwrap_err();

    assert_eq!(
        refusal,
        SyncError::Download(DownloadError::Timeout {
            height: 30,
            block_hash: chain.tip_at(30).block_hash,
        })
    );
}

/// A download from one peer at a time, left once it was silent for `deadline`.
fn late_after(deadline: Duration) -> DownloadOptions {
    DownloadOptions::new(
        NonZeroUsize::new(4).unwrap(),
        NonZeroUsize::new(2).unwrap(),
        deadline,
    )
}

/// It gives what it is asked for, and says more: nothing of that is a fault.
#[test]
fn neutral_a_peer_that_adds_a_block_to_each_one_asked_for_gives_the_whole_chain() {
    let chain = RegtestChain::with_spends();

    let synced = sync_to_tip(&chain, PeerBehaviour::AddsItsLastBlock).unwrap();

    assert_eq!(synced.tip, chain.tip());
    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    assert!(
        synced.dropped_peers.is_empty(),
        "{:?}",
        synced.dropped_peers
    );
}

/// How the sync from one peer of `behaviour` fails, which is late after half a second of silence: `None` while it still waits long
/// after that.
fn failure_of_a_sync_from(chain: &RegtestChain, behaviour: PeerBehaviour) -> Option<SyncError> {
    const DEADLINE: Duration = Duration::from_millis(500);
    const FAR_PAST_THE_DEADLINE: Duration = Duration::from_secs(30);
    let mut options = test_options(2);
    options.headers_message_timeout = DEADLINE;
    options.download = late_after(DEADLINE);
    let chain = chain.clone();
    let (outcome_sender, outcome) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let synced = sync_with(&chain, chain.tip(), behaviour, &options).0;
        // Nobody listens any more to a sync that waited too long.
        outcome_sender.send(synced.err()).ok();
    });
    outcome.recv_timeout(FAR_PAST_THE_DEADLINE).ok().flatten()
}

/// Its bytes never stop, and none of them is of a block that it owes: that is silence.
#[test]
fn breaking_a_peer_that_gives_only_blocks_never_asked_for_is_late() {
    let chain = RegtestChain::with_spends();

    let failure =
        failure_of_a_sync_from(&chain, PeerBehaviour::FloodsWithOneBlock(InPlaceOf::Blocks));

    let never_given = DownloadError::Timeout {
        height: 2,
        block_hash: chain.tip_at(2).block_hash,
    };
    assert_eq!(failure, Some(SyncError::Download(never_given)));
}

/// The same while the headers are awaited: what comes in their place does not put off their deadline.
#[test]
fn breaking_a_peer_that_gives_blocks_in_place_of_headers_is_late() {
    let chain = RegtestChain::with_spends();

    let failure = failure_of_a_sync_from(
        &chain,
        PeerBehaviour::FloodsWithOneBlock(InPlaceOf::Headers),
    );

    let no_headers = HeaderSyncError::Timeout { chain_height: 0 };
    assert_eq!(failure, Some(SyncError::Headers(no_headers)));
}

#[test]
fn breaking_a_coinbase_claiming_one_satoshi_too_many_stops_at_its_height_with_bad_cb_amount() {
    let mut chain = RegtestChain::with_spends();
    chain.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    chain.mine_empty_blocks(2);
    let invalid_height = chain.tip_height() - 2;

    let refusal = sync_to_tip(&chain, PeerBehaviour::Honest).unwrap_err();

    let SyncError::Validation(ChainError::InvalidBlock(invalid)) = refusal else {
        panic!("expected an invalid block, got {refusal:?}");
    };
    assert_eq!(invalid.height, invalid_height);
    assert_eq!(invalid.block_hash, chain.tip_at(invalid_height).block_hash);
    assert_eq!(invalid.error.reject_reason(), Some("bad-cb-amount"));
}

#[test]
fn breaking_a_peer_of_another_network_is_refused_by_its_magic() {
    let chain = RegtestChain::with_spends();

    let refusal = sync_to_tip(&chain, PeerBehaviour::OtherNetwork(Network::Testnet4)).unwrap_err();

    assert_eq!(
        refusal,
        SyncError::Handshake(HandshakeError::Peer(PeerError::Transport(
            TransportError::WrongNetworkMagic {
                expected: Network::Regtest.magic(),
                received: *Network::Testnet4.magic().as_bytes(),
            }
        )))
    );
}

/// A peer the operator named that does not serve old blocks is kept, and never asked for a block it
/// cannot serve: with that peer alone, the sync waits.
#[test]
fn breaking_a_manual_peer_that_does_not_serve_old_blocks_leaves_the_sync_waiting() {
    let chain = RegtestChain::with_spends();
    let pruned = ServiceFlags::NETWORK_LIMITED.union(ServiceFlags::WITNESS);
    let (outcome_sender, outcome) = std::sync::mpsc::channel();

    // The sync never ends with this peer alone: its thread is left behind when the test ends, as
    // the process ends with the test binary.
    std::thread::spawn(move || {
        let synced = sync_to_tip(&chain, PeerBehaviour::Services(pruned));
        outcome_sender.send(synced.map(|synced| synced.tip)).ok();
    });

    let waited = outcome.recv_timeout(Duration::from_secs(5));
    assert_eq!(waited, Err(std::sync::mpsc::RecvTimeoutError::Timeout));
}

/// A peer that never sends the block asked for is given up at the block deadline.
#[test]
fn breaking_a_peer_silent_on_blocks_is_given_up_at_the_block_deadline() {
    let chain = RegtestChain::with_spends();
    let mut options = test_options(2);
    options.download = DownloadOptions::new(
        NonZeroUsize::new(4).unwrap(),
        NonZeroUsize::new(2).unwrap(),
        Duration::from_millis(200),
    );

    let refusal = sync_with(&chain, chain.tip(), PeerBehaviour::SilentOnBlocks, &options)
        .0
        .unwrap_err();

    assert_eq!(
        refusal,
        SyncError::Download(DownloadError::Timeout {
            height: 1,
            block_hash: chain.tip_at(1).block_hash,
        })
    );
}

/// A chain whose last block holds a transaction of some thirty kilobytes.
fn chain_ending_with_a_large_block() -> RegtestChain {
    const LARGE_SCRIPT_BYTES: usize = 9_000;
    let mut chain = RegtestChain::with_spends();
    let large_script = bitcoin::ScriptBuf::from(vec![0x51; LARGE_SCRIPT_BYTES]);
    let mut outputs = vec![support::anyone_can_spend(1_000)];
    for _ in 0..3 {
        outputs.push(bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1_000),
            script_pubkey: large_script.clone(),
        });
    }
    let large = support::spend(&[chain.coinbase_outpoint(2)], outputs);
    chain.mine(vec![large], CoinbaseClaim::Subsidy);
    chain
}

/// A block that takes three times longer to come than a peer may stay silent, over a line that
/// never stops.
#[test]
fn breaking_a_block_slower_than_the_deadline_is_waited_for_while_its_bytes_come() {
    let chain = chain_ending_with_a_large_block();
    let mut options = test_options(2);
    options.download = DownloadOptions::new(
        NonZeroUsize::new(4).unwrap(),
        NonZeroUsize::new(2).unwrap(),
        Duration::from_secs(1),
    );
    let slow_line = PeerBehaviour::SlowLine {
        bytes_per_piece: 900,
        pause: Duration::from_millis(100),
    };

    let (synced, _record) = sync_with(&chain, chain.tip(), slow_line, &options);

    let synced = synced.unwrap();
    assert_eq!(synced.tip, chain.tip());
    assert_eq!(synced.dropped_peers, Vec::new());
}

/// Batches of one block and a window of one, or batches of a whole chain and a deep window: how the
/// work is cut never changes the set.
#[test]
fn neutral_the_batch_size_and_the_request_window_do_not_change_the_synced_set() {
    let chain = RegtestChain::with_spends();
    let mut narrow = test_options(1);
    narrow.assembly.batch_limits = BatchLimits {
        target_bytes: 0,
        max_blocks: 1,
    };
    narrow.download = DownloadOptions::new(
        NonZeroUsize::MIN,
        NonZeroUsize::MIN,
        Duration::from_secs(60),
    );
    let mut wide = test_options(4);
    wide.assembly.batch_limits = BatchLimits {
        target_bytes: usize::MAX,
        max_blocks: usize::MAX,
    };

    let narrow_sync = sync_with(&chain, chain.tip(), PeerBehaviour::Honest, &narrow)
        .0
        .unwrap();
    let wide_sync = sync_with(&chain, chain.tip(), PeerBehaviour::Honest, &wide)
        .0
        .unwrap();

    assert_eq!(synced_coins(&narrow_sync), synced_coins(&wide_sync));
    assert_eq!(
        narrow_sync.batch_count,
        usize::try_from(chain.tip_height()).unwrap()
    );
    assert_eq!(wide_sync.batch_count, 1);
}

/// Batches bounded by their memory, here one block each, give the set of batches bounded by
/// nothing: the bound changes how the blocks reach the validation, not what it does.
#[test]
fn derived_batches_bounded_by_their_memory_give_the_same_set() {
    let chain = RegtestChain::with_spends();
    let unbounded_limits = BatchLimits {
        target_bytes: usize::MAX,
        max_blocks: usize::MAX,
    };
    let mut one_block_each = test_options(2);
    one_block_each.assembly.batch_limits = unbounded_limits;
    one_block_each.download = one_block_each
        .download
        .with_batch_memory_bytes(NonZeroUsize::MIN);
    let mut unbounded = test_options(2);
    unbounded.assembly.batch_limits = unbounded_limits;
    unbounded.download = unbounded
        .download
        .with_batch_memory_bytes(NonZeroUsize::new(usize::MAX).unwrap());

    let bounded_sync = sync_with(&chain, chain.tip(), PeerBehaviour::Honest, &one_block_each)
        .0
        .unwrap();
    let unbounded_sync = sync_with(&chain, chain.tip(), PeerBehaviour::Honest, &unbounded)
        .0
        .unwrap();

    assert_eq!(synced_coins(&bounded_sync), synced_coins(&unbounded_sync));
    assert_eq!(
        bounded_sync.batch_count,
        usize::try_from(chain.tip_height()).unwrap()
    );
    assert_eq!(unbounded_sync.batch_count, 1);
}

/// The node ignores bytes after the block in a `block` message: so does the node.
#[test]
fn neutral_bytes_appended_after_each_block_are_cut_off() {
    let chain = RegtestChain::with_spends();

    let synced = sync_to_tip(&chain, PeerBehaviour::TrailingBytes).unwrap();

    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
}

/// Pings are answered and messages of unknown types ignored, in the middle of the download: neither
/// changes the set.
#[test]
fn neutral_pings_and_unknown_messages_during_the_download_do_not_change_the_set() {
    let chain = RegtestChain::with_spends();

    let (synced, record) = sync_with(&chain, chain.tip(), PeerBehaviour::Chatty, &test_options(4));

    assert_eq!(
        synced_coins(&synced.unwrap()),
        expected_coins(&chain.blocks)
    );
    assert_eq!(record.pong_count, record.sent_block_count);
}

/// The set written to the state file reads back exactly as synced.
#[test]
fn inverse_the_written_state_reads_back_as_the_synced_set() {
    let chain = RegtestChain::with_spends();
    let synced = sync_to_tip(&chain, PeerBehaviour::Honest).unwrap();
    let directory = TestDirectory::new("state");
    let state_file = directory.path.join("utxo-set.bin");

    write_final_state(&state_file, &synced.set, NetworkMagic::REGTEST, synced.tip).unwrap();
    let mut read_coins = Vec::new();
    let header = read_final_state(&state_file, |outpoint, coin| {
        read_coins.push((
            (outpoint.txid, outpoint.output_index),
            (
                coin.height,
                coin.is_coinbase,
                coin.amount_sats,
                coin.script_pubkey.to_vec(),
            ),
        ));
    })
    .unwrap();
    read_coins.sort();

    assert_eq!(header.tip, synced.tip);
    assert_eq!(read_coins, synced_coins(&synced));
}

/// The same chain, from a peer or from the block files (the `validation` crate's rebuild): the same
/// set, since both feed the very same validator.
#[test]
fn inverse_the_chain_synced_from_a_peer_is_the_chain_rebuilt_from_block_files() {
    let chain = RegtestChain::with_spends();
    let directory = TestDirectory::new("blocks");
    let mut file_bytes = Vec::new();
    for block_bytes in chain.block_bytes() {
        file_bytes.extend(encode_record(NetworkMagic::REGTEST, &block_bytes).unwrap());
    }
    std::fs::write(directory.path.join("blk00000.dat"), file_bytes).unwrap();
    let block_directory = BlockDirectory::open(&directory.path, NetworkMagic::REGTEST).unwrap();
    let verifier = ScriptVerifier::new();
    let files = FilesToValidate {
        directory: &block_directory,
        parameters: bitcoin2050::chain::ChainName::Regtest.parameters(),
        end: ChainEnd::Named(chain.tip()),
        batch_limits: test_options(2).assembly.batch_limits,
    };
    let options = PipelineOptions::with_threads(NonZeroUsize::new(2).unwrap());

    let rebuilt = validate_block_files(&files, &verifier, options).unwrap();
    let synced = sync_to_tip(&chain, PeerBehaviour::Honest).unwrap();

    let mut rebuilt_coins = Vec::new();
    for (outpoint, coin) in rebuilt.chain.set.coins() {
        rebuilt_coins.push((
            (outpoint.txid, outpoint.output_index),
            (
                coin.height,
                coin.is_coinbase,
                coin.amount_sats,
                coin.script_pubkey.to_vec(),
            ),
        ));
    }
    rebuilt_coins.sort();
    assert_eq!(synced_coins(&synced), rebuilt_coins);
}

/// What the peer saw of us: a client of the protocol that serves nothing and wants no transactions,
/// under the node's user agent.
#[test]
fn derived_the_peer_sees_a_client_that_serves_nothing_and_relays_nothing() {
    let chain = RegtestChain::with_spends();

    let (synced, record) = sync_with(&chain, chain.tip(), PeerBehaviour::Honest, &test_options(2));

    synced.unwrap();
    let our_version = record.our_version.unwrap();
    assert_eq!(our_version.protocol_version, NODE_PROTOCOL_VERSION);
    assert_eq!(our_version.services, ServiceFlags::NONE);
    assert_eq!(our_version.relay, RelayField::Present(0));
    assert_eq!(our_version.user_agent.as_bytes(), NODE_USER_AGENT);
    // Every block but the genesis block, which the node holds.
    assert_eq!(record.sent_block_count, chain.blocks.len() - 1);
}

/// Every header up to the tip is counted, the genesis block's included; the genesis coinbase never
/// enters the set.
#[test]
fn derived_the_counts_of_a_sync_match_its_chain() {
    let chain = RegtestChain::with_spends();

    let synced = sync_to_tip(&chain, PeerBehaviour::Honest).unwrap();

    assert_eq!(
        synced.header_count,
        u64::try_from(chain.blocks.len()).unwrap()
    );
    assert_eq!(
        synced.peer.as_ref().unwrap().their_version.start_height,
        i32::try_from(chain.tip_height()).unwrap()
    );
    let genesis_coinbase_txid = chain.blocks[0].txdata[0].compute_txid();
    assert!(synced_coins(&synced).iter().all(|((txid, _), _)| {
        *txid != bitcoin::hashes::Hash::to_byte_array(genesis_coinbase_txid)
    }));
    assert_eq!(
        our_block_hash(chain.blocks[0].block_hash()),
        chain.tip_at(0).block_hash
    );
}

/// Two syncs of the same chain reach the same set: nothing depends on thread timing.
#[test]
fn derived_two_syncs_of_the_same_chain_reach_the_same_set() {
    let chain = RegtestChain::with_spends();

    let first_sync = sync_with(&chain, chain.tip(), PeerBehaviour::Honest, &test_options(4))
        .0
        .unwrap();
    let second_sync = sync_with(&chain, chain.tip(), PeerBehaviour::Honest, &test_options(1))
        .0
        .unwrap();

    assert_eq!(synced_coins(&first_sync), synced_coins(&second_sync));
}

/// Refuses the header that would stand at `refused_height`, as a contextual rule would.
struct RefusingAtHeight {
    refused_height: u32,
}

impl HeaderContextCheck for RefusingAtHeight {
    fn check_next_header(
        &self,
        chain: &HeaderChain,
        _header: &BlockHeader,
    ) -> Result<(), HeaderContextRefusal> {
        if chain.tip_height() + 1 == self.refused_height {
            return Err(HeaderContextRefusal::RuleBroken {
                rule_identifier: "CONSENSUS-HEADER-006",
                reason: "bad-diffbits".to_owned(),
                permanence: VerdictPermanence::Permanent,
            });
        }
        Ok(())
    }
}

/// The headers of `chain` synced from an honest peer under `context_rules`.
fn sync_headers_under(
    chain: &RegtestChain,
    context_rules: &dyn HeaderContextCheck,
) -> (Result<HeaderSyncReport, HeaderSyncError>, HeaderChain) {
    let (peer_address, peer) = serve(chain, PeerBehaviour::Honest);
    let mut link = PeerLink::connect(peer_address, Network::Regtest, CONNECT_TIMEOUT).unwrap();
    complete_handshake(&mut link, 0, HANDSHAKE_TIMEOUT).unwrap();
    let mut header_chain = HeaderChain::new(Network::Regtest);
    let synced = sync_headers_to(
        &mut link,
        &mut header_chain,
        chain.tip(),
        HEADERS_MESSAGE_TIMEOUT,
        context_rules,
    );
    drop(link);
    peer.join();
    (synced, header_chain)
}

/// The seam of the contextual header rules: a refused header stops the header sync at its height,
/// with the rule's reason, and the headers before it stay.
#[test]
fn breaking_a_header_the_contextual_rules_refuse_stops_the_header_sync_at_its_height() {
    let chain = RegtestChain::with_spends();

    let (refusal, header_chain) =
        sync_headers_under(&chain, &RefusingAtHeight { refused_height: 7 });

    assert_eq!(
        refusal,
        Err(HeaderSyncError::ContextRefused {
            height: 7,
            block_hash: chain.tip_at(7).block_hash,
            refusal: HeaderContextRefusal::RuleBroken {
                rule_identifier: "CONSENSUS-HEADER-006",
                reason: "bad-diffbits".to_owned(),
                permanence: VerdictPermanence::Permanent,
            },
        })
    );
    assert_eq!(header_chain.tip_height(), 6);
}

#[test]
fn neutral_contextual_rules_that_refuse_nothing_leave_the_header_chain_whole() {
    let chain = RegtestChain::with_spends();

    let (synced, header_chain) = sync_headers_under(&chain, &NoContextualRules);

    assert_eq!(synced.unwrap().appended_count, chain.blocks.len() - 1);
    assert_eq!(header_chain.tip_hash(), chain.tip().block_hash);
}

/// The `consensus` crate behind the seam: a regtest header stamped before the median time past of
/// its ancestors stops the header sync with the rule and reason.
#[test]
fn breaking_a_header_older_than_the_median_time_past_stops_the_header_sync_with_the_reason() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(6);
    let first_block_time = chain.blocks[1].header.time;
    chain.mine_at_time(first_block_time);
    chain.mine_empty_blocks(2);
    let rules =
        ConsensusHeaderRules::for_chain(bitcoin2050::chain::ChainName::Regtest, NodeClock::System);

    let (refusal, header_chain) = sync_headers_under(&chain, &rules);

    assert_eq!(
        refusal,
        Err(HeaderSyncError::ContextRefused {
            height: 7,
            block_hash: chain.tip_at(7).block_hash,
            refusal: HeaderContextRefusal::RuleBroken {
                rule_identifier: "CONSENSUS-HEADER-007",
                reason: "time-too-old".to_owned(),
                permanence: VerdictPermanence::Permanent,
            },
        })
    );
    assert_eq!(header_chain.tip_height(), 6);
}

/// A header more than two hours ahead of the clock is refused for now only: its refusal says it may
/// change with time, so that nothing remembers it as invalid.
#[test]
fn neutral_a_header_ahead_of_the_clock_is_refused_without_a_permanent_verdict() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(3);
    let block_3_time = chain.blocks[3].header.time;
    chain.mine_empty_blocks(1);
    // The node allows two hours ahead of the clock: block 3 fits in them, block 4, ten minutes
    // later, does not.
    let clock_five_minutes_short = UnixTimeSeconds::new(i64::from(block_3_time) + 300 - 2 * 3_600);
    let rules = ConsensusHeaderRules::for_chain(
        bitcoin2050::chain::ChainName::Regtest,
        NodeClock::Fixed(clock_five_minutes_short),
    );

    let (refusal, header_chain) = sync_headers_under(&chain, &rules);

    let Err(HeaderSyncError::ContextRefused {
        height, refusal, ..
    }) = refusal
    else {
        panic!("the header ahead of the clock must be refused");
    };
    assert_eq!(height, 4);
    assert_eq!(refusal.permanence(), VerdictPermanence::MayChangeWithTime);
    assert_eq!(header_chain.tip_height(), 3);
}

/// Every header of a whole regtest chain passes the `consensus` crate's rules, the same chain the
/// sync tests download.
#[test]
fn passing_every_header_of_a_regtest_chain_passes_the_consensus_rules() {
    let chain = RegtestChain::with_spends();
    let rules =
        ConsensusHeaderRules::for_chain(bitcoin2050::chain::ChainName::Regtest, NodeClock::System);

    let (synced, header_chain) = sync_headers_under(&chain, &rules);

    assert_eq!(synced.unwrap().appended_count, chain.blocks.len() - 1);
    assert_eq!(header_chain.tip_hash(), chain.tip().block_hash);
}
