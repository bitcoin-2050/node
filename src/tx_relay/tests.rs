//! The relay's behaviour with two peers over a chain in memory: what it asks, answers, announces
//! and refuses.

use std::time::Duration;

use bitcoin2050_p2p::message::{InventoryEntry, NetworkMessage, ServiceFlags};
use bitcoin2050_primitives::{IdentifiedBlock, Transaction};

use super::incoming::{RelayContext, transaction_message};
use super::random::RelayRandom;
use super::{
    ExtraTransaction, LinkPurpose, MAX_EXTRA_TRANSACTIONS_FOR_COMPACT_BLOCKS, MSG_TX,
    MSG_WITNESS_TX, MSG_WTX, RelayAction, RelayDisconnection, RelayPeerInfo, RelaySettings,
    TransactionRelay, TransactionRelayMessage,
};
use crate::block_reconstruction::{MempoolInPlace, PartialBlock};
use crate::clock::Instant;
use crate::compact_block::HeaderAndShortIds;
use crate::compact_relay::compact_block_from;
use crate::mempool::Mempool;
use crate::mempool::options::MempoolOptions;
use crate::misbehaviour::DropCause;
use crate::peer_permissions::{PeerPermissions, UsualRelaying};
use crate::peer_pool::PeerId;
use crate::test_blocks::{genesis_header, spend_of_seed};
use crate::test_mempool::{
    FEE_SATS, TEST_COIN_VALUE_SATS, TestChain, bytes_of, confirmed_outpoint, context_on, output_of,
    spending,
};

/// Long enough for every Poisson timer and request delay of the relay.
const LATER: Duration = Duration::from_secs(3_600);

pub(super) fn peer_info() -> RelayPeerInfo {
    RelayPeerInfo {
        purpose: LinkPurpose::BlocksAndTransactions,
        wants_transactions: true,
        relays_by_wtxid: true,
        is_inbound: false,
        services: ServiceFlags::WITNESS,
        common_version: 70_016,
        network_key: 0,
    }
}

pub(super) fn relay_with_two_peers() -> (TransactionRelay, PeerId, PeerId) {
    let mut relay = TransactionRelay::new(RelayRandom::seeded(2_050));
    relay.set_initial_download(false);
    let (first, second) = (PeerId::for_tests(1), PeerId::for_tests(2));
    relay.peer_connected(first, peer_info());
    relay.peer_connected(second, peer_info());
    (relay, first, second)
}

pub(super) fn wtxid_entry(transaction: &Transaction) -> InventoryEntry {
    InventoryEntry {
        kind: MSG_WTX,
        hash: *transaction.identifiers().wtxid.as_hash(),
    }
}

pub(super) fn sent_to(actions: &[RelayAction], peer: PeerId) -> Vec<NetworkMessage> {
    actions
        .iter()
        .filter_map(|action| match action {
            RelayAction::Send {
                peer: target,
                message,
            } if *target == peer => Some(message.clone()),
            _ => None,
        })
        .collect()
}

/// The peers noted as the givers of a transaction the mempool took.
fn peers_noted(actions: &[RelayAction]) -> Vec<PeerId> {
    actions
        .iter()
        .filter_map(|action| match action {
            RelayAction::NoteTransaction { peer } => Some(*peer),
            _ => None,
        })
        .collect()
}

/// Two turns of the relay, `LATER` apart, so that every timer is due.
fn tick_twice(
    relay: &mut TransactionRelay,
    mempool: &mut Mempool,
    chain: &TestChain,
    start: Instant,
) -> Vec<RelayAction> {
    let mut actions = Vec::new();
    for now in [start, start + LATER, start + LATER + LATER] {
        let mut context = RelayContext {
            mempool,
            accept: context_on(chain),
            now,
        };
        actions.extend(relay.tick(&mut context));
    }
    actions
}

#[test]
fn passing_a_transaction_from_one_peer_is_announced_to_the_other_by_wtxid() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, second) = relay_with_two_peers();
    let start = Instant::now();
    tick_twice(&mut relay, &mut mempool, &chain, start);
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let mut context = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: start,
    };
    relay.take_message(
        first,
        TransactionRelayMessage::Transaction(bytes_of(&transaction)),
        &mut context,
    );
    let actions = tick_twice(&mut relay, &mut mempool, &chain, start + LATER + LATER);

    let to_second = sent_to(&actions, second);
    let announced = to_second.iter().any(|message| {
        matches!(message, NetworkMessage::Inventory(list) if list.entries() == [wtxid_entry(&transaction)])
    });
    assert!(announced, "{to_second:?}");
    let to_first = sent_to(&actions, first);
    assert!(
        !to_first
            .iter()
            .any(|message| matches!(message, NetworkMessage::Inventory(_))),
        "the sender knows it: {to_first:?}"
    );
}

/// A payment that comes in the very turn where a peer connects is told to it as to any other: not at once, which would show
/// when it came, and not never.
#[test]
fn derived_a_payment_of_the_turn_where_a_peer_connects_is_announced_to_it() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, second) = relay_with_two_peers();
    let start = Instant::now();
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let mut context = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: start,
    };
    let payment = TransactionRelayMessage::Transaction(bytes_of(&transaction));
    relay.take_message(first, payment, &mut context);

    let at_once = relay.tick(&mut context);
    let later = tick_twice(&mut relay, &mut mempool, &chain, start + LATER);

    let is_told = |actions: &[RelayAction]| {
        let said = sent_to(actions, second);
        said.iter().any(|message| {
            matches!(message, NetworkMessage::Inventory(list) if list.entries() == [wtxid_entry(&transaction)])
        })
    };
    assert!(!is_told(&at_once));
    assert!(is_told(&later));
}

/// Two peers, and a third there for its blocks alone, which asks for transactions all the same.
fn relay_with_a_blocks_link() -> (TransactionRelay, PeerId, PeerId) {
    let (mut relay, first, _second) = relay_with_two_peers();
    let blocks_alone = PeerId::for_tests(3);
    let info = RelayPeerInfo {
        purpose: LinkPurpose::BlocksAlone,
        ..peer_info()
    };
    relay.peer_connected(blocks_alone, info);
    (relay, first, blocks_alone)
}

/// Neither the transaction, once announced to the others, nor the rate that the node asks them for, nor an answer to a question.
#[test]
fn neutral_a_link_for_blocks_alone_hears_of_no_transaction() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, blocks_alone) = relay_with_a_blocks_link();
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let start = Instant::now();
    let mut actions = tick_twice(&mut relay, &mut mempool, &chain, start);
    let mut context = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: start,
    };
    let given = TransactionRelayMessage::Transaction(bytes_of(&transaction));
    relay.take_message(first, given, &mut context);
    let request = TransactionRelayMessage::GetData(vec![wtxid_entry(&transaction)]);

    actions.extend(relay.take_message(blocks_alone, request, &mut context));
    let later = start + LATER + LATER;
    actions.extend(tick_twice(&mut relay, &mut mempool, &chain, later));

    assert_eq!(sent_to(&actions, blocks_alone), []);
    let to_second = sent_to(&actions, PeerId::for_tests(2));
    let is_told = |sent: &NetworkMessage| matches!(sent, NetworkMessage::Inventory(_));
    assert!(to_second.iter().any(is_told), "{to_second:?}");
}

/// It was told that the node takes no transaction there: it is left, and what it sent is not looked at.
#[test]
fn breaking_a_transaction_on_a_link_for_blocks_alone_ends_it() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, _first, blocks_alone) = relay_with_a_blocks_link();
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let named = wtxid_entry(&transaction);
    let mut context = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: Instant::now(),
    };
    let cases = [
        (
            TransactionRelayMessage::Transaction(bytes_of(&transaction)),
            RelayDisconnection::TransactionOnABlocksLink,
            "transaction sent in violation of protocol".to_owned(),
        ),
        (
            TransactionRelayMessage::Inventory(vec![named]),
            RelayDisconnection::AnnouncedOnABlocksLink { hash: named.hash },
            format!(
                "transaction ({}) inv sent in violation of protocol",
                named.hash
            ),
        ),
    ];

    for (message, reason, words) in cases {
        let actions = relay.take_message(blocks_alone, message, &mut context);

        let left = RelayAction::Disconnect {
            peer: blocks_alone,
            reason,
        };
        assert_eq!(actions, [left]);
        assert_eq!(reason.to_string(), words);
        assert!(!DropCause::TransactionRelay(reason).is_a_punishment());
    }
    assert_eq!(mempool.len(), 0);
}

/// Named by a `txid` when it said that it would name them by `wtxid`: passed over on every link, and a link for blocks alone goes on.
#[test]
fn neutral_an_entry_passed_over_does_not_end_a_link_for_blocks_alone() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, _first, blocks_alone) = relay_with_a_blocks_link();
    let mut context = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: Instant::now(),
    };
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let by_txid = InventoryEntry {
        kind: MSG_TX,
        hash: *transaction.identifiers().txid.as_hash(),
    };

    let message = TransactionRelayMessage::Inventory(vec![by_txid]);
    let actions = relay.take_message(blocks_alone, message, &mut context);

    assert_eq!(actions, []);
}

#[test]
fn breaking_a_mempool_request_is_answered_by_disconnection() {
    let chain = TestChain::with_coins(0);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, _second) = relay_with_two_peers();
    let mut context = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: Instant::now(),
    };

    let actions = relay.take_message(first, TransactionRelayMessage::MempoolRequest, &mut context);

    assert_eq!(
        actions,
        vec![RelayAction::Disconnect {
            peer: first,
            reason: RelayDisconnection::MempoolRequestWithoutBloom
        }]
    );
}

#[test]
fn breaking_a_transaction_not_announced_to_the_peer_is_not_found() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, second) = relay_with_two_peers();
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let start = Instant::now();
    let mut context = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: start,
    };
    relay.take_message(
        first,
        TransactionRelayMessage::Transaction(bytes_of(&transaction)),
        &mut context,
    );

    let request = TransactionRelayMessage::GetData(vec![wtxid_entry(&transaction)]);
    let actions = relay.take_message(second, request, &mut context);

    let answers = sent_to(&actions, second);
    assert!(
        matches!(answers.as_slice(), [NetworkMessage::NotFound(list)] if list.entries() == [wtxid_entry(&transaction)])
    );
}

#[test]
fn derived_only_the_first_giver_of_a_transaction_is_noted_for_the_eviction() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, second) = relay_with_two_peers();
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let mut actions = Vec::new();
    for peer in [first, second] {
        let mut context = RelayContext {
            mempool: &mut mempool,
            accept: context_on(&chain),
            now: Instant::now(),
        };
        let message = TransactionRelayMessage::Transaction(bytes_of(&transaction));
        actions.extend(relay.take_message(peer, message, &mut context));
    }

    assert_eq!(peers_noted(&actions), [first]);
}

#[test]
fn neutral_a_transaction_during_the_initial_download_is_ignored() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, _second) = relay_with_two_peers();
    relay.set_initial_download(true);
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let mut context = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: Instant::now(),
    };

    relay.take_message(
        first,
        TransactionRelayMessage::Transaction(bytes_of(&transaction)),
        &mut context,
    );

    assert!(mempool.is_empty());
}

#[test]
fn inverse_an_announcement_is_requested_then_its_transaction_accepted_and_served() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, second) = relay_with_two_peers();
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let start = Instant::now();
    let mut announcing = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: start,
    };
    relay.take_message(
        first,
        TransactionRelayMessage::Inventory(vec![wtxid_entry(&transaction)]),
        &mut announcing,
    );
    let request_actions = tick_twice(&mut relay, &mut mempool, &chain, start);
    let requested = sent_to(&request_actions, first).iter().any(|message| {
        matches!(message, NetworkMessage::GetData(list) if list.entries() == [wtxid_entry(&transaction)])
    });
    assert!(requested);

    let mut receiving = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: start + LATER,
    };
    relay.take_message(
        first,
        TransactionRelayMessage::Transaction(bytes_of(&transaction)),
        &mut receiving,
    );
    tick_twice(&mut relay, &mut mempool, &chain, start + LATER * 3);
    let mut serving = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: start + LATER * 6,
    };
    let serve_actions = relay.take_message(
        second,
        TransactionRelayMessage::GetData(vec![wtxid_entry(&transaction)]),
        &mut serving,
    );

    assert_eq!(
        sent_to(&serve_actions, second),
        vec![transaction_message(bytes_of(&transaction)).unwrap()]
    );
}

/// Bytes after a transaction are ignored, as every node does. They are given to nobody else, nor kept: a small payment would hold the four million
/// bytes of the largest message for as long as it waits.
#[test]
fn neutral_what_follows_a_transaction_in_its_message_is_ignored_and_let_go_of() {
    const LARGEST_MESSAGE_BYTES: usize = 4_000_000;
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, second) = relay_with_two_peers();
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let mut followed = bytes_of(&transaction);
    followed.resize(LARGEST_MESSAGE_BYTES, 0x2a);
    let start = Instant::now();
    let mut receiving = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: start,
    };

    let given = TransactionRelayMessage::Transaction(followed);
    relay.take_message(first, given, &mut receiving);
    tick_twice(&mut relay, &mut mempool, &chain, start + LATER);
    let wtxid = transaction.identifiers().wtxid;
    let kept = mempool.entry_by_wtxid(&wtxid).unwrap().raw_bytes.capacity();
    let mut serving = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: start + LATER * 6,
    };
    let request = TransactionRelayMessage::GetData(vec![wtxid_entry(&transaction)]);
    let serve_actions = relay.take_message(second, request, &mut serving);

    assert_eq!(
        sent_to(&serve_actions, second),
        vec![transaction_message(bytes_of(&transaction)).unwrap()]
    );
    assert!(kept < 1_000, "{kept} bytes kept");
}

#[test]
fn derived_an_orphan_waits_for_its_parent_asked_by_txid_then_both_enter() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, _second) = relay_with_two_peers();
    let parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let child = spending(
        &[output_of(&parent, 0)],
        &[TEST_COIN_VALUE_SATS - 2 * FEE_SATS],
    );
    let start = Instant::now();
    let mut orphan_arriving = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: start,
    };
    relay.take_message(
        first,
        TransactionRelayMessage::Transaction(bytes_of(&child)),
        &mut orphan_arriving,
    );
    assert_eq!(relay.orphan_count(), 1);
    let actions = tick_twice(&mut relay, &mut mempool, &chain, start);
    let parent_request = InventoryEntry {
        kind: MSG_WITNESS_TX,
        hash: *parent.identifiers().txid.as_hash(),
    };
    let asked_parent = sent_to(&actions, first).iter().any(|message| {
        matches!(message, NetworkMessage::GetData(list) if list.entries() == [parent_request])
    });
    assert!(asked_parent);

    let mut parent_arriving = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: start + LATER,
    };
    relay.take_message(
        first,
        TransactionRelayMessage::Transaction(bytes_of(&parent)),
        &mut parent_arriving,
    );
    tick_twice(&mut relay, &mut mempool, &chain, start + LATER);

    assert_eq!(mempool.len(), 2);
    assert_eq!(relay.orphan_count(), 0);
}

/// The payments of a peer whose every payment is relayed are wanted, whatever they pay.
#[test]
fn neutral_a_peer_whose_payments_are_all_relayed_is_sent_no_fee_filter() {
    let chain = TestChain::with_coins(0);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, relayed, usual) = relay_with_two_peers();
    let permissions = PeerPermissions::usual(UsualRelaying {
        is_relaying: true,
        is_relaying_again: true,
    });
    relay.grant(relayed, permissions);

    let actions = tick_twice(&mut relay, &mut mempool, &chain, Instant::now());

    let is_sent_a_filter = |peer| {
        let messages = sent_to(&actions, peer);
        messages
            .iter()
            .any(|message| matches!(message, NetworkMessage::FeeFilter(_)))
    };
    assert!(is_sent_a_filter(usual));
    assert!(!is_sent_a_filter(relayed));
}

#[test]
fn derived_the_fee_filter_is_the_most_money_in_initial_download_and_the_floor_after() {
    let chain = TestChain::with_coins(0);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, _second) = relay_with_two_peers();
    relay.set_initial_download(true);
    let start = Instant::now();
    let during = tick_twice(&mut relay, &mut mempool, &chain, start);
    relay.set_initial_download(false);
    let after = tick_twice(&mut relay, &mut mempool, &chain, start + LATER * 4);

    let filters = |actions: &[RelayAction]| -> Vec<i64> {
        sent_to(actions, first)
            .iter()
            .filter_map(|message| match message {
                NetworkMessage::FeeFilter(filter) => Some(filter.fee_rate_sats_per_kilo_vbyte),
                _ => None,
            })
            .collect()
    };
    let first_filter = filters(&during);
    assert_eq!(first_filter.len(), 1);
    assert!(first_filter[0] > 9_000_000, "{first_filter:?}");
    assert_eq!(filters(&after), vec![100]);
}

/// The most recent block of `transactions`, kept in a cache, as the follower keeps it when it
/// relays a block before its connection.
fn cache_of_block(
    transactions: Vec<Transaction>,
) -> crate::most_recent_block::MostRecentBlockCache {
    let block = bitcoin2050_primitives::Block {
        header: genesis_header(),
        transactions,
    };
    let bytes = block.encode(bitcoin2050_primitives::TransactionEncoding::WithWitness);
    let decoded = bitcoin2050_primitives::Block::decode_exact_with_identifiers(&bytes).unwrap();
    let compact = compact_block_from(&block, 1).unwrap();
    let kept = crate::most_recent_block::MostRecentBlock::new(bytes, &decoded, compact).unwrap();
    let cache = crate::most_recent_block::MostRecentBlockCache::new();
    cache.replace(kept);
    cache
}

/// A transaction of the most recent block, in no mempool, is still served to `getdata`.
#[test]
fn passing_a_transaction_of_the_most_recent_block_is_served_from_it() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, _second) = relay_with_two_peers();
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    relay.use_most_recent_block(cache_of_block(vec![transaction.clone()]));
    let mut context = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: Instant::now(),
    };

    let request = TransactionRelayMessage::GetData(vec![wtxid_entry(&transaction)]);
    let actions = relay.take_message(first, request, &mut context);

    let expected = transaction_message(bytes_of(&transaction)).unwrap();
    assert_eq!(sent_to(&actions, first), vec![expected]);
}

/// A block connected without being relayed before its connection does not replace the most recent
/// block: its transactions are not served.
#[test]
fn neutral_a_block_connected_leaves_the_most_recent_block_as_it_was() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, _second) = relay_with_two_peers();
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    relay.block_connected(std::slice::from_ref(&transaction));
    let mut context = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: Instant::now(),
    };

    let request = TransactionRelayMessage::GetData(vec![wtxid_entry(&transaction)]);
    let actions = relay.take_message(first, request, &mut context);

    assert!(matches!(
        sent_to(&actions, first).as_slice(),
        [NetworkMessage::NotFound(_)]
    ));
}

/// An output value far below the dust threshold of a P2WSH output: refused as `dust`.
const DUST_SATS: u64 = 1;
/// Outputs enough for a transaction above the usage bound of the transactions kept for compact
/// blocks.
const OUTPUTS_ABOVE_THE_USAGE_BOUND: usize = 2_500;

/// The compact form of a block holding a "coinbase" then `transactions` (only the short ids matter:
/// the header is not made to commit to them).
fn compact_block_holding(transactions: &[Transaction]) -> HeaderAndShortIds {
    let mut block_transactions = vec![spend_of_seed(0)];
    block_transactions.extend_from_slice(transactions);
    let block = bitcoin2050_primitives::Block {
        header: genesis_header(),
        transactions: block_transactions,
    };
    compact_block_from(&block, 7).unwrap()
}

/// The indexes a compact block of `transactions` asks for, with nothing in the mempool but what
/// `relay` keeps for compact blocks.
fn missing_with_extra_pool(relay: &TransactionRelay, transactions: &[Transaction]) -> Vec<u16> {
    let mempool = Mempool::new(MempoolOptions::default());
    let candidates = MempoolInPlace::new(&mempool).with_extra_pool(relay.extra_transactions());
    let compact = compact_block_holding(transactions);
    PartialBlock::from_compact_block(&compact, &candidates)
        .unwrap()
        .missing_indexes()
}

/// `transaction` as the relay keeps a refused one.
fn kept_refusal(transaction: &Transaction) -> ExtraTransaction {
    let identifiers = transaction.identifiers();
    ExtraTransaction::Refused(super::download::ReceivedTransaction {
        transaction: std::sync::Arc::new(transaction.clone()),
        raw_bytes: std::sync::Arc::new(bytes_of(transaction)),
        txid: identifiers.txid,
        wtxid: identifiers.wtxid,
    })
}

/// Two refusals of the same kind (`dust`): the small one is kept for compact blocks and fills its
/// slot, the one above the usage bound is not, and a block holding it asks for it.
#[test]
fn breaking_a_refused_transaction_above_the_usage_bound_is_not_kept() {
    let chain = TestChain::with_coins(2);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, _second) = relay_with_two_peers();
    let small_refusal = spending(&[confirmed_outpoint(0)], &[DUST_SATS; 10]);
    let large_refusal = spending(
        &[confirmed_outpoint(1)],
        &vec![DUST_SATS; OUTPUTS_ABOVE_THE_USAGE_BOUND],
    );
    let large_usage = crate::mempool::usage::transaction_inner_usage(&large_refusal);
    assert!(large_usage >= 100_000, "usage {large_usage}");
    for transaction in [&small_refusal, &large_refusal] {
        let mut context = RelayContext {
            mempool: &mut mempool,
            accept: context_on(&chain),
            now: Instant::now(),
        };
        let payload = bytes_of(transaction);
        relay.take_message(
            first,
            TransactionRelayMessage::Transaction(payload),
            &mut context,
        );
    }

    let kept: Vec<_> = relay
        .extra_transactions()
        .iter()
        .map(ExtraTransaction::wtxid)
        .collect();
    assert_eq!(kept, vec![small_refusal.identifiers().wtxid]);
    assert!(mempool.is_empty());
    assert_eq!(
        missing_with_extra_pool(&relay, &[small_refusal, large_refusal]),
        vec![2]
    );
}

/// A transaction kept for compact blocks fills its slot until the newer ones push it out; it is
/// then asked for again.
#[test]
fn inverse_a_kept_transaction_pushed_out_by_newer_ones_is_asked_for_again() {
    let (mut relay, _first, _second) = relay_with_two_peers();
    let oldest = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    relay.keep_for_compact_blocks(kept_refusal(&oldest));
    let before = missing_with_extra_pool(&relay, std::slice::from_ref(&oldest));

    for index in 1..=u8::try_from(MAX_EXTRA_TRANSACTIONS_FOR_COMPACT_BLOCKS).unwrap() {
        let newer = spending(
            &[confirmed_outpoint(index)],
            &[TEST_COIN_VALUE_SATS - FEE_SATS],
        );
        relay.keep_for_compact_blocks(kept_refusal(&newer));
    }
    let after = missing_with_extra_pool(&relay, std::slice::from_ref(&oldest));

    assert_eq!(before, Vec::<u16>::new());
    assert_eq!(after, vec![1]);
    assert_eq!(
        relay.extra_transactions().len(),
        MAX_EXTRA_TRANSACTIONS_FOR_COMPACT_BLOCKS
    );
}

/// As many are kept as the operator says, none at all included.
#[test]
fn passing_the_operator_says_how_many_refused_transactions_are_kept() {
    for most_extra_transactions in [0, 2] {
        let (mut relay, _first, _second) = relay_with_two_peers();
        relay.configure(RelaySettings {
            most_extra_transactions,
            ..RelaySettings::default()
        });
        for index in 0..5 {
            let refused = spending(
                &[confirmed_outpoint(index)],
                &[TEST_COIN_VALUE_SATS - FEE_SATS],
            );
            relay.keep_for_compact_blocks(kept_refusal(&refused));
        }
        assert_eq!(relay.extra_transactions().len(), most_extra_transactions);
    }
}

/// The most entries one `getdata` carries.
const MAX_GETDATA_ENTRIES: usize = 50_000;

/// A relay that accepted a transaction from its first peer and announced it to the second, which
/// may now ask for it; the transaction.
fn relay_that_announced_a_transaction(
    mempool: &mut Mempool,
    chain: &TestChain,
    start: Instant,
) -> (TransactionRelay, PeerId, Transaction) {
    let (mut relay, first, second) = relay_with_two_peers();
    tick_twice(&mut relay, mempool, chain, start);
    let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let mut context = RelayContext {
        mempool,
        accept: context_on(chain),
        now: start,
    };
    relay.take_message(
        first,
        TransactionRelayMessage::Transaction(bytes_of(&transaction)),
        &mut context,
    );
    tick_twice(&mut relay, mempool, chain, start + LATER + LATER);
    (relay, second, transaction)
}

/// The bytes the messages sent to `peer` count in its send buffer.
fn queued_bytes_to(actions: &[RelayAction], peer: PeerId) -> usize {
    sent_to(actions, peer)
        .iter()
        .map(crate::flow_control::queued_size_bytes)
        .sum()
}

/// One `getdata` naming a transaction 50,000 times is answered whole, a copy of the transaction per
/// entry, where the node answers transactions only while the peer's send buffer is within its
/// bound.
#[test]
fn breaking_one_getdata_naming_a_transaction_many_times_is_answered_within_the_send_buffer() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let start = Instant::now();
    let (mut relay, second, transaction) =
        relay_that_announced_a_transaction(&mut mempool, &chain, start);
    let request =
        TransactionRelayMessage::GetData(vec![wtxid_entry(&transaction); MAX_GETDATA_ENTRIES]);
    let mut context = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: start + LATER * 3,
    };

    let actions = relay.take_message(second, request, &mut context);

    let answer_bytes = crate::flow_control::queued_size_bytes(
        &transaction_message(bytes_of(&transaction)).unwrap(),
    );
    let answered_bytes = queued_bytes_to(&actions, second);
    assert!(
        answered_bytes <= crate::flow_control::MAX_SEND_BUFFER_BYTES + answer_bytes,
        "{answered_bytes} bytes answered at once for one getdata"
    );
}

/// The entries left are answered on the next turns, as the peer reads, every one of them.
#[test]
fn inverse_the_rest_of_a_large_getdata_is_answered_on_the_next_turns() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let start = Instant::now();
    let (mut relay, second, transaction) =
        relay_that_announced_a_transaction(&mut mempool, &chain, start);
    let request =
        TransactionRelayMessage::GetData(vec![wtxid_entry(&transaction); MAX_GETDATA_ENTRIES]);
    let mut context = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: start + LATER * 3,
    };
    let mut answered = sent_to(&relay.take_message(second, request, &mut context), second).len();

    let mut turn_start = start + LATER * 4;
    while answered < MAX_GETDATA_ENTRIES && turn_start < start + LATER * 100 {
        let actions = tick_twice(&mut relay, &mut mempool, &chain, turn_start);
        answered += sent_to(&actions, second)
            .iter()
            .filter(|message| matches!(message, NetworkMessage::Unknown(frame) if frame.command.as_text() == "tx"))
            .count();
        turn_start += LATER * 3;
    }

    assert_eq!(answered, MAX_GETDATA_ENTRIES);
}

/// The requests waiting count in the peer's receive buffer, and leave it as they are answered: a
/// peer sending `getdata` without reading is paused by its thread.
#[test]
fn derived_the_waiting_requests_count_in_the_receive_buffer_until_answered() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let start = Instant::now();
    let (mut relay, second, transaction) =
        relay_that_announced_a_transaction(&mut mempool, &chain, start);
    let send = std::sync::Arc::new(crate::flow_control::ByteGauge::new());
    let receive = std::sync::Arc::new(crate::flow_control::ByteGauge::new());
    let buffers = crate::flow_control::PeerBuffers::new(std::sync::Arc::clone(&send), receive);
    relay.use_buffers(second, buffers.clone());
    send.add(crate::flow_control::MAX_SEND_BUFFER_BYTES + 1);
    let request = TransactionRelayMessage::GetData(vec![wtxid_entry(&transaction); 10]);
    let mut context = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: start + LATER * 3,
    };

    let while_full = relay.take_message(second, request, &mut context);
    let waiting_while_full = buffers.received_bytes();
    send.remove(crate::flow_control::MAX_SEND_BUFFER_BYTES + 1);
    let after_drain = tick_twice(&mut relay, &mut mempool, &chain, start + LATER * 4);

    assert_eq!(sent_to(&while_full, second), Vec::new());
    assert_eq!(waiting_while_full, 10 * size_of::<InventoryEntry>());
    assert_eq!(
        sent_to(&after_drain, second)
            .iter()
            .filter(|message| matches!(message, NetworkMessage::Unknown(_)))
            .count(),
        10
    );
    assert_eq!(buffers.received_bytes(), 0);
}

/// A transaction replaced in the mempool is kept for compact blocks.
#[test]
fn passing_a_compact_block_naming_a_replaced_transaction_is_rebuilt_without_a_round_trip() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, _second) = relay_with_two_peers();
    let replaced = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let replacement = spending(
        &[confirmed_outpoint(0)],
        &[TEST_COIN_VALUE_SATS - FEE_SATS * 10],
    );
    for transaction in [&replaced, &replacement] {
        let mut context = RelayContext {
            mempool: &mut mempool,
            accept: context_on(&chain),
            now: Instant::now(),
        };
        relay.take_message(
            first,
            TransactionRelayMessage::Transaction(bytes_of(transaction)),
            &mut context,
        );
    }

    let missing = missing_with_extra_pool(&relay, std::slice::from_ref(&replaced));

    assert!(
        mempool
            .entry_by_wtxid(&replacement.identifiers().wtxid)
            .is_some()
    );
    assert!(
        mempool
            .entry_by_wtxid(&replaced.identifiers().wtxid)
            .is_none()
    );
    assert_eq!(missing, Vec::<u16>::new());
}

/// A child kept as an orphan, then its parent refused for paying no fee, are tried together as one
/// parent and one child, and both enter.
#[test]
fn passing_an_orphan_child_pays_for_its_zero_fee_parent_as_one_parent_one_child() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, _second) = relay_with_two_peers();
    let parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS]);
    let child = spending(
        &[output_of(&parent, 0)],
        &[TEST_COIN_VALUE_SATS - 10 * FEE_SATS],
    );
    let start = Instant::now();
    let mut context = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: start,
    };
    relay.take_message(
        first,
        TransactionRelayMessage::Transaction(bytes_of(&child)),
        &mut context,
    );
    let orphans_before_the_parent = relay.orphan_count();

    relay.take_message(
        first,
        TransactionRelayMessage::Transaction(bytes_of(&parent)),
        &mut context,
    );

    assert_eq!(orphans_before_the_parent, 1);
    assert!(mempool.contains_txid(&parent.identifiers().txid));
    assert!(mempool.contains_txid(&child.identifiers().txid));
    assert_eq!(relay.orphan_count(), 0);
}

/// The other side: the same zero-fee parent alone is refused and stays out, its refusal remembered
/// as reconsiderable, not for good.
#[test]
fn inverse_a_zero_fee_parent_alone_stays_out_of_the_mempool() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let (mut relay, first, _second) = relay_with_two_peers();
    let parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS]);
    let mut context = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: Instant::now(),
    };

    relay.take_message(
        first,
        TransactionRelayMessage::Transaction(bytes_of(&parent)),
        &mut context,
    );

    assert!(mempool.is_empty());
    assert_eq!(relay.orphan_count(), 0);
}

/// `transactions` in a block with the identifiers its decoding would hash.
fn identified_block_of(transactions: Vec<Transaction>) -> IdentifiedBlock {
    let mut identifiers = Vec::with_capacity(transactions.len());
    for transaction in &transactions {
        identifiers.push(transaction.identifiers());
    }
    let block = bitcoin2050_primitives::Block {
        header: genesis_header(),
        transactions,
    };
    IdentifiedBlock::from_parts(block, identifiers).unwrap()
}

/// What the relay sends `peer` once it announced `announced` and every timer is due.
fn actions_after_announcement(
    relay: &mut TransactionRelay,
    peer: PeerId,
    announced: &[&Transaction],
) -> Vec<NetworkMessage> {
    let chain = TestChain::with_coins(2);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let start = Instant::now();
    let mut announcing = RelayContext {
        mempool: &mut mempool,
        accept: context_on(&chain),
        now: start,
    };
    let mut entries = Vec::with_capacity(announced.len());
    for transaction in announced {
        entries.push(wtxid_entry(transaction));
    }
    relay.take_message(
        peer,
        TransactionRelayMessage::Inventory(entries),
        &mut announcing,
    );
    let actions = tick_twice(relay, &mut mempool, &chain, start);
    sent_to(&actions, peer)
}

/// Whether `messages` ask for `transaction`.
fn asks_for(messages: &[NetworkMessage], transaction: &Transaction) -> bool {
    messages.iter().any(|message| {
        matches!(message, NetworkMessage::GetData(list) if list.entries().contains(&wtxid_entry(transaction)))
    })
}

/// A block connected with the identifiers its decoding hashed: its transactions are remembered as
/// confirmed, and one announced again is not asked for.
#[test]
fn passing_a_transaction_of_a_block_connected_with_its_identifiers_is_not_asked_for() {
    let (mut relay, first, _second) = relay_with_two_peers();
    let confirmed = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    relay.block_connected_identified(&identified_block_of(vec![confirmed.clone()]));

    let sent = actions_after_announcement(&mut relay, first, &[&confirmed]);

    assert!(!asks_for(&sent, &confirmed), "{sent:?}");
}

/// Without the block, the same announcement is asked for: what the test above sees is the block's
/// doing.
#[test]
fn neutral_a_transaction_of_no_block_is_still_asked_for() {
    let (mut relay, first, _second) = relay_with_two_peers();
    let unconfirmed = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);

    let sent = actions_after_announcement(&mut relay, first, &[&unconfirmed]);

    assert!(asks_for(&sent, &unconfirmed), "{sent:?}");
}

/// The payments of the blocks of the initial download are not remembered: thousands of blocks would push out those that a peer
/// may still announce.
#[test]
fn neutral_the_blocks_of_the_initial_download_are_not_remembered() {
    let (mut relay, first, _second) = relay_with_two_peers();
    let confirmed = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    relay.set_initial_download(true);
    relay.block_connected(std::slice::from_ref(&confirmed));
    relay.block_connected_identified(&identified_block_of(vec![confirmed.clone()]));
    relay.set_initial_download(false);

    let sent = actions_after_announcement(&mut relay, first, &[&confirmed]);

    assert!(asks_for(&sent, &confirmed), "{sent:?}");
}

/// The block's identifiers lead the relay to the decisions it takes when it hashes the transactions
/// itself: the same messages for the same announcements.
#[test]
fn derived_a_block_connected_with_its_identifiers_decides_as_one_hashed_again() {
    let confirmed = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let unconfirmed = spending(&[confirmed_outpoint(1)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    let (mut hashing, hashing_peer, _) = relay_with_two_peers();
    let (mut identified, identified_peer, _) = relay_with_two_peers();
    hashing.block_connected(std::slice::from_ref(&confirmed));
    identified.block_connected_identified(&identified_block_of(vec![confirmed.clone()]));

    let announced = [&confirmed, &unconfirmed];
    let hashing_sent = actions_after_announcement(&mut hashing, hashing_peer, &announced);
    let identified_sent = actions_after_announcement(&mut identified, identified_peer, &announced);

    assert_eq!(hashing_sent, identified_sent);
    assert!(asks_for(&identified_sent, &unconfirmed));
}

/// The other way: once the block is disconnected, its transaction is no longer known as confirmed,
/// and an announcement of it is asked for again.
#[test]
fn inverse_a_block_connected_with_its_identifiers_then_disconnected_lets_its_transaction_be_asked_for()
 {
    let (mut relay, first, _second) = relay_with_two_peers();
    let confirmed = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
    relay.block_connected_identified(&identified_block_of(vec![confirmed.clone()]));
    relay.block_disconnected();

    let sent = actions_after_announcement(&mut relay, first, &[&confirmed]);

    assert!(asks_for(&sent, &confirmed), "{sent:?}");
}
