//! The two passes fed by hand, message by message.

use std::num::NonZeroU32;

use bitcoin2050_consensus::{HeadersSyncParameters, NetworkParameters, UnixTimeSeconds};
use bitcoin2050_p2p::constants::MAX_HEADERS_PER_MESSAGE;
use bitcoin2050_p2p::network::Network;
use bitcoin2050_primitives::BlockHeader;

use super::{BranchPasses, BranchStart, PassStep};
use crate::chain_work::ChainWork;
use crate::header_presync::{HeadersSyncPhase, LowWorkSync, PresyncError};
use crate::header_sync::HeaderSyncError;
use crate::test_blocks::{GENERATED_START_TIME, mined_regtest_headers};

/// One bit every so many headers.
const PERIOD: u32 = 10;
/// The headers that wait for the bits of those after them.
const WAITING: u32 = 100;
/// The work of one block of regtest.
const BLOCK_WORK: u128 = 2;
/// Two messages and a half.
const BRANCH_HEADERS: usize = MAX_HEADERS_PER_MESSAGE * 5 / 2;

fn passes_asking_for(block_count: usize) -> BranchPasses {
    let genesis = Network::Regtest.genesis_header();
    let own_work = ChainWork::of_bits(genesis.bits);
    let asked = own_work.as_u128() + BLOCK_WORK * u128::try_from(block_count).unwrap();
    let low_work = LowWorkSync {
        minimum_chain_work: ChainWork::from_u128(asked),
        headers_sync: HeadersSyncParameters {
            commitment_period_blocks: NonZeroU32::new(PERIOD).unwrap(),
            redownload_buffer_blocks: WAITING,
        },
        network: &NetworkParameters::REGTEST,
        now: UnixTimeSeconds::new(i64::from(GENERATED_START_TIME) + 600 * 100_000),
        budget_headers: usize::MAX,
        known_message_ends: &[],
    };
    let start = BranchStart {
        height: 0,
        header: genesis,
        chain_work: own_work,
        median_time_past: i64::from(genesis.time),
    };
    BranchPasses::from_start(start, Network::Regtest, low_work).unwrap()
}

fn messages_of(headers: &[BlockHeader]) -> Vec<&[BlockHeader]> {
    headers.chunks(MAX_HEADERS_PER_MESSAGE).collect()
}

/// The headers that `passes` lets be kept once `headers` were given twice.
fn kept_of(passes: &mut BranchPasses, headers: &[BlockHeader]) -> Vec<BlockHeader> {
    let mut kept = Vec::new();
    for message in [messages_of(headers), messages_of(headers)].concat() {
        match passes.take(message).unwrap() {
            PassStep::GoOn { proven, .. } => kept.extend(proven),
            PassStep::Done { proven } => {
                kept.extend(proven);
                return kept;
            }
            PassStep::TooLittleWork { height } => panic!("too little work at {height}"),
        }
    }
    panic!("the branch is never kept");
}

#[test]
fn passing_a_branch_given_twice_is_kept_whole_and_in_order() {
    let branch = mined_regtest_headers(BRANCH_HEADERS, 1);
    let mut passes = passes_asking_for(BRANCH_HEADERS - 100);

    assert_eq!(kept_of(&mut passes, &branch), branch);
}

/// The second time, the peer gives another branch: nothing of it is kept before it has as much work.
#[test]
fn breaking_another_branch_the_second_time_is_refused() {
    let shown = mined_regtest_headers(BRANCH_HEADERS, 1);
    let other = mined_regtest_headers(BRANCH_HEADERS, 2);
    let mut passes = passes_asking_for(BRANCH_HEADERS);
    for message in messages_of(&shown) {
        passes.take(message).unwrap();
    }

    let refused = passes.take(messages_of(&other)[0]).unwrap_err();

    // One bit in two matches by chance: the first that does not is not always the first one.
    assert!(matches!(
        refused,
        HeaderSyncError::Presync(PresyncError::CommitmentMismatch { height })
            if height <= WAITING
    ));
}

#[test]
fn breaking_a_branch_that_ends_too_soon_is_told_with_its_height() {
    let branch = mined_regtest_headers(BRANCH_HEADERS, 1);
    let mut passes = passes_asking_for(BRANCH_HEADERS + 1);
    let mut last_step = None;
    for message in messages_of(&branch) {
        last_step = Some(passes.take(message).unwrap());
    }

    let expected = u32::try_from(BRANCH_HEADERS).unwrap();
    assert!(matches!(
        last_step,
        Some(PassStep::TooLittleWork { height }) if height == expected
    ));
}

/// The peer reorganised, or says anything: what does not follow ends the passes.
#[test]
fn inverse_a_message_that_does_not_follow_ends_the_passes() {
    let branch = mined_regtest_headers(BRANCH_HEADERS, 1);
    let mut passes = passes_asking_for(BRANCH_HEADERS);
    passes.take(messages_of(&branch)[0]).unwrap();

    let refused = passes.take(messages_of(&branch)[0]).unwrap_err();

    let phase = HeadersSyncPhase::Presync;
    let height = u32::try_from(MAX_HEADERS_PER_MESSAGE).unwrap() + 1;
    let expected = PresyncError::NotContinuous { phase, height };
    assert!(matches!(refused, HeaderSyncError::Presync(error) if error == expected));
}

/// What is held for a peer never grows with the headers it gives, but for one bit in each period.
#[test]
fn derived_what_a_peer_makes_the_node_hold_is_bounded() {
    let branch = mined_regtest_headers(BRANCH_HEADERS, 1);
    let mut passes = passes_asking_for(BRANCH_HEADERS);
    let most_bits = BRANCH_HEADERS / usize::try_from(PERIOD).unwrap() + 1;
    let most_waiting = usize::try_from(WAITING).unwrap();
    for message in [messages_of(&branch), messages_of(&branch)].concat() {
        let is_done = matches!(passes.take(message).unwrap(), PassStep::Done { .. });
        let (bits, waiting) = passes.held_counts();

        assert!(bits <= most_bits, "{bits} bits");
        assert!(waiting <= most_waiting, "{waiting} headers wait");
        if is_done {
            assert_eq!(waiting, 0);
            return;
        }
    }
    panic!("the branch is never kept");
}
