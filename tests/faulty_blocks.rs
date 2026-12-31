//! The validation of the crates against its own verdicts.

#[path = "support/crafted_blocks.rs"]
mod crafted_blocks;

use bitcoin::hashes::Hash;
use bitcoin::{BlockHash, OutPoint, Txid};
use bitcoin2050_consensus::Network;
use bitcoin2050_utxo_store::Coin;
use bitcoin2050_validation::test_support::{MarkerVerifier, store_holding};
use bitcoin2050_validation::{
    ChainOutcome, ChainSegment, PipelineOptions, UndoRetention, validate_in_pipeline,
    validate_sequentially,
};
use crafted_blocks::{Mutation, Spendable, SpendableCoin, Template, craft_block};

/// The reason expected for each faulty block.
const KNOWN_VERDICTS: &str = include_str!("data/faulty-blocks.txt");

/// The height of the crafted blocks: past the 100 blocks of maturity, before regtest's first
/// halving at 150, as in the oracle's own tests.
const CRAFTED_HEIGHT: u32 = 120;
/// Regtest's easiest target.
const REGTEST_BITS: u32 = 0x207f_ffff;
const SUBSIDY_SATS: u64 = 5_000_000_000;
/// The heights of the two coinbase coins the blocks may spend: one 119 blocks deep, one a single
/// block deep.
const MATURE_COIN_HEIGHT: u32 = 1;
const IMMATURE_COIN_HEIGHT: u32 = CRAFTED_HEIGHT - 1;
const OP_TRUE: u8 = 0x51;
/// The rules the crate leaves to its caller, as its documentation says: those of the header in its
/// chain, and those of `check_contextual_block`.
const RULES_LEFT_OUT: [&str; 4] = [
    "bad-diffbits",
    "time-too-old",
    "bad-cb-height",
    "bad-txns-nonfinal",
];

fn template() -> Template {
    Template {
        version: 0x2000_0000,
        previous_block_hash: BlockHash::from_byte_array([1; 32]),
        current_time: 1_800_000_000,
        minimum_time: 1_799_999_000,
        bits: REGTEST_BITS,
        height: CRAFTED_HEIGHT,
        coinbase_value_sats: SUBSIDY_SATS,
    }
}

fn spendable_coin(txid_byte: u8) -> SpendableCoin {
    SpendableCoin {
        outpoint: OutPoint {
            txid: Txid::from_byte_array([txid_byte; 32]),
            vout: 0,
        },
        value_sats: SUBSIDY_SATS,
    }
}

fn spendable() -> Spendable {
    Spendable {
        mature: spendable_coin(2),
        immature: spendable_coin(3),
    }
}

/// The set the crafted blocks are judged on: the two coinbase coins they may spend.
fn initial_coins() -> Vec<(bitcoin2050_utxo_store::OutPoint, Coin)> {
    let coin_at = |height| Coin {
        height,
        is_coinbase: true,
        amount_sats: SUBSIDY_SATS,
        script_pubkey: vec![OP_TRUE].into(),
    };
    let outpoint_of = |txid_byte| bitcoin2050_utxo_store::OutPoint {
        txid: [txid_byte; 32],
        output_index: 0,
    };
    vec![
        (outpoint_of(2), coin_at(MATURE_COIN_HEIGHT)),
        (outpoint_of(3), coin_at(IMMATURE_COIN_HEIGHT)),
    ]
}

/// The reason for `mutation`; `None` for an accepted block.
fn observed_reason(mutation: Mutation) -> Option<String> {
    let prefix = format!("{mutation:?}: ");
    let reason = KNOWN_VERDICTS
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap();
    if reason == "accepted" {
        return None;
    }
    Some(reason.to_owned())
}

/// Both executors' outcome on the block of `mutation`, which must agree.
fn outcome_of(mutation: Mutation) -> ChainOutcome {
    let block = craft_block(mutation, &template(), &spendable()).unwrap();
    let blocks = vec![bitcoin::consensus::serialize(&block)];
    let segment = ChainSegment::new(Network::Regtest, CRAFTED_HEIGHT, &blocks);
    let mut sequential_set = store_holding(&initial_coins()).unwrap();
    let sequential = validate_sequentially(
        &mut sequential_set,
        &segment,
        &MarkerVerifier,
        UndoRetention::Discard,
    )
    .unwrap();
    let mut pipeline_set = store_holding(&initial_coins()).unwrap();
    let options = PipelineOptions::with_threads(std::num::NonZeroUsize::new(3).unwrap());
    let pipelined = validate_in_pipeline(
        &mut pipeline_set,
        &segment,
        &MarkerVerifier,
        options,
        UndoRetention::Discard,
    )
    .unwrap();
    assert_eq!(pipelined.outcome, sequential.outcome, "{mutation:?}");
    sequential.outcome
}

fn is_left_out(reason: &str) -> bool {
    RULES_LEFT_OUT.contains(&reason)
}

/// On each of the 14 blocks, the crate names the reason, or accepts a block whose only defect is a
/// rule it leaves out.
#[test]
fn derived_every_stage_agrees_on_the_faulty_blocks() {
    let mut accepted_wrongly = Vec::new();
    for mutation in Mutation::ALL {
        let reason = observed_reason(mutation);
        assert_eq!(
            reason.as_deref(),
            mutation.expected_reason(),
            "{mutation:?}: the oracle's record and its expectation differ"
        );

        let outcome = outcome_of(mutation);

        let stage_reason = outcome
            .first_failure
            .as_ref()
            .map(|failure| failure.error.reject_reason().unwrap());
        if stage_reason == reason.as_deref() {
            continue;
        }
        let reason = reason.unwrap();
        assert_eq!(stage_reason, None, "{mutation:?}: expected {reason}");
        assert!(is_left_out(&reason), "{mutation:?}: {reason}");
        accepted_wrongly.push(mutation);
    }

    assert_eq!(
        accepted_wrongly,
        vec![
            Mutation::WrongBits,
            Mutation::TimeTooOld,
            Mutation::MissingCoinbaseHeight,
        ]
    );
}
