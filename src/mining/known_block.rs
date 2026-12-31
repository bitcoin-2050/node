//! A block given whole, whose payments the node checked when they entered its mempool: what remains is how it is put together,
//! its header and its coinbase. It is announced on that much ([`crate::solution_relay`]), as a block given back by its work
//! ([`super::solution`]), then goes through every check of any other block.

use std::collections::HashSet;
use std::fmt;

use bitcoin2050_consensus::{BlockHeight, block_subsidy_sats};
use bitcoin2050_primitives::{IdentifiedBlock, Transaction, TransactionIdentifiers, Txid};
use bitcoin2050_script::sigops::{MAX_BLOCK_SIGOPS_COST, legacy_sigop_count};
use bitcoin2050_validation::check::{BlockPlace, HeaderCheck, ReceiptChecks, check_decoded_block};

use super::solution::{COST_PER_LEGACY_SIGOP, paid_by};
use crate::block_rules::{ContextualFacts, check_contextual_rules_of_decoded};
use crate::chain::ChainName;
use crate::mempool::Mempool;
use crate::receipt_check::ReceivedCopy;

/// Why a block given whole is not announced before its whole check: none says that the block is wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockDoubt {
    /// It breaks a rule seen without any coin: its size, its root, its witnesses, its height.
    BreaksARule,
    /// The mempool does not hold one of its payments under this very form: nobody checked it.
    UnknownPayment,
    /// It holds a payment before the one it spends, or without it.
    PaymentOutOfPlace,
    /// Its coinbase pays more than the subsidy and the fees of its payments.
    PaysTooMuch,
    /// Its payments have too many signature operations together.
    TooManySigops,
}

impl fmt::Display for BlockDoubt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            BlockDoubt::BreaksARule => "it was given whole and breaks a rule",
            BlockDoubt::UnknownPayment => {
                "it was given whole and holds a payment that the node never checked"
            }
            BlockDoubt::PaymentOutOfPlace => {
                "it was given whole and holds a payment before the one it spends"
            }
            BlockDoubt::PaysTooMuch => "it was given whole and its coinbase pays too much",
            BlockDoubt::TooManySigops => "it was given whole with too many signature operations",
        })
    }
}

/// Where the block would stand: on the tip.
#[derive(Debug, Clone, Copy)]
pub struct PlaceOnTheTip {
    pub chain: ChainName,
    pub height: u32,
    pub facts: ContextualFacts,
}

/// Whether the block of `copy` holds nothing that the node has still to check with coins or scripts. `mempool` is that of the
/// block under it; `None` when there is none, or for a block of its coinbase alone.
///
/// # Errors
///
/// [`BlockDoubt`]: the block may still be good, and only its whole check tells.
pub fn check_known_block(
    copy: &ReceivedCopy,
    place: &PlaceOnTheTip,
    mempool: Option<&Mempool>,
) -> Result<(), BlockDoubt> {
    check_without_coins(copy, place)?;
    let block = copy.decoded.block();
    let (coinbase, payments) = block
        .transactions
        .split_first()
        .ok_or(BlockDoubt::BreaksARule)?;
    let known = sum_of_the_payments(payments, payment_identifiers(&copy.decoded), mempool)?;
    if coinbase_sigop_cost(coinbase).saturating_add(known.sigop_cost) > MAX_BLOCK_SIGOPS_COST {
        return Err(BlockDoubt::TooManySigops);
    }
    let subsidy_sats = block_subsidy_sats(BlockHeight::new(place.height), place.facts.network);
    let most_sats = subsidy_sats.saturating_add(known.fees_sats);
    let paid_sats = paid_by(coinbase).ok_or(BlockDoubt::PaysTooMuch)?;
    if paid_sats > most_sats {
        return Err(BlockDoubt::PaysTooMuch);
    }
    Ok(())
}

/// The rules of a block that need neither coins nor scripts, those of its place included.
fn check_without_coins(copy: &ReceivedCopy, place: &PlaceOnTheTip) -> Result<(), BlockDoubt> {
    let block = copy.decoded.block();
    let block_place = BlockPlace {
        network: place.chain.rule_chain(),
        height: place.height,
        header_check: HeaderCheck::ProofOfWork,
    };
    check_decoded_block(
        block_place,
        ReceiptChecks::None,
        &copy.decoded,
        copy.bytes.len(),
    )
    .map_err(|_broken_rule| BlockDoubt::BreaksARule)?;
    let block_hash = block.header.block_hash();
    check_contextual_rules_of_decoded(block, block_hash, place.height, &place.facts)
        .map_err(|_broken_rule| BlockDoubt::BreaksARule)
}

/// What the payments of a block add up to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct KnownPayments {
    fees_sats: u64,
    sigop_cost: u64,
}

fn payment_identifiers(decoded: &IdentifiedBlock) -> &[TransactionIdentifiers] {
    decoded.identifiers().get(1..).unwrap_or_default()
}

/// The sums of `payments`, each of them in `mempool`, after those it spends there.
fn sum_of_the_payments(
    payments: &[Transaction],
    identifiers: &[TransactionIdentifiers],
    mempool: Option<&Mempool>,
) -> Result<KnownPayments, BlockDoubt> {
    let mut known = KnownPayments::default();
    if payments.is_empty() {
        return Ok(known);
    }
    let mempool = mempool.ok_or(BlockDoubt::UnknownPayment)?;
    let mut placed: HashSet<Txid> = HashSet::with_capacity(payments.len());
    for (payment, ids) in payments.iter().zip(identifiers) {
        let entry = mempool
            .entry_by_wtxid(&ids.wtxid)
            .ok_or(BlockDoubt::UnknownPayment)?;
        let is_after_its_parents = payment.inputs.iter().all(|input| {
            let parent = &input.previous_output.txid;
            placed.contains(parent) || !mempool.contains_txid(parent)
        });
        if !is_after_its_parents || !placed.insert(ids.txid) {
            return Err(BlockDoubt::PaymentOutOfPlace);
        }
        let fee_sats = u64::try_from(entry.fee_sats).map_err(|_| BlockDoubt::PaysTooMuch)?;
        known.fees_sats = known.fees_sats.saturating_add(fee_sats);
        known.sigop_cost = known.sigop_cost.saturating_add(entry.sigop_cost);
    }
    Ok(known)
}

fn coinbase_sigop_cost(coinbase: &Transaction) -> u64 {
    u64::from(legacy_sigop_count(coinbase)).saturating_mul(COST_PER_LEGACY_SIGOP)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_block_template::coinbase::build_coinbase;
    use bitcoin2050_block_template::units::Sats;
    use bitcoin2050_consensus::UnixTimeSeconds;
    use bitcoin2050_primitives::{Block, OutPoint, SerializedAmount, TransactionEncoding, Witness};

    use super::*;
    use crate::header_rules::network_parameters_of;
    use crate::mempool::options::MempoolOptions;
    use crate::receipt_check::decode_submitted_block;
    use crate::test_blocks::{genesis_header, mined_block};
    use crate::test_mempool::{TEST_COIN_VALUE_SATS, confirmed_outpoint, spending};

    /// On the genesis block.
    const HEIGHT: u32 = 1;
    const POOL_SCRIPT: [u8; 2] = [0x51, 0x51];
    /// `OP_CHECKSIG`: one signature operation.
    const OP_CHECKSIG: u8 = 0xac;
    /// The fee of each payment held for tests.
    const FEE_SATS: u64 = 1_000;

    fn subsidy_sats() -> u64 {
        let network = network_parameters_of(ChainName::Regtest);
        block_subsidy_sats(BlockHeight::new(HEIGHT), network)
    }

    /// A payment of `spent` that needs no witness, as large as an ordinary one.
    fn payment_of(spent: OutPoint) -> Transaction {
        let mut payment = spending(&[spent], &[TEST_COIN_VALUE_SATS / 2]);
        payment.inputs[0].witness = Witness::default();
        payment
    }

    /// A payment, and one of what it made.
    fn parent_and_child() -> [Transaction; 2] {
        let parent = payment_of(confirmed_outpoint(1));
        let made = OutPoint {
            txid: parent.txid(),
            output_index: 0,
        };
        [parent, payment_of(made)]
    }

    fn mempool_of(payments: &[Transaction]) -> Mempool {
        let mut mempool = Mempool::new(MempoolOptions::default());
        for payment in payments {
            mempool.hold_for_tests(payment);
        }
        mempool
    }

    fn coinbase_paying(paid_sats: u64) -> Transaction {
        let value = Sats::new(paid_sats);
        build_coinbase(BlockHeight::new(HEIGHT), value, &POOL_SCRIPT)
    }

    fn block_of(coinbase: Transaction, payments: &[Transaction]) -> ReceivedCopy {
        let mut transactions = vec![coinbase];
        transactions.extend_from_slice(payments);
        copy_of(&mined_block(&genesis_header(), transactions))
    }

    fn copy_of(block: &Block) -> ReceivedCopy {
        decode_submitted_block(block.encode(TransactionEncoding::WithWitness)).unwrap()
    }
    fn doubt_of(copy: &ReceivedCopy, mempool: Option<&Mempool>) -> Result<(), BlockDoubt> {
        let place = PlaceOnTheTip {
            chain: ChainName::Regtest,
            height: HEIGHT,
            facts: ContextualFacts {
                network: network_parameters_of(ChainName::Regtest),
                parent_median_time_past: Some(UnixTimeSeconds::new(0)),
            },
        };
        check_known_block(copy, &place, mempool)
    }

    #[test]
    fn passing_a_block_of_its_coinbase_alone_needs_no_mempool() {
        let empty = block_of(coinbase_paying(subsidy_sats()), &[]);

        assert_eq!(doubt_of(&empty, None), Ok(()));
    }

    #[test]
    fn passing_a_block_of_payments_all_checked_raises_no_doubt() {
        let payments = parent_and_child();
        let most_sats = subsidy_sats() + 2 * FEE_SATS;
        let block = block_of(coinbase_paying(most_sats), &payments);

        assert_eq!(doubt_of(&block, Some(&mempool_of(&payments))), Ok(()));
    }

    #[test]
    fn breaking_a_payment_that_the_mempool_does_not_hold_is_a_doubt() {
        let [parent, child] = parent_and_child();
        let block = block_of(
            coinbase_paying(subsidy_sats()),
            &[parent.clone(), child.clone()],
        );

        assert_eq!(doubt_of(&block, None), Err(BlockDoubt::UnknownPayment));
        for held in [vec![], vec![parent], vec![child]] {
            let doubt = doubt_of(&block, Some(&mempool_of(&held)));
            assert_eq!(doubt, Err(BlockDoubt::UnknownPayment));
        }
    }

    /// Each payment is good, their order is not: the coins of the second are not there yet.
    #[test]
    fn breaking_a_payment_before_or_without_the_one_it_spends_is_a_doubt() {
        let [parent, child] = parent_and_child();
        let mempool = mempool_of(&[parent.clone(), child.clone()]);
        let coinbase = coinbase_paying(subsidy_sats());

        for payments in [vec![child.clone(), parent], vec![child]] {
            let doubt = doubt_of(&block_of(coinbase.clone(), &payments), Some(&mempool));
            assert_eq!(doubt, Err(BlockDoubt::PaymentOutOfPlace));
        }
    }

    #[test]
    fn breaking_a_satoshi_past_the_subsidy_and_the_fees_is_a_doubt() {
        let payments = parent_and_child();
        let too_much = subsidy_sats() + 2 * FEE_SATS + 1;
        let with_payments = block_of(coinbase_paying(too_much), &payments);
        let empty = block_of(coinbase_paying(subsidy_sats() + 1), &[]);
        let mut negative = coinbase_paying(subsidy_sats());
        negative.outputs[0].value = SerializedAmount(-1);

        assert_eq!(
            doubt_of(&with_payments, Some(&mempool_of(&payments))),
            Err(BlockDoubt::PaysTooMuch)
        );
        assert_eq!(doubt_of(&empty, None), Err(BlockDoubt::PaysTooMuch));
        assert_eq!(
            doubt_of(&block_of(negative, &[]), None),
            Err(BlockDoubt::BreaksARule)
        );
    }

    /// What needs no coin is looked at as in any block.
    #[test]
    fn breaking_a_rule_seen_without_coins_is_a_doubt() {
        let sound = block_of(coinbase_paying(subsidy_sats()), &[]);
        let other_root = copy_of(&Block {
            header: genesis_header(),
            ..sound.decoded.block().clone()
        });
        let mut other_height = coinbase_paying(subsidy_sats());
        other_height.inputs[0].script_sig = vec![0x52, 0x52];

        assert_eq!(doubt_of(&other_root, None), Err(BlockDoubt::BreaksARule));
        assert_eq!(
            doubt_of(&block_of(other_height, &[]), None),
            Err(BlockDoubt::BreaksARule)
        );
    }

    /// The payments were counted when they entered the mempool: the coinbase must leave them their room.
    #[test]
    fn derived_the_signature_operations_of_the_coinbase_count_with_the_others() {
        let mut coinbase = coinbase_paying(subsidy_sats());
        let most = usize::try_from(MAX_BLOCK_SIGOPS_COST / COST_PER_LEGACY_SIGOP).unwrap();
        coinbase.outputs[0].script_pubkey = vec![OP_CHECKSIG; most].into();
        let at_the_limit = coinbase_sigop_cost(&coinbase);
        let block = block_of(coinbase, &[]);

        assert_eq!(at_the_limit, MAX_BLOCK_SIGOPS_COST);
        assert_eq!(doubt_of(&block, None), Ok(()));
    }
}
