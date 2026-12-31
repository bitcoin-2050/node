//! Tests of the rounds of the selection: which coins are tried first, together or not, and what is
//! said when none will do, in the five families.

use bitcoin2050_primitives::{Hash256, OutPoint, SerializedAmount, TransactionOutput, Txid};

use super::*;
use crate::wallet::model::coins::WalletCoin;
use crate::wallet::options::LongChains;

const INPUT_VBYTES: i64 = 68;
const LONG_CHAIN: &str = "Unconfirmed UTXOs are available, but spending them creates a chain of transactions that will be rejected by the mempool";

/// A coin to group, whose first byte of identifier is `index`.
struct Coin {
    index: u8,
    amount_sats: i64,
    depth: i32,
    is_from_me: bool,
    /// The address it is on.
    address: u8,
    kind: SpendKind,
    mempool: MempoolFootprint,
}

impl Coin {
    /// A coin received from others, six blocks deep, on an address of its own.
    fn new(index: u8, amount_sats: i64) -> Coin {
        Coin {
            index,
            amount_sats,
            depth: 6,
            is_from_me: false,
            address: index,
            kind: SpendKind::WitnessKeyHash,
            mempool: MempoolFootprint::default(),
        }
    }

    /// The wallet's own change, still in the mempool behind `ancestors` payments.
    fn own_unconfirmed(index: u8, amount_sats: i64, ancestors: usize) -> Coin {
        Coin {
            depth: 0,
            is_from_me: true,
            mempool: MempoolFootprint {
                ancestors,
                cluster_count: ancestors,
            },
            ..Coin::new(index, amount_sats)
        }
    }

    fn groupable(&self, parameters: &SelectionParameters) -> GroupableCoin {
        let coin = WalletCoin {
            outpoint: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([self.index; 32])),
                output_index: 0,
            },
            output: TransactionOutput {
                value: SerializedAmount(self.amount_sats),
                script_pubkey: vec![0x51, self.address].into(),
            },
            depth: self.depth,
            is_safe: true,
            time: 0,
            is_from_me: self.is_from_me,
        };
        GroupableCoin {
            candidate: CandidateCoin::new(
                coin,
                INPUT_VBYTES,
                parameters.effective_rate,
                parameters.long_term_rate,
            ),
            kind: self.kind,
            mempool: self.mempool,
        }
    }
}

/// A payment without a fee, by the default rules of the wallet.
fn free_payment() -> SelectionParameters {
    SelectionParameters {
        long_chains: LongChains::Refused,
        change_output_vbytes: 31,
        min_change_target_sats: 0,
        min_viable_change_sats: 0,
        change_fee_sats: 0,
        cost_of_change_sats: 0,
        effective_rate: FeeRate::ZERO,
        long_term_rate: FeeRate::per_kilo_vbyte(10_000),
        no_inputs_vbytes: 42,
        fee_payer: FeePayer::Sender,
        groups_by_address: false,
        includes_unsafe: false,
        max_transaction_weight: MAX_STANDARD_TX_WEIGHT,
        max_weight_on_unconfirmed: MAX_STANDARD_TX_WEIGHT,
        spends_unconfirmed_change: true,
        package_limits: (25, 64),
    }
}

/// The coins chosen for `target_sats`, by index, in order.
fn chosen(
    coins: &[Coin],
    target_sats: i64,
    parameters: &SelectionParameters,
) -> Result<Vec<u8>, RoundsFailure> {
    chosen_with_parents(coins, target_sats, parameters, &|_together| 0)
}

/// [`chosen`], among coins that owe `missing_parent_fee_of_all` for their parents when they are spent
/// together.
fn chosen_with_parents(
    coins: &[Coin],
    target_sats: i64,
    parameters: &SelectionParameters,
    missing_parent_fee_of_all: &dyn Fn(&[OutPoint]) -> i64,
) -> Result<Vec<u8>, RoundsFailure> {
    let mut groupable: Vec<GroupableCoin> = coins
        .iter()
        .map(|coin| coin.groupable(parameters))
        .collect();
    for coin in &mut groupable {
        let owed_alone_sats = missing_parent_fee_of_all(&[coin.candidate.coin.outpoint]);
        let candidate = &mut coin.candidate;
        candidate.parent_fee_sats = owed_alone_sats;
        candidate.fee_sats += owed_alone_sats;
        candidate.effective_value_sats -= owed_alone_sats;
    }
    let rules = SelectionRules {
        parameters,
        missing_parent_fee_of_all,
    };
    let mut random = NodeRandom::seeded(2_050);
    let result = select_coins(&mut groupable, target_sats, &rules, &mut random)?;
    let index_of = |coin: &CandidateCoin| coin.coin.outpoint.txid.as_hash().as_bytes()[0];
    let mut indexes: Vec<u8> = result.coins().iter().map(|coin| index_of(coin)).collect();
    indexes.sort_unstable();
    Ok(indexes)
}

fn message(text: &str) -> Result<Vec<u8>, RoundsFailure> {
    Err(RoundsFailure::Message(text.to_owned()))
}

/// Two coins of 10,000 come from one payment that owes 3,000; another coin, worth more, comes from one
/// that owes 6,000. Paying the first payment once costs less than paying the other: the two coins are
/// chosen together, though each of them alone counts the 3,000.
#[test]
fn derived_two_coins_that_share_a_parent_pay_for_it_once_in_the_choice() {
    let parameters = SelectionParameters {
        change_fee_sats: 100,
        cost_of_change_sats: 500,
        effective_rate: FeeRate::per_kilo_vbyte(40_000),
        ..free_payment()
    };
    let coins = [
        Coin::own_unconfirmed(1, 10_000, 1),
        Coin::own_unconfirmed(2, 10_000, 1),
        Coin::own_unconfirmed(3, 20_000, 1),
    ];
    let index_of = |outpoint: &OutPoint| outpoint.txid.as_hash().as_bytes()[0];
    let owed_once = |together: &[OutPoint]| {
        let has_a_child_of_the_first = together.iter().any(|outpoint| index_of(outpoint) < 3);
        let has_the_other = together.iter().any(|outpoint| index_of(outpoint) == 3);
        3_000 * i64::from(has_a_child_of_the_first) + 6_000 * i64::from(has_the_other)
    };
    let owed_by_each = |together: &[OutPoint]| {
        let owed = |outpoint| {
            if index_of(outpoint) == 3 {
                6_000
            } else {
                3_000
            }
        };
        together.iter().map(owed).sum()
    };

    let of_one_parent = chosen_with_parents(&coins, 8_000, &parameters, &owed_once);
    let of_two_parents = chosen_with_parents(&coins, 8_000, &parameters, &owed_by_each);

    assert_eq!(of_one_parent, Ok(vec![1, 2]));
    assert_eq!(of_two_parents, Ok(vec![3]));
}

/// The deepest coins first: a coin from others at one block, then the wallet's own change, are taken
/// only when what is safer does not pay.
#[test]
fn passing_each_round_accepts_a_coin_less_sure_than_the_one_before() {
    let parameters = free_payment();
    let one_deep = Coin {
        depth: 1,
        ..Coin::new(2, 10_000)
    };
    let coins = [
        Coin::own_unconfirmed(3, 10_000, 1),
        one_deep,
        Coin::new(1, 10_000),
    ];

    assert_eq!(chosen(&coins, 10_000, &parameters), Ok(vec![1]));
    assert_eq!(chosen(&coins, 20_000, &parameters), Ok(vec![1, 2]));
    assert_eq!(chosen(&coins, 30_000, &parameters), Ok(vec![1, 2, 3]));
}

/// A coin from others still in the mempool is spent only by who asks for unsafe coins.
#[test]
fn passing_an_unsafe_coin_is_taken_last_and_only_when_asked_for() {
    let received = Coin {
        is_from_me: false,
        ..Coin::own_unconfirmed(2, 10_000, 1)
    };
    let coins = [received, Coin::new(1, 10_000)];
    let cautious = free_payment();
    let daring = SelectionParameters {
        includes_unsafe: true,
        ..cautious
    };

    assert_eq!(
        chosen(&coins, 20_000, &cautious),
        Err(RoundsFailure::Insufficient)
    );
    assert_eq!(chosen(&coins, 20_000, &daring), Ok(vec![1, 2]));
    assert_eq!(chosen(&coins, 10_000, &daring), Ok(vec![1]));
}

/// Enough coins, but behind more payments than the mempool lets wait in a row: said as it is.
#[test]
fn breaking_a_chain_too_long_for_the_mempool_is_told() {
    let parameters = free_payment();
    let too_long = Coin::own_unconfirmed(2, 10_000, 25);
    let longest = Coin::own_unconfirmed(3, 10_000, 24);
    let without_change = SelectionParameters {
        spends_unconfirmed_change: false,
        ..parameters
    };

    assert_eq!(
        chosen(&[Coin::new(1, 5_000), too_long], 14_000, &parameters),
        message(LONG_CHAIN)
    );
    assert_eq!(chosen(&[longest], 10_000, &parameters), Ok(vec![3]));
    assert_eq!(
        chosen(
            &[Coin::own_unconfirmed(4, 10_000, 1)],
            10_000,
            &without_change
        ),
        Err(RoundsFailure::Insufficient)
    );
}

/// A transaction that may weigh too little for its outputs, for a change, or for its inputs.
#[test]
fn breaking_each_weight_too_small_is_told() {
    let at_most = |max_transaction_weight| SelectionParameters {
        max_transaction_weight,
        ..free_payment()
    };
    let coins = [Coin::new(1, 10_000), Coin::new(2, 9_000)];
    // The 42 bytes without inputs weigh 168; an input weighs 272, a change 124.
    let outputs_weight = 168;

    assert_eq!(
        chosen(&coins, 15_000, &at_most(outputs_weight)),
        message("Maximum transaction weight is less than transaction weight without inputs")
    );
    assert_eq!(
        chosen(&coins, 15_000, &at_most(outputs_weight + 100)),
        message("Maximum transaction weight is too low, can not accommodate change output")
    );
    assert_eq!(
        chosen(&coins, 15_000, &at_most(outputs_weight + 124 + 272)),
        message(MAX_WEIGHT_EXCEEDED)
    );
    assert_eq!(
        chosen(&coins, 9_500, &at_most(outputs_weight + 124 + 272)),
        Ok(vec![1])
    );
}

/// A transaction of version 3 that spends an unconfirmed other must be ten times lighter (BIP431): too heavy for that, it
/// is made with confirmed coins or not at all.
#[test]
fn breaking_a_weight_that_no_child_may_have_leaves_unconfirmed_coins_out() {
    let of_a_small_child = SelectionParameters {
        // Room for the outputs and a change, and for a part of an input.
        max_weight_on_unconfirmed: 168 + 124 + 100,
        ..free_payment()
    };
    let unconfirmed = Coin::own_unconfirmed(1, 10_000, 1);

    assert_eq!(
        chosen(std::slice::from_ref(&unconfirmed), 9_000, &of_a_small_child),
        message(MAX_WEIGHT_EXCEEDED)
    );
    assert_eq!(
        chosen(
            &[unconfirmed, Coin::new(2, 9_500)],
            9_000,
            &of_a_small_child
        ),
        Ok(vec![2])
    );
}

/// Kinds of address are not mixed while one of them pays, to say nothing of the others.
#[test]
fn neutral_kinds_of_address_are_mixed_only_when_none_is_enough() {
    let parameters = free_payment();
    let taproot = Coin {
        kind: SpendKind::TaprootKey,
        ..Coin::new(3, 12_000)
    };
    let coins = [Coin::new(1, 10_000), Coin::new(2, 10_000), taproot];

    let one_kind = chosen(&coins, 20_000, &parameters);
    let both_kinds = chosen(&coins, 32_000, &parameters);

    assert_eq!(one_kind, Ok(vec![1, 2]));
    assert_eq!(both_kinds, Ok(vec![1, 2, 3]));
}

/// Coins of one address go together when asked, so that the address is emptied; without it, one is
/// enough.
#[test]
fn inverse_the_coins_of_one_address_go_together_or_alone() {
    let on_address = |index, address| Coin {
        address,
        ..Coin::new(index, 10_000)
    };
    let coins = [on_address(1, 7), on_address(2, 7), on_address(3, 7)];
    let alone = free_payment();
    let together = SelectionParameters {
        groups_by_address: true,
        ..alone
    };

    let one = chosen(&coins, 10_000, &alone).unwrap();
    let all = chosen(&coins, 10_000, &together).unwrap();

    assert_eq!(one.len(), 1);
    assert_eq!(all, [1, 2, 3]);
}

/// An address with more coins than a group holds: what is left over is spent only when the whole
/// groups do not pay.
#[test]
fn derived_the_coins_left_over_on_an_address_wait_for_the_last_round() {
    let count = OUTPUT_GROUP_MAX_ENTRIES + 20;
    let coins: Vec<Coin> = (0..count)
        .map(|index| Coin {
            address: 7,
            ..Coin::new(u8::try_from(index).unwrap(), 1_000)
        })
        .collect();
    let parameters = SelectionParameters {
        groups_by_address: true,
        ..free_payment()
    };

    let by_whole_group = chosen(&coins, 5_000, &parameters).unwrap();
    let by_everything = chosen(&coins, 110_000, &parameters).unwrap();

    assert_eq!(by_whole_group.len(), OUTPUT_GROUP_MAX_ENTRIES);
    assert_eq!(by_everything.len(), count);
}

/// The dearer the fee, the lighter the transaction: past three times the usual rate, two large
/// coins are preferred to many small ones; and a coin worth less than its fee is never spent.
#[test]
fn derived_a_dear_fee_chooses_the_fewest_inputs() {
    let dear = SelectionParameters {
        effective_rate: FeeRate::per_kilo_vbyte(100_000),
        change_fee_sats: 3_100,
        cost_of_change_sats: 9_900,
        ..free_payment()
    };
    let mut coins: Vec<Coin> = (1..=20).map(|index| Coin::new(index, 30_000)).collect();
    coins.push(Coin::new(100, 200_000));
    coins.push(Coin::new(101, 210_000));
    // Its input costs 6,800 satoshis.
    coins.push(Coin::new(102, 5_000));

    assert_eq!(chosen(&coins, 250_000, &dear), Ok(vec![100, 101]));
    assert_eq!(
        chosen(&[Coin::new(102, 5_000)], 1, &dear),
        Err(RoundsFailure::Insufficient)
    );
}

/// When the recipients pay the fee, a coin counts for all it holds.
#[test]
fn derived_a_fee_paid_by_the_recipients_leaves_the_coins_whole() {
    let sender_pays = SelectionParameters {
        effective_rate: FeeRate::per_kilo_vbyte(10_000),
        ..free_payment()
    };
    let recipients_pay = SelectionParameters {
        fee_payer: FeePayer::Recipients,
        ..sender_pays
    };
    let coins = [Coin::new(1, 10_000)];

    assert_eq!(
        chosen(&coins, 10_000, &sender_pays),
        Err(RoundsFailure::Insufficient)
    );
    assert_eq!(chosen(&coins, 10_000, &recipients_pay), Ok(vec![1]));
}

/// How many groups the coins make under the strictest filter: first each coin apart, then the coins of an address together. With
/// `with_worthless`, the coins that cost more than they bring count too.
fn group_counts(coins: &[Coin], partial_groups: PartialGroups, with_worthless: bool) -> [usize; 2] {
    [false, true].map(|groups_by_address| {
        let parameters = SelectionParameters {
            groups_by_address,
            ..free_payment()
        };
        let groupable: Vec<GroupableCoin> = coins
            .iter()
            .map(|coin| {
                let costly = SelectionParameters {
                    effective_rate: FeeRate::per_kilo_vbyte(100),
                    ..free_payment()
                };
                let is_worthless = coin.amount_sats == 1;
                coin.groupable(if is_worthless { &costly } else { &parameters })
            })
            .collect();
        let round = RoundFilter {
            filter: eligibility(1, 6, (0, 0), partial_groups),
            allows_mixed_types: false,
        };
        let (typed, _discarded) = group_outputs(&groupable, &parameters, &[round]);
        let (positive, mixed) = &typed[0].by_kind[&SpendKind::WitnessKeyHash.group()];
        if with_worthless {
            mixed.len()
        } else {
            positive.len()
        }
    })
}

/// The coins that nodes check their own groups with, added step after step. Where they come from is in the `NOTICE` file at the root.
#[test]
fn neutral_the_known_coins_make_the_known_groups() {
    const TOGETHER: u8 = 10;
    /// One more than a group holds.
    const PAST_A_GROUP: u8 = 101;
    let mut coins: Vec<Coin> = Vec::new();
    let add = |held: &mut Vec<Coin>, count: u8, address: u8, amount_sats: i64| {
        for _ in 0..count {
            let index = u8::try_from(held.len()).unwrap();
            held.push(Coin {
                address,
                is_from_me: true,
                ..Coin::new(index, amount_sats)
            });
        }
    };
    let whole_only = PartialGroups::Excluded;

    add(&mut coins, TOGETHER, 1, 1_000_000_000);
    assert_eq!(group_counts(&coins, whole_only, false), [10, 1]);
    add(&mut coins, TOGETHER, 2, 500_000_000);
    assert_eq!(group_counts(&coins, whole_only, false), [20, 2]);
    add(&mut coins, 1, 3, 1);
    assert_eq!(group_counts(&coins, whole_only, false), [20, 2]);
    assert_eq!(group_counts(&coins, whole_only, true), [21, 3]);

    // One of others that is five blocks deep, then one of the wallet that is in no block.
    for (address, is_from_me, depth) in [(4, false, 5), (5, true, 0)] {
        add(&mut coins, 1, address, 600_000_000);
        let last = coins.last_mut().unwrap();
        last.is_from_me = is_from_me;
        last.depth = depth;
        assert_eq!(group_counts(&coins, whole_only, true), [21, 3]);
    }

    add(&mut coins, PAST_A_GROUP, 6, 900_000_000);
    assert_eq!(group_counts(&coins, whole_only, true), [122, 4]);
    let every_group = PartialGroups::Included;
    assert_eq!(group_counts(&coins, every_group, true), [122, 5]);
}
