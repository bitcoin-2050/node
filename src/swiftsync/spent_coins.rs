//! The coins a block's inputs spend, put together from a BIP-455 answer and the state's own
//! records, as BIP-455 lets a client do.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::iter::Peekable;
use std::num::NonZeroU32;
use std::slice::Iter;

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_swiftsync::{BlockUndo, Cutoff, SpentCoin, SpentCoinsMessage};
use bitcoin2050_utxo_store::{BlockChanges, Coin, OutPoint};

/// Why an answer does not fit the block it is for: the server is dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpentCoinsFault {
    /// The answer names another block.
    WrongBlock {
        /// The block asked for.
        expected: BlockHash,
        /// The block the answer names.
        found: BlockHash,
    },
    /// An input the client cannot answer itself has no coin in the answer.
    MissingCoin {
        /// The input's position among the block's inputs, coinbase excluded.
        input_index: u32,
    },
    /// The answer holds a coin the request did not ask for: for an input the client answers itself,
    /// for no input at all, or newer than the cutoff.
    UnrequestedCoin {
        /// The coin's input index, as the answer gives it.
        input_index: u32,
    },
}

impl fmt::Display for SpentCoinsFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SpentCoinsFault::WrongBlock { expected, found } => write!(
                formatter,
                "bspent for block {found}, block {expected} asked for"
            ),
            SpentCoinsFault::MissingCoin { input_index } => {
                write!(formatter, "bspent without the coin of input {input_index}")
            }
            SpentCoinsFault::UnrequestedCoin { input_index } => {
                write!(
                    formatter,
                    "bspent with an unrequested coin for input {input_index}"
                )
            }
        }
    }
}

impl std::error::Error for SpentCoinsFault {}

/// The outputs of the last blocks connected, by outpoint: what the client answers itself.
#[derive(Debug, Default)]
pub struct OwnRecords {
    window_blocks: u32,
    coins: HashMap<OutPoint, Coin>,
    /// The outpoints each kept block added, oldest first, to forget them in order.
    blocks: VecDeque<Vec<OutPoint>>,
}

impl OwnRecords {
    /// Records of the last `window_blocks` blocks; none for 0, every coin then asked for.
    #[must_use]
    pub fn new(window_blocks: u32) -> OwnRecords {
        OwnRecords {
            window_blocks,
            ..OwnRecords::default()
        }
    }

    /// What the request for the block at `height` asks for: the coins created before the oldest
    /// block the records will hold once that block is added.
    #[must_use]
    pub fn cutoff_for(&self, height: u32) -> Cutoff {
        cutoff_for(self.window_blocks, height)
    }

    /// Adds the outputs of the block at the next height, and forgets the block that leaves the
    /// window.
    pub fn add_block(&mut self, changes: &BlockChanges) {
        if self.window_blocks == 0 {
            return;
        }
        let mut added = Vec::new();
        for transaction in &changes.transactions {
            for creation in &transaction.created {
                self.coins.insert(creation.outpoint, creation.coin.clone());
                added.push(creation.outpoint);
            }
        }
        self.blocks.push_back(added);
        let window = usize::try_from(self.window_blocks).unwrap_or(usize::MAX);
        while self.blocks.len() > window {
            let Some(forgotten) = self.blocks.pop_front() else {
                break;
            };
            for outpoint in forgotten {
                self.coins.remove(&outpoint);
            }
        }
    }

    /// The coin at `outpoint`, if one of the kept blocks created it.
    #[must_use]
    pub fn coin(&self, outpoint: &OutPoint) -> Option<&Coin> {
        self.coins.get(outpoint)
    }
}

/// The cutoff of a request for the block at `height` when the client keeps the outputs of its last
/// `window_blocks` blocks, that block included: every coin for no window.
#[must_use]
pub fn cutoff_for(window_blocks: u32, height: u32) -> Cutoff {
    if window_blocks == 0 {
        return Cutoff::AllCoins;
    }
    let oldest_kept = height.saturating_add(1).saturating_sub(window_blocks);
    let cutoff = NonZeroU32::new(oldest_kept).unwrap_or(NonZeroU32::MIN);
    Cutoff::CreatedBefore(cutoff)
}

/// The coins of every input of `changes`, one list per transaction but the coinbase.
///
/// # Errors
///
/// [`SpentCoinsFault`]: the answer is for another block, lacks a coin, or holds one not asked for.
pub fn assemble_spent_coins(
    block_hash: &BlockHash,
    changes: &BlockChanges,
    answer: &SpentCoinsMessage,
    cutoff: Cutoff,
    own_records: &OwnRecords,
) -> Result<BlockUndo, SpentCoinsFault> {
    if answer.block_hash != *block_hash {
        return Err(SpentCoinsFault::WrongBlock {
            expected: *block_hash,
            found: answer.block_hash,
        });
    }
    let mut answered = answer.coins.iter().peekable();
    let mut input_index: u32 = 0;
    let mut transactions = Vec::new();
    for transaction in changes.transactions.iter().skip(1) {
        let mut coins = Vec::with_capacity(transaction.spent.len());
        for outpoint in &transaction.spent {
            let coin = coin_for_input(outpoint, input_index, &mut answered, cutoff, own_records)?;
            coins.push(coin);
            input_index = input_index.saturating_add(1);
        }
        transactions.push(coins);
    }
    if let Some(unrequested) = answered.next() {
        return Err(SpentCoinsFault::UnrequestedCoin {
            input_index: unrequested.input_index,
        });
    }
    Ok(BlockUndo { transactions })
}

/// The coin of the input at `input_index`, spending `outpoint`: kept by the client, or the next
/// coin of the answer, which must name that input.
fn coin_for_input(
    outpoint: &OutPoint,
    input_index: u32,
    answered: &mut Peekable<Iter<'_, SpentCoin>>,
    cutoff: Cutoff,
    own_records: &OwnRecords,
) -> Result<Coin, SpentCoinsFault> {
    if let Some(coin) = own_coin_for(outpoint, cutoff, own_records) {
        return Ok(coin.clone());
    }
    let next = answered.next_if(|spent| spent.input_index == input_index);
    let Some(spent) = next else {
        return Err(SpentCoinsFault::MissingCoin { input_index });
    };
    check_requested(&spent.coin, cutoff, input_index)?;
    Ok(spent.coin.clone())
}

/// The kept coin at `outpoint`, when the cutoff keeps it out of the server's answer.
fn own_coin_for<'records>(
    outpoint: &OutPoint,
    cutoff: Cutoff,
    own_records: &'records OwnRecords,
) -> Option<&'records Coin> {
    let coin = own_records.coin(outpoint)?;
    if cutoff.includes(coin.height) {
        return None;
    }
    Some(coin)
}

/// An answer coin newer than the cutoff was not asked for.
fn check_requested(coin: &Coin, cutoff: Cutoff, input_index: u32) -> Result<(), SpentCoinsFault> {
    if cutoff.includes(coin.height) {
        return Ok(());
    }
    Err(SpentCoinsFault::UnrequestedCoin { input_index })
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use bitcoin2050_primitives::{BlockHash, Hash256};
    use bitcoin2050_swiftsync::{Cutoff, SpentCoin, SpentCoinsMessage};
    use bitcoin2050_utxo_store::{
        BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, TransactionChanges,
    };

    use super::{OwnRecords, SpentCoinsFault, assemble_spent_coins, cutoff_for};

    const HEIGHT: u32 = 500;

    fn outpoint(first_byte: u8) -> OutPoint {
        OutPoint {
            txid: [first_byte; 32],
            output_index: 0,
        }
    }

    fn coin(height: u32) -> Coin {
        Coin {
            height,
            is_coinbase: false,
            amount_sats: 1_000,
            script_pubkey: vec![0x51].into(),
        }
    }

    fn block_hash(first_byte: u8) -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([first_byte; 32]))
    }

    /// A coinbase creating `created`, then one transaction spending `spent`.
    fn block_spending(spent: Vec<OutPoint>, created: OutPoint, height: u32) -> BlockChanges {
        BlockChanges {
            transactions: vec![
                TransactionChanges {
                    spent: Vec::new(),
                    created: vec![CoinCreation {
                        outpoint: created,
                        coin: coin(height),
                        rule: CreationRule::MustBeNew,
                    }],
                },
                TransactionChanges {
                    spent,
                    created: Vec::new(),
                },
            ],
        }
    }

    fn answer(coins: Vec<(u32, Coin)>) -> SpentCoinsMessage {
        let coins = coins
            .into_iter()
            .map(|(input_index, coin)| SpentCoin { input_index, coin })
            .collect();
        SpentCoinsMessage {
            block_hash: block_hash(1),
            coins,
        }
    }

    #[test]
    fn derived_a_window_of_six_asks_for_coins_older_than_its_five_last_blocks() {
        assert_eq!(cutoff_for(0, 500), Cutoff::AllCoins);
        assert_eq!(
            cutoff_for(6, 500),
            Cutoff::CreatedBefore(NonZeroU32::new(495).unwrap())
        );
        assert_eq!(
            cutoff_for(6, 3),
            Cutoff::CreatedBefore(NonZeroU32::new(1).unwrap())
        );
    }

    #[test]
    fn passing_every_coin_from_the_server_without_own_records() {
        let changes = block_spending(vec![outpoint(7), outpoint(8)], outpoint(9), HEIGHT);
        let given = answer(vec![(0, coin(10)), (1, coin(20))]);

        let assembled = assemble_spent_coins(
            &block_hash(1),
            &changes,
            &given,
            Cutoff::AllCoins,
            &OwnRecords::new(0),
        )
        .unwrap();

        assert_eq!(assembled.transactions, vec![vec![coin(10), coin(20)]]);
    }

    #[test]
    fn passing_own_records_answer_the_coins_newer_than_the_cutoff() {
        let mut records = OwnRecords::new(6);
        records.add_block(&block_spending(Vec::new(), outpoint(3), HEIGHT - 1));
        let changes = block_spending(vec![outpoint(7), outpoint(3)], outpoint(9), HEIGHT);
        records.add_block(&changes);
        let cutoff = records.cutoff_for(HEIGHT);
        let given = answer(vec![(0, coin(10))]);

        let assembled =
            assemble_spent_coins(&block_hash(1), &changes, &given, cutoff, &records).unwrap();

        assert_eq!(
            assembled.transactions,
            vec![vec![coin(10), coin(HEIGHT - 1)]]
        );
    }

    #[test]
    fn inverse_own_records_forget_the_block_leaving_the_window() {
        let mut records = OwnRecords::new(2);
        records.add_block(&block_spending(Vec::new(), outpoint(1), 10));
        records.add_block(&block_spending(Vec::new(), outpoint(2), 11));
        records.add_block(&block_spending(Vec::new(), outpoint(3), 12));

        assert_eq!(records.coin(&outpoint(1)), None);
        assert_eq!(records.coin(&outpoint(2)), Some(&coin(11)));
        assert_eq!(records.coin(&outpoint(3)), Some(&coin(12)));
    }

    #[test]
    fn breaking_an_answer_for_another_block_is_refused() {
        let changes = block_spending(vec![outpoint(7)], outpoint(9), HEIGHT);
        let given = answer(vec![(0, coin(10))]);

        let refused = assemble_spent_coins(
            &block_hash(2),
            &changes,
            &given,
            Cutoff::AllCoins,
            &OwnRecords::new(0),
        );

        assert_eq!(
            refused,
            Err(SpentCoinsFault::WrongBlock {
                expected: block_hash(2),
                found: block_hash(1),
            })
        );
    }

    #[test]
    fn breaking_an_answer_missing_a_coin_is_refused_at_its_input() {
        let changes = block_spending(vec![outpoint(7), outpoint(8)], outpoint(9), HEIGHT);
        let given = answer(vec![(0, coin(10))]);

        let refused = assemble_spent_coins(
            &block_hash(1),
            &changes,
            &given,
            Cutoff::AllCoins,
            &OwnRecords::new(0),
        );

        assert_eq!(
            refused,
            Err(SpentCoinsFault::MissingCoin { input_index: 1 })
        );
    }

    #[test]
    fn breaking_an_answer_with_a_coin_for_no_input_is_refused() {
        let changes = block_spending(vec![outpoint(7)], outpoint(9), HEIGHT);
        let given = answer(vec![(0, coin(10)), (5, coin(11))]);

        let refused = assemble_spent_coins(
            &block_hash(1),
            &changes,
            &given,
            Cutoff::AllCoins,
            &OwnRecords::new(0),
        );

        assert_eq!(
            refused,
            Err(SpentCoinsFault::UnrequestedCoin { input_index: 5 })
        );
    }

    #[test]
    fn breaking_a_coin_newer_than_the_cutoff_is_refused_as_unrequested() {
        let changes = block_spending(vec![outpoint(7)], outpoint(9), HEIGHT);
        let cutoff = cutoff_for(6, HEIGHT);
        let given = answer(vec![(0, coin(HEIGHT - 1))]);

        let refused = assemble_spent_coins(
            &block_hash(1),
            &changes,
            &given,
            cutoff,
            &OwnRecords::new(6),
        );

        assert_eq!(
            refused,
            Err(SpentCoinsFault::UnrequestedCoin { input_index: 0 })
        );
    }

    #[test]
    fn neutral_without_a_window_the_records_keep_nothing() {
        let mut records = OwnRecords::new(0);

        records.add_block(&block_spending(Vec::new(), outpoint(4), HEIGHT));

        assert_eq!(records.coin(&outpoint(4)), None);
        assert_eq!(records.cutoff_for(HEIGHT), Cutoff::AllCoins);
    }
}
