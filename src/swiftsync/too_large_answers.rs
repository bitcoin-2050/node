//! The blocks whose spent coins take more than a message carries.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bitcoin2050_p2p::constants::MAX_MESSAGE_PAYLOAD_BYTES;
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_swiftsync::{Cutoff, GetSpentCoins, SpentCoinsMessage};

use crate::storage::undo::BlockUndo;

/// The blocks remembered. Each spends coins of more than four megabytes: the few there may be cost
/// their maker far more than a place here.
const MAX_BLOCKS_REMEMBERED: usize = 4_096;

/// What is known of the blocks too large to answer for, shared by every peer.
#[derive(Debug, Clone, Default)]
pub struct TooLargeAnswers {
    /// For each block, the height such that the coins created below it fit.
    fitting_heights: Arc<Mutex<HashMap<BlockHash, u32>>>,
}

impl TooLargeAnswers {
    /// Whether the answer to `request` is known not to fit, without a read.
    #[must_use]
    pub fn holds(&self, request: &GetSpentCoins) -> bool {
        let Some(fitting_height) = self.lock().get(&request.block_hash).copied() else {
            return false;
        };
        match request.cutoff {
            Cutoff::AllCoins => true,
            Cutoff::CreatedBefore(height) => height.get() > fitting_height,
        }
    }

    /// The coins of `undo`, the undo data of `block_hash`, do not all fit in a message.
    pub fn note(&self, block_hash: BlockHash, undo: &BlockUndo) {
        let fitting_height = fitting_height_of(block_hash, undo);
        let mut fitting_heights = self.lock();
        if fitting_heights.len() < MAX_BLOCKS_REMEMBERED {
            fitting_heights.insert(block_hash, fitting_height);
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<BlockHash, u32>> {
        // Each change is one insertion: the map is whole whoever panicked.
        self.fitting_heights
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// The greatest height such that the coins created below it fit in a message.
fn fitting_height_of(block_hash: BlockHash, undo: &BlockUndo) -> u32 {
    let mut bytes_by_height: BTreeMap<u32, usize> = BTreeMap::new();
    let empty_bytes = payload_bytes(block_hash, &[]);
    for coin in &undo.spent_coins {
        let coin_bytes = payload_bytes(block_hash, std::slice::from_ref(coin));
        let of_height = bytes_by_height.entry(coin.height).or_default();
        *of_height = of_height.saturating_add(coin_bytes.saturating_sub(empty_bytes));
    }
    let mut total_bytes = empty_bytes;
    for (height, coin_bytes) in bytes_by_height {
        total_bytes = total_bytes.saturating_add(coin_bytes);
        if total_bytes > MAX_MESSAGE_PAYLOAD_BYTES {
            return height;
        }
    }
    u32::MAX
}

/// The payload of an answer with `coins`; as large as can be when it has none, a height the code
/// cannot hold.
fn payload_bytes(block_hash: BlockHash, coins: &[bitcoin2050_utxo_store::Coin]) -> usize {
    SpentCoinsMessage::of_spent_coins(block_hash, coins, Cutoff::AllCoins)
        .encode()
        .map_or(usize::MAX, |payload| payload.len())
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use bitcoin2050_primitives::{BlockHash, Hash256};
    use bitcoin2050_swiftsync::{Cutoff, GetSpentCoins};
    use bitcoin2050_utxo_store::Coin;

    use super::{MAX_BLOCKS_REMEMBERED, TooLargeAnswers};
    use crate::storage::undo::BlockUndo;

    /// The longest script a coin holds: 400 of them take 4,000,000 bytes.
    const LONGEST_SCRIPT_BYTES: usize = 10_000;

    fn block_hash(number: u32) -> BlockHash {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&number.to_le_bytes());
        BlockHash::from_hash(Hash256::from_bytes(bytes))
    }

    /// A hundred coins of the longest script at each height from 1 to `last_height`.
    fn undo_up_to(last_height: u32) -> BlockUndo {
        let mut spent_coins = Vec::new();
        for height in 1..=last_height {
            let coin = Coin {
                height,
                is_coinbase: false,
                amount_sats: 1,
                script_pubkey: vec![0x6a; LONGEST_SCRIPT_BYTES].into(),
            };
            spent_coins.extend(vec![coin; 100]);
        }
        BlockUndo {
            spent_coins,
            replaced_coins: Vec::new(),
        }
    }

    fn request(number: u32, cutoff: u32) -> GetSpentCoins {
        GetSpentCoins {
            block_hash: block_hash(number),
            cutoff: NonZeroU32::new(cutoff).map_or(Cutoff::AllCoins, Cutoff::CreatedBefore),
        }
    }

    /// The coins of the heights 1 to 3 fit, 3 MB; those of 4 pass the limit.
    #[test]
    fn passing_a_block_too_large_is_known_from_its_first_read() {
        let answers = TooLargeAnswers::default();

        answers.note(block_hash(1), &undo_up_to(8));

        assert!(answers.holds(&request(1, 0)));
        assert!(answers.holds(&request(1, 5)));
    }

    /// Whatever the cutoffs a peer tries, none makes the block read again for nothing.
    #[test]
    fn breaking_no_cutoff_makes_a_known_block_read_in_vain() {
        let answers = TooLargeAnswers::default();
        answers.note(block_hash(1), &undo_up_to(8));

        for cutoff in 5..200 {
            assert!(answers.holds(&request(1, cutoff)), "cutoff {cutoff}");
        }
    }

    #[test]
    fn neutral_a_block_never_too_large_is_read() {
        let answers = TooLargeAnswers::default();
        answers.note(block_hash(1), &undo_up_to(8));

        assert!(!answers.holds(&request(2, 0)));
    }

    /// The part that fits is still served to who asks for it alone.
    #[test]
    fn inverse_a_cutoff_that_makes_it_fit_is_answered() {
        let answers = TooLargeAnswers::default();
        answers.note(block_hash(1), &undo_up_to(8));

        assert!(!answers.holds(&request(1, 4)));
        assert!(!answers.holds(&request(1, 1)));
    }

    #[test]
    fn derived_the_blocks_remembered_are_bounded() {
        let answers = TooLargeAnswers::default();
        let small = undo_up_to(0);
        for number in 0..=u32::try_from(MAX_BLOCKS_REMEMBERED).unwrap() {
            answers.note(block_hash(number), &small);
        }

        assert_eq!(answers.lock().len(), MAX_BLOCKS_REMEMBERED);
    }
}
