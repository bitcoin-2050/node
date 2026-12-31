//! Whether the chain is current enough for its mempool to teach the fee estimators.

use crate::active_chain::ActiveBlock;
use crate::fee_estimation::ChainCurrency;
use crate::header_tree::HeaderTree;
use crate::mempool_runtime::unix_now_seconds;

/// How old the tip may be for the mempool's transactions to count in fee estimation.
const MAX_FEE_ESTIMATION_TIP_AGE_SECONDS: i64 = 3 * 60 * 60;

/// Out of the initial download, a tip at most three hours old, and the header of most work at most one block above it.
/// Asked at each turn of the loop: the headers off the chain, thousands at times, are not gone through.
pub(super) fn chain_currency_for_fee_estimation(
    has_left_initial_download: bool,
    tip: &ActiveBlock,
    tip_height: u32,
    tree: &HeaderTree,
) -> ChainCurrency {
    if !has_left_initial_download {
        return ChainCurrency::Behind;
    }
    let tip_age_seconds = unix_now_seconds().saturating_sub(i64::from(tip.header.time));
    if tip_age_seconds > MAX_FEE_ESTIMATION_TIP_AGE_SECONDS {
        return ChainCurrency::Behind;
    }
    let best_header = tree.most_work_above(tip.chain_work);
    let best_header_height = best_header
        .and_then(|block_hash| tree.get(&block_hash))
        .map_or(tip_height, |best| best.height);
    if tip_height < best_header_height.saturating_sub(1) {
        return ChainCurrency::Behind;
    }
    ChainCurrency::Current
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use super::*;
    use crate::chain_work::ChainWork;
    use crate::header_tree::{MAX_TREE_HEADERS, TreeHeader, TreeStatus, WALKS};

    const TIP_HEIGHT: u32 = 100;
    const TIP_WORK: u128 = 1_000;

    fn header(nonce: u32) -> BlockHeader {
        BlockHeader {
            version: 0x2000_0000,
            previous_block_hash: BlockHash::from_hash(Hash256::ZERO),
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: u32::try_from(unix_now_seconds()).unwrap(),
            bits: 0x207f_ffff,
            nonce,
        }
    }

    fn tip() -> ActiveBlock {
        let header = header(0);
        ActiveBlock {
            block_hash: header.block_hash(),
            header,
            chain_work: ChainWork::from_u128(TIP_WORK),
        }
    }

    /// A tree of one valid header, `height` high, whose chain has `work`.
    fn tree_of_one(height: u32, work: u128) -> HeaderTree {
        let mut tree = HeaderTree::new();
        tree.insert(off_the_chain(1, height, work)).unwrap();
        tree
    }

    fn off_the_chain(nonce: u32, height: u32, work: u128) -> TreeHeader {
        TreeHeader {
            header: header(nonce),
            height,
            chain_work: ChainWork::from_u128(work),
            status: TreeStatus::Valid,
            announced_by: None,
        }
    }

    fn currency_with(tree: &HeaderTree) -> ChainCurrency {
        chain_currency_for_fee_estimation(true, &tip(), TIP_HEIGHT, tree)
    }

    #[test]
    fn passing_a_chain_one_block_behind_the_best_header_is_current() {
        assert_eq!(currency_with(&HeaderTree::new()), ChainCurrency::Current);
        let one_ahead = tree_of_one(TIP_HEIGHT + 1, TIP_WORK + 1);
        assert_eq!(currency_with(&one_ahead), ChainCurrency::Current);
    }

    #[test]
    fn breaking_a_chain_two_blocks_behind_the_best_header_is_not() {
        let two_ahead = tree_of_one(TIP_HEIGHT + 2, TIP_WORK + 2);
        assert_eq!(currency_with(&two_ahead), ChainCurrency::Behind);
    }

    /// The best header is the one of most work, however high another branch goes.
    #[test]
    fn neutral_a_longer_branch_of_less_work_changes_nothing() {
        let long_and_easy = tree_of_one(TIP_HEIGHT + 50, TIP_WORK - 1);
        assert_eq!(currency_with(&long_and_easy), ChainCurrency::Current);
    }

    #[test]
    fn inverse_the_chain_is_current_again_once_the_header_ahead_is_found_invalid() {
        let ahead = off_the_chain(1, TIP_HEIGHT + 2, TIP_WORK + 2);
        let mut tree = tree_of_one(ahead.height, TIP_WORK + 2);
        assert_eq!(currency_with(&tree), ChainCurrency::Behind);

        tree.mark_invalid_with_descendants(&ahead.header.block_hash());

        assert_eq!(currency_with(&tree), ChainCurrency::Current);
    }

    /// Asked for each message of each peer, and the tree holds sixteen thousand headers at most.
    #[test]
    fn derived_a_full_tree_is_not_gone_through() {
        let mut tree = HeaderTree::new();
        for nonce in 1..=u32::try_from(MAX_TREE_HEADERS).unwrap() {
            tree.insert(off_the_chain(nonce, TIP_HEIGHT - 1, TIP_WORK - 1))
                .unwrap();
        }
        WALKS.set(0);

        assert_eq!(currency_with(&tree), ChainCurrency::Current);

        assert_eq!(WALKS.get(), 0);
    }
}
