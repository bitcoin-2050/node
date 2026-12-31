//! Where a chain begins to have more work than the least its network has: a peer that shows a block from there on has the chain that everybody follows,
//! or one as costly.

use bitcoin2050_p2p::header_chain::HeaderChain;

use crate::chain_work::{ChainWork, work_between};

/// The first block of `chain` up to which there is more work than `least_work`, `chain_work` being that of the whole chain; `None` when even the
/// whole has no more. It is looked for from the tip: the least work of a network is that of a recent block.
pub(crate) fn first_height_past(
    chain: &HeaderChain,
    chain_work: ChainWork,
    least_work: ChainWork,
) -> Option<u32> {
    if chain_work <= least_work {
        return None;
    }
    let mut height = chain.tip_height();
    let mut work_up_to_it = chain_work.as_u128();
    while let Some(height_below) = height.checked_sub(1) {
        let work_of_the_block = work_between(chain, height, height).as_u128();
        let work_below = work_up_to_it.saturating_sub(work_of_the_block);
        if work_below <= least_work.as_u128() {
            break;
        }
        height = height_below;
        work_up_to_it = work_below;
    }
    Some(height)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_p2p::network::Network;

    use super::*;
    use crate::chain_work::work_of_chain;
    use crate::test_blocks::mined_regtest_headers;

    /// Each of six blocks, the genesis block's included, adds two: as much work as asked is not more.
    #[test]
    fn derived_the_first_block_past_some_work_is_the_first_that_has_more() {
        let mut chain = HeaderChain::new(Network::Regtest);
        chain.append(&mined_regtest_headers(5, 1)).unwrap();
        let first_past = |least_work| {
            let least_work = ChainWork::from_u128(least_work);
            first_height_past(&chain, work_of_chain(&chain), least_work)
        };

        assert_eq!(
            [0, 1, 2, 3, 4, 11, 12].map(first_past),
            [Some(0), Some(0), Some(1), Some(1), Some(2), Some(5), None]
        );
    }
}
