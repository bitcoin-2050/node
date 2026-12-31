//! The way back along a branch, by jumps. A header knows its parent, and one ancestor further back, whose height depends on its
//! own alone: any ancestor of it is then some tens of steps away at most, however long the branch. It is the random-access stack
//! of E. W. Myers ("An applicative random-access stack", Information Processing Letters 17, 1983).

use bitcoin2050_primitives::BlockHash;

/// Where a header leads back to in one step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Jump {
    pub(super) block_hash: BlockHash,
    pub(super) height: u32,
}

/// The height that a header at `height` jumps back to. A height is a sum of lengths that are each one less than a power of two,
/// the greatest that fits taken first: the jump takes the last of them off.
pub(super) fn jump_height(height: u32) -> u32 {
    let mut left = height;
    while left > 0 {
        let length = greatest_length_within(left);
        if length == left {
            return height.saturating_sub(length);
        }
        left = left.saturating_sub(length);
    }
    0
}

/// The greatest number one less than a power of two that is no more than `height`, itself above zero.
fn greatest_length_within(height: u32) -> u32 {
    let as_many_bits = u32::MAX.checked_shr(height.leading_zeros());
    let as_many_bits = as_many_bits.unwrap_or_default();
    if as_many_bits == height {
        height
    } else {
        as_many_bits >> 1
    }
}

#[cfg(test)]
mod tests {
    use super::jump_height;

    /// The steps from `height` back to `wanted`: the jump when it does not go past it, the parent otherwise.
    fn steps_between(height: u32, wanted: u32) -> u32 {
        let mut current = height;
        let mut steps = 0;
        while current > wanted {
            let jump = jump_height(current);
            current = if jump >= wanted { jump } else { current - 1 };
            steps += 1;
        }
        assert_eq!(current, wanted);
        steps
    }

    #[test]
    fn passing_the_first_heights_jump_as_the_stack_of_the_article() {
        let jumps: Vec<u32> = (0..=15).map(jump_height).collect();

        assert_eq!(jumps, [0, 0, 1, 0, 3, 4, 3, 0, 7, 8, 7, 10, 11, 10, 7, 0]);
    }

    #[test]
    fn breaking_no_header_jumps_to_itself_or_above() {
        for height in (1..10_000).chain([u32::MAX - 1, u32::MAX]) {
            assert!(jump_height(height) < height, "{height}");
        }
    }

    #[test]
    fn derived_any_ancestor_is_some_tens_of_steps_away() {
        let tip = 900_000;
        let distances = [
            0, 1, 2, 15, 16, 2_015, 2_016, 16_000, 100_001, 899_999, 900_000,
        ];
        let most_steps = distances.map(|distance| steps_between(tip, tip - distance));

        assert!(
            most_steps.iter().all(|steps| *steps <= 60),
            "{most_steps:?}"
        );
        for wanted in 0..3_000 {
            assert!(steps_between(3_000, wanted) <= 36, "{wanted}");
        }
    }
}
