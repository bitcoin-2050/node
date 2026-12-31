//! The walks of the whole set of coins, which end with the node.

use std::ops::ControlFlow;

/// The coins walked between two looks at whether the node stops: some milliseconds.
const COINS_BETWEEN_LOOKS: u64 = 16_384;

/// Tells a walk, coin after coin, whether it goes on.
pub struct WalkUntilStop<'node> {
    is_stopping: &'node dyn Fn() -> bool,
    walked_coins: u64,
}

impl<'node> WalkUntilStop<'node> {
    /// A walk that ends once `is_stopping` says so.
    #[must_use]
    pub fn new(is_stopping: &'node dyn Fn() -> bool) -> WalkUntilStop<'node> {
        WalkUntilStop {
            is_stopping,
            walked_coins: 0,
        }
    }

    /// Counts one more coin: `Break` when the walk ends before it.
    pub fn next_coin(&mut self) -> ControlFlow<()> {
        let is_time_to_look = self.walked_coins.is_multiple_of(COINS_BETWEEN_LOOKS);
        if is_time_to_look && (self.is_stopping)() {
            return ControlFlow::Break(());
        }
        self.walked_coins = self.walked_coins.saturating_add(1);
        ControlFlow::Continue(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::ops::ControlFlow;

    use super::{COINS_BETWEEN_LOOKS, WalkUntilStop};

    /// The coins walked, of `coins`, when the node stops after `looks` looks.
    fn walked_before_the_stop(looks: u64, coins: u64) -> u64 {
        let looked = Cell::new(0);
        let is_stopping = || {
            looked.set(looked.get() + 1);
            looked.get() > looks
        };
        let mut walk = WalkUntilStop::new(&is_stopping);
        let mut walked = 0;
        while walked < coins && walk.next_coin() == ControlFlow::Continue(()) {
            walked += 1;
        }
        walked
    }

    #[test]
    fn breaking_a_walk_ends_at_the_first_look_after_the_stop() {
        assert_eq!(walked_before_the_stop(0, 100), 0);
        assert_eq!(
            walked_before_the_stop(2, 10 * COINS_BETWEEN_LOOKS),
            2 * COINS_BETWEEN_LOOKS
        );
    }

    #[test]
    fn neutral_a_node_that_goes_on_walks_every_coin() {
        let coins = 3 * COINS_BETWEEN_LOOKS + 1;

        assert_eq!(walked_before_the_stop(u64::MAX, coins), coins);
    }
}
