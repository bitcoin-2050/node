//! How many threads validate the blocks (`-par`).

use std::num::NonZeroUsize;

use bitcoin2050_validation::pipeline::LARGEST_WORKER_COUNT;

/// Up to here the number asked for is obeyed whatever the cores: other nodes take as many, and no more.
const ALWAYS_OBEYED: usize = 16;
/// The helpers of a validation at most, and the thread that they help.
const MOST_THREADS: usize = LARGEST_WORKER_COUNT + 1;

/// What the operator says of the threads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ThreadChoice {
    /// One for each core.
    #[default]
    EveryCore,
    Exactly(NonZeroUsize),
    /// One for each core but these, left to the other programs.
    AllBut(NonZeroUsize),
}

impl ThreadChoice {
    /// The choice that `number` writes: 0 for every core, less than 0 for the cores left free.
    #[must_use]
    pub fn of_option(number: i32) -> ThreadChoice {
        let count = usize::try_from(number.unsigned_abs()).unwrap_or(usize::MAX);
        match NonZeroUsize::new(count) {
            None => ThreadChoice::EveryCore,
            Some(free) if number < 0 => ThreadChoice::AllBut(free),
            Some(asked) => ThreadChoice::Exactly(asked),
        }
    }

    /// The threads on a machine of `core_count` cores, one at least. Threads that have no core of their own only wait for
    /// one another: a number far above the cores is not obeyed.
    #[must_use]
    pub fn count_on(self, core_count: NonZeroUsize) -> NonZeroUsize {
        let core_count = core_count.get();
        let count = match self {
            ThreadChoice::EveryCore => core_count,
            ThreadChoice::Exactly(asked) => asked.get().min(core_count.max(ALWAYS_OBEYED)),
            ThreadChoice::AllBut(free) => core_count.saturating_sub(free.get()),
        };
        NonZeroUsize::new(count.min(MOST_THREADS)).unwrap_or(NonZeroUsize::MIN)
    }

    /// What the operator is told when the number asked for is not obeyed on a machine of `core_count` cores.
    #[must_use]
    pub fn notice_on(self, core_count: NonZeroUsize) -> Option<String> {
        let ThreadChoice::Exactly(asked) = self else {
            return None;
        };
        let count = self.count_on(core_count);
        (count < asked).then(|| {
            format!("par={asked}: blocks are validated on {count} threads, the most of use on {core_count} cores")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn threads_on_eight_cores(option: i32) -> usize {
        let eight = NonZeroUsize::new(8).unwrap();
        ThreadChoice::of_option(option).count_on(eight).get()
    }

    #[test]
    fn passing_the_number_given_is_the_number_of_threads() {
        assert_eq!(threads_on_eight_cores(1), 1);
        assert_eq!(threads_on_eight_cores(12), 12);
    }

    #[test]
    fn breaking_leaving_more_cores_than_there_are_keeps_one_thread() {
        assert_eq!(threads_on_eight_cores(-8), 1);
        assert_eq!(threads_on_eight_cores(i32::MIN), 1);
    }

    #[test]
    fn breaking_threads_far_above_the_cores_are_not_started_and_the_operator_is_told() {
        let eight = NonZeroUsize::new(8).unwrap();
        let asked = ThreadChoice::of_option(2_000);

        assert_eq!(asked.count_on(eight).get(), ALWAYS_OBEYED);
        assert_eq!(
            asked.notice_on(eight).as_deref(),
            Some("par=2000: blocks are validated on 16 threads, the most of use on 8 cores")
        );
    }

    #[test]
    fn neutral_a_number_obeyed_is_told_nothing_of() {
        let many = NonZeroUsize::new(64).unwrap();
        for option in [0, 1, 16, 64, -3] {
            assert_eq!(ThreadChoice::of_option(option).notice_on(many), None);
        }
        assert_eq!(ThreadChoice::of_option(64).count_on(many), many);
    }

    /// The validation refuses more helpers than it can start: no machine, however large, asks for them.
    #[test]
    fn derived_the_validation_takes_the_threads_of_any_machine() {
        let huge = NonZeroUsize::new(100_000).unwrap();
        for option in [0, i32::MAX, -1] {
            let count = ThreadChoice::of_option(option).count_on(huge).get();
            assert_eq!(count - 1, LARGEST_WORKER_COUNT);
        }
    }

    #[test]
    fn neutral_nothing_said_is_every_core() {
        assert_eq!(ThreadChoice::default(), ThreadChoice::of_option(0));
        assert_eq!(threads_on_eight_cores(0), 8);
    }

    #[test]
    fn inverse_a_number_below_zero_counts_the_cores_left_free() {
        assert_eq!(threads_on_eight_cores(-3), 5);
    }

    #[test]
    fn derived_no_choice_leaves_the_node_without_a_thread() {
        for option in -20..=20 {
            assert!(threads_on_eight_cores(option) >= 1);
        }
    }
}
