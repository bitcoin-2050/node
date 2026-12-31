//! What the operator asks of the coins on the disk: how many threads read those of the blocks to come (`-prevoutfetchthreads`), and whether
//! they are put together at the start (`-forcecompactdb`). A state kept whole in memory has nothing of the kind.

use std::num::NonZeroUsize;

/// The most threads that read ahead: as many reads as a disk serves at once. More are not of use, and are not started.
pub const MOST_READING_THREADS: usize = 32;

/// Who reads the coins of the blocks to come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoinReaders {
    /// This many threads, while the block before is applied.
    Threads(NonZeroUsize),
    /// Nobody: a block reads its own at its turn.
    Nobody,
}

impl Default for CoinReaders {
    fn default() -> CoinReaders {
        CoinReaders::of_option(MOST_READING_THREADS)
    }
}

impl CoinReaders {
    /// Those of a number given: 0 for nobody.
    #[must_use]
    pub fn of_option(threads: usize) -> CoinReaders {
        NonZeroUsize::new(threads.min(MOST_READING_THREADS))
            .map_or(CoinReaders::Nobody, CoinReaders::Threads)
    }

    /// The threads that the store keeps for its reads: one at least, which reads for the block whose turn it is.
    #[must_use]
    pub fn thread_count(self) -> NonZeroUsize {
        match self {
            CoinReaders::Threads(threads) => threads,
            CoinReaders::Nobody => NonZeroUsize::MIN,
        }
    }
}

/// What becomes at the start of the files that the last run left.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FilesAtStart {
    /// They are put together while the node runs, once there is enough to gain.
    #[default]
    AsLeft,
    /// They are put together at once, and the node waits for it.
    PutTogether,
}

/// Both.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CoinStoreOptions {
    pub readers: CoinReaders,
    pub files_at_start: FilesAtStart,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_the_number_given_is_the_number_of_threads() {
        let readers = CoinReaders::of_option(3);
        assert_eq!(readers.thread_count().get(), 3);
    }

    #[test]
    fn breaking_more_threads_than_are_of_use_are_not_started() {
        let readers = CoinReaders::of_option(usize::MAX);
        assert_eq!(readers.thread_count().get(), MOST_READING_THREADS);
    }

    #[test]
    fn inverse_none_means_nobody() {
        assert_eq!(CoinReaders::of_option(0), CoinReaders::Nobody);
        assert_eq!(CoinReaders::Nobody.thread_count(), NonZeroUsize::MIN);
    }
}
