//! How the node runs the validation of a chain: the pipeline's threads and window, the size of the
//! batches its blocks come in, and the size its set of coins starts with.

use std::num::NonZeroUsize;

use bitcoin2050_validation::PipelineOptions;
use bitcoin2050_validation::chain::BatchLimits;

/// How the blocks of a chain are validated, batch after batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidationOptions {
    /// How each batch is validated: its threads, the ordered one included, and its window of blocks
    /// in flight.
    pub pipeline: PipelineOptions,
    /// How many blocks each batch holds.
    pub batch_limits: BatchLimits,
    /// Coins the set's table is sized for from the start: a hint, never a limit, which spares the
    /// table's last doubling when it is close to the final count.
    pub expected_coin_count: usize,
}

impl ValidationOptions {
    /// `thread_count` threads, the calling one included, the pipeline's default window and slices,
    /// `batch_limits`, and no expected coin count.
    #[must_use]
    pub fn with_threads(
        thread_count: NonZeroUsize,
        batch_limits: BatchLimits,
    ) -> ValidationOptions {
        ValidationOptions {
            pipeline: PipelineOptions::with_threads(thread_count),
            batch_limits,
            expected_coin_count: 0,
        }
    }
}
