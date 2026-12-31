//! How an index ends when it cannot go on, and what the node does then: one rule for every index that keeps blocks from the pruning.
//!
//! A node that keeps every block goes on: the index finds them again at the next start. A node that prunes would delete them meanwhile. When the index is
//! whole on the disk, that node stops, and deletes none that the index has still to read. When nothing brings the index back, it goes on without it.

use std::fmt::Display;
use std::thread;

use crate::services::chain_view::{PruneLockHolder, PublishedChain};

/// Why an index cannot go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexFault {
    /// The system refused to read or to write: the disk has no room left, or the node no right to a file.
    RefusedBySystem,
    /// Its thread failed: a defect of the node.
    ThreadFailed,
    /// Its files do not read, or contradict the blocks.
    IndexDamaged,
    /// The files of the node do not have the block that comes next any more, or have it damaged.
    BlockLost,
}

/// What a fault leaves of the index on a node that prunes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeftOfTheIndex {
    /// It goes on from its last block at the next start, if the node still has those that come after.
    WhatItRead,
    /// Nothing that ever goes on.
    Nothing,
}

impl IndexFault {
    const fn leaves(self) -> LeftOfTheIndex {
        match self {
            IndexFault::RefusedBySystem | IndexFault::ThreadFailed => LeftOfTheIndex::WhatItRead,
            IndexFault::IndexDamaged | IndexFault::BlockLost => LeftOfTheIndex::Nothing,
        }
    }
}

/// Why a block that the node has cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadBlock {
    pub fault: IndexFault,
    pub reason: String,
}

impl UnreadBlock {
    /// Its files give something else, or nothing.
    pub(crate) const fn damaged(reason: String) -> UnreadBlock {
        UnreadBlock {
            fault: IndexFault::BlockLost,
            reason,
        }
    }
}

/// An error that ends the thread of an index.
pub(crate) trait EndsAnIndex: Display {
    fn fault(&self) -> IndexFault;
}

/// Runs `follow`, the whole work of the index of `holder` on `chain`, and acts on how it ends.
///
/// # Errors
///
/// Those of `follow`.
pub(crate) fn run_to_its_end<Fault: EndsAnIndex>(
    chain: &PublishedChain,
    holder: PruneLockHolder,
    follow: impl FnOnce() -> Result<(), Fault>,
) -> Result<(), Fault> {
    let running = RunningThread { chain, holder };
    let ended = follow();
    if let Err(error) = &ended {
        running.end_on(error.fault(), &error.to_string());
    }
    ended
}

struct RunningThread<'chain> {
    chain: &'chain PublishedChain,
    holder: PruneLockHolder,
}

impl RunningThread<'_> {
    fn end_on(&self, fault: IndexFault, told: &str) {
        let is_pruning = self.chain.prune_mode().is_some();
        match fault.leaves() {
            LeftOfTheIndex::WhatItRead if is_pruning => {
                let reason = format!("{told}. {}", self.way_to_go_on());
                crate::log_error!("{reason}");
                self.chain.stop_the_node_for(reason);
            }
            LeftOfTheIndex::WhatItRead => crate::log_error!("{told}. The index goes no further"),
            LeftOfTheIndex::Nothing => {
                crate::log_error!("{told}. The index goes no further");
                // It must not hold the pruning of the blocks to come.
                self.chain.publish_prune_lock(self.holder, None);
            }
        }
    }

    fn way_to_go_on(&self) -> String {
        format!(
            "The node stops: it deletes its old blocks, and this index has still to read some. It stops again at each start until you do one of two things: make room on the disk, or give the node the right to its folders, and the index goes on from where it was; or leave {} out, and the node goes on without this index",
            option_of(self.holder)
        )
    }
}

impl Drop for RunningThread<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            let told = format!("{}: the thread of the index failed", option_of(self.holder));
            self.end_on(IndexFault::ThreadFailed, &told);
        }
    }
}

const fn option_of(holder: PruneLockHolder) -> &'static str {
    match holder {
        PruneLockHolder::FilterIndex => "-blockfilterindex",
        PruneLockHolder::CoinStatsIndex => "-coinstatsindex",
        PruneLockHolder::Wallets => "-wallet",
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::chain::ChainName;
    use crate::peer_pool::PeerEvent;
    use crate::services::chain_view::PruneMode;
    use crate::services::requests::{LocalRequest, LocalRequests};

    const LAST_READ: u32 = 700;
    const LONGEST_WAIT: Duration = Duration::from_secs(60);

    #[derive(Debug)]
    struct Ended(IndexFault);

    impl Display for Ended {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "an index: {:?}", self.0)
        }
    }

    impl EndsAnIndex for Ended {
        fn fault(&self) -> IndexFault {
            self.0
        }
    }

    /// The chain of a node whose index has read up to [`LAST_READ`].
    fn chain_read(prune_mode: Option<PruneMode>) -> PublishedChain {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.publish_prune_mode(prune_mode);
        chain.publish_prune_lock(PruneLockHolder::FilterIndex, Some(LAST_READ));
        chain
    }

    fn end_on(chain: &PublishedChain, fault: IndexFault) {
        run_to_its_end(chain, PruneLockHolder::FilterIndex, || Err(Ended(fault))).unwrap_err();
    }

    #[test]
    fn passing_an_index_that_ends_with_its_node_changes_nothing() {
        let chain = chain_read(Some(PruneMode::Manual));

        run_to_its_end(&chain, PruneLockHolder::FilterIndex, || Ok::<(), Ended>(())).unwrap();

        assert_eq!(chain.prune_lock(), Some(LAST_READ));
        assert_eq!(chain.why_the_node_stops(), None);
    }

    /// The whole rule. Each fault that leaves something stops the node, which keeps the blocks; the others leave the pruning alone.
    #[test]
    fn breaking_a_node_that_prunes_stops_for_what_the_next_start_brings_back() {
        let outcome_of = |fault| {
            let chain = chain_read(Some(PruneMode::Manual));
            end_on(&chain, fault);
            (chain.prune_lock(), chain.why_the_node_stops().is_some())
        };

        assert_eq!(
            outcome_of(IndexFault::RefusedBySystem),
            (Some(LAST_READ), true)
        );
        assert_eq!(
            outcome_of(IndexFault::ThreadFailed),
            (Some(LAST_READ), true)
        );
        assert_eq!(outcome_of(IndexFault::IndexDamaged), (None, false));
        assert_eq!(outcome_of(IndexFault::BlockLost), (None, false));
    }

    /// Nothing is lost there: the blocks stay.
    #[test]
    fn neutral_a_node_that_keeps_every_block_goes_on_without_the_index() {
        let chain = chain_read(None);

        end_on(&chain, IndexFault::RefusedBySystem);

        assert_eq!(chain.why_the_node_stops(), None);
    }

    /// The node may still be starting: it is asked again until somebody takes the request, as that of a signal.
    #[test]
    fn inverse_a_node_that_starts_is_asked_until_it_hears() {
        let requests = LocalRequests::new();
        let chain = chain_read(Some(PruneMode::Manual)).stopped_through(requests.clone());
        let (events_sender, events) = mpsc::channel();

        thread::scope(|scope| {
            scope.spawn(|| end_on(&chain, IndexFault::RefusedBySystem));
            let deadline = Instant::now() + LONGEST_WAIT;
            while chain.why_the_node_stops().is_none() {
                assert!(Instant::now() < deadline, "the index stops nothing");
                thread::sleep(Duration::from_millis(1));
            }
            assert!(!chain.is_shutting_down());
            requests.attach(events_sender);
        });

        let asked = events.try_recv().unwrap();
        assert!(
            matches!(asked, PeerEvent::Local(request) if matches!(*request, LocalRequest::Stop))
        );
        assert!(chain.is_shutting_down());
    }

    #[test]
    fn derived_the_reason_says_what_to_do_and_which_option_to_leave_out() {
        let chain = chain_read(Some(PruneMode::Manual));

        end_on(&chain, IndexFault::RefusedBySystem);

        assert_eq!(
            chain.why_the_node_stops().unwrap(),
            "an index: RefusedBySystem. The node stops: it deletes its old blocks, and this index has still to read some. It stops again at each start until you do one of two things: make room on the disk, or give the node the right to its folders, and the index goes on from where it was; or leave -blockfilterindex out, and the node goes on without this index"
        );
    }

    #[test]
    fn breaking_an_index_whose_thread_fails_stops_a_node_that_prunes() {
        let chain = chain_read(Some(PruneMode::Manual));

        let follow = || -> Result<(), Ended> { std::panic::panic_any("a defect") };
        let run = || run_to_its_end(&chain, PruneLockHolder::FilterIndex, follow);
        let failed = thread::scope(|scope| scope.spawn(run).join().is_err());

        assert!(failed);
        assert_eq!(chain.prune_lock(), Some(LAST_READ));
        assert!(chain.why_the_node_stops().is_some());
    }
}
