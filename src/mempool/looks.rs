//! How many times a transaction of the mempool is looked at: what an answer costs, counted rather
//! than timed, so that a test bounds it on any machine.

use std::cell::Cell;

thread_local! {
    static LOOKS: Cell<u64> = const { Cell::new(0) };
}

/// One more transaction looked at, by this thread.
pub(crate) fn note() {
    LOOKS.set(LOOKS.get().saturating_add(1));
}

/// How many looks `work` takes on this thread.
pub(crate) fn taken_by(work: impl FnOnce()) -> u64 {
    let before = LOOKS.get();
    work();
    LOOKS.get().saturating_sub(before)
}
