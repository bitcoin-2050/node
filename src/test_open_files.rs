//! Room for the tests that take every place of a server: hundreds of files each, both ends of the connections being in one program. Most systems let a program
//! open 1,024 files at first, macOS 256, and far more to one that asks: these tests played beside one another would be refused some, and so would any test that
//! runs meanwhile.

use std::cell::RefCell;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::file_descriptors::raise_file_descriptor_limit;

/// Enough for all these tests at once: a dozen, of 64 connections, each with four files at most.
const ENOUGH_FILES: u64 = 4_096;

/// Where the system gives no more: one of these tests at a time.
static TURN: Mutex<()> = Mutex::new(());

thread_local! {
    /// The turn of the test that runs on this thread, given back when it ends.
    static OWN_TURN: RefCell<Option<MutexGuard<'static, ()>>> = const { RefCell::new(None) };
}

/// To call before the first of many files is open, from the thread of the test.
pub(crate) fn make_room_for_many_files() {
    let limit = raise_file_descriptor_limit(ENOUGH_FILES);
    if limit.is_none_or(|limit| limit >= ENOUGH_FILES) {
        return;
    }
    OWN_TURN.with_borrow_mut(|own_turn| {
        own_turn.get_or_insert_with(|| TURN.lock().unwrap_or_else(PoisonError::into_inner));
    });
}
