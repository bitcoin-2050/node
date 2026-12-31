//! A wallet opened by its passphrase for a time is closed once that time is up, whether a call comes
//! or not: its key must not wait in the memory of the node for the next one.

use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use super::context::WalletContext;
use crate::clock::since_1970;

/// How often the thread looks at the wallets: a key stays that much longer than asked, at most.
const LOOK_INTERVAL: Duration = Duration::from_secs(1);

/// The thread, stopped by [`RunningRelocker::stop`] or once this is dropped.
#[derive(Debug)]
pub struct RunningRelocker {
    /// Dropped to wake the thread between two looks.
    stop: Sender<()>,
    thread: JoinHandle<()>,
}

impl RunningRelocker {
    /// Starts the thread for `wallets`.
    ///
    /// # Errors
    ///
    /// The system's refusal of a thread.
    pub fn start(wallets: Arc<WalletContext>) -> std::io::Result<RunningRelocker> {
        let (stop, stopped) = mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("wallet-relock".to_owned())
            .spawn(move || {
                while stopped.recv_timeout(LOOK_INTERVAL) == Err(RecvTimeoutError::Timeout) {
                    relock_what_expired(&wallets, since_1970());
                }
            })?;
        Ok(RunningRelocker { stop, thread })
    }

    /// Stops the thread and waits for it.
    pub fn stop(self) {
        drop(self.stop);
        if self.thread.join().is_err() {
            crate::log_error!("The thread that locks the wallets again panicked");
        }
    }
}

/// Locks every wallet whose time was up at `now`, since 1970. One that a call holds is left to the
/// next look.
pub fn relock_what_expired(wallets: &WalletContext, now: Duration) {
    for loaded in wallets.wallets_in_turn() {
        if let Some(mut wallet) = loaded.try_lock() {
            loaded.relock_if_expired(&mut wallet, now);
        }
    }
}
