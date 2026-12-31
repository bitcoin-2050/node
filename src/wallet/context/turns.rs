//! One call at a time on the files of a wallet: whoever makes, restores or loads it holds its turn from
//! the first look at its directory until it is loaded. Two wallets do not wait for each other.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

/// The directories of the wallets that a call is working on.
#[derive(Debug, Default)]
pub(super) struct WalletTurns {
    taken: Mutex<BTreeSet<PathBuf>>,
    given_back: Condvar,
}

/// The turn on one wallet, given back when dropped.
#[derive(Debug)]
pub(super) struct WalletTurn<'turns> {
    turns: &'turns WalletTurns,
    directory: PathBuf,
}

impl WalletTurns {
    fn taken(&self) -> MutexGuard<'_, BTreeSet<PathBuf>> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The turn on the wallet of `directory`, once whoever has it is done.
    pub(super) fn wait_for(&self, directory: &Path) -> WalletTurn<'_> {
        let directory = true_path_of(directory);
        let mut taken = self
            .given_back
            .wait_while(self.taken(), |taken| taken.contains(&directory))
            .unwrap_or_else(PoisonError::into_inner);
        taken.insert(directory.clone());
        WalletTurn {
            turns: self,
            directory,
        }
    }

    /// The turn on the wallet of `directory`, `None` while another call has it.
    pub(super) fn take_if_free(&self, directory: &Path) -> Option<WalletTurn<'_>> {
        let directory = true_path_of(directory);
        if !self.taken().insert(directory.clone()) {
            return None;
        }
        Some(WalletTurn {
            turns: self,
            directory,
        })
    }
}

impl Drop for WalletTurn<'_> {
    fn drop(&mut self) {
        self.turns.taken().remove(&self.directory);
        self.turns.given_back.notify_all();
    }
}

/// One path for every way to write it: `savings`, `./savings` and a link to it are one directory. What
/// does not exist yet keeps its name, in the true directory it will be in.
fn true_path_of(directory: &Path) -> PathBuf {
    if let Ok(path) = directory.canonicalize() {
        return path;
    }
    match (directory.parent(), directory.file_name()) {
        (Some(parent), Some(name)) => true_path_of(parent).join(name),
        _ => directory.to_path_buf(),
    }
}
