//! `restorewallet`: a wallet made again from its backup. The backup is copied whole beside the
//! place of the wallet, then takes its name: a computer that stops halfway leaves no wallet that
//! looks finished, and no wallet is ever written over. A copy that does not load is taken away, unless
//! someone has it open.

#[cfg(test)]
mod tests;

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

use bitcoin2050_utxo_store::held_files;

use super::{WALLET_FILE_NAME, WalletContext, WalletContextError, refuse_a_wrong_name};
use crate::system_files::{for_its_owner_only, is_there, sync_name_of};
use crate::wallet::model::Wallet;
use crate::wallet::storage::StoreError;
use crate::wallet::storage::log_file::remove_unless_open;

/// The copy until it is whole.
const UNFINISHED_COPY_NAME: &str = "wallet.dat.restoring";

/// The place made for a restored wallet.
struct RestoredPlace {
    directory: PathBuf,
    /// Whether the directory is there for this wallet alone.
    is_directory_new: bool,
}

impl WalletContext {
    /// The backup at `backup_file` copied as the wallet `name`, then loaded; the settings updated
    /// for `load_on_startup`. A copy that does not load is removed. Returns the warnings.
    ///
    /// # Errors
    ///
    /// [`WalletContextError`] with the message: a name already taken, a backup that is not there or
    /// does not load.
    pub fn restore_wallet(
        &self,
        name: &str,
        backup_file: &Path,
        load_on_startup: Option<bool>,
        attach: &dyn Fn(&mut Wallet) -> Result<(), String>,
    ) -> Result<Vec<String>, WalletContextError> {
        if name.is_empty() {
            return Err(WalletContextError::InvalidParameter(
                "Wallet name cannot be empty".to_owned(),
            ));
        }
        refuse_a_wrong_name(name)?;
        if !backup_file.exists() {
            return Err(WalletContextError::InvalidParameter(
                "Backup file does not exist".to_owned(),
            ));
        }
        let _turn = self.wait_for_the_turn_of(name)?;
        let place = make_place(self.wallet_path(name))?;
        if let Err(error) = place.fill_from(backup_file) {
            place.remove(name);
            return Err(WalletContextError::Failed(format!(
                "Unexpected exception: {error}"
            )));
        }
        let loaded = self.load_in_turn(name, load_on_startup, attach);
        if loaded.is_err() {
            place.remove(name);
        }
        loaded
    }
}

/// The directory of the wallet, made if needed; refused when a wallet is there already.
fn make_place(directory: PathBuf) -> Result<RestoredPlace, WalletContextError> {
    let already_exists = |message: String| Err(WalletContextError::AlreadyExists(message));
    // One that cannot be looked at may be a wallet: it is not written over.
    let unseen = |error: std::io::Error| {
        WalletContextError::Failed(format!("Failed to restore wallet. {error}"))
    };
    let wallet_file = directory.join(WALLET_FILE_NAME);
    if !is_there(&directory).map_err(unseen)? {
        if std::fs::create_dir_all(&directory).is_err() {
            return already_exists(format!(
                "Failed to restore database path '{}'.",
                directory.display()
            ));
        }
        return Ok(RestoredPlace {
            directory,
            is_directory_new: true,
        });
    }
    if !directory.is_dir() {
        return already_exists(format!(
            "Failed to restore wallet. Database file exists '{}'.",
            directory.display()
        ));
    }
    if is_there(&wallet_file).map_err(unseen)? {
        return already_exists(format!(
            "Failed to restore wallet. Database file exists in '{}'.",
            wallet_file.display()
        ));
    }
    Ok(RestoredPlace {
        directory,
        is_directory_new: false,
    })
}

impl RestoredPlace {
    fn wallet_file(&self) -> PathBuf {
        self.directory.join(WALLET_FILE_NAME)
    }

    fn unfinished_copy(&self) -> PathBuf {
        self.directory.join(UNFINISHED_COPY_NAME)
    }

    /// The backup copied, brought to the disk, then given the wallet's name.
    fn fill_from(&self, backup_file: &Path) -> std::io::Result<()> {
        let unfinished = self.unfinished_copy();
        if unfinished.exists() {
            held_files::remove_file(&unfinished)?;
        }
        let mut backup = held_files::open(backup_file)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        let mut copy = held_files::open_with(for_its_owner_only(&mut options), &unfinished)?;
        std::io::copy(&mut backup, &mut copy)?;
        copy.sync_all()?;
        drop(copy);
        held_files::rename(&unfinished, self.wallet_file())?;
        sync_name_of(&self.wallet_file())
    }

    /// Takes away what this restoration made, and nothing else: a wallet that another program has
    /// opened meanwhile stays where it is.
    fn remove(&self, name: &str) {
        for file in [self.unfinished_copy(), self.wallet_file()] {
            if !file.exists() {
                continue;
            }
            if let Err(error) = remove_unless_open(&file) {
                log_leftover(name, &file, &error);
                return;
            }
        }
        // It is new, and empty: a directory that holds something else is not removed.
        if self.is_directory_new
            && let Err(error) = std::fs::remove_dir(&self.directory)
        {
            log_leftover(name, &self.directory, &StoreError::FileSystem(error));
        }
    }
}

fn log_leftover(name: &str, path: &Path, error: &StoreError) {
    crate::wallet::log::log_wallet(
        crate::wallet::log::WalletLogCategory::Default,
        name,
        &format!(
            "error: {} could not be removed after a restoration that failed: {error}",
            path.display()
        ),
    );
}
