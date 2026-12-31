//! `migratewallet`: the files. The old wallet stays where it is, whole, until the new ones are on the disk and were read back: a computer
//! that stops at any moment leaves either the old wallet or the new one, and its backup from the first step on. Asked again after such a
//! stop, the same migration finds the wallets that it had made already, and goes on.
//!
//! A wallet that was a file of its own becomes a directory, and no system gives the name of the one to the other at once. The old file goes in the
//! directory that waits beside it, which then takes its name: a stop between the two is finished by whoever names the wallet next.

#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use bitcoin2050_utxo_store::held_files;
use zeroize::Zeroizing;

use super::{
    WALLET_FILE_NAME, WalletContext, WalletContextError, refuse_a_wrong_name, store_magic,
};
use crate::system_files::{self, for_its_owner_only, is_a_directory, is_there, sync_name_of};
use crate::wallet::log::{WalletLogCategory, log_wallet};
use crate::wallet::migration::{MigratedRecords, MigrationRequest, migrate_records};
use crate::wallet::model::Wallet;
use crate::wallet::storage::legacy_wallet::read_wallet_records;
use crate::wallet::storage::log_file::{LogFileStore, is_legacy_wallet, remove_unless_open};
use crate::wallet::storage::{RecordBatch, WalletStore};

/// A new wallet file until all of them are whole.
const UNFINISHED_FILE_NAME: &str = "wallet.dat.migrating";
/// The end of the name of the directory made for a wallet that was a file of its own.
const UNFINISHED_DIRECTORY_END: &str = ".migrating";
/// What stands for the name of the wallet that has none.
const NAME_OF_THE_UNNAMED: &str = "default_wallet";
const WATCH_ONLY_END: &str = "_watchonly";
const SOLVABLES_END: &str = "_solvables";
/// How many copies of old wallets of one name can be kept in the same second.
const MOST_BACKUPS_OF_A_SECOND: u32 = 100;
/// What tells the kind of a file is at its start.
const FIRST_BYTES: usize = 16;

const NOT_THERE: &str = "Error: Wallet does not exist";
const NOTHING_TO_MIGRATE: &str = "Error: This wallet is already a descriptor wallet";
const NO_BACKUP: &str = "Error: Unable to make a backup of your wallet";

/// What `migratewallet` asks.
#[derive(Debug, Clone, Copy)]
pub struct MigrateWalletRequest<'request> {
    pub name: &'request str,
    pub passphrase: Option<&'request str>,
    /// Whether the new wallets are loaded, and loaded again at the next start as the old one was.
    pub is_loaded_after: bool,
    /// In seconds since 1970.
    pub now: u64,
}

/// What became of a legacy wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigratedWallet {
    /// The wallet itself, or the first of the others when it had no key.
    pub name: String,
    pub watch_only_name: Option<String>,
    pub solvables_name: Option<String>,
    pub backup_file: PathBuf,
}

/// Joins a wallet to the chain of the node, which may miss the blocks that it needs.
type Attach<'attach> = dyn Fn(&mut Wallet) -> Result<(), String> + 'attach;

/// A new wallet, and where its file goes.
struct NewWallet {
    name: String,
    records: RecordBatch,
    /// Where it is written first: the same disk as its place, so that it only has to change its name.
    unfinished_file: PathBuf,
    /// Whether a migration that was stopped had put it in its place already.
    is_in_its_place: bool,
}

/// Where the old wallet is.
enum OldPlace {
    /// A file in the directory of the wallet.
    InADirectory(PathBuf),
    /// A file that has the wallet's name itself: the new one is a directory, as every wallet is now.
    AFileOfItsOwn(PathBuf),
}

impl OldPlace {
    fn file(&self) -> PathBuf {
        match self {
            OldPlace::InADirectory(directory) => directory.join(WALLET_FILE_NAME),
            OldPlace::AFileOfItsOwn(file) => file.clone(),
        }
    }

    /// The directory that waits beside a file has no wallet of its own: one that has is somebody's, and is left alone.
    fn refuse_a_wallet_in_the_way(&self) -> Result<(), WalletContextError> {
        let OldPlace::AFileOfItsOwn(file) = self else {
            return Ok(());
        };
        let waiting = unfinished_directory_of(file);
        if is_there(&waiting.join(WALLET_FILE_NAME)).map_err(creation_failed)? {
            return Err(already_exists(&waiting));
        }
        Ok(())
    }

    /// The last changes of name, in their order: each leaves the old wallet or the new one, whole.
    fn last_changes(&self) -> Vec<NameChange> {
        let new_one_in = |directory: &Path| NameChange {
            from: directory.join(UNFINISHED_FILE_NAME),
            destination: directory.join(WALLET_FILE_NAME),
        };
        match self {
            OldPlace::InADirectory(directory) => vec![new_one_in(directory)],
            OldPlace::AFileOfItsOwn(file) => {
                let waiting = unfinished_directory_of(file);
                let old_one_in = NameChange {
                    from: file.clone(),
                    destination: waiting.join(WALLET_FILE_NAME),
                };
                let directory_named = NameChange {
                    from: waiting,
                    destination: file.clone(),
                };
                vec![old_one_in, directory_named, new_one_in(file)]
            }
        }
    }
}

/// A file or a directory that takes another name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NameChange {
    from: PathBuf,
    destination: PathBuf,
}

impl NameChange {
    /// Makes it, down to the disk: in the directory that it goes to, and in the one that it leaves.
    fn make(&self) -> std::io::Result<()> {
        system_files::rename(&self.from, &self.destination)?;
        sync_name_of(&self.destination)?;
        sync_name_of(&self.from)
    }
}

fn failed(message: impl Into<String>) -> WalletContextError {
    WalletContextError::Failed(message.into())
}

fn creation_failed(reason: impl std::fmt::Display) -> WalletContextError {
    failed(format!("Wallet file creation failed: {reason}"))
}

fn already_exists(directory: &Path) -> WalletContextError {
    creation_failed(format!(
        "Failed to create database path '{}'. Database already exists.",
        directory.display()
    ))
}

impl WalletContext {
    /// The legacy wallet of `request` made one of descriptors, with one or two more for what it watched and what it could help to spend;
    /// then loaded, unless the request says otherwise.
    ///
    /// # Errors
    ///
    /// [`WalletContextError`] with the message. The old wallet is then where it was, but when the message says that the new one is made.
    pub fn migrate_wallet(
        &self,
        request: &MigrateWalletRequest<'_>,
        attach: &Attach<'_>,
    ) -> Result<MigratedWallet, WalletContextError> {
        refuse_a_wrong_name(request.name)?;
        if self.refuse_if_loaded(request.name).is_err() {
            return Err(failed(NOTHING_TO_MIGRATE));
        }
        let migrated = {
            let _turn = self.wait_for_the_turn_of(request.name)?;
            self.migrate_in_turn(request, attach)?
        };
        self.load_the_new_wallets(request, &migrated, attach)?;
        Ok(migrated)
    }

    fn migrate_in_turn(
        &self,
        request: &MigrateWalletRequest<'_>,
        attach: &Attach<'_>,
    ) -> Result<MigratedWallet, WalletContextError> {
        let old_place = self.old_place_of(request.name)?;
        old_place.refuse_a_wallet_in_the_way()?;
        let old_file = Zeroizing::new(read_legacy_file(&old_place.file())?);
        let records = read_wallet_records(&old_file)
            .map_err(|error| failed(format!("Wallet file verification failed. {error}")))?;
        let migrated = migrate_records(
            records,
            &MigrationRequest {
                name: request.name,
                chain: self.chain,
                options: &self.options,
                passphrase: request.passphrase.map(str::as_bytes),
                now: request.now,
            },
        )
        .map_err(|error| failed(error.to_string()))?;
        let backup_file = self.back_up(request, &old_file)?;
        let mut others = self.others_of(request.name, &migrated)?;
        let main = main_of(request.name, &old_place, migrated.main);
        // A wallet that nobody loads now may need blocks that this node has no more: another one may have them.
        let attach = request.is_loaded_after.then_some(attach);
        let written = self.write_and_try(main.iter().chain(&others), attach);
        if let Err(error) = written {
            remove_unfinished_files(main.iter().chain(&others));
            return Err(error);
        }
        for other in &mut others {
            put_in_its_place(other)?;
        }
        put_in_the_place_of_the_old_one(&old_place, main.as_ref())?;
        log_wallet(
            WalletLogCategory::Default,
            request.name,
            &format!(
                "Wallet migration complete. The wallet as it was is in {}",
                backup_file.display()
            ),
        );
        let name_with = |end: &str| {
            let mut names = others.iter().map(|other| &other.name);
            names.find(|name| name.ends_with(end)).cloned()
        };
        let first = main.iter().chain(&others).next();
        Ok(MigratedWallet {
            name: first.map_or_else(|| request.name.to_owned(), |wallet| wallet.name.clone()),
            watch_only_name: name_with(WATCH_ONLY_END),
            solvables_name: name_with(SOLVABLES_END),
            backup_file,
        })
    }

    /// Has the wallet `name` where it is looked for, when a migration of it was stopped between two names and no other call is at work on it.
    pub(in crate::wallet) fn finish_the_migration_of(&self, name: &str) {
        if let Err(refusal) = self.turn_of_if_free(name) {
            let reason = text_of(refusal);
            log_wallet(
                WalletLogCategory::Default,
                name,
                &format!("error: the migration that was stopped is not finished: {reason}"),
            );
        }
    }

    fn old_place_of(&self, name: &str) -> Result<OldPlace, WalletContextError> {
        let path = self.wallet_path(name);
        if path.is_file() {
            return Ok(OldPlace::AFileOfItsOwn(path));
        }
        if !path.is_dir() {
            return Err(failed(NOT_THERE));
        }
        Ok(OldPlace::InADirectory(path))
    }

    /// A copy of the old wallet in the directory of the wallets, named after it and the time. One made in the same second stays: it may be of another wallet, whose
    /// name ends the same.
    fn back_up(
        &self,
        request: &MigrateWalletRequest<'_>,
        old_file: &[u8],
    ) -> Result<PathBuf, WalletContextError> {
        let path = self.wallet_path(request.name);
        let own_name = path.canonicalize().unwrap_or(path);
        let file_name = own_name.file_name().filter(|_| !request.name.is_empty());
        let copied_name =
            file_name.map_or_else(|| OsString::from(NAME_OF_THE_UNNAMED), OsString::from);
        for rank in 1..=MOST_BACKUPS_OF_A_SECOND {
            let mut backup_name = copied_name.clone();
            backup_name.push(backup_name_end(request.now, rank));
            let backup_file = self.wallet_directory().join(backup_name);
            match write_new_file(&backup_file, old_file) {
                Ok(()) => return Ok(backup_file),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(_) => break,
            }
        }
        Err(failed(NO_BACKUP))
    }

    fn others_of(
        &self,
        name: &str,
        migrated: &MigratedRecords,
    ) -> Result<Vec<NewWallet>, WalletContextError> {
        let first_part = if name.is_empty() {
            NAME_OF_THE_UNNAMED
        } else {
            name
        };
        let others = [
            (WATCH_ONLY_END, &migrated.watch_only),
            (SOLVABLES_END, &migrated.solvables),
        ];
        let mut new_wallets = Vec::new();
        for (end, records) in others {
            let Some(records) = records else {
                continue;
            };
            let new_name = format!("{first_part}{end}");
            let directory = self.wallet_path(&new_name);
            new_wallets.push(NewWallet {
                is_in_its_place: self.is_made_already(&directory, records)?,
                unfinished_file: directory.join(UNFINISHED_FILE_NAME),
                name: new_name,
                records: records.clone(),
            });
        }
        Ok(new_wallets)
    }

    /// Whether `directory` has the wallet of `records`: a migration that was stopped after it had put it there. It has every descriptor,
    /// payment and address of `records`, and may have read more blocks since. Any other one is somebody's, and refused.
    fn is_made_already(
        &self,
        directory: &Path,
        records: &RecordBatch,
    ) -> Result<bool, WalletContextError> {
        let file = directory.join(WALLET_FILE_NAME);
        let is_file_there = is_there(&file).map_err(creation_failed)?;
        let may_be_made = is_a_directory(directory).map_err(creation_failed)?
            || !is_there(directory).map_err(creation_failed)?;
        if !is_file_there && may_be_made {
            return Ok(false);
        }
        let mut expected = std::collections::BTreeMap::new();
        records.apply_to(&mut expected);
        let store = LogFileStore::open(&file, store_magic(self.chain));
        let is_the_same = store.is_ok_and(|store| {
            let mut keys = expected.keys();
            keys.all(|key| store.records().contains_key(key))
        });
        crate::wallet::storage::wipe_values(&mut expected);
        if is_the_same {
            return Ok(true);
        }
        Err(already_exists(directory))
    }

    /// Writes the files of `wallets` under their unfinished names, and reads each of them back as the node will.
    fn write_and_try<'wallets>(
        &self,
        wallets: impl Iterator<Item = &'wallets NewWallet>,
        attach: Option<&Attach<'_>>,
    ) -> Result<(), WalletContextError> {
        for wallet in wallets.filter(|wallet| !wallet.is_in_its_place) {
            let file = &wallet.unfinished_file;
            make_room_for(file).map_err(creation_failed)?;
            self.write_wallet_file(file, &wallet.records)
                .map_err(creation_failed)?;
            let store =
                LogFileStore::open(file, store_magic(self.chain)).map_err(creation_failed)?;
            let mut read_back = Wallet::load(
                &wallet.name,
                self.chain,
                Box::new(store),
                self.options.clone(),
            )
            .map_err(|error| failed(format!("Wallet loading failed. {error}")))?;
            if let Some(attach) = attach {
                attach(&mut read_back)
                    .map_err(|message| failed(format!("Wallet loading failed. {message}")))?;
            }
        }
        Ok(())
    }

    /// Loads what `migrated` names, or takes the old wallet out of the list of those that are loaded at the start.
    fn load_the_new_wallets(
        &self,
        request: &MigrateWalletRequest<'_>,
        migrated: &MigratedWallet,
        attach: &Attach<'_>,
    ) -> Result<(), WalletContextError> {
        if !request.is_loaded_after {
            self.update_settings(request.name, Some(false));
            return Ok(());
        }
        let is_kept = migrated.name == request.name;
        if !is_kept {
            self.update_settings(request.name, Some(false));
        }
        let others = [&migrated.watch_only_name, &migrated.solvables_name];
        let main = is_kept.then_some((&migrated.name, None));
        let others = others.into_iter().flatten().map(|name| (name, Some(true)));
        for (name, load_on_startup) in main.into_iter().chain(others) {
            self.load_wallet(name, load_on_startup, attach)
                .map_err(|error| {
                    failed(format!(
                        "The wallet was migrated, and the new wallet \"{name}\" could not be loaded: {}. The wallet as it was is in {}",
                        text_of(error),
                        migrated.backup_file.display()
                    ))
                })?;
        }
        Ok(())
    }
}

/// The new main wallet, written beside the old one; `None` when the old one had no key.
fn main_of(name: &str, old_place: &OldPlace, records: Option<RecordBatch>) -> Option<NewWallet> {
    let directory = match old_place {
        OldPlace::InADirectory(directory) => directory.clone(),
        OldPlace::AFileOfItsOwn(file) => unfinished_directory_of(file),
    };
    Some(NewWallet {
        name: name.to_owned(),
        records: records?,
        unfinished_file: directory.join(UNFINISHED_FILE_NAME),
        is_in_its_place: false,
    })
}

/// The end of the name of the copy made at `now`, the `rank`th of its second.
fn backup_name_end(now: u64, rank: u32) -> String {
    if rank == 1 {
        return format!("_{now}.legacy.bak");
    }
    format!("_{now}_{rank}.legacy.bak")
}

fn text_of(error: WalletContextError) -> String {
    match error {
        WalletContextError::NotFound(message)
        | WalletContextError::AlreadyLoaded(message)
        | WalletContextError::AlreadyExists(message)
        | WalletContextError::InvalidParameter(message)
        | WalletContextError::EncryptionFailed(message)
        | WalletContextError::Signer(message)
        | WalletContextError::Failed(message) => message,
    }
}

/// The bytes of a legacy wallet file; refused when it is none.
fn read_legacy_file(path: &Path) -> Result<Vec<u8>, WalletContextError> {
    let unreadable = |error: std::io::Error| {
        failed(format!(
            "Wallet file verification failed. {}: {error}",
            path.display()
        ))
    };
    if !path.is_file() {
        return Err(failed(NOTHING_TO_MIGRATE));
    }
    let mut file = held_files::open(path).map_err(unreadable)?;
    let file_bytes = file.metadata().map_err(unreadable)?.len();
    let mut contents = Vec::new();
    // Its size may change under us: what was not there when it was measured is not read.
    file.by_ref()
        .take(file_bytes)
        .read_to_end(&mut contents)
        .map_err(unreadable)?;
    let first_bytes = contents.get(..FIRST_BYTES).unwrap_or(&contents);
    if !is_legacy_wallet(first_bytes, file_bytes) {
        return Err(failed(NOTHING_TO_MIGRATE));
    }
    Ok(contents)
}

/// Writes `contents` in a file that was not there, for its owner alone, down to the disk. One that the disk has no room for is taken away: cut short, it would be taken for a copy.
fn write_new_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    let mut file: File = held_files::open_with(for_its_owner_only(&mut options), path)?;
    let written = std::io::Write::write_all(&mut file, contents).and_then(|()| file.sync_all());
    drop(file);
    if let Err(refusal) = written {
        held_files::remove_file(path).ok();
        return Err(refusal);
    }
    sync_name_of(path)
}

/// Makes the directory of `file`, and takes away what a migration that was stopped left there.
fn make_room_for(file: &Path) -> std::io::Result<()> {
    if let Some(directory) = file.parent() {
        std::fs::create_dir_all(directory)?;
    }
    if file.exists() {
        held_files::remove_file(file)?;
    }
    Ok(())
}

fn remove_unfinished_files<'wallets>(wallets: impl Iterator<Item = &'wallets NewWallet>) {
    for wallet in wallets.filter(|wallet| !wallet.is_in_its_place) {
        let file = &wallet.unfinished_file;
        if file.exists()
            && let Err(error) = remove_unless_open(file)
        {
            log_wallet(
                WalletLogCategory::Default,
                &wallet.name,
                &format!(
                    "error: {} could not be removed after a migration that failed: {error}",
                    file.display()
                ),
            );
        }
        // Nothing but this file was put in a directory made for it; one that holds something else stays.
        if let Some(directory) = file.parent() {
            std::fs::remove_dir(directory).ok();
        }
    }
}

fn put_in_its_place(wallet: &mut NewWallet) -> Result<(), WalletContextError> {
    if wallet.is_in_its_place {
        return Ok(());
    }
    let place = wallet.unfinished_file.with_file_name(WALLET_FILE_NAME);
    held_files::rename(&wallet.unfinished_file, &place).map_err(creation_failed)?;
    sync_name_of(&place).map_err(creation_failed)?;
    wallet.is_in_its_place = true;
    Ok(())
}

/// The last step: the old wallet goes, and the new one is there.
fn put_in_the_place_of_the_old_one(
    old_place: &OldPlace,
    main: Option<&NewWallet>,
) -> Result<(), WalletContextError> {
    if main.is_none() {
        return held_files::remove_file(old_place.file()).map_err(creation_failed);
    }
    for change in old_place.last_changes() {
        change.make().map_err(creation_failed)?;
    }
    Ok(())
}

/// Gives its name to the wallet of `place`, when a migration was stopped after the old file had left it and before the directory had taken it. The old
/// wallet is then in that directory: loaded, it asks for its migration, which ends.
pub(super) fn finish_a_cut_migration(place: &Path) -> Result<(), WalletContextError> {
    let waiting = unfinished_directory_of(place);
    let waits = |name: &str| waiting.join(name).is_file();
    // A directory of this name that has not both is somebody's wallet.
    let is_cut = waits(WALLET_FILE_NAME)
        && waits(UNFINISHED_FILE_NAME)
        && !is_there(place).map_err(creation_failed)?;
    if !is_cut {
        return Ok(());
    }
    let named = NameChange {
        from: waiting,
        destination: place.to_path_buf(),
    };
    named.make().map_err(creation_failed)
}

/// The name under which a wallet is looked for, when the directory `name` waits for that of a migration that was stopped.
pub(super) fn name_of_a_cut_migration(name: &str) -> Option<&str> {
    name.strip_suffix(UNFINISHED_DIRECTORY_END)
}

fn unfinished_directory_of(place: &Path) -> PathBuf {
    let mut name = place.file_name().unwrap_or_default().to_owned();
    name.push(UNFINISHED_DIRECTORY_END);
    place.with_file_name(name)
}
