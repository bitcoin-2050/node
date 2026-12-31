//! The files of a migration: the old wallet is there until the new ones are, and a migration that was stopped goes on when it is asked again.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use bitcoin2050_primitives::{BlockHash, Hash256};

use super::{
    MigrateWalletRequest, MigratedWallet, OldPlace, UNFINISHED_FILE_NAME, WALLET_FILE_NAME,
    text_of, unfinished_directory_of,
};
use crate::chain::ChainName;
use crate::wallet::context::{CreateWalletRequest, WalletContext, WalletContextError};
use crate::wallet::hashes::hash160;
use crate::wallet::keys::PrivateKey;
use crate::wallet::model::{CreateOptions, LastBlock, Wallet};
use crate::wallet::options::WalletOptions;
use crate::wallet::script::{multisig, pay_to_public_key_hash};
use crate::wallet::storage::legacy_wallet_file::legacy_wallet_file;
use crate::wallet::storage::records::{encode_bytes, encode_descriptor_key_value, record_key};

const NOW: u64 = 1_800_000_000;
/// How a load is accepted, or not, as the node does once it knows what blocks the wallet needs.
static ACCEPT: fn(&mut Wallet) -> Result<(), String> = |_wallet| Ok(());
static REFUSE: fn(&mut Wallet) -> Result<(), String> = |_wallet| Err("blocks are gone".to_owned());
static READ_A_BLOCK: fn(&mut Wallet) -> Result<(), String> = |wallet| {
    let block = LastBlock {
        block_hash: BlockHash::from_hash(Hash256::from_bytes([7; 32])),
        height: 1,
    };
    wallet
        .set_last_block(Some(block))
        .map_err(|error| error.to_string())
};

fn key_of(byte: u8) -> PrivateKey {
    PrivateKey::from_bytes(&[byte; 32], true).unwrap()
}

/// The output that the wallet watches, without its key.
fn watched_output() -> Vec<u8> {
    pay_to_public_key_hash(&key_of(2).public_key().key_id().0)
}

/// A legacy wallet with a key, an output that it watches, and a script that it could help to spend.
fn old_wallet_file() -> Vec<u8> {
    let (own, foreign) = (key_of(1), key_of(2).public_key());
    let public_key = own.public_key();
    let shared = multisig(2, &[public_key, foreign]);
    let records = BTreeMap::from([
        (
            record_key("key", &encode_bytes(&public_key.to_bytes())),
            encode_descriptor_key_value(&public_key, &own).to_vec(),
        ),
        (
            record_key("watchs", &encode_bytes(&watched_output())),
            vec![b'1'],
        ),
        (
            record_key("cscript", &hash160(&shared)),
            encode_bytes(&shared),
        ),
    ]);
    legacy_wallet_file(&records)
}

/// A folder of wallets with a legacy one, `old`.
struct Bench {
    directory: PathBuf,
    wallets: WalletContext,
}

impl Bench {
    fn new(name: &str) -> Bench {
        let directory = crate::test_folders::own_folder()
            .join(format!("b2050-migrate-{name}-{}", std::process::id()));
        if directory.exists() {
            std::fs::remove_dir_all(&directory).unwrap();
        }
        std::fs::create_dir_all(&directory).unwrap();
        let options = WalletOptions {
            keypool_size: 1,
            ..WalletOptions::default()
        };
        let wallets = WalletContext::new(ChainName::Regtest, &directory, None, options).unwrap();
        let bench = Bench { directory, wallets };
        std::fs::create_dir_all(bench.wallets.wallet_path("old")).unwrap();
        std::fs::write(bench.file_of("old"), old_wallet_file()).unwrap();
        bench
    }

    fn file_of(&self, name: &str) -> PathBuf {
        self.wallets.wallet_path(name).join(WALLET_FILE_NAME)
    }

    fn migrate(&self, name: &str) -> Result<MigratedWallet, WalletContextError> {
        self.migrate_as(name, &ACCEPT)
    }

    fn migrate_as(
        &self,
        name: &str,
        attach: &dyn Fn(&mut Wallet) -> Result<(), String>,
    ) -> Result<MigratedWallet, WalletContextError> {
        let request = MigrateWalletRequest {
            name,
            passphrase: None,
            is_loaded_after: true,
            now: NOW,
        };
        self.wallets.migrate_wallet(&request, attach)
    }

    fn is_legacy(&self, name: &str) -> bool {
        std::fs::read(self.file_of(name)).unwrap() == old_wallet_file()
    }

    fn loaded_names(&self) -> Vec<String> {
        let wallets = self.wallets.wallets();
        wallets
            .iter()
            .map(|wallet| wallet.name().to_owned())
            .collect()
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.directory).ok();
    }
}

fn is_legacy_file(path: &Path) -> bool {
    std::fs::read(path).unwrap() == old_wallet_file()
}

#[test]
fn passing_the_new_wallets_are_loaded_and_the_backup_is_the_old_one() {
    let bench = Bench::new("three");

    let migrated = bench.migrate("old").unwrap();

    let expected = ["old", "old_watchonly", "old_solvables"];
    assert_eq!(bench.loaded_names(), expected);
    assert_eq!(migrated.name, "old");
    assert_eq!(migrated.watch_only_name.as_deref(), Some("old_watchonly"));
    assert_eq!(migrated.solvables_name.as_deref(), Some("old_solvables"));
    assert!(is_legacy_file(&migrated.backup_file));
    let backup_name = format!("old_{NOW}.legacy.bak");
    assert_eq!(
        migrated.backup_file,
        bench.wallets.wallet_directory().join(backup_name)
    );
}

/// A wallet that was a file of its own, among the directories of the others, gets a directory too.
#[test]
fn passing_a_wallet_that_is_a_file_becomes_a_directory() {
    let bench = Bench::new("file");
    let file = bench.wallets.wallet_path("plain");
    std::fs::write(&file, old_wallet_file()).unwrap();

    let migrated = bench.migrate("plain").unwrap();

    assert_eq!(migrated.name, "plain");
    assert!(bench.file_of("plain").is_file());
    let mut left = std::fs::read_dir(bench.wallets.wallet_directory()).unwrap();
    assert!(left.all(|entry| {
        let name = entry.unwrap().file_name();
        !name.to_string_lossy().ends_with(".migrating")
    }));
}

/// The wallet without a name, which is in the folder of the wallets itself.
#[test]
fn passing_the_wallet_without_a_name_gives_a_name_to_the_others() {
    let bench = Bench::new("unnamed");
    std::fs::write(bench.file_of(""), old_wallet_file()).unwrap();

    let migrated = bench.migrate("").unwrap();

    assert_eq!(migrated.name, "");
    let watch_only = migrated.watch_only_name.as_deref();
    assert_eq!(watch_only, Some("default_wallet_watchonly"));
    let backup_name = migrated.backup_file.file_name().unwrap();
    assert_eq!(
        backup_name.to_str(),
        Some(format!("default_wallet_{NOW}.legacy.bak").as_str())
    );
}

/// The node cannot follow the chain with the new wallet: the old one is where it was, and nothing else is left.
#[test]
fn breaking_a_new_wallet_that_would_not_load_leaves_the_old_one() {
    let bench = Bench::new("refused");

    let refused = bench.migrate_as("old", &REFUSE).unwrap_err();

    let expected = "Wallet loading failed. blocks are gone".to_owned();
    assert_eq!(refused, WalletContextError::Failed(expected));
    assert!(bench.is_legacy("old"));
    assert_eq!(bench.loaded_names(), Vec::<String>::new());
    for name in ["old_watchonly", "old_solvables"] {
        assert!(!bench.wallets.wallet_path(name).exists(), "{name}");
    }
    assert!(
        !bench
            .wallets
            .wallet_path("old")
            .join(UNFINISHED_FILE_NAME)
            .exists()
    );
}

/// Two wallets whose names end the same, and one that is migrated again after a refusal, all in the same second: each copy stays, with what it was made of.
#[test]
fn neutral_a_copy_made_in_the_same_second_is_not_written_over() {
    let bench = Bench::new("same-second");
    let of_a_folder = "folder/old";
    std::fs::create_dir_all(bench.wallets.wallet_path(of_a_folder)).unwrap();
    let other_key = key_of(9);
    let public_key = other_key.public_key();
    let other_file = legacy_wallet_file(&BTreeMap::from([(
        record_key("key", &encode_bytes(&public_key.to_bytes())),
        encode_descriptor_key_value(&public_key, &other_key).to_vec(),
    )]));
    std::fs::write(bench.file_of(of_a_folder), &other_file).unwrap();

    bench.migrate_as("old", &REFUSE).unwrap_err();
    let migrated = bench.migrate("old").unwrap();
    let other = bench.migrate(of_a_folder).unwrap();

    let name_of = |file: &Path| file.file_name().unwrap().to_str().unwrap().to_owned();
    assert_eq!(
        name_of(&migrated.backup_file),
        format!("old_{NOW}_2.legacy.bak")
    );
    assert_eq!(
        name_of(&other.backup_file),
        format!("old_{NOW}_3.legacy.bak")
    );
    let refused_one = migrated
        .backup_file
        .with_file_name(format!("old_{NOW}.legacy.bak"));
    assert!(is_legacy_file(&refused_one) && is_legacy_file(&migrated.backup_file));
    assert_eq!(std::fs::read(&other.backup_file).unwrap(), other_file);
}

/// Somebody has a wallet of that name already: it is not touched, nor the old one.
#[test]
fn breaking_a_wallet_that_has_the_name_of_a_new_one_is_left_alone() {
    let bench = Bench::new("taken");
    let taken = bench.file_of("old_watchonly");
    std::fs::create_dir_all(taken.parent().unwrap()).unwrap();
    std::fs::write(&taken, b"somebody's").unwrap();

    let refused = bench.migrate("old").unwrap_err();

    let directory = bench.wallets.wallet_path("old_watchonly");
    let expected = format!(
        "Wallet file creation failed: Failed to create database path '{}'. Database already exists.",
        directory.display()
    );
    assert_eq!(refused, WalletContextError::Failed(expected));
    assert_eq!(std::fs::read(&taken).unwrap(), b"somebody's");
    assert!(bench.is_legacy("old"));
}

#[test]
fn breaking_what_is_no_legacy_wallet_is_refused() {
    let bench = Bench::new("none");
    std::fs::create_dir_all(bench.wallets.wallet_path("empty")).unwrap();
    bench.migrate("old").unwrap();
    let already = "Error: This wallet is already a descriptor wallet";

    for (name, expected) in [
        ("nowhere", "Error: Wallet does not exist"),
        ("empty", already),
        ("old", already),
        ("old_watchonly", already),
    ] {
        let refused = bench.migrate(name).unwrap_err();
        assert_eq!(
            refused,
            WalletContextError::Failed(expected.to_owned()),
            "{name}"
        );
    }
    bench.wallets.unload_wallet("old", None).unwrap();
    let refused = bench.migrate("old").unwrap_err();
    assert_eq!(refused, WalletContextError::Failed(already.to_owned()));
}

/// The computer stopped while the new files were written: they are there, unfinished, beside the old wallet. Nothing of them counts.
#[test]
fn neutral_what_a_stop_left_unfinished_is_written_again() {
    let bench = Bench::new("unfinished");
    for name in ["old", "old_watchonly"] {
        let directory = bench.wallets.wallet_path(name);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(UNFINISHED_FILE_NAME), b"half of it").unwrap();
    }

    bench.migrate("old").unwrap();

    assert_eq!(bench.loaded_names().len(), 3);
    assert!(
        !bench
            .wallets
            .wallet_path("old")
            .join(UNFINISHED_FILE_NAME)
            .exists()
    );
}

/// The computer stopped between two of the last steps: the wallet that watches is in its place, and the old one too. Asked again, the
/// migration takes what it had made for what it is, though it has read a block since, and ends.
#[test]
fn inverse_a_migration_stopped_between_two_places_ends_when_asked_again() {
    let bench = Bench::new("stopped");
    let done = Bench::new("stopped-elsewhere");
    let request = MigrateWalletRequest {
        name: "old",
        passphrase: None,
        is_loaded_after: false,
        now: NOW,
    };
    done.wallets.migrate_wallet(&request, &ACCEPT).unwrap();
    done.wallets
        .load_wallet("old_watchonly", None, &READ_A_BLOCK)
        .unwrap();
    // Windows lets nobody read the file of a wallet that is loaded.
    done.wallets.unload_wallet("old_watchonly", None).unwrap();
    let place = bench.file_of("old_watchonly");
    std::fs::create_dir_all(place.parent().unwrap()).unwrap();
    std::fs::copy(done.file_of("old_watchonly"), &place).unwrap();

    let migrated = bench.migrate("old").unwrap();

    assert_eq!(migrated.watch_only_name.as_deref(), Some("old_watchonly"));
    let watch_only = bench.wallets.wallet("old_watchonly").unwrap();
    assert!(watch_only.lock().is_mine(&watched_output()));
}

/// A wallet that is a file of its own, whose migration was stopped after `changes_made` of its last changes of name.
fn bench_with_a_file_cut_after(changes_made: usize) -> (Bench, usize) {
    let bench = Bench::new(&format!("file-cut-{changes_made}"));
    let done = Bench::new(&format!("file-cut-{changes_made}-elsewhere"));
    let file = bench.wallets.wallet_path("plain");
    std::fs::write(&file, old_wallet_file()).unwrap();
    std::fs::write(done.wallets.wallet_path("plain"), old_wallet_file()).unwrap();
    done.migrate("plain").unwrap();
    // Windows lets nobody read the file of a wallet that is loaded.
    done.wallets.unload_wallet("plain", None).unwrap();
    let waiting = unfinished_directory_of(&file);
    std::fs::create_dir_all(&waiting).unwrap();
    std::fs::copy(done.file_of("plain"), waiting.join(UNFINISHED_FILE_NAME)).unwrap();
    let last_changes = OldPlace::AFileOfItsOwn(file).last_changes();
    for change in last_changes.iter().take(changes_made) {
        change.make().unwrap();
    }
    (bench, last_changes.len())
}

/// The computer stopped between any two of the last changes of name of a wallet that was a file: asked again, its migration ends, and the wallet has its key.
/// It never "does not exist".
#[test]
fn breaking_a_wallet_that_was_a_file_is_found_wherever_its_migration_was_stopped() {
    let (_whole, change_count) = bench_with_a_file_cut_after(0);
    for changes_made in 0..change_count {
        let (bench, _) = bench_with_a_file_cut_after(changes_made);

        let migrated = bench.migrate("plain");

        assert_eq!(migrated.unwrap().name, "plain", "{changes_made}");
        assert_has_its_key(&bench, "plain");
        let waiting = unfinished_directory_of(&bench.wallets.wallet_path("plain"));
        assert!(!waiting.exists(), "{changes_made}");
    }
    let (bench, _) = bench_with_a_file_cut_after(change_count);
    bench.wallets.load_wallet("plain", None, &ACCEPT).unwrap();
    assert_has_its_key(&bench, "plain");
}

fn assert_has_its_key(bench: &Bench, name: &str) {
    let wallet = bench.wallets.wallet(name).unwrap();
    let own = pay_to_public_key_hash(&key_of(1).public_key().key_id().0);
    assert!(wallet.lock().is_mine(&own), "{name}");
}

/// Whoever loads it first finishes the change of name, and is told what the wallet is.
#[test]
fn breaking_a_load_finds_a_wallet_cut_between_two_names() {
    for name in ["plain", "plain/"] {
        let (bench, _) = bench_with_a_file_cut_after(1);
        assert!(!bench.wallets.wallet_path("plain").exists());

        let refused = bench.wallets.load_wallet(name, None, &ACCEPT).unwrap_err();

        assert!(text_of(refused).contains("migratewallet"), "{name}");
        assert!(bench.is_legacy("plain"), "{name}");
    }
}

/// Its name is taken, though nothing had it for a moment: no wallet is made there, nor put back from a copy.
#[test]
fn breaking_no_wallet_takes_the_name_of_one_cut_between_two_names() {
    let elsewhere = Bench::new("copied");
    let not_loaded = MigrateWalletRequest {
        name: "old",
        passphrase: None,
        is_loaded_after: false,
        now: NOW,
    };
    elsewhere
        .wallets
        .migrate_wallet(&not_loaded, &ACCEPT)
        .unwrap();
    let copy = elsewhere.file_of("old");
    let request = CreateWalletRequest {
        name: "plain",
        create: &CreateOptions::default(),
        passphrase: None,
        load_on_startup: None,
    };

    let (making, _) = bench_with_a_file_cut_after(1);
    let created = making.wallets.create_wallet(&request).unwrap_err();
    let (restoring, _) = bench_with_a_file_cut_after(1);
    let restored = restoring
        .wallets
        .restore_wallet("plain", &copy, None, &ACCEPT);

    assert!(text_of(created).contains("Database already exists."));
    assert!(making.is_legacy("plain"));
    let refused = restored.unwrap_err();
    assert!(matches!(refused, WalletContextError::AlreadyExists(_)));
    assert!(restoring.is_legacy("plain"));
}

/// The list has it under its own name, and so has the start of the node, which looks for the wallets that it loads.
#[test]
fn derived_the_list_and_the_start_have_a_wallet_cut_between_two_names_under_its_own() {
    let (listing, _) = bench_with_a_file_cut_after(1);
    let listed = listing.wallets.list_wallet_directory();
    let (starting, _) = bench_with_a_file_cut_after(1);
    starting.wallets.finish_the_migration_of("plain");

    let names: Vec<&str> = listed.iter().map(|wallet| wallet.name.as_str()).collect();
    assert_eq!(names, ["old", "plain"]);
    assert!(starting.is_legacy("plain"));
}

/// A wallet whose directory has the name that a migration would give to its own is somebody's: neither the file nor that wallet is touched.
#[test]
fn neutral_a_wallet_that_has_the_name_of_the_directory_that_waits_is_left_alone() {
    let bench = Bench::new("in-the-way");
    let file = bench.wallets.wallet_path("plain");
    std::fs::write(&file, old_wallet_file()).unwrap();
    let taken = bench.file_of("plain.migrating");
    std::fs::create_dir_all(taken.parent().unwrap()).unwrap();
    std::fs::write(&taken, b"somebody's").unwrap();

    let refused = bench.migrate("plain").unwrap_err();

    let expected = format!(
        "Wallet file creation failed: Failed to create database path '{}'. Database already exists.",
        taken.parent().unwrap().display()
    );
    assert_eq!(refused, WalletContextError::Failed(expected));
    assert!(is_legacy_file(&file));
    std::fs::remove_file(&file).unwrap();
    let not_there = bench.wallets.load_wallet("plain", None, &ACCEPT);
    assert!(matches!(not_there, Err(WalletContextError::NotFound(_))));
    assert_eq!(std::fs::read(&taken).unwrap(), b"somebody's");
}

/// Not loaded when it is not asked for, and out of the list of those of the next start. That this node misses the blocks that it needs then
/// stops nothing.
#[test]
fn derived_a_migration_without_a_load_leaves_the_wallets_closed() {
    let bench = Bench::new("closed");
    let request = MigrateWalletRequest {
        name: "old",
        passphrase: None,
        is_loaded_after: false,
        now: NOW,
    };

    bench.wallets.migrate_wallet(&request, &REFUSE).unwrap();

    assert_eq!(bench.loaded_names(), Vec::<String>::new());
    let at_the_start = bench.wallets.startup_wallet_names(&[]).unwrap();
    assert_eq!(at_the_start, Vec::<String>::new());
    bench.wallets.load_wallet("old", None, &ACCEPT).unwrap();
}

/// Something has the name of the directory that waits, or of a new wallet, and the disk refuses to look at it: it may be a wallet, and nothing takes its place.
#[cfg(unix)]
#[test]
fn breaking_a_migration_takes_the_place_of_nothing_that_it_cannot_see() {
    for (name, in_the_way) in [("plain", "plain.migrating"), ("old", "old_watchonly")] {
        let bench = Bench::new(&format!("unseen-{name}"));
        std::fs::write(bench.wallets.wallet_path("plain"), old_wallet_file()).unwrap();
        let hidden = bench.file_of(in_the_way);
        std::fs::create_dir_all(hidden.parent().unwrap()).unwrap();
        crate::refused_looks_tests::make_what_no_one_can_look_at(&hidden);

        bench.migrate(name).unwrap_err();

        assert!(hidden.is_symlink(), "{name}");
        assert!(is_legacy_file(&bench.wallets.wallet_path("plain")));
        assert!(bench.is_legacy("old"));
    }
}
