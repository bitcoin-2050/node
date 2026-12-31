//! A restoration beside other calls on the same wallet: the file of a wallet in use is never taken away.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use bitcoin2050_block_files::NetworkMagic;

use super::{WALLET_FILE_NAME, WalletContext, WalletContextError, make_place};
use crate::chain::ChainName;
use crate::wallet::context::CreateWalletRequest;
use crate::wallet::model::{CreateOptions, Wallet};
use crate::wallet::options::WalletOptions;
use crate::wallet::storage::log_file::LogFileStore;

/// How many times two calls are made at once: before the restoration held its turn to the end, one in
/// a few of them took the file of a wallet in use.
const ROUND_COUNT: usize = 60;

/// Wallets in a directory of their own, and the backup of one of them.
struct Bench {
    directory: PathBuf,
    wallets: WalletContext,
    backup: PathBuf,
}

/// What the caller of a load does with the wallet before the others see it: nothing here.
static ACCEPT: fn(&mut Wallet) -> Result<(), String> = |_wallet| Ok(());

impl Bench {
    fn new(name: &str) -> Bench {
        let directory = crate::test_folders::own_folder()
            .join(format!("b2050-restore-{name}-{}", std::process::id()));
        if directory.exists() {
            std::fs::remove_dir_all(&directory).unwrap();
        }
        std::fs::create_dir_all(&directory).unwrap();
        let options = WalletOptions {
            keypool_size: 1,
            ..WalletOptions::default()
        };
        let wallets = WalletContext::new(ChainName::Regtest, &directory, None, options).unwrap();
        let bench = Bench {
            backup: directory.join("backup.dat"),
            directory,
            wallets,
        };
        bench.create("first").unwrap();
        let first = bench.wallets.wallet("first").unwrap();
        first.lock().backup(&bench.backup).unwrap();
        bench
    }

    fn create(&self, name: &str) -> Result<Vec<String>, WalletContextError> {
        self.wallets.create_wallet(&CreateWalletRequest {
            name,
            create: &CreateOptions::default(),
            passphrase: None,
            load_on_startup: None,
        })
    }

    fn restore(&self, name: &str) -> Result<Vec<String>, WalletContextError> {
        self.wallets
            .restore_wallet(name, &self.backup, None, &ACCEPT)
    }

    fn file_of(&self, name: &str) -> PathBuf {
        self.wallets.wallet_path(name).join(WALLET_FILE_NAME)
    }

    /// Whether the wallet `name` is loaded and its file gone.
    fn has_lost(&self, name: &str) -> bool {
        self.wallets.wallet(name).is_some() && !self.file_of(name).exists()
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.directory).ok();
    }
}

/// `call` again and again, on two threads, for as long as `other` takes.
fn beside(call: impl Fn() + Sync, other: impl FnOnce()) {
    let is_over = AtomicBool::new(false);
    let until_over = || {
        while !is_over.load(Ordering::Acquire) {
            call();
        }
    };
    std::thread::scope(|scope| {
        scope.spawn(until_over);
        scope.spawn(until_over);
        other();
        is_over.store(true, Ordering::Release);
    });
}

/// Someone loads the wallet at the very moment it is restored: whoever comes first, it keeps its file.
#[test]
fn breaking_a_wallet_loaded_while_it_is_restored_keeps_its_file() {
    let bench = Bench::new("at-once");
    let mut lost = 0;
    for round in 0..ROUND_COUNT {
        let name = format!("again-{round}");
        let load = || {
            bench.wallets.load_wallet(&name, None, &ACCEPT).ok();
        };
        beside(load, || {
            bench.restore(&name).ok();
        });
        assert!(bench.wallets.wallet(&name).is_some(), "{name} is loaded");
        lost += usize::from(bench.has_lost(&name));
        bench.wallets.unload_wallet(&name, None).unwrap();
    }

    assert_eq!(lost, 0, "of {ROUND_COUNT} wallets loaded, their file gone");
}

/// The same directory has other names: under one of them the wallet is another to the node, and its file is
/// the same.
#[test]
fn breaking_a_restoration_that_failed_leaves_the_file_of_a_loaded_wallet() {
    let bench = Bench::new("other-name");
    let its_file = bench.file_of("again");
    let other_name = its_file.parent().and_then(Path::to_str).unwrap();
    // The copy is in place; before the others see it, someone loads it under its other name, and is told to
    // wait: the directory is taken, whatever the name.
    let answers = std::sync::Mutex::new(Vec::new());
    let load_first = |_wallet: &mut Wallet| {
        let answer = std::thread::scope(|scope| {
            let load_it = || bench.wallets.load_wallet(other_name, None, &ACCEPT);
            scope.spawn(load_it).join().unwrap()
        });
        answers.lock().unwrap().push(answer);
        Err("refused by the caller".to_owned())
    };
    let load = || {
        bench.wallets.load_wallet(other_name, None, &ACCEPT).ok();
    };
    let mut lost = 0;
    for _round in 0..ROUND_COUNT {
        beside(load, || {
            bench
                .wallets
                .restore_wallet("again", &bench.backup, None, &load_first)
                .unwrap_err();
        });
        if bench.wallets.wallet(other_name).is_some() {
            lost += usize::from(!bench.file_of("again").exists());
            bench.wallets.unload_wallet(other_name, None).unwrap();
        }
        std::fs::remove_file(bench.file_of("again")).ok();
    }

    assert_eq!(lost, 0, "wallets loaded, their file gone");
    let to_wait = WalletContextError::Failed("Wallet already loading.".to_owned());
    let answers = answers.into_inner().unwrap();
    assert_eq!(answers, vec![Err(to_wait); ROUND_COUNT]);
}

/// Of two calls that make the same wallet, one makes it, and the other says that it exists.
#[test]
fn inverse_a_creation_and_a_restoration_at_once_make_one_wallet() {
    let bench = Bench::new("create");
    for round in 0..ROUND_COUNT {
        let name = format!("new-{round}");
        let (created, restored) = std::thread::scope(|scope| {
            let creation = scope.spawn(|| bench.create(&name));
            let restoration = scope.spawn(|| bench.restore(&name));
            (creation.join().unwrap(), restoration.join().unwrap())
        });

        assert!(
            created.is_ok() != restored.is_ok(),
            "{created:?} {restored:?}"
        );
        assert!(!bench.has_lost(&name));
    }
}

/// A wallet that takes long to load does not hold back the others.
#[test]
fn neutral_a_long_load_does_not_hold_the_other_wallets() {
    let bench = Bench::new("long-load");
    let restore_another = |_wallet: &mut Wallet| {
        bench
            .restore("inner")
            .map(|_warnings| ())
            .map_err(|error| format!("{error:?}"))
    };

    let outer = bench
        .wallets
        .restore_wallet("outer", &bench.backup, None, &restore_another);

    assert_eq!(outer, Ok(Vec::new()));
    assert!(bench.wallets.wallet("inner").is_some());
}

/// Nothing is left of a copy that does not load, and its name is free again.
#[test]
fn derived_a_copy_that_does_not_load_leaves_its_name_free() {
    let bench = Bench::new("name-free");
    let refuse = |_wallet: &mut Wallet| Err("no".to_owned());

    bench
        .wallets
        .restore_wallet("again", &bench.backup, None, &refuse)
        .unwrap_err();

    assert!(!bench.wallets.wallet_path("again").exists());
    assert_eq!(bench.restore("again"), Ok(Vec::new()));
}

/// Another program opened the copy before this one could: its wallet is in use, and stays.
#[test]
fn breaking_a_copy_that_another_program_opened_stays() {
    let bench = Bench::new("another-program");
    let file = bench.file_of("again");
    let place = make_place(bench.wallets.wallet_path("again")).unwrap();
    place.fill_from(&bench.backup).unwrap();
    let opened = LogFileStore::open(&file, NetworkMagic::REGTEST).unwrap();

    place.remove("again");
    assert!(file.exists());

    drop(opened);
    place.remove("again");
    assert!(!bench.wallets.wallet_path("again").exists());
}

/// The file of the wallet is there, and the disk refuses to look at it: the copy does not take its place.
#[cfg(unix)]
#[test]
fn breaking_a_wallet_that_cannot_be_seen_is_not_written_over() {
    let bench = Bench::new("unseen");
    let hidden = bench.file_of("second");
    std::fs::create_dir_all(hidden.parent().unwrap()).unwrap();
    crate::refused_looks_tests::make_what_no_one_can_look_at(&hidden);

    let refused = bench.restore("second").unwrap_err();

    assert!(
        matches!(refused, WalletContextError::Failed(_)),
        "{refused:?}"
    );
    assert!(hidden.is_symlink());
}
