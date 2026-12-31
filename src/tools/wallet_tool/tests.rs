//! Tests of `bitcoin2050-wallet` end to end in scratch data directories, in the five families.

use std::path::Path;

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_primitives::TransactionEncoding;

use super::{WalletToolEnvironment, run};
use crate::chain::ChainName;
use crate::tools::test_support::scratch_directory;
use crate::wallet::descriptor::display::hex_of;
use crate::wallet::model::load::does_record_read;
use crate::wallet::storage::log_file::LogFileStore;
use crate::wallet::storage::records::{
    StoredTransaction, record_key, transaction_key, transaction_variant_key,
};
use crate::wallet::storage::{RecordBatch, WalletStore};

const DESCRIPTOR_WALLET: &[u8] = include_bytes!("../../../tests/data/wallets/descriptor.sqlite");
const KNOWN_DUMP: &str = include_str!("../../../tests/data/wallets/descriptor.dump");

pub(super) struct Outcome {
    pub(super) exit_code: i32,
    pub(super) stdout: String,
    pub(super) stderr: String,
}

fn fixed_clock() -> i64 {
    1_766_000_000
}

pub(super) fn run_with(words: &[&str], home: &Path) -> Outcome {
    let words: Vec<Vec<u8>> = words.iter().map(|word| word.as_bytes().to_vec()).collect();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut environment = WalletToolEnvironment {
        home_directory: Some(home.to_path_buf()),
        stdout: &mut stdout,
        stderr: &mut stderr,
        clock: fixed_clock,
    };
    let exit_code = run(&words, &mut environment);
    Outcome {
        exit_code,
        stdout: String::from_utf8(stdout).unwrap(),
        stderr: String::from_utf8(stderr).unwrap(),
    }
}

/// A data directory holding a wallet of another format on regtest.
pub(super) fn with_descriptor_wallet(name: &str) -> (std::path::PathBuf, String) {
    let directory = scratch_directory(name);
    std::fs::create_dir_all(directory.join("regtest/w1")).unwrap();
    std::fs::write(directory.join("regtest/w1/wallet.dat"), DESCRIPTOR_WALLET).unwrap();
    let datadir = format!("-datadir={}", directory.display());
    (directory, datadir)
}

fn info_text(name: &str, format_name: &str) -> String {
    format!(
        "Wallet info\n===========\nName: {name}\nFormat: {format_name}\nDescriptors: yes\nEncrypted: no\nHD (hd seed available): yes\nKeypool Size: 8000\nTransactions: 0\nAddress Book: 0\n"
    )
}

#[test]
fn passing_create_makes_a_wallet_of_eight_descriptors_and_shows_it() {
    let directory = scratch_directory("wallet-create");
    let datadir = format!("-datadir={}", directory.display());
    let outcome = run_with(
        &[datadir.as_str(), "-regtest", "-wallet=new", "create"],
        &directory,
    );
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(
        outcome.stdout,
        format!(
            "Topping up keypool...\n{}",
            info_text("new", "bitcoin-2050-journal")
        )
    );
    assert!(directory.join("regtest/new/wallet.dat").is_file());
}

#[test]
fn passing_info_reads_a_descriptor_wallet() {
    let (directory, datadir) = with_descriptor_wallet("wallet-info");
    let outcome = run_with(
        &[datadir.as_str(), "-regtest", "-wallet=w1", "info"],
        &directory,
    );
    assert_eq!((outcome.exit_code, outcome.stderr.as_str()), (0, ""));
    assert_eq!(outcome.stdout, info_text("w1", "sqlite"));
}

#[test]
fn breaking_commands_and_options_refused_get_the_messages() {
    let (directory, datadir) = with_descriptor_wallet("wallet-refusals");
    let cases: [(&[&str], &str); 6] = [
        (
            &["-regtest"],
            "No method provided. Run `bitcoin2050-wallet -help` for valid methods.\n",
        ),
        (
            &["-regtest", "info", "extra", "more"],
            "Error: Additional arguments provided (extra, more). Methods do not take arguments. Please refer to `-help`.\n",
        ),
        (
            &["-regtest", "-wallet=w1", "-dumpfile=x", "info"],
            "Error: Invalid arguments provided:\n- The -dumpfile option cannot be used with the 'info' command.\n",
        ),
        (
            &["-regtest", "create"],
            "Wallet name must be provided when creating a new wallet.\n",
        ),
        (
            &["-regtest", "-wallet=./w1", "info"],
            "Wallet name given as a path must be normalized\n",
        ),
        (
            &["-regtest", "-wallet=w1", "dump"],
            "No dump file provided. To use dump, -dumpfile=<filename> must be provided.\n",
        ),
    ];
    for (words, message) in cases {
        let mut all_words = vec![datadir.as_str()];
        all_words.extend_from_slice(words);
        let outcome = run_with(&all_words, &directory);
        assert_eq!(
            (outcome.exit_code, outcome.stderr.as_str()),
            (1, message),
            "{words:?}"
        );
    }
    let invalid = run_with(&["-regtest", "nosuchcommand"], &directory);
    assert_eq!(
        invalid.stderr,
        "Error parsing command line arguments: Invalid command 'nosuchcommand'\n"
    );
    let format_option = run_with(&["-regtest", "-format=sqlite", "info"], &directory);
    assert_eq!(
        format_option.stderr,
        "Error parsing command line arguments: Invalid parameter -format=sqlite\n"
    );
}

#[test]
fn breaking_a_missing_wallet_fails_and_a_taken_name_is_written_but_exits_zero() {
    let (directory, datadir) = with_descriptor_wallet("wallet-missing");
    let missing = run_with(
        &[datadir.as_str(), "-regtest", "-wallet=absent", "info"],
        &directory,
    );
    let missing_path = directory.join("regtest").join("absent");
    assert_eq!(missing.exit_code, 1);
    assert_eq!(
        missing.stderr,
        format!(
            "Failed to load database path '{}'. Path does not exist.\n",
            missing_path.display()
        )
    );
    let taken = run_with(
        &[datadir.as_str(), "-regtest", "-wallet=w1", "create"],
        &directory,
    );
    let taken_path = directory.join("regtest").join("w1");
    assert_eq!(taken.exit_code, 0);
    assert_eq!(
        taken.stderr,
        format!(
            "Failed to create database path '{}'. Database already exists.\n",
            taken_path.display()
        )
    );
    let default_wallet = run_with(&[datadir.as_str(), "-regtest", "info"], &directory);
    assert_eq!(
        default_wallet.stderr,
        format!(
            "Failed to load database path '{}'. Data is not in recognized format.\nTo name a wallet: -wallet=<name>\n",
            directory.join("regtest").display()
        )
    );
    let other_network = run_with(
        &[datadir.as_str(), "-signet", "-wallet=w1", "info"],
        &directory,
    );
    assert_eq!(other_network.exit_code, 1);
}

/// The tool of a former version saves nothing from a wallet that it cannot read, and says that the wallet is one.
#[test]
fn breaking_a_wallet_of_a_later_version_is_said_to_be_one() {
    let (datadir, path) = wallet_of_three_batches("wallet-too-new");
    let home = Path::new(datadir.trim_start_matches("-datadir="));
    let mut later = std::fs::read(&path).unwrap();
    later[8..12].copy_from_slice(&4_u32.to_le_bytes());
    std::fs::write(&path, &later).unwrap();
    let told = format!(
        "Error loading {}: Wallet requires newer version of Bitcoin 2050: its file says that it is in format 4, and this version reads up to 3. Nothing in it was changed\n",
        home.join("regtest").join("w").display()
    );

    let info = run_with(&[&datadir, "-regtest", "-wallet=w", "info"], home);
    let saved_path = home.join("saved.dump");
    let saved = dump_into(home, &datadir, "w", &saved_path);

    for outcome in [info, saved] {
        assert_eq!((outcome.exit_code, outcome.stderr), (1, told.clone()));
    }
    assert!(!saved_path.exists());
    assert_eq!(std::fs::read(&path).unwrap(), later);
}

#[test]
fn breaking_a_bad_dump_is_refused_before_any_file_is_written() {
    let directory = scratch_directory("wallet-bad-dump");
    std::fs::write(directory.join("bad.dump"), "NOT_A_DUMP,1\n").unwrap();
    let datadir = format!("-datadir={}", directory.display());
    let dumpfile = format!("-dumpfile={}", directory.join("bad.dump").display());
    let outcome = run_with(
        &[
            datadir.as_str(),
            "-regtest",
            "-wallet=w",
            dumpfile.as_str(),
            "createfromdump",
        ],
        &directory,
    );
    assert_eq!(outcome.exit_code, 1);
    assert_eq!(
        outcome.stderr,
        "Error: Dumpfile identifier record is incorrect. Got \"NOT_A_DUMP\", expected \"BITCOIN_CORE_WALLET_DUMP\".\n"
    );
    assert!(!directory.join("regtest/w").exists());
}

#[test]
fn neutral_reading_a_wallet_twice_changes_nothing() {
    let (directory, datadir) = with_descriptor_wallet("wallet-twice");
    let first = run_with(
        &[datadir.as_str(), "-regtest", "-wallet=w1", "info"],
        &directory,
    );
    let second = run_with(
        &[datadir.as_str(), "-regtest", "-wallet=w1", "info"],
        &directory,
    );
    assert_eq!(first.stdout, second.stdout);
    assert_eq!(
        std::fs::read(directory.join("regtest/w1/wallet.dat")).unwrap(),
        DESCRIPTOR_WALLET
    );
}

/// Runs `dump` of `wallet` into `file` under `directory`.
fn dump_into(directory: &Path, datadir: &str, wallet: &str, file: &Path) -> Outcome {
    let wallet_option = format!("-wallet={wallet}");
    let dump_option = format!("-dumpfile={}", file.display());
    run_with(
        &[
            datadir,
            "-regtest",
            wallet_option.as_str(),
            dump_option.as_str(),
            "dump",
        ],
        directory,
    )
}

#[test]
fn inverse_a_descriptor_wallet_dumps_to_its_known_dump_and_a_second_dump_is_refused() {
    let (directory, datadir) = with_descriptor_wallet("wallet-dump");
    let dump_path = directory.join("first.dump");
    let dumped = dump_into(&directory, &datadir, "w1", &dump_path);
    assert_eq!(dumped.exit_code, 0);
    assert_eq!(
        dumped.stdout,
        "The dumpfile may contain private keys. To ensure the safety of your Bitcoin, do not share the dumpfile.\n"
    );
    assert_eq!(std::fs::read_to_string(&dump_path).unwrap(), KNOWN_DUMP);
    let again = dump_into(&directory, &datadir, "w1", &dump_path);
    assert_eq!(again.exit_code, 1);
    assert!(again.stderr.ends_with(
        "already exists. If you are sure this is what you want, move it out of the way first.\n"
    ));
}

/// The start of a journal that undoes a change, then what it would undo.
const JOURNAL_OF_A_CUT_CHANGE: &[u8] =
    b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7\0\0\0\x01the pages as they were";

/// The program that wrote the wallet was killed in the middle of a change: what is in the file is neither the wallet before nor the wallet after.
#[test]
fn breaking_a_wallet_file_whose_last_change_was_cut_off_is_not_dumped() {
    let (directory, datadir) = with_descriptor_wallet("wallet-cut-change");
    // Name by name: the refusal writes its path as the system does.
    let wallet_directory = directory.join("regtest").join("w1");
    let journal = wallet_directory.join("wallet.dat-journal");
    std::fs::write(&journal, JOURNAL_OF_A_CUT_CHANGE).unwrap();
    let dump_path = directory.join("cut.dump");

    let refused = dump_into(&directory, &datadir, "w1", &dump_path);

    assert_eq!(refused.exit_code, 1);
    let reason = format!(
        "Its last change was cut off, and what undoes it is in {}: open the wallet once with the program that wrote it.",
        journal.display()
    );
    assert!(refused.stderr.contains(&reason), "{}", refused.stderr);
    assert!(!dump_path.exists());
    assert_eq!(std::fs::read(&journal).unwrap(), JOURNAL_OF_A_CUT_CHANGE);
}

/// The program that wrote the wallet leaves its journal there, emptied or its start erased, once the change is whole.
#[test]
fn neutral_the_journal_of_a_whole_change_stops_no_dump() {
    let (directory, datadir) = with_descriptor_wallet("wallet-whole-change");
    let journal = directory.join("regtest/w1/wallet.dat-journal");
    let mut erased = JOURNAL_OF_A_CUT_CHANGE.to_vec();
    erased[..12].fill(0);

    for (number, left) in [Vec::new(), erased].into_iter().enumerate() {
        std::fs::write(&journal, left).unwrap();
        let dump_path = directory.join(format!("whole-{number}.dump"));

        let dumped = dump_into(&directory, &datadir, "w1", &dump_path);

        assert_eq!(dumped.exit_code, 0, "{}", dumped.stderr);
        assert_eq!(std::fs::read_to_string(&dump_path).unwrap(), KNOWN_DUMP);
    }
}

/// Names, for the other program of the test below, the file it holds.
#[cfg(unix)]
const FILE_TO_HOLD: &str = "WALLET_FILE_TO_HOLD";

/// Holds `path` for itself as the program of a wallet does, says so in a file beside it, and lets go when its input ends.
#[cfg(unix)]
fn hold_until_told(path: &Path) {
    let mut options = std::fs::OpenOptions::new();
    let file = options.read(true).write(true).open(path).unwrap();
    let for_itself = rustix::fs::FlockOperation::NonBlockingLockExclusive;
    rustix::fs::fcntl_lock(&file, for_itself).unwrap();
    std::fs::write(path.with_extension("held"), "").unwrap();
    std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).unwrap();
}

/// Another program has the wallet open, and writes to it when it wants: it is read once that one let go.
#[cfg(unix)]
#[test]
fn breaking_a_wallet_file_that_another_program_holds_is_not_read() {
    if let Some(path) = std::env::var_os(FILE_TO_HOLD) {
        hold_until_told(Path::new(&path));
        return;
    }
    let (directory, datadir) = with_descriptor_wallet("wallet-held");
    let wallet_file = directory.join("regtest/w1/wallet.dat");
    let this_test =
        "tools::wallet_tool::tests::breaking_a_wallet_file_that_another_program_holds_is_not_read";
    let mut holder = std::process::Command::new(std::env::current_exe().unwrap())
        .args([this_test, "--exact"])
        .env(FILE_TO_HOLD, &wallet_file)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    while !wallet_file.with_extension("held").exists() {
        assert_eq!(holder.try_wait().unwrap(), None, "it holds nothing");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let dump_path = directory.join("held.dump");

    let refused = dump_into(&directory, &datadir, "w1", &dump_path);
    drop(holder.stdin.take());
    assert!(holder.wait().unwrap().success());
    let once_free = dump_into(&directory, &datadir, "w1", &dump_path);

    assert_eq!(refused.exit_code, 1);
    let reason = "Another program holds this wallet open";
    assert!(refused.stderr.contains(reason), "{}", refused.stderr);
    assert_eq!(once_free.exit_code, 0, "{}", once_free.stderr);
}

/// A copy of a wallet that was interrupted: no command opens it, and `dump` saves what is left, and says that something is missing.
#[test]
fn breaking_a_wallet_file_that_lost_its_end_is_saved_by_the_dump_alone() {
    let directory = scratch_directory("wallet-lost-end");
    std::fs::write(directory.join("w1.dump"), KNOWN_DUMP).unwrap();
    let datadir = format!("-datadir={}", directory.display());
    let dump_option = format!("-dumpfile={}", directory.join("w1.dump").display());
    let of_the_wallet = [datadir.as_str(), "-regtest", "-wallet=w"];
    let created = run_with(
        &[
            &of_the_wallet[..],
            &[dump_option.as_str(), "createfromdump"],
        ]
        .concat(),
        &directory,
    );
    assert_eq!(created.exit_code, 0, "{}", created.stderr);
    let path = directory.join("regtest/w/wallet.dat");
    let mut store = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
    let mut last = RecordBatch::new();
    last.put(b"last".to_vec(), b"1".to_vec());
    let bytes_before = std::fs::metadata(&path).unwrap().len();
    store.apply(&last).unwrap();
    drop(store);
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_len(bytes_before).unwrap();
    drop(file);

    let info = run_with(&[&of_the_wallet[..], &["info"]].concat(), &directory);
    let saved_path = directory.join("saved.dump");
    let saved = dump_into(&directory, &datadir, "w", &saved_path);

    assert_eq!(info.exit_code, 1);
    assert!(
        info.stderr.contains("the wallet file lost its end"),
        "{}",
        info.stderr
    );
    assert_eq!(saved.exit_code, 2);
    assert!(
        saved
            .stderr
            .starts_with("Warning: this wallet file lost its last"),
        "{}",
        saved.stderr
    );
    let whole = std::fs::read_to_string(directory.join("w1.dump")).unwrap();
    let saved_text = std::fs::read_to_string(&saved_path).unwrap();
    assert_eq!(saved_text.lines().count(), whole.lines().count());
}

/// A wallet of three batches, all that [`KNOWN_DUMP`] holds in the second one; gives its data directory and its file.
fn wallet_of_three_batches(name: &str) -> (String, std::path::PathBuf) {
    let directory = scratch_directory(name);
    let datadir = format!("-datadir={}", directory.display());
    let path = directory.join("regtest/w/wallet.dat");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut store = LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();
    let mut known = RecordBatch::new();
    for (key, value) in crate::wallet::storage::dump::read_dump(KNOWN_DUMP).unwrap() {
        known.put(key, value);
    }
    store.apply(&noted("before")).unwrap();
    store.apply(&known).unwrap();
    store.apply(&noted("after")).unwrap();
    (datadir, path)
}

/// A batch of one record, of a kind that the wallet keeps without knowing it.
fn noted(name: &str) -> RecordBatch {
    let mut batch = RecordBatch::new();
    batch.put(record_key("note", name.as_bytes()), b"1".to_vec());
    batch
}

/// The lines of the dump of the wallet in `datadir`, and what the tool said.
fn saved_from(datadir: &str, dump_name: &str) -> (Vec<String>, Outcome) {
    let directory = Path::new(datadir.trim_start_matches("-datadir="));
    let saved_path = directory.join(dump_name);
    let saved = dump_into(directory, datadir, "w", &saved_path);
    let text = std::fs::read_to_string(&saved_path).unwrap_or_default();
    // The last line is the checksum of all the others.
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    lines.pop();
    (lines, saved)
}

/// One byte of a private key has changed: nothing opens the wallet, and says how to save it; its dump has every record but that one, and makes a
/// wallet that opens.
#[test]
fn breaking_a_damaged_wallet_file_is_saved_by_its_dump_but_for_the_damaged_record() {
    let (datadir, path) = wallet_of_three_batches("wallet-damaged-key");
    let home = Path::new(datadir.trim_start_matches("-datadir="));
    let (whole_lines, _) = saved_from(&datadir, "whole.dump");
    let whole = std::fs::read(&path).unwrap();
    let key_prefix = b"walletdescriptorkey";
    let key_record = whole
        .windows(key_prefix.len())
        .position(|bytes| bytes == key_prefix)
        .unwrap();
    let mut damaged = whole.clone();
    damaged[key_record + 150] ^= 0x04;
    std::fs::write(&path, &damaged).unwrap();

    let info = run_with(&[&datadir, "-regtest", "-wallet=w", "info"], home);
    let (saved_lines, saved) = saved_from(&datadir, "saved.dump");

    assert_eq!(info.exit_code, 1);
    assert!(
        info.stderr
            .contains("Restore the wallet from a backup; without one, `bitcoin2050-wallet dump` saves what still reads"),
        "{}",
        info.stderr
    );
    assert_eq!(saved.exit_code, 2, "{}", saved.stderr);
    assert!(
        saved.stderr.starts_with(
            "Warning: this wallet file is damaged in 1 place(s), the first one at byte"
        ) && saved.stderr.contains("1 record(s) that no longer read"),
        "{}",
        saved.stderr
    );
    let lost: Vec<&String> = whole_lines
        .iter()
        .filter(|line| !saved_lines.contains(line))
        .collect();
    assert_eq!(lost.len(), 1, "{lost:?}");
    assert_eq!(std::fs::read(&path).unwrap(), damaged);
    let dump_option = format!("-dumpfile={}", home.join("saved.dump").display());
    let made = run_with(
        &[
            &datadir,
            "-regtest",
            "-wallet=again",
            &dump_option,
            "createfromdump",
        ],
        home,
    );
    let opened = run_with(&[&datadir, "-regtest", "-wallet=again", "info"], home);
    assert_eq!(
        (made.exit_code, opened.exit_code),
        (0, 0),
        "{}",
        opened.stderr
    );
}

/// The damage is in what a descriptor says of itself: its name, its text, the end of its range. The record would keep the whole wallet from loading, or load
/// it for ever: it is left out, and the wallet made from the dump opens.
#[test]
fn breaking_a_damaged_descriptor_is_left_out_of_the_dump() {
    let (datadir, path) = wallet_of_three_batches("wallet-damaged-descriptor");
    let home = Path::new(datadir.trim_start_matches("-datadir="));
    let whole = std::fs::read(&path).unwrap();
    let record = record_key("walletdescriptor", &[]);
    let name_start = whole
        .windows(record.len())
        .position(|bytes| bytes == record)
        .unwrap()
        + record.len();
    let text_start = name_start + 32 + 4;
    let text_length = whole[text_start..]
        .iter()
        .position(|byte| *byte == b'#')
        .unwrap()
        + "#checksum".len();
    // The time, the next position and the start of the range come before its end.
    let last_byte_of_the_range = text_start + text_length + 8 + 4 + 4 + 3;

    for (part, position) in [
        ("name", name_start + 5),
        ("text", text_start + 40),
        ("range", last_byte_of_the_range),
    ] {
        let mut damaged = whole.clone();
        damaged[position] ^= 0x04;
        std::fs::write(&path, &damaged).unwrap();

        let (_, saved) = saved_from(&datadir, &format!("{part}.dump"));

        assert!(
            saved.stderr.contains("1 record(s) that no longer read"),
            "{part}: {}",
            saved.stderr
        );
        let dump_option = format!("-dumpfile={}", home.join(format!("{part}.dump")).display());
        let wallet = format!("-wallet={part}");
        let of_the_new_one = [&datadir, "-regtest", &wallet];
        run_with(
            &[&of_the_new_one[..], &[&dump_option, "createfromdump"]].concat(),
            home,
        );
        let opened = run_with(&[&of_the_new_one[..], &["info"]].concat(), home);
        assert_eq!(opened.exit_code, 0, "{part}: {}", opened.stderr);
    }
}

/// The public keys computed from the private ones are kept to go faster, and a dump saved from a damaged wallet may miss them. The private keys are there:
/// the wallet opens, with all its addresses.
#[test]
fn breaking_a_wallet_that_lost_a_computed_key_computes_it_again() {
    let (datadir, path) = wallet_of_three_batches("wallet-computed-key-lost");
    let home = Path::new(datadir.trim_start_matches("-datadir="));
    let of_the_wallet = [&datadir, "-regtest", "-wallet=w", "info"];
    let whole = run_with(&of_the_wallet, home);
    let kept_keys = crate::wallet::storage::dump::read_dump(KNOWN_DUMP)
        .unwrap()
        .into_keys()
        .filter(|key| key.starts_with(&record_key("walletdescriptorcache", &[])));
    let mut loss = RecordBatch::new();
    for key in kept_keys {
        loss.erase(key);
    }
    assert!(!loss.is_empty());
    let mut store = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
    store.apply(&loss).unwrap();
    drop(store);

    let opened = run_with(&of_the_wallet, home);

    assert_eq!(opened.exit_code, 0, "{}", opened.stderr);
    assert_eq!(opened.stdout, whole.stdout);
}

/// A record of the damaged part that reads may be another than the one written, and nothing tells it: the dump says how many there are. Those that a later
/// batch wrote again are not among them.
#[test]
fn derived_the_dump_says_how_many_of_its_records_nothing_proves() {
    let (datadir, path) = wallet_of_three_batches("wallet-unproven");
    let known = crate::wallet::storage::dump::read_dump(KNOWN_DUMP).unwrap();
    let record_count = known.len();
    let (first_key, first_value) = known.into_iter().next().unwrap();
    let mut store = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
    let mut again = RecordBatch::new();
    again.put(first_key, first_value);
    store.apply(&again).unwrap();
    drop(store);
    let mut damaged = std::fs::read(&path).unwrap();
    let seal_of_the_known_batch = damaged
        .windows(b"after".len())
        .rposition(|bytes| bytes == b"after")
        .unwrap()
        - 24;
    damaged[seal_of_the_known_batch] ^= 0x01;
    std::fs::write(&path, &damaged).unwrap();

    let (_, saved) = saved_from(&datadir, "saved.dump");

    let told = format!(
        "{} record(s) of the dump come from the damaged part",
        record_count - 1
    );
    assert!(saved.stderr.contains(&told), "{told}: {}", saved.stderr);
}

/// Wherever the damage is in a batch, its length and its seal included, the batches before and after it are saved.
#[test]
fn neutral_a_damaged_batch_hides_no_other_one() {
    const BYTES_BETWEEN_TWO_DAMAGES: usize = 211;
    let (datadir, path) = wallet_of_three_batches("wallet-damaged-anywhere");
    let whole = std::fs::read(&path).unwrap();
    let notes = |lines: &[String]| {
        let kind = hex_of(b"note");
        lines.iter().filter(|line| line.contains(&kind)).count()
    };
    let (whole_lines, _) = saved_from(&datadir, "whole.dump");
    assert_eq!(notes(&whole_lines), 2);
    let second_batch = whole
        .windows(b"before".len())
        .position(|bytes| bytes == b"before")
        .unwrap()
        + 40;
    let third_batch = whole
        .windows(b"after".len())
        .rposition(|bytes| bytes == b"after")
        .unwrap()
        - 16;

    for position in (second_batch..third_batch).step_by(BYTES_BETWEEN_TWO_DAMAGES) {
        let mut damaged = whole.clone();
        damaged[position] ^= 0x10;
        std::fs::write(&path, &damaged).unwrap();

        let (saved_lines, saved) = saved_from(&datadir, &format!("saved-{position}.dump"));

        assert_eq!(saved.exit_code, 2, "byte {position}: {}", saved.stderr);
        assert_eq!(notes(&saved_lines), 2, "byte {position}");
    }
}

#[test]
fn inverse_a_dump_made_a_wallet_dumps_back_to_the_same_records() {
    let directory = scratch_directory("wallet-round-trip");
    std::fs::write(directory.join("w1.dump"), KNOWN_DUMP).unwrap();
    let datadir = format!("-datadir={}", directory.display());
    let dump_option = format!("-dumpfile={}", directory.join("w1.dump").display());
    let created = run_with(
        &[
            datadir.as_str(),
            "-regtest",
            "-wallet=copy",
            dump_option.as_str(),
            "createfromdump",
        ],
        &directory,
    );
    assert_eq!(
        (
            created.exit_code,
            created.stdout.as_str(),
            created.stderr.as_str()
        ),
        (0, "", "")
    );
    let shown = run_with(
        &[datadir.as_str(), "-regtest", "-wallet=copy", "info"],
        &directory,
    );
    assert_eq!(shown.stdout, info_text("copy", "bitcoin-2050-journal"));
    let second_dump = directory.join("second.dump");
    dump_into(&directory, &datadir, "copy", &second_dump);
    let first_records = crate::wallet::storage::dump::read_dump(KNOWN_DUMP).unwrap();
    let second_text = std::fs::read_to_string(&second_dump).unwrap();
    let second_records = crate::wallet::storage::dump::read_dump(&second_text).unwrap();
    assert_eq!(first_records, second_records);
}

#[test]
fn derived_no_argument_prints_the_usage_and_the_commands_with_their_options() {
    let home = scratch_directory("wallet-usage");
    let outcome = run_with(&[], &home);
    assert_eq!(outcome.exit_code, 1);
    assert_eq!(outcome.stderr, "Error: too few parameters\n");
    assert!(outcome.stdout.starts_with(&format!(
        "Bitcoin 2050 bitcoin2050-wallet utility version v{}\n\nbitcoin2050-wallet works on the wallets of Bitcoin 2050 without a node.",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(outcome.stdout.contains("\nCommands:\n\n  create\n       Make an empty wallet\n\n  createfromdump\n       Make a wallet from what dump wrote\n\n       -dumpfile=<file name>\n"));
}

/// A coinbase that pays a wallet, as its `tx` record holds it, and where one of its amounts is in it.
const KNOWN_TRANSACTION: &str = "020000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff025100feffffff0200f2052a01000000160014a8034c399b87ebf4b5fcbc5fb942c76c2c44c6e20000000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf90120000000000000000000000000000000000000000000000000000000000000000000000000e4b342b6433f04032776212ca89bbdea133b1afa446ac2c1afd2d7317527761e000000000000030b66726f6d6163636f756e7400016e01300974696d65736d6172740a313739373633323434370000000000c0b1256b0000";
const BYTE_OF_AN_AMOUNT: usize = 60;

/// A transaction is known by the hash of what it says. Changed by the disk, it reads as another that nobody made, and the wallet would count coins that are
/// nowhere: it is left out of what is saved, and the chain gives back the one that was written.
#[test]
fn breaking_a_transaction_that_the_disk_changed_does_not_read() {
    let digits = KNOWN_TRANSACTION.as_bytes().chunks(2);
    let byte_of = |pair: &[u8]| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    let whole: Vec<u8> = digits.map(byte_of).collect();
    let stored = StoredTransaction::decode(&whole).unwrap();
    let (txid, wtxid) = (stored.transaction.txid(), stored.transaction.wtxid());
    let form = stored.transaction.encode(TransactionEncoding::WithWitness);
    let mut changed = whole.clone();
    changed[BYTE_OF_AN_AMOUNT] ^= 0x01;
    let mut changed_form = form.clone();
    changed_form[BYTE_OF_AN_AMOUNT] ^= 0x01;
    let reads = |key: &[u8], value: &[u8]| does_record_read(key, value, ChainName::Regtest);

    let key = transaction_key(&txid);
    let key_of_the_form = transaction_variant_key(&txid, &wtxid);

    assert!(StoredTransaction::decode(&changed).is_ok());
    assert!(reads(&key, &whole) && reads(&key_of_the_form, &form));
    assert!(!reads(&key, &changed));
    assert!(!reads(&key_of_the_form, &changed_form));
}
