//! Tests of what the wallet tool refuses, and of the files of another age it reads, in the five
//! families.

use std::path::Path;

use super::tests::{run_with, with_descriptor_wallet};
use crate::tools::test_support::scratch_directory;

const LEGACY_WALLET: &[u8] = include_bytes!("../../../tests/data/wallets/legacy.wallet");
const LEGACY_DUMP: &str = include_str!("../../../tests/data/wallets/legacy.dump");

/// `wallet.dat` of the wallet `name` on regtest, holding `bytes`.
fn put_wallet(directory: &Path, name: &str, bytes: &[u8]) {
    let wallet = directory.join("regtest").join(name);
    std::fs::create_dir_all(&wallet).unwrap();
    std::fs::write(wallet.join("wallet.dat"), bytes).unwrap();
}

/// The words refused on regtest, each with its message.
fn check_refused(directory: &Path, cases: &[(&[&str], String)]) {
    let datadir = format!("-datadir={}", directory.display());
    for (words, message) in cases {
        let mut all_words = vec![datadir.as_str(), "-regtest"];
        all_words.extend_from_slice(words);
        let outcome = run_with(&all_words, directory);
        assert_eq!(
            (outcome.exit_code, outcome.stderr),
            (1, format!("{message}\n")),
            "{words:?}"
        );
    }
}

#[test]
fn passing_the_dump_of_a_legacy_wallet_is_the_known_one() {
    let directory = scratch_directory("wallet-legacy-dump");
    put_wallet(&directory, "old", LEGACY_WALLET);
    let datadir = format!("-datadir={}", directory.display());
    let dump = directory.join("old.dump");
    let dumpfile = format!("-dumpfile={}", dump.display());

    let outcome = run_with(
        &[
            datadir.as_str(),
            "-regtest",
            "-wallet=old",
            dumpfile.as_str(),
            "dump",
        ],
        &directory,
    );

    assert_eq!((outcome.exit_code, outcome.stderr.as_str()), (0, ""));
    assert_eq!(std::fs::read_to_string(&dump).unwrap(), LEGACY_DUMP);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&dump).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn breaking_each_wallet_name_refused_says_why() {
    let directory = scratch_directory("wallet-names");
    put_wallet(&directory, "w1", b"");
    let regtest = directory.join("regtest");
    let quoted_regtest = regtest.display();
    let relative = "Wallet name given as a relative path cannot begin with ./ or ../, for wallets not in the walletdir, please use an absolute path.";
    let in_a_file = format!(
        "Invalid -wallet path 'w1/wallet.dat'. -wallet path should point to a directory where wallet.dat and database/log.?????????? files can be stored, a location where such a directory could be created, or (for backwards compatibility) the name of an existing data file in -walletdir (\"{quoted_regtest}\")"
    );

    check_refused(
        &directory,
        &[
            (&["-wallet=../w1", "info"], relative.to_owned()),
            (
                &["-wallet=/", "info"],
                "Wallet name cannot be the root path".to_owned(),
            ),
            (&["-wallet=w1/wallet.dat", "info"], in_a_file),
            (
                &["-wallet=", "create"],
                "Wallet name cannot be empty".to_owned(),
            ),
            (
                &["-wallet=", "-dumpfile=x", "createfromdump"],
                "Wallet name cannot be empty".to_owned(),
            ),
        ],
    );
}

/// The same refusals for the names that only Windows reads as paths.
#[cfg(windows)]
#[test]
fn breaking_each_wallet_name_of_windows_refused_says_why() {
    let directory = scratch_directory("wallet-names-windows");
    let not_normal = "Wallet name given as a path must be normalized";
    let relative = "Wallet name given as a relative path cannot begin with ./ or ../, for wallets not in the walletdir, please use an absolute path.";
    let root = "Wallet name cannot be the root path";

    check_refused(
        &directory,
        &[
            (&[r"-wallet=.\w1", "info"], not_normal.to_owned()),
            (&[r"-wallet=..\w1", "info"], relative.to_owned()),
            (&[r"-wallet=C:\", "info"], root.to_owned()),
            (&["-wallet=C:/", "info"], root.to_owned()),
        ],
    );
}

#[test]
fn breaking_each_file_that_is_no_wallet_says_why() {
    let (directory, _) = with_descriptor_wallet("wallet-files-refused");
    put_wallet(&directory, "old", LEGACY_WALLET);
    put_wallet(&directory, "old-cut", &LEGACY_WALLET[..12_288]);
    put_wallet(&directory, "short", b"a few bytes");
    let path = |name: &str| directory.join("regtest").join(name).display().to_string();
    let taken = directory.join("taken.dump");
    std::fs::write(&taken, "kept").unwrap();
    let taken_option = format!("-dumpfile={}", taken.display());
    let nowhere = directory.join("nowhere/w1.dump");
    let nowhere_option = format!("-dumpfile={}", nowhere.display());

    check_refused(
        &directory,
        &[
            (
                &["-wallet=old", "info"],
                format!(
                    "Failed to open database path '{}'. The wallet appears to be a Legacy wallet, which only the dump command reads.",
                    path("old")
                ),
            ),
            (
                &["-wallet=short", "info"],
                format!(
                    "Failed to load database path '{}'. Data is not in recognized format.",
                    path("short")
                ),
            ),
            (
                &["-wallet=old-cut", "-dumpfile=x", "dump"],
                format!(
                    "Failed to open database path '{}': the last page is 12, the file's last page 2",
                    path("old-cut")
                ),
            ),
            (
                &["-wallet=w1", &taken_option, "dump"],
                format!(
                    "File {} already exists. If you are sure this is what you want, move it out of the way first.",
                    taken.display()
                ),
            ),
            (
                &["-wallet=w1", &nowhere_option, "dump"],
                format!("Unable to open {} for writing", nowhere.display()),
            ),
            (
                &["-wallet=new", "createfromdump"],
                "No dump file provided. To use createfromdump, -dumpfile=<filename> must be provided.".to_owned(),
            ),
            (
                &["-wallet=new", &nowhere_option, "createfromdump"],
                format!("Dump file {} does not exist.", nowhere.display()),
            ),
        ],
    );
    assert_eq!(std::fs::read_to_string(&taken).unwrap(), "kept");
    assert!(!directory.join("regtest/new").exists());
}

#[test]
fn breaking_a_network_that_nobody_knows_is_told() {
    let directory = scratch_directory("wallet-networks");
    let datadir = format!("-datadir={}", directory.display());

    let unknown = run_with(&[&datadir, "-chain=moon", "info"], &directory);
    let nowhere = run_with(&["-datadir=/no/such/directory", "info"], &directory);

    assert_eq!(unknown.exit_code, 1);
    assert!(
        unknown.stderr.contains("Unknown chain moon.")
            && unknown.stderr.contains("in WalletAppInit()"),
        "{}",
        unknown.stderr
    );
    assert_eq!(
        (nowhere.exit_code, nowhere.stderr.as_str()),
        (
            1,
            "Error: Specified data directory \"/no/such/directory\" does not exist.\n"
        )
    );
}

/// The wallets are in `wallets/` when the network has one, and beside the chain otherwise.
#[test]
fn neutral_a_wallets_directory_is_used_once_it_is_there() {
    let directory = scratch_directory("wallet-directory");
    std::fs::create_dir_all(directory.join("regtest/wallets")).unwrap();
    let datadir = format!("-datadir={}", directory.display());

    let outcome = run_with(&[&datadir, "-regtest", "-wallet=new", "create"], &directory);

    assert_eq!((outcome.exit_code, outcome.stderr.as_str()), (0, ""));
    assert!(directory.join("regtest/wallets/new/wallet.dat").exists());
    assert!(!directory.join("regtest/new").exists());
}

/// A wallet reached through a link is the wallet, a link to nothing is refused. On Windows, making a link
/// asks for a right that a user does not have.
#[cfg(unix)]
#[test]
fn inverse_a_link_to_a_wallet_is_followed() {
    let (directory, datadir) = with_descriptor_wallet("wallet-links");
    let regtest = directory.join("regtest");
    std::os::unix::fs::symlink(regtest.join("w1"), regtest.join("linked")).unwrap();
    std::os::unix::fs::symlink(regtest.join("gone"), regtest.join("broken")).unwrap();

    let linked = run_with(
        &[&datadir, "-regtest", "-wallet=linked", "info"],
        &directory,
    );
    let broken = run_with(
        &[&datadir, "-regtest", "-wallet=broken", "info"],
        &directory,
    );

    assert_eq!((linked.exit_code, linked.stderr.as_str()), (0, ""));
    assert!(linked.stdout.contains("Name: linked\n"));
    assert_eq!(broken.exit_code, 1);
    assert!(
        broken.stderr.starts_with("Invalid -wallet path 'broken'."),
        "{}",
        broken.stderr
    );
}

#[test]
fn derived_the_version_names_the_tool_and_its_licence() {
    let directory = scratch_directory("wallet-version");

    let outcome = run_with(&["-version"], &directory);

    assert_eq!(outcome.exit_code, 0);
    assert!(outcome.stdout.contains(env!("CARGO_PKG_VERSION")));
    assert!(outcome.stdout.contains("GNU Affero General Public License"));
}
