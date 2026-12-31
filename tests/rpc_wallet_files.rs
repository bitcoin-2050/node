//! The wallets of a node and their files, on a real daemon: several at once, those it opens again by itself, those it
//! refuses to open, and what a node that prunes can still find.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use daemon::{Daemon, Network, refusal_to_go_on};
use serde_json::json;

const ALONE: [&str; 1] = ["-connect=0"];
const ANY_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

fn wallets_directory(daemon: &Daemon) -> PathBuf {
    daemon.directory.join("regtest").join("wallets")
}

/// Every wallet of the directory, open or not.
fn wallets_there(daemon: &mut Daemon) -> Vec<String> {
    let answer = daemon.expect("listwalletdir", &json!([]));
    let wallets = answer["wallets"].as_array().unwrap();
    let names = wallets.iter().map(|wallet| &wallet["name"]);
    names
        .map(|name| name.as_str().unwrap().to_owned())
        .collect()
}

/// `createwallet`, the wallet open again at each start or not.
fn create(daemon: &mut Daemon, name: &str, is_open_at_each_start: bool) {
    let params = json!([name, false, false, "", false, true, is_open_at_each_start]);
    daemon.expect("createwallet", &params);
}

/// Put in the place of the wallet itself, its copy would leave the node writing to a file that has no name any more: all
/// that comes after would be lost.
#[test]
fn breaking_a_copy_of_a_wallet_never_takes_its_place() {
    let mut daemon = Daemon::start_with("wallet-copied-onto-itself", &ALONE);
    create(&mut daemon, "owner", true);
    let folder = wallets_directory(&daemon).join("owner");
    let the_long_way = folder.join("..").join("owner").join("wallet.dat");
    for place in [folder.join("wallet.dat"), the_long_way, folder.clone()] {
        daemon.assert_refused(
            "backupwallet",
            &json!([place]),
            -4,
            "Error: Wallet backup failed!",
        );
    }
    let address = daemon.expect("getnewaddress", &json!(["after the copy"]));

    daemon.restart(&ALONE);

    let known = daemon.expect("getaddressesbylabel", &json!(["after the copy"]));
    assert!(known[address.as_str().unwrap()].is_object(), "{known}");
    let left: Vec<_> = std::fs::read_dir(&folder).unwrap().collect();
    assert_eq!(left.len(), 1, "{left:?}");
}

/// The wallets asked for at each start open by themselves, the others do not, and one no longer
/// asked for stays closed.
#[test]
fn passing_the_wallets_asked_for_open_again_at_each_start() {
    let mut daemon = Daemon::start_with("wallets-again", &ALONE);
    create(&mut daemon, "always", true);
    create(&mut daemon, "once", false);
    create(&mut daemon, "deeper/inside", true);
    // A directory inside another is listed as the system writes it.
    let deeper = Path::new("deeper").join("inside").display().to_string();
    assert_eq!(wallets_there(&mut daemon), ["always", &deeper, "once"]);

    daemon.restart(&["-connect=0", "-wallet=once"]);
    assert_eq!(
        daemon.expect("listwallets", &json!([])),
        json!(["once", "always", "deeper/inside"])
    );
    daemon.expect("unloadwallet", &json!(["always", false]));
    daemon.restart(&ALONE);

    assert_eq!(
        daemon.expect("listwallets", &json!([])),
        json!(["deeper/inside"])
    );
}

/// A wallet that does not open is told in the log, and the node starts with the others.
#[test]
fn neutral_a_wallet_that_is_gone_does_not_stop_the_node() {
    let mut daemon = Daemon::start_with("wallet-gone", &ALONE);
    create(&mut daemon, "kept", true);
    create(&mut daemon, "lost", true);
    daemon.expect("unloadwallet", &json!(["lost"]));
    std::fs::remove_dir_all(wallets_directory(&daemon).join("lost")).unwrap();

    daemon.restart(&ALONE);

    assert_eq!(daemon.expect("listwallets", &json!([])), json!(["kept"]));
    let log = daemon.log();
    let skipped = format!(
        "No wallet at '{}': the node starts without it.",
        wallets_directory(&daemon).join("lost").display()
    );
    assert!(log.contains(&skipped), "{log}");
}

/// Each wallet that is not made, with the reason.
#[test]
fn breaking_each_wallet_that_is_not_made_says_why() {
    let mut daemon = Daemon::start_with("wallets-not-made", &ALONE);
    create(&mut daemon, "savings", false);
    let directory = wallets_directory(&daemon);
    let exists = format!(
        "Wallet file verification failed. Failed to create database path '{}'. Database already exists.",
        directory.join("savings").display()
    );
    let watching = "Passphrase provided but private keys are disabled. A passphrase is only used to encrypt private keys, so cannot be used for wallets with private keys disabled.";
    let legacy = "descriptors argument must be set to \"true\"; it is no longer possible to create a legacy wallet.";
    let signer = "Private keys must be disabled when using an external signer";

    for (params, code, message) in [
        (json!([""]), -8, "Wallet name cannot be empty"),
        (json!(["savings"]), -4, exists.as_str()),
        (json!(["new", true, false, "word"]), -4, watching),
        (json!(["new", false, false, "", false, false]), -4, legacy),
        (
            json!(["new", false, false, "", false, true, null, true]),
            -4,
            signer,
        ),
    ] {
        daemon.assert_refused("createwallet", &params, code, message);
    }
    assert_eq!(daemon.expect("listwallets", &json!([])), json!(["savings"]));
    assert!(!directory.join("new").exists());
}

/// Each wallet that is not opened or not closed, with the reason.
#[test]
fn breaking_each_wallet_that_is_not_opened_says_why() {
    let mut daemon = Daemon::start_with("wallets-not-opened", &ALONE);
    create(&mut daemon, "savings", false);
    let directory = wallets_directory(&daemon);
    std::fs::create_dir_all(directory.join("empty")).unwrap();
    let start = "Wallet file verification failed. Failed to load database path";
    let missing = format!(
        "{start} '{}'. Path does not exist.",
        directory.join("nowhere").display()
    );
    let unknown = format!(
        "{start} '{}'. Data is not in recognized format.",
        directory.join("empty").display()
    );
    let closed = "Requested wallet does not exist or is not loaded";
    let unnamed = "Either the RPC endpoint wallet or the wallet name parameter must be provided";
    let already = "Wallet \"savings\" is already loaded.";

    for (method, params, code, message) in [
        ("loadwallet", json!(["savings"]), -35, already),
        ("loadwallet", json!(["nowhere"]), -18, &missing),
        ("loadwallet", json!(["empty"]), -18, &unknown),
        ("unloadwallet", json!(["empty"]), -18, closed),
        ("unloadwallet", json!([]), -8, unnamed),
    ] {
        daemon.assert_refused(method, &params, code, message);
    }
    assert_eq!(daemon.expect("listwallets", &json!([])), json!(["savings"]));
}

/// Where the file of a wallet says its format, after its first eight bytes.
const PLACE_OF_THE_FORMAT: std::ops::Range<usize> = 8..12;

/// A node put back to its former version: told that its wallet is no wallet, its owner would believe it destroyed. Nothing touches it.
#[test]
fn breaking_a_wallet_of_a_later_version_is_said_to_be_one() {
    let mut daemon = Daemon::start_with("wallet-too-new", &ALONE);
    create(&mut daemon, "savings", true);
    let wallet = wallets_directory(&daemon).join("savings");
    let file = wallet.join("wallet.dat");
    let data_directory = daemon.directory.clone();
    daemon.leave();
    let mut later = std::fs::read(&file).unwrap();
    later[PLACE_OF_THE_FORMAT].copy_from_slice(&4_u32.to_le_bytes());
    std::fs::write(&file, &later).unwrap();
    let told = format!(
        "Error loading {}: Wallet requires newer version of Bitcoin 2050: its file says that it is in format 4, and this version reads up to 3. Nothing in it was changed",
        wallet.display()
    );

    let at_the_start = refusal_to_go_on(Network::Regtest, &data_directory, &ALONE);

    assert!(at_the_start.contains(&told), "{at_the_start}");
    let settings = data_directory.join("regtest/settings.json");
    std::fs::remove_file(settings).unwrap();
    let mut without_it = Daemon::start_in(&data_directory, &ALONE);
    let refusal = format!("Wallet loading failed. {told}");
    without_it.assert_refused("loadwallet", &json!(["savings"]), -4, &refusal);
    without_it.leave();
    assert_eq!(std::fs::read(&file).unwrap(), later);
}

/// No version will ever have this number: the file is damaged, and takes the answer of what is no wallet.
#[test]
fn neutral_a_format_that_no_version_will_have_is_no_wallet() {
    let mut daemon = Daemon::start_with("wallet-format-damaged", &ALONE);
    create(&mut daemon, "savings", false);
    daemon.expect("unloadwallet", &json!(["savings"]));
    let wallet = wallets_directory(&daemon).join("savings");
    let file = wallet.join("wallet.dat");
    let whole = std::fs::read(&file).unwrap();
    let told = format!(
        "Wallet file verification failed. Failed to load database path '{}'. Data is not in recognized format.",
        wallet.display()
    );

    for format_version in [0_u32, 3 | 1 << 31] {
        let mut damaged = whole.clone();
        damaged[PLACE_OF_THE_FORMAT].copy_from_slice(&format_version.to_le_bytes());
        std::fs::write(&file, &damaged).unwrap();

        daemon.assert_refused("loadwallet", &json!(["savings"]), -18, &told);

        assert_eq!(std::fs::read(&file).unwrap(), damaged, "{format_version}");
    }
}

/// A file cut by a crash loses the change it was writing, says so, and keeps the rest; one that
/// is damaged is refused.
#[test]
fn breaking_a_damaged_wallet_is_refused_and_a_cut_one_is_opened() {
    let mut daemon = Daemon::start_with("wallet-cut", &ALONE);
    create(&mut daemon, "savings", false);
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("unloadwallet", &json!(["savings"]));
    let file = wallets_directory(&daemon).join("savings/wallet.dat");
    let whole = std::fs::read(&file).unwrap();

    std::fs::write(&file, [&whole[..], &whole[whole.len() - 5..]].concat()).unwrap();
    daemon.expect("loadwallet", &json!(["savings"]));
    let info = daemon.expect("getaddressinfo", &json!([address]));
    assert_eq!(info["ismine"], true);
    assert!(
        daemon
            .log()
            .contains("a write that a crash left unfinished")
    );
    daemon.expect("unloadwallet", &json!(["savings"]));

    let mut damaged = whole.clone();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 0xff;
    std::fs::write(&file, &damaged).unwrap();
    let refused = daemon.call("loadwallet", &json!(["savings"])).unwrap_err();
    let text = format!("{refused:?}");
    assert!(text.contains("Wallet file verification failed."), "{text}");
    assert_eq!(daemon.expect("listwallets", &json!([])), json!([]));
    assert_eq!(std::fs::read(&file).unwrap(), damaged, "left as it was");
}

/// The directory of the wallets, given another place: absolute, there, and a directory.
#[test]
fn derived_the_wallets_go_where_they_are_told() {
    let mut daemon = Daemon::start_with("wallets-place", &ALONE);
    let place = daemon.directory.join("elsewhere");
    std::fs::create_dir_all(&place).unwrap();
    let file = daemon.directory.join("a-file");
    std::fs::write(&file, b"").unwrap();
    let option = format!("-walletdir={}", place.display());

    daemon.restart(&["-connect=0", &option]);
    create(&mut daemon, "savings", false);

    assert!(place.join("savings/wallet.dat").is_file());
    assert_eq!(wallets_there(&mut daemon), ["savings"]);
    let nowhere = daemon.directory.join("nowhere").display().to_string();
    let file = file.display().to_string();
    let second_directory = daemon.directory.join("second");
    std::fs::create_dir_all(&second_directory).unwrap();
    for (given, reason) in [
        (nowhere.as_str(), "does not exist"),
        (file.as_str(), "is not a directory"),
        (".", "is a relative path"),
    ] {
        let refused = Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
            .args(["-regtest", "-connect=0", "-listen=0", "-rpcport=1"])
            .arg(format!("-datadir={}", second_directory.display()))
            .arg(format!("-walletdir={given}"))
            .stdout(Stdio::null())
            .output()
            .unwrap();
        let text = String::from_utf8(refused.stderr).unwrap();
        let expected = format!("Error: Specified -walletdir \"{given}\" {reason}");
        assert_eq!(text.trim_end(), expected);
    }
}

/// A node that prunes when asked: the blocks it drops are gone for the commands and for the
/// wallets, the last ones stay.
#[test]
fn inverse_a_pruned_block_is_gone_and_the_last_ones_stay() {
    let arguments = ["-connect=0", "-prune=1", "-fastprune=1"];
    let mut daemon = Daemon::start_with("pruned", &arguments);
    let short = "Blockchain is too short for pruning.";
    daemon.assert_refused("pruneblockchain", &json!([10]), -1, short);
    daemon.expect("createwallet", &json!(["savings"]));
    daemon.expect("generatetoaddress", &json!([600, ANY_ADDRESS]));
    let beyond = "Blockchain is shorter than the attempted prune height.";
    daemon.assert_refused("pruneblockchain", &json!([601]), -8, beyond);
    let negative = "Negative block height.";
    daemon.assert_refused("pruneblockchain", &json!([-1]), -8, negative);

    let pruned = daemon.expect("pruneblockchain", &json!([500]));

    let last_pruned = pruned.as_u64().unwrap();
    assert!((1..=600 - 288).contains(&last_pruned), "{last_pruned}");
    let info = daemon.expect("getblockchaininfo", &json!([]));
    assert_eq!(info["pruned"], true);
    assert_eq!(info["automatic_pruning"], false);
    assert_eq!(info["pruneheight"], last_pruned + 1);
    let gone = daemon.expect("getblockhash", &json!([last_pruned]));
    let first_kept = daemon.expect("getblockhash", &json!([last_pruned + 1]));
    let no_data = "Block not available (pruned data)";
    daemon.assert_refused("getblock", &json!([gone]), -1, no_data);
    daemon.expect("getblock", &json!([first_kept]));
    daemon.expect("getblockheader", &json!([gone]));
    let beyond_data = "Can't rescan beyond pruned data. Use RPC call getblockchaininfo to determine your pruned height.";
    daemon.assert_refused("rescanblockchain", &json!([0]), -1, beyond_data);
    let looked_in = daemon.expect("rescanblockchain", &json!([last_pruned + 1]));
    assert_eq!(looked_in["stop_height"], 600);
    daemon.restart(&arguments);
    daemon.assert_refused("getblock", &json!([gone]), -1, no_data);
    assert_eq!(daemon.expect("getblockcount", &json!([])), 600);
}

/// A wallet that is paid in each of the blocks has yet to read most of them when the prune is asked: it reads them first, and they go.
#[test]
fn passing_blocks_just_mined_for_a_wallet_are_pruned_at_once() {
    let arguments = ["-connect=0", "-prune=1", "-fastprune=1"];
    let mut daemon = Daemon::start_with("pruned-for-a-miner", &arguments);
    daemon.expect("createwallet", &json!(["savings"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([800, address]));

    let pruned = daemon.expect("pruneblockchain", &json!([500]));

    let last_pruned = pruned.as_i64().unwrap();
    assert!((1..=500).contains(&last_pruned), "{last_pruned}");
    let wallet = daemon.expect("getwalletinfo", &json!([]));
    assert_eq!(wallet["txcount"], 800);
}

/// A folder that cannot be read lists nothing, and the log says why: without it, the operator would think the wallets
/// lost.
#[cfg(unix)]
#[test]
fn breaking_a_folder_that_cannot_be_read_is_told() {
    use std::os::unix::fs::PermissionsExt;

    let mut daemon = Daemon::start_with("wallets-unreadable", &ALONE);
    create(&mut daemon, "hidden", false);
    let folder = wallets_directory(&daemon);
    let let_be_read_by = |mode: u32| {
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode)).unwrap();
    };

    let_be_read_by(0o000);
    let listed = wallets_there(&mut daemon);
    let_be_read_by(0o700);

    assert_eq!(listed, Vec::<String>::new());
    let told = format!(
        "Error scanning directory entries under {}",
        folder.display()
    );
    assert!(daemon.log().contains(&told));
    assert_eq!(wallets_there(&mut daemon), ["hidden"]);
}

/// A folder among the others that cannot be read: the wallets beside it are listed, and the log names it.
#[cfg(unix)]
#[test]
fn neutral_a_folder_among_the_wallets_that_cannot_be_read_hides_no_other() {
    use std::os::unix::fs::PermissionsExt;

    let mut daemon = Daemon::start_with("wallets-one-unreadable", &ALONE);
    create(&mut daemon, "beside", false);
    let closed = wallets_directory(&daemon).join("closed");
    std::fs::create_dir(&closed).unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();

    let listed = wallets_there(&mut daemon);

    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(listed, ["beside"]);
    let log = daemon.log();
    let told = log
        .lines()
        .find(|line| line.contains("Error while scanning wallet dir item"));
    assert!(told.is_some_and(|line| line.contains(&closed.display().to_string())));
}

/// A wallet file that is a link to itself leads nowhere: the wallets beside it are listed, and the log names it.
#[cfg(unix)]
#[test]
fn breaking_a_wallet_file_that_is_a_link_to_itself_is_told() {
    let mut daemon = Daemon::start_with("wallets-looping-link", &ALONE);
    create(&mut daemon, "beside", false);
    let looping = wallets_directory(&daemon).join("looping");
    std::fs::create_dir(&looping).unwrap();
    std::os::unix::fs::symlink("wallet.dat", looping.join("wallet.dat")).unwrap();

    assert_eq!(wallets_there(&mut daemon), ["beside"]);
    let log = daemon.log();
    let mut told = log
        .lines()
        .filter(|line| line.contains("Error while scanning wallet dir item"));
    let place = looping.join("wallet.dat").display().to_string();
    assert!(told.any(|line| line.contains(&place)));
}

/// The wallet without a name, in the wallets' folder itself, opens at the start when no other is asked for; and still does
/// once others are.
#[test]
fn passing_the_wallet_without_a_name_opens_when_no_other_is_asked_for() {
    let mut daemon = Daemon::start_with("wallet-unnamed", &ALONE);
    create(&mut daemon, "first", false);
    let folder = wallets_directory(&daemon);
    daemon.restart_after(&ALONE, || {
        std::fs::rename(folder.join("first/wallet.dat"), folder.join("wallet.dat")).unwrap();
    });
    assert_eq!(daemon.expect("listwallets", &json!([])), json!([""]));

    create(&mut daemon, "second", true);
    daemon.restart(&ALONE);

    assert_eq!(
        daemon.expect("listwallets", &json!([])),
        json!(["", "second"])
    );
}

#[test]
fn neutral_the_wallet_without_a_name_stays_closed_when_another_is_asked_for() {
    let mut daemon = Daemon::start_with("wallet-unnamed-closed", &ALONE);
    create(&mut daemon, "first", false);
    create(&mut daemon, "second", false);
    let folder = wallets_directory(&daemon);

    daemon.restart_after(&["-connect=0", "-wallet=second"], || {
        std::fs::rename(folder.join("first/wallet.dat"), folder.join("wallet.dat")).unwrap();
    });

    assert_eq!(daemon.expect("listwallets", &json!([])), json!(["second"]));
}

/// The wallet of a test network, opened or restored on another: for this chain, there is no wallet there.
#[test]
fn breaking_a_wallet_of_another_chain_is_no_wallet_here() {
    const NO_WALLET: i64 = -18;
    let mut elsewhere = Daemon::start_on_with(Network::Testnet4, "wallet-elsewhere", &ALONE);
    create(&mut elsewhere, "stranger", false);
    // On Windows, nobody else reads the file of a wallet that is open.
    elsewhere.expect("unloadwallet", &json!(["stranger"]));
    let file = elsewhere
        .directory
        .join("testnet4/wallets/stranger/wallet.dat");
    let mut daemon = Daemon::start_with("wallet-of-another-chain", &ALONE);
    let copied = daemon.directory.join("stranger");
    std::fs::create_dir(&copied).unwrap();
    std::fs::copy(&file, copied.join("wallet.dat")).unwrap();

    let reason = "Wallet file verification failed. the wallet belongs to another chain";
    daemon.assert_refused("loadwallet", &json!([copied]), NO_WALLET, reason);
    let restored = json!(["restored", file]);
    daemon.assert_refused("restorewallet", &restored, NO_WALLET, reason);
    assert_eq!(wallets_there(&mut daemon), Vec::<String>::new());
}

/// `-nowallet` opens none, not even the one that is to be open at each start: it can be opened by hand, and is open again
/// at the next start.
#[test]
fn inverse_no_wallet_opens_when_the_operator_wants_none() {
    let mut daemon = Daemon::start_with("wallet-none-wanted", &ALONE);
    create(&mut daemon, "savings", true);

    daemon.restart(&["-connect=0", "-nowallet"]);

    assert_eq!(daemon.expect("listwallets", &json!([])), json!([]));
    daemon.expect("loadwallet", &json!(["savings"]));
    daemon.restart(&["-connect=0", "-nowallet", "-wallet=savings"]);
    assert_eq!(daemon.expect("listwallets", &json!([])), json!(["savings"]));
    daemon.restart(&ALONE);
    assert_eq!(daemon.expect("listwallets", &json!([])), json!(["savings"]));
}

/// A fee that may be a mistake is told to whoever opens a wallet, and on the screen when the node opens one by itself: a
/// node without a wallet pays none.
#[test]
fn derived_a_fee_that_may_be_a_mistake_is_told_with_the_wallet() {
    const COSTLY: [&str; 2] = ["-connect=0", "-discardfee=1"];
    let is_told = |text: &str| text.contains("-discardfee is set very high!");
    let screen_of =
        |daemon: &Daemon| std::fs::read_to_string(daemon.directory.join("errors.txt")).unwrap();
    let mut daemon = Daemon::start_with("wallet-costly", &COSTLY);
    assert!(!is_told(&screen_of(&daemon)));

    let params = json!(["payer", false, false, null, false, true, true]);
    let created = daemon.expect("createwallet", &params);
    assert!(
        is_told(created["warnings"][0].as_str().unwrap()),
        "{created}"
    );
    daemon.expect("unloadwallet", &json!(["payer"]));
    let loaded = daemon.expect("loadwallet", &json!(["payer"]));
    assert!(is_told(loaded["warnings"][0].as_str().unwrap()), "{loaded}");

    daemon.restart(&COSTLY);
    assert!(is_told(&screen_of(&daemon)));
}

/// In a folder where nothing can be written, the wallet would open, and lose what is paid with it later.
#[cfg(unix)]
#[test]
fn breaking_a_wallet_that_could_keep_nothing_is_not_opened() {
    use std::os::unix::fs::PermissionsExt;

    let mut daemon = Daemon::start_with("wallet-read-only", &ALONE);
    create(&mut daemon, "savings", false);
    daemon.expect("unloadwallet", &json!(["savings"]));
    let folder = wallets_directory(&daemon).join("savings");
    let set_rights = |mode: u32| {
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    set_rights(0o555);
    let is_above_the_rights = std::fs::write(folder.join("probe"), "").is_ok();
    if is_above_the_rights {
        // The administrator writes everywhere: there is nothing to refuse.
        return;
    }

    let reason = format!(
        "Wallet file verification failed. Failed to open the wallet in directory '{}': directory is not writable",
        folder.display()
    );
    daemon.assert_refused("loadwallet", &json!(["savings"]), -4, &reason);
    set_rights(0o755);

    daemon.expect("loadwallet", &json!(["savings"]));
    let left: Vec<_> = std::fs::read_dir(&folder).unwrap().collect();
    assert_eq!(left.len(), 1, "{left:?}");
}

/// A link among the wallets is a wallet as another, and one that leads back up is not followed for ever.
#[cfg(unix)]
#[test]
fn breaking_a_link_that_leads_back_up_does_not_hide_the_wallets() {
    let mut daemon = Daemon::start_with("wallet-links", &ALONE);
    create(&mut daemon, "savings", false);
    let folder = wallets_directory(&daemon);
    std::os::unix::fs::symlink("..", folder.join("back-up")).unwrap();
    std::os::unix::fs::symlink("savings", folder.join("the-same")).unwrap();

    assert_eq!(wallets_there(&mut daemon), ["savings", "the-same"]);
}

/// The disk takes the encrypted file and its name, then does not confirm the name: told that the encryption failed, the owner would throw away the only
/// passphrase that opens the wallet.
#[cfg(unix)]
#[test]
fn breaking_a_wallet_encrypted_and_not_confirmed_is_said_to_be_encrypted() {
    use std::os::unix::fs::PermissionsExt;

    let mut daemon = Daemon::start_with("wallet-not-confirmed", &ALONE);
    create(&mut daemon, "savings", false);
    let folder = wallets_directory(&daemon).join("savings");
    let set_rights = |mode: u32| {
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    // A folder that can be written in and not opened takes a new name, and cannot be brought to the disk.
    set_rights(0o300);
    let is_above_the_rights = std::fs::read_dir(&folder).is_ok();
    if is_above_the_rights {
        // The administrator reads everywhere: there is nothing to refuse.
        return;
    }

    let refusal = "Error: The wallet is encrypted with this passphrase, but the disk did not confirm it: Permission denied (os error 13). Keep the passphrase, unload the wallet and load it again before using it.";
    daemon.assert_refused("encryptwallet", &json!(["one"]), -16, refusal);
    set_rights(0o700);

    let while_open = daemon.expect("getwalletinfo", &json!([]));
    assert_eq!(while_open["unlocked_until"], 0, "{while_open}");
    daemon.expect("unloadwallet", &json!(["savings"]));
    daemon.expect("loadwallet", &json!(["savings"]));
    daemon.expect("walletpassphrase", &json!(["one", 60]));
    let kept = daemon.expect("listdescriptors", &json!([true]));
    assert_ne!(kept["descriptors"], json!([]));
}

/// Whoever looks for a wallet to open is not sent to a file that is none.
#[test]
fn breaking_a_file_that_is_no_wallet_is_not_listed_as_one() {
    let mut daemon = Daemon::start_with("wallets-listed", &ALONE);
    create(&mut daemon, "owner", false);
    for (name, content) in [
        ("empty", Vec::new()),
        ("something else", b"not a wallet".repeat(100)),
    ] {
        let folder = wallets_directory(&daemon).join(name);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("wallet.dat"), content).unwrap();
    }

    assert_eq!(wallets_there(&mut daemon), ["owner"]);
}

/// One of another program, or of a later version, is there all the same: left out, its owner would believe it lost.
#[test]
fn neutral_a_wallet_that_will_not_open_is_listed_with_the_reason() {
    let mut daemon = Daemon::start_with("wallets-listed-closed", &ALONE);
    create(&mut daemon, "in use", false);
    create(&mut daemon, "later", false);
    daemon.expect("unloadwallet", &json!(["later"]));
    let of_a_later_version = wallets_directory(&daemon).join("later").join("wallet.dat");
    let mut content = std::fs::read(&of_a_later_version).unwrap();
    content[8] = 9;
    std::fs::write(&of_a_later_version, content).unwrap();
    let elsewhere = wallets_directory(&daemon).join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(
        elsewhere.join("wallet.dat"),
        b"SQLite format 3\0".repeat(40),
    )
    .unwrap();

    let listed = daemon.expect("listwalletdir", &json!([]))["wallets"].clone();

    let warns_of = |position: usize, reason: &str| {
        let warning = listed[position]["warnings"][0].as_str();
        warning.is_some_and(|warning| warning.contains(reason))
    };
    assert_eq!(listed.as_array().map(Vec::len), Some(3));
    assert_eq!(listed[0]["name"], "elsewhere");
    assert!(warns_of(0, "a wallet of another node"), "{listed}");
    assert_eq!(listed[1], json!({"name": "in use", "warnings": []}));
    assert_eq!(listed[2]["name"], "later");
    assert!(warns_of(2, "in format 9"), "{listed}");
}

/// A wallet of before the descriptors, written by the library that made them.
const OLD_WALLET: &[u8] = include_bytes!("data/wallets/legacy.wallet");

/// A node whose folder of wallets holds one of the old sort, `savings`; its file.
fn beside_a_wallet_of_the_old_sort(name: &str) -> (Daemon, PathBuf) {
    let daemon = Daemon::start_with(name, &ALONE);
    let folder = wallets_directory(&daemon).join("savings");
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("wallet.dat");
    std::fs::write(&file, OLD_WALLET).unwrap();
    (daemon, file)
}

/// Its owner may have had coins in it for years: he is told what it is and how to bring it here, and never that it is nothing.
#[test]
fn breaking_a_wallet_of_the_old_sort_is_not_opened_and_the_way_to_bring_it_is_told() {
    let (mut daemon, file) = beside_a_wallet_of_the_old_sort("wallets-old-sort-opened");

    for (method, params) in [
        ("loadwallet", json!(["savings"])),
        ("restorewallet", json!(["again", file])),
    ] {
        let refusal = daemon.call(method, &params).unwrap_err().to_string();
        assert!(refusal.contains("Legacy wallet"), "{refusal}");
        assert!(refusal.contains("migratewallet"), "{refusal}");
    }

    assert!(std::fs::read(&file).unwrap() == OLD_WALLET);
}

/// Left out of the list, he would believe it lost.
#[test]
fn neutral_a_wallet_of_the_old_sort_is_listed_with_the_way_to_bring_it() {
    let (mut daemon, _file) = beside_a_wallet_of_the_old_sort("wallets-old-sort-listed");

    let listed = daemon.expect("listwalletdir", &json!([]))["wallets"].clone();

    assert_eq!(listed[0]["name"], "savings", "{listed}");
    let warning = listed[0]["warnings"][0].as_str().unwrap_or_default();
    assert!(warning.contains("migratewallet"), "{listed}");
}
