//! Works on wallet files while the node is stopped: `info`, `create`, `dump`, `createfromdump`.

pub mod database;
mod database_state;
pub mod descriptor_wallet;
#[cfg(test)]
mod refusals_tests;
#[cfg(test)]
mod tests;

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use bitcoin2050_utxo_store::held_files;
use database::{CreatedWallet, WalletDatabase, open_database, wallet_path_of};

use super::args::{ArgFlags, ArgsManager, OptionsCategory};
use super::cli::options::{declare_chain_options, declare_help_options};
use super::cli::{EXIT_FAILURE, EXIT_SUCCESS, exception_text, write_out};
use super::text::shown;
use super::version::{licence_paragraph, program_version_line};
use crate::chain::ChainName;
use crate::settings::CLIENT_NAME;
use crate::system_files::for_its_owner_only;
use crate::wallet::model::Wallet;
use crate::wallet::model::load::does_record_read;
use crate::wallet::storage::dump::{DumpFormat, DumpReader, write_dump, write_dump_in_order};
pub use crate::wallet::storage::legacy_wallet;
use zeroize::Zeroizing;

/// The program.
pub const WALLET_TOOL_NAME: &str = "bitcoin2050-wallet";
/// The exit code of a dump that holds what is left of a damaged wallet file.
const EXIT_DAMAGED_WALLET: i32 = 2;

/// What the tool writes to.
pub struct WalletToolEnvironment<'environment> {
    /// The user's home directory (`HOME`), under which the default data directory is.
    pub home_directory: Option<PathBuf>,
    /// Standard output.
    pub stdout: &'environment mut dyn Write,
    /// Standard error.
    pub stderr: &'environment mut dyn Write,
    /// The time in seconds since the epoch, for a new wallet's keys.
    pub clock: fn() -> i64,
}

/// Declares the tool's options and commands.
pub fn declare_wallet_tool_options(args: &mut ArgsManager) {
    let any = ArgFlags::ALLOW_ANY;
    declare_help_options(args);
    declare_chain_options(args);
    args.add_arg(
        "-version",
        "Print version and exit",
        any,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-datadir=<dir>",
        "Specify data directory",
        any.with(ArgFlags::DISALLOW_NEGATION),
        OptionsCategory::Options,
    );
    args.add_arg(
        "-wallet=<wallet-name>",
        "Specify wallet name",
        any.with(ArgFlags::NETWORK_ONLY),
        OptionsCategory::Options,
    );
    args.add_arg(
        "-dumpfile=<file name>",
        "The file that 'dump' writes, and that 'createfromdump' reads.",
        any.with(ArgFlags::DISALLOW_NEGATION),
        OptionsCategory::CommandOptions,
    );
    args.add_arg(
        "-debug=<category>",
        "Follow a category in the log (default: 0).",
        any,
        OptionsCategory::DebugTest,
    );
    args.add_arg(
        "-printtoconsole",
        "Write the log on the screen (default: 1 without -debug, 0 with it).",
        any,
        OptionsCategory::DebugTest,
    );
    args.add_command("info", "Tell what the wallet is", &[]);
    args.add_command("create", "Make an empty wallet", &[]);
    args.add_command(
        "dump",
        "Write all that the wallet holds to a file. The exit code is 2 when the wallet file is damaged: the dump then holds what is left of it",
        &["-dumpfile"],
    );
    args.add_command(
        "createfromdump",
        "Make a wallet from what dump wrote",
        &["-dumpfile"],
    );
}

fn usage_text() -> String {
    format!(
        "{WALLET_TOOL_NAME} works on the wallets of {CLIENT_NAME} without a node.\n\nIt takes those of the main network in the data directory; -datadir, -wallet and the options of the networks choose another.\n\nUsage: {WALLET_TOOL_NAME} [options] <command>\n\n"
    )
}

/// Runs `bitcoin2050-wallet` with `words`, the program's name left out; the exit code.
pub fn run(words: &[Vec<u8>], environment: &mut WalletToolEnvironment<'_>) -> i32 {
    let mut args = ArgsManager::new(environment.home_directory.clone());
    declare_wallet_tool_options(&mut args);
    if let Some(exit_code) = initialise(&mut args, words, environment) {
        return exit_code;
    }
    let Some(command) = args.get_command() else {
        let text =
            format!("No method provided. Run `{WALLET_TOOL_NAME} -help` for valid methods.\n");
        write_out(environment.stderr, text.as_bytes());
        return EXIT_FAILURE;
    };
    if !command.args.is_empty() {
        let joined: Vec<String> = command.args.iter().map(|word| shown(word)).collect();
        let text = format!(
            "Error: Additional arguments provided ({}). Methods do not take arguments. Please refer to `-help`.\n",
            joined.join(", ")
        );
        write_out(environment.stderr, text.as_bytes());
        return EXIT_FAILURE;
    }
    execute(&args, &shown(&command.command), environment).exit_code()
}

/// How a command ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandEnd {
    Done,
    Refused,
    /// The dump is written and holds what is left of a damaged wallet: a script that saves wallets must not take it for a whole one.
    DumpOfADamagedWallet,
}

impl CommandEnd {
    const fn after(is_done: bool) -> CommandEnd {
        if is_done {
            CommandEnd::Done
        } else {
            CommandEnd::Refused
        }
    }

    const fn exit_code(self) -> i32 {
        match self {
            CommandEnd::Done => EXIT_SUCCESS,
            CommandEnd::Refused => EXIT_FAILURE,
            CommandEnd::DumpOfADamagedWallet => EXIT_DAMAGED_WALLET,
        }
    }
}

/// The options, the help and the network (`WalletAppInit`); `Some(exit code)` when the tool stops
/// there. The configuration file is not read.
fn initialise(
    args: &mut ArgsManager,
    words: &[Vec<u8>],
    environment: &mut WalletToolEnvironment<'_>,
) -> Option<i32> {
    if let Err(message) = args.parse_parameters(words) {
        let text = format!("Error parsing command line arguments: {message}\n");
        write_out(environment.stderr, text.as_bytes());
        return Some(EXIT_FAILURE);
    }
    let is_version_asked = args.get_bool_arg("-version", false);
    if words.is_empty() || args.is_help_requested() || is_version_asked {
        let mut text = format!(
            "{}\n",
            program_version_line(&format!("{WALLET_TOOL_NAME} utility"))
        );
        if is_version_asked {
            text.push_str(&licence_paragraph());
        } else {
            text.push('\n');
            text.push_str(&usage_text());
            text.push('\n');
            text.push_str(&args.help_message());
        }
        write_out(environment.stdout, text.as_bytes());
        if words.is_empty() {
            write_out(environment.stderr, b"Error: too few parameters\n");
            return Some(EXIT_FAILURE);
        }
        return Some(EXIT_SUCCESS);
    }
    if !args.is_data_directory_valid() {
        let text = format!(
            "Error: Specified data directory \"{}\" does not exist.\n",
            shown(&args.get_arg_or("-datadir", ""))
        );
        write_out(environment.stderr, text.as_bytes());
        return Some(EXIT_FAILURE);
    }
    let selected = args.chain_type().and_then(|chain| {
        args.select_network(chain);
        args.select_signet_of_options()
    });
    match selected {
        Ok(()) => None,
        Err(message) => {
            // The node selects the network outside of any check here: its error is thrown.
            write_out(
                environment.stderr,
                exception_text(&message, "WalletAppInit()").as_bytes(),
            );
            Some(EXIT_FAILURE)
        }
    }
}

/// One command; whether it succeeded.
fn execute(
    args: &ArgsManager,
    command: &str,
    environment: &mut WalletToolEnvironment<'_>,
) -> CommandEnd {
    let details = args.command_option_errors(command);
    if !details.is_empty() {
        let listed: Vec<String> = details.iter().map(|detail| format!("- {detail}")).collect();
        let text = format!(
            "Error: Invalid arguments provided:\n{}\n",
            listed.join("\n")
        );
        write_out(environment.stderr, text.as_bytes());
        return CommandEnd::Refused;
    }
    let is_creation = command == "create" || command == "createfromdump";
    if is_creation && !args.is_arg_set("-wallet") {
        write_out(
            environment.stderr,
            b"Wallet name must be provided when creating a new wallet.\n",
        );
        return CommandEnd::Refused;
    }
    let name = shown(&args.get_arg_or("-wallet", ""));
    let wallet_path = match wallet_path_of(args, &name) {
        Ok(path) => path,
        Err(message) => {
            write_out(environment.stderr, format!("{message}\n").as_bytes());
            return CommandEnd::Refused;
        }
    };
    let Some(chain) = args.selected_network() else {
        return CommandEnd::Refused;
    };
    let target = Target {
        name: &name,
        path: &wallet_path,
        chain,
    };
    match command {
        "create" => CommandEnd::after(create(&target, environment)),
        "info" => CommandEnd::after(info(&target, environment)),
        "dump" => dump(args, &target, environment),
        "createfromdump" => CommandEnd::after(create_from_dump(args, &target, environment)),
        _ => {
            write_out(
                environment.stderr,
                format!("Invalid command: {command}\n").as_bytes(),
            );
            CommandEnd::Refused
        }
    }
}

/// The wallet a command acts on.
struct Target<'target> {
    name: &'target str,
    path: &'target Path,
    chain: ChainName,
}

/// `create`: a new wallet, then its info.
fn create(target: &Target<'_>, environment: &mut WalletToolEnvironment<'_>) -> bool {
    if target.name.is_empty() {
        write_out(environment.stderr, b"Wallet name cannot be empty\n");
        return false;
    }
    let creation_time = u64::try_from((environment.clock)()).unwrap_or(0);
    match database::create_wallet(target.name, target.path, target.chain, creation_time) {
        Ok(CreatedWallet { wallet }) => {
            write_out(environment.stdout, b"Topping up keypool...\n");
            write_out(
                environment.stdout,
                wallet_info(&wallet, wallet.format_name()).as_bytes(),
            );
        }
        Err(message) => write_out(environment.stderr, format!("{message}\n").as_bytes()),
    }
    true
}

/// Why the wallet of `target` could not be opened. Without a name it is the one at the top of the
/// wallets' directory, which few have: the user more likely forgot the name.
fn write_open_failure(
    target: &Target<'_>,
    message: &str,
    environment: &mut WalletToolEnvironment<'_>,
) {
    let hint = if target.name.is_empty() {
        "To name a wallet: -wallet=<name>\n"
    } else {
        ""
    };
    write_out(environment.stderr, format!("{message}\n{hint}").as_bytes());
}

/// `info`: the wallet loaded, then shown.
fn info(target: &Target<'_>, environment: &mut WalletToolEnvironment<'_>) -> bool {
    let database = match open_database(target.path, target.chain) {
        Ok(database) => database,
        Err(message) => {
            write_open_failure(target, &message, environment);
            return false;
        }
    };
    let format_name = database.format_name();
    match database.into_wallet(target.name, target.chain) {
        Ok(wallet) => {
            write_out(
                environment.stdout,
                wallet_info(&wallet, format_name).as_bytes(),
            );
            true
        }
        Err(message) => {
            write_out(environment.stderr, format!("{message}\n").as_bytes());
            false
        }
    }
}

/// The lines.
fn wallet_info(wallet: &Wallet, format_name: &str) -> String {
    let yes_no = |is_yes: bool| if is_yes { "yes" } else { "no" };
    let (external, internal) = wallet.keypool_sizes();
    let keypool_size = external.saturating_add(internal);
    format!(
        "Wallet info\n===========\nName: {}\nFormat: {format_name}\nDescriptors: {}\nEncrypted: {}\nHD (hd seed available): {}\nKeypool Size: {keypool_size}\nTransactions: {}\nAddress Book: {}\n",
        wallet.name(),
        yes_no(
            wallet
                .flags()
                .has(crate::wallet::model::WalletFlags::DESCRIPTORS)
        ),
        yes_no(wallet.is_encrypted()),
        yes_no(database::is_hd_enabled(wallet)),
        wallet.transactions().len(),
        wallet.address_book().len(),
    )
}

/// Writes `contents` into a file created at `path`, readable by its owner only.
fn write_private_new_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    let mut file = held_files::open_with(for_its_owner_only(&mut options), path)?;
    file.write_all(contents)?;
    file.sync_all()
}

/// Says what is not in the dump of a wallet whose file is damaged or lost its end: how the command then ends.
fn warn_of_what_is_lost(
    source: &mut database::DumpSource,
    chain: ChainName,
    environment: &mut WalletToolEnvironment<'_>,
) -> CommandEnd {
    let database::DumpSource::Database(WalletDatabase::Journal(store)) = source else {
        return CommandEnd::Done;
    };
    let mut end = CommandEnd::Done;
    if let Some(first_offset) = store.damaged_offsets().first().copied() {
        let damaged_count = store.damaged_offsets().len();
        let unread_count = store.leave_out(|key, value| does_record_read(key, value, chain));
        let unproven_count = store.unproven_count();
        let text = format!(
            "Warning: this wallet file is damaged in {damaged_count} place(s), the first one at byte {first_offset}. {unread_count} record(s) that no longer read are not in the dump, and others may be missing. {unproven_count} record(s) of the dump come from the damaged part: they read, and one of them may still be false, a key or a count of addresses. Create a wallet from the dump, rescan the chain, then compare its addresses and its balance with what you know.\n"
        );
        write_out(environment.stderr, text.as_bytes());
        end = CommandEnd::DumpOfADamagedWallet;
    }
    if store.missing_bytes() > 0 {
        let text = format!(
            "Warning: this wallet file lost its last {} bytes. The dump holds what is left: what the wallet did last is not in it. Create a wallet from the dump, then rescan the chain.\n",
            store.missing_bytes()
        );
        write_out(environment.stderr, text.as_bytes());
        end = CommandEnd::DumpOfADamagedWallet;
    }
    end
}

/// `dump`: every record into `-dumpfile`, in the format.
fn dump(
    args: &ArgsManager,
    target: &Target<'_>,
    environment: &mut WalletToolEnvironment<'_>,
) -> CommandEnd {
    let mut source = match database::open_dump_source(target.path, target.chain) {
        Ok(source) => source,
        Err(message) => {
            write_out(environment.stderr, format!("{message}\n").as_bytes());
            return CommandEnd::Refused;
        }
    };
    let dump_name = args.get_arg_or("-dumpfile", "");
    if dump_name.is_empty() {
        write_out(
            environment.stderr,
            b"No dump file provided. To use dump, -dumpfile=<filename> must be provided.\n",
        );
        return CommandEnd::Refused;
    }
    let dump_path = super::args::paths::absolute(&super::args::paths::path_from_bytes(&dump_name));
    if dump_path.exists() {
        let text = format!(
            "File {} already exists. If you are sure this is what you want, move it out of the way first.\n",
            dump_path.display()
        );
        write_out(environment.stderr, text.as_bytes());
        return CommandEnd::Refused;
    }
    let end = warn_of_what_is_lost(&mut source, target.chain, environment);
    // The dump holds private keys: its text is wiped once written.
    let text = Zeroizing::new(match &source {
        database::DumpSource::Database(WalletDatabase::Journal(store)) => {
            write_dump(crate::wallet::storage::WalletStore::records(store))
        }
        database::DumpSource::Database(WalletDatabase::DescriptorWallet(file)) => {
            write_dump_in_order(
                DumpFormat::Descriptor,
                file.records
                    .iter()
                    .map(|(key, value)| (key.as_slice(), value.as_slice())),
            )
        }
        database::DumpSource::Legacy(records) => write_dump_in_order(
            DumpFormat::LegacyWallet,
            records
                .iter()
                .map(|(key, value)| (key.as_slice(), value.as_slice())),
        ),
    });
    if write_private_new_file(&dump_path, text.as_bytes()).is_err() {
        let message = format!("Unable to open {} for writing\n", dump_path.display());
        write_out(environment.stderr, message.as_bytes());
        return CommandEnd::Refused;
    }
    write_out(
        environment.stdout,
        b"The dumpfile may contain private keys. To ensure the safety of your Bitcoin, do not share the dumpfile.\n",
    );
    end
}

/// `createfromdump`: a new wallet of the node holding the dump's records: the header checked first,
/// then the wallet's place, then the records and the checksum.
fn create_from_dump(
    args: &ArgsManager,
    target: &Target<'_>,
    environment: &mut WalletToolEnvironment<'_>,
) -> bool {
    if target.name.is_empty() {
        write_out(environment.stderr, b"Wallet name cannot be empty\n");
        return false;
    }
    match read_and_create(args, target) {
        Ok(()) => true,
        Err(message) => {
            write_out(environment.stderr, format!("{message}\n").as_bytes());
            false
        }
    }
}

fn read_and_create(args: &ArgsManager, target: &Target<'_>) -> Result<(), String> {
    let dump_name = args.get_arg_or("-dumpfile", "");
    if dump_name.is_empty() {
        return Err(
            "No dump file provided. To use createfromdump, -dumpfile=<filename> must be provided."
                .to_owned(),
        );
    }
    let dump_path = super::args::paths::absolute(&super::args::paths::path_from_bytes(&dump_name));
    if !dump_path.exists() {
        return Err(format!("Dump file {} does not exist.", dump_path.display()));
    }
    let dump_bytes = held_files::read(&dump_path)
        .map_err(|error| format!("{}: {error}", dump_path.display()))?;
    let mut reader = DumpReader::new(&dump_bytes);
    reader.read_header().map_err(|error| error.message)?;
    database::check_creatable(target.path, target.chain)?;
    let records = reader.read_records().map_err(|error| error.message)?;
    database::create_from_records(target.path, target.chain, &records)
}
