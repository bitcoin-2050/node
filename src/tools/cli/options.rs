//! `bitcoin2050-cli`'s options, declared: the same names, flags, sections and texts, the programs
//! named by their counterparts.

use crate::chain::ChainName;
use crate::settings::DAEMON_NAME;
use crate::settings::data_directory::default_rpc_port;
use crate::tools::CLI_NAME;
use crate::tools::args::{ArgFlags, ArgsManager, OptionsCategory};

/// `-rpcconnect`'s default.
pub const DEFAULT_RPC_CONNECT: &str = "127.0.0.1";
/// `-rpcid`'s default.
pub const DEFAULT_RPC_REQUEST_ID: &str = "1";
/// `-rpcclienttimeout`'s default, in seconds.
pub const DEFAULT_HTTP_CLIENT_TIMEOUT_SECONDS: i64 = 900;
/// `-rpcwaittimeout`'s default, in seconds, 0 for none.
pub const DEFAULT_WAIT_CLIENT_TIMEOUT_SECONDS: i64 = 0;
/// `-color`'s default (`DEFAULT_COLOR_SETTING`).
pub const DEFAULT_COLOR_SETTING: &str = "auto";
/// The blocks `-generate` asks for by default.
pub const DEFAULT_GENERATED_BLOCKS: &str = "1";
/// `generatetoaddress`'s default `maxtries`.
const DEFAULT_MAX_TRIES: u32 = 1_000_000;
/// The highest `-netinfo` level (`NETINFO_MAX_LEVEL`).
pub const NETINFO_MAX_LEVEL: u8 = 4;

/// Declares every option of `bitcoin2050-cli`.
pub fn declare_cli_options(args: &mut ArgsManager) {
    declare_help_options(args);
    declare_general_options(args);
    declare_cli_commands(args);
    declare_chain_options(args);
    declare_connection_options(args);
    declare_stdin_options(args);
    args.add_arg(
        "-ipcconnect=<address>",
        "Talk to the node through a socket of this machine: 'unix' for <datadir>/node.sock, 'unix:<path>' for another, 'auto' for the first when it is there and TCP otherwise. -noipcconnect is for TCP alone. Default value: auto",
        ArgFlags::ALLOW_ANY,
        OptionsCategory::Ipc,
    );
}

/// `-help`, `-h`, `-?`.
pub fn declare_help_options(args: &mut ArgsManager) {
    args.add_arg(
        "-help",
        "Show this text (also -h or -?)",
        ArgFlags::ALLOW_ANY,
        OptionsCategory::Options,
    );
    args.add_hidden_args(&["-h", "-?"]);
}

fn declare_general_options(args: &mut ArgsManager) {
    let any = ArgFlags::ALLOW_ANY;
    let no_negation = any.with(ArgFlags::DISALLOW_NEGATION);
    args.add_arg(
        "-version",
        "Print version and exit",
        any,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-conf=<file>",
        "The configuration file; a path that is not whole starts in the data directory (default: bitcoin.conf)",
        any,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-datadir=<dir>",
        "Specify data directory",
        no_negation,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-color=<when>",
        &format!("When -getinfo is in colour (default: {DEFAULT_COLOR_SETTING}): always, never, or auto for a terminal alone, and never on Windows."),
        no_negation,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-named",
        "Give the arguments of a command by name, as name=value (default: false)",
        any,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-rpcid=<id>",
        &format!("The id that the call carries (default: {DEFAULT_RPC_REQUEST_ID})"),
        no_negation.with(ArgFlags::DISALLOW_ELISION),
        OptionsCategory::Options,
    );
}

fn declare_cli_commands(args: &mut ArgsManager) {
    let any = ArgFlags::ALLOW_ANY;
    args.add_arg(
        "-generate",
        &format!("Make blocks that pay a new address of the wallet: getnewaddress, then generatetoaddress. How many may follow (default: {DEFAULT_GENERATED_BLOCKS}), then how many hashes to try (default: {DEFAULT_MAX_TRIES}). Example: {CLI_NAME} -generate 4 1000"),
        any,
        OptionsCategory::CliCommands,
    );
    args.add_arg(
        "-addrinfo",
        "Count the peer addresses that the node knows, for each network.",
        any,
        OptionsCategory::CliCommands,
    );
    args.add_arg(
        "-getinfo",
        "Tell the main things about the node on one screen. They come from several calls, one after the other: a block may come between two of them.",
        any,
        OptionsCategory::CliCommands,
    );
    args.add_arg(
        "-netinfo",
        &format!("Show the peers of the node on one screen. A number from 0 to {NETINFO_MAX_LEVEL} says how much (default: 0), and \"outonly\" (or \"o\") after it leaves out those that connected by themselves. \"help\" (or \"h\") explains each column."),
        any,
        OptionsCategory::CliCommands,
    );
}

/// The network options, shared with `bitcoin2050-wallet`.
pub fn declare_chain_options(args: &mut ArgsManager) {
    let any = ArgFlags::ALLOW_ANY;
    let debug_only = any.with(ArgFlags::DEBUG_ONLY);
    let no_negation = any.with(ArgFlags::DISALLOW_NEGATION);
    args.add_arg(
        "-chain=<chain>",
        "Use the chain <chain> (default: main). Allowed values: main, test, testnet4, signet, regtest",
        any,
        OptionsCategory::ChainParams,
    );
    args.add_arg("-regtest", "Use a chain of your own where a block is made at once, to try programs. Equivalent to -chain=regtest.", debug_only, OptionsCategory::ChainParams);
    args.add_arg(
        "-testactivationheight=name@height.",
        "From which height a rule holds: segwit, bip34, dersig, cltv or csv. (test-only)",
        debug_only,
        OptionsCategory::DebugTest,
    );
    args.add_arg(
        "-chainfile=<file>",
        "Use the chain of your own that this file describes, relative to the data directory. Its coins are worth nothing.",
        no_negation,
        OptionsCategory::ChainParams,
    );
    args.add_arg("-testnet", "Use the testnet3 chain. Equivalent to -chain=test. It is on its way out: -testnet4 is the one to choose.", any, OptionsCategory::ChainParams);
    args.add_arg(
        "-testnet4",
        "Use the testnet4 chain. Equivalent to -chain=testnet4.",
        any,
        OptionsCategory::ChainParams,
    );
    args.add_arg("-vbparams=deployment:start:end[:min_activation_height]", "When miners may signal a change of the rules, until when, and from which height it holds at the earliest (test-only)", debug_only, OptionsCategory::ChainParams);
    args.add_arg(
        "-signet",
        "Use the signet chain, or the one of -signetchallenge. Equivalent to -chain=signet.",
        any,
        OptionsCategory::ChainParams,
    );
    args.add_arg("-signetchallenge", "The script that each block of the signet satisfies (default: that of the signet everybody knows)", no_negation, OptionsCategory::ChainParams);
    args.add_arg("-signetseednode", "Where the first peers of the signet are asked for, as host or host:port (repeatable; default: those of the signet everybody knows)", no_negation, OptionsCategory::ChainParams);
}

fn declare_connection_options(args: &mut ArgsManager) {
    let any = ArgFlags::ALLOW_ANY;
    args.add_arg(
        "-rpcclienttimeout=<n>",
        &format!("How long an answer is waited for, in seconds; 0 for as long as it takes, and always so with -ipcconnect (default: {DEFAULT_HTTP_CLIENT_TIMEOUT_SECONDS})"),
        any,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-rpcconnect=<ip>",
        &format!("Where the node is (default: {DEFAULT_RPC_CONNECT})"),
        any,
        OptionsCategory::Options,
    );
    args.add_arg("-rpccookiefile=<loc>", "The file that lets the programs of this machine in; a path that is not whole starts in the directory of the network (default: data dir)", any, OptionsCategory::Options);
    args.add_arg(
        "-rpcpassword=<pw>",
        "Password for JSON-RPC connections",
        any,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-rpcport=<port>",
        &format!(
            "The port of the node (default: {}, testnet: {}, testnet4: {}, signet: {}, regtest: {})",
            default_rpc_port(ChainName::Mainnet),
            default_rpc_port(ChainName::Testnet3),
            default_rpc_port(ChainName::Testnet4),
            default_rpc_port(ChainName::Signet),
            default_rpc_port(ChainName::Regtest),
        ),
        any.with(ArgFlags::NETWORK_ONLY),
        OptionsCategory::Options,
    );
    args.add_arg(
        "-rpcuser=<user>",
        "Username for JSON-RPC connections",
        any,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-rpcwait",
        "Wait until the node answers",
        any,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-rpcwaittimeout=<n>",
        &format!("How long -rpcwait waits, in seconds; 0 for as long as it takes (default: {DEFAULT_WAIT_CLIENT_TIMEOUT_SECONDS})"),
        any.with(ArgFlags::DISALLOW_NEGATION),
        OptionsCategory::Options,
    );
    args.add_arg(
        "-rpcwallet=<walletname>",
        &format!("The wallet that the command is for, by the name that {DAEMON_NAME} knows it by. The call goes to http://127.0.0.1:8332/wallet/<walletname>"),
        any,
        OptionsCategory::Options,
    );
}

fn declare_stdin_options(args: &mut ArgsManager) {
    let any = ArgFlags::ALLOW_ANY;
    args.add_arg("-stdin", "Read more arguments from the standard input, one on each line, up to Ctrl-D: a password written there stays out of the history of the shell. With -stdinrpcpass, the first line is the password of the RPC.", any, OptionsCategory::Options);
    args.add_arg("-stdinrpcpass", "Read the password of the RPC from the first line of the standard input. With -stdinwalletpassphrase, that of the wallet is on the second.", any, OptionsCategory::Options);
    args.add_arg("-stdinwalletpassphrase", "Read the password of the wallet from the first line of the standard input, or from the second with -stdinrpcpass; what -stdin reads comes after.", any, OptionsCategory::Options);
}
