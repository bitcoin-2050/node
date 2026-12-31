//! `newchain <name>`: writes the file of a new chain of one's own, and says how to start it.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin2050_utxo_store::held_files;

use super::grind::task_count;
use crate::own_chain::OwnChain;
use crate::own_chain::file::{
    BITS_RULE, COINS_RULE, NUMBER_RULE, bits_of_text, number_of_text, sats_of_text,
};
use crate::own_chain::new_chain::{NewChain, average_tries};
use crate::tools::args::paths::absolute;
use crate::tools::args::{ArgFlags, ArgsManager, Command, OptionsCategory};
use crate::tools::text::shown;

/// The command.
const NEW_CHAIN_COMMAND: &str = "newchain";
/// The options that change what the file says: each has the name of its line, without the underscores.
const GENESIS_MESSAGE: &str = "-genesismessage";
const FIRST_BITS: &str = "-firstbits";
const SECONDS_BETWEEN_BLOCKS: &str = "-secondsbetweenblocks";
const BLOCKS_BETWEEN_ADJUSTMENTS: &str = "-blocksbetweenadjustments";
const REWARD: &str = "-reward";
const BLOCKS_BETWEEN_HALVINGS: &str = "-blocksbetweenhalvings";
const PORT: &str = "-port";
const RPC_PORT: &str = "-rpcport";
const ADDRESS_START: &str = "-addressstart";
/// Where the file goes.
const OUTPUT: &str = "-output";
/// Each option with its value and its help.
const OPTIONS: [(&str, &str, &str); 10] = [
    (
        GENESIS_MESSAGE,
        "=<text>",
        "What the first block says, 80 bytes at most (default: The first block of <name>)",
    ),
    (
        FIRST_BITS,
        "=<hex>",
        "The first difficulty, the lowest there will be, as a header writes it (default: 1e0377ae, about five million tries a block)",
    ),
    (
        SECONDS_BETWEEN_BLOCKS,
        "=<n>",
        "The time between two blocks that the difficulty aims at (default: 600)",
    ),
    (
        BLOCKS_BETWEEN_ADJUSTMENTS,
        "=<n>",
        "How many blocks have the same difficulty before it adjusts (default: 2016)",
    ),
    (
        REWARD,
        "=<coins>",
        "What the first blocks create (default: 50)",
    ),
    (
        BLOCKS_BETWEEN_HALVINGS,
        "=<n>",
        "How many blocks before the reward is halved (default: 210000)",
    ),
    (
        PORT,
        "=<port>",
        "Where the nodes listen to each other (default: one drawn from the name)",
    ),
    (
        RPC_PORT,
        "=<port>",
        "Where they take commands (default: the port before that of the nodes)",
    ),
    (
        ADDRESS_START,
        "=<letters>",
        "How the addresses begin, before their first 1 (default: the letters of the name)",
    ),
    (
        OUTPUT,
        "=<file>",
        "The file to write, which must not be there (default: <name>.chain, in this directory)",
    ),
];
/// The tries allowed to mine one block, as many times as it needs on average: one block in e^100 would need more.
const TRIES_MARGIN: f64 = 100.0;

/// Declares the command and its options.
pub fn declare_new_chain(args: &mut ArgsManager) {
    let mut names = Vec::with_capacity(OPTIONS.len());
    for (name, value_hint, help) in OPTIONS {
        args.add_arg(
            &format!("{name}{value_hint}"),
            help,
            ArgFlags::ALLOW_ANY.with(ArgFlags::DISALLOW_NEGATION),
            OptionsCategory::CommandOptions,
        );
        names.push(name);
    }
    args.add_command(
        NEW_CHAIN_COMMAND,
        "Make a chain of your own, which starts at its first block: write the file that describes it. Its coins are worth nothing",
        &names,
    );
}

/// Makes the chain that `command` names; the text says what to do with it.
///
/// # Errors
///
/// The text: no name, a value that no chain may have, a file already there or that cannot be written.
pub fn new_chain_text(command: &Command, args: &ArgsManager) -> Result<String, String> {
    if let Some(option) = command.args.iter().find(|word| word.starts_with(b"-")) {
        return Err(format!(
            "{} comes too late: the options go before {NEW_CHAIN_COMMAND}, the name of the chain after it",
            shown(option)
        ));
    }
    let [name] = command.args.as_slice() else {
        return Err(format!(
            "{NEW_CHAIN_COMMAND} takes one name, that of the chain"
        ));
    };
    let name = shown(name);
    let new_chain = asked_chain(&name, args)?;
    let path = path_of(&name, args);
    if path.exists() {
        return Err(already_there(&path));
    }
    let (chain, text) = new_chain
        .make(task_count())
        .map_err(|refusal| refusal.to_string())?;
    write_new_file(&path, &text)?;
    Ok(next_steps(chain, &path))
}

/// The chain `name`, with what the options change of it.
fn asked_chain(name: &str, args: &ArgsManager) -> Result<NewChain, String> {
    let mut chain = NewChain::named(name, seconds_now());
    if let Some(message) = option_text(args, GENESIS_MESSAGE) {
        chain.message = message;
    }
    if let Some(start) = option_text(args, ADDRESS_START) {
        chain.addresses.segwit = start;
    }
    let rules = &mut chain.rules;
    let bits = &mut rules.proof_of_work_limit_bits;
    replace(bits, args, FIRST_BITS, BITS_RULE, bits_of_text)?;
    let reward = &mut rules.first_subsidy_sats;
    replace(reward, args, REWARD, COINS_RULE, sats_of_text)?;
    for (number, option) in [
        (&mut rules.target_spacing_seconds, SECONDS_BETWEEN_BLOCKS),
        (&mut rules.blocks_per_period, BLOCKS_BETWEEN_ADJUSTMENTS),
        (&mut rules.halving_interval_blocks, BLOCKS_BETWEEN_HALVINGS),
    ] {
        replace(number, args, option, NUMBER_RULE, number_of_text)?;
    }
    replace(&mut chain.port, args, PORT, NUMBER_RULE, number_of_text)?;
    if args.is_arg_set(PORT) {
        chain.rpc_port = chain.port.saturating_sub(1);
    }
    let rpc_port = &mut chain.rpc_port;
    replace(rpc_port, args, RPC_PORT, NUMBER_RULE, number_of_text)?;
    Ok(chain)
}

/// Puts the value of `option` in the place of `value`, when it is given.
fn replace<Value>(
    value: &mut Value,
    args: &ArgsManager,
    option: &str,
    expected: &str,
    read: impl Fn(&str) -> Option<Value>,
) -> Result<(), String> {
    if let Some(text) = option_text(args, option) {
        *value = read(&text).ok_or_else(|| format!("{option}={text}: {expected}"))?;
    }
    Ok(())
}

fn option_text(args: &ArgsManager, option: &str) -> Option<String> {
    args.get_arg(option).map(|text| shown(&text))
}

/// The time now, in seconds since 1970; a clock before that year, or after 2106, starts the chain at either end.
fn seconds_now() -> u32 {
    let since_1970 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u32::try_from(since_1970.as_secs()).unwrap_or(u32::MAX)
}

fn path_of(name: &str, args: &ArgsManager) -> PathBuf {
    let given = args.get_path_arg(OUTPUT, Path::new(&format!("{name}.chain")));
    absolute(&given)
}

fn already_there(path: &Path) -> String {
    format!(
        "{} is there already: a chain keeps its file as long as it lives",
        path.display()
    )
}

/// Writes `text` in a file that was not there.
fn write_new_file(path: &Path, text: &str) -> Result<(), String> {
    let opened = held_files::open_with(OpenOptions::new().write(true).create_new(true), path);
    let written = opened.and_then(|mut file| {
        file.write_all(text.as_bytes())?;
        file.sync_all()
    });
    written.map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            already_there(path)
        } else {
            format!("writing {}: {error}", path.display())
        }
    })
}

/// What was made, and the commands that follow.
fn next_steps(chain: OwnChain, path: &Path) -> String {
    let option = format!("-chainfile={}", for_a_shell(path));
    let first_block = chain.parameters().genesis_block_hash();
    let tries = tries_allowed(chain);
    let port = chain.parameters().default_port();
    format!(
        "The chain {} is described by {}\n\
         Its first block is {first_block}\n\
         Its coins are worth nothing: it is a chain of your own.\n\
         \n\
         Start its first node:\n\
         \x20 bitcoin2050d {option}\n\
         \n\
         Mine its next block, from another window:\n\
         \x20 bitcoin2050-cli {option} createwallet savings\n\
         \x20 bitcoin2050-cli {option} -generate 1 {tries}\n\
         \n\
         Another computer joins it with a copy of the file and the address of the first:\n\
         \x20 bitcoin2050d {option} -addnode=<address>:{port}",
        chain.name(),
        path.display(),
    )
}

/// The tries that `-generate` may make for a block of the first difficulty.
fn tries_allowed(chain: OwnChain) -> u64 {
    let bits = chain.first_block().header.bits;
    let enough = average_tries(bits) * TRIES_MARGIN;
    // A round number: a first block that needs more than 1e11 tries is refused, so that this one ends soon.
    let mut tries: u64 = 1;
    let mut tries_as_float = 1.0;
    while tries_as_float < enough {
        tries = tries.saturating_mul(10);
        tries_as_float *= 10.0;
    }
    tries
}

/// `path` as a shell takes it in one word.
fn for_a_shell(path: &Path) -> String {
    let text = path.display().to_string();
    if text.contains(char::is_whitespace) {
        format!("\"{text}\"")
    } else {
        text
    }
}
