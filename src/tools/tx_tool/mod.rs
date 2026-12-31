//! Makes a transaction, or changes one, by the commands of the command line.

pub mod decode;
pub mod miniscript;
pub mod mutate;
pub mod script;
pub mod sign;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;

use bitcoin2050_primitives::{Transaction, TransactionEncoding};
use bitcoin2050_utxo_store::held_files;

use super::args::chain_options::read_chain_options;
use super::args::{ArgFlags, ArgsManager, OptionsCategory};
use super::cli::options::{declare_chain_options, declare_help_options};
use super::cli::{EXIT_FAILURE, EXIT_SUCCESS, write_out};
use super::text::shown;
use super::univalue::{JsonValue, parse};
use super::version::{licence_paragraph, program_version_line};
use crate::chain::ChainName;
use crate::rpc::json::{Json, hex_string};
use crate::rpc::transaction_json::{TransactionDetail, push_transaction_hex, transaction_json};

/// The program.
pub const TX_TOOL_NAME: &str = "bitcoin2050-tx";
/// The version of a transaction `-create` starts.
const CURRENT_VERSION: i32 = 2;
/// The spaces `-json` indents each level by.
const JSON_INDENT_SPACES: usize = 4;
/// The bytes taken off standard input.
const DEFAULT_WHITESPACE: &[u8] = b" \x0c\n\r\t\x0b";

/// What the tool reads and writes.
pub struct TxToolEnvironment<'environment> {
    /// Standard input, read when the transaction is `-`.
    pub stdin: &'environment mut dyn Read,
    /// Standard output.
    pub stdout: &'environment mut dyn Write,
    /// Standard error.
    pub stderr: &'environment mut dyn Write,
}

/// Declares the tool's options and commands.
pub fn declare_tx_tool_options(args: &mut ArgsManager) {
    let any = ArgFlags::ALLOW_ANY;
    let options = OptionsCategory::Options;
    let commands = OptionsCategory::Commands;
    declare_help_options(args);
    args.add_arg("-version", "Print version and exit", any, options);
    args.add_arg("-create", "Start from an empty transaction.", any, options);
    args.add_arg("-json", "Write the transaction as JSON", any, options);
    args.add_arg(
        "-txid",
        "Write the identifier of the transaction, and nothing else.",
        any,
        options,
    );
    declare_chain_options(args);
    args.add_arg("delin=N", "Take input N away", any, commands);
    args.add_arg("delout=N", "Take output N away", any, commands);
    args.add_arg(
        "in=TXID:VOUT(:SEQUENCE_NUMBER)",
        "Spend an output",
        any,
        commands,
    );
    args.add_arg("locktime=N", "Give the lock time N", any, commands);
    args.add_arg("nversion=N", "Give the version N", any, commands);
    args.add_arg("outaddr=VALUE:ADDRESS", "Pay an address", any, commands);
    args.add_arg(
        "outdata=[VALUE:]DATA",
        "Carry data, in hexadecimal",
        any,
        commands,
    );
    args.add_arg("outmultisig=VALUE:REQUIRED:PUBKEYS:PUBKEY1:PUBKEY2:....[:FLAGS]", "Pay several keys, REQUIRED of which have to sign, out of PUBKEYS. The flag \"W\" pays the hash of the script (P2WSH), and \"S\" puts it under P2SH.", any, commands);
    args.add_arg(
        "outpubkey=VALUE:PUBKEY[:FLAGS]",
        "Pay a public key. The flag \"W\" pays its hash (P2WPKH), and \"S\" puts it under P2SH.",
        any,
        commands,
    );
    args.add_arg("outscript=VALUE:SCRIPT[:FLAGS]", "Pay a script, written in words or in hexadecimal. The flag \"W\" pays its hash (P2WSH), and \"S\" puts it under P2SH.", any, commands);
    args.add_arg("replaceable(=N)", "Have input N say that the transaction may be replaced (BIP125), or each of them without N. A transaction without inputs stays as it is.", any, commands);
    args.add_arg("sign=SIGHASH-FLAGS", "Sign what can be signed. The registers prevtxs and privatekeys hold the outputs spent and the keys, in JSON, as signrawtransactionwithkey takes them; its help tells the flags too.", any, commands);
    args.add_arg(
        "load=NAME:FILENAME",
        "Put the JSON of a file in the register NAME",
        any,
        OptionsCategory::RegisterCommands,
    );
    args.add_arg(
        "set=NAME:JSON-STRING",
        "Put this JSON in the register NAME",
        any,
        OptionsCategory::RegisterCommands,
    );
}

fn usage_text() -> String {
    format!(
        "{TX_TOOL_NAME} makes a transaction, or changes one, without a node.\n\nGive it a transaction in hexadecimal and what to change, or -create to begin with nothing.\n\nUsage: {TX_TOOL_NAME} [options] <hex-tx> [commands]\nor:    {TX_TOOL_NAME} [options] -create [commands]\n\n"
    )
}

/// Runs `bitcoin2050-tx` with `words`, the program's name left out; the exit code.
pub fn run(words: &[Vec<u8>], environment: &mut TxToolEnvironment<'_>) -> i32 {
    let mut args = ArgsManager::new(None::<PathBuf>);
    declare_tx_tool_options(&mut args);
    if let Some(exit_code) = initialise(&mut args, words, environment) {
        return exit_code;
    }
    match command_line_transaction(&args, words, environment) {
        Ok(text) => {
            write_out(environment.stdout, format!("{text}\n").as_bytes());
            EXIT_SUCCESS
        }
        Err(message) => {
            write_out(environment.stderr, format!("error: {message}\n").as_bytes());
            EXIT_FAILURE
        }
    }
}

/// The options, the network, then the help: the network is chosen before the help.
fn initialise(
    args: &mut ArgsManager,
    words: &[Vec<u8>],
    environment: &mut TxToolEnvironment<'_>,
) -> Option<i32> {
    if let Err(message) = args.parse_parameters(words) {
        let text = format!("Error parsing command line arguments: {message}\n");
        write_out(environment.stderr, text.as_bytes());
        return Some(EXIT_FAILURE);
    }
    // The network, then the options its parameters read.
    let selected = args
        .chain_type()
        .and_then(|chain| read_chain_options(args, chain).map(|_| chain));
    match selected {
        Ok(chain) => args.select_network(chain),
        Err(message) => {
            write_out(environment.stderr, format!("Error: {message}\n").as_bytes());
            return Some(EXIT_FAILURE);
        }
    }
    let is_version_asked = args.get_bool_arg("-version", false);
    if words.is_empty() || args.is_help_requested() || is_version_asked {
        let mut text = format!(
            "{}\n",
            program_version_line(&format!("{TX_TOOL_NAME} utility"))
        );
        if is_version_asked {
            text.push_str(&licence_paragraph());
        } else {
            text.push('\n');
            text.push_str(&usage_text());
            text.push_str(&args.help_message());
        }
        write_out(environment.stdout, text.as_bytes());
        if words.is_empty() {
            write_out(environment.stderr, b"Error: too few parameters\n");
            return Some(EXIT_FAILURE);
        }
        return Some(EXIT_SUCCESS);
    }
    None
}

/// The chain whose addresses and keys the transaction is written with.
fn address_chain(args: &ArgsManager) -> ChainName {
    args.selected_network().unwrap_or(ChainName::Mainnet)
}

/// The transaction, its commands applied, as the output asks.
fn command_line_transaction(
    args: &ArgsManager,
    words: &[Vec<u8>],
    environment: &mut TxToolEnvironment<'_>,
) -> Result<String, String> {
    // Leading options are skipped, `-` alone (standard input) is not.
    let first_word = words
        .iter()
        .position(|word| !(word.first() == Some(&b'-') && word.len() > 1))
        .unwrap_or(words.len());
    let mut remaining = words.get(first_word..).unwrap_or_default().iter();
    let mut transaction = if args.get_bool_arg("-create", false) {
        Transaction {
            version: CURRENT_VERSION,
            inputs: Vec::new(),
            outputs: Vec::new(),
            lock_time: 0,
        }
    } else {
        let hex_word = remaining
            .next()
            .ok_or_else(|| "too few parameters".to_owned())?;
        let hex = if hex_word.as_slice() == b"-" {
            read_stdin(environment)?
        } else {
            hex_word.clone()
        };
        decode::decode_hex_transaction(&hex)
            .ok_or_else(|| "invalid transaction encoding".to_owned())?
    };
    let chain = address_chain(args);
    let mut registers = BTreeMap::new();
    for word in remaining {
        let text = shown(word);
        let (command, value) = text.split_once('=').unwrap_or((text.as_str(), ""));
        mutate_transaction(&mut transaction, command, value, &mut registers, chain)?;
    }
    Ok(output_of(args, &transaction, chain))
}

/// All of standard input, trimmed.
fn read_stdin(environment: &mut TxToolEnvironment<'_>) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    environment
        .stdin
        .read_to_end(&mut bytes)
        .map_err(|_| "error reading stdin".to_owned())?;
    let start = bytes
        .iter()
        .position(|byte| !DEFAULT_WHITESPACE.contains(byte))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !DEFAULT_WHITESPACE.contains(byte))
        .map_or(start, |last| last + 1);
    Ok(bytes.get(start..end).unwrap_or_default().to_vec())
}

/// One command.
fn mutate_transaction(
    transaction: &mut Transaction,
    command: &str,
    value: &str,
    registers: &mut BTreeMap<String, JsonValue>,
    chain: ChainName,
) -> Result<(), String> {
    match command {
        "nversion" => mutate::set_version(transaction, value),
        "locktime" => mutate::set_lock_time(transaction, value),
        "replaceable" => mutate::opt_in_replacement(transaction, value),
        "delin" => mutate::delete_input(transaction, value),
        "in" => mutate::add_input(transaction, value),
        "delout" => mutate::delete_output(transaction, value),
        "outaddr" => mutate::add_address_output(transaction, value, chain),
        "outpubkey" => mutate::add_public_key_output(transaction, value),
        "outmultisig" => mutate::add_multisig_output(transaction, value),
        "outscript" => mutate::add_script_output(transaction, value),
        "outdata" => mutate::add_data_output(transaction, value),
        "sign" => sign::sign(transaction, value, registers, chain),
        "load" => load_register(registers, value),
        "set" => set_register(registers, value),
        _ => Err("unknown command".to_owned()),
    }
}

/// `NAME:VALUE` split at the first `:`, both non-empty.
fn register_parts<'text>(
    value: &'text str,
    message: &str,
) -> Result<(&'text str, &'text str), String> {
    match value.split_once(':') {
        Some((name, rest)) if !name.is_empty() && !rest.is_empty() => Ok((name, rest)),
        Some(_) | None => Err(message.to_owned()),
    }
}

fn set_register_json(
    registers: &mut BTreeMap<String, JsonValue>,
    name: &str,
    json: &[u8],
) -> Result<(), String> {
    let value = parse(json).ok_or_else(|| format!("Cannot parse JSON for key {name}"))?;
    registers.insert(name.to_owned(), value);
    Ok(())
}

/// `set=NAME:JSON`.
fn set_register(registers: &mut BTreeMap<String, JsonValue>, value: &str) -> Result<(), String> {
    let (name, json) = register_parts(value, "Register input requires NAME:VALUE")?;
    set_register_json(registers, name, json.as_bytes())
}

/// `load=NAME:FILENAME`.
fn load_register(registers: &mut BTreeMap<String, JsonValue>, value: &str) -> Result<(), String> {
    let (name, file_name) = register_parts(value, "Register load requires NAME:FILENAME")?;
    let mut file =
        held_files::open(file_name).map_err(|_| format!("Cannot open file {file_name}"))?;
    let mut json = Vec::new();
    file.read_to_end(&mut json)
        .map_err(|_| format!("Error reading file {file_name}"))?;
    set_register_json(registers, name, &json)
}

/// Hex, txid or JSON.
fn output_of(args: &ArgsManager, transaction: &Transaction, chain: ChainName) -> String {
    if args.get_bool_arg("-json", false) {
        let mut entry = transaction_json(transaction, None, TransactionDetail::Details, chain);
        push_transaction_hex(&mut entry, transaction);
        // The transaction as JSON, four spaces of indent.
        let value = JsonValue::from(&Json::Object(entry));
        return String::from_utf8_lossy(&value.write_pretty(JSON_INDENT_SPACES)).into_owned();
    }
    if args.get_bool_arg("-txid", false) {
        return transaction.txid().as_hash().to_display_hex();
    }
    hex_string(&transaction.encode(TransactionEncoding::WithWitness))
}
