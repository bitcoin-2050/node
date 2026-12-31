//! The file of a chain: one `name=value` a line, `#` for a comment. Every line that judges a block must be there, and no
//! other: a number left out, or misspelt, would make a node leave the chain at some block, long after its start.

use std::collections::BTreeMap;
use std::fmt;

use bitcoin2050_consensus::OwnRules;
use bitcoin2050_primitives::{BlockHash, SerializedAmount};

use crate::peer_directions::NodeToDial;

/// The longest name of a chain, which names a directory too.
pub const LONGEST_NAME_BYTES: usize = 20;
/// The longest message of a first block: with what stands before it, the first input stays under the hundred bytes that
/// the rules allow it.
pub const LONGEST_MESSAGE_BYTES: usize = 80;
/// The longest start of a segwit address.
pub const LONGEST_ADDRESS_START_BYTES: usize = 10;

/// The lines of the file, in the order they are written.
const NAME: &str = "name";
const GENESIS_MESSAGE: &str = "genesis_message";
const GENESIS_TIME: &str = "genesis_time";
const GENESIS_NONCE: &str = "genesis_nonce";
const GENESIS_HASH: &str = "genesis_hash";
const FIRST_BITS: &str = "first_bits";
const SECONDS_BETWEEN_BLOCKS: &str = "seconds_between_blocks";
const BLOCKS_BETWEEN_ADJUSTMENTS: &str = "blocks_between_adjustments";
const REWARD: &str = "reward";
const BLOCKS_BETWEEN_HALVINGS: &str = "blocks_between_halvings";
const PORT: &str = "port";
const RPC_PORT: &str = "rpc_port";
const ADDRESS_START: &str = "address_start";
const KEY_HASH_BYTE: &str = "key_hash_address_byte";
const SCRIPT_HASH_BYTE: &str = "script_hash_address_byte";
const SEED: &str = "seed";

/// Every line there may be; all but the seeds are asked for.
const LINES: [&str; 16] = [
    NAME,
    GENESIS_MESSAGE,
    GENESIS_TIME,
    GENESIS_NONCE,
    GENESIS_HASH,
    FIRST_BITS,
    SECONDS_BETWEEN_BLOCKS,
    BLOCKS_BETWEEN_ADJUSTMENTS,
    REWARD,
    BLOCKS_BETWEEN_HALVINGS,
    PORT,
    RPC_PORT,
    ADDRESS_START,
    KEY_HASH_BYTE,
    SCRIPT_HASH_BYTE,
    SEED,
];

/// The first block of a chain, as its file describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstBlock {
    /// What its coinbase says.
    pub message: String,
    /// Its time, in seconds since 1970.
    pub time: u32,
    /// The nonce found for it.
    pub nonce: u32,
    /// Its hash, which shows a line changed since.
    pub hash: BlockHash,
}

/// How the addresses of a chain begin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressStarts {
    /// Those of a witness program: `my` gives `my1…`.
    pub segwit: String,
    /// The byte before the hash of a key.
    pub public_key_hash: u8,
    /// The byte before the hash of a script.
    pub script_hash: u8,
}

/// What the file says, each line read alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainDescription {
    /// Its name.
    pub name: String,
    /// Its first block.
    pub first_block: FirstBlock,
    /// The numbers that judge its blocks.
    pub rules: OwnRules,
    /// Where its nodes listen to each other.
    pub port: u16,
    /// Where they take commands.
    pub rpc_port: u16,
    /// How its addresses begin.
    pub addresses: AddressStarts,
    /// Where to look for the first peers, `host[:port]`.
    pub seeds: Vec<String>,
}

/// Why the file does not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileError {
    /// A line that is no `name=value`.
    NotASetting {
        /// The line, from 1.
        line: usize,
    },
    /// A name that no line has.
    Unknown {
        /// The line, from 1.
        line: usize,
        /// The name.
        name: String,
    },
    /// A name given twice.
    Repeated {
        /// The line, from 1.
        line: usize,
        /// The name.
        name: &'static str,
    },
    /// A name that is not there.
    Missing {
        /// The name.
        name: &'static str,
    },
    /// A value that the line cannot have.
    Invalid {
        /// The name.
        name: &'static str,
        /// The value.
        value: String,
        /// What it must be.
        expected: String,
    },
}

impl fmt::Display for FileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FileError::NotASetting { line } => {
                write!(formatter, "line {line} is not a name, `=` and a value")
            }
            FileError::Unknown { line, name } => {
                write!(formatter, "line {line}: a chain has no `{name}`")
            }
            FileError::Repeated { line, name } => {
                write!(formatter, "line {line}: `{name}` is there already")
            }
            FileError::Missing { name } => write!(
                formatter,
                "the line `{name}=` is missing: the nodes of a chain must all have the same"
            ),
            FileError::Invalid {
                name,
                value,
                expected,
            } => write!(formatter, "{name}={value}: {expected}"),
        }
    }
}

impl std::error::Error for FileError {}

/// The values of the file, under the names of [`LINES`].
struct Values<'text> {
    by_name: BTreeMap<&'static str, Vec<&'text str>>,
}

impl<'text> Values<'text> {
    fn of_text(text: &'text str) -> Result<Values<'text>, FileError> {
        let mut by_name: BTreeMap<&'static str, Vec<&str>> = BTreeMap::new();
        for (index, whole_line) in text.lines().enumerate() {
            let line = index.saturating_add(1);
            let content = whole_line.trim();
            if content.is_empty() || content.starts_with('#') {
                continue;
            }
            let (written_name, value) = content
                .split_once('=')
                .ok_or(FileError::NotASetting { line })?;
            let written_name = written_name.trim();
            let known = LINES.into_iter().find(|name| *name == written_name);
            let name = known.ok_or_else(|| FileError::Unknown {
                line,
                name: written_name.to_owned(),
            })?;
            let values = by_name.entry(name).or_default();
            if name != SEED && !values.is_empty() {
                return Err(FileError::Repeated { line, name });
            }
            values.push(value.trim());
        }
        Ok(Values { by_name })
    }

    fn one(&self, name: &'static str) -> Result<&'text str, FileError> {
        let values = self.by_name.get(name).map_or(&[][..], Vec::as_slice);
        values.first().copied().ok_or(FileError::Missing { name })
    }

    /// The value of `name`, read by `read`, which says what it must be when it is not.
    fn read<Value>(
        &self,
        name: &'static str,
        expected: &str,
        read: impl Fn(&str) -> Option<Value>,
    ) -> Result<Value, FileError> {
        let value = self.one(name)?;
        read(value).ok_or_else(|| FileError::Invalid {
            name,
            value: value.to_owned(),
            expected: expected.to_owned(),
        })
    }

    fn number<Number: std::str::FromStr>(&self, name: &'static str) -> Result<Number, FileError> {
        self.read(name, NUMBER_RULE, number_of_text)
    }
}

/// The chain that `text` describes.
///
/// # Errors
///
/// [`FileError`].
pub fn read_description(text: &str) -> Result<ChainDescription, FileError> {
    let values = Values::of_text(text)?;
    Ok(ChainDescription {
        name: values.read(NAME, NAME_RULE, valid_name)?,
        first_block: FirstBlock {
            message: values.read(
                GENESIS_MESSAGE,
                "from 1 to 80 bytes are expected",
                valid_message,
            )?,
            time: values.number(GENESIS_TIME)?,
            nonce: values.number(GENESIS_NONCE)?,
            hash: values.read(
                GENESIS_HASH,
                "64 hexadecimal digits are expected",
                number_of_text,
            )?,
        },
        rules: read_rules(&values)?,
        port: values.number(PORT)?,
        rpc_port: values.number(RPC_PORT)?,
        addresses: AddressStarts {
            segwit: values.read(
                ADDRESS_START,
                "from 1 to 10 small letters are expected",
                valid_address_start,
            )?,
            public_key_hash: values.number(KEY_HASH_BYTE)?,
            script_hash: values.number(SCRIPT_HASH_BYTE)?,
        },
        seeds: read_seeds(&values)?,
    })
}

fn read_rules(values: &Values<'_>) -> Result<OwnRules, FileError> {
    Ok(OwnRules {
        proof_of_work_limit_bits: values.read(FIRST_BITS, BITS_RULE, bits_of_text)?,
        target_spacing_seconds: values.number(SECONDS_BETWEEN_BLOCKS)?,
        blocks_per_period: values.number(BLOCKS_BETWEEN_ADJUSTMENTS)?,
        first_subsidy_sats: values.read(REWARD, COINS_RULE, sats_of_text)?,
        halving_interval_blocks: values.number(BLOCKS_BETWEEN_HALVINGS)?,
    })
}

/// The seeds, each one a node that could be asked: one that could not would only show as a node that finds nobody.
fn read_seeds(values: &Values<'_>) -> Result<Vec<String>, FileError> {
    let port = values.number(PORT)?;
    let written = values.by_name.get(SEED).map_or(&[][..], Vec::as_slice);
    let mut seeds = Vec::with_capacity(written.len());
    for seed in written {
        if NodeToDial::parse(seed, port).is_none() {
            return Err(FileError::Invalid {
                name: SEED,
                value: (*seed).to_owned(),
                expected: SEED_RULE.to_owned(),
            });
        }
        seeds.push((*seed).to_owned());
    }
    Ok(seeds)
}

/// What a name must be.
pub const NAME_RULE: &str =
    "from 1 to 20 small letters, digits and dashes are expected, the first one a letter";

/// `text`, if a chain may have that name: it names a directory and a section of `bitcoin.conf`.
#[must_use]
pub fn valid_name(text: &str) -> Option<String> {
    let is_of_a_name =
        |letter: char| letter.is_ascii_lowercase() || letter.is_ascii_digit() || letter == '-';
    let starts_with_a_letter = text.starts_with(|letter: char| letter.is_ascii_lowercase());
    let is_valid =
        starts_with_a_letter && text.len() <= LONGEST_NAME_BYTES && text.chars().all(is_of_a_name);
    is_valid.then(|| text.to_owned())
}

/// `text`, if a first block may say it. The file must give it back as it is: no end of line, no space around.
#[must_use]
pub fn valid_message(text: &str) -> Option<String> {
    let is_valid = !text.is_empty()
        && text.len() <= LONGEST_MESSAGE_BYTES
        && text.trim() == text
        && !text.contains(['\n', '\r']);
    is_valid.then(|| text.to_owned())
}

/// `text`, if segwit addresses may begin with it.
fn valid_address_start(text: &str) -> Option<String> {
    is_address_start(text).then(|| text.to_owned())
}

/// Whether segwit addresses may begin with `text`: letters alone, since the digit `1` ends this part.
#[must_use]
pub fn is_address_start(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= LONGEST_ADDRESS_START_BYTES
        && text.chars().all(|letter| letter.is_ascii_lowercase())
}

/// What a seed must be.
const SEED_RULE: &str =
    "the name or the address of a node is expected, `:` and a port after it if it has another";
/// What a number must be.
pub const NUMBER_RULE: &str = "a whole number that fits is expected";
/// What a reward must be.
pub const COINS_RULE: &str =
    "a number of coins is expected, 21 million at most, with eight decimals at most";
/// What a difficulty must be.
pub const BITS_RULE: &str = "the difficulty of a header, eight hexadecimal digits, is expected";

/// The number, or the hash, that `text` writes.
#[must_use]
pub fn number_of_text<Number: std::str::FromStr>(text: &str) -> Option<Number> {
    text.parse().ok()
}

/// The satoshis of a number of coins.
#[must_use]
pub fn sats_of_text(text: &str) -> Option<u64> {
    let amount = SerializedAmount::parse_payment(text).ok()?;
    u64::try_from(amount.0).ok()
}

/// `sats` as a number of coins; more than an amount may be cannot be written, and no rules have it.
fn text_of_sats(sats: u64) -> String {
    SerializedAmount(i64::try_from(sats).unwrap_or(i64::MAX)).to_decimal()
}

/// The difficulty as a header writes it.
#[must_use]
pub fn bits_of_text(text: &str) -> Option<u32> {
    let has_eight_digits = text.len() == 8 && text.chars().all(|digit| digit.is_ascii_hexdigit());
    has_eight_digits.then(|| u32::from_str_radix(text, 16).ok())?
}

/// The file of `description`, which [`read_description`] reads back.
#[must_use]
pub fn text_of(description: &ChainDescription) -> String {
    let ChainDescription {
        name,
        first_block,
        rules,
        port,
        rpc_port,
        addresses,
        seeds,
    } = description;
    let mut text = format!(
        "# The chain {name}. Every one of its nodes needs this same file: -chainfile=<this file>.\n\
         \n\
         {NAME}={name}\n\
         \n\
         # Its first block. Changed, it is another chain.\n\
         {GENESIS_MESSAGE}={}\n{GENESIS_TIME}={}\n{GENESIS_NONCE}={}\n{GENESIS_HASH}={}\n\
         \n\
         # What judges its blocks. A number changed here makes another chain too: its nodes do not speak to the others.\n\
         {FIRST_BITS}={:08x}\n{SECONDS_BETWEEN_BLOCKS}={}\n{BLOCKS_BETWEEN_ADJUSTMENTS}={}\n{REWARD}={}\n{BLOCKS_BETWEEN_HALVINGS}={}\n\
         \n\
         # Where its nodes listen, and how its addresses begin.\n\
         {PORT}={port}\n{RPC_PORT}={rpc_port}\n{ADDRESS_START}={}\n{KEY_HASH_BYTE}={}\n{SCRIPT_HASH_BYTE}={}\n\
         \n\
         # Nodes to ask first, one a line: {SEED}=203.0.113.7:{port}\n",
        first_block.message,
        first_block.time,
        first_block.nonce,
        first_block.hash.as_hash().to_display_hex(),
        rules.proof_of_work_limit_bits,
        rules.target_spacing_seconds,
        rules.blocks_per_period,
        text_of_sats(rules.first_subsidy_sats),
        rules.halving_interval_blocks,
        addresses.segwit,
        addresses.public_key_hash,
        addresses.script_hash,
    );
    for seed in seeds {
        for part in [SEED, "=", seed, "\n"] {
            text.push_str(part);
        }
    }
    text
}
