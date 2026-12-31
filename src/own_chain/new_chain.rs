//! A new chain: its description, from the few things its maker chooses, and the work of its first block.

use std::fmt;

use bitcoin2050_consensus::{NetworkParameters, OwnRules};
use bitcoin2050_primitives::{BlockHash, Hash256};

use super::file::{
    AddressStarts, ChainDescription, FirstBlock, LONGEST_ADDRESS_START_BYTES, NAME_RULE,
    is_address_start, read_description, text_of, valid_message, valid_name,
};
use super::first_block::first_block_of;
use super::likeness::{is_known_address_start, is_known_port, refuse_likeness};
use super::{OwnChain, OwnChainError};
use crate::tools::util_tool::grind::grind_nonce;

/// The first difficulty of a new signet: about five million tries a block, a second or so for one processor.
const FIRST_BITS: u32 = 0x1e03_77ae;
/// Those of Bitcoin: ten minutes, two weeks, fifty coins, four years.
const SECONDS_BETWEEN_BLOCKS: u32 = 600;
const BLOCKS_BETWEEN_ADJUSTMENTS: u32 = 2_016;
const REWARD_SATS: u64 = 5_000_000_000;
const BLOCKS_BETWEEN_HALVINGS: u32 = 210_000;
/// The bytes that give addresses in `C…` for keys and in `S…` for scripts, which no known chain has.
const KEY_HASH_BYTE: u8 = 28;
const SCRIPT_HASH_BYTE: u8 = 63;
/// The start of segwit addresses when the name of the chain gives none.
const ADDRESS_START_WITHOUT_LETTERS: &str = "own";
/// Where the ports of new chains are: under those that systems give to outgoing connections.
const FIRST_PORT: u16 = 20_001;
const PORT_STEP: u16 = 4;
const PORT_CHOICES: u16 = 2_400;
/// The most tries a first block may ask for on average: an hour or so for one computer.
const MOST_TRIES_FOR_THE_FIRST_BLOCK: f64 = 1e11;
/// The tries that a difficulty of one asks for.
const TRIES_PER_DIFFICULTY: f64 = 4_294_967_296.0;

/// What the maker of a chain chooses; the rest is found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewChain {
    /// Its name.
    pub name: String,
    /// What its first block says.
    pub message: String,
    /// The time of its first block, in seconds since 1970.
    pub time: u32,
    /// The numbers that judge its blocks.
    pub rules: OwnRules,
    /// The port of its nodes.
    pub port: u16,
    /// The port of their commands.
    pub rpc_port: u16,
    /// How its addresses begin.
    pub addresses: AddressStarts,
}

impl NewChain {
    /// The chain `name`, made at `now`, with the numbers of Bitcoin and an easy first difficulty; its ports and the start of
    /// its addresses are drawn from its name.
    #[must_use]
    pub fn named(name: &str, now: u32) -> NewChain {
        let port = port_of_name(name);
        NewChain {
            name: name.to_owned(),
            message: format!("The first block of {name}"),
            time: now,
            rules: OwnRules {
                proof_of_work_limit_bits: FIRST_BITS,
                target_spacing_seconds: SECONDS_BETWEEN_BLOCKS,
                blocks_per_period: BLOCKS_BETWEEN_ADJUSTMENTS,
                first_subsidy_sats: REWARD_SATS,
                halving_interval_blocks: BLOCKS_BETWEEN_HALVINGS,
            },
            port,
            rpc_port: port.saturating_sub(1),
            addresses: AddressStarts {
                segwit: address_start_of_name(name),
                public_key_hash: KEY_HASH_BYTE,
                script_hash: SCRIPT_HASH_BYTE,
            },
        }
    }

    /// The file of the chain, its first block found by `task_count` threads. Everything is checked before the search
    /// starts, and the file is read back before it is given.
    ///
    /// # Errors
    ///
    /// [`NewChainError`].
    pub fn make(&self, task_count: u32) -> Result<(OwnChain, String), NewChainError> {
        self.check()?;
        let mut description = self.before_the_search();
        loop {
            let header = first_block_of(&description).header;
            if let Some(nonce) = grind_nonce(&header, task_count) {
                description.first_block.nonce = nonce;
                break;
            }
            // Every nonce was tried: another second makes another header.
            description.first_block.time = description.first_block.time.saturating_add(1);
        }
        description.first_block.hash = first_block_of(&description).header.block_hash();
        let text = text_of(&description);
        let read_back = read_description(&text)
            .map_err(|error| NewChainError::Refused(OwnChainError::File(error)))?;
        if read_back != description {
            return Err(NewChainError::NotReadBack);
        }
        let chain = OwnChain::of_description(&read_back).map_err(NewChainError::Refused)?;
        Ok((chain, text))
    }

    fn check(&self) -> Result<(), NewChainError> {
        if valid_name(&self.name).is_none() {
            return Err(NewChainError::Name);
        }
        if valid_message(&self.message).is_none() {
            return Err(NewChainError::Message);
        }
        if !is_address_start(&self.addresses.segwit) {
            return Err(NewChainError::AddressStart);
        }
        NetworkParameters::of_own_rules(self.rules)
            .map_err(|error| NewChainError::Refused(OwnChainError::Rules(error)))?;
        if average_tries(self.rules.proof_of_work_limit_bits) > MOST_TRIES_FOR_THE_FIRST_BLOCK {
            return Err(NewChainError::FirstBlockTooHard);
        }
        refuse_likeness(&self.before_the_search())
            .map_err(|likeness| NewChainError::Refused(OwnChainError::Like(likeness)))
    }

    /// The description as long as nothing is found for the first block.
    fn before_the_search(&self) -> ChainDescription {
        ChainDescription {
            name: self.name.clone(),
            first_block: FirstBlock {
                message: self.message.clone(),
                time: self.time,
                nonce: 0,
                hash: BlockHash::default(),
            },
            rules: self.rules,
            port: self.port,
            rpc_port: self.rpc_port,
            addresses: self.addresses.clone(),
            seeds: Vec::new(),
        }
    }
}

/// The tries that a block of the difficulty `bits` takes on average.
#[must_use]
pub fn average_tries(bits: u32) -> f64 {
    bitcoin2050_consensus::difficulty_of(bits) * TRIES_PER_DIFFICULTY
}

/// A port drawn from the name, so that two chains on one computer seldom meet; no known chain has it.
fn port_of_name(name: &str) -> u16 {
    let digest = Hash256::double_sha256(name.as_bytes());
    let [low, high, ..] = *digest.as_bytes();
    let choice = u16::from_le_bytes([low, high]) % PORT_CHOICES;
    let mut port = FIRST_PORT.saturating_add(choice.saturating_mul(PORT_STEP));
    while [port.saturating_sub(1), port, port.saturating_add(1)]
        .into_iter()
        .any(is_known_port)
    {
        port = port.saturating_add(PORT_STEP);
    }
    port
}

/// The letters of the name, or `own` when they are too few or are those of a known chain.
fn address_start_of_name(name: &str) -> String {
    let letters = name.chars().filter(char::is_ascii_lowercase);
    let start: String = letters.take(LONGEST_ADDRESS_START_BYTES).collect();
    if start.is_empty() || is_known_address_start(&start) {
        return ADDRESS_START_WITHOUT_LETTERS.to_owned();
    }
    start
}

/// Why a chain cannot be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewChainError {
    /// A name that no chain may have.
    Name,
    /// A message that no first block may say.
    Message,
    /// A start that no address may have.
    AddressStart,
    /// A first difficulty at which the first block itself would take too long.
    FirstBlockTooHard,
    /// What any file of a chain is refused for.
    Refused(OwnChainError),
    /// The file would not say what was asked.
    NotReadBack,
}

impl fmt::Display for NewChainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NewChainError::Name => write!(formatter, "the name: {NAME_RULE}"),
            NewChainError::Message => {
                formatter.write_str("the message of the first block: one line of 1 to 80 bytes")
            }
            NewChainError::AddressStart => {
                formatter.write_str("the start of the addresses: from 1 to 10 small letters")
            }
            NewChainError::FirstBlockTooHard => formatter.write_str(
                "the first difficulty is so high that the first block alone would take hours: start lower, it adjusts by itself",
            ),
            NewChainError::Refused(error) => write!(formatter, "{error}"),
            NewChainError::NotReadBack => {
                formatter.write_str("the file would not read back as it was asked")
            }
        }
    }
}

impl std::error::Error for NewChainError {}
