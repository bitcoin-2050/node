//! A chain of one's own, described by a file ([`mod@file`]) that every one of its nodes has: its first block, the rules that
//! judge the others, its ports and its addresses. The file can name no chain that exists already, nor pass for one
//! ([`likeness`]).

pub mod file;
pub mod first_block;
pub mod likeness;
pub mod new_chain;
#[cfg(test)]
mod tests;

use std::hash::{Hash, Hasher};
use std::io::Read;
use std::path::Path;
use std::{fmt, io};

use bitcoin2050_consensus::{ChainParameters, NetworkParameters, OwnRulesError};
use bitcoin2050_p2p::network::{NetworkMagic, OwnNetwork};
use bitcoin2050_primitives::address::AddressPrefixes;
use bitcoin2050_primitives::{Block, BlockHash};
use bitcoin2050_utxo_store::held_files;

use crate::chain::ChainName;
use crate::rpc::json::hex_string;
use file::{ChainDescription, FileError, read_description};
use likeness::Likeness;

/// The largest file read: one that describes a chain is a hundred times smaller.
const LARGEST_FILE_BYTES: u64 = 64 * 1024;

/// A chain of one's own. It lives as long as the program, which follows one chain from its start to its end: a chain is
/// copied everywhere, and this one is as light to copy as those written in the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnChain(&'static ChainFacts);

/// What each layer of the node needs to know of it.
#[derive(Debug, PartialEq, Eq)]
struct ChainFacts {
    name: String,
    /// Its name with a space before it, as a heading writes it behind another word.
    spaced_name: String,
    directory: String,
    rpc_port: u16,
    parameters: ChainParameters,
    peer_network: OwnNetwork,
    address_prefixes: AddressPrefixes,
    first_block: Block,
}

impl Hash for OwnChain {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.peer_network.hash(state);
    }
}

impl OwnChain {
    /// The chain of the file at `path`.
    ///
    /// # Errors
    ///
    /// [`OwnChainError`]: a file that does not read, or that describes no chain that could be followed.
    pub fn read(path: &Path) -> Result<OwnChain, OwnChainError> {
        let text = read_text(path)?;
        let description = read_description(&text).map_err(OwnChainError::File)?;
        OwnChain::of_description(&description)
    }

    /// The chain that `description` describes, everything in it checked.
    ///
    /// # Errors
    ///
    /// [`OwnChainError`].
    pub fn of_description(description: &ChainDescription) -> Result<OwnChain, OwnChainError> {
        likeness::refuse_likeness(description).map_err(OwnChainError::Like)?;
        let rules =
            NetworkParameters::of_own_rules(description.rules).map_err(OwnChainError::Rules)?;
        let first_block = first_block::first_block_of(description);
        first_block::check_first_block(description, &rules, &first_block)?;
        let rules: &'static NetworkParameters = Box::leak(Box::new(rules));
        let seeds = leaked_texts(&description.seeds);
        let genesis_hash = first_block.header.block_hash();
        let parameters = ChainParameters::of_own_chain(rules, genesis_hash, description.port)
            .with_dns_seeds(seeds);
        likeness::refuse_message_start(parameters.message_start()).map_err(OwnChainError::Like)?;
        let facts = ChainFacts {
            name: description.name.clone(),
            spaced_name: format!(" {}", description.name),
            // The bytes come from all that judges a block: a file changed later finds no block of another chain there.
            directory: format!(
                "{}-{}",
                description.name,
                hex_string(&parameters.message_start())
            ),
            rpc_port: description.rpc_port,
            parameters,
            peer_network: OwnNetwork {
                magic: NetworkMagic::from_bytes(parameters.message_start()),
                genesis_header: first_block.header,
                proof_of_work_limit_big_endian: rules.proof_of_work_limit().to_big_endian_bytes(),
            },
            address_prefixes: AddressPrefixes {
                public_key_hash: description.addresses.public_key_hash,
                script_hash: description.addresses.script_hash,
                human_readable_part: String::leak(description.addresses.segwit.clone()),
            },
            first_block,
        };
        Ok(OwnChain(Box::leak(Box::new(facts))))
    }

    /// Its name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0.name.as_str()
    }

    /// The same behind a space, to follow another word in a heading.
    #[must_use]
    pub const fn name_after_a_space(self) -> &'static str {
        self.0.spaced_name.as_str()
    }

    /// The directory of its data, under the data directory.
    #[must_use]
    pub const fn directory(self) -> &'static str {
        self.0.directory.as_str()
    }

    /// The port of its commands.
    #[must_use]
    pub const fn rpc_port(self) -> u16 {
        self.0.rpc_port
    }

    /// Its parameters.
    #[must_use]
    pub const fn parameters(self) -> &'static ChainParameters {
        &self.0.parameters
    }

    /// The network its peers speak.
    #[must_use]
    pub const fn peer_network(self) -> &'static OwnNetwork {
        &self.0.peer_network
    }

    /// How its addresses are written.
    #[must_use]
    pub const fn address_prefixes(self) -> AddressPrefixes {
        self.0.address_prefixes
    }

    /// Its first block.
    #[must_use]
    pub const fn first_block(self) -> &'static Block {
        &self.0.first_block
    }

    /// The chain as the rest of the node names it.
    #[must_use]
    pub const fn chain(self) -> ChainName {
        ChainName::Own(self)
    }
}

/// The text of the file at `path`, whose length is checked as it is read.
fn read_text(path: &Path) -> Result<String, OwnChainError> {
    let mut text = String::new();
    let read = held_files::open(path).and_then(|file| {
        file.take(LARGEST_FILE_BYTES.saturating_add(1))
            .read_to_string(&mut text)
    });
    let byte_count = read.map_err(|error| OwnChainError::Unreadable { kind: error.kind() })?;
    if byte_count as u64 > LARGEST_FILE_BYTES {
        return Err(OwnChainError::TooLong);
    }
    Ok(text)
}

/// `texts` for the whole life of the program.
fn leaked_texts(texts: &[String]) -> &'static [&'static str] {
    let mut leaked: Vec<&'static str> = Vec::with_capacity(texts.len());
    for text in texts {
        leaked.push(String::leak(text.clone()));
    }
    Vec::leak(leaked)
}

/// Why a file is no chain to follow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnChainError {
    /// The system does not give the file.
    Unreadable {
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// A file far longer than any that describes a chain.
    TooLong,
    /// A line that does not read, or one that is missing.
    File(FileError),
    /// Something of a chain that exists already.
    Like(Likeness),
    /// Rules under which no chain goes on.
    Rules(OwnRulesError),
    /// The first block does not have the hash the file says: a line changed since it was made.
    AnotherFirstBlock {
        /// The hash that the lines give.
        computed: BlockHash,
    },
    /// The first block does not have the work that its own difficulty asks for.
    FirstBlockWithoutWork,
}

impl fmt::Display for OwnChainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OwnChainError::Unreadable { kind } => write!(formatter, "{kind}"),
            OwnChainError::TooLong => {
                formatter.write_str("too long a file for one that describes a chain")
            }
            OwnChainError::File(error) => write!(formatter, "{error}"),
            OwnChainError::Like(likeness) => write!(formatter, "{likeness}"),
            OwnChainError::Rules(error) => write!(formatter, "{error}"),
            OwnChainError::AnotherFirstBlock { computed } => write!(
                formatter,
                "its first block would be {}, not the genesis_hash written there: a line of it has changed, and a chain cannot change its first block. Take the file its other nodes have, or make another chain",
                computed.as_hash().to_display_hex()
            ),
            OwnChainError::FirstBlockWithoutWork => formatter.write_str(
                "its first block does not have the work that first_bits asks for: `bitcoin2050-util newchain` finds one that has it",
            ),
        }
    }
}

impl std::error::Error for OwnChainError {}
