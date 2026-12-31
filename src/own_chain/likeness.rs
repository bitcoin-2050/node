//! What a chain of one's own may not take from those that exist: a file may neither name one of them, nor pass for one, by
//! its ports, its addresses, its first block or the bytes its messages start with.

use std::collections::BTreeSet;
use std::fmt;

use bitcoin2050_primitives::address::{AddressPrefixes, encode_base58_check_bytes};

use super::file::ChainDescription;
use crate::chain::ChainName;
use crate::settings::data_directory::default_rpc_port;

/// The names by which the known chains go, here and elsewhere.
const KNOWN_NAMES: [&str; 11] = [
    "bitcoin", "btc", "main", "mainnet", "regtest", "signet", "test", "testnet", "testnet3",
    "testnet4", "xbt",
];
/// The letters that the known chains' addresses of keys and scripts begin with.
const KNOWN_FIRST_LETTERS: [char; 5] = ['1', '2', '3', 'm', 'n'];
/// The lowest port a program may take without more rights.
const LOWEST_PORT: u16 = 1_024;
/// The bytes of the hash of a key or of a script in an address.
const ADDRESS_HASH_BYTES: usize = 20;
/// Between two hashes tried for their first letter: no letter holds for fewer values of the first byte.
const FIRST_HASH_BYTE_STEP: usize = 8;

/// What a file takes from a chain that exists, or cannot have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Likeness {
    /// The name of a known chain.
    Name {
        /// The name.
        name: String,
    },
    /// A port of a known chain, or the one it keeps for Tor.
    Port {
        /// The port.
        port: u16,
    },
    /// A port too low, or the two ports of the chain on one another.
    PortsUnusable {
        /// That of its peers.
        port: u16,
        /// That of its commands.
        rpc_port: u16,
    },
    /// The start of a known chain's segwit addresses.
    SegwitStart {
        /// The start.
        start: String,
    },
    /// A byte that gives addresses with the first letter of a known chain's.
    AddressByte {
        /// The byte.
        byte: u8,
        /// The letter.
        letter: char,
    },
    /// The same byte for the addresses of keys and of scripts.
    SameAddressBytes {
        /// The byte.
        byte: u8,
    },
    /// The first bytes of a known chain's messages: one chance in a thousand million.
    MessageStart,
}

impl fmt::Display for Likeness {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Likeness::Name { name } => {
                write!(formatter, "`{name}` is the name of a chain that exists already")
            }
            Likeness::Port { port } => {
                write!(formatter, "the port {port} is that of a chain that exists already")
            }
            Likeness::PortsUnusable { port, rpc_port } => write!(
                formatter,
                "the ports {port} and {rpc_port} do not go together: both from {LOWEST_PORT} on, different, and {port} + 1 is kept for Tor"
            ),
            Likeness::SegwitStart { start } => write!(
                formatter,
                "addresses in `{start}1…` are those of a chain that exists already"
            ),
            Likeness::AddressByte { byte, letter } => write!(
                formatter,
                "the byte {byte} gives addresses in `{letter}…`, as on a chain that exists already"
            ),
            Likeness::SameAddressBytes { byte } => write!(
                formatter,
                "the byte {byte} begins the addresses of keys and those of scripts: nobody could tell them apart"
            ),
            Likeness::MessageStart => formatter.write_str(
                "its messages would start as those of a chain that exists already: another message in its first block changes them",
            ),
        }
    }
}

impl std::error::Error for Likeness {}

/// Refuses a description that takes anything from a chain that exists.
///
/// # Errors
///
/// The first [`Likeness`] found.
pub fn refuse_likeness(description: &ChainDescription) -> Result<(), Likeness> {
    if KNOWN_NAMES.contains(&description.name.as_str()) {
        let name = description.name.clone();
        return Err(Likeness::Name { name });
    }
    refuse_ports(description.port, description.rpc_port)?;
    refuse_addresses(description)
}

/// Refuses the first bytes of a known chain's messages.
///
/// # Errors
///
/// [`Likeness::MessageStart`].
pub fn refuse_message_start(message_start: [u8; 4]) -> Result<(), Likeness> {
    let is_known = ChainName::ALL
        .iter()
        .any(|chain| chain.parameters().message_start() == message_start);
    if is_known {
        Err(Likeness::MessageStart)
    } else {
        Ok(())
    }
}

fn refuse_ports(port: u16, rpc_port: u16) -> Result<(), Likeness> {
    let port_for_tor = port.checked_add(1);
    let are_usable = port >= LOWEST_PORT
        && rpc_port >= LOWEST_PORT
        && port != rpc_port
        && port_for_tor.is_some_and(|for_tor| for_tor != rpc_port);
    if !are_usable {
        return Err(Likeness::PortsUnusable { port, rpc_port });
    }
    for taken in [Some(port), port_for_tor, Some(rpc_port)]
        .into_iter()
        .flatten()
    {
        if is_known_port(taken) {
            return Err(Likeness::Port { port: taken });
        }
    }
    Ok(())
}

/// Whether a node of a known chain listens there by default: for its peers, for those of Tor, or for commands.
#[must_use]
pub fn is_known_port(port: u16) -> bool {
    let mut known = Vec::new();
    for chain in ChainName::ALL {
        let peer_port = chain.default_port();
        known.extend([
            peer_port,
            peer_port.saturating_add(1),
            default_rpc_port(chain),
        ]);
    }
    known.contains(&port)
}

/// Whether the segwit addresses of a known chain begin with `start`.
#[must_use]
pub fn is_known_address_start(start: &str) -> bool {
    let known_chains = [
        AddressPrefixes::MAINNET,
        AddressPrefixes::TEST_CHAINS,
        AddressPrefixes::REGTEST,
    ];
    known_chains
        .iter()
        .any(|prefixes| prefixes.human_readable_part == start)
}

fn refuse_addresses(description: &ChainDescription) -> Result<(), Likeness> {
    let addresses = &description.addresses;
    if is_known_address_start(&addresses.segwit) {
        let start = addresses.segwit.clone();
        return Err(Likeness::SegwitStart { start });
    }
    for byte in [addresses.public_key_hash, addresses.script_hash] {
        let letters = first_letters(byte);
        if let Some(letter) = letters
            .into_iter()
            .find(|letter| KNOWN_FIRST_LETTERS.contains(letter))
        {
            return Err(Likeness::AddressByte { byte, letter });
        }
    }
    if addresses.public_key_hash == addresses.script_hash {
        let byte = addresses.script_hash;
        return Err(Likeness::SameAddressBytes { byte });
    }
    Ok(())
}

/// The letters that the addresses of `byte` begin with. The lowest hash and the highest do not tell them all: an address of
/// 33 letters begins with any of twenty or so, each for eleven values of the first byte of the hash at the least.
#[must_use]
pub fn first_letters(byte: u8) -> BTreeSet<char> {
    let mut letters = BTreeSet::new();
    let first_hash_bytes = (0..=u8::MAX).step_by(FIRST_HASH_BYTE_STEP);
    let hashes = first_hash_bytes.map(|first_hash_byte| {
        let mut hash = [0x00; ADDRESS_HASH_BYTES];
        hash[0] = first_hash_byte;
        hash
    });
    for hash in hashes.chain([[0xff; ADDRESS_HASH_BYTES]]) {
        let mut payload = vec![byte];
        payload.extend_from_slice(&hash);
        letters.extend(encode_base58_check_bytes(&payload).chars().next());
    }
    letters
}
