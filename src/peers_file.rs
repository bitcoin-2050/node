//! The peers file: the strangers' addresses of the node's book, written at shutdown and read back
//! at start.

use std::fmt;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_primitives::Hash256;
use bitcoin2050_utxo_store::held_files;

use crate::address::{
    AddressEncoding, AddressMessage, AddressMessageError, GossipedAddress,
    MAX_ADDRESSES_PER_MESSAGE,
};
use crate::address_book::MAX_CANDIDATE_ADDRESSES;
use crate::clock::seconds_now;
use crate::handshake::REQUIRED_PEER_SERVICES;
use crate::peer_endpoint::PeerEndpoint;
use crate::storage::flat_files::{FileError, FileOperation, file_error};

/// The peers file's name, in the directory of the state file: the name.
pub const PEERS_FILE_NAME: &str = "peers.dat";
/// The version of the format this module writes.
pub const PEERS_FILE_VERSION: u8 = 1;
/// The bytes of the network magic at the start.
const MAGIC_BYTES: usize = 4;
const VERSION_BYTES: usize = 1;
const CHUNK_COUNT_BYTES: usize = 4;
/// The bytes of the checksum at the end.
const CHECKSUM_BYTES: usize = 32;
/// The most chunks a file of the book's capacity needs.
const MAX_CHUNKS: usize = MAX_CANDIDATE_ADDRESSES.div_ceil(MAX_ADDRESSES_PER_MESSAGE);

/// An address the peers file keeps.
pub trait KeptAddress {
    /// The address as the file holds it. `seen_at_seconds` is for one whose last sight nobody
    /// noted: the others keep their own, since one time given to all would be a mark by which the
    /// addresses told on two networks show they come from one node.
    fn as_kept(&self, seen_at_seconds: u32) -> GossipedAddress;
}

impl KeptAddress for GossipedAddress {
    fn as_kept(&self, _seen_at_seconds: u32) -> GossipedAddress {
        self.clone()
    }
}

impl KeptAddress for PeerEndpoint {
    fn as_kept(&self, seen_at_seconds: u32) -> GossipedAddress {
        GossipedAddress {
            time_seconds: seen_at_seconds,
            services: REQUIRED_PEER_SERVICES,
            address: self.network_address(),
            port: self.port(),
        }
    }
}

impl KeptAddress for SocketAddr {
    fn as_kept(&self, seen_at_seconds: u32) -> GossipedAddress {
        PeerEndpoint::from(*self).as_kept(seen_at_seconds)
    }
}

/// Why the peers file could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeersFileError {
    /// The file system refused an operation.
    File(FileError),
    /// The file is shorter than its fixed parts.
    Truncated { length_bytes: usize },
    /// The file belongs to another chain.
    WrongMagic {
        /// The magic found.
        found: [u8; MAGIC_BYTES],
    },
    /// The file is of a version this node does not read.
    UnknownVersion {
        /// The version found.
        found: u8,
    },
    /// The checksum does not match the content: the file is damaged.
    ChecksumMismatch,
    /// More chunks than the book could ever fill.
    TooManyChunks {
        /// The count found.
        chunk_count: u32,
    },
    /// A chunk does not decode as an `addrv2` payload.
    Chunk(AddressMessageError),
    /// A chunk decodes, but not from canonical bytes: its encoding differs.
    NonCanonicalChunk {
        /// The chunk's position.
        chunk_position: usize,
    },
    /// Bytes are left between the last chunk and the checksum.
    TrailingBytes {
        /// How many.
        byte_count: usize,
    },
}

impl PeersFileError {
    /// The reason, then what the operator does of a file that does not read; the reason alone when the system refuses it.
    pub(crate) fn with_its_remedy(&self) -> String {
        if matches!(self, PeersFileError::File(_)) {
            return self.to_string();
        }
        format!(
            "{self}. Delete {PEERS_FILE_NAME}, or move it out of the data directory, and start again: it holds nothing but the addresses of other nodes, and the node finds others"
        )
    }
}

impl fmt::Display for PeersFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeersFileError::File(file_error) => write!(formatter, "peers file: {file_error}"),
            PeersFileError::Truncated { length_bytes } => {
                write!(formatter, "peers file: only {length_bytes} bytes")
            }
            PeersFileError::WrongMagic { found } => {
                write!(formatter, "peers file: magic {found:02x?} of another chain")
            }
            PeersFileError::UnknownVersion { found } => {
                write!(formatter, "peers file: unknown version {found}")
            }
            PeersFileError::ChecksumMismatch => {
                formatter.write_str("peers file: the checksum does not match")
            }
            PeersFileError::TooManyChunks { chunk_count } => {
                write!(
                    formatter,
                    "peers file: {chunk_count} chunks, more than any book"
                )
            }
            PeersFileError::Chunk(address_error) => {
                write!(formatter, "peers file: {address_error}")
            }
            PeersFileError::NonCanonicalChunk { chunk_position } => {
                write!(
                    formatter,
                    "peers file: chunk {chunk_position} is not canonical"
                )
            }
            PeersFileError::TrailingBytes { byte_count } => {
                write!(
                    formatter,
                    "peers file: {byte_count} bytes after the last chunk"
                )
            }
        }
    }
}

impl std::error::Error for PeersFileError {}

/// The peers file in `directory`.
#[must_use]
pub fn peers_file_path(directory: &Path) -> PathBuf {
    directory.join(PEERS_FILE_NAME)
}

/// Writes `addresses` to the peers file at `path` for the chain of `magic`: a temporary file
/// synced, then renamed over the old one.
///
/// # Errors
///
/// [`PeersFileError::File`]: the file system refused; the old file is then unchanged.
pub fn write_peers_file(
    path: &Path,
    magic: NetworkMagic,
    addresses: &[impl KeptAddress],
) -> Result<(), PeersFileError> {
    let contents = encode_peers_file(magic, addresses, seconds_now());
    replace_file(path, &contents).map_err(PeersFileError::File)
}

/// Writes `contents` at `path`: a temporary file synced, then renamed over the old one, unchanged when the file system refuses.
pub(crate) fn replace_file(path: &Path, contents: &[u8]) -> Result<(), FileError> {
    let temporary_path = temporary_path_of(path);
    write_synced(&temporary_path, contents).inspect_err(|_| {
        // The temporary file of a failed write is of no use
        held_files::remove_file(&temporary_path).ok();
    })?;
    held_files::rename(&temporary_path, path)
        .map_err(|error| file_error(path, FileOperation::Rename, &error))
}

/// The addresses of the peers file at `path`, for the chain of `magic`; none when the file is
/// absent.
///
/// # Errors
///
/// [`PeersFileError`]: the file could not be read, or fails a check.
pub fn read_peers_file(
    path: &Path,
    magic: NetworkMagic,
) -> Result<Vec<GossipedAddress>, PeersFileError> {
    let contents = match held_files::read(path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(PeersFileError::File(file_error(
                path,
                FileOperation::Read,
                &error,
            )));
        }
    };
    decode_peers_file(&contents, magic)
}

/// The bytes of a peers file holding `addresses`; those that come without the time they were last
/// seen are said seen at `seen_at_seconds`.
#[must_use]
pub fn encode_peers_file(
    magic: NetworkMagic,
    addresses: &[impl KeptAddress],
    seen_at_seconds: u32,
) -> Vec<u8> {
    let mut contents = Vec::new();
    contents.extend_from_slice(magic.as_bytes());
    contents.push(PEERS_FILE_VERSION);
    let chunks = addresses.chunks(MAX_ADDRESSES_PER_MESSAGE);
    let chunk_count = u32::try_from(chunks.len()).unwrap_or(u32::MAX);
    contents.extend_from_slice(&chunk_count.to_le_bytes());
    for chunk in chunks {
        contents.extend_from_slice(&encode_chunk(chunk, seen_at_seconds));
    }
    let checksum = Hash256::double_sha256(&contents);
    contents.extend_from_slice(checksum.as_bytes());
    contents
}

/// The addresses of the peers file `contents`, for the chain of `magic`.
///
/// # Errors
///
/// [`PeersFileError`]: the first check the bytes fail.
pub fn decode_peers_file(
    contents: &[u8],
    magic: NetworkMagic,
) -> Result<Vec<GossipedAddress>, PeersFileError> {
    let body = checked_body(contents, magic)?;
    let (count_bytes, mut chunks_bytes) =
        body.split_at_checked(CHUNK_COUNT_BYTES)
            .ok_or(PeersFileError::Truncated {
                length_bytes: contents.len(),
            })?;
    let chunk_count = u32::from_le_bytes(fixed_bytes(count_bytes, contents.len())?);
    let chunk_total = usize::try_from(chunk_count).unwrap_or(usize::MAX);
    if chunk_total > MAX_CHUNKS {
        return Err(PeersFileError::TooManyChunks { chunk_count });
    }
    let mut addresses = Vec::new();
    for chunk_position in 0..chunk_total {
        let (chunk_addresses, rest) = decode_chunk(chunks_bytes, chunk_position)?;
        addresses.extend(chunk_addresses);
        chunks_bytes = rest;
    }
    if !chunks_bytes.is_empty() {
        return Err(PeersFileError::TrailingBytes {
            byte_count: chunks_bytes.len(),
        });
    }
    Ok(addresses)
}

/// The bytes between the version and the checksum, once the magic, the version and the checksum are
/// checked.
fn checked_body(contents: &[u8], magic: NetworkMagic) -> Result<&[u8], PeersFileError> {
    let truncated = PeersFileError::Truncated {
        length_bytes: contents.len(),
    };
    let checksum_start = contents
        .len()
        .checked_sub(CHECKSUM_BYTES)
        .ok_or(truncated.clone())?;
    let (hashed, checksum) = contents
        .split_at_checked(checksum_start)
        .ok_or(truncated.clone())?;
    let (magic_bytes, after_magic) = hashed
        .split_at_checked(MAGIC_BYTES)
        .ok_or(truncated.clone())?;
    let found_magic: [u8; MAGIC_BYTES] = fixed_bytes(magic_bytes, contents.len())?;
    if &found_magic != magic.as_bytes() {
        return Err(PeersFileError::WrongMagic { found: found_magic });
    }
    let (version_bytes, body) = after_magic
        .split_at_checked(VERSION_BYTES)
        .ok_or(truncated)?;
    let [found_version] = fixed_bytes(version_bytes, contents.len())?;
    if found_version != PEERS_FILE_VERSION {
        return Err(PeersFileError::UnknownVersion {
            found: found_version,
        });
    }
    if Hash256::double_sha256(hashed).as_bytes().as_slice() != checksum {
        return Err(PeersFileError::ChecksumMismatch);
    }
    Ok(body)
}

/// The addresses of the chunk at the start of `bytes`, and the bytes after it.
fn decode_chunk(
    bytes: &[u8],
    chunk_position: usize,
) -> Result<(Vec<GossipedAddress>, &[u8]), PeersFileError> {
    let message =
        AddressMessage::decode(AddressEncoding::AddrV2, bytes).map_err(PeersFileError::Chunk)?;
    let encoded = message.encode();
    let Some((chunk_bytes, rest)) = bytes.split_at_checked(encoded.len()) else {
        return Err(PeersFileError::NonCanonicalChunk { chunk_position });
    };
    if chunk_bytes != encoded.as_slice() {
        return Err(PeersFileError::NonCanonicalChunk { chunk_position });
    }
    Ok((message.into_addresses(), rest))
}

/// One chunk: the `addrv2` payload of `addresses`; those that come without the time they were last
/// seen are said seen at `seen_at_seconds`.
fn encode_chunk(addresses: &[impl KeptAddress], seen_at_seconds: u32) -> Vec<u8> {
    let kept = addresses
        .iter()
        .map(|address| address.as_kept(seen_at_seconds))
        .collect();
    // A chunk holds at most MAX_ADDRESSES_PER_MESSAGE addresses, which `addrv2` always encodes: the
    // message is always built.
    AddressMessage::new(AddressEncoding::AddrV2, kept)
        .map_or_else(|_| Vec::new(), |message| message.encode())
}

/// The `SIZE` bytes of `bytes`, which split already gave that length.
fn fixed_bytes<const SIZE: usize>(
    bytes: &[u8],
    file_length_bytes: usize,
) -> Result<[u8; SIZE], PeersFileError> {
    bytes.try_into().map_err(|_| PeersFileError::Truncated {
        length_bytes: file_length_bytes,
    })
}

/// Writes `contents` to a new file at `path`, synced.
fn write_synced(path: &Path, contents: &[u8]) -> Result<(), FileError> {
    let as_file_error = |operation, error: &io::Error| file_error(path, operation, error);
    let mut file =
        held_files::create(path).map_err(|error| as_file_error(FileOperation::Open, &error))?;
    file.write_all(contents)
        .map_err(|error| as_file_error(FileOperation::Write, &error))?;
    // On macOS, `sync_all` asks the drive itself.
    file.sync_all()
        .map_err(|error| as_file_error(FileOperation::Sync, &error))
}

/// A temporary path beside `path`, named: the file's stem and four random hexadecimal digits
/// (`peers.1a2b`).
fn temporary_path_of(path: &Path) -> PathBuf {
    let mut random_bytes = [0_u8; 2];
    // Should the source fail, the zero suffix serves: the name only avoids a clash with a file of
    // another process, which nothing else writes in the node's directory.
    getrandom::fill(&mut random_bytes).ok();
    let suffix = u16::from_le_bytes(random_bytes);
    let stem = path.file_stem().map_or_else(
        || String::from("peers"),
        |stem| stem.to_string_lossy().into_owned(),
    );
    path.with_file_name(format!("{stem}.{suffix:04x}"))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use bitcoin2050_block_files::NetworkMagic;

    use super::{
        CHECKSUM_BYTES, MAX_CHUNKS, PEERS_FILE_VERSION, PeersFileError, decode_peers_file,
        encode_chunk, encode_peers_file, read_peers_file, write_peers_file,
    };
    use crate::address::{MAX_ADDRESSES_PER_MESSAGE, NetworkAddress};
    use bitcoin2050_primitives::Hash256;

    const SEEN_AT_SECONDS: u32 = 1_766_000_000;

    fn addresses(count: u32) -> Vec<SocketAddr> {
        let mut addresses = Vec::new();
        for index in 0..count {
            let ip_address = Ipv4Addr::from(0x0b00_0000 + index);
            addresses.push(SocketAddr::from((ip_address, 48_333)));
        }
        addresses
    }

    fn socket_addresses(decoded: &[crate::address::GossipedAddress]) -> Vec<SocketAddr> {
        let mut socket_addresses = Vec::new();
        for gossiped in decoded {
            let NetworkAddress::Ipv4(ip_address) = gossiped.address else {
                continue;
            };
            socket_addresses.push(SocketAddr::from((ip_address, gossiped.port)));
        }
        socket_addresses
    }

    fn temporary_directory(name: &str) -> std::path::PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-peers-file-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[test]
    fn passing_addresses_written_are_read_back_in_order() {
        let directory = temporary_directory("round-trip");
        let path = directory.join("peers.dat");
        let written = addresses(2_500);

        write_peers_file(&path, NetworkMagic::REGTEST, &written).unwrap();
        let read = read_peers_file(&path, NetworkMagic::REGTEST).unwrap();

        assert_eq!(socket_addresses(&read), written);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn breaking_a_flipped_byte_fails_the_checksum() {
        let mut contents = encode_peers_file(NetworkMagic::REGTEST, &addresses(3), SEEN_AT_SECONDS);
        let middle = contents.len() / 2;
        contents[middle] ^= 1;

        assert_eq!(
            decode_peers_file(&contents, NetworkMagic::REGTEST),
            Err(PeersFileError::ChecksumMismatch)
        );
    }

    #[test]
    fn breaking_another_chains_file_is_refused_by_its_magic() {
        let contents = encode_peers_file(NetworkMagic::REGTEST, &addresses(3), SEEN_AT_SECONDS);

        let refused = decode_peers_file(&contents, NetworkMagic::TESTNET4);

        assert_eq!(
            refused,
            Err(PeersFileError::WrongMagic {
                found: *NetworkMagic::REGTEST.as_bytes()
            })
        );
    }

    #[test]
    fn breaking_a_file_shorter_than_its_checksum_is_truncated() {
        let contents = vec![0_u8; CHECKSUM_BYTES - 1];

        assert_eq!(
            decode_peers_file(&contents, NetworkMagic::REGTEST),
            Err(PeersFileError::Truncated {
                length_bytes: CHECKSUM_BYTES - 1
            })
        );
    }

    /// An absent file is an empty book, as in a fresh data directory.
    /// The bytes of a file whose checksum is right, `body` between its version and its checksum.
    fn sealed(version: u8, body: &[u8]) -> Vec<u8> {
        let mut contents = NetworkMagic::REGTEST.as_bytes().to_vec();
        contents.push(version);
        contents.extend_from_slice(body);
        let checksum = Hash256::double_sha256(&contents);
        contents.extend_from_slice(checksum.as_bytes());
        contents
    }

    /// Each file refused says why, in the words of the log.
    #[test]
    fn breaking_each_file_refused_says_why() {
        let one_chunk = encode_chunk(&addresses(1), SEEN_AT_SECONDS);
        let with_count = |count: u32, chunks: &[u8]| {
            sealed(PEERS_FILE_VERSION, &[&count.to_le_bytes(), chunks].concat())
        };
        let too_many = u32::try_from(MAX_CHUNKS).unwrap() + 1;
        let cases = [
            (vec![0; 7], "only 7 bytes"),
            (sealed(PEERS_FILE_VERSION, &[0, 0]), "only 39 bytes"),
            (sealed(9, &[0; 4]), "unknown version 9"),
            (
                with_count(1, &[one_chunk.as_slice(), &[1, 2]].concat()),
                "2 bytes after the last chunk",
            ),
        ];
        for (contents, reason) in cases {
            let refused = decode_peers_file(&contents, NetworkMagic::REGTEST).unwrap_err();
            assert_eq!(refused.to_string(), format!("peers file: {reason}"));
        }
        let refusal_of = |contents: &[u8]| {
            decode_peers_file(contents, NetworkMagic::REGTEST)
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            refusal_of(&with_count(too_many, &[])),
            format!("peers file: {too_many} chunks, more than any book")
        );
        assert_eq!(
            refusal_of(&encode_peers_file(NetworkMagic::MAINNET, &addresses(0), 0)),
            "peers file: magic [f9, be, b4, d9] of another chain"
        );
        let mut damaged = with_count(0, &[]);
        damaged[6] ^= 1;
        assert_eq!(
            refusal_of(&damaged),
            "peers file: the checksum does not match"
        );
        assert!(refusal_of(&with_count(1, &[1])).starts_with("peers file: "));
    }

    /// A directory where the file goes, or none for it: the error names the path and the operation.
    #[test]
    fn breaking_a_place_that_takes_no_file_is_named() {
        let directory = temporary_directory("no-place");
        let nowhere = directory.join("nowhere/peers.dat");
        let unwritten = write_peers_file(&nowhere, NetworkMagic::REGTEST, &addresses(1));
        let unread = read_peers_file(&directory, NetworkMagic::REGTEST);
        let taken = directory.join("taken");
        std::fs::create_dir_all(taken.join("something")).unwrap();
        let not_renamed = write_peers_file(&taken, NetworkMagic::REGTEST, &addresses(1));

        for (refusal, path) in [
            (unwritten.unwrap_err(), directory.join("nowhere")),
            (unread.unwrap_err(), directory.clone()),
            (not_renamed.unwrap_err(), taken),
        ] {
            let text = refusal.to_string();
            assert!(text.starts_with("peers file: "), "{text}");
            assert!(text.contains(&path.display().to_string()), "{text}");
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// An address of the longer kind comes back like the others.
    #[test]
    fn passing_an_ipv6_address_is_read_back() {
        let address: SocketAddr = "[2a01:e0a::7]:8333".parse().unwrap();

        let contents = encode_peers_file(NetworkMagic::REGTEST, &[address], SEEN_AT_SECONDS);
        let read = decode_peers_file(&contents, NetworkMagic::REGTEST).unwrap();

        assert_eq!(read.len(), 1);
        assert_eq!(read[0].port, 8_333);
        assert_eq!(
            read[0].address,
            NetworkAddress::Ipv6("2a01:e0a::7".parse().unwrap())
        );
    }

    #[test]
    fn neutral_an_absent_file_reads_as_no_address() {
        let directory = temporary_directory("absent");

        let read = read_peers_file(&directory.join("peers.dat"), NetworkMagic::REGTEST);

        assert_eq!(read, Ok(Vec::new()));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Writing over a file replaces it whole, and leaves no temporary file behind.
    #[test]
    fn inverse_a_second_write_replaces_the_first_and_leaves_one_file() {
        let directory = temporary_directory("replace");
        let path = directory.join("peers.dat");
        write_peers_file(&path, NetworkMagic::REGTEST, &addresses(10)).unwrap();

        write_peers_file(&path, NetworkMagic::REGTEST, &addresses(2)).unwrap();

        let read = read_peers_file(&path, NetworkMagic::REGTEST).unwrap();
        assert_eq!(socket_addresses(&read), addresses(2));
        let file_count = std::fs::read_dir(&directory).unwrap().count();
        assert_eq!(file_count, 1);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// The addresses go in chunks of the message limit, and the same addresses at the same time
    /// give the same bytes.
    #[test]
    fn derived_the_file_is_chunked_at_the_limit_and_deterministic() {
        let count = u32::try_from(MAX_ADDRESSES_PER_MESSAGE * 2 + 1).unwrap();
        let first = encode_peers_file(NetworkMagic::REGTEST, &addresses(count), SEEN_AT_SECONDS);
        let second = encode_peers_file(NetworkMagic::REGTEST, &addresses(count), SEEN_AT_SECONDS);

        assert_eq!(first, second);
        assert_eq!(first[5..9], 3_u32.to_le_bytes());
    }
}
