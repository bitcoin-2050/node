//! The anchors file: the peers for blocks alone that the node had when it stopped. It calls them again first, so that whoever
//! makes it start anew does not choose all its peers. The file is that of the reference implementation, byte for byte.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_primitives::Hash256;
use bitcoin2050_utxo_store::held_files;

use crate::address::{AddressEncoding, AddressMessage, AddressMessageError, GossipedAddress};
use crate::peers_file::replace_file;
use crate::storage::flat_files::{FileError, FileOperation, file_error};

/// The anchors file's name, beside the peers file.
pub const ANCHORS_FILE_NAME: &str = "anchors.dat";
/// The most peers it keeps.
pub const MAX_ANCHORS: usize = 2;
const MAGIC_BYTES: usize = 4;
const CHECKSUM_BYTES: usize = 32;
const FORMAT_BYTES: usize = 4;
/// What each address starts with on the disk: a version that nobody reads, and how the address is written (BIP155).
const FORMAT_VERSION: u32 = 220_000;
const FORMAT_ADDRV2: u32 = 1 << 29;
/// The bits of [`FORMAT_VERSION`], ignored when it is read.
const FORMAT_VERSION_MASK: u32 = (1 << 19) - 1;
/// The count of a message of one address.
const ONE_ADDRESS: u8 = 1;

/// Why an anchors file is not one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorsFileError {
    /// The file system refused an operation.
    File(FileError),
    /// It ends before its parts do.
    Truncated {
        length_bytes: usize,
    },
    /// It belongs to another chain.
    WrongMagic {
        found: [u8; MAGIC_BYTES],
    },
    ChecksumMismatch,
    /// More addresses than the node keeps.
    TooManyAnchors {
        anchor_count: u8,
    },
    /// An address is written in a form this node does not read.
    UnknownFormat {
        found: u32,
    },
    Address(AddressMessageError),
    /// Bytes are left between the last address and the checksum.
    TrailingBytes {
        byte_count: usize,
    },
}

impl fmt::Display for AnchorsFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("anchors file: ")?;
        match self {
            AnchorsFileError::File(refusal) => write!(formatter, "{refusal}"),
            AnchorsFileError::Truncated { length_bytes } => {
                write!(formatter, "only {length_bytes} bytes")
            }
            AnchorsFileError::WrongMagic { found } => {
                write!(formatter, "magic {found:02x?} of another chain")
            }
            AnchorsFileError::ChecksumMismatch => {
                formatter.write_str("the checksum does not match")
            }
            AnchorsFileError::TooManyAnchors { anchor_count } => {
                write!(formatter, "{anchor_count} addresses, {MAX_ANCHORS} at most")
            }
            AnchorsFileError::UnknownFormat { found } => {
                write!(formatter, "address written in the unknown form {found:#x}")
            }
            AnchorsFileError::Address(refusal) => write!(formatter, "{refusal}"),
            AnchorsFileError::TrailingBytes { byte_count } => {
                write!(formatter, "{byte_count} bytes after the last address")
            }
        }
    }
}

impl std::error::Error for AnchorsFileError {}

/// The anchors file in `directory`.
#[must_use]
pub fn anchors_file_path(directory: &Path) -> PathBuf {
    directory.join(ANCHORS_FILE_NAME)
}

/// Writes `anchors`, [`MAX_ANCHORS`] of them at most, to the anchors file at `path` for the chain of `magic`.
///
/// # Errors
///
/// [`FileError`]: the file system refused.
pub fn write_anchors_file(
    path: &Path,
    magic: NetworkMagic,
    anchors: &[GossipedAddress],
) -> Result<(), FileError> {
    replace_file(path, &encode_anchors(magic, anchors))
}

/// The addresses of the anchors file at `path`, none when there is no file. The file is gone afterwards: a node that does not
/// stop as it should finds no anchor at its next start, or whoever can make it fail would keep it with the same peers.
///
/// # Errors
///
/// [`AnchorsFileError`]: the file cannot be read or removed, or fails a check.
pub fn take_anchors_file(
    path: &Path,
    magic: NetworkMagic,
) -> Result<Vec<GossipedAddress>, AnchorsFileError> {
    let refused = |operation, refusal: &io::Error| {
        AnchorsFileError::File(file_error(path, operation, refusal))
    };
    let contents = match held_files::read(path) {
        Ok(contents) => contents,
        Err(absence) if absence.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(refusal) => return Err(refused(FileOperation::Read, &refusal)),
    };
    held_files::remove_file(path).map_err(|refusal| refused(FileOperation::Remove, &refusal))?;
    decode_anchors(&contents, magic)
}

fn encode_anchors(magic: NetworkMagic, anchors: &[GossipedAddress]) -> Vec<u8> {
    let kept = anchors.get(..MAX_ANCHORS).unwrap_or(anchors);
    let mut addresses = Vec::new();
    let mut anchor_count: u8 = 0;
    for anchor in kept {
        // One address is never too many for a message.
        let Ok(message) = AddressMessage::new(AddressEncoding::AddrV2, vec![anchor.clone()]) else {
            continue;
        };
        let counted = message.encode();
        addresses.extend_from_slice(&(FORMAT_VERSION | FORMAT_ADDRV2).to_le_bytes());
        addresses.extend(counted.into_iter().skip(1));
        anchor_count = anchor_count.saturating_add(1);
    }
    let mut contents = magic.as_bytes().to_vec();
    contents.push(anchor_count);
    contents.extend(addresses);
    let checksum = Hash256::double_sha256(&contents);
    contents.extend_from_slice(checksum.as_bytes());
    contents
}

fn decode_anchors(
    contents: &[u8],
    magic: NetworkMagic,
) -> Result<Vec<GossipedAddress>, AnchorsFileError> {
    let truncated = AnchorsFileError::Truncated {
        length_bytes: contents.len(),
    };
    let (hashed, checksum) = contents
        .split_last_chunk::<CHECKSUM_BYTES>()
        .ok_or(truncated.clone())?;
    let (found_magic, after_magic) = hashed
        .split_first_chunk::<MAGIC_BYTES>()
        .ok_or(truncated.clone())?;
    if found_magic != magic.as_bytes() {
        return Err(AnchorsFileError::WrongMagic {
            found: *found_magic,
        });
    }
    if Hash256::double_sha256(hashed).as_bytes() != checksum {
        return Err(AnchorsFileError::ChecksumMismatch);
    }
    let (anchor_count, mut addresses) = after_magic.split_first().ok_or(truncated)?;
    if usize::from(*anchor_count) > MAX_ANCHORS {
        return Err(AnchorsFileError::TooManyAnchors {
            anchor_count: *anchor_count,
        });
    }
    let mut anchors = Vec::with_capacity(MAX_ANCHORS);
    for _ in 0..*anchor_count {
        let (anchor, rest) = decode_anchor(addresses, contents.len())?;
        anchors.push(anchor);
        addresses = rest;
    }
    if !addresses.is_empty() {
        return Err(AnchorsFileError::TrailingBytes {
            byte_count: addresses.len(),
        });
    }
    Ok(anchors)
}

/// The address at the start of `bytes`, in a file of `file_length_bytes`, and the bytes after it.
fn decode_anchor(
    bytes: &[u8],
    file_length_bytes: usize,
) -> Result<(GossipedAddress, &[u8]), AnchorsFileError> {
    let truncated = AnchorsFileError::Truncated {
        length_bytes: file_length_bytes,
    };
    let (format, address_bytes) = bytes
        .split_first_chunk::<FORMAT_BYTES>()
        .ok_or(truncated.clone())?;
    let format = u32::from_le_bytes(*format);
    if format & !FORMAT_VERSION_MASK != FORMAT_ADDRV2 {
        return Err(AnchorsFileError::UnknownFormat { found: format });
    }
    let mut counted = Vec::with_capacity(address_bytes.len().saturating_add(1));
    counted.push(ONE_ADDRESS);
    counted.extend_from_slice(address_bytes);
    let message = AddressMessage::decode(AddressEncoding::AddrV2, &counted)
        .map_err(AnchorsFileError::Address)?;
    let read_bytes = message.encode().len().saturating_sub(1);
    let rest = address_bytes.get(read_bytes..).ok_or(truncated.clone())?;
    let anchor = message.into_addresses().pop().ok_or(truncated)?;
    Ok((anchor, rest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::{BIP155_TORV3, NetworkAddress};
    use crate::handshake::REQUIRED_PEER_SERVICES;

    const TIME_SECONDS: u32 = 1_798_000_000;

    /// A folder of its own, gone with the test.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Folder {
            let path = crate::test_folders::own_folder()
                .join(format!("anchors-{}-{name}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Folder(path)
        }

        fn file(&self) -> PathBuf {
            anchors_file_path(&self.0)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    fn anchor(address: NetworkAddress) -> GossipedAddress {
        GossipedAddress {
            time_seconds: TIME_SECONDS,
            services: REQUIRED_PEER_SERVICES,
            address,
            port: 8_333,
        }
    }

    fn two_anchors() -> [GossipedAddress; 2] {
        [
            anchor(NetworkAddress::Ipv4([203, 0, 114, 7].into())),
            anchor(NetworkAddress::Other {
                network_id: BIP155_TORV3,
                address_bytes: vec![5; 32],
            }),
        ]
    }

    /// `body`, between the magic of regtest and a checksum that is right.
    fn file_of(body: &[u8]) -> Vec<u8> {
        let mut contents = NetworkMagic::REGTEST.as_bytes().to_vec();
        contents.extend_from_slice(body);
        let checksum = Hash256::double_sha256(&contents);
        contents.extend_from_slice(checksum.as_bytes());
        contents
    }

    /// Each byte of the file, as the reference implementation writes it: it reads ours, and we read its own.
    #[test]
    fn derived_the_file_is_the_one_that_other_nodes_write() {
        let known = anchor(NetworkAddress::Ipv4([203, 0, 114, 7].into()));
        let mut body = vec![1];
        body.extend_from_slice(&[0x60, 0x5b, 0x03, 0x20]);
        body.extend_from_slice(&TIME_SECONDS.to_le_bytes());
        body.extend_from_slice(&[9, 1, 4, 203, 0, 114, 7, 0x20, 0x8d]);

        assert_eq!(
            encode_anchors(NetworkMagic::REGTEST, &[known]),
            file_of(&body)
        );
    }

    #[test]
    fn passing_the_anchors_written_are_read_once() {
        let folder = Folder::new("once");
        let anchors = two_anchors();
        write_anchors_file(&folder.file(), NetworkMagic::REGTEST, &anchors).unwrap();

        let taken = take_anchors_file(&folder.file(), NetworkMagic::REGTEST);

        assert_eq!(taken, Ok(anchors.to_vec()));
        assert!(!folder.file().exists());
        let again = take_anchors_file(&folder.file(), NetworkMagic::REGTEST);
        assert_eq!(again, Ok(Vec::new()));
    }

    /// The damaged file goes too: it would be refused at each start.
    #[test]
    fn breaking_a_file_that_is_not_one_is_refused_and_removed() {
        let whole = encode_anchors(NetworkMagic::REGTEST, &two_anchors());
        let mut damaged = whole.clone();
        damaged[20] ^= 1;
        let mut of_the_mainnet = whole.clone();
        of_the_mainnet[..MAGIC_BYTES].copy_from_slice(NetworkMagic::MAINNET.as_bytes());
        let mut one_byte_more = whole[MAGIC_BYTES..whole.len() - CHECKSUM_BYTES].to_vec();
        one_byte_more.push(0);
        let old_form = [&[1][..], &FORMAT_VERSION.to_le_bytes(), &[0; 30]].concat();
        let cases = [
            (vec![0; 9], AnchorsFileError::Truncated { length_bytes: 9 }),
            (damaged, AnchorsFileError::ChecksumMismatch),
            (
                of_the_mainnet,
                AnchorsFileError::WrongMagic {
                    found: *NetworkMagic::MAINNET.as_bytes(),
                },
            ),
            (
                file_of(&[3]),
                AnchorsFileError::TooManyAnchors { anchor_count: 3 },
            ),
            (
                file_of(&[1, 0, 0]),
                AnchorsFileError::Truncated { length_bytes: 39 },
            ),
            (
                file_of(&old_form),
                AnchorsFileError::UnknownFormat {
                    found: FORMAT_VERSION,
                },
            ),
            (
                file_of(&one_byte_more),
                AnchorsFileError::TrailingBytes { byte_count: 1 },
            ),
        ];
        let folder = Folder::new("refused");
        for (contents, refusal) in cases {
            std::fs::write(folder.file(), contents).unwrap();

            let taken = take_anchors_file(&folder.file(), NetworkMagic::REGTEST);

            assert_eq!(taken, Err(refusal));
            assert!(!folder.file().exists());
        }
    }

    #[test]
    fn neutral_no_more_than_two_anchors_are_kept() {
        let mut three = two_anchors().to_vec();
        three.push(anchor(NetworkAddress::Ipv4([198, 17, 0, 9].into())));

        let contents = encode_anchors(NetworkMagic::REGTEST, &three);

        let read = decode_anchors(&contents, NetworkMagic::REGTEST).unwrap();
        assert_eq!(read, two_anchors());
    }

    #[test]
    fn inverse_a_node_that_had_none_writes_an_empty_file() {
        let contents = encode_anchors(NetworkMagic::REGTEST, &[]);

        assert_eq!(contents, file_of(&[0]));
        let read = decode_anchors(&contents, NetworkMagic::REGTEST);
        assert_eq!(read, Ok(Vec::new()));
    }
}
