//! What a `SwiftSync` session's state needs when the session creates it: the hintsfile, the block
//! it ends at, the BIP-455 servers, the own-records window.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::{fmt, io};

use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_utxo_store::held_files;
use bitcoin2050_validation::chain::ChainTip;

use crate::system_files::Refusal;

/// The plan's name, in the session's persistence directory.
pub const PLAN_FILE_NAME: &str = "swiftsync.plan";
/// Hexadecimal digits of a block hash.
const BLOCK_HASH_HEX_DIGITS: usize = 64;
const BLOCK_HASH_BYTES: usize = 32;
/// The base of hexadecimal digits.
const HEX_RADIX: u32 = 16;

/// How a `SwiftSync` session validates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftSyncPlan {
    /// The BIP-456 hintsfile for the base block's height.
    pub hints_file: PathBuf,
    /// The block the session ends at: the snapshot's base block.
    pub base: ChainTip,
    /// Blocks whose outputs the state keeps to answer the newest inputs itself, asking BIP-455
    /// servers only for older coins (BIP-455, "Rationale"); 0 asks for every coin.
    pub own_records_window: u32,
    /// The BIP-455 servers, asked in this order.
    pub servers: Vec<SocketAddr>,
}

/// Why the plan cannot be written or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    /// The file cannot be read or written.
    Unreadable {
        /// The file.
        path: PathBuf,
        /// What the system said.
        kind: io::ErrorKind,
    },
    /// A path that a line cannot hold.
    UnwritablePath { path: PathBuf },
    /// A line that is not the one expected, or a value that does not read.
    Malformed {
        /// The line, counted from 1.
        line_number: usize,
        /// What it should have been.
        expected: &'static str,
    },
}

impl fmt::Display for PlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlanError::Unreadable { path, kind } => {
                write!(
                    formatter,
                    "swiftsync plan {}: {reason}",
                    path.display(),
                    reason = Refusal(*kind)
                )
            }
            PlanError::UnwritablePath { path } => write!(
                formatter,
                "swiftsync plan: the path {} cannot be written on one line",
                path.display()
            ),
            PlanError::Malformed {
                line_number,
                expected,
            } => write!(
                formatter,
                "swiftsync plan, line {line_number}: {expected} expected"
            ),
        }
    }
}

impl std::error::Error for PlanError {}

/// The plan's path in `directory`.
#[must_use]
pub fn plan_file(directory: &Path) -> PathBuf {
    directory.join(PLAN_FILE_NAME)
}

/// Writes `plan` in `directory`.
///
/// # Errors
///
/// [`PlanError`]: a hints path with a line break, or the file not written.
pub fn write_plan(directory: &Path, plan: &SwiftSyncPlan) -> Result<(), PlanError> {
    let Some(hints_text) = plan.hints_file.to_str() else {
        return Err(PlanError::UnwritablePath {
            path: plan.hints_file.clone(),
        });
    };
    if hints_text.contains('\n') {
        return Err(PlanError::UnwritablePath {
            path: plan.hints_file.clone(),
        });
    }
    let mut text = format!(
        "hints={hints_text}\nbase_height={}\nbase_hash={}\nown_records_window={}\n",
        plan.base.height,
        hex_of(plan.base.block_hash.as_hash().as_bytes()),
        plan.own_records_window
    );
    for server in &plan.servers {
        text.push_str("server=");
        text.push_str(&server.to_string());
        text.push('\n');
    }
    let path = plan_file(directory);
    held_files::write(&path, text).map_err(|error| PlanError::Unreadable {
        path,
        kind: error.kind(),
    })
}

/// Reads the plan written in `directory`.
///
/// # Errors
///
/// [`PlanError`]: the file missing, or a line out of place.
pub fn read_plan(directory: &Path) -> Result<SwiftSyncPlan, PlanError> {
    let path = plan_file(directory);
    let text = held_files::read_to_string(&path).map_err(|error| PlanError::Unreadable {
        path,
        kind: error.kind(),
    })?;
    let mut lines = text.lines().enumerate();
    let hints_file = PathBuf::from(value_of(lines.next(), "hints")?);
    let height = parse_number(lines.next(), "base_height")?;
    let block_hash = parse_block_hash(lines.next())?;
    let own_records_window = parse_number(lines.next(), "own_records_window")?;
    let mut servers = Vec::new();
    for line in lines {
        let server = value_of(Some(line), "server")?;
        let address = server.parse().map_err(|_| PlanError::Malformed {
            line_number: line.0 + 1,
            expected: "server=<address:port>",
        })?;
        servers.push(address);
    }
    Ok(SwiftSyncPlan {
        hints_file,
        base: ChainTip { height, block_hash },
        own_records_window,
        servers,
    })
}

/// The value of `line` when its key is `key`.
fn value_of<'text>(
    line: Option<(usize, &'text str)>,
    key: &'static str,
) -> Result<&'text str, PlanError> {
    let line_number = line.map_or(0, |(index, _)| index + 1);
    let malformed = PlanError::Malformed {
        line_number,
        expected: key,
    };
    let Some((_, text)) = line else {
        return Err(malformed);
    };
    let Some((found_key, value)) = text.split_once('=') else {
        return Err(malformed);
    };
    if found_key != key {
        return Err(malformed);
    }
    Ok(value)
}

fn parse_number(line: Option<(usize, &str)>, key: &'static str) -> Result<u32, PlanError> {
    let line_number = line.map_or(0, |(index, _)| index + 1);
    let value = value_of(line, key)?;
    value.parse().map_err(|_| PlanError::Malformed {
        line_number,
        expected: key,
    })
}

fn parse_block_hash(line: Option<(usize, &str)>) -> Result<BlockHash, PlanError> {
    let line_number = line.map_or(0, |(index, _)| index + 1);
    let malformed = PlanError::Malformed {
        line_number,
        expected: "base_hash=<64 hexadecimal digits>",
    };
    let value = value_of(line, "base_hash")?;
    if value.len() != BLOCK_HASH_HEX_DIGITS {
        return Err(malformed);
    }
    let mut bytes = [0_u8; BLOCK_HASH_BYTES];
    for (byte, pair) in bytes.iter_mut().zip(value.as_bytes().chunks(2)) {
        let digits = std::str::from_utf8(pair).map_err(|_| malformed.clone())?;
        *byte = u8::from_str_radix(digits, HEX_RADIX).map_err(|_| malformed.clone())?;
    }
    Ok(BlockHash::from_hash(Hash256::from_bytes(bytes)))
}

fn hex_of(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            // A nibble is below 16: always a hexadecimal digit.
            text.push(char::from_digit(u32::from(nibble), HEX_RADIX).unwrap_or('0'));
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::path::PathBuf;

    use bitcoin2050_primitives::{BlockHash, Hash256};
    use bitcoin2050_validation::chain::ChainTip;

    use super::{PlanError, SwiftSyncPlan, plan_file, read_plan, write_plan};

    fn sample_plan() -> SwiftSyncPlan {
        let mut hash_bytes = [0_u8; 32];
        hash_bytes[0] = 0xab;
        hash_bytes[31] = 0x01;
        SwiftSyncPlan {
            hints_file: PathBuf::from("/data/hints/regtest-299.hints"),
            base: ChainTip {
                height: 299,
                block_hash: BlockHash::from_hash(Hash256::from_bytes(hash_bytes)),
            },
            own_records_window: 6,
            servers: vec![
                "127.0.0.1:39410".parse::<SocketAddr>().unwrap(),
                "[::1]:39411".parse::<SocketAddr>().unwrap(),
            ],
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let directory = crate::test_folders::own_folder().join(format!(
            "bitcoin2050-swiftsync-plan-{name}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[test]
    fn inverse_a_plan_written_reads_back() {
        let directory = scratch("inverse");
        let plan = sample_plan();

        write_plan(&directory, &plan).unwrap();

        assert_eq!(read_plan(&directory), Ok(plan));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn breaking_a_plan_with_lines_out_of_order_is_refused_with_the_line() {
        let directory = scratch("breaking");
        let text = "base_height=299\nhints=/x\n";
        std::fs::write(plan_file(&directory), text).unwrap();

        let refused = read_plan(&directory);

        assert_eq!(
            refused,
            Err(PlanError::Malformed {
                line_number: 1,
                expected: "hints"
            })
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
