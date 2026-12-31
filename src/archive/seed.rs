//! The node's secret archive seed: 32 random bytes drawn from the operating system at the first
//! start, kept in `archive.seed` beside the state, from which the node's base class is drawn.

use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::{fmt, io};

use bitcoin2050_partial_archives::ClassesError;

use crate::archive::small_files::{read_bounded_bytes, write_replacing};
use crate::system_files::Refusal;

/// The seed's file, beside the state file.
pub const ARCHIVE_SEED_FILE_NAME: &str = "archive.seed";
/// The seed's length in bytes.
pub const SEED_BYTES: usize = 32;
/// The numbers drawn from the seed, each a little-endian 64-bit number: its class first, then the one that sets it
/// apart from the nodes that see the same holders.
const CLASS_DRAW: usize = 0;
const EXTRA_CLASS_DRAW: usize = 1;
const DRAW_BYTES: usize = 8;

/// Why the seed could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedError {
    /// The file exists and could not be read.
    Unreadable {
        /// The file.
        path: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The file does not hold 32 bytes.
    WrongLength {
        /// The file.
        path: PathBuf,
        length_bytes: usize,
    },
    /// The operating system gave no random bytes.
    NoRandomness,
    /// The new seed could not be written.
    Unwritable {
        /// The file.
        path: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// No archive has the class count asked for.
    Classes(ClassesError),
}

impl fmt::Display for SeedError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SeedError::Unreadable { path, kind } => {
                write!(
                    formatter,
                    "archive seed {}: {reason}",
                    path.display(),
                    reason = Refusal(*kind)
                )
            }
            SeedError::WrongLength { path, length_bytes } => write!(
                formatter,
                "archive seed {}: {length_bytes} bytes, not {SEED_BYTES}",
                path.display()
            ),
            SeedError::NoRandomness => {
                formatter.write_str("archive seed: the system gave no random bytes")
            }
            SeedError::Unwritable { path, kind } => {
                write!(
                    formatter,
                    "writing archive seed {}: {reason}",
                    path.display(),
                    reason = Refusal(*kind)
                )
            }
            SeedError::Classes(refusal) => refusal.fmt(formatter),
        }
    }
}

impl std::error::Error for SeedError {}

/// The node's seed in `seed_file`, drawn and written at the first call.
///
/// # Errors
///
/// [`SeedError`].
pub fn read_or_create_seed(seed_file: &Path) -> Result<[u8; SEED_BYTES], SeedError> {
    match read_bounded_bytes(seed_file, u64::try_from(SEED_BYTES).unwrap_or(u64::MAX)) {
        Ok(bytes) => {
            let length_bytes = bytes.len();
            <[u8; SEED_BYTES]>::try_from(bytes).map_err(|_| SeedError::WrongLength {
                path: seed_file.to_path_buf(),
                length_bytes,
            })
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => create_seed(seed_file),
        Err(error) => Err(SeedError::Unreadable {
            path: seed_file.to_path_buf(),
            kind: error.kind(),
        }),
    }
}

/// A new seed from the operating system, written to `seed_file`.
fn create_seed(seed_file: &Path) -> Result<[u8; SEED_BYTES], SeedError> {
    let mut seed = [0_u8; SEED_BYTES];
    getrandom::fill(&mut seed).map_err(|_| SeedError::NoRandomness)?;
    write_replacing(seed_file, &seed).map_err(|error| SeedError::Unwritable {
        path: seed_file.to_path_buf(),
        kind: error.kind(),
    })?;
    Ok(seed)
}

/// The class of `class_count` that `seed` draws: its first eight bytes, little-endian, modulo the
/// class count.
#[must_use]
pub fn class_of_seed(seed: &[u8; SEED_BYTES], class_count: NonZeroU16) -> u16 {
    let class = draw_of_seed(seed, CLASS_DRAW) % u64::from(class_count.get());
    u16::try_from(class).unwrap_or(0)
}

/// The number of this node for its extra class: nodes that count the same holders neither take the same class nor
/// leave it together ([`Situation::drawn`](bitcoin2050_partial_archives::Situation::drawn)).
#[must_use]
pub fn extra_class_draw_of_seed(seed: &[u8; SEED_BYTES]) -> u64 {
    draw_of_seed(seed, EXTRA_CLASS_DRAW)
}

/// The number at `position` in the seed, counted in numbers.
fn draw_of_seed(seed: &[u8; SEED_BYTES], position: usize) -> u64 {
    let (draws, _) = seed.as_chunks::<DRAW_BYTES>();
    let draw = draws.get(position).copied().unwrap_or_default();
    u64::from_le_bytes(draw)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;

    use super::{
        SEED_BYTES, SeedError, class_of_seed, extra_class_draw_of_seed, read_or_create_seed,
    };

    fn scratch(name: &str) -> std::path::PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-archive-seed-{}-{name}", std::process::id()));
        // A directory left by an earlier run of the same process number is stale.
        let _stale = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory.join("archive.seed")
    }

    /// The first call draws and writes a seed; the next reads the same.
    #[test]
    fn passing_the_seed_is_drawn_once_then_read_back() {
        let seed_file = scratch("drawn");

        let first = read_or_create_seed(&seed_file).unwrap();
        let again = read_or_create_seed(&seed_file).unwrap();

        assert_eq!(first, again);
        assert_eq!(std::fs::read(&seed_file).unwrap().len(), SEED_BYTES);
    }

    /// A file of another length is refused, never used.
    #[test]
    fn breaking_a_seed_of_another_length_is_refused() {
        let seed_file = scratch("short");
        std::fs::write(&seed_file, [7_u8; 31]).unwrap();

        let refused = read_or_create_seed(&seed_file).unwrap_err();

        assert_eq!(
            refused,
            SeedError::WrongLength {
                path: seed_file,
                length_bytes: 31
            }
        );
    }

    /// One class: every seed draws it.
    #[test]
    fn neutral_one_class_is_drawn_by_every_seed() {
        let one = NonZeroU16::new(1).unwrap();

        assert_eq!(class_of_seed(&[0xff; SEED_BYTES], one), 0);
        assert_eq!(class_of_seed(&[0x01; SEED_BYTES], one), 0);
    }

    /// From the class back to the seed's number: the first eight bytes, little-endian.
    #[test]
    fn inverse_the_class_is_the_seeds_number_modulo_the_count() {
        let mut seed = [0_u8; SEED_BYTES];
        seed[0] = 43;
        seed[8] = 0xff;

        assert_eq!(class_of_seed(&seed, NonZeroU16::new(40).unwrap()), 3);
    }

    /// The class of the plan says nothing of the number that chooses the extra one: they are other bytes.
    #[test]
    fn derived_the_draw_of_the_extra_class_is_apart_from_the_class() {
        let mut seed = [0_u8; SEED_BYTES];
        seed[0] = 43;
        seed[8] = 7;

        assert_eq!(extra_class_draw_of_seed(&seed), 7);
    }

    /// Classes drawn from many seeds cover every class: none is out of reach.
    #[test]
    fn derived_seeds_reach_every_class() {
        let class_count = NonZeroU16::new(40).unwrap();
        let mut is_class_reached = [false; 40];
        for seed_number in 0_u64..400 {
            let mut seed = [0_u8; SEED_BYTES];
            seed[..8].copy_from_slice(&seed_number.to_le_bytes());
            is_class_reached[usize::from(class_of_seed(&seed, class_count))] = true;
        }

        assert!(is_class_reached.iter().all(|is_reached| *is_reached));
    }
}
