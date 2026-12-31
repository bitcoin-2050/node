//! The short keys the index sorts by: a hash of the script or of the transaction, under a secret of
//! this node.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use bitcoin2050_primitives::Txid;

use crate::archive::small_files::{read_bounded_bytes, write_replacing};
use crate::siphash::{SipHashKey, siphash_2_4};

/// The file of the secret, in the index's directory.
const SECRET_FILE_NAME: &str = "secret";
const SECRET_BYTES: usize = 16;
const TAGGED_TEXT: &[u8] = b"address index secret";
/// The bits of a transaction's key. Among 1.5 billion transactions, one search in 2,900 meets another
/// one's key: its block is read for nothing, and never shown.
pub(super) const TRANSACTION_KEY_BITS: u32 = 42;
/// The bits of a script's key: the amounts of two scripts of the same key would be mixed, and among
/// 1.5 billion scripts no two are expected to have one.
pub(super) const SCRIPT_KEY_BITS: u32 = u64::BITS;

/// Why the secret cannot be had.
#[derive(Debug)]
pub enum SecretError {
    /// Its file does not read, or cannot be written.
    Disk { path: PathBuf, source: io::Error },
    /// Its file does not hold a secret.
    WrongLength { path: PathBuf, length_bytes: usize },
    /// The system gives no random bytes.
    NoRandomness(getrandom::Error),
}

impl fmt::Display for SecretError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecretError::Disk { path, source } => write!(formatter, "{}: {source}", path.display()),
            SecretError::WrongLength { path, length_bytes } => write!(
                formatter,
                "{}: {length_bytes} bytes where {SECRET_BYTES} are expected. {}",
                path.display(),
                what_to_do_of_a_lost_secret(path)
            ),
            SecretError::NoRandomness(error) => write!(formatter, "no random bytes: {error}"),
        }
    }
}

impl std::error::Error for SecretError {}

/// What the owner of an index does when its secret is lost, `path` being that of one of its files: without it, no key of the index can be made again.
pub(super) fn what_to_do_of_a_lost_secret(path: &Path) -> String {
    let directory = path.parent().unwrap_or(path);
    format!(
        "Put the file `{SECRET_FILE_NAME}` back from a copy; without one, delete {}: a node that keeps every block makes the index again",
        directory.display()
    )
}

/// Makes the keys. Without the secret, nobody can choose two scripts of the same key, and so send a
/// reader to the blocks of another address.
#[derive(Debug, Clone, Copy)]
pub(super) struct KeyMaker {
    secret: SipHashKey,
}

impl KeyMaker {
    /// The keys under the secret of `directory`, drawn the first time.
    ///
    /// # Errors
    ///
    /// [`SecretError`].
    pub(super) fn open(directory: &Path) -> Result<KeyMaker, SecretError> {
        let path = directory.join(SECRET_FILE_NAME);
        let most_bytes = u64::try_from(SECRET_BYTES).unwrap_or(u64::MAX);
        let secret = match read_bounded_bytes(&path, most_bytes) {
            Ok(bytes) => {
                let length_bytes = bytes.len();
                bytes
                    .try_into()
                    .map_err(|_bytes| SecretError::WrongLength { path, length_bytes })?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => draw_secret(&path)?,
            Err(source) => return Err(SecretError::Disk { path, source }),
        };
        Ok(KeyMaker::of_secret(secret))
    }

    pub(super) fn of_secret(secret: [u8; SECRET_BYTES]) -> KeyMaker {
        let whole = u128::from_le_bytes(secret);
        let half_of = |half: u128| u64::try_from(half & u128::from(u64::MAX)).unwrap_or(0);
        KeyMaker {
            secret: SipHashKey {
                first_half: half_of(whole),
                second_half: half_of(whole >> u64::BITS),
            },
        }
    }

    /// What tells the files written under this secret from those of another, without giving it.
    pub(super) fn tag(&self) -> u64 {
        siphash_2_4(self.secret, TAGGED_TEXT)
    }

    /// The key of an output script.
    #[must_use]
    pub(super) fn script_key(&self, script: &[u8]) -> u64 {
        siphash_2_4(self.secret, script)
    }

    /// The key of a transaction.
    #[must_use]
    pub(super) fn transaction_key(&self, txid: &Txid) -> u64 {
        let hash = siphash_2_4(self.secret, txid.as_hash().as_bytes());
        hash >> (u64::BITS - TRANSACTION_KEY_BITS)
    }
}

fn draw_secret(path: &Path) -> Result<[u8; SECRET_BYTES], SecretError> {
    let mut secret = [0_u8; SECRET_BYTES];
    getrandom::fill(&mut secret).map_err(SecretError::NoRandomness)?;
    write_replacing(path, &secret).map_err(|source| SecretError::Disk {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(secret)
}
