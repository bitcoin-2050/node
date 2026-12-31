//! The key of the node's onion service, kept from one run to the next: the service's address is
//! made of it.

use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use bitcoin2050_utxo_store::held_files;
use zeroize::Zeroizing;

use crate::system_files::{Refusal, replace_file_of_its_owner};
use crate::wallet::keys::secret_text::SecretText;

/// The file's name, in the network's data directory: the usual one, so that a node takes over the
/// address of another.
pub const SERVICE_KEY_FILE_NAME: &str = "onion_v3_private_key";
/// What asks Tor for a new key, of version 3 whatever its default.
const NEW_KEY: &str = "NEW:ED25519-V3";
/// The longest key read: that of version 3 takes 99 bytes.
const MAX_KEY_BYTES: usize = 1_024;

/// A key as Tor writes it, `<kind>:<base64>`; never shown.
#[derive(Clone, PartialEq, Eq)]
pub struct ServiceKey(SecretText);

impl fmt::Debug for ServiceKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ServiceKey(..)")
    }
}

/// Why the key could not be read or kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceKeyError {
    /// The file system refused.
    File {
        path: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The file holds no key.
    NotAKey { path: PathBuf },
}

impl fmt::Display for ServiceKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServiceKeyError::File { path, kind } => {
                write!(
                    formatter,
                    "the onion service's key {}: {reason}",
                    path.display(),
                    reason = Refusal(*kind)
                )
            }
            ServiceKeyError::NotAKey { path } => write!(
                formatter,
                "{} holds no onion service's key: move it aside to be given a new address",
                path.display()
            ),
        }
    }
}

impl std::error::Error for ServiceKeyError {}

impl ServiceKey {
    /// The key asked for when none is kept: Tor draws one.
    #[must_use]
    pub fn to_be_drawn() -> ServiceKey {
        ServiceKey(SecretText::of_parts(&[NEW_KEY]))
    }

    /// Whether it is a key of the node, and not the word that asks for a new one.
    pub(super) fn is_kept(&self) -> bool {
        *self.0 != *NEW_KEY
    }

    /// The key `text`; `None` when it could be anything but one word of a command.
    #[must_use]
    pub fn parse(text: &[u8]) -> Option<ServiceKey> {
        let is_of_a_key = |byte: &u8| {
            byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'+' | b'/' | b'=' | b'-')
        };
        let is_key = !text.is_empty()
            && text.len() <= MAX_KEY_BYTES
            && text.contains(&b':')
            && text.iter().all(is_of_a_key);
        let text = std::str::from_utf8(text).ok()?;
        is_key.then(|| ServiceKey(SecretText::of_parts(&[text])))
    }

    /// The key as a command writes it.
    pub(super) fn as_argument(&self) -> &str {
        &self.0
    }

    /// The key kept at `path`, or a new one to draw when there is none.
    ///
    /// # Errors
    ///
    /// [`ServiceKeyError`]: the file cannot be read, or is something else; a new key would silently
    /// change the address the node is known by.
    pub fn read(path: &Path) -> Result<ServiceKey, ServiceKeyError> {
        let file_error = |error: io::Error| ServiceKeyError::File {
            path: path.to_path_buf(),
            kind: error.kind(),
        };
        let file = match held_files::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(ServiceKey::to_be_drawn());
            }
            Err(error) => return Err(file_error(error)),
        };
        let one_byte_more = u64::try_from(MAX_KEY_BYTES + 1).unwrap_or(u64::MAX);
        // All the room that it takes: a list that grows leaves a copy of the key where it was.
        let mut content = Zeroizing::new(Vec::with_capacity(MAX_KEY_BYTES + 1));
        file.take(one_byte_more)
            .read_to_end(&mut content)
            .map_err(file_error)?;
        ServiceKey::parse(content.trim_ascii()).ok_or_else(|| ServiceKeyError::NotAKey {
            path: path.to_path_buf(),
        })
    }

    /// Keeps the key at `path`, for its owner alone: written beside it, then renamed over it.
    ///
    /// # Errors
    ///
    /// [`ServiceKeyError::File`]: the file already there is then unchanged.
    pub fn keep(&self, path: &Path) -> Result<(), ServiceKeyError> {
        replace_file_of_its_owner(path, self.0.as_bytes()).map_err(|error| ServiceKeyError::File {
            path: path.to_path_buf(),
            kind: error.kind(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{ServiceKey, ServiceKeyError};

    const KEY: &[u8] = b"ED25519-V3:AbCd+/0123456789==";

    /// A path of its own for the key of the test `name`, gone before it starts.
    fn key_path(name: &str) -> PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("onion-key-{}-{name}", std::process::id()));
        std::fs::remove_dir_all(&directory).ok();
        std::fs::create_dir_all(&directory).unwrap();
        directory.join(super::SERVICE_KEY_FILE_NAME)
    }

    #[test]
    fn passing_a_key_kept_is_read_back_by_its_owner_alone() {
        let path = key_path("kept");
        let key = ServiceKey::parse(KEY).unwrap();

        key.keep(&path).unwrap();
        key.keep(&path).unwrap();

        assert_eq!(ServiceKey::read(&path), Ok(key));
        assert_eq!(std::fs::read(&path).unwrap(), KEY);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    /// A text that would be more than one word of a command is no key: the rest would be another
    /// command.
    #[test]
    fn breaking_a_file_that_holds_no_key_is_left_as_it_is() {
        let path = key_path("not-a-key");
        for content in ["", "no colon", "ED25519-V3:Ab\r\nSIGNAL HALT", "A:b c"] {
            std::fs::write(&path, content).unwrap();
            assert_eq!(
                ServiceKey::read(&path),
                Err(ServiceKeyError::NotAKey { path: path.clone() }),
                "{content:?}"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
        }
    }

    #[test]
    fn neutral_the_end_of_a_line_after_the_key_changes_nothing() {
        let path = key_path("line");
        std::fs::write(&path, [KEY, b"\n"].concat()).unwrap();

        assert_eq!(ServiceKey::read(&path).ok(), ServiceKey::parse(KEY));
    }

    #[test]
    fn inverse_without_a_file_a_new_key_is_asked_for() {
        let path = key_path("absent");

        let key = ServiceKey::read(&path).unwrap();

        assert_eq!(key.as_argument(), "NEW:ED25519-V3");
        assert!(!path.exists());
    }

    #[test]
    fn derived_a_key_is_never_shown() {
        let key = ServiceKey::parse(KEY).unwrap();

        assert_eq!(format!("{key:?}"), "ServiceKey(..)");
    }
}
