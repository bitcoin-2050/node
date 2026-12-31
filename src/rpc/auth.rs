//! Who may call the RPC interface: the holder of the cookie file, or a user with a password.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use bitcoin2050_primitives::HmacSha256;
use bitcoin2050_utxo_store::held_files;

use super::json::hex_string;
use crate::system_files::{Readers, for_its_owner_only, let_read, none_if_absent};

/// The user name of the cookie.
pub const COOKIE_USER: &str = "__cookie__";
/// The cookie file's name in the data directory.
pub const COOKIE_FILE_NAME: &str = ".cookie";
/// Random bytes of the cookie's password.
const COOKIE_PASSWORD_BYTES: usize = 32;
/// Random bytes of the salt given to a plain password.
const PASSWORD_SALT_BYTES: usize = 16;
/// The prefix of a Basic authorization (RFC 7617).
const BASIC_PREFIX: &str = "Basic ";
/// Base64 digits in a group (RFC 4648, section 4).
const BASE64_GROUP_DIGITS: usize = 4;
/// Bytes a group of Base64 digits writes (RFC 4648, section 4).
const BASE64_GROUP_BYTES: usize = 3;
/// Bits one Base64 digit writes.
const BASE64_DIGIT_BITS: u32 = 6;
/// The bits of one group, all the accumulator needs to keep.
const BASE64_GROUP_MASK: u32 = 0x00ff_ffff;

/// One user who may call.
#[derive(Clone, PartialEq, Eq)]
struct Credential {
    user: String,
    salt: String,
    password_hmac_hex: String,
}

impl std::fmt::Debug for Credential {
    /// The HMAC and salt never reach a log line.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Credential")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// Why the credentials could not be set up.
#[derive(Debug)]
pub enum AuthSetupError {
    /// The system's random source failed.
    RandomSourceFailed,
    /// The cookie file could not be written or renamed.
    Cookie {
        /// The file.
        path: PathBuf,
        /// The system's error.
        error: std::io::Error,
    },
    /// An `-rpcauth` value is not `user:salt$hash` (`Invalid -rpcauth argument.`).
    InvalidRpcAuth,
}

impl std::fmt::Display for AuthSetupError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthSetupError::RandomSourceFailed => formatter.write_str("the random source failed"),
            AuthSetupError::Cookie { path, error } => {
                write!(formatter, "cookie file {}: {error}", path.display())
            }
            AuthSetupError::InvalidRpcAuth => formatter.write_str("Invalid -rpcauth argument."),
        }
    }
}

impl std::error::Error for AuthSetupError {}

/// The verdict on a request's `Authorization` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthVerdict {
    /// No header: 401 at once.
    Missing,
    /// A header that names no known user and password: 401 after the pause.
    Refused,
    /// A known user.
    Authorized { user: String },
}

/// The users who may call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RpcCredentials {
    credentials: Vec<Credential>,
    cookie_path: Option<PathBuf>,
}

impl RpcCredentials {
    /// No user at all: every request is refused.
    #[must_use]
    pub fn none() -> RpcCredentials {
        RpcCredentials::default()
    }

    /// A fresh cookie written at `cookie_path`, that its owner alone reads; the cookie's text is returned beside the
    /// credentials.
    ///
    /// # Errors
    ///
    /// [`AuthSetupError::RandomSourceFailed`] or [`AuthSetupError::Cookie`].
    pub fn with_cookie(cookie_path: &Path) -> Result<(RpcCredentials, String), AuthSetupError> {
        RpcCredentials::with_cookie_read_by(cookie_path, Readers::ItsOwner)
    }

    /// The same, `readers` being those who may read it (`-rpccookieperms`).
    ///
    /// # Errors
    ///
    /// [`AuthSetupError::RandomSourceFailed`] or [`AuthSetupError::Cookie`].
    pub fn with_cookie_read_by(
        cookie_path: &Path,
        readers: Readers,
    ) -> Result<(RpcCredentials, String), AuthSetupError> {
        let mut password_bytes = [0_u8; COOKIE_PASSWORD_BYTES];
        getrandom::fill(&mut password_bytes)
            .map_err(|_failed| AuthSetupError::RandomSourceFailed)?;
        let password = hex_string(&password_bytes);
        let cookie_text = format!("{COOKIE_USER}:{password}");
        write_cookie_file(cookie_path, &cookie_text, readers)?;
        let mut credentials = RpcCredentials {
            credentials: Vec::new(),
            cookie_path: Some(cookie_path.to_path_buf()),
        };
        credentials.add_user_password(COOKIE_USER, &password)?;
        Ok((credentials, cookie_text))
    }

    /// Adds `user` with `password`, under a fresh random salt (`-rpcuser`, `-rpcpassword`).
    ///
    /// # Errors
    ///
    /// [`AuthSetupError::RandomSourceFailed`].
    pub fn add_user_password(&mut self, user: &str, password: &str) -> Result<(), AuthSetupError> {
        let mut salt_bytes = [0_u8; PASSWORD_SALT_BYTES];
        getrandom::fill(&mut salt_bytes).map_err(|_failed| AuthSetupError::RandomSourceFailed)?;
        let salt = hex_string(&salt_bytes);
        let password_hmac_hex =
            hex_string(&HmacSha256::digest(salt.as_bytes(), password.as_bytes()));
        self.credentials.push(Credential {
            user: user.to_owned(),
            salt,
            password_hmac_hex,
        });
        Ok(())
    }

    /// Adds an `-rpcauth` value, `user:salt$hash`: the last colon splits the user from the salt,
    /// one dollar the salt from the HMAC.
    ///
    /// # Errors
    ///
    /// [`AuthSetupError::InvalidRpcAuth`].
    pub fn add_rpcauth(&mut self, rpcauth: &str) -> Result<(), AuthSetupError> {
        let fields: Vec<&str> = rpcauth.split(':').collect();
        let [user, salt_and_hmac] = fields.as_slice() else {
            return Err(AuthSetupError::InvalidRpcAuth);
        };
        let salt_hmac: Vec<&str> = salt_and_hmac.split('$').collect();
        let [salt, password_hmac_hex] = salt_hmac.as_slice() else {
            return Err(AuthSetupError::InvalidRpcAuth);
        };
        self.credentials.push(Credential {
            user: (*user).to_owned(),
            salt: (*salt).to_owned(),
            password_hmac_hex: (*password_hmac_hex).to_owned(),
        });
        Ok(())
    }

    /// The verdict on `authorization`, a request's `Authorization` header.
    #[must_use]
    pub fn check(&self, authorization: Option<&str>) -> AuthVerdict {
        let Some(header) = authorization else {
            return AuthVerdict::Missing;
        };
        let Some((user, password)) = decode_basic(header) else {
            return AuthVerdict::Refused;
        };
        match self.authorized_user(&user, &password) {
            Some(authorized) => AuthVerdict::Authorized {
                user: authorized.to_owned(),
            },
            None => AuthVerdict::Refused,
        }
    }

    /// The user of some credential whose name is `user` and whose HMAC matches `password`, both
    /// compared as the bytes received.
    fn authorized_user(&self, user: &[u8], password: &[u8]) -> Option<&str> {
        for credential in &self.credentials {
            if !timing_resistant_equal(credential.user.as_bytes(), user) {
                continue;
            }
            let given_hmac_hex =
                hex_string(&HmacSha256::digest(credential.salt.as_bytes(), password));
            if timing_resistant_equal(
                given_hmac_hex.as_bytes(),
                credential.password_hmac_hex.as_bytes(),
            ) {
                return Some(&credential.user);
            }
        }
        None
    }

    /// Deletes the cookie this process wrote, at shutdown.
    ///
    /// # Errors
    ///
    /// The file system's error; no cookie written is no error.
    pub fn delete_cookie(&self) -> std::io::Result<()> {
        let Some(path) = &self.cookie_path else {
            return Ok(());
        };
        held_files::remove_file(path)
    }
}

/// Writes the cookie to `path.tmp`, which `readers` may read, then renames it over `path`.
fn write_cookie_file(
    path: &Path,
    cookie_text: &str,
    readers: Readers,
) -> Result<(), AuthSetupError> {
    let mut temporary_name = path.as_os_str().to_owned();
    temporary_name.push(".tmp");
    let temporary_path = PathBuf::from(temporary_name);
    let failed = |error: std::io::Error| AuthSetupError::Cookie {
        path: path.to_path_buf(),
        error,
    };
    // One left by a run that was cut may be open to others.
    held_files::remove_file(&temporary_path)
        .or_else(none_if_absent)
        .map_err(failed)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    let mut file =
        held_files::open_with(for_its_owner_only(&mut options), &temporary_path).map_err(failed)?;
    file.write_all(cookie_text.as_bytes()).map_err(failed)?;
    let_read(&file, readers).map_err(failed)?;
    file.sync_all().map_err(failed)?;
    drop(file);
    held_files::rename(&temporary_path, path).map_err(failed)
}

/// The user and password of `Basic <base64>`, split at the first colon (`RPCAuthorized`), as the
/// bytes decoded.
fn decode_basic(header: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let encoded = header.strip_prefix(BASIC_PREFIX)?;
    let trimmed = encoded.trim_matches(|character: char| " \t\n\r\x0c\x0b".contains(character));
    let decoded = decode_base64(trimmed)?;
    let colon = decoded.iter().position(|byte| *byte == b':')?;
    let (user, colon_and_password) = decoded.split_at(colon);
    let password = colon_and_password.get(1..)?;
    Some((user.to_vec(), password.to_vec()))
}

/// The value of a base64 digit (RFC 4648, table 1).
fn base64_digit_value(digit: u8) -> Option<u32> {
    let value = match digit {
        b'A'..=b'Z' => digit - b'A',
        b'a'..=b'z' => digit - b'a' + 26,
        b'0'..=b'9' => digit - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(value))
}

/// Base64: a length that is a multiple of four, at most two `=` at the end, no bit left over.
#[must_use]
pub fn decode_base64(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(BASE64_GROUP_DIGITS) {
        return None;
    }
    let without_one = text.strip_suffix('=').unwrap_or(text);
    let digits = without_one.strip_suffix('=').unwrap_or(without_one);
    let decoded_capacity = digits.len().saturating_mul(BASE64_GROUP_BYTES) / BASE64_GROUP_DIGITS;
    let mut decoded = Vec::with_capacity(decoded_capacity);
    let mut accumulator: u32 = 0;
    let mut pending_bits: u32 = 0;
    for digit in digits.bytes() {
        let value = base64_digit_value(digit)?;
        accumulator = (accumulator << BASE64_DIGIT_BITS | value) & BASE64_GROUP_MASK;
        pending_bits = pending_bits.saturating_add(BASE64_DIGIT_BITS);
        if pending_bits >= u8::BITS {
            pending_bits = pending_bits.saturating_sub(u8::BITS);
            let byte = u8::try_from(accumulator >> pending_bits & u32::from(u8::MAX)).ok()?;
            decoded.push(byte);
        }
    }
    let leftover_mask = (1_u32 << pending_bits).saturating_sub(1);
    if pending_bits >= BASE64_DIGIT_BITS || accumulator & leftover_mask != 0 {
        return None;
    }
    Some(decoded)
}

/// The time depends on the lengths only.
fn timing_resistant_equal(left: &[u8], right: &[u8]) -> bool {
    if right.is_empty() {
        return left.is_empty();
    }
    let mut accumulator = left.len() ^ right.len();
    for (index, left_byte) in left.iter().enumerate() {
        let right_byte = right.get(index % right.len()).copied().unwrap_or(0);
        accumulator |= usize::from(left_byte ^ right_byte);
    }
    accumulator == 0
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::rpc::test_client::encode_base64;

    fn basic(user_password: &str) -> String {
        format!("Basic {}", encode_base64(user_password.as_bytes()))
    }

    #[test]
    fn passing_rpcauth_from_the_share_script_authorizes_its_password() {
        // Salt "cb77f0957de88ff388cf817ddbc7273", HMAC-SHA256(salt, "secret") computed
        // independently.
        let salt = "cb77f0957de88ff388cf817ddbc7273";
        let password_hmac = hex_string(&HmacSha256::digest(salt.as_bytes(), b"secret"));
        let mut credentials = RpcCredentials::none();
        credentials
            .add_rpcauth(&format!("alice:{salt}${password_hmac}"))
            .unwrap();
        assert_eq!(
            credentials.check(Some(&basic("alice:secret"))),
            AuthVerdict::Authorized {
                user: "alice".to_owned()
            }
        );
    }

    #[test]
    fn passing_hmac_sha256_matches_rfc_4231_case_2() {
        let digest = HmacSha256::digest(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_string(&digest),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn breaking_a_wrong_password_or_a_missing_header_is_refused() {
        let mut credentials = RpcCredentials::none();
        credentials.add_user_password("alice", "secret").unwrap();
        assert_eq!(
            credentials.check(Some(&basic("alice:wrong"))),
            AuthVerdict::Refused
        );
        assert_eq!(
            credentials.check(Some(&basic("bob:secret"))),
            AuthVerdict::Refused
        );
        assert_eq!(
            credentials.check(Some("Bearer token")),
            AuthVerdict::Refused
        );
        assert_eq!(credentials.check(None), AuthVerdict::Missing);
        assert!(matches!(
            credentials.add_rpcauth("no-salt"),
            Err(AuthSetupError::InvalidRpcAuth)
        ));
    }

    #[test]
    fn neutral_a_password_holding_colons_is_split_at_the_first_colon() {
        let mut credentials = RpcCredentials::none();
        credentials.add_user_password("alice", "pa:ss").unwrap();
        assert_eq!(
            credentials.check(Some(&basic("alice:pa:ss"))),
            AuthVerdict::Authorized {
                user: "alice".to_owned()
            }
        );
    }

    #[test]
    fn inverse_base64_decodes_what_was_encoded() {
        for text in ["", "a", "ab", "abc", "__cookie__:00ff"] {
            let encoded = encode_base64(text.as_bytes());
            assert_eq!(decode_base64(&encoded), Some(text.as_bytes().to_vec()));
        }
        assert_eq!(decode_base64("YQ="), None);
        assert_eq!(decode_base64("YR=="), None);
    }

    /// Its owner alone reads it, unless the operator lets others: whatever the user's own habit takes from new files.
    #[cfg(unix)]
    #[test]
    fn derived_the_cookie_is_read_by_those_the_operator_names() {
        use std::os::unix::fs::PermissionsExt;

        let directory = crate::test_folders::own_folder()
            .join(format!("b2050-cookie-readers-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join(COOKIE_FILE_NAME);
        for (name, mode) in [("owner", 0o600), ("group", 0o640), ("all", 0o644)] {
            let readers = Readers::named(name).unwrap();
            RpcCredentials::with_cookie_read_by(&path, readers).unwrap();
            let permissions = fs::metadata(&path).unwrap().permissions();
            assert_eq!(permissions.mode() & 0o777, mode, "{name}");
        }
        assert_eq!(Readers::named("everyone"), None);
        fs::remove_dir_all(&directory).ok();
    }

    /// A run that was cut left its unfinished cookie, and somebody else has it open: what he reads there is never the new password.
    #[cfg(unix)]
    #[test]
    fn breaking_an_unfinished_cookie_that_others_hold_never_gets_the_password() {
        use std::io::Read;

        let directory = crate::test_folders::own_folder()
            .join(format!("node-cookie-left-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join(COOKIE_FILE_NAME);
        let unfinished = directory.join(".cookie.tmp");
        fs::write(&unfinished, "of a run that was cut").unwrap();
        let mut held_by_another = fs::File::open(&unfinished).unwrap();

        let (_, cookie_text) = RpcCredentials::with_cookie(&path).unwrap();

        let mut seen = String::new();
        held_by_another.read_to_string(&mut seen).unwrap();
        assert_eq!(seen, "of a run that was cut");
        assert_eq!(fs::read_to_string(&path).unwrap(), cookie_text);
        assert!(!unfinished.exists());
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn derived_the_cookie_file_reads_back_as_its_credential() {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-rpc-cookie-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let cookie_path = directory.join(COOKIE_FILE_NAME);
        let (credentials, cookie_text) = RpcCredentials::with_cookie(&cookie_path).unwrap();
        let written = fs::read_to_string(&cookie_path).unwrap();
        assert_eq!(written, cookie_text);
        assert!(written.starts_with("__cookie__:"));
        assert_eq!(written.len(), "__cookie__:".len() + 64);
        assert!(matches!(
            credentials.check(Some(&basic(&written))),
            AuthVerdict::Authorized { .. }
        ));
        credentials.delete_cookie().unwrap();
        assert!(!cookie_path.exists());
        fs::remove_dir_all(&directory).unwrap();
    }

    /// The header of raw `user_password` bytes, base64.
    fn basic_of_bytes(user_password: &[u8]) -> String {
        format!("Basic {}", encode_base64(user_password))
    }

    /// Two passwords that differ only by bytes that are not UTF-8 are two passwords: the one
    /// configured as U+FFFD does not open the door to `0xff`.
    #[test]
    fn breaking_passwords_differing_only_by_invalid_bytes_are_not_equal() {
        let salt = "00112233445566778899aabbccddeeff";
        let replacement_hmac = hex_string(&HmacSha256::digest(
            salt.as_bytes(),
            "pass\u{fffd}".as_bytes(),
        ));
        let mut credentials = RpcCredentials::none();
        credentials
            .add_rpcauth(&format!("alice:{salt}${replacement_hmac}"))
            .unwrap();

        let verdict = credentials.check(Some(&basic_of_bytes(b"alice:pass\xff")));

        assert_eq!(verdict, AuthVerdict::Refused);
    }

    /// A password that is not UTF-8, configured by its HMAC.
    #[test]
    fn inverse_a_password_that_is_not_utf8_is_accepted_from_its_bytes() {
        let salt = "00112233445566778899aabbccddeeff";
        let raw_hmac = hex_string(&HmacSha256::digest(salt.as_bytes(), b"pass\xff"));
        let mut credentials = RpcCredentials::none();
        credentials
            .add_rpcauth(&format!("alice:{salt}${raw_hmac}"))
            .unwrap();

        let verdict = credentials.check(Some(&basic_of_bytes(b"alice:pass\xff")));

        assert_eq!(
            verdict,
            AuthVerdict::Authorized {
                user: "alice".to_owned()
            }
        );
    }
}
