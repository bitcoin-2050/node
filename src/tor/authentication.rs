//! How the node proves itself to the control port: nothing asked, a password, or the cookie Tor
//! leaves in a file, proved without being sent (SAFECOOKIE).

use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use bitcoin2050_utxo_store::held_files;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::ControlPassword;
use super::control_reply::{ControlReply, arguments_of, split_first_word};
use crate::system_files::Refusal;
use crate::tools::args::paths::path_from_bytes;
use crate::wallet::descriptor::display::hex_of;
use crate::wallet::keys::secret_text::SecretText;

/// The bytes of Tor's cookie.
pub const COOKIE_BYTES: usize = 32;
/// The bytes each side draws for one conversation.
pub const NONCE_BYTES: usize = 32;
const PROOF_BYTES: usize = 32;
/// The keys of the two proofs (Tor's control specification, AUTHCHALLENGE).
const TOR_PROOF_KEY: &[u8] = b"Tor safe cookie authentication server-to-controller hash";
const NODE_PROOF_KEY: &[u8] = b"Tor safe cookie authentication controller-to-server hash";

/// The ways to prove itself Tor offers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OfferedMethods {
    is_open: bool,
    takes_password: bool,
    takes_cookie_proof: bool,
    cookie_file: Option<PathBuf>,
}

/// The way the node takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChosenMethod {
    /// Tor asks for nothing.
    Open,
    Password(ControlPassword),
    /// The cookie of this file, proved.
    CookieProof(PathBuf),
}

/// Why the node cannot prove itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticationError {
    /// `-torpassword` is given, and Tor takes none.
    PasswordNotTaken,
    /// Tor takes a password alone, and none is given.
    PasswordMissing,
    /// Tor offers nothing the node knows.
    NoKnownMethod,
    /// The cookie could not be read.
    CookieUnreadable {
        path: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The file does not hold a cookie.
    CookieOfWrongSize { path: PathBuf },
    /// Tor's answer to the challenge does not read.
    BadChallenge,
    /// What answers does not know the cookie: it is not the Tor that wrote it.
    ProofMismatch,
    /// The system gave no randomness.
    NoRandomness,
}

impl fmt::Display for AuthenticationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthenticationError::PasswordNotTaken => formatter
                .write_str("-torpassword is given, but this Tor takes no password (HashedControlPassword)"),
            AuthenticationError::PasswordMissing => {
                formatter.write_str("this Tor asks for a password: give it with -torpassword")
            }
            AuthenticationError::NoKnownMethod => {
                formatter.write_str("this Tor offers no way to authenticate that the node knows")
            }
            AuthenticationError::CookieUnreadable { path, kind } => write!(
                formatter,
                "the authentication cookie {} cannot be read: {reason}; the node's user must be allowed to",
                path.display(), reason = Refusal(*kind)),
            AuthenticationError::CookieOfWrongSize { path } => write!(
                formatter,
                "the authentication cookie {} does not have {COOKIE_BYTES} bytes",
                path.display()
            ),
            AuthenticationError::BadChallenge => {
                formatter.write_str("the answer to the authentication challenge does not read")
            }
            AuthenticationError::ProofMismatch => formatter.write_str(
                "what answers at the control port does not know the cookie: it is not the Tor that wrote it",
            ),
            AuthenticationError::NoRandomness => {
                formatter.write_str("the system gave no randomness for the authentication")
            }
        }
    }
}

impl std::error::Error for AuthenticationError {}

impl OfferedMethods {
    /// What the reply to `PROTOCOLINFO` offers.
    #[must_use]
    pub fn of_reply(reply: &ControlReply) -> OfferedMethods {
        let mut offered = OfferedMethods::default();
        for line in &reply.lines {
            let (word, rest) = split_first_word(line);
            if word != b"AUTH" {
                continue;
            }
            let arguments = arguments_of(rest).unwrap_or_default();
            let methods = arguments.get(&b"METHODS"[..]).cloned().unwrap_or_default();
            for method in methods.split(|byte| *byte == b',') {
                offered.is_open |= method == b"NULL";
                offered.takes_password |= method == b"HASHEDPASSWORD";
                offered.takes_cookie_proof |= method == b"SAFECOOKIE";
            }
            if let Some(path) = arguments.get(&b"COOKIEFILE"[..]) {
                offered.cookie_file = Some(path_from_bytes(path));
            }
        }
        offered
    }

    /// The way to take: the password when one is given, nothing when nothing is asked, else the
    /// cookie.
    ///
    /// # Errors
    ///
    /// [`AuthenticationError`]: no way is left.
    pub fn choose(
        &self,
        password: Option<&ControlPassword>,
    ) -> Result<ChosenMethod, AuthenticationError> {
        if let Some(password) = password {
            if !self.takes_password {
                return Err(AuthenticationError::PasswordNotTaken);
            }
            return Ok(ChosenMethod::Password(password.clone()));
        }
        if self.is_open {
            return Ok(ChosenMethod::Open);
        }
        if let (true, Some(cookie_file)) = (self.takes_cookie_proof, &self.cookie_file) {
            return Ok(ChosenMethod::CookieProof(cookie_file.clone()));
        }
        if self.takes_password {
            return Err(AuthenticationError::PasswordMissing);
        }
        Err(AuthenticationError::NoKnownMethod)
    }
}

/// The command that gives `password`: quoted, what would end the quotes escaped.
#[must_use]
pub fn password_command(password: &ControlPassword) -> SecretText {
    let mut command = SecretText::of_parts(&["AUTHENTICATE \""]);
    for letter in password.text().chars() {
        if matches!(letter, '"' | '\\') {
            command.push('\\');
        }
        command.push(letter);
    }
    command.push('"');
    command
}

/// The cookie, wiped with it, and what the node drew for this conversation.
#[derive(Clone, PartialEq, Eq)]
pub struct CookieChallenge {
    cookie: Zeroizing<[u8; COOKIE_BYTES]>,
    node_nonce: [u8; NONCE_BYTES],
}

impl fmt::Debug for CookieChallenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CookieChallenge(..)")
    }
}

impl CookieChallenge {
    /// A challenge about the cookie of `cookie_file`, never read past the size of one.
    ///
    /// # Errors
    ///
    /// [`AuthenticationError`]: no cookie there, or no randomness.
    pub fn open(cookie_file: &Path) -> Result<CookieChallenge, AuthenticationError> {
        let cookie = read_cookie(cookie_file)?;
        let mut node_nonce = [0_u8; NONCE_BYTES];
        getrandom::fill(&mut node_nonce).map_err(|_| AuthenticationError::NoRandomness)?;
        Ok(CookieChallenge { cookie, node_nonce })
    }

    /// As [`CookieChallenge::open`], from what it draws and reads.
    #[must_use]
    pub fn from_parts(
        cookie: [u8; COOKIE_BYTES],
        node_nonce: [u8; NONCE_BYTES],
    ) -> CookieChallenge {
        CookieChallenge {
            cookie: Zeroizing::new(cookie),
            node_nonce,
        }
    }

    /// The command that opens the challenge.
    #[must_use]
    pub fn command(&self) -> String {
        format!("AUTHCHALLENGE SAFECOOKIE {}", hex_of(&self.node_nonce))
    }

    /// The command that proves the node knows the cookie, once `reply` proved that Tor does.
    ///
    /// # Errors
    ///
    /// [`AuthenticationError::BadChallenge`], [`AuthenticationError::ProofMismatch`].
    pub fn answer_to(&self, reply: &ControlReply) -> Result<String, AuthenticationError> {
        let first_line = reply
            .lines
            .first()
            .ok_or(AuthenticationError::BadChallenge)?;
        let (word, rest) = split_first_word(first_line);
        if word != b"AUTHCHALLENGE" {
            return Err(AuthenticationError::BadChallenge);
        }
        let arguments = arguments_of(rest).ok_or(AuthenticationError::BadChallenge)?;
        let hex_argument = |key: &[u8]| arguments.get(key).and_then(|text| bytes_of_hex(text));
        let tor_proof = hex_argument(b"SERVERHASH").ok_or(AuthenticationError::BadChallenge)?;
        let tor_nonce = hex_argument(b"SERVERNONCE").ok_or(AuthenticationError::BadChallenge)?;
        let expected = self.proof_of(TOR_PROOF_KEY, &tor_nonce)?;
        // Compared in a time that tells nothing of where they differ.
        expected
            .verify_slice(&tor_proof)
            .map_err(|_| AuthenticationError::ProofMismatch)?;
        let our_proof = self.proof_of(NODE_PROOF_KEY, &tor_nonce)?;
        let proof_bytes = our_proof.finalize().into_bytes();
        Ok(format!("AUTHENTICATE {}", hex_of(&proof_bytes)))
    }

    /// The proof under `key` that its maker knows the cookie.
    fn proof_of(
        &self,
        key: &[u8],
        tor_nonce: &[u8; NONCE_BYTES],
    ) -> Result<Hmac<Sha256>, AuthenticationError> {
        // A key of any length is taken (RFC2104).
        let mut proof =
            Hmac::<Sha256>::new_from_slice(key).map_err(|_| AuthenticationError::BadChallenge)?;
        proof.update(&self.cookie[..]);
        proof.update(&self.node_nonce);
        proof.update(tor_nonce);
        Ok(proof)
    }
}

fn read_cookie(path: &Path) -> Result<Zeroizing<[u8; COOKIE_BYTES]>, AuthenticationError> {
    let unreadable = |error: io::Error| AuthenticationError::CookieUnreadable {
        path: path.to_path_buf(),
        kind: error.kind(),
    };
    let wrong_size = || AuthenticationError::CookieOfWrongSize {
        path: path.to_path_buf(),
    };
    // Whoever answers at the control port names the file: a pipe would keep the node waiting for as long as nobody writes into it.
    if !std::fs::metadata(path).map_err(unreadable)?.is_file() {
        return Err(wrong_size());
    }
    // One byte more tells a longer file from a cookie, and no more is ever read.
    let mut content = Zeroizing::new(Vec::with_capacity(COOKIE_BYTES + 1));
    let one_byte_more = u64::try_from(COOKIE_BYTES + 1).unwrap_or(u64::MAX);
    held_files::open(path)
        .map_err(unreadable)?
        .take(one_byte_more)
        .read_to_end(&mut content)
        .map_err(unreadable)?;
    let cookie = content.as_slice().try_into().map(Zeroizing::new);
    cookie.map_err(|_| wrong_size())
}

/// The 32 bytes `text` writes in hexadecimal.
fn bytes_of_hex(text: &[u8]) -> Option<[u8; PROOF_BYTES]> {
    let mut bytes = [0_u8; PROOF_BYTES];
    let (pairs, odd_digit) = text.as_chunks::<2>();
    if pairs.len() != PROOF_BYTES || !odd_digit.is_empty() {
        return None;
    }
    for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
        let high = char::from(*high).to_digit(16)?;
        let low = char::from(*low).to_digit(16)?;
        *byte = u8::try_from(high * 16 + low).ok()?;
    }
    Some(bytes)
}

#[cfg(test)]
#[path = "authentication_tests.rs"]
mod tests;
