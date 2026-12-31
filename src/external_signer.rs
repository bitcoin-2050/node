//! The hardware wallets, through the program that drives them (`-signer`): it is run with words, and
//! answers with one line of JSON. It is asked to list the devices, to give the descriptors of one, to
//! show an address on its screen, and to sign.
//!
//! The device waits for its owner to press a button, so nobody holds a lock while the program runs.

mod program;

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use serde_json::Value;

pub use self::program::ProgramError;
use self::program::Runner;
use crate::chain::ChainName;
use crate::rpc::params::type_error;

/// The account asked of a device, the first one of its owner.
const ACCOUNT: &str = "0";
/// The bytes of a fingerprint, in hexadecimal.
const FINGERPRINT_LETTERS: usize = 8;

/// How long a program has for its answer: the owner of the device reads its screen meanwhile, and
/// presses a button.
const PATIENCE: Duration = Duration::from_mins(10);

/// The program of `-signer`, and the chain its devices are asked about.
#[derive(Debug, Clone)]
pub struct SignerProgram {
    runner: Runner,
    chain: &'static str,
}

/// A device, found by its program.
#[derive(Debug, Clone)]
pub struct ExternalSigner {
    program: SignerProgram,
    /// That of its master key, in hexadecimal.
    pub fingerprint: String,
    /// Its model, empty when the program does not say.
    pub name: String,
}

/// The descriptors a device gives: those to receive with, and those of the change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignerDescriptors {
    pub receive: Vec<String>,
    pub internal: Vec<String>,
}

/// Why a device could not be asked, or what it answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerError {
    /// No `-signer`.
    NotConfigured,
    NoneFound,
    /// The call cannot say which.
    SeveralFound,
    /// The program could not be run, or did not end well.
    Program(ProgramError),
    /// The list is not one, or misses something: `what` completes the sentence.
    InvalidList {
        command_line: String,
        what: String,
    },
    /// The device's own refusal of an address.
    AddressRefused {
        reason: String,
    },
    /// It showed no address.
    AddressNotEchoed,
    /// It showed another one.
    AnotherAddress {
        shown: String,
    },
    /// The descriptors are not as expected.
    InvalidDescriptors,
    /// Another value where a text was expected.
    NotAText(String),
    /// It signed nothing, for this reason.
    NotSigned {
        reason: String,
    },
}

impl fmt::Display for SignerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignerError::NotConfigured => {
                formatter.write_str("restart the node with -signer=<cmd>")
            }
            SignerError::NoneFound => formatter.write_str("No external signers found"),
            SignerError::SeveralFound => formatter.write_str(
                "More than one external signer found. Please connect only one at a time.",
            ),
            SignerError::Program(error) => write!(formatter, "{error}"),
            SignerError::InvalidList { command_line, what } => {
                write!(formatter, "'{command_line}' {what}")
            }
            SignerError::AddressRefused { reason } => {
                write!(formatter, "Signer returned error: {reason}")
            }
            SignerError::AddressNotEchoed => formatter.write_str("Signer did not echo address"),
            SignerError::AnotherAddress { shown } => {
                write!(formatter, "Signer echoed unexpected address {shown}")
            }
            SignerError::InvalidDescriptors => {
                formatter.write_str("SetupDescriptorScriptPubKeyMans: Unexpected result")
            }
            SignerError::NotAText(reason) | SignerError::NotSigned { reason } => {
                formatter.write_str(reason)
            }
        }
    }
}

impl std::error::Error for SignerError {}

impl From<ProgramError> for SignerError {
    fn from(error: ProgramError) -> SignerError {
        SignerError::Program(error)
    }
}

impl SignerProgram {
    /// The program of `command_line`, its words separated by spaces; `None` for an empty option. Its
    /// answers are waited for until `is_stopping`.
    #[must_use]
    pub fn new(
        command_line: &str,
        chain: ChainName,
        is_stopping: Arc<AtomicBool>,
    ) -> Option<SignerProgram> {
        if command_line.trim().is_empty() {
            return None;
        }
        Some(SignerProgram {
            runner: Runner {
                command_line: command_line.to_owned(),
                patience: PATIENCE,
                is_stopping,
            },
            chain: chain.text(),
        })
    }

    /// The devices connected, each master key once.
    ///
    /// # Errors
    ///
    /// [`SignerError`].
    pub fn signers(&self) -> Result<Vec<ExternalSigner>, SignerError> {
        let answer = self.runner.run(&["enumerate"], None)?;
        let invalid = |what: &str| SignerError::InvalidList {
            command_line: self.runner.command_line.clone(),
            what: what.to_owned(),
        };
        let Value::Array(listed) = answer else {
            return Err(invalid(
                "received invalid response, expected array of signers",
            ));
        };
        let mut signers: Vec<ExternalSigner> = Vec::new();
        for entry in &listed {
            match entry.get("error") {
                None | Some(Value::Null) => {}
                Some(Value::String(reason)) => return Err(invalid(&format!("error: {reason}"))),
                Some(_) => return Err(invalid("error")),
            }
            let fingerprint = match entry.get("fingerprint") {
                None | Some(Value::Null) => {
                    return Err(invalid(
                        "received invalid response, missing signer fingerprint",
                    ));
                }
                Some(Value::String(text)) if is_fingerprint(text) => text.as_str(),
                Some(Value::String(_)) => {
                    return Err(invalid(
                        "received invalid fingerprint, must be 8 hex characters",
                    ));
                }
                Some(other) => {
                    return Err(SignerError::NotAText(type_error(other, "string").message));
                }
            };
            if signers.iter().any(|known| known.fingerprint == fingerprint) {
                continue;
            }
            let model = entry.get("model").and_then(Value::as_str);
            signers.push(ExternalSigner {
                program: self.clone(),
                fingerprint: fingerprint.to_owned(),
                name: model.unwrap_or_default().to_owned(),
            });
        }
        Ok(signers)
    }

    /// The only device connected.
    ///
    /// # Errors
    ///
    /// [`SignerError`]: none, or several.
    pub fn only_signer(&self) -> Result<ExternalSigner, SignerError> {
        let mut signers = self.signers()?.into_iter();
        let signer = signers.next().ok_or(SignerError::NoneFound)?;
        if signers.next().is_some() {
            return Err(SignerError::SeveralFound);
        }
        Ok(signer)
    }
}

fn is_fingerprint(text: &str) -> bool {
    text.len() == FINGERPRINT_LETTERS && text.bytes().all(|letter| letter.is_ascii_hexdigit())
}

impl ExternalSigner {
    /// The words that name the device and the chain, then those of `request`.
    fn ask(&self, request: &[&str], input: Option<&str>) -> Result<Value, SignerError> {
        let mut words = vec![
            "--fingerprint",
            &self.fingerprint,
            "--chain",
            self.program.chain,
        ];
        words.extend_from_slice(request);
        Ok(self.program.runner.run(&words, input)?)
    }

    /// The descriptors of its first account.
    ///
    /// # Errors
    ///
    /// [`SignerError`].
    pub fn descriptors(&self) -> Result<SignerDescriptors, SignerError> {
        let answer = self.ask(&["getdescriptors", "--account", ACCOUNT], None)?;
        let list_of = |name: &str| -> Result<Vec<String>, SignerError> {
            let listed = answer.get(name).and_then(Value::as_array);
            let listed = listed.ok_or(SignerError::InvalidDescriptors)?;
            let mut texts = Vec::with_capacity(listed.len());
            for text in listed {
                let text = text.as_str().ok_or(SignerError::InvalidDescriptors)?;
                texts.push(text.to_owned());
            }
            Ok(texts)
        };
        Ok(SignerDescriptors {
            receive: list_of("receive")?,
            internal: list_of("internal")?,
        })
    }

    /// Shows the address of `descriptor` on its screen: it is to be `address`.
    ///
    /// # Errors
    ///
    /// [`SignerError`]: the device refused, or shows something else.
    pub fn display_address(&self, descriptor: &str, address: &str) -> Result<(), SignerError> {
        let answer = self.ask(&["displayaddress", "--desc", descriptor], None)?;
        if let Some(Value::String(reason)) = answer.get("error") {
            return Err(SignerError::AddressRefused {
                reason: reason.clone(),
            });
        }
        let shown = answer.get("address").and_then(Value::as_str);
        let shown = shown.ok_or(SignerError::AddressNotEchoed)?;
        if shown != address {
            return Err(SignerError::AnotherAddress {
                shown: shown.to_owned(),
            });
        }
        Ok(())
    }

    /// The PSBT that the device gives back for `psbt`, both in base 64.
    ///
    /// # Errors
    ///
    /// [`SignerError`].
    pub fn sign(&self, psbt: &str) -> Result<String, SignerError> {
        // Too long for a command line: the request goes by the standard input.
        let request = format!("signtx {psbt}");
        let words = [
            "--stdin",
            "--fingerprint",
            &self.fingerprint,
            "--chain",
            self.program.chain,
        ];
        let answer = self.program.runner.run(&words, Some(&request))?;
        if let Some(Value::String(reason)) = answer.get("error") {
            return Err(SignerError::NotSigned {
                reason: reason.clone(),
            });
        }
        match answer.get("psbt") {
            Some(Value::String(signed)) => Ok(signed.clone()),
            _ => Err(SignerError::NotSigned {
                reason: "Unexpected result from signer".to_owned(),
            }),
        }
    }
}

// The program of the tests is a shell script.
#[cfg(all(test, unix))]
mod tests;
