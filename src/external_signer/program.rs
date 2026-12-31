//! A program run with words, that answers with one line of JSON.

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use serde_json::Value;

use crate::clock::Instant;

/// The longest line read of an answer: a PSBT of the largest transaction, with the whole transactions
/// that its coins come from, in base 64. What a program writes beyond it is refused.
const LONGEST_ANSWER_BYTES: u64 = 64 << 20;
/// The longest line read of its complaints.
const LONGEST_COMPLAINT_BYTES: u64 = 64 << 10;

/// How long the wait lasts between two looks at whether the node stops.
const BETWEEN_TWO_LOOKS: Duration = Duration::from_millis(100);
/// How much of what a program said is shown in an error.
const MOST_LETTERS_SHOWN: usize = 1_000;

/// Why a program gave no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramError {
    /// It could not be started, spoken to, or read.
    Failed {
        command: String,
        kind: io::ErrorKind,
    },
    /// It ended with an error of its own.
    EndedBadly {
        command: String,
        /// `None` when a signal ended it.
        code: Option<i32>,
        complaint: String,
    },
    /// Its answer is no JSON, or is too long.
    NotJson { answer: String },
}

impl fmt::Display for ProgramError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProgramError::Failed { command, kind } => {
                write!(
                    formatter,
                    "RunCommandParseJSON error: process({command}): {kind}"
                )
            }
            ProgramError::EndedBadly {
                command,
                code,
                complaint,
            } => {
                let code = code.map_or_else(|| "a signal".to_owned(), |code| code.to_string());
                writeln!(
                    formatter,
                    "RunCommandParseJSON error: process({command}) returned {code}: {complaint}"
                )
            }
            ProgramError::NotJson { answer } => write!(formatter, "Unable to parse JSON: {answer}"),
        }
    }
}

impl std::error::Error for ProgramError {}

/// A program, and how long it is waited for.
#[derive(Debug, Clone)]
pub(super) struct Runner {
    /// The option as the operator wrote it, its words separated by spaces: no shell reads it.
    pub(super) command_line: String,
    pub(super) patience: Duration,
    /// Set when the node stops: nothing is waited for then.
    pub(super) is_stopping: Arc<AtomicBool>,
}

impl Runner {
    /// The answer of the program given `words` more, each an argument of its own, and `input` to read.
    ///
    /// # Errors
    ///
    /// [`ProgramError`].
    pub(super) fn run(&self, words: &[&str], input: Option<&str>) -> Result<Value, ProgramError> {
        let mut all_words: Vec<&str> = self.command_line.split_whitespace().collect();
        all_words.extend_from_slice(words);
        let command = all_words.join(" ");
        let failed = |error: io::Error| ProgramError::Failed {
            command: command.clone(),
            kind: error.kind(),
        };
        let (program, arguments) = all_words
            .split_first()
            .ok_or_else(|| failed(io::ErrorKind::InvalidInput.into()))?;
        let mut child = Command::new(program)
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(failed)?;
        let spoken = speak_with(&mut child, input).and_then(|said| self.await_said(&said));
        if spoken.is_err() {
            // It may still wait for something: it is not left behind. One that ended already is as
            // well ended.
            child.kill().ok();
        }
        let status = child.wait().map_err(failed)?;
        let Said { answer, complaint } = spoken.map_err(failed)?;
        if !status.success() {
            return Err(ProgramError::EndedBadly {
                command,
                code: status.code(),
                complaint: start_of(&complaint),
            });
        }
        serde_json::from_str(&answer).map_err(|_| ProgramError::NotJson {
            answer: start_of(&answer),
        })
    }

    /// What the program said, once it said it all: it has until the end of the patience.
    fn await_said(&self, to_come: &Receiver<io::Result<Said>>) -> io::Result<Said> {
        let started = Instant::now();
        loop {
            match to_come.recv_timeout(BETWEEN_TWO_LOOKS) {
                Ok(said) => return said,
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            if self.is_stopping.load(Ordering::Acquire) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if started.elapsed() > self.patience {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
    }
}

/// The first line of what a program answers, and that of its complaints.
struct Said {
    answer: String,
    complaint: String,
}

/// Gives `input` to `child` and reads what it says, on threads of their own: the three go together, so
/// that a program that waits for one of them does not wait for ever. What it said is received once it
/// closed both its outputs. The threads end with it, or with the last program it started.
fn speak_with(child: &mut Child, input: Option<&str>) -> io::Result<Receiver<io::Result<Said>>> {
    let gone = || io::Error::from(io::ErrorKind::BrokenPipe);
    let mut to_child = child.stdin.take().ok_or_else(gone)?;
    let from_child = child.stdout.take().ok_or_else(gone)?;
    let complaints = child.stderr.take().ok_or_else(gone)?;
    let input = input.unwrap_or_default().as_bytes().to_vec();
    named_thread("signer-input", move || {
        // A program that does not read what it is told says so by its answer.
        to_child.write_all(&input).ok();
    })?;
    let (complaint_sender, complaint_receiver) = mpsc::channel();
    named_thread("signer-complaints", move || {
        // Nobody listens once the wait is over.
        complaint_sender
            .send(first_line_of(complaints, LONGEST_COMPLAINT_BYTES))
            .ok();
    })?;
    let (said_sender, said_receiver) = mpsc::channel();
    named_thread("signer-answer", move || {
        let said = first_line_of(from_child, LONGEST_ANSWER_BYTES).and_then(|answer| {
            let complaint = complaint_receiver.recv().map_err(io::Error::other)??;
            Ok(Said { answer, complaint })
        });
        // As above.
        said_sender.send(said).ok();
    })?;
    Ok(said_receiver)
}

fn named_thread(name: &str, work: impl FnOnce() + Send + 'static) -> io::Result<()> {
    thread::Builder::new()
        .name(name.to_owned())
        .spawn(work)
        .map(drop)
}

/// The start of what a program said, short enough for the message of an error.
fn start_of(said: &str) -> String {
    said.chars().take(MOST_LETTERS_SHOWN).collect()
}

/// The first line of `stream`, `longest_bytes` at most, then the rest read and thrown away: a program
/// that still writes is not cut.
fn first_line_of(stream: impl Read, longest_bytes: u64) -> io::Result<String> {
    let mut bounded = BufReader::new(stream).take(longest_bytes);
    let mut line = Vec::new();
    bounded.read_until(b'\n', &mut line)?;
    if bounded.limit() == 0 {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    io::copy(&mut bounded.into_inner(), &mut io::sink())?;
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}
