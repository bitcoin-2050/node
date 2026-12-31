//! A connection to the bridge of an I2P router (SAM 3.1): each question is a line, and so is each answer. What follows the answer to some of them is no
//! longer the bridge's, but the peer's.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::clock::Instant;
use crate::dialer::ProxyAddress;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// The router looks for a destination in its network before it answers, which takes minutes at times.
const ANSWER_TIMEOUT: Duration = Duration::from_mins(3);
/// How often a wait looks whether the node stops.
const STOP_LOOK_INTERVAL: Duration = Duration::from_millis(250);
/// The longest answer read: a destination takes about a thousand.
const MAX_LINE_BYTES: usize = 65_536;
/// The bytes looked at once.
const LOOK_BYTES: usize = 1_024;
/// The room taken for a line from the start. A line with keys fits in it: one that grows leaves copies of them where it was.
const USUAL_LINE_BYTES: usize = 4 * LOOK_BYTES;
const RESULT_KEY: &str = "RESULT";
const RESULT_OK: &str = "OK";
/// The words of an answer that give a destination, its private part at times.
const KEYS_OF_DESTINATIONS: [&str; 4] = ["PRIV=", "PUB=", "DESTINATION=", "VALUE="];

/// Why the node and the router did not agree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I2pError {
    /// Nothing answers where the bridge should be.
    NoBridge { bridge: Box<ProxyAddress> },
    /// The connection to the bridge failed.
    Socket { kind: io::ErrorKind },
    /// The bridge closed the connection.
    Closed,
    /// It said nothing for three minutes.
    Silent,
    /// Its answer is no line of text, or a longer one than any.
    NotALine,
    /// It says no to a question.
    Refused { question: String, answer: String },
    /// Its answer leaves out what was asked for.
    Incomplete {
        question: String,
        missing: &'static str,
    },
    /// The router no longer has the session of the node.
    SessionLost,
    /// The peer cannot be reached: the router works, and says so.
    PeerUnreachable { answer: String },
    /// The keys of a destination do not read.
    NotADestination,
    /// The file of the node's own keys, and what the system says of it.
    KeyFile(String),
    /// The system gives no random bytes.
    NoRandomness,
    /// The node stops.
    Stopping,
}

impl fmt::Display for I2pError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            I2pError::NoBridge { bridge } => write!(formatter, "Cannot connect to {bridge}"),
            I2pError::Socket { kind } => write!(formatter, "the I2P router: {kind}"),
            I2pError::Closed => formatter.write_str("the I2P router closed the connection"),
            I2pError::Silent => formatter.write_str("the I2P router does not answer"),
            I2pError::NotALine => formatter.write_str("the I2P router answers no line of text"),
            I2pError::Refused { question, answer } => {
                write!(
                    formatter,
                    "the I2P router answers \"{answer}\" to \"{question}\""
                )
            }
            I2pError::Incomplete { question, missing } => write!(
                formatter,
                "the I2P router answers \"{question}\" without {missing}="
            ),
            I2pError::SessionLost => formatter.write_str("the I2P router ended the session"),
            I2pError::PeerUnreachable { answer } => {
                write!(formatter, "the I2P router says \"{answer}\"")
            }
            I2pError::NotADestination => formatter.write_str("no destination of I2P reads there"),
            I2pError::KeyFile(refusal) => {
                write!(
                    formatter,
                    "the keys of the node's own I2P address: {refusal}"
                )
            }
            I2pError::NoRandomness => {
                formatter.write_str("the system gives no random bytes for an I2P session")
            }
            I2pError::Stopping => formatter.write_str("the node stops"),
        }
    }
}

impl std::error::Error for I2pError {}

impl From<io::Error> for I2pError {
    fn from(error: io::Error) -> I2pError {
        I2pError::Socket { kind: error.kind() }
    }
}

/// What is asked of the bridge.
pub(super) struct Question {
    line: Zeroizing<String>,
    /// As the log may show it.
    shown: &'static str,
}

impl Question {
    /// The question `line`, which the log calls `shown`: some carry the keys of the node.
    pub(super) fn new(line: String, shown: &'static str) -> Question {
        Question {
            line: Zeroizing::new(line),
            shown,
        }
    }
}

/// A line of the bridge: words, some with a value.
/// Some hold keys: it is never shown whole.
pub(super) struct Answer {
    text: Zeroizing<String>,
    question: &'static str,
}

impl Answer {
    /// The answer `text` to the question that the log calls `question`.
    pub(super) fn new(text: Zeroizing<String>, question: &'static str) -> Answer {
        Answer { text, question }
    }

    /// What it gives for `key`.
    pub(super) fn value(&self, key: &'static str) -> Result<&str, I2pError> {
        let mut words = self.text.split(' ');
        let value = words.find_map(|word| word.strip_prefix(key)?.strip_prefix('='));
        value.ok_or(I2pError::Incomplete {
            question: self.question.to_owned(),
            missing: key,
        })
    }

    /// How the bridge judges the question, in one word.
    pub(super) fn result(&self) -> Result<&str, I2pError> {
        self.value(RESULT_KEY)
    }

    /// The same answer when the bridge says yes.
    pub(super) fn if_ok(self) -> Result<Answer, I2pError> {
        if self.result()? == RESULT_OK {
            return Ok(self);
        }
        Err(I2pError::Refused {
            question: self.question.to_owned(),
            answer: self.without_keys(),
        })
    }

    /// Its words, but those that may hold a destination: what the log may show.
    pub(super) fn without_keys(&self) -> String {
        let words = self.text.split(' ');
        let shown: Vec<&str> = words
            .filter(|word| !KEYS_OF_DESTINATIONS.iter().any(|key| word.starts_with(key)))
            .collect();
        shown.join(" ")
    }
}

/// An open connection to the bridge, whose waits end when the node stops.
#[derive(Debug)]
pub(super) struct Bridge {
    stream: TcpStream,
    is_stopping: Arc<AtomicBool>,
}

impl Bridge {
    /// Opens a connection, and agrees on the version.
    pub(super) fn open(
        bridge: ProxyAddress,
        is_stopping: &Arc<AtomicBool>,
    ) -> Result<Bridge, I2pError> {
        let stream = bridge
            .connect(CONNECT_TIMEOUT)
            .map_err(|_refusal| I2pError::NoBridge {
                bridge: Box::new(bridge),
            })?;
        stream.set_read_timeout(Some(STOP_LOOK_INTERVAL))?;
        stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
        let mut opened = Bridge {
            stream,
            is_stopping: Arc::clone(is_stopping),
        };
        let greeting = Question::new("HELLO VERSION MIN=3.1 MAX=3.1".to_owned(), "HELLO");
        opened.ask(&greeting)?.if_ok()?;
        Ok(opened)
    }

    /// Asks `question`, and waits for its answer.
    pub(super) fn ask(&mut self, question: &Question) -> Result<Answer, I2pError> {
        let line = Zeroizing::new([question.line.as_str(), "\n"].concat());
        self.stream.write_all(line.as_bytes())?;
        let deadline = Instant::now().checked_add(ANSWER_TIMEOUT);
        Ok(Answer::new(self.next_line(deadline)?, question.shown))
    }

    /// The next line, without its end, and nothing of what follows it: until `deadline`, or for as long as it takes.
    pub(super) fn next_line(
        &mut self,
        deadline: Option<Instant>,
    ) -> Result<Zeroizing<String>, I2pError> {
        let mut line = Zeroizing::new(Vec::with_capacity(USUAL_LINE_BYTES));
        while line.last() != Some(&b'\n') {
            if line.len() >= MAX_LINE_BYTES {
                return Err(I2pError::NotALine);
            }
            self.read_up_to_an_end(&mut line, deadline)?;
        }
        line.pop();
        let text = std::str::from_utf8(&line).map_err(|_not_text| I2pError::NotALine)?;
        Ok(Zeroizing::new(text.to_owned()))
    }

    /// Adds to `line` what is there, up to the end of a line at most.
    fn read_up_to_an_end(
        &mut self,
        line: &mut Vec<u8>,
        deadline: Option<Instant>,
    ) -> Result<(), I2pError> {
        let mut looked_at = Zeroizing::new([0; LOOK_BYTES]);
        let there = loop {
            if self.is_stopping.load(Ordering::Relaxed) {
                return Err(I2pError::Stopping);
            }
            match self.stream.peek(&mut *looked_at) {
                Ok(0) => return Err(I2pError::Closed),
                Ok(byte_count) => break looked_at.get(..byte_count).unwrap_or_default(),
                Err(error) if is_a_wait(&error) => {}
                Err(error) => return Err(error.into()),
            }
            if deadline.is_some_and(|deadline| Instant::now() > deadline) {
                return Err(I2pError::Silent);
            }
        };
        let end = there.iter().position(|byte| *byte == b'\n');
        let wanted = end.map_or(there.len(), |end| end.saturating_add(1));
        let kept = line.len();
        line.resize(kept.saturating_add(wanted), 0);
        let taken = line.get_mut(kept..).unwrap_or_default();
        self.stream.read_exact(taken)?;
        Ok(())
    }

    /// Whether the router still holds the other end.
    pub(super) fn is_open(&self) -> bool {
        let mut looked_at = [0; 1];
        if self.stream.set_nonblocking(true).is_err() {
            return false;
        }
        let there = self.stream.peek(&mut looked_at);
        let is_blocking_again = self.stream.set_nonblocking(false).is_ok();
        let is_there = match there {
            Ok(byte_count) => byte_count > 0,
            Err(error) => is_a_wait(&error),
        };
        is_there && is_blocking_again
    }

    /// The connection, once it is the peer's: without the limits of the talk with the bridge.
    pub(super) fn into_stream(self) -> Result<TcpStream, I2pError> {
        self.stream.set_read_timeout(None)?;
        self.stream.set_write_timeout(None)?;
        Ok(self.stream)
    }
}

/// Whether nothing came yet, and nothing is wrong.
fn is_a_wait(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}
