//! A question sent to the router, and its answer waited for. A datagram may be lost: the question is asked again a few times.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::{MappingFailure, Protocol, Stray};
use crate::clock::Instant;
use crate::logging::LogCategory;

/// How many times a question is asked.
const TRIES: u32 = 3;
/// The longest message of these protocols (RFC 6887, section 7).
const LONGEST_ANSWER_BYTES: usize = 1_100;
/// The most datagrams read for one try: whoever sends more, in the place of the router, holds nothing up.
const MOST_DATAGRAMS: usize = 16;
/// How often the wait looks whether the node stops.
const STOP_LOOK_INTERVAL: Duration = Duration::from_millis(250);

/// The way to a router, from one address of this machine.
pub(super) struct RouterLine<'stop> {
    protocol: Protocol,
    socket: UdpSocket,
    own_address: IpAddr,
    /// How long an answer is waited for, at each try.
    patience: Duration,
    is_stopping: &'stop AtomicBool,
}

impl<'stop> RouterLine<'stop> {
    /// The way to `router` from `source`, an address of this machine; unspecified, from the address the system chooses. The system keeps out what comes
    /// from anywhere else than the router.
    pub(super) fn open(
        protocol: Protocol,
        source: IpAddr,
        router: SocketAddr,
        patience: Duration,
        is_stopping: &'stop AtomicBool,
    ) -> Result<RouterLine<'stop>, MappingFailure> {
        let opened = || -> io::Result<(UdpSocket, IpAddr)> {
            let socket = UdpSocket::bind((source, 0))?;
            socket.connect(router)?;
            let chosen_source = socket.local_addr()?.ip();
            Ok((socket, chosen_source))
        };
        let (socket, own_address) = opened().map_err(|error| {
            crate::log_warning!("{protocol}: Could not connect to gateway: {error}");
            MappingFailure::NoAnswer
        })?;
        Ok(RouterLine {
            protocol,
            socket,
            own_address,
            patience,
            is_stopping,
        })
    }

    /// The address of this machine that the router sees.
    pub(super) const fn own_address(&self) -> IpAddr {
        self.own_address
    }

    /// The answer to `question` that `read` finds among what the router sends.
    pub(super) fn ask<Answer>(
        &self,
        question: &[u8],
        read: impl Fn(&[u8]) -> Result<Answer, Stray>,
    ) -> Result<Answer, MappingFailure> {
        for try_number in 0..TRIES {
            if try_number > 0 {
                self.tell(&format_args!("Retrying ({try_number})"));
            }
            match self.try_once(question, &read) {
                Ok(Some(answer)) => return Ok(answer),
                Ok(None) if self.is_stopping() => return Err(MappingFailure::NoAnswer),
                Ok(None) => self.tell(&"Timeout"),
                Err(error) => {
                    self.tell(&format_args!("Could not talk to the gateway: {error}"));
                    return Err(MappingFailure::NoAnswer);
                }
            }
        }
        self.tell(&format_args!("Giving up after {TRIES} tries"));
        Err(MappingFailure::NoAnswer)
    }

    fn try_once<Answer>(
        &self,
        question: &[u8],
        read: impl Fn(&[u8]) -> Result<Answer, Stray>,
    ) -> io::Result<Option<Answer>> {
        self.socket.send(question)?;
        let deadline = Instant::now() + self.patience;
        for _ in 0..MOST_DATAGRAMS {
            let Some(datagram) = self.next_datagram(deadline)? else {
                return Ok(None);
            };
            match read(&datagram) {
                Ok(answer) => return Ok(Some(answer)),
                Err(stray) => crate::log_warning!("{}: {stray}", self.protocol),
            }
        }
        Ok(None)
    }

    /// The next datagram of the router; `None` at `deadline`, or once the node stops.
    fn next_datagram(&self, deadline: Instant) -> io::Result<Option<Vec<u8>>> {
        let mut datagram = vec![0; LONGEST_ANSWER_BYTES];
        while !self.is_stopping() {
            let time_left = deadline.saturating_duration_since(Instant::now());
            if time_left.is_zero() {
                return Ok(None);
            }
            self.socket
                .set_read_timeout(Some(time_left.min(STOP_LOOK_INTERVAL)))?;
            match self.socket.recv(&mut datagram) {
                Ok(length) => {
                    datagram.truncate(length);
                    self.tell(&format_args!("Received response of {length} bytes"));
                    return Ok(Some(datagram));
                }
                Err(error) if is_only_late(&error) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    fn is_stopping(&self) -> bool {
        self.is_stopping.load(Ordering::Acquire)
    }

    fn tell(&self, line: &dyn fmt::Display) {
        crate::log_debug!(LogCategory::Net, "{}: {line}", self.protocol);
    }
}

/// Whether `error` says that nothing came yet: a name for it on Unix, another on Windows.
fn is_only_late(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}
