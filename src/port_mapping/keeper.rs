//! The thread that keeps the listening port opened on the routers: it asks for it, tells where the node is reached, asks again
//! before the time given is over, and tries again later when no router opens anything.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::exchange::RouterLine;
use super::nat_pmp;
use super::pcp::{self, Nonce};
use super::{Mapping, MappingFailure, Protocol, Refusal, Routers};
use crate::address_book::random_below;
use crate::clock::{Instant, nap_within};
use crate::logging::LogCategory;

/// How long a port is asked for, in seconds: twice the twenty minutes after which it is about to be asked for again.
const WISHED_LIFETIME_SECONDS: u32 = 2 * 20 * 60;
/// Less than this is no time that a router gives.
const SHORTEST_LIFETIME_SECONDS: u32 = 30;

/// How the thread counts its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    /// How long the answer of a router is waited for, at each of the three tries.
    pub answer_patience: Duration,
    /// How long a second lasts among those that a port is opened for: less than one in a test alone.
    pub lifetime_second: Duration,
    /// The wait before a new try, when no router opened anything.
    pub retry_wait: Duration,
}

impl Default for Pace {
    fn default() -> Pace {
        Pace {
            answer_patience: Duration::from_secs(1),
            lifetime_second: Duration::from_secs(1),
            retry_wait: Duration::from_mins(5),
        }
    }
}

/// The thread, which ends with this. What it opened stays open until its time is over.
#[derive(Debug)]
pub struct PortKeeper {
    is_stopping: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl PortKeeper {
    /// Starts the thread, which keeps `port` opened on `routers`, and tells `news` every address outside that leads to it.
    ///
    /// # Errors
    ///
    /// The system's refusal of a thread, or of random numbers.
    pub fn start(
        port: u16,
        routers: Routers,
        pace: Pace,
        news: Sender<SocketAddr>,
    ) -> io::Result<PortKeeper> {
        let mut nonce = [0; 12];
        getrandom::fill(&mut nonce).map_err(|_| io::Error::other("no random numbers"))?;
        let is_stopping = Arc::new(AtomicBool::new(false));
        let keeping = Keeping {
            port,
            routers,
            pace,
            news,
            nonce: Nonce(nonce),
            is_stopping: Arc::clone(&is_stopping),
            is_refusal_told: false,
        };
        let thread = thread::Builder::new()
            .name("mapport".to_owned())
            .spawn(move || keeping.keep_open())?;
        Ok(PortKeeper {
            is_stopping,
            thread: Some(thread),
        })
    }
}

impl Drop for PortKeeper {
    fn drop(&mut self) {
        self.is_stopping.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            // A thread that panicked has nothing left to end.
            thread.join().ok();
        }
    }
}

/// What the thread works with.
struct Keeping {
    port: u16,
    routers: Routers,
    pace: Pace,
    news: Sender<SocketAddr>,
    /// The same for every address and every time: the router knows by it that the port asked for again is the one it opened.
    nonce: Nonce,
    is_stopping: Arc<AtomicBool>,
    /// Whether the log already says that the owner of the router lets it open no port.
    is_refusal_told: bool,
}

/// What a round of questions gave.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Round {
    /// The shortest time that a port was opened for, in seconds; `None` when none was.
    shortest_lifetime_seconds: Option<u32>,
    lacks_resources: bool,
}

impl Keeping {
    fn keep_open(mut self) {
        while !self.is_stopping() {
            self.open_and_renew();
            self.wait(self.pace.retry_wait);
        }
    }

    /// Asks for the port again and again, until no router opens it any more.
    fn open_and_renew(&mut self) {
        while !self.is_stopping() {
            let round = self.open_everywhere();
            let Some(lifetime_seconds) = round.shortest_lifetime_seconds else {
                return;
            };
            if lifetime_seconds < SHORTEST_LIFETIME_SECONDS {
                crate::log_warning!(
                    "portmap: the router opens the port for {lifetime_seconds} seconds only, too short to be kept open"
                );
                return;
            }
            self.wait(renewal_wait(lifetime_seconds, self.pace.lifetime_second));
        }
    }

    /// Asks each router once.
    fn open_everywhere(&mut self) -> Round {
        let surroundings = self.routers.look_around();
        let mut round = Round::default();
        if let Some(router) = surroundings.router_v4 {
            tell(&format_args!("gateway [IPv4]: {}", router.ip()));
            let outcome = self.open_v4(router);
            self.note(outcome, &mut round);
        } else {
            tell(&"no router found for IPv4");
        }
        if let Some(router) = surroundings.router_v6 {
            tell(&format_args!("gateway [IPv6]: {}", router.ip()));
            for own_address in surroundings.own_v6 {
                let outcome = self.open_by_pcp(own_address.into(), router.into());
                self.note(outcome, &mut round);
            }
        } else {
            tell(&"no router found for IPv6");
        }
        if round.lacks_resources {
            crate::log_warning!(
                "portmap: a router has no room for the port (NO_RESOURCES): most often, it is open for another machine already. If another node runs behind this router, give one of the two another -port. Otherwise, wait: the router frees the port after a while."
            );
        }
        round
    }

    /// The port opened on `router`, by the older protocol when it does not know the newer.
    fn open_v4(&self, router: SocketAddrV4) -> Result<Mapping, MappingFailure> {
        let by_pcp = self.open_by_pcp(Ipv4Addr::UNSPECIFIED.into(), router.into());
        if by_pcp != Err(MappingFailure::UnsupportedVersion) {
            return by_pcp;
        }
        tell(&"the router does not know PCP: it is asked by NAT-PMP");
        self.open_by_nat_pmp(router)
    }

    fn open_by_pcp(
        &self,
        own_address: IpAddr,
        router: SocketAddr,
    ) -> Result<Mapping, MappingFailure> {
        let line = self.line_to(router, own_address, Protocol::Pcp)?;
        let request = pcp::MapRequest {
            nonce: self.nonce,
            internal: line.own_address(),
            port: self.port,
            lifetime_seconds: WISHED_LIFETIME_SECONDS,
        };
        line.ask(&request.encode(), |datagram| request.read_answer(datagram))?
    }

    fn open_by_nat_pmp(&self, router: SocketAddrV4) -> Result<Mapping, MappingFailure> {
        let anywhere = Ipv4Addr::UNSPECIFIED.into();
        let line = self.line_to(router.into(), anywhere, Protocol::NatPmp)?;
        let IpAddr::V4(internal) = line.own_address() else {
            return Err(MappingFailure::NoAnswer);
        };
        let outside = line.ask(&nat_pmp::ADDRESS_REQUEST, nat_pmp::read_address)??;
        let request = nat_pmp::MapRequest {
            internal,
            port: self.port,
            lifetime_seconds: WISHED_LIFETIME_SECONDS,
        };
        line.ask(&request.encode(), |datagram| {
            request.read_answer(outside, datagram)
        })?
    }

    fn line_to(
        &self,
        router: SocketAddr,
        own_address: IpAddr,
        protocol: Protocol,
    ) -> Result<RouterLine<'_>, MappingFailure> {
        let patience = self.pace.answer_patience;
        RouterLine::open(protocol, own_address, router, patience, &self.is_stopping)
    }

    /// Tells where a port was opened, or why it was not, and counts it in `round`.
    fn note(&mut self, outcome: Result<Mapping, MappingFailure>, round: &mut Round) {
        match outcome {
            Ok(mapping) => {
                crate::log_info!("portmap: Added mapping {mapping}");
                // The pool may be gone already: the thread then ends at its next look.
                self.news.send(mapping.external).ok();
                let shortest = round.shortest_lifetime_seconds;
                let known = shortest.unwrap_or(WISHED_LIFETIME_SECONDS);
                round.shortest_lifetime_seconds = Some(known.min(mapping.lifetime_seconds));
            }
            Err(MappingFailure::Refused(refusal)) => {
                self.tell_refusal(refusal);
                round.lacks_resources |= refusal.is_for_lack_of_resources();
            }
            // Told already, where it happened.
            Err(MappingFailure::NoAnswer | MappingFailure::UnsupportedVersion) => {}
        }
    }

    /// A router whose owner lets it open no port says so every five minutes: once is enough in the log.
    fn tell_refusal(&mut self, refusal: Refusal) {
        if refusal.is_not_authorized() && self.is_refusal_told {
            crate::log_debug!(LogCategory::Net, "{refusal}");
            return;
        }
        self.is_refusal_told |= refusal.is_not_authorized();
        crate::log_warning!("{refusal}");
    }

    /// Lets `duration` go by, or less when the node stops.
    fn wait(&self, duration: Duration) {
        let until = Instant::now() + duration;
        while !self.is_stopping() {
            let time_left = until.saturating_duration_since(Instant::now());
            if time_left.is_zero() {
                return;
            }
            thread::park_timeout(nap_within(time_left));
        }
    }

    fn is_stopping(&self) -> bool {
        self.is_stopping.load(Ordering::Acquire)
    }
}

fn tell(line: &dyn fmt::Display) {
    crate::log_debug!(LogCategory::Net, "portmap: {line}");
}

/// When a port opened for `lifetime_seconds`, each lasting `second`, is asked for again: at a random moment between the half and the
/// five eighths of that time (RFC 6887, section 11.2.1).
fn renewal_wait(lifetime_seconds: u32, second: Duration) -> Duration {
    const THOUSANDTHS: u32 = 1_000;
    let lifetime = lifetime_seconds.saturating_mul(THOUSANDTHS);
    let spread = usize::try_from(lifetime / 8).unwrap_or(usize::MAX);
    let chosen = u32::try_from(random_below(spread.max(1))).unwrap_or(0);
    second.saturating_mul((lifetime / 2).saturating_add(chosen)) / THOUSANDTHS
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every node behind the same router does not ask at the same moment, and none asks once its time is over.
    #[test]
    fn derived_a_port_is_asked_for_again_between_the_half_and_the_five_eighths_of_its_time() {
        let second = Duration::from_secs(1);
        let waits: Vec<Duration> = (0..200).map(|_| renewal_wait(2_400, second)).collect();

        assert!(waits.iter().all(|wait| *wait >= second * 1_200));
        assert!(waits.iter().all(|wait| *wait < second * 1_500));
        assert!(waits.iter().any(|wait| *wait != waits[0]));
        assert!(renewal_wait(30, second) >= second * 15);
    }
}
