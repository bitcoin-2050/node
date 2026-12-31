//! The connections that carry one payment each ([`crate::private_broadcast`]), to peers drawn at random and through Tor or I2P, each on a
//! circuit or from an address of its own: nobody who receives the payment learns where it comes from.

use std::collections::BTreeMap;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use super::errands::{Errand, ErrandThread};
use super::{ConnectionKind, PeerId, PeerPool, PoolOptions, close_quietly};
use crate::address_book::{CandidateSelection, GroupRule, random_below};
use crate::clock::{self, Instant};
use crate::connection_threads::ConnectionThread;
use crate::i2p::CallFrom;
use crate::logging::LogCategory;
use crate::peer::{PeerError, PeerLink, TransportChoice};
use crate::peer_directions::NodeToDial;
use crate::peer_endpoint::{PeerEndpoint, PeerNetwork};
use crate::private_broadcast::conversation::{self, ConversationError};
use crate::private_broadcast::{PrivateBroadcast, PrivatePayment};
use crate::ways_out::WaysOut;

/// The most such connections at once.
pub const MOST_PRIVATE_LINKS: usize = 64;
/// How long one may last, once it is open.
const LONGEST_LINK: Duration = Duration::from_mins(3);
/// After a peer that could not be reached: a proxy that is down refuses at once, and would be asked without end.
const REST_AFTER_A_FAILURE: Duration = Duration::from_millis(100);
/// After no address was found.
const REST_WITHOUT_AN_ADDRESS: Duration = Duration::from_millis(500);

/// What the pool keeps of them.
#[derive(Debug)]
pub(super) struct PrivateLinks {
    /// The payments to carry, when the operator wants them carried so.
    broadcast: Option<PrivateBroadcast>,
    running: BTreeMap<PeerId, Progress>,
    next_at: Option<Instant>,
    /// Whether an onion service answered once: what is called the proxy of Tor is one, and may lead to the other networks.
    has_tor_answered: bool,
    reports_sender: Sender<(PeerId, Report)>,
    reports: Receiver<(PeerId, Report)>,
}

/// How far a connection is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    BeingDialled,
    Open,
}

/// What the thread of a connection says of it.
#[derive(Debug)]
enum Report {
    Open,
    /// The peer said who it is.
    Greeted {
        address: PeerEndpoint,
    },
    /// It is over, and the address goes back to the others.
    Over {
        address: PeerEndpoint,
    },
}

impl Default for PrivateLinks {
    fn default() -> PrivateLinks {
        let (reports_sender, reports) = mpsc::channel();
        PrivateLinks {
            broadcast: None,
            running: BTreeMap::new(),
            next_at: None,
            has_tor_answered: false,
            reports_sender,
            reports,
        }
    }
}

impl PrivateLinks {
    /// Whether one more is to be opened: those that are being dialled are not counted as open yet.
    fn lacks_one(&self, broadcast: &PrivateBroadcast) -> bool {
        let is_dialled = |progress: &&Progress| **progress == Progress::BeingDialled;
        let dialled_count = self.running.values().filter(is_dialled).count();
        self.running.len() < MOST_PRIVATE_LINKS && broadcast.wanted_connections() > dialled_count
    }
}

/// Whom a payment is carried to, and by which way.
struct Way {
    address: PeerEndpoint,
    ways: WaysOut,
    transport: TransportChoice,
}

impl PeerPool {
    /// Carries the payments of `broadcast` from now on.
    pub fn carry_private_payments(&mut self, broadcast: PrivateBroadcast) {
        self.private_links.broadcast = Some(broadcast);
    }

    /// An onion service at `address` said who it is.
    pub(super) fn note_answer_of(&mut self, address: PeerEndpoint) {
        if address.network() == PeerNetwork::Onion {
            self.private_links.has_tor_answered = true;
        }
    }

    /// Takes what the connections say, and opens those that lack.
    pub(super) fn tend_private_links(&mut self, now: Instant) {
        let Some(broadcast) = self.private_links.broadcast.clone() else {
            return;
        };
        self.take_private_reports(&broadcast, now);
        let is_hidden_way_there = self.is_tor_reached() || self.is_i2p_reached();
        broadcast.note_whether_a_hidden_way_is_there(is_hidden_way_there);
        let is_resting = self
            .private_links
            .next_at
            .is_some_and(|next_at| now < next_at);
        if self.is_network_off || is_resting {
            return;
        }
        while self.private_links.lacks_one(&broadcast) {
            let Some(way) = self.draw_private_way(now) else {
                self.private_links.next_at = Some(now + REST_WITHOUT_AN_ADDRESS);
                return;
            };
            let address = way.address;
            if self.open_private_link(way, broadcast.clone()).is_err() {
                self.give_back(address);
                self.private_links.next_at = Some(now + REST_AFTER_A_FAILURE);
                return;
            }
        }
    }

    fn take_private_reports(&mut self, broadcast: &PrivateBroadcast, now: Instant) {
        while let Ok((peer, report)) = self.private_links.reports.try_recv() {
            match report {
                Report::Open => {
                    self.private_links.running.insert(peer, Progress::Open);
                }
                Report::Greeted { address } => self.note_answer_of(address),
                Report::Over { address } => {
                    let last_progress = self.private_links.running.remove(&peer);
                    if last_progress == Some(Progress::BeingDialled) {
                        self.private_links.next_at = Some(now + REST_AFTER_A_FAILURE);
                    }
                    broadcast.note_left(peer);
                    self.end_errand(peer);
                    self.give_back(address);
                }
            }
        }
    }

    fn is_tor_reached(&self) -> bool {
        self.reachable.contains(PeerNetwork::Onion)
            && self.dialer.proxy_of(PeerNetwork::Onion).is_some()
    }

    fn is_i2p_reached(&self) -> bool {
        self.reachable.contains(PeerNetwork::I2p)
            && self.dialer.proxy_of(PeerNetwork::I2p).is_some()
    }

    /// A peer drawn among the networks that Tor leads to, and I2P.
    fn draw_private_way(&mut self, now: Instant) -> Option<Way> {
        let mut networks = Vec::new();
        if self.is_tor_reached() {
            networks.push(PeerNetwork::Onion);
            if self.private_links.has_tor_answered {
                networks.extend([PeerNetwork::Ipv4, PeerNetwork::Ipv6]);
            }
        }
        if self.is_i2p_reached() {
            networks.push(PeerNetwork::I2p);
        }
        networks.retain(|network| self.book.may_draw_from(*network));
        let network = *networks.get(random_below(networks.len()))?;
        let local_addresses = &self.local_addresses;
        let is_own_address = |address| local_addresses.contains(address);
        let selection = CandidateSelection {
            groups: GroupRule::Any,
            is_own_address: &is_own_address,
            now,
            blocks_needed: None,
            failures: self.failure_count(),
        };
        let address = self.book.take_candidate_of(network, &selection)?;
        // Whatever leads to the networks of the Internet by itself, a payment goes there through Tor.
        let mut dialer = self.dialer;
        let proxy = dialer.proxy_of(PeerNetwork::Onion);
        dialer.route(PeerNetwork::Ipv4, proxy);
        dialer.route(PeerNetwork::Ipv6, proxy);
        let ways = WaysOut {
            call_from: CallFrom::ANewAddress,
            ..self.ways_out_by(&dialer)
        };
        Some(Way {
            address,
            ways,
            transport: self.outbound_transport_for(address, ConnectionKind::OutboundFullRelay),
        })
    }

    fn open_private_link(&mut self, way: Way, broadcast: PrivateBroadcast) -> std::io::Result<()> {
        let target = NodeToDial::from(way.address);
        let errand = self.begin_errand(Errand::PrivateBroadcast, &target);
        let peer = errand.peer;
        let carrier = Carrier {
            way,
            broadcast,
            errand,
            options: self.options,
            reports: self.private_links.reports_sender.clone(),
        };
        let started = self
            .threads
            .start(ConnectionThread::PrivateLink, move || carrier.run());
        if started.is_err() {
            self.end_errand(peer);
            return started;
        }
        self.private_links
            .running
            .insert(peer, Progress::BeingDialled);
        Ok(())
    }
}

/// What the thread of a connection holds.
struct Carrier {
    way: Way,
    broadcast: PrivateBroadcast,
    errand: ErrandThread,
    options: PoolOptions,
    reports: Sender<(PeerId, Report)>,
}

impl Carrier {
    fn run(self) {
        self.carry();
        let address = self.way.address;
        self.report(Report::Over { address });
    }

    fn report(&self, report: Report) {
        // The pool may be gone already: then nobody needs to know.
        self.reports.send((self.errand.peer, report)).ok();
    }

    fn log(&self, line: std::fmt::Arguments<'_>) {
        crate::log_debug!(
            LogCategory::PrivateBroadcast,
            "{line}, peer={}",
            self.errand.peer.number()
        );
    }

    fn carry(&self) {
        let link = match self.dial(self.way.transport) {
            Ok(link) => link,
            Err(error) => {
                self.log_not_reached(&error);
                return;
            }
        };
        self.report(Report::Open);
        let left_count = self.broadcast.note_connection_open();
        crate::log_debug!(
            LogCategory::PrivateBroadcast,
            "Socket connected to {}; remaining connections to open: {left_count}",
            self.destination()
        );
        let deadline = Instant::now() + LONGEST_LINK;
        match self.greet(link, deadline) {
            Ok(link) => self.give_a_payment(link, deadline),
            Err(error) => {
                self.log(format_args!("Disconnecting: {error}"));
                self.broadcast.replace_connection();
            }
        }
    }

    /// The link once both sides greeted each other: in v1 again when the peer closed on our key without a byte, as for any
    /// other peer.
    fn greet(&self, mut link: PeerLink, deadline: Instant) -> Result<PeerLink, ConversationError> {
        let error = match self.greet_over(&mut link, deadline) {
            Ok(()) => return Ok(link),
            Err(error) => error,
        };
        let may_speak_v1 =
            self.way.transport == TransportChoice::V2Encrypted && link.has_received_nothing();
        close_quietly(link);
        if !may_speak_v1 {
            return Err(error);
        }
        crate::log_debug!(
            LogCategory::Net,
            "retrying with v1 transport protocol for peer={}",
            self.errand.peer.number()
        );
        let mut link_in_v1 = self.dial(TransportChoice::V1Plaintext)?;
        self.greet_over(&mut link_in_v1, deadline)?;
        Ok(link_in_v1)
    }

    fn greet_over(&self, link: &mut PeerLink, deadline: Instant) -> Result<(), ConversationError> {
        let greeting_deadline = deadline.min(Instant::now() + self.options.handshake_timeout);
        let their_version = conversation::greet(link, greeting_deadline)?;
        self.errand.note_their_version(&their_version);
        self.report(Report::Greeted {
            address: self.way.address,
        });
        Ok(())
    }

    fn give_a_payment(&self, mut link: PeerLink, deadline: Instant) {
        let peer = self.errand.peer;
        let picked = self
            .broadcast
            .pick_for(peer, self.way.address, clock::now());
        let Some(payment) = picked else {
            self.log(format_args!(
                "Disconnecting: every payment to send in private went by another way meanwhile"
            ));
            close_quietly(link);
            return;
        };
        self.log(format_args!(
            "the peer answers: it is told of {}",
            name_of(&payment)
        ));
        if let Err(error) = conversation::give(&mut link, &payment, deadline) {
            self.log(format_args!("Disconnecting: {error}"));
            close_quietly(link);
            return;
        }
        self.broadcast.note_taken_by(peer, clock::now());
        self.log(format_args!(
            "the peer has the transaction, and will most likely pass it on: disconnecting"
        ));
        close_quietly(link);
    }

    fn dial(&self, transport: TransportChoice) -> Result<PeerLink, PeerError> {
        let start = self.options.link_start(transport);
        let mut link = self.way.ways.link_to(self.way.address, &start)?;
        self.errand.watch(&mut link);
        Ok(link)
    }

    fn log_not_reached(&self, error: &PeerError) {
        let destination = self.destination();
        let what_follows = match self.broadcast.wanted_connections() {
            0 => "no other address is tried: enough peers have it".to_owned(),
            wanted_count => format!(
                "will retry to a different address; remaining connections to open: {wanted_count}"
            ),
        };
        crate::log_debug!(
            LogCategory::PrivateBroadcast,
            "Failed to connect to {destination}, {what_follows} ({error})"
        );
    }

    /// The peer, and the proxy when it is not the one that its network has anyway.
    fn destination(&self) -> String {
        let address = self.way.address;
        let is_of_the_internet = matches!(address, PeerEndpoint::Internet(_));
        match self.way.ways.dialer.proxy_to(address) {
            Some(proxy) if is_of_the_internet => {
                format!("{address} through the proxy at {}", proxy.address)
            }
            Some(_) | None => address.to_string(),
        }
    }
}

/// The payment as the log names it: by both its identifiers when it has a witness.
fn name_of(payment: &PrivatePayment) -> String {
    if payment.txid.as_hash() == payment.wtxid.as_hash() {
        return format!("txid={}", payment.txid);
    }
    format!("txid={}, wtxid={}", payment.txid, payment.wtxid)
}
