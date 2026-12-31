//! The connections that the node opens for one thing, then closes: a host asked for the addresses it knows, a payment carried.
//! While they last, they are shown among its peers, and left as the others are.

use std::sync::{Arc, OnceLock};

use bitcoin2050_p2p::message::VersionMessage;

use super::thread_stop::{ThreadStop, ThreadStopHandle};
use super::{PeerId, PeerPool};
use crate::clock::Instant;
use crate::flow_control::ByteGauge;
use crate::logging::LogCategory;
use crate::misbehaviour::DropCause;
use crate::peer::PeerLink;
use crate::peer_directions::{NodeHost, NodeToDial};
use crate::peer_endpoint::{PeerEndpoint, PeerHost, UNKNOWN_ENDPOINT};
use crate::traffic::{PeerTraffic, PeerTrafficCounts, SpokenTransport};

/// What such a connection is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Errand {
    /// A host is asked for the addresses it knows.
    AddressFetch,
    /// A payment is carried without saying where it comes from.
    PrivateBroadcast,
}

impl Errand {
    /// Its name: what `getpeerinfo` and the log say.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Errand::AddressFetch => "addr-fetch",
            Errand::PrivateBroadcast => "private-broadcast",
        }
    }
}

/// A peer at the other end of such a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerOnErrand {
    pub peer: PeerId,
    pub errand: Errand,
    pub address: PeerEndpoint,
    /// The name it was dialled by, if it was not by its address.
    pub dialled_name: Option<String>,
    /// What it said of itself, once it did.
    pub their_version: Option<VersionMessage>,
    /// What the connection speaks, `None` while the peer has not shown it.
    pub transport: Option<SpokenTransport>,
    /// The bytes its connection exchanged so far.
    pub traffic: PeerTrafficCounts,
    /// When the node set out for it.
    pub connected_at: Instant,
}

/// A connection under way, as the pool keeps it: dropped, it ends the thread's reads.
#[derive(Debug)]
pub(super) struct RunningErrand {
    errand: Errand,
    address: PeerEndpoint,
    dialled_name: Option<String>,
    their_version: Arc<OnceLock<VersionMessage>>,
    traffic: Arc<PeerTraffic>,
    connected_at: Instant,
    _stop: ThreadStopHandle,
}

impl RunningErrand {
    pub(super) fn dialled_name(&self) -> Option<&String> {
        self.dialled_name.as_ref()
    }

    /// Where it is, as far as is known: one dialled by its name has an address once its connection is open.
    pub(super) fn known_address(&self) -> PeerEndpoint {
        if self.address != UNKNOWN_ENDPOINT {
            return self.address;
        }
        self.traffic.remote_address().unwrap_or(UNKNOWN_ENDPOINT)
    }
}

/// The same connection, as its thread keeps it.
#[derive(Debug)]
pub(super) struct ErrandThread {
    pub(super) peer: PeerId,
    their_version: Arc<OnceLock<VersionMessage>>,
    traffic: Arc<PeerTraffic>,
    stop: Arc<ThreadStop>,
}

impl ErrandThread {
    /// `link` is open: it is shown among the peers from now on, and the pool can end it.
    pub(super) fn watch(&self, link: &mut PeerLink) {
        link.name_in_log(self.peer.number());
        link.count_traffic_into(Arc::clone(&self.traffic));
        self.stop.watch_link(link);
    }

    /// The peer said who it is.
    pub(super) fn note_their_version(&self, their_version: &VersionMessage) {
        // A second attempt with the same peer finds what the first one learnt.
        self.their_version.set(their_version.clone()).ok();
    }
}

impl PeerPool {
    /// Numbers a connection to `target`, and keeps its record until [`PeerPool::end_errand`].
    pub(super) fn begin_errand(&mut self, errand: Errand, target: &NodeToDial) -> ErrandThread {
        let (address, dialled_name) = match &target.host {
            NodeHost::Endpoint(endpoint) => (*endpoint, None),
            NodeHost::Name(_) => (UNKNOWN_ENDPOINT, Some(target.to_string())),
        };
        let peer = self.take_peer_number();
        let traffic = Arc::new(PeerTraffic::new(Arc::clone(&self.traffic)));
        let their_version = Arc::new(OnceLock::new());
        let no_buffer = || Arc::new(ByteGauge::new());
        let (stop_handle, stop) = ThreadStop::new(no_buffer(), no_buffer());
        let running = RunningErrand {
            errand,
            address,
            dialled_name,
            their_version: Arc::clone(&their_version),
            traffic: Arc::clone(&traffic),
            connected_at: Instant::now(),
            _stop: stop_handle,
        };
        self.errands.insert(peer, running);
        ErrandThread {
            peer,
            their_version,
            traffic,
            stop,
        }
    }

    /// The thread of `peer` is done, or the node leaves the peer: `false` when it had already.
    pub(super) fn end_errand(&mut self, peer: PeerId) -> bool {
        if self.errands.remove(&peer).is_none() {
            return false;
        }
        crate::log_debug!(
            LogCategory::Net,
            "Cleared nodestate for peer={}",
            peer.number()
        );
        true
    }

    /// Those whose connection is open, in the order the node set out for them.
    #[must_use]
    pub fn peers_on_errands(&self) -> Vec<PeerOnErrand> {
        let mut open = Vec::new();
        for (peer, running) in &self.errands {
            if !running.traffic.is_open() {
                continue;
            }
            open.push(PeerOnErrand {
                peer: *peer,
                errand: running.errand,
                address: running.known_address(),
                dialled_name: running.dialled_name.clone(),
                their_version: running.their_version.get().cloned(),
                transport: running.traffic.transport(),
                traffic: running.traffic.counts(),
                connected_at: running.connected_at,
            });
        }
        open
    }

    /// Leaves those whose host is wanted gone, connected or being dialled.
    pub(super) fn leave_errands(&mut self, is_unwanted: impl Fn(PeerHost) -> bool) {
        let unwanted: Vec<PeerId> = self
            .errands
            .iter()
            .filter(|(_, running)| is_unwanted(running.known_address().host()))
            .map(|(peer, _)| *peer)
            .collect();
        for peer in unwanted {
            self.drop_peer(peer, DropCause::OperatorRequest);
        }
    }
}
