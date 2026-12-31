//! Where each peer is, or is being called, shared with the threads that look names up: a name that leads to another peer is found
//! out before it is called, and no node is called twice.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::{ConnectionError, DialledName, OutboundContext, PeerId};
use crate::dialer::{DialError, unmapped};
use crate::peer::{LinkStart, PeerError, PeerLink};
use crate::peer_endpoint::{PeerEndpoint, UNKNOWN_ENDPOINT};

/// The place of every peer of the pool: [`UNKNOWN_ENDPOINT`] while the name it was dialled by is looked up, and for good when a
/// proxy looks it up.
#[derive(Debug, Clone, Default)]
pub(super) struct PeerPlaces {
    places: Arc<Mutex<HashMap<PeerId, PeerEndpoint>>>,
}

/// The place asked for is another peer's, or the pool has left the peer that asked for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PlaceRefused;

impl PeerPlaces {
    /// `peer` joins the pool, at `address` whoever else is there.
    pub(super) fn enter(&self, peer: PeerId, address: PeerEndpoint) {
        self.lock().insert(peer, unmapped(address));
    }

    /// `peer` has left the pool.
    pub(super) fn leave(&self, peer: PeerId) {
        self.lock().remove(&peer);
    }

    /// Where `peer` is, as far as is known.
    pub(super) fn place_of(&self, peer: PeerId) -> PeerEndpoint {
        self.lock().get(&peer).copied().unwrap_or(UNKNOWN_ENDPOINT)
    }

    /// Whether a peer is at `address`, or on its way there.
    pub(super) fn is_taken(&self, address: PeerEndpoint) -> bool {
        holder_of(&self.lock(), address, None).is_some()
    }

    /// The peer at `address` that is not `peer`.
    pub(super) fn other_peer_at(&self, address: PeerEndpoint, peer: PeerId) -> Option<PeerId> {
        holder_of(&self.lock(), address, Some(peer))
    }

    /// `peer`, of the pool, goes to `address`, unless another is there: of two that ask at once, one has it.
    fn take(&self, peer: PeerId, address: PeerEndpoint) -> Result<(), PlaceRefused> {
        let mut places = self.lock();
        if holder_of(&places, address, Some(peer)).is_some() {
            return Err(PlaceRefused);
        }
        let place = places.get_mut(&peer).ok_or(PlaceRefused)?;
        *place = unmapped(address);
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<PeerId, PeerEndpoint>> {
        self.places.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The peer at `address`, `but` left aside. Nobody is at an address nobody knows.
fn holder_of(
    places: &HashMap<PeerId, PeerEndpoint>,
    address: PeerEndpoint,
    but: Option<PeerId>,
) -> Option<PeerId> {
    let address = unmapped(address);
    if address == UNKNOWN_ENDPOINT {
        return None;
    }
    let mut holders = places.iter();
    let (holder, _) = holders.find(|(peer, place)| **place == address && but != Some(**peer))?;
    Some(*holder)
}

/// Dials the host of `name` for `peer`, looked up by the proxy of names when there is one and by the system otherwise.
pub(super) fn dial_host(
    peer: PeerId,
    name: &DialledName,
    context: &OutboundContext,
    start: &LinkStart,
) -> Result<PeerLink, ConnectionError> {
    let dialer = &context.ways.dialer;
    if dialer.proxy_for_names().is_some() {
        let dialled = PeerLink::dial_name(dialer, &name.host, name.port, start);
        return dialled.map_err(ConnectionError::Connect);
    }
    let addresses = dialer
        .look_up(&name.host, name.port)
        .map_err(|error| ConnectionError::Connect(error.into()))?;
    dial_one_of(&addresses, peer, context, start)
}

/// Dials the first of `addresses`, those of one host, that answers, and none when another peer is at one of them: a host is one
/// node, whichever of its addresses leads there.
fn dial_one_of(
    addresses: &[SocketAddr],
    peer: PeerId,
    context: &OutboundContext,
    start: &LinkStart,
) -> Result<PeerLink, ConnectionError> {
    let is_another_peer = |address: &&SocketAddr| {
        let place = PeerEndpoint::from(*address);
        context.places.other_peer_at(place, peer).is_some()
    };
    if let Some(address) = addresses.iter().find(is_another_peer) {
        return Err(ConnectionError::AlreadyAPeer(address.into()));
    }
    let mut last_error = PeerError::from(DialError::NO_ADDRESS);
    for address in addresses {
        let place = PeerEndpoint::from(address);
        if context.places.take(peer, place).is_err() {
            return Err(ConnectionError::AlreadyAPeer(place));
        }
        match context.ways.link_to(place, start) {
            Ok(link) => return Ok(link),
            Err(error) => last_error = error,
        }
    }
    Err(ConnectionError::Connect(last_error))
}

#[cfg(test)]
#[path = "places_tests.rs"]
mod tests;
