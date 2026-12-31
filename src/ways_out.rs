//! The ways by which the node reaches its peers, whatever their networks.

use std::sync::Arc;

use crate::dialer::{DialError, Dialer};
use crate::i2p::{CallFrom, I2pWay};
use crate::peer::{LinkStart, PeerError, PeerLink};
use crate::peer_endpoint::PeerEndpoint;

/// The dialer, for the networks where a connection is all that it takes, and the way to I2P, where each goes through a session.
#[derive(Debug, Clone)]
pub struct WaysOut {
    pub dialer: Dialer,
    /// `None` without a router of I2P.
    pub i2p: Option<Arc<I2pWay>>,
    /// The address that a peer of I2P sees.
    pub call_from: CallFrom,
}

impl WaysOut {
    /// Opens a connection to the peer at `address`, and begins the talk as `start` says.
    ///
    /// # Errors
    ///
    /// [`PeerError`]: no way leads there, or nobody answers.
    pub fn link_to(&self, address: PeerEndpoint, start: &LinkStart) -> Result<PeerLink, PeerError> {
        let PeerEndpoint::I2p(place) = address else {
            return PeerLink::dial(&self.dialer, address, start);
        };
        let way = self.i2p.as_ref().ok_or(DialError::NoWayToI2p)?;
        let connection = way.call(place, self.call_from).map_err(DialError::I2p)?;
        PeerLink::through_i2p(connection, address, start)
    }
}
