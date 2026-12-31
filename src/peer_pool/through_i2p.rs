//! The peers of I2P: the way there, the thread that waits for those that call, and the address where they find the node.

use std::sync::Arc;

use bitcoin2050_p2p::message::ServiceFlags;

use super::{GossipedAddress, PeerPool, gossiped_own_address};
use crate::dialer::Dialer;
use crate::i2p::{CallFrom, I2P_PORT, I2pAddress, I2pCallers, I2pNews, I2pWay};
use crate::peer_endpoint::{I2pEndpoint, PeerEndpoint, PeerHost};
use crate::ways_out::WaysOut;

/// What the pool keeps of I2P.
#[derive(Debug, Default)]
pub(super) struct ThroughI2p {
    way: Option<Arc<I2pWay>>,
    /// The thread that waits for the peers, when they may call.
    callers: Option<I2pCallers>,
    /// Where they find the node, while the router says so.
    own_address: Option<I2pAddress>,
}

impl ThroughI2p {
    /// Ends every wait on the router: a call may last minutes.
    pub(super) fn stop(&self) {
        if let Some(way) = &self.way {
            way.stop();
        }
    }

    /// Where the peers of I2P find the node, if they do.
    pub(super) fn own_endpoint(&self) -> Option<PeerEndpoint> {
        let address = self.own_address?;
        Some(PeerEndpoint::I2p(I2pEndpoint {
            address,
            port: I2P_PORT,
        }))
    }
}

impl PeerPool {
    /// Reaches I2P by `way` from now on, and waits for the peers that call from there when it lets them.
    pub fn go_through_i2p(&mut self, way: I2pWay) {
        let way = Arc::new(way);
        if way.is_callable() {
            match I2pCallers::wait_on(&way, self.events_sender.clone()) {
                Ok(callers) => self.through_i2p.callers = Some(callers),
                Err(error) => {
                    crate::log_warning!("I2P: no thread to wait for the peers that call: {error}");
                }
            }
        }
        self.through_i2p.way = Some(way);
    }

    /// The ways out of the node, `dialer` for the other networks than I2P.
    pub(super) fn ways_out_by(&self, dialer: &Dialer) -> WaysOut {
        WaysOut {
            dialer: *dialer,
            i2p: self.through_i2p.way.clone(),
            call_from: CallFrom::ItsOwnAddress,
        }
    }

    /// Takes in what the thread that waits for the peers of I2P tells.
    pub(super) fn take_i2p_news(&mut self, news: I2pNews) {
        match news {
            I2pNews::Called(caller) => self.admit_inbound(caller.into()),
            I2pNews::CallableAt(address) => self.note_own_i2p(Some(address)),
            I2pNews::NotCallable => self.note_own_i2p(None),
        }
    }

    /// The book never gives the node its own address to dial.
    fn note_own_i2p(&mut self, own_address: Option<I2pAddress>) {
        self.through_i2p.own_address = own_address;
        self.book
            .keep_from_dialling_i2p(own_address.map(PeerHost::I2p));
    }

    pub(super) fn own_i2p_as_gossip(
        &self,
        services: ServiceFlags,
        now_seconds: u32,
    ) -> Option<GossipedAddress> {
        let endpoint = self.through_i2p.own_endpoint()?;
        Some(gossiped_own_address(endpoint, services, now_seconds))
    }
}
