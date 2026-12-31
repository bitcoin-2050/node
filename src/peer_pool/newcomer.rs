//! A peer that called the node, before the pool knows whether to keep it.

use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;

use crate::i2p::{I2P_PORT, I2pCaller, I2pSession};
use crate::listener::AcceptedSocket;
use crate::peer_endpoint::{I2pEndpoint, PeerEndpoint};

/// The connection of a newcomer, and where it comes from.
#[derive(Debug)]
pub(super) struct Newcomer {
    pub(super) stream: TcpStream,
    pub(super) address: PeerEndpoint,
    /// The address of the node that it called; `None` when it came by a router of I2P.
    pub(super) local_address: Option<SocketAddr>,
    /// The session of I2P that must last as long as the peer.
    pub(super) i2p_session: Option<Arc<I2pSession>>,
}

impl Newcomer {
    /// Its address, when it is one of those that the operator names by their networks.
    pub(super) fn ip_address(&self) -> Option<IpAddr> {
        self.address.connected_address().map(|address| address.ip())
    }
}

impl From<AcceptedSocket> for Newcomer {
    /// The place of the socket among those that wait goes with the rest of its record, here.
    fn from(accepted: AcceptedSocket) -> Newcomer {
        Newcomer {
            address: accepted.peer_address.into(),
            local_address: Some(accepted.local_address),
            i2p_session: None,
            stream: accepted.stream,
        }
    }
}

impl From<I2pCaller> for Newcomer {
    fn from(caller: I2pCaller) -> Newcomer {
        let caller = caller.connection;
        Newcomer {
            stream: caller.stream,
            address: PeerEndpoint::I2p(I2pEndpoint {
                address: caller.peer,
                port: I2P_PORT,
            }),
            local_address: None,
            i2p_session: Some(caller.session),
        }
    }
}
