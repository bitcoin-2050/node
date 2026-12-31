//! The listening port that the router opens to the peers outside, and the address where they reach the node through it.

use std::net::SocketAddr;
use std::sync::mpsc::{self, Receiver};

use super::PeerPool;
use crate::local_address::LocalScore;
use crate::port_mapping::{Pace, PortKeeper, Routers};

/// The thread that asks the router, and what it tells.
#[derive(Debug)]
pub(super) struct OpenedPort {
    _keeper: PortKeeper,
    news: Receiver<SocketAddr>,
}

impl PeerPool {
    /// Keeps the listening port opened on `routers`, for as long as the pool lives: the address outside is one of the node's own from
    /// then on. Without a thread for it, the node goes on without the port.
    pub fn keep_port_opened(&mut self, routers: Routers) {
        let (teller, news) = mpsc::channel();
        let port = self.local_policy.listen_port;
        match PortKeeper::start(port, routers, Pace::default(), teller) {
            Ok(keeper) => {
                self.from_outside.opened_port = Some(OpenedPort {
                    _keeper: keeper,
                    news,
                });
            }
            Err(error) => {
                crate::log_warning!("portmap: the port is not asked of the router: {error}");
            }
        }
    }

    /// Takes the addresses that the routers opened since the last look.
    pub(super) fn take_opened_addresses(&mut self) {
        while let Some(address) = self.next_opened_address() {
            // What a router says may lead nowhere: the table refuses that itself.
            let _admission = self.local_addresses.add(address, LocalScore::Mapped);
        }
    }

    fn next_opened_address(&self) -> Option<SocketAddr> {
        self.from_outside.opened_port.as_ref()?.news.try_recv().ok()
    }
}
