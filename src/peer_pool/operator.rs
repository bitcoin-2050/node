//! What the operator changes while the node runs: the addresses banned, and the network turned off and
//! on.

use super::PeerPool;
use crate::ban_list::{Ban, BanList, BannedNet};
use crate::misbehaviour::DropCause;
use crate::peer_endpoint::PeerHost;

impl PeerPool {
    /// Keeps `bans` from now on.
    pub fn keep_bans(&mut self, bans: BanList) {
        *self.book.bans() = bans;
    }

    /// The bans, to read and to change.
    pub fn bans(&mut self) -> &mut BanList {
        self.book.bans()
    }

    /// Bans `net`, and leaves its peers.
    pub fn ban(&mut self, net: BannedNet, ban: Ban) {
        self.book.bans().add(net, ban);
        self.leave_peers(|host| net.contains(host));
    }

    /// Whether the node calls, answers and keeps peers.
    #[must_use]
    pub fn is_network_active(&self) -> bool {
        !self.is_network_off
    }

    /// Turns the network off, and leaves every peer, or on again.
    pub fn set_network_active(&mut self, is_active: bool) {
        crate::log_info!("SetNetworkActive: {is_active}");
        if self.is_network_active() == is_active {
            return;
        }
        self.is_network_off = !is_active;
        if self.is_network_off {
            self.leave_peers(|_host| true);
        }
    }

    /// Leaves the peers, connected or being dialled, whose host is wanted gone.
    fn leave_peers(&mut self, is_unwanted: impl Fn(PeerHost) -> bool) {
        self.leave_errands(&is_unwanted);
        let peers = self.peers.iter();
        let unwanted: Vec<_> = peers
            .filter(|(_, running)| is_unwanted(running.address.host()))
            .map(|(peer, _)| *peer)
            .collect();
        for peer in unwanted {
            self.drop_peer(peer, DropCause::OperatorRequest);
        }
    }
}
