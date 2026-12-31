//! How the log names a peer: by its number, and by its address too when the operator asks for it (`-logips`).

use std::fmt;

use super::PeerId;
use crate::logging;
use crate::peer_endpoint::PeerEndpoint;

/// A peer after `peer=` in a line of the log.
#[derive(Debug, Clone, Copy)]
pub(super) struct PeerLabel {
    peer: PeerId,
    /// `None` when the lines do not give it, or when it is not known.
    address: Option<PeerEndpoint>,
}

impl PeerLabel {
    /// `peer`, connected at `address`, as the log is set to name it.
    pub(super) fn new(peer: PeerId, address: Option<PeerEndpoint>) -> PeerLabel {
        PeerLabel {
            peer,
            address: address.filter(|_| logging::gives_peer_addresses()),
        }
    }
}

impl fmt::Display for PeerLabel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.peer.number())?;
        match &self.address {
            Some(address) => write!(formatter, ", peeraddr={address}"),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::PeerLabel;
    use crate::peer_pool::PeerId;

    #[test]
    fn inverse_a_peer_whose_address_is_told_is_named_by_both() {
        let address = SocketAddr::from(([127, 0, 0, 1], 18_444));
        let label = PeerLabel {
            peer: PeerId::for_tests(7),
            address: Some(address.into()),
        };

        assert_eq!(label.to_string(), "7, peeraddr=127.0.0.1:18444");
    }

    /// No log is installed in these tests, and none asks for addresses.
    #[test]
    fn neutral_a_peer_is_named_by_its_number_alone_unless_asked() {
        let address = SocketAddr::from(([127, 0, 0, 1], 18_444));

        let label = PeerLabel::new(PeerId::for_tests(7), Some(address.into()));

        assert_eq!(label.to_string(), "7");
    }
}
