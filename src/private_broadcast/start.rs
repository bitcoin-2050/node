//! Whether a node may send payments in private, as its operator starts it.

use std::fmt;

use crate::arguments::NetworkArguments;
use crate::dialer::StreamIsolation;
use crate::peer_endpoint::PeerNetwork;
use crate::sync::PeerSource;

/// Why it may not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateBroadcastRefusal {
    /// Nothing leads to Tor, nor will, and nothing to I2P.
    NoHiddenWay,
    /// `-connect`: the payments go to peers drawn at random, and the node draws none.
    PeersAreNamed,
}

impl fmt::Display for PrivateBroadcastRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "Private broadcast of own transactions requested (-privatebroadcast), but ",
        )?;
        formatter.write_str(match self {
            PrivateBroadcastRefusal::NoHiddenWay => "none of Tor or I2P networks is reachable",
            PrivateBroadcastRefusal::PeersAreNamed => {
                "-connect is also configured. They are incompatible because the private broadcast needs to open new connections to randomly chosen Tor or I2P peers. Consider using -maxconnections=0 -addnode=... instead"
            }
        })
    }
}

impl std::error::Error for PrivateBroadcastRefusal {}

/// Whether a node that reaches its `peers` as `network` says may send payments in private.
///
/// # Errors
///
/// [`PrivateBroadcastRefusal`].
pub fn check(
    network: &NetworkArguments,
    peers: &PeerSource,
) -> Result<(), PrivateBroadcastRefusal> {
    let outbound = &network.outbound;
    let is_reached = outbound.reachable.contains(PeerNetwork::Onion)
        && outbound.dialer.proxy_of(PeerNetwork::Onion).is_some();
    let may_be_reached = outbound.is_onion_wanted && network.onion.asks_tor_for_the_way();
    // Without a router, it is not among the networks reached.
    let is_i2p_reached = outbound.reachable.contains(PeerNetwork::I2p);
    if !is_reached && !may_be_reached && !is_i2p_reached {
        return Err(PrivateBroadcastRefusal::NoHiddenWay);
    }
    if peers.directions().only.is_some() {
        return Err(PrivateBroadcastRefusal::PeersAreNamed);
    }
    Ok(())
}

/// What the operator must know of the way to Tor: without credentials of their own, the connections may share a circuit, and
/// be told to come from the same node.
#[must_use]
pub fn warning_of(network: &NetworkArguments) -> Option<&'static str> {
    let proxy = network.outbound.dialer.proxy_of(PeerNetwork::Onion)?;
    (proxy.isolation == StreamIsolation::Off).then_some(
        "Private broadcast of own transactions requested (-privatebroadcast) and -proxyrandomize is disabled. Tor circuits for private broadcast connections may be correlated to other connections over Tor. To reduce this risk, set -proxyrandomize=1.",
    )
}
