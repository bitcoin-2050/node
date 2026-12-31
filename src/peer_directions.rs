//! What the operator says of the peers: those to keep to (`-connect`), those to add (`-addnode`),
//! the nodes to ask for addresses (`-seednode`), whether the DNS seeds are (`-dnsseed`), and how
//! the peers of Tor reach the node (`-listenonion`).

use std::net::SocketAddr;
use std::path::PathBuf;

use crate::as_map::AsMap;
use crate::i2p::{I2P_SUFFIX, I2pSettings};
use crate::listen_options::OnionListening;
use crate::onion_address::ONION_SUFFIX;
use crate::peer_endpoint::PeerEndpoint;
use crate::peer_permissions::PermissionLists;
use crate::tor::{OnionServiceSettings, WayToTor};

/// What the operator says of the peers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerDirections {
    /// The only peers the node dials by itself, in this order; `None` when it picks them.
    pub only: Option<Vec<PeerEndpoint>>,
    /// Those of them that the operator gave by the name of their host, looked up at each dial.
    pub only_by_name: Vec<AddedPeer>,
    /// The peers dialled beside those, again and again.
    pub added: Vec<AddedPeer>,
    /// The nodes asked for addresses, then left, while the node lacks peers.
    pub seed_nodes: Vec<NodeToDial>,
    pub dns_seeding: DnsSeeding,
    pub onion: OnionReach,
    /// The way to I2P, when the operator named a router.
    pub i2p: Option<I2pSettings>,
    pub permissions: PermissionLists,
    /// The networks of the Internet, by which the peers are chosen, when the operator gave a map of them (`-asmap`).
    pub map: Option<AsMap>,
    /// The files whose blocks are taken before any peer is asked for them (`-loadblock`).
    pub block_files: Vec<PathBuf>,
}

/// How the peers of Tor reach the node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OnionReach {
    pub listening: OnionListening,
    /// The onion service to ask Tor for, if one is wanted.
    pub service: Option<OnionServiceSettings>,
}

impl OnionReach {
    /// Whether Tor, asked for the service, is asked for the way to the others too.
    #[must_use]
    pub fn asks_tor_for_the_way(&self) -> bool {
        let is_asked = |service: &OnionServiceSettings| service.way_to_tor == WayToTor::AskedOfTor;
        self.listening.target.is_some() && self.service.as_ref().is_some_and(is_asked)
    }
}

impl PeerDirections {
    /// Whether the node keeps to some peers, or dials none, and the operator named none.
    #[must_use]
    pub fn keeps_to_nobody(&self) -> bool {
        self.only.as_ref().is_some_and(Vec::is_empty) && self.only_by_name.is_empty()
    }
}

/// A peer that the operator named: with `-addnode`, or with `-connect` by the name of its host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddedPeer {
    /// As the operator wrote it: what `getaddednodeinfo` shows.
    pub text: String,
    pub node: NodeToDial,
}

/// Whether the chain's DNS seeds are asked for addresses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DnsSeeding {
    #[default]
    Asked,
    /// `-forcednsseed`: at each start, even with a node to ask for addresses first.
    AlwaysAsked,
    /// `-dnsseed=0`, or no network of the Internet to reach the nodes they name.
    Off,
}

/// A node that the operator named, or a seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeToDial {
    pub host: NodeHost,
    pub port: u16,
}

/// Who a node asked for addresses is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeHost {
    /// By its address.
    Endpoint(PeerEndpoint),
    /// By its name, which the proxy looks up when there is one.
    Name(String),
}

impl From<PeerEndpoint> for NodeToDial {
    fn from(endpoint: PeerEndpoint) -> NodeToDial {
        NodeToDial {
            port: endpoint.port(),
            host: NodeHost::Endpoint(endpoint),
        }
    }
}

impl From<SocketAddr> for NodeToDial {
    fn from(address: SocketAddr) -> NodeToDial {
        PeerEndpoint::from(address).into()
    }
}

impl std::fmt::Display for NodeToDial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.host {
            NodeHost::Endpoint(endpoint) => write!(formatter, "{endpoint}"),
            NodeHost::Name(name) => write!(formatter, "{name}:{}", self.port),
        }
    }
}

impl NodeToDial {
    /// The same node for one that has CJDNS ([`PeerEndpoint::read_with_cjdns`]).
    #[must_use]
    pub fn read_with_cjdns(self) -> NodeToDial {
        match self.host {
            NodeHost::Endpoint(endpoint) => endpoint.read_with_cjdns().into(),
            NodeHost::Name(_) => self,
        }
    }

    /// The node as an operator writes it, on a chain whose nodes listen on `default_port`: that port goes without saying.
    #[must_use]
    pub fn text_with_default_port(&self, default_port: u16) -> String {
        if self.port != default_port {
            return self.to_string();
        }
        match &self.host {
            NodeHost::Endpoint(PeerEndpoint::Internet(address)) => address.ip().to_string(),
            NodeHost::Endpoint(PeerEndpoint::Onion(onion)) => onion.address.to_string(),
            NodeHost::Endpoint(PeerEndpoint::I2p(i2p)) => i2p.address.to_string(),
            NodeHost::Endpoint(PeerEndpoint::Cjdns(cjdns)) => cjdns.address.to_string(),
            NodeHost::Name(name) => name.clone(),
        }
    }

    /// The node `text` names, at `default_port` when it gives none; `None` for a text no host may
    /// have.
    #[must_use]
    pub fn parse(text: &str, default_port: u16) -> Option<NodeToDial> {
        if let Ok(endpoint) = PeerEndpoint::parse_with_default_port(text, default_port) {
            return Some(endpoint.into());
        }
        let (name, port) = match text.rsplit_once(':') {
            Some((name, port_text)) => (name, port_text.parse().ok()?),
            None => (text, default_port),
        };
        NodeToDial::is_host_name(name).then(|| NodeToDial {
            host: NodeHost::Name(name.to_owned()),
            port,
        })
    }

    /// The DNS seed `seed` as a node to ask: the dot that ends a full name is the resolver's, not
    /// the name's. That of a signet of one's own may name its port, or be an address.
    #[must_use]
    pub fn of_dns_seed(seed: &str, default_port: u16) -> NodeToDial {
        let name = seed.trim_end_matches('.');
        NodeToDial::parse(name, default_port).unwrap_or_else(|| NodeToDial {
            host: NodeHost::Name(name.to_owned()),
            port: default_port,
        })
    }

    /// Whether `name` is written as a host's name: letters, digits, dashes, underscores and dots,
    /// and no address of Tor or of I2P, which would have been read as one.
    fn is_host_name(name: &str) -> bool {
        let is_of_a_name = |letter: char| letter.is_ascii_alphanumeric() || "-_.".contains(letter);
        !name.is_empty()
            && name.chars().all(is_of_a_name)
            && !name.to_ascii_lowercase().ends_with(ONION_SUFFIX)
            && !name.to_ascii_lowercase().ends_with(I2P_SUFFIX)
    }
}

#[cfg(test)]
mod tests {
    use super::{NodeHost, NodeToDial};

    const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

    fn seed(text: &str) -> Option<String> {
        NodeToDial::parse(text, 8_333).map(|node| node.to_string())
    }

    #[test]
    fn passing_a_name_an_address_and_an_onion_service_are_seed_nodes() {
        assert_eq!(seed("seed.example").unwrap(), "seed.example:8333");
        assert_eq!(seed("seed.example:18333").unwrap(), "seed.example:18333");
        assert_eq!(seed("8.8.8.8").unwrap(), "8.8.8.8:8333");
        assert_eq!(seed("[2a01:4f8::1]:1").unwrap(), "[2a01:4f8::1]:1");
        assert_eq!(seed(ONION).unwrap(), format!("{ONION}:8333"));
    }

    #[test]
    fn inverse_a_seed_node_is_told_as_its_operator_wrote_it() {
        for text in [
            "seed.example",
            "seed.example:18333",
            "8.8.8.8",
            "8.8.8.8:1",
            "2a01:4f8::1",
            ONION,
        ] {
            let node = NodeToDial::parse(text, 8_333).unwrap();
            assert_eq!(node.text_with_default_port(8_333), text);
        }
    }

    /// A mistyped onion address is never looked up as a name: the lookup would tell of it.
    #[test]
    fn breaking_a_mistyped_onion_address_or_a_bad_name_is_no_seed_node() {
        let mistyped = ONION.replacen('p', "q", 1);
        for text in [
            mistyped.as_str(),
            "seed example",
            "",
            ":8333",
            "seed.example:x",
        ] {
            assert_eq!(seed(text), None, "{text}");
        }
    }

    #[test]
    fn neutral_an_address_is_never_taken_for_a_name() {
        let node = NodeToDial::parse("8.8.8.8:1", 8_333).unwrap();

        assert!(matches!(node.host, NodeHost::Endpoint(_)));
    }

    #[test]
    fn inverse_a_seed_node_written_is_read_back() {
        for text in ["seed.example:18333", "8.8.8.8:8333"] {
            let node = NodeToDial::parse(text, 1).unwrap();
            assert_eq!(NodeToDial::parse(&node.to_string(), 2), Some(node));
        }
    }

    #[test]
    fn derived_a_dns_seed_loses_the_dot_that_ends_it() {
        let node = NodeToDial::of_dns_seed("seed.example.", 8_333);

        assert_eq!(node.to_string(), "seed.example:8333");
    }
}
