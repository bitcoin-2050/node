//! The nodes `addnode` names, and those of `-connect` known by the name of their host, held by the pool, so that the command works from the start on, the
//! initial sync included.

use std::time::Duration;

use super::{AskedBy, PeerId, PeerPool, RunningPeer};
use crate::clock::Instant;
use crate::dialer::unmapped;
use crate::peer::TransportChoice;
use crate::peer_directions::{AddedPeer, NodeHost, NodeToDial};
use crate::peer_endpoint::{PeerEndpoint, PeerNetwork};
use crate::services::requests::{
    AddNodeCommand, AddedNodeConnection, AddedNodeInfo, PeerCommandRefusal,
};

/// The nodes added that are peers at a time: the others wait for a place. Those of `-connect` are not counted.
pub(super) const MAX_ADDED_PEERS: usize = 8;
/// The wait between two dials of a node added.
const WAIT_AFTER_A_DIAL: Duration = Duration::from_mins(1);
/// The same when it is among the only peers of the node.
const WAIT_AFTER_DIALLING_AN_ONLY_PEER: Duration = Duration::from_secs(5);
/// The wait between two looks at the nodes.
const WAIT_BETWEEN_LOOKS: Duration = Duration::from_secs(2);

/// Which command or option named a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NamedBy {
    /// `addnode`, or `-addnode`: `getaddednodeinfo` shows it.
    AddNode,
    /// `-connect`.
    Connect,
}

/// A node named again and again: as the caller wrote it, and read.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AddedNode {
    text: String,
    node: NodeToDial,
    named_by: NamedBy,
    /// The transport to call it in first, when the operator chose one.
    transport: Option<TransportChoice>,
    /// Not dialled before: at once for one never dialled.
    due_at: Instant,
}

impl AddedNode {
    /// How long after a dial it is dialled again.
    const fn wait_after_a_dial(&self) -> Duration {
        match self.named_by {
            NamedBy::AddNode => WAIT_AFTER_A_DIAL,
            NamedBy::Connect => WAIT_AFTER_DIALLING_AN_ONLY_PEER,
        }
    }

    /// Whether `running`, at `place`, is a connection to it: dialled by its name, or at its address.
    fn is_reached_by(&self, running: &RunningPeer, place: PeerEndpoint) -> bool {
        match &self.node.host {
            NodeHost::Endpoint(endpoint) => place == unmapped(*endpoint),
            NodeHost::Name(_) => running.dialled_name.as_ref() == Some(&self.text),
        }
    }
}

/// The nodes added, and when they are next looked at.
#[derive(Debug, Default)]
pub(super) struct AddedNodes {
    nodes: Vec<AddedNode>,
    next_look_at: Option<Instant>,
}

impl PeerPool {
    /// Dials `added`, the operator's own, now and whenever one is away.
    pub fn keep_added_peers(&mut self, added: Vec<AddedPeer>) {
        for peer in added {
            // One named twice is kept once.
            let _refusal = self.command_added_node(peer.text, peer.node, AddNodeCommand::Add);
        }
    }

    /// Dials `named`, the peers of `-connect` known by the name of their host, now and whenever one is
    /// away.
    pub fn keep_only_peers_by_name(&mut self, named: Vec<AddedPeer>) {
        for peer in named {
            self.keep_dialling(peer.text, peer.node, NamedBy::Connect, None);
        }
    }

    /// Dials the node now, if there is a place for it, and whenever it is away.
    fn keep_dialling(
        &mut self,
        text: String,
        node: NodeToDial,
        named_by: NamedBy,
        transport: Option<TransportChoice>,
    ) {
        let now = Instant::now();
        self.added_nodes.nodes.push(AddedNode {
            text,
            node,
            named_by,
            transport,
            due_at: now,
        });
        self.added_nodes.next_look_at = Some(now);
        self.dial_added_nodes_when_due(now);
    }

    /// [`PeerPool::command_added_node_over`], in the transport of any node that the operator names.
    ///
    /// # Errors
    ///
    /// [`PeerCommandRefusal`]: added already, or never added.
    pub fn command_added_node(
        &mut self,
        text: String,
        node: impl Into<NodeToDial>,
        command: AddNodeCommand,
    ) -> Result<(), PeerCommandRefusal> {
        self.command_added_node_over(text, node, command, None)
            .map(|_called| ())
    }

    /// `addnode`'s `add`, `remove` and `onetry`: a node is added once, by its text or its address,
    /// and dialled as soon as there is a place for it ([`MAX_ADDED_PEERS`]); it is removed by its text. One tried once needs no
    /// place, and is given back: whoever asked waits for its connection. It is called in `transport` first, when there is one.
    ///
    /// # Errors
    ///
    /// [`PeerCommandRefusal`]: added already, or never added.
    pub fn command_added_node_over(
        &mut self,
        text: String,
        node: impl Into<NodeToDial>,
        command: AddNodeCommand,
        transport: Option<TransportChoice>,
    ) -> Result<Option<PeerId>, PeerCommandRefusal> {
        let node = self.node_as_read_here(node.into());
        let nodes = &mut self.added_nodes.nodes;
        match command {
            AddNodeCommand::OneTry => return Ok(self.dial_node(&text, &node, transport)),
            AddNodeCommand::Add => {
                let mut known = nodes.iter();
                if known.any(|added| added.text == text || added.node == node) {
                    return Err(PeerCommandRefusal::AlreadyAdded);
                }
                self.keep_dialling(text, node, NamedBy::AddNode, transport);
            }
            AddNodeCommand::Remove => {
                let is_named =
                    |added: &AddedNode| added.named_by == NamedBy::AddNode && added.text == text;
                let Some(position) = nodes.iter().position(is_named) else {
                    return Err(PeerCommandRefusal::NotAdded);
                };
                nodes.remove(position);
            }
        }
        Ok(None)
    }

    /// `node`, on CJDNS when its address is of that range and the node is there.
    fn node_as_read_here(&self, node: NodeToDial) -> NodeToDial {
        if self.reachable.contains(PeerNetwork::Cjdns) {
            node.read_with_cjdns()
        } else {
            node
        }
    }

    /// The nodes added, each with the connection of a peer at its address.
    #[must_use]
    pub fn added_node_infos(&self) -> Vec<AddedNodeInfo> {
        let mut infos = Vec::with_capacity(self.added_nodes.nodes.len());
        for added in &self.added_nodes.nodes {
            if added.named_by == NamedBy::Connect {
                continue;
            }
            let mut connection = None;
            for (peer, running) in &self.peers {
                let place = self.places.place_of(*peer);
                if running.has_an_open_connection() && added.is_reached_by(running, place) {
                    connection = Some(AddedNodeConnection {
                        address: place,
                        is_inbound: !running.kind.is_outbound(),
                    });
                    break;
                }
            }
            infos.push(AddedNodeInfo {
                text: added.text.clone(),
                connection,
            });
        }
        infos
    }

    /// Dials at once the added nodes that are away: a way to some of them has just opened.
    pub(super) fn look_at_added_nodes_now(&mut self) {
        let now = Instant::now();
        for added in &mut self.added_nodes.nodes {
            added.due_at = now;
        }
        if !self.added_nodes.nodes.is_empty() {
            self.added_nodes.next_look_at = Some(now);
        }
    }

    /// Dials the added nodes that are away, and due at `now`, in the order they were given, as long as there is a place for them.
    pub(super) fn dial_added_nodes_when_due(&mut self, now: Instant) {
        if self.added_nodes.next_look_at.is_none_or(|due| now < due) {
            return;
        }
        self.added_nodes.next_look_at = Some(now + WAIT_BETWEEN_LOOKS);
        let takes_a_place =
            |running: &&RunningPeer| running.asked_by == AskedBy::TheListOfNodesAdded;
        let taken_count = self.peers.values().filter(takes_a_place).count();
        let mut free_count = MAX_ADDED_PEERS.saturating_sub(taken_count);
        let mut to_dial = Vec::new();
        for added in &mut self.added_nodes.nodes {
            let mut peers = self.peers.iter();
            let is_a_peer = peers
                .any(|(peer, running)| added.is_reached_by(running, self.places.place_of(*peer)));
            if now < added.due_at || is_a_peer {
                continue;
            }
            if added.named_by == NamedBy::AddNode {
                if free_count == 0 {
                    continue;
                }
                free_count = free_count.saturating_sub(1);
            }
            added.due_at = now + added.wait_after_a_dial();
            to_dial.push(added.clone());
        }
        for added in to_dial {
            let dialled = self.dial_node(&added.text, &added.node, added.transport);
            let running = dialled.and_then(|peer| self.peers.get_mut(&peer));
            if let (Some(running), NamedBy::AddNode) = (running, added.named_by) {
                running.asked_by = AskedBy::TheListOfNodesAdded;
            }
        }
    }
}
