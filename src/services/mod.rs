//! What the node's interfaces (RPC, REST, ZMQ, mining) share with the follower ([`crate::follow`]),
//! which alone holds the UTXO set, the storage and the peers.

pub mod block_command;
pub mod blocks_to_come;
pub mod branches_left;
pub mod chain_view;
pub mod chainstates;
pub mod event_queue;
pub mod launch;
pub mod notifications;
pub mod peer_control;
pub mod peer_facts;
pub mod requests;
pub mod sync_publication;
