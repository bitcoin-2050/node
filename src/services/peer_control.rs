//! What the operator changes of the peers, done in the pool.

use bitcoin2050_p2p::message::NetworkMessage;

use super::peer_facts::find_peer;
use super::requests::{DisconnectTarget, PeerControl, answer_caller};
use crate::clock::signed_unix_seconds;
use crate::peer_pool::PeerPool;

/// Does `control` and answers it.
pub fn answer_peer_control(pool: &mut PeerPool, control: PeerControl) {
    let now = signed_unix_seconds();
    match control {
        PeerControl::PingEveryPeer { reply } => {
            pool.ping_every_peer();
            answer_caller(&reply, ());
        }
        PeerControl::Ban { net, ban, reply } => {
            let is_new = !pool.bans().has(&net, now);
            if is_new {
                pool.ban(net, ban);
            }
            answer_caller(&reply, is_new);
        }
        PeerControl::Unban { net, reply } => {
            answer_caller(&reply, pool.bans().remove(&net));
        }
        PeerControl::ClearBans { reply } => {
            pool.bans().clear();
            answer_caller(&reply, ());
        }
        PeerControl::Bans { reply } => answer_caller(&reply, pool.bans().bans_at(now)),
        PeerControl::SetNetworkActive { is_active, reply } => {
            pool.set_network_active(is_active);
            answer_caller(&reply, pool.is_network_active());
        }
        PeerControl::UploadStanding { reply } => {
            answer_caller(&reply, pool.upload_standing());
        }
        PeerControl::AddAddress {
            address,
            table,
            reply,
        } => {
            let address = pool.as_read_here(address);
            answer_caller(&reply, pool.address_book_mut().add_by_hand(address, table));
        }
        PeerControl::Addresses { reply } => {
            answer_caller(&reply, pool.address_book().placed_addresses());
        }
        PeerControl::SendMessage {
            peer_number,
            message,
            reply,
        } => {
            let peer = find_peer(pool, &DisconnectTarget::PeerNumber(peer_number));
            let is_there =
                peer.is_some_and(|peer| pool.send(peer, NetworkMessage::Unknown(message)));
            answer_caller(&reply, is_there);
        }
    }
}
