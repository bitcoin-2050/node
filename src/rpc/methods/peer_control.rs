//! What the operator changes of the peers: `ping`, `setban`, `listbanned`, `clearbanned`,
//! `setnetworkactive`; and `sendmsgtopeer`, for tests.

use std::sync::mpsc::Sender;

use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::constants::COMMAND_SIZE_BYTES;
use bitcoin2050_p2p::message::MessageFrame;

use super::{now_seconds, warmup_of};
use crate::ban_list::{Ban, BannedNet};
use crate::rpc::answers::{Answer, NOTHING, boolean, list, object, text, time};
use crate::rpc::json::{Json, JsonObject, decode_hex};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::requests::{LocalRequest, PeerControl};

const SET_BAN_PARAMS: [ParamSpec; 4] = [
    ParamSpec::required(
        "subnet",
        ParamType::String,
        "An address, or a whole range of them written with its mask.",
    ),
    ParamSpec::required(
        "command",
        ParamType::String,
        "\"add\" to ban it, \"remove\" to let it come back.",
    ),
    ParamSpec::optional(
        "bantime",
        ParamType::Number,
        "For how many seconds, or until when with absolute; 0 for what -bantime says.",
    )
    .or_value("0"),
    ParamSpec::optional(
        "absolute",
        ParamType::Bool,
        "If set, the bantime must be an absolute timestamp expressed in UNIX epoch time",
    )
    .or_value("false"),
];
const SET_NETWORK_ACTIVE_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "state",
    ParamType::Bool,
    "true to talk to the network, false to leave it.",
)];

const SEND_MESSAGE_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required("peer_id", ParamType::Number, "The number of the peer."),
    ParamSpec::required(
        "msg_type",
        ParamType::String,
        "The message type (maximum length 12)",
    ),
    ParamSpec::required(
        "msg",
        ParamType::Hex,
        "What the message holds, in hexadecimal, without its header.",
    ),
];

const LISTBANNED_ANSWERS: &[Answer] = &[list(
    "",
    &[object(
        "",
        &[&[
            text("address", "The address or the network banned."),
            time("ban_created", "When the ban was made."),
            time("banned_until", "When the ban ends."),
            time("ban_duration", "How long the ban lasts, in seconds."),
            time(
                "time_remaining",
                "How long the ban still lasts, in seconds.",
            ),
        ]],
        "",
    )],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "ping",
        category: Category::Network,
        params: &[],
        answers: &[NOTHING],
        summary: "Asks each peer to answer at once, to measure how long it takes.\ngetpeerinfo tells what was measured.\nThe answer waits its turn behind what the peer already does: a busy peer looks far.",
        handler: ping,
    },
    MethodSpec {
        name: "setban",
        category: Category::Network,
        params: &SET_BAN_PARAMS,
        answers: &[NOTHING],
        summary: "Bans an address or a range of them, or lets it come back.",
        handler: setban,
    },
    MethodSpec {
        name: "listbanned",
        category: Category::Network,
        params: &[],
        answers: LISTBANNED_ANSWERS,
        summary: "Gives the addresses that are banned.",
        handler: listbanned,
    },
    MethodSpec {
        name: "clearbanned",
        category: Category::Network,
        params: &[],
        answers: &[NOTHING],
        summary: "Lets everybody come back.",
        handler: clearbanned,
    },
    MethodSpec {
        name: "setnetworkactive",
        category: Category::Network,
        params: &SET_NETWORK_ACTIVE_PARAMS,
        answers: &[boolean("", "What was asked for.")],
        summary: "Leaves the network, or comes back to it.",
        handler: setnetworkactive,
    },
    MethodSpec {
        name: "sendmsgtopeer",
        category: Category::Hidden,
        params: &SEND_MESSAGE_PARAMS,
        answers: &[object("", &[], "")],
        summary: "Sends a message to a peer, whatever it holds: only its header is made here.\nFor tests.",
        handler: sendmsgtopeer,
    },
];

/// Asks the follower, or the initial sync before it.
pub(super) fn ask<Answer>(
    scope: &CallScope<'_>,
    control: impl FnOnce(Sender<Answer>) -> PeerControl,
) -> Result<Answer, RpcError> {
    let requests = &scope.context.requests;
    let answer = requests.ask(|reply| LocalRequest::PeerControl(control(reply)));
    answer.map_err(warmup_of)
}

fn ping(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    ask(scope, |reply| PeerControl::PingEveryPeer { reply })?;
    Ok(Json::Null)
}

fn setban(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let text = scope.params.string(0)?;
    let command = scope.params.string(1)?;
    if command != "add" && command != "remove" {
        let method = scope.table.find("setban");
        let help = method.map_or_else(String::new, MethodSpec::help_text);
        return Err(RpcError::new(RpcErrorCode::MiscError, &help));
    }
    let invalid = |message: &str| RpcError::new(RpcErrorCode::ClientInvalidIpOrSubnet, message);
    let net = BannedNet::parse(text).ok_or_else(|| invalid("Error: Invalid IP/Subnet"))?;
    if command == "remove" {
        let was_banned = ask(scope, |reply| PeerControl::Unban { net, reply })?;
        if !was_banned {
            return Err(invalid(
                "Error: Unban failed. Requested address/subnet was not previously manually banned.",
            ));
        }
        return Ok(Json::Null);
    }
    let bans = ask(scope, |reply| PeerControl::Bans { reply })?;
    let now = now_seconds();
    let already_banned = || {
        RpcError::new(
            RpcErrorCode::ClientNodeAlreadyAdded,
            "Error: IP/Subnet already banned",
        )
    };
    // An address may be banned with its subnet already; a subnet is judged as it is written.
    let is_one_address = !text.contains('/');
    let is_known = |(known, ban): &(BannedNet, Ban)| {
        let covers = net.single_host().is_some_and(|host| known.contains(host));
        now < ban.until && (*known == net || (is_one_address && covers))
    };
    if bans.iter().any(is_known) {
        return Err(already_banned());
    }
    let ban = asked_ban(scope, now)?;
    let is_new = ask(scope, |reply| PeerControl::Ban { net, ban, reply })?;
    if !is_new {
        return Err(already_banned());
    }
    Ok(Json::Null)
}

/// The ban that the call asks for, from `now` on.
fn asked_ban(scope: &CallScope<'_>, now: i64) -> Result<Ban, RpcError> {
    let given = scope.params.wide_integer_or(2, 0)?;
    let is_absolute = scope.params.bool_or(3, false)?;
    if is_absolute && given < now {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Error: Absolute timestamp is in the past",
        ));
    }
    let until = if given <= 0 {
        now.saturating_add(scope.context.default_ban_seconds)
    } else if is_absolute {
        given
    } else {
        now.saturating_add(given)
    };
    Ok(Ban {
        created_at: now,
        until,
    })
}

fn listbanned(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let bans = ask(scope, |reply| PeerControl::Bans { reply })?;
    let now = now_seconds();
    let mut listed = Vec::with_capacity(bans.len());
    for (net, ban) in bans {
        let mut entry = JsonObject::new();
        entry.push("address", Json::String(net.to_string()));
        entry.push("ban_created", Json::signed(ban.created_at));
        entry.push("banned_until", Json::signed(ban.until));
        let duration = ban.until.saturating_sub(ban.created_at);
        entry.push("ban_duration", Json::signed(duration));
        entry.push(
            "time_remaining",
            Json::signed(ban.until.saturating_sub(now)),
        );
        listed.push(Json::Object(entry));
    }
    Ok(Json::Array(listed))
}

fn clearbanned(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    ask(scope, |reply| PeerControl::ClearBans { reply })?;
    Ok(Json::Null)
}

fn setnetworkactive(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let is_wanted_active = scope.params.bool_or(0, true)?;
    let is_active = ask(scope, |reply| PeerControl::SetNetworkActive {
        is_active: is_wanted_active,
        reply,
    })?;
    Ok(Json::Bool(is_active))
}

/// The bytes written in `text`, two digits each, which spaces may set apart; none for a message
/// without a body.
fn message_body_of(text: &str) -> Option<Vec<u8>> {
    let mut body = Vec::with_capacity(text.len() / 2);
    for digits in text.split_ascii_whitespace() {
        body.extend(decode_hex(digits)?);
    }
    Some(body)
}

fn sendmsgtopeer(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let refused = |message: &str| RpcError::new(RpcErrorCode::InvalidParameter, message);
    let peer_number = u64::try_from(scope.params.wide_integer_or(0, 0)?);
    let message_type = scope.params.string(1)?;
    if message_type.len() > COMMAND_SIZE_BYTES {
        return Err(refused(&format!(
            "Error: msg_type too long, max length is {COMMAND_SIZE_BYTES}"
        )));
    }
    let payload = message_body_of(scope.params.string(2)?)
        .ok_or_else(|| refused("Error parsing input for msg"))?;
    let command = CommandName::from_text(message_type)
        .map_err(|error| refused(&format!("Error: msg_type: {error}")))?;
    let message = MessageFrame { command, payload };
    let is_sent = match peer_number {
        Ok(peer_number) => ask(scope, |reply| PeerControl::SendMessage {
            peer_number,
            message,
            reply,
        })?,
        // No peer has a number below zero.
        Err(_) => false,
    };
    if !is_sent {
        return Err(RpcError::new(
            RpcErrorCode::MiscError,
            "Error: Could not send message to peer",
        ));
    }
    Ok(Json::Object(JsonObject::new()))
}

#[cfg(test)]
mod tests {
    use super::message_body_of;

    #[test]
    fn passing_the_bytes_of_a_message_may_be_set_apart() {
        assert_eq!(message_body_of("00ff"), Some(vec![0, 255]));
        assert_eq!(message_body_of(" 00 ff\n"), Some(vec![0, 255]));
    }

    #[test]
    fn neutral_a_message_may_have_no_body() {
        assert_eq!(message_body_of(""), Some(Vec::new()));
    }

    #[test]
    fn breaking_half_a_byte_is_no_message() {
        for text in ["0", "0 0", "000", "0g"] {
            assert_eq!(message_body_of(text), None, "{text}");
        }
    }
}
