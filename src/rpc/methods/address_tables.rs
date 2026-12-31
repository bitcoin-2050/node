//! The address book looked at and filled by hand, for tests: `addpeeraddress`, `getrawaddrman`; and
//! `exportasmap`, of the map that this node does not carry.

use std::net::IpAddr;

use super::peer_control::ask;
use crate::address_book::by_hand::{HandAdmission, PlacedAddress, WantedTable};
use crate::i2p::I2pAddress;
use crate::onion_address::OnionAddress;
use crate::peer_endpoint::{PeerEndpoint, PeerHost};
use crate::rpc::answers::{Answer, boolean, hex, map, number, object, text, time};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::methods::network::host_text;
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::requests::PeerControl;

const ADD_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required("address", ParamType::String, "The address of the peer."),
    ParamSpec::required("port", ParamType::Number, "Its port."),
    ParamSpec::optional(
        "tried",
        ParamType::Bool,
        "Whether it goes with those already reached (\"tried\") instead of those only heard of (\"new\").",
    )
    .or_value("false"),
];
const EXPORT_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "path",
    ParamType::String,
    "Where the file goes; a path that is not whole starts in the data directory.",
)];

const ADDPEERADDRESS_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        boolean("success", "Whether it went well."),
        text("error", "What went wrong.").if_any(),
    ]],
    "",
)];

const GETRAWADDRMAN_ANSWERS: &[Answer] = &[map(
    "",
    &map(
        "",
        &object(
            "",
            &[&[
                text("address", "The address."),
                number(
                    "mapped_as",
                    "The network of the Internet it belongs to, by the map of -asmap.",
                )
                .if_any(),
                number("port", "The port."),
                text("network", "ipv4, ipv6, onion, i2p or cjdns."),
                number(
                    "services",
                    "The services that the node offers, as a number.",
                ),
                time("time", "When the node at this address was last heard of."),
                text("source", "Who told of the address.").if_any(),
                text("source_network", "The network of who told of it.").if_any(),
                number(
                    "source_mapped_as",
                    "The network of the Internet of who told of it.",
                )
                .if_any(),
            ]],
            "",
        ),
        "",
    ),
    "",
)];

const EXPORTASMAP_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("path", "Where the file is."),
        number("bytes_written", "How many bytes the file has."),
        hex("file_hash", "The SHA-256 of the file."),
    ]],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "addpeeraddress",
        category: Category::Hidden,
        params: &ADD_PARAMS,
        answers: ADDPEERADDRESS_ANSWERS,
        summary: "Puts a peer among the addresses that the node knows. For tests.",
        handler: addpeeraddress,
    },
    MethodSpec {
        name: "getrawaddrman",
        category: Category::Hidden,
        params: &[],
        answers: GETRAWADDRMAN_ANSWERS,
        summary: "EXPERIMENTAL: this answer may change.\n\nGives every peer address that the node knows, in the place where it is kept.\nThe node does not keep who told it of an address.",
        handler: getrawaddrman,
    },
    MethodSpec {
        name: "exportasmap",
        category: Category::Network,
        params: &EXPORT_PARAMS,
        answers: EXPORTASMAP_ANSWERS,
        summary: "Writes the map of the networks (ASMap) that comes with the node to a file, in the place of the one that may be there.",
        handler: exportasmap,
    },
];

fn addpeeraddress(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let text = scope.params.string(0)?;
    let port = scope.params.wide_integer_or(1, 0)?;
    let port = u16::try_from(port)
        .map_err(|_| RpcError::new(RpcErrorCode::MiscError, "JSON integer out of range"))?;
    let table = if scope.params.bool_or(2, false)? {
        WantedTable::Tried
    } else {
        WantedTable::New
    };
    let host = host_of(text).ok_or_else(|| {
        RpcError::new(RpcErrorCode::ClientInvalidIpOrSubnet, "Invalid IP address")
    })?;
    let admission = ask(scope, |reply| PeerControl::AddAddress {
        address: host.at_port(port),
        table,
        reply,
    })?;
    let mut answer = JsonObject::new();
    if admission == HandAdmission::NotAdded {
        answer.push("error", Json::string("failed-adding-to-new"));
    }
    answer.push("success", Json::Bool(admission == HandAdmission::Added));
    Ok(Json::Object(answer))
}

/// The host written as an address, in brackets or not; a name is none.
fn host_of(text: &str) -> Option<PeerHost> {
    if let Ok(onion_address) = text.parse::<OnionAddress>() {
        return Some(PeerHost::Onion(onion_address));
    }
    if let Ok(i2p_address) = text.parse::<I2pAddress>() {
        return Some(PeerHost::I2p(i2p_address));
    }
    let inside = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'));
    let address: IpAddr = inside.unwrap_or(text).parse().ok()?;
    Some(PeerHost::Internet(address.to_canonical()))
}

fn getrawaddrman(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let addresses = ask(scope, |reply| PeerControl::Addresses { reply })?;
    let mut answer = JsonObject::new();
    for (name, table) in [("new", WantedTable::New), ("tried", WantedTable::Tried)] {
        let mut shown = JsonObject::new();
        for placed in addresses.iter().filter(|placed| placed.table == table) {
            let place = format!("{}/{}", placed.bucket, placed.position);
            shown.push(&place, address_json(placed));
        }
        answer.push(name, Json::Object(shown));
    }
    Ok(Json::Object(answer))
}

fn address_json(placed: &PlacedAddress) -> Json {
    let endpoint: &PeerEndpoint = &placed.address;
    let mut object = JsonObject::new();
    object.push("address", Json::String(host_text(endpoint)));
    if let Some(network) = placed.announced_by {
        object.push("mapped_as", Json::unsigned(u64::from(network.value())));
    }
    object.push("port", Json::unsigned(u64::from(endpoint.port())));
    object.push("services", Json::unsigned(placed.services.bits()));
    let last_seen = u64::from(placed.last_seen_seconds);
    object.push("time", Json::unsigned(last_seen));
    let network = endpoint.host().shown_network_name();
    object.push("network", Json::string(network));
    Json::Object(object)
}

/// This node carries no map of the networks of the Internet.
fn exportasmap(_scope: &CallScope<'_>) -> Result<Json, RpcError> {
    Err(RpcError::new(
        RpcErrorCode::MiscError,
        "No embedded ASMap data available",
    ))
}
