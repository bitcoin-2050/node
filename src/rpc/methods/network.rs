//! The `network` methods. What the node does not keep is given as zero or empty.

use crate::peer_directions::{NodeHost, NodeToDial};
use crate::peer_endpoint::{PeerEndpoint, PeerHost, PeerNetwork};
use crate::rpc::answers::{
    Answer, NOTHING, amount, boolean, hex, list, map, number, object, text, time,
};
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::handshake::NODE_PROTOCOL_VERSION;

use super::peer_control::ask;
use super::{warmup_of, warnings_of};
use bitcoin2050_p2p::message::ServiceFlags;

use crate::address::GossipedAddress;
use crate::address_book::{AddressTableSizes, TableSizes};
use crate::address_relay::WantedAddresses;
use crate::dialer::StreamIsolation;
use crate::interfaces_version::INTERFACES_VERSION;
use crate::mempool::options::MempoolOptions;
use crate::peer::TransportChoice;
use crate::peer_pool::RequestedConnection;
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_answers::WARNINGS;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::chain_view::{ChainPlace, PublishedChain};
use crate::services::requests::{
    AddNodeCommand, AddedNodeInfo, DisconnectTarget, LocalAddressInfo, LocalRequest, NetworkReach,
    PeerCommandRefusal, PeerControl, PeerSummary,
};
use crate::tx_relay::announcement::InventoryBucketInfo;
use crate::upload_target::{TIMEFRAME_SECONDS, UploadStanding};

/// The service names, by bit.
const SERVICE_NAMES: [(u64, &str); 6] = [
    (1, "NETWORK"),
    (1 << 2, "BLOOM"),
    (1 << 3, "WITNESS"),
    (1 << 6, "COMPACT_FILTERS"),
    (1 << 10, "NETWORK_LIMITED"),
    (1 << 11, "P2P_V2"),
];
/// The networks `getnetworkinfo` lists, in order.
const NETWORK_NAMES: [&str; 5] = ["ipv4", "ipv6", "onion", "i2p", "cjdns"];

const NO_PARAMS: [ParamSpec; 0] = [];
const ADDNODE_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required(
        "node",
        ParamType::String,
        "The address of the peer to connect to",
    ),
    ParamSpec::required(
        "command",
        ParamType::String,
        "\"add\" to stay connected to the node, \"remove\" to stop, \"onetry\" to try once.",
    ),
    ParamSpec::optional(
        "v2transport",
        ParamType::Bool,
        "Whether the connection is encrypted (BIP324); not looked at with \"remove\".",
    )
    .or_else_told("what -v2transport says"),
];
const DISCONNECTNODE_PARAMS: [ParamSpec; 2] = [
    ParamSpec::optional(
        "address",
        ParamType::String,
        "The address of the peer, with its port.",
    )
    .or_else_told("the peer that nodeid names"),
    ParamSpec::optional(
        "nodeid",
        ParamType::Number,
        "The number of the peer, which getpeerinfo gives.",
    )
    .or_else_told("the peer that address names"),
];

const ADDCONNECTION_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required(
        "address",
        ParamType::String,
        "The address to connect to, with its port.",
    ),
    ParamSpec::required(
        "connection_type",
        ParamType::String,
        "Type of connection to open (\"outbound-full-relay\", \"block-relay-only\" or \"feeler\").",
    ),
    ParamSpec::required(
        "v2transport",
        ParamType::Bool,
        "Whether the connection is encrypted (BIP324).",
    ),
];

const GETNODEADDRESSES_PARAMS: [ParamSpec; 2] = [
    ParamSpec::optional(
        "count",
        ParamType::Number,
        "How many addresses at most; 0 for all of them.",
    )
    .or_value("1"),
    ParamSpec::optional(
        "network",
        ParamType::String,
        "The only network wanted: ipv4, ipv6, onion, i2p or cjdns.",
    )
    .or_else_told("all of them"),
];

const GETADDEDNODEINFO_PARAMS: [ParamSpec; 1] =
    [
        ParamSpec::optional("node", ParamType::String, "The only node to tell of.")
            .or_else_told("all of them"),
    ];

/// A peer with which new blocks go without being asked for.
const RELAY_ROLE: &[Answer] = &[
    number("id", "The number of the peer."),
    boolean("inbound", "Whether it is the peer that connected."),
    time("since", "Since when."),
    number("seconds", "For how many seconds."),
];

const GETPEERINFO_ANSWERS: &[Answer] = &[list(
    "",
    &[object(
        "",
        &[&[
            number("id", "The number of the peer."),
            text("addr", "Its address and its port."),
            text(
                "addrbind",
                "The address of this node that the connection uses.",
            )
            .if_any(),
            text(
                "addrlocal",
                "The address of this node, as the peer sees it.",
            )
            .if_any(),
            text("network", "ipv4, ipv6, onion, i2p or cjdns."),
            number(
                "mapped_as",
                "The network of the Internet it belongs to, by the map of -asmap.",
            )
            .if_any(),
            hex(
                "services",
                "The services that the node offers, as a number.",
            ),
            list(
                "servicesnames",
                &[text("", "")],
                "The services it offers, by name.",
            ),
            boolean("relaytxes", "Whether payments are told to it."),
            number(
                "last_inv_sequence",
                "The number of the last change of the mempool that it was told.",
            ),
            number("inv_to_send", "How many payments wait to be told to it."),
            time("lastsend", "When something was last sent to it."),
            time("lastrecv", "When something last came from it."),
            time(
                "last_transaction",
                "When it last gave a payment that was new and good.",
            ),
            time(
                "last_block",
                "When it last gave a block that was new and good.",
            ),
            number("bytessent", "How many bytes were sent to it."),
            number("bytesrecv", "How many bytes came from it."),
            time("conntime", "When it was connected."),
            number(
                "timeoffset",
                "How far the clocks of the peers are from this one, in seconds.",
            ),
            number(
                "pingtime",
                "How long its last answer to a ping took, in seconds.",
            )
            .if_any(),
            number("minping", "How long the fastest took, in seconds.").if_any(),
            number(
                "pingwait",
                "For how long a ping has had no answer, in seconds.",
            )
            .if_any(),
            number("version", "The version."),
            text("subver", "What it calls itself."),
            boolean("inbound", "Whether it called this node."),
            boolean("bip152_hb_to", "Whether it was asked to push its blocks."),
            boolean(
                "bip152_hb_from",
                "Whether it asked for the blocks to be pushed to it.",
            ),
            number(
                "presynced_headers",
                "How far the first reading of its headers is, or -1.",
            ),
            number(
                "synced_headers",
                "The last header it is known to have, or -1.",
            ),
            number(
                "synced_blocks",
                "The last block it shares with this node, or -1.",
            ),
            list(
                "inflight",
                &[number("", "")],
                "The heights of the blocks asked of it.",
            ),
            boolean(
                "addr_relay_enabled",
                "Whether addresses are exchanged with it.",
            ),
            number(
                "addr_processed",
                "How many addresses it told that were read.",
            ),
            number(
                "addr_rate_limited",
                "How many addresses it told too fast, and that were left aside.",
            ),
            list(
                "permissions",
                &[text("", "")],
                "What it may do that others may not.",
            ),
            amount(
                "minfeefilter",
                "The least fee rate it takes a payment for, in BTC/kvB.",
            ),
            map(
                "bytessent_per_msg",
                &number("", ""),
                "How many bytes were sent to it, by kind of message.",
            ),
            map(
                "bytesrecv_per_msg",
                &number("", ""),
                "How many bytes came from it, by kind of message.",
            ),
            text("connection_type", "What the connection is for."),
            text(
                "transport_protocol_type",
                "How the connection is spoken: detecting, v1 in clear or v2 encrypted.",
            ),
            text(
                "session_id",
                "What the two ends may compare to know that nobody is between them; empty when it is not encrypted.",
            ),
        ]],
        "",
    )],
    "",
)];

const GETCOMPACTRELAYINFO_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        number(
            "high_bandwidth_from_count",
            "How many peers want new blocks from us at once.",
        ),
        list(
            "high_bandwidth_from",
            &[object("", &[RELAY_ROLE], "")],
            "These peers.",
        ),
        number(
            "high_bandwidth_to_count",
            "How many peers send us new blocks at once.",
        ),
        list(
            "high_bandwidth_to",
            &[object("", &[RELAY_ROLE], "")],
            "These peers.",
        ),
    ]],
    "",
)];

const GETADDRMANINFO_ANSWERS: &[Answer] = &[map(
    "",
    &object(
        "",
        &[&[
            number("new", "How many addresses nobody has reached yet."),
            number("tried", "How many addresses were reached once."),
            number("total", "How many in all."),
        ]],
        "",
    ),
    "",
)];

const GETNODEADDRESSES_ANSWERS: &[Answer] = &[list(
    "",
    &[object(
        "",
        &[&[
            time("time", "When the node was last heard of."),
            number(
                "services",
                "The services that the node offers, as a number.",
            ),
            text("address", "The address."),
            number("port", "The port."),
            text("network", "ipv4, ipv6, onion, i2p or cjdns."),
        ]],
        "",
    )],
    "",
)];

const GETADDEDNODEINFO_ANSWERS: &[Answer] = &[list(
    "",
    &[object(
        "",
        &[&[
            text(
                "addednode",
                "The address or the name, as addnode was given it.",
            ),
            boolean("connected", "Whether the node is connected to it."),
            list(
                "addresses",
                &[object(
                    "",
                    &[&[
                        text("address", "The address of the connection."),
                        text(
                            "connected",
                            "Who opened the connection: inbound or outbound.",
                        ),
                    ]],
                    "",
                )],
                "The connections to this node, while there are any.",
            ),
        ]],
        "",
    )],
    "",
)];

const GETNETTOTALS_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        number("totalbytesrecv", "How many bytes were received."),
        number("totalbytessent", "How many bytes were sent."),
        time("timemillis", "The time now, in milliseconds."),
        object(
            "uploadtarget",
            &[&[
                number("timeframe", "Over how many seconds the limit holds."),
                number(
                    "target",
                    "The number that the hash of a block may not pass.",
                ),
                boolean("target_reached", "Whether the limit is reached."),
                boolean(
                    "serve_historical_blocks",
                    "Whether old blocks are still given.",
                ),
                number(
                    "bytes_left_in_cycle",
                    "How many bytes may still be sent before the end of the day of the limit.",
                ),
                number(
                    "time_left_in_cycle",
                    "How many seconds are left in the day of the limit.",
                ),
            ]],
            "The limit of what is sent in a day.",
        ),
    ]],
    "",
)];

const GETNETWORKINFO_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        number("version", "The version of the node, as a number."),
        text("subversion", "What the node calls itself to its peers."),
        number(
            "protocolversion",
            "The version of the protocol that the node speaks.",
        ),
        hex(
            "localservices",
            "The services offered, as a number in hexadecimal.",
        ),
        list(
            "localservicesnames",
            &[text("", "")],
            "The services offered, by name.",
        ),
        boolean("localrelay", "Whether payments are asked of the peers."),
        number(
            "timeoffset",
            "How far the clocks of the peers are from this one, in seconds.",
        ),
        number(
            "tx_send_rate",
            "How many payments are told each second at most.",
        ),
        map(
            "inv_buckets",
            &object(
                "",
                &[&[
                    number("backlog", "How many payments wait to be told to the peers."),
                    number("count_tok", "How many payments may be told at once now."),
                    number(
                        "size_tok",
                        "How many bytes of payments may be told at once now.",
                    ),
                ]],
                "",
            ),
            "How fast payments are told to the peers, one way after the other.",
        ),
        number("connections", "How many peers are connected."),
        number("connections_in", "How many of them called this node."),
        number("connections_out", "How many of them this node called."),
        boolean("networkactive", "Whether the node speaks to its peers."),
        list(
            "networks",
            &[object(
                "",
                &[&[
                    text("name", "The network."),
                    boolean("limited", "Whether -onlynet leaves this network out."),
                    boolean("reachable", "Whether the node calls peers there."),
                    text(
                        "proxy",
                        "The proxy that this network is reached through; empty when there is none.",
                    ),
                    boolean(
                        "proxy_randomize_credentials",
                        "Whether each connection gives the proxy another name.",
                    ),
                ]],
                "",
            )],
            "What is known of each network.",
        ),
        hex(
            "asmap_version",
            "The SHA-256 of the map of the networks, when -asmap gives one.",
        )
        .if_any(),
        amount(
            "relayfee",
            "The least fee rate that a payment is relayed for, in BTC/kvB.",
        ),
        amount(
            "incrementalfee",
            "The fee rate that a replacement adds at least, in BTC/kvB.",
        ),
        list(
            "localaddresses",
            &[object(
                "",
                &[&[
                    text("address", "The address."),
                    number("port", "The port."),
                    number("score", "How often the peers named it."),
                ]],
                "",
            )],
            "The addresses told to the peers.",
        ),
        WARNINGS,
    ]],
    "",
)];

const ADDCONNECTION_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("address", "The address."),
        text("connection_type", "What the connection is for."),
    ]],
    "",
)];

/// The methods of this category.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "getconnectioncount",
        category: Category::Network,
        params: &NO_PARAMS,
        answers: &[number("", "How many peers are connected.")],
        summary: "Counts the peers.",
        handler: getconnectioncount,
    },
    MethodSpec {
        name: "getpeerinfo",
        category: Category::Network,
        params: &NO_PARAMS,
        answers: GETPEERINFO_ANSWERS,
        summary: "Tells all that is known of each peer.\nThe member \"network\" is the network of the peer (ipv4, ipv6, onion, i2p, cjdns, not_publicly_routable).",
        handler: getpeerinfo,
    },
    MethodSpec {
        name: "getcompactrelayinfo",
        category: Category::Hidden,
        params: &NO_PARAMS,
        answers: GETCOMPACTRELAYINFO_ANSWERS,
        summary: "Returns the peers that have this node as a high-bandwidth compact block relay (bip152_hb_from), those it has (bip152_hb_to), and since when.",
        handler: getcompactrelayinfo,
    },
    MethodSpec {
        name: "getaddrmaninfo",
        category: Category::Network,
        params: &NO_PARAMS,
        answers: GETADDRMANINFO_ANSWERS,
        summary: "Counts the peer addresses that the node knows, for each network: those only heard of (`new`), those already reached (`tried`), and both.",
        handler: getaddrmaninfo,
    },
    MethodSpec {
        name: "getnodeaddresses",
        category: Category::Network,
        params: &GETNODEADDRESSES_PARAMS,
        answers: GETNODEADDRESSES_ANSWERS,
        summary: "Gives some of the peer addresses that the node knows, the old and the bad ones left out.\nThe node may know more.",
        handler: getnodeaddresses,
    },
    MethodSpec {
        name: "getaddednodeinfo",
        category: Category::Network,
        params: &GETADDEDNODEINFO_PARAMS,
        answers: GETADDEDNODEINFO_ANSWERS,
        summary: "Returns information about the given added node, or all added nodes (note that onetry addnodes are not listed here)",
        handler: getaddednodeinfo,
    },
    MethodSpec {
        name: "getnettotals",
        category: Category::Network,
        params: &NO_PARAMS,
        answers: GETNETTOTALS_ANSWERS,
        summary: "Returns information about network traffic, including bytes in, bytes out, and current system time.",
        handler: getnettotals,
    },
    MethodSpec {
        name: "getnetworkinfo",
        category: Category::Network,
        params: &NO_PARAMS,
        answers: GETNETWORKINFO_ANSWERS,
        summary: "Tells how the node is on the network.\nThe member \"networks\" says how each network is reached (ipv4, ipv6, onion, i2p, cjdns).",
        handler: getnetworkinfo,
    },
    MethodSpec {
        name: "addnode",
        category: Category::Network,
        params: &ADDNODE_PARAMS,
        answers: &[NOTHING],
        summary: "Attempts to add or remove a node from the addnode list, or try a connection to a node once.\nEight nodes of the list are connected at a time, apart from -maxconnections: the others wait for a place.",
        handler: addnode,
    },
    MethodSpec {
        name: "disconnectnode",
        category: Category::Network,
        params: &DISCONNECTNODE_PARAMS,
        answers: &[NOTHING],
        summary: "Closes the connection of a peer at once.",
        handler: disconnectnode,
    },
    MethodSpec {
        name: "addconnection",
        category: Category::Hidden,
        params: &ADDCONNECTION_PARAMS,
        answers: ADDCONNECTION_ANSWERS,
        summary: "Connects to a node, with the kind of connection asked for. For tests.",
        handler: addconnection,
    },
];

fn peers(scope: &CallScope<'_>) -> Result<Vec<PeerSummary>, RpcError> {
    scope
        .context
        .requests
        .ask(|reply| LocalRequest::Peers { reply })
        .map_err(warmup_of)
}

/// The services the node offers its peers, asked of the node: those of a pruned node when it
/// prunes, and `NODE_P2P_V2` when it speaks v2.
fn local_services(scope: &CallScope<'_>) -> Result<ServiceFlags, RpcError> {
    scope
        .context
        .requests
        .ask(|reply| LocalRequest::LocalServices { reply })
        .map_err(warmup_of)
}

fn getconnectioncount(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let count = peers(scope)?.len();
    Ok(Json::unsigned(u64::try_from(count).unwrap_or(u64::MAX)))
}

/// The names of `services`, by bit; a service that this node does not know has its bit for a name.
fn service_names(services: u64) -> Json {
    let mut names = Vec::new();
    for place in 0..u64::BITS {
        let service = 1_u64 << place;
        if services & service == 0 {
            continue;
        }
        let known = SERVICE_NAMES.iter().find(|(bit, _)| *bit == service);
        names.push(match known {
            Some((_, name)) => Json::string(name),
            None => Json::string(&format!("UNKNOWN[2^{place}]")),
        });
    }
    Json::Array(names)
}

/// The value of a height it does not know, -1.
const UNKNOWN_HEIGHT: i64 = -1;

/// The heights `getpeerinfo` gives of what a peer has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SyncedHeights {
    headers: i64,
    blocks: i64,
}

/// The most blocks walked back from a peer's best block to our active chain.
const MAX_FORK_WALK_BLOCKS: u32 = 2_016;

fn synced_heights_of(chain: &PublishedChain, peer: &PeerSummary) -> SyncedHeights {
    let unknown = SyncedHeights {
        headers: UNKNOWN_HEIGHT,
        blocks: UNKNOWN_HEIGHT,
    };
    let Some(best_known) = peer
        .last_announced_block
        .and_then(|block_hash| chain.entry_of(&block_hash))
    else {
        return unknown;
    };
    let mut walked = best_known;
    for _ in 0..MAX_FORK_WALK_BLOCKS {
        if walked.place == ChainPlace::Active {
            return SyncedHeights {
                headers: i64::from(best_known.height),
                blocks: i64::from(walked.height),
            };
        }
        let Some(parent) = chain.entry_of(&walked.header.previous_block_hash) else {
            break;
        };
        walked = parent;
    }
    SyncedHeights {
        headers: i64::from(best_known.height),
        blocks: UNKNOWN_HEIGHT,
    }
}

/// A duration in seconds, as the node shows round trips.
fn seconds_of(duration: Duration) -> Json {
    Json::real(duration.as_secs_f64())
}

/// The network a peer is reached on, or came through: for one that came through Tor, the address is
/// Tor's own.
fn connected_network_name(peer: &PeerSummary) -> &'static str {
    if peer.traffic.came_through_tor {
        return PeerNetwork::Onion.name();
    }
    peer.address.host().shown_network_name()
}

/// What `getpeerinfo` says of one peer before its counters.
fn push_peer_identity(object: &mut JsonObject, peer: &PeerSummary) {
    object.push("id", Json::unsigned(peer.peer_number));
    let shown_address = peer
        .dialled_name
        .clone()
        .unwrap_or_else(|| peer.address.to_string());
    object.push("addr", Json::String(shown_address));
    if let Some(bound_address) = peer.traffic.bound_address {
        object.push("addrbind", Json::String(bound_address.to_string()));
    }
    if let Some(seen_as) = peer.seen_as {
        object.push("addrlocal", Json::String(seen_as.to_string()));
    }
    object.push("network", Json::string(connected_network_name(peer)));
    if let Some(network) = peer.announced_by {
        object.push("mapped_as", Json::unsigned(u64::from(network.value())));
    }
    object.push("services", Json::String(format!("{:016x}", peer.services)));
    object.push("servicesnames", service_names(peer.services));
    object.push("relaytxes", Json::Bool(peer.relays_transactions));
    object.push(
        "last_inv_sequence",
        Json::unsigned(peer.relay.last_inventory_sequence),
    );
    object.push("inv_to_send", Json::unsigned(peer.relay.inventory_to_send));
}

/// The times and counters of one peer.
fn push_peer_activity(object: &mut JsonObject, peer: &PeerSummary) {
    object.push("lastsend", Json::unsigned(peer.traffic.last_send_seconds));
    object.push(
        "lastrecv",
        Json::unsigned(peer.traffic.last_receive_seconds),
    );
    object.push(
        "last_transaction",
        Json::unsigned(peer.last_transaction_seconds),
    );
    object.push("last_block", Json::unsigned(peer.last_block_seconds));
    // When this peer was last first to announce a block.
    object.push("bytessent", Json::unsigned(peer.traffic.sent_bytes));
    object.push("bytesrecv", Json::unsigned(peer.traffic.received_bytes));
    object.push("conntime", Json::unsigned(peer.connected_at_seconds));
    object.push("timeoffset", Json::signed(peer.time_offset_seconds));
    if let Some(last_ping) = peer.last_ping {
        object.push("pingtime", seconds_of(last_ping));
    }
    if let Some(min_ping) = peer.min_ping {
        object.push("minping", seconds_of(min_ping));
    }
    if let Some(ping_wait) = peer.traffic.ping_wait.filter(|wait| !wait.is_zero()) {
        object.push("pingwait", seconds_of(ping_wait));
    }
}

/// What `getpeerinfo` says of one peer's handshake, sync and relay.
fn push_peer_state(object: &mut JsonObject, peer: &PeerSummary, synced: SyncedHeights) {
    object.push("version", Json::signed(i64::from(peer.protocol_version)));
    object.push("subver", Json::String(peer.user_agent.clone()));
    object.push("inbound", Json::Bool(peer.is_inbound));
    object.push("bip152_hb_to", Json::Bool(peer.roles.is_high_bandwidth_to));
    object.push(
        "bip152_hb_from",
        Json::Bool(peer.roles.is_high_bandwidth_from),
    );
    // The node keeps no presync height per peer once its headers are synced.
    let counted_height = peer
        .counted_headers_height
        .map_or(UNKNOWN_HEIGHT, i64::from);
    object.push("presynced_headers", Json::signed(counted_height));
    object.push("synced_headers", Json::signed(synced.headers));
    object.push("synced_blocks", Json::signed(synced.blocks));
    let in_flight_heights = peer
        .in_flight_heights
        .iter()
        .map(|height| Json::unsigned(u64::from(*height)))
        .collect();
    object.push("inflight", Json::Array(in_flight_heights));
    object.push(
        "addr_relay_enabled",
        Json::Bool(peer.roles.is_address_relay_enabled),
    );
    object.push(
        "addr_processed",
        Json::unsigned(peer.traffic.addresses_processed),
    );
    object.push(
        "addr_rate_limited",
        Json::unsigned(peer.traffic.addresses_rate_limited),
    );
    let permissions = peer.traffic.permissions.names().map(Json::string);
    object.push("permissions", Json::Array(permissions.collect()));
    object.push(
        "minfeefilter",
        Json::amount(peer.relay.fee_filter_sats_per_kilo_vbyte),
    );
}

/// One peer.
fn peer_json(peer: &PeerSummary, chain: &PublishedChain) -> Json {
    let mut object = JsonObject::new();
    push_peer_identity(&mut object, peer);
    push_peer_activity(&mut object, peer);
    push_peer_state(&mut object, peer, synced_heights_of(chain, peer));
    object.push(
        "bytessent_per_msg",
        bytes_per_message_type(&peer.traffic.by_message_type.sent),
    );
    object.push(
        "bytesrecv_per_msg",
        bytes_per_message_type(&peer.traffic.by_message_type.received),
    );
    object.push("connection_type", Json::string(peer.connection_type));
    object.push(
        "transport_protocol_type",
        Json::string(peer.transport_protocol_type),
    );
    object.push("session_id", Json::String(peer.session_id.clone()));
    Json::Object(object)
}

/// The bytes of each message type, by name, the types of no byte left out.
fn bytes_per_message_type(bytes: &BTreeMap<&'static str, u64>) -> Json {
    let mut object = JsonObject::new();
    for (message_type, size_bytes) in bytes {
        if *size_bytes > 0 {
            object.push(message_type, Json::unsigned(*size_bytes));
        }
    }
    Json::Object(object)
}

/// `uploadtarget`: the limit of a day (`-maxuploadtarget`), and what is left of it.
fn upload_target_json(standing: &UploadStanding) -> Json {
    let mut object = JsonObject::new();
    object.push("timeframe", Json::unsigned(TIMEFRAME_SECONDS));
    object.push("target", Json::unsigned(standing.limit_bytes));
    object.push("target_reached", Json::Bool(standing.is_reached));
    let serves_old_blocks = Json::Bool(standing.serves_old_blocks);
    object.push("serve_historical_blocks", serves_old_blocks);
    object.push("bytes_left_in_cycle", Json::unsigned(standing.bytes_left));
    object.push("time_left_in_cycle", Json::unsigned(standing.seconds_left));
    Json::Object(object)
}

/// `getcompactrelayinfo`, the node's own method, hidden from `help`.
fn getcompactrelayinfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let peers = peers(scope)?;
    let now_seconds = crate::clock::unix_seconds();
    Ok(compact_relay_json(&peers, now_seconds))
}

/// The answer of `getcompactrelayinfo` over `peers` at `now_seconds`: each direction's count, then
/// its peers, each with the time it took the role and how long it has held it.
fn compact_relay_json(peers: &[PeerSummary], now_seconds: u64) -> Json {
    let mut chose_us = Vec::new();
    let mut we_chose = Vec::new();
    for peer in peers {
        if let Some(since_seconds) = peer.roles.high_bandwidth_from_since_seconds {
            chose_us.push(relay_role_json(peer, since_seconds, now_seconds));
        }
        if let Some(since_seconds) = peer.roles.high_bandwidth_to_since_seconds {
            we_chose.push(relay_role_json(peer, since_seconds, now_seconds));
        }
    }
    let mut object = JsonObject::new();
    object.push(
        "high_bandwidth_from_count",
        Json::unsigned(count_of(chose_us.len())),
    );
    object.push("high_bandwidth_from", Json::Array(chose_us));
    object.push(
        "high_bandwidth_to_count",
        Json::unsigned(count_of(we_chose.len())),
    );
    object.push("high_bandwidth_to", Json::Array(we_chose));
    Json::Object(object)
}

/// One peer holding a high-bandwidth role since `since_seconds`.
fn relay_role_json(peer: &PeerSummary, since_seconds: u64, now_seconds: u64) -> Json {
    let mut object = JsonObject::new();
    object.push("id", Json::unsigned(peer.peer_number));
    object.push("inbound", Json::Bool(peer.is_inbound));
    object.push("since", Json::unsigned(since_seconds));
    object.push(
        "seconds",
        Json::unsigned(now_seconds.saturating_sub(since_seconds)),
    );
    Json::Object(object)
}

/// The clock of the system, in milliseconds since 1970: who measures a rate between two answers wants
/// the time that passed, not the one set by hand.
fn system_milliseconds() -> u64 {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
}

/// `getnettotals`: the bytes every connection exchanged, the clock, the upload target.
fn getnettotals(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let totals = scope
        .context
        .requests
        .ask(|reply| LocalRequest::NetTotals { reply })
        .map_err(warmup_of)?;
    let standing = ask(scope, |reply| PeerControl::UploadStanding { reply })?;
    let mut object = JsonObject::new();
    object.push("totalbytesrecv", Json::unsigned(totals.received_bytes));
    object.push("totalbytessent", Json::unsigned(totals.sent_bytes));
    object.push("timemillis", Json::unsigned(system_milliseconds()));
    object.push("uploadtarget", upload_target_json(&standing));
    Ok(Json::Object(object))
}

/// One network's tables as `getaddrmaninfo` shows them.
fn table_sizes_json(sizes: TableSizes) -> Json {
    let mut object = JsonObject::new();
    object.push("new", Json::unsigned(sizes.new));
    object.push("tried", Json::unsigned(sizes.tried));
    object.push("total", Json::unsigned(sizes.total()));
    Json::Object(object)
}

/// Each of [`NETWORK_NAMES`] with its tables.
fn sizes_by_network(sizes: AddressTableSizes) -> [(&'static str, TableSizes); 5] {
    let [ipv4, ipv6, onion, i2p, cjdns] = NETWORK_NAMES;
    [
        (ipv4, sizes.ipv4),
        (ipv6, sizes.ipv6),
        (onion, sizes.onion),
        (i2p, sizes.i2p),
        (cjdns, sizes.cjdns),
    ]
}

/// `getaddrmaninfo`: the new and tried addresses of each network order, then of all networks
/// together.
fn getaddrmaninfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let sizes = scope
        .context
        .requests
        .ask(|reply| LocalRequest::AddressTableSizes { reply })
        .map_err(warmup_of)?;
    let mut object = JsonObject::new();
    let mut all_networks = TableSizes::default();
    for (network_name, network_sizes) in sizes_by_network(sizes) {
        object.push(network_name, table_sizes_json(network_sizes));
        all_networks = all_networks.plus(network_sizes);
    }
    object.push("all_networks", table_sizes_json(all_networks));
    Ok(Json::Object(object))
}

/// One added node as `getaddednodeinfo` shows it: its address, whether it is connected, and the
/// connection's side when it is.
fn added_node_json(info: &AddedNodeInfo) -> Json {
    let mut addresses = Vec::new();
    if let Some(connection) = &info.connection {
        let side = if connection.is_inbound {
            "inbound"
        } else {
            "outbound"
        };
        let mut address = JsonObject::new();
        address.push("address", Json::String(connection.address.to_string()));
        address.push("connected", Json::string(side));
        addresses.push(Json::Object(address));
    }
    let mut object = JsonObject::new();
    object.push("addednode", Json::String(info.text.clone()));
    object.push("connected", Json::Bool(info.connection.is_some()));
    object.push("addresses", Json::Array(addresses));
    Json::Object(object)
}

/// `getaddednodeinfo`: every added node, or the one named, refused with the error when it was not
/// added.
fn getaddednodeinfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let infos = scope
        .context
        .requests
        .ask(|reply| LocalRequest::AddedNodes { reply })
        .map_err(warmup_of)?;
    let named = match scope.params.get(0).filter(|value| !value.is_null()) {
        Some(_) => Some(scope.params.string(0)?),
        None => None,
    };
    let Some(named) = named else {
        return Ok(Json::Array(infos.iter().map(added_node_json).collect()));
    };
    let Some(info) = infos.iter().find(|info| info.text == named) else {
        return Err(RpcError::new(
            RpcErrorCode::ClientNodeNotAdded,
            "Error: Node has not been added.",
        ));
    };
    Ok(Json::Array(vec![added_node_json(info)]))
}

fn getpeerinfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let peers = peers(scope)?;
    let chain = &scope.context.chain;
    let mut entries = Vec::with_capacity(peers.len());
    for peer in &peers {
        entries.push(peer_json(peer, chain));
    }
    Ok(Json::Array(entries))
}

/// A count as JSON's unsigned number; a `usize` always fits on the platforms the node runs on.
fn count_of(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// How the node stands towards each of [`NETWORK_NAMES`].
fn networks_json(reach: &NetworkReach) -> Json {
    let mut networks = Vec::with_capacity(NETWORK_NAMES.len());
    for name in NETWORK_NAMES {
        let network = PeerNetwork::from_name(name);
        let is_reachable = network.is_some_and(|network| reach.reachable.contains(network));
        let proxy = network.and_then(|network| reach.dialer.proxy_of(network));
        let proxy_text = proxy.map_or_else(String::new, |proxy| proxy.address.to_string());
        let is_isolated =
            proxy.is_some_and(|proxy| proxy.isolation == StreamIsolation::PerConnection);
        let mut object = JsonObject::new();
        object.push("name", Json::string(name));
        object.push("limited", Json::Bool(!is_reachable));
        object.push("reachable", Json::Bool(is_reachable));
        object.push("proxy", Json::String(proxy_text));
        object.push("proxy_randomize_credentials", Json::Bool(is_isolated));
        networks.push(Json::Object(object));
    }
    Json::Array(networks)
}

/// The host of an endpoint, as the answers write it: without its port, nor brackets.
pub(super) fn host_text(endpoint: &PeerEndpoint) -> String {
    match endpoint.host() {
        PeerHost::Internet(address) => address.to_string(),
        PeerHost::Onion(address) => address.to_string(),
        PeerHost::I2p(address) => address.to_string(),
        PeerHost::Cjdns(address) => address.to_string(),
    }
}

/// The addresses the node knows as its own.
fn local_addresses_json(local_addresses: &[LocalAddressInfo]) -> Json {
    let mut entries = Vec::with_capacity(local_addresses.len());
    for local in local_addresses {
        let mut object = JsonObject::new();
        object.push("address", Json::String(host_text(&local.endpoint)));
        object.push("port", Json::unsigned(u64::from(local.endpoint.port())));
        object.push("score", Json::unsigned(u64::from(local.score)));
        entries.push(Json::Object(object));
    }
    Json::Array(entries)
}

/// The count `getnodeaddresses` returns when none is asked for.
const DEFAULT_NODE_ADDRESS_COUNT: i64 = 1;

/// `getnodeaddresses`: addresses of the book, at random, of one network when it is named.
fn getnodeaddresses(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let count = scope.params.integer_or(0, DEFAULT_NODE_ADDRESS_COUNT)?;
    let count = usize::try_from(count).map_err(|_negative| {
        RpcError::new(RpcErrorCode::InvalidParameter, "Address count out of range")
    })?;
    let named = scope.params.get(1).filter(|value| !value.is_null());
    let network_name = match named {
        Some(_) => Some(known_network_name(scope.params.string(1)?)?),
        None => None,
    };
    let wanted = WantedAddresses {
        // Zero asks for them all.
        most: (count != 0).then_some(count),
        network_name,
    };
    let picked = scope
        .context
        .requests
        .ask(|reply| LocalRequest::NodeAddresses { wanted, reply })
        .map_err(warmup_of)?;
    let entries = picked.iter().filter_map(|gossiped| {
        let endpoint = PeerEndpoint::of_gossip(gossiped)?;
        Some(node_address_json(gossiped, &endpoint))
    });
    Ok(Json::Array(entries.collect()))
}

/// The network of `text`, in capitals or not, among those the answers name.
fn known_network_name(text: &str) -> Result<&'static str, RpcError> {
    let known = NETWORK_NAMES
        .into_iter()
        .find(|name| name.eq_ignore_ascii_case(text));
    known.ok_or_else(|| {
        let message = format!("Network not recognized: {text}");
        RpcError::new(RpcErrorCode::InvalidParameter, &message)
    })
}

fn node_address_json(gossiped: &GossipedAddress, endpoint: &PeerEndpoint) -> Json {
    let mut object = JsonObject::new();
    object.push("time", Json::unsigned(u64::from(gossiped.time_seconds)));
    object.push("services", Json::unsigned(gossiped.services.bits()));
    object.push("address", Json::String(host_text(endpoint)));
    object.push("port", Json::unsigned(u64::from(endpoint.port())));
    object.push(
        "network",
        Json::string(endpoint.host().shown_network_name()),
    );
    Json::Object(object)
}

/// One bucket as `getnetworkinfo` shows it.
fn bucket_json(bucket: &InventoryBucketInfo) -> Json {
    let mut object = JsonObject::new();
    object.push("backlog", Json::unsigned(count_of(bucket.backlog_count)));
    object.push("count_tok", Json::real(bucket.count_tokens));
    object.push("size_tok", Json::real(bucket.size_tokens));
    Json::Object(object)
}

fn getnetworkinfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let peers = peers(scope)?;
    let inbound_count = peers.iter().filter(|peer| peer.is_inbound).count();
    let outbound_count = peers.len().saturating_sub(inbound_count);
    let services = local_services(scope)?.bits();
    let mut object = JsonObject::new();
    // The version clients read to know the functions served; the node's own is in `subversion`.
    object.push("version", Json::signed(i64::from(INTERFACES_VERSION)));
    object.push(
        "subversion",
        Json::String(scope.context.user_agent.as_str().to_owned()),
    );
    object.push(
        "protocolversion",
        Json::signed(i64::from(NODE_PROTOCOL_VERSION)),
    );
    object.push("localservices", Json::String(format!("{services:016x}")));
    object.push("localservicesnames", service_names(services));
    object.push(
        "localrelay",
        Json::Bool(scope.context.takes_payments_of_peers()),
    );
    let time_offset_seconds = scope.context.chain.peer_clocks().median_seconds();
    object.push("timeoffset", Json::signed(time_offset_seconds));
    let pacing = scope
        .context
        .requests
        .ask(|reply| LocalRequest::RelayPacing { reply })
        .map_err(warmup_of)?;
    let send_rate = pacing.transaction_send_rate.value();
    object.push("tx_send_rate", Json::unsigned(send_rate.into()));
    let mut inventory_buckets = JsonObject::new();
    inventory_buckets.push("inbound", bucket_json(&pacing.inbound));
    inventory_buckets.push("outbound", bucket_json(&pacing.outbound));
    object.push("inv_buckets", Json::Object(inventory_buckets));
    let reach = scope
        .context
        .requests
        .ask(|reply| LocalRequest::NetworkReach { reply })
        .map_err(warmup_of)?;
    object.push("networkactive", Json::Bool(reach.is_active));
    object.push("connections", Json::unsigned(count_of(peers.len())));
    object.push("connections_in", Json::unsigned(count_of(inbound_count)));
    object.push("connections_out", Json::unsigned(count_of(outbound_count)));
    object.push("networks", networks_json(&reach));
    if let Some(version) = &reach.map_version {
        object.push("asmap_version", Json::string(version));
    }
    push_relay_rates(scope, &mut object);
    object.push(
        "localaddresses",
        local_addresses_json(&reach.local_addresses),
    );
    object.push("warnings", warnings_of(scope.context));
    Ok(Json::Object(object))
}

/// A node's address, with the chain's port when none is given.
fn resolve(scope: &CallScope<'_>, text: &str) -> Option<PeerEndpoint> {
    let default_port = scope.context.chain_name().default_port();
    // The caller's own words tell which refusal answers it.
    PeerEndpoint::parse_with_default_port(text, default_port).ok()
}

/// The node that `text` names. A text that no host can be is kept too, as a name that nobody will
/// find: a caller who takes it back must find it.
pub(super) fn node_to_dial(scope: &CallScope<'_>, text: &str) -> NodeToDial {
    let default_port = scope.context.chain_name().default_port();
    NodeToDial::parse(text, default_port).unwrap_or_else(|| NodeToDial {
        host: NodeHost::Name(text.to_owned()),
        port: default_port,
    })
}

fn addnode(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let node_text = scope.params.string(0)?;
    let command = match scope.params.string(1)? {
        "onetry" => AddNodeCommand::OneTry,
        "add" => AddNodeCommand::Add,
        "remove" => AddNodeCommand::Remove,
        _ => {
            let help = scope
                .table
                .find("addnode")
                .map_or_else(String::new, MethodSpec::help_text);
            return Err(RpcError::new(RpcErrorCode::MiscError, &help));
        }
    };
    if node_text.trim().is_empty() {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Error: Node address cannot be empty",
        ));
    }
    let transport = transport_wanted(scope)?;
    let node = node_to_dial(scope, node_text);
    let outcome = scope
        .context
        .requests
        .ask(|reply| LocalRequest::AddNode {
            text: node_text.to_owned(),
            node,
            command,
            transport,
            reply,
        })
        .map_err(warmup_of)?;
    outcome.map_err(|refusal| match refusal {
        PeerCommandRefusal::AlreadyAdded => RpcError::new(
            RpcErrorCode::ClientNodeAlreadyAdded,
            "Error: Node already added",
        ),
        PeerCommandRefusal::NotAdded => RpcError::new(
            RpcErrorCode::ClientNodeNotAdded,
            "Error: Node could not be removed. It has not been added previously.",
        ),
        PeerCommandRefusal::NotConnected => RpcError::new(
            RpcErrorCode::ClientNodeNotConnected,
            "Node not found in connected nodes",
        ),
    })?;
    Ok(Json::Null)
}

/// The transport that `addnode` asks for, if it does: v2 only when the node speaks it.
fn transport_wanted(scope: &CallScope<'_>) -> Result<Option<TransportChoice>, RpcError> {
    if scope.params.get(2).is_none() {
        return Ok(None);
    }
    if !scope.params.bool_or(2, false)? {
        return Ok(Some(TransportChoice::V1Plaintext));
    }
    if local_services(scope)?.contains(ServiceFlags::P2P_V2) {
        return Ok(Some(TransportChoice::V2Encrypted));
    }
    Err(RpcError::new(
        RpcErrorCode::InvalidParameter,
        "Error: v2transport requested but not enabled (see -v2transport)",
    ))
}

fn disconnectnode(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    // An empty address beside a number is none.
    let named_address = scope.params.get(0).filter(|value| {
        let is_beside_a_number = scope.params.get(1).is_some();
        !(is_beside_a_number && value.as_str() == Some(""))
    });
    let target = match (named_address, scope.params.get(1)) {
        (Some(_), None) => {
            let text = scope.params.string(0)?;
            resolve(scope, text).map_or_else(
                || DisconnectTarget::Name(text.to_owned()),
                DisconnectTarget::Address,
            )
        }
        (None, Some(_)) => {
            let number = scope.params.wide_integer_or(1, 0)?;
            DisconnectTarget::PeerNumber(
                u64::try_from(number).map_err(|_negative| not_connected())?,
            )
        }
        (Some(_), Some(_)) | (None, None) => {
            return Err(RpcError::new(
                RpcErrorCode::InvalidParams,
                "Only one of address and nodeid should be provided.",
            ));
        }
    };
    let outcome = scope
        .context
        .requests
        .ask(|reply| LocalRequest::DisconnectNode { target, reply })
        .map_err(warmup_of)?;
    outcome.map_err(|_refusal| not_connected())?;
    Ok(Json::Null)
}

/// `addconnection`: a connection of a kind the node only opens by itself, to an address it would
/// never choose, so that the care it takes of them can be tried on one machine.
fn addconnection(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    if !scope.context.chain_name().is_regtest() {
        return Err(RpcError::new(
            RpcErrorCode::MiscError,
            "addconnection is for regression testing (-regtest mode) only.",
        ));
    }
    let address_text = scope.params.string(0)?;
    let kind_text = scope.params.string(1)?.trim();
    let requested = match kind_text {
        "outbound-full-relay" => RequestedConnection::FullRelay,
        "block-relay-only" => RequestedConnection::BlockRelayOnly,
        "feeler" => RequestedConnection::Feeler,
        "addr-fetch" => RequestedConnection::AddressFetch,
        other => {
            let message = format!("connection type {other} is not opened by this node");
            return Err(RpcError::new(RpcErrorCode::InvalidParameter, &message));
        }
    };
    let transport = transport_asked(scope)?;
    let address = resolve(scope, address_text).ok_or_else(not_connected)?;
    let outcome = scope
        .context
        .requests
        .ask(|reply| LocalRequest::AddConnection {
            address,
            requested,
            transport,
            reply,
        })
        .map_err(warmup_of)?;
    outcome.map_err(|_at_capacity| {
        RpcError::new(
            RpcErrorCode::ClientNodeCapacityReached,
            "Error: Already at capacity for specified connection type.",
        )
    })?;
    let mut object = JsonObject::new();
    object.push("address", Json::string(address_text));
    object.push("connection_type", Json::string(kind_text));
    Ok(Json::Object(object))
}

/// The transport of `addconnection`: v2 only when the node speaks it.
fn transport_asked(scope: &CallScope<'_>) -> Result<TransportChoice, RpcError> {
    if !scope.params.bool_or(2, false)? {
        return Ok(TransportChoice::V1Plaintext);
    }
    if local_services(scope)?.contains(ServiceFlags::P2P_V2) {
        return Ok(TransportChoice::V2Encrypted);
    }
    Err(RpcError::new(
        RpcErrorCode::InvalidParameter,
        "Error: Adding v2transport connections requires -v2transport init flag to be set.",
    ))
}

fn not_connected() -> RpcError {
    RpcError::new(
        RpcErrorCode::ClientNodeNotConnected,
        "Node not found in connected nodes",
    )
}

/// What a payment must pay to be told on: the rates of the mempool, or those it would have.
fn push_relay_rates(scope: &CallScope<'_>, object: &mut JsonObject) {
    let options = scope
        .context
        .mempool
        .as_ref()
        .map_or_else(MempoolOptions::default, |client| {
            *client.shared().read().options()
        });
    let relay_rate = options.min_relay_fee_rate.sats_per_kilo_vbyte();
    let incremental_rate = options.incremental_relay_fee_rate.sats_per_kilo_vbyte();
    object.push("relayfee", Json::amount(relay_rate));
    object.push("incrementalfee", Json::amount(incremental_rate));
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::dialer::Dialer;
    use crate::handshake::NODE_SERVICES;
    use crate::peer_endpoint::ReachableNetworks;
    use crate::proxy_options::dialer_of;
    use crate::rpc::context::RpcContext;
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall};
    use crate::rpc::table::MethodTable;
    use crate::tx_relay::announcement::{RelayPacing, TransactionSendRate};

    fn call(
        context: &RpcContext,
        method: &str,
        params: serde_json::Value,
    ) -> Result<Json, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: method.to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        MethodTable::standard().execute(context, &call)
    }

    fn peer() -> PeerSummary {
        PeerSummary {
            peer_number: 3,
            address: "127.0.0.1:18444".parse().unwrap(),
            dialled_name: None,
            protocol_version: 70_016,
            user_agent: "/Satoshi:32.1.0/".to_owned(),
            services: 1 | 1 << 3 | 1 << 10,
            relays_transactions: true,
            last_announced_block: None,
            last_header_sent: None,
            is_inbound: false,
            connection_type: "outbound-full-relay",
            transport_protocol_type: "v1",
            session_id: String::new(),
            traffic: crate::traffic::PeerTrafficCounts::default(),
            seen_as: None,
            connected_at_seconds: 1_700_000_000,
            time_offset_seconds: 0,
            last_block_seconds: 0,
            last_transaction_seconds: 0,
            last_ping: None,
            min_ping: None,
            roles: crate::services::requests::PeerRelayRoles::default(),
            relay: crate::services::requests::RelayPeerFacts::default(),
            in_flight_heights: Vec::new(),
            counted_headers_height: None,
            announced_by: None,
        }
    }

    fn json_of(peer: &PeerSummary) -> String {
        let chain = crate::rpc::context::regtest_chain_at_genesis();
        peer_json(peer, &chain).to_compact_string()
    }

    /// A node given no option about its networks.
    fn reach_without_options() -> NetworkReach {
        NetworkReach {
            is_active: true,
            reachable: ReachableNetworks::default(),
            dialer: Dialer::direct(),
            map_version: None,
            local_addresses: Vec::new(),
        }
    }

    const SERVICE: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

    /// Each network says whether the node picks peers on it, and through which proxy.
    #[test]
    fn passing_the_networks_show_their_proxies() {
        let mut reach = reach_without_options();
        reach.reachable = ReachableNetworks::none().with(PeerNetwork::Onion);
        reach.dialer = dialer_of(&["127.0.0.1:9050"], StreamIsolation::PerConnection).unwrap();

        let text = networks_json(&reach).to_compact_string();

        assert!(text.starts_with("[{\"name\":\"ipv4\",\"limited\":true,\"reachable\":false,\"proxy\":\"127.0.0.1:9050\",\"proxy_randomize_credentials\":true}"));
        assert!(text.contains("{\"name\":\"onion\",\"limited\":false,\"reachable\":true,\"proxy\":\"127.0.0.1:9050\",\"proxy_randomize_credentials\":true}"));
        assert!(text.ends_with("{\"name\":\"cjdns\",\"limited\":true,\"reachable\":false,\"proxy\":\"127.0.0.1:9050\",\"proxy_randomize_credentials\":true}]"));
    }

    /// Without an option, the networks are shown as they always were, and no address is known.
    #[test]
    fn neutral_without_options_the_networks_are_shown_as_before() {
        let reach = reach_without_options();

        let text = networks_json(&reach).to_compact_string();

        let shown = |name: &str, is_reachable: bool| {
            let is_limited = !is_reachable;
            format!(
                "{{\"name\":\"{name}\",\"limited\":{is_limited},\"reachable\":{is_reachable},\"proxy\":\"\",\"proxy_randomize_credentials\":false}}"
            )
        };
        let expected = [
            shown("ipv4", true),
            shown("ipv6", true),
            shown("onion", false),
            shown("i2p", false),
            shown("cjdns", false),
        ];
        assert_eq!(text, format!("[{}]", expected.join(",")));
        assert_eq!(local_addresses_json(&[]).to_compact_string(), "[]");
    }

    /// The node's own addresses are written without their port, an IPv6 one without brackets.
    #[test]
    fn derived_the_nodes_own_addresses_are_shown_with_their_score() {
        let own = |text: &str| LocalAddressInfo {
            endpoint: text.parse().unwrap(),
            score: 4,
        };
        let service = format!("{SERVICE}:8333");

        let text =
            local_addresses_json(&[own("[2a01:4f8::1]:8334"), own(&service)]).to_compact_string();

        let expected = format!(
            "[{{\"address\":\"2a01:4f8::1\",\"port\":8334,\"score\":4}},{{\"address\":\"{SERVICE}\",\"port\":8333,\"score\":4}}]"
        );
        assert_eq!(text, expected);
    }

    /// A peer on this computer or on a local network is on none that others share.
    #[test]
    fn passing_a_peer_is_shown_on_the_network_of_its_address() {
        let onion = format!("{SERVICE}:8333");
        let cases = [
            ("127.0.0.1:18444", "not_publicly_routable"),
            ("192.168.1.20:8333", "not_publicly_routable"),
            ("8.8.8.8:8333", "ipv4"),
            ("[2a01:4f8::1]:8333", "ipv6"),
            (onion.as_str(), "onion"),
        ];

        for (address, network) in cases {
            let mut reached = peer();
            reached.address = address.parse().unwrap();

            let text = json_of(&reached);

            assert!(
                text.contains(&format!("\"network\":\"{network}\"")),
                "{text}"
            );
        }
    }

    /// A peer that came through Tor is of Tor, whatever address it shows.
    #[test]
    fn derived_a_peer_that_came_through_tor_is_shown_on_its_network() {
        let mut through_tor = peer();
        through_tor.traffic.came_through_tor = true;

        let text = json_of(&through_tor);

        assert!(text.contains("\"addr\":\"127.0.0.1:18444\",\"network\":\"onion\""));
    }

    /// What `getnodeaddresses` answers to `params`, of a book of an IPv4 node and an onion service.
    fn node_addresses(params: serde_json::Value) -> Result<String, RpcError> {
        let (events_sender, events) = std::sync::mpsc::channel();
        let chain = crate::rpc::context::regtest_chain_at_genesis();
        let context = RpcContext::for_tests_on(chain, events_sender);
        let follower = std::thread::spawn(move || {
            while let Ok(crate::peer_pool::PeerEvent::Local(request)) = events.recv() {
                let LocalRequest::NodeAddresses { wanted, reply } = *request else {
                    panic!("getnodeaddresses asked for something else");
                };
                let known = ["8.8.8.8:8333", &format!("{SERVICE}:8333")].map(|text| {
                    let endpoint: PeerEndpoint = text.parse().unwrap();
                    GossipedAddress {
                        time_seconds: 1_798_000_000,
                        services: ServiceFlags::NETWORK,
                        address: endpoint.network_address(),
                        port: endpoint.port(),
                    }
                });
                let mut picked = known.to_vec();
                picked.retain(|gossiped| {
                    wanted.is_on_its_network(&PeerEndpoint::of_gossip(gossiped).unwrap())
                });
                picked.truncate(wanted.most.unwrap_or(known.len()));
                reply.send(picked).unwrap();
            }
        });
        let answer = call(&context, "getnodeaddresses", params);
        drop(context);
        follower.join().unwrap();
        answer.map(|json| json.to_compact_string())
    }

    #[test]
    fn passing_the_addresses_known_are_given_by_network() {
        let onion = format!(
            "[{{\"time\":1798000000,\"services\":1,\"address\":\"{SERVICE}\",\"port\":8333,\"network\":\"onion\"}}]"
        );

        assert_eq!(node_addresses(json!([0, "onion"])).unwrap(), onion);
        assert_eq!(node_addresses(json!([5, "ONION"])).unwrap(), onion);
        assert_eq!(node_addresses(json!([0, "i2p"])).unwrap(), "[]");
        assert!(node_addresses(json!([])).unwrap().contains("8.8.8.8"));
        let every_one = node_addresses(json!([0])).unwrap();
        assert_eq!(every_one.matches("\"address\"").count(), 2);
    }

    #[test]
    fn breaking_a_count_or_a_network_that_is_none_is_refused() {
        let refusal = |params| node_addresses(params).unwrap_err().message;

        assert_eq!(refusal(json!([-1])), "Address count out of range");
        assert_eq!(refusal(json!([1, "moon"])), "Network not recognized: moon");
    }

    /// Answers the network requests of one RPC call: no peer, and `services` offered.
    fn answer_network_requests(
        events: &std::sync::mpsc::Receiver<crate::peer_pool::PeerEvent>,
        services: ServiceFlags,
    ) {
        while let Ok(crate::peer_pool::PeerEvent::Local(request)) = events.recv() {
            let request = *request;
            if let LocalRequest::Peers { reply } = request {
                reply.send(Vec::new()).unwrap();
                continue;
            }
            if let LocalRequest::LocalServices { reply } = request {
                reply.send(services).unwrap();
                continue;
            }
            if let LocalRequest::RelayPacing { reply } = request {
                reply
                    .send(RelayPacing::at_start(TransactionSendRate::default()))
                    .unwrap();
                continue;
            }
            if let LocalRequest::NetworkReach { reply } = request {
                reply.send(reach_without_options()).unwrap();
                continue;
            }
            panic!("getnetworkinfo asked for neither the peers, the services nor the pacing");
        }
    }

    /// A pruned node speaking v2 reports what it offers its peers, `0xc08` under `-prune` with v2
    /// on, and not the services of a node that keeps every block.
    #[test]
    fn derived_localservices_are_the_services_the_node_offers_its_peers() {
        let (events_sender, events) = std::sync::mpsc::channel();
        let chain = crate::rpc::context::regtest_chain_at_genesis();
        let context = RpcContext::for_tests_on(chain, events_sender);
        let pruned_with_v2 = crate::handshake::PRUNED_NODE_SERVICES.union(ServiceFlags::P2P_V2);
        let follower = std::thread::spawn(move || answer_network_requests(&events, pruned_with_v2));

        let info = call(&context, "getnetworkinfo", json!([]))
            .unwrap()
            .to_compact_string();
        drop(context);
        follower.join().unwrap();

        assert!(info.contains("\"localservices\":\"0000000000000c08\""));
        assert!(
            info.contains("\"localservicesnames\":[\"WITNESS\",\"NETWORK_LIMITED\",\"P2P_V2\"]")
        );
    }

    #[test]
    fn passing_a_peer_is_shown_with_the_names() {
        let text = json_of(&peer());
        assert!(text.starts_with("{\"id\":3,\"addr\":\"127.0.0.1:18444\",\"network\":\"not_publicly_routable\",\"services\":\"0000000000000409\""));
        assert!(text.contains("\"servicesnames\":[\"NETWORK\",\"WITNESS\",\"NETWORK_LIMITED\"]"));
    }

    /// The blocks asked of a peer are shown by height, in the order they were asked.
    #[test]
    fn passing_the_blocks_in_flight_from_a_peer_are_shown_by_height_in_the_order_asked() {
        let asked = PeerSummary {
            in_flight_heights: vec![935_002, 935_001, 935_003],
            ..peer()
        };

        let text = json_of(&asked);

        assert!(text.contains("\"inflight\":[935002,935001,935003],\"addr_relay_enabled\""));
    }

    /// A peer asked for no block shows an empty list, never a missing key.
    #[test]
    fn neutral_a_peer_asked_for_no_block_shows_an_empty_inflight() {
        let text = json_of(&peer());

        assert!(text.contains("\"inflight\":[],\"addr_relay_enabled\""));
    }

    #[test]
    fn inverse_an_inbound_v2_peer_shows_its_side_and_session() {
        let inbound = PeerSummary {
            is_inbound: true,
            connection_type: "inbound",
            transport_protocol_type: "v2",
            session_id: "ab".repeat(32),
            ..peer()
        };
        let text = json_of(&inbound);
        assert!(text.contains("\"inbound\":true"));
        assert!(
            text.contains("\"connection_type\":\"inbound\",\"transport_protocol_type\":\"v2\"")
        );
        assert!(text.contains(&format!("\"session_id\":\"{}\"", "ab".repeat(32))));
        let outbound = json_of(&peer());
        assert!(outbound.contains("\"inbound\":false"));
        assert!(outbound.contains("\"session_id\":\"\""));
    }

    /// Answers one `getaddrmaninfo` with `sizes`.
    fn answer_address_tables(
        events: &std::sync::mpsc::Receiver<crate::peer_pool::PeerEvent>,
        sizes: AddressTableSizes,
    ) {
        while let Ok(crate::peer_pool::PeerEvent::Local(request)) = events.recv() {
            if let LocalRequest::AddressTableSizes { reply } = *request {
                reply.send(sizes).unwrap();
                continue;
            }
            panic!("getaddrmaninfo asked for something else than the address tables");
        }
    }

    fn getaddrmaninfo_text(sizes: AddressTableSizes) -> String {
        let (events_sender, events) = std::sync::mpsc::channel();
        let chain = crate::rpc::context::regtest_chain_at_genesis();
        let context = RpcContext::for_tests_on(chain, events_sender);
        let follower = std::thread::spawn(move || answer_address_tables(&events, sizes));
        let reply = call(&context, "getaddrmaninfo", json!([]))
            .unwrap()
            .to_compact_string();
        drop(context);
        follower.join().unwrap();
        reply
    }

    /// The reply on a node whose address manager is empty (a regtest node, whose local addresses
    /// never enter it), byte for byte.
    #[test]
    fn passing_getaddrmaninfo_answers_the_layout() {
        let empty = "{\"new\":0,\"tried\":0,\"total\":0}";
        let expected = format!(
            "{{\"ipv4\":{empty},\"ipv6\":{empty},\"onion\":{empty},\"i2p\":{empty},\"cjdns\":{empty},\"all_networks\":{empty}}}"
        );
        assert_eq!(getaddrmaninfo_text(AddressTableSizes::default()), expected);
    }

    #[test]
    fn derived_all_networks_adds_up_every_network() {
        let sizes = AddressTableSizes {
            ipv4: TableSizes { new: 5, tried: 2 },
            ipv6: TableSizes { new: 1, tried: 3 },
            ..AddressTableSizes::default()
        };
        let text = getaddrmaninfo_text(sizes);
        assert!(text.starts_with("{\"ipv4\":{\"new\":5,\"tried\":2,\"total\":7},\"ipv6\":{\"new\":1,\"tried\":3,\"total\":4},\"onion\":{\"new\":0,"));
        assert!(text.ends_with("\"all_networks\":{\"new\":6,\"tried\":5,\"total\":11}}"));
    }

    #[test]
    fn breaking_getaddrmaninfo_takes_no_argument() {
        let context = RpcContext::for_tests();
        let error = call(&context, "getaddrmaninfo", json!([1])).unwrap_err();
        assert_eq!(error.code, RpcErrorCode::MiscError);
        assert!(
            error
                .message
                .starts_with("getaddrmaninfo\n\nCounts the peer addresses that the node knows")
        );
    }

    #[test]
    fn neutral_getaddrmaninfo_is_listed_under_network_in_the_help() {
        let help = MethodTable::standard().help(None);
        let network_section = help.split("== Network ==").nth(1).unwrap();
        let network_section = network_section.split("\n\n").next().unwrap();
        assert!(network_section.contains("\ngetaddrmaninfo\n"));
    }

    #[test]
    fn breaking_an_unknown_addnode_command_answers_its_help() {
        let context = RpcContext::for_tests();
        let error = call(&context, "addnode", json!(["127.0.0.1", "join"])).unwrap_err();
        assert_eq!(error.code, RpcErrorCode::MiscError);
        assert!(error.message.starts_with("addnode \"node\" \"command\""));
        let empty = call(&context, "addnode", json!(["  ", "add"])).unwrap_err();
        assert_eq!(empty.message, "Error: Node address cannot be empty");
    }

    #[test]
    fn neutral_disconnectnode_needs_exactly_one_target() {
        let context = RpcContext::for_tests();
        let both = call(&context, "disconnectnode", json!(["127.0.0.1:1", 1])).unwrap_err();
        assert_eq!(
            both,
            RpcError::new(
                RpcErrorCode::InvalidParams,
                "Only one of address and nodeid should be provided."
            )
        );
        let none = call(&context, "disconnectnode", json!([])).unwrap_err();
        assert_eq!(none.code, RpcErrorCode::InvalidParams);
    }

    /// An empty address beside a number is none.
    #[test]
    fn inverse_disconnectnode_takes_an_empty_address_beside_a_number() {
        let context = RpcContext::for_tests();

        let with_an_empty_address = call(&context, "disconnectnode", json!(["", 1]));
        let by_number_alone = call(&context, "disconnectnode", json!([null, 1]));

        let refusal = with_an_empty_address.unwrap_err();
        assert_ne!(refusal.code, RpcErrorCode::InvalidParams);
        assert_eq!(refusal, by_number_alone.unwrap_err());
    }

    /// `addconnection` is refused on every network people use.
    #[test]
    fn breaking_addconnection_is_for_regtest_only() {
        let chain = crate::rpc::context::chain_at_genesis(crate::chain::ChainName::Testnet4);
        let (events, _received) = std::sync::mpsc::channel();
        let context = RpcContext::for_tests_on(chain, events);

        let refusal = call(
            &context,
            "addconnection",
            json!(["127.0.0.1:1", "outbound-full-relay", false]),
        );

        assert_eq!(
            refusal.unwrap_err(),
            RpcError::new(
                RpcErrorCode::MiscError,
                "addconnection is for regression testing (-regtest mode) only."
            )
        );
    }

    #[test]
    fn inverse_an_address_without_port_takes_the_chains_port() {
        let context = RpcContext::for_tests();
        let scope_params = [json!("127.0.0.1")];
        let table = MethodTable::standard();
        let scope = CallScope {
            context: &context,
            params: crate::rpc::params::CallParams::new(&scope_params),
            table: &table,
            wallet_endpoint: None,
        };
        let resolved = resolve(&scope, "127.0.0.1").unwrap();
        assert_eq!(resolved.port(), 18_444);
        assert_eq!(resolve(&scope, "127.0.0.1:9").unwrap().port(), 9);
    }

    /// The network that announces a peer's address comes after the kind of its address, and only when a map knows it.
    #[test]
    fn derived_a_peer_is_shown_with_the_network_that_announces_it() {
        let mut mapped = peer();
        mapped.announced_by = Some(crate::as_map::NetworkNumber::numbered(64_512));

        let place = "\"network\":\"not_publicly_routable\",\"mapped_as\":64512,\"services\"";
        assert!(json_of(&mapped).contains(place), "{}", json_of(&mapped));
        assert!(!json_of(&peer()).contains("mapped_as"));
    }

    #[test]
    fn derived_service_names_follow_the_bits() {
        assert_eq!(service_names(0).to_compact_string(), "[]");
        assert_eq!(
            service_names(NODE_SERVICES.bits()).to_compact_string(),
            "[\"NETWORK\",\"WITNESS\",\"NETWORK_LIMITED\"]"
        );
        let with_strangers = 1 << 4 | 1 << 11 | 1 << 63;
        assert_eq!(
            service_names(with_strangers).to_compact_string(),
            "[\"UNKNOWN[2^4]\",\"P2P_V2\",\"UNKNOWN[2^63]\"]"
        );
    }

    /// A peer holding a high-bandwidth role: `chose_us_since` for `bip152_hb_from`,
    /// `we_chose_since` for `bip152_hb_to`.
    fn peer_with_roles(
        number: u64,
        chose_us_since: Option<u64>,
        we_chose_since: Option<u64>,
    ) -> PeerSummary {
        PeerSummary {
            peer_number: number,
            roles: crate::services::requests::PeerRelayRoles {
                is_high_bandwidth_from: chose_us_since.is_some(),
                is_high_bandwidth_to: we_chose_since.is_some(),
                high_bandwidth_from_since_seconds: chose_us_since,
                high_bandwidth_to_since_seconds: we_chose_since,
                ..crate::services::requests::PeerRelayRoles::default()
            },
            ..peer()
        }
    }

    /// The peers that chose the node are counted and listed with since when, and for how long, they
    /// have had it as a high-bandwidth relay.
    #[test]
    fn passing_the_peers_that_chose_us_are_counted_with_their_time() {
        let peers = vec![
            peer_with_roles(1, Some(1_000), None),
            peer_with_roles(2, Some(1_500), None),
        ];

        let text = compact_relay_json(&peers, 2_000).to_compact_string();

        assert!(text.starts_with("{\"high_bandwidth_from_count\":2,\"high_bandwidth_from\":["));
        assert!(text.contains("{\"id\":1,\"inbound\":false,\"since\":1000,\"seconds\":1000}"));
        assert!(text.contains("{\"id\":2,\"inbound\":false,\"since\":1500,\"seconds\":500}"));
    }

    /// No peer holding a role: both counts are zero and both lists empty, never missing.
    #[test]
    fn breaking_no_high_bandwidth_peer_gives_zero_counts() {
        let text = compact_relay_json(&[peer()], 2_000).to_compact_string();

        assert_eq!(
            text,
            "{\"high_bandwidth_from_count\":0,\"high_bandwidth_from\":[],\"high_bandwidth_to_count\":0,\"high_bandwidth_to\":[]}"
        );
    }

    /// A peer the node chose, which did not choose it, counts on the other side only: the two
    /// directions never mix.
    #[test]
    fn neutral_a_peer_we_chose_does_not_count_as_one_that_chose_us() {
        let peers = vec![peer_with_roles(4, None, Some(1_900))];

        let text = compact_relay_json(&peers, 2_000).to_compact_string();

        assert!(text.contains("\"high_bandwidth_from_count\":0"));
        assert!(text.contains("\"high_bandwidth_to_count\":1,\"high_bandwidth_to\":[{\"id\":4"));
    }

    /// The method is the node's own: served, yet hidden from `help`.
    #[test]
    fn inverse_the_method_is_served_but_hidden_from_help() {
        let help = call(&RpcContext::for_tests(), "help", json!([]))
            .unwrap()
            .to_compact_string();

        assert!(!help.contains("getcompactrelayinfo"));
        let text = json_of(&peer_with_roles(5, Some(10), Some(20)));
        assert!(text.contains("\"bip152_hb_to\":true,\"bip152_hb_from\":true"));
    }

    /// The time held is the clock less the time taken, never below zero when the clock stands
    /// before it.
    #[test]
    fn derived_the_time_held_is_the_clock_less_the_time_taken() {
        let peers = vec![peer_with_roles(6, Some(3_000), None)];

        let text = compact_relay_json(&peers, 2_000).to_compact_string();

        assert!(text.contains("\"since\":3000,\"seconds\":0"));
    }
}
