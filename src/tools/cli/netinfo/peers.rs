//! `-netinfo`'s peers: counted by network and direction, read in full when a level asks for the
//! listing, then listed sorted by direction and smallest ping.

use super::{
    ALL_NETWORKS_COLUMN, CliError, NETWORKS, NetinfoSelection, TOTAL_ROW, network_id,
    services_letters, short_network_name,
};
use crate::tools::text::{append, left_aligned, right_aligned, shown};
use crate::tools::univalue::JsonValue;

/// A ping shown as `-` above this many milliseconds.
const MAX_SHOWN_PING_MILLISECONDS: f64 = 999_999.0;
/// Seconds in a minute, for the ages.
const SECONDS_PER_MINUTE: i64 = 60;
/// The widths of the listing's fixed columns, the format's.
const DIRECTION_WIDTH: usize = 3;
const TYPE_WIDTH: usize = 6;
const NETWORK_WIDTH: usize = 5;
const TRANSPORT_WIDTH: usize = 2;
const PING_WIDTH: usize = 7;
const TIME_WIDTH: usize = 5;
/// The asmap column's width when shown.
const ASMAP_COLUMN_WIDTH: usize = 7;

/// One peer of the listing (`Peer`).
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent flags of `getpeerinfo`, one field each"
)]
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Peer {
    address: String,
    sub_version: String,
    connection_type: String,
    network: &'static str,
    age: String,
    services: String,
    transport: String,
    min_ping_seconds: f64,
    ping_seconds: f64,
    addresses_processed: i64,
    addresses_rate_limited: i64,
    last_block_time: i64,
    last_receive_time: i64,
    last_send_time: i64,
    last_transaction_time: i64,
    node_id: i32,
    mapped_as: i32,
    version: i32,
    is_address_relay_enabled: bool,
    is_bip152_high_bandwidth_from: bool,
    is_bip152_high_bandwidth_to: bool,
    pub(super) is_outbound: bool,
    is_transaction_relay: bool,
}

/// The counts and the listed peers with their columns' widths.
#[derive(Debug, Clone)]
pub(super) struct PeerTable {
    counts: [[u16; NETWORKS.len() + 1]; 3],
    pub(super) block_relay_count: u8,
    pub(super) manual_count: u8,
    pub(super) peers: Vec<Peer>,
    address_width: usize,
    addresses_processed_width: usize,
    addresses_rate_limited_width: usize,
    age_width: usize,
    id_width: usize,
    services_width: usize,
    is_asmap_on: bool,
}

impl Default for PeerTable {
    fn default() -> PeerTable {
        PeerTable {
            counts: [[0; NETWORKS.len() + 1]; 3],
            block_relay_count: 0,
            manual_count: 0,
            peers: Vec::new(),
            address_width: 0,
            addresses_processed_width: 5,
            addresses_rate_limited_width: 6,
            age_width: 5,
            id_width: 2,
            services_width: 6,
            is_asmap_on: false,
        }
    }
}

/// An integer member, 0 when null.
fn integer_or_zero(peer: &JsonValue, key: &str) -> Result<i64, CliError> {
    let value = peer.get(key);
    if value.is_null() {
        return Ok(0);
    }
    Ok(value.get_integer::<i64>()?)
}

/// An `int` member, 0 when null.
fn int_or_zero(peer: &JsonValue, key: &str) -> Result<i32, CliError> {
    let value = peer.get(key);
    if value.is_null() {
        return Ok(0);
    }
    Ok(value.get_integer::<i32>()?)
}

/// A ping in seconds, -1 when null.
fn ping_or_none(peer: &JsonValue, key: &str) -> Result<f64, CliError> {
    let value = peer.get(key);
    if value.is_null() {
        return Ok(-1.0);
    }
    Ok(value.get_real()?)
}

/// A boolean member, `default` when null.
fn bool_or(peer: &JsonValue, key: &str, default: bool) -> Result<bool, CliError> {
    let value = peer.get(key);
    if value.is_null() {
        return Ok(default);
    }
    Ok(value.get_bool()?)
}

/// A ping as milliseconds: nothing when unknown, `-` when huge.
fn ping_text(seconds: f64) -> String {
    if seconds < 0.0 {
        return String::new();
    }
    let milliseconds = (1000.0 * seconds).round();
    if milliseconds > MAX_SHOWN_PING_MILLISECONDS {
        return "-".to_owned();
    }
    format!("{milliseconds}")
}

/// The connection type's short name.
fn connection_type_text(connection_type: &str) -> &'static str {
    match connection_type {
        "outbound-full-relay" => "full",
        "block-relay-only" => "block",
        "manual" => "manual",
        "feeler" => "feeler",
        "addr-fetch" => "addr",
        "private-broadcast" => "priv",
        _ => "",
    }
}

/// Minutes or seconds since `time`, nothing when `time` is 0.
fn since(now_seconds: i64, time: i64, divisor: i64) -> String {
    if time == 0 {
        return String::new();
    }
    (now_seconds.saturating_sub(time) / divisor).to_string()
}

impl PeerTable {
    /// The count of `row` (in, out, total) for the network column `id`.
    pub(super) fn count(&self, row: usize, network_index: usize) -> u16 {
        self.counts
            .get(row)
            .and_then(|columns| columns.get(network_index))
            .copied()
            .unwrap_or(0)
    }

    fn increment(&mut self, row: usize, network_index: usize) {
        if let Some(count) = self
            .counts
            .get_mut(row)
            .and_then(|columns| columns.get_mut(network_index))
        {
            *count = count.wrapping_add(1);
        }
    }

    /// Counts one peer of `getpeerinfo`, and reads it in full when listed.
    pub(super) fn count_peer(
        &mut self,
        peer: &JsonValue,
        selection: &NetinfoSelection,
        now_seconds: i64,
    ) -> Result<(), CliError> {
        let Some(network_index) = network_id(peer.get("network").get_text()?) else {
            return Ok(());
        };
        let is_outbound = !peer.get("inbound").get_bool()?;
        let is_transaction_relay = bool_or(peer, "relaytxes", true)?;
        let connection_type = shown(peer.get("connection_type").get_text()?);
        let direction_row = usize::from(is_outbound);
        self.increment(direction_row, network_index);
        self.increment(direction_row, ALL_NETWORKS_COLUMN);
        self.increment(TOTAL_ROW, network_index);
        self.increment(TOTAL_ROW, ALL_NETWORKS_COLUMN);
        if connection_type == "block-relay-only" {
            self.block_relay_count = self.block_relay_count.wrapping_add(1);
        }
        if connection_type == "manual" {
            self.manual_count = self.manual_count.wrapping_add(1);
        }
        if selection.is_outbound_only && !is_outbound {
            return Ok(());
        }
        if !selection.has_details() {
            return Ok(());
        }
        let listed = PeerFlags {
            connection_type,
            network: short_network_name(network_index),
            is_outbound,
            is_transaction_relay,
        };
        let parsed = read_peer(peer, listed, now_seconds)?;
        self.add_listed(parsed);
        Ok(())
    }

    fn add_listed(&mut self, peer: Peer) {
        self.address_width = self.address_width.max(peer.address.len().saturating_add(1));
        self.addresses_processed_width = self
            .addresses_processed_width
            .max(peer.addresses_processed.to_string().len());
        self.addresses_rate_limited_width = self
            .addresses_rate_limited_width
            .max(peer.addresses_rate_limited.to_string().len());
        self.age_width = self.age_width.max(peer.age.len());
        self.id_width = self.id_width.max(peer.node_id.to_string().len());
        self.services_width = self.services_width.max(peer.services.len());
        self.is_asmap_on |= peer.mapped_as != 0;
        self.peers.push(peer);
    }

    /// The listing: its header, a line per peer, its units.
    pub(super) fn listing(&self, selection: &NetinfoSelection, now_seconds: i64) -> String {
        let mut peers = self.peers.clone();
        peers.sort_by(|left, right| {
            let left_key = (left.is_outbound, left.min_ping_seconds);
            let right_key = (right.is_outbound, right.min_ping_seconds);
            left_key
                .partial_cmp(&right_key)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let mut text = self.listing_header(selection);
        for peer in &peers {
            text.push_str(&self.peer_line(peer, selection, now_seconds));
        }
        append(
            &mut text,
            format_args!(
                "                {}         ms     ms  sec  sec  min  min                {}\n\n",
                right_aligned("", self.services_width),
                right_aligned("min", self.age_width)
            ),
        );
        text
    }

    fn listing_header(&self, selection: &NetinfoSelection) -> String {
        let mut text = format!(
            "<->   type   net {}  v  mping   ping send recv  txn  blk  hb {}{}{} ",
            right_aligned("serv", self.services_width),
            right_aligned("addrp", self.addresses_processed_width),
            right_aligned("addrl", self.addresses_rate_limited_width),
            right_aligned("age", self.age_width)
        );
        if self.is_asmap_on {
            text.push_str(" asmap ");
        }
        let (address_width, address_title) = if selection.is_address_selected() {
            (self.address_width, "address")
        } else {
            (0, "")
        };
        let version_title = if selection.is_version_selected() {
            "version"
        } else {
            ""
        };
        append(
            &mut text,
            format_args!(
                "{} {}{version_title}\n",
                right_aligned("id", self.id_width),
                left_aligned(address_title, address_width)
            ),
        );
        text
    }

    /// One peer's line: the format, `%3s %6s %5s %*s %2s%7s%7s%5s%5s%5s%5s %2s %*s%*s%*s%*s %*s
    /// %-*s%s`.
    fn peer_line(&self, peer: &Peer, selection: &NetinfoSelection, now_seconds: i64) -> String {
        let activity = self.activity_columns(peer, now_seconds);
        let relay = self.relay_columns(peer, selection);
        format!("{activity}{relay}\n")
    }

    /// From the direction to the high-bandwidth marks.
    fn activity_columns(&self, peer: &Peer, now_seconds: i64) -> String {
        let transport_letter = match peer.transport.as_bytes() {
            [b'v', letter] => char::from(*letter).to_string(),
            _ => " ".to_owned(),
        };
        let transaction_age = match (peer.last_transaction_time, peer.is_transaction_relay) {
            (0, true) => String::new(),
            (0, false) => "*".to_owned(),
            (time, _) => since(now_seconds, time, SECONDS_PER_MINUTE),
        };
        let selected_mark = if peer.is_bip152_high_bandwidth_to {
            "."
        } else {
            " "
        };
        let selecting_mark = if peer.is_bip152_high_bandwidth_from {
            "*"
        } else {
            " "
        };
        let direction = if peer.is_outbound { "out" } else { "in" };
        let block_age = since(now_seconds, peer.last_block_time, SECONDS_PER_MINUTE);
        format!(
            "{} {} {} {} {}{}{}{}{}{}{}  {selected_mark}{selecting_mark} ",
            right_aligned(direction, DIRECTION_WIDTH),
            right_aligned(connection_type_text(&peer.connection_type), TYPE_WIDTH),
            right_aligned(peer.network, NETWORK_WIDTH),
            right_aligned(&peer.services, self.services_width),
            right_aligned(&transport_letter, TRANSPORT_WIDTH),
            right_aligned(&ping_text(peer.min_ping_seconds), PING_WIDTH),
            right_aligned(&ping_text(peer.ping_seconds), PING_WIDTH),
            right_aligned(&since(now_seconds, peer.last_send_time, 1), TIME_WIDTH),
            right_aligned(&since(now_seconds, peer.last_receive_time, 1), TIME_WIDTH),
            right_aligned(&transaction_age, TIME_WIDTH),
            right_aligned(&block_age, TIME_WIDTH),
        )
    }

    /// From the addresses processed to the version.
    fn relay_columns(&self, peer: &Peer, selection: &NetinfoSelection) -> String {
        let processed = match (peer.addresses_processed, peer.is_address_relay_enabled) {
            (0, true) => String::new(),
            (0, false) => ".".to_owned(),
            (count, _) => count.to_string(),
        };
        let rate_limited = match peer.addresses_rate_limited {
            0 => String::new(),
            count => count.to_string(),
        };
        let (mapped_as, asmap_width) = match (self.is_asmap_on, peer.mapped_as) {
            (false, _) => (String::new(), 0),
            (true, 0) => (String::new(), ASMAP_COLUMN_WIDTH),
            (true, number) => (number.to_string(), ASMAP_COLUMN_WIDTH),
        };
        let (address_width, address) = if selection.is_address_selected() {
            (self.address_width, peer.address.as_str())
        } else {
            (0, "")
        };
        let version = format!("{}{}", peer.version, peer.sub_version);
        let is_version_shown = selection.is_version_selected() && version != "0";
        let shown_version = if is_version_shown {
            version.as_str()
        } else {
            ""
        };
        format!(
            "{}{}{}{} {} {}{shown_version}",
            right_aligned(&processed, self.addresses_processed_width),
            right_aligned(&rate_limited, self.addresses_rate_limited_width),
            right_aligned(&peer.age, self.age_width),
            right_aligned(&mapped_as, asmap_width),
            right_aligned(&peer.node_id.to_string(), self.id_width),
            left_aligned(address, address_width),
        )
    }
}

/// What the counting already read of a listed peer.
struct PeerFlags {
    connection_type: String,
    network: &'static str,
    is_outbound: bool,
    is_transaction_relay: bool,
}

/// A listed peer's members.
fn read_peer(peer: &JsonValue, flags: PeerFlags, now_seconds: i64) -> Result<Peer, CliError> {
    let node_id = peer.get("id").get_integer::<i32>()?;
    let mapped_as = int_or_zero(peer, "mapped_as")?;
    let version = peer.get("version").get_integer::<i32>()?;
    let addresses_processed = integer_or_zero(peer, "addr_processed")?;
    let addresses_rate_limited = integer_or_zero(peer, "addr_rate_limited")?;
    let connection_time = peer.get("conntime").get_integer::<i64>()?;
    let last_block_time = peer.get("last_block").get_integer::<i64>()?;
    let last_receive_time = peer.get("lastrecv").get_integer::<i64>()?;
    let last_send_time = peer.get("lastsend").get_integer::<i64>()?;
    let last_transaction_time = peer.get("last_transaction").get_integer::<i64>()?;
    let min_ping_seconds = ping_or_none(peer, "minping")?;
    let ping_seconds = ping_or_none(peer, "pingtime")?;
    let address = shown(peer.get("addr").get_text()?);
    let age = since(now_seconds, connection_time, SECONDS_PER_MINUTE);
    let services = services_letters(peer.get("servicesnames"))?;
    let sub_version = shown(peer.get("subver").get_text()?);
    let transport_value = peer.get("transport_protocol_type");
    let transport = if transport_value.is_null() {
        "v1".to_owned()
    } else {
        shown(transport_value.get_text()?)
    };
    let is_address_relay_enabled = bool_or(peer, "addr_relay_enabled", false)?;
    let is_bip152_high_bandwidth_from = peer.get("bip152_hb_from").get_bool()?;
    let is_bip152_high_bandwidth_to = peer.get("bip152_hb_to").get_bool()?;
    Ok(Peer {
        address,
        sub_version,
        connection_type: flags.connection_type,
        network: flags.network,
        age,
        services,
        transport,
        min_ping_seconds,
        ping_seconds,
        addresses_processed,
        addresses_rate_limited,
        last_block_time,
        last_receive_time,
        last_send_time,
        last_transaction_time,
        node_id,
        mapped_as,
        version,
        is_address_relay_enabled,
        is_bip152_high_bandwidth_from,
        is_bip152_high_bandwidth_to,
        is_outbound: flags.is_outbound,
        is_transaction_relay: flags.is_transaction_relay,
    })
}
