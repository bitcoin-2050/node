//! `-netinfo`: the peers dashboard built from `getpeerinfo` and `getnetworkinfo`, laid out column
//! by column as the node lays it out, its levels (0 to 4, `outonly`) and its help.

use super::CliError;
use super::getinfo::batch_by_id;
use super::handlers::{reply_object, request_object};
use super::options::NETINFO_MAX_LEVEL;
use crate::chain::ChainName;
use crate::settings::CLIENT_NAME;
use crate::tools::CLI_NAME;
use crate::tools::args::numbers::to_integral;
use crate::tools::text::{append, left_aligned, right_aligned, shown};
use crate::tools::univalue::{JsonValue, NULL_VALUE};
use crate::tools::version::full_version;

mod help;
mod peers;
#[cfg(test)]
mod tests;

pub use help::netinfo_help;
use peers::PeerTable;

/// The names `getnetworkinfo` gives the networks, in the order it lists them.
const NETWORKS: [&str; 7] = [
    "not_publicly_routable",
    "ipv4",
    "ipv6",
    "onion",
    "i2p",
    "cjdns",
    "internal",
];
/// Their short names in the dashboard.
const NETWORK_SHORT_NAMES: [&str; 7] = ["npr", "ipv4", "ipv6", "onion", "i2p", "cjdns", "int"];
/// The networks shown only when a peer uses them (`UNREACHABLE_NETWORK_IDS`).
const UNREACHABLE_NETWORK_IDS: [usize; 2] = [0, 6];
/// The column of all networks in the counts.
const ALL_NETWORKS_COLUMN: usize = NETWORKS.len();
/// The width of a network's column of counts.
const NETWORK_COLUMN_WIDTH: usize = 8;
/// The width of a row's name.
const ROW_NAME_WIDTH: usize = 5;
/// The width of the totals, block-relay and manual columns.
const TOTAL_COLUMN_WIDTH: usize = 5;
/// The width of a local address's port and score.
const PORT_AND_SCORE_WIDTH: usize = 6;
/// The rows of the counts: inbound, outbound, both.
const COUNT_ROWS: [&str; 3] = ["in", "out", "total"];
/// The row of both directions.
const TOTAL_ROW: usize = 2;
/// The oldest server `-netinfo` reads (`v0.21.0`).
const MIN_SERVER_VERSION: i32 = 209_900;
/// The start of our node's user agent (`crate::handshake::NODE_USER_AGENT`), which `getnetworkinfo`
/// writes as `subversion`.
const OUR_NODE_USER_AGENT_PREFIX: &str = "/Bitcoin2050:";
/// The batch's ids.
const PEERINFO_ID: usize = 0;
const NETWORKINFO_ID: usize = 1;

/// What the dashboard needs besides the replies: the network and the time.
#[derive(Debug, Clone, Copy)]
pub struct NetinfoContext {
    /// The network selected, for the header.
    pub chain: ChainName,
    /// The time, in seconds since the epoch, for the ages.
    pub now_seconds: i64,
}

/// The level and the `outonly` choice.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetinfoSelection {
    details_level: u8,
    is_outbound_only: bool,
}

/// The index of a network's name, if known.
fn network_id(name: &[u8]) -> Option<usize> {
    NETWORKS.iter().position(|known| known.as_bytes() == name)
}

/// The header's network.
fn chain_suffix(chain: ChainName) -> &'static str {
    match chain {
        ChainName::Mainnet => "",
        ChainName::Testnet4 => " testnet4",
        ChainName::Testnet3 => " testnet",
        ChainName::Signet | ChainName::OwnSignet(_) => " signet",
        ChainName::Regtest | ChainName::TunedRegtest(_) => " regtest",
        ChainName::Own(own_chain) => own_chain.name_after_a_space(),
    }
}

/// One letter per service: `l` for `NETWORK_LIMITED`, `2` for `P2P_V2`, else the name's first
/// letter in lower case.
fn services_letters(services: &JsonValue) -> Result<String, CliError> {
    let mut letters = String::new();
    for position in 0..services.element_count() {
        let name = services.element_at(position).get_text()?;
        let letter = match name {
            b"NETWORK_LIMITED" => 'l',
            b"P2P_V2" => '2',
            _ => char::from(name.first().copied().unwrap_or(0).to_ascii_lowercase()),
        };
        letters.push(letter);
    }
    Ok(letters)
}

/// The services as words: lower case, `_` as a space.
fn services_words(services: &JsonValue) -> Result<String, CliError> {
    let mut names = Vec::new();
    for position in 0..services.element_count() {
        names.push(shown(services.element_at(position).get_text()?));
    }
    let joined = names.join(", ");
    Ok(joined.replace('_', " ").to_ascii_lowercase())
}

impl NetinfoSelection {
    fn has_details(&self) -> bool {
        self.details_level != 0
    }

    fn is_address_selected(&self) -> bool {
        matches!(self.details_level, 2 | 4)
    }

    fn is_version_selected(&self) -> bool {
        matches!(self.details_level, 3 | 4)
    }

    /// The level and `outonly` read from the arguments, then the batch.
    ///
    /// # Errors
    ///
    /// [`CliError::Runtime`] with the message for a level or `outonly` it refuses.
    pub fn prepare_request(&mut self, arguments: &[Vec<u8>]) -> Result<JsonValue, CliError> {
        if let Some(level_text) = arguments.first() {
            let Some(level) = to_integral::<u8>(level_text) else {
                return Err(CliError::Runtime(format!(
                    "invalid -netinfo level argument: {}\nFor more information, run: {CLI_NAME} -netinfo help",
                    shown(level_text)
                )));
            };
            self.details_level = level.min(NETINFO_MAX_LEVEL);
            if let Some(outonly) = arguments.get(1) {
                self.read_outonly(level, outonly)?;
            }
        }
        Ok(JsonValue::Array(vec![
            request_object(b"getpeerinfo", JsonValue::Null, JsonValue::integer(0)),
            request_object(b"getnetworkinfo", JsonValue::Null, JsonValue::integer(1)),
        ]))
    }

    fn read_outonly(&mut self, level: u8, outonly: &[u8]) -> Result<(), CliError> {
        let is_outonly_word = outonly == b"o" || outonly == b"outonly";
        if level != 0 && is_outonly_word {
            self.is_outbound_only = true;
            return Ok(());
        }
        let reason = if level != 0 {
            "For more information, run: ".to_owned()
        } else {
            "The outonly argument is only valid for a level greater than 0 (the first argument). For more information, run: ".to_owned()
        };
        Err(CliError::Runtime(format!(
            "invalid -netinfo outonly argument: {}\n{reason}{CLI_NAME} -netinfo help",
            shown(outonly)
        )))
    }

    /// The dashboard.
    ///
    /// # Errors
    ///
    /// [`CliError::Runtime`] for a field of the wrong type, or a server older than v0.21.0, in the
    /// words.
    pub fn process_reply(
        &self,
        reply: &JsonValue,
        context: &NetinfoContext,
    ) -> Result<JsonValue, CliError> {
        let batch = batch_by_id(reply)?;
        let peerinfo = batch.get(PEERINFO_ID).unwrap_or(&NULL_VALUE);
        let networkinfo_reply = batch.get(NETWORKINFO_ID).unwrap_or(&NULL_VALUE);
        if !peerinfo.get("error").is_null() {
            return Ok(peerinfo.clone());
        }
        if !networkinfo_reply.get("error").is_null() {
            return Ok(networkinfo_reply.clone());
        }
        let networkinfo = networkinfo_reply.get("result");
        if !is_server_supported(networkinfo)? {
            // A requirement on the servers: the words, unchanged.
            return Err(CliError::Runtime(
                "-netinfo requires a node of version 0.21.0 or later".to_owned(),
            ));
        }
        let mut table = PeerTable::default();
        for peer in peerinfo.get("result").get_elements()? {
            table.count_peer(peer, self, context.now_seconds)?;
        }
        let mut text = self.header(networkinfo, context)?;
        if self.has_details() && !table.peers.is_empty() {
            text.push_str(&table.listing(self, context.now_seconds));
        }
        text.push_str(&counts_text(&table, networkinfo)?);
        if !self.has_details() {
            let services = services_words(networkinfo.get("localservicesnames"))?;
            append(&mut text, format_args!("\n\nLocal services: {services}"));
        }
        text.push_str(&local_addresses_text(networkinfo)?);
        Ok(reply_object(JsonValue::Text(text.into_bytes())))
    }

    fn header(
        &self,
        networkinfo: &JsonValue,
        context: &NetinfoContext,
    ) -> Result<String, CliError> {
        let services = if self.has_details() {
            format!(
                " - services {}",
                services_letters(networkinfo.get("localservicesnames"))?
            )
        } else {
            String::new()
        };
        let protocol_version = networkinfo.get("protocolversion").get_integer::<i32>()?;
        let subversion = shown(networkinfo.get("subversion").get_text()?);
        Ok(format!(
            "{CLIENT_NAME} client {}{} - server {protocol_version}{subversion}{services}\n\n",
            full_version(),
            chain_suffix(context.chain)
        ))
    }
}

/// Whether `-netinfo` reads this server.
fn is_server_supported(networkinfo: &JsonValue) -> Result<bool, CliError> {
    if networkinfo.get("version").get_integer::<i32>()? >= MIN_SERVER_VERSION {
        return Ok(true);
    }
    // A server without a text `subversion` is not our node: refused.
    let is_our_node = networkinfo
        .get("subversion")
        .get_text()
        .is_ok_and(|subversion| subversion.starts_with(OUR_NODE_USER_AGENT_PREFIX.as_bytes()));
    Ok(is_our_node)
}

/// The counts by network and direction, block-relay and manual peers.
fn counts_text(table: &PeerTable, networkinfo: &JsonValue) -> Result<String, CliError> {
    let (header, shown_networks) = counts_header(table, networkinfo)?;
    let mut text = header;
    for (row, row_name) in COUNT_ROWS.iter().enumerate() {
        text.push('\n');
        text.push_str(&left_aligned(row_name, ROW_NAME_WIDTH));
        for network_index in &shown_networks {
            let count = table.count(row, *network_index).to_string();
            text.push_str(&right_aligned(&count, NETWORK_COLUMN_WIDTH));
        }
        let mut totals = vec![table.count(row, ALL_NETWORKS_COLUMN).to_string()];
        if row == 1 {
            totals.push(table.block_relay_count.to_string());
            if table.manual_count != 0 {
                totals.push(table.manual_count.to_string());
            }
        }
        for total in totals {
            text.push_str("   ");
            text.push_str(&right_aligned(&total, TOTAL_COLUMN_WIDTH));
        }
    }
    Ok(text)
}

/// The counts' title line: the reachable networks, those unreachable that peers use, the totals;
/// and the networks shown, in their order.
fn counts_header(
    table: &PeerTable,
    networkinfo: &JsonValue,
) -> Result<(String, Vec<usize>), CliError> {
    let mut text = "     ".to_owned();
    let mut shown_networks = Vec::new();
    for network in networkinfo.get("networks").get_elements()? {
        if !network.get("reachable").get_bool()? {
            continue;
        }
        let name = network.get("name").get_text()?;
        let Some(network_index) = network_id(name) else {
            continue;
        };
        text.push_str(&right_aligned(&shown(name), NETWORK_COLUMN_WIDTH));
        shown_networks.push(network_index);
    }
    for network_index in UNREACHABLE_NETWORK_IDS {
        if table.count(TOTAL_ROW, network_index) == 0 {
            continue;
        }
        text.push_str(&right_aligned(
            short_network_name(network_index),
            NETWORK_COLUMN_WIDTH,
        ));
        shown_networks.push(network_index);
    }
    text.push_str("   total   block");
    if table.manual_count != 0 {
        text.push_str("  manual");
    }
    Ok((text, shown_networks))
}

/// The local addresses, their ports and scores.
fn local_addresses_text(networkinfo: &JsonValue) -> Result<String, CliError> {
    let mut text = "\n\nLocal addresses".to_owned();
    let addresses = networkinfo.get("localaddresses").get_elements()?;
    if addresses.is_empty() {
        text.push_str(": n/a\n");
        return Ok(text);
    }
    let mut width = 0;
    for address in &addresses {
        width = width.max(address.get("address").get_text()?.len().saturating_add(1));
    }
    for address in addresses {
        let name = shown(address.get("address").get_text()?);
        let port = address.get("port").get_integer::<i32>()?;
        let score = address.get("score").get_integer::<i32>()?;
        append(
            &mut text,
            format_args!(
                "\n{}    port {}    score {}",
                left_aligned(&name, width),
                right_aligned(&port.to_string(), PORT_AND_SCORE_WIDTH),
                right_aligned(&score.to_string(), PORT_AND_SCORE_WIDTH)
            ),
        );
    }
    Ok(text)
}

/// Used by [`peers`]: the short name of a network.
fn short_network_name(network_index: usize) -> &'static str {
    NETWORK_SHORT_NAMES
        .get(network_index)
        .copied()
        .unwrap_or_default()
}
