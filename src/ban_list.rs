//! The addresses that the operator banned (`setban`): the node neither calls them nor answers them,
//! until the ban ends. The list is kept in a file, written at each change.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use bitcoin2050_utxo_store::held_files;
use serde_json::{Value, json};

use crate::i2p::I2pAddress;
use crate::onion_address::OnionAddress;
use crate::peer_endpoint::PeerHost;
use crate::rpc::allow_list::Subnet;
use crate::system_files::replace_file;

/// The file of the bans, beside the peers file.
pub const BAN_LIST_FILE_NAME: &str = "banlist.json";
/// How long a ban lasts when the call does not say: a day.
pub const DEFAULT_BAN_SECONDS: i64 = 86_400;
/// The member of the file that holds them.
const LIST_MEMBER: &str = "banned_nets";
/// The version of an entry.
const ENTRY_VERSION: u64 = 1;

/// What is banned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BannedNet {
    /// An address of the Internet, or many of them.
    Subnet(Subnet),
    /// An onion service.
    Onion(OnionAddress),
    I2p(I2pAddress),
}

impl BannedNet {
    /// An address, `address/bits`, or `address/netmask`; `None` for anything else.
    #[must_use]
    pub fn parse(text: &str) -> Option<BannedNet> {
        if let Ok(onion_address) = text.parse::<OnionAddress>() {
            return Some(BannedNet::Onion(onion_address));
        }
        if let Ok(i2p_address) = text.parse::<I2pAddress>() {
            return Some(BannedNet::I2p(i2p_address));
        }
        let subnet = Subnet::parse(text).ok()?;
        Some(BannedNet::Subnet(subnet.without_host_bits()))
    }

    /// The only address it holds, `None` when it holds several.
    #[must_use]
    pub fn single_host(&self) -> Option<PeerHost> {
        match self {
            BannedNet::Subnet(subnet) => subnet.single_address().map(PeerHost::Internet),
            BannedNet::Onion(address) => Some(PeerHost::Onion(*address)),
            BannedNet::I2p(address) => Some(PeerHost::I2p(*address)),
        }
    }

    /// Whether `host` is in it.
    #[must_use]
    pub fn contains(&self, host: PeerHost) -> bool {
        match (self, host) {
            (BannedNet::Subnet(subnet), PeerHost::Internet(address)) => subnet.contains(address),
            // Banned as it is written, whether the node has CJDNS or not.
            (BannedNet::Subnet(subnet), PeerHost::Cjdns(address)) => {
                subnet.contains(address.ipv6().into())
            }
            (BannedNet::Onion(banned), PeerHost::Onion(address)) => *banned == address,
            (BannedNet::I2p(banned), PeerHost::I2p(address)) => *banned == address,
            (BannedNet::Subnet(_) | BannedNet::Onion(_) | BannedNet::I2p(_), _) => false,
        }
    }
}

impl fmt::Display for BannedNet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BannedNet::Subnet(subnet) => write!(formatter, "{subnet}"),
            BannedNet::Onion(onion_address) => write!(formatter, "{onion_address}"),
            BannedNet::I2p(i2p_address) => write!(formatter, "{i2p_address}"),
        }
    }
}

/// A ban, in seconds since 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ban {
    pub created_at: i64,
    pub until: i64,
}

/// The bans, and the file that keeps them.
#[derive(Debug, Default)]
pub struct BanList {
    bans: BTreeMap<BannedNet, Ban>,
    /// `None` for a list that dies with the node.
    file: Option<PathBuf>,
}

impl BanList {
    /// The bans of the file in `directory`, those ended before `now` left out. A file that does not read
    /// is told, and the list starts empty: the node must not stay down for it.
    #[must_use]
    pub fn read_from(directory: &Path, now: i64) -> BanList {
        let file = directory.join(BAN_LIST_FILE_NAME);
        let mut is_new = false;
        let bans = match held_files::read(&file) {
            Ok(contents) => bans_of(&contents),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                crate::log_info!("Recreating the banlist database");
                is_new = true;
                Some(BTreeMap::new())
            }
            Err(error) => {
                crate::log_error!("the bans in {} are not read: {error}", file.display());
                Some(BTreeMap::new())
            }
        };
        let mut list = BanList {
            bans: bans.unwrap_or_else(|| {
                crate::log_error!(
                    "the bans in {} do not read: the list starts empty",
                    file.display()
                );
                BTreeMap::new()
            }),
            file: Some(file),
        };
        list.end_those_before(now);
        if is_new {
            list.write();
        }
        list
    }

    /// Whether `host` is banned at `now`.
    #[must_use]
    pub fn is_banned(&self, host: PeerHost, now: i64) -> bool {
        self.bans
            .iter()
            .any(|(net, ban)| now < ban.until && net.contains(host))
    }

    /// Whether `net` itself is in the list at `now`, not only a part of a larger one.
    #[must_use]
    pub fn has(&self, net: &BannedNet, now: i64) -> bool {
        self.bans.get(net).is_some_and(|ban| now < ban.until)
    }

    /// Bans `net`; a ban that lasts longer already is kept.
    pub fn add(&mut self, net: BannedNet, ban: Ban) {
        if self
            .bans
            .get(&net)
            .is_some_and(|known| known.until >= ban.until)
        {
            return;
        }
        self.bans.insert(net, ban);
        self.write();
    }

    /// Ends the ban of `net`; whether there was one.
    pub fn remove(&mut self, net: &BannedNet) -> bool {
        let was_banned = self.bans.remove(net).is_some();
        if was_banned {
            self.write();
        }
        was_banned
    }

    pub fn clear(&mut self) {
        self.bans.clear();
        self.write();
    }

    /// The bans that have not ended at `now`, in order.
    pub fn bans_at(&mut self, now: i64) -> Vec<(BannedNet, Ban)> {
        self.end_those_before(now);
        self.bans.iter().map(|(net, ban)| (*net, *ban)).collect()
    }

    fn end_those_before(&mut self, now: i64) {
        let count_before = self.bans.len();
        self.bans.retain(|_, ban| now <= ban.until);
        if self.bans.len() != count_before {
            self.write();
        }
    }

    /// Writes the file: beside the old one first, then in its place. A list that cannot be written
    /// still holds until the node stops, and the log says so.
    fn write(&self) {
        let Some(file) = &self.file else {
            return;
        };
        let mut entries = Vec::with_capacity(self.bans.len());
        for (net, ban) in &self.bans {
            entries.push(json!({
                "version": ENTRY_VERSION,
                "ban_created": ban.created_at,
                "banned_until": ban.until,
                "address": net.to_string(),
            }));
        }
        let contents = format!("{:#}\n", json!({ LIST_MEMBER: entries }));
        if let Err(error) = replace_file(file, contents.as_bytes()) {
            crate::log_error!(
                "the bans cannot be written in {}: {error}. They end when the node stops.",
                file.display()
            );
        }
    }
}

/// The bans written in `contents`, `None` when it is no list. An entry that does not read is left out:
/// the others still hold.
fn bans_of(contents: &[u8]) -> Option<BTreeMap<BannedNet, Ban>> {
    let document: Value = serde_json::from_slice(contents).ok()?;
    let entries = document.get(LIST_MEMBER)?.as_array()?;
    let mut bans = BTreeMap::new();
    for entry in entries {
        let net = entry.get("address").and_then(Value::as_str);
        let net = net.and_then(BannedNet::parse);
        let created_at = entry.get("ban_created").and_then(Value::as_i64);
        let until = entry.get("banned_until").and_then(Value::as_i64);
        // Another version may say another thing under the same names.
        let is_known_version = entry.get("version") == Some(&Value::from(ENTRY_VERSION));
        let net = net.filter(|_| is_known_version);
        let (Some(net), Some(created_at), Some(until)) = (net, created_at, until) else {
            crate::log_warning!(
                "a ban of {BAN_LIST_FILE_NAME} does not read, and is left out: {entry}"
            );
            continue;
        };
        bans.insert(net, Ban { created_at, until });
    }
    Some(bans)
}

#[cfg(test)]
mod tests;
