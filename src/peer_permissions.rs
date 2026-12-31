//! What the operator lets some peers do that the others may not (`-whitelist`, `-whitebind`).

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use crate::peer_endpoint::PeerHost;
use crate::rpc::allow_list::Subnet;

/// What stands between the permissions and the address they are for.
const ADDRESS_START: char = '@';
const PERMISSION_SEPARATOR: char = ',';

/// One permission, or several.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerPermissions {
    bits: u8,
}

const BLOOM_FILTER: u8 = 1 << 0;
const RELAY: u8 = 1 << 1;
/// `forcerelay`, which gives `relay` too.
const FORCE_RELAY: u8 = 1 << 2 | RELAY;
const DOWNLOAD: u8 = 1 << 3;
/// `noban`, which gives `download` too.
const NO_BAN: u8 = 1 << 4 | DOWNLOAD;
const MEMPOOL: u8 = 1 << 5;
const ADDRESSES: u8 = 1 << 6;

/// The names of the permissions, in the order in which they are told.
const NAMES: [(&str, u8); 7] = [
    ("bloomfilter", BLOOM_FILTER),
    ("noban", NO_BAN),
    ("forcerelay", FORCE_RELAY),
    ("relay", RELAY),
    ("mempool", MEMPOOL),
    ("download", DOWNLOAD),
    ("addr", ADDRESSES),
];

impl PeerPermissions {
    /// Those of a peer the operator said nothing of.
    pub const NONE: PeerPermissions = PeerPermissions { bits: 0 };
    /// Those of an address given without a word more: its payments are taken as `relaying` says.
    #[must_use]
    pub const fn usual(relaying: UsualRelaying) -> PeerPermissions {
        let relay_bits = match (relaying.is_relaying, relaying.is_relaying_again) {
            (_, true) => FORCE_RELAY,
            (true, false) => RELAY,
            (false, false) => 0,
        };
        PeerPermissions {
            bits: NO_BAN | MEMPOOL | relay_bits,
        }
    }

    /// The same, as one number.
    pub(crate) const fn bits(self) -> u8 {
        self.bits
    }

    /// Those of [`Self::bits`].
    pub(crate) const fn of_bits(bits: u8) -> PeerPermissions {
        PeerPermissions { bits }
    }

    const ALL: PeerPermissions = PeerPermissions {
        bits: BLOOM_FILTER | FORCE_RELAY | NO_BAN | MEMPOOL | ADDRESSES,
    };

    /// These and `more` together.
    #[must_use]
    pub const fn with(self, more: PeerPermissions) -> PeerPermissions {
        PeerPermissions {
            bits: self.bits | more.bits,
        }
    }

    const fn has(self, wanted: u8) -> bool {
        self.bits & wanted == wanted
    }

    /// Never left nor discouraged for what it does, nor to make room for another.
    #[must_use]
    pub const fn is_never_banned(self) -> bool {
        self.has(NO_BAN)
    }

    /// Served the old blocks past the limit of the day, and the headers during the first download.
    #[must_use]
    pub const fn may_always_download(self) -> bool {
        self.has(DOWNLOAD)
    }

    /// It may give a filter, as every peer may under `-peerbloomfilters`.
    #[must_use]
    pub const fn may_give_a_filter(self) -> bool {
        self.has(BLOOM_FILTER)
    }

    /// Its payments are taken when nobody else's are.
    #[must_use]
    pub const fn may_relay(self) -> bool {
        self.has(RELAY)
    }

    /// Its payments are told to others again though the node has them already.
    #[must_use]
    pub const fn relays_again(self) -> bool {
        self.has(FORCE_RELAY)
    }

    /// Told of every payment that waits when it asks.
    #[must_use]
    pub const fn may_ask_for_the_mempool(self) -> bool {
        self.has(MEMPOOL)
    }

    /// Its addresses are taken as fast as they come, and it is told fresh ones.
    #[must_use]
    pub const fn has_no_limit_on_addresses(self) -> bool {
        self.has(ADDRESSES)
    }

    /// Their names.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        NAMES
            .into_iter()
            .filter(move |(_, bits)| self.has(*bits))
            .map(|(name, _)| name)
    }
}

/// What the peers of an address given without a word more may do with payments: `-whitelistrelay` and
/// `-whitelistforcerelay`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsualRelaying {
    pub is_relaying: bool,
    pub is_relaying_again: bool,
}

impl Default for UsualRelaying {
    fn default() -> UsualRelaying {
        UsualRelaying {
            is_relaying: true,
            is_relaying_again: false,
        }
    }
}

/// Which connections permissions are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionSides {
    pub is_for_inbound: bool,
    pub is_for_outbound: bool,
}

/// The permissions of every peer of a network of addresses: a `-whitelist`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowedNet {
    pub permissions: PeerPermissions,
    pub sides: ConnectionSides,
    pub net: Subnet,
}

/// The permissions of every peer that calls one of the node's own addresses: a `-whitebind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowedBind {
    pub permissions: PeerPermissions,
    pub address: SocketAddr,
}

/// Why a value of these options is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionError {
    Unknown {
        permission: String,
    },
    /// `in` or `out`, and nothing permitted.
    OnlySides {
        value: String,
    },
    /// `out` in a `-whitebind`.
    OutboundBind,
    InvalidNet {
        net: String,
    },
    InvalidBind {
        address: String,
    },
    BindWithoutPort {
        address: String,
    },
}

impl fmt::Display for PermissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PermissionError::Unknown { permission } => {
                write!(formatter, "Invalid P2P permission: '{permission}'")
            }
            PermissionError::OnlySides { value } => write!(
                formatter,
                "Only direction was set, no permissions: '{value}'"
            ),
            PermissionError::OutboundBind => formatter.write_str(
                "whitebind may only be used for incoming connections (\"out\" was passed)",
            ),
            PermissionError::InvalidNet { net } => {
                write!(
                    formatter,
                    "Invalid netmask specified in -whitelist: '{net}'"
                )
            }
            PermissionError::InvalidBind { address } => {
                write!(formatter, "Cannot resolve -whitebind address: '{address}'")
            }
            PermissionError::BindWithoutPort { address } => {
                write!(
                    formatter,
                    "Need to specify a port with -whitebind: '{address}'"
                )
            }
        }
    }
}

impl std::error::Error for PermissionError {}

/// What is written before the address, read.
struct Granted<'value> {
    permissions: PeerPermissions,
    sides: Option<ConnectionSides>,
    address: &'value str,
}

fn granted_by(value: &str, relaying: UsualRelaying) -> Result<Granted<'_>, PermissionError> {
    let Some((names, address)) = value.split_once(ADDRESS_START) else {
        return Ok(Granted {
            permissions: PeerPermissions::usual(relaying),
            sides: None,
            address: value,
        });
    };
    let mut permissions = PeerPermissions::NONE;
    let mut sides = ConnectionSides {
        is_for_inbound: false,
        is_for_outbound: false,
    };
    for name in names.split(PERMISSION_SEPARATOR) {
        match name {
            "" => {}
            "in" => sides.is_for_inbound = true,
            "out" => sides.is_for_outbound = true,
            "all" => permissions = permissions.with(PeerPermissions::ALL),
            other => permissions = permissions.with(permission_named(other)?),
        }
    }
    let names_a_side = sides.is_for_inbound || sides.is_for_outbound;
    if names_a_side && permissions == PeerPermissions::NONE {
        return Err(PermissionError::OnlySides {
            value: value.to_owned(),
        });
    }
    Ok(Granted {
        permissions,
        sides: names_a_side.then_some(sides),
        address,
    })
}

fn permission_named(name: &str) -> Result<PeerPermissions, PermissionError> {
    // The older name of the first.
    let name = if name == "bloom" { "bloomfilter" } else { name };
    let known = NAMES.iter().find(|(known, _)| *known == name);
    let (_, bits) = known.ok_or_else(|| PermissionError::Unknown {
        permission: name.to_owned(),
    })?;
    Ok(PeerPermissions { bits: *bits })
}

impl AllowedNet {
    /// A `-whitelist`: `[<permissions>@]<address or network>`, for the peers that call the node unless
    /// it says otherwise.
    ///
    /// # Errors
    ///
    /// [`PermissionError`].
    pub fn parse(value: &str, relaying: UsualRelaying) -> Result<AllowedNet, PermissionError> {
        let granted = granted_by(value, relaying)?;
        let net = Subnet::parse(granted.address).map_err(|_| PermissionError::InvalidNet {
            net: granted.address.to_owned(),
        })?;
        let inbound_only = ConnectionSides {
            is_for_inbound: true,
            is_for_outbound: false,
        };
        Ok(AllowedNet {
            permissions: granted.permissions,
            sides: granted.sides.unwrap_or(inbound_only),
            net,
        })
    }
}

impl AllowedBind {
    /// A `-whitebind`: `[<permissions>@]<address>:<port>`.
    ///
    /// # Errors
    ///
    /// [`PermissionError`].
    pub fn parse(value: &str, relaying: UsualRelaying) -> Result<AllowedBind, PermissionError> {
        let granted = granted_by(value, relaying)?;
        if granted.sides.is_some_and(|sides| sides.is_for_outbound) {
            return Err(PermissionError::OutboundBind);
        }
        let text = granted.address;
        if text.parse::<IpAddr>().is_ok() {
            return Err(PermissionError::BindWithoutPort {
                address: text.to_owned(),
            });
        }
        let address: SocketAddr = text.parse().map_err(|_| PermissionError::InvalidBind {
            address: text.to_owned(),
        })?;
        if address.port() == 0 {
            return Err(PermissionError::BindWithoutPort {
                address: text.to_owned(),
            });
        }
        Ok(AllowedBind {
            permissions: granted.permissions,
            address,
        })
    }
}

/// Every `-whitelist` and `-whitebind`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PermissionLists {
    pub nets: Vec<AllowedNet>,
    pub binds: Vec<AllowedBind>,
}

impl PermissionLists {
    /// Those of a peer at `peer_address` that called the node at `own_address`. The address of a peer
    /// that came through Tor is Tor's, and says nothing of the peer: `None` then.
    #[must_use]
    pub fn of_inbound(
        &self,
        peer_address: Option<IpAddr>,
        own_address: SocketAddr,
    ) -> PeerPermissions {
        let mut permissions = PeerPermissions::NONE;
        for allowed in &self.nets {
            let is_in_it = peer_address.is_some_and(|address| allowed.net.contains(address));
            if allowed.sides.is_for_inbound && is_in_it {
                permissions = permissions.with(allowed.permissions);
            }
        }
        for allowed in &self.binds {
            if is_the_same_place(allowed.address, own_address) {
                permissions = permissions.with(allowed.permissions);
            }
        }
        permissions
    }

    /// Those of a peer that the node calls at `host`: an onion service is in no network of addresses.
    #[must_use]
    pub fn of_outbound(&self, host: &PeerHost) -> PeerPermissions {
        self.of_nets(host, |sides| sides.is_for_outbound)
    }

    /// Those of a peer at `host`, whichever of the two called the other.
    #[must_use]
    pub fn of_address(&self, host: &PeerHost) -> PeerPermissions {
        self.of_nets(host, |_| true)
    }

    fn of_nets(
        &self,
        host: &PeerHost,
        is_wanted: impl Fn(ConnectionSides) -> bool,
    ) -> PeerPermissions {
        let mut permissions = PeerPermissions::NONE;
        let PeerHost::Internet(address) = host else {
            return permissions;
        };
        for allowed in &self.nets {
            if is_wanted(allowed.sides) && allowed.net.contains(*address) {
                permissions = permissions.with(allowed.permissions);
            }
        }
        permissions
    }
}

/// Whether a connection to `own_address` came by the socket bound to `bound_address`: the same port, and
/// the same address unless the socket takes them all.
fn is_the_same_place(bound_address: SocketAddr, own_address: SocketAddr) -> bool {
    let takes_every_address = bound_address.ip().is_unspecified();
    let is_the_same_host = bound_address.ip() == own_address.ip().to_canonical();
    bound_address.port() == own_address.port() && (takes_every_address || is_the_same_host)
}

#[cfg(test)]
mod tests {
    use super::{
        AllowedBind, AllowedNet, PeerHost, PeerPermissions, PermissionError, PermissionLists,
        UsualRelaying,
    };

    fn net(value: &str) -> Result<AllowedNet, PermissionError> {
        AllowedNet::parse(value, UsualRelaying::default())
    }

    fn bind(value: &str) -> Result<AllowedBind, PermissionError> {
        AllowedBind::parse(value, UsualRelaying::default())
    }

    fn names(permissions: PeerPermissions) -> Vec<&'static str> {
        permissions.names().collect()
    }

    #[test]
    fn passing_each_value_gives_what_it_names() {
        let usual = net("10.0.0.0/8").unwrap();
        assert_eq!(
            names(usual.permissions),
            ["noban", "relay", "mempool", "download"]
        );
        let named = net("forcerelay,addr@10.0.0.7").unwrap();
        assert_eq!(names(named.permissions), ["forcerelay", "relay", "addr"]);
        let every = net("all@10.0.0.7").unwrap();
        assert_eq!(names(every.permissions).len(), 7);
        let own_place = bind("noban@127.0.0.1:8333").unwrap();
        assert_eq!(names(own_place.permissions), ["noban", "download"]);
    }

    /// `-whitelistrelay=0`, `-whitelistforcerelay=1`: of the addresses given without a word more alone.
    #[test]
    fn passing_the_usual_permissions_follow_their_options() {
        let without = UsualRelaying {
            is_relaying: false,
            is_relaying_again: false,
        };
        let again = UsualRelaying {
            is_relaying: false,
            is_relaying_again: true,
        };
        let names_of = |value: &str, relaying| {
            let allowed = AllowedNet::parse(value, relaying).unwrap();
            names(allowed.permissions)
        };

        assert_eq!(
            names_of("10.0.0.7", without),
            ["noban", "mempool", "download"]
        );
        assert_eq!(
            names_of("10.0.0.7", again),
            ["noban", "forcerelay", "relay", "mempool", "download"]
        );
        assert_eq!(names_of("addr@10.0.0.7", again), ["addr"]);
    }

    #[test]
    fn breaking_a_value_that_does_not_read_is_told() {
        let of_a_net = |value: &str| net(value).unwrap_err().to_string();
        let of_a_bind = |value: &str| bind(value).unwrap_err().to_string();

        assert_eq!(of_a_net("moon@10.0.0.1"), "Invalid P2P permission: 'moon'");
        assert_eq!(
            of_a_net("in,out@10.0.0.1"),
            "Only direction was set, no permissions: 'in,out@10.0.0.1'"
        );
        assert_eq!(
            of_a_net("noban@moon"),
            "Invalid netmask specified in -whitelist: 'moon'"
        );
        assert_eq!(
            of_a_bind("noban,out@127.0.0.1:8333"),
            "whitebind may only be used for incoming connections (\"out\" was passed)"
        );
        assert_eq!(
            of_a_bind("noban@127.0.0.1"),
            "Need to specify a port with -whitebind: '127.0.0.1'"
        );
        assert_eq!(
            of_a_bind("noban@moon:1"),
            "Cannot resolve -whitebind address: 'moon:1'"
        );
    }

    #[test]
    fn neutral_a_peer_nobody_named_has_no_permission() {
        let lists = PermissionLists {
            nets: vec![net("10.0.0.0/8").unwrap()],
            binds: vec![bind("127.0.0.1:8333").unwrap()],
        };
        let own_address = "192.0.2.1:8333".parse().unwrap();

        let stranger = lists.of_inbound("8.8.8.8".parse().ok(), own_address);

        assert_eq!(stranger, PeerPermissions::NONE);
    }

    /// Without a word, a network is that of the peers that call; `out` is for those the node calls.
    #[test]
    fn inverse_a_side_is_for_its_own_connections() {
        let lists = PermissionLists {
            nets: vec![
                net("addr@10.0.0.0/8").unwrap(),
                net("out,noban@10.0.0.0/8").unwrap(),
            ],
            binds: Vec::new(),
        };
        let peer = "10.1.2.3".parse().unwrap();
        let own = "10.0.0.1:1".parse().unwrap();

        assert_eq!(names(lists.of_inbound(Some(peer), own)), ["addr"]);
        let host = PeerHost::Internet(peer);
        assert_eq!(names(lists.of_outbound(&host)), ["noban", "download"]);
    }

    /// Tor hides who the peer is: only the address it came to counts.
    #[test]
    fn neutral_a_peer_of_tor_has_no_permission_of_an_address() {
        let lists = PermissionLists {
            nets: vec![net("127.0.0.1").unwrap()],
            binds: vec![bind("addr@127.0.0.1:8334").unwrap()],
        };

        let names_at = |own: &str| names(lists.of_inbound(None, own.parse().unwrap()));

        assert_eq!(names_at("127.0.0.1:8333"), Vec::<&str>::new());
        assert_eq!(names_at("127.0.0.1:8334"), ["addr"]);
    }

    #[test]
    fn derived_the_permissions_of_several_lists_add_up() {
        let lists = PermissionLists {
            nets: vec![
                net("relay@10.0.0.0/8").unwrap(),
                net("addr@10.0.0.7").unwrap(),
            ],
            binds: vec![bind("mempool@0.0.0.0:8333").unwrap()],
        };
        let own_address = "192.0.2.1:8333".parse().unwrap();

        let known = lists.of_inbound("10.0.0.7".parse().ok(), own_address);

        assert_eq!(names(known), ["relay", "mempool", "addr"]);
    }
}
