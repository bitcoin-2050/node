//! How many connections fit in the open files the system allows the node.

use std::fmt;

use crate::rpc::server::{MOST_CONNECTIONS_WITHOUT_A_PLACE, more_files_of_the_strangers};

/// The open files the node keeps for itself: its data, its log and its state.
pub const MIN_FILE_DESCRIPTORS: u64 = 151;
/// The files of the coins: one for each 64 MiB of them, for the tip and for the history behind a
/// snapshot, and those that a merge writes before the old ones go.
pub const COIN_FILES: u64 = 600;
/// What a node keeps where the system allows few files: enough to find the chain, and to follow it.
pub const FEWEST_CONNECTIONS: u64 = 11;
/// The operator's connections the node counts apart.
pub const MAX_ADDNODE_CONNECTIONS: u64 = 8;
/// The RPC server's listening sockets without `-rpcbind`: `127.0.0.1` and `::1`.
pub const DEFAULT_RPC_LISTEN_SOCKETS: u64 = 2;
/// The RPC server's clients.
pub const DEFAULT_MAX_HTTP_CONNECTIONS: u64 = 16;
/// `FD_SETSIZE` where the node waits with `select`: 1,024 on macOS and the BSDs.
pub const SELECT_FD_SETSIZE: u64 = 1_024;
/// The most descriptors the node counts: what an `int` holds.
pub const MAX_COUNTED_DESCRIPTORS: u64 = 2_147_483_647;

/// Whether the RPC server runs (`-server`), whose sockets the node counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcServer {
    /// Not serving: no socket counted.
    Off,
    /// Serving on the default sockets.
    Serving,
}

/// What the node will hold open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescriptorNeeds {
    /// The listening addresses given (`-bind`); at least one is counted.
    pub listen_address_count: usize,
    /// Whether the RPC server runs.
    pub rpc_server: RpcServer,
    /// Its clients: `-rpcmaxconnections`, or [`DEFAULT_MAX_HTTP_CONNECTIONS`].
    pub rpc_client_count: u64,
    /// `-maxconnections`, already lowered to the highest.
    pub max_connections: u32,
    /// The connections that carry a payment each, which count for none of those (`-privatebroadcast`).
    pub private_link_count: usize,
}

impl DescriptorNeeds {
    /// Everything but the connections: what the node needs to start at all.
    #[must_use]
    pub fn minimum_required(&self) -> u64 {
        let listen_sockets = u64::try_from(self.listen_address_count.max(1)).unwrap_or(u64::MAX);
        let (rpc_listen_sockets, rpc_clients) = match self.rpc_server {
            RpcServer::Off => (0, 0),
            RpcServer::Serving => (DEFAULT_RPC_LISTEN_SOCKETS, self.rpc_client_count),
        };
        let private_links = u64::try_from(self.private_link_count).unwrap_or(u64::MAX);
        MIN_FILE_DESCRIPTORS
            .saturating_add(MAX_ADDNODE_CONNECTIONS)
            .saturating_add(private_links)
            .saturating_add(listen_sockets)
            .saturating_add(rpc_listen_sockets)
            .saturating_add(rpc_clients)
    }

    /// The minimum with every connection.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.minimum_required()
            .saturating_add(u64::from(self.max_connections))
    }

    /// The same with the files of the coins.
    #[must_use]
    pub fn total_with_coin_files(&self) -> u64 {
        self.total().saturating_add(COIN_FILES)
    }

    /// What the node asks the system for while it serves the RPC: also the sockets of the clients that wait for a place, those of the strangers, who have as
    /// many places as the clients with a password, and the second handle of each one that has a place. A crowd of them then takes no file of the coins.
    #[must_use]
    pub fn total_with_an_rpc_crowd(&self) -> u64 {
        let crowd = match self.rpc_server {
            RpcServer::Off => 0,
            RpcServer::Serving => {
                let place_count = usize::try_from(self.rpc_client_count).unwrap_or(usize::MAX);
                let more_files = more_files_of_the_strangers(place_count);
                u64::try_from(MOST_CONNECTIONS_WITHOUT_A_PLACE.saturating_add(more_files))
                    .unwrap_or(u64::MAX)
                    .saturating_add(self.rpc_client_count)
            }
        };
        self.total_with_coin_files().saturating_add(crowd)
    }

    /// What `soft_limit` leaves beside the files of the coins (`None`: unlimited). Where it is small,
    /// a few connections stay all the same: a young chain has few files.
    #[must_use]
    pub fn left_beside_coin_files(&self, soft_limit: Option<u64>) -> Option<u64> {
        let limit = soft_limit?;
        let fewest = self.minimum_required().saturating_add(FEWEST_CONNECTIONS);
        Some(limit.saturating_sub(COIN_FILES).max(limit.min(fewest)))
    }
}

/// What the descriptors allow of `-maxconnections`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionsAllowed {
    /// Every connection asked.
    AsAsked {
        /// `-maxconnections`.
        max_connections: u32,
    },
    /// Fewer than asked: the warning.
    Reduced {
        /// `-maxconnections` asked.
        asked: u32,
        /// What is left once the minimum is held.
        kept: u32,
    },
}

impl ConnectionsAllowed {
    /// The connections kept.
    #[must_use]
    pub const fn max_connections(self) -> u32 {
        match self {
            ConnectionsAllowed::AsAsked { max_connections } => max_connections,
            ConnectionsAllowed::Reduced { kept, .. } => kept,
        }
    }
}

/// The node refuses to start: the descriptors do not cover the minimum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotEnoughDescriptors {
    /// Descriptors available.
    pub available: u64,
    /// Descriptors required.
    pub required: u64,
}

impl fmt::Display for NotEnoughDescriptors {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Not enough file descriptors available. {} available, {} required.",
            self.available, self.required
        )
    }
}

impl std::error::Error for NotEnoughDescriptors {}

/// The RPC clients that the operator asked for do not go with the open files there are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TooManyRpcClients {
    /// With everything else, more than can be counted.
    PastCounting,
    /// The other nodes would have to give way to them.
    PastTheOpenFiles,
}

impl fmt::Display for TooManyRpcClients {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            TooManyRpcClients::PastCounting => {
                "Too many connections for this machine. Lower -rpcmaxconnections or -maxconnections, or give fewer of -rpcbind, -bind and -whitebind"
            }
            TooManyRpcClients::PastTheOpenFiles => {
                "Not enough file descriptors available. Try reducing -rpcmaxconnections, or leave it out"
            }
        })
    }
}

impl std::error::Error for TooManyRpcClients {}

/// Whether `available` descriptors are enough for the RPC clients that `needs` counts, when they are more than usual.
///
/// # Errors
///
/// [`TooManyRpcClients`].
pub fn check_rpc_clients(available: u64, needs: &DescriptorNeeds) -> Result<(), TooManyRpcClients> {
    let total = needs.total();
    if total > MAX_COUNTED_DESCRIPTORS {
        return Err(TooManyRpcClients::PastCounting);
    }
    let are_more_than_usual = needs.rpc_server == RpcServer::Serving
        && needs.rpc_client_count > DEFAULT_MAX_HTTP_CONNECTIONS;
    if are_more_than_usual && available < total {
        return Err(TooManyRpcClients::PastTheOpenFiles);
    }
    Ok(())
}

/// The step 3 (module documentation): the connections `available` descriptors allow for `needs`.
///
/// # Errors
///
/// [`NotEnoughDescriptors`] below the minimum.
pub fn connections_within(
    available: u64,
    needs: DescriptorNeeds,
) -> Result<ConnectionsAllowed, NotEnoughDescriptors> {
    let required = needs.minimum_required();
    let Some(left_for_connections) = available.checked_sub(required) else {
        return Err(NotEnoughDescriptors {
            available,
            required,
        });
    };
    let asked = needs.max_connections;
    if left_for_connections >= u64::from(asked) {
        return Ok(ConnectionsAllowed::AsAsked {
            max_connections: asked,
        });
    }
    let kept = u32::try_from(left_for_connections).unwrap_or(asked);
    Ok(ConnectionsAllowed::Reduced { asked, kept })
}

/// The descriptors a limit of `soft_limit` gives: unlimited or past an `int` counts as
/// [`MAX_COUNTED_DESCRIPTORS`]; where the node waits with `select`, capped at
/// [`SELECT_FD_SETSIZE`].
#[must_use]
pub fn counted_descriptors(soft_limit: Option<u64>, waiting: SocketWaiting) -> u64 {
    let counted = soft_limit.map_or(MAX_COUNTED_DESCRIPTORS, |limit| {
        limit.min(MAX_COUNTED_DESCRIPTORS)
    });
    match waiting {
        SocketWaiting::Poll => counted,
        SocketWaiting::Select => counted.min(SELECT_FD_SETSIZE),
    }
}

/// How the node waits on its sockets on a system, which caps its descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketWaiting {
    /// `poll`, on Linux: no cap.
    Poll,
    /// `select` elsewhere: capped at `FD_SETSIZE`.
    Select,
}

impl SocketWaiting {
    /// The choice for the system the node runs on.
    #[must_use]
    pub const fn of_this_system() -> SocketWaiting {
        if cfg!(target_os = "linux") {
            return SocketWaiting::Poll;
        }
        SocketWaiting::Select
    }
}

/// The open files Windows gives the node: it has no limit to read nor to raise, and the C library a program
/// is built with counts to 2,048.
#[cfg(windows)]
const OPEN_FILES_ON_WINDOWS: u64 = 2_048;

/// The limit of open files now in force; `None`: unlimited.
#[cfg(unix)]
#[must_use]
pub fn current_file_descriptor_limit() -> Option<u64> {
    rustix::process::getrlimit(rustix::process::Resource::Nofile).current
}

/// The limit of open files now in force; `None`: unlimited.
#[cfg(windows)]
#[must_use]
pub fn current_file_descriptor_limit() -> Option<u64> {
    Some(OPEN_FILES_ON_WINDOWS)
}

/// The limit now in force: Windows has none to raise.
#[cfg(windows)]
#[must_use]
pub fn raise_file_descriptor_limit(_wanted: u64) -> Option<u64> {
    current_file_descriptor_limit()
}

/// The soft limit raised toward `wanted`, never past the hard limit nor lowered; the soft limit
/// then in force (`None`: unlimited).
#[cfg(unix)]
#[must_use]
pub fn raise_file_descriptor_limit(wanted: u64) -> Option<u64> {
    let resource = rustix::process::Resource::Nofile;
    let current = rustix::process::getrlimit(resource);
    let soft_limit = current.current?;
    if soft_limit >= wanted {
        return Some(soft_limit);
    }
    let raised = current
        .maximum
        .map_or(wanted, |hard_limit| wanted.min(hard_limit));
    let asked = rustix::process::Rlimit {
        current: Some(raised),
        maximum: current.maximum,
    };
    // A refusal is no failure: the limit is read again.
    rustix::process::setrlimit(resource, asked).ok();
    current_file_descriptor_limit()
}

/// What the operator can do about `failure`, which ended the node, when it is that no open file was left; `None` for any other.
#[cfg(unix)]
#[must_use]
pub fn advice_on(failure: &str) -> Option<String> {
    let no_file_left = rustix::io::Errno::MFILE.raw_os_error();
    let no_file_left = std::io::Error::from_raw_os_error(no_file_left).to_string();
    if !failure.contains(&no_file_left) {
        return None;
    }
    let limit =
        current_file_descriptor_limit().map_or_else(String::new, |limit| format!(" {limit}"));
    Some(format!(
        "The system allows this node{limit} open files, and it needs more of them as its coins grow. Raise that limit (`ulimit -n`, or LimitNOFILE in a systemd service), then start the node again"
    ))
}

/// Windows has no such limit to raise.
#[cfg(windows)]
#[must_use]
pub fn advice_on(_failure: &str) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::MOST_CONNECTIONS_WITHOUT_A_PLACE;
    use super::{
        ConnectionsAllowed, DEFAULT_MAX_HTTP_CONNECTIONS, DescriptorNeeds, MAX_COUNTED_DESCRIPTORS,
        NotEnoughDescriptors, RpcServer, SELECT_FD_SETSIZE, SocketWaiting, TooManyRpcClients,
        advice_on, check_rpc_clients, connections_within, counted_descriptors,
        current_file_descriptor_limit, raise_file_descriptor_limit,
    };

    fn needs(max_connections: u32, rpc_server: RpcServer) -> DescriptorNeeds {
        DescriptorNeeds {
            listen_address_count: 0,
            rpc_server,
            rpc_client_count: DEFAULT_MAX_HTTP_CONNECTIONS,
            max_connections,
            private_link_count: 0,
        }
    }

    /// The other nodes give way to the usual clients, never to more of them.
    #[test]
    fn breaking_more_rpc_clients_than_the_open_files_allow_are_refused() {
        let with_clients = |rpc_client_count: u64, rpc_server: RpcServer| DescriptorNeeds {
            rpc_client_count,
            ..needs(200, rpc_server)
        };
        let usual = with_clients(DEFAULT_MAX_HTTP_CONNECTIONS, RpcServer::Serving);
        let one_more = with_clients(DEFAULT_MAX_HTTP_CONNECTIONS + 1, RpcServer::Serving);
        let countless = with_clients(MAX_COUNTED_DESCRIPTORS, RpcServer::Serving);
        let countless_without_server = with_clients(MAX_COUNTED_DESCRIPTORS, RpcServer::Off);

        assert_eq!(check_rpc_clients(one_more.total(), &one_more), Ok(()));
        assert_eq!(
            check_rpc_clients(one_more.total() - 1, &one_more),
            Err(TooManyRpcClients::PastTheOpenFiles)
        );
        assert_eq!(check_rpc_clients(256, &usual), Ok(()));
        assert_eq!(
            check_rpc_clients(MAX_COUNTED_DESCRIPTORS, &countless),
            Err(TooManyRpcClients::PastCounting)
        );
        assert_eq!(check_rpc_clients(256, &countless_without_server), Ok(()));
    }

    #[test]
    fn passing_enough_descriptors_keep_every_connection_asked() {
        // 151 + 8 + 1 + 200 = 360, the total for its defaults without `-server`.
        assert_eq!(needs(200, RpcServer::Off).total(), 360);

        assert_eq!(
            connections_within(360, needs(200, RpcServer::Off)),
            Ok(ConnectionsAllowed::AsAsked {
                max_connections: 200
            })
        );
    }

    #[test]
    fn breaking_fewer_descriptors_than_the_minimum_refuse_to_start_with_the_message() {
        let refusal = connections_within(170, needs(200, RpcServer::Serving)).unwrap_err();

        assert_eq!(
            refusal,
            NotEnoughDescriptors {
                available: 170,
                required: 178
            }
        );
        assert_eq!(
            refusal.to_string(),
            "Not enough file descriptors available. 170 available, 178 required."
        );
    }

    /// macOS's usual soft limit of 256
    #[test]
    fn neutral_a_256_descriptor_limit_reduces_the_connections() {
        assert_eq!(
            connections_within(256, needs(200, RpcServer::Off)),
            Ok(ConnectionsAllowed::Reduced {
                asked: 200,
                kept: 96
            })
        );
        assert_eq!(
            connections_within(256, needs(200, RpcServer::Serving))
                .unwrap()
                .max_connections(),
            78
        );
    }

    /// The files of the coins are opened later, and must have their place: a node with 35 peers holds
    /// more than 500 files.
    #[test]
    fn passing_the_files_of_the_coins_are_asked_for_and_kept_apart() {
        let needs = needs(125, RpcServer::Serving);
        assert_eq!(needs.total(), 303);
        assert_eq!(needs.total_with_coin_files(), 903);

        for (soft_limit, left) in [
            (None, None),
            (Some(16_384), Some(15_784)),
            (Some(903), Some(303)),
            (Some(800), Some(200)),
            (Some(256), Some(189)),
            (Some(170), Some(170)),
        ] {
            assert_eq!(needs.left_beside_coin_files(soft_limit), left);
        }
    }

    /// A crowd of RPC clients is asked for on top of everything else, and only while the RPC is served; what is left for the other nodes does not change.
    #[test]
    fn derived_the_rpc_crowd_is_asked_for_beside_the_files_of_the_coins() {
        let served = needs(125, RpcServer::Serving);
        let crowd = u64::try_from(MOST_CONNECTIONS_WITHOUT_A_PLACE).unwrap();
        let off = needs(125, RpcServer::Off);

        assert_eq!(
            served.total_with_an_rpc_crowd(),
            903 + crowd + DEFAULT_MAX_HTTP_CONNECTIONS
        );
        assert_eq!(off.total_with_an_rpc_crowd(), off.total_with_coin_files());
    }

    /// The strangers have as many places as the operator gives to those who have a password. Each takes two files, as theirs do beside the one that is
    /// counted with the connections.
    #[test]
    fn derived_the_places_of_the_strangers_are_asked_for_too() {
        // 128 newcomers, 64 who wait for a place, 32 who leave, 32 back from the waiting room, the 256 of that room and as many on their way in.
        const WITHOUT_ANY_PLACE: u64 = 768;
        const FILES_OF_A_PLACE: u64 = 3;
        for rpc_client_count in [DEFAULT_MAX_HTTP_CONNECTIONS, 64, 1_000] {
            let needs = DescriptorNeeds {
                rpc_client_count,
                ..needs(125, RpcServer::Serving)
            };

            let asked_for_the_crowd =
                needs.total_with_an_rpc_crowd() - needs.total_with_coin_files();

            let expected = WITHOUT_ANY_PLACE + FILES_OF_A_PLACE * rpc_client_count;
            assert_eq!(asked_for_the_crowd, expected);
        }
    }

    /// Raising toward what is already allowed changes nothing, and a raised limit is never below
    /// the one before: the call only ever raises.
    #[test]
    fn inverse_raising_never_lowers_the_limit() {
        // Raised already, it is not by another test meanwhile.
        crate::test_open_files::make_room_for_many_files();
        let before = current_file_descriptor_limit();

        let after_small = raise_file_descriptor_limit(1);

        assert_eq!(after_small, before);
        let after_large = raise_file_descriptor_limit(before.unwrap_or(0).saturating_add(1));
        assert!(after_large.unwrap_or(u64::MAX) >= before.unwrap_or(u64::MAX));
    }

    #[test]
    fn derived_counting_follows_the_caps() {
        assert_eq!(
            counted_descriptors(None, SocketWaiting::Poll),
            MAX_COUNTED_DESCRIPTORS
        );
        assert_eq!(
            counted_descriptors(Some(10_000), SocketWaiting::Select),
            SELECT_FD_SETSIZE
        );
        assert_eq!(counted_descriptors(Some(300), SocketWaiting::Select), 300);
        assert_eq!(
            SocketWaiting::of_this_system() == SocketWaiting::Poll,
            cfg!(target_os = "linux")
        );
    }

    #[cfg(unix)]
    #[test]
    fn breaking_a_node_that_ends_for_want_of_a_file_says_what_to_raise() {
        // As Linux, macOS and the BSDs number it.
        const TOO_MANY_OPEN_FILES: i32 = 24;
        let no_file_left = std::io::Error::from_raw_os_error(TOO_MANY_OPEN_FILES);
        let failure = format!("state on disk: opening run segment 50.segment: {no_file_left}");

        let advice = advice_on(&failure).unwrap();

        assert!(advice.contains("`ulimit -n`"), "{advice}");
        assert!(advice.contains("LimitNOFILE"), "{advice}");
    }

    #[test]
    fn neutral_another_failure_has_no_such_advice() {
        let no_such_file = std::io::Error::from(std::io::ErrorKind::NotFound);

        assert_eq!(advice_on(&format!("50.segment: {no_such_file}")), None);
        assert_eq!(advice_on(""), None);
    }
}
