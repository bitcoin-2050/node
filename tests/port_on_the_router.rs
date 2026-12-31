//! A whole node behind a router: the port it listens on is asked of the router from its start, and the address outside is one of its own.
mod support;

use std::net::SocketAddr;
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050::archive::served_history::ServedHistory;
use bitcoin2050::chain::ChainName;
use bitcoin2050::follow::{
    FollowOptions, FollowSetup, FollowUntil, Following, NodeInterfaces, StopRequest,
    sync_and_follow_with_local_addresses,
};
use bitcoin2050::local_address::{LocalAddressPolicy, LocalDiscovery, PortMapping};
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::port_mapping::{Routers, Surroundings};
use bitcoin2050::services::chain_view::PublishedChain;
use bitcoin2050::services::requests::{LocalAddressInfo, LocalRequest, LocalRequests};
use bitcoin2050::sync::{PeerSource, Persistence, SyncRequest, SyncTarget};
use bitcoin2050_validation::ScriptVerifier;
use support::scripted_router::{ScriptedRouter, opened_by_pcp};
use support::{TestDirectory, test_options};

/// Generous on purpose: a loaded machine is slow, and no assertion depends on it.
const PATIENCE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(5);
const EXTERNAL: &str = "203.0.114.7:9000";
const PORT: u16 = 18_444;
/// The score of an address that a router opened, `getnetworkinfo`'s.
const SCORE_OF_AN_OPENED_ADDRESS: u32 = 3;

/// A node without peers, which runs until `requests` asks it to stop.
fn run_node(directory: &TestDirectory, policy: LocalAddressPolicy, requests: LocalRequests) {
    let request = SyncRequest {
        chain: ChainName::Regtest,
        peers: PeerSource::Operator(Vec::new()),
        target: SyncTarget::BestChain,
    };
    let persistence = Persistence {
        blocks_root: None,
        state_file: directory.path.join("utxo-set.bin"),
        checkpoint_interval_blocks: std::num::NonZeroUsize::new(1_000).unwrap(),
        checkpoint_heavy_bytes: 0,
    };
    let interfaces = NodeInterfaces {
        chain: PublishedChain::new(ChainName::Regtest, None),
        requests,
        mining: None,
        notifications: Vec::new(),
    };
    let setup = FollowSetup {
        following: Following {
            follow: FollowOptions {
                until: FollowUntil::StopRequested {
                    stop: StopRequest::new(),
                    within: PATIENCE,
                },
                state_write_interval: PATIENCE,
            },
            mempool: None,
            binds: Vec::new(),
            interfaces: Some(interfaces),
        },
        local_addresses: policy,
        chainstate_share: None,
        served_history: ServedHistory::default(),
        pending_state: None,
    };
    let verifier = ScriptVerifier::new();
    // Stopped before it is synced: it says so, and that is no failure here.
    let _stopped = sync_and_follow_with_local_addresses::<PagedUtxoState>(
        &request,
        &persistence,
        &verifier,
        test_options(1),
        setup,
    );
}

/// The node's own addresses, as soon as it has one.
fn own_addresses_of_a_node(policy: LocalAddressPolicy) -> Vec<LocalAddressInfo> {
    let directory = TestDirectory::new("port-on-the-router");
    let requests = LocalRequests::new();
    let asked = requests.clone();
    thread::scope(|scope| {
        scope.spawn(|| run_node(&directory, policy, requests));
        let started = Instant::now();
        let mut addresses = Vec::new();
        while started.elapsed() < PATIENCE && addresses.is_empty() {
            thread::sleep(POLL);
            let reach = asked.ask(|reply| LocalRequest::NetworkReach { reply });
            addresses = reach.map_or(addresses, |reach| reach.local_addresses);
        }
        asked.send(LocalRequest::Stop).unwrap();
        addresses
    })
}

fn router() -> ScriptedRouter {
    let external: SocketAddr = EXTERNAL.parse().unwrap();
    ScriptedRouter::start(move |question| vec![opened_by_pcp(question, external, 3_600)])
}

fn routers_of(router: &ScriptedRouter) -> Routers {
    let SocketAddr::V4(address) = router.address else {
        panic!("{}", router.address);
    };
    Routers::Named(Surroundings {
        router_v4: Some(address),
        ..Surroundings::default()
    })
}

#[test]
fn passing_a_node_that_starts_has_its_port_opened_by_the_router() {
    let router = router();
    let policy = LocalAddressPolicy {
        listen_port: PORT,
        discovery: LocalDiscovery::Enabled,
        port_mapping: PortMapping::AskedOf(routers_of(&router)),
        ..LocalAddressPolicy::default()
    };

    let addresses = own_addresses_of_a_node(policy);

    assert_eq!(addresses.len(), 1);
    let expected: SocketAddr = EXTERNAL.parse().unwrap();
    assert_eq!(addresses[0].endpoint, expected);
    assert_eq!(addresses[0].score, SCORE_OF_AN_OPENED_ADDRESS);
    assert_eq!(router.questions()[0][40..42], PORT.to_be_bytes());
}
