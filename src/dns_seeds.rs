//! The DNS seeds of each chain, and how the node asks them for peers.

use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use crate::chain::ChainName;
use crate::clock::Instant;
use crate::handshake::REQUIRED_PEER_SERVICES;
use crate::peer_directions::{NodeHost, NodeToDial};

/// The most addresses kept from one seed.
pub const MAX_ADDRESSES_PER_SEED: usize = 32;
/// How long all the seeds have to answer. A seed whose server is down holds the resolver for five seconds and more.
const WAIT_FOR_ALL_SEEDS: Duration = Duration::from_secs(1);
/// Past that time, the node starts with the addresses of this many seeds: no single one chooses its peers.
const FEWEST_SEEDS: usize = 3;

/// The seed of regtest, whose nodes are all of one operator: a name that leads nowhere, by which its operator sees when the seeds are asked. Other nodes
/// have the same.
const SEEDS_OF_REGTEST: [&str; 1] = ["dummySeed.invalid."];
/// What a name that nobody can own ends with (RFC 6761, section 6.4).
const RESERVED_ENDING: &str = ".invalid";

impl ChainName {
    /// The chain's DNS seeds.
    #[must_use]
    pub const fn dns_seeds(self) -> &'static [&'static str] {
        match self {
            ChainName::Regtest | ChainName::TunedRegtest(_) => &SEEDS_OF_REGTEST,
            ChainName::Mainnet
            | ChainName::Testnet3
            | ChainName::Testnet4
            | ChainName::Signet
            | ChainName::OwnSignet(_)
            | ChainName::Own(_) => self.parameters().dns_seeds(),
        }
    }

    /// The port the chain's nodes listen on by default.
    #[must_use]
    pub const fn default_port(self) -> u16 {
        self.parameters().default_port()
    }
}

/// The name a seed is asked under for nodes of the services the node needs: `x9.<seed>`.
#[must_use]
pub fn service_filtered_name(seed: &str) -> String {
    format!("x{:x}.{seed}", REQUIRED_PEER_SERVICES.bits())
}

/// Resolves a host name to addresses: the system's resolver, or a fixed answer in tests.
pub trait HostResolver {
    /// The addresses of `host`, each with `port`.
    ///
    /// # Errors
    ///
    /// The kind of the resolver's failure.
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, io::ErrorKind>;
}

/// The operating system's resolver (`getaddrinfo`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl HostResolver for SystemResolver {
    /// A name that nobody can own is asked of nobody: it is not to leave this computer.
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, io::ErrorKind> {
        if host.trim_end_matches('.').ends_with(RESERVED_ENDING) {
            return Err(io::ErrorKind::NotFound);
        }
        let addresses = (host, port)
            .to_socket_addrs()
            .map_err(|resolve_error| resolve_error.kind())?;
        Ok(addresses.collect())
    }
}

/// What one seed answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedAnswer {
    pub seed: &'static str,
    /// The addresses kept, at most [`MAX_ADDRESSES_PER_SEED`].
    pub addresses: Vec<SocketAddr>,
    /// The resolver's failure for the filtered name, then the seed's own name, if both failed.
    pub failure: Option<io::ErrorKind>,
}

/// Asks each seed of `chain` for nodes: the filtered name first, the seed's own name when the first
/// gives nothing.
#[must_use]
pub fn query_dns_seeds(chain: ChainName, resolver: &dyn HostResolver) -> Vec<SeedAnswer> {
    query_these_seeds(chain.dns_seeds(), chain.default_port(), resolver)
}

/// The same with `seeds` alone, whose nodes listen on `port`.
#[must_use]
pub fn query_these_seeds(
    seeds: &[&'static str],
    port: u16,
    resolver: &dyn HostResolver,
) -> Vec<SeedAnswer> {
    let mut answers = Vec::with_capacity(seeds.len());
    for seed in seeds {
        answers.push(query_one_seed(seed, port, resolver));
    }
    answers
}

/// [`query_dns_seeds`] with every seed asked at the same time, without those that are late: the node starts as soon as all
/// answered, or after a second once three gave addresses.
#[must_use]
pub fn query_dns_seeds_together(
    chain: ChainName,
    resolver: &Arc<dyn HostResolver + Send + Sync>,
) -> Vec<SeedAnswer> {
    let port = chain.default_port();
    let started_at = Instant::now();
    let (sender, received) = mpsc::channel();
    let mut answers = Vec::new();
    for seed in chain.dns_seeds() {
        let (own_resolver, own_sender) = (Arc::clone(resolver), sender.clone());
        let ask = move || {
            let answer = query_one_seed(seed, port, own_resolver.as_ref());
            // Nobody listens any more to a seed that is late.
            own_sender.send(answer).ok();
        };
        let is_started = thread::Builder::new()
            .name(String::from("dns-seed"))
            .spawn(ask)
            .is_ok();
        if !is_started {
            answers.push(query_one_seed(seed, port, resolver.as_ref()));
        }
    }
    // Every sender left is a thread's: the channel ends with the last answer.
    drop(sender);
    loop {
        let gave_addresses = |answer: &&SeedAnswer| !answer.addresses.is_empty();
        let has_enough = answers.iter().filter(gave_addresses).count() >= FEWEST_SEEDS;
        let time_left = WAIT_FOR_ALL_SEEDS.saturating_sub(started_at.elapsed());
        let next = if has_enough {
            received.recv_timeout(time_left).ok()
        } else {
            received.recv().ok()
        };
        let Some(answer) = next else {
            return answers;
        };
        answers.push(answer);
    }
}

fn query_one_seed(seed: &'static str, port: u16, resolver: &dyn HostResolver) -> SeedAnswer {
    crate::log_info!("Loading addresses from DNS seed {seed}");
    match addresses_of_seed(seed, port, resolver) {
        Ok(mut addresses) => {
            addresses.truncate(MAX_ADDRESSES_PER_SEED);
            SeedAnswer {
                seed,
                addresses,
                failure: None,
            }
        }
        Err(kind) => SeedAnswer {
            seed,
            addresses: Vec::new(),
            failure: Some(kind),
        },
    }
}

/// The addresses `seed` leads to. That of a signet of one's own may be a node, by its address, and may
/// name its port: `sig.example:1234`.
fn addresses_of_seed(
    seed: &str,
    default_port: u16,
    resolver: &dyn HostResolver,
) -> Result<Vec<SocketAddr>, io::ErrorKind> {
    let Some(seed_node) = NodeToDial::parse(seed, default_port) else {
        return Err(io::ErrorKind::InvalidInput);
    };
    let port = seed_node.port;
    let name = match seed_node.host {
        NodeHost::Name(name) => name,
        NodeHost::Endpoint(endpoint) => {
            let address = endpoint
                .socket_address()
                .ok_or(io::ErrorKind::Unsupported)?;
            return Ok(vec![address]);
        }
    };
    match resolver.resolve(&service_filtered_name(&name), port) {
        Ok(addresses) if !addresses.is_empty() => Ok(addresses),
        Ok(_) | Err(_) => resolver.resolve(&name, port),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::io;
    use std::net::SocketAddr;

    use std::sync::Arc;
    use std::time::Duration;

    use super::{
        FEWEST_SEEDS, HostResolver, MAX_ADDRESSES_PER_SEED, SeedAnswer, SystemResolver,
        WAIT_FOR_ALL_SEEDS, query_dns_seeds, query_dns_seeds_together, service_filtered_name,
    };
    use crate::chain::ChainName;
    use crate::clock::Instant;
    use crate::signet_options::SignetOptions;

    /// A resolver answering from a table, recording each name asked.
    struct TableResolver {
        answers: HashMap<String, Vec<SocketAddr>>,
        asked: RefCell<Vec<String>>,
    }

    impl TableResolver {
        fn new(answers: &[(&str, Vec<SocketAddr>)]) -> TableResolver {
            let mut table = HashMap::new();
            for (host, addresses) in answers {
                table.insert((*host).to_owned(), addresses.clone());
            }
            TableResolver {
                answers: table,
                asked: RefCell::new(Vec::new()),
            }
        }
    }

    impl HostResolver for TableResolver {
        fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, io::ErrorKind> {
            self.asked.borrow_mut().push(host.to_owned());
            let Some(addresses) = self.answers.get(host) else {
                return Err(io::ErrorKind::NotFound);
            };
            let mut with_port = Vec::new();
            for address in addresses {
                with_port.push(SocketAddr::new(address.ip(), port));
            }
            Ok(with_port)
        }
    }

    fn public_node(last_octet: u8) -> SocketAddr {
        SocketAddr::from(([203, 0, 114, last_octet], 0))
    }

    #[test]
    fn passing_each_testnet4_seed_is_asked_for_full_nodes_on_the_default_port() {
        let resolver = TableResolver::new(&[
            (
                "x9.seed.testnet4.bitcoin.sprovoost.nl.",
                vec![public_node(1)],
            ),
            ("x9.seed.testnet4.wiz.biz.", vec![public_node(2)]),
        ]);

        let answers = query_dns_seeds(ChainName::Testnet4, &resolver);

        assert_eq!(answers.len(), 2);
        assert_eq!(
            answers[0].addresses,
            vec![SocketAddr::from(([203, 0, 114, 1], 48_333))]
        );
        assert_eq!(
            answers[1].addresses,
            vec![SocketAddr::from(([203, 0, 114, 2], 48_333))]
        );
    }

    #[test]
    fn breaking_a_seed_that_does_not_resolve_is_reported_with_its_failure() {
        let resolver = TableResolver::new(&[]);

        let answers = query_dns_seeds(ChainName::Testnet4, &resolver);

        assert_eq!(
            answers[0],
            SeedAnswer {
                seed: "seed.testnet4.bitcoin.sprovoost.nl.",
                addresses: Vec::new(),
                failure: Some(io::ErrorKind::NotFound),
            }
        );
    }

    /// The seed of regtest leads nowhere, and its name is asked of nobody.
    #[test]
    fn neutral_the_seed_of_regtest_leads_nowhere() {
        let answers = query_dns_seeds(ChainName::Regtest, &SystemResolver);

        let nowhere = SeedAnswer {
            seed: "dummySeed.invalid.",
            addresses: Vec::new(),
            failure: Some(io::ErrorKind::NotFound),
        };
        assert_eq!(answers, [nowhere]);
    }

    #[test]
    fn inverse_a_seed_without_the_filtered_name_is_asked_under_its_own_name() {
        let resolver = TableResolver::new(&[("seed.testnet4.wiz.biz.", vec![public_node(3)])]);

        let answers = query_dns_seeds(ChainName::Testnet4, &resolver);

        assert_eq!(answers[1].addresses.len(), 1);
        let asked = resolver.asked.borrow();
        assert!(asked.contains(&"x9.seed.testnet4.wiz.biz.".to_owned()));
        assert!(asked.contains(&"seed.testnet4.wiz.biz.".to_owned()));
    }

    #[test]
    fn derived_one_seed_gives_at_most_the_count_of_addresses() {
        let many: Vec<SocketAddr> = (0..=u8::MAX).map(public_node).collect();
        let resolver = TableResolver::new(&[("x9.seed.testnet4.wiz.biz.", many)]);

        let answers = query_dns_seeds(ChainName::Testnet4, &resolver);

        assert_eq!(answers[1].addresses.len(), MAX_ADDRESSES_PER_SEED);
        assert_eq!(
            service_filtered_name("seed.testnet4.wiz.biz."),
            "x9.seed.testnet4.wiz.biz."
        );
        assert_eq!(ChainName::Testnet4.default_port(), 48_333);
    }

    /// The seeds of a signet of one's own: a name with its port, a node by its address, and a text that is
    /// neither.
    #[test]
    fn passing_a_seed_may_name_its_port_or_be_a_node() {
        let seeds = ["seed.example.org:1234", "203.0.114.9:5678", "no host"];
        let options = SignetOptions::read(&["51"], &seeds).unwrap();
        let resolver = TableResolver::new(&[("x9.seed.example.org", vec![public_node(4)])]);

        let answers = query_dns_seeds(options.chain(), &resolver);

        assert_eq!(
            answers[0].addresses,
            [SocketAddr::from(([203, 0, 114, 4], 1_234))]
        );
        assert_eq!(
            answers[1].addresses,
            [SocketAddr::from(([203, 0, 114, 9], 5_678))]
        );
        assert_eq!(answers[2].failure, Some(io::ErrorKind::InvalidInput));
        assert_eq!(*resolver.asked.borrow(), ["x9.seed.example.org"]);
    }

    /// Seeds that all answer an address of their own, at once but for those named, which take `delay`.
    struct UnevenResolver {
        late: &'static [&'static str],
        delay: Duration,
    }

    impl HostResolver for UnevenResolver {
        fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, io::ErrorKind> {
            let seeds = ChainName::Mainnet.dns_seeds();
            let is_of = |seed: &&&str| host.ends_with(**seed);
            let position = seeds.iter().position(|seed| is_of(&seed)).unwrap();
            if self.late.contains(&seeds[position]) {
                std::thread::sleep(self.delay);
            }
            let last_byte = u8::try_from(position).unwrap();
            Ok(vec![SocketAddr::from(([203, 0, 113, last_byte], port))])
        }
    }

    fn ask_uneven_seeds(late: &'static [&'static str], delay: Duration) -> (usize, Duration) {
        let resolver: Arc<dyn HostResolver + Send + Sync> =
            Arc::new(UnevenResolver { late, delay });
        let started_at = Instant::now();
        let answers = query_dns_seeds_together(ChainName::Mainnet, &resolver);
        (answers.len(), started_at.elapsed())
    }

    /// Seeds that take a third of a second each: asked together, all of them have answered before one after the other two would.
    #[test]
    fn passing_the_seeds_are_asked_at_the_same_time() {
        let every_seed = ChainName::Mainnet.dns_seeds();
        let (answer_count, elapsed) = ask_uneven_seeds(every_seed, Duration::from_millis(300));

        assert_eq!(answer_count, every_seed.len());
        assert!(elapsed < WAIT_FOR_ALL_SEEDS, "{elapsed:?}");
    }

    /// A seed that is down holds nobody: the node starts a second later, with all the others.
    #[test]
    fn breaking_a_seed_that_is_down_costs_a_second_at_most() {
        let every_seed = ChainName::Mainnet.dns_seeds();
        let delay = Duration::from_secs(5);

        let (answer_count, elapsed) = ask_uneven_seeds(&every_seed[..1], delay);

        assert_eq!(answer_count, every_seed.len() - 1);
        assert!(
            elapsed >= WAIT_FOR_ALL_SEEDS && elapsed < delay,
            "{elapsed:?}"
        );
    }

    /// With two seeds alone in time, the others are awaited: two do not choose the peers of the node.
    #[test]
    fn derived_the_node_never_starts_with_two_seeds_when_others_would_answer() {
        let every_seed = ChainName::Mainnet.dns_seeds();
        let delay = Duration::from_millis(1_300);

        let (answer_count, elapsed) = ask_uneven_seeds(&every_seed[2..], delay);

        assert!(answer_count >= FEWEST_SEEDS, "{answer_count} answers");
        assert!(elapsed >= delay, "{elapsed:?}");
    }
}
