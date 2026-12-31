//! What an option asks of the others: those that nobody gave take the value it needs.

use std::collections::BTreeMap;

use super::loose_values::is_on;

/// What `-blocksonly=1` asks for: a node that takes no payment of its peers needs little room for them, and sends none unless
/// its operator does.
const ASKED_BY_BLOCKS_ONLY: [(&str, &str); 3] = [
    ("whitelistrelay", "0"),
    // The least that a mempool may be, in megabytes.
    ("maxmempool", "5"),
    ("walletbroadcast", "0"),
];
/// What a node that nobody calls has no use for.
const ASKED_WITHOUT_LISTENING: [(&str, &str); 3] = [
    ("discover", "0"),
    ("listenonion", "0"),
    ("i2pacceptincoming", "0"),
];
/// The networks whose nodes the DNS seeds name.
const NETWORKS_OF_THE_SEEDS: [&str; 2] = ["ipv4", "ipv6"];

/// The options given, by name.
type Given = BTreeMap<&'static str, Vec<String>>;

/// Gives `merged` the options that those in it ask for and that nobody gave; what the log says of each. The first that asks for an option decides: the
/// order is that of other nodes.
pub(super) fn complete(merged: &mut Given) -> Vec<String> {
    let mut settling = Settling {
        given: merged,
        lines: Vec::new(),
    };
    settling.follow_the_addresses_to_listen_at();
    settling.follow_the_peers_to_call();
    settling.follow_the_proxy();
    settling.follow_what_the_peers_may_do();
    settling.lines
}

struct Settling<'options> {
    given: &'options mut Given,
    lines: Vec<String>,
}

impl Settling<'_> {
    /// Gives the option `name` its `value` because of what `cause` says, unless it was given.
    fn settle(&mut self, cause: &str, name: &'static str, value: &str) {
        if self.given.contains_key(name) {
            return;
        }
        self.given.insert(name, vec![value.to_owned()]);
        self.lines.push(format!(
            "parameter interaction: {cause} -> setting -{name}={value}"
        ));
    }

    fn settle_all(&mut self, cause: &str, asked: &[(&'static str, &str)]) {
        for (name, value) in asked {
            self.settle(cause, name, value);
        }
    }

    /// The value of an option that has a single one.
    fn value(&self, name: &str) -> Option<&str> {
        self.given.get(name)?.first().map(String::as_str)
    }

    fn is_on(&self, name: &str) -> bool {
        self.value(name).is_some_and(is_on)
    }

    fn follow_the_addresses_to_listen_at(&mut self) {
        for (name, cause) in [("bind", "-bind set"), ("whitebind", "-whitebind set")] {
            let has_an_address = self.given.get(name).is_some_and(|texts| !texts.is_empty());
            if has_an_address {
                self.settle(cause, "listen", "1");
            }
        }
    }

    /// A node that calls the peers it is given, or none, has no use for the seeds, and is not there for others.
    fn follow_the_peers_to_call(&mut self) {
        let has_no_connection = self
            .value("maxconnections")
            .and_then(|count| count.parse::<i64>().ok())
            .is_some_and(|count| count <= 0);
        if self.given.contains_key("connect") || has_no_connection {
            let cause = "-connect or -maxconnections=0 set";
            self.settle_all(cause, &[("dnsseed", "0"), ("listen", "0")]);
        }
    }

    /// A proxy hides where the node is: it does not tell it itself.
    fn follow_the_proxy(&mut self) {
        let proxy = self.given.get("proxy").and_then(|texts| texts.last());
        if proxy.is_some_and(|text| !text.is_empty() && text != "0") {
            self.settle_all("-proxy set", &[("listen", "0"), ("discover", "0")]);
        }
        let is_listening = !self.given.contains_key("listen") || self.is_on("listen");
        if !is_listening {
            self.settle_all("-listen=0", &ASKED_WITHOUT_LISTENING);
        }
        if self
            .given
            .get("externalip")
            .is_some_and(|texts| !texts.is_empty())
        {
            self.settle("-externalip set", "discover", "0");
        }
    }

    fn follow_what_the_peers_may_do(&mut self) {
        if self.is_on("blocksonly") {
            self.settle_all("-blocksonly=1", &ASKED_BY_BLOCKS_ONLY);
        }
        if self.is_on("whitelistforcerelay") {
            self.settle("-whitelistforcerelay=1", "whitelistrelay", "1");
        }
        let networks = self.given.get("onlynet");
        let leaves_the_seeds_out = networks.is_some_and(|networks| {
            let mut names = networks.iter().map(|name| name.to_ascii_lowercase());
            !networks.is_empty() && !names.any(|name| NETWORKS_OF_THE_SEEDS.contains(&&*name))
        });
        if leaves_the_seeds_out {
            self.settle("-onlynet excludes IPv4 and IPv6", "dnsseed", "0");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn given(options: &[(&'static str, &str)]) -> BTreeMap<&'static str, Vec<String>> {
        let values = options
            .iter()
            .map(|(name, value)| (*name, vec![(*value).to_owned()]));
        values.collect()
    }

    #[test]
    fn passing_a_node_for_blocks_alone_has_a_small_mempool_and_sends_nothing_by_itself() {
        let mut merged = given(&[("blocksonly", "1")]);
        let lines = complete(&mut merged);
        let expected = [
            ("blocksonly", "1"),
            ("whitelistrelay", "0"),
            ("maxmempool", "5"),
            ("walletbroadcast", "0"),
        ];
        assert_eq!(merged, given(&expected));
        assert_eq!(
            lines[1],
            "parameter interaction: -blocksonly=1 -> setting -maxmempool=5"
        );
        assert_eq!(lines.len(), 3);
    }

    /// What the operator says is never changed, and never told of.
    #[test]
    fn breaking_what_the_operator_gave_is_not_changed() {
        let options = [
            ("blocksonly", "1"),
            ("whitelistrelay", "1"),
            ("maxmempool", "300"),
            ("walletbroadcast", "1"),
        ];
        let mut merged = given(&options);
        assert_eq!(complete(&mut merged), Vec::<String>::new());
        assert_eq!(merged, given(&options));
    }

    /// Options with their values.
    type Options<'names> = &'names [(&'static str, &'static str)];

    /// Each cause alone, and the options that it settles.
    #[test]
    fn passing_what_is_asked_of_the_network_settles_the_rest() {
        let listening_off = [
            ("discover", "0"),
            ("listenonion", "0"),
            ("i2pacceptincoming", "0"),
        ];
        let cases: [(Options, Options); 8] = [
            (&[("bind", "127.0.0.1")], &[("listen", "1")]),
            (
                &[("connect", "203.0.113.7"), ("listen", "1")],
                &[("dnsseed", "0")],
            ),
            (&[("connect", "0"), ("listen", "1")], &[("dnsseed", "0")]),
            (
                &[("maxconnections", "0"), ("listen", "1")],
                &[("dnsseed", "0")],
            ),
            (
                &[("proxy", "127.0.0.1:9050"), ("listen", "1")],
                &[("discover", "0")],
            ),
            (&[("listen", "0")], &listening_off),
            (&[("externalip", "203.0.113.7")], &[("discover", "0")]),
            (&[("onlynet", "onion")], &[("dnsseed", "0")]),
        ];
        for (options, settled) in cases {
            let mut merged = given(options);
            let lines = complete(&mut merged);
            assert_eq!(merged, given(&[options, settled].concat()), "{options:?}");
            assert_eq!(lines.len(), settled.len(), "{lines:?}");
        }
    }

    /// The address to listen at comes before the peers to call.
    #[test]
    fn derived_the_first_that_asks_for_an_option_decides_and_is_named() {
        let mut merged = given(&[("connect", "203.0.113.7"), ("bind", "127.0.0.1")]);

        let lines = complete(&mut merged);

        let expected = [
            "parameter interaction: -bind set -> setting -listen=1",
            "parameter interaction: -connect or -maxconnections=0 set -> setting -dnsseed=0",
        ];
        assert_eq!(lines, expected);
    }

    #[test]
    fn neutral_without_the_option_or_with_it_off_nothing_is_asked() {
        for options in [
            &[][..],
            &[("blocksonly", "0")][..],
            &[
                ("maxconnections", "125"),
                ("proxy", "0"),
                ("onlynet", "ipv6"),
            ][..],
        ] {
            let mut merged = given(options);
            assert_eq!(complete(&mut merged), Vec::<String>::new());
            assert_eq!(merged, given(options));
        }
    }
}
