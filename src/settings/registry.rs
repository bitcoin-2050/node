//! Every option the node takes, declared once.

use std::borrow::Cow;

/// What an option's value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    /// A text: `-name=value`, or `--name value` in the node's older form.
    Text,
    /// `0` or `1`: `-name` alone is `1`, `-noname` is `0`. Anything else is read as other nodes read it
    /// ([`super::loose_values`]).
    Switch,
    /// A whole number, one of these; anything else is read as other nodes read it.
    Number(WholeNumbers),
    /// A text that may be given alone, then `1` (`-debug` is `-debug=1`, `-txindex` is
    /// `-txindex=1`), or `--name value` in the node's older form.
    TextOrAlone,
}

/// The whole numbers an option takes, both ends included: past one of them, the end counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WholeNumbers {
    pub least: i64,
    pub most: i64,
}

impl WholeNumbers {
    /// All of them: what the option cannot take is refused by its reader, with the reason.
    pub const ANY: WholeNumbers = WholeNumbers {
        least: i64::MIN,
        most: i64::MAX,
    };
    /// Those of 32 bits.
    const OF_32_BITS: WholeNumbers = WholeNumbers {
        least: i32::MIN as i64,
        most: i32::MAX as i64,
    };
    /// Those of 32 bits, from 0.
    const OF_32_BITS_WITHOUT_SIGN: WholeNumbers = WholeNumbers {
        least: 0,
        most: u32::MAX as i64,
    };
}

/// How many of the values given to an option count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Occurrence {
    /// One: the last of the command line, or the first of the file when the line gives none.
    Once,
    /// All of them, wherever they are given, in order: those of the file hold
    /// beside those of the command line (`-connect`, `-bind`, `-rpcauth`).
    Repeatable,
}

/// Where a configuration file applies an option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Outside any section, for every network, and in its network's section.
    AnyNetwork,
    /// Outside any section for the main network only; the test networks read it from their own
    /// section.
    NetworkSection,
}

/// How the settings hand an option to the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Passing {
    /// As `<word> <value>` to the node's option readers ([`crate::arguments`],
    /// [`crate::interface_options`]).
    Word(&'static str),
    /// As `<word> 0` or `<word> 1`.
    SwitchWord(&'static str),
    /// As `<word>` alone when the switch is `1`, nothing when `0`.
    PresenceWord(&'static str),
    /// Read by the settings themselves (data directory, network, defaults).
    Settings,
    /// To nobody: it rules something that this node does otherwise, for this reason. A file made for another node is
    /// read all the same, and the log says that the option does nothing.
    Nowhere(&'static str),
}

/// What `-noname` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Negation {
    /// It gives the option the value `0`.
    Allowed,
    /// It takes back every value given before it: with none after, the option is as if it had not been
    /// given (`-norpcallowip`).
    TakesBack,
    /// It takes back what was given before it too, and says that none is wanted, not even those that the node finds by itself
    /// (`-nowallet`).
    WantsNone,
    /// It is refused: without the option, there is nothing to turn off.
    Forbidden,
}

/// One option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OptionSpec {
    /// Its name, without the leading dash.
    pub name: &'static str,
    /// Other names it answers to (the node's older spellings).
    pub aliases: &'static [&'static str],
    /// What its value is.
    pub kind: ValueKind,
    /// How often it may be given.
    pub occurrence: Occurrence,
    /// Where a configuration file applies it.
    pub scope: Scope,
    /// How it reaches the node.
    pub passing: Passing,
    /// Whether `-noname` may be written.
    pub negation: Negation,
    /// One line of help.
    pub help: &'static str,
}

/// `message`, each word of the node's option readers in it replaced by the option's own name.
#[must_use]
pub fn in_the_options_names(message: &str) -> String {
    let words = message.split(' ').map(in_the_options_name);
    words.collect::<Vec<_>>().join(" ")
}

/// `word`, the option it starts with (an opening bracket aside) under its own name.
fn in_the_options_name(word: &str) -> String {
    let (bracket, option) = match word.strip_prefix('(') {
        Some(inside) => ("(", inside),
        None => ("", word),
    };
    let is_of_a_name = |letter: char| letter.is_ascii_alphanumeric() || letter == '-';
    let name_length = option
        .find(|letter| !is_of_a_name(letter))
        .unwrap_or(option.len());
    let (reader_word, rest) = option.split_at(name_length);
    let spec = OPTIONS
        .iter()
        .find(|spec| spec.reader_word() == reader_word);
    spec.map_or_else(
        || word.to_owned(),
        |spec| format!("{bracket}-{}{rest}", spec.name),
    )
}

impl OptionSpec {
    /// Whether `name` is this option's name or one of its aliases.
    #[must_use]
    pub fn answers_to(&self, name: &str) -> bool {
        self.name == name || self.aliases.contains(&name)
    }

    /// The word the node's option readers know the option by.
    #[must_use]
    pub fn reader_word(&self) -> Cow<'static, str> {
        match self.passing {
            Passing::Word(word) | Passing::SwitchWord(word) | Passing::PresenceWord(word) => {
                Cow::Borrowed(word)
            }
            Passing::Settings | Passing::Nowhere(_) => Cow::Owned(format!("--{}", self.name)),
        }
    }
}

/// A text option given once, read by the settings.
const fn settings_text(name: &'static str, help: &'static str) -> OptionSpec {
    OptionSpec {
        name,
        aliases: &[],
        kind: ValueKind::Text,
        occurrence: Occurrence::Once,
        scope: Scope::AnyNetwork,
        passing: Passing::Settings,
        negation: Negation::Allowed,
        help,
    }
}

/// An option of a signet: any number of values, whose sense is judged once they are all read.
const fn signet_option(name: &'static str, word: &'static str, help: &'static str) -> OptionSpec {
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::Forbidden,
        ..word_text(name, word, help)
    }
}

/// A switch read by the settings.
const fn settings_switch(name: &'static str, help: &'static str) -> OptionSpec {
    OptionSpec {
        kind: ValueKind::Switch,
        ..settings_text(name, help)
    }
}

/// A text option given once, handed on as `word value`.
const fn word_text(name: &'static str, word: &'static str, help: &'static str) -> OptionSpec {
    OptionSpec {
        passing: Passing::Word(word),
        ..settings_text(name, help)
    }
}

/// A text that may be given several times, each handed on as `word value`.
const fn repeated_text(name: &'static str, word: &'static str, help: &'static str) -> OptionSpec {
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::TakesBack,
        ..word_text(name, word, help)
    }
}

/// A number given once, handed on as `word value`.
const fn word_number(
    name: &'static str,
    word: &'static str,
    numbers: WholeNumbers,
    help: &'static str,
) -> OptionSpec {
    OptionSpec {
        kind: ValueKind::Number(numbers),
        ..word_text(name, word, help)
    }
}

/// A repeatable text option, applied outside its network's section on main only.
const fn network_list(name: &'static str, word: &'static str, help: &'static str) -> OptionSpec {
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        scope: Scope::NetworkSection,
        negation: Negation::TakesBack,
        ..word_text(name, word, help)
    }
}

/// An option that this node reads and that changes nothing, for `reason`.
const fn without_effect(name: &'static str, reason: &'static str) -> OptionSpec {
    OptionSpec {
        kind: ValueKind::TextOrAlone,
        passing: Passing::Nowhere(reason),
        ..settings_text(name, reason)
    }
}

const TRANSACTION_SEND_RATES: WholeNumbers = WholeNumbers {
    least: 1,
    most: 1_000,
};
/// Why a setting of a window changes nothing here.
const WITHOUT_A_WINDOW: &str = "No effect: it is the setting of a window, and this node has none";
/// Why the two limits of size that a payment had with those it follows, and with those that follow it, change nothing.
const ONE_LIMIT_OF_SIZE: &str =
    "No effect: the payments that wait together have one limit of size, -limitclustersize";
/// The most threads that answer the calls: each takes a stack of its own.
const MOST_WORKER_THREADS: i64 = 1_024;

/// Every option. The ZMQ options are `-zmqpub<topic>` and `-zmqpub<topic>hwm`.
pub static OPTIONS: [OptionSpec; 222] = [
    OptionSpec {
        aliases: &["h", "?"],
        ..settings_switch("help", "Print this help and exit")
    },
    settings_switch("version", "Print version and exit"),
    settings_text(
        "datadir",
        "Data directory (default: the usual place, under the name Bitcoin-2050)",
    ),
    settings_text(
        "blocksdir",
        "The directory where the blocks go, in a folder blocks of its own, when they are too large for the disk of the data directory; it must exist (default: the data directory)",
    ),
    settings_text(
        "conf",
        "Configuration file, relative to the data directory (default: bitcoin.conf); -noconf reads none; command line only",
    ),
    settings_switch(
        "allowignoredconf",
        "Start all the same when the data directory has a bitcoin.conf that -conf leaves aside (default: 0)",
    ),
    settings_text(
        "chain",
        "Network: main, test, testnet4, signet or regtest (default: main)",
    ),
    OptionSpec {
        negation: Negation::Forbidden,
        ..settings_text(
            "chainfile",
            "Follow a chain of your own, which this file describes, relative to the data directory: bitcoin2050-util newchain makes one. Its coins are worth nothing (default: none)",
        )
    },
    settings_switch(
        "testnet",
        "Use testnet3, as -chain=test. It is deprecated, and an upcoming release will remove it: testnet4 takes its place",
    ),
    settings_switch("testnet4", "Use testnet4, as -chain=testnet4"),
    settings_switch(
        "signet",
        "Use a signet, as -chain=signet: the default one, or the one that -signetchallenge names",
    ),
    signet_option(
        "signetchallenge",
        "--signetchallenge",
        "The script, in hexadecimal, that every block of the signet must satisfy: another script is another network, with its own data directory (signet only; default: the challenge of the default signet)",
    ),
    signet_option(
        "signetseednode",
        "--signetseednode",
        "Where to look for the first peers of the signet, <host>[:<port>] (signet only; repeatable; default: the seeds of the default signet, none for another challenge)",
    ),
    settings_switch("regtest", "Use regtest, as -chain=regtest"),
    settings_switch("server", "Serve JSON-RPC (default: 1)"),
    OptionSpec {
        kind: ValueKind::Number(WholeNumbers::ANY),
        ..settings_text(
            "prune",
            "Keep this many MiB of blocks and undo data, at least 550; 0 keeps every block (default on main: 550, or 0 for a data directory that keeps them all)",
        )
    },
    settings_text(
        "state-file",
        "The UTXO state's file; its directory holds the chain's data (default: utxo-set.bin in the network's data directory)",
    ),
    OptionSpec {
        aliases: &["peer"],
        negation: Negation::Allowed,
        ..network_list(
            "connect",
            "--peer",
            "Connect only to this peer (repeatable); 0 connects to none by itself",
        )
    },
    word_text(
        "tip-height",
        "--tip-height",
        "Sync up to this height, with -tip-hash, then exit",
    ),
    word_text(
        "tip-hash",
        "--tip-hash",
        "Sync up to this block, with -tip-height, then exit",
    ),
    word_text(
        "follow-minutes",
        "--follow-minutes",
        "Follow the tip this many minutes, then exit (default: until stopped)",
    ),
    word_text(
        "state-write-minutes",
        "--state-write-minutes",
        "Minutes between two writes of the state while following (default: 60)",
    ),
    network_list(
        "bind",
        "--bind",
        "Listen for peers at this address, or address:port; ending in =onion, it is kept for the peers that come through Tor (repeatable; default: 0.0.0.0 and [::], and 127.0.0.1 for Tor; default port: -port, and the one after it for Tor)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--listen"),
        ..settings_text(
            "listen",
            "Let others connect to this node (default: 1; 0 with -connect or -proxy)",
        )
    },
    OptionSpec {
        scope: Scope::NetworkSection,
        ..word_text(
            "port",
            "--port",
            "Listen for peers on this port (default: the network's, 8333 on main)",
        )
    },
    network_list(
        "externalip",
        "--externalip",
        "Our own public address, or an onion service that leads to us: our peers are told of it, unless -advertise-address=0 (repeatable)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--discover"),
        ..settings_text(
            "discover",
            "Learn our own addresses (default: 1; 0 with -proxy or -externalip)",
        )
    },
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        ..word_text(
            "proxy",
            "--proxy",
            "Connect through this SOCKS5 proxy, <ip>[:<port>] or unix:<path>, which looks up the DNS seeds too; ending in =ipv4, =ipv6 or =onion, it is for that network only (repeatable; default port: 9050; default: disabled)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--proxyrandomize"),
        ..settings_text(
            "proxyrandomize",
            "Give the proxy another name for each connection, which Tor takes on another path; anything else than a number stops the start (default: 1)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--advertise-address"),
        ..settings_text(
            "advertise-address",
            "Tell our peers our own address, when we listen for others: they give it to those who look for nodes (default: 1)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--natpmp"),
        ..settings_text(
            "natpmp",
            "Use PCP or NAT-PMP to map the listening port on the router (default: 1; 0 with -listen=0 or -proxy, or when the node listens to this machine alone)",
        )
    },
    word_text(
        "onion",
        "--onion",
        "Reach the Tor onion services through this SOCKS5 proxy, <ip>[:<port>] or unix:<path>; -noonion reaches none (default: -proxy)",
    ),
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::TakesBack,
        ..word_text(
            "onlynet",
            "--onlynet",
            "Make automatic outbound connections only to this network: ipv4, ipv6, onion, i2p or cjdns. Inbound and manual connections are not affected (repeatable)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--listenonion"),
        ..settings_text(
            "listenonion",
            "Make this node known at an onion address, when Tor runs on the machine (default: 1; 0 with -listen=0)",
        )
    },
    word_text(
        "torcontrol",
        "--torcontrol",
        "Where Tor takes its orders, for -listenonion (default: 127.0.0.1:9051; default port: 9051)",
    ),
    word_text(
        "torpassword",
        "--torpassword",
        "The password of Tor, when it asks for one (default: empty)",
    ),
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::TakesBack,
        ..word_text(
            "whitelist",
            "--whitelist",
            "Give permissions to the peers of an address or of a network, written [<permissions>@]<address>: bloomfilter, noban (never left nor kept away for what they do; gives download), forcerelay (their payments are told again; gives relay), relay, mempool (they may ask for all that waits), download (the limit of the day does not count for them), addr (as many addresses as they want), in, out, all. Without a word: noban, mempool and relay, for the peers that call (repeatable)",
        )
    },
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::TakesBack,
        ..word_text(
            "whitebind",
            "--whitebind",
            "Listen on this address too, written [<permissions>@]<address>:<port>, and give the peers that call it these permissions, as -whitelist does (repeatable)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--whitelistrelay"),
        ..settings_text(
            "whitelistrelay",
            "Whether an address of -whitelist or -whitebind without a word gives relay (default: 1)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--whitelistforcerelay"),
        ..settings_text(
            "whitelistforcerelay",
            "Whether an address of -whitelist or -whitebind without a word gives forcerelay (default: 0)",
        )
    },
    network_list(
        "addnode",
        "--addnode",
        "Connect to this peer too, and keep the connection open: eight such peers at a time, apart from -maxconnections, the others wait (repeatable)",
    ),
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::TakesBack,
        ..word_text(
            "seednode",
            "--seednode",
            "Connect to this node to ask it for peer addresses, then disconnect; tried before the DNS seeds (repeatable)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--dnsseed"),
        ..settings_text(
            "dnsseed",
            "Ask the DNS seeds for peer addresses, if low on them (default: 1; 0 with -connect, or with an -onlynet without ipv4 nor ipv6)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--forcednsseed"),
        ..settings_text(
            "forcednsseed",
            "Ask the DNS seeds for peer addresses at each start, without trying the nodes of -seednode first (default: 0)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--fixedseeds"),
        ..settings_text(
            "fixedseeds",
            "Take peers from the addresses written in the program when nobody else gives any within a minute (default: 1)",
        )
    },
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        scope: Scope::NetworkSection,
        negation: Negation::WantsNone,
        ..word_text(
            "wallet",
            "--wallet",
            "Load this wallet at start (repeatable); -nowallet loads none, not even those that load_on_startup asked for",
        )
    },
    settings_text(
        "settings",
        "The file where the node keeps what its RPCs change, the wallets to load at start, relative to the network's data directory (default: settings.json); -nosettings keeps nothing",
    ),
    OptionSpec {
        scope: Scope::NetworkSection,
        ..word_text(
            "walletdir",
            "--walletdir",
            "The wallets' directory (default: wallets in the network's data directory)",
        )
    },
    word_text(
        "signer",
        "--signer",
        "The program that drives a hardware wallet, and the words to run it with",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::PresenceWord("--disablewallet"),
        ..settings_text(
            "disablewallet",
            "Run without any wallet; anything else than a number stops the start (default: 0)",
        )
    },
    word_text(
        "addresstype",
        "--addresstype",
        "The type of new receiving addresses: legacy, p2sh-segwit, bech32 or bech32m (default: bech32)",
    ),
    word_text(
        "changetype",
        "--changetype",
        "The type of change addresses (default: chosen from the payment)",
    ),
    word_number(
        "keypool",
        "--keypool",
        WholeNumbers {
            least: 1,
            most: u32::MAX as i64,
        },
        "Keys kept ahead per descriptor (default: 1000)",
    ),
    word_text(
        "fallbackfee",
        "--fallbackfee",
        "The fee rate in BTC/kvB used when the estimator has no data (default: 0, off)",
    ),
    word_text(
        "discardfee",
        "--discardfee",
        "The fee rate in BTC/kvB under which change is dropped into the fee (default: 0.0001)",
    ),
    word_text(
        "mintxfee",
        "--mintxfee",
        "The lowest fee rate in BTC/kvB the wallet pays (default: 0.00001)",
    ),
    word_text(
        "maxtxfee",
        "--maxtxfee",
        "The largest total fee in BTC one wallet transaction may pay (default: 0.1)",
    ),
    word_number(
        "txconfirmtarget",
        "--txconfirmtarget",
        WholeNumbers::OF_32_BITS,
        "The confirmation target in blocks for the wallet's fees (default: 6)",
    ),
    word_text(
        "consolidatefeerate",
        "--consolidatefeerate",
        "The fee rate in BTC/kvB under which consolidating inputs is preferred (default: 0.0001)",
    ),
    word_text(
        "maxapsfee",
        "--maxapsfee",
        "The extra fee in BTC allowed to avoid partial spends (default: 0)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--walletrbf"),
        ..settings_text(
            "walletrbf",
            "Signal replaceability (BIP125) in the wallet's transactions (default: 1)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--walletbroadcast"),
        ..settings_text(
            "walletbroadcast",
            "Send the wallets' payments to the peers; 0 keeps each of them here, for sendrawtransaction or another node to send (default: 1)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--spendzeroconfchange"),
        ..settings_text(
            "spendzeroconfchange",
            "Spend unconfirmed change (default: 1)",
        )
    },
    OptionSpec {
        kind: ValueKind::TextOrAlone,
        ..word_text(
            "assumevalid",
            "--assumevalid",
            "Skip the scripts, and nothing else, of the blocks under one whose history is known to be valid: 1 for the block this version knows, or the hash of another, in hexadecimal; 0 runs every script, which takes longer (default: 1)",
        )
    },
    word_text(
        "minimumchainwork",
        "--minimumchainwork",
        "Minimum work assumed to exist on a valid chain, in hexadecimal; 0 for a private chain that has little yet (default: the chain's own)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--fastprune"),
        ..settings_text(
            "fastprune",
            "Use small 64 KiB block files, for testing pruning (default: 0)",
        )
    },
    OptionSpec {
        negation: Negation::Forbidden,
        occurrence: Occurrence::Repeatable,
        ..word_text(
            "testactivationheight",
            "--testactivationheight",
            "Start a rule at this height, <rule>@<height>, where the rule is segwit, bip34, dersig, cltv or csv (regtest only; repeatable)",
        )
    },
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::TakesBack,
        ..word_text(
            "vbparams",
            "--vbparams",
            "When miners signal the soft fork of the test chains, testdummy:<start>:<end>[:<first height it may be active at>], in seconds since 1970; a start of -1 has it active from the first block, one of -2 never (not on main; the last one counts)",
        )
    },
    OptionSpec {
        aliases: &["max-connections"],
        ..word_number(
            "maxconnections",
            "--max-connections",
            WholeNumbers::OF_32_BITS,
            "Connections at most (default: 200)",
        )
    },
    word_text(
        "outboundpeers",
        "--outbound-peers",
        "Peers that the node picks and calls for blocks and transactions, from 8 to 40: the first of more peers tells a new block sooner. Those past 8 are called once the node is at the tip and has its history. Not with -connect (default: 8)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--v2transport"),
        ..settings_text(
            "v2transport",
            "Offer and try BIP324 first; anything else than a number stops the start (default: 1)",
        )
    },
    word_text(
        "utxo-state",
        "--utxo-state",
        "The UTXO state in `memory` or on `disk` (default: the form the data directory already has, else disk, and memory on regtest)",
    ),
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::TakesBack,
        ..word_text(
            "loadblock",
            "--loadblock",
            "Take the blocks of this file before any peer is asked for them: blocks one after the other in plain bytes, each after the magic of the network and its size, as bootstrap.dat (repeatable)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "reindex",
            "--reindex",
            "Make everything again from the block files of this node: the index of the blocks, the coins and the other indexes are wiped, and the blocks validated from the first one. A node that deletes its old blocks downloads them again (default: 0)",
        )
    },
    OptionSpec {
        kind: ValueKind::TextOrAlone,
        ..word_text(
            "reindex-chainstate",
            "--reindex-chainstate",
            "Wipe the UTXO state, and make it again from the blocks of this node before it goes on: it must hold them all. With a directory, make it from the block files there, up to the block of -tip-height and -tip-hash, then exit",
        )
    },
    word_text(
        "block-encoding",
        "--block-encoding",
        "How blocks and undo data are written: `compact` or `raw`; a directory of raw blocks writes its next files compact (default: compact)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--blocksxor"),
        ..settings_text(
            "blocksxor",
            "Whether the files of the blocks are masked with a key drawn at the first start, blocks/obfuscation.key, so that no program takes what a block holds for something else; 0 is for a node without a block yet (default: 1)",
        )
    },
    word_text(
        "snapshot",
        "--snapshot",
        "At the first start, load this snapshot of the coins (main, test, testnet4, regtest; -utxo-state=disk); the history below it is then validated in the background",
    ),
    word_text(
        "regtest-snapshot-anchor",
        "--regtest-snapshot-anchor",
        "Regtest only, a test parameter: <height>:<base block hash>:<hash_serialized_3>, the snapshot's anchor in place of the known ones",
    ),
    word_text(
        "swiftsynchints",
        "--swiftsync-hints",
        "Validate the history under the snapshot with SwiftSync first: the BIP-456 hintsfile of the snapshot's base height; the ordered validation takes over on any fault",
    ),
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::TakesBack,
        ..word_text(
            "swiftsyncserver",
            "--swiftsync-server",
            "A BIP-455 server of the spent coins of each block, <address:port>, for SwiftSync (may be given several times, asked in order)",
        )
    },
    word_text(
        "swiftsyncownrecords",
        "--swiftsync-own-records",
        "Blocks whose outputs SwiftSync keeps to answer the newest inputs itself, asking servers only for older coins (default: 0, every coin asked)",
    ),
    word_number(
        "dbcache",
        "--dbcache",
        WholeNumbers::ANY,
        "MiB of database cache (default: by the memory of the machine)",
    ),
    word_number(
        "dbbatchsize",
        "--dbbatchsize",
        WholeNumbers::ANY,
        "The most bytes of coins written to the disk at once: a small batch takes less memory, and longer (default: 33554432)",
    ),
    word_number(
        "dbcrashratio",
        "--dbcrashratio",
        WholeNumbers::ANY,
        "To test the node: it stops itself in the middle of a write of the coins once in this many, as a crash would, and keeps them on the disk (default: 0, never)",
    ),
    word_number(
        "checkblocks",
        "--checkblocks",
        WholeNumbers::ANY,
        "How many of the last blocks are checked at the start (default: 6, 0 = all)",
    ),
    word_number(
        "checklevel",
        "--checklevel",
        WholeNumbers::ANY,
        "How thorough the block verification of -checkblocks is (0-4, default: 3)",
    ),
    word_text(
        "archiveclasses",
        "--archive-classes",
        "A partial archive with -prune: keep the units of these classes, <count>:<class>[,<class>...], such as 40:3 (default: none; -prune=0 keeps every block)",
    ),
    word_text(
        "archivebudget",
        "--archive-budget",
        "MiB the partial archive's units may take (default: 47683, 50 GB)",
    ),
    word_text(
        "archiveunitblocks",
        "--archive-unit-blocks",
        "Regtest only, a test parameter: blocks in an archive unit (default: 2016)",
    ),
    network_list(
        "archivepeer",
        "--archive-peer",
        "A node of ours whose archive classes the partial archive samples (repeatable)",
    ),
    network_list(
        "archivesource",
        "--archive-source",
        "A full archive the partial archive fetches its classes' blocks from (repeatable)",
    ),
    word_text(
        "archiveroundseconds",
        "--archive-round-seconds",
        "Seconds between two rounds of the archive's keeper (default: 3600)",
    ),
    word_text(
        "archiveroundblocks",
        "--archive-round-blocks",
        "Blocks the archive's keeper fetches at most in a round (default: 4032)",
    ),
    OptionSpec {
        scope: Scope::NetworkSection,
        ..settings_text(
            "rpcport",
            "JSON-RPC port on 127.0.0.1 (default: the network's, 8332 on main)",
        )
    },
    word_text("rpcuser", "--rpcuser", "JSON-RPC user name"),
    word_text("rpcpassword", "--rpcpassword", "JSON-RPC password"),
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::TakesBack,
        ..word_text(
            "deprecatedrpc",
            "--deprecatedrpc",
            "Keep answering this RPC command, which a later version will no longer have (repeatable)",
        )
    },
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::TakesBack,
        kind: ValueKind::TextOrAlone,
        ..word_text(
            "rpcauth",
            "--rpcauth",
            "JSON-RPC user:salt$hash (repeatable)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "peerbloomfilters",
            "--peerbloomfilters",
            "Take the filters of light wallets (BIP37), and give each only the payments its filter lets through; it costs much work, and tells the node what they own (default: 0)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "capturemessages",
            "--capturemessages",
            "Keep each message exchanged with a peer on the disk, in message_capture: a folder for each address. For who studies the protocol: it grows without end (default: 0)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "txreconciliation",
            "--txreconciliation",
            "Tell the peers that payments may be reconciled with this node (BIP330). It is the first step alone: no payment is reconciled yet (default: 0)",
        )
    },
    word_text(
        "i2psam",
        "--i2psam",
        "Reach I2P through the bridge of a router there (SAM), <ip>[:<port>] (default: none; default port: 7656)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "i2pacceptincoming",
            "--i2pacceptincoming",
            "Let others call the node on I2P, at an address that it keeps (default: 1; 0 with -listen=0). Without -i2psam, it changes nothing",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "cjdnsreachable",
            "--cjdnsreachable",
            "This machine is on CJDNS: the addresses that start with fc are of that network, and are called there (default: 0)",
        )
    },
    OptionSpec {
        kind: ValueKind::TextOrAlone,
        ..word_text(
            "asmap",
            "--asmap",
            "Choose the peers in different networks of the Internet by this map of them, rather than in different ranges of addresses. A relative path is sought in the folder of the network; this program carries no map of its own",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "networkactive",
            "--networkactive",
            "Whether the node connects to others from the start; setnetworkactive changes it while it runs (default: 1)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "dns",
            "--dns",
            "Look names up for -addnode, -seednode and -connect (default: 1)",
        )
    },
    word_text(
        "maxuploadtarget",
        "--maxuploadtarget",
        "The most the node sends to others in a day, in MiB or with a unit (k, K, m, M, g, G, t or T, lowercase by 1000); past it, old blocks are not served any more (default: 0, no limit)",
    ),
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        ..word_text(
            "uacomment",
            "--uacomment",
            "A comment added to the name the node gives to its peers (repeatable)",
        )
    },
    word_number(
        "par",
        "--par",
        WholeNumbers::OF_32_BITS,
        "The threads that validate the blocks: 0 for one on each core, less than 0 to leave that many cores free (default: 0)",
    ),
    OptionSpec {
        negation: Negation::Forbidden,
        occurrence: Occurrence::Repeatable,
        ..word_text(
            "test",
            "--test",
            "Change the node for a test: bip94 has it keep to the rules of testnet4 on time and difficulty (regtest only; repeatable)",
        )
    },
    word_number(
        "timeout",
        "--timeout",
        WholeNumbers::OF_32_BITS,
        "How long a peer has to accept a connection of the node, in milliseconds; 0 or less is the default (default: 5000)",
    ),
    word_number(
        "maxreceivebuffer",
        "--maxreceivebuffer",
        WholeNumbers::ANY,
        "What the node holds of the messages of one peer before it stops reading it, in thousands of bytes (default: 5000)",
    ),
    word_number(
        "maxsendbuffer",
        "--maxsendbuffer",
        WholeNumbers::ANY,
        "What the node holds for one peer before it stops answering it, in thousands of bytes (default: 1000)",
    ),
    word_number(
        "peertimeout",
        "--peertimeout",
        WholeNumbers::OF_32_BITS,
        "How long a new peer has to say who it is, in seconds (default: 60)",
    ),
    word_number(
        "mocktime",
        "--mocktime",
        WholeNumbers::ANY,
        "Stop the clock at this time, in seconds since 1970 (regtest only; default: 0, the time of the system)",
    ),
    word_number(
        "rpcservertimeout",
        "--rpcservertimeout",
        WholeNumbers::OF_32_BITS,
        "How long a client of the RPC may say nothing before its connection is closed, in seconds; 0 for no limit (default: 30)",
    ),
    word_number(
        "blockversion",
        "--blockversion",
        WholeNumbers::OF_32_BITS,
        "The version of the blocks made by this node (regtest only)",
    ),
    word_number(
        "prevoutfetchthreads",
        "--prevoutfetchthreads",
        WholeNumbers::OF_32_BITS,
        "The threads that read from the disk the coins of the blocks to come (0 for none, up to 32, default: 32); fewer than 0 is refused",
    ),
    without_effect(
        "walletcrosschain",
        "No effect: a wallet carries the mark of its network, and no other network opens it",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "rpcdoccheck",
            "--rpcdoccheck",
            "Fail a command of the RPC whose answer is not what its description says, for tests (default: 0)",
        )
    },
    word_number(
        "checkaddrman",
        "--checkaddrman",
        WholeNumbers::OF_32_BITS,
        "Compare the addresses of the peers with their tables once in this many changes, and stop at the first difference; 0 for never (default: 0)",
    ),
    OptionSpec {
        kind: ValueKind::TextOrAlone,
        ..word_text(
            "checkblockindex",
            "--checkblockindex",
            "Compare the chain and the branches with themselves once in this many changes, and stop at the first thing that does not hold; 0 for never (default: 0, regtest: 1)",
        )
    },
    word_number(
        "checkmempool",
        "--checkmempool",
        WholeNumbers::OF_32_BITS,
        "Compare the payments that wait with themselves and with the coins once in this many changes, and stop at the first thing that does not hold; 0 for never (default: 0, regtest: 1)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--forcecompactdb"),
        ..settings_text(
            "forcecompactdb",
            "Put the files of the coins and of the indexes together at the start, however little there is to gain (default: 0)",
        )
    },
    without_effect(
        "checkpoints",
        "No effect: no block is believed for being on a list, and none is refused for it",
    ),
    without_effect("limitancestorsize", ONE_LIMIT_OF_SIZE),
    without_effect("limitdescendantsize", ONE_LIMIT_OF_SIZE),
    without_effect("choosedatadir", WITHOUT_A_WINDOW),
    without_effect("lang", WITHOUT_A_WINDOW),
    without_effect("min", WITHOUT_A_WINDOW),
    without_effect("resetguisettings", WITHOUT_A_WINDOW),
    without_effect("splash", WITHOUT_A_WINDOW),
    without_effect("uiplatform", WITHOUT_A_WINDOW),
    word_number(
        "inboundrelaypercent",
        "--inboundrelaypercent",
        WholeNumbers::ANY,
        "The share of the places for the peers that call which those that ask for payments may take, in percent (default: 50)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--avoidpartialspends"),
        ..settings_text(
            "avoidpartialspends",
            "Spend the coins received at one address together, for privacy; anything else than a number stops the start (default: 0, but in a wallet that avoids reuse)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--walletrejectlongchains"),
        ..settings_text(
            "walletrejectlongchains",
            "Make no payment that other nodes would refuse for all those it follows (default: 1)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--unsafesqlitesync"),
        ..settings_text(
            "unsafesqlitesync",
            "Do not wait for the disk to have what a wallet writes: a power cut may then lose keys and payments. For tests alone, which it makes faster (default: 0)",
        )
    },
    word_number(
        "limitancestorcount",
        "--limitancestorcount",
        WholeNumbers::ANY,
        "The most payments that wait before one whose coins the wallet spends (default: 25)",
    ),
    word_number(
        "limitdescendantcount",
        "--limitdescendantcount",
        WholeNumbers::ANY,
        "The most payments linked to one whose coins the wallet spends (default: 25)",
    ),
    word_number(
        "maxtipage",
        "--maxtipage",
        WholeNumbers::ANY,
        "How old the last block may be for the node to leave its initial download, in seconds (tests; default: 86400)",
    ),
    word_number(
        "bantime",
        "--bantime",
        WholeNumbers::ANY,
        "How long setban bans when it is not told, in seconds; anything else than a number stops the start (default: 86400)",
    ),
    word_number(
        "maxmempool",
        "--maxmempool",
        WholeNumbers::ANY,
        "The memory that the payments waiting for a block may take, in megabytes (default: 300, at least 5)",
    ),
    word_number(
        "mempoolexpiry",
        "--mempoolexpiry",
        WholeNumbers::OF_32_BITS,
        "How long a payment waits for a block before it is let go, in hours (default: 336)",
    ),
    word_number(
        "txsendrate",
        "--txsendrate",
        TRANSACTION_SEND_RATES,
        "The payments announced per second to the peers that called the node, from 1 to 1000; those it called hear of them 2.5 times as fast (default: 14)",
    ),
    word_number(
        "blockreconstructionextratxn",
        "--blockreconstructionextratxn",
        WholeNumbers::OF_32_BITS_WITHOUT_SIGN,
        "The payments refused or replaced that are kept to rebuild the compact blocks (default: 100)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "persistmempoolv1",
            "--persistmempoolv1",
            "Write that file in the form of the oldest nodes, without a mask: a node of before 2024 reads no other (default: 0)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "persistmempool",
            "--persistmempool",
            "Whether the payments that wait are written when the node stops, and every ten minutes while somebody mines on it, and read when it starts (default: 1)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "privatebroadcast",
            "--privatebroadcast",
            "Send each payment of sendrawtransaction to a few peers through Tor, over connections that carry it alone, so that nobody learns that it comes from here; it is not in the mempool before it comes back from the network. The payments of the wallets are sent as before; anything else than a number stops the start (default: 0)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "blocksonly",
            "--blocksonly",
            "Take no payment of the peers, but of those that -whitelist gives relay, and send none unless the operator does: only blocks come and go. It asks for -whitelistrelay=0, -maxmempool=5 and -walletbroadcast=0 when they are not given (default: 0)",
        )
    },
    word_text(
        "minrelaytxfee",
        "--minrelaytxfee",
        "The lowest fee rate of a payment that the node keeps and relays, in BTC for 1,000 vbytes (default: 0.000001)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "datacarrier",
            "--datacarrier",
            "Relay the payments that carry data (default: 1)",
        )
    },
    word_number(
        "datacarriersize",
        "--datacarriersize",
        WholeNumbers::ANY,
        "The most bytes of data that a payment relayed may carry (default: 100000)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "permitbaremultisig",
            "--permitbaremultisig",
            "Relay the payments to several keys written in the output itself (default: 1)",
        )
    },
    word_number(
        "bytespersigop",
        "--bytespersigop",
        WholeNumbers::ANY,
        "The virtual bytes that each signature operation of a payment counts for, to relay it and to mine it (default: 20)",
    ),
    word_number(
        "maxsigcachesize",
        "--maxsigcachesize",
        WholeNumbers::ANY,
        "The memory for the signatures and the scripts already checked, which a block does not run again, in mebibytes: this node remembers the scripts alone, in half of it (default: 32)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--acceptnonstdtxn"),
        ..settings_text(
            "acceptnonstdtxn",
            "Keep, relay and mine the payments of unusual forms too (test networks only; default: 0)",
        )
    },
    word_text(
        "incrementalrelayfee",
        "--incrementalrelayfee",
        "What a payment must add to the fee rate of those it replaces, in BTC for 1,000 vbytes; given without -minrelaytxfee, the least a payment pays as well (default: 0.000001)",
    ),
    word_text(
        "dustrelayfee",
        "--dustrelayfee",
        "The fee rate that tells dust, an amount that costs more to spend than it is worth, in BTC for 1,000 vbytes (default: 0.00003)",
    ),
    word_number(
        "limitclustercount",
        "--limitclustercount",
        WholeNumbers::ANY,
        "The most payments that wait linked to one another, 64 at most (default: 64)",
    ),
    word_number(
        "limitclustersize",
        "--limitclustersize",
        WholeNumbers::ANY,
        "The most that payments linked to one another weigh together, in thousands of vbytes (default: 101)",
    ),
    word_number(
        "blockmaxweight",
        "--blockmaxweight",
        WholeNumbers::ANY,
        "The most a block made by this node weighs (default: 4000000)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--printpriority"),
        ..settings_text(
            "printpriority",
            "Log the fee rate of each payment put in a block (default: 0)",
        )
    },
    word_text(
        "blockmintxfee",
        "--blockmintxfee",
        "The lowest fee rate of a payment put in a block, in BTC for 1,000 vbytes (default: 0.00000001)",
    ),
    word_number(
        "blockminpaymentage",
        "--blockminpaymentage",
        WholeNumbers::ANY,
        "The milliseconds for which a payment has waited here before this node puts it in a block, 60000 at most: the peers that lack a payment of a block pass it on later. An option of this node alone; 0 takes them all (default: 0)",
    ),
    word_number(
        "blockreservedweight",
        "--blockreservedweight",
        WholeNumbers::ANY,
        "The weight kept in a block for its header and for the transaction that pays the miner (default: 8000)",
    ),
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        ..settings_text(
            "includeconf",
            "Another configuration file to read, relative to -datadir; written in bitcoin.conf only (repeatable)",
        )
    },
    word_text(
        "pid",
        "--pid",
        "The file that holds the number of the process; a relative path is in the network's data directory, and 0 writes none (default: bitcoin2050d.pid)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "daemon",
            "--daemon",
            "Run in the background, apart from the terminal (default: 0; not on Windows)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "daemonwait",
            "--daemonwait",
            "As -daemon, and leave the terminal only once the node is ready (default: 0; not on Windows)",
        )
    },
    word_text(
        "blocknotify",
        "--blocknotify",
        "Run this command each time the best block changes, once the first download is over: %s is the hash of the block",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::SwitchWord("--stopafterblockimport"),
        ..settings_text(
            "stopafterblockimport",
            "Stop by itself once the blocks on the disk are in the chain (default: 0)",
        )
    },
    word_number(
        "stopatheight",
        "--stopatheight",
        WholeNumbers {
            least: 0,
            most: u32::MAX as i64,
        },
        "Stop by itself once the chain has a new block at this height or above; 0 never does (default: 0)",
    ),
    word_text(
        "alertnotify",
        "--alertnotify",
        "Run this command when the node warns of something about its chain: %s is the sentence, between quotes",
    ),
    word_text(
        "walletnotify",
        "--walletnotify",
        "Run this command each time a payment of a wallet comes or changes, once the wallet has written it: at once, or as soon as a call that keeps the wallet busy is over. %s is the payment, %w the wallet, %b the block and %h its height (unconfirmed and -1 before one)",
    ),
    word_text(
        "startupnotify",
        "--startupnotify",
        "Run this command once the node is ready",
    ),
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::TakesBack,
        ..word_text(
            "shutdownnotify",
            "--shutdownnotify",
            "Run this command before the node stops, which waits for its end (repeatable)",
        )
    },
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::Forbidden,
        ..word_text(
            "rpcwhitelist",
            "--rpcwhitelist",
            "The only commands a JSON-RPC user may call, <user>:<command>,<command>,...; two lists of one user leave the commands in both (repeatable)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "rpcwhitelistdefault",
            "--rpcwhitelistdefault",
            "Whether a JSON-RPC user without a list may call nothing; anything else than a number stops the start (default: 1 when a list is given, 0 otherwise)",
        )
    },
    word_text(
        "rpccookieperms",
        "--rpccookieperms",
        "Who reads the JSON-RPC cookie: owner, group or all (default: owner)",
    ),
    word_text(
        "rpccookiefile",
        "--rpccookiefile",
        "Where the JSON-RPC cookie is written (default: .cookie in the network's data directory)",
    ),
    word_number(
        "rpcthreads",
        "--rpcthreads",
        WholeNumbers {
            least: 1,
            most: MOST_WORKER_THREADS,
        },
        "JSON-RPC worker threads (default: 16)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "txindex",
            "--txindex",
            "Keep where each transaction is, for getrawtransaction (default: 0)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "txospenderindex",
            "--txospenderindex",
            "Maintain an index of the transaction that spends each output, used by the gettxspendingprevout rpc call (default: 0)",
        )
    },
    OptionSpec {
        kind: ValueKind::TextOrAlone,
        ..word_text(
            "blockfilterindex",
            "--blockfilterindex",
            "Keep a filter of each block (BIP157; default: 0, values: basic). 1, or nothing after the name, is for every type. A node that prunes stops when the disk refuses this index, at each start until there is room or the option is left out.",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "coinstatsindex",
            "--coinstatsindex",
            "Keep the statistics of the set of coins after each block, for gettxoutsetinfo to answer at once, about any block. A node that prunes stops when the disk refuses this index, at each start until there is room or the option is left out (default: 0)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "addressindex",
            "--addressindex",
            "Keep where each transaction is, and what each address received and spent, for getaddressbalance, getaddresshistory and getrawtransaction; works with -prune, and must be set from the first synchronization on then (default: 0)",
        )
    },
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "fetcholdblocks",
            "--fetcholdblocks",
            "Ask the peers again for a block this node deleted when a call wants it: sixty a minute at most (default: 0, or 1 with -addressindex)",
        )
    },
    word_text(
        "oldblockspace",
        "--oldblockspace",
        "The disk, in MiB, that the blocks asked again of the peers may take: the longest unread are deleted first (default: 1024, at least 16)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        ..word_text(
            "peerblockfilters",
            "--peerblockfilters",
            "Give the filters of the blocks to the peers that ask (BIP157; default: 0)",
        )
    },
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::TakesBack,
        ..word_text(
            "rpcallowip",
            "--rpcallowip",
            "Allow JSON-RPC connections from the given source: a single IP, a network/netmask or a network/CIDR (repeatable)",
        )
    },
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::TakesBack,
        scope: Scope::NetworkSection,
        ..word_text(
            "rpcbind",
            "--rpcbind",
            "Bind to the given address to listen for JSON-RPC connections; ignored unless -rpcallowip is also given (repeatable; default: 127.0.0.1)",
        )
    },
    word_number(
        "rpcworkqueue",
        "--rpcworkqueue",
        WholeNumbers {
            least: 1,
            most: i32::MAX as i64,
        },
        "JSON-RPC requests waiting at most (default: 64)",
    ),
    word_number(
        "rpcmaxconnections",
        "--rpcmaxconnections",
        WholeNumbers::OF_32_BITS,
        "The programs connected to the RPC server at once; one more waits for one of them to leave, or to have asked for nothing for 30 seconds (default: 16)",
    ),
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::PresenceWord("--rest"),
        ..settings_text("rest", "Serve the REST interface (default: 0)")
    },
    OptionSpec {
        kind: ValueKind::Switch,
        passing: Passing::PresenceWord("--acceptstalefeeestimates"),
        ..settings_text(
            "acceptstalefeeestimates",
            "Read the estimates of fees of an earlier run even when they are too old to be true (regtest only; default: 0)",
        )
    },
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::TakesBack,
        ..word_text(
            "ipcbind",
            "--ipcbind",
            "Listen to the programs of this machine on a socket: \"unix\" for <datadir>/node.sock, \"unix:/a/path\" for another place (repeatable; default: nowhere). A path that is not whole starts in the directory of the network, and the directories that it needs are made. Whoever may open the file commands the node without a password: choose a place that others cannot read.",
        )
    },
    word_text(
        "metricsbind",
        "--metricsbind",
        "Give the node's measures to a program that watches it, as text for Prometheus, at http://<ip>:<port>/metrics. There is no password: the address must be this computer's (127.0.0.1) or a private network's. Port 9332 when none is given (default: not given at all)",
    ),
    repeated_text(
        "zmqpubhashblock",
        "--zmqpubhashblock",
        "Publish block hashes at <address>: tcp://<ip>:<port>, or unix:<path> for a socket of this computer",
    ),
    repeated_text(
        "zmqpubhashtx",
        "--zmqpubhashtx",
        "Publish transaction hashes at <address>: tcp://<ip>:<port>, or unix:<path> for a socket of this computer",
    ),
    repeated_text(
        "zmqpubrawblock",
        "--zmqpubrawblock",
        "Publish blocks at <address>: tcp://<ip>:<port>, or unix:<path> for a socket of this computer",
    ),
    repeated_text(
        "zmqpubrawtx",
        "--zmqpubrawtx",
        "Publish transactions at <address>: tcp://<ip>:<port>, or unix:<path> for a socket of this computer",
    ),
    repeated_text(
        "zmqpubsequence",
        "--zmqpubsequence",
        "Publish the sequence of events at <address>: tcp://<ip>:<port>, or unix:<path> for a socket of this computer",
    ),
    word_number(
        "zmqpubhashblockhwm",
        "--zmqpubhashblockhwm",
        WholeNumbers::OF_32_BITS,
        "How many messages of -zmqpubhashblock wait for a late subscriber before it loses the next ones, 0 for no limit (default: 1000)",
    ),
    word_number(
        "zmqpubhashtxhwm",
        "--zmqpubhashtxhwm",
        WholeNumbers::OF_32_BITS,
        "How many messages of -zmqpubhashtx wait for a late subscriber before it loses the next ones, 0 for no limit (default: 1000)",
    ),
    word_number(
        "zmqpubrawblockhwm",
        "--zmqpubrawblockhwm",
        WholeNumbers::OF_32_BITS,
        "How many messages of -zmqpubrawblock wait for a late subscriber before it loses the next ones, 0 for no limit (default: 1000)",
    ),
    word_number(
        "zmqpubrawtxhwm",
        "--zmqpubrawtxhwm",
        WholeNumbers::OF_32_BITS,
        "How many messages of -zmqpubrawtx wait for a late subscriber before it loses the next ones, 0 for no limit (default: 1000)",
    ),
    word_number(
        "zmqpubsequencehwm",
        "--zmqpubsequencehwm",
        WholeNumbers::OF_32_BITS,
        "How many messages of -zmqpubsequence wait for a late subscriber before it loses the next ones, 0 for no limit (default: 1000)",
    ),
    OptionSpec {
        kind: ValueKind::TextOrAlone,
        occurrence: Occurrence::Repeatable,
        ..settings_text(
            "debug",
            "Write the debug lines of this category: net, mempool, rpc, http, bench, coindb, prune, validation… (1 or all: every one; 0 or none: none)",
        )
    },
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        ..settings_text("debugexclude", "Leave out the debug lines of this category")
    },
    OptionSpec {
        occurrence: Occurrence::Repeatable,
        negation: Negation::Forbidden,
        ..settings_text(
            "loglevel",
            "From which level the lines of the categories of -debug are written: info, debug or trace, for all of them, or <category>:<level> for one (repeatable). The lines of level info, warning and error always are (default: debug)",
        )
    },
    settings_text(
        "debuglogfile",
        "The log file, relative to the network's data directory (default: debug.log); -nodebuglogfile writes none",
    ),
    settings_switch(
        "printtoconsole",
        "Write the log to the standard output too (default: 1)",
    ),
    settings_switch(
        "logtimestamps",
        "Start each log line with its time (default: 1)",
    ),
    settings_switch(
        "logtimemicros",
        "Give the time to the microsecond (default: 0)",
    ),
    settings_switch("logthreadnames", "Name each log line's thread (default: 0)"),
    settings_switch(
        "logsourcelocations",
        "Name the place of the code that wrote each log line: its file and its line (default: 0)",
    ),
    settings_switch(
        "loglevelalways",
        "Name the category and the level of each log line, [all:info] for most of them (default: 0)",
    ),
    settings_switch(
        "logips",
        "Give the address of the peer in the log lines about it (default: 0)",
    ),
    settings_switch(
        "logratelimit",
        "Hold each place of the code to 1 MiB of log file an hour, against a disk filled by strangers; anything else than a number stops the start (default: 1)",
    ),
    settings_switch(
        "shrinkdebugfile",
        "Cut the log file to its last 10 MB at start (default: 1 without -debug)",
    ),
];

/// The option `name` names, by its name or an alias.
#[must_use]
pub fn find_option(name: &str) -> Option<&'static OptionSpec> {
    OPTIONS.iter().find(|option| option.answers_to(name))
}
