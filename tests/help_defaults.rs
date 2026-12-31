//! The defaults of the options an operator already knows: what a node does without being told, option
//! by option, against the values these options have always had.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

use bitcoin2050::settings::registry::find_option;

/// The usual default of each option, as its operators know it.
const USUAL_DEFAULTS: [(&str, &str); 53] = [
    ("addresstype", "bech32"),
    ("bind", "0.0.0.0"),
    ("blockfilterindex", "0"),
    ("chain", "main"),
    ("checkblocks", "6"),
    ("checklevel", "3"),
    ("coinstatsindex", "0"),
    ("conf", "bitcoin.conf"),
    ("consolidatefeerate", "0.0001"),
    ("dbcache", "1024"),
    ("debuglogfile", "debug.log"),
    ("discardfee", "0.0001"),
    ("discover", "1"),
    ("dnsseed", "1"),
    ("fallbackfee", "0"),
    ("fixedseeds", "1"),
    ("keypool", "1000"),
    ("listen", "1"),
    ("listenonion", "1"),
    ("logratelimit", "1"),
    ("logthreadnames", "0"),
    ("logtimemicros", "0"),
    ("logtimestamps", "1"),
    ("maxapsfee", "0"),
    ("maxconnections", "200"),
    ("maxtxfee", "0.1"),
    ("mintxfee", "0.00001"),
    ("natpmp", "1"),
    ("onion", "-proxy"),
    ("peerblockfilters", "0"),
    ("port", "8333"),
    ("printtoconsole", "1"),
    ("proxy", "disabled"),
    ("proxyrandomize", "1"),
    ("prune", "0"),
    ("rest", "0"),
    ("rpcbind", "127.0.0.1"),
    ("rpcport", "8332"),
    ("rpcthreads", "16"),
    ("rpcworkqueue", "64"),
    ("shrinkdebugfile", "1"),
    ("spendzeroconfchange", "1"),
    ("torcontrol", "127.0.0.1:9051"),
    ("torpassword", "empty"),
    ("txconfirmtarget", "6"),
    ("txindex", "0"),
    ("v2transport", "1"),
    ("walletrbf", "1"),
    ("zmqpubhashblockhwm", "1000"),
    ("zmqpubhashtxhwm", "1000"),
    ("zmqpubrawblockhwm", "1000"),
    ("zmqpubrawtxhwm", "1000"),
    ("zmqpubsequencehwm", "1000"),
];

/// The options whose default is the node's own, and why.
const OWN_DEFAULTS: [(&str, &str); 2] = [
    ("dbcache", "it follows the memory of the machine"),
    ("prune", "the main network fits in ten gigabytes"),
];

/// What the help says of the default of the option `name`.
fn default_told_of(name: &str) -> &'static str {
    let help = find_option(name).unwrap().help;
    help.split_once("default").map_or("", |(_, told)| told)
}

/// Whether `text` says `value` as a word of its own.
fn says(text: &str, value: &str) -> bool {
    let ends_a_word = |letter: char| " ,;()".contains(letter);
    text.split(ends_a_word)
        .any(|word| word.trim_end_matches(':') == value)
}

fn is_own(name: &str) -> bool {
    OWN_DEFAULTS.iter().any(|(own, _)| *own == name)
}

#[test]
fn derived_each_option_has_the_default_its_operators_know() {
    let mut others = Vec::new();
    for (name, usual) in USUAL_DEFAULTS {
        let told = default_told_of(name);
        if !is_own(name) && !says(told, usual) {
            others.push(format!("-{name}: `{usual}`, not `{told}`"));
        }
    }

    assert_eq!(others, Vec::<String>::new());
}

/// The defaults that are the node's own are told as such, not taken for the usual ones.
#[test]
fn neutral_the_nodes_own_defaults_are_told_in_the_help() {
    for (name, reason) in OWN_DEFAULTS {
        let told = default_told_of(name);
        assert!(!told.is_empty(), "-{name}: {reason}");
    }
}
