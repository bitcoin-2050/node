//! A chain of one's own, read from its file and made anew: what it may be, and what it may never take from the chains that
//! exist.

use std::collections::BTreeSet;

use bitcoin2050_consensus::{BlockHeight, Network, OwnRules, block_subsidy_sats};
use bitcoin2050_primitives::Hash256;
use bitcoin2050_primitives::address::{AddressPrefixes, encode_base58_check_bytes};

use super::file::{ChainDescription, FileError, read_description, text_of};
use super::likeness::{Likeness, first_letters, refuse_message_start};
use super::new_chain::{NewChain, NewChainError};
use super::{OwnChain, OwnChainError};
use crate::chain::ChainName;
use crate::settings::data_directory::{default_rpc_port, network_subdirectory};

/// A chain whose blocks take a hundred tries or so: seven coins a block, halved every eight, a difficulty adjusted every ten.
const QUICK: &str = include_str!("../../tests/data/own-chain/quick.chain");
/// The time the chains of these tests start at.
const NOW: u32 = 1_798_483_659;

fn description() -> ChainDescription {
    read_description(QUICK).unwrap()
}

/// The refusal of the quick chain once `change` is made to it.
fn refusal_after(change: impl FnOnce(&mut ChainDescription)) -> OwnChainError {
    let mut changed = description();
    change(&mut changed);
    OwnChain::of_description(&changed).unwrap_err()
}

/// The refusal of the file once the line `name=` has another value.
fn refusal_of_line(name: &str, value: &str) -> OwnChainError {
    let mut changed = String::new();
    for line in QUICK.lines() {
        let is_the_line = line
            .split_once('=')
            .is_some_and(|(line_name, _)| line_name == name);
        if is_the_line {
            changed.push_str(name);
            changed.push('=');
            changed.push_str(value);
        } else {
            changed.push_str(line);
        }
        changed.push('\n');
    }
    assert_ne!(changed, QUICK, "{name}");
    match read_description(&changed) {
        Ok(read) => OwnChain::of_description(&read).unwrap_err(),
        Err(error) => OwnChainError::File(error),
    }
}

/// A chain like the quick one, not made yet.
fn quick_chain(name: &str) -> NewChain {
    let mut chain = NewChain::named(name, NOW);
    chain.rules = description().rules;
    chain
}

#[test]
fn passing_every_layer_reads_the_chain_of_the_file() {
    let own_chain = OwnChain::of_description(&description()).unwrap();
    let chain = own_chain.chain();
    let parameters = chain.parameters();

    assert_eq!(chain.text(), "quick");
    assert_eq!(network_subdirectory(chain), Some("quick-d8d7dad8"));
    assert_eq!(default_rpc_port(chain), description().rpc_port);
    assert_eq!(chain.default_port(), description().port);
    assert_eq!(own_chain.address_prefixes().human_readable_part, "quick");
    assert!(matches!(chain.rule_chain(), Network::Own(_)));
    assert!(!chain.is_signet());
    assert_eq!(
        own_chain.first_block().header.block_hash(),
        parameters.genesis_block_hash()
    );
    let subsidy_at =
        |height: u32| block_subsidy_sats(BlockHeight::new(height), parameters.consensus());
    assert_eq!(subsidy_at(7), 700_000_000);
    assert_eq!(subsidy_at(8), 350_000_000);
}

/// The peers, the block files and the consensus read one chain, as on those written in the code.
#[test]
fn derived_every_layer_agrees_on_its_first_bytes_and_its_first_block() {
    let chain = OwnChain::of_description(&description()).unwrap().chain();
    let message_start = chain.parameters().message_start();

    assert_eq!(chain.p2p_network().magic().as_bytes(), &message_start);
    assert_eq!(chain.block_file_magic().as_bytes(), &message_start);
    assert_eq!(
        chain.p2p_network().genesis_block_hash(),
        chain.parameters().genesis_block_hash()
    );
}

/// Whatever makes a node judge otherwise makes another chain: other first bytes, and data of its own.
#[test]
fn derived_each_number_that_judges_a_block_makes_another_chain() {
    let first = OwnChain::of_description(&description()).unwrap();
    let changes: [fn(&mut OwnRules); 3] = [
        |rules| rules.target_spacing_seconds = 2,
        |rules| rules.blocks_per_period = 11,
        |rules| rules.halving_interval_blocks = 9,
    ];
    for change in changes {
        let mut other_file = description();
        change(&mut other_file.rules);
        let other = OwnChain::of_description(&other_file).unwrap();

        assert_ne!(
            other.parameters().message_start(),
            first.parameters().message_start()
        );
        assert_ne!(other.directory(), first.directory());
    }
}

/// Where its nodes look for one another judges nothing: the chain stays the same.
#[test]
fn neutral_seeds_and_ports_change_nothing_of_the_chain() {
    let first = OwnChain::of_description(&description()).unwrap();
    let mut elsewhere = description();
    elsewhere.port = 21_001;
    elsewhere.rpc_port = 21_000;
    elsewhere.seeds = vec![
        "seed.example.org".to_owned(),
        "203.0.113.7:21001".to_owned(),
    ];

    let other = OwnChain::of_description(&elsewhere).unwrap();

    assert_eq!(other.directory(), first.directory());
    assert_eq!(
        other.parameters().message_start(),
        first.parameters().message_start()
    );
    assert_eq!(
        other.parameters().dns_seeds(),
        ["seed.example.org", "203.0.113.7:21001"]
    );
}

#[test]
fn breaking_the_name_of_a_chain_that_exists_is_refused() {
    for name in ["main", "test", "testnet4", "signet", "regtest", "bitcoin"] {
        assert_eq!(
            refusal_of_line("name", name),
            OwnChainError::Like(Likeness::Name {
                name: name.to_owned()
            })
        );
    }
}

#[test]
fn breaking_the_ports_of_a_chain_that_exists_are_refused() {
    let like = |port: u16| OwnChainError::Like(Likeness::Port { port });
    for chain in ChainName::ALL {
        let peer_port = chain.default_port();
        let rpc_port = default_rpc_port(chain);
        let of_the_peers = refusal_after(|changed| changed.port = peer_port);
        let of_the_commands = refusal_after(|changed| changed.rpc_port = rpc_port);

        assert_eq!(of_the_peers, like(peer_port), "{chain}");
        assert_eq!(of_the_commands, like(rpc_port), "{chain}");
    }
    let of_tor = refusal_after(|changed| changed.port = 8_333 - 1);
    assert_eq!(of_tor, like(8_332));
}

#[test]
fn breaking_ports_that_do_not_go_together_are_refused() {
    for (port, rpc_port) in [
        (80, 20_000),
        (20_001, 443),
        (20_001, 20_001),
        (20_001, 20_002),
    ] {
        let refusal = refusal_after(|changed| {
            changed.port = port;
            changed.rpc_port = rpc_port;
        });
        assert_eq!(
            refusal,
            OwnChainError::Like(Likeness::PortsUnusable { port, rpc_port })
        );
    }
}

/// Nobody may take an address of this chain for one of a chain whose coins are worth something.
#[test]
fn breaking_addresses_that_look_like_those_of_a_known_chain_are_refused() {
    for start in ["bc", "tb", "bcrt"] {
        assert_eq!(
            refusal_of_line("address_start", start),
            OwnChainError::Like(Likeness::SegwitStart {
                start: start.to_owned()
            })
        );
    }
    let known = [AddressPrefixes::MAINNET, AddressPrefixes::TEST_CHAINS];
    for prefixes in known {
        for byte in [prefixes.public_key_hash, prefixes.script_hash] {
            let of_a_key = refusal_after(|changed| changed.addresses.public_key_hash = byte);
            let of_a_script = refusal_after(|changed| changed.addresses.script_hash = byte);
            for refusal in [of_a_key, of_a_script] {
                assert!(
                    matches!(
                        refusal,
                        OwnChainError::Like(Likeness::AddressByte { byte: named, .. }) if named == byte
                    ),
                    "{byte}: {refusal}"
                );
            }
        }
    }
    let same_byte = refusal_after(|changed| changed.addresses.script_hash = 28);
    assert_eq!(
        same_byte,
        OwnChainError::Like(Likeness::SameAddressBytes { byte: 28 })
    );
}

#[test]
fn breaking_the_first_bytes_of_a_known_chain_are_refused() {
    for chain in ChainName::ALL {
        let message_start = chain.parameters().message_start();
        assert_eq!(
            refuse_message_start(message_start),
            Err(Likeness::MessageStart)
        );
    }
    assert_eq!(refuse_message_start([1, 2, 3, 4]), Ok(()));
}

/// A first block changed is another chain, which the file does not say.
#[test]
fn breaking_a_first_block_that_is_not_the_one_of_the_file_is_refused() {
    let changed_lines = [
        ("genesis_message", "Another first block"),
        ("genesis_time", "1798485330"),
        ("genesis_nonce", "4000000000"),
        ("first_bits", "2002ffff"),
        ("reward", "8"),
    ];
    for (name, value) in changed_lines {
        let refusal = refusal_of_line(name, value);
        assert!(
            matches!(refusal, OwnChainError::AnotherFirstBlock { .. }),
            "{name}: {refusal}"
        );
    }
    let without_work = refusal_after(|changed| {
        // Its own hash, so that the work alone is missing.
        while changed.first_block.hash.as_hash().as_bytes()[31] < 8 {
            changed.first_block.nonce = changed.first_block.nonce.wrapping_add(1);
            changed.first_block.hash = super::first_block::first_block_of(changed)
                .header
                .block_hash();
        }
    });
    assert_eq!(without_work, OwnChainError::FirstBlockWithoutWork);
}

#[test]
fn breaking_absurd_numbers_are_refused_with_their_reason() {
    let refused_lines = [
        (
            "seconds_between_blocks",
            "0",
            "the time between two blocks is zero seconds",
        ),
        (
            "blocks_between_adjustments",
            "1",
            "blocks between two adjustments of the difficulty: 1, and 2 at least are needed",
        ),
        (
            "blocks_between_halvings",
            "0",
            "the reward is halved every zero blocks",
        ),
        (
            "blocks_between_halvings",
            "2000000",
            "the rewards add up to 2799999976000000 satoshis, past the 2100000000000000 that an amount may be",
        ),
        (
            "first_bits",
            "207fffff",
            "the first difficulty, 207fffff, is too easy to be adjusted over such a period",
        ),
        (
            "first_bits",
            "00000000",
            "the first difficulty, 00000000, is not a target",
        ),
        (
            "reward",
            "-1",
            "reward=-1: a number of coins is expected, 21 million at most, with eight decimals at most",
        ),
        (
            "seconds_between_blocks",
            "4294967296",
            "seconds_between_blocks=4294967296: a whole number that fits is expected",
        ),
        (
            "name",
            "../blocks",
            "name=../blocks: from 1 to 20 small letters, digits and dashes are expected, the first one a letter",
        ),
        (
            "name",
            "",
            "name=: from 1 to 20 small letters, digits and dashes are expected, the first one a letter",
        ),
    ];
    for (name, value, reason) in refused_lines {
        assert_eq!(refusal_of_line(name, value).to_string(), reason);
    }
}

#[test]
fn breaking_a_line_missing_repeated_or_unknown_is_refused() {
    let refusal = |text: String| read_description(&text).unwrap_err();
    for line in QUICK.lines() {
        let Some((name, _)) = line.split_once('=').filter(|_| !line.starts_with('#')) else {
            continue;
        };
        let without_it = QUICK.replace(&format!("{line}\n"), "");
        let twice = format!("{QUICK}{line}\n");

        assert!(
            matches!(refusal(without_it), FileError::Missing { name: missing } if missing == name),
            "{name}"
        );
        assert!(
            matches!(refusal(twice), FileError::Repeated { name: repeated, .. } if repeated == name),
            "{name}"
        );
    }
    assert_eq!(
        refusal("name=quick\nreword=7\n".to_owned()),
        FileError::Unknown {
            line: 2,
            name: "reword".to_owned()
        }
    );
    assert_eq!(
        refusal("name=quick\nreward 7\n".to_owned()),
        FileError::NotASetting { line: 2 }
    );
}

/// Accepted, it would only show later, as a node that finds nobody.
#[test]
fn breaking_a_seed_that_no_node_could_have_is_refused() {
    for seed in [
        "",
        "two words",
        "seed.example.org:port",
        "203.0.113.7:70000",
    ] {
        let refusal = read_description(&format!("{QUICK}seed={seed}\n")).unwrap_err();

        assert_eq!(
            refusal.to_string(),
            format!(
                "seed={seed}: the name or the address of a node is expected, `:` and a port after it if it has another"
            )
        );
    }
}

/// The file may be written as people write: comments, empty lines, spaces, lines in any order.
#[test]
fn neutral_how_the_file_is_laid_out_changes_nothing() {
    let mut lines: Vec<&str> = QUICK
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    lines.reverse();
    let laid_out_otherwise = lines.join("  \n# a word\n\n").replace('=', " = ");

    assert_eq!(read_description(&laid_out_otherwise), Ok(description()));
}

#[test]
fn inverse_the_file_written_from_a_chain_reads_back_as_it() {
    let mut with_seeds = description();
    with_seeds.seeds = vec![
        "203.0.113.7:21001".to_owned(),
        "seed.example.org".to_owned(),
    ];

    assert_eq!(read_description(&text_of(&with_seeds)), Ok(with_seeds));
}

#[test]
fn passing_a_new_chain_is_read_back_from_its_file() {
    let (chain, text) = quick_chain("our-town").make(2).unwrap();

    let read = OwnChain::of_description(&read_description(&text).unwrap()).unwrap();

    assert_eq!(read, chain);
    assert_eq!(read.name(), "our-town");
    assert_eq!(read.address_prefixes().human_readable_part, "ourtown");
    let parameters = read.parameters();
    assert_eq!(
        parameters.consensus().proof_of_work_limit_bits(),
        0x2001_ffff
    );
}

/// Refused before anything is computed: the first of these would take a year.
#[test]
fn breaking_a_chain_that_cannot_be_is_refused_before_its_first_block_is_searched() {
    let refusal = |change: fn(&mut NewChain)| {
        let mut chain = quick_chain("our-town");
        change(&mut chain);
        chain.make(1).unwrap_err()
    };

    assert_eq!(
        refusal(|chain| chain.rules.proof_of_work_limit_bits = 0x1700_ffff),
        NewChainError::FirstBlockTooHard
    );
    assert_eq!(
        refusal(|chain| chain.name = "Our town".to_owned()),
        NewChainError::Name
    );
    assert_eq!(
        refusal(|chain| chain.message = "two\nlines".to_owned()),
        NewChainError::Message
    );
    assert_eq!(
        refusal(|chain| chain.addresses.segwit = "a1".to_owned()),
        NewChainError::AddressStart
    );
    assert_eq!(
        refusal(|chain| chain.port = 8_333),
        NewChainError::Refused(OwnChainError::Like(Likeness::Port { port: 8_333 }))
    );
}

/// The ports and the letters come from the name: whatever it is, they are those of no known chain.
#[test]
fn derived_whatever_its_name_a_new_chain_takes_nothing_from_a_known_one() {
    for number in 0..3_000_u32 {
        let name = format!("chain-{number}");
        let chain = NewChain::named(&name, NOW);
        let mut described = description();
        described.name = name;
        described.port = chain.port;
        described.rpc_port = chain.rpc_port;
        described.addresses = chain.addresses;
        assert_eq!(super::likeness::refuse_likeness(&described), Ok(()));
    }
    for (name, start) in [
        ("b-c", "own"),
        ("tb", "own"),
        ("x9", "x"),
        ("a-very-long-name", "averylongn"),
    ] {
        assert_eq!(NewChain::named(name, NOW).addresses.segwit, start);
    }
}

/// Addresses of 33 letters begin with many different ones: those of the byte 1 go from `Q` to `o`, `m` and `n` among them.
#[test]
fn breaking_a_byte_that_only_sometimes_gives_the_letter_of_a_known_chain_is_refused() {
    let of_a_key = refusal_after(|changed| changed.addresses.public_key_hash = 1);
    let of_a_script = refusal_after(|changed| changed.addresses.script_hash = 1);
    for refusal in [of_a_key, of_a_script] {
        let (byte, letter) = (1, 'm');
        assert_eq!(
            refusal,
            OwnChainError::Like(Likeness::AddressByte { byte, letter })
        );
    }
}

/// Whatever the hash, the letter of the address is one of those that its byte was said to give.
#[test]
fn derived_no_address_begins_with_a_letter_that_its_byte_was_not_said_to_give() {
    const ADDRESSES_PER_BYTE: u32 = 200;
    for byte in 0..=u8::MAX {
        let letters = first_letters(byte);
        for draw in 0..ADDRESSES_PER_BYTE {
            let hash = Hash256::double_sha256(&[&[byte], &draw.to_le_bytes()[..]].concat());
            let mut payload = vec![byte];
            payload.extend_from_slice(&hash.as_bytes()[..20]);
            let address = encode_base58_check_bytes(&payload);
            assert!(
                letters.iter().any(|letter| address.starts_with(*letter)),
                "{byte}: {address}"
            );
        }
    }
}

/// The letters a byte gives, seen on whole addresses of the chains that exist.
#[test]
fn derived_the_first_letters_are_those_that_everyone_knows() {
    assert_eq!(first_letters(0), BTreeSet::from(['1']));
    assert_eq!(first_letters(5), BTreeSet::from(['3']));
    assert_eq!(first_letters(111), BTreeSet::from(['m', 'n']));
    assert_eq!(first_letters(196), BTreeSet::from(['2']));
    assert_eq!(first_letters(28), BTreeSet::from(['C']));
    assert_eq!(first_letters(63), BTreeSet::from(['S']));
}
