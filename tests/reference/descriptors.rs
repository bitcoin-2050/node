//! The descriptors: the keys, the forms and the scripts that each text gives, position by position, and why each wrong one is refused.

use std::collections::BTreeSet;

use bitcoin2050::chain::ChainName;
use bitcoin2050::rpc::script_display::{self, descriptor_checksum};
use bitcoin2050::wallet::descriptor::expand::ExpandedOutput;
use bitcoin2050::wallet::descriptor::infer::infer_descriptor;
use bitcoin2050::wallet::descriptor::parse::{ChecksumRequirement, ParsedDescriptors, parse};
use bitcoin2050::wallet::descriptor::{Descriptor, KeyOrigin};
use bitcoin2050::wallet::hashes::hash160;
use bitcoin2050::wallet::keys::PublicKey;
use bitcoin2050::wallet::keys::path::parse_key_path;
use bitcoin2050::wallet::model::descriptor_manager::compute_descriptor_id;
use serde_json::Value;

use crate::tables::{bytes, number, rows, table, text};

const VALID_COUNT: usize = 75;
const SEVERAL_PATHS_COUNT: usize = 15;
const REFUSED_COUNT: usize = 100;
const INFERRED_COUNT: usize = 6;

/// The positions of a descriptor without a range that are looked at.
const POSITIONS_WITHOUT_RANGE: u32 = 3;
const CHECKSUM_WITH_ITS_MARK: usize = 9;

fn descriptors() -> Value {
    table(include_str!("../data/reference/descriptors.json"))
}

fn parsed(written: &str) -> Result<ParsedDescriptors, String> {
    parse(written, ChainName::Mainnet, ChecksumRequirement::Optional)
        .map_err(|error| error.to_string())
}

#[test]
fn breaking_every_known_wrong_descriptor_is_refused_with_its_message() {
    for row in rows(&descriptors()["refused"], REFUSED_COUNT) {
        let mut messages = Vec::new();
        for written in row["texts"].as_array().unwrap() {
            messages.push(parsed(text(written)).unwrap_err());
        }
        assert_eq!(messages.last().unwrap(), text(&row["message"]), "{row}");
    }
}

/// The two descriptors, their checksums aside when only one has its own.
fn assert_same_text(ours: &str, expected: &str) {
    let has_checksum = |written: &str| {
        written.len() > CHECKSUM_WITH_ITS_MARK
            && written.as_bytes()[written.len() - CHECKSUM_WITH_ITS_MARK] == b'#'
    };
    let ours = if has_checksum(expected) {
        ours
    } else {
        &ours[..ours.len() - CHECKSUM_WITH_ITS_MARK]
    };
    assert_eq!(ours, expected);
}

fn has_flag(flags: &Value, name: &str) -> bool {
    flags.as_array().unwrap().iter().any(|flag| flag == name)
}

/// What one descriptor must give, whichever table says it.
struct Expected<'row> {
    public: &'row str,
    private: &'row str,
    normalized: &'row str,
    flags: &'row Value,
    scripts: &'row Value,
    output_type: &'row Value,
    paths: BTreeSet<Vec<u32>>,
}

fn paths_of(value: &Value) -> BTreeSet<Vec<u32>> {
    let mut paths = BTreeSet::new();
    let Some(list) = value.as_array() else {
        // A row that says nothing of the paths has the empty one alone.
        paths.insert(Vec::new());
        return paths;
    };
    for path in list {
        let mut steps = Vec::new();
        for step in path.as_array().unwrap() {
            steps.push(u32::try_from(number(step)).unwrap());
        }
        paths.insert(steps);
    }
    paths
}

/// What `descriptor`, read with the private keys or without, says of itself.
fn check_forms(descriptor: &Descriptor, with_keys: &ParsedDescriptors, expected: &Expected<'_>) {
    let chain = ChainName::Mainnet;
    assert_same_text(&descriptor.to_string_public(chain), expected.public);
    let is_missing_keys = has_flag(expected.flags, "MISSING_PRIVKEYS");
    let private = descriptor.private_text(&with_keys.keys, chain);
    let private = private.unwrap_or_else(|| panic!("no key: {}", expected.private));
    if !is_missing_keys {
        assert_same_text(&private, expected.private);
    }
    let missing = usize::from(is_missing_keys);
    let derived = descriptor.private_keys_at(0, &with_keys.keys).unwrap();
    assert!(
        derived.len() + missing > 0,
        "no private key: {}",
        expected.public
    );
    let normalized = descriptor.to_normalized_string(Some(&with_keys.keys), None, chain);
    assert_same_text(&normalized.unwrap(), expected.normalized);
    assert_eq!(descriptor.is_range(), has_flag(expected.flags, "RANGE"));
    assert_eq!(
        descriptor.is_solvable(),
        !has_flag(expected.flags, "UNSOLVABLE")
    );
    let output_type = descriptor.output_type().map(|kind| match kind.name() {
        "p2sh-segwit" => "P2SH_SEGWIT",
        "legacy" => "LEGACY",
        "bech32" => "BECH32",
        "bech32m" => "BECH32M",
        other => panic!("a type without its name in the table: {other}"),
    });
    assert_eq!(output_type, expected.output_type.as_str());
}

/// The scripts at each position, the path of each key, and the descriptor written back from each script.
fn check_scripts(descriptor: &Descriptor, with_keys: &ParsedDescriptors, expected: &Expected<'_>) {
    let is_range = has_flag(expected.flags, "RANGE");
    let positions = expected.scripts.as_array().unwrap();
    let position_count = if is_range {
        u32::try_from(positions.len()).unwrap()
    } else {
        POSITIONS_WITHOUT_RANGE
    };
    let keys = has_flag(expected.flags, "HARDENED").then_some(&with_keys.keys);
    let mut paths_not_seen = expected.paths.clone();
    for position in 0..position_count {
        let (output, cache) = descriptor.expand(position, keys, None).unwrap();
        let place = if is_range {
            usize::try_from(position).unwrap()
        } else {
            0
        };
        let mut scripts = Vec::new();
        for script in positions[place].as_array().unwrap() {
            scripts.push(bytes(script));
        }
        assert_eq!(
            output.script_pubkeys, scripts,
            "{} {position}",
            expected.public
        );
        let (from_cache, _) = descriptor.expand(position, None, Some(&cache)).unwrap();
        assert_eq!(from_cache, output);
        for (_key, origin) in output.keys.values() {
            let steps = origin.path.steps().iter().map(|step| step.encoded());
            let path: Vec<u32> = steps.collect();
            assert!(
                expected.paths.contains(&path),
                "{path:?}: {}",
                expected.public
            );
            paths_not_seen.remove(&path);
        }
        for script in &output.script_pubkeys {
            check_written_back(script, &output);
        }
    }
    assert_eq!(paths_not_seen, BTreeSet::new(), "{}", expected.public);
}

/// The descriptor that the script gives with its keys leads to the same script.
fn check_written_back(script: &[u8], output: &ExpandedOutput) {
    let written = infer_descriptor(script, output).unwrap();
    let read = parsed(&written).unwrap();
    let (again, _) = read.descriptors[0].expand(0, None, None).unwrap();
    assert!(again.script_pubkeys.contains(&script.to_vec()), "{written}");
}

#[test]
fn passing_every_known_descriptor_gives_its_forms_its_scripts_and_its_number() {
    for row in rows(&descriptors()["valid"], VALID_COUNT) {
        let expected = Expected {
            public: text(&row["public"]),
            private: text(&row["private"]),
            normalized: text(&row["normalized"]),
            flags: &row["flags"],
            scripts: &row["scripts"],
            output_type: &row["output_type"],
            paths: paths_of(&row["paths"]),
        };
        let with_keys = parsed(expected.private).unwrap();
        let without_keys = parsed(expected.public).unwrap();
        assert!(!with_keys.keys.is_empty());
        assert!(without_keys.keys.is_empty());
        for descriptor in [&with_keys.descriptors[0], &without_keys.descriptors[0]] {
            check_forms(descriptor, &with_keys, &expected);
            check_scripts(descriptor, &with_keys, &expected);
            if let Some(number) = row["id"].as_str() {
                let computed = compute_descriptor_id(descriptor, ChainName::Mainnet);
                assert_eq!(computed.to_hex(), number, "{}", expected.public);
            }
        }
    }
}

#[test]
fn passing_every_known_descriptor_of_several_paths_gives_one_for_each() {
    for row in rows(&descriptors()["of several paths"], SEVERAL_PATHS_COUNT) {
        let (public, private) = (text(&row["public"]), text(&row["private"]));
        let with_keys = parsed(private).unwrap();
        let without_keys = parsed(public).unwrap();
        let publics = row["publics"].as_array().unwrap();
        assert_eq!(with_keys.descriptors.len(), publics.len());
        assert_eq!(without_keys.descriptors.len(), publics.len());
        for (place, public_of_path) in publics.iter().enumerate() {
            let flags = row["flags"].as_array().unwrap();
            let expected = Expected {
                public: text(public_of_path),
                private: text(&row["privates"][place]),
                normalized: text(&row["normalized"][place]),
                flags: flags.get(place).unwrap_or(&flags[0]),
                scripts: &row["scripts"][place],
                output_type: &row["output_type"],
                paths: paths_of(&row["paths"][place]),
            };
            for parsed in [&with_keys, &without_keys] {
                check_forms(&parsed.descriptors[place], &with_keys, &expected);
                check_scripts(&parsed.descriptors[place], &with_keys, &expected);
            }
        }
    }
}

/// What is known of the keys and of the scripts behind an output.
fn known_behind(row: &Value) -> ExpandedOutput {
    let mut known = ExpandedOutput::default();
    for script in row["scripts"].as_array().unwrap() {
        let script = bytes(script);
        known.scripts.insert(hash160(&script), script);
    }
    for pair in row["keys"].as_array().unwrap() {
        let Some(key) = PublicKey::from_slice(&bytes(&pair[0])) else {
            continue;
        };
        let origin = match text(&pair[1]).split_once('/') {
            Some((fingerprint, path)) => KeyOrigin {
                fingerprint: crate::tables::bytes_of_hex(fingerprint).try_into().unwrap(),
                path: parse_key_path(path).unwrap(),
            },
            None => KeyOrigin {
                fingerprint: key.key_id().fingerprint(),
                path: parse_key_path("").unwrap(),
            },
        };
        known.keys.insert(key.key_id(), (key, origin));
    }
    known
}

/// The descriptor of a row. The table may know nothing of where a key comes from; this wallet always does, and a key alone comes from
/// itself: it is then written with its own fingerprint.
fn with_the_origin_of_a_lone_key(row: &Value) -> String {
    let mut descriptor = text(&row["descriptor"]).to_owned();
    for pair in row["keys"].as_array().unwrap() {
        let is_alone = text(&pair[1]).is_empty();
        if let (true, Some(key)) = (is_alone, PublicKey::from_slice(&bytes(&pair[0]))) {
            let fingerprint = u32::from_be_bytes(key.key_id().fingerprint());
            let written = text(&pair[0]);
            let with_origin = format!("([{fingerprint:08x}]{written})");
            descriptor = descriptor.replace(&format!("({written})"), &with_origin);
        }
    }
    descriptor
}

#[test]
fn inverse_every_known_script_is_written_as_its_descriptor() {
    for row in rows(&descriptors()["inferred"], INFERRED_COUNT) {
        let script = bytes(&row["script"]);
        let expected = with_the_origin_of_a_lone_key(row);
        let written = infer_descriptor(&script, &known_behind(row))
            .unwrap_or_else(|| script_display::infer_descriptor(&script, ChainName::Mainnet));
        let with_checksum = format!("{expected}#{}", descriptor_checksum(&expected));
        assert_eq!(written, with_checksum, "{row}");
    }
}
