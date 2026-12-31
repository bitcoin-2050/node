//! `musig()` in a descriptor (BIP390): the key that several make together. The table of known descriptors plays most of it; here is what it
//! does not say.

use super::AGGREGATE_KEYS_MADE;
use crate::chain::ChainName;
use crate::rpc::json::hex_string;
use crate::wallet::descriptor::parse::{ChecksumRequirement, ParsedDescriptors, parse};
use crate::wallet::keys::PublicKey;

const FIRST: &str = "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL";
const SECOND: &str = "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y";

fn read(text: &str) -> Result<ParsedDescriptors, String> {
    let parsed = parse(text, ChainName::Mainnet, ChecksumRequirement::Optional);
    parsed.map_err(|error| error.message)
}

/// The script of `text` at `position`, in hexadecimal digits.
fn script_at(text: &str, position: u32) -> String {
    let parsed = read(text).unwrap_or_else(|error| panic!("{text}: {error}"));
    let (output, _) = parsed.descriptors[0].expand(position, None, None).unwrap();
    hex_string(&output.script_pubkeys[0])
}

/// The scripts that BIP390 gives for a key derived after it is made.
#[test]
fn passing_the_key_made_together_is_derived_as_the_specification_says() {
    let text = format!("rawtr(musig({FIRST},{SECOND})/0/*)");
    let scripts = [
        "51209508c08832f3bb9d5e8baf8cb5cfa3669902e2f2da19acea63ff47b93faa9bfc",
        "51205ca1102663025a83dd9b5dbc214762c5a6309af00d48167d2d6483808525a298",
        "51207dbed1b89c338df6a1ae137f133a19cae6e03d481196ee6f1a5c7d1aeb56b166",
    ];
    for (position, script) in (0..).zip(scripts) {
        assert_eq!(script_at(&text, position), script);
    }
}

/// Another node leaves out what follows the parenthesis when it is no path, and gives the addresses of another descriptor.
#[test]
fn breaking_a_path_without_its_first_slash_is_not_left_out() {
    let refused = read(&format!("tr(musig({FIRST},{SECOND})0/*)"));

    let message = "tr(): musig(): '/' is expected before a derivation, not '0/*'";
    assert_eq!(refused, Err(message.to_owned()));
}

/// The order in which the keys are written changes the text, never the key that they make.
#[test]
fn neutral_the_order_of_the_participants_changes_no_script() {
    let one = format!("tr(musig({FIRST}/1/*,{SECOND}/2/*))");
    let other = format!("tr(musig({SECOND}/2/*,{FIRST}/1/*))");
    for position in 0..3 {
        assert_eq!(script_at(&one, position), script_at(&other, position));
    }
    assert_ne!(read(&one), read(&other));
}

/// Who holds the key is told: the keys that make it, and where each comes from.
#[test]
fn inverse_the_participants_are_known_from_the_key_that_they_make() {
    let parsed = read(&format!("tr(musig({FIRST}/7,{SECOND})/<0;1>/*)")).unwrap();
    assert_eq!(parsed.descriptors.len(), 2);

    let (output, _) = parsed.descriptors[1].expand(5, None, None).unwrap();

    let (aggregate, participants) = output.aggregate_keys.first_key_value().unwrap();
    assert_eq!(participants.len(), 2);
    assert!(participants.is_sorted_by_key(PublicKey::to_bytes));
    let path_of = |key_id| {
        output.keys[&key_id]
            .1
            .path
            .to_suffix(crate::wallet::keys::path::HardenedMarker::Letter)
    };
    let mut paths: Vec<String> = participants
        .iter()
        .map(|key| path_of(key.key_id()))
        .collect();
    paths.sort_unstable();
    assert_eq!(paths, ["", "/7"]);
    let derived = output
        .keys
        .values()
        .filter(|(_, origin)| origin.fingerprint == aggregate.key_id().fingerprint());
    let derived_paths: Vec<usize> = derived
        .map(|(_, origin)| origin.path.steps().len())
        .collect();
    assert_eq!(derived_paths, [2]);
}

/// A thousand positions of a key that a hundred make together: it is made once, unless those who make it change at each position.
#[test]
fn derived_a_key_that_does_not_change_is_made_once() {
    let made_for = |text: &str| {
        let parsed = read(text).unwrap();
        let before = AGGREGATE_KEYS_MADE.get();
        for position in 0..50 {
            parsed.descriptors[0].expand(position, None, None).unwrap();
        }
        AGGREGATE_KEYS_MADE.get() - before
    };

    assert_eq!(made_for(&format!("tr(musig({FIRST},{SECOND})/*)")), 1);
    assert_eq!(made_for(&format!("tr(musig({FIRST}/*,{SECOND}/*))")), 50);
}
