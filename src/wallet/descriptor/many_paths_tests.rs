//! Descriptors of a stranger with many paths: each path makes a whole descriptor, whatever its number of keys.

use super::{ChecksumRequirement, MOST_CHARACTERS_OF_ALL_PATHS, PATHS_ALWAYS_ALLOWED, parse};
use crate::chain::ChainName;
use crate::rpc::methods;
use crate::wallet::rpc::descriptors::IMPORT_DESCRIPTORS;

const XPUB: &str = "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y";

/// `<0;1;2;…>`.
fn paths(count: usize) -> String {
    let numbers: Vec<String> = (0..count).map(|number| number.to_string()).collect();
    format!("<{}>", numbers.join(";"))
}

/// `wsh(multi_a(1,…))` of `key_count` keys, the first one with `path_count` paths.
fn keys_by_paths(key_count: usize, path_count: usize) -> String {
    let others = format!(",{XPUB}/7").repeat(key_count - 1);
    let first = format!("{XPUB}/{}/*{others}", paths(path_count));
    format!("tr({XPUB}/8,multi_a(1,{first}))")
}

/// How many descriptors `text` makes, or why it is refused.
fn descriptor_count(text: &str) -> Result<usize, String> {
    parse(text, ChainName::Mainnet, ChecksumRequirement::Optional)
        .map(|parsed| parsed.descriptors.len())
        .map_err(|error| error.to_string())
}

/// The most keys that a leaf may name, each for the coins received and for the change.
#[test]
fn passing_the_largest_descriptors_have_their_two_paths() {
    assert_eq!(descriptor_count(&keys_by_paths(999, 2)), Ok(2));
    let leaf = format!("pk({XPUB}/{}/*)", paths(2));
    let mut tree = leaf.clone();
    for _ in 0..12 {
        tree = format!("{{{tree},{tree}}}");
    }
    assert_eq!(descriptor_count(&format!("tr({XPUB}/8,{tree})")), Ok(2));
}

/// A descriptor of a hundred kilobytes would make thousands of its length: it is refused before one is made.
#[test]
fn breaking_more_paths_than_the_length_of_the_descriptor_allows_are_refused() {
    let refused = descriptor_count(&keys_by_paths(999, 5_000));

    let sentence = "Multi: Multipath key path specifiers of 5000 items make too many descriptors for their length: 30 at most";
    assert_eq!(refused, Err(sentence.to_owned()));
}

/// What has one path is as long as it wants.
#[test]
fn neutral_a_descriptor_of_one_path_has_no_other_limit() {
    let leaf = format!("pk({XPUB}/0/*)");
    let mut tree = leaf.clone();
    for _ in 0..16 {
        tree = format!("{{{tree},{tree}}}");
    }
    let text = format!("tr({XPUB}/8,{tree})");
    assert!(text.len() > MOST_CHARACTERS_OF_ALL_PATHS);

    assert_eq!(descriptor_count(&text), Ok(1));
}

/// Written one by one, the descriptors made are never longer than four mebibytes, or than ten times what was given.
#[test]
fn derived_a_short_descriptor_has_as_many_paths_as_fit() {
    let text_with = |count: usize| format!("wpkh({XPUB}/{}/*)", paths(count));
    let is_within = |count: usize| count * text_with(count).len() <= MOST_CHARACTERS_OF_ALL_PATHS;
    let most = (1..5_000).take_while(|count| is_within(*count)).count();

    assert_eq!(descriptor_count(&text_with(most)), Ok(most));

    let one_more = descriptor_count(&text_with(most + 1)).unwrap_err();
    assert!(one_more.contains("make too many descriptors"), "{one_more}");
}

/// The help of each command that reads a descriptor tells how many paths it may have.
#[test]
fn derived_the_help_tells_how_many_paths_a_descriptor_may_have() {
    let together = MOST_CHARACTERS_OF_ALL_PATHS.to_string();
    assert_eq!(PATHS_ALWAYS_ALLOWED, 10);
    let methods = [
        &methods::descriptors::METHODS[0],
        &methods::descriptors::METHODS[1],
        &methods::scan_coins::METHODS[0],
        &methods::scan_blocks::METHODS[0],
        &IMPORT_DESCRIPTORS,
    ];
    for method in methods {
        let is_told = method.summary.contains("ten at least") && method.summary.contains(&together);
        assert!(is_told, "{}: {}", method.name, method.summary);
    }
}
