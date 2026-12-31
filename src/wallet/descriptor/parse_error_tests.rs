//! Every way a descriptor's text is refused, with the message the wallet's commands answer.

use super::*;

/// The generator of secp256k1, in its three writings, and the private key 1 without compression.
const KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const UNCOMPRESSED_KEY: &str = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
const UNCOMPRESSED_WIF: &str = "91avARGdfge8E4tZfYLoxeJ5sGBdNJQH4kvjJoQFacbgwmaKkrx";
const COMPRESSED_WIF: &str = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";

fn extended_key() -> String {
    let seed: Vec<u8> = (0_u8..16).collect();
    ExtendedPrivateKey::from_seed(&seed)
        .unwrap()
        .to_public()
        .encode(ChainName::Regtest)
}

fn parsed(text: &str) -> Result<ParsedDescriptors, DescriptorError> {
    parse(text, ChainName::Regtest, ChecksumRequirement::Optional)
}

/// `count` times `key`, separated by commas.
fn repeated(key: &str, count: usize) -> String {
    vec![key; count].join(",")
}

/// Checks that each text is refused with its message.
fn check_messages(cases: &[(String, &str)]) {
    for (text, message) in cases {
        let refused = parsed(text).unwrap_err();
        assert_eq!(refused.to_string(), *message, "{text}");
    }
}

/// A function where it has no place.
#[test]
fn breaking_a_function_out_of_its_place_says_where_it_goes() {
    let inside_sh = |inside: &str| format!("sh({inside})");
    check_messages(&[
        (
            inside_sh(&format!("combo({KEY})")),
            "Can only have combo() at top level",
        ),
        (
            inside_sh(&format!("tr({KEY})")),
            "Can only have tr at top level",
        ),
        (
            inside_sh(&format!("rawtr({KEY})")),
            "Can only have rawtr at top level",
        ),
        (inside_sh("addr(any)"), "Can only have addr() at top level"),
        (inside_sh("raw(00)"), "Can only have raw() at top level"),
        (
            format!("wsh(wsh(pk({KEY})))"),
            "Can only have wsh() at top level or inside sh()",
        ),
        (
            format!("tr({KEY},multi(1,{KEY}))"),
            "Can only have multi/sortedmulti at top level, in sh(), or in wsh()",
        ),
        (
            format!("wsh(sortedmulti_a(1,{KEY}))"),
            "Can only have multi_a/sortedmulti_a inside tr()",
        ),
        ("wsh(any)".to_owned(), "A function is needed within P2WSH"),
    ]);
}

/// The counts of a multisig, at each limit and past it.
#[test]
fn breaking_a_multisig_past_a_limit_names_the_limit() {
    let sixteen_long_keys = repeated(KEY, 16);
    check_messages(&[
        (
            format!("multi(1,{})", repeated(KEY, 4)),
            "Cannot have 4 pubkeys in bare multisig; only at most 3 pubkeys",
        ),
        (
            format!("sh(multi(1,{sixteen_long_keys}))"),
            "P2SH script is too large, 547 bytes is larger than 520 bytes",
        ),
        (
            format!("wsh(multi(1,{}))", repeated(KEY, 21)),
            "Cannot have 21 keys in multisig; must have between 1 and 20 keys, inclusive",
        ),
        (
            "wsh(multi(1))".to_owned(),
            "Cannot have 0 keys in multisig; must have between 1 and 20 keys, inclusive",
        ),
        (
            format!("tr({KEY},multi_a(1,{}))", repeated(KEY, 1_000)),
            "Cannot have 1000 keys in multi_a; must have between 1 and 999 keys, inclusive",
        ),
        (
            format!("multi(a,{KEY})"),
            "Multi threshold 'a' is not valid",
        ),
        (
            format!("multi(1,{KEY}}}{{{KEY})"),
            "Multi: expected ',', got '}'",
        ),
        (
            "multi(1,nokey)".to_owned(),
            "Multi: key 'nokey' is not valid",
        ),
    ]);
    for text in [
        format!("multi(1,{})", repeated(KEY, 3)),
        format!("sh(multi(1,{}))", repeated(KEY, 15)),
        format!("wsh(multi(1,{}))", repeated(KEY, 20)),
        format!("tr({KEY},sortedmulti_a(1,{}))", repeated(KEY, 999)),
    ] {
        assert!(parsed(&text).is_ok(), "{text}");
    }
}

/// The tree of a `tr()`, one mark missing or too many.
#[test]
fn breaking_a_taproot_tree_with_a_mark_missing_says_which() {
    let leaf = format!("pk({KEY})");
    let nested = |depth: usize| {
        let opened = "{".repeat(depth);
        let closed = format!(",{leaf}}}").repeat(depth);
        format!("tr({KEY},{opened}{leaf}{closed})")
    };
    check_messages(&[
        (
            format!("tr({KEY},{{{leaf}}})"),
            "tr(): expected ',' after script expression",
        ),
        (
            format!("tr({KEY},{{{leaf},{leaf},{leaf}}})"),
            "tr(): expected '}' after script expression",
        ),
        (
            format!("tr({KEY},{leaf},{leaf})"),
            "tr(): expected ')' after script expression",
        ),
        (format!("tr({KEY}}}{{{leaf})"), "tr: expected ',', got '}'"),
        (nested(129), "tr() supports at most 128 nesting levels"),
        ("tr(nokey)".to_owned(), "tr(): key 'nokey' is not valid"),
        (
            "rawtr(nokey)".to_owned(),
            "rawtr(): key 'nokey' is not valid",
        ),
        (
            format!("rawtr({KEY},{KEY})"),
            "rawtr(): only one key expected.",
        ),
    ]);
    assert!(parsed(&nested(128)).is_ok());
}

/// A key's own text: its writing, its origin, its path.
#[test]
fn breaking_a_key_that_does_not_read_says_why() {
    let hybrid_key = format!("06{}", &UNCOMPRESSED_KEY[2..]);
    let extended = extended_key();
    check_messages(&[
        ("combo()".to_owned(), "combo(): No key provided"),
        (
            format!("pk({KEY} )"),
            "pk(): Key '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 ' is invalid due to whitespace",
        ),
        (
            format!("wpkh({UNCOMPRESSED_KEY})"),
            "wpkh(): Uncompressed keys are not allowed",
        ),
        (
            format!("wpkh({UNCOMPRESSED_WIF})"),
            "wpkh(): Uncompressed keys are not allowed",
        ),
        (
            format!("pk({hybrid_key})"),
            "pk(): Hybrid public keys are not allowed",
        ),
        (
            format!("pk([d34db33f]a]{KEY})"),
            "pk(): Multiple ']' characters found for a single pubkey",
        ),
        (
            format!("pk(d34db33f]{KEY})"),
            "pk(): Key origin start '[ character expected but not found, got 'd' instead",
        ),
        (
            format!("pk(]{KEY})"),
            "pk(): Key origin start '[ character expected but not found, got ']' instead",
        ),
        (
            format!("pk([d34db33g]{KEY})"),
            "pk(): Fingerprint 'd34db33g' is not hex",
        ),
        (
            format!("pkh([d34db33f/<0;1>]{extended})"),
            "pkh(): Key path value '<0;1>' specifies multipath in a section where multipath is not allowed",
        ),
        (
            format!("pkh({extended}/<0;1>/<2;3>)"),
            "pkh(): Multiple multipath key path specifiers found",
        ),
        (
            format!("pkh({extended}/<0>)"),
            "pkh(): Multipath key path specifiers must have at least two items",
        ),
    ]);
}

/// Two multipath keys of one descriptor have as many paths, or one of them has none.
#[test]
fn breaking_multipath_keys_of_different_lengths_are_refused() {
    let extended = extended_key();
    let (two_paths, three_paths) = (format!("{extended}/<0;1>"), format!("{extended}/<0;1;2>"));
    check_messages(&[
        (
            format!("multi(1,{two_paths},{three_paths})"),
            "multi(): Multipath derivation paths have mismatched lengths",
        ),
        (
            format!("tr({KEY},{{pk({two_paths}),pk({three_paths})}})"),
            "tr(): Multipath subscripts have mismatched lengths",
        ),
        (
            format!("tr({two_paths},pk({three_paths}))"),
            "tr(): Multipath internal key mismatches multipath subscripts lengths",
        ),
    ]);

    let repeated_internal_key = parsed(&format!("tr({KEY},pk({three_paths}))")).unwrap();
    let repeated_script = parsed(&format!("tr({three_paths},pk({KEY}))")).unwrap();
    assert_eq!(repeated_internal_key.descriptors.len(), 3);
    assert_eq!(repeated_script.descriptors.len(), 3);
}

/// Text after the descriptor, inside or outside a function, and a character no descriptor holds.
#[test]
fn breaking_text_left_over_is_refused() {
    check_messages(&[
        (format!("pk({KEY}),"), ""),
        (format!("sh(pk({KEY}),pk({KEY}))"), ""),
        ("raw(é)".to_owned(), "Invalid characters in payload"),
    ]);
}

/// Where uncompressed keys are allowed, the public writing and the private one give the same
/// script; a private key keeps its own form.
#[test]
fn neutral_an_uncompressed_key_is_allowed_outside_a_witness() {
    let public = parsed(&format!("sh(pk({UNCOMPRESSED_KEY}))")).unwrap();
    let private = parsed(&format!("sh(pk({UNCOMPRESSED_WIF}))")).unwrap();

    assert_eq!(public.descriptors, private.descriptors);
    assert_eq!(private.keys.len(), 1);
    assert!(parsed(&format!("wpkh({COMPRESSED_WIF})")).is_ok());
}

/// The mark of a hardened step is written back as it was read.
#[test]
fn inverse_each_hardened_mark_is_written_back_as_it_was_read() {
    let extended = extended_key();
    for step in ["*'", "*h", "1'/*'", "1h/*h"] {
        let text = format!("wpkh({extended}/{step})");
        let descriptor = parsed(&text).unwrap().descriptors.remove(0);

        assert_eq!(
            descriptor.to_string_public(ChainName::Regtest),
            format!("{text}#{}", descriptor_checksum(&text))
        );
    }
}

/// Capital hex digits write the same key as small ones.
#[test]
fn derived_hex_reads_in_both_cases() {
    let small = parsed(&format!("pk({KEY})")).unwrap();
    let capital = parsed(&format!("pk({})", KEY.to_uppercase())).unwrap();

    assert_eq!(small.descriptors, capital.descriptors);
    assert_eq!(hex_bytes("AbcF"), [0xab, 0xcf]);
}

/// A key in the hybrid form is refused for that form, before anybody asks whether its point is on the curve.
#[test]
fn breaking_a_hybrid_key_off_the_curve_is_refused_for_its_form() {
    let off_the_curve = format!("07{}", "ff".repeat(64));

    for text in [
        format!("pk({off_the_curve})"),
        format!("pkh({off_the_curve})"),
    ] {
        let refusal = parse(&text, ChainName::Regtest, ChecksumRequirement::Optional).unwrap_err();
        let expected = "Hybrid public keys are not allowed";
        assert!(refusal.message.ends_with(expected), "{}", refusal.message);
    }
}

/// The same bytes in the usual form are no key at all.
#[test]
fn neutral_an_uncompressed_key_off_the_curve_is_invalid() {
    let off_the_curve = format!("04{}", "ff".repeat(64));

    let text = format!("pk({off_the_curve})");
    let refusal = parse(&text, ChainName::Regtest, ChecksumRequirement::Optional).unwrap_err();

    let expected = format!("Pubkey '{off_the_curve}' is invalid");
    assert!(refusal.message.ends_with(&expected), "{}", refusal.message);
}
