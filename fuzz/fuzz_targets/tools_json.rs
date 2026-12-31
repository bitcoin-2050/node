//! The JSON reader of the programs on any bytes a server's reply or a command-line argument could
//! hold: it never panics.

#![no_main]

use bitcoin2050::tools::univalue::parse;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Some(value) = parse(input) else {
        return;
    };
    let compact = value.write_compact();
    let reread = parse(&compact);
    assert_eq!(reread.as_ref(), Some(&value), "the compact text reads back");
    let pretty = value.write_pretty(2);
    assert_eq!(
        parse(&pretty).as_ref(),
        Some(&value),
        "the indented text reads back"
    );
    if let Some(again) = reread {
        assert_eq!(
            again.write_compact(),
            compact,
            "compact writing is a fixed point"
        );
    }
});
