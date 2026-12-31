//! `wallet::descriptor::parse` on any text `importdescriptors` could be given: it never panics, and the descriptor found again from a script
//! gives that script.

#![no_main]

use bitcoin2050::chain::ChainName;
use bitcoin2050::wallet::descriptor::expand::ExpandedOutput;
use bitcoin2050::wallet::descriptor::infer::infer_descriptor;
use bitcoin2050::wallet::descriptor::{ChecksumRequirement, parse};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Ok(text) = std::str::from_utf8(input) else {
        return;
    };
    let Ok(parsed) = parse(text, ChainName::Regtest, ChecksumRequirement::Optional) else {
        return;
    };
    for descriptor in &parsed.descriptors {
        let public_text = descriptor.to_string_public(ChainName::Regtest);
        let reparsed = parse(
            &public_text,
            ChainName::Regtest,
            ChecksumRequirement::Required,
        );
        let reparsed_first = reparsed.map(|again| again.descriptors.into_iter().next());
        assert_eq!(
            reparsed_first,
            Ok(Some(descriptor.clone())),
            "public form reads back"
        );
        let (private_text, _) = descriptor.to_private_string(&parsed.keys, ChainName::Regtest);
        let private_reparsed = parse(
            &private_text,
            ChainName::Regtest,
            ChecksumRequirement::Required,
        );
        assert!(private_reparsed.is_ok(), "private form reads back");
        for position in 0..2 {
            // Either outcome is allowed: only a panic would be a fault.
            let expanded = descriptor.expand(position, Some(&parsed.keys), None);
            if let Ok((output, _)) = expanded {
                assert!(!output.script_pubkeys.is_empty(), "a script per position");
                for script in &output.script_pubkeys {
                    check_written_back(script, &output);
                }
            }
        }
    }
});

/// What is written for `script` with what is known behind it leads to the same script.
fn check_written_back(script: &[u8], known: &ExpandedOutput) {
    let Some(written) = infer_descriptor(script, known) else {
        return;
    };
    let read = parse(&written, ChainName::Regtest, ChecksumRequirement::Required);
    let again = read.map(|read| {
        let first = read.descriptors.first();
        let expanded = first.and_then(|descriptor| descriptor.expand(0, None, None).ok());
        expanded.is_some_and(|(output, _)| output.script_pubkeys.iter().any(|one| one == script))
    });
    assert_eq!(again, Ok(true), "{written}");
}
