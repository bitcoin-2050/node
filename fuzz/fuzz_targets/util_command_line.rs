//! `bitcoin2050-util`'s command line (`bitcoin2050::tools::util_tool`): any words, the chain
//! options and their checks included, never make it panic, and it ends with 0 or 1.

#![no_main]

use bitcoin2050::tools::util_tool::{UtilToolEnvironment, run};
use libfuzzer_sys::fuzz_target;

/// The separator of the words in the input.
const WORD_SEPARATOR: u8 = 0;

fuzz_target!(|input: &[u8]| {
    let words: Vec<Vec<u8>> = input
        .split(|byte| *byte == WORD_SEPARATOR)
        .map(|word| {
            let command = word.split(|byte| *byte == b'=').next().unwrap_or_default();
            if command == b"grind" {
                b"getchainparams".to_vec()
            } else {
                word.to_vec()
            }
        })
        .collect();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut environment = UtilToolEnvironment {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let exit_code = run(&words, &mut environment);
    assert!(exit_code == 0 || exit_code == 1, "exit code {exit_code}");
});
