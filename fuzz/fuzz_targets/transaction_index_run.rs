//! A run of the transaction index as the node opens it at the start
//! (`bitcoin2050::transaction_index::runs::Run::open`) on any bytes the file could hold: it never
//! panics.

#![no_main]

use std::path::PathBuf;
use std::sync::OnceLock;

use bitcoin2050::transaction_index::runs::{Run, run_file_name, run_length_bytes};
use libfuzzer_sys::fuzz_target;

/// The run file this process writes each input to.
fn run_path() -> &'static PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let directory = std::env::temp_dir().join(format!(
            "bitcoin2050-fuzz-txindex-run-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).expect("the fuzzer's own directory");
        directory.join(run_file_name(1))
    })
}

fuzz_target!(|input: &[u8]| {
    let path = run_path();
    std::fs::write(path, input).expect("the fuzzer's own file");
    let Ok(run) = Run::open(path, 1) else {
        return;
    };
    let announced = run_length_bytes(run.header().record_count);
    assert_eq!(
        u64::try_from(input.len()).ok(),
        Some(announced),
        "an opened run has the announced length"
    );
    let mut probe_keys = vec![0, u64::MAX];
    for chunk in input.as_chunks::<8>().0.iter().take(16) {
        probe_keys.push(u64::from_be_bytes(*chunk));
    }
    for key in probe_keys {
        let Ok(records) = run.records_with_key(key) else {
            continue;
        };
        assert!(
            records.iter().all(|record| record.key == key),
            "a lookup gives only records of its key"
        );
    }
});
