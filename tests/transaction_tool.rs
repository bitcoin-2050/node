//! `bitcoin2050-tx` on known command lines: the output, the exit code and the error text.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

fn vectors_directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/command-lines")
}

/// The known command lines.
fn tx_vectors() -> Vec<Value> {
    let text = std::fs::read_to_string(vectors_directory().join("command-lines.json")).unwrap();
    let all: Vec<Value> = serde_json::from_str(&text).unwrap();
    all.into_iter()
        .filter(|vector| vector["exec"] == "./bitcoin-tx")
        .collect()
}

struct Outcome {
    stdout: String,
    stderr: String,
    exit_code: i32,
}

fn run_tool(arguments: &[String], stdin: &[u8], directory: &Path) -> Outcome {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bitcoin2050-tx"))
        .args(arguments)
        .current_dir(directory)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let output = child.wait_with_output().unwrap();
    Outcome {
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
        exit_code: output.status.code().unwrap(),
    }
}

/// The differences between a vector and the tool's outcome, none when it passes.
fn check_vector(vector: &Value) -> Vec<String> {
    let directory = vectors_directory();
    let arguments: Vec<String> = vector["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|word| word.as_str().unwrap().to_owned())
        .collect();
    let stdin = vector["input"].as_str().map_or_else(Vec::new, |name| {
        std::fs::read(directory.join(name)).unwrap()
    });
    let outcome = run_tool(&arguments, &stdin, &directory);
    let mut problems = Vec::new();
    let expected_code = vector["return_code"].as_i64().unwrap_or(0);
    if i64::from(outcome.exit_code) != expected_code {
        problems.push(format!(
            "exit code {} instead of {expected_code}",
            outcome.exit_code
        ));
    }
    if let Some(name) = vector["output_cmp"].as_str() {
        let expected = std::fs::read_to_string(directory.join(name)).unwrap();
        let is_json = Path::new(name)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("json"));
        let is_same = if is_json {
            serde_json::from_str::<Value>(&outcome.stdout).ok()
                == serde_json::from_str::<Value>(&expected).ok()
        } else {
            outcome.stdout.trim() == expected.trim()
        };
        if !is_same {
            problems.push(format!("output differs from {name}: {}", outcome.stdout));
        }
    }
    if let Some(error_text) = vector["error_txt"].as_str()
        && !outcome.stderr.contains(error_text)
    {
        problems.push(format!(
            "standard error {:?} lacks {error_text:?}",
            outcome.stderr
        ));
    }
    problems
}

fn failures_of(vectors: &[Value]) -> Vec<String> {
    let mut failures = Vec::new();
    for vector in vectors {
        let problems = check_vector(vector);
        if !problems.is_empty() {
            failures.push(format!("{}: {problems:?}", vector["description"]));
        }
    }
    failures
}

#[test]
fn passing_every_vector_that_succeeds_gives_its_output() {
    let vectors: Vec<Value> = tx_vectors()
        .into_iter()
        .filter(|vector| vector["return_code"].as_i64().unwrap_or(0) == 0)
        .collect();
    assert!(vectors.len() > 50, "{} succeeding vectors", vectors.len());
    assert_eq!(failures_of(&vectors), Vec::<String>::new());
}

#[test]
fn breaking_every_vector_that_fails_gives_its_text() {
    let vectors: Vec<Value> = tx_vectors()
        .into_iter()
        .filter(|vector| vector["return_code"].as_i64().unwrap_or(0) != 0)
        .collect();
    assert!(vectors.len() > 20, "{} failing vectors", vectors.len());
    assert_eq!(failures_of(&vectors), Vec::<String>::new());
}

#[test]
fn neutral_the_json_and_txid_outputs_describe_the_hex_output() {
    let directory = vectors_directory();
    let hex = std::fs::read_to_string(directory.join("txcreate2.hex")).unwrap();
    let words = |extra: &str| -> Vec<String> {
        let mut arguments: Vec<String> = Vec::new();
        if !extra.is_empty() {
            arguments.push(extra.to_owned());
        }
        arguments.push(hex.trim().to_owned());
        arguments
    };
    let json = run_tool(&words("-json"), b"", &directory);
    let decoded: Value = serde_json::from_str(&json.stdout).unwrap();
    assert_eq!(decoded["hex"], Value::String(hex.trim().to_owned()));
    let txid = run_tool(&words("-txid"), b"", &directory);
    assert_eq!(
        decoded["txid"],
        Value::String(txid.stdout.trim().to_owned())
    );
}

#[test]
fn inverse_standard_input_gives_the_same_transaction_as_the_argument() {
    let directory = vectors_directory();
    let hex = std::fs::read_to_string(directory.join("tx394b54bb.hex")).unwrap();
    let from_argument = run_tool(
        &[hex.trim().to_owned(), "delin=1".to_owned()],
        b"",
        &directory,
    );
    let from_stdin = run_tool(
        &["-".to_owned(), "delin=1".to_owned()],
        hex.as_bytes(),
        &directory,
    );
    assert_eq!(from_argument.exit_code, 0);
    assert_eq!(from_argument.stdout, from_stdin.stdout);
}

#[test]
fn derived_the_vectors_are_complete() {
    let vectors = tx_vectors();
    assert_eq!(vectors.len(), 102, "102 command lines are known");
    let notice = std::fs::read_to_string(vectors_directory().join("COPYING")).unwrap();
    assert!(notice.starts_with("The MIT License (MIT)"));
}
