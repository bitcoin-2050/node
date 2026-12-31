//! The words said to the program of a device, and what is made of its answers. The program is a shell
//! script that answers what the test wants and writes down what it was told.

#![allow(
    clippy::unwrap_used,
    reason = "tests: a failure is the test failure, with its location"
)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use super::*;

/// A program that answers `answer` to everything, and keeps what it was told in the file `told`.
struct FakeProgram {
    directory: PathBuf,
}

impl FakeProgram {
    fn answering(name: &str, script: &str) -> FakeProgram {
        let directory =
            crate::test_folders::own_folder().join(format!("signer-{}-{name}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let told = directory.join("told");
        let file = directory.join("program.sh");
        let text = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n{script}\n",
            told.display()
        );
        fs::write(&file, text).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        FakeProgram { directory }
    }

    fn program(&self) -> SignerProgram {
        let command = format!(
            "/bin/sh {} --model x",
            self.directory.join("program.sh").display()
        );
        SignerProgram::new(&command, ChainName::Regtest, Arc::default()).unwrap()
    }

    fn told(&self) -> String {
        fs::read_to_string(self.directory.join("told")).unwrap()
    }
}

impl Drop for FakeProgram {
    fn drop(&mut self) {
        // What stays of a failed test is of use to whoever reads it.
        if !std::thread::panicking() {
            fs::remove_dir_all(&self.directory).unwrap();
        }
    }
}

const ONE_DEVICE: &str = r#"echo '[{"fingerprint": "00000001", "model": "a_model"}]'"#;

fn signer_of(program: &FakeProgram) -> ExternalSigner {
    ExternalSigner {
        program: program.program(),
        fingerprint: "00000001".to_owned(),
        name: String::new(),
    }
}

#[test]
fn passing_the_devices_are_listed_each_once() {
    let program = FakeProgram::answering(
        "listed",
        r#"echo '[{"fingerprint": "00000001", "model": "a_model", "path": "usb"}, {"fingerprint": "00000001"}, {"fingerprint": "0A0b0c0d"}]'"#,
    );

    let signers = program.program().signers().unwrap();

    let shown: Vec<_> = signers
        .iter()
        .map(|signer| (signer.fingerprint.as_str(), signer.name.as_str()))
        .collect();
    assert_eq!(shown, [("00000001", "a_model"), ("0A0b0c0d", "")]);
    assert_eq!(program.told(), "--model x enumerate\n");
}

#[test]
fn breaking_a_list_that_is_not_one_says_what_is_wrong() {
    let cases = [
        (
            r"echo '{}'",
            "received invalid response, expected array of signers",
        ),
        (r#"echo '[{"error": "locked"}]'"#, "error: locked"),
        (r#"echo '[{"error": 7}]'"#, "error"),
        (
            r#"echo '[{"model": "x"}]'"#,
            "received invalid response, missing signer fingerprint",
        ),
        (
            r#"echo '[{"fingerprint": "0000000g"}]'"#,
            "received invalid fingerprint, must be 8 hex characters",
        ),
        (
            r#"echo '[{"fingerprint": "001"}]'"#,
            "received invalid fingerprint, must be 8 hex characters",
        ),
    ];
    for (position, (script, what)) in cases.iter().enumerate() {
        let program = FakeProgram::answering(&format!("wrong-{position}"), script);

        let refusal = program.program().signers().unwrap_err();

        let expected = format!("'{}' {what}", program.program().runner.command_line);
        assert_eq!(refusal.to_string(), expected);
    }
}

/// A program that is not there, that fails, or that says something else than JSON.
#[test]
fn breaking_a_program_that_does_not_answer_is_told_apart() {
    let missing =
        SignerProgram::new("/no/such/program", ChainName::Regtest, Arc::default()).unwrap();
    let not_found = missing.signers().unwrap_err();
    assert!(matches!(
        not_found,
        SignerError::Program(ProgramError::Failed {
            kind: std::io::ErrorKind::NotFound,
            ..
        })
    ));

    let failing = FakeProgram::answering("failing", "echo 'no device' >&2; echo '[]'; exit 3");
    let failure = failing.program().signers().unwrap_err().to_string();
    assert!(
        failure.ends_with(" enumerate) returned 3: no device\n"),
        "{failure}"
    );

    let talking = FakeProgram::answering("talking", "echo 'hello'; echo '[]'");
    let refusal = talking.program().signers().unwrap_err();
    assert_eq!(refusal.to_string(), "Unable to parse JSON: hello");
}

/// One device is asked, or none: which of several would be a guess.
#[test]
fn neutral_the_only_device_is_the_one_asked() {
    let one = FakeProgram::answering("one", ONE_DEVICE);
    assert_eq!(one.program().only_signer().unwrap().fingerprint, "00000001");

    let none = FakeProgram::answering("none", "echo '[]'");
    let refusal = none.program().only_signer().unwrap_err();
    assert_eq!(refusal, SignerError::NoneFound);

    let two = r#"echo '[{"fingerprint": "00000001"}, {"fingerprint": "00000002"}]'"#;
    let several = FakeProgram::answering("several", two);
    let too_many = several.program().only_signer().unwrap_err();
    assert_eq!(too_many, SignerError::SeveralFound);
}

/// The address shown must be the one that is asked: the screen is what the owner trusts.
#[test]
fn breaking_a_device_that_shows_another_address_is_not_believed() {
    let program = FakeProgram::answering("shows", r#"echo '{"address": "somewhere"}'"#);
    let signer = signer_of(&program);

    assert_eq!(signer.display_address("wpkh(key)#sum", "somewhere"), Ok(()));
    assert_eq!(
        signer.display_address("wpkh(key)#sum", "elsewhere"),
        Err(SignerError::AnotherAddress {
            shown: "somewhere".to_owned()
        })
    );
    let told =
        "--model x --fingerprint 00000001 --chain regtest displayaddress --desc wpkh(key)#sum\n";
    assert_eq!(program.told(), told.repeat(2));
}

/// The PSBT goes by the standard input, whatever its size, and comes back by the standard output.
#[test]
fn inverse_a_long_request_is_told_whole_and_its_answer_read_whole() {
    let script = r#"read verb psbt; echo "{\"psbt\": \"$psbt$psbt\"}""#;
    let program = FakeProgram::answering("signs", script);
    let long_text = "cHNidP8B".repeat(60_000);

    let signed = signer_of(&program).sign(&long_text).unwrap();

    assert_eq!(signed, long_text.repeat(2));
    let told = "--model x --stdin --fingerprint 00000001 --chain regtest\n";
    assert_eq!(program.told(), told);
}

/// A program that reads nothing of what it is told, and one that writes more than its answer: neither
/// holds the node.
#[test]
fn derived_a_program_that_does_not_listen_or_says_too_much_ends_all_the_same() {
    let deaf = FakeProgram::answering("deaf", r#"echo '{"error": "refused"}'"#);
    let refusal = signer_of(&deaf).sign(&"x".repeat(1 << 20)).unwrap_err();
    assert_eq!(refusal.to_string(), "refused");

    let script = r#"echo '{"psbt": "signed"}'; yes complaint | head -n 100000 >&2; yes more | head -n 100000"#;
    let talkative = FakeProgram::answering("talkative", script);
    assert_eq!(signer_of(&talkative).sign("psbt"), Ok("signed".to_owned()));
}

/// A program is a stranger: what it answers may be anything, and of any length.
#[test]
fn breaking_an_answer_that_is_nonsense_or_too_long_is_refused() {
    let refusal_of = |name: &str, script: &str| {
        let program = FakeProgram::answering(name, script);
        program.program().signers().unwrap_err()
    };

    let binary = refusal_of("binary", r"printf '\377\376\000[]\n'");
    assert!(matches!(
        binary,
        SignerError::Program(ProgramError::NotJson { .. })
    ));
    let cut = refusal_of("cut", r#"printf '[{"fingerprint": "00000001"'"#);
    assert!(matches!(
        cut,
        SignerError::Program(ProgramError::NotJson { .. })
    ));
    let chatty = refusal_of("chatty", "head -c 100000 /dev/zero | tr '\\0' 'a'");
    let SignerError::Program(ProgramError::NotJson { answer }) = chatty else {
        panic!("{chatty:?}");
    };
    assert_eq!(answer.len(), 1_000);
    let endless = refusal_of("endless", "head -c 67200000 /dev/zero | tr '\\0' '['");
    let SignerError::Program(ProgramError::Failed { kind, .. }) = endless else {
        panic!("{endless:?}");
    };
    assert_eq!(kind, std::io::ErrorKind::FileTooLarge);
}

/// A device left on a table for ever holds neither the call nor the node: not even when what never
/// answers is a program that the program started.
#[test]
fn breaking_a_program_that_never_answers_is_ended() {
    for (name, script) in [("silent", "exec sleep 600"), ("silent-child", "sleep 600")] {
        let silent = FakeProgram::answering(name, script);
        let mut program = silent.program();
        program.runner.patience = Duration::from_millis(300);
        let started = crate::clock::Instant::now();

        let refusal = program.signers().unwrap_err();

        let SignerError::Program(ProgramError::Failed { kind, .. }) = refusal else {
            panic!("{refusal:?}");
        };
        assert_eq!(kind, std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(60));
    }
}

/// A node that stops waits for no button.
#[test]
fn inverse_a_node_that_stops_waits_for_no_program() {
    let silent = FakeProgram::answering("stopping", "exec sleep 600");
    let program = silent.program();
    program
        .runner
        .is_stopping
        .store(true, std::sync::atomic::Ordering::Release);

    let refusal = program.signers().unwrap_err();

    let SignerError::Program(ProgramError::Failed { kind, .. }) = refusal else {
        panic!("{refusal:?}");
    };
    assert_eq!(kind, std::io::ErrorKind::Interrupted);
}

/// What comes from a payment or from the network is one argument, whatever it holds: no shell reads it.
#[test]
fn derived_what_is_told_to_a_program_is_never_a_command() {
    let program = FakeProgram::answering("argument", r#"echo '{"address": "moon"}'"#);
    let trap = program.directory.join("trap");
    let hostile = format!(
        "wpkh(x); touch {0} $(touch {0}) `touch {0}`\n--chain main",
        trap.display()
    );

    signer_of(&program)
        .display_address(&hostile, "moon")
        .unwrap();

    assert!(!trap.exists());
    assert!(program.told().contains(&format!("--desc {hostile}")));
}
