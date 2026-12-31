//! Tests of `bitcoin2050`, in the five families, with a played system that records each `exec`
//! attempt.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use super::{System, run};

/// A system whose files exist only where the test says, and whose `exec` records the attempt and
/// fails with "not found" unless the program is in `runnable`.
#[derive(Default)]
struct PlayedSystem {
    path_variable: Option<String>,
    regular_files: Vec<PathBuf>,
    runnable: Vec<PathBuf>,
    attempts: RefCell<Vec<(PathBuf, Vec<String>)>>,
}

impl System for PlayedSystem {
    fn path_variable(&self) -> Option<String> {
        self.path_variable.clone()
    }

    fn is_regular_file(&self, path: &Path) -> bool {
        self.regular_files.iter().any(|file| file == path)
    }

    fn canonical(&self, path: &Path) -> Option<PathBuf> {
        Some(path.to_path_buf())
    }

    fn exec(&self, program: &Path, arguments: &[Vec<u8>]) -> std::io::Error {
        let shown: Vec<String> = arguments
            .iter()
            .map(|word| String::from_utf8_lossy(word).into_owned())
            .collect();
        self.attempts
            .borrow_mut()
            .push((program.to_path_buf(), shown));
        if self.runnable.iter().any(|runnable| runnable == program) {
            return std::io::Error::other("replaced the process");
        }
        std::io::Error::from_raw_os_error(2)
    }
}

fn words(texts: &[&str]) -> Vec<Vec<u8>> {
    texts.iter().map(|text| text.as_bytes().to_vec()).collect()
}

#[test]
fn passing_rpc_starts_the_cli_with_named_parameters_from_libexec() {
    let system = PlayedSystem {
        runnable: vec![PathBuf::from("/opt/b/libexec/bitcoin2050-cli")],
        ..PlayedSystem::default()
    };
    run(
        &system,
        Path::new("/opt/b/bin/bitcoin2050"),
        &words(&["rpc", "getblockcount"]),
    );
    let attempts = system.attempts.borrow();
    assert_eq!(attempts[0].0, Path::new("/opt/b/libexec/bitcoin2050-cli"));
    assert_eq!(
        attempts[0].1,
        vec!["-named".to_owned(), "getblockcount".to_owned()]
    );
}

#[test]
fn breaking_an_unknown_option_or_command_gets_the_error() {
    let system = PlayedSystem::default();
    let (code, _, error) = run(&system, Path::new("./bitcoin2050"), &words(&["-x"]));
    assert_eq!(
        (code, error.as_str()),
        (
            1,
            "Error: Unknown option: -x\nTry './bitcoin2050 --help' for more information.\n"
        )
    );
    let (_, _, unknown) = run(&system, Path::new("./bitcoin2050"), &words(&["frob"]));
    assert_eq!(
        unknown,
        "Error: Unrecognized command: 'frob'\nTry './bitcoin2050 --help' for more information.\n"
    );
}

#[test]
fn breaking_a_missing_program_gives_the_error_of_the_system() {
    let system = PlayedSystem::default();
    let (code, _, error) = run(
        &system,
        Path::new("/somewhere/bitcoin2050"),
        &words(&["util", "grind"]),
    );
    assert_eq!(code, 1);
    let program = Path::new("/somewhere").join("bitcoin2050-util");
    let reason = if cfg!(windows) {
        "The system cannot find the file specified."
    } else {
        "No such file or directory"
    };
    assert_eq!(
        error,
        format!(
            "Error: execvp failed to execute '{}': {reason}\nTry '/somewhere/bitcoin2050 --help' for more information.\n",
            program.display()
        )
    );
}

#[test]
fn neutral_options_after_the_command_and_empty_words_before_it_pass_through() {
    let system = PlayedSystem {
        runnable: vec![PathBuf::from("/d/bitcoin2050-tx")],
        ..PlayedSystem::default()
    };
    run(
        &system,
        Path::new("/d/bitcoin2050"),
        &words(&["", "tx", "-create", "-v"]),
    );
    assert_eq!(
        system.attempts.borrow()[0].1,
        vec!["-create".to_owned(), "-v".to_owned()]
    );
}

#[test]
fn inverse_multiprocess_and_monolithic_choose_opposite_programs() {
    let system = PlayedSystem::default();
    run(
        &system,
        Path::new("/d/bitcoin2050"),
        &words(&["-m", "node"]),
    );
    run(
        &system,
        Path::new("/d/bitcoin2050"),
        &words(&["-M", "node", "-ipcbind=unix"]),
    );
    run(
        &system,
        Path::new("/d/bitcoin2050"),
        &words(&["node", "--ipcconnect=unix"]),
    );
    let attempts = system.attempts.borrow();
    assert_eq!(attempts[0].0, Path::new("/d/bitcoin2050-node"));
    assert_eq!(attempts[1].0, Path::new("/d/bitcoin2050d"));
    assert_eq!(attempts[2].0, Path::new("/d/bitcoin2050-node"));
}

#[test]
fn derived_the_help_the_version_and_the_search_order_are_as_expected() {
    let system = PlayedSystem {
        path_variable: Some("/usr/bin:/opt/x/bin".to_owned()),
        regular_files: vec![PathBuf::from("/opt/x/bin/bitcoin2050")],
        ..PlayedSystem::default()
    };
    let (code, help, _) = run(&system, Path::new("bitcoin2050"), &[]);
    assert_eq!(code, 1);
    assert!(help.starts_with("Usage: bitcoin2050 [OPTIONS] COMMAND...\n"));
    let (asked_code, asked_help, _) = run(&system, Path::new("bitcoin2050"), &words(&["help"]));
    assert_eq!((asked_code, asked_help), (0, help));
    let (_, version, _) = run(&system, Path::new("bitcoin2050"), &words(&["-v"]));
    assert!(version.starts_with(&format!(
        "Bitcoin 2050 version v{}\n",
        env!("CARGO_PKG_VERSION")
    )));
    run(
        &system,
        Path::new("bitcoin2050"),
        &words(&["wallet", "info"]),
    );
    let attempts = system.attempts.borrow();
    let tried: Vec<&Path> = attempts
        .iter()
        .map(|(program, _)| program.as_path())
        .collect();
    assert_eq!(
        tried,
        vec![
            Path::new("/opt/x/libexec/bitcoin2050-wallet"),
            Path::new("/opt/x/bin/bitcoin2050-wallet"),
            Path::new("bitcoin2050-wallet")
        ]
    );
}

/// The help names the programs built with the wrapper, and every one of them.
#[test]
fn derived_the_help_names_the_programs_that_exist() {
    let (_, help, _) = run(
        &PlayedSystem::default(),
        Path::new("bitcoin2050"),
        &words(&["help"]),
    );
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/bin");
    let mut built: Vec<String> = std::fs::read_dir(sources)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| path.file_stem().unwrap().to_str().unwrap().to_owned())
        .collect();
    built.sort();

    let is_letter = |letter: char| letter.is_ascii_alphanumeric() || letter == '-';
    let mut named: Vec<String> = help
        .split(|letter| !is_letter(letter))
        .filter(|word| word.starts_with("bitcoin2050"))
        .map(str::to_owned)
        .collect();
    named.sort();
    named.dedup();

    assert_eq!(named, built);
}

mod configuration_multiprocess {
    use std::path::PathBuf;

    use super::super::configuration_names_multiprocess;

    fn data_directory_with(name: &str, configuration: &str) -> PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("bitcoin2050-wrapper-{name}-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&directory));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("bitcoin.conf"), configuration).unwrap();
        directory
    }

    fn datadir_argument(directory: &std::path::Path) -> Vec<u8> {
        format!("-datadir={}", directory.display()).into_bytes()
    }

    #[test]
    fn passing_ipcbind_in_the_configuration_chooses_the_multiprocess_daemon() {
        let directory = data_directory_with("bind", "ipcbind=unix\n");

        let chosen = configuration_names_multiprocess(&[datadir_argument(&directory)], None);

        assert!(chosen);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn breaking_a_configuration_file_that_cannot_be_opened_names_nothing() {
        let directory = data_directory_with("missing", "");
        let arguments = vec![datadir_argument(&directory), b"-conf=absent.conf".to_vec()];

        assert!(!configuration_names_multiprocess(&arguments, None));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn neutral_a_configuration_without_ipc_options_keeps_the_daemon() {
        let directory = data_directory_with("plain", "server=1\nrpcport=18443\n");

        assert!(!configuration_names_multiprocess(
            &[datadir_argument(&directory)],
            None
        ));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn inverse_an_ipc_option_in_another_network_s_section_names_nothing() {
        let directory = data_directory_with("section", "[regtest]\nipcbind=unix\n");

        assert!(!configuration_names_multiprocess(
            &[datadir_argument(&directory)],
            None
        ));
        let regtest = vec![datadir_argument(&directory), b"-regtest".to_vec()];
        assert!(configuration_names_multiprocess(&regtest, None));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn derived_other_arguments_are_left_to_the_program_without_an_error() {
        let directory = data_directory_with("others", "ipcconnect=unix\n");
        let arguments = vec![
            datadir_argument(&directory),
            b"-printtoconsole".to_vec(),
            b"-dbcache=300".to_vec(),
        ];

        assert!(configuration_names_multiprocess(&arguments, None));
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
