//! What holds this repository together: the fuzz targets are under the same lints as the node, and
//! every one of them is declared.

use std::fs;
use std::path::{Path, PathBuf};

/// The five families of tests (`CONTRIBUTING.md`).
const FAMILIES: [&str; 5] = ["passing_", "breaking_", "neutral_", "inverse_", "derived_"];

/// Every Rust file of the node and of its tests, by its path in the repository, with its text.
fn rust_files() -> Vec<(PathBuf, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut folders = vec![root.join("src"), root.join("tests")];
    let mut files = Vec::new();
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let text = fs::read_to_string(&path).unwrap();
                files.push((path.strip_prefix(root).unwrap().to_path_buf(), text));
            }
        }
    }
    files
}

fn read(name: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(name)).unwrap()
}

/// The lines of one section of a manifest, comments aside.
fn section_of(manifest: &str, header: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut is_inside = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') && line.ends_with(']') {
            is_inside = line == header;
        } else if is_inside && !line.is_empty() && !line.starts_with('#') {
            lines.push(line.to_owned());
        }
    }
    lines
}

/// The manifest of the fuzz targets is read by nothing else here: one that does not name each file once would
/// stop them all.
#[test]
fn derived_every_fuzz_target_is_in_its_manifest_once() {
    let fuzz = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz");
    let manifest = fs::read_to_string(fuzz.join("Cargo.toml")).unwrap();
    let mut named: Vec<&str> = manifest
        .split("[[bin]]\n")
        .skip(1)
        .map(|target| target.lines().next().unwrap())
        .collect();
    named.sort_unstable();
    let mut expected: Vec<String> = fs::read_dir(fuzz.join("fuzz_targets"))
        .unwrap()
        .map(|file| {
            let path = file.unwrap().path();
            let name = path.file_stem().unwrap().to_str().unwrap();
            format!("name = \"{name}\"")
        })
        .collect();
    expected.sort_unstable();
    assert_eq!(named, expected);
}

#[test]
fn derived_the_fuzz_targets_are_under_the_lints_of_the_node() {
    let (node, fuzz) = (read("Cargo.toml"), read("fuzz/Cargo.toml"));
    for header in ["[lints.rust]", "[lints.clippy]"] {
        assert_ne!(section_of(&node, header), Vec::<String>::new());
        assert_eq!(section_of(&fuzz, header), section_of(&node, header));
    }
}

#[test]
fn derived_every_fuzz_target_is_declared() {
    let manifest = read("fuzz/Cargo.toml");
    let targets = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/fuzz_targets");
    for entry in fs::read_dir(targets).unwrap() {
        let file_name = entry.unwrap().file_name().into_string().unwrap();
        assert!(manifest.contains(&file_name), "{file_name}");
    }
}

/// The name of a test says what it proves, by its first word (`CONTRIBUTING.md`).
#[test]
fn derived_every_test_is_named_by_its_family() {
    let mut nameless = Vec::new();
    for (path, text) in rust_files() {
        let mut is_a_test = false;
        for line in text.lines().map(str::trim) {
            is_a_test |= line == "#[test]";
            let Some(name) = line.strip_prefix("fn ").filter(|_| is_a_test) else {
                continue;
            };
            is_a_test = false;
            if !FAMILIES.iter().any(|family| name.starts_with(family)) {
                nameless.push(format!("{}: {name}", path.display()));
            }
        }
    }

    assert_eq!(nameless, Vec::<String>::new());
}

/// One file takes, on Linux, a socket its parent opened, and lifts the ban on `unsafe` for it. The
/// ban must be one a file can lift, or the node does not compile there; no other file lifts it.
#[test]
fn derived_the_ban_on_unsafe_code_is_lifted_in_one_file_alone() {
    let mut lifting = rust_files();
    lifting.retain(|(path, text)| path.starts_with("src") && text.contains("unsafe_code"));

    let paths: Vec<_> = lifting.iter().map(|(path, _)| path.as_path()).collect();
    assert_eq!(paths, [Path::new("src/ipc/inherited_socket_linux.rs")]);
    let ban = "unsafe_code = \"deny\"".to_owned();
    assert!(section_of(&read("Cargo.toml"), "[lints.rust]").contains(&ban));
}

/// A test never opens the node to the network: it listens on this machine alone. One does, a few seconds, to
/// see where the node listens when nobody tells it (`tests/support/daemon.rs` refuses any other).
#[test]
fn derived_no_test_listens_beyond_this_machine() {
    let everywhere = [
        concat!("\"0.0.", "0.0:"),
        concat!("\"[:", ":]:"),
        concat!("bind((Ipv4Addr::", "UNSPECIFIED"),
        concat!("bind((Ipv6Addr::", "UNSPECIFIED"),
    ];
    let opening = concat!("Daemon::start_on_", "every_interface(");
    let mut opened_by = Vec::new();
    for (path, text) in rust_files() {
        if path.starts_with("tests") {
            for written in everywhere {
                assert!(!text.contains(written), "{}: {written}", path.display());
            }
            for _call in text.matches(opening) {
                opened_by.push(path.clone());
            }
        }
    }

    assert_eq!(opened_by, [Path::new("tests/through_tor.rs")]);
}

/// Nor does a test ask anything of the router of the network it runs on: a node that a test starts by itself says that it asks for no
/// port, or listens to nobody (`tests/support/daemon.rs` says it for the others).
#[test]
fn derived_no_test_asks_the_router_for_a_port() {
    const LINES_OF_A_START: usize = 12;
    let start = concat!("Command::new(env!(\"CARGO_BIN_EXE_", "bitcoin2050d\"))");
    let quiet = ["-natpmp=0", "-listen=0", "-connect="];
    let mut asking = Vec::new();
    for (path, text) in rust_files() {
        for (position, _) in text.match_indices(start) {
            let after = &text[position..];
            let arguments: Vec<&str> = after.lines().take(LINES_OF_A_START).collect();
            let arguments = arguments.join("\n");
            if !quiet.iter().any(|option| arguments.contains(option)) {
                asking.push(path.clone());
            }
        }
    }

    assert_eq!(asking, Vec::<PathBuf>::new());
}
