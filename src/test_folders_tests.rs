//! The folder of a test goes with the test, and every test takes its folder there.

use std::path::{Path, PathBuf};
use std::{fs, thread};

use crate::test_folders::own_folder;

/// What a test leaves in its folder, on a thread as each test has, and how the test ends.
fn folder_of_a_test(ends: fn()) -> PathBuf {
    let (telling, told) = std::sync::mpsc::channel();
    let test = thread::spawn(move || {
        let folder = own_folder();
        assert_eq!(own_folder(), folder);
        fs::create_dir_all(folder.join("a/b")).unwrap();
        fs::write(folder.join("a/b/file"), "left").unwrap();
        telling.send(folder).unwrap();
        ends();
    });
    let folder = told.recv().unwrap();
    // It may have failed: that is one of the two ways.
    test.join().ok();
    folder
}

#[test]
fn passing_the_folder_of_a_test_goes_with_it() {
    assert!(!folder_of_a_test(|| {}).exists());
}

#[test]
fn breaking_a_test_that_fails_leaves_nothing_either() {
    assert!(!folder_of_a_test(|| panic!("a test that fails, on purpose")).exists());
}

#[test]
fn neutral_two_tests_have_a_folder_each() {
    let mine = own_folder();
    let other = thread::spawn(own_folder).join().unwrap();

    assert_ne!(mine, other);
    assert!(mine.exists());
}

/// The two files that name what the others may not ask for.
const FILES_OF_THE_RULE: [&str; 2] = ["test_folders.rs", "test_folders_tests.rs"];

/// The rule is kept by all: a test that made a folder beside this one would leave it there one day.
#[test]
fn derived_no_other_test_asks_for_the_temporary_folder() {
    let package = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut asking = Vec::new();
    for folder in ["src", "tests", "benches"] {
        files_that_ask(&package.join(folder), &mut asking);
    }

    assert_eq!(asking, Vec::<PathBuf>::new());
}

fn files_that_ask(folder: &Path, asking: &mut Vec<PathBuf>) {
    // A package may have no benches.
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_that_ask(&path, asking);
            continue;
        }
        let is_of_the_rule = FILES_OF_THE_RULE.iter().any(|file| path.ends_with(file));
        let is_code = path.extension().is_some_and(|extension| extension == "rs");
        if is_code && !is_of_the_rule && fs::read_to_string(&path).unwrap().contains("temp_dir()") {
            asking.push(path);
        }
    }
}
