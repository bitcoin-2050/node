//! Where the wallets are, as nodes check it when they start: a directory that is there, given from the root, whatever slashes end its name.
//! Where these cases come from is in the `NOTICE` file at the root.

use std::path::{MAIN_SEPARATOR_STR, Path, PathBuf};

use super::WalletContext;
use crate::chain::ChainName;
use crate::wallet::options::WalletOptions;

/// A directory of data of its own, removed at the end.
struct DataDirectory(PathBuf);

impl DataDirectory {
    fn new(name: &str) -> DataDirectory {
        let number = std::process::id();
        let path = crate::test_folders::own_folder().join(format!("wallets-place-{name}-{number}"));
        std::fs::create_dir_all(path.join("wallets")).unwrap();
        std::fs::create_dir_all(path.join("my_wallets")).unwrap();
        std::fs::write(path.join("not_a_directory.dat"), b"").unwrap();
        DataDirectory(path)
    }

    /// Where the wallets go when `given` is asked for.
    fn place_for(&self, given: Option<&Path>) -> Result<PathBuf, String> {
        let options = WalletOptions::default();
        let context = WalletContext::new(ChainName::Regtest, &self.0, given, options)?;
        Ok(context.wallet_directory())
    }
}

impl Drop for DataDirectory {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            eprintln!("{} stays: {error}", self.0.display());
        }
    }
}

/// The same text, not only the same place: it is shown, and part of the messages.
#[test]
fn neutral_the_slashes_after_the_place_of_the_wallets_are_not_kept() {
    let data = DataDirectory::new("slashes");
    let usual = data.0.join("wallets");
    let own = data.0.join("my_wallets");
    assert_eq!(data.place_for(None), Ok(usual.clone()));
    for (given, slashes) in [(&usual, 0), (&own, 0), (&usual, 1), (&usual, 2)] {
        let mut text = given.clone().into_os_string();
        text.push(MAIN_SEPARATOR_STR.repeat(slashes));
        let place = data.place_for(Some(Path::new(&text))).unwrap();
        assert_eq!(place.as_os_str(), given.as_os_str());
    }
}

#[test]
fn breaking_a_place_that_is_no_directory_from_the_root_is_refused() {
    let data = DataDirectory::new("refused");
    let nowhere = data.0.join("path_does_not_exist");
    let file = data.0.join("not_a_directory.dat");
    let relative = PathBuf::from("src");
    let cases = [
        (nowhere, "does not exist"),
        (file, "is not a directory"),
        (relative, "is a relative path"),
    ];
    for (given, reason) in cases {
        let expected = format!("Specified -walletdir \"{}\" {reason}", given.display());
        assert_eq!(data.place_for(Some(&given)), Err(expected));
    }
}
