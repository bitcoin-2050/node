//! The name of a wallet is also where it is kept: a place inside the wallets' folder, or an absolute path. A name with a
//! detour in it is refused. Other nodes take two names of one place all the same, a separator at the end or an absolute
//! path: whoever asks whether two names are one wallet compares their places (`WalletContext::is_same_place`).

use std::path::{Path, is_separator};

const HERE: &str = ".";
const ABOVE: &str = "..";

const NOT_NORMALIZED: &str = "Wallet name given as a path must be normalized";
const OUTSIDE_THE_FOLDER: &str = "Wallet name given as a relative path cannot begin with ./ or ../, for wallets not in the walletdir, please use an absolute path.";
const ROOT_ITSELF: &str = "Wallet name cannot be the root path";

/// Whether `name` says where a wallet is without a detour.
///
/// # Errors
///
/// Why it does not.
pub(super) fn check_wallet_name(name: &str) -> Result<(), &'static str> {
    if !is_normalized(name) {
        return Err(NOT_NORMALIZED);
    }
    let first = name.split(is_separator).next();
    if matches!(first, Some(HERE | ABOVE)) {
        return Err(OUTSIDE_THE_FOLDER);
    }
    let path = Path::new(name);
    let is_a_root = path.has_root() || path.is_absolute();
    if is_a_root && path.parent().is_none() {
        return Err(ROOT_ITSELF);
    }
    Ok(())
}

/// Whether a wallet can be at `wallet_path`, where `name` leads from `wallets_directory`: in a folder, there or to come, by a link to it if need be. The file
/// of a wallet of other days is left to who reads it.
///
/// # Errors
///
/// Why it cannot, in the words of other nodes.
pub(crate) fn check_wallet_place(
    name: &str,
    wallets_directory: &Path,
    wallet_path: &Path,
) -> Result<(), String> {
    let is_accepted = match std::fs::symlink_metadata(wallet_path) {
        Err(_) => true,
        Ok(metadata) if metadata.is_dir() => true,
        Ok(metadata) if metadata.file_type().is_symlink() => wallet_path.is_dir(),
        Ok(metadata) => metadata.is_file() && !name.contains(is_separator),
    };
    if is_accepted {
        return Ok(());
    }
    Err(format!(
        "Invalid -wallet path '{name}'. -wallet path should point to a directory where wallet.dat and database/log.?????????? files can be stored, a location where such a directory could be created, or (for backwards compatibility) the name of an existing data file in -walletdir ({})",
        quoted(&wallets_directory.display().to_string())
    ))
}

/// The text in double quotes, a `&` before each `"` and each `&` of it, as other nodes write a path: the `\` of one of Windows stays single.
fn quoted(text: &str) -> String {
    let mut output = String::from("\"");
    for character in text.chars() {
        if character == '"' || character == '&' {
            output.push('&');
        }
        output.push(character);
    }
    output.push('"');
    output
}

/// Whether nothing of `name` can be left out: no `.` in it, and no `..` but those it starts with.
fn is_normalized(name: &str) -> bool {
    if name == HERE {
        return true;
    }
    let parts: Vec<&str> = name.split(is_separator).collect();
    let above_count = parts.iter().take_while(|part| **part == ABOVE).count();
    let below = parts.get(above_count..).unwrap_or_default();
    // After anything else, `..` takes back what came before it.
    let has_a_detour = below.contains(&HERE) || below.contains(&ABOVE);
    let ends_above_with_a_separator = above_count > 0 && below == [""];
    !has_a_detour && !ends_above_with_a_separator
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The words of a refusal hold the path as it is, that of Windows too: only what would end the quotes, or stand for something else in them, is marked.
    #[test]
    fn derived_a_path_is_quoted_as_other_nodes_write_it() {
        let cases = [
            (r"C:\node\wallets", r#""C:\node\wallets""#),
            ("/node/wallets", r#""/node/wallets""#),
            (r#"/a"b&c"#, r#""/a&"b&&c""#),
        ];
        for (path, expected) in cases {
            assert_eq!(quoted(path), expected);
        }
    }

    #[test]
    fn passing_a_name_a_place_in_the_folder_and_an_absolute_path_are_names() {
        for name in [
            "savings",
            "deeper/inside",
            "/elsewhere/savings",
            "a.b",
            "..savings",
            "x/",
        ] {
            assert_eq!(check_wallet_name(name), Ok(()), "{name}");
        }
    }

    #[test]
    fn breaking_a_place_written_the_long_way_is_refused() {
        for name in [
            "bad/./path",
            "bad/../path",
            "/bad/./path",
            "/bad/../path",
            "../",
            "./",
            "./wallet",
            "../wallets/../wallets/wallet",
            "bad/..",
            "/..",
        ] {
            assert_eq!(check_wallet_name(name), Err(NOT_NORMALIZED), "{name}");
        }
    }

    #[test]
    fn breaking_a_place_outside_the_folder_is_refused() {
        for name in ["../wallets/wallet", "../../wallet", "..", "."] {
            assert_eq!(check_wallet_name(name), Err(OUTSIDE_THE_FOLDER), "{name}");
        }
    }

    #[test]
    fn breaking_the_root_is_no_wallet() {
        assert_eq!(check_wallet_name("/"), Err(ROOT_ITSELF));
    }

    /// The empty name is that of the wallet kept in the folder itself: who makes one refuses it for a reason of its own.
    #[test]
    fn neutral_the_empty_name_is_left_to_its_reader() {
        assert_eq!(check_wallet_name(""), Ok(()));
    }

    /// A link leads to a wallet when a folder is at its end, and to none when it is a file: nobody would find the wallet beside it.
    #[cfg(unix)]
    #[test]
    fn breaking_a_link_to_a_file_is_the_place_of_no_wallet() {
        let folder = crate::test_folders::own_folder().join("wallet-places");
        std::fs::remove_dir_all(&folder).ok();
        std::fs::create_dir_all(folder.join("savings")).unwrap();
        std::fs::write(folder.join("old.dat"), "").unwrap();
        for (target, link) in [("savings", "to-savings"), ("old.dat", "to-a-file")] {
            std::os::unix::fs::symlink(target, folder.join(link)).unwrap();
        }
        let checked = |name: &str| check_wallet_place(name, &folder, &folder.join(name));

        let refused = checked("to-a-file").unwrap_err();

        assert!(
            refused.starts_with("Invalid -wallet path 'to-a-file'. "),
            "{refused}"
        );
        let where_they_are = format!("in -walletdir (\"{}\")", folder.display());
        assert!(refused.ends_with(&where_they_are), "{refused}");
        for name in ["savings", "to-savings", "old.dat", "to-come"] {
            assert_eq!(checked(name), Ok(()), "{name}");
        }
    }
}
