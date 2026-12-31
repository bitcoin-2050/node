//! Paths: a path option normalized by its text alone, without its trailing slash, made absolute by joining the working directory without touching `.` or `..`,
//! and the data directory at the place under the node's own name.

use std::path::{Path, PathBuf};

use super::ArgsManager;
use super::settings::SettingValue;
use crate::settings::data_directory::{Platform, default_data_directory, network_subdirectory};

/// The root the node falls back to when `HOME` is unset or empty.
const FALLBACK_HOME: &str = "/";

/// A path from the bytes of an option: the bytes themselves on Unix.
#[must_use]
pub fn path_from_bytes(bytes: &[u8]) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
    }
}

/// The length of a drive: its letter and `:`.
const DRIVE_LENGTH: usize = 2;

/// How a system writes its paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathStyle {
    /// Separated by `/`, and nothing stands before the root.
    Posix,
    /// Separated by `\`, with `/` read as the same; a drive (`C:`) or a server (`\\server`) may stand before the root.
    Windows,
}

impl PathStyle {
    /// The style of the system the program was built for.
    #[must_use]
    pub const fn current() -> PathStyle {
        if cfg!(windows) {
            PathStyle::Windows
        } else {
            PathStyle::Posix
        }
    }

    const fn separator(self) -> &'static str {
        match self {
            PathStyle::Posix => "/",
            PathStyle::Windows => "\\",
        }
    }

    /// Whether `letter` stands between two names.
    #[must_use]
    pub fn is_separator(self, letter: char) -> bool {
        letter == '/' || (self == PathStyle::Windows && letter == '\\')
    }

    /// `text` with the separators that the system writes.
    #[must_use]
    pub fn with_its_separators(self, text: &str) -> String {
        match self {
            PathStyle::Posix => text.to_owned(),
            PathStyle::Windows => text.replace('/', self.separator()),
        }
    }

    /// `text` cut after its drive or its server: the first part is empty when it names none.
    fn split_root_name(self, text: &str) -> (&str, &str) {
        if self == PathStyle::Posix {
            return ("", text);
        }
        let starts_with_a_letter = text.starts_with(|letter: char| letter.is_ascii_alphabetic());
        let root_name_length = if starts_with_a_letter && text.get(1..2) == Some(":") {
            DRIVE_LENGTH
        } else {
            self.server_length(text)
        };
        text.split_at_checked(root_name_length)
            .unwrap_or(("", text))
    }

    /// The length of the server that `text` starts with, its two separators included: 0 without one.
    fn server_length(self, text: &str) -> usize {
        let is_separator = |letter| self.is_separator(letter);
        let after_two_separators = text
            .strip_prefix(is_separator)
            .and_then(|after_one| after_one.strip_prefix(is_separator));
        let Some(after_two_separators) = after_two_separators else {
            return 0;
        };
        let name_length = after_two_separators
            .find(is_separator)
            .unwrap_or(after_two_separators.len());
        if name_length == 0 {
            return 0;
        }
        text.len() - after_two_separators.len() + name_length
    }

    /// Whether the normalized path `normal` is a root and nothing below it: `/`, `C:\` or `C:`.
    #[must_use]
    pub fn is_root_alone(self, normal: &str) -> bool {
        let (root_name, below) = self.split_root_name(normal);
        below == self.separator() || (below.is_empty() && !root_name.is_empty())
    }
}

/// What a part of a path is, as `lexically_normal` classifies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PartKind {
    Root,
    Filename,
    DotDot,
}

/// The path's text normalized as `lexically_normal` does it on this system: separators collapsed and written as the
/// system writes them, `.` removed, `name/..` removed, `..` under the root removed, a trailing separator kept after a
/// name.
#[must_use]
pub fn lexically_normal(text: &str) -> String {
    lexically_normal_in(PathStyle::current(), text)
}

fn lexically_normal_in(style: PathStyle, text: &str) -> String {
    let (root_name, below_root_name) = style.split_root_name(text);
    let (parts, may_need_trailing_separator) = kept_parts(style, below_root_name);
    let mut normal = style.with_its_separators(root_name);
    let mut last_kind = None;
    for (kind, part) in parts {
        if matches!(last_kind, Some(PartKind::Filename | PartKind::DotDot)) {
            normal.push_str(style.separator());
        }
        normal.push_str(part);
        last_kind = Some(kind);
    }
    if may_need_trailing_separator && last_kind == Some(PartKind::Filename) {
        normal.push_str(style.separator());
    }
    if normal.is_empty() && !text.is_empty() {
        return ".".to_owned();
    }
    normal
}

/// The parts that a normalized path keeps of `text`, which starts after the drive or the server, and whether a separator
/// follows the last one if it is a name.
fn kept_parts(style: PathStyle, text: &str) -> (Vec<(PartKind, &str)>, bool) {
    let is_separator = |letter| style.is_separator(letter);
    let mut parts: Vec<(PartKind, &str)> = Vec::new();
    let mut may_need_trailing_separator = false;
    if text.starts_with(is_separator) {
        parts.push((PartKind::Root, style.separator()));
    }
    let elements: Vec<&str> = text.split(is_separator).collect();
    let last_position = elements.len().saturating_sub(1);
    for (position, element) in elements.iter().enumerate() {
        let is_trailing = position == last_position && element.is_empty() && position > 0;
        if element.is_empty() && !is_trailing {
            continue;
        }
        match *element {
            "" | "." => may_need_trailing_separator = true,
            ".." => {
                let last_kind = parts.last().map(|(kind, _)| *kind);
                if last_kind == Some(PartKind::Filename) {
                    parts.pop();
                } else if last_kind != Some(PartKind::Root) {
                    parts.push((PartKind::DotDot, ".."));
                }
                may_need_trailing_separator = last_kind == Some(PartKind::Filename);
            }
            name => {
                parts.push((PartKind::Filename, name));
                may_need_trailing_separator = false;
            }
        }
    }
    (parts, may_need_trailing_separator)
}

/// A normalized path without its trailing separator, which a root alone keeps.
fn without_trailing_separator(style: PathStyle, normal: &str) -> &str {
    if style.is_root_alone(normal) {
        return normal;
    }
    normal.strip_suffix(style.separator()).unwrap_or(normal)
}

/// The path that an option gives: normalized, without its trailing separator.
#[must_use]
pub fn path_of_option(text: &str) -> PathBuf {
    let normal = lexically_normal(text);
    path_from_bytes(without_trailing_separator(PathStyle::current(), &normal).as_bytes())
}

/// `path` made absolute: the working directory joined in front, nothing normalized.
#[must_use]
pub fn absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    match std::env::current_dir() {
        Ok(working_directory) => working_directory.join(path),
        // The relative path is kept: every later check on it fails as on a missing directory.
        Err(_) => path.to_path_buf(),
    }
}

impl ArgsManager {
    /// `-name` as a path: empty when negated, `default` when unset or empty, else normalized
    /// without its trailing separator.
    #[must_use]
    pub fn get_path_arg(&self, dashed_name: &str, default: &Path) -> PathBuf {
        let text = match self.setting_of(dashed_name) {
            Some(SettingValue::False) => return PathBuf::new(),
            None => return default.to_path_buf(),
            Some(SettingValue::True) => b"1".to_vec(),
            Some(SettingValue::Text(text)) => text,
        };
        if text.is_empty() {
            return default.to_path_buf();
        }
        path_of_option(&String::from_utf8_lossy(&text))
    }

    /// The file of `-chainfile`: under the data directory, as the node looks for it, or under the working directory for
    /// a program that has none.
    #[must_use]
    pub fn chain_file(&self) -> Option<PathBuf> {
        let given = self.get_path_arg("-chainfile", Path::new(""));
        if given.as_os_str().is_empty() {
            return None;
        }
        let has_data_directory = self.flags_of("-datadir").is_some();
        if has_data_directory {
            Some(self.data_directory_base().join(given))
        } else {
            Some(absolute(&given))
        }
    }

    /// The default data directory: the place under the node's name.
    #[must_use]
    pub fn default_data_directory(&self) -> PathBuf {
        let home = match &self.home_directory {
            Some(home) if !home.as_os_str().is_empty() => home.clone(),
            Some(_) | None => PathBuf::from(FALLBACK_HOME),
        };
        default_data_directory(&home, Platform::current())
    }

    /// The data directory: `-datadir` made absolute, empty if it is no directory, or the default
    /// one.
    #[must_use]
    pub fn data_directory_base(&self) -> PathBuf {
        let given = self.get_path_arg("-datadir", Path::new(""));
        if given.as_os_str().is_empty() {
            return self.default_data_directory();
        }
        let absolute_directory = absolute(&given);
        if !absolute_directory.is_dir() {
            return PathBuf::new();
        }
        absolute_directory
    }

    /// The selected network's directory in it.
    #[must_use]
    pub fn data_directory_network(&self) -> PathBuf {
        let base = self.data_directory_base();
        if base.as_os_str().is_empty() {
            return base;
        }
        let subdirectory = self.network.and_then(network_subdirectory);
        match subdirectory {
            Some(name) => base.join(name),
            None => base,
        }
    }

    /// `path` under the network's data directory unless absolute or empty.
    #[must_use]
    pub fn network_path_for(&self, path: &Path) -> PathBuf {
        if path.is_absolute() || path.as_os_str().is_empty() {
            return path.to_path_buf();
        }
        self.data_directory_network().join(path)
    }

    /// Whether `-datadir` is unset or names a directory.
    #[must_use]
    pub fn is_data_directory_valid(&self) -> bool {
        let given = self.get_path_arg("-datadir", Path::new(""));
        given.as_os_str().is_empty() || absolute(&given).is_dir()
    }
}

#[cfg(test)]
mod tests {
    use super::{PathStyle, lexically_normal_in, without_trailing_separator};

    /// The normalized path of a system whose separator is `/`, whatever the system of the test.
    fn on_posix(text: &str) -> String {
        lexically_normal_in(PathStyle::Posix, text)
    }

    /// The path of an option on Windows, whatever the system of the test.
    fn on_windows(text: &str) -> String {
        let normal = lexically_normal_in(PathStyle::Windows, text);
        without_trailing_separator(PathStyle::Windows, &normal).to_owned()
    }

    #[test]
    fn passing_windows_has_one_separator_whichever_is_given() {
        assert_eq!(on_windows("C:/data//blocks/./x"), r"C:\data\blocks\x");
        assert_eq!(on_windows(r"C:\data/blocks"), r"C:\data\blocks");
        assert_eq!(on_windows("//server/share/data"), r"\\server\share\data");
        assert_eq!(on_windows(r"\\?\C:\data"), r"\\?\C:\data");
    }

    #[test]
    fn breaking_dot_dot_leaves_neither_a_drive_nor_a_server() {
        assert_eq!(on_windows("C:/../data"), r"C:\data");
        assert_eq!(on_windows("//server/../data"), r"\\server\data");
        assert_eq!(on_windows("C:data/../.."), "C:..");
    }

    #[test]
    fn neutral_elsewhere_a_drive_and_a_backslash_are_parts_of_a_name() {
        let normal = lexically_normal_in(PathStyle::Posix, r"C:/a\b//c");
        assert_eq!(normal, r"C:/a\b/c");
        assert_eq!(without_trailing_separator(PathStyle::Posix, "C:/"), "C:");
    }

    /// Without it, `C:` is the working directory of the drive.
    #[test]
    fn inverse_a_root_keeps_the_separator_that_a_folder_loses() {
        for root in ["C:/", r"C:\", r"C:\\", "C:/.", "C:/data/.."] {
            assert_eq!(on_windows(root), r"C:\", "{root}");
        }
        assert_eq!(on_windows("//server/"), r"\\server\");
        assert_eq!(on_windows("C:/data/"), r"C:\data");
    }

    #[test]
    fn derived_a_root_alone_is_known_from_what_stands_below_it() {
        let windows = PathStyle::Windows;
        for root in [r"C:\", "C:", r"\", r"\\server\", r"\\server"] {
            assert!(windows.is_root_alone(root), "{root}");
        }
        for path in ["", r"C:\data", "C:data", "data", r"\\server\share"] {
            assert!(!windows.is_root_alone(path), "{path}");
        }
        assert!(PathStyle::Posix.is_root_alone("/"));
        assert!(!PathStyle::Posix.is_root_alone("C:"));
    }

    #[test]
    fn passing_dots_and_repeated_separators_are_removed() {
        assert_eq!(on_posix("/a//b/./c"), "/a/b/c");
        assert_eq!(on_posix("a/b/../c"), "a/c");
    }

    #[test]
    fn breaking_dot_dot_above_the_root_is_dropped_and_above_a_relative_path_kept() {
        assert_eq!(on_posix("/../a"), "/a");
        assert_eq!(on_posix("../a/.."), "..");
    }

    #[test]
    fn neutral_a_normal_path_is_unchanged() {
        assert_eq!(on_posix("/home/user/data"), "/home/user/data");
        assert_eq!(on_posix("data"), "data");
    }

    #[test]
    fn inverse_a_trailing_separator_is_kept_after_a_name_only() {
        assert_eq!(on_posix("a/b/"), "a/b/");
        assert_eq!(on_posix("a/./"), "a/");
        assert_eq!(on_posix("a/b/.."), "a/");
        assert_eq!(on_posix("../"), "..");
    }

    #[test]
    fn derived_nothing_left_is_a_dot() {
        assert_eq!(on_posix("a/.."), ".");
        assert_eq!(on_posix("."), ".");
        assert_eq!(on_posix("./"), ".");
        assert_eq!(on_posix("/"), "/");
    }
}
