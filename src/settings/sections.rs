//! The sections of the configuration files that are of no network: nobody reads what they hold, and their writer is told.

use std::fmt;
use std::path::{Path, PathBuf};

use super::config_file::{content_of, lines_of, section_between_brackets};

/// The sections of the networks that nodes share.
const OF_THE_NETWORKS: [&str; 5] = ["main", "test", "testnet4", "signet", "regtest"];

/// A section, where it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WrittenSection {
    file: PathBuf,
    /// From 1.
    line: usize,
    name: String,
}

impl fmt::Display for WrittenSection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}:{} Section [{}] is not recognized.",
            self.file.display(),
            self.line,
            self.name
        )
    }
}

/// The sections of `text`, which `file` holds: those between brackets, and those before the point of a name written above them.
pub(super) fn sections_of(text: impl AsRef<[u8]>, file: &Path) -> Vec<WrittenSection> {
    let mut sections = Vec::new();
    let mut is_above_them = true;
    for (index, raw_line) in lines_of(text.as_ref()).iter().enumerate() {
        let (content, _has_comment) = content_of(raw_line);
        let in_the_name = || {
            let (name, _value) = content.split_once('=')?;
            let (section, _option) = name.split_once('.').filter(|_| is_above_them)?;
            Some(section)
        };
        let between_brackets = section_between_brackets(content);
        let Some(name) = between_brackets.or_else(in_the_name) else {
            continue;
        };
        is_above_them = is_above_them && between_brackets.is_none();
        sections.push(WrittenSection {
            file: file.to_path_buf(),
            line: index.saturating_add(1),
            name: name.to_owned(),
        });
    }
    sections
}

/// What the operator is told of those of `sections` that no network reads, `own` being that of the chain of this node.
pub(super) fn why_not_read(sections: &[WrittenSection], own: &str) -> Option<String> {
    let is_of_a_network = |name: &str| name == own || OF_THE_NETWORKS.contains(&name);
    let unknown = sections
        .iter()
        .filter(|section| !is_of_a_network(&section.name));
    let lines: Vec<String> = unknown.map(ToString::to_string).collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{sections_of, why_not_read};

    /// One of another name than the network, one that never was, and those that a node of this chain reads.
    #[test]
    fn breaking_a_section_of_no_network_is_told_with_its_place() {
        let text = "testnot.datadir=1\n[testnet]\nserver=1\n[test]\na.b=1\n[ours]\n";

        let told = why_not_read(&sections_of(text, Path::new("node.conf")), "ours");

        let expected = "node.conf:1 Section [testnot] is not recognized.\nnode.conf:2 Section [testnet] is not recognized.";
        assert_eq!(told.as_deref(), Some(expected));
    }

    #[test]
    fn neutral_the_sections_of_the_networks_are_told_of_nobody() {
        let text = "# [other]\nmain.server=1\n[regtest] # practice\n[signet]\n[testnet4]\n";

        let sections = sections_of(text, Path::new("node.conf"));

        assert_eq!(sections.len(), 4);
        assert_eq!(why_not_read(&sections, "main"), None);
    }
}
