//! The `bitcoin.conf` of a data directory that the node does not read, because `-conf` names another file, or because the one it read names this directory: what is written in it, a password
//! or a limit, would be left out without a word.

use std::fmt;
use std::path::{Path, PathBuf};

use super::ConfigFileUse;
use super::data_directory::CONFIG_FILE_NAME;

/// The file that is there and not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoredConfigFile {
    data_directory: PathBuf,
    read_instead: PathBuf,
    /// As the operator wrote it; empty when they gave none.
    conf: String,
}

impl IgnoredConfigFile {
    /// The one of `data_directory`, when the node reads the file that `-conf=<conf>` names instead.
    pub(super) fn beside(
        used: &ConfigFileUse,
        conf: &str,
        data_directory: &Path,
    ) -> Option<IgnoredConfigFile> {
        let ConfigFileUse::Read(read_instead) = used else {
            return None;
        };
        let usual = data_directory.join(CONFIG_FILE_NAME).canonicalize().ok()?;
        let is_the_one_read = read_instead
            .canonicalize()
            .is_ok_and(|read_instead| read_instead == usual);
        (!is_the_one_read).then(|| IgnoredConfigFile {
            data_directory: data_directory.to_path_buf(),
            read_instead: read_instead.clone(),
            conf: conf.to_owned(),
        })
    }
}

impl IgnoredConfigFile {
    /// `-conf`, or the usual directory, whose file names this one.
    fn who_named_the_other(&self) -> String {
        if !self.conf.is_empty() {
            return format!("command line argument \"-conf={}\"", self.conf);
        }
        let directory = self.read_instead.parent().unwrap_or(Path::new(""));
        format!("data directory \"{}\"", directory.display())
    }
}

impl fmt::Display for IgnoredConfigFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let directory = self.data_directory.display();
        write!(
            formatter,
            "Data directory \"{directory}\" contains a \"{CONFIG_FILE_NAME}\" file which is ignored, because a different configuration file \"{}\" from {} is being used instead. Possible ways to address this would be to:\n- Delete or rename the \"{CONFIG_FILE_NAME}\" file in data directory \"{directory}\".\n- Change datadir= or conf= options to specify one configuration file, not two, and use includeconf= to include any other configuration files.",
            self.read_instead.display(),
            self.who_named_the_other()
        )
    }
}
