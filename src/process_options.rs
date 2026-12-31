//! The options about the program itself: `-pid`, `-daemon`, `-daemonwait`, and the commands it runs
//! (`-startupnotify`, `-shutdownnotify`, `-alertnotify`, `-blocknotify`). They are taken out of the command line before
//! those of the synchronisation.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::notify_commands::NotifyCommand;

/// The file of the process's number, in the directory of the network.
pub const PID_FILE_NAME: &str = "bitcoin2050d.pid";

const PID_OPTION: &str = "--pid";
const DAEMON_OPTION: &str = "--daemon";
const DAEMON_WAIT_OPTION: &str = "--daemonwait";
const STARTUP_OPTION: &str = "--startupnotify";
const SHUTDOWN_OPTION: &str = "--shutdownnotify";
const ALERT_OPTION: &str = "--alertnotify";
const BLOCK_OPTION: &str = "--blocknotify";
const STOP_HEIGHT_OPTION: &str = "--stopatheight";
const OPTIONS: [&str; 8] = [
    STOP_HEIGHT_OPTION,
    PID_OPTION,
    DAEMON_OPTION,
    DAEMON_WAIT_OPTION,
    STARTUP_OPTION,
    SHUTDOWN_OPTION,
    ALERT_OPTION,
    BLOCK_OPTION,
];

/// Whether the program leaves the terminal that started it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Background {
    /// It stays, and writes there.
    #[default]
    Never,
    /// It leaves at once (`-daemon`).
    AtOnce,
    /// It leaves once it is ready, and the terminal hears if it is not (`-daemonwait`).
    OnceReady,
}

/// What the operator asks of the program itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessOptions {
    /// `-pid`, as given.
    pid_file: Option<String>,
    is_daemon: bool,
    waits_until_ready: bool,
    pub at_startup: Option<NotifyCommand>,
    /// Every `-shutdownnotify`.
    pub at_shutdown: Vec<NotifyCommand>,
    pub at_each_warning: Option<NotifyCommand>,
    pub at_each_block: Option<NotifyCommand>,
    /// `-stopatheight`: the node stops by itself once its chain has a new block this high.
    pub last_height: Option<u32>,
}

/// An option of this module that does not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessOptionError {
    MissingValue { option: String },
    NotASwitch { option: String, value: String },
    NotAHeight { option: String, value: String },
}

impl fmt::Display for ProcessOptionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProcessOptionError::MissingValue { option } => {
                write!(formatter, "{option} needs a value")
            }
            ProcessOptionError::NotASwitch { option, value } => {
                write!(formatter, "{option} `{value}`: is 0 or 1")
            }
            ProcessOptionError::NotAHeight { option, value } => {
                write!(formatter, "{option} `{value}`: is the height of a block")
            }
        }
    }
}

impl std::error::Error for ProcessOptionError {}

impl ProcessOptions {
    /// Whether the program goes to the background, and when.
    #[must_use]
    pub fn background(&self) -> Background {
        match (self.waits_until_ready, self.is_daemon) {
            (true, _) => Background::OnceReady,
            (false, true) => Background::AtOnce,
            (false, false) => Background::Never,
        }
    }

    /// Where the number of the process is written, `None` with `-nopid`: a relative path is in
    /// `network_directory`.
    #[must_use]
    pub fn pid_file(&self, network_directory: &Path) -> Option<PathBuf> {
        match self.pid_file.as_deref() {
            Some("0") => None,
            Some("") | None => Some(network_directory.join(PID_FILE_NAME)),
            Some(given) => Some(network_directory.join(given)),
        }
    }

    fn take(&mut self, option: &str, value: &str) -> Result<(), ProcessOptionError> {
        match option {
            PID_OPTION => self.pid_file = Some(value.to_owned()),
            DAEMON_OPTION => self.is_daemon = switch(option, value)?,
            DAEMON_WAIT_OPTION => self.waits_until_ready = switch(option, value)?,
            STARTUP_OPTION => self.at_startup = NotifyCommand::of_option(value),
            SHUTDOWN_OPTION => self.at_shutdown.extend(NotifyCommand::of_option(value)),
            ALERT_OPTION => self.at_each_warning = NotifyCommand::of_option(value),
            STOP_HEIGHT_OPTION => self.last_height = height(option, value)?,
            // `-blocknotify`, the last of those this module takes.
            _ => self.at_each_block = NotifyCommand::of_option(value),
        }
        Ok(())
    }
}

/// A height, `None` for 0, which asks for nothing.
fn height(option: &str, value: &str) -> Result<Option<u32>, ProcessOptionError> {
    let height: u32 = value
        .parse()
        .map_err(|_not_a_height| ProcessOptionError::NotAHeight {
            option: option.to_owned(),
            value: value.to_owned(),
        })?;
    Ok(Some(height).filter(|height| *height > 0))
}

fn switch(option: &str, value: &str) -> Result<bool, ProcessOptionError> {
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(ProcessOptionError::NotASwitch {
            option: option.to_owned(),
            value: value.to_owned(),
        }),
    }
}

/// Takes the options of this module out of `arguments`; returns them and the rest, in order.
///
/// # Errors
///
/// [`ProcessOptionError`].
pub fn split_process_arguments(
    arguments: &[String],
) -> Result<(ProcessOptions, Vec<String>), ProcessOptionError> {
    let mut options = ProcessOptions::default();
    let mut rest = Vec::with_capacity(arguments.len());
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        if !OPTIONS.contains(&word.as_str()) {
            rest.push(word.clone());
            continue;
        }
        let value = words
            .next()
            .ok_or_else(|| ProcessOptionError::MissingValue {
                option: word.clone(),
            })?;
        options.take(word, value)?;
    }
    Ok((options, rest))
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{
        Background, PID_FILE_NAME, ProcessOptionError, ProcessOptions, split_process_arguments,
    };

    fn options_of(line: &[&str]) -> ProcessOptions {
        let words: Vec<String> = line.iter().map(|word| (*word).to_owned()).collect();
        split_process_arguments(&words).unwrap().0
    }

    #[test]
    fn passing_the_options_are_taken_and_the_rest_left_in_order() {
        let line = [
            "--chain",
            "regtest",
            "--daemon",
            "1",
            "--shutdownnotify",
            "echo bye",
            "--listen",
            "0",
            "--shutdownnotify",
            "sync",
        ];
        let words: Vec<String> = line.iter().map(|word| (*word).to_owned()).collect();

        let (options, rest) = split_process_arguments(&words).unwrap();

        assert_eq!(rest, ["--chain", "regtest", "--listen", "0"]);
        assert_eq!(options.background(), Background::AtOnce);
        assert_eq!(options.at_shutdown.len(), 2);
        assert_eq!(options.at_startup, None);
    }

    #[test]
    fn breaking_a_switch_that_is_none_is_refused() {
        let words = ["--daemon".to_owned(), "yes".to_owned()];
        let expected = ProcessOptionError::NotASwitch {
            option: "--daemon".to_owned(),
            value: "yes".to_owned(),
        };
        assert_eq!(split_process_arguments(&words), Err(expected));

        let alone = ["--pid".to_owned()];
        let missing = ProcessOptionError::MissingValue {
            option: "--pid".to_owned(),
        };
        assert_eq!(split_process_arguments(&alone), Err(missing));
    }

    #[test]
    fn derived_the_height_to_stop_at_is_one_or_none() {
        assert_eq!(
            options_of(&["--stopatheight", "207"]).last_height,
            Some(207)
        );
        assert_eq!(options_of(&["--stopatheight", "0"]).last_height, None);
        let words = ["--stopatheight".to_owned(), "high".to_owned()];
        let refused = split_process_arguments(&words).unwrap_err().to_string();
        assert_eq!(refused, "--stopatheight `high`: is the height of a block");
    }

    #[test]
    fn neutral_without_an_option_the_program_stays_in_its_terminal() {
        let options = options_of(&[]);

        assert_eq!(options.background(), Background::Never);
        assert_eq!(options.at_each_block, None);
        assert_eq!(options.at_shutdown, []);
    }

    #[test]
    fn inverse_waiting_until_it_is_ready_is_leaving_too() {
        assert_eq!(
            options_of(&["--daemonwait", "1"]).background(),
            Background::OnceReady
        );
        let both = options_of(&["--daemon", "1", "--daemonwait", "0"]);
        assert_eq!(both.background(), Background::AtOnce);
    }

    #[test]
    fn derived_the_number_of_the_process_is_beside_the_files_of_its_network() {
        let directory = Path::new("/data/regtest");
        let file_with = |given: &[&str]| options_of(given).pid_file(directory);

        assert_eq!(file_with(&[]), Some(directory.join(PID_FILE_NAME)));
        assert_eq!(file_with(&["--pid", "0"]), None);
        assert_eq!(
            file_with(&["--pid", "own.pid"]),
            Some(directory.join("own.pid"))
        );
        assert_eq!(
            file_with(&["--pid", "/run/node.pid"]),
            Some(PathBuf::from("/run/node.pid"))
        );
    }
}
