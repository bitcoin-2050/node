//! The program in the background (`-daemon`, `-daemonwait`): it starts itself again, apart from the
//! terminal, and the one that was started there ends.
//!
//! The copy says that it is ready, or that it is not, through a file of its own that the first one
//! waits for, and takes away. When nobody waits (`-daemon`), there is no such file.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::thread;
use std::time::Duration;

use bitcoin2050_utxo_store::held_files;

use crate::process_options::Background;
use crate::system_files::replace_file;

/// Tells the copy that it is one, and where it says that it is ready; empty when nobody waits for that.
const NEWS_VARIABLE: &str = "BITCOIN2050_BACKGROUND_NEWS";
const READY: &[u8] = b"ready";
/// The start of the name of that file; the number of the process that waits for it comes after.
const NEWS_FILE_PREFIX: &str = "starting-";
/// What the name ends with until the file is whole ([`replace_file`]).
const HALF_WRITTEN_SUFFIX: &str = ".new";
const NOBODY_WAITS: &str = "";
const BETWEEN_TWO_LOOKS: Duration = Duration::from_millis(50);

/// What this process is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThisProcess {
    /// The one the operator started.
    First,
    /// The one that runs in the background, and the file where it says that it is ready to whoever waits for it, if anybody does.
    Copy { news_file: Option<PathBuf> },
}

impl ThisProcess {
    /// As the environment says.
    #[must_use]
    pub fn from_environment() -> ThisProcess {
        match std::env::var_os(NEWS_VARIABLE) {
            Some(news_file) => ThisProcess::Copy {
                news_file: (!news_file.is_empty()).then(|| news_file.into()),
            },
            None => ThisProcess::First,
        }
    }

    /// Says that the node is ready: whoever waits for it goes.
    pub fn say_ready(&self) {
        let ThisProcess::Copy {
            news_file: Some(news_file),
        } = self
        else {
            return;
        };
        if let Err(error) = replace_file(news_file, READY) {
            crate::log_warning!("nobody is told that the node is ready: {error}");
        }
    }
}

/// Starts the program again in the background, with the same words, and waits for it as `background`
/// says; how this one ends. `directory` holds the file of the news meanwhile.
///
/// # Errors
///
/// The copy cannot be started.
pub fn leave_the_terminal(background: Background, directory: &Path) -> io::Result<ExitCode> {
    println!("Bitcoin 2050 starting");
    if background == Background::AtOnce {
        apart(Path::new(NOBODY_WAITS))?;
        return Ok(ExitCode::SUCCESS);
    }
    let news_file = directory.join(format!("{NEWS_FILE_PREFIX}{}", std::process::id()));
    let mut copy = apart(&news_file)?;
    let is_ready = await_news(&mut copy, &news_file)?;
    // Nothing is left of it, whether it came or not.
    held_files::remove_file(&news_file).ok();
    if is_ready {
        return Ok(ExitCode::SUCCESS);
    }
    eprintln!("Error during initialization - check debug.log for details");
    Ok(ExitCode::FAILURE)
}

/// Removes from `directory` the files that the starts cut short left there, whose process is no more. The one of a start that goes on beside this one is waited for, and
/// stays.
pub fn forget_the_starts_cut_short(directory: &Path) {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(refusal) => {
            crate::log_warning!("{}: {refusal}", directory.display());
            return;
        }
    };
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name();
        let starter = name.to_str().and_then(process_that_waits_for);
        if !starter.is_some_and(is_no_more) {
            continue;
        }
        if let Err(refusal) = held_files::remove_file(entry.path()) {
            crate::log_warning!("{}: {refusal}", entry.path().display());
        }
    }
}

/// The number of the process that waits for the file `name`, whole or half written; `None` for a file of something else. Digits alone: a sign would make it the number of a
/// group of processes, or of none.
fn process_that_waits_for(name: &str) -> Option<i32> {
    let whole_name = name.strip_suffix(HALF_WRITTEN_SUFFIX).unwrap_or(name);
    let number = whole_name.strip_prefix(NEWS_FILE_PREFIX)?;
    if !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    number.parse().ok()
}

/// Whether no process has `number` any more. In doubt, one has.
#[cfg(unix)]
fn is_no_more(number: i32) -> bool {
    use rustix::process::{Pid, test_kill_process};

    let Some(process) = Pid::from_raw(number) else {
        return false;
    };
    test_kill_process(process) == Err(rustix::io::Errno::SRCH)
}

/// No node starts in the background there.
#[cfg(not(unix))]
fn is_no_more(_number: i32) -> bool {
    false
}

fn apart(news_file: &Path) -> io::Result<Child> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(std::env::args_os().skip(1))
        .env(NEWS_VARIABLE, news_file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    own_group(&mut command);
    command.spawn()
}

/// In a group of its own, the copy does not hear what is typed in the terminal, nor its end.
#[cfg(unix)]
fn own_group(command: &mut Command) {
    use std::os::unix::process::CommandExt;

    const NEW_GROUP: i32 = 0;
    command.process_group(NEW_GROUP);
}

/// Windows has services for this: `-daemon` is refused there.
#[cfg(not(unix))]
fn own_group(_command: &mut Command) {}

/// Waits until the copy is ready, or ends.
fn await_news(copy: &mut Child, news_file: &Path) -> io::Result<bool> {
    loop {
        if fs::exists(news_file)? {
            return Ok(true);
        }
        if copy.try_wait()?.is_some() {
            return fs::exists(news_file);
        }
        thread::sleep(BETWEEN_TWO_LOOKS);
    }
}
