//! What a program of the system prints, for what the system tells no other way: run by its whole path, waited for a short time, and read
//! within a limit.

use std::ffi::OsString;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::clock::Instant;

/// The variable that names the folder of Windows, and where that folder is when it is not set.
const SYSTEM_ROOT_VARIABLE: &str = "SystemRoot";
const DEFAULT_SYSTEM_ROOT: &str = r"C:\Windows";
/// The folder of its programs, in it.
const PROGRAMS_FOLDER: &str = "System32";
const BETWEEN_TWO_LOOKS: Duration = Duration::from_millis(5);
/// The longest answer that is read: more than three thousand ranges of memory, or a thousand routes.
const LONGEST_ANSWER_BYTES: u64 = 128 * 1024;

/// The folder of Windows, as the system names it.
pub(crate) fn system_root() -> Option<OsString> {
    std::env::var_os(SYSTEM_ROOT_VARIABLE)
}

/// The whole path of the program of Windows called `name`, in the folder `system_root`. Its name alone, or a folder that is
/// not named from the root of a disk, could run another program, left where the node is started.
pub(crate) fn program_of_windows(system_root: Option<OsString>, name: &str) -> Option<PathBuf> {
    let system_root = system_root.unwrap_or_else(|| DEFAULT_SYSTEM_ROOT.into());
    let system_root = PathBuf::from(system_root);
    let is_absolute = system_root.is_absolute();
    is_absolute.then(|| system_root.join(PROGRAMS_FOLDER).join(name))
}

/// What `program` prints when it is given `arguments`, if it ends well within `patience`.
pub(crate) fn printed_by(
    program: &Path,
    arguments: &[&str],
    patience: Duration,
) -> Option<Vec<u8>> {
    let deadline = Instant::now() + patience;
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let printed = child
        .stdout
        .take()
        .and_then(|output| read_until(output, deadline));
    let has_ended_well = printed.is_some() && ends_well_before(&mut child, deadline);
    if !has_ended_well {
        // It is not left behind. One that ended already is as well ended.
        child.kill().ok();
        child.wait().ok();
        return None;
    }
    printed
}

/// All that `output` gives before `deadline`, unless it is too long. It is read on a thread of its own, which
/// ends with the program.
fn read_until(output: ChildStdout, deadline: Instant) -> Option<Vec<u8>> {
    let (sender, received) = mpsc::channel();
    let read = move || {
        // Nobody listens once the wait is over.
        sender.send(read_answer(output)).ok();
    };
    thread::Builder::new()
        .name("system-program".to_owned())
        .spawn(read)
        .ok()?;
    let time_left = deadline.saturating_duration_since(Instant::now());
    received.recv_timeout(time_left).ok()?.ok()
}

fn read_answer(output: impl Read) -> io::Result<Vec<u8>> {
    let mut answer = Vec::new();
    let read_count = output
        .take(LONGEST_ANSWER_BYTES + 1)
        .read_to_end(&mut answer)?;
    if u64::try_from(read_count).is_ok_and(|count| count <= LONGEST_ANSWER_BYTES) {
        return Ok(answer);
    }
    Err(io::ErrorKind::InvalidData.into())
}

fn ends_well_before(child: &mut Child, deadline: Instant) -> bool {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => thread::sleep(BETWEEN_TWO_LOOKS),
            Ok(None) | Err(_) => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A program of this system that lasts half a minute.
    fn lasting_program() -> (PathBuf, [&'static str; 3]) {
        if cfg!(windows) {
            let program = program_of_windows(system_root(), "PING.EXE").unwrap();
            return (program, ["-n", "30", "127.0.0.1"]);
        }
        (PathBuf::from("/bin/sh"), ["-c", "sleep \"$0\"", "30"])
    }

    /// A program of this system that ends at once: what it prints is kept as it is, text or not.
    #[cfg(unix)]
    #[test]
    fn passing_what_a_program_prints_is_read_byte_for_byte() {
        let arguments = ["-c", "printf 'actifs \\351'"];

        let printed = printed_by(Path::new("/bin/sh"), &arguments, Duration::from_secs(60));

        assert_eq!(printed.unwrap(), b"actifs \xe9");
    }

    /// A program of the same name may stand where the node is started.
    #[test]
    fn breaking_a_program_of_the_system_is_never_looked_for() {
        for not_from_a_root in ["", ".", "Windows"] {
            assert_eq!(
                program_of_windows(Some(not_from_a_root.into()), "reg.exe"),
                None
            );
        }
    }

    #[test]
    fn breaking_a_program_that_lasts_is_not_waited_for() {
        let (program, arguments) = lasting_program();
        let started = Instant::now();

        let printed = printed_by(&program, &arguments, Duration::from_millis(200));

        assert_eq!(printed, None);
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn breaking_an_answer_without_end_is_not_kept() {
        let longest = usize::try_from(LONGEST_ANSWER_BYTES).unwrap();
        assert_eq!(
            read_answer("7".repeat(longest).as_bytes()).unwrap().len(),
            longest
        );

        let refused = read_answer(io::repeat(b'7')).unwrap_err();

        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
    }

    /// The node stands on this path: nothing of it depends on the folder where it is started.
    #[test]
    fn derived_a_program_of_windows_is_in_the_folder_of_the_system() {
        let system_root = crate::test_folders::own_folder();

        let program = program_of_windows(Some(system_root.clone().into()), "reg.exe").unwrap();

        assert!(program.is_absolute());
        assert_eq!(program, system_root.join("System32").join("reg.exe"));
    }
}
