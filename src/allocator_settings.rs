//! How the daemon has the system's allocator hold less of what the node freed.

/// The variables and their values.
///
/// glibc shares the threads among as many arenas as there are of them, up to eight for each core, and what
/// is freed in one serves no other: on a computer of six cores, the node's hundred threads filled fifty of
/// them, which kept some two gigabytes already freed. With four, the threads that take and give back whole
/// batches of blocks waited for each other: sixteen are enough for them.
///
/// It gives back to the system only the end of an arena, and takes there what is under a threshold that it
/// raises by itself up to 32 MiB: whole blocks, buffers of merges, tables that grow. Each leaves a hole when
/// it goes. After a first synchronization, the node used 1.4 GiB, and the holes held two more, two thirds of
/// them of 128 KiB or larger. The threshold stays where it starts: what is larger goes back to the system as
/// soon as it is freed. Naming it lowers the size an arena's end is cut at, which would then be cut at
/// each block: that size is named too.
#[cfg(target_env = "gnu")]
pub const ALLOCATOR_SETTINGS: &[(&str, &str)] = &[
    ("MALLOC_ARENA_MAX", "16"),
    ("MALLOC_MMAP_THRESHOLD_", "131072"),
    ("MALLOC_TRIM_THRESHOLD_", "8388608"),
];
/// The variables and their values.
#[cfg(target_os = "macos")]
pub const ALLOCATOR_SETTINGS: &[(&str, &str)] =
    &[("MallocSpaceEfficient", "1"), ("MallocLargeCache", "0")];
/// Nothing to set for the other allocators.
#[cfg(not(any(target_env = "gnu", target_os = "macos")))]
pub const ALLOCATOR_SETTINGS: &[(&str, &str)] = &[];

/// The settings the process was not started with; one the operator gave, whatever its value, is the
/// operator's choice.
#[must_use]
pub fn missing_settings(is_given: impl Fn(&str) -> bool) -> Vec<(&'static str, &'static str)> {
    let mut missing = Vec::new();
    for &(name, value) in ALLOCATOR_SETTINGS {
        if !is_given(name) {
            missing.push((name, value));
        }
    }
    missing
}

/// Windows has no such setting, and a program there cannot take the place of the one that runs.
///
/// # Errors
///
/// None there.
#[cfg(not(unix))]
pub fn restart_with_settings() -> std::io::Result<()> {
    Ok(())
}

/// Starts the program again in this process, same arguments, same descriptors, with the settings it
/// lacks; returns when it lacks none, or cannot be started again: it then goes on as it is.
///
/// # Errors
///
/// Why it could not be started again.
#[cfg(unix)]
pub fn restart_with_settings() -> std::io::Result<()> {
    use std::os::unix::process::CommandExt;

    let missing = missing_settings(|name| std::env::var_os(name).is_some());
    if missing.is_empty() {
        return Ok(());
    }
    let mut arguments = std::env::args_os();
    let mut program = std::process::Command::new(std::env::current_exe()?);
    if let Some(name) = arguments.next() {
        program.arg0(name);
    }
    program.args(arguments).envs(missing);
    // `exec` returns only when it failed.
    Err(program.exec())
}

#[cfg(test)]
mod tests {
    use super::{ALLOCATOR_SETTINGS, missing_settings};

    #[test]
    fn passing_a_daemon_started_plainly_lacks_every_setting() {
        assert_eq!(missing_settings(|_| false), ALLOCATOR_SETTINGS);
    }

    /// Started again, it lacks none: it never starts itself without end.
    #[test]
    fn breaking_a_daemon_started_again_does_not_start_once_more() {
        let given = missing_settings(|_| false);

        let missing_then = missing_settings(|name| given.iter().any(|(set, _)| *set == name));

        assert_eq!(missing_then, []);
    }

    #[test]
    fn neutral_a_setting_the_operator_gave_is_left_alone() {
        for (given, _) in ALLOCATOR_SETTINGS {
            let missing = missing_settings(|name| name == *given);

            assert_eq!(missing.len(), ALLOCATOR_SETTINGS.len() - 1);
            assert!(missing.iter().all(|(name, _)| name != given));
        }
    }
}
