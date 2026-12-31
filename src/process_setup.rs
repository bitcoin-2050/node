//! What every program of the node sets before anything else.

#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::AtomicBool;

#[cfg(unix)]
use rustix::fs::Mode;
#[cfg(unix)]
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
#[cfg(unix)]
use signal_hook::consts::SIGXFSZ;

/// The private umask, 0077: the group and the others get no permission on what a program creates.
#[cfg(unix)]
#[must_use]
pub fn private_umask() -> Mode {
    Mode::RWXG.union(Mode::RWXO)
}

/// The mode a file holding secrets is created with whatever the umask: its owner reads and writes
/// it, nobody else. Under [`private_umask`], every file gets it.
#[cfg(unix)]
pub const PRIVATE_FILE_MODE: u32 = 0o600;

/// Keeps to the user every file and directory created from now on: by the process's umask, or on
/// Windows by the permissions of the folder they are created in, as they already are. Lets a write past the
/// largest file that the system allows fail, where it would end the program. And keeps the memory of a program that
/// falls out of the files.
pub fn setup_environment() {
    #[cfg(unix)]
    {
        // The mask it replaces is of no use
        let _previous_mask = rustix::process::umask(private_umask());
        fail_the_writes_past_the_file_size_limit();
        ask_for_no_image_of_the_memory();
    }
}

/// A write past the size that the system allows a file (`ulimit -f`) sends the program `SIGXFSZ`, which ends it without
/// a word. Taken here, the signal ends nothing: the write fails with "file too large", as it does on a full disk, and
/// whoever made it says so.
#[cfg(unix)]
fn fail_the_writes_past_the_file_size_limit() {
    // What takes the signal sets this flag, which nobody reads: the error of the write tells enough.
    let is_signal_received = Arc::new(AtomicBool::new(false));
    if let Err(error) = signal_hook::flag::register(SIGXFSZ, is_signal_received) {
        crate::log_warning!(
            "a file past the size that the system allows will end this program without a word: {error}"
        );
    }
}

/// Many systems write the memory of a program that falls to a file. While a wallet is open, that memory holds the key
/// that decrypts all the others: such a file would give them to whoever gets it, without the passphrase. Only the limit
/// in force goes to zero: whoever looks for the cause of a fall raises it again from outside, with `prlimit`.
#[cfg(unix)]
fn ask_for_no_image_of_the_memory() {
    let no_image = Rlimit {
        current: Some(0),
        ..getrlimit(Resource::Core)
    };
    if let Err(error) = setrlimit(Resource::Core, no_image) {
        crate::log_warning!(
            "if this program falls, the system may write its memory to a file, with the keys of an open wallet: {error}"
        );
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::path::Path;

    use rustix::fs::Mode;
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

    use super::{ask_for_no_image_of_the_memory, private_umask};

    /// The programs of the node, by their source.
    const PROGRAM_SOURCES: [&str; 6] = [
        "src/bin/bitcoin2050d.rs",
        "src/bin/bitcoin2050-cli.rs",
        "src/bin/bitcoin2050-wallet.rs",
        "src/bin/bitcoin2050-tx.rs",
        "src/bin/bitcoin2050-util.rs",
        "src/bin/bitcoin2050.rs",
    ];
    /// The call each program makes first.
    const SETUP_CALL: &str = "setup_environment();";

    /// The mask is 0077.
    #[test]
    fn passing_the_private_umask_is_0077() {
        assert_eq!(private_umask().bits(), 0o077);
    }

    /// The owner keeps every permission: the mask takes none of the owner's bits.
    #[test]
    fn neutral_the_private_umask_leaves_the_owner_every_permission() {
        assert!(!private_umask().intersects(Mode::RWXU));
    }

    /// The mask takes every bit of the group and of the others, none left behind.
    #[test]
    fn breaking_no_group_or_other_bit_escapes_the_mask() {
        let group_and_others = Mode::RWXG.union(Mode::RWXO);

        assert_eq!(
            private_umask().intersection(group_and_others),
            group_and_others
        );
    }

    /// The other side: what the mask leaves of a file created 0666 is 0600, the mode the files get.
    #[test]
    fn inverse_a_file_created_under_the_mask_is_0600() {
        let requested = Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH;

        let created = requested.difference(private_umask());

        assert_eq!(created, Mode::RUSR | Mode::WUSR);
    }

    /// No image of the memory is asked for, and the user may still ask for one: the highest limit is left as it was.
    #[test]
    fn inverse_an_image_of_the_memory_is_refused_until_the_user_asks_for_one() {
        let of_the_user = getrlimit(Resource::Core);
        let raised = Rlimit {
            current: of_the_user.maximum,
            ..of_the_user
        };
        setrlimit(Resource::Core, raised).unwrap();

        ask_for_no_image_of_the_memory();

        let refused = getrlimit(Resource::Core);
        assert_eq!(refused.current, Some(0));
        assert_eq!(refused.maximum, of_the_user.maximum);
        setrlimit(Resource::Core, raised).unwrap();
        assert_eq!(getrlimit(Resource::Core), raised);
        ask_for_no_image_of_the_memory();
    }

    /// The first statement of every program sets the mask.
    #[test]
    fn derived_every_program_sets_the_umask_first() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        for source in PROGRAM_SOURCES {
            let text = std::fs::read_to_string(manifest.join(source)).unwrap();
            let main_start = text.find("fn main()").unwrap();
            let body_start = main_start + text[main_start..].find('{').unwrap() + 1;
            let first_statement = text[body_start..].trim_start();
            assert!(
                first_statement.starts_with("bitcoin2050::process_setup::setup_environment();"),
                "{source}: the first statement of main is not the umask: {}",
                first_statement.lines().next().unwrap_or_default()
            );
            assert!(text.contains(SETUP_CALL));
        }
    }

    /// `bitcoin2050-node` sets the mask first too, before it serves a parent or runs the daemon.
    #[test]
    fn derived_the_multiprocess_daemon_sets_the_umask_first() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(manifest.join("src/bin/bitcoin2050-node.rs")).unwrap();
        let main_start = text.find("fn main()").unwrap();
        let body_start = main_start + text[main_start..].find('{').unwrap() + 1;
        let first_statement = text[body_start..].trim_start();
        assert!(
            first_statement.starts_with("bitcoin2050::process_setup::setup_environment();"),
            "the first statement of bitcoin2050-node's main is not the umask: {}",
            first_statement.lines().next().unwrap_or_default()
        );
    }
}
