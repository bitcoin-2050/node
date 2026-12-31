//! The Unix sockets of the publishers: who may call them, and what becomes of a file already there.

use std::fs::{self, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;

use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketType};

use crate::ipc::SOCKET_PERMISSIONS;

/// Listens at `path`, for the programs of the node's own user alone. Its folder has to be there, and the file stays after the node:
/// a subscriber calls it again and again until the next start takes its place.
///
/// # Errors
///
/// The system's. A file that is not a socket, or a socket where a program answers, is somebody's: it is left as it is, and the place
/// is taken.
pub(super) fn listen_at(path: &Path) -> io::Result<UnixListener> {
    remove_what_a_stopped_node_left(path)?;
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, Permissions::from_mode(SOCKET_PERMISSIONS))?;
    Ok(listener)
}

/// Listens on a name that is no file's. It has no permissions: any program of the computer may call it, as it may a port of the loopback.
#[cfg(target_os = "linux")]
pub(super) fn listen_without_a_file(name: &str) -> io::Result<UnixListener> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::SocketAddr;

    let address = SocketAddr::from_abstract_name(name)?;
    UnixListener::bind_addr(&address)
}

fn remove_what_a_stopped_node_left(path: &Path) -> io::Result<()> {
    // What is at the path itself: a link is not followed to somebody's file.
    let found = match fs::symlink_metadata(path) {
        Ok(found) => found,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if found.file_type().is_socket() && is_left_alone(path)? {
        fs::remove_file(path)?;
    }
    Ok(())
}

/// Whether no program listens at `path` any more. Asked without waiting: one that is there and accepts nobody would hold the start.
fn is_left_alone(path: &Path) -> io::Result<bool> {
    let caller = rustix::net::socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
    rustix::io::ioctl_fionbio(&caller, true)?;
    let answer = rustix::net::connect(&caller, &SocketAddrUnix::new(path)?);
    Ok(answer == Err(Errno::CONNREFUSED))
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;

    use super::*;

    /// A folder of this test, short: the path of a socket has to fit in some hundred bytes.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Folder {
            let folder = crate::test_folders::own_folder().join(format!("zmq-{name}"));
            fs::create_dir_all(&folder).unwrap();
            Folder(folder)
        }

        fn socket(&self) -> PathBuf {
            self.0.join("s")
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).ok();
        }
    }

    #[test]
    fn passing_the_owner_alone_may_call_the_socket() {
        let folder = Folder::new("owner");

        let listener = listen_at(&folder.socket()).unwrap();

        let mode = fs::metadata(folder.socket()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        UnixStream::connect(folder.socket()).unwrap();
        listener.accept().unwrap();
    }

    /// A node that was killed leaves its socket: the next one listens there.
    #[test]
    fn passing_the_socket_of_a_node_that_was_killed_is_taken_over() {
        let folder = Folder::new("dead");
        drop(UnixListener::bind(folder.socket()).unwrap());
        assert!(folder.socket().exists());

        let listener = listen_at(&folder.socket()).unwrap();

        UnixStream::connect(folder.socket()).unwrap();
        listener.accept().unwrap();
    }

    #[test]
    fn breaking_the_socket_of_a_program_that_answers_is_left_to_it() {
        let folder = Folder::new("live");
        let other_program = UnixListener::bind(folder.socket()).unwrap();

        let refusal = listen_at(&folder.socket()).unwrap_err();

        assert_eq!(refusal.kind(), ErrorKind::AddrInUse);
        UnixStream::connect(folder.socket()).unwrap();
        other_program.accept().unwrap();
    }

    /// One that listens and accepts nobody: calls wait there until no more may, and the start does not wait with them. macOS refuses
    /// the calls past that number, as if nobody listened.
    #[cfg(target_os = "linux")]
    #[test]
    fn breaking_a_program_that_accepts_nobody_does_not_hold_the_start() {
        let folder = Folder::new("full");
        let other_program = UnixListener::bind(folder.socket()).unwrap();
        rustix::net::listen(&other_program, 0).unwrap();
        let mut waiting = Vec::new();
        for _ in 0..4 {
            let caller = rustix::net::socket(AddressFamily::UNIX, SocketType::STREAM, None);
            let caller = caller.unwrap();
            rustix::io::ioctl_fionbio(&caller, true).unwrap();
            let address = SocketAddrUnix::new(folder.socket()).unwrap();
            // The last ones find no room: that is what the test needs.
            rustix::net::connect(&caller, &address).ok();
            waiting.push(caller);
        }

        let refusal = listen_at(&folder.socket()).unwrap_err();

        assert_eq!(refusal.kind(), ErrorKind::AddrInUse);
    }

    #[test]
    fn neutral_a_file_that_is_no_socket_is_kept() {
        let folder = Folder::new("file");
        fs::write(folder.socket(), b"somebody's").unwrap();

        let refusal = listen_at(&folder.socket()).unwrap_err();

        assert_eq!(refusal.kind(), ErrorKind::AddrInUse);
        assert_eq!(fs::read(folder.socket()).unwrap(), b"somebody's");
    }

    #[test]
    fn inverse_a_link_is_not_followed_to_what_it_names() {
        let folder = Folder::new("link");
        let target = folder.0.join("target");
        fs::write(&target, b"somebody's").unwrap();
        std::os::unix::fs::symlink(&target, folder.socket()).unwrap();

        let refusal = listen_at(&folder.socket()).unwrap_err();

        assert_eq!(refusal.kind(), ErrorKind::AddrInUse);
        assert_eq!(fs::read(&target).unwrap(), b"somebody's");
    }

    #[test]
    fn derived_the_folder_is_not_made_for_the_socket() {
        let folder = Folder::new("absent");
        let absent = folder.0.join("absent");

        let refusal = listen_at(&absent.join("s")).unwrap_err();

        assert_eq!(refusal.kind(), ErrorKind::NotFound);
        assert!(!absent.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn passing_a_name_that_is_no_file_is_listened_on() {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;

        let name = format!("zmq-{}", std::process::id());

        let listener = listen_without_a_file(&name).unwrap();

        let address = SocketAddr::from_abstract_name(&name).unwrap();
        UnixStream::connect_addr(&address).unwrap();
        listener.accept().unwrap();
    }
}
