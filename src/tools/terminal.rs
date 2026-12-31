//! What the programs ask of the terminal: behind a trait, so that the tests play a terminal.

use std::io::IsTerminal;

/// Whether the terminal shows what is typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Echo {
    /// Typed characters are shown.
    Visible,
    /// Typed characters are hidden (a password).
    Hidden,
}

/// The terminal a program runs in.
pub trait Terminal {
    /// Whether standard input is a terminal.
    fn is_stdin_terminal(&self) -> bool;
    /// Whether standard output is a terminal (`isatty(fileno(stdout))`).
    fn is_stdout_terminal(&self) -> bool;
    /// Whether input waits on standard input, always true when it is no terminal.
    fn is_stdin_ready(&self) -> bool;
    /// Shows or hides what is typed, when standard input is a terminal; a failure is written on
    /// standard error.
    fn set_stdin_echo(&self, echo: Echo);
}

/// The process's own terminal.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemTerminal;

impl Terminal for SystemTerminal {
    fn is_stdin_terminal(&self) -> bool {
        std::io::stdin().is_terminal()
    }

    fn is_stdout_terminal(&self) -> bool {
        std::io::stdout().is_terminal()
    }

    fn is_stdin_ready(&self) -> bool {
        !self.is_stdin_terminal() || is_something_typed()
    }

    fn set_stdin_echo(&self, echo: Echo) {
        if !self.is_stdin_terminal() {
            return;
        }
        set_echo(echo);
    }
}

/// Whether something was typed that no one read yet.
#[cfg(unix)]
fn is_something_typed() -> bool {
    let stdin = std::io::stdin();
    let mut descriptors = [rustix::event::PollFd::new(
        &stdin,
        rustix::event::PollFlags::IN,
    )];
    let no_wait = rustix::event::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // The node compares `poll`'s result with 1: an error counts as "nothing waits".
    matches!(rustix::event::poll(&mut descriptors, Some(&no_wait)), Ok(1))
}

/// A console of Windows tells of keys pressed, never of a line that is ready: nothing is said to wait, and
/// the program asks for what it needs.
#[cfg(windows)]
fn is_something_typed() -> bool {
    false
}

#[cfg(unix)]
fn set_echo(echo: Echo) {
    let stdin = std::io::stdin();
    let Ok(mut modes) = rustix::termios::tcgetattr(&stdin) else {
        eprintln!("tcgetattr failed");
        return;
    };
    match echo {
        Echo::Visible => modes.local_modes.insert(rustix::termios::LocalModes::ECHO),
        Echo::Hidden => modes.local_modes.remove(rustix::termios::LocalModes::ECHO),
    }
    let applied = rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &modes);
    if applied.is_err() {
        eprintln!("tcsetattr failed");
    }
}

#[cfg(windows)]
fn set_echo(echo: Echo) {
    /// The bit of a console's input mode that shows what is typed (`ENABLE_ECHO_INPUT`).
    const ECHO_INPUT: u32 = 0x4;

    let stdin = std::io::stdin();
    let Ok(mode) = winapi_util::console::mode(&stdin) else {
        eprintln!("GetConsoleMode failed");
        return;
    };
    let wanted_mode = match echo {
        Echo::Visible => mode | ECHO_INPUT,
        Echo::Hidden => mode & !ECHO_INPUT,
    };
    if winapi_util::console::set_mode(&stdin, wanted_mode).is_err() {
        eprintln!("SetConsoleMode failed");
    }
}

/// Hides what is typed until dropped.
pub struct HiddenInput<'terminal> {
    terminal: &'terminal dyn Terminal,
}

impl<'terminal> HiddenInput<'terminal> {
    /// Turns echo off on `terminal`.
    #[must_use]
    pub fn new(terminal: &'terminal dyn Terminal) -> HiddenInput<'terminal> {
        terminal.set_stdin_echo(Echo::Hidden);
        HiddenInput { terminal }
    }
}

impl Drop for HiddenInput<'_> {
    fn drop(&mut self) {
        self.terminal.set_stdin_echo(Echo::Visible);
    }
}
