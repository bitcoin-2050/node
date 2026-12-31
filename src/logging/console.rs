//! What the log prints on the standard outputs.
//!
//! `print!` and `eprintln!` end the thread that calls them when their text cannot be written: the output is a pipe that nobody reads any
//! more, or a file on a full disk. The log's writer thread would end so, and take the lines of the log's file with it; then the thread
//! that logs next. Here the text is lost, and nothing else: the error has nowhere left to be told.

use std::io::{self, Write};

/// Prints `text`, its newline included, on the standard output.
pub fn print(text: &str) {
    write_or_lose(&mut io::stdout().lock(), text);
}

/// Prints `line` on the standard error output.
pub fn print_error_line(line: &str) {
    write_or_lose(&mut io::stderr().lock(), &format!("{line}\n"));
}

/// Tells whoever starts the node of something that it does otherwise than asked: in the log, and on the standard error output, which they are looking at.
pub fn warn_at_the_start(warning: &str) {
    crate::log_warning!("{warning}");
    print_error_line(&format!("Warning: {warning}"));
}

fn write_or_lose(output: &mut impl Write, text: &str) {
    output
        .write_all(text.as_bytes())
        .and_then(|()| output.flush())
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An output that takes `room` bytes, then fails as a closed pipe does.
    struct ClosingPipe {
        taken: Vec<u8>,
        room: usize,
    }

    impl Write for ClosingPipe {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let taken_count = bytes.len().min(self.room);
            if taken_count == 0 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.taken.extend_from_slice(&bytes[..taken_count]);
            self.room -= taken_count;
            Ok(taken_count)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn passing_a_text_is_written_whole() {
        let mut pipe = ClosingPipe {
            taken: Vec::new(),
            room: 100,
        };

        write_or_lose(&mut pipe, "two\nlines\n");

        assert_eq!(pipe.taken, b"two\nlines\n");
    }

    #[test]
    fn breaking_an_output_that_closes_in_the_middle_of_a_text_loses_the_rest_alone() {
        let mut pipe = ClosingPipe {
            taken: Vec::new(),
            room: 3,
        };

        write_or_lose(&mut pipe, "two\nlines\n");
        write_or_lose(&mut pipe, "three\n");

        assert_eq!(pipe.taken, b"two");
    }
}
