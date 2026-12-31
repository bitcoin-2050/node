//! The log's writer thread: every thread's lines queued in the order they are logged, then appended
//! to the file and printed by one thread, so that no thread of the tip path waits for the file
//! system.

use std::fs::File;
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::thread;
use std::time::Duration;

use super::console::{print, print_error_line};
use crate::clock::Instant;

/// The lines queued for the writer at most, about 5 MB of lines of 300 bytes: a thread logging past
/// it waits for the writer, as every thread waited for the file before.
pub(super) const QUEUED_LINES_AT_MOST: usize = 16_384;
/// How long a flush waits for the writer: a file system stuck longer does not hold the node's stop.
const FLUSH_WAIT: Duration = Duration::from_secs(5);
/// The writer's rest after a batch, in a burst: the threads that log would each wake it for a single line, which costs them more
/// than the line. Those of a burst are written this much later at most. Any other line is written at once, and all of them
/// while a category is logged: whoever watches the node that closely looks for a line as soon as it is answered.
const REST_IN_A_BURST: Duration = Duration::from_millis(1);
/// More lines than [`BURST_LINES`] in this time are a burst: a row of small blocks connected.
const BURST_WINDOW: Duration = Duration::from_millis(10);
const BURST_LINES: usize = 50;
/// The writer thread's name, as `-logthreadnames` would print it.
const WRITER_THREAD_NAME: &str = "log-writer";

/// Where the lines go: the file, if any, then the standard output, if asked; the writes that failed
/// are counted.
#[derive(Debug)]
pub(super) struct LineOutput {
    file: Option<File>,
    print_to_console: bool,
    write_failures: Arc<AtomicU64>,
}

impl LineOutput {
    /// The output to `file` and, when `print_to_console`, the standard output, counting its
    /// failures in `write_failures`.
    pub(super) fn new(
        file: Option<File>,
        print_to_console: bool,
        write_failures: Arc<AtomicU64>,
    ) -> LineOutput {
        LineOutput {
            file,
            print_to_console,
            write_failures,
        }
    }

    /// Writes `line` where it goes.
    pub(super) fn write_line(&mut self, line: &OutputLine) {
        let for_the_file = if line.goes_to_file { &line.text } else { "" };
        self.write_lines(for_the_file, &line.text);
    }

    /// Appends `for_the_file` to the file, then prints `for_the_console`. A failed write cannot be
    /// logged: it is counted and told once on the standard error.
    fn write_lines(&mut self, for_the_file: &str, for_the_console: &str) {
        if !for_the_file.is_empty()
            && let Some(open_file) = self.file.as_mut()
            && let Err(error) = open_file.write_all(for_the_file.as_bytes())
        {
            let earlier_failures = self.write_failures.fetch_add(1, Ordering::Relaxed);
            if earlier_failures == 0 {
                print_error_line(&format!("the log file could not be written: {error}"));
            }
        }
        if self.print_to_console {
            print(for_the_console);
        }
    }
}

/// A line formatted, its newline included, and where it goes.
#[derive(Debug)]
pub(super) struct OutputLine {
    pub(super) text: String,
    /// Not past its place's limit ([`super::rate_limit`]); the standard output gets it either way.
    pub(super) goes_to_file: bool,
    /// Of a category that somebody asked for: the log is read closely.
    pub(super) is_of_a_category: bool,
}

impl OutputLine {
    /// A line for the file and the standard output.
    pub(super) fn everywhere(text: String) -> OutputLine {
        OutputLine {
            text,
            goes_to_file: true,
            is_of_a_category: false,
        }
    }
}

/// The lines written together.
#[derive(Debug, Default)]
struct Batch {
    for_the_file: String,
    for_the_console: String,
    line_count: usize,
    has_a_category: bool,
}

impl Batch {
    fn push(&mut self, line: &OutputLine) {
        self.line_count = self.line_count.saturating_add(1);
        self.has_a_category |= line.is_of_a_category;
        self.for_the_console.push_str(&line.text);
        if line.goes_to_file {
            self.for_the_file.push_str(&line.text);
        }
    }

    fn clear(&mut self) {
        self.for_the_file.clear();
        self.for_the_console.clear();
        self.line_count = 0;
        self.has_a_category = false;
    }
}

/// How fast the lines come.
#[derive(Debug)]
struct Pace {
    window_start: Instant,
    /// The lines written since.
    line_count: usize,
    has_a_category: bool,
}

impl Pace {
    fn starting_at(now: Instant) -> Pace {
        Pace {
            window_start: now,
            line_count: 0,
            has_a_category: false,
        }
    }

    /// `batch` was written by `now`: whether its lines are those of a burst that nobody watches.
    fn is_burst_after(&mut self, batch: &Batch, now: Instant) -> bool {
        if now.saturating_duration_since(self.window_start) > BURST_WINDOW {
            *self = Pace::starting_at(now);
        }
        self.line_count = self.line_count.saturating_add(batch.line_count);
        self.has_a_category |= batch.has_a_category;
        self.line_count > BURST_LINES && !self.has_a_category
    }
}

/// What the writer is sent.
#[derive(Debug)]
enum WriterMessage {
    Line(OutputLine),
    /// A request to be told once every line queued before is written.
    Flush(SyncSender<()>),
}

/// The queue to the writer thread.
#[derive(Debug)]
pub(super) struct BackgroundWriter {
    sender: SyncSender<WriterMessage>,
}

impl BackgroundWriter {
    /// Starts the writer thread, which writes to `output` until every sender is gone.
    ///
    /// # Errors
    ///
    /// The system's refusal to start a thread.
    pub(super) fn start(output: LineOutput) -> io::Result<BackgroundWriter> {
        let (sender, receiver) = mpsc::sync_channel(QUEUED_LINES_AT_MOST);
        thread::Builder::new()
            .name(WRITER_THREAD_NAME.to_owned())
            .spawn(move || run_writer(&receiver, output))?;
        Ok(BackgroundWriter { sender })
    }

    /// Queues `line`, waiting only while the queue is full; `false` when the writer is gone.
    pub(super) fn queue(&self, line: OutputLine) -> bool {
        self.sender.send(WriterMessage::Line(line)).is_ok()
    }

    /// Waits until every line queued before is written, at most [`FLUSH_WAIT`]; whether they were.
    pub(super) fn flush(&self) -> bool {
        let (reply_sender, reply_receiver) = mpsc::sync_channel(1);
        if self
            .sender
            .send(WriterMessage::Flush(reply_sender))
            .is_err()
        {
            return false;
        }
        reply_receiver.recv_timeout(FLUSH_WAIT).is_ok()
    }
}

/// The writer thread: every line waiting is taken, written in one batch, then the flushes asked
/// meanwhile are answered.
fn run_writer(receiver: &Receiver<WriterMessage>, mut output: LineOutput) {
    let mut batch = Batch::default();
    let mut flush_replies = Vec::new();
    let mut pace = Pace::starting_at(Instant::now());
    while let Ok(first_message) = receiver.recv() {
        take_message(first_message, &mut batch, &mut flush_replies);
        take_waiting_messages(receiver, &mut batch, &mut flush_replies);
        output.write_lines(&batch.for_the_file, &batch.for_the_console);
        let is_burst = pace.is_burst_after(&batch, Instant::now());
        batch.clear();
        for reply in flush_replies.drain(..) {
            // A flusher that stopped waiting has nothing left to hear.
            let _flusher_gone = reply.send(());
        }
        if is_burst {
            thread::sleep(REST_IN_A_BURST);
        }
    }
}

/// Every message already queued, taken without waiting.
fn take_waiting_messages(
    receiver: &Receiver<WriterMessage>,
    batch: &mut Batch,
    flush_replies: &mut Vec<SyncSender<()>>,
) {
    loop {
        match receiver.try_recv() {
            Ok(message) => take_message(message, batch, flush_replies),
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => return,
        }
    }
}

/// A line joins the batch; a flush waits for it to be written.
fn take_message(
    message: WriterMessage,
    batch: &mut Batch,
    flush_replies: &mut Vec<SyncSender<()>>,
) {
    match message {
        WriterMessage::Line(line) => batch.push(&line),
        WriterMessage::Flush(reply) => flush_replies.push(reply),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn batch_of(line_count: usize, is_of_a_category: bool) -> Batch {
        let mut batch = Batch::default();
        for _ in 0..line_count {
            batch.push(&OutputLine {
                is_of_a_category,
                ..OutputLine::everywhere("a line\n".to_owned())
            });
        }
        batch
    }

    /// The first of `batches`, one after the other in the same instant, after which the writer rests.
    fn first_rest_among(batches: &[Batch]) -> Option<usize> {
        let now = Instant::now();
        let mut pace = Pace::starting_at(now);
        batches
            .iter()
            .position(|batch| pace.is_burst_after(batch, now))
    }

    #[test]
    fn passing_the_writer_rests_once_the_lines_are_those_of_a_burst() {
        let one_by_one: Vec<Batch> = (0..=BURST_LINES).map(|_| batch_of(1, false)).collect();

        assert_eq!(first_rest_among(&one_by_one), Some(BURST_LINES));
        assert_eq!(
            first_rest_among(&[batch_of(BURST_LINES + 1, false)]),
            Some(0)
        );
    }

    /// A line looked for by whoever asked for a category is there at once, burst or not.
    #[test]
    fn breaking_a_log_read_closely_has_no_rest() {
        let watched = [
            batch_of(BURST_LINES + 1, true),
            batch_of(BURST_LINES, false),
        ];
        assert_eq!(first_rest_among(&watched), None);

        let one_among_the_others = [batch_of(1, true), batch_of(2 * BURST_LINES, false)];
        assert_eq!(first_rest_among(&one_among_the_others), None);
    }

    #[test]
    fn neutral_a_few_lines_are_written_without_a_rest() {
        assert_eq!(first_rest_among(&[batch_of(BURST_LINES, false)]), None);
    }

    /// The lines of a while ago count no more, nor does the category that one of them had.
    #[test]
    fn inverse_a_burst_over_leaves_the_next_line_at_once() {
        let start = Instant::now();
        let later = start + BURST_WINDOW + Duration::from_millis(1);
        let mut pace = Pace::starting_at(start);
        assert!(pace.is_burst_after(&batch_of(BURST_LINES + 1, false), start));

        assert!(!pace.is_burst_after(&batch_of(1, false), later));

        let mut watched = Pace::starting_at(start);
        assert!(!watched.is_burst_after(&batch_of(BURST_LINES + 1, true), start));
        assert!(watched.is_burst_after(&batch_of(BURST_LINES + 1, false), later));
    }

    #[test]
    fn derived_a_batch_written_leaves_nothing_to_the_next_one() {
        let mut batch = batch_of(3, true);

        batch.clear();

        assert_eq!((batch.line_count, batch.has_a_category), (0, false));
        assert!(batch.for_the_file.is_empty() && batch.for_the_console.is_empty());
    }
}
