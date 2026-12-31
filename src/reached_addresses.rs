//! The addresses that answered the node when it called them: when for the first time, when for the last, how many times. Those
//! that answer for days are the ones to give to a node that knows nobody.
//!
//! They are kept in a file of their own, in plain text: an earlier version of the node refuses a peers file that holds more
//! than it knows, and goes on without looking at this one.

use std::collections::HashMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use bitcoin2050_utxo_store::held_files;

use crate::peer_endpoint::PeerEndpoint;
use crate::system_files::replace_file;

/// The file, beside the peers file.
const FILE_NAME: &str = "reached.tsv";
const FIRST_LINE: &str =
    "# address\tfirst answer\tlast answer\tanswers (times in seconds since 1970)";
/// Years of calls: past them, the one silent for the longest goes.
const MOST_ADDRESSES: usize = 20_000;
/// More than so many lines of the longest address take: a longer file is not one of ours.
const MOST_FILE_BYTES: u64 = 4 * 1_024 * 1_024;

/// What the node knows of the answers of an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answers {
    pub first_at_seconds: u32,
    /// The last time it was known to answer: a connection that lasts counts until its end.
    pub last_at_seconds: u32,
    /// How many connections it took.
    pub count: u32,
}

/// The answers of each address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReachedAddresses {
    by_address: HashMap<PeerEndpoint, Answers>,
    /// Whether something is known that the file does not hold.
    has_news: bool,
}

/// Where a node keeps them, its peers file in `directory`.
#[must_use]
pub fn reached_file_in(directory: &Path) -> PathBuf {
    directory.join(FILE_NAME)
}

impl ReachedAddresses {
    /// `address` took a connection at `now_seconds`.
    pub fn note_answer(&mut self, address: PeerEndpoint, now_seconds: u32) {
        if !address.host().is_routable() {
            // On the operator's own network, or this very computer: of no use to anybody else.
            return;
        }
        let answers = self.by_address.entry(address).or_insert(Answers {
            first_at_seconds: now_seconds,
            last_at_seconds: now_seconds,
            count: 0,
        });
        answers.last_at_seconds = answers.last_at_seconds.max(now_seconds);
        answers.count = answers.count.saturating_add(1);
        self.has_news = true;
        if self.by_address.len() > MOST_ADDRESSES {
            self.forget_the_most_silent();
        }
    }

    /// The connection that `address` took is still there at `now_seconds`, or ends then.
    pub fn note_still_there(&mut self, address: &PeerEndpoint, now_seconds: u32) {
        if let Some(answers) = self.by_address.get_mut(address) {
            answers.last_at_seconds = answers.last_at_seconds.max(now_seconds);
            self.has_news = true;
        }
    }

    #[must_use]
    pub fn answers_of(&self, address: &PeerEndpoint) -> Option<Answers> {
        self.by_address.get(address).copied()
    }

    fn forget_the_most_silent(&mut self) {
        let by_silence = self
            .by_address
            .iter()
            .min_by_key(|(_, answers)| answers.last_at_seconds);
        if let Some(most_silent) = by_silence.map(|(address, _)| *address) {
            self.by_address.remove(&most_silent);
        }
    }

    /// Those of the file at `path`; none when there is no file. A line that does not read is left aside, and told.
    ///
    /// # Errors
    ///
    /// The file system's.
    pub fn read_from(path: &Path) -> io::Result<ReachedAddresses> {
        let file = match held_files::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(ReachedAddresses::default());
            }
            Err(error) => return Err(error),
        };
        let mut text = Vec::new();
        file.take(MOST_FILE_BYTES).read_to_end(&mut text)?;
        let (reached, unread_count) = ReachedAddresses::of_text(&String::from_utf8_lossy(&text));
        if unread_count > 0 {
            crate::log_warning!(
                "{unread_count} lines of {} do not read, and are left aside",
                path.display()
            );
        }
        Ok(reached)
    }

    /// The addresses of `text`, and how many of its lines do not read.
    fn of_text(text: &str) -> (ReachedAddresses, usize) {
        let mut reached = ReachedAddresses::default();
        let mut unread_count: usize = 0;
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            match line_of_an_address(line) {
                Some((address, answers)) if reached.by_address.len() < MOST_ADDRESSES => {
                    reached.by_address.insert(address, answers);
                }
                Some(_) | None => unread_count = unread_count.saturating_add(1),
            }
        }
        (reached, unread_count)
    }

    /// Writes them at `path`, whole or not at all, if the file lacks something. A node that never reached anybody writes
    /// none.
    ///
    /// # Errors
    ///
    /// The file system's: the file is then as it was.
    pub fn write_if_needed(&mut self, path: &Path) -> io::Result<()> {
        if !self.has_news {
            return Ok(());
        }
        replace_file(path, self.to_text().as_bytes())?;
        self.has_news = false;
        Ok(())
    }

    /// One line for each address, in an order that does not depend on when they came.
    fn to_text(&self) -> String {
        let mut lines: Vec<String> = Vec::with_capacity(self.by_address.len());
        for (address, answers) in &self.by_address {
            let Answers {
                first_at_seconds,
                last_at_seconds,
                count,
            } = answers;
            lines.push(format!(
                "{address}\t{first_at_seconds}\t{last_at_seconds}\t{count}"
            ));
        }
        lines.sort_unstable();
        let mut text = format!("{FIRST_LINE}\n");
        for line in lines {
            text.push_str(&line);
            text.push('\n');
        }
        text
    }
}

fn line_of_an_address(line: &str) -> Option<(PeerEndpoint, Answers)> {
    let mut fields = line.split('\t');
    let address: PeerEndpoint = fields.next()?.parse().ok()?;
    let answers = Answers {
        first_at_seconds: fields.next()?.parse().ok()?,
        last_at_seconds: fields.next()?.parse().ok()?,
        count: fields.next()?.parse().ok()?,
    };
    let is_whole = fields.next().is_none();
    let is_in_order = answers.first_at_seconds <= answers.last_at_seconds && answers.count > 0;
    (is_whole && is_in_order).then_some((address, answers))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOON: u32 = 1_800_000_000;
    const ONE_HOUR: u32 = 3_600;

    fn public(last_byte: u8) -> PeerEndpoint {
        format!("8.8.4.{last_byte}:8333").parse().unwrap()
    }

    fn file(name: &str) -> PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-reached-{name}-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&directory));
        std::fs::create_dir_all(&directory).unwrap();
        reached_file_in(&directory)
    }

    /// Called twice, there for an hour the second time.
    fn two_answers() -> ReachedAddresses {
        let mut reached = ReachedAddresses::default();
        reached.note_answer(public(1), NOON);
        reached.note_answer(public(1), NOON + ONE_HOUR);
        reached.note_still_there(&public(1), NOON + 2 * ONE_HOUR);
        reached
    }

    #[test]
    fn passing_the_first_and_the_last_answer_are_kept_with_their_number() {
        let expected = Answers {
            first_at_seconds: NOON,
            last_at_seconds: NOON + 2 * ONE_HOUR,
            count: 2,
        };
        assert_eq!(two_answers().answers_of(&public(1)), Some(expected));
    }

    #[test]
    fn inverse_what_is_written_reads_back() {
        let path = file("read-back");
        let mut reached = two_answers();
        reached.note_answer("[2001:4860:4860::8888]:8333".parse().unwrap(), NOON);
        reached.write_if_needed(&path).unwrap();

        let read = ReachedAddresses::read_from(&path).unwrap();

        assert_eq!(read, reached);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// The node starts all the same, with the lines that read.
    #[test]
    fn breaking_a_line_that_does_not_read_costs_its_address_alone() {
        let good = two_answers().to_text();
        for damaged in [
            "8.8.4.2:8333\t5",
            "8.8.4.2:8333\t9\t5\t1",
            "8.8.4.2:8333\t5\t9\t0",
            "8.8.4.2:8333\t5\t9\t1\tmore",
            "nowhere\t5\t9\t1",
            "\u{fffd}",
        ] {
            let (read, unread_count) = ReachedAddresses::of_text(&format!("{damaged}\n{good}"));
            assert_eq!(unread_count, 1, "{damaged}");
            assert_eq!(read.by_address, two_answers().by_address, "{damaged}");
        }
    }

    /// Nobody was reached, or only the operator's own computers: no file is made.
    #[test]
    fn neutral_a_node_that_reached_nobody_writes_nothing() {
        let path = file("nobody");
        let mut reached = ReachedAddresses::read_from(&path).unwrap();
        reached.note_answer("127.0.0.1:8333".parse().unwrap(), NOON);
        reached.note_answer("192.168.1.2:8333".parse().unwrap(), NOON);
        reached.note_still_there(&public(1), NOON);

        reached.write_if_needed(&path).unwrap();

        assert!(!path.exists());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn derived_past_the_most_kept_the_one_silent_for_the_longest_goes() {
        let mut reached = ReachedAddresses::default();
        let address_of = |number: u32| -> PeerEndpoint {
            let [_, high, middle, low] = number.to_be_bytes();
            format!("8.{high}.{middle}.{low}:8333").parse().unwrap()
        };
        let most = u32::try_from(MOST_ADDRESSES).unwrap();
        for number in 0..=most {
            reached.note_answer(address_of(number), NOON + number);
        }
        assert_eq!(reached.by_address.len(), MOST_ADDRESSES);
        assert_eq!(reached.answers_of(&address_of(0)), None);
        assert!(reached.answers_of(&address_of(most)).is_some());
        assert!(u64::try_from(reached.to_text().len()).unwrap() < MOST_FILE_BYTES);
    }
}
