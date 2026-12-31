//! The commands that the operator has the node run: when it starts, when it stops, when a block comes,
//! when the node warns, when a payment of a wallet changes (`-startupnotify`, `-shutdownnotify`,
//! `-blocknotify`, `-alertnotify`, `-walletnotify`).
//!
//! The shell of the system reads them, as the operator wrote them for it. What the node puts in the
//! place left for it comes from others: only what cannot mean anything to a shell enters a command.

use std::process::{Command, Stdio};
use std::thread;

use bitcoin2050_primitives::{BlockHash, Txid};

/// The places, in a command, of what it is told: the block or the payment, then for a payment its block,
/// the height of this one, and the wallet.
const HASH_PLACE: &str = "%s";
const BLOCK_PLACE: &str = "%b";
const HEIGHT_PLACE: &str = "%h";
#[cfg(unix)]
const WALLET_PLACE: &str = "%w";
/// What stands for the block and the height of a payment that is in none.
const NO_BLOCK: &str = "unconfirmed";
const NO_HEIGHT: i32 = -1;

/// A command as the operator wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyCommand {
    text: String,
}

/// What a command is told. A hash and a height are written with letters and digits alone; the name of a
/// wallet, which its owner chose, is quoted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Told<'told> {
    /// Nothing: the command says it all.
    Nothing,
    Block(&'told BlockHash),
    /// A sentence of the node itself, one word for the shell between its quotes.
    Warning(&'told str),
    Payment {
        txid: &'told Txid,
        /// The block it is in, and its height.
        block: Option<(&'told BlockHash, i32)>,
        wallet_name: &'told str,
    },
}

impl NotifyCommand {
    /// The command `text`; `None` for an empty option, or one turned off by `0`.
    #[must_use]
    pub fn of_option(text: &str) -> Option<NotifyCommand> {
        let is_off = text.trim().is_empty() || text == "0";
        (!is_off).then(|| NotifyCommand {
            text: text.to_owned(),
        })
    }

    /// The line the shell reads.
    fn line(&self, told: Told<'_>) -> String {
        match told {
            Told::Nothing => self.text.clone(),
            Told::Block(block_hash) => {
                let hash = block_hash.as_hash().to_display_hex();
                self.text.replace(HASH_PLACE, &hash)
            }
            Told::Warning(sentence) => {
                let quoted = format!("'{}'", sentence.replace('\'', ""));
                self.text.replace(HASH_PLACE, &quoted)
            }
            Told::Payment {
                txid,
                block,
                wallet_name,
            } => {
                let hash = txid.as_hash().to_display_hex();
                let block_hash = block.map_or_else(
                    || NO_BLOCK.to_owned(),
                    |(block_hash, _)| block_hash.as_hash().to_display_hex(),
                );
                let height = block.map_or(NO_HEIGHT, |(_, height)| height);
                let line = self
                    .text
                    .replace(HASH_PLACE, &hash)
                    .replace(BLOCK_PLACE, &block_hash)
                    .replace(HEIGHT_PLACE, &height.to_string());
                // The last: nothing in a name is taken for another place.
                with_wallet_name(line, wallet_name)
            }
        }
    }

    /// Runs the command and waits for its end. One that fails is written in the log, and changes
    /// nothing for the node.
    pub fn run(&self, told: Told<'_>) {
        run_line(&self.line(told));
    }

    /// Runs the command on a thread of its own: the node does not wait for it.
    pub fn run_apart(&self, told: Told<'_>) {
        let line = self.line(told);
        #[cfg(test)]
        LINES_RUN_APART.with_borrow_mut(|lines| lines.push(line.clone()));
        let started = thread::Builder::new()
            .name("notify".to_owned())
            .spawn(move || run_line(&line));
        if let Err(error) = started {
            crate::log_warning!("no thread to run a command of the operator: {error}");
        }
    }
}

#[cfg(test)]
thread_local! {
    /// The lines that this thread had run apart, in order: a test knows at once what was told, and what was not.
    pub(crate) static LINES_RUN_APART: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// `line` with the name of the wallet in its place, one word for the shell whatever it holds.
#[cfg(unix)]
fn with_wallet_name(line: String, wallet_name: &str) -> String {
    if !line.contains(WALLET_PLACE) {
        return line;
    }
    let quoted = format!("'{}'", wallet_name.replace('\'', r#"'"'"'"#));
    line.replace(WALLET_PLACE, &quoted)
}

/// The shell of Windows has no quotes that hold everything: the place stays as it is.
#[cfg(not(unix))]
fn with_wallet_name(line: String, _wallet_name: &str) -> String {
    line
}

fn run_line(line: &str) {
    let status = shell(line).stdin(Stdio::null()).status();
    match status {
        Ok(status) if status.success() => {}
        Ok(status) => {
            crate::log_warning!("runCommand error: system({line}) returned {status}");
        }
        Err(error) => crate::log_warning!("runCommand error: system({line}): {error}"),
    }
}

#[cfg(unix)]
fn shell(line: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", line]);
    command
}

#[cfg(windows)]
fn shell(line: &str) -> Command {
    use std::os::windows::process::CommandExt;

    let mut command = Command::new("cmd");
    // As it is: the shell of Windows does not read the quotes that would be added.
    command.arg("/C").raw_arg(line);
    command
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, Hash256, Txid};

    use super::{NotifyCommand, Told};

    fn command(text: &str) -> NotifyCommand {
        NotifyCommand::of_option(text).unwrap()
    }

    fn block() -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([0xab; 32]))
    }

    #[test]
    fn passing_the_hash_takes_each_place_left_for_it() {
        let told = command("echo %s > last; tell '%s'").line(Told::Block(&block()));

        let hash = "ab".repeat(32);
        assert_eq!(told, format!("echo {hash} > last; tell '{hash}'"));
    }

    #[test]
    fn neutral_a_command_told_nothing_is_read_as_it_is_written() {
        assert_eq!(command("date +%s").line(Told::Nothing), "date +%s");
    }

    #[test]
    fn breaking_an_empty_option_is_no_command() {
        for text in ["", "  ", "0"] {
            assert_eq!(NotifyCommand::of_option(text), None);
        }
    }

    /// Whatever a block is, what a command is told of it is no word of a shell.
    #[test]
    fn derived_what_is_told_is_letters_and_digits_alone() {
        for byte in 0..=u8::MAX {
            let hash = BlockHash::from_hash(Hash256::from_bytes([byte; 32]));
            let told = command("%s").line(Told::Block(&hash));
            assert_eq!(told.len(), 64);
            assert!(told.bytes().all(|letter| letter.is_ascii_alphanumeric()));
        }
    }

    #[test]
    fn passing_a_payment_is_told_with_its_block_and_its_wallet() {
        let txid = Txid::from_hash(Hash256::from_bytes([0xcd; 32]));
        let told = |block| Told::Payment {
            txid: &txid,
            block,
            wallet_name: "shop",
        };
        let block_hash = block();

        let waiting = command("tell %s %b %h").line(told(None));
        assert_eq!(waiting, format!("tell {} unconfirmed -1", "cd".repeat(32)));
        let mined = command("tell %b %h").line(told(Some((&block_hash, 7))));
        assert_eq!(mined, format!("tell {} 7", "ab".repeat(32)));
    }

    /// The name of a wallet is one word, and no place of its own, whatever its owner wrote in it.
    #[cfg(unix)]
    #[test]
    fn breaking_the_name_of_a_wallet_is_never_a_command() {
        let folder =
            crate::test_folders::own_folder().join(format!("notify-wallet-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let (told, trap) = (folder.join("told"), folder.join("trap"));
        let hostile = format!("a'; touch '{0}' $(touch '{0}') %s \"b\"", trap.display());
        let txid = Txid::from_hash(Hash256::from_bytes([0xcd; 32]));

        command(&format!("echo %w > '{}'", told.display())).run(Told::Payment {
            txid: &txid,
            block: None,
            wallet_name: &hostile,
        });

        let heard = std::fs::read_to_string(&told).unwrap();
        assert_eq!(heard, format!("{hostile}\n"));
        assert!(!trap.exists());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn passing_the_shell_runs_the_command() {
        let file = crate::test_folders::own_folder()
            .join(format!("notify-command-{}", std::process::id()));
        command(&format!("printf '%s' > '{}'", file.display())).run(Told::Block(&block()));

        assert_eq!(std::fs::read_to_string(&file).unwrap(), "ab".repeat(32));
        std::fs::remove_file(&file).unwrap();
    }
}
