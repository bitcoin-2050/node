//! What a node that does not start tells its owner to remove, done word for word: it starts at the first try, whatever the form of its coins and wherever its
//! blocks are, and what it told to leave is still there.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::path::{Path, PathBuf};

use daemon::{Daemon, Network, fresh_directory, refusal_to_go_on};
use serde_json::json;

const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const WALLET: &str = "savings";
const BLOCK_COUNT: u64 = 30;
/// Enough for `-fastprune` to delete a file under the last 288 blocks.
const BLOCK_COUNT_TO_PRUNE: u64 = 1_000;
const HEIGHT_TO_PRUNE: u64 = 700;
const WAIT_MS: u64 = 60_000;

/// Where the coins and the blocks are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    CoinsInOneFile,
    CoinsInAFolder,
    BlocksElsewhere,
}

const EVERY_LAYOUT: [Layout; 3] = [
    Layout::CoinsInOneFile,
    Layout::CoinsInAFolder,
    Layout::BlocksElsewhere,
];

/// A refusal may say what to do first, and what to do when that is not enough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Advice {
    First,
    Last,
}

impl Advice {
    fn in_the(self, refusal: &str) -> &str {
        match self {
            Advice::First => refusal.split_once("If it refuses again").unwrap().0,
            Advice::Last => refusal,
        }
    }
}

/// A node that was stopped, what it is started with, and where its files are.
struct Stopped {
    data_directory: PathBuf,
    blocks_root: PathBuf,
    layout: Layout,
    options: Vec<String>,
    height: u64,
}

impl Stopped {
    /// A node with a wallet and a chain; pruned by hand when `is_pruned`.
    fn new(name: &str, layout: Layout, is_pruned: bool) -> Stopped {
        let name = format!("advice-{name}-{layout:?}").to_lowercase();
        let mut options = vec!["-connect=0".to_owned(), "-fastprune".to_owned()];
        let form = match layout {
            Layout::CoinsInOneFile => "memory",
            Layout::CoinsInAFolder | Layout::BlocksElsewhere => "disk",
        };
        options.push(format!("-utxo-state={form}"));
        let other_disk = fresh_directory(&format!("{name}-other-disk"));
        if layout == Layout::BlocksElsewhere {
            std::fs::create_dir_all(&other_disk).unwrap();
            options.push(format!("-blocksdir={}", other_disk.display()));
        }
        let mut pruning = options.clone();
        pruning.push(format!("-prune={}", u8::from(is_pruned)));
        let mut node = Daemon::start_with(&name, &words_of(&pruning));
        node.expect("createwallet", &json!([WALLET]));
        let height = if is_pruned {
            BLOCK_COUNT_TO_PRUNE
        } else {
            BLOCK_COUNT
        };
        node.expect("generatetoaddress", &json!([height, ANYBODY]));
        if is_pruned {
            node.expect("pruneblockchain", &json!([HEIGHT_TO_PRUNE]));
        }
        let data_directory = node.directory.clone();
        node.leave();
        Stopped {
            blocks_root: match layout {
                Layout::BlocksElsewhere => other_disk.join("regtest"),
                Layout::CoinsInOneFile | Layout::CoinsInAFolder => data_directory.join("regtest"),
            },
            data_directory,
            layout,
            options: pruning,
            height,
        }
    }

    fn network_directory(&self) -> PathBuf {
        self.data_directory.join("regtest")
    }

    fn blocks(&self) -> PathBuf {
        self.blocks_root.join("blocks")
    }

    fn damage_the_coins(&self) {
        let file = match self.layout {
            Layout::CoinsInOneFile => self.network_directory().join("utxo-set.bin"),
            Layout::CoinsInAFolder | Layout::BlocksElsewhere => {
                self.network_directory().join("chainstate/MANIFEST")
            }
        };
        change_a_byte(&file, |length| length / 2);
    }

    fn damage_the_last_record_of(&self, name: &str) {
        let file = self.blocks().join(name);
        let bytes = std::fs::read(&file).unwrap();
        let end_of_the_records = bytes.iter().rposition(|byte| *byte != 0).unwrap();
        change_a_byte(&file, |_length| end_of_the_records - 10);
    }

    /// The node refuses to start; what it says is done; then it starts, at once, at the height `expected`.
    fn starts_once_its_advice_is_followed(&self, expected: u64) {
        self.starts_once_this_is_done(Advice::Last, expected);
    }

    fn starts_once_this_is_done(&self, advice: Advice, expected: u64) {
        let refusal = refusal_to_go_on(
            Network::Regtest,
            &self.data_directory,
            &words_of(&self.options),
        );
        for path in self.told_to_remove(advice.in_the(&refusal)) {
            assert!(path.exists(), "{} is not there: {refusal}", path.display());
            if path.is_dir() {
                std::fs::remove_dir_all(&path).unwrap();
            } else {
                std::fs::remove_file(&path).unwrap();
            }
        }

        self.starts_with(&words_of(&self.options), expected, &refusal);
    }

    /// The node refuses to start, and says to start it once with `-reindex`: every block is still in its files.
    fn starts_once_it_reads_its_files_again(&self) {
        let mut options = words_of(&self.options);
        let refusal = refusal_to_go_on(Network::Regtest, &self.data_directory, &options);
        assert!(refusal.contains("start once with -reindex"), "{refusal}");

        options.push("-reindex");
        self.starts_with(&options, self.height, &refusal);
    }

    /// It starts with `options`, at the height `expected`, and has its wallet; `refusal` is what it said before.
    fn starts_with(&self, options: &[&str], expected: u64, refusal: &str) {
        let mut node = Daemon::start_in(&self.data_directory, options);

        let reached = node.expect("waitforblockheight", &json!([expected, WAIT_MS]));
        assert_eq!(reached["height"], json!(expected), "{refusal}");
        let kept = node.expect("listwalletdir", &json!([]));
        assert_eq!(kept["wallets"][0]["name"], json!(WALLET), "{refusal}");
    }

    /// The files and the folders that the last advice of `refusal` names, up to what it says to leave or to do next.
    fn told_to_remove(&self, refusal: &str) -> Vec<PathBuf> {
        let advice_start = ["remove ", "Remove ", "delete ", "Delete "]
            .iter()
            .filter_map(|verb| refusal.rfind(verb))
            .max()
            .unwrap_or_else(|| panic!("no advice: {refusal}"));
        let advice = &refusal[advice_start..];
        let advice_end = [", leave", " first", " alone", ", and start", ": ", " too,"]
            .iter()
            .filter_map(|end| advice.find(end))
            .min()
            .unwrap_or(advice.len());
        let named = &advice[..advice_end];
        // "the blocks and the chainstate, that is …": what comes after are their names.
        let named = named
            .split_once("that is ")
            .map_or(named, |(_what, names)| names);
        let mut told = Vec::new();
        for word in named.split([' ', ',']) {
            match word {
                // By its name alone, it is beside the coins, unless the advice says where -blocksdir puts it.
                "blocks" if refusal.contains("With -blocksdir,") => told.push(self.blocks()),
                "blocks" => told.push(self.network_directory().join("blocks")),
                "chainstate" | "utxo-set.bin" | "peers.dat" => {
                    told.push(self.network_directory().join(word));
                }
                "(or" => {
                    // One of the two: the one that is there.
                    let first = told.pop().unwrap();
                    let other = self.network_directory().join("utxo-set.bin");
                    told.push(if first.exists() { first } else { other });
                    break;
                }
                "file" if named.ends_with("this file") => {
                    told.push(self.blocks().join("block-encoding"));
                }
                path if Path::new(path).ends_with("blocks") => told.push(PathBuf::from(path)),
                _ => {}
            }
        }
        assert!(!told.is_empty(), "nothing is named: {named}");
        told
    }
}

fn words_of(options: &[String]) -> Vec<&str> {
    options.iter().map(String::as_str).collect()
}

/// Changes a byte of `file`, at the place that `place_in` gives for its length.
fn change_a_byte(file: &Path, place_in: impl Fn(usize) -> usize) {
    let mut bytes = std::fs::read(file).unwrap();
    let place = place_in(bytes.len());
    bytes[place] ^= 1;
    std::fs::write(file, bytes).unwrap();
}

#[test]
fn passing_damaged_coins_of_a_node_with_every_block_are_made_again() {
    for layout in EVERY_LAYOUT {
        let stopped = Stopped::new("coins", layout, false);
        stopped.damage_the_coins();

        stopped.starts_once_its_advice_is_followed(stopped.height);
    }
}

#[test]
fn breaking_damaged_coins_of_a_node_that_pruned_start_the_chain_again() {
    for layout in EVERY_LAYOUT {
        let stopped = Stopped::new("coins-pruned", layout, true);
        stopped.damage_the_coins();

        stopped.starts_once_its_advice_is_followed(0);
    }
}

#[test]
fn breaking_a_damaged_last_block_starts_the_chain_again() {
    for layout in EVERY_LAYOUT {
        let stopped = Stopped::new("block", layout, false);
        stopped.damage_the_last_record_of("blocks-00000.dat");

        stopped.starts_once_its_advice_is_followed(0);
    }
}

/// The coins alone go, and the node loses nothing else: the damaged block is asked of its peers, and it has none here.
#[test]
fn passing_a_damaged_last_block_costs_the_coins_and_this_block() {
    for layout in EVERY_LAYOUT {
        let stopped = Stopped::new("block-first", layout, false);
        stopped.damage_the_last_record_of("blocks-00000.dat");

        stopped.starts_once_this_is_done(Advice::First, stopped.height - 1);
    }
}

/// What a block spent is computed again from the blocks.
#[test]
fn inverse_damaged_undo_data_costs_the_coins_alone() {
    for layout in EVERY_LAYOUT {
        let stopped = Stopped::new("undo-first", layout, false);
        stopped.damage_the_last_record_of("undo-00000.dat");

        stopped.starts_once_this_is_done(Advice::First, stopped.height);
    }
}

#[test]
fn passing_a_damaged_list_of_the_blocks_is_made_again_from_their_files() {
    for layout in EVERY_LAYOUT {
        let stopped = Stopped::new("list", layout, false);
        change_a_byte(&stopped.blocks().join("block-index.log"), |_length| 0);

        stopped.starts_once_it_reads_its_files_again();
    }
}

#[test]
fn breaking_a_damaged_list_of_the_blocks_of_a_node_that_pruned_starts_the_chain_again() {
    for layout in EVERY_LAYOUT {
        let stopped = Stopped::new("list-pruned", layout, true);
        change_a_byte(&stopped.blocks().join("block-index.log"), |_length| 0);

        stopped.starts_once_its_advice_is_followed(0);
    }
}

#[test]
fn breaking_a_node_that_pruned_and_keeps_every_block_from_now_on_starts_the_chain_again() {
    for layout in EVERY_LAYOUT {
        let mut stopped = Stopped::new("pruned", layout, true);
        *stopped.options.last_mut().unwrap() = "-prune=0".to_owned();

        stopped.starts_once_its_advice_is_followed(0);
    }
}

#[test]
fn inverse_coins_whose_blocks_are_gone_for_good_leave_too() {
    for layout in EVERY_LAYOUT {
        let stopped = Stopped::new("no-block", layout, false);
        std::fs::remove_dir_all(stopped.blocks()).unwrap();

        stopped.starts_once_its_advice_is_followed(0);
    }
}

#[test]
fn neutral_a_small_file_that_goes_alone_costs_nothing_else() {
    for layout in EVERY_LAYOUT {
        let encoding = Stopped::new("encoding", layout, false);
        change_a_byte(&encoding.blocks().join("block-encoding"), |_length| 1);
        encoding.starts_once_its_advice_is_followed(encoding.height);

        let peers = Stopped::new("peers", layout, false);
        std::fs::write(peers.network_directory().join("peers.dat"), b"no peers").unwrap();
        peers.starts_once_its_advice_is_followed(peers.height);
    }
}
