//! The index against a model that keeps everything in memory: blocks added, taken back, written, put
//! together, and the index opened again after a stop or a cut.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, Hash256, MerkleRoot, OutPoint, SerializedAmount, Transaction,
    TransactionInput, TransactionOutput, Txid, Witness,
};
use bitcoin2050_utxo_store::Coin;

use super::*;
use crate::chain::ChainName;
use crate::clock::Instant;

const PATIENCE: Duration = Duration::from_secs(120);
const SMALL: Sizes = Sizes {
    full_movements: 60,
    full_blocks: 8,
    files_gathered: 3,
    files_gathered_before_the_tip: 3,
};
const SCRIPT_COUNT: u64 = 6;

/// Numbers that are the same at each run.
struct Numbers(u64);

impl Numbers {
    fn next_below(&mut self, bound: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % bound
    }
}

fn script_of(number: u64) -> Vec<u8> {
    let mut script = vec![0x51, 32];
    script.extend([u8::try_from(number).unwrap(); 32]);
    script
}

fn coin_of(script: u64, amount_sats: u64) -> Coin {
    Coin {
        height: 1,
        is_coinbase: false,
        amount_sats,
        script_pubkey: script_of(script).as_slice().into(),
    }
}

/// A block of the model: what it made, by script and amount, and what it took.
#[derive(Debug, Clone)]
struct ModelBlock {
    height: u32,
    block: Block,
    taken: Vec<(u64, u64)>,
    /// What each transaction leaves to the miner.
    fees_sats: Vec<u64>,
}

impl ModelBlock {
    fn new(height: u32, parent: BlockHash, numbers: &mut Numbers) -> ModelBlock {
        let mut transactions = Vec::new();
        let mut taken = Vec::new();
        let mut every_fee = Vec::new();
        for position in 0..=numbers.next_below(3) {
            let mut outputs = Vec::new();
            let mut given_sats = 0;
            for _ in 0..=numbers.next_below(3) {
                let amount_sats = numbers.next_below(5) * 1_000;
                given_sats += amount_sats;
                outputs.push(TransactionOutput {
                    value: SerializedAmount(i64::try_from(amount_sats).unwrap()),
                    script_pubkey: script_of(numbers.next_below(SCRIPT_COUNT)).into(),
                });
            }
            let input_count = 1 + numbers.next_below(3);
            let mut fee_sats = 0;
            if position > 0 {
                fee_sats = numbers.next_below(300);
                taken.push((numbers.next_below(SCRIPT_COUNT), given_sats + fee_sats));
                for _ in 1..input_count {
                    let amount_sats = numbers.next_below(5) * 1_000;
                    fee_sats += amount_sats;
                    taken.push((numbers.next_below(SCRIPT_COUNT), amount_sats));
                }
            }
            every_fee.push(fee_sats);
            let number = numbers.next_below(u64::MAX);
            transactions.push(transaction_of(number, input_count, outputs));
        }
        let header = BlockHeader {
            version: 1,
            previous_block_hash: parent,
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: height,
            bits: 0x207f_ffff,
            nonce: u32::try_from(numbers.next_below(1 << 32)).unwrap(),
        };
        ModelBlock {
            height,
            block: Block {
                header,
                transactions,
            },
            taken,
            fees_sats: every_fee,
        }
    }

    fn hash(&self) -> BlockHash {
        self.block.header.block_hash()
    }

    fn add_to(&self, index: &AddressIndex) -> Result<(), FeedError> {
        let coins: Vec<Coin> = self
            .taken
            .iter()
            .map(|(script, amount_sats)| coin_of(*script, *amount_sats))
            .collect();
        let replaced = std::iter::empty();
        let indexed =
            IndexedBlock::of_stored(self.height, &self.block, coins.iter(), replaced).unwrap();
        index.add_block(&indexed)
    }

    fn movement_of(&self, script: u64) -> Option<Movement> {
        let mut movement = Movement {
            height: self.height,
            received_sats: 0,
            sent_sats: 0,
        };
        let mut is_there = false;
        for output in self.block.transactions.iter().flat_map(|one| &one.outputs) {
            if output.script_pubkey == script_of(script) {
                is_there = true;
                movement.received_sats += u64::try_from(output.value.0).unwrap();
            }
        }
        for (taken_script, amount_sats) in &self.taken {
            if *taken_script == script {
                is_there = true;
                movement.sent_sats += amount_sats;
            }
        }
        is_there.then_some(movement)
    }
}

fn transaction_of(number: u64, input_count: u64, outputs: Vec<TransactionOutput>) -> Transaction {
    let input_at = |output_index: u64| TransactionInput {
        previous_output: OutPoint {
            txid: Txid::from_hash(Hash256::double_sha256(&number.to_le_bytes())),
            output_index: u32::try_from(output_index).unwrap(),
        },
        script_sig: Vec::new(),
        sequence: 0,
        witness: Witness::default(),
    };
    Transaction {
        version: 2,
        inputs: (0..input_count).map(input_at).collect(),
        outputs,
        lock_time: 0,
    }
}

/// The index of a directory of its own, gone with this, and the chain it was given.
struct Indexed {
    directory: PathBuf,
    running: Option<RunningAddressIndex>,
    blocks: BTreeMap<u32, ModelBlock>,
    numbers: Numbers,
}

impl Indexed {
    fn new(name: &str) -> Indexed {
        let directory = crate::test_folders::own_folder().join(format!(
            "bitcoin2050-address-index-{name}-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&directory).ok();
        let mut indexed = Indexed {
            directory,
            running: None,
            blocks: BTreeMap::new(),
            numbers: Numbers(7),
        };
        indexed.open();
        indexed
    }

    fn open(&mut self) {
        self.running = Some(start_in(&self.directory).unwrap());
    }

    fn stop(&mut self) {
        self.running.take().unwrap().stop();
    }

    fn index(&self) -> Arc<AddressIndex> {
        Arc::clone(&self.running.as_ref().unwrap().index)
    }

    fn next_block(&mut self) -> ModelBlock {
        let last = self.blocks.last_key_value();
        let height = last.map_or(1, |(height, _block)| height + 1);
        let parent = last.map_or(BlockHash::from_hash(Hash256::ZERO), |(_height, block)| {
            block.hash()
        });
        ModelBlock::new(height, parent, &mut self.numbers)
    }

    fn grow(&mut self, count: u32) {
        for _ in 0..count {
            let block = self.next_block();
            block.add_to(&self.index()).unwrap();
            self.blocks.insert(block.height, block);
        }
    }

    /// The chain leaves the blocks above `height`, without telling the index.
    fn forget_above(&mut self, height: u32) {
        self.blocks.split_off(&(height + 1));
    }

    fn block_at(&self, height: u32) -> BlockAt {
        BlockAt {
            height,
            block_hash: self.blocks[&height].hash(),
        }
    }

    /// Every answer of the index is the model's.
    fn check(&self) {
        let index = self.index();
        for script in 0..=SCRIPT_COUNT {
            let mut expected: Vec<Movement> = self
                .blocks
                .values()
                .filter_map(|block| block.movement_of(script))
                .collect();
            expected.reverse();
            let found = index.movements(&script_of(script), u32::MAX, 10_000);
            assert_eq!(found.unwrap(), expected, "script {script}");
            let totals = index.totals(&script_of(script), u32::MAX).unwrap();
            assert_eq!(totals, totals_of(&expected), "script {script}");
            let half_way = u32::try_from(self.blocks.len() / 2).unwrap();
            let older: Vec<Movement> = expected
                .into_iter()
                .filter(|movement| movement.height < half_way)
                .collect();
            let totals_then = index.totals(&script_of(script), half_way).unwrap();
            assert_eq!(totals_then, totals_of(&older), "script {script}");
        }
        for block in self.blocks.values() {
            for (transaction, fee_sats) in block.block.transactions.iter().zip(&block.fees_sats) {
                let places = index.places_of_transaction(&transaction.txid());
                let expected = TransactionPlace {
                    height: block.height,
                    fee_sats: *fee_sats,
                };
                assert_eq!(places.unwrap(), [expected]);
            }
        }
        let best = self.blocks.keys().last().copied();
        let whole_up_to = index.whole_up_to().map(|last| last.height);
        assert_eq!(whole_up_to, best);
    }

    fn files(&self) -> Vec<String> {
        let entries = std::fs::read_dir(&self.directory).unwrap();
        let mut names: Vec<String> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != "secret")
            .collect();
        names.sort();
        names
    }

    fn wait_for_files(&self, what: &str, is_right: impl Fn(&[String]) -> bool) {
        let started = Instant::now();
        while !is_right(&self.files()) {
            assert!(started.elapsed() < PATIENCE, "{what}: {:?}", self.files());
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Indexed {
    fn drop(&mut self) {
        if let Some(running) = self.running.take() {
            running.stop();
        }
        std::fs::remove_dir_all(&self.directory).ok();
    }
}

fn start_in(directory: &Path) -> Result<RunningAddressIndex, IndexError> {
    let nothing = PublishedChain::new(ChainName::Regtest, None);
    RunningAddressIndex::start_with(directory, nothing, SMALL)
}

fn totals_of(newest_first: &[Movement]) -> ScriptTotals {
    let first = newest_first.last().map(|movement| movement.height);
    let last = newest_first.first().map(|movement| movement.height);
    ScriptTotals {
        received_sats: newest_first.iter().map(|one| one.received_sats).sum(),
        sent_sats: newest_first.iter().map(|one| one.sent_sats).sum(),
        block_count: u64::try_from(newest_first.len()).unwrap(),
        heights: first.zip(last),
    }
}

#[test]
fn passing_what_each_script_did_is_found_in_memory_and_in_the_files() {
    let mut indexed = Indexed::new("found");
    for _ in 0..30 {
        indexed.grow(7);
        indexed.check();
        indexed.index().flush().unwrap();
        indexed.check();
    }
}

/// A page at a time, as an interface asks: the pages put end to end are the whole history.
#[test]
fn passing_the_pages_of_a_history_follow_one_another() {
    let mut indexed = Indexed::new("pages");
    indexed.grow(150);
    let index = indexed.index();
    let script = script_of(2);
    let whole = index.movements(&script, u32::MAX, 10_000).unwrap();
    for page_size in [1, 2, 7, 50] {
        let mut before_height = u32::MAX;
        let mut pages = Vec::new();
        loop {
            let page = index.movements(&script, before_height, page_size).unwrap();
            assert!(page.len() <= page_size);
            let Some(last) = page.last() else {
                break;
            };
            before_height = last.height;
            pages.extend(page);
        }
        assert_eq!(pages, whole, "pages of {page_size}");
    }
    assert_eq!(index.movements(&script, u32::MAX, 0).unwrap(), []);
    for movement in &whole {
        let found = index.movement_at(&script, movement.height).unwrap();
        assert_eq!(found, Some(*movement));
    }
    assert_eq!(index.movement_at(&script, 151).unwrap(), None);
}

/// The files are put together as they come, then all of them at the tip.
#[test]
fn derived_the_files_put_together_hold_the_same_rows() {
    let mut indexed = Indexed::new("merged");
    indexed.grow(400);
    indexed.index().flush().unwrap();
    indexed.grow(8);
    indexed.index().flush().unwrap();
    indexed.wait_for_files("the files gathered", |files| {
        files.iter().any(|name| name.ends_with("-1.table"))
    });
    indexed.check();

    indexed.index().tidy_at_the_tip();
    // The last blocks stay apart: a branch may take their place.
    let is_tidy = |files: &[String]| {
        let whole = files.iter().filter(|name| name.ends_with("-2.table"));
        whole.count() == 2 * PART_COUNT_FOR_TESTS
    };
    indexed.wait_for_files("the whole files", is_tidy);
    let last_height_of = |name: &String| name.split('-').nth(2).unwrap().parse::<u32>().unwrap();
    let last_settled = 408 - contents::BLOCKS_A_BRANCH_MAY_REPLACE;
    for name in indexed.files() {
        let is_fresh = name.ends_with("-0.table");
        assert!(is_fresh || last_height_of(&name) <= last_settled, "{name}");
    }
    indexed.check();
    indexed.stop();
    indexed.open();
    indexed.check();
    indexed.grow(20);
    indexed.check();
}

const PART_COUNT_FOR_TESTS: usize = rows::PART_COUNT;

/// Without a flush, a stop loses the last blocks: the index is then behind, and takes them again.
#[test]
fn inverse_the_blocks_not_written_are_given_again_after_a_stop() {
    let mut indexed = Indexed::new("stopped");
    indexed.grow(50);
    indexed.index().flush().unwrap();
    indexed.grow(5);
    indexed.stop();
    indexed.open();
    let lost: Vec<ModelBlock> = indexed.blocks.split_off(&51).into_values().collect();
    let best = indexed.index().whole_up_to().unwrap();
    assert_eq!(best, indexed.block_at(50));
    indexed.check();
    for block in lost {
        block.add_to(&indexed.index()).unwrap();
        indexed.blocks.insert(block.height, block);
    }
    indexed.check();
}

/// A branch takes the place of the last blocks: in memory, written, or already put together.
#[test]
fn inverse_the_blocks_of_a_branch_left_are_forgotten() {
    for (kept, name) in [(118, "memory"), (90, "files"), (3, "whole")] {
        let mut indexed = Indexed::new(&format!("branch-{name}"));
        indexed.grow(110);
        indexed.index().flush().unwrap();
        indexed.index().flush().unwrap();
        indexed.index().tidy_at_the_tip();
        indexed.grow(10);
        indexed.forget_above(kept);
        // Told by the first block of the other branch alone.
        indexed.grow(1);
        indexed.check();
        indexed.grow(30);
        indexed.check();
        // Told before any other block.
        indexed.forget_above(kept);
        let last = indexed.block_at(kept);
        indexed.index().go_back_to(last).unwrap();
        indexed.check();
        indexed.index().flush().unwrap();
        indexed.stop();
        indexed.open();
        indexed.check();
    }
}

#[test]
fn breaking_a_block_that_does_not_follow_is_refused() {
    let mut indexed = Indexed::new("refused");
    indexed.grow(3);
    let index = indexed.index();
    let mut far = indexed.next_block();
    far.height = 6;
    assert!(matches!(
        far.add_to(&index),
        Err(FeedError::MissingBlocks {
            height: 6,
            whole_up_to: Some(3)
        })
    ));
    let mut stranger = indexed.next_block();
    stranger.block.header.previous_block_hash = BlockHash::from_hash(Hash256::ZERO);
    assert!(matches!(
        stranger.add_to(&index),
        Err(FeedError::AnotherBranch { height: 4, .. })
    ));
    indexed.check();
}

/// The blocks after a height first, those before it later: as a node that asks for the index after it
/// validated its chain.
#[test]
fn passing_the_old_blocks_may_come_after_the_new_ones() {
    let mut indexed = Indexed::new("lanes");
    let mut blocks = Vec::new();
    for _ in 0..80 {
        let block = indexed.next_block();
        indexed.blocks.insert(block.height, block.clone());
        blocks.push(block);
    }
    indexed.index().begin_at(61);
    for block in &blocks[60..70] {
        block.add_to(&indexed.index()).unwrap();
    }
    assert_eq!(indexed.index().first_missing(), Some(1));
    for (old, new) in blocks[..10].iter().zip(&blocks[70..]) {
        old.add_to(&indexed.index()).unwrap();
        new.add_to(&indexed.index()).unwrap();
    }
    indexed.index().flush().unwrap();
    indexed.stop();
    indexed.open();
    assert_eq!(indexed.index().first_missing(), Some(11));
    for block in &blocks[10..60] {
        block.add_to(&indexed.index()).unwrap();
    }
    assert_eq!(indexed.index().first_missing(), None);
    indexed.index().flush().unwrap();
    indexed.check();
    indexed.grow(5);
    indexed.check();
}

/// Whatever the order of what happens to it, the index answers as the model does.
#[test]
fn derived_any_sequence_of_events_gives_the_answers_of_the_model() {
    let mut indexed = Indexed::new("model");
    let mut choices = Numbers(42);
    for _ in 0..200 {
        match choices.next_below(10) {
            0..=4 => {
                let count = u32::try_from(choices.next_below(12)).unwrap();
                indexed.grow(count);
            }
            5 | 6 => indexed.index().flush().unwrap(),
            7 if indexed.blocks.len() > 2 => {
                let height = choices.next_below(u64::try_from(indexed.blocks.len()).unwrap());
                let height = u32::try_from(height).unwrap().max(1);
                indexed.forget_above(height);
                let last = indexed.block_at(height);
                indexed.index().go_back_to(last).unwrap();
            }
            8 => indexed.index().tidy(),
            _ => {
                indexed.index().flush().unwrap();
                indexed.stop();
                indexed.open();
            }
        }
        indexed.check();
    }
}

/// A write of the disk that fails stops the index for good: a block is never taken for written.
#[test]
fn breaking_a_failed_write_refuses_every_later_one() {
    let mut indexed = Indexed::new("failed");
    indexed.grow(5);
    // No file can be made in a directory that is gone.
    std::fs::remove_dir_all(&indexed.directory).unwrap();
    let index = indexed.index();
    for _ in 0..2 {
        assert!(matches!(index.flush(), Err(IndexError::Stopped { .. })));
    }
    // The answers in memory stay right.
    let found = index.movements(&script_of(1), u32::MAX, 100).unwrap();
    let expected = indexed.blocks.values().rev();
    let expected: Vec<Movement> = expected.filter_map(|block| block.movement_of(1)).collect();
    assert_eq!(found, expected);
}

/// The first file of the scripts of a stopped index.
fn a_file_of(indexed: &Indexed) -> PathBuf {
    let files = indexed.files();
    let name = files.iter().find(|name| name.starts_with("scripts"));
    indexed.directory.join(name.unwrap())
}

#[test]
fn breaking_a_damaged_file_is_named_and_never_read() {
    let mut indexed = Indexed::new("damaged");
    indexed.grow(6);
    indexed.index().flush().unwrap();
    let path = a_file_of(&indexed);
    let whole = std::fs::read(&path).unwrap();
    // In a page: found by the search that reads it.
    let mut damaged = whole.clone();
    damaged[1] ^= 1;
    std::fs::write(&path, &damaged).unwrap();
    let refusals = (0..SCRIPT_COUNT)
        .map(|script| indexed.index().totals(&script_of(script), u32::MAX))
        .filter(|totals| matches!(totals, Err(TableFileError::Damaged { .. })));
    assert_eq!(refusals.count(), usize::try_from(SCRIPT_COUNT).unwrap());
    // Anywhere in its end, or cut: refused at the start.
    indexed.stop();
    let mut at_the_end = whole.clone();
    let near_the_end = whole.len() - 40;
    at_the_end[near_the_end] ^= 1;
    for bytes in [&at_the_end[..], &whole[..whole.len() - 1], &[]] {
        std::fs::write(&path, bytes).unwrap();
        let refusal = start_in(&indexed.directory).unwrap_err();
        assert!(
            matches!(
                refusal,
                IndexError::File(TableFileError::Damaged { .. } | TableFileError::NotATable { .. })
            ),
            "{refusal}"
        );
    }
    std::fs::write(&path, &whole).unwrap();
    indexed.open();
    indexed.check();
}

/// An index written by another version of the node: it is named with its number, and what to do is said.
#[test]
fn breaking_an_index_of_another_format_is_refused() {
    let mut indexed = Indexed::new("format");
    indexed.grow(6);
    indexed.index().flush().unwrap();
    indexed.stop();
    let path = a_file_of(&indexed);
    let mut bytes = std::fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() = 1;
    std::fs::write(&path, bytes).unwrap();
    let refusal = start_in(&indexed.directory).unwrap_err();
    assert!(matches!(
        refusal,
        IndexError::File(TableFileError::OtherFormat { format: 1, .. })
    ));
    let directory = indexed.directory.display().to_string();
    assert!(refusal.to_string().contains(&directory), "{refusal}");
    assert!(refusal.to_string().contains("must be made again"));
}

/// A block given with other coins than those it spent: a fee made from them would be wrong.
#[test]
fn breaking_a_block_with_other_coins_is_refused() {
    let mut numbers = Numbers(3);
    let parent = BlockHash::from_hash(Hash256::ZERO);
    let mut block = ModelBlock::new(1, parent, &mut numbers);
    while block.taken.len() < 2 {
        block = ModelBlock::new(1, parent, &mut numbers);
    }
    let coins = vec![coin_of(1, 1_000_000); block.taken.len() + 1];
    for count in [0, block.taken.len() - 1, block.taken.len() + 1] {
        let given = coins.iter().take(count);
        let outcome = IndexedBlock::of_stored(1, &block.block, given, std::iter::empty());
        assert_eq!(
            outcome.err(),
            Some(CoinsMismatch { height: 1 }),
            "{count} coins"
        );
    }
}

/// Two blocks of 2010 made the same coins as two before them: the first ones, which nobody can spend any
/// more, leave the balance of their script.
#[test]
fn derived_a_coin_replaced_is_taken_from_its_script() {
    let mut indexed = Indexed::new("replaced");
    indexed.grow(1);
    let next = indexed.next_block();
    let taken = next.taken.iter();
    let spent: Vec<Coin> = taken
        .map(|(script, sats)| coin_of(*script, *sats))
        .collect();
    let replaced = [coin_of(SCRIPT_COUNT + 1, 5_000)];
    let block = IndexedBlock::of_stored(2, &next.block, spent.iter(), replaced.iter()).unwrap();
    indexed.index().add_block(&block).unwrap();
    let totals = indexed
        .index()
        .totals(&script_of(SCRIPT_COUNT + 1), u32::MAX)
        .unwrap();
    assert_eq!(totals.sent_sats, 5_000);
}

/// Without the secret its keys were made under, a file would answer that no script was ever seen.
#[test]
fn breaking_files_of_another_secret_are_refused() {
    let mut indexed = Indexed::new("secret");
    indexed.grow(6);
    indexed.index().flush().unwrap();
    indexed.stop();
    let secret = indexed.directory.join("secret");
    let kept = std::fs::read(&secret).unwrap();
    std::fs::remove_file(&secret).unwrap();
    let lost = start_in(&indexed.directory).unwrap_err();
    assert!(matches!(lost, IndexError::AnotherSecret { .. }), "{lost}");
    std::fs::write(&secret, [1; 5]).unwrap();
    let cut = start_in(&indexed.directory).unwrap_err();
    assert!(matches!(
        cut,
        IndexError::Secret(SecretError::WrongLength {
            length_bytes: 5,
            ..
        })
    ));
    std::fs::write(&secret, kept).unwrap();
    indexed.open();
    indexed.check();
}

/// Whoever lost the secret is told what brings the index back.
#[test]
fn derived_a_lost_secret_is_refused_with_what_to_do() {
    let mut indexed = Indexed::new("lost-secret");
    indexed.grow(6);
    indexed.index().flush().unwrap();
    indexed.stop();
    let secret = indexed.directory.join("secret");
    std::fs::write(&secret, [1; 5]).unwrap();
    let cut = start_in(&indexed.directory).unwrap_err();
    std::fs::remove_file(&secret).unwrap();
    let missing = start_in(&indexed.directory).unwrap_err();

    let remedy = format!(
        "Put the file `secret` back from a copy; without one, delete {}",
        indexed.directory.display()
    );
    for refusal in [cut, missing] {
        assert!(refusal.to_string().contains(&remedy), "{refusal}");
    }
}

/// What a cut leaves: a file not finished, the files a larger one took in, one table ahead of the other.
#[test]
fn neutral_what_a_cut_leaves_behind_changes_no_answer() {
    let mut indexed = Indexed::new("cut");
    indexed.grow(24);
    indexed.index().flush().unwrap();
    let before = indexed.directory.with_extension("before");
    std::fs::remove_dir_all(&before).ok();
    copy_files(&indexed.directory, &before);
    indexed.index().flush().unwrap();
    indexed.index().go_back_to(indexed.block_at(24)).unwrap();
    indexed.index().tidy();
    indexed.stop();
    copy_files(&before, &indexed.directory);
    std::fs::remove_dir_all(&before).unwrap();
    std::fs::write(indexed.directory.join("scripts-x.partial"), [1; 100]).unwrap();
    indexed.open();
    indexed.check();
    assert!(!indexed.files().iter().any(|name| name.ends_with("partial")));

    // The transactions of the last blocks written, their scripts not.
    indexed.grow(3);
    indexed.index().flush().unwrap();
    indexed.stop();
    let last = indexed
        .files()
        .into_iter()
        .rfind(|name| name.starts_with("scripts-") && name.contains("-00000027-"));
    std::fs::remove_file(indexed.directory.join(last.unwrap())).unwrap();
    indexed.open();
    let is_past = |name: &String| name.contains("-00000027-");
    assert!(!indexed.files().iter().any(is_past));
    let ahead: Vec<ModelBlock> = indexed.blocks.split_off(&25).into_values().collect();
    let best = indexed.index().whole_up_to().unwrap();
    assert_eq!(best.height, 24);
    for block in ahead {
        block.add_to(&indexed.index()).unwrap();
        indexed.blocks.insert(block.height, block);
    }
    indexed.check();
}

fn copy_files(source: &Path, target: &Path) {
    std::fs::create_dir_all(target).unwrap();
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), target.join(entry.file_name())).unwrap();
    }
}
