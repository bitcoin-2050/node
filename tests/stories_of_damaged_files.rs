//! Stories drawn at random: a node with a wallet and every index lives for a while, then a disk, or somebody, harms one of its files: gone, cut short, one
//! byte of it changed, or put back from an earlier copy. The node is started on them.
//!
//! It says what a node says whose files nobody touched, or it names the file: it stops with its name, or refuses an answer and writes the name in its log. It
//! never gives a wrong answer, and no key is lost without a word.
//!
//! `STORIES=1000 cargo test --test stories_of_damaged_files` draws more of them, and `STORY=17` plays that one alone.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use daemon::{Daemon, Departure, fresh_directory};
use serde_json::{Value, json};

const OPTIONS: [&str; 8] = [
    "-connect=0",
    "-prune=0",
    "-fallbackfee=0.0001",
    "-txindex=1",
    "-blockfilterindex=1",
    "-coinstatsindex=1",
    "-addressindex=1",
    "-txospenderindex=1",
];
/// The coins are on the disk, or in a file written at the end.
const STATES: [&str; 2] = ["-utxo-state=disk", "-utxo-state=memory"];
const WALLET: &str = "savings";
const WALLET_FILE: &str = "wallet.dat";
const COINS_FOLDER: &str = "chainstate";
/// It has a folder for each index.
const INDEXES_FOLDER: &str = "indexes";
const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// The first coin of the wallet may be spent after that many blocks.
const FIRST_BLOCKS: u32 = 102;
const FEWEST_EVENTS: u32 = 5;
/// Fewer than the addresses that the wallet watches for ahead: an old copy of it finds its coins again.
const MOST_EVENTS: u32 = 9;
const DEFAULT_STORIES: u64 = 8;
const HARMS_IN_A_STORY: usize = 5;
const STORIES_AT_ONCE: usize = 4;
const INDEX_PATIENCE: Duration = Duration::from_secs(30);
/// A node that no longer answers has left, or is about to.
const DEPARTURE_PATIENCE: Duration = Duration::from_secs(10);
/// How a node leaves when it says why. A panic has another code.
const REFUSED_CODE: i32 = 1;
/// Files that no answer comes from: a log, and what belongs to one run.
const NOT_DATA: [&str; 4] = ["debug.log", ".lock", ".cookie", "errors.txt"];
/// What changes from one start to the next, or with the disk.
const OF_THE_MOMENT: [&str; 2] = ["disk_size", "time_remaining"];

/// How the log marks what goes wrong.
const COMPLAINTS: [&str; 2] = ["[warning]", "[error]"];

struct Drawn(u64);

impl Drawn {
    fn new(seed: u64) -> Drawn {
        Drawn(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 >> 20
    }

    fn below(&mut self, bound: u32) -> u32 {
        u32::try_from(self.next() % u64::from(bound)).unwrap()
    }

    fn position_in(&mut self, length: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(length).unwrap()).unwrap()
    }

    fn one_of<'items, Item>(&mut self, items: &'items [Item]) -> &'items Item {
        &items[self.position_in(items.len())]
    }
}

/// What happened to one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Harm {
    Gone,
    CutAt(usize),
    /// The bits of the mask change, at this offset.
    Changed {
        offset: usize,
        mask: u8,
    },
    /// It is that of an earlier copy of the node.
    PutBack,
}

/// A file of the data, by its path in the directory of the network, and what happened to it; nothing, for the judge himself.
#[derive(Debug, Clone)]
struct Damage {
    file: PathBuf,
    harm: Option<Harm>,
}

impl fmt::Display for Damage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {:?}", self.file.display(), self.harm)
    }
}

impl Damage {
    fn is_of(&self, name: &str) -> bool {
        self.file.file_name().is_some_and(|file| file == name)
    }

    /// Whether `text` names the file, or the folder that its owner has to put back, or to remove, as a whole: that of a wallet, of the coins, of an index.
    fn is_named_in(&self, text: &str) -> bool {
        if self.is_of(WALLET_FILE) {
            return text.contains(WALLET);
        }
        if self.file.starts_with(COINS_FOLDER) {
            let folder = Path::new("regtest").join(COINS_FOLDER);
            if text.contains(&format!("{} are not whole", folder.display())) {
                return true;
            }
        }
        if self.file.starts_with(INDEXES_FOLDER) {
            let index = self.file.iter().take(2).collect::<PathBuf>();
            if text.contains(index.to_str().unwrap()) {
                return true;
            }
        }
        let name = self.file.file_name().unwrap().to_str().unwrap();
        text.contains(name)
    }

    /// Whether nothing on the disk may say that `question` has another answer: the list of those that the operator shut out, a word that he wrote after the
    /// copy that he put back.
    fn leaves_no_trace_for(&self, question: &Question) -> bool {
        match question.about {
            // It has no checksum: with another digit in it, a ban ends another day.
            About::Bans => self.is_of("banlist.json"),
            About::Words => self.is_of(WALLET_FILE) && self.harm == Some(Harm::PutBack),
            About::Chain | About::Coins | About::Keys => false,
        }
    }
}

/// What a question is about, for what may differ without a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum About {
    /// The blocks, the same whatever the last one is.
    Chain,
    /// What the last block says too.
    Coins,
    /// The keys of the wallet, whatever the last block is.
    Keys,
    /// The labels that the owner of the wallet wrote.
    Words,
    Bans,
}

#[derive(Debug, Clone)]
struct Question {
    about: About,
    method: &'static str,
    params: Value,
}

impl fmt::Display for Question {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.method, self.params)
    }
}

/// A node that lived for a while, stopped, and what it knows.
struct Life {
    /// Its data, and those of a copy made on the way.
    directory: PathBuf,
    earlier: PathBuf,
    state: &'static str,
    addresses: Vec<String>,
}

impl Drop for Life {
    fn drop(&mut self) {
        for directory in [&self.directory, &self.earlier] {
            std::fs::remove_dir_all(directory).ok();
        }
    }
}

fn options_with(state: &'static str) -> Vec<&'static str> {
    let mut options = OPTIONS.to_vec();
    options.push(state);
    options
}

fn copy_directory(source: &Path, destination: &Path) {
    std::fs::create_dir_all(destination).unwrap();
    for entry in std::fs::read_dir(source).unwrap() {
        let path = entry.unwrap().path();
        let copy = destination.join(path.file_name().unwrap());
        if path.is_dir() {
            copy_directory(&path, &copy);
        } else {
            std::fs::copy(&path, &copy).unwrap();
        }
    }
}

fn new_address(node: &mut Daemon, label: &str) -> String {
    let address = node.expect("getnewaddress", &json!([label]));
    address.as_str().unwrap().to_owned()
}

fn mine(node: &mut Daemon, count: u32, address: &str) {
    node.expect("generatetoaddress", &json!([count, address]));
}

/// The last block leaves the chain, and two others take its place.
fn replace_the_last_block(node: &mut Daemon, address: &str) {
    let last = node.expect("getbestblockhash", &json!([]));
    node.expect("invalidateblock", &json!([last]));
    mine(node, 2, address);
}

/// The life that `seed` gives to a node: blocks, payments, addresses with a word on them, branches, starts, and a copy at some moment.
fn live(seed: u64, drawn: &mut Drawn) -> Life {
    let state = *drawn.one_of(&STATES);
    let options = options_with(state);
    let mut node = Daemon::start_with(&format!("damaged-{seed}-life"), &options);
    let in_a_wallet = json!([WALLET, false, false, "", false, true, true]);
    node.expect("createwallet", &in_a_wallet);
    let mut addresses = vec![new_address(&mut node, "first")];
    mine(&mut node, FIRST_BLOCKS, &addresses[0]);
    let earlier = fresh_directory(&format!("damaged-{seed}-earlier"));
    let event_count = FEWEST_EVENTS + drawn.below(MOST_EVENTS - FEWEST_EVENTS);
    let copied_at = drawn.below(event_count);
    for event in 0..event_count {
        if event == copied_at {
            let directory = node.directory.clone();
            node.restart_after(&options, || copy_directory(&directory, &earlier));
        }
        match drawn.below(6) {
            0 => mine(&mut node, 1 + drawn.below(8), ANYBODY),
            1 => {
                let address = new_address(&mut node, &format!("event {event}"));
                mine(&mut node, 1 + drawn.below(3), &address);
                addresses.push(address);
            }
            2 => {
                let amount = format!("{}.5", 1 + drawn.below(20));
                node.expect("sendtoaddress", &json!([ANYBODY, amount]));
            }
            3 => {
                let address = new_address(&mut node, &format!("event {event}"));
                replace_the_last_block(&mut node, &address);
                addresses.push(address);
            }
            4 => {
                let subnet = format!("10.{event}.0.0/16");
                node.expect("setban", &json!([subnet, "add", 1_000_000]));
            }
            _ => node.restart(&options),
        }
    }
    // A branch may have put a payment out of the mempool. The wallet gives it again at its first answer after a start: the files of the node then tell
    // of every payment that waits, and a copy of the wallet made before it learns of it.
    node.restart(&options);
    node.expect("getbalances", &json!([]));
    let directory = node.directory.clone();
    node.leave();
    Life {
        directory,
        earlier,
        state,
        addresses,
    }
}

/// The answers without what changes from one start to the next, and lists in an order of ours.
fn settled(value: Value) -> Value {
    match value {
        Value::Object(members) => {
            let lasts = |name: &str| !OF_THE_MOMENT.contains(&name);
            let kept = members.into_iter().filter(|(name, _)| lasts(name));
            kept.map(|(name, member)| (name, settled(member))).collect()
        }
        Value::Array(items) => {
            let mut items: Vec<Value> = items.into_iter().map(settled).collect();
            items.sort_by_key(Value::to_string);
            Value::Array(items)
        }
        other => other,
    }
}

/// Of each payment of the wallet, what a wallet that hears of it again knows too.
fn payments_without_words(payments: &Value) -> Value {
    const KEPT: [&str; 6] = ["txid", "vout", "category", "amount", "fee", "confirmations"];
    let of_a_payment = |payment: &Value| {
        let kept = KEPT.iter().map(|name| (*name, payment[*name].clone()));
        kept.collect::<BTreeMap<_, _>>()
    };
    // The reward of a block that left the chain is known to the wallet that saw it, and to no other.
    let lasting = |payment: &&Value| payment["category"] != "orphan";
    let told = payments.as_array().unwrap().iter().filter(lasting);
    settled(json!(told.map(of_a_payment).collect::<Vec<_>>()))
}

/// What a wallet says of an address, whatever its owner wrote of it: without a word on it, it is told for one of change.
fn without_words(mut address: Value) -> Value {
    for member in ["labels", "ischange"] {
        address.as_object_mut().unwrap().remove(member);
    }
    address
}

/// The keys of the wallet, whatever it says of the addresses that it gave of each.
fn keys_of(descriptors: &Value) -> Value {
    let descriptors = descriptors["descriptors"].as_array().unwrap();
    let texts = descriptors.iter().map(|one| one["desc"].clone());
    settled(texts.collect())
}

/// Everything that is asked of a node: about each block, each payment and each address of `node`, which nobody harmed.
fn questions_about(node: &mut Daemon, life: &Life) -> Vec<Question> {
    let mut questions = Vec::new();
    let mut ask = |about: About, method: &'static str, params: Value| {
        questions.push(Question {
            about,
            method,
            params,
        });
    };
    ask(About::Coins, "getbestblockhash", json!([]));
    ask(About::Bans, "listbanned", json!([]));
    for hash_type in ["hash_serialized_3", "muhash"] {
        ask(About::Coins, "gettxoutsetinfo", json!([hash_type]));
    }
    for address in life.addresses.iter().map(String::as_str).chain([ANYBODY]) {
        ask(About::Coins, "getaddressbalance", json!([address]));
        let scripts = json!(["start", [format!("addr({address})")]]);
        ask(About::Coins, "scantxoutset", scripts);
    }
    for address in &life.addresses {
        ask(About::Keys, "getaddressinfo", json!([address]));
    }
    ask(About::Keys, "listdescriptors", json!([true]));
    ask(About::Coins, "getbalances", json!([]));
    ask(About::Coins, "listunspent", json!([0]));
    ask(About::Coins, "listtransactions", json!(["*", 10_000]));
    ask(About::Words, "listlabels", json!([]));
    // The payments that wait are all of the wallet, which gives them again to a node that lost them: before its own first answer.
    ask(About::Coins, "getrawmempool", json!([]));
    let last_height = node.expect("getblockcount", &json!([])).as_u64().unwrap();
    let hashes = (0..=last_height).map(|height| ("getblockhash", json!([height])));
    let hashes = every_answer(node, &hashes.collect::<Vec<_>>());
    let blocks = hashes.iter().map(|hash| ("getblock", json!([hash, 1])));
    let blocks = every_answer(node, &blocks.collect::<Vec<_>>());
    for ((height, block_hash), block) in (0..).zip(&hashes).zip(&blocks) {
        ask(About::Chain, "getblockhash", json!([height]));
        ask(
            About::Chain,
            "gettxoutsetinfo",
            json!(["muhash", height, true]),
        );
        ask(About::Chain, "getblock", json!([block_hash, 0]));
        ask(About::Chain, "getblockfilter", json!([block_hash]));
        // The payments of the first block are of no use, and no node gives them by their name.
        let payments = block["tx"].as_array().unwrap().iter();
        for txid in payments.filter(|_| height > 0) {
            ask(About::Chain, "getrawtransaction", json!([txid, 0]));
        }
    }
    questions
}

/// The answers to `calls`: none of them is refused.
fn every_answer(node: &mut Daemon, calls: &[(&str, Value)]) -> Vec<Value> {
    let answers = node.call_all(calls).unwrap();
    answers.into_iter().map(Result::unwrap).collect()
}

/// What a node said to one question: an answer, or why it has none.
type Said = Result<Value, String>;

/// All that a node said.
struct Testimony {
    height: Option<u64>,
    said: Vec<Said>,
    /// Every refusal, and what the log of this start complains of: where it may name a file. A line that tells what the node does names files too.
    words: String,
}

/// The node left by itself, instead of an answer.
struct Left(Departure);

fn asked(node: &mut Daemon, method: &str, params: Value) -> Result<Said, Left> {
    let mut answers = all_asked(node, &[(method, params)])?;
    Ok(answers.remove(0))
}

fn all_asked(node: &mut Daemon, calls: &[(&str, Value)]) -> Result<Vec<Said>, Left> {
    let answers = match node.call_all(calls) {
        Ok(answers) => answers,
        Err(reason) => match node.departure(DEPARTURE_PATIENCE) {
            Some(departure) => return Err(Left(departure)),
            None => panic!("{}: {reason}, and the node goes on", calls[0].0),
        },
    };
    let answers = answers.into_iter();
    Ok(answers
        .map(|answer| answer.map_err(|refusal| refusal.to_string()))
        .collect())
}

/// Until each index has read the last block, or for a while: one that is behind says so when it is asked.
fn wait_for_the_indexes(node: &mut Daemon) -> Result<(), Left> {
    let started = Instant::now();
    while started.elapsed() < INDEX_PATIENCE {
        let Ok(indexes) = asked(node, "getindexinfo", json!([]))? else {
            return Ok(());
        };
        let mut states = indexes.as_object().unwrap().values();
        if states.all(|state| state["synced"] == true) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

/// What `node` says to each of `questions`. Its owner loads his wallet when it is not there.
fn testimony_of(node: &mut Daemon, questions: &[Question]) -> Result<Testimony, Left> {
    let mut words = String::new();
    wait_for_the_indexes(node)?;
    let loaded = asked(node, "listwallets", json!([]))?;
    if loaded != Ok(json!([WALLET]))
        && let Err(refusal) = asked(node, "loadwallet", json!([WALLET]))?
    {
        words.push_str(&refusal);
    }
    let height = asked(node, "getblockcount", json!([]))?;
    let mut said = Vec::with_capacity(questions.len());
    let calls = questions
        .iter()
        .map(|question| (question.method, question.params.clone()));
    let answers = all_asked(node, &calls.collect::<Vec<_>>())?;
    for (question, answer) in questions.iter().zip(answers) {
        if let Err(refusal) = &answer {
            words.push_str(refusal);
        }
        said.push(answer.map(|answer| match question.method {
            "listtransactions" => payments_without_words(&answer),
            "getaddressinfo" => settled(without_words(answer)),
            "listdescriptors" => keys_of(&answer),
            _ => settled(answer),
        }));
    }
    let log = node.log();
    let complaints = log
        .lines()
        .filter(|line| COMPLAINTS.iter().any(|level| line.contains(level)));
    words.extend(complaints);
    Ok(Testimony {
        height: height.ok().and_then(|height| height.as_u64()),
        said,
        words,
    })
}

/// The bytes of a file up to the last one that is not zero: the room taken ahead holds nothing.
fn length_written(contents: &[u8]) -> usize {
    contents
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |last| last + 1)
}

fn files_under(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(files_under(&path));
        } else {
            files.push(path);
        }
    }
    files.sort();
    files
}

/// One file of `life`, and what happens to it.
fn drawn_damage(life: &Life, drawn: &mut Drawn) -> Damage {
    let network_directory = life.directory.join("regtest");
    let mut files = files_under(&network_directory);
    files.retain(|file| {
        let name = file.file_name().unwrap().to_str().unwrap();
        !NOT_DATA.contains(&name)
    });
    let path = drawn.one_of(&files);
    let file = path.strip_prefix(&network_directory).unwrap().to_path_buf();
    let written = length_written(&std::fs::read(path).unwrap());
    let harm = match drawn.below(4) {
        1 if written > 0 => Harm::CutAt(drawn.position_in(written)),
        2 if written > 0 => Harm::Changed {
            offset: drawn.position_in(written),
            mask: 1 << drawn.below(8),
        },
        3 if life.earlier.join("regtest").join(&file).exists() => Harm::PutBack,
        _ => Harm::Gone,
    };
    Damage {
        file,
        harm: Some(harm),
    }
}

fn do_harm(directory: &Path, life: &Life, damage: &Damage) {
    let path = directory.join("regtest").join(&damage.file);
    match damage.harm {
        None => {}
        Some(Harm::Gone) => std::fs::remove_file(&path).unwrap(),
        Some(Harm::CutAt(length)) => {
            let contents = std::fs::read(&path).unwrap();
            std::fs::write(&path, &contents[..length]).unwrap();
        }
        Some(Harm::Changed { offset, mask }) => {
            let mut contents = std::fs::read(&path).unwrap();
            contents[offset] ^= mask;
            std::fs::write(&path, contents).unwrap();
        }
        Some(Harm::PutBack) => {
            let earlier = life.earlier.join("regtest").join(&damage.file);
            std::fs::copy(earlier, &path).unwrap();
        }
    }
}

/// What is wrong in how a node left: it says why, and names the file.
fn faults_of_a_departure(departure: &Departure, damage: &Damage) -> Vec<String> {
    let mut faults = Vec::new();
    if departure.exit_code != Some(REFUSED_CODE) {
        faults.push(format!("left with {departure:?}"));
    } else if !damage.is_named_in(&departure.errors) {
        faults.push(format!("stopped without its name: {}", departure.errors));
    }
    faults
}

/// What is wrong in what a node with a `damage` says, `truth` being what it said before.
fn faults_of(
    questions: &[Question],
    truth: &Testimony,
    given: &Testimony,
    damage: &Damage,
) -> Vec<String> {
    let mut faults = Vec::new();
    let is_named = damage.is_named_in(&given.words);
    let has_the_same_tip = truth.height == given.height;
    if !has_the_same_tip && !is_named {
        faults.push(format!(
            "at block {:?} instead of {:?}, without a word",
            given.height, truth.height
        ));
    }
    for (question, (expected, said)) in questions.iter().zip(truth.said.iter().zip(&given.said)) {
        let is_of_another_tip = question.about == About::Coins && !has_the_same_tip;
        // A node may go on without the list of those it shut out, once it has said that it lost it.
        let is_lost_and_told = question.about == About::Bans && is_named;
        if said == expected
            || is_of_another_tip
            || is_lost_and_told
            || damage.leaves_no_trace_for(question)
        {
            continue;
        }
        match said {
            Ok(answer) => {
                let expected = expected.as_ref().unwrap();
                let wrong = shortened(&what_differs(answer, expected));
                let right = shortened(&what_differs(expected, answer));
                faults.push(format!("{question}: {wrong} instead of {right}"));
            }
            Err(refusal) if !is_named => {
                faults.push(format!("{question}: refused without its name: {refusal}"));
            }
            Err(_) => {}
        }
    }
    faults
}

/// What `answer` has that `other` has not, when both have members or items.
fn what_differs(answer: &Value, other: &Value) -> Value {
    match (answer, other) {
        (Value::Object(members), Value::Object(others)) => {
            let own = members
                .iter()
                .filter(|(name, member)| others.get(*name) != Some(member));
            own.map(|(name, member)| (name.clone(), member.clone()))
                .collect()
        }
        (Value::Array(items), Value::Array(others)) => {
            let own = items.iter().filter(|item| !others.contains(item));
            own.cloned().collect()
        }
        _ => answer.clone(),
    }
}

fn shortened(answer: &Value) -> String {
    const MOST_CHARACTERS: usize = 300;
    answer.to_string().chars().take(MOST_CHARACTERS).collect()
}

/// A life, what is asked about it, and what it says when nobody harmed it.
struct Witnessed {
    seed: u64,
    life: Life,
    questions: Vec<Question>,
    truth: Testimony,
}

impl Witnessed {
    fn new(seed: u64, drawn: &mut Drawn) -> Witnessed {
        let life = live(seed, drawn);
        let directory = fresh_directory(&format!("damaged-{seed}-witness"));
        copy_directory(&life.directory, &directory);
        let mut witness = Daemon::start_in(&directory, &options_with(life.state));
        let questions = questions_about(&mut witness, &life);
        let truth = testimony_of(&mut witness, &questions)
            .unwrap_or_else(|Left(departure)| panic!("story {seed}: {departure:?}"));
        for (question, said) in questions.iter().zip(&truth.said) {
            assert!(said.is_ok(), "story {seed}, {question}: {said:?}");
        }
        Witnessed {
            seed,
            life,
            questions,
            truth,
        }
    }

    /// What is wrong in what the node says once `damage` is done to a copy of it.
    fn faults_with(&self, damage: &Damage) -> Vec<String> {
        let directory = fresh_directory(&format!("damaged-{}-harmed", self.seed));
        copy_directory(&self.life.directory, &directory);
        // The log of the life before says nothing of this start.
        std::fs::remove_file(directory.join("regtest/debug.log")).unwrap();
        do_harm(&directory, &self.life, damage);
        let options = options_with(self.life.state);
        let mut node = match Daemon::try_start_in(&directory, &options) {
            Ok(node) => node,
            Err(departure) => {
                std::fs::remove_dir_all(&directory).unwrap();
                return faults_of_a_departure(&departure, damage);
            }
        };
        match testimony_of(&mut node, &self.questions) {
            Ok(given) => faults_of(&self.questions, &self.truth, &given, damage),
            Err(Left(departure)) => faults_of_a_departure(&departure, damage),
        }
    }
}

/// What is wrong in the story of `seed`, one text for each file that was harmed.
fn play(seed: u64) -> Vec<String> {
    const MOST_FAULTS_TOLD: usize = 6;
    let mut drawn = Drawn::new(seed);
    let witnessed = Witnessed::new(seed, &mut drawn);
    let mut told = Vec::new();
    for _ in 0..HARMS_IN_A_STORY {
        let damage = drawn_damage(&witnessed.life, &mut drawn);
        let faults = witnessed.faults_with(&damage);
        if !faults.is_empty() {
            let first = faults.iter().take(MOST_FAULTS_TOLD).cloned();
            let first = first.collect::<Vec<_>>().join("\n    ");
            let count = faults.len();
            let state = witnessed.life.state;
            told.push(format!(
                "story {seed}, {state}, {damage}: {count} faults\n    {first}"
            ));
        }
    }
    told
}

fn number_of(variable: &str) -> Option<u64> {
    let text = std::env::var(variable).ok()?;
    let number = text.parse();
    Some(number.unwrap_or_else(|_| panic!("{variable}={text} is no number")))
}

#[test]
fn derived_a_node_with_a_damaged_file_says_the_truth_or_names_it() {
    let stories = match number_of("STORY") {
        Some(story) => story..story + 1,
        None => 1..1 + number_of("STORIES").unwrap_or(DEFAULT_STORIES),
    };
    let next = AtomicU64::new(stories.start);
    let wrong = Mutex::new(Vec::new());

    std::thread::scope(|scope| {
        for _ in 0..STORIES_AT_ONCE {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed >= stories.end {
                        break;
                    }
                    // A node that neither answers nor leaves ends its story, and the others go on.
                    let told = std::panic::catch_unwind(|| play(seed)).unwrap_or_else(|_| {
                        vec![format!("story {seed}: stopped, its reason is above")]
                    });
                    wrong.lock().unwrap().extend(told);
                }
            });
        }
    });

    let wrong = wrong.into_inner().unwrap();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The judge finds nothing to say of files that nobody touched, and sees a node that has another tale.
#[test]
fn neutral_a_node_that_nobody_harmed_says_the_same_again() {
    const SEED: u64 = 0;
    let witnessed = Witnessed::new(SEED, &mut Drawn::new(SEED));
    let mut nothing = Damage {
        file: PathBuf::from("wallets").join(WALLET).join(WALLET_FILE),
        harm: None,
    };

    assert_eq!(witnessed.faults_with(&nothing), Vec::<String>::new());
    nothing.harm = Some(Harm::Gone);
    nothing.file = PathBuf::from("blocks/block-index.log");
    let mut of_a_liar = Testimony {
        height: witnessed.truth.height,
        said: witnessed.truth.said.clone(),
        words: "block-index.log".to_owned(),
    };
    of_a_liar.said[0] = Ok(json!("another block"));
    let faults = faults_of(&witnessed.questions, &witnessed.truth, &of_a_liar, &nothing);
    assert_eq!(faults.len(), 1, "{faults:?}");
}
