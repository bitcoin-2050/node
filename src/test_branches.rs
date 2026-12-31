//! A chain that forks, for the tests of what follows it: every block is on the disk with its undo data, and either branch may be the active one.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_primitives::{
    Block, Hash256, OutPoint, SerializedAmount, Transaction, TransactionEncoding, TransactionInput,
    TransactionOutput, Txid, Witness,
};
use bitcoin2050_validation::chain::ChainTip;

use crate::chain::ChainName;
use crate::chain_work::ChainWork;
use crate::services::chain_view::{ChainEntry, ChainPlace, OffChainStatus, PublishedChain};
use crate::services::requests::LocalRequests;
use crate::snapshot_switch::AskedSwitch;
use crate::storage::NodeStorage;
use crate::storage::undo::BlockUndo;
use crate::sync::NetworkActivity;
use crate::test_blocks::{genesis_bytes, mined_block};
use crate::test_folders::own_folder;

/// Which of the two branches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Branch {
    First,
    Second,
}

impl Branch {
    pub(crate) fn other(self) -> Branch {
        match self {
            Branch::First => Branch::Second,
            Branch::Second => Branch::First,
        }
    }
}

/// The blocks after the fork, on each branch, and those before it.
pub(crate) struct ForkedChain {
    directory: PathBuf,
    pub(crate) published: PublishedChain,
    trunk: Vec<ChainEntry>,
    first: Vec<ChainEntry>,
    second: Vec<ChainEntry>,
}

impl ForkedChain {
    /// `trunk_length` blocks after the genesis block, then two branches of `branch_length` blocks. The first one is active.
    pub(crate) fn new(name: &str, trunk_length: usize, branch_length: usize) -> ForkedChain {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let number = COUNTER.fetch_add(1, Ordering::Relaxed);
        let directory = own_folder().join(format!("forked-{name}-{number}"));
        let magic = NetworkMagic::REGTEST;
        let mut storage = NodeStorage::open(&directory.join("blocks"), magic).unwrap();
        let genesis = Block::decode_exact(&genesis_bytes()).unwrap();
        let mut trunk = vec![genesis];
        extend(&mut trunk, trunk_length, 0);
        let fork_height = trunk.len();
        let mut branches = [1_u8, 2].map(|mark| {
            let mut blocks = vec![trunk[fork_height - 1].clone()];
            extend(&mut blocks, branch_length, mark);
            blocks.split_off(1)
        });
        let [first, second] = &mut branches;
        let trunk = store(&mut storage, &trunk, 0);
        let first = store(&mut storage, first, fork_height);
        let second = store(&mut storage, second, fork_height);
        let published = PublishedChain::new(ChainName::Regtest, Some(storage.block_reader()));
        let forked = ForkedChain {
            directory,
            published,
            trunk,
            first,
            second,
        };
        forked.turn_to(Branch::First);
        forked
    }

    /// Makes `branch` the active one.
    pub(crate) fn turn_to(&self, branch: Branch) {
        let mut left = self.after_the_fork(branch.other()).to_vec();
        for entry in &mut left {
            entry.place = ChainPlace::OffChain(OffChainStatus::ValidFork);
        }
        self.published.publish_all(&self.blocks_up_to(branch), left);
    }

    /// The blocks of `branch` from the genesis block on, as they are when it is active.
    pub(crate) fn blocks_up_to(&self, branch: Branch) -> Vec<ChainEntry> {
        [&self.trunk, self.after_the_fork(branch)].concat()
    }

    pub(crate) fn after_the_fork(&self, branch: Branch) -> &[ChainEntry] {
        match branch {
            Branch::First => &self.first,
            Branch::Second => &self.second,
        }
    }

    /// The last block that the two branches share.
    pub(crate) fn fork(&self) -> &ChainEntry {
        self.trunk.last().unwrap()
    }

    /// The last block of `branch`, as a thread knows it that asked for the tip while it was active.
    pub(crate) fn tip_of(&self, branch: Branch) -> &ChainEntry {
        self.after_the_fork(branch).last().unwrap()
    }

    /// Publishes the first branch in `chain`, one block at the place of another in the files: that block, which cannot be read.
    pub(crate) fn publish_an_unreadable_block(&self, chain: &PublishedChain) -> ChainEntry {
        let mut blocks = self.blocks_up_to(Branch::First);
        blocks[2].block_position = blocks[1].block_position;
        chain.publish_all(&blocks, Vec::new());
        blocks[2]
    }

    /// What `read` makes of a chain with an unreadable block: before a snapshot takes the place of its coins, meanwhile, and once it does no more.
    pub(crate) fn read_around_a_snapshot<Read>(
        &self,
        read: impl Fn(&PublishedChain, &ChainEntry) -> Read,
    ) -> [Read; 3] {
        let requests = LocalRequests::new();
        let chain = self.published.clone().stopped_through(requests.clone());
        let unreadable = self.publish_an_unreadable_block(&chain);
        let loading = requests.snapshot_switch().start_loading().unwrap();
        let before = read(&chain, &unreadable);
        loading.ask(AskedSwitch {
            base: ChainTip {
                height: unreadable.height,
                block_hash: unreadable.block_hash,
            },
            activity: NetworkActivity::Active,
        });
        let meanwhile = read(&chain, &unreadable);
        drop(loading);
        [before, meanwhile, read(&chain, &unreadable)]
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }
}

/// Adds `count` blocks to `blocks`; `mark` makes those of one branch differ from those of another.
fn extend(blocks: &mut Vec<Block>, count: usize, mark: u8) {
    for number in 0..count {
        let parent = blocks.last().unwrap().header;
        let number = u8::try_from(number).unwrap();
        blocks.push(mined_block(&parent, vec![coinbase_of(number, mark)]));
    }
}

/// A coinbase paid to a script of its own.
fn coinbase_of(number: u8, mark: u8) -> Transaction {
    Transaction {
        version: 1,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::ZERO),
                output_index: u32::MAX,
            },
            script_sig: vec![0x02, number, mark],
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(5_000_000_000),
            script_pubkey: vec![0x02, number, mark].into(),
        }],
        lock_time: 0,
    }
}

/// Stores `blocks`, the first one at `first_height`, and gives their entries.
fn store(storage: &mut NodeStorage, blocks: &[Block], first_height: usize) -> Vec<ChainEntry> {
    let mut entries = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
        let height = u32::try_from(first_height + index).unwrap();
        let block_hash = block.header.block_hash();
        let transaction_count = u32::try_from(block.transactions.len()).unwrap();
        let bytes = block.encode(TransactionEncoding::WithWitness);
        storage.add_header(height, block.header);
        storage
            .store_block(&block_hash, &bytes, transaction_count)
            .unwrap();
        storage
            .store_undo(&block_hash, &BlockUndo::default())
            .unwrap();
        storage.flush().unwrap();
        let stored = storage.index().entry(&block_hash).unwrap();
        entries.push(ChainEntry {
            block_hash,
            header: block.header,
            height,
            chain_work: ChainWork::from_u128(u128::from(height) + 1),
            transaction_count,
            block_position: stored.block_position,
            undo_position: stored.undo_position,
            place: ChainPlace::Active,
        });
    }
    entries
}
