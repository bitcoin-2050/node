//! The templates given without their transactions: the node keeps them, and the block comes back by its header and its
//! coinbase alone (BIP22's `workid`, BIP23's `submit/coinbase`).

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;

use bitcoin2050_block_template::BlockTemplate;
use bitcoin2050_primitives::{Hash256, MerkleRoot, Txid};

use crate::compact_block::SentWhole;

/// The templates kept. A new one is made every few seconds at most while the mempool changes, and a pool's miners work on the
/// last ones: a block found on one that was let go of is given whole.
const WORKS_KEPT: usize = 32;
/// The size of a hash.
const HASH_BYTES: usize = 32;

/// The name of a template given, which its block names when it comes back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkId(u64);

impl WorkId {
    /// The name written `text`; `None` for a text that names no work.
    #[must_use]
    pub fn from_text(text: &str) -> Option<WorkId> {
        u64::from_str_radix(text, 16).ok().map(WorkId)
    }
}

impl fmt::Display for WorkId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:016x}", self.0)
    }
}

/// A template, with what is made of its transactions ahead of the block.
#[derive(Debug)]
pub struct GivenWork {
    template: BlockTemplate,
    coinbase_branch: Vec<Hash256>,
    /// The witness ids of the transactions after the coinbase, side by side: the announcement of the block names each.
    witness_ids: Vec<[u8; HASH_BYTES]>,
    /// The places in the block, in order, of the transactions that go whole with its announcement.
    sent_whole: Vec<usize>,
}

impl GivenWork {
    /// `template`, with its [`BlockTemplate::coinbase_branch`], and the places of the transactions that its announcement holds
    /// whole, the coinbase's apart.
    #[must_use]
    pub fn new(
        template: BlockTemplate,
        coinbase_branch: Vec<Hash256>,
        sent_whole: Vec<usize>,
    ) -> GivenWork {
        let entries = template.transactions.iter();
        let witness_ids = entries
            .map(|entry| *entry.identifiers.wtxid.as_hash().as_bytes())
            .collect();
        GivenWork {
            template,
            coinbase_branch,
            witness_ids,
            sent_whole,
        }
    }

    /// The transactions that go whole with the announcement of the block, after its coinbase.
    #[must_use]
    pub fn sent_whole(&self) -> Vec<SentWhole<'_>> {
        let entry_at = |place: usize| self.template.transactions.get(place.checked_sub(1)?);
        let places = self.sent_whole.iter();
        places
            .filter_map(|place| {
                let raw_bytes = &entry_at(*place)?.raw_bytes;
                Some(SentWhole {
                    place: *place,
                    raw_bytes,
                })
            })
            .collect()
    }

    /// The template.
    #[must_use]
    pub fn template(&self) -> &BlockTemplate {
        &self.template
    }

    /// What links its coinbase to the Merkle root.
    #[must_use]
    pub fn coinbase_branch(&self) -> &[Hash256] {
        &self.coinbase_branch
    }

    /// The witness ids of the transactions after the coinbase.
    #[must_use]
    pub fn witness_ids(&self) -> &[[u8; HASH_BYTES]] {
        &self.witness_ids
    }

    /// The Merkle root of the block whose coinbase is `coinbase_id`.
    #[must_use]
    pub fn merkle_root_of(&self, coinbase_id: &Txid) -> MerkleRoot {
        let mut hash = *coinbase_id.as_hash();
        for beside in &self.coinbase_branch {
            let mut both = [0; 2 * HASH_BYTES];
            let (left, right) = both.split_at_mut(HASH_BYTES);
            left.copy_from_slice(hash.as_bytes());
            right.copy_from_slice(beside.as_bytes());
            hash = Hash256::double_sha256(&both);
        }
        MerkleRoot::from_hash(hash)
    }

    /// The transactions after the coinbase, as a block holds them.
    #[must_use]
    pub fn transaction_bytes(&self) -> Vec<u8> {
        let entries = &self.template.transactions;
        let size_bytes = entries.iter().map(|entry| entry.raw_bytes.len()).sum();
        let mut bytes = Vec::with_capacity(size_bytes);
        for entry in entries {
            bytes.extend_from_slice(&entry.raw_bytes);
        }
        bytes
    }
}

/// The last templates given without their transactions.
#[derive(Debug)]
pub(super) struct WorkShelf {
    next_id: u64,
    works: VecDeque<(WorkId, Arc<GivenWork>)>,
}

impl WorkShelf {
    /// An empty shelf, its names numbered from `first_id`: drawn at random, they are never those of the node's last run.
    pub(super) fn numbered_from(first_id: u64) -> WorkShelf {
        WorkShelf {
            next_id: first_id,
            works: VecDeque::new(),
        }
    }

    /// The name `work` is given under: the one it has already if it is still the last.
    pub(super) fn give(&mut self, work: &Arc<GivenWork>) -> WorkId {
        if let Some((work_id, last)) = self.works.back()
            && Arc::ptr_eq(last, work)
        {
            return *work_id;
        }
        let work_id = WorkId(self.next_id);
        self.next_id = self.next_id.wrapping_add(1);
        if self.works.len() >= WORKS_KEPT {
            self.works.pop_front();
        }
        self.works.push_back((work_id, Arc::clone(work)));
        work_id
    }

    /// The work given under `work_id`, unless it was let go of.
    pub(super) fn find(&self, work_id: WorkId) -> Option<Arc<GivenWork>> {
        let mut newest_first = self.works.iter().rev();
        let (_, work) = newest_first.find(|(known, _)| *known == work_id)?;
        Some(Arc::clone(work))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::ChainName;
    use crate::mining::{MiningService, TemplateRequest, clock_now};

    fn work() -> Arc<GivenWork> {
        let service = MiningService::at_genesis(ChainName::Regtest, None).unwrap();
        service.last_work().unwrap()
    }

    #[test]
    fn passing_a_work_given_is_found_by_its_name() {
        let mut shelf = WorkShelf::numbered_from(7);
        let work = work();

        let work_id = shelf.give(&work);

        assert!(Arc::ptr_eq(&shelf.find(work_id).unwrap(), &work));
    }

    #[test]
    fn breaking_a_name_never_given_finds_nothing() {
        let mut shelf = WorkShelf::numbered_from(7);
        shelf.give(&work());

        assert!(shelf.find(WorkId(6)).is_none());
        assert_eq!(WorkId::from_text("not a name"), None);
        assert_eq!(WorkId::from_text(""), None);
    }

    /// A pool that asks again before anything changed works on the same template.
    #[test]
    fn neutral_the_last_work_asked_again_keeps_its_name() {
        let mut shelf = WorkShelf::numbered_from(7);
        let work = work();

        assert_eq!(shelf.give(&work), shelf.give(&work));
        assert_eq!(shelf.works.len(), 1);
    }

    #[test]
    fn inverse_a_name_written_reads_back() {
        for number in [0, 0xa7, u64::MAX] {
            let work_id = WorkId(number);
            assert_eq!(WorkId::from_text(&work_id.to_string()), Some(work_id));
        }
    }

    /// Past the numbers of 64 bits too, which a node that starts at the last one goes through.
    /// The coinbase is the first leaf: what stands beside it is hashed after it, at each level.
    #[test]
    fn derived_the_root_is_made_from_the_left() {
        let (first, second) = (Hash256::from_bytes([1; 32]), Hash256::from_bytes([2; 32]));
        let given = GivenWork::new(work().template().clone(), vec![first, second], Vec::new());
        let coinbase_id = Txid::from_hash(Hash256::from_bytes([3; 32]));

        let root = given.merkle_root_of(&coinbase_id);

        let pair = |left: &Hash256, right: &Hash256| {
            Hash256::double_sha256(&[*left.as_bytes(), *right.as_bytes()].concat())
        };
        let expected = pair(&pair(coinbase_id.as_hash(), &first), &second);
        assert_eq!(*root.as_hash(), expected);
    }

    #[test]
    fn derived_the_shelf_stays_bounded_and_lets_the_oldest_go() {
        let mut shelf = WorkShelf::numbered_from(u64::MAX);
        let first = shelf.give(&work());
        let second = shelf.give(&work());
        for _ in 0..WORKS_KEPT - 1 {
            shelf.give(&work());
        }

        assert_eq!(shelf.works.len(), WORKS_KEPT);
        assert!(shelf.find(first).is_none());
        assert!(shelf.find(second).is_some());
        assert_eq!(second, WorkId(0));
    }

    /// What a client is told names the work the node keeps.
    #[test]
    fn derived_the_name_in_the_answer_finds_the_work() {
        let service = MiningService::at_genesis(ChainName::Regtest, None).unwrap();
        let request = TemplateRequest {
            now: clock_now(),
            client_rules: vec!["segwit".to_owned()],
        };
        let mut active = crate::active_chain::ActiveChain::default();
        active.push(ChainName::Regtest.p2p_network().genesis_header());

        let answer = service.work_json(&request, &active).unwrap();

        let answer: serde_json::Value = serde_json::from_slice(&answer).unwrap();
        let work_id = WorkId::from_text(answer["workid"].as_str().unwrap()).unwrap();
        let work = service.given_work(work_id).unwrap();
        assert_eq!(work.template().height.value(), 1);
        assert_eq!(answer["merklebranch"], serde_json::json!([]));
    }
}
