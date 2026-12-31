//! Some transactions of a block, and the least of its Merkle tree that proves they are there: the
//! `merkleblock` of BIP37, that `gettxoutproof` writes and `verifytxoutproof` reads.

use std::collections::HashSet;
use std::fmt;

use bitcoin2050_primitives::constants::MAX_BLOCK_WEIGHT_UNITS;
use bitcoin2050_primitives::{
    BlockHeader, ByteReader, DecodeError, Hash256, Txid, write_compact_size,
};

const HASH_BYTES: usize = 32;
const FLAGS_PER_BYTE: usize = 8;
/// The least weight of a transaction: 60 bytes, each counted four times (BIP141).
const MIN_TRANSACTION_WEIGHT_UNITS: u64 = 4 * 60;
/// The most transactions of a block.
const MOST_TRANSACTIONS: u64 = MAX_BLOCK_WEIGHT_UNITS / MIN_TRANSACTION_WEIGHT_UNITS;
/// The most levels above the transactions of such a block: the depth of every walk here.
const MOST_LEVELS: u32 = MOST_TRANSACTIONS.ilog2() + 1;

/// Why bytes are no proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofDecodeError {
    /// They end too soon, or a count is not written as it should be.
    Bytes(DecodeError),
    /// More hashes or flags are announced than the bytes hold.
    CountAboveTheBytes { count: usize, left_bytes: usize },
}

impl From<DecodeError> for ProofDecodeError {
    fn from(error: DecodeError) -> ProofDecodeError {
        ProofDecodeError::Bytes(error)
    }
}

impl fmt::Display for ProofDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProofDecodeError::Bytes(error) => write!(formatter, "the proof does not read: {error}"),
            ProofDecodeError::CountAboveTheBytes { count, left_bytes } => write!(
                formatter,
                "the proof does not read: {count} items announced, {left_bytes} bytes left"
            ),
        }
    }
}

impl std::error::Error for ProofDecodeError {}

/// Why a proof that reads proves nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofFault {
    /// No transaction, or more than a block holds.
    TransactionCount { count: u32 },
    /// More hashes than transactions, or than flags.
    TooManyHashes,
    /// The walk of the tree needs a flag or a hash that is not there.
    TooShort,
    /// A flag or a hash that the walk of the tree does not need.
    TooLong,
    /// Two halves of the tree are the same, which no block of different transactions has.
    TwinHalves,
}

impl fmt::Display for ProofFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProofFault::TransactionCount { count } => {
                write!(formatter, "a block does not have {count} transactions")
            }
            ProofFault::TooManyHashes => formatter.write_str("it has too many hashes"),
            ProofFault::TooShort => formatter.write_str("a flag or a hash is missing"),
            ProofFault::TooLong => formatter.write_str("a flag or a hash is of no use"),
            ProofFault::TwinHalves => formatter.write_str("two halves of the tree are the same"),
        }
    }
}

impl std::error::Error for ProofFault {}

/// What a proof shows: the root it leads to, and the transactions under it, in block order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvedTransactions {
    pub merkle_root: Hash256,
    pub txids: Vec<Txid>,
    /// Where each of them is in the block.
    pub positions: Vec<u32>,
}

/// A block's header, and the part of its Merkle tree that leads to some of its transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionsProof {
    pub header: BlockHeader,
    /// How many transactions the block has.
    pub transaction_count: u32,
    /// The nodes of the tree that the others do not give, in the order of the walk.
    hashes: Vec<Hash256>,
    /// For each node of the walk, whether a transaction proved is under it.
    flags: Vec<bool>,
}

/// The nodes `level` levels above the transactions of a block of `transaction_count`.
fn width_at(transaction_count: u32, level: u32) -> u32 {
    let nodes_below = 1_u32.checked_shl(level).unwrap_or(u32::MAX);
    transaction_count.div_ceil(nodes_below)
}

/// The level of the root.
fn root_level(transaction_count: u32) -> u32 {
    (0..=MOST_LEVELS)
        .find(|level| width_at(transaction_count, *level) <= 1)
        .unwrap_or(MOST_LEVELS)
}

fn parent_of(left: &Hash256, right: &Hash256) -> Hash256 {
    let mut both = [0_u8; 2 * HASH_BYTES];
    let (first, second) = both.split_at_mut(HASH_BYTES);
    first.copy_from_slice(left.as_bytes());
    second.copy_from_slice(right.as_bytes());
    Hash256::double_sha256(&both)
}

/// The levels of the tree of `txids`, the transactions first, and beside each node whether one of
/// `proved` is under it.
fn marked_levels(txids: &[Txid], proved: &[Txid]) -> Vec<Vec<(Hash256, bool)>> {
    // A light wallet's filter may let through every transaction of a block.
    let proved: HashSet<&Txid> = proved.iter().collect();
    let mut level: Vec<(Hash256, bool)> = txids
        .iter()
        .map(|txid| (*txid.as_hash(), proved.contains(txid)))
        .collect();
    let mut levels = Vec::new();
    while level.len() > 1 {
        let mut above = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let (Some(left), Some(right)) = (pair.first(), pair.last()) else {
                continue;
            };
            above.push((parent_of(&left.0, &right.0), left.1 || right.1));
        }
        levels.push(level);
        level = above;
    }
    levels.push(level);
    levels
}

impl TransactionsProof {
    /// The proof that `proved` are among `txids`, the transactions of the block of `header`.
    #[must_use]
    pub fn new(header: BlockHeader, txids: &[Txid], proved: &[Txid]) -> TransactionsProof {
        let levels = marked_levels(txids, proved);
        let mut proof = TransactionsProof {
            header,
            transaction_count: u32::try_from(txids.len()).unwrap_or(u32::MAX),
            hashes: Vec::new(),
            flags: Vec::new(),
        };
        // From the root down, the left of each node before its right.
        let mut to_visit = vec![(levels.len().saturating_sub(1), 0_usize)];
        while let Some((level, position)) = to_visit.pop() {
            let node = levels.get(level).and_then(|nodes| nodes.get(position));
            let Some((hash, is_above_a_proved)) = node else {
                continue;
            };
            proof.flags.push(*is_above_a_proved);
            if level == 0 || !is_above_a_proved {
                proof.hashes.push(*hash);
                continue;
            }
            let below = level.saturating_sub(1);
            let left = position.saturating_mul(2);
            to_visit.push((below, left.saturating_add(1)));
            to_visit.push((below, left));
        }
        proof
    }

    /// Its bytes: the header, the count, the hashes, then the flags, eight to a byte.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let as_count = |length: usize| u64::try_from(length).unwrap_or(u64::MAX);
        let mut bytes = self.header.encode();
        bytes.extend_from_slice(&self.transaction_count.to_le_bytes());
        write_compact_size(&mut bytes, as_count(self.hashes.len()));
        for hash in &self.hashes {
            bytes.extend_from_slice(hash.as_bytes());
        }
        let flag_bytes = self.flags.chunks(FLAGS_PER_BYTE);
        write_compact_size(&mut bytes, as_count(flag_bytes.len()));
        for flags in flag_bytes {
            let mut packed = 0_u8;
            for (bit, flag) in flags.iter().enumerate() {
                packed |= u8::from(*flag) << bit;
            }
            bytes.push(packed);
        }
        bytes
    }

    /// The proof at the start of `bytes`; what follows it is left alone.
    ///
    /// # Errors
    ///
    /// [`ProofDecodeError`].
    pub fn decode(bytes: &[u8]) -> Result<TransactionsProof, ProofDecodeError> {
        let mut reader = ByteReader::new(bytes);
        let header = BlockHeader::decode(&mut reader)?;
        let transaction_count = reader.read_u32_le()?;
        let hash_count = read_count(&mut reader, bytes.len(), HASH_BYTES)?;
        let mut hashes = Vec::with_capacity(hash_count);
        for _ in 0..hash_count {
            hashes.push(Hash256::from_bytes(reader.read_array()?));
        }
        let flag_byte_count = read_count(&mut reader, bytes.len(), 1)?;
        let mut flags = Vec::with_capacity(flag_byte_count.saturating_mul(FLAGS_PER_BYTE));
        for packed in reader.read_bytes(flag_byte_count)? {
            for bit in 0..FLAGS_PER_BYTE {
                flags.push(packed >> bit & 1 == 1);
            }
        }
        Ok(TransactionsProof {
            header,
            transaction_count,
            hashes,
            flags,
        })
    }

    /// The root the proof leads to, and the transactions it proves: they are in the block when that
    /// root is the one of its header.
    ///
    /// # Errors
    ///
    /// [`ProofFault`].
    pub fn proved_transactions(&self) -> Result<ProvedTransactions, ProofFault> {
        let count = self.transaction_count;
        if count == 0 || u64::from(count) > MOST_TRANSACTIONS {
            return Err(ProofFault::TransactionCount { count });
        }
        let most_hashes = usize::try_from(count).unwrap_or(usize::MAX);
        if self.hashes.len() > most_hashes || self.flags.len() < self.hashes.len() {
            return Err(ProofFault::TooManyHashes);
        }
        let mut walk = ProofWalk {
            proof: self,
            next_flag: 0,
            next_hash: 0,
            txids: Vec::new(),
            positions: Vec::new(),
        };
        let merkle_root = walk.node_at(root_level(count), 0)?;
        // The last byte of flags may end with some that stand for nothing.
        let used_flag_bytes = walk.next_flag.div_ceil(FLAGS_PER_BYTE);
        let is_whole = walk.next_hash == self.hashes.len()
            && used_flag_bytes == self.flags.len().div_ceil(FLAGS_PER_BYTE);
        if !is_whole {
            return Err(ProofFault::TooLong);
        }
        Ok(ProvedTransactions {
            merkle_root,
            txids: walk.txids,
            positions: walk.positions,
        })
    }
}

/// A count of items of `item_bytes` each: refused when the `total_bytes` read from cannot hold them.
fn read_count(
    reader: &mut ByteReader<'_>,
    total_bytes: usize,
    item_bytes: usize,
) -> Result<usize, ProofDecodeError> {
    let count = reader.read_size_or_count()?;
    let left_bytes = total_bytes.saturating_sub(reader.consumed_bytes());
    if count.saturating_mul(item_bytes) > left_bytes {
        return Err(ProofDecodeError::CountAboveTheBytes { count, left_bytes });
    }
    Ok(count)
}

/// The walk of a proof's tree, from the root down, the left first.
struct ProofWalk<'proof> {
    proof: &'proof TransactionsProof,
    next_flag: usize,
    next_hash: usize,
    txids: Vec<Txid>,
    /// Where each of them is in the block.
    positions: Vec<u32>,
}

impl ProofWalk<'_> {
    /// The hash of the node at `position`, `level` levels above the transactions. It calls itself
    /// once a level, [`MOST_LEVELS`] deep at most.
    fn node_at(&mut self, level: u32, position: u32) -> Result<Hash256, ProofFault> {
        let is_above_a_proved = *self
            .proof
            .flags
            .get(self.next_flag)
            .ok_or(ProofFault::TooShort)?;
        self.next_flag = self.next_flag.saturating_add(1);
        if level == 0 || !is_above_a_proved {
            let hash = *self
                .proof
                .hashes
                .get(self.next_hash)
                .ok_or(ProofFault::TooShort)?;
            self.next_hash = self.next_hash.saturating_add(1);
            if level == 0 && is_above_a_proved {
                self.txids.push(Txid::from_hash(hash));
                self.positions.push(position);
            }
            return Ok(hash);
        }
        let below = level.saturating_sub(1);
        let left_position = position.saturating_mul(2);
        let left = self.node_at(below, left_position)?;
        let right_position = left_position.saturating_add(1);
        if right_position >= width_at(self.proof.transaction_count, below) {
            return Ok(parent_of(&left, &left));
        }
        let right = self.node_at(below, right_position)?;
        if left == right {
            return Err(ProofFault::TwinHalves);
        }
        Ok(parent_of(&left, &right))
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockView, compute_merkle_root};

    use super::*;
    use crate::chain::ChainName;

    fn txids(count: u8) -> Vec<Txid> {
        (0..count)
            .map(|number| Txid::from_hash(Hash256::double_sha256(&[number])))
            .collect()
    }

    fn proof_of(count: u8, proved: &[usize]) -> (Vec<Txid>, TransactionsProof) {
        let all = txids(count);
        let proved: Vec<Txid> = proved.iter().map(|index| all[*index]).collect();
        let header = ChainName::Regtest.p2p_network().genesis_header();
        let proof = TransactionsProof::new(header, &all, &proved);
        (proved, proof)
    }

    #[test]
    fn passing_every_size_of_block_proves_each_of_its_transactions() {
        for count in 1..=17 {
            for index in 0..usize::from(count) {
                let (proved, proof) = proof_of(count, &[index]);

                let shown = proof.proved_transactions().unwrap();

                assert_eq!(shown.txids, proved);
                let root = compute_merkle_root(&txids(count)).root();
                assert_eq!(shown.merkle_root, *root.as_hash());
            }
        }
    }

    #[test]
    fn breaking_a_proof_changed_is_refused_or_leads_to_another_root() {
        let (_proved, proof) = proof_of(9, &[4]);
        let root = proof.proved_transactions().unwrap().merkle_root;

        let mut another_hash = proof.clone();
        another_hash.hashes[0] = Hash256::ZERO;
        assert_ne!(
            another_hash.proved_transactions().unwrap().merkle_root,
            root
        );

        let mut one_hash_less = proof.clone();
        one_hash_less.hashes.pop();
        assert_eq!(
            one_hash_less.proved_transactions(),
            Err(ProofFault::TooShort)
        );

        let mut one_hash_more = proof.clone();
        one_hash_more.hashes.push(Hash256::ZERO);
        assert_eq!(
            one_hash_more.proved_transactions(),
            Err(ProofFault::TooLong)
        );

        let mut no_transaction = proof.clone();
        no_transaction.transaction_count = 0;
        assert_eq!(
            no_transaction.proved_transactions(),
            Err(ProofFault::TransactionCount { count: 0 })
        );

        let mut too_many = proof;
        let above_the_most = u32::try_from(MOST_TRANSACTIONS + 1).unwrap();
        too_many.transaction_count = above_the_most;
        assert_eq!(
            too_many.proved_transactions(),
            Err(ProofFault::TransactionCount {
                count: above_the_most
            })
        );
    }

    /// A tree whose two halves are the same is the one of a block with its last transactions twice,
    /// which has the root of the block without them.
    #[test]
    fn breaking_twin_halves_are_refused() {
        let all = [txids(1), txids(1)].concat();
        let header = ChainName::Regtest.p2p_network().genesis_header();
        let proof = TransactionsProof::new(header, &all, &all);

        assert_eq!(proof.proved_transactions(), Err(ProofFault::TwinHalves));
    }

    #[test]
    fn breaking_a_count_above_the_bytes_is_refused_before_any_room_is_made() {
        let (_proved, proof) = proof_of(1, &[0]);
        let mut bytes = proof.encode();
        bytes.truncate(84);
        // Sixteen million hashes, of which none follows.
        bytes.extend_from_slice(&[0xfe, 0x00, 0x00, 0x00, 0x01]);

        assert_eq!(
            TransactionsProof::decode(&bytes),
            Err(ProofDecodeError::CountAboveTheBytes {
                count: 1 << 24,
                left_bytes: 0
            })
        );
    }

    #[test]
    fn neutral_a_proof_of_nothing_is_the_root_alone() {
        let (_proved, proof) = proof_of(6, &[]);

        assert_eq!(proof.hashes.len(), 1);
        assert_eq!(proof.proved_transactions().unwrap().txids, []);
    }

    #[test]
    fn inverse_a_proof_written_reads_back_the_same_transactions() {
        let (proved, proof) = proof_of(13, &[0, 5, 12]);

        let read = TransactionsProof::decode(&proof.encode()).unwrap();

        assert_eq!(read.encode(), proof.encode());
        assert_eq!(read.proved_transactions().unwrap().txids, proved);
    }

    /// The proof of one transaction holds a hash for each level of the tree, not one more.
    #[test]
    fn derived_the_proof_of_one_transaction_grows_with_the_levels_only() {
        for (count, expected_hashes) in [(1, 1), (2, 2), (4, 3), (8, 4), (64, 7), (128, 8)] {
            let (_proved, proof) = proof_of(count, &[0]);
            assert_eq!(proof.hashes.len(), expected_hashes, "{count} transactions");
        }
    }

    /// Block 100,014 of the main network, and two of its nine transactions.
    const KNOWN_BLOCK: &[u8] = include_bytes!("../tests/data/blocks/100014.raw");
    const SECOND_TRANSACTION: &str =
        "f9fc751cb7dc372406a9f8d738d5e6f8f63bab71986a39cf36ee70ee17036d07";
    const LAST_TRANSACTION: &str =
        "74d681e0e03bafa802c8aa084379aa98d9fcd632ddc2ed9782b586ec87451f20";
    const ANOTHER_TRANSACTION: &str =
        "c0ffee00003bafa802c8aa084379aa98d9fcd632ddc2ed9782b586ec87451f20";

    #[test]
    fn passing_two_transactions_of_a_known_block_are_proved_in_their_order() {
        let block = BlockView::decode_exact(KNOWN_BLOCK)
            .unwrap()
            .to_identified_block();
        let header = block.block().header;
        let all: Vec<Txid> = block.identifiers().iter().map(|known| known.txid).collect();
        let named = |digits: &str| digits.parse::<Txid>().unwrap();
        let [second, last] = [SECOND_TRANSACTION, LAST_TRANSACTION].map(named);

        let both = TransactionsProof::new(header, &all, &[last, second]);
        let read = TransactionsProof::decode(&both.encode()).unwrap();
        let proved = read.proved_transactions().unwrap();
        assert_eq!(proved.merkle_root, *header.merkle_root.as_hash());
        assert_eq!(
            (proved.txids, proved.positions),
            (vec![second, last], vec![1, 8])
        );

        let none = TransactionsProof::new(header, &all, &[named(ANOTHER_TRANSACTION)]);
        let nothing_proved = none.proved_transactions().unwrap();
        assert_eq!(nothing_proved.merkle_root, *header.merkle_root.as_hash());
        assert_eq!(nothing_proved.txids, Vec::<Txid>::new());
    }

    /// The last two transactions are those before them again: a node of the tree would stand for two.
    #[test]
    fn breaking_the_known_list_that_repeats_its_end_proves_nothing() {
        let numbered = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 9, 10].map(|number| {
            let mut bytes = [0; HASH_BYTES];
            bytes[0] = number;
            Txid::from_hash(Hash256::from_bytes(bytes))
        });
        let header = ChainName::Regtest.p2p_network().genesis_header();
        let proof = TransactionsProof::new(header, &numbered, &numbered[9..11]);
        assert_eq!(proof.proved_transactions(), Err(ProofFault::TwinHalves));
    }
}
