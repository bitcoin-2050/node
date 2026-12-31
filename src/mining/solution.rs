//! A block found on a template the node kept, given back by its header and its coinbase alone.
//!
//! Its other transactions passed every rule when the template was made: what remains is the header, the coinbase and the
//! root that joins them, a few microseconds. The block is announced on that much ([`crate::follow`]), then goes through
//! every check of any other block.

use std::fmt;
use std::sync::Arc;

use bitcoin2050_block_template::AssemblerOptions;
use bitcoin2050_block_template::coinbase::WITNESS_RESERVED_VALUE;
use bitcoin2050_consensus::height_push;
use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{
    BlockHeader, ByteReader, DecodeError, IdentifiedBlock, Transaction, TransactionIdentifiers,
    write_compact_size,
};
use bitcoin2050_script::sigops::legacy_sigop_count;
use bitcoin2050_utxo_store::CreationRule;
use bitcoin2050_validation::check::{
    TransactionRole, WITNESS_COMMITMENT_HEADER, check_transaction,
};

use super::given_work::GivenWork;
use crate::compact_block::ReceivedTransaction;

/// Weight units in a byte that no witness holds (BIP141).
const WEIGHT_PER_BASE_BYTE: u64 = 4;
/// What a signature operation outside a witness costs (BIP141).
pub(super) const COST_PER_LEGACY_SIGOP: u64 = 4;
/// The longest number of transactions of a block, encoded: three bytes hold 65,535.
const TRANSACTION_COUNT_MAX_BYTES: usize = 3;

/// Why the bytes given are no solution of their work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SolutionFault {
    /// The header, the number of transactions or the coinbase does not decode, or something follows them.
    Undecodable(DecodeError),
    /// It counts another number of transactions than its work.
    OtherTransactionCount {
        /// The number written.
        written: u64,
        /// That of the work, coinbase included.
        of_the_work: u64,
    },
}

impl fmt::Display for SolutionFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SolutionFault::Undecodable(error) => write!(formatter, "it does not decode: {error}"),
            SolutionFault::OtherTransactionCount {
                written,
                of_the_work,
            } => write!(
                formatter,
                "it counts {written} transactions, its work has {of_the_work}"
            ),
        }
    }
}

impl std::error::Error for SolutionFault {}

/// Why a solution is not announced before the block went through every check: none of them says that the block is wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoinbaseDoubt {
    /// Its first transaction is no coinbase, or breaks a rule that every transaction obeys.
    NotACoinbase,
    /// It does not start with the height of the block (BIP34), or its lock time is not of a height before.
    OtherHeight,
    /// It commits to other witnesses than those of the work, or hides another value in its own.
    OtherWitnessCommitment,
    /// It pays more than the subsidy and the fees.
    PaysTooMuch,
    /// It is larger than the room the template left for it, or has more signature operations.
    PastItsRoom,
    /// The header holds another Merkle root than the coinbase and the work give.
    OtherMerkleRoot,
}

impl fmt::Display for CoinbaseDoubt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            CoinbaseDoubt::NotACoinbase => "its first transaction is no valid coinbase",
            CoinbaseDoubt::OtherHeight => "its coinbase is of another height",
            CoinbaseDoubt::OtherWitnessCommitment => {
                "its coinbase does not commit to the witnesses of its template"
            }
            CoinbaseDoubt::PaysTooMuch => "its coinbase pays more than its template",
            CoinbaseDoubt::PastItsRoom => "its coinbase is past the room of its template",
            CoinbaseDoubt::OtherMerkleRoot => "its Merkle root is not that of its template",
        })
    }
}

/// A header and a coinbase, for a work the node gave.
#[derive(Debug, Clone)]
pub struct Solution {
    /// The work.
    pub work: Arc<GivenWork>,
    /// The header.
    pub header: BlockHeader,
    /// The coinbase, with its witness.
    pub coinbase: ReceivedTransaction,
}

impl Solution {
    /// Reads a block of `work` without its transactions after the coinbase, the number of transactions included: BIP23's
    /// `submit/coinbase`.
    ///
    /// # Errors
    ///
    /// [`SolutionFault`].
    pub fn decode(work: Arc<GivenWork>, bytes: &[u8]) -> Result<Solution, SolutionFault> {
        let mut reader = ByteReader::new(bytes);
        let header = BlockHeader::decode(&mut reader).map_err(SolutionFault::Undecodable)?;
        let written = reader
            .read_compact_size()
            .map_err(SolutionFault::Undecodable)?;
        let of_the_work = transaction_count_of(&work);
        if written != of_the_work {
            return Err(SolutionFault::OtherTransactionCount {
                written,
                of_the_work,
            });
        }
        let coinbase_bytes = bytes.get(reader.consumed_bytes()..).unwrap_or_default();
        let coinbase =
            Transaction::decode_exact(coinbase_bytes).map_err(SolutionFault::Undecodable)?;
        Ok(Solution {
            work,
            header,
            coinbase: ReceivedTransaction {
                raw_bytes: coinbase_bytes.to_vec(),
                identifiers: coinbase.identifiers(),
                transaction: coinbase,
            },
        })
    }

    /// Whether the coinbase takes its place in the block without anything of the other transactions to look at again.
    ///
    /// # Errors
    ///
    /// [`CoinbaseDoubt`]: the block may still be good, and only its whole check tells.
    pub fn check_coinbase(&self) -> Result<(), CoinbaseDoubt> {
        let transaction = &self.coinbase.transaction;
        let height = self.work.template().height.value();
        let role = TransactionRole::Coinbase(CreationRule::MustBeNew);
        let checked = check_transaction(transaction, &self.coinbase.identifiers, height, role);
        if !transaction.is_coinbase() || checked.is_err() {
            return Err(CoinbaseDoubt::NotACoinbase);
        }
        if !self.is_of_its_height() {
            return Err(CoinbaseDoubt::OtherHeight);
        }
        if !self.commits_to_the_same_witnesses() {
            return Err(CoinbaseDoubt::OtherWitnessCommitment);
        }
        if paid_by(&self.coinbase.transaction).is_none_or(|paid_sats| {
            let most_sats = self.work.template().coinbase_value.value();
            paid_sats > most_sats
        }) {
            return Err(CoinbaseDoubt::PaysTooMuch);
        }
        if !self.fits_in_its_room() {
            return Err(CoinbaseDoubt::PastItsRoom);
        }
        let merkle_root = self.work.merkle_root_of(&self.coinbase.identifiers.txid);
        if merkle_root != self.header.merkle_root {
            return Err(CoinbaseDoubt::OtherMerkleRoot);
        }
        Ok(())
    }

    fn is_of_its_height(&self) -> bool {
        let transaction = &self.coinbase.transaction;
        let height = self.work.template().height;
        let written_height = height_push(height);
        let starts_with_it = transaction
            .inputs
            .first()
            .is_some_and(|input| input.script_sig.starts_with(&written_height));
        starts_with_it && transaction.lock_time < height.value()
    }

    /// The last output that looks like a commitment is the one that counts (BIP141).
    fn commits_to_the_same_witnesses(&self) -> bool {
        let transaction = &self.coinbase.transaction;
        let expected = &self.work.template().witness_commitment_script;
        let commitment = transaction.outputs.iter().rev().find(|output| {
            output.script_pubkey.len() >= expected.len()
                && output.script_pubkey.starts_with(&WITNESS_COMMITMENT_HEADER)
        });
        let is_same_commitment =
            commitment.is_some_and(|output| output.script_pubkey.as_slice() == expected);
        let mut hidden = transaction
            .inputs
            .iter()
            .flat_map(|input| input.witness.items());
        let is_same_value = hidden
            .next()
            .is_some_and(|item| item == WITNESS_RESERVED_VALUE);
        is_same_commitment && is_same_value && hidden.next().is_none()
    }

    /// What the coinbase pays in all; `None` for amounts that do not add up.
    /// The template kept `reserved_weight` for the header, the number of transactions and the coinbase.
    fn fits_in_its_room(&self) -> bool {
        let AssemblerOptions {
            reserved_weight,
            coinbase_sigops_reserved,
            ..
        } = AssemblerOptions::DEFAULT;
        let around_bytes = BLOCK_HEADER_SIZE_BYTES + TRANSACTION_COUNT_MAX_BYTES;
        let around_weight = u64::try_from(around_bytes).unwrap_or(u64::MAX) * WEIGHT_PER_BASE_BYTE;
        let coinbase = &self.coinbase.transaction;
        let weight = coinbase.weight_units().saturating_add(around_weight);
        let sigop_cost = u64::from(legacy_sigop_count(coinbase)) * COST_PER_LEGACY_SIGOP;
        weight <= reserved_weight.value() && sigop_cost <= coinbase_sigops_reserved.value()
    }

    /// The whole block, as the network encodes it.
    #[must_use]
    pub fn block_bytes(&self) -> Vec<u8> {
        let mut bytes = self.header.encode();
        write_compact_size(&mut bytes, transaction_count_of(&self.work));
        bytes.extend_from_slice(&self.coinbase.raw_bytes);
        bytes.append(&mut self.work.transaction_bytes());
        bytes
    }

    /// The whole block, decoded: its transactions and their identifiers are known since they waited in the mempool.
    #[must_use]
    pub fn identified_block(&self) -> IdentifiedBlock {
        let entries = &self.work.template().transactions;
        let mut identified: Vec<(Transaction, TransactionIdentifiers)> =
            Vec::with_capacity(entries.len().saturating_add(1));
        identified.push((self.coinbase.transaction.clone(), self.coinbase.identifiers));
        for entry in entries {
            identified.push((Transaction::clone(&entry.transaction), entry.identifiers));
        }
        IdentifiedBlock::from_identified_transactions(self.header, identified)
    }
}

/// What the outputs of `transaction` hold in all; `None` for a negative value, or past what a number holds.
pub(super) fn paid_by(transaction: &Transaction) -> Option<u64> {
    let mut paid_sats: u64 = 0;
    for output in &transaction.outputs {
        let output_sats = u64::try_from(output.value.0).ok()?;
        paid_sats = paid_sats.checked_add(output_sats)?;
    }
    Some(paid_sats)
}

/// How many transactions the block of `work` has, its coinbase included.
fn transaction_count_of(work: &GivenWork) -> u64 {
    let others = u64::try_from(work.template().transactions.len()).unwrap_or(u64::MAX);
    others.saturating_add(1)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_block_template::coinbase::{build_coinbase, commit_to_witnesses};
    use bitcoin2050_block_template::units::Sats;
    use bitcoin2050_primitives::{
        SerializedAmount, TransactionEncoding, TransactionOutput, Witness,
    };

    use super::*;
    use crate::chain::ChainName;
    use crate::mining::MiningService;

    const POOL_SCRIPT: [u8; 2] = [0x51, 0x51];

    fn work() -> Arc<GivenWork> {
        let service = MiningService::at_genesis(ChainName::Regtest, None).unwrap();
        service.last_work().unwrap()
    }

    /// A coinbase that takes all the template lets it.
    fn coinbase_of(work: &GivenWork, value: Sats) -> Transaction {
        let template = work.template();
        let mut coinbase = build_coinbase(template.height, value, &POOL_SCRIPT);
        commit_to_witnesses(&mut coinbase, template.witness_commitment_script.clone());
        coinbase
    }

    fn solution_of(work: &Arc<GivenWork>, coinbase: Transaction) -> Solution {
        let mut header = work.template().header;
        header.merkle_root = work.merkle_root_of(&coinbase.txid());
        Solution {
            work: Arc::clone(work),
            header,
            coinbase: ReceivedTransaction::from_transaction(coinbase),
        }
    }

    fn doubt_after(change: impl FnOnce(&mut Transaction)) -> Result<(), CoinbaseDoubt> {
        let work = work();
        let mut coinbase = coinbase_of(&work, work.template().coinbase_value);
        change(&mut coinbase);
        solution_of(&work, coinbase).check_coinbase()
    }

    #[test]
    fn passing_a_coinbase_that_takes_its_place_raises_no_doubt() {
        assert_eq!(doubt_after(|_coinbase| {}), Ok(()));
        // Less than its due is the pool's affair.
        let less = doubt_after(|coinbase| coinbase.outputs[0].value = SerializedAmount(1));
        assert_eq!(less, Ok(()));
    }

    #[test]
    fn breaking_each_thing_the_template_does_not_answer_for_raises_its_doubt() {
        let not_a_coinbase = doubt_after(|coinbase| coinbase.inputs[0].script_sig.truncate(1));
        let other_height = doubt_after(|coinbase| coinbase.inputs[0].script_sig[0] = 0x52);
        let locked = doubt_after(|coinbase| coinbase.lock_time = 1);
        let other_commitment = doubt_after(|coinbase| {
            let mut script = coinbase.outputs[1].script_pubkey.to_vec();
            script[10] ^= 1;
            coinbase.outputs[1].script_pubkey = script.into();
        });
        let no_reserved_value = doubt_after(|coinbase| {
            coinbase.inputs[0].witness = Witness::default();
        });
        let too_much = doubt_after(|coinbase| coinbase.outputs[0].value.0 += 1);
        let too_large = doubt_after(|coinbase| {
            let largest_script = TransactionOutput {
                value: SerializedAmount(0),
                script_pubkey: vec![0x6a; 2_000].into(),
            };
            coinbase.outputs.insert(0, largest_script);
        });
        let too_many_signatures = doubt_after(|coinbase| {
            coinbase.outputs[0].script_pubkey = vec![0xac; 101].into();
        });

        assert_eq!(not_a_coinbase, Err(CoinbaseDoubt::NotACoinbase));
        assert_eq!(other_height, Err(CoinbaseDoubt::OtherHeight));
        assert_eq!(locked, Err(CoinbaseDoubt::OtherHeight));
        let commitment_doubt = Err(CoinbaseDoubt::OtherWitnessCommitment);
        assert_eq!(other_commitment, commitment_doubt);
        assert_eq!(no_reserved_value, commitment_doubt);
        assert_eq!(too_much, Err(CoinbaseDoubt::PaysTooMuch));
        assert_eq!(too_large, Err(CoinbaseDoubt::PastItsRoom));
        assert_eq!(too_many_signatures, Err(CoinbaseDoubt::PastItsRoom));
    }

    #[test]
    fn breaking_the_root_of_another_coinbase_raises_a_doubt() {
        let work = work();
        let mut solution = solution_of(&work, coinbase_of(&work, Sats::new(1)));
        solution.header.merkle_root = work.merkle_root_of(&bitcoin2050_primitives::Txid::default());
        assert_eq!(
            solution.check_coinbase(),
            Err(CoinbaseDoubt::OtherMerkleRoot)
        );
    }

    #[test]
    fn breaking_bytes_that_are_no_solution_of_the_work_are_refused() {
        let work = work();
        let solution = solution_of(&work, coinbase_of(&work, Sats::new(1)));
        let whole = solution.block_bytes();
        let mut other_count = whole.clone();
        other_count[BLOCK_HEADER_SIZE_BYTES] = 2;
        let mut longer = whole.clone();
        longer.push(0);

        let refused = |bytes: &[u8]| Solution::decode(Arc::clone(&work), bytes).unwrap_err();

        let fault = SolutionFault::OtherTransactionCount {
            written: 2,
            of_the_work: 1,
        };
        assert_eq!(refused(&other_count), fault);
        assert!(matches!(refused(&longer), SolutionFault::Undecodable(_)));
        for size in 0..whole.len() {
            assert!(matches!(
                refused(&whole[..size]),
                SolutionFault::Undecodable(_)
            ));
        }
    }

    /// What a miner may freely change, the extra nonce and the pool's mark, is no matter of doubt.
    #[test]
    fn neutral_the_pools_own_mark_changes_nothing() {
        let marked = doubt_after(|coinbase| {
            coinbase.inputs[0]
                .script_sig
                .extend_from_slice(b"a pool, extra nonce 7");
            coinbase.inputs[0].sequence = u32::MAX;
        });
        assert_eq!(marked, Ok(()));
    }

    #[test]
    fn inverse_a_solution_read_back_makes_the_same_block() {
        let work = work();
        let solution = solution_of(&work, coinbase_of(&work, Sats::new(1)));
        let bytes = solution.block_bytes();

        let read = Solution::decode(Arc::clone(&work), &bytes).unwrap();

        assert_eq!(read.header, solution.header);
        assert_eq!(read.coinbase, solution.coinbase);
        let decoded = read.identified_block();
        assert_eq!(
            decoded.block().encode(TransactionEncoding::WithWitness),
            bytes
        );
    }
}
