//! Blocks built on the regtest template, each with one named defect, in the manner: the oracle
//! submits them and keeps the verdict word for word.

use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version};
use bitcoin::hashes::Hash;
use bitcoin::script::Builder;
use bitcoin::transaction::Version as TransactionVersion;
use bitcoin::{
    Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
    TxMerkleNode, TxOut, Txid, Witness,
};

/// `OP_TRUE`: the anyone-can-spend script the coinbases pay to.
pub(crate) const OP_TRUE_SCRIPT: [u8; 1] = [0x51];
/// Fee left by each spending transaction, in satoshis.
const SPEND_FEE_SATS: u64 = 1_000;
/// Nonces tried before giving up a proof of work (regtest: about half succeed).
const MAX_NONCE_TRIES: u32 = 1_000_000;

/// The parts of the block template a block is built on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Template {
    /// Block version.
    pub(crate) version: i32,
    /// Hash of the tip.
    pub(crate) previous_block_hash: BlockHash,
    /// Time of the block.
    pub(crate) current_time: u32,
    /// Earliest time allowed (median time past plus one).
    pub(crate) minimum_time: u32,
    /// Compact target of the next block.
    pub(crate) bits: u32,
    /// Height of the next block.
    pub(crate) height: u32,
    /// Subsidy plus fees, in satoshis.
    pub(crate) coinbase_value_sats: u64,
}

/// A coin the blocks can spend: an `OP_TRUE` output and its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SpendableCoin {
    /// Where the coin is.
    pub(crate) outpoint: OutPoint,
    /// Its value, in satoshis.
    pub(crate) value_sats: u64,
}

/// One defect per block, and the block without defect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mutation {
    /// No defect: the block is accepted.
    None,
    /// A valid block that also spends a mature coin
    SpendMatureCoin,
    /// A valid block of three transactions: the coinbase, a spend of a mature coin, and a spend of
    /// that spend's output in the same block. The node accepts it.
    SpendInChain,
    /// The coinbase claims one satoshi more than allowed (`bad-cb-amount`).
    CoinbaseOverpays,
    /// The header's Merkle root is wrong (`bad-txnmrklroot`).
    WrongMerkleRoot,
    /// The header's target is not the expected one (`bad-diffbits`).
    WrongBits,
    /// The time is not after the median time past (`time-too-old`).
    TimeTooOld,
    /// A transaction spends an output that does not exist (`bad-txns-inputs-missingorspent`).
    SpendMissingCoin,
    /// A transaction spends a coinbase younger than 100 blocks
    /// (`bad-txns-premature-spend-of-coinbase`).
    SpendImmatureCoinbase,
    /// A transaction creates more than it spends (`bad-txns-in-belowout`).
    OutputsExceedInputs,
    /// The block of `SpendInChain` with its last transaction twice: an odd count of transactions
    /// made even keeps the Merkle root, the CVE-2012-2459 mutation (`bad-txns-duplicate`).
    DuplicateLastTransaction,
    /// The coinbase does not start with the block height, BIP34 (`bad-cb-height`).
    MissingCoinbaseHeight,
    /// The proof of work fails (`high-hash`).
    HighHash,
    /// The first transaction is not a coinbase (`bad-cb-missing`).
    MissingCoinbase,
}

impl Mutation {
    /// Every case, in a fixed order.
    pub(crate) const ALL: [Mutation; 14] = [
        Mutation::None,
        Mutation::SpendMatureCoin,
        Mutation::SpendInChain,
        Mutation::CoinbaseOverpays,
        Mutation::WrongMerkleRoot,
        Mutation::WrongBits,
        Mutation::TimeTooOld,
        Mutation::SpendMissingCoin,
        Mutation::SpendImmatureCoinbase,
        Mutation::OutputsExceedInputs,
        Mutation::DuplicateLastTransaction,
        Mutation::MissingCoinbaseHeight,
        Mutation::HighHash,
        Mutation::MissingCoinbase,
    ];

    /// The verdict as `submitblock` gives it: `None` for an accepted block, else the rejection
    #[must_use]
    pub(crate) fn expected_reason(self) -> Option<&'static str> {
        match self {
            Mutation::None | Mutation::SpendMatureCoin | Mutation::SpendInChain => None,
            Mutation::CoinbaseOverpays => Some("bad-cb-amount"),
            Mutation::WrongMerkleRoot => Some("bad-txnmrklroot"),
            Mutation::WrongBits => Some("bad-diffbits"),
            Mutation::TimeTooOld => Some("time-too-old"),
            Mutation::SpendMissingCoin => Some("bad-txns-inputs-missingorspent"),
            Mutation::SpendImmatureCoinbase => Some("bad-txns-premature-spend-of-coinbase"),
            Mutation::OutputsExceedInputs => Some("bad-txns-in-belowout"),
            Mutation::DuplicateLastTransaction => Some("bad-txns-duplicate"),
            Mutation::MissingCoinbaseHeight => Some("bad-cb-height"),
            Mutation::HighHash => Some("high-hash"),
            Mutation::MissingCoinbase => Some("bad-cb-missing"),
        }
    }
}

/// The coins a crafted block may spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Spendable {
    /// A coinbase output at least 100 blocks deep.
    pub(crate) mature: SpendableCoin,
    /// A coinbase output less than 100 blocks deep.
    pub(crate) immature: SpendableCoin,
}

fn coinbase(height: Option<u32>, value_sats: u64) -> Transaction {
    // BIP34: the height first; a second push keeps the script within the 2 to 100 bytes required
    // even when no height is pushed.
    let script_sig = match height {
        Some(block_height) => Builder::new()
            .push_int(i64::from(block_height))
            .push_int(0)
            .into_script(),
        None => Builder::new().push_slice([0xc0, 0xde]).into_script(),
    };
    Transaction {
        version: TransactionVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig,
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(value_sats),
            script_pubkey: ScriptBuf::from_bytes(OP_TRUE_SCRIPT.to_vec()),
        }],
    }
}

/// Spends `coin` (an `OP_TRUE` output) into one `OP_TRUE` output of `output_sats`.
fn spending(coin: &SpendableCoin, output_sats: u64) -> Transaction {
    Transaction {
        version: TransactionVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: coin.outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(output_sats),
            script_pubkey: ScriptBuf::from_bytes(OP_TRUE_SCRIPT.to_vec()),
        }],
    }
}

fn spending_with_fee(coin: &SpendableCoin) -> Transaction {
    spending(coin, coin.value_sats.saturating_sub(SPEND_FEE_SATS))
}

/// A spend of `coin`, then a spend of that spend's only output.
fn spend_chain(coin: &SpendableCoin) -> [Transaction; 2] {
    let first = spending_with_fee(coin);
    let first_output = SpendableCoin {
        outpoint: OutPoint {
            txid: first.compute_txid(),
            vout: 0,
        },
        value_sats: coin.value_sats.saturating_sub(SPEND_FEE_SATS),
    };
    let second = spending_with_fee(&first_output);
    [first, second]
}

/// The transactions of the block for `mutation`.
fn transactions_for(
    mutation: Mutation,
    template: &Template,
    spendable: &Spendable,
) -> Vec<Transaction> {
    let height = Some(template.height);
    let subsidy = template.coinbase_value_sats;
    let missing_coin = SpendableCoin {
        outpoint: OutPoint {
            txid: Txid::from_byte_array([0xee; 32]),
            vout: 0,
        },
        value_sats: spendable.mature.value_sats,
    };
    match mutation {
        Mutation::None
        | Mutation::WrongMerkleRoot
        | Mutation::WrongBits
        | Mutation::TimeTooOld
        | Mutation::HighHash => {
            vec![coinbase(height, subsidy)]
        }
        Mutation::SpendMatureCoin => vec![
            coinbase(height, subsidy),
            spending_with_fee(&spendable.mature),
        ],
        Mutation::CoinbaseOverpays => vec![coinbase(height, subsidy + 1)],
        Mutation::SpendMissingCoin => {
            vec![coinbase(height, subsidy), spending_with_fee(&missing_coin)]
        }
        Mutation::SpendImmatureCoinbase => vec![
            coinbase(height, subsidy),
            spending_with_fee(&spendable.immature),
        ],
        Mutation::OutputsExceedInputs => {
            vec![
                coinbase(height, subsidy),
                spending(&spendable.mature, spendable.mature.value_sats + 1),
            ]
        }
        Mutation::SpendInChain => {
            let [first, second] = spend_chain(&spendable.mature);
            vec![coinbase(height, subsidy), first, second]
        }
        Mutation::DuplicateLastTransaction => {
            let [first, second] = spend_chain(&spendable.mature);
            vec![coinbase(height, subsidy), first, second.clone(), second]
        }
        Mutation::MissingCoinbaseHeight => vec![coinbase(None, subsidy)],
        Mutation::MissingCoinbase => vec![spending_with_fee(&spendable.mature)],
    }
}

/// The Merkle root of the transactions, computed over their txids whatever their content (a
/// duplicated transaction still gives the mutated tree its root).
fn merkle_root_of(transactions: &[Transaction]) -> TxMerkleNode {
    let hashes = transactions
        .iter()
        .map(|transaction| transaction.compute_txid().to_raw_hash());
    bitcoin::merkle_tree::calculate_root(hashes)
        .map_or_else(TxMerkleNode::all_zeros, TxMerkleNode::from_raw_hash)
}

/// Finds a nonce that meets (or, for `HighHash`, misses) the target.
fn solve(header: &mut Header, must_meet_target: bool) -> bool {
    let target = header.target();
    for nonce in 0..MAX_NONCE_TRIES {
        header.nonce = nonce;
        let meets_target = header.validate_pow(target).is_ok();
        if meets_target == must_meet_target {
            return true;
        }
    }
    false
}

/// The block for `mutation`, or `None` if no nonce was found (practically impossible on regtest).
#[must_use]
pub(crate) fn craft_block(
    mutation: Mutation,
    template: &Template,
    spendable: &Spendable,
) -> Option<Block> {
    let transactions = transactions_for(mutation, template, spendable);
    let mut merkle_root = merkle_root_of(&transactions);
    if mutation == Mutation::WrongMerkleRoot {
        let mut wrong_bytes = merkle_root.to_byte_array();
        wrong_bytes[0] ^= 1;
        merkle_root = TxMerkleNode::from_byte_array(wrong_bytes);
    }
    let bits = match mutation {
        Mutation::WrongBits => template.bits - 1,
        _ => template.bits,
    };
    let time = match mutation {
        Mutation::TimeTooOld => template.minimum_time - 1,
        _ => template.current_time.max(template.minimum_time),
    };
    let mut header = Header {
        version: Version::from_consensus(template.version),
        prev_blockhash: template.previous_block_hash,
        merkle_root,
        time,
        bits: CompactTarget::from_consensus(bits),
        nonce: 0,
    };
    let must_meet_target = mutation != Mutation::HighHash;
    if !solve(&mut header, must_meet_target) {
        return None;
    }
    Some(Block {
        header,
        txdata: transactions,
    })
}
