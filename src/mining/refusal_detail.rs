//! The detail of a block refusal, as the IPC interface's `checkBlock` and `submitBlock` return it
//! next to the reason.

use bitcoin2050_block_template::ValidityError;
use bitcoin2050_block_template::units::Sats;
use bitcoin2050_consensus::{HeaderCheckError, Network};
use bitcoin2050_primitives::{Block, Transaction, TransactionEncoding};
use bitcoin2050_validation::check::{
    BlockPlace, CheckError, HeaderCheck, ReceiptChecks, check_decoded_block,
};
use bitcoin2050_validation::verify::TransactionVerifyFault;

use crate::mempool::replacement::format_money;

const PROOF_OF_WORK_FAILED: &str = "proof of work failed";
const MERKLE_ROOT_MISMATCH: &str = "hashMerkleRoot mismatch";
/// CVE-2012-2459.
const DUPLICATE_TRANSACTION: &str = "duplicate transaction";
/// `CheckWitnessMalleation`.
const WITNESS_NONCE_SIZE: &str = "CheckWitnessMalleation : invalid witness reserved value size";
/// `CheckWitnessMalleation`.
const WITNESS_MERKLE_MISMATCH: &str = "CheckWitnessMalleation : witness merkle commitment mismatch";
/// `CheckWitnessMalleation`.
const UNEXPECTED_WITNESS: &str = "CheckWitnessMalleation : unexpected witness data found";
/// On a signet.
const SIGNET_SIGNATURE: &str = "signet block signature validation failure";
const SIZE_LIMITS_FAILED: &str = "size limits failed";
const FIRST_NOT_COINBASE: &str = "first tx is not coinbase";
const MORE_THAN_ONE_COINBASE: &str = "more than one coinbase";
/// The legacy count.
pub(crate) const OUT_OF_BOUNDS_SIGOP_COUNT: &str = "out-of-bounds SigOpCount";
const INCORRECT_PROOF_OF_WORK: &str = "incorrect proof of work";
const TIMESTAMP_TOO_EARLY: &str = "block's timestamp is too early";
/// BIP94.
const TIMEWARP: &str = "block's timestamp is too early on diff adjustment block";
const TIMESTAMP_TOO_NEW: &str = "block timestamp too far in the future";
/// `ContextualCheckBlock`'s lock-time finality.
const NON_FINAL_TRANSACTION: &str = "non-final transaction";
/// `ContextualCheckBlock`, BIP34.
const COINBASE_HEIGHT_MISMATCH: &str = "block height mismatch in coinbase";
/// `ContextualCheckBlock`.
const WEIGHT_LIMIT_FAILED: &str = "ContextualCheckBlock : weight limit failed";
/// BIP30.
const OVERWRITE_TRANSACTION: &str = "tried to overwrite transaction";
const ACCUMULATED_FEE_OUT_OF_RANGE: &str = "accumulated fee in the block out of range";
/// The full count.
pub(crate) const TOO_MANY_SIGOPS: &str = "too many sigops";
/// `Consensus::CheckTxInputs`, with its function's name.
const INPUTS_MISSING: &str = "CheckTxInputs: inputs missing/spent";
/// The prefix of a header's version refusal; the version in hex follows.
const BAD_VERSION_PREFIX: &str = "bad-version(";
/// The text for a retired version.
const REJECTED_VERSION_PREFIX: &str = "rejected nVersion=";

/// The detail for `reason` where the text holds no value.
#[must_use]
pub(crate) fn detail_of_reason(reason: &str) -> String {
    if let Some(version) = reason
        .strip_prefix(BAD_VERSION_PREFIX)
        .and_then(|rest| rest.strip_suffix(')'))
    {
        return format!("{REJECTED_VERSION_PREFIX}{version} block");
    }
    let fixed = match reason {
        "high-hash" => PROOF_OF_WORK_FAILED,
        "bad-txnmrklroot" => MERKLE_ROOT_MISMATCH,
        "bad-txns-duplicate" => DUPLICATE_TRANSACTION,
        "bad-witness-nonce-size" => WITNESS_NONCE_SIZE,
        "bad-witness-merkle-match" => WITNESS_MERKLE_MISMATCH,
        "unexpected-witness" => UNEXPECTED_WITNESS,
        "bad-signet-blksig" => SIGNET_SIGNATURE,
        "bad-blk-length" => SIZE_LIMITS_FAILED,
        "bad-cb-missing" => FIRST_NOT_COINBASE,
        "bad-cb-multiple" => MORE_THAN_ONE_COINBASE,
        "bad-diffbits" => INCORRECT_PROOF_OF_WORK,
        "time-too-old" => TIMESTAMP_TOO_EARLY,
        "time-timewarp-attack" => TIMEWARP,
        "time-too-new" => TIMESTAMP_TOO_NEW,
        "bad-cb-height" => COINBASE_HEIGHT_MISMATCH,
        "bad-blk-weight" => WEIGHT_LIMIT_FAILED,
        "bad-txns-BIP30" => OVERWRITE_TRANSACTION,
        "bad-txns-accumulated-fee-outofrange" => ACCUMULATED_FEE_OUT_OF_RANGE,
        // Two rules give it: the first is the one a template's coinbase meets.
        "bad-txns-nonfinal" => NON_FINAL_TRANSACTION,
        _ => "",
    };
    fixed.to_owned()
}

/// The detail for a refusal of the checks of a block on the tip; `refused` is its transaction at [`ValidityError::position`],
/// when the refusal is that of one.
#[must_use]
pub(crate) fn detail_of_validity_error(
    error: &ValidityError,
    refused: Option<&Transaction>,
) -> String {
    match error {
        // The last three are of a template, and a block says none of what they compare.
        ValidityError::NotOnTip
        | ValidityError::ChainContext
        | ValidityError::Height { .. }
        | ValidityError::WrongEntry { .. }
        | ValidityError::WrongField(_) => String::new(),
        ValidityError::MissingCoinbase => FIRST_NOT_COINBASE.to_owned(),
        ValidityError::MerkleRoot => MERKLE_ROOT_MISMATCH.to_owned(),
        ValidityError::RepeatedTransactions => DUPLICATE_TRANSACTION.to_owned(),
        ValidityError::BlockLength => SIZE_LIMITS_FAILED.to_owned(),
        ValidityError::SecondCoinbase { .. } => MORE_THAN_ONE_COINBASE.to_owned(),
        ValidityError::Transaction { .. } => transaction_check_detail(refused),
        ValidityError::LegacySigopCount => OUT_OF_BOUNDS_SIGOP_COUNT.to_owned(),
        ValidityError::SigopCost => TOO_MANY_SIGOPS.to_owned(),
        ValidityError::Header(header_error) => header_detail(header_error),
        ValidityError::NonFinal { .. } => NON_FINAL_TRANSACTION.to_owned(),
        ValidityError::CoinbaseHeight => COINBASE_HEIGHT_MISMATCH.to_owned(),
        ValidityError::WitnessNonceSize => WITNESS_NONCE_SIZE.to_owned(),
        ValidityError::WitnessCommitment => WITNESS_MERKLE_MISMATCH.to_owned(),
        ValidityError::UnexpectedWitness => UNEXPECTED_WITNESS.to_owned(),
        ValidityError::Weight => WEIGHT_LIMIT_FAILED.to_owned(),
        ValidityError::Bip30 { .. } => OVERWRITE_TRANSACTION.to_owned(),
        ValidityError::MissingInput { .. } => in_transaction(INPUTS_MISSING, refused),
        ValidityError::Inputs { fault, .. } => input_fault_detail(fault, refused),
        ValidityError::Scripts { rejection, .. } => {
            failing_input_of(refused, rejection.input_index)
        }
        ValidityError::CoinbaseAmount { claimed, allowed } => {
            coinbase_amount_detail(*claimed, *allowed)
        }
    }
}

/// The reason and detail for a block refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    windows,
    allow(
        dead_code,
        reason = "asked by the interface of mining software, not offered there"
    )
)]
pub(crate) struct BlockRefusal {
    /// The reason (BIP22).
    pub(crate) reason: &'static str,
    /// The detail.
    pub(crate) detail: String,
}

/// Why `block` is refused by itself, before its place on `network` is looked at, if it is.
#[must_use]
#[cfg_attr(
    windows,
    allow(
        dead_code,
        reason = "asked by the interface of mining software, not offered there"
    )
)]
pub(crate) fn refusal_of_block_alone(block: &Block, network: Network) -> Option<BlockRefusal> {
    let block_bytes = block.encode(TransactionEncoding::WithWitness);
    let identified = Block::decode_exact_with_identifiers(&block_bytes).ok()?;
    let place = BlockPlace {
        network,
        // None of the rules named here reads it.
        height: 0,
        header_check: HeaderCheck::ProofOfWork,
    };
    let checked = check_decoded_block(place, ReceiptChecks::None, &identified, block_bytes.len());
    let check_error = checked.err()?;
    let reason = check_error.reject_reason()?;
    let detail = match &check_error {
        CheckError::Transaction {
            transaction_position,
            ..
        } => transaction_check_detail(block.transactions.get(*transaction_position)),
        CheckError::LegacySigOpsTooMany { .. } => OUT_OF_BOUNDS_SIGOP_COUNT.to_owned(),
        CheckError::Decode(_)
        | CheckError::ProofOfWork(_)
        | CheckError::MerkleRootMismatch
        | CheckError::MutatedMerkleTree
        | CheckError::SizeLimits
        | CheckError::FirstTransactionNotCoinbase
        | CheckError::SecondCoinbase { .. }
        | CheckError::WitnessReservedValueSize
        | CheckError::WitnessCommitmentMismatch
        | CheckError::UnexpectedWitness
        | CheckError::SixtyFourByteTransaction { .. }
        | CheckError::WeightTooHigh { .. } => detail_of_reason(reason),
    };
    Some(BlockRefusal { reason, detail })
}

/// A header rule's detail, by its reason; none for a header whose context is missing.
fn header_detail(error: &HeaderCheckError) -> String {
    match error {
        HeaderCheckError::Invalid(violation) => detail_of_reason(&violation.reject_reason()),
        HeaderCheckError::Context(_) => String::new(),
    }
}

/// The detail for a transaction `CheckTransaction` refuses: the transaction's own detail follows
/// the hash, and `CheckTransaction` gives none, hence the final space.
fn transaction_check_detail(refused: Option<&Transaction>) -> String {
    let Some(transaction) = refused else {
        return String::new();
    };
    format!("Transaction check failed (tx hash {}) ", transaction.txid())
}

/// The detail for a transaction `Consensus::CheckTxInputs` refuses: the check's own detail, then
/// the transaction.
fn in_transaction(detail: &str, refused: Option<&Transaction>) -> String {
    let Some(transaction) = refused else {
        return String::new();
    };
    format!("{detail} in transaction {}", transaction.txid())
}

/// The details of the inputs' rules, BIP68 included.
fn input_fault_detail(fault: &TransactionVerifyFault, refused: Option<&Transaction>) -> String {
    match fault {
        TransactionVerifyFault::PrematureCoinbaseSpend { depth_blocks, .. } => {
            in_transaction(&premature_spend_detail(*depth_blocks), refused)
        }
        // The refusal carries no detail of its own.
        TransactionVerifyFault::InputValueOutOfRange { .. } => in_transaction("", refused),
        TransactionVerifyFault::OutputsExceedInputs {
            input_sats,
            output_sats,
        } => {
            let detail = value_out_above_value_in_detail(*input_sats, *output_sats);
            in_transaction(&detail, refused)
        }
        TransactionVerifyFault::SequenceLocked { .. } => non_bip68_final_detail(refused),
        TransactionVerifyFault::InputRejected { input_index, .. } => {
            failing_input_of(refused, *input_index)
        }
    }
}

/// `Consensus::CheckTxInputs`'s detail of a coinbase spent too soon.
pub(crate) fn premature_spend_detail(depth_blocks: u32) -> String {
    format!("tried to spend coinbase at depth {depth_blocks}")
}

/// `Consensus::CheckTxInputs`'s detail of outputs worth more than the inputs.
pub(crate) fn value_out_above_value_in_detail(input_sats: u64, output_sats: u64) -> String {
    format!(
        "value in ({}) < value out ({})",
        money_text(input_sats),
        money_text(output_sats)
    )
}

/// The BIP68 detail.
fn non_bip68_final_detail(refused: Option<&Transaction>) -> String {
    let Some(transaction) = refused else {
        return String::new();
    };
    format!(
        "contains a non-BIP68-final transaction {}",
        transaction.txid()
    )
}

/// The detail of a failing input of the transaction refused.
fn failing_input_of(refused: Option<&Transaction>, input_index: usize) -> String {
    refused.map_or_else(String::new, |transaction| {
        failing_input_detail(transaction, input_index)
    })
}

/// The input at `input_index` of `transaction`, named as one whose script fails; empty when it has
/// none there.
pub(crate) fn failing_input_detail(transaction: &Transaction, input_index: usize) -> String {
    let Some(input) = transaction.inputs.get(input_index) else {
        return String::new();
    };
    let identifiers = transaction.identifiers();
    let spent = input.previous_output;
    format!(
        "input {input_index} of {} (wtxid {}), spending {}:{}",
        identifiers.txid, identifiers.wtxid, spent.txid, spent.output_index
    )
}

/// The detail of `bad-cb-amount`, in satoshis.
fn coinbase_amount_detail(claimed: Sats, allowed: Sats) -> String {
    format!(
        "coinbase pays too much (actual={} vs limit={})",
        claimed.value(),
        allowed.value()
    )
}

/// An amount; the checks bound every amount by `MAX_MONEY`, far below `i64::MAX`.
fn money_text(amount_sats: u64) -> String {
    format_money(i64::try_from(amount_sats).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::SerializedAmount;

    use super::*;
    use crate::genesis::genesis_block;

    /// The regtest genesis block, whose own rules hold.
    fn whole_block() -> Block {
        genesis_block(crate::chain::ChainName::Regtest)
    }

    /// `block` with its Merkle root and its proof of work made again.
    fn sealed(mut block: Block) -> Block {
        block.header.merkle_root = block.compute_merkle_root().root();
        while block.header.block_hash().as_hash().as_bytes()[31] > 0x7e {
            block.header.nonce += 1;
        }
        block
    }

    #[test]
    fn passing_a_block_whose_own_rules_hold_is_not_refused_alone() {
        assert_eq!(
            refusal_of_block_alone(&whole_block(), Network::Regtest),
            None
        );
    }

    /// The text names the transaction, which the reason alone cannot.
    #[test]
    fn breaking_a_transaction_refused_alone_is_named_in_the_detail() {
        let mut block = whole_block();
        block.transactions[0].outputs[0].value = SerializedAmount(-1);
        let block = sealed(block);

        let refusal = refusal_of_block_alone(&block, Network::Regtest).unwrap();

        assert_eq!(refusal.reason, "bad-txns-vout-negative");
        let txid = block.transactions[0].txid();
        assert_eq!(
            refusal.detail,
            format!("Transaction check failed (tx hash {txid}) ")
        );
    }

    /// `bad-blk-sigops` has two texts: this one is of the block by itself.
    #[test]
    fn inverse_too_many_operations_in_the_scripts_are_the_legacy_count() {
        let mut block = whole_block();
        block.transactions[0].outputs[0].script_pubkey = vec![0xac; 20_001].into();
        let block = sealed(block);

        let refusal = refusal_of_block_alone(&block, Network::Regtest).unwrap();

        assert_eq!(refusal.reason, "bad-blk-sigops");
        assert_eq!(refusal.detail, "out-of-bounds SigOpCount");
    }

    #[test]
    fn breaking_a_refused_version_gives_the_detail() {
        assert_eq!(
            detail_of_reason("bad-version(0x00000000)"),
            "rejected nVersion=0x00000000 block"
        );
    }

    #[test]
    fn neutral_a_reason_whose_detail_holds_values_keeps_an_empty_detail() {
        assert_eq!(detail_of_reason("bad-cb-amount"), "");
        assert_eq!(detail_of_reason("bad-txns-in-belowout"), "");
        assert_eq!(detail_of_reason("bad-blk-sigops"), "");
    }

    #[test]
    fn derived_the_witness_details_name_the_function() {
        assert_eq!(
            detail_of_reason("bad-witness-nonce-size"),
            "CheckWitnessMalleation : invalid witness reserved value size"
        );
        assert_eq!(
            detail_of_reason("bad-txns-nonfinal"),
            "non-final transaction"
        );
        assert_eq!(detail_of_reason("high-hash"), "proof of work failed");
    }
}
