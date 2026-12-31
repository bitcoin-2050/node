//! A transaction and a block.

use bitcoin2050_block_template::template_json::target_hex;
/// The number shown for the bits of a header.
pub use bitcoin2050_consensus::difficulty_of;
use bitcoin2050_primitives::constants::WITNESS_SCALE_FACTOR;
use bitcoin2050_primitives::{Block, BlockHeader, Transaction, TransactionEncoding};
use bitcoin2050_utxo_store::Coin;

use super::addresses::encode_destination;
use super::json::{Json, JsonObject, hex_string, reversed_hex_string};
use super::script_display::{
    OutputType, SighashDecoding, extract_destination, infer_descriptor, script_to_asm, solve,
};
use crate::chain::ChainName;
use crate::services::chain_view::{ChainEntry, PublishedChain};

/// Weight units per byte outside the witness (BIP141, `WITNESS_SCALE_FACTOR`), as a count of bytes:
/// the `primitives` crate's one definition, 4, fits any `usize`.
fn witness_scale_factor() -> usize {
    usize::try_from(WITNESS_SCALE_FACTOR).unwrap_or(usize::MAX)
}

/// How much of each transaction a block shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionDetail {
    /// Every field, the fee when the spent coins are known.
    Details,
    /// The same, and each input's spent output (`prevout`).
    DetailsAndPrevout,
}

/// The coins a transaction spent, in input order, when the undo data gives them.
pub type SpentCoins<'undo> = Option<&'undo [Coin]>;

/// The bytes without witness count three times more.
#[must_use]
pub fn transaction_weight(transaction: &Transaction) -> usize {
    let stripped = transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness);
    let total = transaction.encoded_size_bytes(TransactionEncoding::WithWitness);
    stripped
        .saturating_mul(witness_scale_factor() - 1)
        .saturating_add(total)
}

/// Whether a script is shown with its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HexField {
    Shown,
    LeftOut,
}

/// The output script as JSON, with its hex and its address.
#[must_use]
pub fn script_pubkey_json(script: &[u8], chain: ChainName) -> Json {
    Json::Object(script_json(script, chain, HexField::Shown))
}

/// A script as JSON: its operations, its descriptor, its bytes when `hex` says so, its address if it
/// has one, and its type.
#[must_use]
pub fn script_json(script: &[u8], chain: ChainName, hex: HexField) -> JsonObject {
    let mut object = JsonObject::new();
    object.push(
        "asm",
        Json::String(script_to_asm(script, SighashDecoding::Never)),
    );
    object.push("desc", Json::String(infer_descriptor(script, chain)));
    if hex == HexField::Shown {
        object.push("hex", Json::String(hex_string(script)));
    }
    let output_type = solve(script);
    let is_public_key = matches!(output_type, OutputType::PublicKey(_));
    if let Some(destination) = extract_destination(script)
        && !is_public_key
    {
        object.push(
            "address",
            Json::String(encode_destination(&destination, chain)),
        );
    }
    object.push("type", Json::string(output_type.name()));
    object
}

/// A transaction as JSON: `spent` gives the fee, and with [`TransactionDetail::DetailsAndPrevout`]
/// each input's spent output.
#[must_use]
pub fn transaction_json(
    transaction: &Transaction,
    spent: SpentCoins<'_>,
    detail: TransactionDetail,
    chain: ChainName,
) -> JsonObject {
    let mut entry = JsonObject::new();
    let weight = transaction_weight(transaction);
    entry.push(
        "txid",
        Json::String(transaction.txid().as_hash().to_display_hex()),
    );
    entry.push(
        "hash",
        Json::String(transaction.wtxid().as_hash().to_display_hex()),
    );
    // The version is written unsigned: 0xffffffff is 4294967295, not -1.
    let unsigned_version = u32::from_ne_bytes(transaction.version.to_ne_bytes());
    entry.push("version", Json::unsigned(u64::from(unsigned_version)));
    entry.push(
        "size",
        Json::unsigned(as_u64(
            transaction.encoded_size_bytes(TransactionEncoding::WithWitness),
        )),
    );
    entry.push(
        "vsize",
        Json::unsigned(as_u64(
            weight.saturating_add(witness_scale_factor() - 1) / witness_scale_factor(),
        )),
    );
    entry.push("weight", Json::unsigned(as_u64(weight)));
    entry.push("locktime", Json::unsigned(u64::from(transaction.lock_time)));
    let (inputs, input_total_sats) = inputs_json(transaction, spent, detail, chain);
    entry.push("vin", Json::Array(inputs));
    let (outputs, output_total_sats) = outputs_json(transaction, chain);
    entry.push("vout", Json::Array(outputs));
    if spent.is_some() && !transaction.is_coinbase() {
        entry.push(
            "fee",
            Json::amount(input_total_sats.saturating_sub(output_total_sats)),
        );
    }
    entry
}

/// Appends the transaction's hex.
pub fn push_transaction_hex(entry: &mut JsonObject, transaction: &Transaction) {
    entry.push(
        "hex",
        Json::String(hex_string(
            &transaction.encode(TransactionEncoding::WithWitness),
        )),
    );
}

fn inputs_json(
    transaction: &Transaction,
    spent: SpentCoins<'_>,
    detail: TransactionDetail,
    chain: ChainName,
) -> (Vec<Json>, i64) {
    let mut inputs = Vec::with_capacity(transaction.inputs.len());
    let mut input_total_sats: i64 = 0;
    let spent = spent.filter(|_| !transaction.is_coinbase());
    for (index, input) in transaction.inputs.iter().enumerate() {
        let mut object = JsonObject::new();
        if transaction.is_coinbase() {
            object.push("coinbase", Json::String(hex_string(&input.script_sig)));
        } else {
            object.push(
                "txid",
                Json::String(input.previous_output.txid.as_hash().to_display_hex()),
            );
            object.push(
                "vout",
                Json::unsigned(u64::from(input.previous_output.output_index)),
            );
            let mut script_sig = JsonObject::new();
            script_sig.push(
                "asm",
                Json::String(script_to_asm(&input.script_sig, SighashDecoding::Attempt)),
            );
            script_sig.push("hex", Json::String(hex_string(&input.script_sig)));
            object.push("scriptSig", Json::Object(script_sig));
        }
        if !input.witness.is_empty() {
            let items = input
                .witness
                .items()
                .map(|item| Json::String(hex_string(item)))
                .collect();
            object.push("txinwitness", Json::Array(items));
        }
        if let Some(coin) = spent.and_then(|coins| coins.get(index)) {
            input_total_sats = input_total_sats
                .saturating_add(i64::try_from(coin.amount_sats).unwrap_or(i64::MAX));
            if detail == TransactionDetail::DetailsAndPrevout {
                object.push("prevout", prevout_json(coin, chain));
            }
        }
        object.push("sequence", Json::unsigned(u64::from(input.sequence)));
        inputs.push(Json::Object(object));
    }
    (inputs, input_total_sats)
}

fn prevout_json(coin: &Coin, chain: ChainName) -> Json {
    let mut prevout = JsonObject::new();
    prevout.push("generated", Json::Bool(coin.is_coinbase));
    prevout.push("height", Json::unsigned(u64::from(coin.height)));
    prevout.push(
        "value",
        Json::amount(i64::try_from(coin.amount_sats).unwrap_or(i64::MAX)),
    );
    prevout.push(
        "scriptPubKey",
        script_pubkey_json(&coin.script_pubkey, chain),
    );
    Json::Object(prevout)
}

fn outputs_json(transaction: &Transaction, chain: ChainName) -> (Vec<Json>, i64) {
    let mut outputs = Vec::with_capacity(transaction.outputs.len());
    let mut output_total_sats: i64 = 0;
    for (index, output) in transaction.outputs.iter().enumerate() {
        let mut object = JsonObject::new();
        object.push("value", Json::amount(output.value.0));
        object.push("n", Json::unsigned(as_u64(index)));
        object.push(
            "scriptPubKey",
            script_pubkey_json(&output.script_pubkey, chain),
        );
        outputs.push(Json::Object(object));
        output_total_sats = output_total_sats.saturating_add(output.value.0);
    }
    (outputs, output_total_sats)
}

fn as_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// A header's fields as JSON: its place in the chain read from `chain`.
#[must_use]
pub fn header_json(entry: &ChainEntry, chain: &PublishedChain) -> JsonObject {
    let header: &BlockHeader = &entry.header;
    let tip_height = chain.tip().map_or(0, |tip| tip.height);
    let next = chain.next_active(entry);
    let confirmations: i64 = match entry.place {
        crate::services::chain_view::ChainPlace::Active => {
            i64::from(tip_height.saturating_sub(entry.height)).saturating_add(1)
        }
        crate::services::chain_view::ChainPlace::OffChain(_) => -1,
    };
    let mut object = JsonObject::new();
    object.push(
        "hash",
        Json::String(entry.block_hash.as_hash().to_display_hex()),
    );
    object.push("confirmations", Json::signed(confirmations));
    object.push("height", Json::unsigned(u64::from(entry.height)));
    object.push("version", Json::signed(i64::from(header.version)));
    object.push(
        "versionHex",
        Json::String(format!("{:08x}", header.version)),
    );
    object.push(
        "merkleroot",
        Json::String(reversed_hex_string(header.merkle_root.as_hash().as_bytes())),
    );
    object.push("time", Json::unsigned(u64::from(header.time)));
    object.push(
        "mediantime",
        Json::unsigned(u64::from(chain.median_time_past(entry))),
    );
    object.push("nonce", Json::unsigned(u64::from(header.nonce)));
    object.push("bits", Json::String(format!("{:08x}", header.bits)));
    object.push("target", Json::String(target_hex(header.bits)));
    object.push("difficulty", Json::real(difficulty_of(header.bits)));
    object.push(
        "chainwork",
        Json::String(format!("{:064x}", entry.chain_work.as_u128())),
    );
    object.push("nTx", Json::unsigned(u64::from(entry.transaction_count)));
    if entry.height > 0 {
        object.push(
            "previousblockhash",
            Json::String(header.previous_block_hash.as_hash().to_display_hex()),
        );
    }
    if let Some(next_entry) = next {
        object.push(
            "nextblockhash",
            Json::String(next_entry.block_hash.as_hash().to_display_hex()),
        );
    }
    object
}

/// The coinbase's summary a block shows.
#[must_use]
pub fn coinbase_summary_json(block: &Block) -> Json {
    let mut object = JsonObject::new();
    let Some(coinbase) = block.transactions.first() else {
        return Json::Object(object);
    };
    let Some(first_input) = coinbase.inputs.first() else {
        return Json::Object(object);
    };
    object.push(
        "version",
        Json::unsigned(u64::from(coinbase.version.cast_unsigned())),
    );
    object.push("locktime", Json::unsigned(u64::from(coinbase.lock_time)));
    object.push("sequence", Json::unsigned(u64::from(first_input.sequence)));
    object.push(
        "coinbase",
        Json::String(hex_string(&first_input.script_sig)),
    );
    if let Some(item) = first_input.witness.items().next() {
        object.push("witness", Json::String(hex_string(item)));
    }
    Json::Object(object)
}

/// How a block's transactions are shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockTransactions {
    /// Their txids (verbosity 1).
    Txids,
    /// Each one whole (verbosity 2 and 3).
    Whole(TransactionDetail),
}

/// A block as JSON: its header's fields, its sizes, its coinbase's summary, then its transactions.
#[must_use]
pub fn block_json(
    entry: &ChainEntry,
    block: &Block,
    chain: &PublishedChain,
    shown: BlockTransactions,
    spent_by_transaction: Option<&[Vec<Coin>]>,
) -> JsonObject {
    let mut object = header_json(entry, chain);
    let stripped_size = block_size(block, TransactionEncoding::WithoutWitness);
    let total_size = block_size(block, TransactionEncoding::WithWitness);
    object.push("strippedsize", Json::unsigned(as_u64(stripped_size)));
    object.push("size", Json::unsigned(as_u64(total_size)));
    let weight = stripped_size
        .saturating_mul(witness_scale_factor() - 1)
        .saturating_add(total_size);
    object.push("weight", Json::unsigned(as_u64(weight)));
    object.push("coinbase_tx", coinbase_summary_json(block));
    let mut transactions = Vec::with_capacity(block.transactions.len());
    for (index, transaction) in block.transactions.iter().enumerate() {
        match shown {
            BlockTransactions::Txids => {
                transactions.push(Json::String(transaction.txid().as_hash().to_display_hex()));
            }
            BlockTransactions::Whole(detail) => {
                let spent = index
                    .checked_sub(1)
                    .and_then(|spender| spent_by_transaction.and_then(|all| all.get(spender)))
                    .map(Vec::as_slice);
                let mut entry_json = transaction_json(transaction, spent, detail, chain.chain());
                push_transaction_hex(&mut entry_json, transaction);
                transactions.push(Json::Object(entry_json));
            }
        }
    }
    object.push("tx", Json::Array(transactions));
    object
}

/// The serialized size of `block` in `encoding`.
#[must_use]
pub fn block_size(block: &Block, encoding: TransactionEncoding) -> usize {
    let header_bytes = bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
    let count_bytes = compact_size_length(block.transactions.len());
    let mut size = header_bytes.saturating_add(count_bytes);
    for transaction in &block.transactions {
        size = size.saturating_add(transaction.encoded_size_bytes(encoding));
    }
    size
}

/// The bytes of a `CompactSize` holding `value`, as the `primitives` crate's writer counts them.
fn compact_size_length(value: usize) -> usize {
    let value = u64::try_from(value).unwrap_or(u64::MAX);
    bitcoin2050_primitives::compact_size_length_bytes(value)
}

/// Splits the coins a block spent, in block order, into one list per transaction after the
/// coinbase; `None` when they do not add up to the block's inputs.
#[must_use]
pub fn spent_coins_by_transaction(block: &Block, spent_coins: &[Coin]) -> Option<Vec<Vec<Coin>>> {
    let mut by_transaction = Vec::with_capacity(block.transactions.len().saturating_sub(1));
    let mut next = 0_usize;
    for transaction in block.transactions.iter().skip(1) {
        let end = next.checked_add(transaction.inputs.len())?;
        by_transaction.push(spent_coins.get(next..end)?.to_vec());
        next = end;
    }
    (next == spent_coins.len()).then_some(by_transaction)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{
        Hash256, OutPoint, SerializedAmount, TransactionInput, TransactionOutput, Txid, Witness,
    };

    use super::*;

    fn spend(amount_sats: i64) -> Transaction {
        Transaction {
            version: 2,
            inputs: vec![TransactionInput {
                previous_output: OutPoint {
                    txid: Txid::from_hash(Hash256::double_sha256(b"parent")),
                    output_index: 1,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness: Witness::from_items(vec![vec![0x51]]),
            }],
            outputs: vec![TransactionOutput {
                value: SerializedAmount(amount_sats),
                script_pubkey: vec![0x51].into(),
            }],
            lock_time: 0,
        }
    }

    fn coin(amount_sats: u64) -> Coin {
        Coin {
            height: 5,
            is_coinbase: true,
            amount_sats,
            script_pubkey: vec![0x51].into(),
        }
    }

    #[test]
    fn passing_a_spend_shows_its_fee_from_the_spent_coin() {
        let coins = [coin(10_000)];
        let json = transaction_json(
            &spend(9_000),
            Some(&coins),
            TransactionDetail::Details,
            ChainName::Regtest,
        );
        assert_eq!(json.get("fee"), Some(&Json::amount(1_000)));
        assert_eq!(json.get("version"), Some(&Json::signed(2)));
    }

    #[test]
    fn breaking_coins_that_do_not_match_the_inputs_are_not_split() {
        let block = Block {
            header: ChainName::Regtest.p2p_network().genesis_header(),
            transactions: vec![spend(1), spend(2)],
        };
        assert_eq!(spent_coins_by_transaction(&block, &[]), None);
        assert!(spent_coins_by_transaction(&block, &[coin(3)]).is_some());
    }

    #[test]
    fn neutral_without_spent_coins_there_is_no_fee() {
        let json = transaction_json(
            &spend(9_000),
            None,
            TransactionDetail::Details,
            ChainName::Regtest,
        );
        assert_eq!(json.get("fee"), None);
    }

    /// A miner may write any version in the first transaction of its block: it is told without a sign, as that of any other.
    #[test]
    fn derived_the_version_of_a_coinbase_has_no_sign() {
        let block = Block {
            header: ChainName::Regtest.p2p_network().genesis_header(),
            transactions: vec![Transaction {
                version: i32::MIN,
                ..spend(1)
            }],
        };

        let summary = coinbase_summary_json(&block).to_compact_string();

        assert!(
            summary.starts_with(r#"{"version":2147483648,"#),
            "{summary}"
        );
    }

    #[test]
    fn inverse_prevout_is_shown_only_when_asked() {
        let coins = [coin(10_000)];
        let with = transaction_json(
            &spend(9_000),
            Some(&coins),
            TransactionDetail::DetailsAndPrevout,
            ChainName::Regtest,
        );
        let text = Json::Object(with).to_compact_string();
        assert!(text.contains("\"prevout\":{\"generated\":true,\"height\":5,\"value\":0.00010000"));
    }

    #[test]
    fn derived_weights_count_witness_bytes_once() {
        let transaction = spend(1);
        let stripped = transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness);
        let total = transaction.encoded_size_bytes(TransactionEncoding::WithWitness);
        assert_eq!(transaction_weight(&transaction), stripped * 3 + total);
        assert!((difficulty_of(0x1d00_ffff) - 1.0).abs() < f64::EPSILON);
        assert_eq!(
            Json::real(difficulty_of(0x207f_ffff)).to_compact_string(),
            "4.656542373906925e-10"
        );
    }
}
