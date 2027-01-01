//! A transaction made from what a call gives: inputs, outputs, a lock time.

use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid,
    Witness,
};
use serde_json::{Map, Value};

use super::addresses::decode_destination;
use super::amount::amount_from_value;
use super::json::decode_hex;
use super::params::{int_of, integer_of, parse_hash, type_error};
use super::protocol::{RpcError, RpcErrorCode};
use crate::chain::ChainName;
use crate::seen_items::SeenItems;
use crate::wallet::script::push_data;

/// The key of an output that carries data and no coin.
const DATA_KEY: &str = "data";
const DATA_GIVEN_TWICE: &str = "Invalid parameter, duplicate key: data";
/// One chain for each way of writing addresses.
const CHAINS_OF_ADDRESSES: [ChainName; 3] =
    [ChainName::Mainnet, ChainName::Testnet4, ChainName::Regtest];
/// `OP_RETURN`, which makes an output that nobody spends.
const OP_RETURN: u8 = 0x6a;
/// The versions the network relays.
const STANDARD_VERSIONS: std::ops::RangeInclusive<i64> = 1..=3;
/// The highest sequence that still signals replacement (BIP125).
pub(crate) const REPLACEABLE_SEQUENCE: u32 = 0xffff_fffd;
/// The highest sequence that lets the lock time count.
pub(crate) const NON_FINAL_SEQUENCE: u32 = 0xffff_fffe;
const FINAL_SEQUENCE: u32 = u32::MAX;

/// An output asked: the key that named it, and the output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NamedOutput {
    /// The address, or `data`.
    pub(crate) name: String,
    pub(crate) script_pubkey: Vec<u8>,
    pub(crate) amount_sats: i64,
}

/// What a call gives to make a transaction.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TransactionParts<'call> {
    pub(crate) inputs: Option<&'call Value>,
    pub(crate) outputs: Option<&'call Value>,
    pub(crate) lock_time: Option<&'call Value>,
    /// Whether the inputs signal replacement, when the call says it.
    pub(crate) replaceable: Option<bool>,
    pub(crate) version: i64,
}

pub(crate) fn invalid_parameter(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidParameter, message)
}

impl TransactionParts<'_> {
    /// The transaction, unsigned.
    ///
    /// # Errors
    ///
    /// The part that is wrong.
    pub(crate) fn construct(&self, chain: ChainName) -> Result<Transaction, RpcError> {
        let lock_time = match self.lock_time {
            None => 0,
            Some(value) => u32::try_from(integer_of(value)?)
                .map_err(|_| invalid_parameter("Invalid parameter, locktime out of range"))?,
        };
        if !STANDARD_VERSIONS.contains(&self.version) {
            return Err(invalid_parameter(&format!(
                "Invalid parameter, version out of range({}~{})",
                STANDARD_VERSIONS.start(),
                STANDARD_VERSIONS.end()
            )));
        }
        let inputs = parse_inputs(self.inputs, self.default_sequence(lock_time))?;
        let outputs = parse_outputs(self.outputs, chain)?;
        let is_replaceable = inputs
            .iter()
            .any(|input| input.sequence <= REPLACEABLE_SEQUENCE);
        if self.replaceable == Some(true) && !inputs.is_empty() && !is_replaceable {
            return Err(invalid_parameter(
                "Invalid parameter combination: Sequence number(s) contradict replaceable option",
            ));
        }
        Ok(Transaction {
            version: i32::try_from(self.version).unwrap_or(i32::MAX),
            inputs,
            outputs: outputs.iter().map(NamedOutput::to_output).collect(),
            lock_time,
        })
    }

    fn default_sequence(&self, lock_time: u32) -> u32 {
        if self.replaceable.unwrap_or(true) {
            REPLACEABLE_SEQUENCE
        } else if lock_time != 0 {
            NON_FINAL_SEQUENCE
        } else {
            FINAL_SEQUENCE
        }
    }
}

impl NamedOutput {
    fn to_output(&self) -> TransactionOutput {
        TransactionOutput {
            value: SerializedAmount(self.amount_sats),
            script_pubkey: self.script_pubkey.clone().into(),
        }
    }
}

fn object_of(value: &Value) -> Result<&Map<String, Value>, RpcError> {
    match value {
        Value::Object(members) => Ok(members),
        other => Err(type_error(other, "object")),
    }
}

fn parse_inputs(
    inputs: Option<&Value>,
    default_sequence: u32,
) -> Result<Vec<TransactionInput>, RpcError> {
    let inputs = match inputs {
        None => return Ok(Vec::new()),
        Some(Value::Array(inputs)) => inputs,
        Some(other) => return Err(type_error(other, "array")),
    };
    let mut parsed = Vec::with_capacity(inputs.len());
    for input in inputs {
        let members = object_of(input)?;
        let sequence = sequence_of(members)?;
        parsed.push(TransactionInput {
            previous_output: outpoint_of(members)?,
            script_sig: Vec::new(),
            sequence: sequence.unwrap_or(default_sequence),
            witness: Witness::default(),
        });
    }
    Ok(parsed)
}

/// The coin an object names by `txid` and `vout`.
///
/// # Errors
///
/// The member that is missing or wrong.
pub(crate) fn outpoint_of(members: &Map<String, Value>) -> Result<OutPoint, RpcError> {
    let txid = match members.get("txid").unwrap_or(&Value::Null) {
        Value::String(text) => parse_hash(text, "txid")?,
        other => return Err(type_error(other, "string")),
    };
    let Some(index @ Value::Number(_)) = members.get("vout") else {
        return Err(invalid_parameter("Invalid parameter, missing vout key"));
    };
    let output_index = u32::try_from(int_of(index)?)
        .map_err(|_| invalid_parameter("Invalid parameter, vout cannot be negative"))?;
    Ok(OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes(txid)),
        output_index,
    })
}

/// The sequence an input asks for, if any; what is no number is ignored.
fn sequence_of(members: &Map<String, Value>) -> Result<Option<u32>, RpcError> {
    let Some(sequence @ Value::Number(_)) = members.get("sequence") else {
        return Ok(None);
    };
    u32::try_from(integer_of(sequence)?)
        .map(Some)
        .map_err(|_| invalid_parameter("Invalid parameter, sequence number is out of range"))
}

/// The outputs of an object of addresses and amounts, or of an array of such pairs; `data` carries
/// bytes. Each name comes once.
///
/// # Errors
///
/// The pair that is wrong.
pub(crate) fn parse_outputs(
    outputs: Option<&Value>,
    chain: ChainName,
) -> Result<Vec<NamedOutput>, RpcError> {
    let mut parsed: Vec<NamedOutput> = Vec::new();
    let mut paid_scripts = SeenItems::new();
    let mut has_data = false;
    for (name, value) in output_pairs(outputs)? {
        let is_data = name == DATA_KEY;
        if is_data && has_data {
            return Err(invalid_parameter(DATA_GIVEN_TWICE));
        }
        has_data |= is_data;
        let output = parse_output(name, value, chain)?;
        if !is_data && !paid_scripts.is_first(output.script_pubkey.clone()) {
            return Err(invalid_parameter(&address_given_twice(name)));
        }
        parsed.push(output);
    }
    Ok(parsed)
}

fn address_given_twice(address: &str) -> String {
    format!("Invalid parameter, duplicated address: {address}")
}

/// What is wrong with `key` written twice in one object, when it is what an output may be named by, on any chain.
pub(super) fn repeated_output_text(key: &str) -> Option<String> {
    if key == DATA_KEY {
        return Some(DATA_GIVEN_TWICE.to_owned());
    }
    let is_an_address = CHAINS_OF_ADDRESSES
        .into_iter()
        .any(|chain| decode_destination(key, chain).is_ok());
    is_an_address.then(|| address_given_twice(key))
}

/// The names and values, in the order given.
fn output_pairs(outputs: Option<&Value>) -> Result<Vec<(&String, &Value)>, RpcError> {
    let pairs = match outputs {
        None => {
            return Err(invalid_parameter(
                "Invalid parameter, output argument must be non-null",
            ));
        }
        Some(Value::Object(members)) => return Ok(members.iter().collect()),
        Some(Value::Array(pairs)) => pairs,
        Some(other) => return Err(type_error(other, "array")),
    };
    let mut found = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let Value::Object(members) = pair else {
            return Err(invalid_parameter(
                "Invalid parameter, key-value pair not an object as expected",
            ));
        };
        let mut members = members.iter();
        let (Some(member), None) = (members.next(), members.next()) else {
            return Err(invalid_parameter(
                "Invalid parameter, key-value pair must contain exactly one key",
            ));
        };
        found.push(member);
    }
    Ok(found)
}

fn parse_output(name: &str, value: &Value, chain: ChainName) -> Result<NamedOutput, RpcError> {
    if name == DATA_KEY {
        let text = match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        let data = decode_hex(&text).ok_or_else(|| {
            invalid_parameter(&format!("Data must be hexadecimal string (not '{text}')"))
        })?;
        let mut script_pubkey = vec![OP_RETURN];
        push_data(&mut script_pubkey, &data);
        return Ok(NamedOutput {
            name: name.to_owned(),
            script_pubkey,
            amount_sats: 0,
        });
    }
    let amount_sats = amount_from_value(value)?;
    let destination = decode_destination(name, chain).map_err(|_| {
        RpcError::new(
            RpcErrorCode::InvalidAddressOrKey,
            &format!("Invalid Bitcoin address: {name}"),
        )
    })?;
    Ok(NamedOutput {
        name: name.to_owned(),
        script_pubkey: destination.script_pubkey(),
        amount_sats,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::rpc::addresses::{Destination, encode_destination};
    use crate::seen_items::check_each_is_looked_up;

    const ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
    const TXID: &str = "00000000000000000000000000000000000000000000000000000000000000aa";

    fn construct(
        inputs: &Value,
        outputs: &Value,
        replaceable: Option<bool>,
    ) -> Result<Transaction, RpcError> {
        TransactionParts {
            inputs: Some(inputs),
            outputs: Some(outputs),
            lock_time: None,
            replaceable,
            version: 2,
        }
        .construct(ChainName::Regtest)
    }

    /// A payment to thousands of addresses: each is looked up among those before it.
    #[test]
    fn derived_the_addresses_paid_are_not_compared_with_one_another() {
        const ADDRESS_COUNT: u16 = 500;
        let mut outputs = Map::new();
        for number in 0..ADDRESS_COUNT {
            let mut key_hash = [0; 20];
            key_hash[..2].copy_from_slice(&number.to_le_bytes());
            let destination = Destination::WitnessV0KeyHash(key_hash);
            let address = encode_destination(&destination, ChainName::Regtest);
            outputs.insert(address, json!(0.001));
        }
        let outputs = Value::Object(outputs);

        check_each_is_looked_up(usize::from(ADDRESS_COUNT), || {
            let parsed = parse_outputs(Some(&outputs), ChainName::Regtest).unwrap();
            assert_eq!(parsed.len(), usize::from(ADDRESS_COUNT));
        });
    }

    #[test]
    fn passing_inputs_and_outputs_make_a_transaction_in_their_order() {
        let transaction = construct(
            &json!([{"txid": TXID, "vout": 3}]),
            &json!([{"data": "0102"}, {ADDRESS: 0.5}]),
            None,
        )
        .unwrap();

        assert_eq!(transaction.inputs[0].previous_output.output_index, 3);
        assert_eq!(transaction.inputs[0].sequence, REPLACEABLE_SEQUENCE);
        assert_eq!(*transaction.outputs[0].script_pubkey, [0x6a, 2, 1, 2]);
        assert_eq!(transaction.outputs[1].value.0, 50_000_000);
    }

    #[test]
    fn breaking_each_wrong_part_is_refused_with_its_reason() {
        let input = json!([{"txid": TXID, "vout": 0}]);
        let output = json!({ADDRESS: 1});
        for (inputs, outputs, message) in [
            (
                json!([{"txid": TXID}]),
                &output,
                "Invalid parameter, missing vout key",
            ),
            (
                json!([{"txid": TXID, "vout": -1}]),
                &output,
                "Invalid parameter, vout cannot be negative",
            ),
            (
                json!([{"txid": TXID, "vout": 0, "sequence": 4_294_967_296_i64}]),
                &output,
                "Invalid parameter, sequence number is out of range",
            ),
            (
                input.clone(),
                &json!([{ADDRESS: 1}, {ADDRESS: 2}]),
                &format!("Invalid parameter, duplicated address: {ADDRESS}"),
            ),
            (
                input.clone(),
                &json!([{"data": "00"}, {"data": "01"}]),
                "Invalid parameter, duplicate key: data",
            ),
            // Given twice, whatever the second one holds.
            (
                input.clone(),
                &json!([{"data": "00"}, {"data": "zz"}]),
                "Invalid parameter, duplicate key: data",
            ),
            (
                input.clone(),
                &json!([{"data": "0"}]),
                "Data must be hexadecimal string (not '0')",
            ),
            (
                input.clone(),
                &json!([{ADDRESS: 1, "data": "00"}]),
                "Invalid parameter, key-value pair must contain exactly one key",
            ),
        ] {
            let refusal = construct(&inputs, outputs, None).unwrap_err();
            assert_eq!(refusal, invalid_parameter(message));
        }
        let contradiction = construct(
            &json!([{"txid": TXID, "vout": 0, "sequence": 4_294_967_295_u32}]),
            &output,
            Some(true),
        );
        assert_eq!(
            contradiction.unwrap_err().message,
            "Invalid parameter combination: Sequence number(s) contradict replaceable option"
        );
    }

    #[test]
    fn neutral_an_input_that_gives_its_sequence_keeps_it() {
        let transaction = construct(
            &json!([{"txid": TXID, "vout": 0, "sequence": 7}]),
            &json!({ADDRESS: 1}),
            Some(false),
        )
        .unwrap();

        assert_eq!(transaction.inputs[0].sequence, 7);
    }
}
