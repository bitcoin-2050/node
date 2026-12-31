//! The tables that nodes check themselves against (`tests/data/reference`), for what only the node itself can call: every row is
//! played, and counted. The others are played by `tests/reference`.

#[path = "../tests/reference/tables.rs"]
mod tables;

use bitcoin2050_primitives::address::Destination;
use bitcoin2050_primitives::{ByteReader, Hash256, Sha256, Transaction, Wtxid};
use secp256k1::musig::KeyAggCache;
use serde_json::Value;

use crate::chain::ChainName;
use crate::fee_estimation::FeeRateEstimatorKind;
use crate::fee_estimation::file::{decode_double, encode_double};

use crate::base32;
use crate::logging::{escape_message, iso8601_date_time};
use crate::rest::{Format, parse_format, query_parameter};
use crate::rpc::addresses::{decode_destination, encode_destination};
use crate::rpc::amount::parse_fixed_point;
use crate::rpc::auth::decode_base64;
use crate::signed_message::{self, Verdict};
use crate::tx_relay::download::package_hash;
use crate::wallet::keys::extended::ExtendedPublicKey;
use crate::wallet::keys::{PrivateKey, PublicKey};
use tables::{integer, rows, table, text};

const ISO8601_COUNT: usize = 9;
/// Rows of years after 9999 or of times before 1970, which the clock of the log cannot give.
const ISO8601_OUT_OF_THE_CLOCK_COUNT: usize = 1;
const LOG_LINE_COUNT: usize = 4;
const FIXED_POINT_COUNT: usize = 49;
const MESSAGE_COUNT: usize = 7;
const BASE32_COUNT: usize = 7;
const DOUBLE_COUNT: usize = 58;
const QUERY_PARAMETER_COUNT: usize = 14;
const DATA_FORMAT_COUNT: usize = 6;
const AGGREGATE_KEY_COUNT: usize = 3;

fn texts() -> Value {
    table(include_str!("../tests/data/reference/texts.json"))
}

#[test]
fn passing_every_known_time_is_written_as_the_log_writes_it() {
    let mut out_of_the_clock = 0;
    for row in rows(&texts()["FormatISO8601DateTime"], ISO8601_COUNT) {
        let Ok(seconds) = u64::try_from(integer(&row[0])) else {
            out_of_the_clock += 1;
            continue;
        };
        assert_eq!(iso8601_date_time(seconds), text(&row[1]));
    }
    assert_eq!(out_of_the_clock, ISO8601_OUT_OF_THE_CLOCK_COUNT);
}

#[test]
fn passing_every_known_line_of_the_log_is_escaped() {
    for row in rows(&texts()["LogEscapeMessage"], LOG_LINE_COUNT) {
        assert_eq!(escape_message(text(&row[0])), text(&row[1]));
    }
}

#[test]
fn passing_every_known_decimal_number_is_read_or_refused() {
    for row in rows(&texts()["ParseFixedPoint"], FIXED_POINT_COUNT) {
        let read = parse_fixed_point(text(&row[0]), integer(&row[1]));
        if row[2] == false {
            assert_eq!(read, None, "{row}");
        } else {
            assert_eq!(read, Some(integer(&row[2])), "{row}");
        }
    }
}

/// The verdict on a signed message under the names of the table.
fn verdict_on(address: &str, signature: &str, message: &str) -> &'static str {
    let Ok(destination) = decode_destination(address, ChainName::Mainnet) else {
        return "ERR_INVALID_ADDRESS";
    };
    let Some(key_hash) = signed_message::key_hash_of(&destination) else {
        return "ERR_ADDRESS_NO_KEY";
    };
    let Some(signature) = decode_base64(signature) else {
        return "ERR_MALFORMED_SIGNATURE";
    };
    match signed_message::verify(&key_hash, &signature, message) {
        Verdict::Signed => "OK",
        Verdict::NotSigned => "ERR_NOT_SIGNED",
    }
}

#[test]
fn breaking_every_known_signed_message_has_its_verdict() {
    for row in rows(&texts()["MessageVerify"], MESSAGE_COUNT) {
        let verdict = verdict_on(text(&row[0]), text(&row[1]), text(&row[2]));
        // A signature that no key made is told as one that the owner did not make: the answer of the command is the same.
        let expected = match text(&row[3]) {
            "ERR_PUBKEY_NOT_RECOVERED" => "ERR_NOT_SIGNED",
            other => other,
        };
        assert_eq!(verdict, expected, "{row}");
    }
}

fn public_keys(list: &Value) -> Option<Vec<secp256k1::PublicKey>> {
    let mut keys = Vec::new();
    for key in list.as_array().unwrap() {
        keys.push(text(key).parse().ok()?);
    }
    Some(keys)
}

#[test]
fn passing_every_known_set_of_keys_makes_its_aggregate_and_its_extended_key() {
    let tables = table(include_str!("../tests/data/reference/aggregate_keys.json"));
    for row in rows(&tables["valid"], AGGREGATE_KEY_COUNT) {
        let keys = public_keys(&row["pubkeys"]).unwrap();
        let references: Vec<&secp256k1::PublicKey> = keys.iter().collect();
        let aggregate = KeyAggCache::new(&references).agg_pk_full();
        assert_eq!(
            aggregate.to_string(),
            text(&row["expected_aggregate_pubkey"])
        );
        let extended = ExtendedPublicKey::of_aggregate(PublicKey::compressed(aggregate));
        assert_eq!(
            extended.encode(ChainName::Mainnet),
            text(&row["expected_aggregate_xpub"])
        );
    }
}

#[test]
fn breaking_a_set_of_keys_with_one_that_is_none_makes_no_aggregate() {
    let tables = table(include_str!("../tests/data/reference/aggregate_keys.json"));
    assert_eq!(public_keys(&tables["refused"]), None);
}

/// The node writes base32 without padding, for the names of the onion services alone, and reads nothing else in it.
#[test]
fn passing_every_known_text_is_written_in_base32() {
    let tables = table(include_str!("../tests/data/reference/base_32.json"));
    for row in rows(&tables["EncodeBase32"], BASE32_COUNT) {
        assert_eq!(
            base32::encode(text(&row[0]).as_bytes()),
            text(&row[2]),
            "{row}"
        );
    }
}

/// The number that a text of the table writes.
fn double_of(written: &str) -> f64 {
    let (sign, name) = match written.strip_prefix('-') {
        Some(name) => (-1.0, name),
        None => (1.0, written),
    };
    let magnitude = match name {
        "infinity" => f64::INFINITY,
        "min" => f64::MIN_POSITIVE,
        "max" => f64::MAX,
        "lowest" => f64::MIN,
        "denorm_min" => f64::from_bits(1),
        "quiet_NaN" | "signaling_NaN" => f64::NAN,
        digits => digits.parse().unwrap(),
    };
    sign * magnitude
}

/// The file of the fee estimates holds its numbers this way.
#[test]
fn inverse_every_known_real_number_has_its_bits_and_is_read_back() {
    let doubles = table(include_str!("../tests/data/reference/doubles.json"));
    for row in rows(&doubles, DOUBLE_COUNT) {
        let number = double_of(text(&row[0]));
        let bits = row[1].as_u64().unwrap();
        assert_eq!(encode_double(number), bits, "{row}");
        let read = decode_double(bits);
        assert_eq!(read.is_nan(), number.is_nan(), "{row}");
        assert_eq!(encode_double(read), bits, "{row}");
    }
}

#[test]
fn passing_every_known_parameter_of_a_path_is_found_or_is_not_there() {
    let parameters = table(include_str!(
        "../tests/data/reference/query_parameters.json"
    ));
    for row in rows(&parameters, QUERY_PARAMETER_COUNT) {
        let found = query_parameter(text(&row[0]), text(&row[1]));
        assert_eq!(found.as_deref(), row[2].as_str(), "{row}");
    }
}

#[test]
fn passing_every_known_path_says_the_format_it_asks() {
    let paths = table(include_str!("../tests/data/reference/data_formats.json"));
    for row in rows(&paths, DATA_FORMAT_COUNT) {
        let format = match text(&row[2]) {
            "JSON" => Format::Json,
            "BINARY" => Format::Binary,
            "HEX" => Format::Hex,
            other => {
                assert_eq!(other, "UNDEF");
                Format::Undefined
            }
        };
        assert_eq!(
            parse_format(text(&row[0])),
            (text(&row[1]).to_owned(), format)
        );
    }
}

/// Three real transactions, with the identifiers of each: with its witness, then without. The order of the first differs from that of the
/// second.
const PACKAGE: [(&str, &str, &str); 3] = [
    (
        "02000000000101964b8aa63509579ca6086e6012eeaa4c2f4dd1e283da29b67c8eea38b3c6fd220000000000fdffffff0294c618000000000017a9145afbbb42f4e83312666d0697f9e66259912ecde38768fa2c0000000000160014897388a0889390fd0e153a22bb2cf9d8f019faf50247304402200547406380719f84d68cf4e96cc3e4a1688309ef475b150be2b471c70ea562aa02206d255f5acc40fd95981874d77201d2eb07883657ce1c796513f32b6079545cdf0121023ae77335cefcb5ab4c1dc1fb0d2acfece184e593727d7d5906c78e564c7c11d125cf0c00",
        "85cd1a31eb38f74ed5742ec9cb546712ab5aaf747de28a9168b53e846cbda17f",
        "bd0f71c1d5e50589063e134fad22053cdae5ab2320db5bf5e540198b0b5a4e69",
    ),
    (
        "01000000010b26e9b7735eb6aabdf358bab62f9816a21ba9ebdb719d5299e88607d722c190000000008b4830450220070aca44506c5cef3a16ed519d7c3c39f8aab192c4e1c90d065f37b8a4af6141022100a8e160b856c2d43d27d8fba71e5aef6405b8643ac4cb7cb3c462aced7f14711a0141046d11fee51b0e60666d5049a9101a72741df480b96ee26488a4d3466b95c9a40ac5eeef87e10a5cd336c19a84565f80fa6c547957b7700ff4dfbdefe76036c339ffffffff021bff3d11000000001976a91404943fdd508053c75000106d3bc6e2754dbcff1988ac2f15de00000000001976a914a266436d2965547608b9e15d9032a7b9d64fa43188ac00000000",
        "b4749f017444b051c44dfd2720e88f314ff94f3dd6d56d40ef65854fcd7fff6b",
        "b4749f017444b051c44dfd2720e88f314ff94f3dd6d56d40ef65854fcd7fff6b",
    ),
    (
        "0200000000010177862801f77c2c068a70372b4c435ef8dd621291c36a64eb4dd491f02218f5324600000000fdffffff014a0100000000000022512035ea312034cfac01e956a269f3bf147f569c2fbb00180677421262da042290d803402be713325ff285e66b0380f53f2fae0d0fb4e16f378a440fed51ce835061437566729d4883bc917632f3cff474d6384bc8b989961a1d730d4a87ed38ad28bd337b20f1d658c6c138b1c312e072b4446f50f01ae0da03a42e6274f8788aae53416a7fac0063036f7264010118746578742f706c61696e3b636861727365743d7574662d3800357b2270223a226272632d3230222c226f70223a226d696e74222c227469636b223a224342414c222c22616d74223a2236393639227d6821c1f1d658c6c138b1c312e072b4446f50f01ae0da03a42e6274f8788aae53416a7f00000000",
        "e065bac15f62bb4e761d761db928ddee65a47296b2b776785abb912cdec474e3",
        "ee707be5201160e32c4fc715bec227d1aeea5940fb4295605e7373edce3b1a93",
    ),
];
/// Every order of three transactions.
const ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 2, 0],
    [1, 0, 2],
    [2, 0, 1],
    [2, 1, 0],
];

#[test]
fn neutral_the_order_of_a_package_does_not_change_its_hash() {
    let mut wtxids: Vec<Wtxid> = Vec::new();
    for (serialized, wtxid, txid) in PACKAGE {
        let bytes = tables::bytes_of_hex(serialized);
        let transaction = Transaction::decode(&mut ByteReader::new(&bytes)).unwrap();
        assert_eq!(transaction.wtxid().to_string(), wtxid);
        assert_eq!(transaction.txid().to_string(), txid);
        wtxids.push(transaction.wtxid());
    }
    // In the order of their numbers as they are shown, which is that of `PACKAGE`: its own bytes would be in another.
    let mut hasher = Sha256::new();
    for wtxid in &wtxids {
        hasher.update(wtxid.as_hash().as_bytes());
    }
    let expected = Hash256::from_bytes(hasher.finalize());
    for order in ORDERS {
        let package = order.map(|place| wtxids[place]);
        assert_eq!(package_hash(&package), expected, "{order:?}");
    }
}

/// Two private keys, each in its two forms, and their addresses.
const KEYS: [(&str, &str, bool); 4] = [
    (
        "5HxWvvfubhXpYYpS3tJkw6fq9jE9j18THftkZjHHfmFiWtmAbrj",
        "1QFqqMUD55ZV3PJEJZtaKCsQmjLT6JkjvJ",
        false,
    ),
    (
        "5KC4ejrDjv152FGwP386VD1i2NYc5KkfSMyv1nGy1VGDxGHqVY3",
        "1F5y5E5FMc5YzdJtB9hLaUe43GDxEKXENJ",
        false,
    ),
    (
        "Kwr371tjA9u2rFSMZjTNun2PXXP3WPZu2afRHTcta6KxEUdm1vEw",
        "1NoJrossxPBKfCHuJXT4HadJrXRE9Fxiqs",
        true,
    ),
    (
        "L3Hq7a8FEQwJkW1M2GNKDW28546Vp5miewcCzSqUD9kCAXrJdS3g",
        "1CRj2HyM1CXWzHAXLQtiGLyggNT9WQqsDs",
        true,
    ),
];
/// The signatures of [`SIGNED_TEXT`] by each key, the same for its two forms.
const SIGNATURES: [&str; 2] = [
    "304402205dbbddda71772d95ce91cd2d14b592cfbc1dd0aabd6a394b6c2d377bbe59d31d022014ddda21494a4e221f0824f0b8b924c43fa43c0ad57dccdaa11f81a6bd4582f6",
    "3044022052d8a32079c11e79db95af63bb9600c5b04f21a9ca33dc129c2bfa8ac9dc1cd5022061d8ae5e0f6c1a16bde3719c64c2fd70e404b6428ab9a69566962e8771b5944d",
];
const SIGNED_TEXT: &[u8] = b"Very deterministic message";
/// An address, and no private key.
const NOT_A_KEY: &str = "1HV9Lc3sNHZxwj4Zk6fB38tEmBryq2cBiF";

#[test]
fn derived_every_known_key_has_its_address_and_signs_the_same_way_each_time() {
    let digest = Hash256::double_sha256(SIGNED_TEXT);
    for (position, (written, address, is_compressed)) in KEYS.into_iter().enumerate() {
        let key = PrivateKey::from_wif(written, ChainName::Mainnet).unwrap();
        assert_eq!(key.is_compressed(), is_compressed);
        let destination = Destination::PublicKeyHash(key.public_key().key_id().0);
        assert_eq!(
            encode_destination(&destination, ChainName::Mainnet),
            address
        );
        let message = secp256k1::Message::from_digest(*digest.as_bytes());
        let signature = secp256k1::ecdsa::sign_low_r(message, key.secret());
        let expected = SIGNATURES[position % SIGNATURES.len()];
        assert_eq!(signature.to_string(), expected, "{written}");
    }
    assert_eq!(PrivateKey::from_wif(NOT_A_KEY, ChainName::Mainnet), None);
}

#[test]
fn inverse_every_known_estimator_has_its_name_and_is_found_by_it() {
    let known = [
        (FeeRateEstimatorKind::Auto, "auto"),
        (FeeRateEstimatorKind::BlockPolicy, "block_policy"),
        (FeeRateEstimatorKind::MempoolPolicy, "mempool_policy"),
    ];
    for (kind, name) in known {
        assert_eq!(kind.name(), name);
        assert_eq!(FeeRateEstimatorKind::from_name(name), Some(kind));
    }
    let mixed_case = FeeRateEstimatorKind::from_name("Block_Policy");
    assert_eq!(mixed_case, Some(FeeRateEstimatorKind::BlockPolicy));
    for name in ["unknown", "", "none"] {
        assert_eq!(FeeRateEstimatorKind::from_name(name), None);
    }
}
