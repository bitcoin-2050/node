//! A script: its assembly text, its type, the descriptor the node infers for it without keys, with
//! its checksum, and its address ([`super::addresses`]).

use bitcoin2050_script::operation_name;

use super::addresses::{Destination, encode_destination};
use super::json::hex_string;
use crate::chain::ChainName;
use crate::script_forms::{
    OutputForm, SCRIPT_NUMBER_MAX_BYTES, ScriptOperation, WitnessProgram, classify_output,
    is_unspendable, is_valid_public_key_size, operations_of, read_operation, script_number_value,
    witness_program,
};

const OP_0: u8 = 0x00;
/// The last opcode that carries data.
const OP_PUSHDATA4: u8 = 0x4e;
/// `OP_1NEGATE`.
const OP_1NEGATE: u8 = 0x4f;
/// `OP_1` and `OP_16`.
const OP_1: u8 = 0x51;
const OP_16: u8 = 0x60;
const OP_INVALIDOPCODE: u8 = 0xff;
/// How an opcode without a name is shown.
const UNKNOWN_OPCODE_NAME: &str = "OP_UNKNOWN";
/// The names of `OP_1` to `OP_16`.
const SMALL_INTEGER_NAMES: [&str; 16] = [
    "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
];
/// The sighash types a strict signature may end with, `SIGHASH_ALL` to `SIGHASH_SINGLE`, and the
/// flag that may be added to them.
const SIGHASH_ALL: u8 = 0x01;
const SIGHASH_SINGLE: u8 = 0x03;
const SIGHASH_ANYONECANPAY: u8 = 0x80;
/// The DER marker of an integer, and the sign bit of its first byte.
const DER_INTEGER_MARKER: u8 = 0x02;
const DER_SIGN_BIT: u8 = 0x80;
/// Where a P2PKH script and a P2SH script hold their hash.
const PUBLIC_KEY_HASH_RANGE: std::ops::Range<usize> = 3..23;
const SCRIPT_HASH_RANGE: std::ops::Range<usize> = 2..22;
/// The sighash types the node decodes in a signature.
const SIGHASH_NAMES: [(u8, &str); 6] = [
    (0x01, "ALL"),
    (0x81, "ALL|ANYONECANPAY"),
    (0x02, "NONE"),
    (0x82, "NONE|ANYONECANPAY"),
    (0x03, "SINGLE"),
    (0x83, "SINGLE|ANYONECANPAY"),
];
/// The descriptor checksum's input character set.
const DESCRIPTOR_INPUT_CHARSET: &str = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
/// The checksum's own characters, those of bech32.
const DESCRIPTOR_CHECKSUM_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
/// The generator of the descriptor checksum's code.
const POLYMOD_GENERATORS: [u64; 5] = [
    0xf5_dee5_1989,
    0xa9_fdca_3312,
    0x1b_ab10_e32d,
    0x37_06b1_677a,
    0x64_4d62_6ffd,
];

/// Every operation of `script`, or `None` past the first that cannot be read.
fn operations(script: &[u8]) -> Vec<Option<ScriptOperation<'_>>> {
    let mut found = Vec::new();
    let mut position = 0;
    while position < script.len() {
        let Some((operation, next)) = read_operation(script, position) else {
            found.push(None);
            break;
        };
        found.push(Some(operation));
        position = next;
    }
    found
}

/// The name of an opcode that is not a push.
#[must_use]
pub fn opcode_name(opcode: u8) -> &'static str {
    match opcode {
        OP_0 => "0",
        OP_1NEGATE => "-1",
        OP_1..=OP_16 => name_in(&SMALL_INTEGER_NAMES, opcode - OP_1),
        OP_INVALIDOPCODE => "OP_INVALIDOPCODE",
        _ => operation_name(opcode).unwrap_or(UNKNOWN_OPCODE_NAME),
    }
}

fn name_in(names: &[&'static str], index: u8) -> &'static str {
    names
        .get(usize::from(index))
        .copied()
        .unwrap_or(UNKNOWN_OPCODE_NAME)
}

/// Whether a script may hold signatures whose sighash type is shown (scriptSig).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SighashDecoding {
    /// A signature script: a push that is a strict DER signature shows its type.
    Attempt,
    /// An output script: pushes are shown as they are.
    Never,
}

/// The assembly text of `script`.
#[must_use]
pub fn script_to_asm(script: &[u8], decoding: SighashDecoding) -> String {
    let mut words: Vec<String> = Vec::new();
    for operation in operations(script) {
        let Some(operation) = operation else {
            words.push("[error]".to_owned());
            break;
        };
        words.push(asm_word(script, &operation, decoding));
    }
    words.join(" ")
}

fn asm_word(script: &[u8], operation: &ScriptOperation<'_>, decoding: SighashDecoding) -> String {
    if operation.opcode > OP_PUSHDATA4 {
        return opcode_name(operation.opcode).to_owned();
    }
    let data = operation.pushed;
    if data.len() <= SCRIPT_NUMBER_MAX_BYTES {
        return script_number_value(data).to_string();
    }
    if decoding == SighashDecoding::Never || is_unspendable(script) || !is_strict_signature(data) {
        return hex_string(data);
    }
    let Some((hashtype, signature)) = data.split_last() else {
        return hex_string(data);
    };
    let Some((_, name)) = SIGHASH_NAMES.iter().find(|(byte, _)| byte == hashtype) else {
        return hex_string(data);
    };
    format!("{}[{name}]", hex_string(signature))
}

/// The name of a sighash type; empty for one that no signature has.
#[must_use]
pub(crate) fn sighash_name(sighash_type: i32) -> &'static str {
    SIGHASH_NAMES
        .iter()
        .find(|(byte, _)| i32::from(*byte) == sighash_type)
        .map_or("", |(_, name)| name)
}

/// The sighash type a call names: those of a signature, and `DEFAULT`, which leaves the choice to
/// the kind of coin (BIP341).
#[must_use]
pub(crate) fn sighash_type_named(name: &str) -> Option<i32> {
    if name == "DEFAULT" {
        return Some(0);
    }
    SIGHASH_NAMES
        .iter()
        .find(|(_, known)| *known == name)
        .map(|(byte, _)| i32::from(*byte))
}

/// A strict DER signature (BIP66) followed by a defined sighash type.
pub(crate) fn is_strict_signature(signature: &[u8]) -> bool {
    if !is_valid_der_signature(signature) {
        return false;
    }
    let Some(hashtype) = signature.last() else {
        return false;
    };
    let base_type = hashtype & !SIGHASH_ANYONECANPAY;
    (SIGHASH_ALL..=SIGHASH_SINGLE).contains(&base_type)
}

/// BIP66's strict DER rule, the sighash byte included at the end: the frame, then each of the two
/// integers.
fn is_valid_der_signature(signature: &[u8]) -> bool {
    let length = signature.len();
    if !(9..=73).contains(&length) {
        return false;
    }
    let byte_at = |index: usize| signature.get(index).copied().unwrap_or(0);
    let r_length = usize::from(byte_at(3));
    let s_length_position = r_length.saturating_add(5);
    if s_length_position >= length {
        return false;
    }
    let s_length = usize::from(byte_at(s_length_position));
    let is_framed = byte_at(0) == 0x30
        && usize::from(byte_at(1)) == length.saturating_sub(3)
        && r_length.saturating_add(s_length).saturating_add(7) == length;
    if !is_framed {
        return false;
    }
    let r_start = 4;
    let s_start = r_length.saturating_add(6);
    is_der_integer(signature, 2, r_start, r_length)
        && is_der_integer(signature, r_length.saturating_add(4), s_start, s_length)
}

/// One integer of a DER signature: its marker `0x02` at `marker_position`, a length above zero, no
/// sign bit, and no zero byte first unless the next one has its top bit set.
fn is_der_integer(signature: &[u8], marker_position: usize, start: usize, length: usize) -> bool {
    let byte_at = |index: usize| signature.get(index).copied().unwrap_or(0);
    if byte_at(marker_position) != DER_INTEGER_MARKER || length == 0 {
        return false;
    }
    let first = byte_at(start);
    let second = byte_at(start.saturating_add(1));
    let is_negative = first & DER_SIGN_BIT != 0;
    let has_needless_zero = length > 1 && first == 0 && second & DER_SIGN_BIT == 0;
    !is_negative && !has_needless_zero
}

/// The output types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputType {
    /// `nonstandard`.
    NonStandard,
    Anchor,
    /// `pubkey`, with the key.
    PublicKey(Vec<u8>),
    /// `pubkeyhash`, with the hash.
    PublicKeyHash([u8; 20]),
    /// `scripthash`, with the hash.
    ScriptHash([u8; 20]),
    /// `multisig`: the signatures required and the keys.
    Multisig {
        /// Signatures required.
        required: u8,
        keys: Vec<Vec<u8>>,
    },
    /// `nulldata`.
    NullData,
    /// `witness_v0_keyhash`.
    WitnessV0KeyHash([u8; 20]),
    /// `witness_v0_scripthash`.
    WitnessV0ScriptHash([u8; 32]),
    /// `witness_v1_taproot`, with the output key.
    WitnessV1Taproot([u8; 32]),
    /// `witness_unknown`: version and program.
    WitnessUnknown {
        /// The witness version.
        version: u8,
        program: Vec<u8>,
    },
}

impl OutputType {
    /// The type's name.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            OutputType::NonStandard => "nonstandard",
            OutputType::Anchor => "anchor",
            OutputType::PublicKey(_) => "pubkey",
            OutputType::PublicKeyHash(_) => "pubkeyhash",
            OutputType::ScriptHash(_) => "scripthash",
            OutputType::Multisig { .. } => "multisig",
            OutputType::NullData => "nulldata",
            OutputType::WitnessV0KeyHash(_) => "witness_v0_keyhash",
            OutputType::WitnessV0ScriptHash(_) => "witness_v0_scripthash",
            OutputType::WitnessV1Taproot(_) => "witness_v1_taproot",
            OutputType::WitnessUnknown { .. } => "witness_unknown",
        }
    }
}

/// The type of `script`, with what it holds ([`classify_output`]).
#[must_use]
pub fn solve(script: &[u8]) -> OutputType {
    solved(classify_output(script), script).unwrap_or(OutputType::NonStandard)
}

/// What `script`, of the form `form`, holds: `None` for a script that is not of this form.
fn solved(form: OutputForm, script: &[u8]) -> Option<OutputType> {
    let solved = match form {
        OutputForm::NonStandard => OutputType::NonStandard,
        OutputForm::NullData => OutputType::NullData,
        OutputForm::PayToAnchor => OutputType::Anchor,
        OutputForm::PayToPublicKey => {
            OutputType::PublicKey(read_operation(script, 0)?.0.pushed.to_vec())
        }
        OutputForm::PayToPublicKeyHash => {
            OutputType::PublicKeyHash(script.get(PUBLIC_KEY_HASH_RANGE)?.try_into().ok()?)
        }
        OutputForm::PayToScriptHash => {
            OutputType::ScriptHash(script.get(SCRIPT_HASH_RANGE)?.try_into().ok()?)
        }
        OutputForm::Multisig { required, .. } => OutputType::Multisig {
            required,
            keys: multisig_keys(script)?,
        },
        OutputForm::WitnessKeyHash => {
            OutputType::WitnessV0KeyHash(witness_program(script)?.program.try_into().ok()?)
        }
        OutputForm::WitnessScriptHash => {
            OutputType::WitnessV0ScriptHash(witness_program(script)?.program.try_into().ok()?)
        }
        OutputForm::Taproot => {
            OutputType::WitnessV1Taproot(witness_program(script)?.program.try_into().ok()?)
        }
        OutputForm::WitnessUnknown => {
            let WitnessProgram { version, program } = witness_program(script)?;
            OutputType::WitnessUnknown {
                version,
                program: program.to_vec(),
            }
        }
    };
    Some(solved)
}

/// The keys of a multisig script, between the two numbers.
fn multisig_keys(script: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut keys = Vec::new();
    for operation in operations_of(script)? {
        if is_valid_public_key_size(operation.pushed) {
            keys.push(operation.pushed.to_vec());
        }
    }
    Some(keys)
}

/// The destination of `script`, when it has an address.
#[must_use]
pub fn extract_destination(script: &[u8]) -> Option<Destination> {
    match solve(script) {
        OutputType::PublicKeyHash(hash) => Some(Destination::PublicKeyHash(hash)),
        OutputType::ScriptHash(hash) => Some(Destination::ScriptHash(hash)),
        OutputType::WitnessV0KeyHash(hash) => Some(Destination::WitnessV0KeyHash(hash)),
        OutputType::WitnessV0ScriptHash(hash) => Some(Destination::WitnessV0ScriptHash(hash)),
        OutputType::WitnessV1Taproot(key) => Some(Destination::WitnessV1Taproot(key)),
        OutputType::Anchor => Some(Destination::Anchor),
        // Refused only for a version or a program that has a variant of its own, or none.
        OutputType::WitnessUnknown { version, program } => {
            Destination::of_witness(version, program).ok()
        }
        OutputType::PublicKey(_)
        | OutputType::Multisig { .. }
        | OutputType::NullData
        | OutputType::NonStandard => None,
    }
}

/// Whether a key is a compressed or uncompressed key, not hybrid.
fn is_valid_non_hybrid(key: &[u8]) -> bool {
    is_valid_public_key_size(key) && matches!(key.first(), Some(0x02..=0x04))
}

/// The descriptor the node infers for `script` at the top level without keys, checksum appended.
#[must_use]
pub fn infer_descriptor(script: &[u8], chain: ChainName) -> String {
    with_descriptor_checksum(&descriptor_body(script, chain))
}

/// `body` followed by its checksum.
pub(crate) fn with_descriptor_checksum(body: &str) -> String {
    format!("{body}#{}", descriptor_checksum(body))
}

/// The descriptor of `script` without its checksum.
pub(crate) fn descriptor_body(script: &[u8], chain: ChainName) -> String {
    match solve(script) {
        OutputType::PublicKey(key) if is_valid_non_hybrid(&key) => {
            return format!("pk({})", hex_string(&key));
        }
        OutputType::Multisig { required, keys }
            if keys.iter().all(|key| is_valid_non_hybrid(key)) =>
        {
            let hex_keys: Vec<String> = keys.iter().map(|key| hex_string(key)).collect();
            return format!("multi({required},{})", hex_keys.join(","));
        }
        OutputType::WitnessV1Taproot(key) if is_valid_x_only_key(&key) => {
            return format!("rawtr({})", hex_string(&key));
        }
        _ => {}
    }
    match extract_destination(script) {
        Some(destination) => format!("addr({})", encode_destination(&destination, chain)),
        None => format!("raw({})", hex_string(script)),
    }
}

/// Whether `key` is the x coordinate of a point on secp256k1.
fn is_valid_x_only_key(key: &[u8; 32]) -> bool {
    secp256k1::XOnlyPublicKey::from_byte_array(*key).is_ok()
}

fn polymod(checksum: u64, value: u64) -> u64 {
    let top = checksum >> 35;
    let mut next = ((checksum & 0x7_ffff_ffff) << 5) ^ value;
    for (bit, generator) in POLYMOD_GENERATORS.iter().enumerate() {
        if top >> bit & 1 == 1 {
            next ^= generator;
        }
    }
    next
}

/// The eight-character checksum of a descriptor; empty when the descriptor holds a character
/// outside its set.
#[must_use]
pub fn descriptor_checksum(descriptor: &str) -> String {
    let mut checksum: u64 = 1;
    let mut class_accumulator: u64 = 0;
    let mut class_count = 0;
    for character in descriptor.chars() {
        let Some(position) = DESCRIPTOR_INPUT_CHARSET.find(character) else {
            return String::new();
        };
        let position = u64::try_from(position).unwrap_or(0);
        checksum = polymod(checksum, position & 31);
        class_accumulator = class_accumulator * 3 + (position >> 5);
        class_count += 1;
        if class_count == 3 {
            checksum = polymod(checksum, class_accumulator);
            class_accumulator = 0;
            class_count = 0;
        }
    }
    if class_count > 0 {
        checksum = polymod(checksum, class_accumulator);
    }
    for _ in 0..8 {
        checksum = polymod(checksum, 0);
    }
    checksum ^= 1;
    let mut text = String::with_capacity(8);
    for index in 0..8_u64 {
        let symbol = (checksum >> (5 * (7 - index))) & 31;
        let character = DESCRIPTOR_CHECKSUM_CHARSET
            .get(usize::try_from(symbol).unwrap_or(0))
            .copied()
            .unwrap_or(b'q');
        text.push(char::from(character));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::json::decode_hex;

    #[test]
    fn passing_a_p2wpkh_output_is_named_and_described() {
        let script = decode_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        assert_eq!(solve(&script).name(), "witness_v0_keyhash");
        assert_eq!(
            script_to_asm(&script, SighashDecoding::Never),
            "0 751e76e8199196d454941c45d1b3a323f1433bd6"
        );
        let descriptor = infer_descriptor(&script, ChainName::Regtest);
        assert!(descriptor.starts_with("addr(bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080)#"));
    }

    #[test]
    fn passing_descriptor_checksums_match_bip380() {
        // BIP380's example: `raw(deadbeef)#89f8spxm`.
        assert_eq!(descriptor_checksum("raw(deadbeef)"), "89f8spxm");
    }

    #[test]
    fn breaking_a_truncated_push_is_shown_as_an_error() {
        let script = [0x4c, 0x05, 0x01];
        assert_eq!(script_to_asm(&script, SighashDecoding::Never), "[error]");
        assert_eq!(solve(&script), OutputType::NonStandard);
    }

    #[test]
    fn neutral_small_pushes_read_as_numbers() {
        let script = [0x00, 0x51, 0x01, 0x81, 0x02, 0xff, 0x00, 0x4f];
        assert_eq!(
            script_to_asm(&script, SighashDecoding::Never),
            "0 1 -1 255 -1"
        );
    }

    #[test]
    fn inverse_an_op_return_is_null_data_and_described_raw() {
        let script = [0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef];
        assert_eq!(solve(&script), OutputType::NullData);
        assert_eq!(
            infer_descriptor(&script, ChainName::Regtest),
            format!(
                "raw(6a04deadbeef)#{}",
                descriptor_checksum("raw(6a04deadbeef)")
            )
        );
        assert_eq!(
            script_to_asm(&script, SighashDecoding::Never),
            "OP_RETURN -1874767326"
        );
    }

    #[test]
    fn derived_a_der_signature_in_a_scriptsig_shows_its_sighash_type() {
        let mut signature = vec![0x30, 0x44, 0x02, 0x20];
        signature.extend_from_slice(&[0x11; 32]);
        signature.extend_from_slice(&[0x02, 0x20]);
        signature.extend_from_slice(&[0x12; 32]);
        signature.push(0x01);
        let mut script = vec![u8::try_from(signature.len()).unwrap()];
        script.extend_from_slice(&signature);
        let asm = script_to_asm(&script, SighashDecoding::Attempt);
        assert_eq!(
            asm,
            format!(
                "{}{}[ALL]",
                "3044022011".to_owned() + &"11".repeat(31) + "0220",
                "12".repeat(32)
            )
        );
        let plain = script_to_asm(&script, SighashDecoding::Never);
        assert!(plain.ends_with("1201"));
    }

    /// The opcodes at the edges of each group of names, and those the table once missed.
    #[test]
    fn derived_every_opcode_has_the_name_of_its_number() {
        let names = [
            (0x00, "0"),
            (0x4c, "OP_PUSHDATA1"),
            (0x4d, "OP_PUSHDATA2"),
            (0x4e, "OP_PUSHDATA4"),
            (0x4f, "-1"),
            (0x50, "OP_RESERVED"),
            (0x51, "1"),
            (0x60, "16"),
            (0x61, "OP_NOP"),
            (0x6a, "OP_RETURN"),
            (0x6b, "OP_TOALTSTACK"),
            (0x76, "OP_DUP"),
            (0x7d, "OP_TUCK"),
            (0x7e, "OP_CAT"),
            (0x87, "OP_EQUAL"),
            (0x89, "OP_RESERVED1"),
            (0x8a, "OP_RESERVED2"),
            (0x8b, "OP_1ADD"),
            (0xa4, "OP_MAX"),
            (0xa5, "OP_WITHIN"),
            (0xa6, "OP_RIPEMD160"),
            (0xac, "OP_CHECKSIG"),
            (0xaf, "OP_CHECKMULTISIGVERIFY"),
            (0xb0, "OP_NOP1"),
            (0xb1, "OP_CHECKLOCKTIMEVERIFY"),
            (0xb9, "OP_NOP10"),
            (0xba, "OP_CHECKSIGADD"),
            (0xbb, "OP_UNKNOWN"),
            (0xfe, "OP_UNKNOWN"),
            (0xff, "OP_INVALIDOPCODE"),
        ];
        for (opcode, name) in names {
            assert_eq!(opcode_name(opcode), name, "{opcode:#x}");
        }
    }

    /// Each type of output, with its name, its descriptor and what it holds.
    #[test]
    fn passing_each_type_of_output_is_named_and_described() {
        let key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let x_only_key = &key[2..];
        let twenty = "11".repeat(20);
        let address = |script: &str| {
            let destination = extract_destination(&decode_hex(script).unwrap()).unwrap();
            format!(
                "addr({})",
                encode_destination(&destination, ChainName::Regtest)
            )
        };
        let key_hash = format!("76a914{twenty}88ac");
        let script_hash = format!("a914{twenty}87");
        let witness_script = format!("0020{}", "11".repeat(32));
        let not_on_the_curve = format!("5120{}", "ff".repeat(32));
        let cases = [
            (format!("21{key}ac"), "pubkey", format!("pk({key})")),
            (key_hash.clone(), "pubkeyhash", address(&key_hash)),
            (script_hash.clone(), "scripthash", address(&script_hash)),
            (
                format!("5121{key}21{key}52ae"),
                "multisig",
                format!("multi(1,{key},{key})"),
            ),
            ("6a".to_owned(), "nulldata", "raw(6a)".to_owned()),
            (
                witness_script.clone(),
                "witness_v0_scripthash",
                address(&witness_script),
            ),
            (
                format!("5120{x_only_key}"),
                "witness_v1_taproot",
                format!("rawtr({x_only_key})"),
            ),
            (
                not_on_the_curve.clone(),
                "witness_v1_taproot",
                address(&not_on_the_curve),
            ),
            ("51024e73".to_owned(), "anchor", address("51024e73")),
            (
                "5202abcd".to_owned(),
                "witness_unknown",
                address("5202abcd"),
            ),
            (
                "0003abcdef".to_owned(),
                "nonstandard",
                "raw(0003abcdef)".to_owned(),
            ),
        ];
        for (script, name, body) in cases {
            let script = decode_hex(&script).unwrap();
            assert_eq!(solve(&script).name(), name);
            assert_eq!(
                infer_descriptor(&script, ChainName::Regtest),
                format!("{body}#{}", descriptor_checksum(&body))
            );
        }
    }

    /// A hybrid key is a key for a script, never one for a descriptor.
    #[test]
    fn breaking_a_hybrid_key_is_described_raw() {
        let script = decode_hex(&format!("4106{}ac", "11".repeat(64))).unwrap();

        assert_eq!(solve(&script).name(), "pubkey");
        assert!(infer_descriptor(&script, ChainName::Regtest).starts_with("raw(4106"));
    }

    /// A push that only looks like a signature is shown as it is, its last byte not named.
    #[test]
    fn breaking_a_push_that_is_no_strict_signature_shows_no_sighash_type() {
        let signature = |first: &[u8], second: &[u8], hashtype: u8| {
            let integer =
                |bytes: &[u8]| [&[0x02, u8::try_from(bytes.len()).unwrap()][..], bytes].concat();
            let body = [integer(first), integer(second)].concat();
            let frame = [0x30, u8::try_from(body.len()).unwrap()];
            [&frame[..], &body, &[hashtype]].concat()
        };
        let shown = |data: &[u8]| {
            let script = [&[u8::try_from(data.len()).unwrap()][..], data].concat();
            let text = script_to_asm(&script, SighashDecoding::Attempt);
            text.split_once('[').map(|(_, name)| name.to_owned())
        };
        let good = signature(&[0x11; 3], &[0x00, 0x91], 0x83);
        let mut wrong_frame = good.clone();
        wrong_frame[1] += 1;
        let mut wrong_marker = good.clone();
        wrong_marker[2] = 0x03;
        let mut r_past_the_end = good.clone();
        r_past_the_end[3] = 0x40;

        assert_eq!(shown(&good), Some("SINGLE|ANYONECANPAY]".to_owned()));
        for bad in [
            wrong_frame,
            wrong_marker,
            r_past_the_end,
            signature(&[0x11; 3], &[0x11; 2], 0x04),
            signature(&[0x11; 3], &[0x11; 2], 0x00),
            signature(&[0x91; 3], &[0x11; 2], 0x01),
            signature(&[0x11; 3], &[0x00, 0x11], 0x01),
            signature(&[0x11; 5], &[], 0x01),
            signature(&[1], &[], 0x01),
            signature(&[0x11; 36], &[0x11; 32], 0x01),
        ] {
            assert_eq!(shown(&bad), None, "{}", hex_string(&bad));
        }
    }

    /// A character no descriptor holds has no checksum.
    #[test]
    fn breaking_a_character_outside_the_set_has_no_checksum() {
        assert_eq!(descriptor_checksum("raw(é)"), "");
    }
}
