//! The usual forms of a script, and what each pushes.

/// Opcodes this module reads.
const OP_0: u8 = 0x00;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;
const OP_1NEGATE: u8 = 0x4f;
const OP_RESERVED: u8 = 0x50;
const OP_1: u8 = 0x51;
const OP_16: u8 = 0x60;
/// `OP_NOP`, the first opcode past the pushes and `OP_1`..`OP_16`.
const FIRST_NON_PUSH_OPCODE: u8 = 0x61;
const OP_RETURN: u8 = 0x6a;
const OP_DUP: u8 = 0x76;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_HASH160: u8 = 0xa9;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKMULTISIG: u8 = 0xae;
/// The last opcode of a script known before tapscript.
const OP_NOP10: u8 = 0xb9;

/// The longest element a script may push.
pub const MAX_SCRIPT_ELEMENT_BYTES: usize = 520;
/// `MAX_SCRIPT_SIZE`: past it a script is unspendable.
pub use bitcoin2050_primitives::constants::MAX_SCRIPT_SIZE_BYTES as MAX_SCRIPT_BYTES;
/// The most items the interpreter keeps on its stacks.
const MAX_STACK_ITEMS: usize = 1_000;
/// `MAX_PUBKEYS_PER_MULTISIG`.
const MAX_PUBLIC_KEYS_PER_MULTISIG: i64 = 20;
/// The default size: four bytes.
pub const SCRIPT_NUMBER_MAX_BYTES: usize = 4;
/// The sign bit of a script number's last byte, and the magnitude bits beside it.
const SCRIPT_NUMBER_SIGN_BIT: u8 = 0x80;
const SCRIPT_NUMBER_MAGNITUDE_MASK: u8 = 0x7f;
/// Witness programs are two to forty bytes (BIP141), so the script is four to 42.
const WITNESS_PROGRAM_SCRIPT_MIN_BYTES: usize = 4;
const WITNESS_PROGRAM_SCRIPT_MAX_BYTES: usize = 42;
/// The sizes of a public key.
const UNCOMPRESSED_PUBLIC_KEY_BYTES: usize = 65;
const COMPRESSED_PUBLIC_KEY_BYTES: usize = 33;
/// BIP141 and BIP341 program sizes.
const KEY_HASH_PROGRAM_BYTES: usize = 20;
const SCRIPT_HASH_PROGRAM_BYTES: usize = 32;
const TAPROOT_PROGRAM_BYTES: usize = 32;
/// The program of a pay-to-anchor output.
const ANCHOR_PROGRAM: [u8; 2] = [0x4e, 0x73];

/// An output script's form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutputForm {
    /// None of the forms below (`NONSTANDARD`).
    NonStandard,
    /// `<key> OP_CHECKSIG` (`PUBKEY`).
    PayToPublicKey,
    /// `OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG` (`PUBKEYHASH`).
    PayToPublicKeyHash,
    /// `OP_HASH160 <20> OP_EQUAL` (`SCRIPTHASH`).
    PayToScriptHash,
    /// `m <keys> n OP_CHECKMULTISIG` (`MULTISIG`).
    Multisig {
        /// Signatures required.
        required: u8,
        key_count: u8,
    },
    /// `OP_RETURN` and pushes.
    NullData,
    /// `OP_1 <0x4e73>` (`ANCHOR`).
    PayToAnchor,
    /// `OP_0 <20>`.
    WitnessKeyHash,
    /// `OP_0 <32>`.
    WitnessScriptHash,
    /// `OP_1 <32>`.
    Taproot,
    /// Another version's program.
    WitnessUnknown,
}

/// A witness program: its version and its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessProgram<'script> {
    /// The version, 0 to 16.
    pub version: u8,
    /// The program, 2 to 40 bytes.
    pub program: &'script [u8],
}

/// One operation of a script: its opcode, and the bytes it pushes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptOperation<'script> {
    pub opcode: u8,
    /// The bytes pushed, empty for an operation that pushes none.
    pub pushed: &'script [u8],
}

/// Why [`evaluate_push_only`] fails, with the script error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushEvaluationError {
    /// A push runs past the script's end.
    BadOpcode,
    /// A push longer than 520 bytes.
    PushSize,
    /// An operation that is not a push, or `OP_RESERVED`.
    NotAPush,
    /// The script is longer than 10,000 bytes.
    ScriptSize,
    /// The pushes pass the stack's 1,000 items.
    StackSize,
}

impl PushEvaluationError {
    /// The text of the error.
    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            PushEvaluationError::BadOpcode | PushEvaluationError::NotAPush => {
                "Opcode missing or not understood"
            }
            PushEvaluationError::PushSize => "Push value size limit exceeded",
            PushEvaluationError::ScriptSize => "Script is too big",
            PushEvaluationError::StackSize => "Stack size limit exceeded",
        }
    }
}

/// The operation at `position` of `script` and the position after it, or `None` when a push runs
/// past the end.
#[must_use]
pub fn read_operation(script: &[u8], position: usize) -> Option<(ScriptOperation<'_>, usize)> {
    let opcode = *script.get(position)?;
    let after_opcode = position.checked_add(1)?;
    let (push_length, data_start) = match opcode {
        length @ 0..OP_PUSHDATA1 => (usize::from(length), after_opcode),
        OP_PUSHDATA1 => read_push_length(script, after_opcode, 1)?,
        OP_PUSHDATA2 => read_push_length(script, after_opcode, 2)?,
        OP_PUSHDATA4 => read_push_length(script, after_opcode, 4)?,
        _ => {
            let operation = ScriptOperation {
                opcode,
                pushed: &[],
            };
            return Some((operation, after_opcode));
        }
    };
    let data_end = data_start.checked_add(push_length)?;
    let pushed = script.get(data_start..data_end)?;
    Some((ScriptOperation { opcode, pushed }, data_end))
}

/// The little-endian length of `width` bytes at `position`, and the position after it.
fn read_push_length(script: &[u8], position: usize, width: usize) -> Option<(usize, usize)> {
    let end = position.checked_add(width)?;
    let length_bytes = script.get(position..end)?;
    let mut length: u64 = 0;
    for (shift, byte) in length_bytes.iter().enumerate() {
        length |= u64::from(*byte) << (8 * shift);
    }
    Some((usize::try_from(length).ok()?, end))
}

/// Every operation of `script`, or `None` if one is truncated.
#[must_use]
pub fn operations_of(script: &[u8]) -> Option<Vec<ScriptOperation<'_>>> {
    let mut operations = Vec::new();
    let mut position = 0;
    while position < script.len() {
        let (operation, next) = read_operation(script, position)?;
        operations.push(operation);
        position = next;
    }
    Some(operations)
}

/// Whether every operation reads, no opcode is above `OP_NOP10` and no push above 520 bytes.
#[must_use]
pub fn has_valid_operations(script: &[u8]) -> bool {
    let Some(operations) = operations_of(script) else {
        return false;
    };
    operations.iter().all(|operation| {
        operation.opcode <= OP_NOP10 && operation.pushed.len() <= MAX_SCRIPT_ELEMENT_BYTES
    })
}

/// Every operation a push, `OP_RESERVED` counted as one.
#[must_use]
pub fn is_push_only(script: &[u8]) -> bool {
    let Some(operations) = operations_of(script) else {
        return false;
    };
    operations.iter().all(|operation| operation.opcode <= OP_16)
}

/// The stack a script of pushes leaves, under no flag.
///
/// # Errors
///
/// [`PushEvaluationError`] where the interpreter fails.
pub fn evaluate_push_only(script: &[u8]) -> Result<Vec<Vec<u8>>, PushEvaluationError> {
    let mut stack = Vec::new();
    run_pushes(script, &mut stack)?;
    Ok(stack)
}

/// The stack `script` leaves up to its first operation that is not a push or that fails.
#[must_use]
pub fn pushes_before_a_failure(script: &[u8]) -> Vec<Vec<u8>> {
    let mut stack = Vec::new();
    // What was pushed before the failure is what is asked for.
    run_pushes(script, &mut stack).ok();
    stack
}

/// Pushes on `stack` what `script` pushes, up to where the interpreter fails.
fn run_pushes(script: &[u8], stack: &mut Vec<Vec<u8>>) -> Result<(), PushEvaluationError> {
    if script.len() > MAX_SCRIPT_BYTES {
        return Err(PushEvaluationError::ScriptSize);
    }
    let mut position = 0;
    while position < script.len() {
        let (operation, next) =
            read_operation(script, position).ok_or(PushEvaluationError::BadOpcode)?;
        if operation.pushed.len() > MAX_SCRIPT_ELEMENT_BYTES {
            return Err(PushEvaluationError::PushSize);
        }
        stack.push(pushed_value(operation)?);
        if stack.len() > MAX_STACK_ITEMS {
            return Err(PushEvaluationError::StackSize);
        }
        position = next;
    }
    Ok(())
}

/// What one push puts on the stack.
fn pushed_value(operation: ScriptOperation<'_>) -> Result<Vec<u8>, PushEvaluationError> {
    match operation.opcode {
        OP_0..=OP_PUSHDATA4 => Ok(operation.pushed.to_vec()),
        OP_1NEGATE => Ok(vec![0x81]),
        OP_1..=OP_16 => Ok(vec![operation.opcode - (OP_1 - 1)]),
        // `OP_RESERVED` counts as a push, but fails when executed.
        OP_RESERVED | FIRST_NON_PUSH_OPCODE..=u8::MAX => Err(PushEvaluationError::NotAPush),
    }
}

/// Starts with `OP_RETURN`, or longer than a script may be.
#[must_use]
pub fn is_unspendable(script: &[u8]) -> bool {
    script.first() == Some(&OP_RETURN) || script.len() > MAX_SCRIPT_BYTES
}

#[must_use]
pub fn is_pay_to_script_hash(script: &[u8]) -> bool {
    matches!(script, [OP_HASH160, 0x14, .., OP_EQUAL] if script.len() == 23)
}

#[must_use]
pub fn witness_program(script: &[u8]) -> Option<WitnessProgram<'_>> {
    let length_range = WITNESS_PROGRAM_SCRIPT_MIN_BYTES..=WITNESS_PROGRAM_SCRIPT_MAX_BYTES;
    if !length_range.contains(&script.len()) {
        return None;
    }
    let [version_opcode, push_length, program @ ..] = script else {
        return None;
    };
    let version = match *version_opcode {
        OP_0 => 0,
        OP_1..=OP_16 => version_opcode - (OP_1 - 1),
        _ => return None,
    };
    if usize::from(*push_length) != program.len() {
        return None;
    }
    Some(WitnessProgram { version, program })
}

#[must_use]
pub fn is_pay_to_anchor(script: &[u8]) -> bool {
    witness_program(script).is_some_and(is_anchor_program)
}

#[must_use]
pub fn is_anchor_program(program: WitnessProgram<'_>) -> bool {
    program.version == 1 && program.program == ANCHOR_PROGRAM
}

/// `Solver`: the form of `script_pubkey`.
#[must_use]
pub fn classify_output(script_pubkey: &[u8]) -> OutputForm {
    if is_pay_to_script_hash(script_pubkey) {
        return OutputForm::PayToScriptHash;
    }
    if let Some(program) = witness_program(script_pubkey) {
        return classify_witness_program(program);
    }
    if let [OP_RETURN, rest @ ..] = script_pubkey
        && is_push_only(rest)
    {
        return OutputForm::NullData;
    }
    if is_pay_to_public_key(script_pubkey) {
        return OutputForm::PayToPublicKey;
    }
    if is_pay_to_public_key_hash(script_pubkey) {
        return OutputForm::PayToPublicKeyHash;
    }
    match match_multisig(script_pubkey) {
        Some((required, key_count)) => OutputForm::Multisig {
            required,
            key_count,
        },
        None => OutputForm::NonStandard,
    }
}

fn classify_witness_program(program: WitnessProgram<'_>) -> OutputForm {
    let program_length = program.program.len();
    if program.version == 0 && program_length == KEY_HASH_PROGRAM_BYTES {
        return OutputForm::WitnessKeyHash;
    }
    if program.version == 0 && program_length == SCRIPT_HASH_PROGRAM_BYTES {
        return OutputForm::WitnessScriptHash;
    }
    if program.version == 1 && program_length == TAPROOT_PROGRAM_BYTES {
        return OutputForm::Taproot;
    }
    if is_anchor_program(program) {
        return OutputForm::PayToAnchor;
    }
    if program.version != 0 {
        return OutputForm::WitnessUnknown;
    }
    OutputForm::NonStandard
}

/// The size the first byte announces.
#[must_use]
pub fn is_valid_public_key_size(key: &[u8]) -> bool {
    let expected_length = match key.first() {
        Some(0x02 | 0x03) => COMPRESSED_PUBLIC_KEY_BYTES,
        Some(0x04 | 0x06 | 0x07) => UNCOMPRESSED_PUBLIC_KEY_BYTES,
        _ => return false,
    };
    key.len() == expected_length
}

fn is_pay_to_public_key(script: &[u8]) -> bool {
    let Some((&OP_CHECKSIG, [push_length, key @ ..])) = script.split_last() else {
        return false;
    };
    let is_key_length =
        key.len() == UNCOMPRESSED_PUBLIC_KEY_BYTES || key.len() == COMPRESSED_PUBLIC_KEY_BYTES;
    is_key_length && usize::from(*push_length) == key.len() && is_valid_public_key_size(key)
}

fn is_pay_to_public_key_hash(script: &[u8]) -> bool {
    matches!(
        script,
        [OP_DUP, OP_HASH160, 0x14, .., OP_EQUALVERIFY, OP_CHECKSIG] if script.len() == 25
    )
}

/// The signatures required and the key count, each 1 to 20.
fn match_multisig(script: &[u8]) -> Option<(u8, u8)> {
    if script.last() != Some(&OP_CHECKMULTISIG) {
        return None;
    }
    let (first, mut position) = read_operation(script, 0)?;
    let required = script_number(first, 1, MAX_PUBLIC_KEYS_PER_MULTISIG)?;
    let mut key_count: i64 = 0;
    let count_operation = loop {
        let (operation, next) = read_operation(script, position)?;
        position = next;
        if !is_valid_public_key_size(operation.pushed) {
            break operation;
        }
        key_count = key_count.checked_add(1)?;
    };
    let announced = script_number(count_operation, required, MAX_PUBLIC_KEYS_PER_MULTISIG)?;
    let is_last_operation = position.checked_add(1) == Some(script.len());
    if announced != key_count || !is_last_operation {
        return None;
    }
    Some((u8::try_from(required).ok()?, u8::try_from(key_count).ok()?))
}

/// A number from `OP_1`..`OP_16` or a minimal push, within `minimum..=maximum`.
fn script_number(operation: ScriptOperation<'_>, minimum: i64, maximum: i64) -> Option<i64> {
    let value = match operation.opcode {
        OP_1..=OP_16 => i64::from(operation.opcode - (OP_1 - 1)),
        OP_0..=OP_PUSHDATA4 => minimal_push_number(operation)?,
        _ => return None,
    };
    (minimum..=maximum).contains(&value).then_some(value)
}

fn minimal_push_number(operation: ScriptOperation<'_>) -> Option<i64> {
    if !is_minimal_push(operation) {
        return None;
    }
    decode_minimal_script_number(operation.pushed)
}

/// Whether a push is the shortest way to write what it pushes, a small number being written by its
/// own opcode.
#[must_use]
pub fn is_minimal_push(operation: ScriptOperation<'_>) -> bool {
    let data = operation.pushed;
    let opcode = operation.opcode;
    match data {
        [] => opcode == OP_0,
        [value @ 1..=16] => opcode == OP_1 + value - 1,
        [0x81] => opcode == OP_1NEGATE,
        _ if data.len() < usize::from(OP_PUSHDATA1) => usize::from(opcode) == data.len(),
        _ if data.len() <= 0xff => opcode == OP_PUSHDATA1,
        _ if data.len() <= 0xffff => opcode == OP_PUSHDATA2,
        _ => true,
    }
}

/// A script number of at most four bytes, minimally encoded.
#[must_use]
pub fn decode_minimal_script_number(data: &[u8]) -> Option<i64> {
    if data.len() > SCRIPT_NUMBER_MAX_BYTES {
        return None;
    }
    let Some((&last, rest)) = data.split_last() else {
        return Some(0);
    };
    let is_last_byte_sign_only = last & SCRIPT_NUMBER_MAGNITUDE_MASK == 0;
    let has_needless_sign_byte = is_last_byte_sign_only
        && rest
            .last()
            .is_none_or(|byte| byte & SCRIPT_NUMBER_SIGN_BIT == 0);
    if has_needless_sign_byte {
        return None;
    }
    Some(script_number_value(data))
}

/// The number `data`, of at most four bytes, writes: little-endian, the top bit of the last byte
/// its sign.
#[must_use]
pub fn script_number_value(data: &[u8]) -> i64 {
    let mut magnitude: i64 = 0;
    for (shift, byte) in data.iter().enumerate() {
        magnitude |= i64::from(*byte) << (8 * shift);
    }
    let sign_shift = data.len().saturating_sub(1).saturating_mul(8);
    let sign_bit = i64::from(SCRIPT_NUMBER_SIGN_BIT) << sign_shift;
    if magnitude & sign_bit != 0 {
        return -(magnitude & !sign_bit);
    }
    magnitude
}

#[cfg(test)]
mod tests {
    use super::{
        OutputForm, PushEvaluationError, ScriptOperation, classify_output,
        decode_minimal_script_number, evaluate_push_only, has_valid_operations, is_minimal_push,
        is_push_only, operations_of, pushes_before_a_failure, script_number_value, witness_program,
    };

    fn compressed_key() -> Vec<u8> {
        let mut key = vec![0x02];
        key.extend([7_u8; 32]);
        key
    }

    fn multisig(required_opcode: u8, keys: usize, count_opcode: u8) -> Vec<u8> {
        let mut script = vec![required_opcode];
        for _ in 0..keys {
            script.push(33);
            script.extend(compressed_key());
        }
        script.extend([count_opcode, 0xae]);
        script
    }

    #[test]
    fn passing_the_common_forms_are_recognised() {
        let key_hash = [&[0x76, 0xa9, 0x14][..], &[1; 20], &[0x88, 0xac]].concat();
        let script_hash = [&[0xa9, 0x14][..], &[1; 20], &[0x87]].concat();
        let witness_key_hash = [&[0x00, 0x14][..], &[1; 20]].concat();
        let taproot = [&[0x51, 0x20][..], &[1; 32]].concat();

        assert_eq!(classify_output(&key_hash), OutputForm::PayToPublicKeyHash);
        assert_eq!(classify_output(&script_hash), OutputForm::PayToScriptHash);
        assert_eq!(
            classify_output(&witness_key_hash),
            OutputForm::WitnessKeyHash
        );
        assert_eq!(classify_output(&taproot), OutputForm::Taproot);
        assert_eq!(
            classify_output(&[0x51, 0x02, 0x4e, 0x73]),
            OutputForm::PayToAnchor
        );
        assert_eq!(
            classify_output(&multisig(0x51, 2, 0x52)),
            OutputForm::Multisig {
                required: 1,
                key_count: 2
            }
        );
    }

    #[test]
    fn breaking_a_witness_v0_program_of_another_length_is_nonstandard() {
        let odd_v0 = [&[0x00, 0x15][..], &[1; 21]].concat();

        assert_eq!(classify_output(&odd_v0), OutputForm::NonStandard);
    }

    #[test]
    fn breaking_a_multisig_announcing_more_keys_than_it_has_is_nonstandard() {
        assert_eq!(
            classify_output(&multisig(0x51, 2, 0x53)),
            OutputForm::NonStandard
        );
    }

    #[test]
    fn breaking_a_truncated_push_is_a_bad_opcode() {
        assert_eq!(
            evaluate_push_only(&[0x05, 0x01]),
            Err(PushEvaluationError::BadOpcode)
        );
        assert_eq!(
            evaluate_push_only(&[0x50]),
            Err(PushEvaluationError::NotAPush)
        );
    }

    /// Each limit of the interpreter, met then passed, with the text of its error.
    #[test]
    fn breaking_each_limit_of_the_interpreter_has_its_own_message() {
        let push_of = |length: u16| {
            let data = vec![7; usize::from(length)];
            [&[0x4d][..], &length.to_le_bytes(), &data].concat()
        };
        let message = |script: &[u8]| evaluate_push_only(script).unwrap_err().message();

        assert!(evaluate_push_only(&push_of(520)).is_ok());
        assert_eq!(message(&push_of(521)), "Push value size limit exceeded");
        assert!(evaluate_push_only(&[0x51; 1_000]).is_ok());
        assert_eq!(message(&[0x51; 1_001]), "Stack size limit exceeded");
        assert_eq!(message(&[0x51; 10_001]), "Script is too big");
        assert_eq!(message(&[0x76]), "Opcode missing or not understood");
        assert_eq!(message(&[0x4e, 1, 0]), "Opcode missing or not understood");
    }

    /// What a script holds past the known opcodes, or past the longest push, makes it unsound.
    #[test]
    fn breaking_an_unknown_opcode_or_a_push_too_long_is_no_valid_operation() {
        let push_of = |length: u16| {
            let data = vec![0; usize::from(length)];
            [&[0x4d][..], &length.to_le_bytes(), &data].concat()
        };

        assert!(has_valid_operations(&[0x51, 0xb9]));
        assert!(!has_valid_operations(&[0x51, 0xba]));
        assert!(!has_valid_operations(&[0xff]));
        assert!(has_valid_operations(&push_of(520)));
        assert!(!has_valid_operations(&push_of(521)));
        assert!(!has_valid_operations(&[0x05, 0x01]));
    }

    /// The pushes made before a failure are kept, none of a script too long to run.
    #[test]
    fn breaking_a_script_that_fails_keeps_what_it_pushed_before() {
        assert_eq!(pushes_before_a_failure(&[0x51, 0x76, 0x52]), [[1]]);
        assert_eq!(pushes_before_a_failure(&[0x51, 0x05, 0x01]), [[1]]);
        assert_eq!(
            pushes_before_a_failure(&[0x51; 10_001]),
            Vec::<Vec<u8>>::new()
        );
    }

    /// A key alone pays to a public key when its first byte announces its size, and no other way.
    #[test]
    fn breaking_a_public_key_of_a_size_it_does_not_announce_is_nonstandard() {
        let paying = |first_byte: u8, key_length: u8| {
            let mut key = vec![7; usize::from(key_length)];
            key[0] = first_byte;
            classify_output(&[&[key_length][..], &key, &[0xac]].concat())
        };

        for (first_byte, key_length) in [(0x02, 33), (0x03, 33), (0x04, 65), (0x06, 65), (0x07, 65)]
        {
            assert_eq!(paying(first_byte, key_length), OutputForm::PayToPublicKey);
        }
        for (first_byte, key_length) in [(0x02, 65), (0x04, 33), (0x05, 33), (0x05, 65)] {
            assert_eq!(paying(first_byte, key_length), OutputForm::NonStandard);
        }
    }

    /// A witness program starts with a small number and one push of all the rest.
    #[test]
    fn breaking_a_witness_program_of_another_shape_is_none() {
        assert_eq!(witness_program(&[0x51, 0x03, 1, 1]), None);
        assert_eq!(witness_program(&[0x61, 0x02, 1, 1]), None);
        assert_eq!(witness_program(&[0x51, 0x01, 1]), None);
    }

    /// Past sixteen keys, the counts of a multisig are pushed: only the shortest way is one.
    #[test]
    fn breaking_a_count_not_pushed_the_shortest_way_is_no_multisig() {
        let multisig_of = |key_count: usize, count: &[u8]| {
            let keys = [&[33][..], &compressed_key()].concat().repeat(key_count);
            classify_output(&[&[0x51][..], &keys, count, &[0xae]].concat())
        };

        assert_eq!(
            multisig_of(17, &[0x01, 0x11]),
            OutputForm::Multisig {
                required: 1,
                key_count: 17
            }
        );
        assert_eq!(
            multisig_of(17, &[0x02, 0x11, 0x00]),
            OutputForm::NonStandard
        );
        assert_eq!(
            multisig_of(17, &[0x4c, 0x01, 0x11]),
            OutputForm::NonStandard
        );
        assert_eq!(multisig_of(2, &[0x01, 0x02]), OutputForm::NonStandard);
        assert_eq!(multisig_of(21, &[0x01, 0x15]), OutputForm::NonStandard);
        assert_eq!(multisig_of(2, &[0x52, 0x61]), OutputForm::NonStandard);
        assert_eq!(multisig_of(2, &[0x76]), OutputForm::NonStandard);
    }

    #[test]
    fn neutral_an_op_return_with_pushes_is_data_whatever_it_pushes() {
        assert_eq!(classify_output(&[0x6a]), OutputForm::NullData);
        assert_eq!(classify_output(&[0x6a, 0x02, 9, 9]), OutputForm::NullData);
        assert_eq!(classify_output(&[0x6a, 0x76]), OutputForm::NonStandard);
    }

    #[test]
    fn inverse_pushing_values_then_reading_them_back_gives_the_values() {
        let script = [0x00, 0x4f, 0x51, 0x60, 0x02, 0xaa, 0xbb, 0x4c, 0x01, 0xcc];

        assert!(is_push_only(&script));
        assert_eq!(
            evaluate_push_only(&script).unwrap(),
            vec![
                vec![],
                vec![0x81],
                vec![1],
                vec![16],
                vec![0xaa, 0xbb],
                vec![0xcc]
            ]
        );
    }

    /// The four ways to push data, each read back whole.
    #[test]
    fn inverse_each_way_to_push_reads_back_its_data() {
        let script = [
            &[0x02, 1, 2][..],
            &[0x4c, 0x01, 3],
            &[0x4d, 0x02, 0x00, 4, 5],
            &[0x4e, 0x01, 0x00, 0x00, 0x00, 6],
        ]
        .concat();

        let operations = operations_of(&script).unwrap();
        let pushed: Vec<&[u8]> = operations.iter().map(|push| push.pushed).collect();

        assert_eq!(pushed, [&[1, 2][..], &[3], &[4, 5], &[6]]);
    }

    /// The numbers of a script and the bytes that write them; each other way to write one is
    /// refused where only the shortest is taken.
    #[test]
    fn derived_a_script_number_has_one_shortest_writing() {
        let shortest: [(&[u8], i64); 8] = [
            (&[], 0),
            (&[0x01], 1),
            (&[0x81], -1),
            (&[0x7f], 127),
            (&[0xff, 0x00], 255),
            (&[0xff, 0x80], -255),
            (&[0x00, 0x01], 256),
            (&[0xff, 0xff, 0xff, 0xff], -0x7fff_ffff),
        ];
        let longer: [(&[u8], i64); 4] = [
            (&[0x00], 0),
            (&[0x80], 0),
            (&[0x01, 0x00], 1),
            (&[0x7f, 0x80], -127),
        ];

        for (data, number) in shortest {
            assert_eq!(decode_minimal_script_number(data), Some(number));
            assert_eq!(script_number_value(data), number);
        }
        for (data, number) in longer {
            assert_eq!(decode_minimal_script_number(data), None);
            assert_eq!(script_number_value(data), number);
        }
        assert_eq!(decode_minimal_script_number(&[1, 0, 0, 0, 1]), None);
    }

    /// For each length, the one opcode that pushes it the shortest way.
    #[test]
    fn derived_each_length_has_one_shortest_push() {
        let shortest_opcodes = [
            (0, 0x00),
            (2, 0x02),
            (75, 0x4b),
            (76, 0x4c),
            (255, 0x4c),
            (256, 0x4d),
            (65_535, 0x4d),
            (65_536, 0x4e),
        ];
        for (length, shortest_opcode) in shortest_opcodes {
            let data = vec![0x20; length];
            let is_shortest = |opcode: u8| {
                is_minimal_push(ScriptOperation {
                    opcode,
                    pushed: &data,
                })
            };
            assert!(is_shortest(shortest_opcode), "{length} bytes");
            if length <= 65_535 {
                assert!(!is_shortest(0x4e), "{length} bytes");
            }
        }
        for (value, own_opcode) in [(1, 0x51), (16, 0x60), (0x81, 0x4f)] {
            let is_shortest = |opcode: u8| {
                is_minimal_push(ScriptOperation {
                    opcode,
                    pushed: &[value],
                })
            };
            assert!(is_shortest(own_opcode));
            assert!(!is_shortest(0x01));
        }
    }

    #[test]
    fn derived_witness_programs_are_two_to_forty_bytes() {
        let shortest = [0x51, 0x02, 1, 1];
        let longest = [&[0x51, 0x28][..], &[1; 40]].concat();
        let too_long = [&[0x51, 0x29][..], &[1; 41]].concat();

        assert!(witness_program(&shortest).is_some());
        assert!(witness_program(&longest).is_some());
        assert!(witness_program(&too_long).is_none());
        assert_eq!(classify_output(&longest), OutputForm::WitnessUnknown);
    }
}
