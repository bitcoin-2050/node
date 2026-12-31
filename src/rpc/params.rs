//! A method's parameters: named parameters put in their positions, the count checked (outside its
//! range, the method's help is the error), each type checked, then the values read.

use serde_json::Value;
use zeroize::Zeroize;

use super::json::{Json, JsonObject, decode_hex};
use super::protocol::{RpcError, RpcErrorCode, type_name};

/// Bytes in a 256-bit hash.
const HASH_BYTES: usize = 32;

/// The JSON type a parameter must have (`RPCArg::Type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamType {
    /// `NUM`: a number.
    Number,
    /// `STR`: a string.
    String,
    /// A hexadecimal string.
    Hex,
    Bool,
    /// `OBJ`: an object of these members.
    Object(&'static [ParamSpec]),
    /// An object whose members, those named here, may also be given as named parameters of the call.
    Options(&'static [ParamSpec]),
    /// `OBJ_USER_KEYS`: an object whose names are chosen by the caller, each of whose values is this.
    Named(&'static ParamSpec),
    /// `ARR`: a list, each item of which is one of these.
    List(&'static [ParamSpec]),
    /// The same, or an object in its place, as older programs give it: not type-checked.
    ListOrObject(&'static [ParamSpec]),
    /// `RANGE`: the last number, or the first and the last: not type-checked.
    Range,
    /// A height or a hash, a time or `now`: not type-checked.
    NumberOrText,
    /// `AMOUNT`: a number or a string, not type-checked.
    Amount,
    /// A parameter the node does not type-check, such as a verbosity that may be a number or a
    /// boolean.
    Unchecked,
    /// The same, which a client passes as it is written.
    UncheckedText,
}

impl ParamType {
    /// The type expected, if it is checked.
    fn expected_type_name(self) -> Option<&'static str> {
        match self {
            ParamType::Number => Some("number"),
            ParamType::String | ParamType::Hex => Some("string"),
            ParamType::Bool => Some("bool"),
            ParamType::Object(_) | ParamType::Options(_) | ParamType::Named(_) => Some("object"),
            ParamType::List(_) => Some("array"),
            ParamType::Amount
            | ParamType::ListOrObject(_)
            | ParamType::Range
            | ParamType::NumberOrText
            | ParamType::Unchecked
            | ParamType::UncheckedText => None,
        }
    }

    /// The type as the help text names it.
    #[must_use]
    pub fn help_name(self) -> &'static str {
        match self {
            ParamType::Number => "numeric",
            ParamType::String => "string",
            ParamType::Hex => "string, hex",
            ParamType::Bool => "boolean",
            ParamType::Object(_) | ParamType::Options(_) | ParamType::Named(_) => "json object",
            ParamType::List(_) | ParamType::ListOrObject(_) => "json array",
            ParamType::Range => "numeric or array",
            ParamType::Amount | ParamType::NumberOrText => "numeric or string",
            ParamType::Unchecked | ParamType::UncheckedText => "any",
        }
    }
}

/// Whether a parameter must be given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    /// It must be given.
    Required,
    /// It may be left out or null.
    Optional,
}

/// What an optional parameter is worth when it is left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fallback {
    /// Nothing, or what the description says.
    Untold,
    /// This value, in JSON.
    Value(&'static str),
    /// What these words say, for a value that depends on something else.
    Words(&'static str),
}

/// How a parameter stands among the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Usual,
    /// Taken, and told only to who asks for what is hidden.
    Hidden,
    /// Kept in its place for older programs: its value changes nothing.
    Placeholder,
}

/// One parameter of a method, a member of an object or an item of a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParamSpec {
    /// Its name; aliases after `|`.
    pub names: &'static str,
    /// Its type.
    pub kind: ParamType,
    /// Whether it must be given.
    pub presence: Presence,
    /// What it is, for the help text.
    pub description: &'static str,
    pub fallback: Fallback,
    pub standing: Standing,
}

impl ParamSpec {
    /// A required parameter.
    #[must_use]
    pub const fn required(
        names: &'static str,
        kind: ParamType,
        description: &'static str,
    ) -> ParamSpec {
        ParamSpec {
            names,
            kind,
            presence: Presence::Required,
            description,
            fallback: Fallback::Untold,
            standing: Standing::Usual,
        }
    }

    /// An optional parameter.
    #[must_use]
    pub const fn optional(
        names: &'static str,
        kind: ParamType,
        description: &'static str,
    ) -> ParamSpec {
        ParamSpec {
            names,
            kind,
            presence: Presence::Optional,
            description,
            fallback: Fallback::Untold,
            standing: Standing::Usual,
        }
    }

    /// An item of a list, which has no name.
    #[must_use]
    pub const fn item(kind: ParamType, description: &'static str) -> ParamSpec {
        ParamSpec::optional("", kind, description)
    }

    /// The same, worth this value, in JSON, when it is left out.
    #[must_use]
    pub const fn or_value(self, value: &'static str) -> ParamSpec {
        ParamSpec {
            fallback: Fallback::Value(value),
            ..self
        }
    }

    /// The same, worth what these words say when it is left out.
    #[must_use]
    pub const fn or_else_told(self, words: &'static str) -> ParamSpec {
        ParamSpec {
            fallback: Fallback::Words(words),
            ..self
        }
    }

    #[must_use]
    pub const fn standing(self, standing: Standing) -> ParamSpec {
        ParamSpec { standing, ..self }
    }

    /// Whether the client passes it as it is written: what has another type is read as JSON first.
    #[must_use]
    pub const fn is_text(&self) -> bool {
        matches!(
            self.kind,
            ParamType::String | ParamType::Hex | ParamType::UncheckedText
        )
    }

    #[must_use]
    pub fn first_name(&self) -> &'static str {
        self.names.split('|').next().unwrap_or(self.names)
    }
}

/// Wipes every text that `value` holds.
pub(super) fn wipe_texts(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe_texts),
        Value::Object(entries) => entries.values_mut().for_each(wipe_texts),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Parameters copied to be put in their positions, whose texts are wiped when they go.
#[derive(Debug, Default)]
pub(super) struct PlacedParams(Vec<Value>);

impl Drop for PlacedParams {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(wipe_texts);
    }
}

impl std::ops::Deref for PlacedParams {
    type Target = [Value];

    fn deref(&self) -> &[Value] {
        &self.0
    }
}

/// Puts the named parameters of `params_object` in their positions: holes between given ones become
/// null, none at the end; the members of an options object may be given by themselves
/// ([`ParamType::Options`]); an `args` array gives the first positions.
///
/// # Errors
///
/// [`RpcErrorCode::InvalidParameter`] with the message: a name given twice, an unknown name, a
/// position given both ways, or an options object beside one of its members.
pub fn named_to_positional(
    params_object: &serde_json::Map<String, Value>,
    specs: &[ParamSpec],
) -> Result<Vec<Value>, RpcError> {
    let mut placed = placed_params(params_object, specs)?;
    Ok(std::mem::take(&mut placed.0))
}

/// [`named_to_positional`], and wiped when they go, whether the call is answered or refused.
///
/// # Errors
///
/// Those of [`named_to_positional`].
pub(super) fn placed_params(
    params_object: &serde_json::Map<String, Value>,
    specs: &[ParamSpec],
) -> Result<PlacedParams, RpcError> {
    let mut remaining: Vec<(&str, &Value)> = params_object
        .iter()
        .map(|(name, value)| (name.as_str(), value))
        .collect();
    let mut placed = PlacedParams::default();
    let mut hole_count = 0_usize;
    let mut initial_hole_count = 0_usize;
    let mut initial_param: Option<&'static str> = None;
    for spec in specs {
        let Some(value) = take_parameter(&mut remaining, spec)? else {
            hole_count = hole_count.saturating_add(1);
            if placed.is_empty() {
                initial_hole_count = hole_count;
            }
            continue;
        };
        for _ in 0..hole_count {
            placed.0.push(Value::Null);
        }
        hole_count = 0;
        if initial_param.is_none() {
            initial_param = Some(spec.names);
        }
        placed.0.push(value);
    }
    merge_args_array(
        &mut remaining,
        &mut placed,
        initial_hole_count,
        initial_param,
    )?;
    if let Some((unknown, _)) = remaining.first() {
        let message = format!("Unknown named parameter {unknown}");
        return Err(RpcError::new(RpcErrorCode::InvalidParameter, &message));
    }
    Ok(placed)
}

/// The value of the parameter `spec`, taken out of `remaining`: given by its name, or for an options
/// object by those of its members.
fn take_parameter<'request>(
    remaining: &mut Vec<(&'request str, &'request Value)>,
    spec: &ParamSpec,
) -> Result<Option<Value>, RpcError> {
    let mut members = serde_json::Map::new();
    if let ParamType::Options(member_specs) = spec.kind {
        for member in member_specs {
            if let Some((_, value)) = take_named(remaining, member.names) {
                members.insert(member.first_name().to_owned(), value.clone());
            }
        }
    }
    let named = take_named(remaining, spec.names);
    let Some(first_member) = members.keys().next() else {
        return Ok(named.map(|(_, value)| value.clone()));
    };
    if let Some((name, _)) = named {
        let message = format!("Parameter {name} conflicts with parameter {first_member}");
        members.values_mut().for_each(wipe_texts);
        return Err(RpcError::new(RpcErrorCode::InvalidParameter, &message));
    }
    Ok(Some(Value::Object(members)))
}

/// The first of `names` (split at `|`) given and its value, taken out of `remaining`.
fn take_named<'request>(
    remaining: &mut Vec<(&'request str, &'request Value)>,
    names: &str,
) -> Option<(&'request str, &'request Value)> {
    for name in names.split('|') {
        if let Some(index) = remaining.iter().position(|(given, _)| *given == name) {
            return Some(remaining.remove(index));
        }
    }
    None
}

/// An `args` array, when given, supplies the first positions; those `placed` by their name follow.
fn merge_args_array(
    remaining: &mut Vec<(&str, &Value)>,
    placed: &mut PlacedParams,
    initial_hole_count: usize,
    initial_param: Option<&'static str>,
) -> Result<(), RpcError> {
    let Some(index) = remaining.iter().position(|(name, _)| *name == "args") else {
        return Ok(());
    };
    let (_, args_value) = remaining.remove(index);
    let Value::Array(args) = args_value else {
        return Ok(());
    };
    if let Some(initial_name) = initial_param
        && initial_hole_count < args.len()
    {
        let message = format!(
            "Parameter {initial_name} specified twice both as positional and named argument"
        );
        return Err(RpcError::new(RpcErrorCode::InvalidParameter, &message));
    }
    // The places before the first one given by its name are holes.
    let hole_count = args.len().min(placed.len());
    placed.0.splice(..hole_count, args.iter().cloned());
    Ok(())
}

/// Whether `count` parameters fit `specs`: at least up to the last required one, at most all.
#[must_use]
pub fn is_valid_count(specs: &[ParamSpec], count: usize) -> bool {
    let mut required_count = 0;
    for (index, spec) in specs.iter().enumerate() {
        if spec.presence == Presence::Required {
            required_count = index.saturating_add(1);
        }
    }
    required_count <= count && count <= specs.len()
}

/// Checks each parameter's type, all of them.
///
/// # Errors
///
/// [`RpcErrorCode::TypeError`]: `Wrong type passed:` and the mismatches, indented.
pub fn check_types(specs: &[ParamSpec], params: &[Value]) -> Result<(), RpcError> {
    let mut mismatches = JsonObject::new();
    for (index, spec) in specs.iter().enumerate() {
        let given = params.get(index).unwrap_or(&Value::Null);
        if spec.presence == Presence::Optional && given.is_null() {
            continue;
        }
        let Some(expected) = spec.kind.expected_type_name() else {
            continue;
        };
        let actual = type_name(given);
        if actual != expected {
            let position = format!("Position {} ({})", index.saturating_add(1), spec.names);
            let message = format!("JSON value of type {actual} is not of expected type {expected}");
            mismatches.push(&position, Json::string(&message));
        }
    }
    if mismatches.is_empty() {
        return Ok(());
    }
    let pretty = Json::Object(mismatches).to_pretty_string();
    Err(RpcError::new(
        RpcErrorCode::TypeError,
        &format!("Wrong type passed:\n{pretty}"),
    ))
}

/// The parameters of one call, in their positions, their count and types checked.
#[derive(Debug, Clone, Copy)]
pub struct CallParams<'call> {
    values: &'call [Value],
}

impl<'call> CallParams<'call> {
    /// The parameters `values`.
    #[must_use]
    pub fn new(values: &'call [Value]) -> CallParams<'call> {
        CallParams { values }
    }

    /// The parameters as they were given.
    #[must_use]
    pub const fn values(&self) -> &'call [Value] {
        self.values
    }

    /// The parameter at `position`, `None` when absent or null.
    #[must_use]
    pub fn get(&self, position: usize) -> Option<&'call Value> {
        let value = self.values.get(position)?;
        if value.is_null() {
            return None;
        }
        Some(value)
    }

    /// The integer at `position`, or `default`, within `int`: what every count, height and depth
    /// is.
    ///
    /// # Errors
    ///
    /// [`RpcErrorCode::TypeError`] for another type, [`RpcErrorCode::MiscError`] (`JSON integer out
    /// of range`) for a number that is no `i32`.
    pub fn integer_or(&self, position: usize, default: i64) -> Result<i64, RpcError> {
        match self.get(position) {
            None => Ok(default),
            Some(value) => int_of(value),
        }
    }

    /// The integer at `position`, or `default`, where the node reads 64 bits: a duration, a peer's
    /// number.
    ///
    /// # Errors
    ///
    /// [`RpcErrorCode::TypeError`] for another type, [`RpcErrorCode::MiscError`] (`JSON integer out
    /// of range`) for a number that is no `i64`.
    pub fn wide_integer_or(&self, position: usize, default: i64) -> Result<i64, RpcError> {
        match self.get(position) {
            None => Ok(default),
            Some(value) => integer_of(value),
        }
    }

    /// The integer at `position`, or `default`, where the node reads 32 bits without a sign: a version.
    ///
    /// # Errors
    ///
    /// [`RpcErrorCode::TypeError`] for another type, [`RpcErrorCode::MiscError`] (`JSON integer out
    /// of range`) for a number that is no `u32`.
    pub fn unsigned_or(&self, position: usize, default: u32) -> Result<u32, RpcError> {
        match self.get(position) {
            None => Ok(default),
            Some(value) => u32::try_from(integer_of(value)?).map_err(|_| integer_out_of_range()),
        }
    }

    /// The boolean at `position`, or `default` (`get_bool`).
    ///
    /// # Errors
    ///
    /// [`RpcErrorCode::TypeError`] for another type.
    pub fn bool_or(&self, position: usize, default: bool) -> Result<bool, RpcError> {
        match self.get(position) {
            None => Ok(default),
            Some(Value::Bool(flag)) => Ok(*flag),
            Some(other) => Err(type_error(other, "bool")),
        }
    }

    /// The string at `position`.
    ///
    /// # Errors
    ///
    /// [`RpcErrorCode::TypeError`] for another type or an absent parameter.
    pub fn string(&self, position: usize) -> Result<&'call str, RpcError> {
        match self.get(position) {
            Some(Value::String(text)) => Ok(text),
            Some(other) => Err(type_error(other, "string")),
            None => Err(type_error(&Value::Null, "string")),
        }
    }

    /// The 32-byte hash at `position`, from its displayed (reversed) hexadecimal form, in internal
    /// byte order.
    ///
    /// # Errors
    ///
    /// [`RpcErrorCode::InvalidParameter`] with the message.
    pub fn hash(&self, position: usize, name: &str) -> Result<[u8; HASH_BYTES], RpcError> {
        let text = self.string(position)?;
        parse_hash(text, name)
    }

    /// The hexadecimal bytes at `position`.
    ///
    /// # Errors
    ///
    /// [`RpcErrorCode::InvalidParameter`] with the message.
    pub fn hex(&self, position: usize, name: &str) -> Result<Vec<u8>, RpcError> {
        let text = match self.get(position) {
            Some(Value::String(text)) => text.as_str(),
            Some(_) | None => "",
        };
        decode_hex(text).ok_or_else(|| {
            let message = format!("{name} must be hexadecimal string (not '{text}')");
            RpcError::new(RpcErrorCode::InvalidParameter, &message)
        })
    }

    /// A verbosity: a number, or a boolean when allowed, `true` being 1.
    ///
    /// # Errors
    ///
    /// [`RpcErrorCode::TypeError`] for a boolean where only a number is allowed, or for another
    /// type.
    pub fn verbosity(
        &self,
        position: usize,
        default: i64,
        booleans: BooleanVerbosity,
    ) -> Result<i64, RpcError> {
        match (self.get(position), booleans) {
            (None, _) => Ok(default),
            (Some(Value::Bool(flag)), BooleanVerbosity::Allowed) => Ok(i64::from(*flag)),
            (Some(Value::Bool(_)), BooleanVerbosity::Refused) => Err(RpcError::new(
                RpcErrorCode::TypeError,
                "Verbosity was boolean but only integer allowed",
            )),
            (Some(value), _) => int_of(value),
        }
    }
}

/// Whether a verbosity may be given as a boolean.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BooleanVerbosity {
    /// `true` reads as 1, `false` as 0.
    Allowed,
    /// Only numbers.
    Refused,
}

/// An integer value.
///
/// # Errors
///
/// As [`CallParams::integer_or`].
pub fn integer_of(value: &Value) -> Result<i64, RpcError> {
    let Value::Number(number) = value else {
        return Err(type_error(value, "number"));
    };
    number.as_i64().ok_or_else(integer_out_of_range)
}

/// An integer within `int`.
///
/// # Errors
///
/// Those of [`integer_of`], for a number that is no `i32`.
pub fn int_of(value: &Value) -> Result<i64, RpcError> {
    let integer = integer_of(value)?;
    if i32::try_from(integer).is_err() {
        return Err(integer_out_of_range());
    }
    Ok(integer)
}

/// The error for a number its reader has no room for.
#[must_use]
pub fn integer_out_of_range() -> RpcError {
    RpcError::new(RpcErrorCode::MiscError, "JSON integer out of range")
}

/// A value of the wrong type for its reader.
#[must_use]
pub fn type_error(value: &Value, expected: &str) -> RpcError {
    let message = format!(
        "JSON value of type {} is not of expected type {expected}",
        type_name(value)
    );
    RpcError::new(RpcErrorCode::TypeError, &message)
}

/// A hash from its displayed hexadecimal form: 64 digits, either case, in internal byte order.
///
/// # Errors
///
/// [`RpcErrorCode::InvalidParameter`] with the message.
pub fn parse_hash(text: &str, name: &str) -> Result<[u8; HASH_BYTES], RpcError> {
    let expected_length = HASH_BYTES.saturating_mul(2);
    if text.len() != expected_length {
        let message = format!(
            "{name} must be of length {expected_length} (not {}, for '{text}')",
            text.len()
        );
        return Err(RpcError::new(RpcErrorCode::InvalidParameter, &message));
    }
    let not_hex = || {
        let message = format!("{name} must be hexadecimal string (not '{text}')");
        RpcError::new(RpcErrorCode::InvalidParameter, &message)
    };
    let displayed = decode_hex(text).ok_or_else(not_hex)?;
    let mut internal: [u8; HASH_BYTES] = displayed.try_into().map_err(|_wrong_length| not_hex())?;
    internal.reverse();
    Ok(internal)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const GETBLOCK_PARAMS: [ParamSpec; 2] = [
        ParamSpec::required("blockhash", ParamType::Hex, "the block hash"),
        ParamSpec::optional("verbosity|verbose", ParamType::Unchecked, "0, 1 or 2"),
    ];

    #[test]
    fn passing_named_parameters_take_their_positions() {
        let named = json!({"verbose": 2, "blockhash": "00"});
        let positional = named_to_positional(named.as_object().unwrap(), &GETBLOCK_PARAMS).unwrap();
        assert_eq!(positional, vec![json!("00"), json!(2)]);
    }

    #[test]
    fn breaking_an_unknown_name_and_a_wrong_type_get_the_errors() {
        let named = json!({"blockhash": "00", "colour": 1});
        let error = named_to_positional(named.as_object().unwrap(), &GETBLOCK_PARAMS).unwrap_err();
        assert_eq!(
            error,
            RpcError::new(
                RpcErrorCode::InvalidParameter,
                "Unknown named parameter colour"
            )
        );
        let type_error = check_types(&GETBLOCK_PARAMS, &[json!(5)]).unwrap_err();
        assert_eq!(type_error.code, RpcErrorCode::TypeError);
        assert_eq!(
            type_error.message,
            "Wrong type passed:\n{\n    \"Position 1 (blockhash)\": \"JSON value of type number is not of expected type string\"\n}"
        );
    }

    const OPTIONS_PARAMS: [ParamSpec; 2] = [
        ParamSpec::required("outputs", ParamType::List(&[]), "the outputs"),
        ParamSpec::optional(
            "options",
            ParamType::Options(&[
                ParamSpec::optional("mempool_only", ParamType::Bool, ""),
                ParamSpec::optional("whole", ParamType::Bool, ""),
            ]),
            "what else",
        ),
    ];

    #[test]
    fn passing_the_members_of_an_options_object_may_be_named_alone() {
        let named = json!({"whole": true, "outputs": []});
        let positional = named_to_positional(named.as_object().unwrap(), &OPTIONS_PARAMS).unwrap();
        assert_eq!(positional, vec![json!([]), json!({"whole": true})]);
    }

    #[test]
    fn breaking_an_options_object_beside_one_of_its_members_is_refused() {
        let named = json!({"outputs": [], "options": {}, "mempool_only": true});
        let refusal = named_to_positional(named.as_object().unwrap(), &OPTIONS_PARAMS).unwrap_err();
        assert_eq!(
            refusal,
            RpcError::new(
                RpcErrorCode::InvalidParameter,
                "Parameter options conflicts with parameter mempool_only"
            )
        );
    }

    #[test]
    fn neutral_an_options_object_given_whole_stays_as_it_is() {
        let named = json!({"outputs": [], "options": {"whole": false}});
        let positional = named_to_positional(named.as_object().unwrap(), &OPTIONS_PARAMS).unwrap();
        assert_eq!(positional, vec![json!([]), json!({"whole": false})]);
    }

    #[test]
    fn breaking_hashes_of_the_wrong_length_or_digits_are_refused_with_the_text() {
        let short = parse_hash("abc", "blockhash").unwrap_err();
        assert_eq!(
            short.message,
            "blockhash must be of length 64 (not 3, for 'abc')"
        );
        let not_hex = parse_hash(&"g".repeat(64), "blockhash").unwrap_err();
        assert_eq!(
            not_hex.message,
            format!(
                "blockhash must be hexadecimal string (not '{}')",
                "g".repeat(64)
            )
        );
        let fractional = integer_of(&json!(1.5)).unwrap_err();
        assert_eq!(
            fractional,
            RpcError::new(RpcErrorCode::MiscError, "JSON integer out of range")
        );
    }

    /// The node reads a height, a count or a verbosity as an `int`, and refuses what does not fit
    /// it; a duration and a peer's number have 64 bits.
    #[test]
    fn breaking_an_integer_past_32_bits_is_out_of_range() {
        let past_the_int = json!([2_147_483_648_i64]);
        let values = past_the_int.as_array().unwrap();
        let params = CallParams::new(values);

        assert_eq!(params.integer_or(0, 0), Err(integer_out_of_range()));
        assert_eq!(
            params.verbosity(0, 0, BooleanVerbosity::Allowed),
            Err(integer_out_of_range())
        );
        assert_eq!(params.wide_integer_or(0, 0), Ok(2_147_483_648));
        assert_eq!(int_of(&json!(-2_147_483_648_i64)), Ok(-2_147_483_648));
    }

    #[test]
    fn neutral_holes_before_a_named_parameter_become_null_but_not_after() {
        let specs = [
            ParamSpec::optional("first", ParamType::Number, ""),
            ParamSpec::optional("second", ParamType::Number, ""),
            ParamSpec::optional("third", ParamType::Number, ""),
        ];
        let named = json!({"second": 2});
        let positional = named_to_positional(named.as_object().unwrap(), &specs).unwrap();
        assert_eq!(positional, vec![Value::Null, json!(2)]);
        assert!(is_valid_count(&specs, 0));
    }

    #[test]
    fn inverse_a_displayed_hash_reads_back_in_internal_order() {
        let mut displayed = "00".repeat(31);
        displayed.push_str("01");
        let internal = parse_hash(&displayed, "hash").unwrap();
        assert_eq!(internal.first(), Some(&1));
        assert_eq!(
            super::super::json::reversed_hex_string(&internal),
            displayed
        );
    }

    #[test]
    fn derived_counts_follow_the_last_required_parameter() {
        assert!(!is_valid_count(&GETBLOCK_PARAMS, 0));
        assert!(is_valid_count(&GETBLOCK_PARAMS, 1));
        assert!(is_valid_count(&GETBLOCK_PARAMS, 2));
        assert!(!is_valid_count(&GETBLOCK_PARAMS, 3));
        let params = [json!("x"), json!(true)];
        let call = CallParams::new(&params);
        assert_eq!(call.verbosity(1, 1, BooleanVerbosity::Allowed).unwrap(), 1);
        assert!(call.verbosity(1, 1, BooleanVerbosity::Refused).is_err());
    }
}
