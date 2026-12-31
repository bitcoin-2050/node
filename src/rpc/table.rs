//! The node's RPC methods and how a call reaches one.

use serde_json::Value;

use super::answers::{Answer, AnswerCheck, lines_of, mismatch};
use super::command_help::{answers_text, arguments_text};
use super::context::RpcContext;
use super::json::Json;
use super::methods;
use super::params::{
    CallParams, ParamSpec, ParamType, Presence, Standing, check_types, is_valid_count,
    placed_params,
};
use super::protocol::{RpcCall, RpcError, RpcErrorCode};

/// The category a method is listed under by `help` (`CRPCCommand::category`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    Blockchain,
    Control,
    Mining,
    Network,
    /// `rawtransactions`.
    RawTransactions,
    Signer,
    Util,
    Wallet,
    Zmq,
    /// `hidden`: served, never listed by `help`.
    Hidden,
}

impl Category {
    /// The category's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Category::Blockchain => "blockchain",
            Category::Control => "control",
            Category::Mining => "mining",
            Category::Network => "network",
            Category::RawTransactions => "rawtransactions",
            Category::Signer => "signer",
            Category::Util => "util",
            Category::Wallet => "wallet",
            Category::Zmq => "zmq",
            Category::Hidden => "hidden",
        }
    }

    /// The heading `help` writes: the name capitalized.
    fn heading(self) -> String {
        let name = self.name();
        let mut characters = name.chars();
        let Some(first) = characters.next() else {
            return String::new();
        };
        format!(
            "== {}{} ==",
            first.to_ascii_uppercase(),
            characters.as_str()
        )
    }
}

/// What a method gets: the node's context, its parameters, and the table (for `help`).
#[derive(Debug, Clone, Copy)]
pub struct CallScope<'call> {
    /// The node's services.
    pub context: &'call RpcContext,
    /// The parameters, in their positions.
    pub params: CallParams<'call>,
    /// Every method.
    pub table: &'call MethodTable,
    /// The wallet named by the request's `/wallet/<name>` path, decoded.
    pub wallet_endpoint: Option<&'call str>,
}

/// A method: its result, or its error.
pub type MethodHandler = fn(&CallScope<'_>) -> Result<Json, RpcError>;

/// One method of the table.
#[derive(Debug, Clone, Copy)]
pub struct MethodSpec {
    pub name: &'static str,
    pub category: Category,
    /// Its parameters.
    pub params: &'static [ParamSpec],
    /// What it answers: one of these.
    pub answers: &'static [Answer],
    /// What it does, for `help`.
    pub summary: &'static str,
    /// The method.
    pub handler: MethodHandler,
}

/// The lists that the usage of a method gives without brackets, as operators know it.
const LISTS_NAMED_ALONE: [(&str, &str); 2] = [
    ("getblockstats", "stats"),
    ("importdescriptors", "requests"),
];

impl MethodSpec {
    /// The usage line: the name, then each parameter, those that may be left out in parentheses, the strings quoted,
    /// the lists in brackets.
    #[must_use]
    pub fn usage_line(&self) -> String {
        let mut line = self.name.to_owned();
        let mut is_in_parentheses = false;
        let told = |spec: &&ParamSpec| spec.standing != Standing::Hidden;
        for spec in self.params.iter().filter(told) {
            let name = spec.first_name();
            let shown = match spec.kind {
                ParamType::String | ParamType::Hex => {
                    format!("\"{name}\"")
                }
                ParamType::Number
                | ParamType::Bool
                | ParamType::Object(_)
                | ParamType::Options(_)
                | ParamType::Named(_)
                | ParamType::Amount
                | ParamType::Range
                | ParamType::NumberOrText
                | ParamType::ListOrObject(_)
                | ParamType::Unchecked
                | ParamType::UncheckedText => name.to_owned(),
                ParamType::List(_) if self.names_its_list_alone(name) => name.to_owned(),
                ParamType::List(_) => format!("[{name},...]"),
            };
            line.push_str(match (is_in_parentheses, spec.presence) {
                (false, Presence::Optional) => " ( ",
                (true, Presence::Required) => " ) ",
                (true, Presence::Optional) | (false, Presence::Required) => " ",
            });
            is_in_parentheses = spec.presence == Presence::Optional;
            line.push_str(&shown);
        }
        if is_in_parentheses {
            line.push_str(" )");
        }
        line
    }

    fn names_its_list_alone(&self, parameter: &str) -> bool {
        LISTS_NAMED_ALONE.contains(&(self.name, parameter))
    }

    /// Refuses an answer that is not one of those that the method says it gives.
    fn check_answer(&self, answer: &Json) -> Result<(), RpcError> {
        let Some(mismatch) = mismatch(self.answers, answer) else {
            return Ok(());
        };
        for line in lines_of(&mismatch) {
            crate::log_error!("the answer of {} is not as described: {line}", self.name);
            #[cfg(test)]
            eprintln!("the answer of {} is not as described: {line}", self.name);
        }
        let message = format!(
            "Internal bug detected: RPC call \"{}\" returned incorrect type:\n{}",
            self.name,
            mismatch.to_pretty_string()
        );
        Err(RpcError::new(RpcErrorCode::MiscError, &message))
    }

    /// The full help text: the usage line, the summary, what it takes and what it answers.
    #[must_use]
    pub fn help_text(&self) -> String {
        format!(
            "{}\n\n{}\n{}{}",
            self.usage_line(),
            self.summary,
            arguments_text(self.params),
            answers_text(self.answers)
        )
    }
}

/// The node's methods.
#[derive(Debug, Clone)]
pub struct MethodTable {
    methods: Vec<MethodSpec>,
}

impl MethodTable {
    /// Every method the node serves.
    #[must_use]
    pub fn standard() -> MethodTable {
        let mut all = Vec::new();
        all.extend_from_slice(methods::address_history::METHODS);
        all.extend_from_slice(methods::blockchain::METHODS);
        all.extend_from_slice(methods::block_stats::METHODS);
        all.extend_from_slice(methods::chain_tx_stats::METHODS);
        all.extend_from_slice(methods::chainstates::METHODS);
        all.push(methods::clock::SET_MOCK_TIME);
        all.push(methods::clock::MOCK_SCHEDULER);
        all.extend_from_slice(methods::control::METHODS);
        all.extend_from_slice(methods::decode_script::METHODS);
        all.extend_from_slice(methods::deployments::METHODS);
        all.extend_from_slice(methods::descriptor_activity::METHODS);
        all.extend_from_slice(methods::descriptors::METHODS);
        all.extend_from_slice(methods::fees::METHODS);
        all.extend_from_slice(methods::filters::METHODS);
        all.push(methods::generate::GENERATE_TO_ADDRESS);
        all.extend_from_slice(methods::generate_block::METHODS);
        all.extend_from_slice(methods::chain_commands::METHODS);
        all.extend_from_slice(methods::mempool_views::METHODS);
        all.extend_from_slice(methods::dump_coins::METHODS);
        all.extend_from_slice(methods::load_coins::METHODS);
        all.extend_from_slice(methods::address_tables::METHODS);
        all.extend_from_slice(methods::description::METHODS);
        all.extend_from_slice(methods::hash_rate::METHODS);
        all.push(methods::log_categories::LOGGING);
        all.extend_from_slice(methods::mempool::METHODS);
        all.extend_from_slice(methods::mempool_file::METHODS);
        all.extend_from_slice(methods::mempool_relatives::METHODS);
        all.extend_from_slice(methods::messages::METHODS);
        all.extend_from_slice(methods::mining::METHODS);
        all.extend_from_slice(methods::mining_tip::METHODS);
        all.extend_from_slice(methods::mining_work::METHODS);
        all.extend_from_slice(methods::network::METHODS);
        all.extend_from_slice(methods::old_blocks::METHODS);
        all.extend_from_slice(methods::peer_control::METHODS);
        all.extend_from_slice(methods::pruning::METHODS);
        all.push(methods::multisig::CREATE_MULTISIG);
        all.push(methods::signers::ENUMERATE_SIGNERS);
        all.extend_from_slice(methods::private_payments::METHODS);
        all.extend_from_slice(methods::psbt::METHODS);
        all.extend_from_slice(methods::psbt_descriptors::METHODS);
        all.extend_from_slice(methods::psbt_making::METHODS);
        all.extend_from_slice(methods::raw_signing::METHODS);
        all.extend_from_slice(methods::testing::METHODS);
        all.extend_from_slice(methods::rawtransaction::METHODS);
        all.extend_from_slice(methods::scan_blocks::METHODS);
        all.extend_from_slice(methods::scan_coins::METHODS);
        all.extend_from_slice(methods::submit_package::METHODS);
        all.extend_from_slice(methods::transaction_proofs::METHODS);
        all.extend_from_slice(methods::util::METHODS);
        all.extend_from_slice(methods::waits::METHODS);
        all.extend_from_slice(methods::zmq::METHODS);
        all.extend_from_slice(crate::wallet::rpc::METHODS);
        MethodTable::with_methods(all)
    }

    /// A table of `methods`, sorted: by category, then name.
    #[must_use]
    pub fn with_methods(mut methods: Vec<MethodSpec>) -> MethodTable {
        methods
            .sort_by(|left, right| (left.category, left.name).cmp(&(right.category, right.name)));
        MethodTable { methods }
    }

    /// The method named `name`.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<&MethodSpec> {
        self.methods.iter().find(|method| method.name == name)
    }

    /// Every method, in help order.
    #[must_use]
    pub fn methods(&self) -> &[MethodSpec] {
        &self.methods
    }

    /// Runs `call` (`CRPCTable::execute`).
    ///
    /// # Errors
    ///
    /// [`RpcError`]: the warm-up, an unknown method, bad parameters, or the method's own.
    pub fn execute(&self, context: &RpcContext, call: &RpcCall) -> Result<Json, RpcError> {
        self.execute_at(context, call, None)
    }

    /// Runs `call` sent to `/wallet/<wallet_endpoint>` when given.
    ///
    /// # Errors
    ///
    /// Those of [`MethodTable::execute`].
    pub fn execute_at(
        &self,
        context: &RpcContext,
        call: &RpcCall,
        wallet_endpoint: Option<&str>,
    ) -> Result<Json, RpcError> {
        if let Some(status) = context.why_not_run(&call.method) {
            return Err(RpcError::new(RpcErrorCode::InWarmup, &status));
        }
        let Some(method) = self.find(&call.method) else {
            return Err(RpcError::new(
                RpcErrorCode::MethodNotFound,
                "Method not found",
            ));
        };
        let placed;
        let positional = match &call.params {
            Value::Array(positional) => positional.as_slice(),
            Value::Object(named) => {
                placed = placed_params(named, method.params)?;
                &*placed
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => &[],
        };
        if !is_valid_count(method.params, positional.len()) {
            return Err(RpcError::new(RpcErrorCode::MiscError, &method.help_text()));
        }
        check_types(method.params, positional)?;
        let scope = CallScope {
            context,
            params: CallParams::new(positional),
            table: self,
            wallet_endpoint,
        };
        let _running = context.active_calls.start(method.name);
        let answer = (method.handler)(&scope)?;
        if context.answer_check == AnswerCheck::Made {
            method.check_answer(&answer)?;
        }
        Ok(answer)
    }

    /// How a client reads each argument, for every method: its name, the position, the name of the argument, and whether it is
    /// passed as it is written. The members of an options object, which may be named alone, are there too.
    #[must_use]
    pub fn argument_conversions(&self) -> Json {
        let mut conversions = Vec::new();
        for method in &self.methods {
            for (position, spec) in method.params.iter().enumerate() {
                push_conversions(&mut conversions, method.name, position, spec);
                if let ParamType::Options(members) = spec.kind {
                    for member in members {
                        push_conversions(&mut conversions, method.name, position, member);
                    }
                }
            }
        }
        Json::Array(conversions)
    }

    /// `help`: every method's usage line under its category's heading, or one method's full help
    /// (`CRPCTable::help`).
    #[must_use]
    pub fn help(&self, command: Option<&str>) -> String {
        if let Some(name) = command.filter(|name| !name.is_empty()) {
            return match self.find(name) {
                Some(method) => method.help_text(),
                None => format!("help: unknown command: {name}"),
            };
        }
        let mut text = String::new();
        let mut current: Option<Category> = None;
        for method in &self.methods {
            if method.category == Category::Hidden {
                continue;
            }
            if current != Some(method.category) {
                if current.is_some() {
                    text.push('\n');
                }
                text.push_str(&method.category.heading());
                text.push('\n');
                current = Some(method.category);
            }
            text.push_str(&method.usage_line());
            text.push('\n');
        }
        text.trim_end_matches('\n').to_owned()
    }
}

/// Adds a line for each name of `spec`, at `position` among the arguments of `method`.
fn push_conversions(conversions: &mut Vec<Json>, method: &str, position: usize, spec: &ParamSpec) {
    for name in spec.names.split('|') {
        conversions.push(Json::Array(vec![
            Json::string(method),
            Json::unsigned(u64::try_from(position).unwrap_or(u64::MAX)),
            Json::string(name),
            Json::Bool(spec.is_text()),
        ]));
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::rpc::answers::{AnswerKind, number, text};
    use crate::rpc::params::Fallback;

    fn echo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
        let height = scope.params.integer_or(0, 0)?;
        Ok(Json::signed(height))
    }

    const ECHO_PARAMS: [ParamSpec; 1] =
        [ParamSpec::required("height", ParamType::Number, "a height")];

    const ECHO_ANSWERS: [Answer; 1] = [number("", "The height.")];

    fn echo_table() -> MethodTable {
        MethodTable::with_methods(vec![MethodSpec {
            name: "echoheight",
            category: Category::Blockchain,
            params: &ECHO_PARAMS,
            answers: &ECHO_ANSWERS,
            summary: "Echoes a height.",
            handler: echo,
        }])
    }

    fn call_of(method: &str, params: Value) -> RpcCall {
        RpcCall {
            call_id: None,
            method: method.to_owned(),
            params,
            version: super::super::protocol::JsonRpcVersion::Legacy,
        }
    }

    #[test]
    fn passing_a_named_call_reaches_its_method() {
        let context = RpcContext::for_tests();
        let result = echo_table().execute(
            &context,
            &call_of("echoheight", serde_json::json!({"height": 7})),
        );
        assert_eq!(result, Ok(Json::signed(7)));
    }

    #[test]
    fn breaking_an_unknown_method_and_a_wrong_count_get_the_errors() {
        let context = RpcContext::for_tests();
        let table = echo_table();
        let unknown = table.execute(&context, &call_of("nosuch", serde_json::json!([])));
        assert_eq!(
            unknown,
            Err(RpcError::new(
                RpcErrorCode::MethodNotFound,
                "Method not found"
            ))
        );
        let missing = table
            .execute(&context, &call_of("echoheight", serde_json::json!([])))
            .unwrap_err();
        assert_eq!(missing.code, RpcErrorCode::MiscError);
        assert!(missing.message.starts_with("echoheight height\n"));
    }

    /// The node of an operator gives the answer; that of a test says what is wrong with it.
    #[test]
    fn breaking_an_answer_that_is_not_as_described_fails_the_call_when_it_is_checked() {
        const TEXT: [Answer; 1] = [text("", "The height.")];
        let mut table = echo_table();
        table.methods[0].answers = &TEXT;
        let call = call_of("echoheight", serde_json::json!([7]));
        let mut context = RpcContext::for_tests();

        context.answer_check = AnswerCheck::Made;
        let refused = table.execute(&context, &call).unwrap_err();
        context.answer_check = AnswerCheck::LeftOut;
        let given = table.execute(&context, &call);

        assert_eq!(refused.code, RpcErrorCode::MiscError);
        assert_eq!(
            refused.message,
            "Internal bug detected: RPC call \"echoheight\" returned incorrect type:\n\"returned type is number, but declared as string in doc\""
        );
        assert_eq!(given, Ok(Json::signed(7)));
    }

    #[test]
    fn neutral_the_warm_up_answers_before_any_method_is_looked_up() {
        let context = RpcContext::for_tests_in_warmup();
        let result = echo_table().execute(&context, &call_of("nosuch", serde_json::json!([])));
        assert_eq!(result.unwrap_err().code, RpcErrorCode::InWarmup);
    }

    #[test]
    fn inverse_help_lists_what_the_table_holds() {
        let table = echo_table();
        assert_eq!(table.help(None), "== Blockchain ==\nechoheight height");
        assert_eq!(table.help(Some("nosuch")), "help: unknown command: nosuch");
        assert!(
            table
                .help(Some("echoheight"))
                .starts_with("echoheight height\n\nEchoes a height.")
        );
    }

    /// Whether `value` may stand where a parameter of this kind does.
    fn is_of_kind(value: &Value, kind: ParamType) -> bool {
        match kind {
            ParamType::Number => value.is_number(),
            ParamType::String | ParamType::Hex => value.is_string(),
            ParamType::Bool => value.is_boolean(),
            ParamType::Object(_) | ParamType::Options(_) | ParamType::Named(_) => value.is_object(),
            ParamType::List(_) | ParamType::ListOrObject(_) => value.is_array(),
            ParamType::Amount | ParamType::NumberOrText => value.is_number() || value.is_string(),
            ParamType::Range => value.is_number() || value.is_array(),
            ParamType::Unchecked | ParamType::UncheckedText => true,
        }
    }

    fn check_params(method: &str, params: &[ParamSpec]) {
        for param in params {
            let place = format!("{method} {}", param.names);
            if let Fallback::Value(value) = param.fallback {
                let value: Value = serde_json::from_str(value).expect(&place);
                assert!(is_of_kind(&value, param.kind), "{place}: {value}");
                assert_eq!(param.presence, Presence::Optional, "{place}");
            }
            match param.kind {
                ParamType::Object(inner) | ParamType::Options(inner) => check_params(method, inner),
                ParamType::List(inner) | ParamType::ListOrObject(inner) => {
                    assert!(!inner.is_empty(), "{place} says what it holds");
                    check_params(method, inner);
                }
                _ => {}
            }
        }
    }

    /// Each command says what it answers, and each value for what is left out is one that the parameter takes.
    #[test]
    fn derived_every_command_describes_its_answers_and_its_parameters() {
        for method in MethodTable::standard().methods() {
            assert!(!method.answers.is_empty(), "{}", method.name);
            check_answers(method.name, method.answers);
            check_params(method.name, method.params);
        }
    }

    /// Said of a command that answers, it would leave its answer out of the help, and out of what is told to the programs that read it.
    #[test]
    fn breaking_generate_alone_is_said_never_to_answer() {
        let table = MethodTable::standard();
        let never_answers = |method: &&MethodSpec| {
            let mut answers = method.answers.iter();
            answers.any(|answer| answer.kind == AnswerKind::Never)
        };
        let named: Vec<&str> = table
            .methods()
            .iter()
            .filter(never_answers)
            .map(|method| method.name)
            .collect();

        assert_eq!(named, ["generate"]);
    }

    /// Each answer says what it holds, down to the last member: none without a name, none told twice, no list of nothing.
    fn check_answers(place: &str, answers: &[Answer]) {
        for answer in answers {
            let place = format!("{place}/{}", answer.name);
            match answer.kind {
                AnswerKind::List(items) | AnswerKind::Fixed(items) => {
                    assert!(!items.is_empty(), "{place} says what it holds");
                    check_answers(&place, items);
                }
                AnswerKind::Object(groups) | AnswerKind::ObjectOrFalse(groups) => {
                    let members = groups.concat();
                    let names: BTreeSet<&str> = members.iter().map(|member| member.name).collect();
                    assert!(!names.contains(""), "{place} names each member");
                    assert_eq!(names.len(), members.len(), "{place} tells each once");
                    check_answers(&place, &members);
                }
                AnswerKind::Map(value) => check_answers(&place, std::slice::from_ref(value)),
                AnswerKind::Text
                | AnswerKind::Hex
                | AnswerKind::Number
                | AnswerKind::Time
                | AnswerKind::Amount
                | AnswerKind::Bool
                | AnswerKind::Nothing
                | AnswerKind::Anything
                | AnswerKind::Never
                | AnswerKind::ListOrText => {}
            }
        }
    }

    #[test]
    fn derived_the_standard_table_holds_every_method_the_brief_names() {
        let table = MethodTable::standard();
        let required = [
            "getblockchaininfo",
            "getblockcount",
            "getbestblockhash",
            "getblockhash",
            "getblock",
            "getblockheader",
            "getchaintips",
            "getdifficulty",
            "gettxout",
            "gettxoutsetinfo",
            "getrawtransaction",
            "decoderawtransaction",
            "sendrawtransaction",
            "testmempoolaccept",
            "submitpackage",
            "getmempoolinfo",
            "getrawmempool",
            "getmempoolentry",
            "getnetworkinfo",
            "getpeerinfo",
            "getconnectioncount",
            "addnode",
            "disconnectnode",
            "uptime",
            "stop",
            "help",
            "getblocktemplate",
            "submitblock",
            "waitfornewblock",
            "validateaddress",
            "estimatesmartfee",
        ];
        for name in required {
            assert!(table.find(name).is_some(), "{name} is missing");
        }
        let usage = table.find("getblock").map(MethodSpec::usage_line);
        assert_eq!(
            usage.as_deref(),
            Some("getblock \"blockhash\" ( verbosity )")
        );
        let others = [
            (
                "scantxoutset",
                "scantxoutset \"action\" ( [scanobjects,...] )",
            ),
            (
                "estimatesmartfee",
                "estimatesmartfee conf_target ( \"estimate_mode\" options )",
            ),
            ("getblockstats", "getblockstats hash_or_height ( stats )"),
            ("importdescriptors", "importdescriptors requests"),
        ];
        for (name, expected) in others {
            let line = table.find(name).map(MethodSpec::usage_line);
            assert_eq!(line.as_deref(), Some(expected));
        }
    }
}
