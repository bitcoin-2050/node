//! `-getinfo`: four calls in one batch, their answers gathered into one object, then laid out.

use super::CliError;
use super::handlers::{reply_object, request_object};
use crate::tools::args::ArgsManager;
use crate::tools::text::append;
use crate::tools::univalue::JsonValue;

/// The batch's ids.
const NETWORKINFO_ID: usize = 0;
const BLOCKCHAININFO_ID: usize = 1;
const WALLETINFO_ID: usize = 2;
const BALANCES_ID: usize = 3;
/// The calls of the batch, in the order of their ids.
const GETINFO_CALLS: [&str; 4] = [
    "getnetworkinfo",
    "getblockchaininfo",
    "getwalletinfo",
    "getbalances",
];
/// Below this progress, the bar is drawn.
const PROGRESS_BAR_BELOW: f64 = 0.99;
/// The bar's step: one block per 5 %.
const PROGRESS_BAR_STEP: f64 = 0.05;
/// A filled step of the bar (U+2592).
const COMPLETE_BAR: &str = "\u{2592}";
/// An empty step of the bar (U+2591).
const INCOMPLETE_BAR: &str = "\u{2591}";
/// The narrowest column of balances.
const MIN_BALANCE_WIDTH: usize = 10;
/// The currency unit (`CURRENCY_UNIT`).
const CURRENCY_UNIT: &str = "BTC";

/// `-getinfo`'s batch.
///
/// # Errors
///
/// [`CliError::Runtime`] when arguments follow `-getinfo`.
pub fn getinfo_request(arguments: &[Vec<u8>]) -> Result<JsonValue, CliError> {
    if !arguments.is_empty() {
        return Err(CliError::Runtime("-getinfo takes no arguments".to_owned()));
    }
    let mut batch = Vec::with_capacity(GETINFO_CALLS.len());
    for (request_id, method) in (0_i64..).zip(GETINFO_CALLS) {
        batch.push(request_object(
            method.as_bytes(),
            JsonValue::Null,
            JsonValue::integer(request_id),
        ));
    }
    Ok(JsonValue::Array(batch))
}

/// A batch's replies by id (`JSONRPCProcessBatchReply`); a missing id is `null`.
///
/// # Errors
///
/// [`CliError::Runtime`] with the message for a batch of the wrong shape.
pub fn batch_by_id(reply: &JsonValue) -> Result<Vec<JsonValue>, CliError> {
    let JsonValue::Array(members) = reply else {
        return Err(CliError::Runtime("Batch must be an array".to_owned()));
    };
    let mut batch = vec![JsonValue::Null; members.len()];
    for member in members {
        if !member.is_object() {
            return Err(CliError::Runtime(
                "Batch member must be an object".to_owned(),
            ));
        }
        let member_id = member.get("id").get_integer::<i32>()?;
        let slot = usize::try_from(member_id)
            .ok()
            .and_then(|position| batch.get_mut(position));
        let Some(slot) = slot else {
            return Err(CliError::Runtime(
                "Batch member id is larger than batch size".to_owned(),
            ));
        };
        *slot = member.clone();
    }
    Ok(batch)
}

/// The batch gathered into `-getinfo`'s object; an error of the network or chain call is passed on,
/// the wallet's two may fail.
///
/// # Errors
///
/// [`CliError::Runtime`] for a batch of the wrong shape.
pub fn getinfo_reply(reply: &JsonValue) -> Result<JsonValue, CliError> {
    let batch = batch_by_id(reply)?;
    let member = |member_id: usize| {
        batch
            .get(member_id)
            .unwrap_or(&crate::tools::univalue::NULL_VALUE)
    };
    let network = member(NETWORKINFO_ID);
    let chain = member(BLOCKCHAININFO_ID);
    if !network.get("error").is_null() {
        return Ok(network.clone());
    }
    if !chain.get("error").is_null() {
        return Ok(chain.clone());
    }
    let network_result = network.get("result");
    let chain_result = chain.get("result");
    let mut result = JsonValue::new_object();
    result.push_key_value("version", network_result.get("version").clone());
    for key in ["blocks", "headers", "verificationprogress"] {
        result.push_key_value(key, chain_result.get(key).clone());
    }
    result.push_key_value("timeoffset", network_result.get("timeoffset").clone());
    let mut connections = JsonValue::new_object();
    connections.push_key_value("in", network_result.get("connections_in").clone());
    connections.push_key_value("out", network_result.get("connections_out").clone());
    connections.push_key_value("total", network_result.get("connections").clone());
    result.push_key_value("connections", connections);
    result.push_key_value("networks", network_result.get("networks").clone());
    result.push_key_value("difficulty", chain_result.get("difficulty").clone());
    result.push_key_value("chain", chain_result.get("chain").clone());
    push_wallet_fields(&mut result, member(WALLETINFO_ID).get("result"));
    let balances_result = member(BALANCES_ID).get("result");
    if !balances_result.is_null() {
        result.push_key_value(
            "balance",
            balances_result.get("mine").get("trusted").clone(),
        );
    }
    result.push_key_value("relayfee", network_result.get("relayfee").clone());
    result.push_key_value("warnings", network_result.get("warnings").clone());
    Ok(reply_object(result))
}

fn push_wallet_fields(result: &mut JsonValue, wallet_result: &JsonValue) {
    if wallet_result.is_null() {
        return;
    }
    result.push_key_value("has_wallet", JsonValue::Bool(true));
    result.push_key_value("keypoolsize", wallet_result.get("keypoolsize").clone());
    result.push_key_value("walletname", wallet_result.get("walletname").clone());
    let unlocked_until = wallet_result.get("unlocked_until");
    if !unlocked_until.is_null() {
        result.push_key_value("unlocked_until", unlocked_until.clone());
    }
}

/// Whether `-getinfo` is printed in colours: on a terminal by default, `-color` deciding.
///
/// # Errors
///
/// [`CliError::Runtime`] for a `-color` value the node refuses.
pub fn uses_colours(args: &ArgsManager, is_stdout_terminal: bool) -> Result<bool, CliError> {
    let setting = args.get_arg_or("-color", super::options::DEFAULT_COLOR_SETTING);
    match setting.as_slice() {
        b"always" => Ok(true),
        b"never" => Ok(false),
        b"auto" => Ok(is_stdout_terminal && !cfg!(windows)),
        _ => Err(CliError::Runtime(
            "Invalid value for -color option. Valid values: always, auto, never.".to_owned(),
        )),
    }
}

/// The escape sequences of the colours, or nothing.
struct Palette {
    reset: &'static str,
    green: &'static str,
    blue: &'static str,
    yellow: &'static str,
    magenta: &'static str,
    cyan: &'static str,
}

impl Palette {
    fn new(is_coloured: bool) -> Palette {
        if !is_coloured {
            return Palette {
                reset: "",
                green: "",
                blue: "",
                yellow: "",
                magenta: "",
                cyan: "",
            };
        }
        Palette {
            reset: "\x1b[0m",
            green: "\x1b[32m",
            blue: "\x1b[34m",
            yellow: "\x1b[33m",
            magenta: "\x1b[35m",
            cyan: "\x1b[36m",
        }
    }
}

/// The value as text.
fn text_of(value: &JsonValue) -> String {
    String::from_utf8_lossy(&value.value_text()).into_owned()
}

/// The bar of 5 % steps: nothing outside [0, 1].
#[must_use]
pub fn progress_bar(progress: f64) -> String {
    let mut bar = String::new();
    if !(0.0..=1.0).contains(&progress) {
        return bar;
    }
    let filled_steps = progress / PROGRESS_BAR_STEP;
    let mut step = 0_u32;
    while f64::from(step) < filled_steps {
        bar.push_str(COMPLETE_BAR);
        step = step.saturating_add(1);
    }
    let empty_steps = (1.0 - progress) / PROGRESS_BAR_STEP;
    step = 0;
    while f64::from(step) < empty_steps {
        bar.push_str(INCOMPLETE_BAR);
        step = step.saturating_add(1);
    }
    bar
}

/// `-getinfo`'s object laid out as the node lays it out.
///
/// # Errors
///
/// [`CliError::Runtime`] for a field of the wrong type, in the words.
pub fn getinfo_text(result: &JsonValue, is_coloured: bool) -> Result<String, CliError> {
    let palette = Palette::new(is_coloured);
    let mut text = chain_text(result, &palette)?;
    text.push_str(&network_text(result, &palette)?);
    text.push_str(&wallet_text(result, &palette));
    text.push_str(&balances_text(result.get("balances"), &palette)?);
    let warnings = text_of(result.get("warnings"));
    let shown_warnings = if warnings.is_empty() {
        "(none)"
    } else {
        warnings.as_str()
    };
    let (yellow, reset) = (palette.yellow, palette.reset);
    append(
        &mut text,
        format_args!("{yellow}Warnings:{reset} {shown_warnings}"),
    );
    Ok(text)
}

/// The chain, the blocks, the progress and the difficulty.
fn chain_text(result: &JsonValue, palette: &Palette) -> Result<String, CliError> {
    let (blue, reset) = (palette.blue, palette.reset);
    let mut text = format!("{blue}Chain: {}{reset}\n", text_of(result.get("chain")));
    append(
        &mut text,
        format_args!("Blocks: {}\n", text_of(result.get("blocks"))),
    );
    append(
        &mut text,
        format_args!("Headers: {}\n", text_of(result.get("headers"))),
    );
    let progress = result.get("verificationprogress").get_real()?;
    let mut bar = String::new();
    if progress < PROGRESS_BAR_BELOW {
        bar = progress_bar(progress);
        bar.push(' ');
    }
    let percent = progress * 100.0;
    append(
        &mut text,
        format_args!("Verification progress: {bar}{percent:.4}%\n"),
    );
    append(
        &mut text,
        format_args!("Difficulty: {}\n\n", text_of(result.get("difficulty"))),
    );
    Ok(text)
}

/// The connections, the version, the time offset, the proxies and the relay fee.
fn network_text(result: &JsonValue, palette: &Palette) -> Result<String, CliError> {
    let (green, reset) = (palette.green, palette.reset);
    let connections = result.get("connections");
    let incoming = text_of(connections.get("in"));
    let outgoing = text_of(connections.get("out"));
    let total = text_of(connections.get("total"));
    let mut text = format!("{green}Network: in {incoming}, out {outgoing}, total {total}{reset}\n");
    append(
        &mut text,
        format_args!("Version: {}\n", text_of(result.get("version"))),
    );
    append(
        &mut text,
        format_args!("Time offset (s): {}\n", text_of(result.get("timeoffset"))),
    );
    append(
        &mut text,
        format_args!("Proxies: {}\n", proxies_text(result.get("networks"))?),
    );
    let relay_fee = text_of(result.get("relayfee"));
    append(
        &mut text,
        format_args!("Min tx relay fee rate ({CURRENCY_UNIT}/kvB): {relay_fee}\n\n"),
    );
    Ok(text)
}

/// Each proxy once, in order of first use, with the networks behind it.
fn proxies_text(networks: &JsonValue) -> Result<String, CliError> {
    let mut proxies: Vec<(String, Vec<String>)> = Vec::new();
    for network in networks.get_elements()? {
        let proxy = text_of(network.get("proxy"));
        if proxy.is_empty() {
            continue;
        }
        let name = text_of(network.get("name"));
        match proxies.iter_mut().find(|(known, _)| *known == proxy) {
            Some((_, names)) => names.push(name),
            None => proxies.push((proxy, vec![name])),
        }
    }
    if proxies.is_empty() {
        return Ok("n/a".to_owned());
    }
    let formatted: Vec<String> = proxies
        .iter()
        .map(|(proxy, names)| format!("{proxy} ({})", names.join(", ")))
        .collect();
    Ok(formatted.join(", "))
}

fn wallet_text(result: &JsonValue, palette: &Palette) -> String {
    let mut text = String::new();
    if !result.get("has_wallet").is_null() {
        let name = text_of(result.get("walletname"));
        let shown_name = if name.is_empty() {
            "\"\""
        } else {
            name.as_str()
        };
        append(
            &mut text,
            format_args!("{}Wallet: {shown_name}{}\n", palette.magenta, palette.reset),
        );
        append(
            &mut text,
            format_args!("Keypool size: {}\n", text_of(result.get("keypoolsize"))),
        );
        let unlocked_until = result.get("unlocked_until");
        if !unlocked_until.is_null() {
            append(
                &mut text,
                format_args!("Unlocked until: {}\n", text_of(unlocked_until)),
            );
        }
    }
    let balance = result.get("balance");
    if !balance.is_null() {
        append(
            &mut text,
            format_args!(
                "{}Balance:{} {}\n\n",
                palette.cyan,
                palette.reset,
                text_of(balance)
            ),
        );
    }
    text
}

/// The balances of several wallets, right-aligned on the widest.
fn balances_text(balances: &JsonValue, palette: &Palette) -> Result<String, CliError> {
    if balances.is_null() {
        return Ok(String::new());
    }
    let wallets = balances.get_members()?;
    let mut width = MIN_BALANCE_WIDTH;
    for (wallet, _) in wallets {
        let balance = text_of(balances.get(&String::from_utf8_lossy(wallet)));
        width = width.max(balance.len());
    }
    let mut text = format!("{}Balances{}\n", palette.cyan, palette.reset);
    for (wallet, _) in wallets {
        let wallet_name = String::from_utf8_lossy(wallet);
        let balance = text_of(balances.get(&wallet_name));
        let shown_name = if wallet_name.is_empty() {
            "\"\"".into()
        } else {
            wallet_name
        };
        append(
            &mut text,
            format_args!(
                "{} {shown_name}\n",
                crate::tools::text::right_aligned(&balance, width)
            ),
        );
    }
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests;
