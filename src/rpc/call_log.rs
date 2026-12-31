//! The line of the log that names each call (`-debug=rpc`).

use serde_json::Value;

use super::protocol::RpcCall;
use crate::logging::LogCategory;

/// What is kept of a caller's word besides letters and digits.
const KEPT_PUNCTUATION: &str = " .,;-_/:?@()";

/// Writes that `user` made `call`; never what it was given, which may be a key or a password.
pub(super) fn log_call(call: &RpcCall, user: &str) {
    crate::log_debug!(
        LogCategory::Rpc,
        "ThreadRPCServer method={} user={user} id={}",
        plain(&call.method),
        plain(&id_text(call.call_id.as_ref()))
    );
}

fn id_text(call_id: Option<&Value>) -> String {
    match call_id {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
    }
}

/// `text` without what could pass for another part of the line.
fn plain(text: &str) -> String {
    text.chars()
        .filter(|letter| letter.is_ascii_alphanumeric() || KEPT_PUNCTUATION.contains(*letter))
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{id_text, plain};

    #[test]
    fn passing_the_number_of_a_call_is_written_as_it_was_given() {
        assert_eq!(id_text(Some(&json!(7))), "7");
        assert_eq!(id_text(Some(&json!("first call"))), "first call");
        assert_eq!(id_text(Some(&json!(null))), "");
        assert_eq!(id_text(None), "");
    }

    #[test]
    fn breaking_a_word_cannot_pass_for_a_line_of_the_log() {
        assert_eq!(
            plain("stop\n2050-01-01 user=root"),
            "stop2050-01-01 userroot"
        );
        assert_eq!(plain("\u{1b}[31mstop"), "31mstop");
    }

    #[test]
    fn neutral_the_name_of_a_command_stays_whole() {
        assert_eq!(plain("getblockchaininfo"), "getblockchaininfo");
    }
}
