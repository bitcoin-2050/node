//! What each kind of call sends and how its reply is shown: a plain RPC call, `-getinfo`,
//! `-netinfo`, `-addrinfo`, and `-generate`'s `generatetoaddress`.

use super::CliError;
use super::convert::{convert_named_values, convert_values};
use super::getinfo::{getinfo_reply, getinfo_request};
use super::netinfo::{NetinfoContext, NetinfoSelection};
use super::options::DEFAULT_RPC_REQUEST_ID;
use crate::tools::args::ArgsManager;
use crate::tools::univalue::JsonValue;

/// The code for an unknown method (`RPC_METHOD_NOT_FOUND`).
const RPC_METHOD_NOT_FOUND: i32 = -32601;
/// The id of `-addrinfo`'s and `-generate`'s requests, an integer.
const SINGLE_REQUEST_ID: i64 = 1;

/// One kind of call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestHandler {
    /// A plain RPC call.
    Default,
    Getinfo,
    /// `-netinfo`, its level read when the request is made.
    Netinfo(NetinfoSelection),
    Addrinfo,
    /// `-generate`'s second call, the address it mines to.
    GenerateToAddress {
        /// The address `getnewaddress` gave.
        address: Vec<u8>,
    },
}

/// A JSON-RPC 2.0 request (`JSONRPCRequestObj`).
#[must_use]
pub fn request_object(method: &[u8], params: JsonValue, request_id: JsonValue) -> JsonValue {
    JsonValue::Object(vec![
        (b"method".to_vec(), JsonValue::Text(method.to_vec())),
        (b"params".to_vec(), params),
        (b"id".to_vec(), request_id),
        (b"jsonrpc".to_vec(), JsonValue::text("2.0")),
    ])
}

/// A JSON-RPC 2.0 reply with a result and the id 1 (`JSONRPCReplyObj`).
#[must_use]
pub fn reply_object(result: JsonValue) -> JsonValue {
    JsonValue::Object(vec![
        (b"jsonrpc".to_vec(), JsonValue::text("2.0")),
        (b"result".to_vec(), result),
        (b"id".to_vec(), JsonValue::integer(SINGLE_REQUEST_ID)),
    ])
}

impl RequestHandler {
    /// The request to send.
    ///
    /// # Errors
    ///
    /// [`CliError::Runtime`]: arguments the call refuses, in the words.
    pub fn prepare_request(
        &mut self,
        args: &ArgsManager,
        method: &[u8],
        arguments: &[Vec<u8>],
    ) -> Result<JsonValue, CliError> {
        match self {
            RequestHandler::Default => default_request(args, method, arguments),
            RequestHandler::Getinfo => getinfo_request(arguments),
            RequestHandler::Netinfo(selection) => selection.prepare_request(arguments),
            RequestHandler::Addrinfo => addrinfo_request(arguments),
            RequestHandler::GenerateToAddress { address } => {
                address.clone_from(arguments.get(1).unwrap_or(&Vec::new()));
                let params =
                    convert_values(b"generatetoaddress", arguments).map_err(CliError::Runtime)?;
                Ok(request_object(
                    b"generatetoaddress",
                    params,
                    JsonValue::integer(SINGLE_REQUEST_ID),
                ))
            }
        }
    }

    /// The reply as it is shown.
    ///
    /// # Errors
    ///
    /// [`CliError::Runtime`]: a reply of the wrong shape, in the words.
    pub fn process_reply(
        &self,
        reply: &JsonValue,
        netinfo: &NetinfoContext,
    ) -> Result<JsonValue, CliError> {
        match self {
            RequestHandler::Default => Ok(reply.get_object()?.clone()),
            RequestHandler::Getinfo => getinfo_reply(reply),
            RequestHandler::Netinfo(selection) => selection.process_reply(reply, netinfo),
            RequestHandler::Addrinfo => addrinfo_reply(reply),
            RequestHandler::GenerateToAddress { address } => {
                let answer = reply.get_object()?;
                if !answer.get("error").is_null() {
                    return Ok(answer.clone());
                }
                let mut result = JsonValue::new_object();
                result.push_key_value("address", JsonValue::Text(address.clone()));
                result.push_key_value("blocks", answer.get("result").clone());
                Ok(reply_object(result))
            }
        }
    }
}

/// A plain call: positional or named parameters, the id `-rpcid` gives as a string.
fn default_request(
    args: &ArgsManager,
    method: &[u8],
    arguments: &[Vec<u8>],
) -> Result<JsonValue, CliError> {
    let params = if args.get_bool_arg("-named", false) {
        convert_named_values(method, arguments)
    } else {
        convert_values(method, arguments)
    };
    let request_id = args.get_arg_or("-rpcid", DEFAULT_RPC_REQUEST_ID);
    Ok(request_object(
        method,
        params.map_err(CliError::Runtime)?,
        JsonValue::Text(request_id),
    ))
}

fn addrinfo_request(arguments: &[Vec<u8>]) -> Result<JsonValue, CliError> {
    if !arguments.is_empty() {
        return Err(CliError::Runtime("-addrinfo takes no arguments".to_owned()));
    }
    Ok(request_object(
        b"getaddrmaninfo",
        JsonValue::Null,
        JsonValue::integer(SINGLE_REQUEST_ID),
    ))
}

/// `getaddrmaninfo`'s counts by network, `all_networks` as `total`.
fn addrinfo_reply(reply: &JsonValue) -> Result<JsonValue, CliError> {
    let error = reply.get("error");
    if !error.is_null() {
        if error.get("code").get_integer::<i32>()? == RPC_METHOD_NOT_FOUND {
            // A requirement on the servers: the words, unchanged.
            return Err(CliError::Runtime(
                "-addrinfo requires a node that has the getaddrmaninfo RPC (26.0 or later)."
                    .to_owned(),
            ));
        }
        return Ok(reply.clone());
    }
    let mut addresses = JsonValue::new_object();
    for (network, counts) in reply.get("result").get_members()? {
        let count = counts.get("total").get_integer::<i32>()?;
        let key: &[u8] = if network.as_slice() == b"all_networks" {
            b"total"
        } else {
            network
        };
        addresses.push_key_value(key, JsonValue::integer(i64::from(count)));
    }
    let mut result = JsonValue::new_object();
    result.push_key_value("addresses_known", addresses);
    Ok(reply_object(result))
}
