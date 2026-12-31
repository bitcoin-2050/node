//! The command line's arguments turned into JSON-RPC parameters.

use crate::tools::text::shown;
use crate::tools::univalue::{JsonValue, parse};

/// How an argument is read (`ParamFormat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamFormat {
    /// Parsed as JSON; an error if it does not parse.
    Json,
    /// Passed as a string; listed so that `-named` keeps a `=` inside it.
    Text,
    /// Parsed as JSON, or passed as a string if it does not parse.
    JsonOrText,
}

/// One parameter of the table (`CRPCConvertParam`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConvertParam {
    pub method: &'static str,
    /// The parameter's position, from 0.
    pub position: usize,
    /// The parameter's name.
    pub name: &'static str,
    /// How it is read.
    pub format: ParamFormat,
}

const fn entry(
    method: &'static str,
    position: usize,
    name: &'static str,
    format: ParamFormat,
) -> ConvertParam {
    ConvertParam {
        method,
        position,
        name,
        format,
    }
}

/// The table, in its order.
pub const CONVERT_PARAMS: [ConvertParam; 341] = [
    entry("setmocktime", 0, "timestamp", ParamFormat::Json),
    entry("mockscheduler", 0, "delta_time", ParamFormat::Json),
    entry("utxoupdatepsbt", 0, "psbt", ParamFormat::Text),
    entry("utxoupdatepsbt", 1, "descriptors", ParamFormat::Json),
    entry("generatetoaddress", 0, "nblocks", ParamFormat::Json),
    entry("generatetoaddress", 2, "maxtries", ParamFormat::Json),
    entry("generatetodescriptor", 0, "num_blocks", ParamFormat::Json),
    entry("generatetodescriptor", 2, "maxtries", ParamFormat::Json),
    entry("generateblock", 1, "transactions", ParamFormat::Json),
    entry("generateblock", 2, "submit", ParamFormat::Json),
    entry("getnetworkhashps", 0, "nblocks", ParamFormat::Json),
    entry("getnetworkhashps", 1, "height", ParamFormat::Json),
    entry("sendtoaddress", 0, "address", ParamFormat::Text),
    entry("sendtoaddress", 1, "amount", ParamFormat::Json),
    entry("sendtoaddress", 2, "comment", ParamFormat::Text),
    entry("sendtoaddress", 3, "comment_to", ParamFormat::Text),
    entry(
        "sendtoaddress",
        4,
        "subtractfeefromamount",
        ParamFormat::Json,
    ),
    entry("sendtoaddress", 5, "replaceable", ParamFormat::Json),
    entry("sendtoaddress", 6, "conf_target", ParamFormat::Json),
    entry("sendtoaddress", 7, "estimate_mode", ParamFormat::Text),
    entry("sendtoaddress", 8, "avoid_reuse", ParamFormat::Json),
    entry("sendtoaddress", 9, "fee_rate", ParamFormat::Json),
    entry("sendtoaddress", 10, "verbose", ParamFormat::Json),
    entry("getreceivedbyaddress", 1, "minconf", ParamFormat::Json),
    entry(
        "getreceivedbyaddress",
        2,
        "include_immature_coinbase",
        ParamFormat::Json,
    ),
    entry("getreceivedbylabel", 0, "label", ParamFormat::Text),
    entry("getreceivedbylabel", 1, "minconf", ParamFormat::Json),
    entry(
        "getreceivedbylabel",
        2,
        "include_immature_coinbase",
        ParamFormat::Json,
    ),
    entry("listreceivedbyaddress", 0, "minconf", ParamFormat::Json),
    entry(
        "listreceivedbyaddress",
        1,
        "include_empty",
        ParamFormat::Json,
    ),
    entry(
        "listreceivedbyaddress",
        2,
        "include_watchonly",
        ParamFormat::Json,
    ),
    entry(
        "listreceivedbyaddress",
        4,
        "include_immature_coinbase",
        ParamFormat::Json,
    ),
    entry("listreceivedbylabel", 0, "minconf", ParamFormat::Json),
    entry("listreceivedbylabel", 1, "include_empty", ParamFormat::Json),
    entry(
        "listreceivedbylabel",
        2,
        "include_watchonly",
        ParamFormat::Json,
    ),
    entry(
        "listreceivedbylabel",
        3,
        "include_immature_coinbase",
        ParamFormat::Json,
    ),
    entry("getbalance", 1, "minconf", ParamFormat::Json),
    entry("getbalance", 2, "include_watchonly", ParamFormat::Json),
    entry("getbalance", 3, "avoid_reuse", ParamFormat::Json),
    entry("getblockfrompeer", 1, "peer_id", ParamFormat::Json),
    entry("getblockhash", 0, "height", ParamFormat::Json),
    entry("waitforblockheight", 0, "height", ParamFormat::Json),
    entry("waitforblockheight", 1, "timeout", ParamFormat::Json),
    entry("waitforblock", 1, "timeout", ParamFormat::Json),
    entry("waitfornewblock", 0, "timeout", ParamFormat::Json),
    entry("listtransactions", 0, "label", ParamFormat::Text),
    entry("listtransactions", 1, "count", ParamFormat::Json),
    entry("listtransactions", 2, "skip", ParamFormat::Json),
    entry(
        "listtransactions",
        3,
        "include_watchonly",
        ParamFormat::Json,
    ),
    entry("walletpassphrase", 0, "passphrase", ParamFormat::Text),
    entry("walletpassphrase", 1, "timeout", ParamFormat::Json),
    entry("getblocktemplate", 0, "template_request", ParamFormat::Json),
    entry("listsinceblock", 0, "blockhash", ParamFormat::Text),
    entry(
        "listsinceblock",
        1,
        "target_confirmations",
        ParamFormat::Json,
    ),
    entry("listsinceblock", 2, "include_watchonly", ParamFormat::Json),
    entry("listsinceblock", 3, "include_removed", ParamFormat::Json),
    entry("listsinceblock", 4, "include_change", ParamFormat::Json),
    entry("listsinceblock", 5, "label", ParamFormat::Text),
    entry("sendmany", 0, "dummy", ParamFormat::Text),
    entry("sendmany", 1, "amounts", ParamFormat::Json),
    entry("sendmany", 2, "minconf", ParamFormat::Json),
    entry("sendmany", 3, "comment", ParamFormat::Text),
    entry("sendmany", 4, "subtractfeefrom", ParamFormat::Json),
    entry("sendmany", 5, "replaceable", ParamFormat::Json),
    entry("sendmany", 6, "conf_target", ParamFormat::Json),
    entry("sendmany", 7, "estimate_mode", ParamFormat::Text),
    entry("sendmany", 8, "fee_rate", ParamFormat::Json),
    entry("sendmany", 9, "verbose", ParamFormat::Json),
    entry("deriveaddresses", 1, "range", ParamFormat::Json),
    entry("scanblocks", 1, "scanobjects", ParamFormat::Json),
    entry("scanblocks", 2, "start_height", ParamFormat::Json),
    entry("scanblocks", 3, "stop_height", ParamFormat::Json),
    entry("scanblocks", 5, "options", ParamFormat::Json),
    entry("scanblocks", 5, "filter_false_positives", ParamFormat::Json),
    entry("getdescriptoractivity", 0, "blockhashes", ParamFormat::Json),
    entry("getdescriptoractivity", 1, "scanobjects", ParamFormat::Json),
    entry(
        "getdescriptoractivity",
        2,
        "include_mempool",
        ParamFormat::Json,
    ),
    entry("scantxoutset", 1, "scanobjects", ParamFormat::Json),
    entry("createmultisig", 0, "nrequired", ParamFormat::Json),
    entry("createmultisig", 1, "keys", ParamFormat::Json),
    entry("listunspent", 0, "minconf", ParamFormat::Json),
    entry("listunspent", 1, "maxconf", ParamFormat::Json),
    entry("listunspent", 2, "addresses", ParamFormat::Json),
    entry("listunspent", 3, "include_unsafe", ParamFormat::Json),
    entry("listunspent", 4, "query_options", ParamFormat::Json),
    entry("listunspent", 4, "minimumAmount", ParamFormat::Json),
    entry("listunspent", 4, "maximumAmount", ParamFormat::Json),
    entry("listunspent", 4, "maximumCount", ParamFormat::Json),
    entry("listunspent", 4, "minimumSumAmount", ParamFormat::Json),
    entry(
        "listunspent",
        4,
        "include_immature_coinbase",
        ParamFormat::Json,
    ),
    entry("getblock", 1, "verbosity", ParamFormat::Json),
    entry("getblock", 1, "verbose", ParamFormat::Json),
    entry("getblockheader", 1, "verbose", ParamFormat::Json),
    entry("getchaintxstats", 0, "nblocks", ParamFormat::Json),
    entry("gettransaction", 1, "include_watchonly", ParamFormat::Json),
    entry("gettransaction", 2, "verbose", ParamFormat::Json),
    entry("getrawtransaction", 1, "verbosity", ParamFormat::Json),
    entry("getrawtransaction", 1, "verbose", ParamFormat::Json),
    entry("createrawtransaction", 0, "inputs", ParamFormat::Json),
    entry("createrawtransaction", 1, "outputs", ParamFormat::Json),
    entry("createrawtransaction", 2, "locktime", ParamFormat::Json),
    entry("createrawtransaction", 3, "replaceable", ParamFormat::Json),
    entry("createrawtransaction", 4, "version", ParamFormat::Json),
    entry("decoderawtransaction", 1, "iswitness", ParamFormat::Json),
    entry(
        "signrawtransactionwithkey",
        1,
        "privkeys",
        ParamFormat::Json,
    ),
    entry("signrawtransactionwithkey", 2, "prevtxs", ParamFormat::Json),
    entry(
        "signrawtransactionwithwallet",
        1,
        "prevtxs",
        ParamFormat::Json,
    ),
    entry("sendrawtransaction", 1, "maxfeerate", ParamFormat::Json),
    entry("sendrawtransaction", 2, "maxburnamount", ParamFormat::Json),
    entry("testmempoolaccept", 0, "rawtxs", ParamFormat::Json),
    entry("testmempoolaccept", 1, "maxfeerate", ParamFormat::Json),
    entry("submitpackage", 0, "package", ParamFormat::Json),
    entry("submitpackage", 1, "maxfeerate", ParamFormat::Json),
    entry("submitpackage", 2, "maxburnamount", ParamFormat::Json),
    entry("combinerawtransaction", 0, "txs", ParamFormat::Json),
    entry("fundrawtransaction", 1, "options", ParamFormat::Json),
    entry("fundrawtransaction", 1, "add_inputs", ParamFormat::Json),
    entry("fundrawtransaction", 1, "include_unsafe", ParamFormat::Json),
    entry("fundrawtransaction", 1, "minconf", ParamFormat::Json),
    entry("fundrawtransaction", 1, "maxconf", ParamFormat::Json),
    entry("fundrawtransaction", 1, "changePosition", ParamFormat::Json),
    entry(
        "fundrawtransaction",
        1,
        "includeWatching",
        ParamFormat::Json,
    ),
    entry("fundrawtransaction", 1, "lockUnspents", ParamFormat::Json),
    entry("fundrawtransaction", 1, "fee_rate", ParamFormat::Json),
    entry("fundrawtransaction", 1, "feeRate", ParamFormat::Json),
    entry(
        "fundrawtransaction",
        1,
        "subtractFeeFromOutputs",
        ParamFormat::Json,
    ),
    entry("fundrawtransaction", 1, "input_weights", ParamFormat::Json),
    entry("fundrawtransaction", 1, "conf_target", ParamFormat::Json),
    entry("fundrawtransaction", 1, "replaceable", ParamFormat::Json),
    entry("fundrawtransaction", 1, "solving_data", ParamFormat::Json),
    entry("fundrawtransaction", 1, "max_tx_weight", ParamFormat::Json),
    entry("fundrawtransaction", 2, "iswitness", ParamFormat::Json),
    entry("walletcreatefundedpsbt", 0, "inputs", ParamFormat::Json),
    entry("walletcreatefundedpsbt", 1, "outputs", ParamFormat::Json),
    entry("walletcreatefundedpsbt", 2, "locktime", ParamFormat::Json),
    entry("walletcreatefundedpsbt", 3, "options", ParamFormat::Json),
    entry("walletcreatefundedpsbt", 3, "add_inputs", ParamFormat::Json),
    entry(
        "walletcreatefundedpsbt",
        3,
        "include_unsafe",
        ParamFormat::Json,
    ),
    entry("walletcreatefundedpsbt", 3, "minconf", ParamFormat::Json),
    entry("walletcreatefundedpsbt", 3, "maxconf", ParamFormat::Json),
    entry(
        "walletcreatefundedpsbt",
        3,
        "changePosition",
        ParamFormat::Json,
    ),
    entry(
        "walletcreatefundedpsbt",
        3,
        "includeWatching",
        ParamFormat::Json,
    ),
    entry(
        "walletcreatefundedpsbt",
        3,
        "lockUnspents",
        ParamFormat::Json,
    ),
    entry("walletcreatefundedpsbt", 3, "fee_rate", ParamFormat::Json),
    entry("walletcreatefundedpsbt", 3, "feeRate", ParamFormat::Json),
    entry(
        "walletcreatefundedpsbt",
        3,
        "subtractFeeFromOutputs",
        ParamFormat::Json,
    ),
    entry(
        "walletcreatefundedpsbt",
        3,
        "conf_target",
        ParamFormat::Json,
    ),
    entry(
        "walletcreatefundedpsbt",
        3,
        "replaceable",
        ParamFormat::Json,
    ),
    entry(
        "walletcreatefundedpsbt",
        3,
        "solving_data",
        ParamFormat::Json,
    ),
    entry(
        "walletcreatefundedpsbt",
        3,
        "max_tx_weight",
        ParamFormat::Json,
    ),
    entry(
        "walletcreatefundedpsbt",
        4,
        "bip32derivs",
        ParamFormat::Json,
    ),
    entry("walletcreatefundedpsbt", 5, "version", ParamFormat::Json),
    entry(
        "walletcreatefundedpsbt",
        6,
        "psbt_version",
        ParamFormat::Json,
    ),
    entry("walletprocesspsbt", 0, "psbt", ParamFormat::Text),
    entry("walletprocesspsbt", 1, "sign", ParamFormat::Json),
    entry("walletprocesspsbt", 2, "sighashtype", ParamFormat::Text),
    entry("walletprocesspsbt", 3, "bip32derivs", ParamFormat::Json),
    entry("walletprocesspsbt", 4, "finalize", ParamFormat::Json),
    entry("descriptorprocesspsbt", 0, "psbt", ParamFormat::Text),
    entry("descriptorprocesspsbt", 1, "descriptors", ParamFormat::Json),
    entry("descriptorprocesspsbt", 2, "sighashtype", ParamFormat::Text),
    entry("descriptorprocesspsbt", 3, "bip32derivs", ParamFormat::Json),
    entry("descriptorprocesspsbt", 4, "finalize", ParamFormat::Json),
    entry("createpsbt", 0, "inputs", ParamFormat::Json),
    entry("createpsbt", 1, "outputs", ParamFormat::Json),
    entry("createpsbt", 2, "locktime", ParamFormat::Json),
    entry("createpsbt", 3, "replaceable", ParamFormat::Json),
    entry("createpsbt", 4, "version", ParamFormat::Json),
    entry("createpsbt", 5, "psbt_version", ParamFormat::Json),
    entry("combinepsbt", 0, "txs", ParamFormat::Json),
    entry("joinpsbts", 0, "txs", ParamFormat::Json),
    entry("finalizepsbt", 0, "psbt", ParamFormat::Text),
    entry("finalizepsbt", 1, "extract", ParamFormat::Json),
    entry("converttopsbt", 1, "permitsigdata", ParamFormat::Json),
    entry("converttopsbt", 2, "iswitness", ParamFormat::Json),
    entry("converttopsbt", 3, "psbt_version", ParamFormat::Json),
    entry("gettxout", 1, "n", ParamFormat::Json),
    entry("gettxout", 2, "include_mempool", ParamFormat::Json),
    entry("gettxoutproof", 0, "txids", ParamFormat::Json),
    entry(
        "gettxoutsetinfo",
        1,
        "hash_or_height",
        ParamFormat::JsonOrText,
    ),
    entry("gettxoutsetinfo", 2, "use_index", ParamFormat::Json),
    entry("dumptxoutset", 0, "path", ParamFormat::Text),
    entry("dumptxoutset", 1, "type", ParamFormat::Text),
    entry("dumptxoutset", 2, "options", ParamFormat::Json),
    entry("dumptxoutset", 2, "rollback", ParamFormat::JsonOrText),
    entry("dumptxoutset", 2, "in_memory", ParamFormat::Json),
    entry("lockunspent", 0, "unlock", ParamFormat::Json),
    entry("lockunspent", 1, "transactions", ParamFormat::Json),
    entry("lockunspent", 2, "persistent", ParamFormat::Json),
    entry("send", 0, "outputs", ParamFormat::Json),
    entry("send", 1, "conf_target", ParamFormat::Json),
    entry("send", 3, "fee_rate", ParamFormat::Json),
    entry("send", 4, "options", ParamFormat::Json),
    entry("send", 4, "add_inputs", ParamFormat::Json),
    entry("send", 4, "include_unsafe", ParamFormat::Json),
    entry("send", 4, "minconf", ParamFormat::Json),
    entry("send", 4, "maxconf", ParamFormat::Json),
    entry("send", 4, "add_to_wallet", ParamFormat::Json),
    entry("send", 4, "change_position", ParamFormat::Json),
    entry("send", 4, "fee_rate", ParamFormat::Json),
    entry("send", 4, "include_watching", ParamFormat::Json),
    entry("send", 4, "inputs", ParamFormat::Json),
    entry("send", 4, "locktime", ParamFormat::Json),
    entry("send", 4, "lock_unspents", ParamFormat::Json),
    entry("send", 4, "psbt", ParamFormat::Json),
    entry("send", 4, "subtract_fee_from_outputs", ParamFormat::Json),
    entry("send", 4, "conf_target", ParamFormat::Json),
    entry("send", 4, "replaceable", ParamFormat::Json),
    entry("send", 4, "solving_data", ParamFormat::Json),
    entry("send", 4, "max_tx_weight", ParamFormat::Json),
    entry("send", 5, "version", ParamFormat::Json),
    entry("sendall", 0, "recipients", ParamFormat::Json),
    entry("sendall", 1, "conf_target", ParamFormat::Json),
    entry("sendall", 3, "fee_rate", ParamFormat::Json),
    entry("sendall", 4, "options", ParamFormat::Json),
    entry("sendall", 4, "add_to_wallet", ParamFormat::Json),
    entry("sendall", 4, "fee_rate", ParamFormat::Json),
    entry("sendall", 4, "include_watching", ParamFormat::Json),
    entry("sendall", 4, "inputs", ParamFormat::Json),
    entry("sendall", 4, "locktime", ParamFormat::Json),
    entry("sendall", 4, "lock_unspents", ParamFormat::Json),
    entry("sendall", 4, "psbt", ParamFormat::Json),
    entry("sendall", 4, "send_max", ParamFormat::Json),
    entry("sendall", 4, "minconf", ParamFormat::Json),
    entry("sendall", 4, "maxconf", ParamFormat::Json),
    entry("sendall", 4, "conf_target", ParamFormat::Json),
    entry("sendall", 4, "replaceable", ParamFormat::Json),
    entry("sendall", 4, "solving_data", ParamFormat::Json),
    entry("sendall", 4, "version", ParamFormat::Json),
    entry("simulaterawtransaction", 0, "rawtxs", ParamFormat::Json),
    entry("simulaterawtransaction", 1, "options", ParamFormat::Json),
    entry(
        "simulaterawtransaction",
        1,
        "include_watchonly",
        ParamFormat::Json,
    ),
    entry("importmempool", 0, "filepath", ParamFormat::Text),
    entry("importmempool", 1, "options", ParamFormat::Json),
    entry(
        "importmempool",
        1,
        "apply_fee_delta_priority",
        ParamFormat::Json,
    ),
    entry("importmempool", 1, "use_current_time", ParamFormat::Json),
    entry(
        "importmempool",
        1,
        "apply_unbroadcast_set",
        ParamFormat::Json,
    ),
    entry("importdescriptors", 0, "requests", ParamFormat::Json),
    entry("listdescriptors", 0, "private", ParamFormat::Json),
    entry("verifychain", 0, "checklevel", ParamFormat::Json),
    entry("verifychain", 1, "nblocks", ParamFormat::Json),
    entry(
        "getblockstats",
        0,
        "hash_or_height",
        ParamFormat::JsonOrText,
    ),
    entry("getblockstats", 1, "stats", ParamFormat::Json),
    entry("pruneblockchain", 0, "height", ParamFormat::Json),
    entry("keypoolrefill", 0, "newsize", ParamFormat::Json),
    entry("getrawmempool", 0, "verbose", ParamFormat::Json),
    entry("getrawmempool", 1, "mempool_sequence", ParamFormat::Json),
    entry("getorphantxs", 0, "verbosity", ParamFormat::Json),
    entry("estimatesmartfee", 0, "conf_target", ParamFormat::Json),
    entry("estimatesmartfee", 2, "options", ParamFormat::Json),
    entry("estimaterawfee", 0, "conf_target", ParamFormat::Json),
    entry("estimaterawfee", 1, "threshold", ParamFormat::Json),
    entry("prioritisetransaction", 1, "dummy", ParamFormat::Json),
    entry("prioritisetransaction", 2, "fee_delta", ParamFormat::Json),
    entry("setban", 2, "bantime", ParamFormat::Json),
    entry("setban", 3, "absolute", ParamFormat::Json),
    entry("setnetworkactive", 0, "state", ParamFormat::Json),
    entry("setwalletflag", 1, "value", ParamFormat::Json),
    entry("getmempoolancestors", 1, "verbose", ParamFormat::Json),
    entry("getmempooldescendants", 1, "verbose", ParamFormat::Json),
    entry("gettxspendingprevout", 0, "outputs", ParamFormat::Json),
    entry("gettxspendingprevout", 1, "options", ParamFormat::Json),
    entry("gettxspendingprevout", 1, "mempool_only", ParamFormat::Json),
    entry(
        "gettxspendingprevout",
        1,
        "return_spending_tx",
        ParamFormat::Json,
    ),
    entry("bumpfee", 1, "options", ParamFormat::Json),
    entry("bumpfee", 1, "conf_target", ParamFormat::Json),
    entry("bumpfee", 1, "fee_rate", ParamFormat::Json),
    entry("bumpfee", 1, "replaceable", ParamFormat::Json),
    entry("bumpfee", 1, "outputs", ParamFormat::Json),
    entry("bumpfee", 1, "original_change_index", ParamFormat::Json),
    entry("psbtbumpfee", 1, "options", ParamFormat::Json),
    entry("psbtbumpfee", 1, "conf_target", ParamFormat::Json),
    entry("psbtbumpfee", 1, "fee_rate", ParamFormat::Json),
    entry("psbtbumpfee", 1, "replaceable", ParamFormat::Json),
    entry("psbtbumpfee", 1, "outputs", ParamFormat::Json),
    entry("psbtbumpfee", 1, "original_change_index", ParamFormat::Json),
    entry("psbtbumpfee", 1, "psbt_version", ParamFormat::Json),
    entry("logging", 0, "include", ParamFormat::Json),
    entry("logging", 1, "exclude", ParamFormat::Json),
    entry("disconnectnode", 1, "nodeid", ParamFormat::Json),
    entry("getopenrpcinfo", 0, "show_hidden", ParamFormat::Json),
    entry("gethdkeys", 0, "active_only", ParamFormat::Json),
    entry("gethdkeys", 0, "options", ParamFormat::Json),
    entry("gethdkeys", 0, "private", ParamFormat::Json),
    entry("derivehdkey", 1, "options", ParamFormat::Json),
    entry("derivehdkey", 1, "private", ParamFormat::Json),
    entry("createwalletdescriptor", 1, "options", ParamFormat::Json),
    entry("createwalletdescriptor", 1, "internal", ParamFormat::Json),
    entry("echojson", 0, "arg0", ParamFormat::Json),
    entry("echojson", 1, "arg1", ParamFormat::Json),
    entry("echojson", 2, "arg2", ParamFormat::Json),
    entry("echojson", 3, "arg3", ParamFormat::Json),
    entry("echojson", 4, "arg4", ParamFormat::Json),
    entry("echojson", 5, "arg5", ParamFormat::Json),
    entry("echojson", 6, "arg6", ParamFormat::Json),
    entry("echojson", 7, "arg7", ParamFormat::Json),
    entry("echojson", 8, "arg8", ParamFormat::Json),
    entry("echojson", 9, "arg9", ParamFormat::Json),
    entry("rescanblockchain", 0, "start_height", ParamFormat::Json),
    entry("rescanblockchain", 1, "stop_height", ParamFormat::Json),
    entry("createwallet", 0, "wallet_name", ParamFormat::Text),
    entry("createwallet", 1, "disable_private_keys", ParamFormat::Json),
    entry("createwallet", 2, "blank", ParamFormat::Json),
    entry("createwallet", 3, "passphrase", ParamFormat::Text),
    entry("createwallet", 4, "avoid_reuse", ParamFormat::Json),
    entry("createwallet", 5, "descriptors", ParamFormat::Json),
    entry("createwallet", 6, "load_on_startup", ParamFormat::Json),
    entry("createwallet", 7, "external_signer", ParamFormat::Json),
    entry("restorewallet", 0, "wallet_name", ParamFormat::Text),
    entry("restorewallet", 1, "backup_file", ParamFormat::Text),
    entry("restorewallet", 2, "load_on_startup", ParamFormat::Json),
    entry("loadwallet", 0, "filename", ParamFormat::Text),
    entry("loadwallet", 1, "load_on_startup", ParamFormat::Json),
    entry("unloadwallet", 0, "wallet_name", ParamFormat::Text),
    entry("unloadwallet", 1, "load_on_startup", ParamFormat::Json),
    entry("getnodeaddresses", 0, "count", ParamFormat::Json),
    entry("addpeeraddress", 1, "port", ParamFormat::Json),
    entry("addpeeraddress", 2, "tried", ParamFormat::Json),
    entry("sendmsgtopeer", 0, "peer_id", ParamFormat::Json),
    entry("stop", 0, "wait", ParamFormat::Json),
    entry("addnode", 2, "v2transport", ParamFormat::Json),
    entry("addconnection", 2, "v2transport", ParamFormat::Json),
    entry("decodepsbt", 0, "psbt", ParamFormat::Text),
    entry("analyzepsbt", 0, "psbt", ParamFormat::Text),
    entry("verifymessage", 1, "signature", ParamFormat::Text),
    entry("verifymessage", 2, "message", ParamFormat::Text),
    entry("getnewaddress", 0, "label", ParamFormat::Text),
    entry("getnewaddress", 1, "address_type", ParamFormat::Text),
    entry("backupwallet", 0, "destination", ParamFormat::Text),
    entry("echoipc", 0, "arg", ParamFormat::Text),
    entry("encryptwallet", 0, "passphrase", ParamFormat::Text),
    entry("getaddressesbylabel", 0, "label", ParamFormat::Text),
    entry("loadtxoutset", 0, "path", ParamFormat::Text),
    entry("migratewallet", 0, "wallet_name", ParamFormat::Text),
    entry("migratewallet", 1, "passphrase", ParamFormat::Text),
    entry("migratewallet", 2, "load_wallet", ParamFormat::Json),
    entry("setlabel", 1, "label", ParamFormat::Text),
    entry("signmessage", 1, "message", ParamFormat::Text),
    entry("signmessagewithprivkey", 1, "message", ParamFormat::Text),
    entry(
        "walletpassphrasechange",
        0,
        "oldpassphrase",
        ParamFormat::Text,
    ),
    entry(
        "walletpassphrasechange",
        1,
        "newpassphrase",
        ParamFormat::Text,
    ),
];

/// The same for the commands that are this node's own.
const OWN_CONVERT_PARAMS: [ConvertParam; 5] = [
    entry("getaddresshistory", 1, "count", ParamFormat::Json),
    entry("getaddresshistory", 2, "before_height", ParamFormat::Json),
    entry("getaddresstransactions", 1, "height", ParamFormat::Json),
    entry("waitforminingtip", 0, "timeout", ParamFormat::Json),
    entry("waitforminingtip", 2, "checked", ParamFormat::Json),
];

fn every_param() -> impl Iterator<Item = &'static ConvertParam> {
    CONVERT_PARAMS.iter().chain(&OWN_CONVERT_PARAMS)
}

/// The table's entry for the parameter at `position` of `method`.
#[must_use]
pub fn param_at(method: &[u8], position: usize) -> Option<&'static ConvertParam> {
    every_param().find(|param| param.method.as_bytes() == method && param.position == position)
}

/// The table's first entry named `name` for `method`.
#[must_use]
pub fn param_named(method: &[u8], name: &[u8]) -> Option<&'static ConvertParam> {
    every_param().find(|param| param.method.as_bytes() == method && param.name.as_bytes() == name)
}

/// `raw` read as `format` says (`Parse`).
fn parse_as(raw: &[u8], format: ParamFormat) -> Result<JsonValue, String> {
    if let Some(value) = parse(raw) {
        return Ok(value);
    }
    if format == ParamFormat::JsonOrText {
        return Ok(JsonValue::Text(raw.to_vec()));
    }
    Err(format!("Error parsing JSON: {}", shown(raw)))
}

/// `raw` as the parameter `param` takes it.
fn parse_param(param: Option<&ConvertParam>, raw: &[u8]) -> Result<JsonValue, String> {
    match param.map(|known| known.format) {
        Some(format @ (ParamFormat::Json | ParamFormat::JsonOrText)) => parse_as(raw, format),
        Some(ParamFormat::Text) | None => Ok(JsonValue::Text(raw.to_vec())),
    }
}

/// The positional parameters of `method` (`RPCConvertValues`).
///
/// # Errors
///
/// `Error parsing JSON: <argument>` for a JSON parameter that does not parse.
pub fn convert_values(method: &[u8], arguments: &[Vec<u8>]) -> Result<JsonValue, String> {
    let mut params = Vec::with_capacity(arguments.len());
    for argument in arguments {
        let param = param_at(method, params.len());
        params.push(parse_param(param, argument)?);
    }
    Ok(JsonValue::Array(params))
}

/// The named parameters of `method`, the positional ones under `args` (`RPCConvertNamedValues`).
///
/// # Errors
///
/// `Error parsing JSON: <value>` for a JSON parameter that does not parse.
pub fn convert_named_values(method: &[u8], arguments: &[Vec<u8>]) -> Result<JsonValue, String> {
    let mut params = JsonValue::new_object();
    let mut positional: Vec<JsonValue> = Vec::new();
    for argument in arguments {
        let Some(equals) = argument.iter().position(|byte| *byte == b'=') else {
            let param = param_at(method, positional.len());
            positional.push(parse_param(param, argument)?);
            continue;
        };
        let (name, with_equals) = argument.split_at(equals);
        let value = with_equals.get(1..).unwrap_or_default();
        let named = param_named(method, name);
        if named.is_none()
            && let Some(whole) = positional_whole_argument(method, positional.len(), argument)
        {
            positional.push(whole);
            continue;
        }
        // A later value of a name replaces the earlier one in place.
        params.push_key_value(name, parse_param(named, value)?);
    }
    if !positional.is_empty() {
        // Appended even if `args` was given by name: the server sees both.
        params.push_key_value_end(b"args".to_vec(), JsonValue::Array(positional));
    }
    Ok(params)
}

/// The whole `name=value` text as the next positional parameter, when its name is unknown and that
/// parameter is JSON the text parses as, or a string.
fn positional_whole_argument(method: &[u8], position: usize, argument: &[u8]) -> Option<JsonValue> {
    let param = param_at(method, position)?;
    match param.format {
        ParamFormat::Json => parse(argument),
        ParamFormat::Text => Some(JsonValue::Text(argument.to_vec())),
        ParamFormat::JsonOrText => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CONVERT_PARAMS, ParamFormat, convert_named_values, convert_values, every_param, param_at,
        param_named,
    };
    use crate::rpc::params::ParamType;
    use crate::rpc::table::MethodTable;

    fn arguments(texts: &[&str]) -> Vec<Vec<u8>> {
        texts.iter().map(|text| text.as_bytes().to_vec()).collect()
    }

    fn compact(value: &crate::tools::univalue::JsonValue) -> String {
        String::from_utf8(value.write_compact()).unwrap()
    }

    /// What the client is given is text: each number of a command is turned into one, or the node refuses
    /// it.
    #[test]
    fn derived_every_number_of_every_command_of_the_node_is_converted() {
        let mut left_as_text = Vec::new();
        for method in MethodTable::standard().methods() {
            for (position, param) in method.params.iter().enumerate() {
                let is_converted = param_at(method.name.as_bytes(), position).is_some();
                if param.kind == ParamType::Number && !is_converted {
                    left_as_text.push((method.name, param.first_name()));
                }
            }
        }
        assert_eq!(left_as_text, []);
    }

    #[test]
    fn passing_json_parameters_are_parsed_and_strings_kept() {
        let params = convert_values(b"getblock", &arguments(&["00ab", "2"])).unwrap();
        assert_eq!(compact(&params), r#"["00ab",2]"#);
        let send =
            convert_values(b"sendtoaddress", &arguments(&["bcrt1q", "0.1", "true"])).unwrap();
        assert_eq!(compact(&send), r#"["bcrt1q",0.1,"true"]"#);
    }

    #[test]
    fn breaking_a_json_parameter_that_does_not_parse_is_refused() {
        assert_eq!(
            convert_values(b"getblockhash", &arguments(&["ten"])),
            Err("Error parsing JSON: ten".to_owned())
        );
        assert_eq!(
            convert_named_values(b"getblockhash", &arguments(&["height=ten"])),
            Err("Error parsing JSON: ten".to_owned())
        );
    }

    #[test]
    fn neutral_an_unknown_method_passes_every_argument_as_a_string() {
        let params = convert_values(b"nosuchmethod", &arguments(&["1", "[2]", "true"])).unwrap();
        assert_eq!(compact(&params), r#"["1","[2]","true"]"#);
    }

    #[test]
    fn inverse_named_and_positional_arguments_mix() {
        let params = convert_named_values(
            b"createwallet",
            &arguments(&["my=wallet", "blank=true", "load_on_startup=false"]),
        )
        .unwrap();
        assert_eq!(
            compact(&params),
            r#"{"blank":true,"load_on_startup":false,"args":["my=wallet"]}"#
        );
        let repeated = convert_named_values(
            b"getblock",
            &arguments(&["verbosity=1", "x", "verbosity=2"]),
        )
        .unwrap();
        assert_eq!(compact(&repeated), r#"{"verbosity":2,"args":["x"]}"#);
    }

    #[test]
    fn derived_json_or_string_falls_back_to_the_text() {
        let hash = "00000000000000000000000000000000000000000000000000000000000000ff";
        let params = convert_values(b"getblockstats", &arguments(&[hash])).unwrap();
        assert_eq!(compact(&params), format!(r#"["{hash}"]"#));
        let height = convert_values(b"getblockstats", &arguments(&["7"])).unwrap();
        assert_eq!(compact(&height), "[7]");
    }

    /// The commands say how each of their arguments is to be read: the client reads it so, whichever command is added.
    #[test]
    fn derived_the_table_is_that_of_the_commands() {
        let told = MethodTable::standard().argument_conversions();
        let told: Vec<(String, usize, String, bool)> =
            serde_json::from_str(&told.to_compact_string()).unwrap();
        let mut wrong = Vec::new();
        for (method, position, name, is_text) in &told {
            // Its arguments are read as JSON by the client of a test only: they may be anything.
            let is_for_tests = method == "echojson";
            let is_read_as_json = every_param().any(|param| {
                (param.method, param.position, param.name) == (method, *position, name)
                    && param.format != ParamFormat::Text
            });
            if is_read_as_json == *is_text && !is_for_tests {
                wrong.push(format!(
                    "{method} {position} {name}: told as text: {is_text}"
                ));
            }
        }
        for param in every_param() {
            let is_told = told.iter().any(|(method, position, name, _)| {
                (param.method, param.position, param.name) == (method, *position, name)
            });
            if !is_told {
                wrong.push(format!(
                    "{} {} {}: no command takes it",
                    param.method, param.position, param.name
                ));
            }
        }

        assert_eq!(wrong, Vec::<String>::new());
    }

    #[test]
    fn derived_the_first_name_of_the_table_wins() {
        assert_eq!(CONVERT_PARAMS.len(), 341);
        assert_eq!(param_named(b"send", b"fee_rate").unwrap().position, 3);
        assert_eq!(
            param_named(b"walletpassphrase", b"passphrase")
                .unwrap()
                .format,
            ParamFormat::Text
        );
    }
}
