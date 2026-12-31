//! The wallet methods through the RPC table, with the exact code and message of each refusal.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bitcoin2050_primitives::{Block, TransactionEncoding};
use serde_json::{Value, json};

use crate::chain::ChainName;
use crate::clock::since_1970;
use crate::old_blocks::store::OldBlockStore;
use crate::rpc::context::RpcContext;
use crate::rpc::protocol::{JsonRpcVersion, RpcCall, RpcError, RpcErrorCode};
use crate::rpc::table::MethodTable;
use crate::services::chain_view::{ChainEntry, OffChainStatus, PruneMode};
use crate::wallet::context::{LoadedWallet, WalletContext};
use crate::wallet::model::catch_up::BEYOND_PRUNED_DATA;
use crate::wallet::model::test_support::{coinbase, foreign_script, payment};
use crate::wallet::news::{News, NodeView, TimedNews};
use crate::wallet::options::WalletOptions;
use crate::wallet::relock::relock_what_expired;
use crate::wallet::unread_blocks::{
    UnreadBlocksReader, hold_unread_blocks, let_go_of_the_blocks_read,
};

/// A small keypool keeps the tests fast; the default is 1 000.
const TEST_KEYPOOL_SIZE: u32 = 10;

struct TestNode {
    context: RpcContext,
    table: MethodTable,
    directory: PathBuf,
}

impl Drop for TestNode {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.directory).ok();
    }
}

impl TestNode {
    fn new(name: &str) -> TestNode {
        let directory = crate::test_folders::own_folder()
            .join(format!("b2050-wallet-rpc-{name}-{}", std::process::id()));
        std::fs::remove_dir_all(&directory).ok();
        std::fs::create_dir_all(&directory).unwrap();
        let options = WalletOptions {
            keypool_size: TEST_KEYPOOL_SIZE,
            ..WalletOptions::default()
        };
        let wallets = WalletContext::new(ChainName::Regtest, &directory, None, options).unwrap();
        let mut context = RpcContext::for_tests();
        context.wallets = Some(Arc::new(wallets));
        TestNode {
            context,
            table: MethodTable::standard(),
            directory,
        }
    }

    fn call_at(
        &self,
        endpoint: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: method.to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        let result = self.table.execute_at(&self.context, &call, endpoint)?;
        let result = serde_json::from_str(&result.to_compact_string()).unwrap();
        Ok(with_plain_numbers(result))
    }

    fn call_text(&self, method: &str, params: Value) -> String {
        let call = RpcCall {
            call_id: None,
            method: method.to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        self.table
            .execute_at(&self.context, &call, None)
            .unwrap()
            .to_compact_string()
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        self.call_at(None, method, params)
    }

    fn expect_success(&self, method: &str, params: Value) -> Value {
        self.call(method, params).unwrap()
    }
}

/// `value`, its numbers as a test writes them: the node writes an amount with its eight decimals, and `0.10000000` is `0.1`.
fn with_plain_numbers(value: Value) -> Value {
    match value {
        Value::Number(number) => {
            let integer = number.as_i64().map(Value::from);
            let real = || number.as_f64().map(Value::from);
            integer.or_else(real).unwrap_or(Value::Null)
        }
        Value::Array(items) => items.into_iter().map(with_plain_numbers).collect(),
        Value::Object(entries) => entries
            .into_iter()
            .map(|(key, held)| (key, with_plain_numbers(held)))
            .collect(),
        other @ (Value::Null | Value::Bool(_) | Value::String(_)) => other,
    }
}

fn error(code: RpcErrorCode, message: &str) -> RpcError {
    RpcError::new(code, message)
}

#[test]
fn passing_a_new_wallet_gives_an_address_of_each_type() {
    let node = TestNode::new("types");
    assert_eq!(
        node.expect_success("createwallet", json!(["w"])),
        json!({"name": "w"})
    );
    let prefixes = [
        ("legacy", "m"),
        ("p2sh-segwit", "2"),
        ("bech32", "bcrt1q"),
        ("bech32m", "bcrt1p"),
    ];
    for (address_type, prefix) in prefixes {
        let address = node.expect_success("getnewaddress", json!(["", address_type]));
        let text = address.as_str().unwrap();
        assert!(
            text.starts_with(prefix) || (address_type == "legacy" && text.starts_with('n')),
            "{address_type}: {text}"
        );
    }
    let change = node.expect_success("getrawchangeaddress", json!([]));
    assert!(change.as_str().unwrap().starts_with("bcrt1q"));
    let descriptors = node.expect_success("listdescriptors", json!([]));
    assert_eq!(descriptors["descriptors"].as_array().unwrap().len(), 8);
}

#[test]
fn passing_getwalletinfo_reports_the_fields() {
    let node = TestNode::new("info");
    node.expect_success("createwallet", json!(["w"]));
    let info = node.expect_success("getwalletinfo", json!([]));
    assert_eq!(info["walletname"], json!("w"));
    assert_eq!(info["walletversion"], json!(169_900));
    assert_eq!(info["keypoolsize"], json!(40));
    assert_eq!(info["keypoolsize_hd_internal"], json!(40));
    assert_eq!(info["private_keys_enabled"], json!(true));
    assert_eq!(info["descriptors"], json!(true));
    assert_eq!(
        info["flags"],
        json!(["last_hardened_xpub_cached", "descriptor_wallet"])
    );
    assert_eq!(info["lastprocessedblock"]["height"], json!(0));
    assert!(info.get("unlocked_until").is_none());
}

/// The chain left the last block of the wallet, and the wallet was not told yet: it says nothing of that block.
#[test]
fn derived_getwalletinfo_is_as_of_the_tip() {
    let node = TestNode::new("info-at-the-tip");
    node.expect_success("createwallet", json!(["w"]));
    confirmed_payments_to(&node, "w", &[70_000]);
    let height_told = || {
        let info = node.expect_success("getwalletinfo", json!([]));
        info["lastprocessedblock"]["height"].clone()
    };
    assert_eq!(height_told(), 1);

    node.context.chain.pop_active(OffChainStatus::ValidFork);

    assert_eq!(height_told(), 0);
}

#[test]
fn breaking_the_wallet_selection_gets_the_errors() {
    let node = TestNode::new("selection");
    assert_eq!(
        node.call("getnewaddress", json!([])),
        Err(error(
            RpcErrorCode::WalletNotFound,
            "No wallet is loaded. Load a wallet using loadwallet or create a new one with createwallet. (Note: A default wallet is no longer automatically created)"
        ))
    );
    node.expect_success("createwallet", json!(["a"]));
    node.expect_success("createwallet", json!(["b"]));
    assert_eq!(
        node.call("getnewaddress", json!([])),
        Err(error(
            RpcErrorCode::WalletNotSpecified,
            "Multiple wallets are loaded. Please select which wallet to use by requesting the RPC through the /wallet/<walletname> URI path."
        ))
    );
    assert_eq!(
        node.call_at(Some("c"), "getnewaddress", json!([])),
        Err(error(
            RpcErrorCode::WalletNotFound,
            "Requested wallet does not exist or is not loaded"
        ))
    );
    assert!(node.call_at(Some("b"), "getnewaddress", json!([])).is_ok());
}

#[test]
fn breaking_create_and_load_errors_are_as_expected() {
    let node = TestNode::new("create-load");
    node.expect_success("createwallet", json!(["w"]));
    let wallet_path = node.directory.join("wallets").join("w");
    assert_eq!(
        node.call("createwallet", json!(["w"])),
        Err(error(
            RpcErrorCode::WalletError,
            &format!(
                "Wallet file verification failed. Failed to create database path '{}'. Database already exists.",
                wallet_path.display()
            )
        ))
    );
    assert_eq!(
        node.call("loadwallet", json!(["w"])),
        Err(error(
            RpcErrorCode::WalletAlreadyLoaded,
            "Wallet \"w\" is already loaded."
        ))
    );
    let missing = node.directory.join("wallets").join("missing");
    assert_eq!(
        node.call("loadwallet", json!(["missing"])),
        Err(error(
            RpcErrorCode::WalletNotFound,
            &format!(
                "Wallet file verification failed. Failed to load database path '{}'. Path does not exist.",
                missing.display()
            )
        ))
    );
    assert_eq!(
        node.call("createwallet", json!([""])),
        Err(error(
            RpcErrorCode::InvalidParameter,
            "Wallet name cannot be empty"
        ))
    );
    assert_eq!(
        node.call(
            "createwallet",
            json!(["legacy", false, false, null, false, false])
        ),
        Err(error(
            RpcErrorCode::WalletError,
            "descriptors argument must be set to \"true\"; it is no longer possible to create a legacy wallet."
        ))
    );
}

#[test]
fn breaking_address_arguments_get_the_errors() {
    let node = TestNode::new("address-arguments");
    node.expect_success("createwallet", json!(["w"]));
    assert_eq!(
        node.call("getnewaddress", json!(["", "p2pk"])),
        Err(error(
            RpcErrorCode::InvalidAddressOrKey,
            "Unknown address type 'p2pk'"
        ))
    );
    assert_eq!(
        node.call("getnewaddress", json!(["*"])),
        Err(error(
            RpcErrorCode::WalletInvalidLabelName,
            "Invalid label name"
        ))
    );
    assert_eq!(
        node.call("keypoolrefill", json!([-1])),
        Err(error(
            RpcErrorCode::InvalidParameter,
            "Invalid parameter, expected valid size."
        ))
    );
    node.expect_success("createwallet", json!(["watch", true]));
    assert_eq!(
        node.call_at(Some("watch"), "getnewaddress", json!([])),
        Err(error(
            RpcErrorCode::WalletError,
            "Error: This wallet has no available keys"
        ))
    );
}

#[test]
fn breaking_passphrase_calls_get_the_errors() {
    let node = TestNode::new("passphrase-errors");
    node.expect_success("createwallet", json!(["w"]));
    assert_eq!(
        node.call("walletpassphrase", json!(["x", 10])),
        Err(error(
            RpcErrorCode::WalletWrongEncryptionState,
            "Error: running with an unencrypted wallet, but walletpassphrase was called."
        ))
    );
    assert_eq!(
        node.call("walletlock", json!([])),
        Err(error(
            RpcErrorCode::WalletWrongEncryptionState,
            "Error: running with an unencrypted wallet, but walletlock was called."
        ))
    );
    assert_eq!(
        node.call("encryptwallet", json!([""])),
        Err(error(
            RpcErrorCode::InvalidParameter,
            "passphrase cannot be empty"
        ))
    );
    node.expect_success("encryptwallet", json!(["secret"]));
    assert_eq!(
        node.call("walletpassphrase", json!(["wrong", 10])),
        Err(error(
            RpcErrorCode::WalletPassphraseIncorrect,
            "Error: The wallet passphrase entered was incorrect."
        ))
    );
    assert_eq!(
        node.call("walletpassphrase", json!(["secret", -1])),
        Err(error(
            RpcErrorCode::InvalidParameter,
            "Timeout cannot be negative."
        ))
    );
    assert_eq!(
        node.call("listdescriptors", json!([true])),
        Err(error(
            RpcErrorCode::WalletUnlockNeeded,
            "Error: Please enter the wallet passphrase with walletpassphrase first."
        ))
    );
    assert_eq!(
        node.call("encryptwallet", json!(["again"])),
        Err(error(
            RpcErrorCode::WalletWrongEncryptionState,
            "Error: running with an encrypted wallet, but encryptwallet was called."
        ))
    );
}

#[test]
fn neutral_a_reloaded_wallet_continues_where_it_stopped() {
    let node = TestNode::new("reload");
    node.expect_success("createwallet", json!(["w"]));
    let first = node.expect_success("getnewaddress", json!([]));
    let descriptors_before = node.expect_success("listdescriptors", json!([]));
    assert_eq!(node.expect_success("unloadwallet", json!(["w"])), json!({}));
    assert_eq!(node.expect_success("listwallets", json!([])), json!([]));
    node.expect_success("loadwallet", json!(["w"]));
    let second = node.expect_success("getnewaddress", json!([]));
    assert_ne!(first, second);
    let descriptors_after = node.expect_success("listdescriptors", json!([]));
    let before = &descriptors_before["descriptors"];
    let after = &descriptors_after["descriptors"];
    for (left, right) in before
        .as_array()
        .unwrap()
        .iter()
        .zip(after.as_array().unwrap())
    {
        assert_eq!(left["desc"], right["desc"]);
    }
    assert_eq!(
        node.expect_success("listwalletdir", json!([])),
        json!({"wallets": [{"name": "w", "warnings": []}]})
    );
}

#[test]
fn neutral_a_foreign_address_is_not_mine_and_has_no_origin() {
    let node = TestNode::new("foreign");
    node.expect_success("createwallet", json!(["w"]));
    let info = node.expect_success(
        "getaddressinfo",
        json!(["bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"]),
    );
    assert_eq!(info["ismine"], json!(false));
    assert_eq!(info["solvable"], json!(false));
    assert!(info.get("hdkeypath").is_none());
    assert_eq!(info["labels"], json!([]));
}

#[test]
fn inverse_encrypting_locking_and_unlocking_round_trips() {
    let node = TestNode::new("encrypt");
    node.expect_success("createwallet", json!(["w"]));
    let answer = node.expect_success("encryptwallet", json!(["secret"]));
    assert_eq!(
        answer,
        json!(
            "wallet encrypted; The keypool has been flushed and a new HD seed was generated. You need to make a new backup with the backupwallet RPC."
        )
    );
    // A new seed: eight more descriptors, the old ones inactive.
    assert_eq!(
        node.expect_success("listdescriptors", json!([]))["descriptors"]
            .as_array()
            .unwrap()
            .len(),
        16
    );
    let locked_address = node.expect_success("getnewaddress", json!([]));
    assert!(locked_address.as_str().unwrap().starts_with("bcrt1q"));
    node.expect_success("walletpassphrase", json!(["secret", 60]));
    let unlocked = node.expect_success("getwalletinfo", json!([]));
    assert!(unlocked["unlocked_until"].as_i64().unwrap() > 0);
    let private = node.expect_success("listdescriptors", json!([true]));
    assert!(
        private["descriptors"][0]["desc"]
            .as_str()
            .unwrap()
            .contains("tprv")
    );
    node.expect_success("walletpassphrasechange", json!(["secret", "other"]));
    node.expect_success("walletlock", json!([]));
    assert_eq!(
        node.expect_success("getwalletinfo", json!([]))["unlocked_until"],
        json!(0)
    );
    assert!(
        node.call("walletpassphrase", json!(["secret", 10]))
            .is_err()
    );
    node.expect_success("walletpassphrase", json!(["other", 10]));
}

#[test]
fn inverse_importing_a_descriptor_gives_its_addresses() {
    let node = TestNode::new("import");
    node.expect_success("createwallet", json!(["w", false, true]));
    let text = descriptor_with_private_key();
    let (body, _checksum) = text.split_once('#').unwrap();
    let request = json!([[{"desc": text, "timestamp": "now", "active": true, "range": [0, 4]}]]);
    assert_eq!(
        node.expect_success("importdescriptors", request),
        json!([{"success": true}])
    );
    let address = node.expect_success("getnewaddress", json!([]));
    let parsed = crate::wallet::descriptor::parse(
        &text,
        ChainName::Regtest,
        crate::wallet::descriptor::ChecksumRequirement::Required,
    )
    .unwrap();
    let (output, _) = parsed.descriptors[0]
        .expand(0, Some(&parsed.keys), None)
        .unwrap();
    let destination =
        crate::rpc::script_display::extract_destination(&output.script_pubkeys[0]).unwrap();
    assert_eq!(
        address,
        json!(crate::rpc::addresses::encode_destination(
            &destination,
            ChainName::Regtest
        ))
    );
    let missing_checksum = node.expect_success(
        "importdescriptors",
        json!([[{"desc": body, "timestamp": 0}]]),
    );
    assert_eq!(
        missing_checksum,
        json!([{"success": false, "error": {"code": -5, "message": "Missing checksum"}}])
    );
    assert_eq!(
        node.call("importdescriptors", json!([[{"desc": text}]])),
        Err(error(
            RpcErrorCode::TypeError,
            "Missing required timestamp field for key"
        ))
    );
}

/// The descriptor of BIP32's first test vector, with its private key and its checksum.
fn descriptor_with_private_key() -> String {
    let seed: Vec<u8> = (0_u8..16).collect();
    let master = crate::wallet::keys::extended::ExtendedPrivateKey::from_seed(&seed).unwrap();
    let body = format!(
        "wpkh({}/84h/1h/0h/0/*)",
        &*master.encode(ChainName::Regtest)
    );
    let checksum = crate::rpc::script_display::descriptor_checksum(&body);
    format!("{body}#{checksum}")
}

/// A descriptor given for the change no longer gives addresses to others: a payment to one would tell which change is the wallet's.
#[test]
fn inverse_a_descriptor_moved_to_the_change_gives_no_more_addresses() {
    let node = TestNode::new("import-internal");
    node.expect_success("createwallet", json!(["w", false, true]));
    let request = |is_internal: bool| {
        json!([[{
            "desc": descriptor_with_private_key(), "timestamp": "now", "active": true, "range": [0, 20], "internal": is_internal
        }]])
    };
    node.expect_success("importdescriptors", request(false));
    node.expect_success("getnewaddress", json!([]));

    let imported = node.expect_success("importdescriptors", request(true));

    assert_eq!(imported[0]["success"], json!(true));
    let info = node.expect_success("getwalletinfo", json!([]));
    assert_eq!(info["keypoolsize"], json!(0));
    let refusal = error(
        RpcErrorCode::WalletError,
        "Error: This wallet has no available keys",
    );
    assert_eq!(node.call("getnewaddress", json!([])), Err(refusal));
    node.expect_success("getrawchangeaddress", json!([]));
}

/// A node that holds the headers of two new blocks above the genesis block, and not the blocks.
fn node_without_its_blocks(name: &str, prune_mode: Option<PruneMode>) -> TestNode {
    let node = TestNode::new(name);
    learn_two_headers_without_blocks(&node, prune_mode);
    node.expect_success("createwallet", json!(["w", false, true]));
    node
}

fn learn_two_headers_without_blocks(node: &TestNode, prune_mode: Option<PruneMode>) {
    let now = u32::try_from(crate::rpc::methods::now_seconds()).unwrap();
    learn_two_headers_after(node, prune_mode, now);
}

fn learn_two_headers_after(node: &TestNode, prune_mode: Option<PruneMode>, time: u32) {
    let chain = &node.context.chain;
    chain.publish_prune_mode(prune_mode);
    for height in 1..=2 {
        let parent = chain.tip().unwrap();
        let mut header = parent.header;
        header.previous_block_hash = parent.block_hash;
        header.time = time + height;
        chain.push_active(ChainEntry {
            block_hash: header.block_hash(),
            header,
            height,
            ..parent
        });
    }
}

/// Loaded all the same, the wallet would show a balance that lacks what those blocks paid it.
#[test]
fn breaking_a_wallet_older_than_the_blocks_kept_is_not_loaded() {
    let node = TestNode::new("load-pruned");
    node.expect_success("createwallet", json!(["w"]));
    node.expect_success("unloadwallet", json!(["w"]));
    learn_two_headers_without_blocks(&node, Some(PruneMode::Manual));

    let answer = node.call("loadwallet", json!(["w"]));

    assert_eq!(
        answer,
        Err(error(
            RpcErrorCode::WalletError,
            &format!("Wallet loading failed. {BEYOND_PRUNED_DATA}")
        ))
    );
    assert_eq!(node.expect_success("listwallets", json!([])), json!([]));
}

/// Loaded with the node, before it knows its chain, the same wallet could not be refused: it gives
/// no address, whose coins it would never show.
#[test]
fn breaking_a_wallet_without_its_blocks_gives_no_address() {
    let node = TestNode::new("address-pruned");
    node.expect_success("createwallet", json!(["w"]));
    node.expect_success("unloadwallet", json!(["w"]));
    learn_two_headers_without_blocks(&node, Some(PruneMode::Manual));
    wallets_of(&node)
        .load_wallet("w", None, &|_wallet| Ok(()))
        .unwrap();
    let refusal = Err(error(RpcErrorCode::WalletError, BEYOND_PRUNED_DATA));

    assert_eq!(node.call("getnewaddress", json!([])), refusal);
    assert_eq!(node.call("getrawchangeaddress", json!([])), refusal);
    // Its keys can still be taken to a node that has the blocks.
    node.expect_success("listdescriptors", json!([true]));
}

/// Blocks a pruned node no longer has may have paid the descriptor: the import says so, with the time it was asked for.
#[test]
fn breaking_an_import_older_than_the_blocks_kept_is_no_success() {
    let node = node_without_its_blocks("import-pruned", Some(PruneMode::Manual));
    let request = json!([[{
        "desc": descriptor_with_private_key(), "timestamp": 0, "active": true, "range": [0, 4]
    }]]);

    let answer = node.expect_success("importdescriptors", request);

    let time = node.context.chain.tip().unwrap().header.time;
    assert_eq!(answer[0]["success"], json!(false));
    assert_eq!(answer[0]["error"]["code"], json!(-1));
    assert_eq!(
        answer[0]["error"]["message"],
        json!(format!(
            "Rescan failed for descriptor with timestamp 0. There was an error reading a block from time {time}, which is after or within 7200 seconds of key creation, and could contain transactions pertaining to the desc. As a result, transactions and coins using this desc may not appear in the wallet. This error could be caused by pruning or data corruption (see debug.log for details) and could be dealt with by downloading and rescanning the relevant blocks (see -reindex option and rescanblockchain RPC)."
        ))
    );
}

/// The blocks a node that prunes has connected and does not hold pay no key made now; those it should hold and does not
/// are a fault all the same.
#[test]
fn neutral_an_import_from_now_needs_none_of_the_blocks_pruned() {
    let pruned = node_without_its_blocks("import-now-pruned", Some(PruneMode::Manual));
    let damaged = node_without_its_blocks("import-now-damaged", None);
    let request = json!([[{
        "desc": descriptor_with_private_key(), "timestamp": "now", "active": true, "range": [0, 4]
    }]]);

    let imported = pruned.expect_success("importdescriptors", request.clone());
    let refused = damaged.expect_success("importdescriptors", request);

    assert_eq!(imported[0], json!({"success": true}));
    assert_eq!(refused[0]["success"], json!(false));
}

#[test]
fn breaking_a_rescan_of_blocks_not_held_says_why() {
    let pruned = node_without_its_blocks("rescan-pruned", Some(PruneMode::Manual));
    let damaged = node_without_its_blocks("rescan-damaged", None);

    assert_eq!(
        pruned.call("rescanblockchain", json!([1])),
        Err(error(
            RpcErrorCode::MiscError,
            "Can't rescan beyond pruned data. Use RPC call getblockchaininfo to determine your pruned height."
        ))
    );
    assert_eq!(
        damaged.call("rescanblockchain", json!([1])),
        Err(error(
            RpcErrorCode::MiscError,
            "Failed to rescan unavailable blocks, potentially caused by data corruption."
        ))
    );
}

/// A wallet of `node` opened for a minute, and the time it closes at.
fn wallet_open_for_a_minute(node: &TestNode) -> (Arc<LoadedWallet>, Duration) {
    node.expect_success("createwallet", json!(["w", false, false, "secret"]));
    node.expect_success("walletpassphrase", json!(["secret", 60]));
    let loaded = wallets_of(node).wallet("w").unwrap();
    let closes_at = loaded.lock().closes_at();
    (loaded, closes_at)
}

fn wallets_of(node: &TestNode) -> &Arc<WalletContext> {
    node.context.wallets.as_ref().unwrap()
}

/// The height from which the pruning of `node` leaves the blocks for its wallets, before and after a look at them.
fn heights_held(node: &TestNode) -> [Option<u32>; 2] {
    let chain = &node.context.chain;
    let wallets = wallets_of(node);
    hold_unread_blocks(wallets, chain);
    let before = chain.prune_lock();
    UnreadBlocksReader::new(Arc::clone(wallets), chain.clone()).read(OLD_BLOCK_TIME);
    [before, chain.prune_lock()]
}

#[test]
fn passing_a_wallet_holds_the_blocks_it_will_read_during_the_first_sync() {
    let node = TestNode::new("holds");
    learn_two_headers_after(&node, Some(PruneMode::Manual), OLD_BLOCK_TIME);
    node.expect_success("createwallet", json!(["w", false, true]));
    assert_eq!(heights_held(&node), [Some(0), Some(0)]);
}

/// The disk of the node would fill for a wallet that reads no further.
#[test]
fn breaking_a_wallet_whose_blocks_are_gone_holds_no_other() {
    let node = TestNode::new("holds-nothing");
    node.expect_success("createwallet", json!(["w", false, true]));
    learn_two_headers_after(&node, Some(PruneMode::Manual), OLD_BLOCK_TIME);
    assert_eq!(heights_held(&node), [Some(0), None]);
}

/// The blocks stay: the wallet reads them when it is asked something.
#[test]
fn neutral_a_node_that_does_not_prune_reads_nothing_ahead() {
    let node = TestNode::new("holds-all");
    node.expect_success("createwallet", json!(["w", false, true]));
    learn_two_headers_after(&node, None, OLD_BLOCK_TIME);
    assert_eq!(heights_held(&node), [Some(0), Some(0)]);
    let loaded = wallets_of(&node).wallets_in_turn().next().unwrap();
    assert_eq!(loaded.lock().last_block().unwrap().height, 0);
}

#[test]
fn inverse_at_the_tip_the_wallets_hold_nothing() {
    let node = node_without_its_blocks("holds-no-more", Some(PruneMode::Manual));
    assert_eq!(heights_held(&node), [Some(0), None]);
}

/// Two blocks above the genesis block, the last one of now, that `node` can read.
fn learn_two_blocks(node: &TestNode, prune_mode: Option<PruneMode>) {
    const ROOM_BYTES: u64 = 1 << 20;
    let chain = &node.context.chain;
    let kept = OldBlockStore::open(&node.directory.join("state"), ROOM_BYTES).unwrap();
    learn_two_headers_without_blocks(node, prune_mode);
    for height in 1..=2 {
        let block = Block {
            header: chain.active_at(height).unwrap().header,
            transactions: vec![coinbase(1, &foreign_script(), 50)],
        };
        let block_bytes = block.encode(TransactionEncoding::WithWitness);
        kept.keep(&block.header.block_hash(), &block_bytes).unwrap();
    }
    chain.set_old_blocks(Arc::new(kept));
}

/// The first sync ends while a wallet has yet to read its last blocks: let go of at that moment, they would be pruned, and what
/// they paid the wallet lost for it.
#[test]
fn breaking_the_end_of_the_first_sync_lets_go_of_no_block_that_a_wallet_has_yet_to_read() {
    let node = TestNode::new("holds-at-the-end");
    let chain = &node.context.chain;
    node.expect_success("createwallet", json!(["w", false, true]));
    hold_unread_blocks(wallets_of(&node), chain);
    let mut reader = UnreadBlocksReader::new(Arc::clone(wallets_of(&node)), chain.clone());
    learn_two_blocks(&node, Some(PruneMode::Manual));

    reader.read(OLD_BLOCK_TIME);

    let loaded = wallets_of(&node).wallet("w").unwrap();
    assert_eq!(loaded.lock().last_block().unwrap().height, 2);
    assert_eq!(chain.prune_lock(), None);
}

/// The two blocks that `node` knows, as its disk gives them, without their last `bytes_missing` bytes.
fn serve_two_blocks(node: &TestNode, bytes_missing: usize) {
    const ROOM_BYTES: u64 = 1 << 20;
    let chain = &node.context.chain;
    let directory = node.directory.join(format!("missing-{bytes_missing}"));
    let kept = OldBlockStore::open(&directory, ROOM_BYTES).unwrap();
    for height in 1..=2 {
        let block = Block {
            header: chain.active_at(height).unwrap().header,
            transactions: vec![coinbase(1, &foreign_script(), 50)],
        };
        let mut block_bytes = block.encode(TransactionEncoding::WithWitness);
        block_bytes.truncate(block_bytes.len() - bytes_missing);
        kept.keep(&block.header.block_hash(), &block_bytes).unwrap();
    }
    chain.set_old_blocks(Arc::new(kept));
}

/// A node at the end of its first sync, whose wallet `w` cannot read its two blocks: they are cut on the disk.
fn node_whose_wallet_cannot_read(name: &str) -> (TestNode, UnreadBlocksReader) {
    let node = TestNode::new(name);
    node.expect_success("createwallet", json!(["w", false, true]));
    let wallets = wallets_of(&node);
    hold_unread_blocks(wallets, &node.context.chain);
    let reader = UnreadBlocksReader::new(Arc::clone(wallets), node.context.chain.clone());
    learn_two_headers_without_blocks(&node, Some(PruneMode::Manual));
    serve_two_blocks(&node, 1);
    (node, reader)
}

/// The disk refused for a moment: let go of at once, the blocks would be deleted, and what they paid the wallet lost for it.
#[test]
fn breaking_a_wallet_that_cannot_read_for_a_moment_keeps_its_blocks() {
    let (node, mut reader) = node_whose_wallet_cannot_read("waited-for");
    let chain = &node.context.chain;

    reader.read(OLD_BLOCK_TIME);
    let held_meanwhile = chain.prune_lock();
    serve_two_blocks(&node, 0);
    reader.read(OLD_BLOCK_TIME + 1);

    assert_eq!(held_meanwhile, Some(0));
    let loaded = wallets_of(&node).wallet("w").unwrap();
    assert_eq!(loaded.lock().last_block().unwrap().height, 2);
    assert_eq!(chain.prune_lock(), None);
}

/// The disk of the node would fill, and its sync wait, for a wallet that reads no more.
#[test]
fn inverse_a_wallet_that_cannot_read_for_ten_minutes_is_waited_for_no_longer() {
    let (node, mut reader) = node_whose_wallet_cannot_read("given-up");
    let mut held_after = |seconds: u32| {
        reader.read(OLD_BLOCK_TIME + seconds);
        node.context.chain.prune_lock()
    };

    assert_eq!(held_after(0), Some(0));
    assert_eq!(held_after(599), Some(0));
    assert_eq!(held_after(600), None);
    assert_eq!(held_after(601), None);
}

/// More came to the wallet `w` of `node` than its box keeps, while a call held it.
fn overflow_the_box(node: &TestNode) {
    let too_many_bytes = usize::MAX;
    let paid = Arc::new(payment(&[], &[(foreign_script(), 9)]));
    let told = TimedNews {
        news: News::PaymentAdded(paid, too_many_bytes),
        told_at: OLD_BLOCK_TIME,
        node: Arc::new(NodeView {
            chain: node.context.chain.clone(),
            mempool: None,
        }),
    };
    let loaded = wallets_of(node).wallet("w").unwrap();
    assert!(!loaded.news().put(told), "the box kept it");
}

/// The blocks that it has yet to read would not go, and a moment later they would: it reads them first.
#[test]
fn passing_a_wallet_that_fell_behind_reads_what_it_missed_before_a_prune() {
    let node = node_without_its_blocks("prune-behind", Some(PruneMode::Manual));
    let chain = &node.context.chain;
    overflow_the_box(&node);
    UnreadBlocksReader::new(Arc::clone(wallets_of(&node)), chain.clone()).read(OLD_BLOCK_TIME);
    assert_eq!(chain.prune_lock(), Some(2));

    // Nobody prunes in this test: the call ends there.
    node.call("pruneblockchain", json!([1])).unwrap_err();

    assert_eq!(chain.prune_lock(), None);
}

/// The thread that looks at the wallets comes by every second: who asks for a prune does not wait for it.
#[test]
fn inverse_a_prune_asked_at_the_tip_finds_the_blocks_let_go() {
    let node = node_without_its_blocks("prune-at-the-tip", Some(PruneMode::Manual));
    let chain = &node.context.chain;
    hold_unread_blocks(wallets_of(&node), chain);

    let_go_of_the_blocks_read(wallets_of(&node), chain);

    assert_eq!(chain.prune_lock(), None);
}

/// Deleted, they would be lost for it.
#[test]
fn breaking_the_blocks_that_a_wallet_cannot_read_stay_when_a_prune_is_asked() {
    let node = TestNode::new("prune-unread");
    node.expect_success("createwallet", json!(["w", false, true]));
    learn_two_headers_without_blocks(&node, Some(PruneMode::Manual));
    let chain = &node.context.chain;
    hold_unread_blocks(wallets_of(&node), chain);

    let_go_of_the_blocks_read(wallets_of(&node), chain);

    assert_eq!(chain.prune_lock(), Some(0));
}

/// No call comes: the key is wiped all the same.
#[test]
fn passing_a_wallet_opened_for_a_time_closes_without_a_call() {
    let node = TestNode::new("relock");
    let (loaded, closes_at) = wallet_open_for_a_minute(&node);

    relock_what_expired(wallets_of(&node), closes_at);

    assert!(loaded.lock().is_locked());
}

#[test]
fn breaking_the_keys_are_refused_once_the_time_is_up() {
    let node = TestNode::new("relock-refused");
    let (_, closes_at) = wallet_open_for_a_minute(&node);

    relock_what_expired(wallets_of(&node), closes_at);

    assert_eq!(
        node.call("listdescriptors", json!([true])),
        Err(error(
            RpcErrorCode::WalletUnlockNeeded,
            "Error: Please enter the wallet passphrase with walletpassphrase first."
        ))
    );
}

#[test]
fn neutral_a_wallet_stays_open_until_its_time_is_up() {
    let node = TestNode::new("relock-early");
    let (loaded, closes_at) = wallet_open_for_a_minute(&node);

    let just_before = closes_at.saturating_sub(Duration::from_millis(1));
    relock_what_expired(wallets_of(&node), just_before);

    assert!(!loaded.lock().is_locked());
}

/// Its owner gave the passphrase again, for longer: the first time no longer counts.
#[test]
fn inverse_a_wallet_opened_again_closes_at_the_later_time() {
    let node = TestNode::new("relock-again");
    let (loaded, first_time) = wallet_open_for_a_minute(&node);
    node.expect_success("walletpassphrase", json!(["secret", 600]));

    relock_what_expired(wallets_of(&node), first_time);
    let is_locked_at_first = loaded.lock().is_locked();
    relock_what_expired(wallets_of(&node), first_time + Duration::from_secs(600));

    assert!(!is_locked_at_first);
    assert!(loaded.lock().is_locked());
}

/// The time counts from the moment the wallet is open, to the fraction of a second: neither what its key takes to compute nor the second that has
/// begun is taken from it.
#[test]
fn derived_a_wallet_opened_for_a_second_stays_open_for_a_whole_one() {
    let node = TestNode::new("relock-second");
    node.expect_success("createwallet", json!(["w", false, false, "secret"]));
    let loaded = wallets_of(&node).wallet("w").unwrap();
    for _ in 0..5 {
        node.expect_success("walletpassphrase", json!(["secret", 1]));
        let opened_at = since_1970();

        let is_open_for = loaded.lock().closes_at().saturating_sub(opened_at);

        assert!(is_open_for > Duration::from_millis(900), "{is_open_for:?}");
        assert!(is_open_for <= Duration::from_secs(1), "{is_open_for:?}");
        std::thread::sleep(Duration::from_millis(130));
    }
}

/// Closed half-way, the wallet could not make the addresses that the rest of the blocks paid.
#[test]
fn derived_a_rescan_keeps_the_wallet_open_to_its_end() {
    let node = TestNode::new("relock-rescan");
    let (loaded, closes_at) = wallet_open_for_a_minute(&node);
    let rescan = loaded.rescan().reserve().unwrap();

    relock_what_expired(wallets_of(&node), closes_at);
    let is_locked_under_the_rescan = loaded.lock().is_locked();
    drop(rescan);
    relock_what_expired(wallets_of(&node), closes_at);

    assert!(!is_locked_under_the_rescan);
    assert!(loaded.lock().is_locked());
}

/// The keys must stay open as long as a rescan may need them.
#[test]
fn breaking_the_keys_are_not_locked_under_a_rescan() {
    let node = TestNode::new("rescan-keys");
    node.expect_success("createwallet", json!(["w", false, false, "secret"]));
    let wallets = node.context.wallets.as_ref().unwrap();
    let loaded = wallets.wallet("w").unwrap();
    let rescan = loaded.rescan().reserve().unwrap();
    let refusal_before = |action: &str| {
        Err(error(
            RpcErrorCode::WalletError,
            &format!(
                "Error: the wallet is currently being used to rescan the blockchain for related transactions. Please call `abortrescan` before {action}."
            ),
        ))
    };

    assert_eq!(
        node.call("walletlock", json!([])),
        refusal_before("locking the wallet")
    );
    assert_eq!(
        node.call("walletpassphrasechange", json!(["secret", "other"])),
        refusal_before("changing the passphrase")
    );
    assert_eq!(
        node.call("rescanblockchain", json!([])),
        Err(error(
            RpcErrorCode::WalletError,
            "Wallet is currently rescanning. Abort existing rescan or wait."
        ))
    );
    let info = node.expect_success("getwalletinfo", json!([]));
    assert_eq!(info["scanning"], json!({"duration": 0, "progress": 0}));

    drop(rescan);
    node.expect_success("walletlock", json!([]));
}

#[test]
fn derived_getaddressinfo_describes_a_wallet_address() {
    let node = TestNode::new("address-info");
    node.expect_success("createwallet", json!(["w"]));
    let address = node.expect_success("getnewaddress", json!(["rent"]));
    let info = node.expect_success("getaddressinfo", json!([address]));
    assert_eq!(info["ismine"], json!(true));
    assert_eq!(info["solvable"], json!(true));
    let desc = info["desc"].as_str().unwrap();
    assert!(desc.starts_with("wpkh(["), "{desc}");
    assert!(desc.contains("/84h/1h/0h/0/0]"), "{desc}");
    assert!(
        info["parent_desc"]
            .as_str()
            .unwrap()
            .contains("/84h/1h/0h]tpub")
    );
    assert_eq!(info["hdkeypath"], json!("m/84h/1h/0h/0/0"));
    assert_eq!(info["ischange"], json!(false));
    assert_eq!(info["labels"], json!(["rent"]));
    // serde_json sorts keys: the order is read from the node's own text.
    let text = node.call_text("getaddressinfo", json!([address]));
    let order = [
        "address",
        "scriptPubKey",
        "ismine",
        "solvable",
        "desc",
        "parent_desc",
        "iswatchonly",
        "isscript",
        "iswitness",
        "witness_version",
        "witness_program",
        "pubkey",
        "ischange",
        "timestamp",
        "hdkeypath",
        "hdseedid",
        "hdmasterfingerprint",
        "labels",
    ];
    let positions: Vec<usize> = order
        .iter()
        .map(|key| text.find(&format!("\"{key}\":")).unwrap())
        .collect();
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]), "{text}");
    let change = node.expect_success("getrawchangeaddress", json!(["p2sh-segwit"]));
    let change_info = node.expect_success("getaddressinfo", json!([change]));
    assert_eq!(change_info["ischange"], json!(true));
    assert_eq!(change_info["script"], json!("witness_v0_keyhash"));
    assert!(change_info["embedded"]["pubkey"].is_string());
}

#[test]
fn derived_the_wallet_methods_are_method_not_found_without_wallets() {
    let context = RpcContext::for_tests();
    let call = RpcCall {
        call_id: None,
        method: "getnewaddress".to_owned(),
        params: json!([]),
        version: JsonRpcVersion::Legacy,
    };
    assert_eq!(
        MethodTable::standard().execute(&context, &call),
        Err(error(RpcErrorCode::MethodNotFound, "Method not found"))
    );
}

/// Seconds since 1970 for the transactions the tests hand to a wallet.
const TEST_NOW_SECONDS: u32 = 1_800_000_000;

/// Puts a payment of `amount_sats` to a new address of wallet `name` in its mempool view, as the
/// node's mempool event would; returns the address and the transaction.
fn mempool_payment_to(
    node: &TestNode,
    name: &str,
    amount_sats: i64,
) -> (String, bitcoin2050_primitives::Transaction) {
    let address = node.expect_success("getnewaddress", json!([]));
    let address = address.as_str().unwrap().to_owned();
    let destination =
        crate::rpc::addresses::decode_destination(&address, ChainName::Regtest).unwrap();
    let incoming = payment(&[], &[(destination.script_pubkey(), amount_sats)]);
    let wallets = node.context.wallets.as_ref().unwrap();
    let loaded = wallets.wallet(name).unwrap();
    loaded
        .lock()
        .transaction_added_to_mempool(&incoming, TEST_NOW_SECONDS)
        .unwrap();
    (address, incoming)
}

#[test]
fn passing_a_mempool_payment_is_pending_balance_and_an_unsafe_unspent_coin() {
    let node = TestNode::new("unspent");
    node.expect_success("createwallet", json!(["w"]));
    let (address, incoming) = mempool_payment_to(&node, "w", 150_000);

    let balances = node.expect_success("getbalances", json!([]));
    let unspent = node.expect_success("listunspent", json!([0]));

    assert_eq!(balances["mine"]["trusted"], json!(0.0));
    assert_eq!(balances["mine"]["untrusted_pending"], json!(0.0015));
    let entries = unspent.as_array().unwrap();
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(
        entry["txid"],
        json!(incoming.txid().as_hash().to_display_hex())
    );
    assert_eq!(entry["vout"], json!(0));
    assert_eq!(entry["address"], json!(address));
    assert_eq!(entry["label"], json!(""));
    assert_eq!(entry["amount"], json!(0.0015));
    assert_eq!(entry["confirmations"], json!(0));
    assert_eq!(entry["spendable"], json!(true));
    assert_eq!(entry["solvable"], json!(true));
    assert!(entry["desc"].as_str().unwrap().starts_with("wpkh(["));
    assert_eq!(entry["safe"], json!(false));
    assert_eq!(
        node.expect_success("listunspent", json!([])),
        json!([]),
        "listunspent counts one confirmation by default"
    );
}

/// Each call of `cases` fails with exactly its error.
fn assert_errors(node: &TestNode, cases: Vec<(&str, Value, RpcError)>) {
    for (method, params, expected) in cases {
        assert_eq!(
            node.call(method, params.clone()).unwrap_err(),
            expected,
            "{method} {params}"
        );
    }
}

#[test]
fn breaking_getbalance_arguments_get_the_errors() {
    let node = TestNode::new("balance-errors");
    node.expect_success("createwallet", json!(["w"]));
    let cases = vec![
        (
            "getbalance",
            json!(["x"]),
            error(
                RpcErrorCode::MethodDeprecated,
                "dummy first argument must be excluded or set to \"*\".",
            ),
        ),
        (
            "getbalance",
            json!(["*", 0, true, true]),
            error(
                RpcErrorCode::WalletError,
                "wallet does not have the \"avoid reuse\" feature enabled",
            ),
        ),
    ];
    assert_errors(&node, cases);
}

#[test]
fn breaking_lockunspent_arguments_get_the_errors() {
    let node = TestNode::new("lock-errors");
    node.expect_success("createwallet", json!(["w"]));
    let cases = vec![
        (
            "lockunspent",
            json!([false, [{"txid": "00".repeat(32), "vout": 0}]]),
            error(
                RpcErrorCode::InvalidParameter,
                "Invalid parameter, unknown transaction",
            ),
        ),
        (
            "lockunspent",
            json!([false, [{"txid": "ab", "vout": 0}]]),
            error(
                RpcErrorCode::InvalidParameter,
                "txid must be of length 64 (not 2, for 'ab')",
            ),
        ),
        (
            "lockunspent",
            json!([false, [{"vout": 0}]]),
            error(RpcErrorCode::TypeError, "Missing txid"),
        ),
    ];
    assert_errors(&node, cases);
}

#[test]
fn breaking_listunspent_arguments_get_the_errors() {
    let node = TestNode::new("unspent-errors");
    node.expect_success("createwallet", json!(["w"]));
    let address = node.expect_success("getnewaddress", json!([]));
    let address = address.as_str().unwrap();
    let cases = vec![
        (
            "listunspent",
            json!([1, 9_999_999, ["notanaddress"]]),
            error(
                RpcErrorCode::InvalidAddressOrKey,
                "Invalid Bitcoin address: notanaddress",
            ),
        ),
        (
            "listunspent",
            json!([1, 9_999_999, [address, address]]),
            error(
                RpcErrorCode::InvalidParameter,
                &format!("Invalid parameter, duplicated address: {address}"),
            ),
        ),
        (
            "listunspent",
            json!([1, 9_999_999, [], true, {"foo": 1}]),
            error(RpcErrorCode::TypeError, "Unexpected key foo"),
        ),
    ];
    assert_errors(&node, cases);
}

#[test]
fn neutral_a_new_wallet_has_nothing_and_the_star_dummy_changes_nothing() {
    let node = TestNode::new("empty-balance");
    node.expect_success("createwallet", json!(["w"]));

    assert_eq!(node.call_text("getbalance", json!([])), "0.00000000");
    assert_eq!(node.call_text("getbalance", json!(["*", 1])), "0.00000000");
    let balances = node.expect_success("getbalances", json!([]));
    assert_eq!(
        balances["mine"],
        json!({"trusted": 0.0, "untrusted_pending": 0.0, "immature": 0.0, "nonmempool": 0.0})
    );
    assert_eq!(balances["lastprocessedblock"]["height"], json!(0));
    assert_eq!(node.expect_success("listunspent", json!([0])), json!([]));
    assert_eq!(node.expect_success("listlockunspent", json!([])), json!([]));
}

#[test]
fn inverse_locking_then_unlocking_takes_the_coin_out_and_back() {
    let node = TestNode::new("lock-unlock");
    node.expect_success("createwallet", json!(["w"]));
    let (_address, incoming) = mempool_payment_to(&node, "w", 40_000);
    let coin = json!([{"txid": incoming.txid().as_hash().to_display_hex(), "vout": 0}]);

    assert_eq!(
        node.expect_success("lockunspent", json!([false, coin.clone()])),
        json!(true)
    );
    assert_eq!(node.expect_success("listlockunspent", json!([])), coin);
    assert_eq!(node.expect_success("listunspent", json!([0])), json!([]));
    assert_eq!(
        node.call("lockunspent", json!([false, coin.clone()]))
            .unwrap_err(),
        error(
            RpcErrorCode::InvalidParameter,
            "Invalid parameter, output already locked"
        )
    );

    assert_eq!(
        node.expect_success("lockunspent", json!([true])),
        json!(true)
    );
    assert_eq!(node.expect_success("listlockunspent", json!([])), json!([]));
    assert_eq!(
        node.expect_success("listunspent", json!([0]))
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn derived_a_listunspent_entry_has_its_members_in_order() {
    let node = TestNode::new("unspent-order");
    node.expect_success("createwallet", json!(["w"]));
    mempool_payment_to(&node, "w", 40_000);

    let text = node.call_text("listunspent", json!([0]));

    let members = [
        "\"txid\"",
        "\"vout\"",
        "\"address\"",
        "\"label\"",
        "\"scriptPubKey\"",
        "\"amount\"",
        "\"confirmations\"",
        "\"spendable\"",
        "\"solvable\"",
        "\"desc\"",
        "\"parent_descs\"",
        "\"safe\"",
    ];
    let positions: Vec<usize> = members
        .iter()
        .map(|member| {
            text.find(member)
                .unwrap_or_else(|| panic!("{member} in {text}"))
        })
        .collect();
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]), "{text}");
}

#[test]
fn passing_gettransaction_describes_a_mempool_payment() {
    let node = TestNode::new("gettransaction");
    node.expect_success("createwallet", json!(["w"]));
    let (address, incoming) = mempool_payment_to(&node, "w", 120_000);
    let txid = incoming.txid().as_hash().to_display_hex();

    let described = node.expect_success("gettransaction", json!([txid]));

    assert_eq!(described["amount"], json!(0.0012));
    assert!(described.get("fee").is_none(), "not funded by the wallet");
    assert_eq!(described["confirmations"], json!(0));
    assert_eq!(described["trusted"], json!(false));
    assert_eq!(described["txid"], json!(txid));
    assert_eq!(described["walletconflicts"], json!([]));
    assert_eq!(described["time"], json!(TEST_NOW_SECONDS));
    let details = described["details"].as_array().unwrap();
    assert_eq!(details.len(), 1);
    assert_eq!(details[0]["category"], json!("receive"));
    assert_eq!(details[0]["address"], json!(address));
    assert_eq!(details[0]["amount"], json!(0.0012));
    assert_eq!(details[0]["abandoned"], json!(false));
    assert!(described["hex"].as_str().unwrap().starts_with("02000000"));
    assert_eq!(described["lastprocessedblock"]["height"], json!(0));
}

#[test]
fn breaking_history_arguments_get_the_errors() {
    let node = TestNode::new("history-errors");
    node.expect_success("createwallet", json!(["w"]));
    let (_address, incoming) = mempool_payment_to(&node, "w", 10_000);
    let in_mempool = incoming.txid().as_hash().to_display_hex();
    let unknown = "11".repeat(32);
    let cases = vec![
        (
            "gettransaction",
            json!([unknown]),
            error(
                RpcErrorCode::InvalidAddressOrKey,
                "Invalid or non-wallet transaction id",
            ),
        ),
        (
            "abandontransaction",
            json!([unknown]),
            error(
                RpcErrorCode::InvalidAddressOrKey,
                "Invalid or non-wallet transaction id",
            ),
        ),
        (
            "abandontransaction",
            json!([in_mempool]),
            error(
                RpcErrorCode::InvalidAddressOrKey,
                "Transaction not eligible for abandonment",
            ),
        ),
        (
            "listtransactions",
            json!(["*", -1]),
            error(RpcErrorCode::InvalidParameter, "Negative count"),
        ),
        (
            "listtransactions",
            json!(["*", 10, -1]),
            error(RpcErrorCode::InvalidParameter, "Negative from"),
        ),
        (
            "listtransactions",
            json!([""]),
            error(
                RpcErrorCode::InvalidParameter,
                "Label argument must be a valid label name or \"*\".",
            ),
        ),
    ];
    assert_errors(&node, cases);
}

#[test]
fn neutral_a_new_wallet_lists_no_transaction() {
    let node = TestNode::new("history-empty");
    node.expect_success("createwallet", json!(["w"]));

    assert_eq!(
        node.expect_success("listtransactions", json!([])),
        json!([])
    );
    assert_eq!(
        node.expect_success("listtransactions", json!(["*", 5, 3])),
        json!([])
    );
}

#[test]
fn inverse_listtransactions_pages_run_oldest_to_newest_and_skip_from_the_newest() {
    let node = TestNode::new("history-pages");
    node.expect_success("createwallet", json!(["w"]));
    let mut txids = Vec::new();
    for amount_sats in [1_000, 2_000, 3_000] {
        let (_address, incoming) = mempool_payment_to(&node, "w", amount_sats);
        txids.push(json!(incoming.txid().as_hash().to_display_hex()));
    }

    let all = node.expect_success("listtransactions", json!([]));
    let skipping_newest = node.expect_success("listtransactions", json!(["*", 2, 1]));

    let listed = |entries: &Value| -> Vec<Value> {
        entries
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["txid"].clone())
            .collect()
    };
    assert_eq!(listed(&all), txids);
    assert_eq!(listed(&skipping_newest), txids[..2].to_vec());
}

#[test]
fn derived_a_listtransactions_entry_has_its_members_in_order() {
    let node = TestNode::new("history-order");
    node.expect_success("createwallet", json!(["w"]));
    mempool_payment_to(&node, "w", 7_000);

    let text = node.call_text("listtransactions", json!([]));

    let members = [
        "\"address\"",
        "\"parent_descs\"",
        "\"category\"",
        "\"amount\"",
        "\"label\"",
        "\"vout\"",
        "\"abandoned\"",
        "\"confirmations\"",
        "\"trusted\"",
        "\"txid\"",
        "\"wtxid\"",
        "\"alternate_wtxids\"",
        "\"walletconflicts\"",
        "\"mempoolconflicts\"",
        "\"time\"",
        "\"timereceived\"",
    ];
    let positions: Vec<usize> = members
        .iter()
        .map(|member| {
            text.find(member)
                .unwrap_or_else(|| panic!("{member} in {text}"))
        })
        .collect();
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]), "{text}");
}

/// Publishes block 1 on the test chain, paying wallet `name` each of `amounts_sats` to a new
/// address of its, and connects it to the wallet; returns the payments.
fn confirmed_payments_to(
    node: &TestNode,
    name: &str,
    amounts_sats: &[i64],
) -> Vec<bitcoin2050_primitives::Transaction> {
    use crate::chain_work::ChainWork;
    use crate::services::chain_view::{ChainEntry, ChainPlace};
    use crate::wallet::model::sync::{BlockDate, BlockFacts};
    use crate::wallet::model::test_support::{coinbase, foreign_script, payment};

    let mut payments = Vec::new();
    for amount_sats in amounts_sats {
        let address = node.expect_success("getnewaddress", json!([]));
        let destination = crate::rpc::addresses::decode_destination(
            address.as_str().unwrap(),
            ChainName::Regtest,
        )
        .unwrap();
        payments.push(payment(&[], &[(destination.script_pubkey(), *amount_sats)]));
    }
    let genesis = node.context.chain.tip().unwrap();
    let mut header = genesis.header;
    header.previous_block_hash = genesis.block_hash;
    header.time = genesis.header.time + 600;
    let entry = ChainEntry {
        block_hash: header.block_hash(),
        header,
        height: 1,
        chain_work: ChainWork::of_bits(header.bits),
        transaction_count: 1 + u32::try_from(payments.len()).unwrap(),
        block_position: None,
        undo_position: None,
        place: ChainPlace::Active,
    };
    node.context.chain.push_active(entry);
    let mut transactions = vec![coinbase(1, &foreign_script(), 5_000_000_000)];
    transactions.extend(payments.iter().cloned());
    let facts = BlockFacts {
        block_hash: entry.block_hash,
        height: 1,
        previous_hash: genesis.block_hash,
        date: BlockDate::Joining {
            time_seconds: header.time,
        },
        transactions: &transactions,
    };
    let wallets = node.context.wallets.as_ref().unwrap();
    wallets
        .wallet(name)
        .unwrap()
        .lock()
        .block_connected(&facts, TEST_NOW_SECONDS)
        .unwrap();
    payments
}

/// The regtest address of the tests' foreign script, which no wallet owns.
fn foreign_address() -> String {
    let script = foreign_script();
    let destination = crate::rpc::script_display::extract_destination(&script).unwrap();
    crate::rpc::addresses::encode_destination(&destination, ChainName::Regtest)
}

#[test]
fn passing_sendtoaddress_builds_signs_and_keeps_the_payment() {
    let foreign = foreign_address();
    let node = TestNode::new("send");
    node.expect_success("createwallet", json!(["w"]));
    confirmed_payments_to(&node, "w", &[200_000]);

    let txid = node.expect_success(
        "sendtoaddress",
        json!([
            foreign, 0.0005, "rent", "landlord", false, true, null, null, null, 2
        ]),
    );

    let txid = txid.as_str().unwrap().to_owned();
    assert_eq!(txid.len(), 64);
    let described = node.expect_success("gettransaction", json!([txid, null, true]));
    let fee = described["fee"].as_f64().unwrap();
    assert!(fee < 0.0, "a fee is shown negative: {fee}");
    assert!((described["amount"].as_f64().unwrap() + 0.0005).abs() < 1e-12);
    assert_eq!(described["comment"], json!("rent"));
    assert_eq!(described["to"], json!("landlord"));
    let details = described["details"].as_array().unwrap();
    assert_eq!(details.len(), 1);
    assert_eq!(details[0]["category"], json!("send"));
    assert_eq!(details[0]["address"], json!(foreign));
    let outputs = described["decoded"]["vout"].as_array().unwrap();
    assert_eq!(outputs.len(), 2, "the payment and the change");
    assert_eq!(
        outputs
            .iter()
            .filter(|output| output["ischange"] == json!(true))
            .count(),
        1
    );
}

/// `sendtoaddress`'s positional parameters: the address and amount, then the fee parameters
/// `conf_target`, `estimate_mode` and `fee_rate` (in sat/vB).
fn send_to(address: &str, amount_btc: f64, fee: [Value; 3]) -> Value {
    let [conf_target, estimate_mode, fee_rate] = fee;
    json!([
        address,
        amount_btc,
        null,
        null,
        null,
        null,
        conf_target,
        estimate_mode,
        null,
        fee_rate
    ])
}

#[test]
fn breaking_sendtoaddress_arguments_get_the_errors() {
    let foreign = foreign_address();
    let node = TestNode::new("send-errors");
    node.expect_success("createwallet", json!(["w"]));
    confirmed_payments_to(&node, "w", &[20_000]);
    let at_two_sats = [Value::Null, Value::Null, json!(2)];
    let cases = vec![
        (
            "sendtoaddress",
            send_to("notanaddress", 0.001, at_two_sats.clone()),
            error(
                RpcErrorCode::InvalidAddressOrKey,
                "Invalid Bitcoin address: notanaddress",
            ),
        ),
        (
            "sendtoaddress",
            send_to(&foreign, 0.001, [json!(6), Value::Null, json!(2)]),
            error(
                RpcErrorCode::InvalidParameter,
                "Cannot specify both conf_target and fee_rate. Please provide either a confirmation target in blocks for automatic fee estimation, or an explicit fee rate.",
            ),
        ),
        (
            "sendtoaddress",
            send_to(
                &foreign,
                0.001,
                [Value::Null, json!("economical"), json!(2)],
            ),
            error(
                RpcErrorCode::InvalidParameter,
                "Cannot specify both estimate_mode and fee_rate",
            ),
        ),
        (
            "sendtoaddress",
            send_to(&foreign, 0.001, [Value::Null, json!("fast"), Value::Null]),
            error(
                RpcErrorCode::InvalidParameter,
                "Invalid estimate_mode parameter, must be one of: \"unset\", \"economical\", \"conservative\"",
            ),
        ),
        (
            "sendtoaddress",
            send_to(&foreign, 1.0, at_two_sats),
            error(RpcErrorCode::WalletInsufficientFunds, "Insufficient funds"),
        ),
    ];
    assert_errors(&node, cases);
}

#[test]
fn breaking_sendmany_arguments_get_the_errors() {
    let node = TestNode::new("sendmany-errors");
    let foreign = foreign_address();
    node.expect_success("createwallet", json!(["w"]));
    confirmed_payments_to(&node, "w", &[20_000]);
    let cases = vec![
        (
            "sendmany",
            json!(["x", {foreign.as_str(): 0.001}]),
            error(
                RpcErrorCode::InvalidParameter,
                "Dummy value must be set to \"\"",
            ),
        ),
        (
            "sendmany",
            json!(["", {foreign.as_str(): 0.0001}, null, null, [3], null, null, null, 2]),
            error(
                RpcErrorCode::InvalidParameter,
                "Invalid parameter 'subtract fee from output', position too large: 3",
            ),
        ),
    ];
    assert_errors(&node, cases);
}

#[test]
fn neutral_verbose_adds_the_fee_reason_and_changes_nothing_else() {
    let foreign = foreign_address();
    let node = TestNode::new("send-verbose");
    node.expect_success("createwallet", json!(["w"]));
    confirmed_payments_to(&node, "w", &[200_000]);

    let answer = node.expect_success(
        "sendtoaddress",
        json!([
            foreign, 0.0005, null, null, null, null, null, null, null, 2, true
        ]),
    );

    assert_eq!(answer["txid"].as_str().unwrap().len(), 64);
    assert_eq!(answer["fee_reason"], json!("User Specified Fee"));
    assert!(
        node.expect_success("gettransaction", json!([answer["txid"]]))
            .get("comment")
            .is_none()
    );
}

#[test]
fn inverse_a_recipient_that_pays_the_fee_receives_the_amount_less_the_fee() {
    let foreign = foreign_address();
    let node = TestNode::new("send-sffo");
    node.expect_success("createwallet", json!(["w"]));
    confirmed_payments_to(&node, "w", &[200_000]);

    let txid = node.expect_success(
        "sendmany",
        json!(["", {foreign.as_str(): 0.001}, null, null, [foreign.as_str()], null, null, null, 2]),
    );

    let described = node.expect_success("gettransaction", json!([txid, null, true]));
    let fee_sats = (described["fee"].as_f64().unwrap() * -1e8).round();
    let paid = described["decoded"]["vout"]
        .as_array()
        .unwrap()
        .iter()
        .find(|output| output["scriptPubKey"]["address"] == json!(foreign))
        .map(|output| (output["value"].as_f64().unwrap() * 1e8).round())
        .unwrap();
    assert!(
        (paid - (100_000.0 - fee_sats)).abs() < 0.5,
        "{paid} {fee_sats}"
    );
}

#[test]
fn derived_sendmanys_fee_positions_follow_the_requests_order_of_addresses() {
    let foreign = foreign_address();
    let node = TestNode::new("send-order");
    node.expect_success("createwallet", json!(["w"]));
    confirmed_payments_to(&node, "w", &[500_000]);
    // "zz" sorts after "bcrt1": a sorted reading would make position 0 the foreign address.
    let second = node.expect_success("getnewaddress", json!(["zz"]));
    let second = second.as_str().unwrap().to_owned();
    let amounts: Value =
        serde_json::from_str(&format!("{{\"{second}\": 0.001, \"{foreign}\": 0.002}}")).unwrap();

    let txid = node.expect_success(
        "sendmany",
        json!(["", amounts, null, null, [0], null, null, null, 2]),
    );

    let described = node.expect_success("gettransaction", json!([txid, null, true]));
    let paid_to = |address: &str| {
        described["decoded"]["vout"]
            .as_array()
            .unwrap()
            .iter()
            .find(|output| output["scriptPubKey"]["address"] == json!(address))
            .map(|output| (output["value"].as_f64().unwrap() * 1e8).round())
            .unwrap()
    };
    assert!(
        paid_to(&second) < 100_000.0,
        "the first address of the request pays the fee"
    );
    assert!((paid_to(&foreign) - 200_000.0).abs() < 0.5);
}

/// A block of 2017, when the wallets of these tests are made years later.
const OLD_BLOCK_TIME: u32 = 1_500_000_000;

/// Whether the node of `node` writes the next block, of time `block_time`, even far from the tip.
fn is_block_wanted(node: &TestNode, block_time: u32) -> bool {
    let wanted = node.context.chain.blocks_wanted();
    wanted.hold_still().takes_block_of(block_time)
}

/// No old block pays a key made today: a node far from the tip writes none for the wallet, and writes those of today.
#[test]
fn neutral_a_new_wallet_wants_no_old_block() {
    let node = TestNode::new("wants-new");
    node.expect_success("createwallet", json!(["w"]));
    assert!(!is_block_wanted(&node, OLD_BLOCK_TIME));
    let now = u32::try_from(crate::rpc::methods::now_seconds()).unwrap();
    assert!(is_block_wanted(&node, now));
}

/// A wallet without a key reads every block: it may be given any key later.
#[test]
fn inverse_a_blank_wallet_wants_every_block() {
    let node = TestNode::new("wants-blank");
    assert!(!is_block_wanted(&node, OLD_BLOCK_TIME));
    node.expect_success("createwallet", json!(["w", false, true]));
    assert!(is_block_wanted(&node, 0));
}

#[test]
fn derived_old_keys_imported_want_the_blocks_from_their_time() {
    let other = TestNode::new("wants-imported-source");
    other.expect_success("createwallet", json!(["source"]));
    let listed = other.expect_success("listdescriptors", json!([]));
    let watched = &listed["descriptors"][0]["desc"];

    let keyed = TestNode::new("wants-imported");
    keyed.expect_success("createwallet", json!(["w"]));
    assert!(!is_block_wanted(&keyed, OLD_BLOCK_TIME));
    let request = json!([[{"desc": watched, "timestamp": OLD_BLOCK_TIME}]]);
    // Refused or not by a wallet that holds private keys, the blocks were asked for first.
    keyed.call("importdescriptors", request).unwrap();

    assert!(is_block_wanted(&keyed, OLD_BLOCK_TIME));
}

/// The wallets loaded with the node are asked before its first block is connected.
#[test]
fn passing_the_wallets_of_the_start_want_the_blocks_of_their_keys() {
    let node = TestNode::new("wants-start");
    node.expect_success("createwallet", json!(["w", false, true]));
    let after_a_restart =
        crate::services::chain_view::PublishedChain::new(ChainName::Regtest, None);
    let wallets = node.context.wallets.as_ref().unwrap();
    crate::wallet::launch::want_blocks_of_loaded_wallets(wallets, &after_a_restart);
    assert!(after_a_restart.blocks_wanted().is_time_reached());
}
