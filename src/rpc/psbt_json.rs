//! A PSBT as `decodepsbt` shows it, each field in the order the network's software writes it.

use crate::chain::ChainName;
use crate::psbt::records::EXTENDED_KEY_VERSION_BYTES;
use crate::psbt::{
    GlobalKey, KeyPaths, ModifiableFlags, MusigParticipants, MusigSession, NO_LEAF,
    ProprietaryFields, Psbt, PsbtInput, PsbtOutput, PsbtVersion, TaprootKeyPaths, UnknownFields,
};
use crate::rpc::amount::MAX_MONEY_SATS;
use crate::rpc::json::{Json, JsonObject, hex_string};
use crate::rpc::script_display::{SighashDecoding, script_to_asm, sighash_name, solve};
use crate::rpc::transaction_json::{TransactionDetail, script_pubkey_json, transaction_json};
use crate::wallet::descriptor::KeyOrigin;
use crate::wallet::keys::extended::ExtendedPublicKey;
use crate::wallet::keys::path::HardenedMarker;

fn hex(bytes: &[u8]) -> Json {
    Json::String(hex_string(bytes))
}

fn count(length: usize) -> Json {
    Json::unsigned(u64::try_from(length).unwrap_or(u64::MAX))
}

/// `psbt` as JSON.
#[must_use]
pub fn psbt_json(psbt: &Psbt, chain: ChainName) -> Json {
    let mut object = JsonObject::new();
    if psbt.version == PsbtVersion::Zero
        && let Ok(transaction) = psbt.unsigned_transaction()
    {
        let shown = transaction_json(&transaction, None, TransactionDetail::Details, chain);
        object.push("tx", Json::Object(shown));
    }
    let global_keys = psbt.global_keys.iter().map(|key| global_key(key, chain));
    object.push("global_xpubs", Json::Array(global_keys.collect()));
    if psbt.version == PsbtVersion::Two {
        push_transaction_fields(&mut object, psbt);
    }
    object.push(
        "psbt_version",
        Json::unsigned(u64::from(psbt.version.number())),
    );
    object.push("proprietary", proprietary(&psbt.proprietary));
    object.push("unknown", unknown(&psbt.unknown));
    let inputs = psbt
        .inputs
        .iter()
        .map(|input| input_json(input, psbt.version, chain));
    object.push("inputs", Json::Array(inputs.collect()));
    let outputs = psbt
        .outputs
        .iter()
        .map(|output| output_json(output, psbt.version, chain));
    object.push("outputs", Json::Array(outputs.collect()));
    if let Some(fee_sats) = fee_sats(psbt) {
        object.push("fee", Json::amount(fee_sats));
    }
    Json::Object(object)
}

fn push_transaction_fields(object: &mut JsonObject, psbt: &Psbt) {
    let version = u32::from_ne_bytes(psbt.transaction_version.to_ne_bytes());
    object.push("tx_version", Json::unsigned(u64::from(version)));
    if let Some(lock_time) = psbt.fallback_lock_time {
        object.push("fallback_locktime", Json::unsigned(u64::from(lock_time)));
    }
    object.push("input_count", count(psbt.inputs.len()));
    object.push("output_count", count(psbt.outputs.len()));
    if let Some(flags) = psbt.modifiable {
        for (name, flag) in [
            ("inputs_modifiable", ModifiableFlags::INPUTS),
            ("outputs_modifiable", ModifiableFlags::OUTPUTS),
            ("has_sighash_single", ModifiableFlags::HAS_SIGHASH_SINGLE),
        ] {
            object.push(name, Json::Bool(flags.has(flag)));
        }
    }
}

fn global_key(key: &GlobalKey, chain: ChainName) -> Json {
    let unversioned = key
        .serialized
        .get(EXTENDED_KEY_VERSION_BYTES..)
        .unwrap_or(&[]);
    let mut object = JsonObject::new();
    // Written with the prefix of the chain, whatever the signer's was.
    let text = ExtendedPublicKey::from_unversioned_bytes(unversioned)
        .map_or_else(String::new, |extended| extended.encode(chain));
    object.push("xpub", Json::String(text));
    push_origin(&mut object, &key.origin);
    Json::Object(object)
}

fn push_origin(object: &mut JsonObject, origin: &KeyOrigin) {
    object.push("master_fingerprint", hex(&origin.fingerprint));
    object.push(
        "path",
        Json::String(origin.path.to_master_path(HardenedMarker::Letter)),
    );
}

fn proprietary(fields: &ProprietaryFields) -> Json {
    let mut shown = Vec::with_capacity(fields.len());
    for (key, field) in fields {
        let mut object = JsonObject::new();
        object.push("identifier", hex(&field.identifier));
        object.push("subtype", Json::unsigned(field.subtype));
        object.push("key", hex(key));
        object.push("value", hex(&field.value));
        shown.push(Json::Object(object));
    }
    Json::Array(shown)
}

fn unknown(fields: &UnknownFields) -> Json {
    let mut object = JsonObject::new();
    for (key, value) in fields {
        object.push(&hex_string(key), hex(value));
    }
    Json::Object(object)
}

/// A redeem or witness script, without an address: it has none of its own.
fn script_json(script: &[u8]) -> Json {
    let mut object = JsonObject::new();
    let asm = script_to_asm(script, SighashDecoding::Never);
    object.push("asm", Json::String(asm));
    object.push("hex", hex(script));
    object.push("type", Json::string(solve(script).name()));
    Json::Object(object)
}

fn push_script(object: &mut JsonObject, name: &str, script: &[u8]) {
    if !script.is_empty() {
        object.push(name, script_json(script));
    }
}

fn push_key_paths(object: &mut JsonObject, paths: &KeyPaths) {
    if paths.is_empty() {
        return;
    }
    let mut shown = Vec::with_capacity(paths.len());
    for (public_key, origin) in paths {
        let mut path = JsonObject::new();
        path.push("pubkey", hex(public_key));
        push_origin(&mut path, origin);
        shown.push(Json::Object(path));
    }
    object.push("bip32_derivs", Json::Array(shown));
}

fn push_taproot_key_paths(object: &mut JsonObject, paths: &TaprootKeyPaths) {
    if paths.is_empty() {
        return;
    }
    let mut shown = Vec::with_capacity(paths.len());
    for (key, (leaf_hashes, origin)) in paths {
        let mut path = JsonObject::new();
        path.push("pubkey", hex(key));
        push_origin(&mut path, origin);
        let hashes = leaf_hashes.iter().map(|leaf_hash| hex(leaf_hash));
        path.push("leaf_hashes", Json::Array(hashes.collect()));
        shown.push(Json::Object(path));
    }
    object.push("taproot_bip32_derivs", Json::Array(shown));
}

fn push_participants(object: &mut JsonObject, participants: &MusigParticipants) {
    if participants.is_empty() {
        return;
    }
    let mut shown = Vec::with_capacity(participants.len());
    for (aggregate, members) in participants {
        let mut group = JsonObject::new();
        group.push("aggregate_pubkey", hex(aggregate));
        let members = members.iter().map(|member| hex(member));
        group.push("participant_pubkeys", Json::Array(members.collect()));
        shown.push(Json::Object(group));
    }
    object.push("musig2_participant_pubkeys", Json::Array(shown));
}

fn push_own_fields(
    object: &mut JsonObject,
    proprietary_fields: &ProprietaryFields,
    unknown_fields: &UnknownFields,
) {
    if !proprietary_fields.is_empty() {
        object.push("proprietary", proprietary(proprietary_fields));
    }
    if !unknown_fields.is_empty() {
        object.push("unknown", unknown(unknown_fields));
    }
}

fn input_json(input: &PsbtInput, version: PsbtVersion, chain: ChainName) -> Json {
    let mut object = JsonObject::new();
    push_coins(&mut object, input, chain);
    push_signing_fields(&mut object, input);
    if version == PsbtVersion::Two {
        push_version_2_fields(&mut object, input);
    }
    push_taproot_fields(&mut object, input);
    push_participants(&mut object, &input.musig_participants);
    push_musig_fields(&mut object, input);
    push_own_fields(&mut object, &input.proprietary, &input.unknown);
    Json::Object(object)
}

fn push_coins(object: &mut JsonObject, input: &PsbtInput, chain: ChainName) {
    if let Some(output) = &input.witness_utxo {
        let mut coin = JsonObject::new();
        coin.push("amount", Json::amount(output.value.0));
        coin.push(
            "scriptPubKey",
            script_pubkey_json(&output.script_pubkey, chain),
        );
        object.push("witness_utxo", Json::Object(coin));
    }
    if let Some(transaction) = &input.previous_transaction {
        let shown = transaction_json(transaction, None, TransactionDetail::Details, chain);
        object.push("non_witness_utxo", Json::Object(shown));
    }
}

fn push_signing_fields(object: &mut JsonObject, input: &PsbtInput) {
    if !input.partial_signatures.is_empty() {
        let mut signatures = JsonObject::new();
        for (public_key, signature) in input.partial_signatures.values() {
            signatures.push(&hex_string(public_key), hex(signature));
        }
        object.push("partial_signatures", Json::Object(signatures));
    }
    if let Some(sighash_type) = input.sighash_type {
        object.push("sighash", Json::string(sighash_name(sighash_type)));
    }
    push_script(object, "redeem_script", &input.redeem_script);
    push_script(object, "witness_script", &input.witness_script);
    push_key_paths(object, &input.key_paths);
    if !input.final_script_sig.is_empty() {
        let mut script_sig = JsonObject::new();
        let asm = script_to_asm(&input.final_script_sig, SighashDecoding::Attempt);
        script_sig.push("asm", Json::String(asm));
        script_sig.push("hex", hex(&input.final_script_sig));
        object.push("final_scriptSig", Json::Object(script_sig));
    }
    if !input.final_witness.is_empty() {
        let elements = input.final_witness.iter().map(|element| hex(element));
        object.push("final_scriptwitness", Json::Array(elements.collect()));
    }
    for (name, preimages) in [
        ("ripemd160_preimages", &input.preimages.ripemd160),
        ("sha256_preimages", &input.preimages.sha256),
        ("hash160_preimages", &input.preimages.hash160),
        ("hash256_preimages", &input.preimages.hash256),
    ] {
        if !preimages.is_empty() {
            object.push(name, unknown(preimages));
        }
    }
}

fn push_version_2_fields(object: &mut JsonObject, input: &PsbtInput) {
    let previous_output = &input.previous_output;
    object.push(
        "previous_txid",
        Json::string(&previous_output.txid.as_hash().to_display_hex()),
    );
    object.push(
        "previous_vout",
        Json::unsigned(u64::from(previous_output.output_index)),
    );
    for (name, value) in [
        ("sequence", input.sequence),
        ("time_locktime", input.required_time),
        ("height_locktime", input.required_height),
    ] {
        if let Some(value) = value {
            object.push(name, Json::unsigned(u64::from(value)));
        }
    }
}

fn push_taproot_fields(object: &mut JsonObject, input: &PsbtInput) {
    if !input.taproot_key_signature.is_empty() {
        object.push("taproot_key_path_sig", hex(&input.taproot_key_signature));
    }
    if !input.taproot_script_signatures.is_empty() {
        let mut signatures = Vec::new();
        for ((key, leaf_hash), signature) in &input.taproot_script_signatures {
            let mut shown = JsonObject::new();
            shown.push("pubkey", hex(key));
            shown.push("leaf_hash", hex(leaf_hash));
            shown.push("sig", hex(signature));
            signatures.push(Json::Object(shown));
        }
        object.push("taproot_script_path_sigs", Json::Array(signatures));
    }
    if !input.taproot_leaf_scripts.is_empty() {
        let mut scripts = Vec::new();
        for ((script, leaf_version), control_blocks) in &input.taproot_leaf_scripts {
            let mut shown = JsonObject::new();
            shown.push("script", hex(script));
            shown.push("leaf_ver", Json::unsigned(u64::from(*leaf_version)));
            let blocks = control_blocks.iter().map(|block| hex(&block.0));
            shown.push("control_blocks", Json::Array(blocks.collect()));
            scripts.push(Json::Object(shown));
        }
        object.push("taproot_scripts", Json::Array(scripts));
    }
    push_taproot_key_paths(object, &input.taproot_key_paths);
    if let Some(internal_key) = &input.taproot_internal_key {
        object.push("taproot_internal_key", hex(internal_key));
    }
    if let Some(merkle_root) = &input.taproot_merkle_root {
        object.push("taproot_merkle_root", hex(merkle_root));
    }
}

/// What a participant gave in a session: its key, the aggregate one, the leaf if there is one.
fn session_entry(participant: &[u8; 33], (aggregate, leaf_hash): &MusigSession) -> JsonObject {
    let mut entry = JsonObject::new();
    entry.push("participant_pubkey", hex(participant));
    entry.push("aggregate_pubkey", hex(aggregate));
    if *leaf_hash != NO_LEAF {
        entry.push("leaf_hash", hex(leaf_hash));
    }
    entry
}

fn push_musig_fields(object: &mut JsonObject, input: &PsbtInput) {
    let mut nonces_shown = Vec::new();
    for (session, nonces) in &input.musig_public_nonces {
        for (participant, nonce) in nonces {
            let mut entry = session_entry(participant, session);
            entry.push("pubnonce", hex(nonce));
            nonces_shown.push(Json::Object(entry));
        }
    }
    if !nonces_shown.is_empty() {
        object.push("musig2_pubnonces", Json::Array(nonces_shown));
    }
    let mut signatures_shown = Vec::new();
    for (session, signatures) in &input.musig_partial_signatures {
        for (participant, signature) in signatures {
            let mut entry = session_entry(participant, session);
            // A scalar shown as the hashes are.
            entry.push("partial_sig", hex(signature));
            signatures_shown.push(Json::Object(entry));
        }
    }
    if !signatures_shown.is_empty() {
        object.push("musig2_partial_sigs", Json::Array(signatures_shown));
    }
}

fn output_json(output: &PsbtOutput, version: PsbtVersion, chain: ChainName) -> Json {
    let mut object = JsonObject::new();
    push_script(&mut object, "redeem_script", &output.redeem_script);
    push_script(&mut object, "witness_script", &output.witness_script);
    push_key_paths(&mut object, &output.key_paths);
    if version == PsbtVersion::Two {
        object.push("amount", Json::amount(output.amount_sats));
        let script = script_pubkey_json(&output.script_pubkey, chain);
        object.push("script", script);
    }
    if let Some(internal_key) = &output.taproot_internal_key {
        object.push("taproot_internal_key", hex(internal_key));
    }
    if !output.taproot_tree.is_empty() {
        let mut leaves = Vec::with_capacity(output.taproot_tree.len());
        for leaf in &output.taproot_tree {
            let mut shown = JsonObject::new();
            shown.push("depth", Json::unsigned(u64::from(leaf.depth)));
            shown.push("leaf_ver", Json::unsigned(u64::from(leaf.leaf_version)));
            shown.push("script", hex(&leaf.script));
            leaves.push(Json::Object(shown));
        }
        object.push("taproot_tree", Json::Array(leaves));
    }
    push_taproot_key_paths(&mut object, &output.taproot_key_paths);
    push_participants(&mut object, &output.musig_participants);
    push_own_fields(&mut object, &output.proprietary, &output.unknown);
    Json::Object(object)
}

/// What the inputs leave of the outputs, when every coin is known and every sum is money.
fn fee_sats(psbt: &Psbt) -> Option<i64> {
    let mut input_sats: i64 = 0;
    for input in &psbt.inputs {
        let spent = input.spent_output()?;
        input_sats = money_sum(input_sats, spent.value.0)?;
    }
    let mut output_sats: i64 = 0;
    for output in &psbt.outputs {
        output_sats = money_sum(output_sats, output.amount_sats)?;
    }
    Some(input_sats.saturating_sub(output_sats))
}

/// The sum, `None` when it or what is added is no amount of money.
pub(crate) fn money_sum(total_sats: i64, added_sats: i64) -> Option<i64> {
    let money = 0..=MAX_MONEY_SATS;
    let sum_sats = total_sats.checked_add(added_sats)?;
    (money.contains(&added_sats) && money.contains(&sum_sats)).then_some(sum_sats)
}
