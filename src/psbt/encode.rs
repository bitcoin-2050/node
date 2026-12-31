//! A PSBT written, each map in the order the network's software writes it: two programs that know the
//! same things write the same bytes.

use bitcoin2050_primitives::{TransactionEncoding, TransactionOutput};

use super::records::{MAGIC, end_map, global, input, output, write_record, write_whole_record};
use super::{
    ConflictingLockTimes, KeyPaths, MusigParticipants, MusigSession, NO_LEAF, ProprietaryFields,
    Psbt, PsbtInput, PsbtOutput, PsbtVersion, TaprootKeyPaths, UnknownFields,
};
use crate::rpc::json::base64_string;
use crate::wallet::descriptor::KeyOrigin;
use crate::wallet::serialize::{write_compact_size, write_var_bytes};

impl Psbt {
    /// Its Base64 text.
    ///
    /// # Errors
    ///
    /// [`ConflictingLockTimes`]: a version 0 holds the whole transaction, which then does not
    /// exist.
    pub(crate) fn to_base64(&self) -> Result<String, ConflictingLockTimes> {
        Ok(base64_string(&self.encode()?))
    }

    /// Its bytes.
    ///
    /// # Errors
    ///
    /// Those of [`Psbt::to_base64`].
    pub fn encode(&self) -> Result<Vec<u8>, ConflictingLockTimes> {
        let mut out = MAGIC.to_vec();
        self.write_global_map(&mut out)?;
        for input in &self.inputs {
            write_input(&mut out, input, self.version);
        }
        for output in &self.outputs {
            write_output(&mut out, output, self.version);
        }
        Ok(out)
    }

    fn write_global_map(&self, out: &mut Vec<u8>) -> Result<(), ConflictingLockTimes> {
        if self.version == PsbtVersion::Zero {
            let transaction = self.unsigned_transaction()?;
            let bytes = transaction.encode(TransactionEncoding::WithoutWitness);
            write_record(out, global::UNSIGNED_TRANSACTION, &[], &bytes);
        }
        for key in &self.global_keys {
            let origin = origin_bytes(&key.origin);
            write_record(out, global::EXTENDED_KEY, &key.serialized, &origin);
        }
        if self.version == PsbtVersion::Two {
            self.write_transaction_fields(out);
            let version = self.version.number().to_le_bytes();
            write_record(out, global::VERSION, &[], &version);
        }
        write_proprietary(out, &self.proprietary);
        write_unknown(out, &self.unknown);
        end_map(out);
        Ok(())
    }

    /// What version 2 says of the transaction instead of holding it.
    fn write_transaction_fields(&self, out: &mut Vec<u8>) {
        let version = self.transaction_version.to_le_bytes();
        write_record(out, global::TRANSACTION_VERSION, &[], &version);
        if let Some(lock_time) = self.fallback_lock_time {
            let lock_time = lock_time.to_le_bytes();
            write_record(out, global::FALLBACK_LOCK_TIME, &[], &lock_time);
        }
        let count = |length: usize| {
            let mut value = Vec::new();
            write_compact_size(&mut value, length);
            value
        };
        write_record(out, global::INPUT_COUNT, &[], &count(self.inputs.len()));
        write_record(out, global::OUTPUT_COUNT, &[], &count(self.outputs.len()));
        if let Some(flags) = self.modifiable {
            write_record(out, global::MODIFIABLE, &[], &[flags.0]);
        }
    }
}

/// A fingerprint, then the steps of the path.
fn origin_bytes(origin: &KeyOrigin) -> Vec<u8> {
    let mut bytes = origin.fingerprint.to_vec();
    for step in origin.path.steps() {
        bytes.extend_from_slice(&step.encoded().to_le_bytes());
    }
    bytes
}

fn write_proprietary(out: &mut Vec<u8>, fields: &ProprietaryFields) {
    for (key, field) in fields {
        write_whole_record(out, key, &field.value);
    }
}

fn write_unknown(out: &mut Vec<u8>, fields: &UnknownFields) {
    for (key, value) in fields {
        write_whole_record(out, key, value);
    }
}

fn write_script(out: &mut Vec<u8>, kind: u8, script: &[u8]) {
    if !script.is_empty() {
        write_record(out, kind, &[], script);
    }
}

fn write_key_paths(out: &mut Vec<u8>, kind: u8, paths: &KeyPaths) {
    for (public_key, origin) in paths {
        write_record(out, kind, public_key, &origin_bytes(origin));
    }
}

fn write_taproot_key_paths(out: &mut Vec<u8>, kind: u8, paths: &TaprootKeyPaths) {
    for (key, (leaf_hashes, origin)) in paths {
        let mut value = Vec::new();
        write_compact_size(&mut value, leaf_hashes.len());
        for leaf_hash in leaf_hashes {
            value.extend_from_slice(leaf_hash);
        }
        value.extend_from_slice(&origin_bytes(origin));
        write_record(out, kind, key, &value);
    }
}

fn write_musig_participants(out: &mut Vec<u8>, kind: u8, participants: &MusigParticipants) {
    for (aggregate, members) in participants {
        write_record(out, kind, aggregate, &members.concat());
    }
}

fn output_bytes(output: &TransactionOutput) -> Vec<u8> {
    let mut bytes = output.value.0.to_le_bytes().to_vec();
    write_var_bytes(&mut bytes, &output.script_pubkey);
    bytes
}

fn write_input(out: &mut Vec<u8>, input: &PsbtInput, version: PsbtVersion) {
    if let Some(transaction) = &input.previous_transaction {
        let bytes = transaction.encode(TransactionEncoding::WithoutWitness);
        write_record(out, input::PREVIOUS_TRANSACTION, &[], &bytes);
    }
    if let Some(output) = &input.witness_utxo {
        write_record(out, input::WITNESS_UTXO, &[], &output_bytes(output));
    }
    // Once the scripts are final, what led to them is of no use.
    if !input.is_final() {
        write_signing_fields(out, input);
        write_taproot_fields(out, input);
        write_musig_fields(out, input);
    }
    write_script(out, input::FINAL_SCRIPT_SIG, &input.final_script_sig);
    if !input.final_witness.is_empty() {
        let mut stack = Vec::new();
        write_compact_size(&mut stack, input.final_witness.len());
        for element in &input.final_witness {
            write_var_bytes(&mut stack, element);
        }
        write_record(out, input::FINAL_WITNESS, &[], &stack);
    }
    if version == PsbtVersion::Two {
        write_version_2_fields(out, input);
    }
    write_proprietary(out, &input.proprietary);
    write_unknown(out, &input.unknown);
    end_map(out);
}

fn write_signing_fields(out: &mut Vec<u8>, input: &PsbtInput) {
    for (public_key, signature) in input.partial_signatures.values() {
        write_record(out, input::PARTIAL_SIGNATURE, public_key, signature);
    }
    if let Some(sighash_type) = input.sighash_type {
        let value = sighash_type.to_le_bytes();
        write_record(out, input::SIGHASH_TYPE, &[], &value);
    }
    write_script(out, input::REDEEM_SCRIPT, &input.redeem_script);
    write_script(out, input::WITNESS_SCRIPT, &input.witness_script);
    write_key_paths(out, input::KEY_PATH, &input.key_paths);
    for (kind, preimages) in [
        (input::RIPEMD160, &input.preimages.ripemd160),
        (input::SHA256, &input.preimages.sha256),
        (input::HASH160, &input.preimages.hash160),
        (input::HASH256, &input.preimages.hash256),
    ] {
        for (hash, preimage) in preimages {
            write_record(out, kind, hash, preimage);
        }
    }
}

fn write_taproot_fields(out: &mut Vec<u8>, input: &PsbtInput) {
    if !input.taproot_key_signature.is_empty() {
        let signature = &input.taproot_key_signature;
        write_record(out, input::TAPROOT_KEY_SIGNATURE, &[], signature);
    }
    for ((key, leaf_hash), signature) in &input.taproot_script_signatures {
        let place = [*key, *leaf_hash].concat();
        write_record(out, input::TAPROOT_SCRIPT_SIGNATURE, &place, signature);
    }
    for ((script, leaf_version), control_blocks) in &input.taproot_leaf_scripts {
        let mut value = script.clone();
        value.push(*leaf_version);
        for control_block in control_blocks {
            write_record(out, input::TAPROOT_LEAF_SCRIPT, &control_block.0, &value);
        }
    }
    write_taproot_key_paths(out, input::TAPROOT_KEY_PATH, &input.taproot_key_paths);
    if let Some(internal_key) = &input.taproot_internal_key {
        write_record(out, input::TAPROOT_INTERNAL_KEY, &[], internal_key);
    }
    if let Some(merkle_root) = &input.taproot_merkle_root {
        write_record(out, input::TAPROOT_MERKLE_ROOT, &[], merkle_root);
    }
}

fn write_musig_fields(out: &mut Vec<u8>, input: &PsbtInput) {
    write_musig_participants(out, input::MUSIG_PARTICIPANTS, &input.musig_participants);
    for (session, nonces) in &input.musig_public_nonces {
        for (participant, nonce) in nonces {
            let key = session_key(participant, session);
            write_record(out, input::MUSIG_PUBLIC_NONCE, &key, nonce);
        }
    }
    for (session, signatures) in &input.musig_partial_signatures {
        for (participant, signature) in signatures {
            let key = session_key(participant, session);
            write_record(out, input::MUSIG_PARTIAL_SIGNATURE, &key, signature);
        }
    }
}

/// The participant, the aggregate key, then the leaf if there is one.
fn session_key(participant: &[u8; 33], (aggregate, leaf_hash): &MusigSession) -> Vec<u8> {
    let mut key = participant.to_vec();
    key.extend_from_slice(aggregate);
    if *leaf_hash != NO_LEAF {
        key.extend_from_slice(leaf_hash);
    }
    key
}

fn write_version_2_fields(out: &mut Vec<u8>, input: &PsbtInput) {
    let previous_output = &input.previous_output;
    let txid = previous_output.txid.as_hash().as_bytes();
    write_record(out, input::PREVIOUS_TXID, &[], txid);
    let output_index = previous_output.output_index.to_le_bytes();
    write_record(out, input::OUTPUT_INDEX, &[], &output_index);
    for (kind, value) in [
        (input::SEQUENCE, input.sequence),
        (input::REQUIRED_TIME, input.required_time),
        (input::REQUIRED_HEIGHT, input.required_height),
    ] {
        if let Some(value) = value {
            write_record(out, kind, &[], &value.to_le_bytes());
        }
    }
}

fn write_output(out: &mut Vec<u8>, output: &PsbtOutput, version: PsbtVersion) {
    write_script(out, output::REDEEM_SCRIPT, &output.redeem_script);
    write_script(out, output::WITNESS_SCRIPT, &output.witness_script);
    write_key_paths(out, output::KEY_PATH, &output.key_paths);
    if version == PsbtVersion::Two {
        let amount = output.amount_sats.to_le_bytes();
        write_record(out, output::AMOUNT, &[], &amount);
        write_record(out, output::SCRIPT, &[], &output.script_pubkey);
    }
    write_proprietary(out, &output.proprietary);
    if let Some(internal_key) = &output.taproot_internal_key {
        write_record(out, output::TAPROOT_INTERNAL_KEY, &[], internal_key);
    }
    if !output.taproot_tree.is_empty() {
        let mut tree = Vec::new();
        for leaf in &output.taproot_tree {
            tree.push(leaf.depth);
            tree.push(leaf.leaf_version);
            write_var_bytes(&mut tree, &leaf.script);
        }
        write_record(out, output::TAPROOT_TREE, &[], &tree);
    }
    write_taproot_key_paths(out, output::TAPROOT_KEY_PATH, &output.taproot_key_paths);
    write_musig_participants(out, output::MUSIG_PARTICIPANTS, &output.musig_participants);
    write_unknown(out, &output.unknown);
    end_map(out);
}
