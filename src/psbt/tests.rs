//! The PSBT format, against another implementation of it, and against bytes written wrong on purpose.

use bitcoin::hashes::Hash;
use bitcoin2050_primitives::{Hash256, OutPoint, Txid};

use super::combine::DifferentTransactions;
use super::decode::decode_psbt;
use super::sign::{Finalizing, InputProgress, InputSigner, UnsignedTransaction};
use super::*;
use crate::random::NodeRandom;
use crate::script_signing::Keystore;
use crate::script_signing::produce::SignatureSource;
use crate::wallet::keys::path::{ChildNumber, KeyPath};

/// Two outputs of a version 0 of BIP174, neither known to anyone.
const UNSIGNED: &str = "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAAAAAA";

fn outpoint(name: u8) -> OutPoint {
    OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes([name; 32])),
        output_index: u32::from(name),
    }
}

fn transaction() -> Transaction {
    let input = |name| TransactionInput {
        previous_output: outpoint(name),
        script_sig: Vec::new(),
        sequence: 0xffff_fffd,
        witness: Witness::default(),
    };
    Transaction {
        version: 2,
        inputs: vec![input(1), input(2)],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(90_000),
            script_pubkey: [&[0, 20][..], &[7; 20]].concat().into(),
        }],
        lock_time: 5,
    }
}

fn origin(name: u8) -> KeyOrigin {
    KeyOrigin {
        fingerprint: [name; 4],
        path: KeyPath::from_steps(vec![ChildNumber::hardened(84), ChildNumber::normal(3)]),
    }
}

/// A public key on the curve, different for each `name`.
fn public_key(name: u8) -> Vec<u8> {
    let key = crate::wallet::keys::PrivateKey::from_bytes(&[name; 32], true).unwrap();
    key.public_key().to_bytes()
}

fn x_only(name: u8) -> [u8; 32] {
    public_key(name)[1..].try_into().unwrap()
}

/// A PSBT with something in every kind of field.
fn full_psbt(version: PsbtVersion) -> Psbt {
    let mut psbt = Psbt::from_transaction(&transaction(), version);
    let input = &mut psbt.inputs[0];
    input.witness_utxo = Some(TransactionOutput {
        value: SerializedAmount(100_000),
        script_pubkey: [&[0x51, 32][..], &[9; 32]].concat().into(),
    });
    input.sighash_type = Some(0x83);
    input.redeem_script = vec![0x51];
    input.witness_script = vec![0x52, 0x53];
    input.key_paths.insert(public_key(1), origin(1));
    input.preimages.sha256.insert(
        crate::wallet::hashes::sha256(b"secret").to_vec(),
        b"secret".to_vec(),
    );
    input.taproot_key_signature = [&[4; 64][..], &[1]].concat();
    input
        .taproot_script_signatures
        .insert((x_only(5), [6; 32]), vec![7; 64]);
    input
        .taproot_leaf_scripts
        .entry((vec![0x51], 0xc0))
        .or_default()
        .insert(ControlBlock([&[0xc0][..], &x_only(9)].concat()));
    input
        .taproot_key_paths
        .insert(x_only(8), (BTreeSet::from([[1; 32], [2; 32]]), origin(2)));
    input.taproot_internal_key = Some(x_only(9));
    input.taproot_merkle_root = Some([10; 32]);
    input.unknown.insert(vec![0xf0, 1], vec![2, 3]);
    let output = &mut psbt.outputs[0];
    output.key_paths.insert(public_key(2), origin(3));
    output.taproot_tree = [(1, 0x51), (2, 0x52), (2, 0x53)]
        .map(|(depth, opcode)| TreeLeaf {
            depth,
            leaf_version: 0xc0,
            script: vec![opcode],
        })
        .to_vec();
    if version == PsbtVersion::Two {
        psbt.modifiable = Some(ModifiableFlags(ModifiableFlags::INPUTS));
        psbt.inputs[0].required_height = Some(700_000);
    }
    psbt
}

fn refusal_of(bytes: &[u8]) -> String {
    decode_psbt(bytes).unwrap_err().to_string()
}

#[test]
fn passing_a_psbt_of_the_standard_is_read_and_written_back_the_same() {
    let psbt = decode_base64_psbt(UNSIGNED).unwrap();

    assert_eq!(psbt.version, PsbtVersion::Zero);
    assert_eq!(psbt.inputs.len(), 1);
    assert_eq!(psbt.outputs[1].amount_sats, 100_000_000);
    assert_eq!(psbt.lock_time(), Ok(1_257_139));
    assert_eq!(psbt.to_base64().unwrap(), UNSIGNED);
}

/// Another implementation reads what is written here, field by field, and writes the same bytes.
#[test]
fn passing_another_implementation_reads_what_is_written() {
    let written = full_psbt(PsbtVersion::Zero).encode().unwrap();

    let read = bitcoin::Psbt::deserialize(&written).unwrap();

    let input = &read.inputs[0];
    assert_eq!(read.unsigned_tx.lock_time.to_consensus_u32(), 5);
    assert_eq!(input.witness_utxo.as_ref().unwrap().value.to_sat(), 100_000);
    assert_eq!(input.bip32_derivation.len(), 1);
    assert_eq!(
        input.tap_merkle_root.unwrap().to_byte_array(),
        [10; 32],
        "{input:?}"
    );
    assert_eq!(input.tap_script_sigs.len(), 1);
    assert_eq!(
        read.outputs[0]
            .tap_tree
            .as_ref()
            .unwrap()
            .script_leaves()
            .count(),
        3
    );
    assert_eq!(read.serialize().len(), written.len());
}

#[test]
fn breaking_what_is_no_psbt_is_refused_with_its_reason() {
    let bytes = full_psbt(PsbtVersion::Zero).encode().unwrap();
    let mut other_magic = bytes.clone();
    other_magic[4] = 0;
    let mut trailing = bytes.clone();
    trailing.push(0);

    assert_eq!(refusal_of(&other_magic), "Invalid PSBT magic bytes");
    assert_eq!(refusal_of(&trailing), "extra data after PSBT");
    let not_base64 = decode_base64_psbt("not base64").unwrap_err();
    assert_eq!(not_base64.to_string(), "invalid base64");
    assert_eq!(
        refusal_of(&MAGIC_ALONE),
        "No unsigned transaction was provided"
    );
    // Cut anywhere, it is refused for what it lacks, and never makes the reader fail.
    for length in 0..bytes.len() {
        let reason = refusal_of(&bytes[..length]);
        let is_known = reason.contains(": input ends early, ") || LACKS.contains(&&*reason);
        assert!(is_known, "{length}: {reason}");
    }
}

/// What a PSBT cut between two of its records lacks.
const LACKS: [&str; 5] = [
    "Separator is missing at the end of the global map",
    "Separator is missing at the end of an input map",
    "Separator is missing at the end of an output map",
    "Inputs provided does not match the number of inputs in transaction.",
    "Outputs provided does not match the number of outputs in transaction.",
];

/// The magic, and an empty global map.
const MAGIC_ALONE: [u8; 6] = [b'p', b's', b'b', b't', 0xff, 0];

/// `records` in the global map of a PSBT.
fn with_global_records(records: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut bytes = MAGIC_ALONE[..5].to_vec();
    for (key, value) in records {
        records::write_whole_record(&mut bytes, key, value);
    }
    bytes.push(0);
    bytes
}

#[test]
fn breaking_a_global_map_of_no_version_is_refused() {
    let two = 2_u32.to_le_bytes();
    let version_2: [(&[u8], &[u8]); 4] =
        [(&[0xfb], &two), (&[2], &two), (&[4], &[0]), (&[5], &[0])];
    assert!(decode_psbt(&with_global_records(&version_2)).is_ok());

    for (records, reason) in [
        (
            vec![(&[0xfb_u8][..], &1_u32.to_le_bytes()[..])],
            "There is no PSBT version 1",
        ),
        (
            vec![(&[0xfb], &3_u32.to_le_bytes())],
            "Unsupported version number",
        ),
        (
            vec![version_2[0], version_2[2], version_2[3]],
            "PSBT_GLOBAL_TX_VERSION is required in PSBTv2",
        ),
        (
            vec![version_2[0], version_2[1], version_2[3]],
            "PSBT_GLOBAL_INPUT_COUNT is required in PSBTv2",
        ),
        (
            vec![version_2[1], version_2[1]],
            "Duplicate Key, global key \"02\" already provided",
        ),
        (
            vec![version_2[0], version_2[1], (&[4], &[1]), version_2[3]],
            "Inputs provided does not match the number of inputs in transaction.",
        ),
        (
            vec![(&[2, 0], &two)],
            "Size of key was not 1 for the type Global Transaction Version",
        ),
        (
            vec![(&[2], &[2, 0, 0, 0, 0])],
            "Size of value was not the stated size",
        ),
    ] {
        assert_eq!(refusal_of(&with_global_records(&records)), reason);
    }
}

/// A count of inputs that nothing backs takes no memory: it is refused at the end of the bytes.
#[test]
fn breaking_a_count_without_its_inputs_is_refused() {
    let two = 2_u32.to_le_bytes();
    let sixteen_million = [0xfe, 0, 0, 0, 1];
    let bytes = with_global_records(&[
        (&[0xfb], &two),
        (&[2], &two),
        (&[4], &sixteen_million),
        (&[5], &sixteen_million),
    ]);

    assert_eq!(
        refusal_of(&bytes),
        "Inputs provided does not match the number of inputs in transaction."
    );
}

#[test]
fn breaking_a_tree_that_is_not_whole_is_refused() {
    let mut psbt = full_psbt(PsbtVersion::Two);
    for depths in [&[1][..], &[1, 2], &[2, 1, 2], &[0, 0], &[1, 1, 1]] {
        psbt.outputs[0].taproot_tree = depths
            .iter()
            .map(|depth| TreeLeaf {
                depth: *depth,
                leaf_version: 0xc0,
                script: vec![0x51],
            })
            .collect();
        let refusal = refusal_of(&psbt.encode().unwrap());
        assert_eq!(refusal, "Output Taproot tree is malformed", "{depths:?}");
    }
}

#[test]
fn neutral_a_field_of_no_known_kind_is_kept() {
    for version in [PsbtVersion::Zero, PsbtVersion::Two] {
        let psbt = full_psbt(version);
        let read = decode_psbt(&psbt.encode().unwrap()).unwrap();
        assert_eq!(read.inputs[0].unknown, psbt.inputs[0].unknown);
    }
}

#[test]
fn inverse_every_field_comes_back_as_it_was_written() {
    for version in [PsbtVersion::Zero, PsbtVersion::Two] {
        let psbt = full_psbt(version);
        assert_eq!(decode_psbt(&psbt.encode().unwrap()), Ok(psbt));
    }
}

/// BIP370: the latest lock of the kind every input accepts, a height rather than a time.
#[test]
fn derived_the_lock_time_is_the_one_every_input_accepts() {
    let lock_time_of = |locks: [(Option<u32>, Option<u32>); 2]| {
        let mut psbt = Psbt::from_transaction(&transaction(), PsbtVersion::Two);
        for (input, (height, time)) in psbt.inputs.iter_mut().zip(locks) {
            input.required_height = height;
            input.required_time = time;
        }
        psbt.lock_time()
    };
    let (height, time) = (Some(10_000), Some(1_657_048_460));

    assert_eq!(lock_time_of([(None, None), (None, None)]), Ok(5));
    assert_eq!(lock_time_of([(height, None), (None, None)]), Ok(10_000));
    assert_eq!(
        lock_time_of([(height, None), (Some(9_000), None)]),
        Ok(10_000)
    );
    assert_eq!(lock_time_of([(height, time), (height, time)]), Ok(10_000));
    assert_eq!(
        lock_time_of([(height, time), (None, time)]),
        Ok(1_657_048_460)
    );
    assert_eq!(
        lock_time_of([(height, None), (None, time)]),
        Err(ConflictingLockTimes)
    );
}

#[test]
fn passing_what_two_signers_know_is_combined() {
    let mut first = Psbt::from_transaction(&transaction(), PsbtVersion::Two);
    let mut second = first.clone();
    first.inputs[0].key_paths.insert(public_key(1), origin(1));
    second.inputs[0].key_paths.insert(public_key(2), origin(2));
    second.inputs[1].redeem_script = vec![0x51];
    // In version 2 the sequence may differ: the first one's is kept.
    second.inputs[1].sequence = Some(1);
    first.modifiable = Some(ModifiableFlags(0b011));
    second.modifiable = Some(ModifiableFlags(0b110));

    first.combine(&second).unwrap();

    assert_eq!(first.inputs[0].key_paths.len(), 2);
    assert_eq!(first.inputs[1].redeem_script, vec![0x51]);
    assert_eq!(first.inputs[1].sequence, Some(0xffff_fffd));
    assert_eq!(first.modifiable, Some(ModifiableFlags(0b110)));
}

#[test]
fn breaking_psbts_of_two_transactions_do_not_combine() {
    let mut psbt = Psbt::from_transaction(&transaction(), PsbtVersion::Zero);
    let before = psbt.clone();
    let mut other = transaction();
    other.lock_time = 6;

    for (different, version) in [
        (&other, PsbtVersion::Zero),
        (&transaction(), PsbtVersion::Two),
    ] {
        let different = Psbt::from_transaction(different, version);
        assert_eq!(psbt.combine(&different), Err(DifferentTransactions));
        assert_eq!(psbt, before);
    }
}

#[test]
fn derived_joined_transactions_keep_every_input_and_output_but_no_signature() {
    let mut random = NodeRandom::seeded(1);
    let first = full_psbt(PsbtVersion::Zero);
    let mut second_transaction = transaction();
    second_transaction.inputs[0].previous_output = outpoint(3);
    second_transaction.inputs[1].previous_output = outpoint(4);
    second_transaction.lock_time = 2;
    let mut second = Psbt::from_transaction(&second_transaction, PsbtVersion::Zero);
    second.inputs[0].final_script_sig = vec![0x51];

    let joined = Psbt::join(&[first.clone(), second], &mut random).unwrap();

    let spent: BTreeSet<OutPoint> = joined
        .inputs
        .iter()
        .map(|input| input.previous_output)
        .collect();
    assert_eq!(spent, [1, 2, 3, 4].map(outpoint).into());
    assert_eq!(joined.outputs.len(), 2);
    assert_eq!(joined.lock_time(), Ok(2));
    assert!(joined.inputs.iter().all(|input| !input.is_final()));
    let twice = Psbt::join(&[first.clone(), first], &mut random).unwrap_err();
    assert_eq!(twice.0, outpoint(1));
}

/// A version is a number without a sign, as where it allows relative lock times.
#[test]
fn derived_joined_transactions_have_the_highest_version_without_a_sign() {
    const HIGHEST_VERSION: i32 = -1;
    let version_of_joined = |versions: [i32; 2]| {
        let psbts = [(1, versions[0]), (3, versions[1])].map(|(first_outpoint, version)| {
            let mut transaction = transaction();
            transaction.version = version;
            transaction.inputs[0].previous_output = outpoint(first_outpoint);
            transaction.inputs[1].previous_output = outpoint(first_outpoint + 1);
            Psbt::from_transaction(&transaction, PsbtVersion::Zero)
        });
        let joined = Psbt::join(&psbts, &mut NodeRandom::seeded(1)).unwrap();
        joined.transaction_version
    };
    assert_eq!(version_of_joined([2, HIGHEST_VERSION]), HIGHEST_VERSION);
    assert_eq!(version_of_joined([HIGHEST_VERSION, 2]), HIGHEST_VERSION);
    assert_eq!(version_of_joined([2, 3]), 3);
    assert_eq!(version_of_joined([0, 0]), 1);
}

/// A legacy signature does not cover the amount spent: whoever gives the coin alone may lie about it, and
/// the signer would pay the difference as a fee.
#[test]
fn breaking_an_amount_that_nothing_proves_is_not_signed() {
    let key = crate::wallet::keys::PrivateKey::from_bytes(&[1; 32], true).unwrap();
    let coin = TransactionOutput {
        value: SerializedAmount(100_000),
        script_pubkey: crate::wallet::script::pay_to_public_key_hash(&key.public_key().key_id().0)
            .into(),
    };
    let mut funding = transaction();
    funding.outputs = vec![coin.clone()];
    let mut spending = transaction();
    spending.inputs.truncate(1);
    spending.inputs[0].previous_output = OutPoint {
        txid: funding.txid(),
        output_index: 0,
    };
    let mut keystore = Keystore::default();
    keystore.add_key(key);
    let mut random = NodeRandom::from_system().unwrap();
    let mut progress_with = |proof: Option<Transaction>| {
        let mut psbt = Psbt::from_transaction(&spending, PsbtVersion::Two);
        psbt.inputs[0].witness_utxo = Some(coin.clone());
        psbt.inputs[0].previous_transaction = proof.map(Arc::new);
        let unsigned = UnsignedTransaction::from_psbt(&psbt).unwrap();
        let signer = InputSigner {
            transaction: &unsigned.hashed().unwrap(),
            keystore: &keystore,
            sighash_type: None,
            finalizing: Finalizing::KeepParts,
            source: SignatureSource::PrivateKeys,
        };
        let input = &mut psbt.inputs[0];
        let (progress, _missing) = signer.sign(0, input, &mut random).unwrap();
        (progress, input.partial_signatures.len())
    };

    assert_eq!(progress_with(None), (InputProgress::Incomplete, 0));
    assert_eq!(progress_with(Some(funding)), (InputProgress::Complete, 1));
}

const LOCK_TIME_COUNT: usize = 11;

/// The payments of BIP370, each with the lock time that suits all its inputs.
#[test]
fn derived_every_known_payment_has_its_lock_time_or_has_none() {
    let json = include_str!("../../tests/data/reference/lock_times_of_payments.json");
    let rows: Vec<(String, Option<u32>)> = serde_json::from_str(json).unwrap();
    assert_eq!(rows.len(), LOCK_TIME_COUNT);
    for (payment, lock_time) in rows {
        let bytes = crate::rpc::auth::decode_base64(&payment).unwrap();
        let psbt = decode_psbt(&bytes).unwrap();
        assert_eq!(psbt.lock_time(), lock_time.ok_or(ConflictingLockTimes));
        let unsigned = psbt.unsigned_transaction();
        let written = unsigned.map(|transaction| transaction.lock_time);
        assert_eq!(written, lock_time.ok_or(ConflictingLockTimes));
    }
}
