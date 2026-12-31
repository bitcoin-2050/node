//! Coins of descriptors imported into a wallet are spent, whatever their script, and a payment that
//! is not made uses up nothing.

use bitcoin2050::chain::ChainName;
use bitcoin2050::mempool::fee_rate::FeeRate;
use bitcoin2050::random::NodeRandom;
use bitcoin2050::rpc::addresses::Destination;
use bitcoin2050::wallet::descriptor::{ChecksumRequirement, Descriptor, OutputType, parse};
use bitcoin2050::wallet::keys::PrivateKey;
use bitcoin2050::wallet::model::addresses::DescriptorImport;
use bitcoin2050::wallet::model::sync::{BlockDate, BlockFacts};
use bitcoin2050::wallet::model::{CreateOptions, InitialContents, LastBlock, Wallet};
use bitcoin2050::wallet::options::WalletOptions;
use bitcoin2050::wallet::spend::build::{
    BuildError, BuiltTransaction, Recipient, SpendControl, SpendEnvironment, create_transaction,
};
use bitcoin2050::wallet::spend::fees::{FeeEstimate, WalletFeeSource};
use bitcoin2050::wallet::spend::selection::MempoolFootprint;
use bitcoin2050::wallet::spend::sign::SignError;
use bitcoin2050::wallet::spend::sizes::transaction_weight;
use bitcoin2050::wallet::storage::memory::MemoryStore;
use bitcoin2050_primitives::{
    BlockHash, Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput,
    TransactionOutput, Txid, Witness,
};

const CREATION_TIME_SECONDS: u64 = 1_800_000_000;
const NOW_SECONDS: u32 = 1_800_000_100;
const TEST_KEYPOOL_SIZE: u32 = 3;
const COIN_SATS: i64 = 1_000_000;
/// The rate of every payment here: one satoshi per virtual byte, so that a fee is a size.
const RATE_SATS_PER_KVB: i64 = 1_000;
/// BIP341's point without a known private key: a tree under it is spent by its leaves.
const POINT_WITHOUT_KEY: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
/// The public key of the private key 2, whose private key no wallet here is given.
const FOREIGN_KEY: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

/// A node with one fee rate, an empty mempool and a recent tip.
struct QuietNode;

impl WalletFeeSource for QuietNode {
    fn fee_estimate(&self, target_blocks: u32, _is_conservative: bool) -> Option<FeeEstimate> {
        Some(FeeEstimate {
            fee_rate: FeeRate::per_kilo_vbyte(RATE_SATS_PER_KVB),
            returned_target_blocks: target_blocks,
        })
    }

    fn maximum_target_blocks(&self) -> u32 {
        1_008
    }

    fn mempool_minimum_fee_rate(&self) -> FeeRate {
        FeeRate::per_kilo_vbyte(100)
    }

    fn relay_minimum_fee_rate(&self) -> FeeRate {
        FeeRate::per_kilo_vbyte(100)
    }

    fn relay_dust_fee_rate(&self) -> FeeRate {
        FeeRate::per_kilo_vbyte(3_000)
    }
}

impl SpendEnvironment for QuietNode {
    fn ancestry(&self, _txid: &Txid) -> MempoolFootprint {
        MempoolFootprint::default()
    }

    fn package_limits(&self) -> (usize, usize) {
        (25, 64)
    }

    fn is_initial_download(&self) -> bool {
        false
    }

    fn last_block_time(&self, _wallet: &Wallet) -> Option<i64> {
        Some(i64::from(NOW_SECONDS))
    }

    fn now_seconds(&self) -> i64 {
        i64::from(NOW_SECONDS)
    }
}

/// A private key of this test's own, from `number`, as descriptors write it.
fn private_key(number: u8, is_compressed: bool) -> String {
    let mut bytes = [0x5c; 32];
    bytes[0] = number;
    PrivateKey::from_bytes(&bytes, is_compressed)
        .unwrap()
        .to_wif(ChainName::Regtest)
        .into_string()
}

/// Descriptors whose size the node knows exactly, by their function: every one but the taproot
/// leaves, which the node prices as key-path spends (`TRDescriptor`'s `FIXME`).
fn sized_descriptors() -> Vec<(&'static str, String)> {
    let key = |number| private_key(number, true);
    vec![
        ("pk", format!("pk({})", key(1))),
        ("pkh", format!("pkh({})", key(2))),
        (
            "pkh of an uncompressed key",
            format!("pkh({})", private_key(3, false)),
        ),
        ("bare multi", format!("multi(1,{},{FOREIGN_KEY})", key(4))),
        ("sh(pk)", format!("sh(pk({}))", key(5))),
        ("sh(pkh)", format!("sh(pkh({}))", key(6))),
        ("sh(multi)", format!("sh(multi(2,{},{}))", key(7), key(8))),
        ("sh(wpkh)", format!("sh(wpkh({}))", key(9))),
        ("wpkh", format!("wpkh({})", key(10))),
        ("wsh(pk)", format!("wsh(pk({}))", key(11))),
        ("wsh(pkh)", format!("wsh(pkh({}))", key(12))),
        (
            "wsh(multi)",
            format!("wsh(multi(2,{},{FOREIGN_KEY},{}))", key(13), key(14)),
        ),
        ("sh(wsh(multi))", format!("sh(wsh(multi(1,{})))", key(15))),
        ("combo", format!("combo({})", key(16))),
        ("tr", format!("tr({})", key(17))),
        ("rawtr", format!("rawtr({})", key(18))),
    ]
}

fn leaf_descriptors() -> Vec<(&'static str, String)> {
    let key = |number| private_key(number, true);
    let foreign_leaf = format!("pk({FOREIGN_KEY})");
    vec![
        (
            "tr with a pk leaf",
            format!("tr({POINT_WITHOUT_KEY},pk({}))", key(20)),
        ),
        (
            "tr with a multi_a leaf",
            format!(
                "tr({POINT_WITHOUT_KEY},{{{foreign_leaf},multi_a(2,{},{FOREIGN_KEY},{})}})",
                key(21),
                key(22)
            ),
        ),
    ]
}

fn test_wallet(contents: InitialContents) -> Wallet {
    let options = WalletOptions {
        keypool_size: TEST_KEYPOOL_SIZE,
        ..WalletOptions::default()
    };
    let create = CreateOptions {
        contents,
        creation_time: CREATION_TIME_SECONDS,
        tip: Some(LastBlock {
            block_hash: block_hash_of(0),
            height: 0,
        }),
        ..CreateOptions::default()
    };
    Wallet::create(
        "imported",
        ChainName::Regtest,
        Box::new(MemoryStore::new()),
        options,
        &create,
    )
    .unwrap()
}

/// `text` imported into `wallet`; the scripts it gives.
fn import(wallet: &mut Wallet, text: &str) -> Vec<Vec<u8>> {
    let parsed = parse(text, ChainName::Regtest, ChecksumRequirement::Optional).unwrap();
    let descriptor: Descriptor = parsed.descriptors.first().unwrap().clone();
    let import = DescriptorImport {
        descriptor,
        keys: parsed.keys,
        range: (0, 1, 0),
        creation_time: CREATION_TIME_SECONDS,
        label: String::new(),
        is_internal: false,
    };
    let descriptor_id = wallet.import_descriptor(&import).unwrap();
    let manager = &wallet.managers()[&descriptor_id];
    manager
        .scripts()
        .map(|(script, _)| script.clone())
        .collect()
}

fn block_hash_of(height: u8) -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([height; 32]))
}

/// One coin of [`COIN_SATS`] on each of `scripts`, confirmed in the block after the wallet's last
/// one.
fn fund(wallet: &mut Wallet, scripts: &[Vec<u8>]) {
    let funding = Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([0xee; 32])),
                output_index: 0,
            },
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: scripts
            .iter()
            .map(|script| TransactionOutput {
                value: SerializedAmount(COIN_SATS),
                script_pubkey: script.clone().into(),
            })
            .collect(),
        lock_time: 0,
    };
    let coinbase_place = funding.clone();
    let facts = BlockFacts {
        block_hash: block_hash_of(1),
        height: 1,
        previous_hash: block_hash_of(0),
        date: BlockDate::Joining {
            time_seconds: NOW_SECONDS,
        },
        transactions: &[coinbase_place, funding],
    };
    wallet.block_connected(&facts, NOW_SECONDS).unwrap();
}

/// `amount_sats` paid elsewhere, the recipient paying the fee.
fn pay(wallet: &mut Wallet, amount_sats: i64, seed: u64) -> Result<BuiltTransaction, BuildError> {
    let recipient = Recipient {
        destination: Destination::WitnessV0KeyHash([0x77; 20]),
        amount_sats,
        pays_fee: true,
    };
    create_transaction(
        wallet,
        &[recipient],
        &SpendControl::default(),
        &QuietNode,
        &mut NodeRandom::seeded(seed),
    )
}

fn used_change_positions(wallet: &Wallet) -> i32 {
    wallet
        .managers()
        .iter()
        .filter(|(descriptor_id, _)| wallet.active_role(descriptor_id) == Some(true))
        .map(|(_, manager)| manager.next_index())
        .sum()
}

#[test]
fn passing_a_coin_of_every_imported_descriptor_is_spent() {
    for (name, text) in sized_descriptors().into_iter().chain(leaf_descriptors()) {
        let mut wallet = test_wallet(InitialContents::Blank);
        let scripts = import(&mut wallet, &text);
        fund(&mut wallet, &scripts);
        let coin_count = i64::try_from(scripts.len()).unwrap();

        let built = pay(&mut wallet, coin_count * COIN_SATS, 1);

        let built = built.unwrap_or_else(|error| panic!("{name}: {}", error.message()));
        assert_eq!(built.transaction.inputs.len(), scripts.len(), "{name}");
    }
}

/// A multisig of two signers, one of them elsewhere: the wallet says it cannot sign, and gives no
/// half-signed transaction.
#[test]
fn breaking_a_multisig_that_lacks_a_signer_is_not_signed() {
    let mut wallet = test_wallet(InitialContents::Blank);
    let text = format!("wsh(multi(2,{},{FOREIGN_KEY}))", private_key(30, true));
    let scripts = import(&mut wallet, &text);
    fund(&mut wallet, &scripts);

    let refused = pay(&mut wallet, COIN_SATS, 1);

    assert!(
        matches!(
            refused,
            Err(BuildError::Signing(SignError::Incomplete {
                input_index: 0
            }))
        ),
        "{refused:?}"
    );
}

/// A coin of `sh(multi)` among ordinary ones stops no payment, whichever coins are drawn.
#[test]
fn neutral_an_imported_coin_leaves_the_others_spendable() {
    let mut wallet = test_wallet(InitialContents::GeneratedKeys);
    let imported = format!("sh(multi(1,{}))", private_key(31, true));
    let mut scripts = import(&mut wallet, &imported);
    for _ in 0..3 {
        scripts.push(wallet.new_receiving_script(OutputType::Bech32, "").unwrap());
    }
    fund(&mut wallet, &scripts);

    for seed in 0..20 {
        let built = pay(&mut wallet, 2 * COIN_SATS + 500_000, seed);

        assert!(built.is_ok(), "seed {seed}: {built:?}");
    }
}

/// Payments refused for want of funds use up no change address; one that is made does.
#[test]
fn inverse_a_change_address_is_given_back_only_when_the_payment_is_refused() {
    let mut wallet = test_wallet(InitialContents::GeneratedKeys);
    let script = wallet.new_receiving_script(OutputType::Bech32, "").unwrap();
    for seed in 0..5 {
        let refused = pay(&mut wallet, COIN_SATS, seed);
        assert_eq!(refused.unwrap_err().message(), "Insufficient funds");
    }
    assert_eq!(used_change_positions(&wallet), 0);
    fund(&mut wallet, &[script]);

    let built = pay(&mut wallet, COIN_SATS / 2, 6).unwrap();

    assert!(built.change_position.is_some());
    assert_eq!(used_change_positions(&wallet), 1);
}

/// At one satoshi per virtual byte, the fee is the size the wallet foretold: never below the signed
/// size, nor above it by more than what a shorter signature saves.
#[test]
fn derived_the_size_foretold_is_the_size_signed() {
    /// Two signatures at most in these spends, each up to 3 bytes shorter than foretold but once in
    /// a million, and a taproot one by its hash type byte.
    const MOST_SPARE_VBYTES: i64 = 6;
    for (name, text) in sized_descriptors() {
        let mut wallet = test_wallet(InitialContents::Blank);
        let scripts = import(&mut wallet, &text);
        fund(&mut wallet, &scripts);
        let coin_count = i64::try_from(scripts.len()).unwrap();

        let built = pay(&mut wallet, coin_count * COIN_SATS, 1).unwrap();

        let signed_vbytes = transaction_weight(&built.transaction).div_euclid(4)
            + i64::from(transaction_weight(&built.transaction) % 4 != 0);
        let spare_vbytes = built.fee_sats - signed_vbytes;
        assert!(
            (0..=MOST_SPARE_VBYTES).contains(&spare_vbytes),
            "{name}: {} foretold, {signed_vbytes} signed",
            built.fee_sats
        );
    }
}
