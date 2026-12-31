//! The coins a transaction must spend, chosen by its caller: the wallet's own, or those of others
//! whose scripts the caller describes.

use bitcoin2050_primitives::{OutPoint, TransactionOutput, Witness};

use super::build::{BuildError, SpendControl, SpendEnvironment};
use super::satisfaction::{SignatureSize, spend_kind_with};
use super::selection::CandidateCoin;
use super::sizes::{SpendKind, virtual_size};
use crate::mempool::fee_rate::FeeRate;
use crate::wallet::model::Wallet;
use crate::wallet::model::coins::{TRUC_VERSION, WalletCoin};

/// A coin the caller chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreselectedInput {
    pub outpoint: OutPoint,
    /// The coin itself, when it is not the wallet's.
    pub external_output: Option<TransactionOutput>,
    /// Its input's weight once signed, when the caller gives it.
    pub weight: Option<i64>,
    /// Its input's sequence, when the caller gives it.
    pub sequence: Option<u32>,
    /// What its input already carries.
    pub script_sig: Vec<u8>,
    pub witness: Witness,
}

impl PreselectedInput {
    /// The coin at `outpoint`, nothing else said of it.
    #[must_use]
    pub fn new(outpoint: OutPoint) -> PreselectedInput {
        PreselectedInput {
            outpoint,
            external_output: None,
            weight: None,
            sequence: None,
            script_sig: Vec::new(),
            witness: Witness::default(),
        }
    }
}

/// How large an input is once signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputSize {
    /// How its coin is spent, when its scripts are known.
    pub kind: Option<SpendKind>,
    /// The weight the caller gave, which is then taken as it is.
    pub weight: Option<i64>,
}

impl InputSize {
    /// Its weight in a transaction that has a witness or not; `None` when nothing tells.
    #[must_use]
    pub fn weight_in(self, transaction_is_segwit: bool) -> Option<i64> {
        self.weight
            .or_else(|| Some(self.kind?.input_weight(transaction_is_segwit)))
    }

    /// Whether it makes the transaction one with a witness.
    #[must_use]
    pub fn is_segwit(self) -> bool {
        self.kind.is_some_and(SpendKind::is_segwit)
    }
}

/// The output `input` spends: the wallet's, or the one the caller described.
#[must_use]
pub fn output_of(wallet: &Wallet, input: &PreselectedInput) -> Option<TransactionOutput> {
    wallet
        .own_output_at(&input.outpoint)
        .cloned()
        .or_else(|| input.external_output.clone())
}

/// The size of the input that spends `output`, the one at `input`. A signature that is not the
/// wallet's may be one byte longer than the wallet's own.
#[must_use]
pub fn size_of(
    wallet: &Wallet,
    control: &SpendControl,
    input: &PreselectedInput,
    output: &TransactionOutput,
) -> InputSize {
    let own_kind = wallet.spend_kind_of(&output.script_pubkey);
    let kind = if input.external_output.is_none() && own_kind.is_some() {
        own_kind
    } else {
        spend_kind_with(
            &output.script_pubkey,
            &control.solving_data,
            SignatureSize::Largest,
        )
    };
    InputSize {
        kind: kind.or(own_kind),
        weight: input.weight,
    }
}

/// The coins of `control`, priced at `rate`, each of them known and of a known size.
pub(super) fn price_preselected(
    wallet: &Wallet,
    control: &SpendControl,
    (effective_rate, long_term_rate): (FeeRate, FeeRate),
) -> Result<Vec<CandidateCoin>, BuildError> {
    let mut coins = Vec::with_capacity(control.preselected.len());
    for input in &control.preselected {
        refuse_a_mix_of_versions(wallet, control, &input.outpoint)?;
        let Some(output) = output_of(wallet, input) else {
            return Err(BuildError::Message(format!(
                "Not found pre-selected input {}",
                display_outpoint(&input.outpoint)
            )));
        };
        let weight = size_of(wallet, control, input, &output).weight_in(true);
        let Some(weight) = weight else {
            return Err(BuildError::Message(format!(
                "Not solvable pre-selected input {}",
                display_outpoint(&input.outpoint)
            )));
        };
        // Its age and its origin say nothing here: no filter leaves out a coin the caller chose.
        let coin = WalletCoin {
            outpoint: input.outpoint,
            output,
            depth: 0,
            is_safe: true,
            time: 0,
            is_from_me: false,
        };
        coins.push(CandidateCoin::new(
            coin,
            virtual_size(weight),
            effective_rate,
            long_term_rate,
        ));
    }
    Ok(coins)
}

/// An unconfirmed transaction of version 3 is only spent by one of version 3, and only spends such
/// ones (BIP431).
fn refuse_a_mix_of_versions(
    wallet: &Wallet,
    control: &SpendControl,
    outpoint: &OutPoint,
) -> Result<(), BuildError> {
    let Some(parent) = wallet.transactions().get(&outpoint.txid) else {
        return Ok(());
    };
    if wallet.own_output_at(outpoint).is_none() || wallet.depth_of(parent) != 0 {
        return Ok(());
    }
    let parent_version = parent.transaction.version;
    if parent_version == TRUC_VERSION && control.version != TRUC_VERSION {
        return Err(BuildError::Message(format!(
            "Can't spend unconfirmed version 3 pre-selected input with a version {} tx",
            control.version
        )));
    }
    if control.version == TRUC_VERSION && parent_version != TRUC_VERSION {
        return Err(BuildError::Message(format!(
            "Can't spend unconfirmed version {parent_version} pre-selected input with a version 3 tx"
        )));
    }
    Ok(())
}

/// An outpoint as the errors show it: ten digits of the txid, then the index.
#[must_use]
pub fn display_outpoint(outpoint: &OutPoint) -> String {
    const SHOWN_TXID_DIGITS: usize = 10;
    let txid = outpoint.txid.as_hash().to_display_hex();
    let shown = txid.get(..SHOWN_TXID_DIGITS).unwrap_or(&txid);
    format!("COutPoint({shown}, {})", outpoint.output_index)
}

/// What the coins of `outpoints` owe for parents that pay less than `rate`, one by one.
pub(super) fn add_parent_fees(
    coins: &mut [&mut CandidateCoin],
    environment: &dyn SpendEnvironment,
    rate: FeeRate,
) {
    let outpoints: Vec<OutPoint> = coins.iter().map(|coin| coin.coin.outpoint).collect();
    let missing_fees = environment.missing_parent_fees(&outpoints, rate);
    for coin in coins {
        let Some(missing_sats) = missing_fees.get(&coin.coin.outpoint) else {
            continue;
        };
        coin.parent_fee_sats = *missing_sats;
        coin.fee_sats = coin.fee_sats.saturating_add(*missing_sats);
        coin.effective_value_sats = coin.amount_sats().saturating_sub(coin.fee_sats);
    }
}
