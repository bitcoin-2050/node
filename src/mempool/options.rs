//! The mempool's settings, each defaulting to the default, with its source.

use std::time::Duration;

use bitcoin2050_block_template::script_checks::DEFAULT_SCRIPT_EXECUTION_CACHE_BYTES;

use super::fee_rate::FeeRate;
use super::persistence::MempoolFileForm;
use crate::self_check::CheckPace;

/// The largest mempool by default, 300 MB (10^6 bytes per MB).
pub const DEFAULT_MAX_MEMPOOL_SIZE_BYTES: u64 = 300 * 1_000_000;
/// How long a transaction waits, 336 hours, two weeks.
pub const DEFAULT_MEMPOOL_EXPIRY: Duration = Duration::from_hours(336);
/// The lowest rate relayed, in satoshis per 1,000 virtual bytes.
pub const DEFAULT_MIN_RELAY_FEE_SATS_PER_KILO_VBYTE: i64 = 100;
/// What a replacement adds at least, in satoshis per 1,000 virtual bytes.
pub const DEFAULT_INCREMENTAL_RELAY_FEE_SATS_PER_KILO_VBYTE: i64 = 100;
/// The rate that tells dust, in satoshis per 1,000 virtual bytes.
pub const DEFAULT_DUST_RELAY_FEE_SATS_PER_KILO_VBYTE: i64 = 3_000;
/// The default `-datacarriersize`.
pub const DEFAULT_MAX_DATA_CARRIER_BYTES: u64 = 100_000;
/// Transactions in a cluster.
pub const DEFAULT_CLUSTER_COUNT_LIMIT: usize = 64;
/// The largest cluster by default, 101 kvB in virtual bytes.
pub const DEFAULT_CLUSTER_SIZE_LIMIT_VBYTES: u64 = 101 * 1_000;
/// The virtual bytes each signature operation counts for, at least.
pub const DEFAULT_BYTES_PER_SIGOP: u64 = 20;

/// The ancestors and the descendants of a coin that a wallet picks, at most.
pub const DEFAULT_WALLET_PACKAGE_LIMITS: (usize, usize) = (25, 25);

/// Whether the mempool takes only standard transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standardness {
    /// Only standard transactions.
    Required,
    /// Non-standard ones too.
    NotRequired,
}

/// Whether bare multisig outputs are standard (`-permitbaremultisig`, on by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BareMultisig {
    /// Standard.
    Permitted,
    /// Refused as `bare-multisig`.
    Refused,
}

/// The mempool's settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MempoolOptions {
    /// The memory the mempool may use before it evicts (`-maxmempool`).
    pub max_size_bytes: u64,
    /// How long a transaction may stay (`-mempoolexpiry`).
    pub expiry: Duration,
    /// The minimum relay fee rate (`-minrelaytxfee`).
    pub min_relay_fee_rate: FeeRate,
    /// The increment a replacement or the rolling minimum adds (`-incrementalrelayfee`).
    pub incremental_relay_fee_rate: FeeRate,
    /// The rate that defines dust (`-dustrelayfee`).
    pub dust_relay_fee_rate: FeeRate,
    /// The bytes of `OP_RETURN` outputs a transaction may carry, `None` for none at all
    /// (`-datacarrier=0`).
    pub max_data_carrier_bytes: Option<u64>,
    /// Whether bare multisig outputs are standard.
    pub bare_multisig: BareMultisig,
    /// Whether only standard transactions are taken.
    pub standardness: Standardness,
    /// Transactions a cluster may hold.
    pub cluster_count_limit: usize,
    /// Virtual bytes a cluster may weigh.
    pub cluster_size_limit_vbytes: u64,
    /// Virtual bytes each signature operation counts for (`-bytespersigop`).
    pub bytes_per_sigop: u64,
    /// The ancestors and the descendants with which a wallet still picks a coin (`-limitancestorcount`,
    /// `-limitdescendantcount`): the mempool itself counts by clusters.
    pub wallet_package_limits: (usize, usize),
    /// How the file of the payments that wait is written.
    pub file_form: MempoolFileForm,
    /// The memory for the payments whose scripts passed, which a block that holds them does not run again (`-maxsigcachesize`).
    pub script_cache_bytes: usize,
    /// How often the mempool is compared with itself (`-checkmempool`).
    pub check_pace: CheckPace,
}

impl Default for MempoolOptions {
    fn default() -> MempoolOptions {
        MempoolOptions {
            max_size_bytes: DEFAULT_MAX_MEMPOOL_SIZE_BYTES,
            expiry: DEFAULT_MEMPOOL_EXPIRY,
            min_relay_fee_rate: FeeRate::per_kilo_vbyte(DEFAULT_MIN_RELAY_FEE_SATS_PER_KILO_VBYTE),
            incremental_relay_fee_rate: FeeRate::per_kilo_vbyte(
                DEFAULT_INCREMENTAL_RELAY_FEE_SATS_PER_KILO_VBYTE,
            ),
            dust_relay_fee_rate: FeeRate::per_kilo_vbyte(
                DEFAULT_DUST_RELAY_FEE_SATS_PER_KILO_VBYTE,
            ),
            max_data_carrier_bytes: Some(DEFAULT_MAX_DATA_CARRIER_BYTES),
            bare_multisig: BareMultisig::Permitted,
            standardness: Standardness::Required,
            cluster_count_limit: DEFAULT_CLUSTER_COUNT_LIMIT,
            cluster_size_limit_vbytes: DEFAULT_CLUSTER_SIZE_LIMIT_VBYTES,
            bytes_per_sigop: DEFAULT_BYTES_PER_SIGOP,
            wallet_package_limits: DEFAULT_WALLET_PACKAGE_LIMITS,
            file_form: MempoolFileForm::Masked,
            script_cache_bytes: DEFAULT_SCRIPT_EXECUTION_CACHE_BYTES,
            check_pace: CheckPace::NEVER,
        }
    }
}

impl MempoolOptions {
    /// The cluster limits in the graph's units: the count, and the size in sigop-adjusted weight
    /// units.
    #[must_use]
    pub fn cluster_limits(&self) -> bitcoin2050_block_template::graph::ClusterLimits {
        let size_limit_weight_units = self
            .cluster_size_limit_vbytes
            .saturating_mul(bitcoin2050_primitives::constants::WITNESS_SCALE_FACTOR);
        let size_limit_weight_units = i64::try_from(size_limit_weight_units).unwrap_or(i64::MAX);
        bitcoin2050_block_template::graph::ClusterLimits::new(
            self.cluster_count_limit,
            size_limit_weight_units,
        )
    }

    /// Whether only standard transactions are taken.
    #[must_use]
    pub fn requires_standard(&self) -> bool {
        self.standardness == Standardness::Required
    }
}
