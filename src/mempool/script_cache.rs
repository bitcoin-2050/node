//! The mempool's script execution cache, shared with the validation of blocks: a block of
//! transactions the mempool admitted runs none of their scripts.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use bitcoin2050_block_template::script_checks::{KnownScripts, ScriptExecutionCache};
use bitcoin2050_primitives::{IdentifiedBlock, Wtxid};
use bitcoin2050_script::ScriptFlags;
use bitcoin2050_validation::ScriptsLeftToVerify;
use bitcoin2050_validation::verify::{
    InputCounts, InputRejection, InputToVerify, InputVerdict, InputVerifier, TransactionToVerify,
};

/// The script execution cache, shared between the mempool, which fills it, and the validation of
/// blocks, which reads it.
#[derive(Debug, Clone, Default)]
pub struct SharedScriptCache {
    cache: Arc<RwLock<ScriptExecutionCache>>,
}

/// The inputs left to verify past which a block has every thread from the start: they also share
/// the reading of its coins.
const MOST_INPUTS_FOR_ONE_THREAD: usize = 64;

/// What is known of the scripts of a block that leaves the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockScripts {
    /// This node ran them all, and they passed under these rules.
    PassedUnder(ScriptFlags),
    /// Spared ones, or a block connected too long ago: nothing is said of them.
    Unknown,
}

/// How many threads validate a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockThreads {
    /// The calling one, alone for as long as the scripts left to verify are cheap: most passed
    /// when the transactions entered the mempool.
    ThisOne,
    /// Those of the options: signatures are left to verify.
    AsManyAsGiven,
}

/// How a block is validated: the threads of [`BlockThreads`], and what the calling one needs to
/// start alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockValidationPlan {
    /// The calling thread, alone for as long as the scripts of the transactions named, those that
    /// did not pass on admission, are cheap.
    ThisThreadWhileCheap(ScriptsLeftToVerify),
    /// Every thread of the options, from the start.
    EveryThread,
}

impl SharedScriptCache {
    /// The threads worth waking for `block`, whose scripts run under `flags`: a matter of speed alone.
    #[must_use]
    pub fn threads_for(&self, block: &IdentifiedBlock, flags: ScriptFlags) -> BlockThreads {
        match self.validation_plan_for(block, flags) {
            BlockValidationPlan::ThisThreadWhileCheap(_) => BlockThreads::ThisOne,
            BlockValidationPlan::EveryThread => BlockThreads::AsManyAsGiven,
        }
    }

    /// How to validate `block`, whose scripts run under `flags`: a matter of speed alone. The count
    /// of the inputs left says nothing of what their scripts cost: the validation weighs them once
    /// it holds the coins they spend.
    #[must_use]
    pub fn validation_plan_for(
        &self,
        block: &IdentifiedBlock,
        flags: ScriptFlags,
    ) -> BlockValidationPlan {
        let cache = self.read();
        let mut unverified_inputs: usize = 0;
        let mut unverified_positions = Vec::new();
        let transactions = block.block().transactions.iter();
        let identified = transactions.zip(block.identifiers()).enumerate().skip(1);
        for (transaction_position, (transaction, identifiers)) in identified {
            if cache.contains(identifiers.wtxid, flags) {
                continue;
            }
            unverified_positions.push(transaction_position);
            unverified_inputs = unverified_inputs.saturating_add(transaction.inputs.len());
            if unverified_inputs > MOST_INPUTS_FOR_ONE_THREAD {
                return BlockValidationPlan::EveryThread;
            }
        }
        let scripts_left = ScriptsLeftToVerify::of_first_block(unverified_positions);
        BlockValidationPlan::ThisThreadWhileCheap(scripts_left)
    }

    /// `block` leaves the chain, with what is known of its `scripts`: those that passed are remembered, for the block that
    /// takes its place.
    pub fn note_block_left(&self, block: &IdentifiedBlock, scripts: BlockScripts) {
        let BlockScripts::PassedUnder(rules) = scripts else {
            return;
        };
        let mut cache = self.write();
        // The first transaction makes the coins of the block: it has no script to run, and is in no other block.
        for identifiers in block.identifiers().iter().skip(1) {
            cache.insert(identifiers.wtxid, rules);
        }
    }

    /// The scripts of `block`, confirmed, are of no use any more.
    pub fn forget_block(&self, block: &IdentifiedBlock) {
        let mut cache = self.write();
        for identifiers in block.identifiers().iter().skip(1) {
            cache.forget(&identifiers.wtxid);
        }
    }

    /// Shares `cache`.
    #[must_use]
    pub fn new(cache: ScriptExecutionCache) -> SharedScriptCache {
        SharedScriptCache {
            cache: Arc::new(RwLock::new(cache)),
        }
    }

    /// The cache, to read. A thread that panicked while holding it left it whole: each change is
    /// one call on the cache.
    pub fn read(&self) -> RwLockReadGuard<'_, ScriptExecutionCache> {
        self.cache.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// The cache, to change.
    pub fn write(&self) -> RwLockWriteGuard<'_, ScriptExecutionCache> {
        self.cache.write().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Held for one transaction at a time: whoever fills it does not wait for a whole template.
impl KnownScripts for SharedScriptCache {
    fn have_passed(&self, wtxid: Wtxid, rules: ScriptFlags) -> bool {
        self.read().contains(wtxid, rules)
    }
}

/// The node's verifier with the script execution cache in front of it: a transaction of a block
/// whose scripts passed on admission under the block's flags is not verified again.
pub struct CachedScriptVerifier<'inner> {
    inner: &'inner dyn InputVerifier,
    cache: Option<SharedScriptCache>,
    transactions_from_cache: AtomicU64,
}

impl<'inner> CachedScriptVerifier<'inner> {
    /// `inner`, with `cache` in front of it when there is one.
    #[must_use]
    pub fn new(
        inner: &'inner dyn InputVerifier,
        cache: Option<SharedScriptCache>,
    ) -> CachedScriptVerifier<'inner> {
        CachedScriptVerifier {
            inner,
            cache,
            transactions_from_cache: AtomicU64::new(0),
        }
    }

    /// The transactions whose scripts the cache spared, since the start.
    #[must_use]
    pub fn transactions_from_cache(&self) -> u64 {
        self.transactions_from_cache.load(Ordering::Relaxed)
    }

    /// Whether every script of `transaction` passed under `script_flags` on admission.
    fn has_passed(&self, transaction: &TransactionToVerify<'_>, script_flags: ScriptFlags) -> bool {
        let (Some(cache), Some(wtxid)) = (&self.cache, transaction.wtxid) else {
            return false;
        };
        cache.read().contains(wtxid, script_flags)
    }
}

impl InputVerifier for CachedScriptVerifier<'_> {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        self.inner.verify_input(input)
    }

    /// The cache's verdict under the block's rules, else the inner verifier's: the only method the
    /// verify stage calls.
    fn verify_inputs(
        &self,
        transaction: &TransactionToVerify<'_>,
    ) -> Result<InputCounts, InputRejection> {
        if !self.has_passed(transaction, transaction.rules) {
            return self.inner.verify_inputs(transaction);
        }
        // A large transaction comes in several runs: it is counted with its first input.
        if transaction.inputs.start == 0 {
            self.transactions_from_cache.fetch_add(1, Ordering::Relaxed);
        }
        Ok(InputCounts {
            verified_inputs: u64::try_from(transaction.inputs.count()).unwrap_or(u64::MAX),
            uncovered_inputs: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use bitcoin2050_block_template::script_checks::ScriptExecutionCache;
    use bitcoin2050_primitives::{
        Block, BlockHash, BlockHeader, IdentifiedBlock, MerkleRoot, OutPoint, Transaction,
        TransactionEncoding, TransactionInput, Witness, Wtxid,
    };
    use bitcoin2050_script::{InputError, ScriptError, ScriptFlags};
    use bitcoin2050_validation::verify::{
        InputCounts, InputRange, InputRejection, InputToVerify, InputVerdict, InputVerifier,
        TransactionToVerify,
    };

    use super::{
        BlockScripts, BlockThreads, BlockValidationPlan, CachedScriptVerifier,
        MOST_INPUTS_FOR_ONE_THREAD, ScriptsLeftToVerify, SharedScriptCache,
    };
    use crate::mempool::accept::flags_if_every_script_ran;

    /// What the refusing verifier says of every input.
    const REFUSAL: InputError = InputError::Script(ScriptError::EvalFalse);
    /// The height of the block holding the transaction.
    const BLOCK_HEIGHT: u32 = 900_000;

    /// A verifier that refuses every input, counting the transactions that reach it: what the
    /// complete verification would say of a transaction whose scripts fail.
    #[derive(Default)]
    struct RefusingVerifier {
        transactions_seen: AtomicU64,
    }

    impl InputVerifier for RefusingVerifier {
        fn verify_input(&self, _input: &InputToVerify<'_>) -> InputVerdict {
            InputVerdict::Invalid { error: REFUSAL }
        }

        fn verify_inputs(
            &self,
            _transaction: &TransactionToVerify<'_>,
        ) -> Result<InputCounts, InputRejection> {
            self.transactions_seen.fetch_add(1, Ordering::Relaxed);
            refusal()
        }
    }

    fn two_input_transaction() -> Transaction {
        let input = TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: Witness::default(),
        };
        Transaction {
            version: 2,
            inputs: vec![input.clone(), input],
            outputs: Vec::new(),
            lock_time: 0,
        }
    }

    fn to_verify(
        transaction: &Transaction,
        wtxid: Option<Wtxid>,
        rules: ScriptFlags,
    ) -> TransactionToVerify<'_> {
        TransactionToVerify {
            transaction,
            spent: &[],
            inputs: InputRange::whole(transaction),
            height: BLOCK_HEIGHT,
            rules,
            wtxid,
            shared_hashes: None,
        }
    }

    /// A cache holding `transaction`'s wtxid as passed under `flags`.
    fn cache_holding(transaction: &Transaction, flags: ScriptFlags) -> SharedScriptCache {
        let cache = SharedScriptCache::new(ScriptExecutionCache::default());
        cache.write().insert(transaction.wtxid(), flags);
        cache
    }

    fn refusal() -> Result<InputCounts, InputRejection> {
        Err(InputRejection {
            input_index: 0,
            error: REFUSAL,
        })
    }

    #[test]
    fn passing_a_transaction_whose_scripts_passed_under_the_blocks_flags_is_not_run_again() {
        let transaction = two_input_transaction();
        let inner = RefusingVerifier::default();
        let cache = cache_holding(&transaction, ScriptFlags::POST_TAPROOT);
        let verifier = CachedScriptVerifier::new(&inner, Some(cache));

        let verdict = verifier.verify_inputs(&to_verify(
            &transaction,
            Some(transaction.wtxid()),
            ScriptFlags::POST_TAPROOT,
        ));

        assert_eq!(
            verdict,
            Ok(InputCounts {
                verified_inputs: 2,
                uncovered_inputs: 0,
            })
        );
        assert_eq!(inner.transactions_seen.load(Ordering::Relaxed), 0);
        assert_eq!(verifier.transactions_from_cache(), 1);
    }

    /// The cache never takes what the complete verification refuses: a transaction remembered under
    /// other flags, or handed over without its wtxid, is verified, and refused.
    #[test]
    fn breaking_a_transaction_remembered_under_other_flags_or_without_its_wtxid_is_refused() {
        let transaction = two_input_transaction();
        let inner = RefusingVerifier::default();
        let cache = cache_holding(&transaction, ScriptFlags::NONE);
        let verifier = CachedScriptVerifier::new(&inner, Some(cache));

        let under_other_flags = verifier.verify_inputs(&to_verify(
            &transaction,
            Some(transaction.wtxid()),
            ScriptFlags::POST_TAPROOT,
        ));
        let without_wtxid =
            verifier.verify_inputs(&to_verify(&transaction, None, ScriptFlags::NONE));

        assert_eq!(under_other_flags, refusal());
        assert_eq!(without_wtxid, refusal());
        assert_eq!(inner.transactions_seen.load(Ordering::Relaxed), 2);
        assert_eq!(verifier.transactions_from_cache(), 0);
    }

    /// A node without a mempool has no cache: every transaction goes to the verifier, as without
    /// the wrapper.
    #[test]
    fn neutral_without_a_cache_every_transaction_is_verified() {
        let transaction = two_input_transaction();
        let inner = RefusingVerifier::default();
        let verifier = CachedScriptVerifier::new(&inner, None);
        let handed_over = to_verify(
            &transaction,
            Some(transaction.wtxid()),
            ScriptFlags::POST_TAPROOT,
        );

        let wrapped = verifier.verify_inputs(&handed_over);
        let alone = inner.verify_inputs(&handed_over);

        assert_eq!(wrapped, alone);
        assert_eq!(wrapped, refusal());
        assert_eq!(inner.transactions_seen.load(Ordering::Relaxed), 2);
    }

    /// Remembered, then forgotten (its block connected): verified again.
    #[test]
    fn inverse_a_transaction_forgotten_by_the_cache_is_verified_again() {
        let transaction = two_input_transaction();
        let inner = RefusingVerifier::default();
        let cache = cache_holding(&transaction, ScriptFlags::POST_TAPROOT);
        let verifier = CachedScriptVerifier::new(&inner, Some(cache.clone()));
        let handed_over = to_verify(
            &transaction,
            Some(transaction.wtxid()),
            ScriptFlags::POST_TAPROOT,
        );

        let remembered = verifier.verify_inputs(&handed_over);
        assert!(cache.write().forget(&transaction.wtxid()));
        let forgotten = verifier.verify_inputs(&handed_over);

        assert!(remembered.is_ok());
        assert_eq!(forgotten, refusal());
    }

    /// The admission remembers a transaction only when the verifier ran every script: a verifier
    /// that leaves an input uncovered vouches for nothing.
    #[test]
    fn derived_an_admission_with_an_uncovered_input_leaves_nothing_to_remember() {
        let every_input_verified = InputCounts {
            verified_inputs: 2,
            uncovered_inputs: 0,
        };
        let one_input_uncovered = InputCounts {
            verified_inputs: 1,
            uncovered_inputs: 1,
        };

        assert_eq!(
            flags_if_every_script_ran(every_input_verified, ScriptFlags::POST_TAPROOT),
            Some(ScriptFlags::POST_TAPROOT)
        );
        assert_eq!(
            flags_if_every_script_ran(one_input_uncovered, ScriptFlags::POST_TAPROOT),
            None
        );
    }

    /// A block of a coinbase and `payments`, with the identifiers its decoding hashes.
    fn block_of(payments: &[Transaction]) -> IdentifiedBlock {
        let mut transactions = vec![two_input_transaction()];
        transactions.extend_from_slice(payments);
        let block = Block {
            header: BlockHeader {
                version: 4,
                previous_block_hash: BlockHash::default(),
                merkle_root: MerkleRoot::default(),
                time: 0,
                bits: 0,
                nonce: 0,
            },
            transactions,
        };
        let bytes = block.encode(TransactionEncoding::WithWitness);
        Block::decode_exact_with_identifiers(&bytes).unwrap()
    }

    /// `count` payments of two inputs each, no two alike.
    fn payments(count: usize) -> Vec<Transaction> {
        let numbers = 0..u32::try_from(count).unwrap();
        let numbered = numbers.map(|lock_time| Transaction {
            lock_time,
            ..two_input_transaction()
        });
        numbered.collect()
    }

    /// The payments of a block that leaves are not run again in the block that takes its place, under the same rules.
    #[test]
    fn passing_the_payments_of_a_block_that_left_are_not_run_again() {
        let payments = payments(MOST_INPUTS_FOR_ONE_THREAD);
        let left = block_of(&payments);
        let mut in_another_order = payments.clone();
        in_another_order.reverse();
        let next = block_of(&in_another_order);
        let cache = SharedScriptCache::default();
        let rules = ScriptFlags::POST_TAPROOT;
        assert_eq!(cache.threads_for(&next, rules), BlockThreads::AsManyAsGiven);

        cache.note_block_left(&left, BlockScripts::PassedUnder(rules));

        let nothing_left = ScriptsLeftToVerify::of_first_block(Vec::new());
        let plan = cache.validation_plan_for(&next, rules);
        assert_eq!(
            plan,
            BlockValidationPlan::ThisThreadWhileCheap(nothing_left)
        );
    }

    /// The same payment with another witness has the same txid, and another wtxid: its scripts are run.
    #[test]
    fn breaking_a_payment_of_a_block_that_left_with_another_witness_is_run() {
        let payment = payments(1).remove(0);
        let mut with_another_witness = payment.clone();
        with_another_witness.inputs[0].witness = Witness::from_items(vec![vec![1]]);
        assert_eq!(with_another_witness.txid(), payment.txid());
        let rules = ScriptFlags::POST_TAPROOT;
        let cache = SharedScriptCache::default();
        cache.note_block_left(
            &block_of(std::slice::from_ref(&payment)),
            BlockScripts::PassedUnder(rules),
        );
        let inner = RefusingVerifier::default();
        let verifier = CachedScriptVerifier::new(&inner, Some(cache));
        let verdict_of = |transaction: &Transaction, asked: ScriptFlags| {
            verifier.verify_inputs(&to_verify(transaction, Some(transaction.wtxid()), asked))
        };

        assert!(verdict_of(&payment, rules).is_ok());
        assert_eq!(verdict_of(&with_another_witness, rules), refusal());
        assert_eq!(verdict_of(&payment, ScriptFlags::NONE), refusal());
    }

    /// Of a block whose scripts were spared, nothing is remembered; nor of the transaction that makes the coins of a block.
    #[test]
    fn neutral_a_block_whose_scripts_are_unknown_leaves_nothing_to_remember() {
        // The first one is made as the transaction that makes the coins.
        let block = block_of(&payments(4)[1..]);
        let cache = SharedScriptCache::default();

        cache.note_block_left(&block, BlockScripts::Unknown);
        assert!(cache.read().is_empty());

        cache.note_block_left(&block, BlockScripts::PassedUnder(ScriptFlags::NONE));
        assert_eq!(cache.read().len(), 3);
        let coinbase = block.identifiers()[0].wtxid;
        assert!(!cache.read().contains(coinbase, ScriptFlags::NONE));
    }

    #[test]
    fn inverse_a_block_confirmed_takes_its_payments_out_of_the_cache() {
        let payments = payments(3);
        let cache = SharedScriptCache::default();
        cache.note_block_left(
            &block_of(&payments),
            BlockScripts::PassedUnder(ScriptFlags::NONE),
        );

        cache.forget_block(&block_of(&payments[..2]));

        assert_eq!(cache.read().len(), 1);
        assert!(
            cache
                .read()
                .contains(payments[2].wtxid(), ScriptFlags::NONE)
        );
    }

    /// One thread is enough for a block whose scripts passed on admission, and for one with little left to verify; past
    /// the bound, the others are woken.
    #[test]
    fn passing_a_block_wakes_other_threads_only_for_enough_inputs_left_to_verify() {
        let held = payments(1_000);
        let cache = SharedScriptCache::new(ScriptExecutionCache::default());
        for payment in &held {
            cache
                .write()
                .insert(payment.wtxid(), ScriptFlags::POST_TAPROOT);
        }
        let at_the_bound = payments(MOST_INPUTS_FOR_ONE_THREAD / 2);
        let past_the_bound = payments(MOST_INPUTS_FOR_ONE_THREAD / 2 + 1);
        let empty = SharedScriptCache::default();

        let threads = |known: &SharedScriptCache, payments: &[Transaction]| {
            known.threads_for(&block_of(payments), ScriptFlags::POST_TAPROOT)
        };

        assert_eq!(threads(&cache, &held), BlockThreads::ThisOne);
        assert_eq!(threads(&empty, &at_the_bound), BlockThreads::ThisOne);
        assert_eq!(
            threads(&empty, &past_the_bound),
            BlockThreads::AsManyAsGiven
        );
    }

    /// Scripts that passed under other rules are still to verify.
    #[test]
    fn breaking_scripts_that_passed_under_other_flags_count_as_left_to_verify() {
        let held = payments(MOST_INPUTS_FOR_ONE_THREAD);
        let cache = SharedScriptCache::new(ScriptExecutionCache::default());
        for payment in &held {
            cache.write().insert(payment.wtxid(), ScriptFlags::NONE);
        }

        let threads = cache.threads_for(&block_of(&held), ScriptFlags::POST_TAPROOT);

        assert_eq!(threads, BlockThreads::AsManyAsGiven);
    }

    /// The plan names the transactions whose scripts did not pass on admission, by their place in
    /// the block: the validation weighs their scripts, and those alone.
    #[test]
    fn passing_the_plan_names_the_transactions_whose_scripts_did_not_pass() {
        let in_the_block = payments(5);
        let cache = SharedScriptCache::new(ScriptExecutionCache::default());
        for payment in [&in_the_block[1], &in_the_block[3]] {
            cache
                .write()
                .insert(payment.wtxid(), ScriptFlags::POST_TAPROOT);
        }

        let plan = cache.validation_plan_for(&block_of(&in_the_block), ScriptFlags::POST_TAPROOT);

        let scripts_left = ScriptsLeftToVerify::of_first_block(vec![1, 3, 5]);
        assert_eq!(
            plan,
            BlockValidationPlan::ThisThreadWhileCheap(scripts_left)
        );
    }

    /// The threads said of a block are those of its plan, on both sides of the bound.
    #[test]
    fn derived_the_threads_of_a_block_are_those_of_its_plan() {
        let empty = SharedScriptCache::default();
        let few = block_of(&payments(MOST_INPUTS_FOR_ONE_THREAD / 2));
        let many = block_of(&payments(MOST_INPUTS_FOR_ONE_THREAD / 2 + 1));

        let plan_of_few = empty.validation_plan_for(&few, ScriptFlags::POST_TAPROOT);
        let plan_of_many = empty.validation_plan_for(&many, ScriptFlags::POST_TAPROOT);

        assert!(matches!(
            plan_of_few,
            BlockValidationPlan::ThisThreadWhileCheap(_)
        ));
        assert_eq!(plan_of_many, BlockValidationPlan::EveryThread);
        assert_eq!(
            empty.threads_for(&few, ScriptFlags::POST_TAPROOT),
            BlockThreads::ThisOne
        );
        assert_eq!(
            empty.threads_for(&many, ScriptFlags::POST_TAPROOT),
            BlockThreads::AsManyAsGiven
        );
    }

    /// The mempool's cache and the one blocks read are the same: what the mempool remembers, the
    /// shared handle sees.
    #[test]
    fn derived_the_shared_handle_sees_what_the_mempool_remembers() {
        let transaction = two_input_transaction();
        let shared = SharedScriptCache::default();
        let handle = shared.clone();

        shared
            .write()
            .insert(transaction.wtxid(), ScriptFlags::POST_TAPROOT);

        assert!(
            handle
                .read()
                .contains(transaction.wtxid(), ScriptFlags::POST_TAPROOT)
        );
    }
}
