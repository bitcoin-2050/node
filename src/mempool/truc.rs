//! The rules of TRUC transactions, version 3 (BIP431).

use std::collections::BTreeSet;

use bitcoin2050_primitives::{Transaction, Txid, Wtxid};

use super::Mempool;

#[cfg(test)]
#[path = "truc_tests.rs"]
mod tests;

/// The version of a transaction that accepts the rules of BIP431.
pub const TRUC_VERSION: i32 = 3;
/// `TRUC_ANCESTOR_LIMIT` and `TRUC_DESCENDANT_LIMIT`: a transaction and one other.
const TRUC_ANCESTOR_LIMIT: usize = 2;
const TRUC_DESCENDANT_LIMIT: usize = 2;
const TRUC_MAX_VSIZE_VBYTES: u64 = 10_000;
const TRUC_CHILD_MAX_VSIZE_VBYTES: u64 = 1_000;

/// What the TRUC checks need to know of the transaction checked.
#[derive(Debug, Clone, Copy)]
pub struct TrucCandidate<'transaction> {
    pub transaction: &'transaction Transaction,
    pub txid: Txid,
    pub wtxid: Wtxid,
    /// Its virtual size.
    pub vsize_vbytes: u64,
}

/// A TRUC rule broken, with its message, and the sibling that may be evicted instead of refusing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrucViolation {
    /// The debug message.
    pub detail: String,
    /// The sibling whose eviction can be considered.
    pub evictable_sibling: Option<Txid>,
}

impl TrucViolation {
    fn refused(detail: String) -> TrucViolation {
        TrucViolation {
            detail,
            evictable_sibling: None,
        }
    }
}

impl Mempool {
    /// The TRUC rules for `candidate`, whose mempool parents are `mempool_parents` and direct
    /// conflicts `direct_conflicts`.
    ///
    /// # Errors
    ///
    /// The [`TrucViolation`].
    pub fn check_truc_single(
        &self,
        candidate: TrucCandidate<'_>,
        mempool_parents: &[Txid],
        direct_conflicts: &BTreeSet<Txid>,
    ) -> Result<(), TrucViolation> {
        self.check_truc_inheritance(candidate, mempool_parents)?;
        if candidate.transaction.version != TRUC_VERSION {
            return Ok(());
        }
        if candidate.vsize_vbytes > TRUC_MAX_VSIZE_VBYTES {
            return Err(TrucViolation::refused(too_big(
                candidate,
                TRUC_MAX_VSIZE_VBYTES,
            )));
        }
        if mempool_parents.len().saturating_add(1) > TRUC_ANCESTOR_LIMIT {
            return Err(TrucViolation::refused(too_many_ancestors(candidate)));
        }
        let Some(parent) = mempool_parents.first() else {
            return Ok(());
        };
        self.check_truc_parent(candidate, *parent, direct_conflicts)
    }

    /// Neither a version 3 transaction spending another version, nor the reverse.
    fn check_truc_inheritance(
        &self,
        candidate: TrucCandidate<'_>,
        mempool_parents: &[Txid],
    ) -> Result<(), TrucViolation> {
        let is_truc = candidate.transaction.version == TRUC_VERSION;
        for parent_txid in mempool_parents {
            let Some(parent) = self.entry(parent_txid) else {
                continue;
            };
            let is_parent_truc = parent.transaction.version == TRUC_VERSION;
            if is_truc != is_parent_truc {
                let detail = inheritance_message(candidate, is_truc, parent.txid, parent.wtxid);
                return Err(TrucViolation::refused(detail));
            }
        }
        Ok(())
    }

    /// The parent's own ancestors, the child's size, and the parent's other children.
    fn check_truc_parent(
        &self,
        candidate: TrucCandidate<'_>,
        parent: Txid,
        direct_conflicts: &BTreeSet<Txid>,
    ) -> Result<(), TrucViolation> {
        let parent_ancestor_count = self.ancestors_of(&parent).len().saturating_add(1);
        if parent_ancestor_count.saturating_add(1) > TRUC_ANCESTOR_LIMIT {
            return Err(TrucViolation::refused(too_many_ancestors(candidate)));
        }
        if candidate.vsize_vbytes > TRUC_CHILD_MAX_VSIZE_VBYTES {
            let detail = too_big_child(candidate, TRUC_CHILD_MAX_VSIZE_VBYTES);
            return Err(TrucViolation::refused(detail));
        }
        let mut descendants = self.descendants_of(&parent);
        descendants.remove(&parent);
        let parent_descendant_count = descendants.len().saturating_add(1);
        let will_child_be_replaced = descendants
            .iter()
            .any(|child| direct_conflicts.contains(child));
        if parent_descendant_count.saturating_add(1) <= TRUC_DESCENDANT_LIMIT
            || will_child_be_replaced
        {
            return Ok(());
        }
        Err(self.descendant_limit_violation(parent, &descendants))
    }

    /// The parent would have too many descendants: refused, or its only child may be evicted as a
    /// sibling when that child has no other ancestor.
    fn descendant_limit_violation(
        &self,
        parent: Txid,
        descendants: &std::collections::HashSet<Txid>,
    ) -> TrucViolation {
        let parent_witness_id = self
            .entry(&parent)
            .map_or_else(Wtxid::default, |entry| entry.wtxid);
        let detail = exceeds_descendants(parent, parent_witness_id);
        let mut only_child = None;
        if descendants.len() == 1 {
            only_child = descendants.iter().next().copied();
        }
        let evictable_sibling = only_child.filter(|child| self.ancestors_of(child).len() == 1);
        TrucViolation {
            detail,
            evictable_sibling,
        }
    }

    /// The TRUC rules for `candidate` within `package` (topologically sorted), its mempool parents
    /// `mempool_parents`.
    ///
    /// # Errors
    ///
    /// The debug message.
    pub fn check_truc_in_package(
        &self,
        candidate: TrucCandidate<'_>,
        package: &[TrucCandidate<'_>],
        mempool_parents: &[Txid],
    ) -> Result<(), String> {
        let in_package_parents = in_package_parents_of(candidate, package);
        if candidate.transaction.version != TRUC_VERSION {
            return self.check_non_truc_in_package(candidate, &in_package_parents, mempool_parents);
        }
        if candidate.vsize_vbytes > TRUC_MAX_VSIZE_VBYTES {
            return Err(too_big(candidate, TRUC_MAX_VSIZE_VBYTES));
        }
        let parent_count = mempool_parents
            .len()
            .saturating_add(in_package_parents.len());
        if parent_count.saturating_add(1) > TRUC_ANCESTOR_LIMIT {
            return Err(too_many_ancestors(candidate));
        }
        if let Some(parent) = mempool_parents.first() {
            let parent_ancestor_count = self.ancestors_of(parent).len().saturating_add(1);
            let total = parent_ancestor_count
                .saturating_add(in_package_parents.len())
                .saturating_add(1);
            if total > TRUC_ANCESTOR_LIMIT {
                return Err(too_many_ancestors(candidate));
            }
        }
        if parent_count == 0 {
            return Ok(());
        }
        self.check_truc_child_in_package(candidate, package, &in_package_parents, mempool_parents)
    }

    /// A version 3 child in a package: its size, its parent's version, no sibling in the package,
    /// no child of its own in the package, no other child of its parent held.
    fn check_truc_child_in_package(
        &self,
        candidate: TrucCandidate<'_>,
        package: &[TrucCandidate<'_>],
        in_package_parents: &[TrucCandidate<'_>],
        mempool_parents: &[Txid],
    ) -> Result<(), String> {
        if candidate.vsize_vbytes > TRUC_CHILD_MAX_VSIZE_VBYTES {
            return Err(too_big_child(candidate, TRUC_CHILD_MAX_VSIZE_VBYTES));
        }
        let parent = self.package_parent_info(mempool_parents, in_package_parents)?;
        if parent.version != TRUC_VERSION {
            return Err(format!(
                "version=3 tx {} (wtxid={}) cannot spend from non-version=3 tx {} (wtxid={})",
                candidate.txid, candidate.wtxid, parent.txid, parent.wtxid
            ));
        }
        for other in package {
            if other.wtxid == candidate.wtxid {
                continue;
            }
            for input in &other.transaction.inputs {
                if input.previous_output.txid == parent.txid {
                    return Err(exceeds_descendants(parent.txid, parent.wtxid));
                }
                if input.previous_output.txid == candidate.txid {
                    return Err(format!(
                        "tx {} (wtxid={}) would have too many ancestors",
                        other.txid, other.wtxid
                    ));
                }
            }
        }
        if parent.has_mempool_descendant {
            return Err(exceeds_descendants(parent.txid, parent.wtxid));
        }
        Ok(())
    }

    /// The one parent of a version 3 child, held or in the package (`ParentInfo`).
    fn package_parent_info(
        &self,
        mempool_parents: &[Txid],
        in_package_parents: &[TrucCandidate<'_>],
    ) -> Result<ParentInfo, String> {
        if let Some(parent_txid) = mempool_parents.first() {
            let parent = self
                .entry(parent_txid)
                .ok_or_else(|| format!("parent {parent_txid} left the mempool"))?;
            return Ok(ParentInfo {
                txid: parent.txid,
                wtxid: parent.wtxid,
                version: parent.transaction.version,
                has_mempool_descendant: self.descendants_of(parent_txid).len() > 1,
            });
        }
        let parent = in_package_parents
            .first()
            .ok_or_else(|| "no parent found".to_owned())?;
        Ok(ParentInfo {
            txid: parent.txid,
            wtxid: parent.wtxid,
            version: parent.transaction.version,
            has_mempool_descendant: false,
        })
    }

    /// A transaction of another version may not spend a version 3 one, held or packaged.
    fn check_non_truc_in_package(
        &self,
        candidate: TrucCandidate<'_>,
        in_package_parents: &[TrucCandidate<'_>],
        mempool_parents: &[Txid],
    ) -> Result<(), String> {
        for parent_txid in mempool_parents {
            let Some(parent) = self.entry(parent_txid) else {
                continue;
            };
            if parent.transaction.version == TRUC_VERSION {
                return Err(inheritance_message(
                    candidate,
                    false,
                    parent.txid,
                    parent.wtxid,
                ));
            }
        }
        for parent in in_package_parents {
            if parent.transaction.version == TRUC_VERSION {
                return Err(inheritance_message(
                    candidate,
                    false,
                    parent.txid,
                    parent.wtxid,
                ));
            }
        }
        Ok(())
    }
}

/// What the package check reads of a version 3 child's parent.
struct ParentInfo {
    txid: Txid,
    wtxid: Wtxid,
    version: i32,
    has_mempool_descendant: bool,
}

/// The transactions before `candidate` in `package` that it spends.
fn in_package_parents_of<'package>(
    candidate: TrucCandidate<'_>,
    package: &[TrucCandidate<'package>],
) -> Vec<TrucCandidate<'package>> {
    let mut parents = Vec::new();
    for other in package {
        if other.wtxid == candidate.wtxid {
            break;
        }
        let is_parent = candidate
            .transaction
            .inputs
            .iter()
            .any(|input| input.previous_output.txid == other.txid);
        if is_parent {
            parents.push(*other);
        }
    }
    parents
}

fn inheritance_message(
    candidate: TrucCandidate<'_>,
    is_candidate_truc: bool,
    parent_txid: Txid,
    parent_witness_id: Wtxid,
) -> String {
    let (spender_version, spent_version) = if is_candidate_truc {
        ("version=3", "non-version=3")
    } else {
        ("non-version=3", "version=3")
    };
    format!(
        "{spender_version} tx {} (wtxid={}) cannot spend from {spent_version} tx {parent_txid} (wtxid={parent_witness_id})",
        candidate.txid, candidate.wtxid
    )
}

fn too_big(candidate: TrucCandidate<'_>, limit_vbytes: u64) -> String {
    format!(
        "version=3 tx {} (wtxid={}) is too big: {} > {limit_vbytes} virtual bytes",
        candidate.txid, candidate.wtxid, candidate.vsize_vbytes
    )
}

fn too_big_child(candidate: TrucCandidate<'_>, limit_vbytes: u64) -> String {
    format!(
        "version=3 child tx {} (wtxid={}) is too big: {} > {limit_vbytes} virtual bytes",
        candidate.txid, candidate.wtxid, candidate.vsize_vbytes
    )
}

fn too_many_ancestors(candidate: TrucCandidate<'_>) -> String {
    format!(
        "tx {} (wtxid={}) would have too many ancestors",
        candidate.txid, candidate.wtxid
    )
}

fn exceeds_descendants(parent_txid: Txid, parent_witness_id: Wtxid) -> String {
    format!("tx {parent_txid} (wtxid={parent_witness_id}) would exceed descendant count limit")
}
