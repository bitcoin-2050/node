//! What `-deprecatedrpc` keeps of the answers of commands: members that are on their way out.

use super::context::RpcContext;

/// The warnings in one text, as they once were.
pub(crate) const ONE_WARNING: &str = "warnings";
/// Whether a payment says that it may be replaced (BIP125), which no longer decides anything.
pub(crate) const REPLACEABILITY: &str = "bip125";
/// Whether the mempool takes replacements of payments that do not say so: it always does.
pub(crate) const FULL_REPLACEMENT: &str = "fullrbf";

/// Whether the operator asked to keep `word`.
pub(crate) fn is_kept(context: &RpcContext, word: &str) -> bool {
    context.deprecated_methods.contains(word)
}
