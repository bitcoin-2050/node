//! What tells that the disk gives back the bytes it was given.

use std::hash::Hasher;

use twox_hash::XxHash64;

/// The checksum of `bytes`, kept beside them. `place` says which part of the file they are: the whole of another part is
/// told from this one.
pub(crate) fn checksum_of(bytes: &[u8], place: u64) -> u64 {
    let mut hasher = XxHash64::with_seed(place);
    hasher.write(bytes);
    hasher.finish()
}
