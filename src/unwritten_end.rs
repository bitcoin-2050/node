//! The end of a file that a power cut left longer than what was written in it: the disk had its new length before its bytes, and gives
//! zeros in their place. A file that grows by whole records ends then with zeros, from the start of a record or from the middle of one:
//! it is a write cut short, not a file that the disk changed.

use std::io::{self, Read};

/// The least that a disk writes at once: a write cut short stops at a multiple of it.
const SECTOR_BYTES: u64 = 512;
/// The bytes read at a time.
const CHUNK_BYTES: usize = 64 * 1024;

/// Whether `bytes` are what a disk gives for those that it never had.
pub(crate) fn is_never_written(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

/// Whether a write that a power cut stopped may have left what it wrote under `written_end` and not what goes on to `whole_end`, both
/// offsets in the file.
pub(crate) fn may_have_stopped_between(written_end: u64, whole_end: u64) -> bool {
    written_end.next_multiple_of(SECTOR_BYTES) < whole_end
}

/// [`is_never_written`] for the next `rest_bytes` of `source`, the last ones of the file: anything else after zeros is a damage.
///
/// # Errors
///
/// The source's.
pub(crate) fn is_rest_never_written(source: &mut impl Read, rest_bytes: u64) -> io::Result<bool> {
    let mut chunk = vec![0_u8; CHUNK_BYTES];
    let mut unread_bytes = rest_bytes;
    while unread_bytes > 0 {
        let chunk_bytes = usize::try_from(unread_bytes)
            .unwrap_or(usize::MAX)
            .min(CHUNK_BYTES);
        let read_part = chunk.get_mut(..chunk_bytes).unwrap_or_default();
        source.read_exact(read_part)?;
        if !is_never_written(read_part) {
            return Ok(false);
        }
        unread_bytes = unread_bytes.saturating_sub(u64::try_from(chunk_bytes).unwrap_or(u64::MAX));
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_zeros_to_the_end_were_never_written() {
        let zeros = vec![0_u8; 2 * CHUNK_BYTES + 1];
        let length = u64::try_from(zeros.len()).unwrap();

        assert!(is_rest_never_written(&mut zeros.as_slice(), length).unwrap());
    }

    #[test]
    fn derived_a_write_stops_where_a_sector_does() {
        assert!(may_have_stopped_between(512, 520));
        assert!(may_have_stopped_between(505, 520));
        assert!(!may_have_stopped_between(513, 520));
        assert!(!may_have_stopped_between(505, 512));
    }

    /// Whatever the place of the one byte that is not zero, the last one included.
    #[test]
    fn breaking_one_byte_after_zeros_tells_a_damage() {
        for place in [0, 1, CHUNK_BYTES, 2 * CHUNK_BYTES] {
            let mut bytes = vec![0_u8; 2 * CHUNK_BYTES + 1];
            bytes[place] = 1;
            let length = u64::try_from(bytes.len()).unwrap();

            let is_unwritten = is_rest_never_written(&mut bytes.as_slice(), length).unwrap();

            assert!(!is_unwritten, "byte {place}");
        }
    }
}
