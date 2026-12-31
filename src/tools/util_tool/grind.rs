//! `grind <hex-block-header>`: looks for a nonce that meets the header's target, on every processor.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use bitcoin2050_consensus::{U256, decode_compact};
use bitcoin2050_primitives::{BlockHeader, ByteReader};

use crate::rpc::json::{decode_hex, hex_string};

/// The nonces one task hashes before it looks whether another task found one.
const NONCES_BETWEEN_CHECKS: u32 = 5000;

/// What one task needs: the header, the target, its place among the tasks, and what the tasks
/// share.
struct GrindTask<'shared> {
    header: BlockHeader,
    target: U256,
    offset: u32,
    step: u32,
    is_found: &'shared AtomicBool,
    found_nonce: &'shared AtomicU32,
}

/// The header with a nonce that meets its target, in hex (`Grind`).
///
/// # Errors
///
/// The texts: one argument, a header that decodes, a target that can be met.
pub fn grind_header_text(arguments: &[Vec<u8>]) -> Result<String, String> {
    let [header_text] = arguments else {
        return Err("Must specify block header to grind".to_owned());
    };
    let mut header =
        decode_hex_header(header_text).ok_or_else(|| "Could not decode block header".to_owned())?;
    let nonce = grind_nonce(&header, task_count())
        .ok_or_else(|| "Could not satisfy difficulty target".to_owned())?;
    header.nonce = nonce;
    Ok(hex_string(&header.encode()))
}

/// The header `text` holds: even-length hex, its first 80 bytes; bytes after them are not read.
fn decode_hex_header(text: &[u8]) -> Option<BlockHeader> {
    let text = std::str::from_utf8(text).ok()?;
    if text.is_empty() || !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = decode_hex(text)?;
    BlockHeader::decode(&mut ByteReader::new(&bytes)).ok()
}

/// The tasks the node starts: one per hardware thread, at least one.
pub(super) fn task_count() -> u32 {
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    u32::try_from(threads).unwrap_or(u32::MAX).max(1)
}

/// A nonce of `header` that meets its target, searched by `task_count` tasks; `None` when the
/// target is zero, negative or too large, or no nonce meets it.
#[must_use]
pub fn grind_nonce(header: &BlockHeader, task_count: u32) -> Option<u32> {
    let decoded = decode_compact(header.bits);
    if decoded.value.is_zero() || decoded.is_negative || decoded.is_overflowing {
        return None;
    }
    let is_found = AtomicBool::new(false);
    let found_nonce = AtomicU32::new(0);
    std::thread::scope(|scope| {
        for offset in 0..task_count {
            let task = GrindTask {
                header: *header,
                target: decoded.value,
                offset,
                step: task_count,
                is_found: &is_found,
                found_nonce: &found_nonce,
            };
            scope.spawn(move || run_grind_task(&task));
        }
    });
    if is_found.load(Ordering::SeqCst) {
        Some(found_nonce.load(Ordering::SeqCst))
    } else {
        None
    }
}

/// The last nonce a task starting at `offset` stops before (`finish`): the largest value `offset`
/// plus a multiple of `step` below `u32::MAX - step`.
fn finish_of(offset: u32, step: u32) -> u32 {
    let ceiling = u32::MAX - step;
    let aligned = ceiling - ceiling % step;
    // `offset` is below `step`: the sum stays below `u32::MAX`.
    aligned + offset
}

/// From `offset`, by `step`, until a nonce meets the target, another task found one, or the nonces
/// run out.
fn run_grind_task(task: &GrindTask<'_>) {
    let mut header = task.header;
    let finish = finish_of(task.offset, task.step);
    // It would wrap with more threads than any machine has.
    let stride = NONCES_BETWEEN_CHECKS.wrapping_mul(task.step);
    header.nonce = task.offset;
    while !task.is_found.load(Ordering::SeqCst) && header.nonce < finish {
        let next = if finish - header.nonce < stride {
            finish
        } else {
            header.nonce + stride
        };
        loop {
            if meets_target(&header, task.target) {
                let was_found = task.is_found.swap(true, Ordering::SeqCst);
                if !was_found {
                    task.found_nonce.store(header.nonce, Ordering::SeqCst);
                }
                return;
            }
            header.nonce = header.nonce.wrapping_add(task.step);
            if header.nonce == next {
                break;
            }
        }
    }
}

/// Whether the header's hash, read as a number, is at most `target`.
fn meets_target(header: &BlockHeader, target: U256) -> bool {
    let hash_bytes = *header.block_hash().as_hash().as_bytes();
    U256::from_little_endian_bytes(hash_bytes) <= target
}
