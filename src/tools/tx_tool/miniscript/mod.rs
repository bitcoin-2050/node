//! Miniscript, in a P2WSH witness script or in a leaf of a taproot output: what the library leaves to the node.

#[cfg(test)]
mod tests;

#[cfg(test)]
thread_local! {
    /// How many stacks this thread compared to find what satisfies a script.
    pub(crate) static STACKS_COMPARED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The bytes of a public key: 33 bytes after `0x02` or `0x03`, 65 after `0x04`, `0x06` or `0x07`.
#[must_use]
pub fn is_public_key_encoding(bytes: &[u8]) -> bool {
    const COMPRESSED_BYTES: usize = 33;
    const UNCOMPRESSED_BYTES: usize = 65;
    let expected_length = match bytes.first() {
        Some(0x02 | 0x03) => COMPRESSED_BYTES,
        Some(0x04 | 0x06 | 0x07) => UNCOMPRESSED_BYTES,
        _ => return false,
    };
    bytes.len() == expected_length
}
