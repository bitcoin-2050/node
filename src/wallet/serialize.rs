//! The serialization of the values the wallet writes and reads back (its records, its PSBTs):
//! `CompactSize` lengths and length-prefixed byte strings.

use bitcoin2050_primitives::{ByteReader, DecodeError};

/// Appends a `CompactSize`.
pub fn write_compact_size(out: &mut Vec<u8>, value: usize) {
    let value = u64::try_from(value).unwrap_or(u64::MAX);
    bitcoin2050_primitives::write_compact_size(out, value);
}

/// Appends `bytes` behind their `CompactSize` length.
pub fn write_var_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_compact_size(out, bytes.len());
    out.extend_from_slice(bytes);
}

/// A length-prefixed byte string.
///
/// # Errors
///
/// The reader's error: short input, a non-canonical or too large length.
pub fn read_var_bytes<'input>(
    reader: &mut ByteReader<'input>,
) -> Result<&'input [u8], DecodeError> {
    reader.read_length_prefixed_bytes()
}

/// A length-prefixed UTF-8 string; `None` when the bytes are not UTF-8.
///
/// # Errors
///
/// The reader's error.
pub fn read_var_string(reader: &mut ByteReader<'_>) -> Result<Option<String>, DecodeError> {
    let bytes = read_var_bytes(reader)?;
    Ok(String::from_utf8(bytes.to_vec()).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin2050_primitives::DecodeErrorKind;

    #[test]
    fn passing_a_string_round_trips() {
        let mut out = Vec::new();
        write_var_bytes(&mut out, b"walletdescriptor");
        let mut reader = ByteReader::new(&out);
        assert_eq!(
            read_var_string(&mut reader).unwrap().as_deref(),
            Some("walletdescriptor")
        );
    }

    #[test]
    fn breaking_a_length_past_the_end_is_refused() {
        let bytes = [0x05, b'a', b'b'];
        let mut reader = ByteReader::new(&bytes);
        assert_eq!(
            read_var_bytes(&mut reader).map_err(|error| error.kind),
            Err(DecodeErrorKind::UnexpectedEnd {
                needed_bytes: 5,
                available_bytes: 2
            })
        );
    }

    #[test]
    fn neutral_an_empty_string_is_one_zero_byte() {
        let mut out = Vec::new();
        write_var_bytes(&mut out, b"");
        assert_eq!(out, vec![0]);
    }

    #[test]
    fn inverse_a_long_length_uses_the_three_byte_form() {
        let mut out = Vec::new();
        write_compact_size(&mut out, 300);
        assert_eq!(out, vec![0xfd, 0x2c, 0x01]);
        let mut reader = ByteReader::new(&out);
        assert_eq!(reader.read_compact_size().unwrap(), 300);
    }

    #[test]
    fn derived_invalid_utf8_reads_as_no_string() {
        let bytes = [0x01, 0xff];
        let mut reader = ByteReader::new(&bytes);
        assert_eq!(read_var_string(&mut reader).unwrap(), None);
    }
}
