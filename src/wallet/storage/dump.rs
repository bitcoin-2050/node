//! The text format wallets are exchanged in.

use std::collections::BTreeMap;

use bitcoin2050_primitives::Sha256;

use crate::wallet::descriptor::display::hex_of;

/// The first field of a dump (`DUMP_MAGIC`).
const DUMP_MAGIC: &str = "BITCOIN_CORE_WALLET_DUMP";
/// The only version the node reads and writes (`DUMP_VERSION`).
const DUMP_VERSION: u32 = 1;
/// The only database format the node accepts in a dump it reads.
const READ_FORMAT: &str = "sqlite";

/// The database a dump's records come from, which its format line names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DumpFormat {
    /// A wallet of the usual format.
    Descriptor,
    /// A legacy wallet, read without the library: `bdb`.
    LegacyWallet,
}

impl DumpFormat {
    /// Its name in the format line.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            DumpFormat::Descriptor => "sqlite",
            DumpFormat::LegacyWallet => "bdb",
        }
    }
}
const CHECKSUM_BYTES: usize = 32;

/// A dump's records, key and value, in the file's order.
pub type DumpRecords = Vec<(Vec<u8>, Vec<u8>)>;

/// Why a dump was refused: the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpError {
    /// The text.
    pub message: String,
}

fn dump_error(message: String) -> DumpError {
    DumpError { message }
}

fn shown(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The dump of the node's `records` in key order, a descriptor dump.
#[must_use]
pub fn write_dump(records: &BTreeMap<Vec<u8>, Vec<u8>>) -> String {
    write_dump_in_order(
        DumpFormat::Descriptor,
        records
            .iter()
            .map(|(key, value)| (key.as_slice(), value.as_slice())),
    )
}

/// The dump of `records` of a `format` database in the order given.
#[must_use]
pub fn write_dump_in_order<'records>(
    format: DumpFormat,
    records: impl IntoIterator<Item = (&'records [u8], &'records [u8])>,
) -> String {
    let mut hasher = Sha256::new();
    let mut text = String::new();
    let mut push_line = |line: String| {
        hasher.update(line.as_bytes());
        text.push_str(&line);
    };
    push_line(format!("{DUMP_MAGIC},{DUMP_VERSION}\n"));
    push_line(format!("format,{}\n", format.name()));
    for (key, value) in records {
        push_line(format!("{},{}\n", hex_of(key), hex_of(value)));
    }
    let checksum = Sha256::digest(&hasher.finalize());
    text.push_str("checksum,");
    text.push_str(&hex_of(&checksum));
    text.push('\n');
    text
}

/// A dump read up to one delimiter after another: it says when it ran out before one, and fails when
/// there was nothing left.
#[derive(Debug, Clone)]
pub struct DumpReader<'bytes> {
    bytes: &'bytes [u8],
    position: usize,
    is_good: bool,
    hasher: Sha256,
}

impl<'bytes> DumpReader<'bytes> {
    /// A reader at the start of `bytes`.
    #[must_use]
    pub fn new(bytes: &'bytes [u8]) -> DumpReader<'bytes> {
        DumpReader {
            bytes,
            position: 0,
            is_good: true,
            hasher: Sha256::new(),
        }
    }

    /// The bytes up to `delimiter`, which is consumed.
    fn getline(&mut self, delimiter: u8) -> &'bytes [u8] {
        let rest = self.bytes.get(self.position..).unwrap_or_default();
        let Some(found) = rest.iter().position(|byte| *byte == delimiter) else {
            self.position = self.bytes.len();
            self.is_good = false;
            return rest;
        };
        self.position = self.position.saturating_add(found).saturating_add(1);
        rest.get(..found).unwrap_or_default()
    }

    /// `field,value` up to the newline, the pair the format is made of.
    fn read_pair(&mut self) -> (&'bytes [u8], &'bytes [u8]) {
        let field = self.getline(b',');
        let value = self.getline(b'\n');
        (field, value)
    }

    fn hash_line(&mut self, field: &[u8], value: &[u8]) {
        self.hasher.update(field);
        self.hasher.update(b",");
        self.hasher.update(value);
        self.hasher.update(b"\n");
    }

    /// The identifier, version and format lines.
    ///
    /// # Errors
    ///
    /// [`DumpError`] with the message.
    pub fn read_header(&mut self) -> Result<(), DumpError> {
        let (magic, version) = self.read_pair();
        if magic != DUMP_MAGIC.as_bytes() {
            return Err(dump_error(format!(
                "Error: Dumpfile identifier record is incorrect. Got \"{}\", expected \"{DUMP_MAGIC}\".",
                shown(magic)
            )));
        }
        let parsed_version = parse_unsigned(version);
        let Some(parsed_version) = parsed_version else {
            return Err(dump_error(format!(
                "Error: Unable to parse version {} as a uint32_t",
                shown(version)
            )));
        };
        if parsed_version != DUMP_VERSION {
            return Err(dump_error(format!(
                "Error: Dumpfile version is not supported. This version of bitcoin2050-wallet only supports version 1 dumpfiles. Got dumpfile with version {}",
                shown(version)
            )));
        }
        self.hash_line(magic, version);
        let (format_key, format_value) = self.read_pair();
        if format_key != b"format" {
            return Err(dump_error(format!(
                "Error: Dumpfile format record is incorrect. Got \"{}\", expected \"format\".",
                shown(format_key)
            )));
        }
        if format_value != READ_FORMAT.as_bytes() {
            return Err(dump_error(format!(
                "Error: Dumpfile specifies an unsupported database format ({}). Only dumps of descriptor wallets are supported",
                shown(format_value)
            )));
        }
        self.hash_line(format_key, format_value);
        Ok(())
    }

    /// The records after the header, in the file's order, then the checksum checked.
    ///
    /// # Errors
    ///
    /// [`DumpError`] with the message.
    pub fn read_records(&mut self) -> Result<DumpRecords, DumpError> {
        let mut records = Vec::new();
        let mut checksum = [0_u8; CHECKSUM_BYTES];
        while self.is_good {
            let (key, value) = self.read_pair();
            if key == b"checksum" {
                let parsed = parse_hex_lenient(value).unwrap_or_default();
                checksum = parsed.try_into().map_err(|_| {
                    dump_error("Error: Checksum is not the correct size".to_owned())
                })?;
                break;
            }
            self.hash_line(key, value);
            if key.is_empty() || value.is_empty() {
                continue;
            }
            let key_bytes = parse_hex_strict(key).ok_or_else(|| {
                dump_error(format!("Error: Got key that was not hex: {}", shown(key)))
            })?;
            let value_bytes = parse_hex_strict(value).ok_or_else(|| {
                dump_error(format!(
                    "Error: Got value that was not hex: {}",
                    shown(value)
                ))
            })?;
            records.push((key_bytes, value_bytes));
        }
        let computed = Sha256::digest(&self.hasher.clone().finalize());
        // A checksum of zeros reads as missing.
        if checksum == [0_u8; CHECKSUM_BYTES] {
            return Err(dump_error("Error: Missing checksum".to_owned()));
        }
        if checksum != computed {
            return Err(dump_error(format!(
                "Error: Dumpfile checksum does not match. Computed {}, expected {}",
                hex_of(&computed),
                hex_of(&checksum)
            )));
        }
        Ok(records)
    }
}

/// The records of a dump, its checksum checked; a later record of a key replaces an earlier one.
///
/// # Errors
///
/// [`DumpError`] with the message.
pub fn read_dump(text: &str) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, DumpError> {
    let mut reader = DumpReader::new(text.as_bytes());
    reader.read_header()?;
    Ok(reader.read_records()?.into_iter().collect())
}

/// The number the whole text spells.
fn parse_unsigned(text: &[u8]) -> Option<u32> {
    let is_digits = !text.is_empty() && text.iter().all(u8::is_ascii_digit);
    if !is_digits {
        return None;
    }
    std::str::from_utf8(text).ok()?.parse().ok()
}

fn hex_value(digit: u8) -> Option<u8> {
    const HEX_RADIX: u32 = 16;
    let value = char::from(digit).to_digit(HEX_RADIX)?;
    u8::try_from(value).ok()
}

/// Even-length hex with nothing else.
fn parse_hex_strict(text: &[u8]) -> Option<Vec<u8>> {
    if text.is_empty() || !text.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    let (pairs, _) = text.as_chunks::<2>();
    for [high, low] in pairs {
        bytes.push((hex_value(*high)? << 4) | hex_value(*low)?);
    }
    Some(bytes)
}

/// Hex pairs with whitespace allowed between them.
fn parse_hex_lenient(text: &[u8]) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut digits = text.iter().copied();
    while let Some(first) = digits.next() {
        if first.is_ascii_whitespace() || first == 0x0b {
            continue;
        }
        let second = digits.next()?;
        bytes.push((hex_value(first)? << 4) | hex_value(second)?);
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_records() -> BTreeMap<Vec<u8>, Vec<u8>> {
        let mut records = BTreeMap::new();
        records.insert(b"\x07version".to_vec(), vec![0x64, 0xe2, 0x04, 0x00]);
        records.insert(b"\x05flags".to_vec(), vec![4, 0, 0, 0, 4, 0, 0, 0]);
        records
    }

    #[test]
    fn passing_a_dump_reads_back_its_records() {
        let records = sample_records();
        assert_eq!(read_dump(&write_dump(&records)), Ok(records));
    }

    #[test]
    fn breaking_a_changed_record_or_header_gets_the_messages() {
        let dump = write_dump(&sample_records());
        let tampered = dump.replace("64e20400", "65e20400");
        assert!(
            read_dump(&tampered)
                .unwrap_err()
                .message
                .starts_with("Error: Dumpfile checksum does not match. Computed ")
        );
        let wrong_format = dump.replace("format,sqlite", "format,bdb");
        assert_eq!(
            read_dump(&wrong_format).unwrap_err().message,
            "Error: Dumpfile specifies an unsupported database format (bdb). Only dumps of descriptor wallets are supported"
        );
        let mut without_checksum = String::new();
        for line in dump.lines().take(3) {
            without_checksum.push_str(line);
            without_checksum.push('\n');
        }
        assert_eq!(
            read_dump(&without_checksum).unwrap_err().message,
            "Error: Missing checksum"
        );
        assert_eq!(
            read_dump("BITCOIN_CORE_WALLET_DUMP,2\n")
                .unwrap_err()
                .message,
            "Error: Dumpfile version is not supported. This version of bitcoin2050-wallet only supports version 1 dumpfiles. Got dumpfile with version 2"
        );
    }

    #[test]
    fn breaking_a_line_without_comma_runs_into_the_next() {
        let dump = write_dump(&sample_records());
        let broken = dump.replacen("\n0566", "\nzz\n0566", 1);
        assert_eq!(
            read_dump(&broken).unwrap_err().message,
            "Error: Got key that was not hex: zz\n05666c616773"
        );
        assert_eq!(
            read_dump("NOT_A_DUMP\nformat,sqlite\n")
                .unwrap_err()
                .message,
            "Error: Dumpfile identifier record is incorrect. Got \"NOT_A_DUMP\nformat\", expected \"BITCOIN_CORE_WALLET_DUMP\"."
        );
    }

    #[test]
    fn neutral_an_empty_wallet_dumps_to_its_header_and_checksum() {
        let dump = write_dump(&BTreeMap::new());
        assert_eq!(dump.lines().count(), 3);
        assert_eq!(read_dump(&dump), Ok(BTreeMap::new()));
    }

    #[test]
    fn inverse_the_order_written_is_the_order_read() {
        let in_order = [
            (b"\x05zzzzz".as_slice(), b"\x01".as_slice()),
            (b"\x05aaaaa".as_slice(), b"\x02".as_slice()),
        ];
        let dump = write_dump_in_order(DumpFormat::Descriptor, in_order);
        let mut reader = DumpReader::new(dump.as_bytes());
        reader.read_header().unwrap();
        let records = reader.read_records().unwrap();
        assert_eq!(records[0].0, b"\x05zzzzz".to_vec());
        assert_eq!(records[1].0, b"\x05aaaaa".to_vec());
    }

    #[test]
    fn derived_the_checksum_is_the_double_sha256_of_the_lines() {
        let dump = write_dump(&BTreeMap::new());
        let body = "BITCOIN_CORE_WALLET_DUMP,1\nformat,sqlite\n";
        let expected = Sha256::digest(&Sha256::digest(body.as_bytes()));
        assert!(dump.ends_with(&format!("checksum,{}\n", hex_of(&expected))));
        let zero_checksum = format!("{body}checksum,{}\n", "00".repeat(32));
        assert_eq!(
            read_dump(&zero_checksum).unwrap_err().message,
            "Error: Missing checksum"
        );
    }
}
