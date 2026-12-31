//! The map from the addresses of the Internet to the networks that announce them, each with its number (`-asmap`). With it, two addresses of one
//! network are in one group, wherever they are in the space of the addresses: whoever rents machines in many ranges of one network does not pass
//! for many.
//!
//! The file is a tree of the bits of an address, written as steps without room between them: a step ends the way with a number, chooses a side by
//! the next bit, asks for some bits, or changes the number given when bits asked for do not come. It is read whole and checked before it is used:
//! no address can then lead out of it.

use std::fmt;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bitcoin2050_primitives::Sha256;
use bitcoin2050_utxo_store::held_files;

use crate::address_book::carried_ipv4;
use crate::rpc::json::hex_string;

/// The bits of an address, those of IPv4 written as addresses of IPv6.
const ADDRESS_BITS: u32 = 128;
/// The largest file read: thirty times the map of the whole Internet.
const MOST_FILE_BYTES: u64 = 64 << 20;
/// How many bits follow the kind of a step, by the class of its number.
const KIND_WIDTHS: [u32; 3] = [0, 0, 1];
const NETWORK_WIDTHS: [u32; 10] = [15, 16, 17, 18, 19, 20, 21, 22, 23, 24];
const PATTERN_WIDTHS: [u32; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
const DISTANCE_WIDTHS: [u32; 26] = [
    5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
    30,
];
/// The least number of each kind.
const LEAST_NETWORK: u32 = 1;
const LEAST_PATTERN: u32 = 2;
const LEAST_DISTANCE: u32 = 17;
/// The bits asked for by one step, eight at most: in a row of such steps, only one may ask for fewer.
const WHOLE_PATTERN_BITS: u32 = 8;
/// The bits that may be left after the last step, to end the last byte.
const MOST_PADDING_BITS: usize = 7;

/// The number of a network of the Internet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NetworkNumber(u32);

impl NetworkNumber {
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }

    #[cfg(test)]
    pub(crate) const fn numbered(value: u32) -> NetworkNumber {
        NetworkNumber(value)
    }
}

/// Why a map is not used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsMapError {
    /// The option without a file means a map inside the program: this one carries none.
    NoneInTheProgram,
    /// There is no such file.
    NotFound { path: PathBuf },
    /// The file does not read as a map.
    NotAMap { path: PathBuf },
}

impl fmt::Display for AsMapError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AsMapError::NoneInTheProgram => {
                formatter.write_str("Embedded asmap data not available")
            }
            AsMapError::NotFound { path } => {
                write!(
                    formatter,
                    "Could not find asmap file \"{}\"",
                    path.display()
                )
            }
            AsMapError::NotAMap { path } => write!(
                formatter,
                "Could not parse asmap file \"{}\"",
                path.display()
            ),
        }
    }
}

impl std::error::Error for AsMapError {}

/// A map, checked.
#[derive(Clone, PartialEq, Eq)]
pub struct AsMap {
    bytes: Arc<[u8]>,
    version: [u8; 32],
}

impl fmt::Debug for AsMap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AsMap")
            .field("size_bytes", &self.bytes.len())
            .field("version", &self.version_text())
            .finish()
    }
}

impl AsMap {
    /// The map that `text`, the value of `-asmap`, asks for: a file, sought in `network_directory` unless its whole path is given.
    ///
    /// # Errors
    ///
    /// [`AsMapError`]: no file is named, it is not there, or it is no map.
    pub fn asked_by(text: &str, network_directory: &Path) -> Result<AsMap, AsMapError> {
        if matches!(text, "" | "1") {
            return Err(AsMapError::NoneInTheProgram);
        }
        let path = network_directory.join(text);
        if !path.exists() {
            return Err(AsMapError::NotFound { path });
        }
        let bytes = bytes_of(&path).map_err(|refusal| {
            crate::log_warning!("the map of the networks (-asmap) does not open: {refusal}");
            AsMapError::NotAMap { path: path.clone() }
        })?;
        crate::log_info!(
            "Opened asmap file \"{}\" ({} bytes) from disk",
            path.display(),
            bytes.len()
        );
        AsMap::from_bytes(bytes).ok_or(AsMapError::NotAMap { path })
    }

    /// The map in `bytes`, `None` when an address could lead out of it.
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Option<AsMap> {
        let version = Sha256::digest(&bytes);
        is_whole(&bytes).then(|| AsMap {
            bytes: bytes.into(),
            version,
        })
    }

    /// The network that announces `address`; `None` when the map knows none.
    #[must_use]
    pub fn network_of(&self, address: IpAddr) -> Option<NetworkNumber> {
        let number = number_on_the_way_of(&self.bytes, bits_of(address))?;
        (number != 0).then_some(NetworkNumber(number))
    }

    /// The hash of the file: what tells one map from another.
    #[must_use]
    pub fn version_text(&self) -> String {
        hex_string(&self.version)
    }
}

/// The bytes of the file, no more than a map has.
fn bytes_of(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut file = held_files::open(path)?.take(MOST_FILE_BYTES.saturating_add(1));
    let read_bytes = file.read_to_end(&mut bytes)?;
    if u64::try_from(read_bytes).unwrap_or(u64::MAX) > MOST_FILE_BYTES {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    Ok(bytes)
}

/// The bits by which the map is walked: an address of IPv6 that carries one of IPv4 counts as the latter.
fn bits_of(address: IpAddr) -> u128 {
    let as_ipv6 = |ipv4_address: Ipv4Addr| ipv4_address.to_ipv6_mapped().to_bits();
    match address.to_canonical() {
        IpAddr::V4(ipv4_address) => as_ipv6(ipv4_address),
        IpAddr::V6(ipv6_address) => {
            carried_ipv4(ipv6_address).map_or_else(|| ipv6_address.to_bits(), as_ipv6)
        }
    }
}

/// What the map says at one point of the way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The way ends at this network.
    End(u32),
    /// The next bit chooses: the steps that follow for a zero, those this many bits further for a one.
    Choose(u32),
    /// The next bits must be these.
    Ask(Pattern),
    /// The number of an address whose bits are not those asked for, from here on.
    Otherwise(u32),
}

/// Some bits of an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Pattern {
    bit_count: u32,
    bits: u32,
}

impl Pattern {
    /// The highest bit of `number` says how many bits there are after it.
    fn of_number(number: u32) -> Option<Pattern> {
        let bit_count = number.checked_ilog2()?;
        let highest_bit = 1_u32.checked_shl(bit_count)?;
        Some(Pattern {
            bit_count,
            bits: number.checked_sub(highest_bit)?,
        })
    }
}

/// Reads the steps of a map one after the other.
#[derive(Debug, Clone, Copy)]
struct StepReader<'map> {
    bytes: &'map [u8],
    /// In bits.
    position: usize,
}

impl<'map> StepReader<'map> {
    fn at_the_start(bytes: &'map [u8]) -> StepReader<'map> {
        StepReader { bytes, position: 0 }
    }

    fn left_bits(&self) -> usize {
        let every_bit = self.bytes.len().saturating_mul(8);
        every_bit.saturating_sub(self.position)
    }

    /// The bits of a byte are written from its lowest.
    fn next_bit(&mut self) -> Option<bool> {
        let byte = self.bytes.get(self.position / 8)?;
        let bit = byte >> (self.position % 8) & 1;
        self.position = self.position.checked_add(1)?;
        Some(bit == 1)
    }

    /// A number of `bit_count` bits, from its highest.
    fn next_bits(&mut self, bit_count: u32) -> Option<u32> {
        let mut number = 0_u32;
        for _ in 0..bit_count {
            number = number.checked_mul(2)?;
            number = number.checked_add(u32::from(self.next_bit()?))?;
        }
        Some(number)
    }

    /// A number of `least` or more: a one for each class that is too low for it, a zero but for the last class, then its place in its class.
    fn next_number(&mut self, least: u32, widths: &[u32]) -> Option<u32> {
        let (last_width, other_widths) = widths.split_last()?;
        let mut first_of_class = least;
        for width in other_widths {
            if !self.next_bit()? {
                return self.next_bits(*width)?.checked_add(first_of_class);
            }
            first_of_class = first_of_class.checked_add(1_u32.checked_shl(*width)?)?;
        }
        self.next_bits(*last_width)?.checked_add(first_of_class)
    }

    fn next_step(&mut self) -> Option<Step> {
        match self.next_number(0, &KIND_WIDTHS)? {
            0 => self.next_network().map(Step::End),
            1 => {
                let distance = self.next_number(LEAST_DISTANCE, &DISTANCE_WIDTHS)?;
                Some(Step::Choose(distance))
            }
            2 => {
                let number = self.next_number(LEAST_PATTERN, &PATTERN_WIDTHS)?;
                Pattern::of_number(number).map(Step::Ask)
            }
            _last_kind => self.next_network().map(Step::Otherwise),
        }
    }

    fn next_network(&mut self) -> Option<u32> {
        self.next_number(LEAST_NETWORK, &NETWORK_WIDTHS)
    }

    /// The same map, `distance` bits further, when that is inside.
    fn further(mut self, distance: u32) -> Option<StepReader<'map>> {
        let distance = usize::try_from(distance).ok()?;
        self.position = self.position.checked_add(distance)?;
        (self.left_bits() > 0).then_some(self)
    }
}

/// The bits of an address not looked at yet, from the highest.
#[derive(Debug, Clone, Copy)]
struct AddressBits {
    bits: u128,
    left: u32,
}

impl AddressBits {
    fn next_bits(&mut self, bit_count: u32) -> Option<u32> {
        self.left = self.left.checked_sub(bit_count)?;
        let below_them = self.bits.checked_shr(self.left)?;
        let only_them = 1_u128.checked_shl(bit_count)?.checked_sub(1)?;
        u32::try_from(below_them & only_them).ok()
    }
}

/// The number at the end of the way of an address, 0 for none; nothing when the way leads out of the map, which [`is_whole`] excludes.
fn number_on_the_way_of(map: &[u8], address_bits: u128) -> Option<u32> {
    let mut steps = StepReader::at_the_start(map);
    let mut address = AddressBits {
        bits: address_bits,
        left: ADDRESS_BITS,
    };
    let mut otherwise = 0;
    loop {
        match steps.next_step()? {
            Step::End(number) => return Some(number),
            Step::Choose(distance) => {
                if address.next_bits(1)? == 1 {
                    steps = steps.further(distance)?;
                }
            }
            Step::Ask(pattern) => {
                if address.next_bits(pattern.bit_count)? != pattern.bits {
                    return Some(otherwise);
                }
            }
            Step::Otherwise(number) => otherwise = number,
        }
    }
}

/// The steps of a map gone through once, in the order of the file: each side not taken yet is kept until the file comes to it.
struct Survey<'map> {
    steps: StepReader<'map>,
    /// Where the sides put off start, the nearest last, and the bits of an address left there.
    sides_put_off: Vec<(usize, u32)>,
    /// The bits of an address not looked at on this side.
    address_bits_left: u32,
    previous: Option<Step>,
    /// Whether the row of patterns under way has one of fewer bits than the others.
    has_a_short_pattern: bool,
}

/// What a step of the survey comes to.
enum SurveyStep {
    GoesOn,
    Ended,
}

impl<'map> Survey<'map> {
    fn of_map(map: &'map [u8]) -> Survey<'map> {
        Survey {
            steps: StepReader::at_the_start(map),
            sides_put_off: Vec::new(),
            address_bits_left: ADDRESS_BITS,
            previous: None,
            has_a_short_pattern: false,
        }
    }

    /// Goes one step further; nothing when the map is not one, or is not written the shortest way.
    fn go_on(&mut self) -> Option<SurveyStep> {
        let next_side = self.sides_put_off.last();
        if next_side.is_some_and(|(start, _)| self.steps.position >= *start) {
            // A side starts inside a step.
            return None;
        }
        let step = self.steps.next_step()?;
        let follows_an_otherwise = matches!(self.previous, Some(Step::Otherwise(_)));
        self.previous = Some(step);
        match step {
            // Two steps that one says as well.
            Step::End(_) | Step::Otherwise(_) if follows_an_otherwise => None,
            Step::End(_) => self.end_this_side(),
            Step::Choose(distance) => self.put_a_side_off(distance),
            Step::Ask(pattern) => self.ask_for(pattern),
            Step::Otherwise(_) => {
                self.has_a_short_pattern = false;
                Some(SurveyStep::GoesOn)
            }
        }
    }

    fn end_this_side(&mut self) -> Option<SurveyStep> {
        self.previous = None;
        self.has_a_short_pattern = false;
        let Some((start, address_bits_left)) = self.sides_put_off.pop() else {
            return self.is_only_padding_left().then_some(SurveyStep::Ended);
        };
        self.address_bits_left = address_bits_left;
        // Otherwise, steps that no address reaches.
        (start == self.steps.position).then_some(SurveyStep::GoesOn)
    }

    fn is_only_padding_left(&self) -> bool {
        let mut rest = self.steps;
        if rest.left_bits() > MOST_PADDING_BITS {
            return false;
        }
        while let Some(bit) = rest.next_bit() {
            if bit {
                return false;
            }
        }
        true
    }

    fn put_a_side_off(&mut self, distance: u32) -> Option<SurveyStep> {
        self.has_a_short_pattern = false;
        self.address_bits_left = self.address_bits_left.checked_sub(1)?;
        let start = self.steps.further(distance)?.position;
        let nearest = self.sides_put_off.last();
        if nearest.is_some_and(|(nearest_start, _)| start >= *nearest_start) {
            return None;
        }
        self.sides_put_off.push((start, self.address_bits_left));
        Some(SurveyStep::GoesOn)
    }

    fn ask_for(&mut self, pattern: Pattern) -> Option<SurveyStep> {
        let is_short = pattern.bit_count < WHOLE_PATTERN_BITS;
        if is_short && self.has_a_short_pattern {
            return None;
        }
        self.has_a_short_pattern |= is_short;
        self.address_bits_left = self.address_bits_left.checked_sub(pattern.bit_count)?;
        Some(SurveyStep::GoesOn)
    }
}

/// Whether every address has its way in `map`, to a number, and `map` holds nothing else.
fn is_whole(map: &[u8]) -> bool {
    let mut survey = Survey::of_map(map);
    loop {
        match survey.go_on() {
            Some(SurveyStep::GoesOn) => {}
            Some(SurveyStep::Ended) => return true,
            None => return false,
        }
    }
}

#[cfg(test)]
#[path = "as_map_tests.rs"]
mod tests;
