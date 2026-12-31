//! How much memory the machine has: the default of the coins cache follows it, and a cache too large for it is warned of.
//! Each system says it its own way; one that does not say it is taken as a small machine.

use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use crate::system_programs::{printed_by, program_of_windows, system_root};

/// Where Linux tells the machine's memory, and the line that does.
const PROC_MEMINFO_PATH: &str = "/proc/meminfo";
const MEMINFO_TOTAL_PREFIX: &str = "MemTotal:";
/// Bytes in a kibibyte, the unit of `/proc/meminfo`.
const KIBIBYTE_BYTES: u64 = 1024;
/// The program and the key macOS tells the machine's memory with, in bytes.
const SYSCTL_PROGRAM: &str = "/usr/sbin/sysctl";
const SYSCTL_MEMORY_KEY: &str = "hw.memsize";
/// The program of Windows that reads its registry.
const REGISTRY_PROGRAM: &str = "reg.exe";
/// Where Windows keeps the ranges of addresses that are memory, as its start-up found them.
const MEMORY_MAP_QUERY: [&str; 4] = [
    "query",
    r"HKLM\HARDWARE\RESOURCEMAP\System Resources\Physical Memory",
    "/v",
    ".Translated",
];
/// The type of that value, which its bytes follow, in hexadecimal.
const RESOURCE_LIST_TYPE: &str = "REG_RESOURCE_LIST";

/// How long a program of the system is waited for: the node starts without its answer after that.
const PATIENCE: Duration = Duration::from_secs(2);
/// 64 TiB: a sum past it is no memory of a machine.
const MOST_MEMORY_BYTES: u64 = 64 << 40;

/// The machine's memory: `MemTotal` of `/proc/meminfo` on Linux, `hw.memsize` from `sysctl` on macOS, the ranges of the
/// registry on Windows; `None` when unknown. The system is asked once.
#[must_use]
pub fn machine_total_ram_bytes() -> Option<u64> {
    static ANSWER: OnceLock<Option<u64>> = OnceLock::new();
    *ANSWER.get_or_init(|| ask_the_system(PATIENCE))
}

fn ask_the_system(patience: Duration) -> Option<u64> {
    if cfg!(target_os = "linux") {
        let meminfo = std::fs::read_to_string(PROC_MEMINFO_PATH).ok()?;
        return meminfo_total_bytes(&meminfo);
    }
    if cfg!(target_os = "macos") {
        let program = Path::new(SYSCTL_PROGRAM);
        let printed = printed_by(program, &["-n", SYSCTL_MEMORY_KEY], patience)?;
        return sysctl_bytes(&String::from_utf8(printed).ok()?);
    }
    if cfg!(windows) {
        let program = program_of_windows(system_root(), REGISTRY_PROGRAM)?;
        let printed = printed_by(&program, &MEMORY_MAP_QUERY, patience)?;
        return memory_map_bytes(&String::from_utf8(printed).ok()?);
    }
    None
}

/// The `MemTotal` of a `/proc/meminfo` text, in bytes.
fn meminfo_total_bytes(meminfo: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find(|line| line.starts_with(MEMINFO_TOTAL_PREFIX))?;
    let kibibytes_text = line
        .strip_prefix(MEMINFO_TOTAL_PREFIX)?
        .trim()
        .strip_suffix("kB")?
        .trim();
    let kibibytes = kibibytes_text.parse::<u64>().ok()?;
    kibibytes.checked_mul(KIBIBYTE_BYTES)
}

/// The number `sysctl -n` printed, in bytes.
fn sysctl_bytes(printed: &str) -> Option<u64> {
    printed.trim().parse::<u64>().ok()
}

/// The memory in the ranges that `reg.exe` printed, in bytes.
fn memory_map_bytes(printed: &str) -> Option<u64> {
    let line = printed
        .lines()
        .find(|line| line.contains(RESOURCE_LIST_TYPE))?;
    let (_, hexadecimal) = line.split_once(RESOURCE_LIST_TYPE)?;
    let total_bytes = resource_lists_bytes(&bytes_of(hexadecimal.trim())?)?;
    let is_plausible = total_bytes > 0 && total_bytes <= MOST_MEMORY_BYTES;
    is_plausible.then_some(total_bytes)
}

fn bytes_of(hexadecimal: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = hexadecimal.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs.iter().copied().map(byte_of).collect()
}

fn byte_of(pair: [u8; 2]) -> Option<u8> {
    let [high, low] = pair.map(|digit| char::from(digit).to_digit(16));
    u8::try_from(high? * 16 + low?).ok()
}

/// What is left to read of a `CM_RESOURCE_LIST`, the form in which Windows keeps ranges of addresses.
struct ResourceReader<'bytes> {
    left: &'bytes [u8],
}

impl ResourceReader<'_> {
    fn take<const LENGTH: usize>(&mut self) -> Option<[u8; LENGTH]> {
        let (taken, left) = self.left.split_first_chunk::<LENGTH>()?;
        self.left = left;
        Some(*taken)
    }

    fn take_u16(&mut self) -> Option<u16> {
        self.take().map(u16::from_le_bytes)
    }

    fn take_u32(&mut self) -> Option<u32> {
        self.take().map(u32::from_le_bytes)
    }

    /// The length of the next range (`CM_PARTIAL_RESOURCE_DESCRIPTOR`), in bytes.
    fn take_range(&mut self) -> Option<u64> {
        let [kind, _share] = self.take()?;
        let flags = self.take_u16()?;
        let _start: [u8; 8] = self.take()?;
        let length = u64::from(self.take_u32()?);
        let _padding: [u8; 4] = self.take()?;
        Some(length << length_shift(kind, flags)?)
    }
}

/// The bits that the length of a range has lost, for a range of this kind: a long one is counted in larger units.
const fn length_shift(kind: u8, flags: u16) -> Option<u32> {
    /// `CmResourceTypeMemory`.
    const MEMORY: u8 = 3;
    /// `CmResourceTypeMemoryLarge`.
    const LARGE_MEMORY: u8 = 7;
    /// `CM_RESOURCE_MEMORY_LARGE`: the three flags that name the unit.
    const UNIT_FLAGS: u16 = 0x0E00;
    /// `CM_RESOURCE_MEMORY_LARGE_40`: the length is in units of 256 bytes.
    const UNITS_OF_256_BYTES: u16 = 0x0200;
    /// `CM_RESOURCE_MEMORY_LARGE_48`: in units of 64 KiB.
    const UNITS_OF_64_KIBIBYTES: u16 = 0x0400;
    /// `CM_RESOURCE_MEMORY_LARGE_64`: in units of 4 GiB.
    const UNITS_OF_4_GIBIBYTES: u16 = 0x0800;

    match (kind, flags & UNIT_FLAGS) {
        (MEMORY, _) => Some(0),
        (LARGE_MEMORY, UNITS_OF_256_BYTES) => Some(8),
        (LARGE_MEMORY, UNITS_OF_64_KIBIBYTES) => Some(16),
        (LARGE_MEMORY, UNITS_OF_4_GIBIBYTES) => Some(32),
        _ => None,
    }
}

/// The sum of the ranges of `bytes`, which hold nothing else.
fn resource_lists_bytes(bytes: &[u8]) -> Option<u64> {
    let mut reader = ResourceReader { left: bytes };
    let mut total_bytes = 0_u64;
    let list_count = reader.take_u32()?;
    // A count that lies ends at the first list or range that is missing.
    for _ in 0..list_count {
        let _interface: [u8; 4] = reader.take()?;
        let _bus: [u8; 4] = reader.take()?;
        let _version: [u8; 4] = reader.take()?;
        let range_count = reader.take_u32()?;
        for _ in 0..range_count {
            total_bytes = total_bytes.checked_add(reader.take_range()?)?;
        }
    }
    reader.left.is_empty().then_some(total_bytes)
}

#[cfg(test)]
#[path = "machine_memory_tests.rs"]
mod tests;
