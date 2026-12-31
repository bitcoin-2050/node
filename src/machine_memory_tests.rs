use std::fmt::Write as _;

use super::*;

/// The three ranges below 4 GiB and the one above of a machine of 8 GB, as `reg.exe` prints them.
const PRINTED: &str = "\r\nHKEY_LOCAL_MACHINE\\HARDWARE\\RESOURCEMAP\\System Resources\\Physical Memory\r\n    .Translated    REG_RESOURCE_LIST    010000000000000000000000000000000400000003010000001000000000000000E009000000000003010000000010000000000000200000000000000301000000301000000000000080EDBF000000000701000200000000010000000000340100000000\r\n\r\n";
/// What the same machine says of its memory elsewhere.
const PRINTED_MEMORY_BYTES: u64 = 8_388_050_944;
const GIBIBYTE_BYTES: u64 = 1 << 30;
const MEMORY: u8 = 3;
const LARGE_MEMORY: u8 = 7;

/// One list of ranges, each of a kind, with its flags and its length as they are written.
fn printed_list(ranges: &[(u8, u16, u32)]) -> String {
    let mut bytes = vec![1, 0, 0, 0];
    bytes.extend_from_slice(&[0; 12]);
    bytes.extend_from_slice(&u32::try_from(ranges.len()).unwrap().to_le_bytes());
    for (kind, flags, length) in ranges {
        bytes.extend_from_slice(&[*kind, 1]);
        bytes.extend_from_slice(&flags.to_le_bytes());
        bytes.extend_from_slice(&[0; 8]);
        bytes.extend_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(&[0; 4]);
    }
    let mut printed = String::from("    .Translated    REG_RESOURCE_LIST    ");
    for byte in bytes {
        write!(printed, "{byte:02X}").unwrap();
    }
    printed + "\r\n"
}

#[test]
fn passing_the_ranges_of_a_real_machine_add_up_to_its_memory() {
    assert_eq!(memory_map_bytes(PRINTED), Some(PRINTED_MEMORY_BYTES));
}

/// The patience is the one of a test: a machine at work may be slow to answer.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[test]
fn passing_this_machine_says_how_much_memory_it_has() {
    let memory_bytes = ask_the_system(Duration::from_secs(60)).unwrap();

    assert!((GIBIBYTE_BYTES..=MOST_MEMORY_BYTES).contains(&memory_bytes));
}

#[test]
fn breaking_ranges_cut_or_of_another_kind_are_refused() {
    let whole = printed_list(&[(MEMORY, 0, 4096)]);
    let hexadecimal = whole.trim_end();
    assert_eq!(memory_map_bytes(hexadecimal), Some(4096));

    let (one_digit_less, _) = hexadecimal.split_at(hexadecimal.len() - 1);
    let (one_byte_less, _) = hexadecimal.split_at(hexadecimal.len() - 2);
    let refused = [
        one_digit_less.to_owned(),
        one_byte_less.to_owned(),
        format!("{hexadecimal}00"),
        format!("{one_byte_less}zz"),
        format!("{one_byte_less}+1"),
        hexadecimal.replace("LIST    01000000", "LIST    FFFFFFFF"),
        printed_list(&[(MEMORY, 0, 4096), (1, 0, 4096)]),
        printed_list(&[(LARGE_MEMORY, 0, 4096)]),
        "    .Translated    REG_RESOURCE_LIST    \r\n".to_owned(),
        "ERROR: The system was unable to find the specified registry key or value.\r\n".to_owned(),
        String::new(),
    ];
    for printed in refused {
        assert_eq!(memory_map_bytes(&printed), None, "{printed}");
    }
}

#[test]
fn breaking_a_sum_that_no_machine_has_is_refused() {
    let sixty_four_tebibytes = (LARGE_MEMORY, 0x0800, 16 * 1024);
    let most = printed_list(&[sixty_four_tebibytes]);
    assert_eq!(memory_map_bytes(&most), Some(MOST_MEMORY_BYTES));

    let one_byte_more = printed_list(&[sixty_four_tebibytes, (MEMORY, 0, 1)]);
    let past_the_largest_number = printed_list(&[(LARGE_MEMORY, 0x0800, u32::MAX); 2]);
    let nothing = printed_list(&[(MEMORY, 0, 0)]);
    let no_range = printed_list(&[]);
    for printed in [one_byte_more, past_the_largest_number, nothing, no_range] {
        assert_eq!(memory_map_bytes(&printed), None, "{printed}");
    }
}

#[test]
fn neutral_the_other_values_of_the_key_are_not_read() {
    let with_another = PRINTED.replace(
        "    .Translated",
        "    .Raw    REG_BINARY    0100\r\n    .Translated",
    );

    assert_eq!(memory_map_bytes(&with_another), Some(PRINTED_MEMORY_BYTES));
}

/// Written in each of its units, a length is read back whole.
#[test]
fn inverse_a_long_range_is_read_back_from_each_unit() {
    let units = [
        (MEMORY, 0x0000, 1),
        (LARGE_MEMORY, 0x0200, 1 << 8),
        (LARGE_MEMORY, 0x0400, 1 << 16),
        (LARGE_MEMORY, 0x0800, 1 << 32),
    ];
    for (kind, flags, unit_bytes) in units {
        let printed = printed_list(&[(kind, flags, 3)]);
        assert_eq!(memory_map_bytes(&printed), Some(3 * unit_bytes));
    }
}

#[test]
fn derived_the_memory_of_the_machine_is_read() {
    let meminfo = "MemFree:  1000 kB\nMemTotal:       16384000 kB\nBuffers: 1 kB\n";

    assert_eq!(meminfo_total_bytes(meminfo), Some(16_384_000 * 1024));
    assert_eq!(meminfo_total_bytes("MemTotal: many kB\n"), None);
    assert_eq!(meminfo_total_bytes("MemFree: 1 kB\n"), None);
    assert_eq!(sysctl_bytes("38654705664\n"), Some(38_654_705_664));
    assert_eq!(sysctl_bytes("unknown oid\n"), None);
}
