//! The version of the interfaces the node serves: clients read it in `getnetworkinfo` to know which
//! functions they find.

/// The major version.
const INTERFACES_MAJOR: i32 = 32;
/// Its minor version.
const INTERFACES_MINOR: i32 = 1;
/// Its build number.
const INTERFACES_BUILD: i32 = 0;
/// `CLIENT_VERSION`'s weight of the major version.
const MAJOR_WEIGHT: i32 = 10_000;
/// `CLIENT_VERSION`'s weight of the minor version.
const MINOR_WEIGHT: i32 = 100;

/// The version as one number: `10000 × major + 100 × minor + build`.
pub const INTERFACES_VERSION: i32 =
    MAJOR_WEIGHT * INTERFACES_MAJOR + MINOR_WEIGHT * INTERFACES_MINOR + INTERFACES_BUILD;

#[cfg(test)]
mod tests {
    use super::*;

    /// How mining software reads the version of `getnetworkinfo`: its major number.
    fn major_read_by_mining_software(version: i32) -> Option<i32> {
        let major = version / 10_000;
        (30..=32).contains(&major).then_some(major)
    }

    /// `-netinfo` minimum.
    const NETINFO_MINIMUM_VERSION: i32 = 209_900;

    /// Whether `-netinfo` reads a server of `version`.
    fn is_read_by_netinfo(version: i32) -> bool {
        version >= NETINFO_MINIMUM_VERSION
    }

    #[test]
    fn passing_mining_software_reads_32_from_the_version() {
        assert_eq!(
            major_read_by_mining_software(INTERFACES_VERSION),
            Some(INTERFACES_MAJOR)
        );
    }

    #[test]
    fn breaking_the_node_s_own_release_number_would_be_refused_by_both_clients() {
        let own_release_number = 100;
        assert_eq!(major_read_by_mining_software(own_release_number), None);
        assert!(!is_read_by_netinfo(own_release_number));
    }

    #[test]
    fn neutral_the_node_s_user_agent_keeps_its_own_name_and_version() {
        let user_agent = String::from_utf8_lossy(crate::handshake::NODE_USER_AGENT);
        assert_eq!(
            user_agent,
            format!("/Bitcoin2050:{}/", env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn inverse_a_wallet_s_version_record_holds_the_same_number() {
        assert_eq!(
            crate::wallet::storage::records::CLIENT_VERSION,
            INTERFACES_VERSION
        );
    }

    #[test]
    fn derived_the_version_follows_its_formula_and_passes_netinfo_s_minimum() {
        assert_eq!(INTERFACES_VERSION, 32 * 10_000 + 100);
        assert!(is_read_by_netinfo(INTERFACES_VERSION));
    }
}
