//! Where the measures are given: `-metricsbind=<ip>[:<port>]`, on this computer or on a private
//! network, never on the internet.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// The port when none is given.
pub const DEFAULT_METRICS_PORT: u16 = 9_332;

/// Why an address is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetricsAddressError {
    /// Neither an IP address nor one with a port.
    Unreadable { given: String },
    /// Anyone could reach it.
    Public { address: SocketAddr },
}

impl fmt::Display for MetricsAddressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MetricsAddressError::Unreadable { given } => write!(
                formatter,
                "Invalid -metricsbind address '{given}': an IP address is expected, with a port or without"
            ),
            MetricsAddressError::Public { address } => write!(
                formatter,
                "Invalid -metricsbind address '{address}': the measures are given without a password, on this computer (127.0.0.1) or on a private network only"
            ),
        }
    }
}

impl std::error::Error for MetricsAddressError {}

/// Reads `given`, an IP address with a port or without.
///
/// # Errors
///
/// [`MetricsAddressError`].
pub fn parse_metrics_address(given: &str) -> Result<SocketAddr, MetricsAddressError> {
    let with_port = given.parse::<SocketAddr>();
    let without_port = || {
        let host = given
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'));
        host.unwrap_or(given)
            .parse::<IpAddr>()
            .map(|host| SocketAddr::new(host, DEFAULT_METRICS_PORT))
    };
    let address = with_port.or_else(|_no_port| without_port());
    let address = address.map_err(|_unreadable| MetricsAddressError::Unreadable {
        given: given.to_owned(),
    })?;
    if is_private(address.ip()) {
        Ok(address)
    } else {
        Err(MetricsAddressError::Public { address })
    }
}

/// Whether only this computer, or a network its owner made, can reach `host`.
fn is_private(host: IpAddr) -> bool {
    match host {
        IpAddr::V4(host) => host.is_loopback() || host.is_private() || is_shared_by_a_carrier(host),
        // RFC 4193: fc00::/7.
        IpAddr::V6(host) => host.is_loopback() || host.is_unique_local(),
    }
}

/// RFC 6598, 100.64.0.0/10: never routed on the internet, and the addresses private networks between
/// servers often take.
fn is_shared_by_a_carrier(host: Ipv4Addr) -> bool {
    let [first, second, ..] = host.octets();
    first == 100 && (64..128).contains(&second)
}

#[cfg(test)]
mod tests {
    use super::{MetricsAddressError, parse_metrics_address};

    #[test]
    fn passing_an_address_is_read_with_its_port_or_the_usual_one() {
        for (given, address) in [
            ("127.0.0.1", "127.0.0.1:9332"),
            ("127.0.0.1:9000", "127.0.0.1:9000"),
            ("10.8.0.2:9332", "10.8.0.2:9332"),
            ("192.168.1.20", "192.168.1.20:9332"),
            ("100.64.0.1", "100.64.0.1:9332"),
            ("::1", "[::1]:9332"),
            ("[::1]", "[::1]:9332"),
            ("[fd00::5]:9000", "[fd00::5]:9000"),
        ] {
            assert_eq!(parse_metrics_address(given), Ok(address.parse().unwrap()));
        }
    }

    /// Every address of the computer at once is one that the internet may reach.
    #[test]
    fn breaking_an_address_that_anyone_can_reach_is_refused() {
        for given in [
            "0.0.0.0:9332",
            "[::]:9332",
            "203.0.113.7:9332",
            "100.63.255.255:1",
            "100.128.0.0:1",
            "[2001:db8::1]:9332",
        ] {
            let address = given.parse().unwrap();
            assert_eq!(
                parse_metrics_address(given),
                Err(MetricsAddressError::Public { address })
            );
        }
    }

    #[test]
    fn breaking_what_is_no_address_is_refused_with_what_was_given() {
        for given in ["", "localhost", "127.0.0.1:", "127.0.0.1:70000", "1"] {
            let refusal = parse_metrics_address(given).unwrap_err();
            assert_eq!(
                refusal.to_string(),
                format!(
                    "Invalid -metricsbind address '{given}': an IP address is expected, with a port or without"
                )
            );
        }
    }
}
