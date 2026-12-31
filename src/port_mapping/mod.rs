//! The listening port opened on the router (`-natpmp`), so that the peers outside reach a node that is behind it: asked by the
//! Port Control Protocol (RFC 6887), or by NAT-PMP (RFC 6886) of a router that knows the older one alone, and asked again before
//! it expires. A node that stops asks for nothing more: the router closes the port at the end of its time.
//!
//! What a router answers comes from outside: anybody of the local network may answer in its place. An answer is read within its
//! length, and set aside when it is not that of the question.

mod exchange;
mod gateway;
mod keeper;
mod nat_pmp;
mod pcp;

#[cfg(test)]
mod keeper_tests;
#[cfg(test)]
#[path = "../../tests/support/scripted_router.rs"]
mod scripted_router;

use std::fmt;
use std::net::SocketAddr;

pub use self::gateway::{Routers, Surroundings};
pub use self::keeper::{Pace, PortKeeper};

/// Where a router listens for both protocols (RFC 6887, section 19.1).
pub const ROUTER_PORT: u16 = 5_351;

/// The protocol a port was opened by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Pcp,
    NatPmp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Protocol::Pcp => "pcp",
            Protocol::NatPmp => "natpmp",
        })
    }
}

/// A port that the router opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Mapping {
    protocol: Protocol,
    /// Where the router leads its callers: the address of this machine on the local network, and the port asked for.
    internal: SocketAddr,
    /// Where the peers outside call.
    external: SocketAddr,
    /// How long the router keeps it, in seconds.
    lifetime_seconds: u32,
}

impl fmt::Display for Mapping {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Mapping {
            protocol,
            internal,
            external,
            lifetime_seconds,
        } = self;
        write!(
            formatter,
            "{protocol}:{external} -> {internal} (for {lifetime_seconds}s)"
        )
    }
}

/// Why a datagram that came from the router's address is not the answer awaited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stray {
    TooSmall,
    OfAnotherCommand,
    /// Of a mapping that another program asked for.
    OfAnotherNonce,
    OfAnotherProtocolOrPort,
    OfAnotherPort,
}

impl fmt::Display for Stray {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Stray::TooSmall => "Response too small",
            Stray::OfAnotherCommand => "Response to wrong command",
            Stray::OfAnotherNonce => "Mapping nonce mismatch",
            Stray::OfAnotherProtocolOrPort => "Response for another protocol or another port",
            Stray::OfAnotherPort => "Response for another port",
        })
    }
}

/// Why no port was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MappingFailure {
    /// The router was not reached, or nothing it said is an answer.
    NoAnswer,
    /// The router knows NAT-PMP alone.
    UnsupportedVersion,
    Refused(Refusal),
}

/// What a router refused, and the code it gave for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Refusal {
    asked: Asked,
    code: u16,
}

/// What a router was asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    PcpMapping,
    NatPmpMapping,
    NatPmpExternalAddress,
}

/// The router opens no port for anybody: its owner turned that off (RFC 6886, section 3.5; RFC 6887, section 7.4).
const NOT_AUTHORIZED: u16 = 2;
/// The router has no place left, or another machine has the port already: the code of NAT-PMP, then that of PCP.
const NO_RESOURCES_NAT_PMP: u16 = 4;
const NO_RESOURCES_PCP: u16 = 8;

/// The names of the refusals of NAT-PMP, by their code (RFC 6886, section 3.5).
const NAT_PMP_CODES: [&str; 6] = [
    "SUCCESS",
    "UNSUPP_VERSION",
    "NOT_AUTHORIZED",
    "NETWORK_FAILURE",
    "NO_RESOURCES",
    "UNSUPP_OPCODE",
];
/// Those of PCP (RFC 6887, section 7.4).
const PCP_CODES: [&str; 14] = [
    "SUCCESS",
    "UNSUPP_VERSION",
    "NOT_AUTHORIZED",
    "MALFORMED_REQUEST",
    "UNSUPP_OPCODE",
    "UNSUPP_OPTION",
    "MALFORMED_OPTION",
    "NETWORK_FAILURE",
    "NO_RESOURCES",
    "UNSUPP_PROTOCOL",
    "USER_EX_QUOTA",
    "CANNOT_PROVIDE_EXTERNAL",
    "ADDRESS_MISMATCH",
    "EXCESSIVE_REMOTE_PEER",
];

impl Refusal {
    const fn is_not_authorized(self) -> bool {
        self.code == NOT_AUTHORIZED
    }

    fn is_for_lack_of_resources(self) -> bool {
        match self.asked {
            Asked::PcpMapping => self.code == NO_RESOURCES_PCP,
            Asked::NatPmpMapping => self.code == NO_RESOURCES_NAT_PMP,
            Asked::NatPmpExternalAddress => false,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (failed, names): (&str, &[&str]) = match self.asked {
            Asked::PcpMapping => ("pcp: Mapping failed", &PCP_CODES),
            Asked::NatPmpMapping => ("natpmp: Port mapping failed", &NAT_PMP_CODES),
            Asked::NatPmpExternalAddress => {
                ("natpmp: Getting external address failed", &NAT_PMP_CODES)
            }
        };
        let name = names.get(usize::from(self.code)).unwrap_or(&"(unknown)");
        write!(
            formatter,
            "{failed} with result {name} (code {})",
            self.code
        )
    }
}
