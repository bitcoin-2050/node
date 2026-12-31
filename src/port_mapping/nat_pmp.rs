//! The questions and the answers of NAT-PMP (RFC 6886), the protocol before PCP, for one TCP port of IPv4.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use super::{Asked, Mapping, MappingFailure, Protocol, Refusal, Stray};

/// The version of the protocol.
const VERSION: u8 = 0;
/// The command that asks for the address of the router outside (section 3.2).
const ADDRESS_COMMAND: u8 = 0;
/// The command that opens a TCP port (section 3.3).
const MAP_COMMAND: u8 = 2;
/// The bit of the command that an answer carries.
const ANSWER_BIT: u8 = 0x80;
/// The size of what every answer starts with, and the whole of a refusal of the version (section 3.5).
const HEADER_BYTES: usize = 8;
/// The code of a router that does not know the version of the question.
const UNSUPPORTED_VERSION: u16 = 1;

/// The question of the router's address outside.
pub(super) const ADDRESS_REQUEST: [u8; 2] = [VERSION, ADDRESS_COMMAND];

/// Whether `datagram`, an answer to a question of PCP, is that of a router that knows NAT-PMP alone (RFC 6887, appendix A).
pub(super) fn says_unsupported_version(datagram: &[u8]) -> bool {
    let is_a_refusal_alone = datagram.len() == HEADER_BYTES;
    is_a_refusal_alone
        && Header::split(datagram).is_some_and(|(header, _)| {
            header.version == VERSION && header.code == UNSUPPORTED_VERSION
        })
}

/// What an answer starts with.
struct Header {
    version: u8,
    command: u8,
    code: u16,
}

impl Header {
    fn split(datagram: &[u8]) -> Option<(Header, &[u8])> {
        let ([version, command], rest) = datagram.split_first_chunk()?;
        let (code, rest) = rest.split_first_chunk()?;
        // The router's clock.
        let (_epoch, rest) = rest.split_first_chunk::<4>()?;
        let header = Header {
            version: *version,
            command: *command,
            code: u16::from_be_bytes(*code),
        };
        Some((header, rest))
    }

    const fn answers(&self, command: u8) -> bool {
        self.version == VERSION && self.command == ANSWER_BIT | command
    }

    fn refusal_of(&self, asked: Asked) -> Option<MappingFailure> {
        let code = self.code;
        (code != 0).then_some(MappingFailure::Refused(Refusal { asked, code }))
    }
}

/// The router's address outside, as `datagram` says it.
///
/// # Errors
///
/// [`Stray`] when it is not an answer to that question.
pub(super) fn read_address(datagram: &[u8]) -> Result<Result<Ipv4Addr, MappingFailure>, Stray> {
    let (header, rest) = Header::split(datagram).ok_or(Stray::TooSmall)?;
    let (address, _) = rest.split_first_chunk::<4>().ok_or(Stray::TooSmall)?;
    if !header.answers(ADDRESS_COMMAND) {
        return Err(Stray::OfAnotherCommand);
    }
    let refusal = header.refusal_of(Asked::NatPmpExternalAddress);
    Ok(refusal.map_or_else(|| Ok(Ipv4Addr::from(*address)), Err))
}

/// A port asked of the router.
#[derive(Clone, Copy)]
pub(super) struct MapRequest {
    /// This machine on the local network.
    pub(super) internal: Ipv4Addr,
    pub(super) port: u16,
    pub(super) lifetime_seconds: u32,
}

impl MapRequest {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut message = vec![VERSION, MAP_COMMAND, 0, 0];
        message.extend(self.port.to_be_bytes());
        // The same port is wished for outside.
        message.extend(self.port.to_be_bytes());
        message.extend(self.lifetime_seconds.to_be_bytes());
        message
    }

    /// What `datagram` answers to this question, the router being `outside` for the others.
    ///
    /// # Errors
    ///
    /// [`Stray`] when it is not an answer to it.
    pub(super) fn read_answer(
        &self,
        outside: Ipv4Addr,
        datagram: &[u8],
    ) -> Result<Result<Mapping, MappingFailure>, Stray> {
        let (header, rest) = Header::split(datagram).ok_or(Stray::TooSmall)?;
        let (internal_port, rest) = rest.split_first_chunk().ok_or(Stray::TooSmall)?;
        let (external_port, rest) = rest.split_first_chunk().ok_or(Stray::TooSmall)?;
        let (lifetime, _) = rest.split_first_chunk().ok_or(Stray::TooSmall)?;
        if !header.answers(MAP_COMMAND) {
            return Err(Stray::OfAnotherCommand);
        }
        if u16::from_be_bytes(*internal_port) != self.port {
            return Err(Stray::OfAnotherPort);
        }
        if let Some(refusal) = header.refusal_of(Asked::NatPmpMapping) {
            return Ok(Err(refusal));
        }
        let external = SocketAddrV4::new(outside, u16::from_be_bytes(*external_port));
        Ok(Ok(Mapping {
            protocol: Protocol::NatPmp,
            internal: SocketAddr::from((self.internal, self.port)),
            external: external.into(),
            lifetime_seconds: u32::from_be_bytes(*lifetime),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PORT: u16 = 8_333;
    const OUTSIDE: Ipv4Addr = Ipv4Addr::new(203, 0, 114, 7);

    const REQUEST: MapRequest = MapRequest {
        internal: Ipv4Addr::new(192, 168, 1, 2),
        port: PORT,
        lifetime_seconds: 2_400,
    };

    /// The answer of a router that opens the port 9000 for 1 200 seconds.
    const ANSWER: [u8; 16] = [
        0, 0x82, 0, 0, 1, 2, 3, 4, 0x20, 0x8d, 0x23, 0x28, 0, 0, 0x04, 0xb0,
    ];
    const ADDRESS_ANSWER: [u8; 12] = [0, 0x80, 0, 0, 1, 2, 3, 4, 203, 0, 114, 7];

    fn with<const SIZE: usize>(mut datagram: [u8; SIZE], position: usize, value: u8) -> [u8; SIZE] {
        datagram[position] = value;
        datagram
    }

    #[test]
    fn passing_the_two_questions_and_their_answers_are_those_of_the_protocol() {
        assert_eq!(
            REQUEST.encode(),
            [0, 2, 0, 0, 0x20, 0x8d, 0x20, 0x8d, 0, 0, 0x09, 0x60]
        );
        assert_eq!(read_address(&ADDRESS_ANSWER), Ok(Ok(OUTSIDE)));
        let mapping = REQUEST.read_answer(OUTSIDE, &ANSWER).unwrap().unwrap();
        assert_eq!(
            mapping.to_string(),
            "natpmp:203.0.114.7:9000 -> 192.168.1.2:8333 (for 1200s)"
        );
    }

    #[test]
    fn breaking_what_is_not_the_answer_awaited_is_set_aside() {
        for length in 0..ANSWER.len() {
            let read = REQUEST.read_answer(OUTSIDE, &ANSWER[..length]);
            assert_eq!(read, Err(Stray::TooSmall), "{length}");
        }
        for length in 0..ADDRESS_ANSWER.len() {
            let read = read_address(&ADDRESS_ANSWER[..length]);
            assert_eq!(read, Err(Stray::TooSmall), "{length}");
        }
        for (position, value, expected) in [
            (0, 2, Stray::OfAnotherCommand),
            (1, 0x81, Stray::OfAnotherCommand),
            (9, 0x8e, Stray::OfAnotherPort),
        ] {
            let datagram = with(ANSWER, position, value);
            assert_eq!(REQUEST.read_answer(OUTSIDE, &datagram), Err(expected));
        }
        let of_a_port = with(ADDRESS_ANSWER, 1, 0x82);
        assert_eq!(read_address(&of_a_port), Err(Stray::OfAnotherCommand));
    }

    #[test]
    fn breaking_a_refusal_keeps_its_code() {
        let refused = REQUEST.read_answer(OUTSIDE, &with(ANSWER, 3, 4)).unwrap();
        let Err(MappingFailure::Refused(refusal)) = refused else {
            panic!("{refused:?}");
        };
        assert!(refusal.is_for_lack_of_resources());
        assert_eq!(
            refusal.to_string(),
            "natpmp: Port mapping failed with result NO_RESOURCES (code 4)"
        );

        let without_address = read_address(&with(ADDRESS_ANSWER, 3, 3)).unwrap();
        let Err(MappingFailure::Refused(of_the_address)) = without_address else {
            panic!("{without_address:?}");
        };
        assert_eq!(
            of_the_address.to_string(),
            "natpmp: Getting external address failed with result NETWORK_FAILURE (code 3)"
        );
    }

    #[test]
    fn neutral_what_follows_an_answer_changes_nothing() {
        let mut longer = ANSWER.to_vec();
        longer.extend([0xff; 40]);

        let read = REQUEST.read_answer(OUTSIDE, &longer);
        assert_eq!(read, REQUEST.read_answer(OUTSIDE, &ANSWER));
    }

    /// The router may open another port than the one wished for: the node is reached at that one.
    #[test]
    fn inverse_the_port_opened_is_the_routers_choice() {
        for (low_byte, port) in [(0x28, 9_000), (0x29, 9_001)] {
            let answer = with(ANSWER, 11, low_byte);
            let mapping = REQUEST.read_answer(OUTSIDE, &answer).unwrap().unwrap();
            assert_eq!(mapping.external, SocketAddr::from((OUTSIDE, port)));
        }
    }

    /// The one answer a router of the older protocol gives to a question of the newer: a refusal alone, of its own version.
    #[test]
    fn derived_only_a_refusal_of_the_version_sends_the_node_to_the_older_protocol() {
        let refusal = [0, 0x81, 0, 1, 0, 0, 0, 9];
        assert!(says_unsupported_version(&refusal));

        assert!(!says_unsupported_version(&with(refusal, 0, 2)));
        assert!(!says_unsupported_version(&with(refusal, 3, 2)));
        assert!(!says_unsupported_version(&refusal[..7]));
        assert!(!says_unsupported_version(&ANSWER));
    }
}
