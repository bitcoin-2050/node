//! The questions and the answers of the Port Control Protocol (RFC 6887), for one TCP port.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::{Asked, Mapping, MappingFailure, Protocol, Refusal, Stray, nat_pmp};

/// The version of the protocol.
const VERSION: u8 = 2;
/// The command that opens a port (section 19.2).
const MAP_COMMAND: u8 = 1;
/// The bit of the command that an answer carries (section 7.2).
const ANSWER_BIT: u8 = 0x80;
/// The number of TCP among the protocols of the Internet.
const TCP: u8 = 6;
/// The size of a question and of its answer: the header (section 7.1), then the port (section 11.1).
pub(super) const MESSAGE_BYTES: usize = 24 + 36;

/// What the router tells the node's own mapping from the others by: whoever does not know it can neither renew nor remove it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Nonce(pub(super) [u8; 12]);

/// A port asked of the router.
#[derive(Clone, Copy)]
pub(super) struct MapRequest {
    pub(super) nonce: Nonce,
    /// The address the question leaves from: the router refuses one that is not its sender's.
    pub(super) internal: IpAddr,
    pub(super) port: u16,
    pub(super) lifetime_seconds: u32,
}

impl MapRequest {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut message = Vec::with_capacity(MESSAGE_BYTES);
        message.extend([VERSION, MAP_COMMAND, 0, 0]);
        message.extend(self.lifetime_seconds.to_be_bytes());
        message.extend(wrapped(self.internal));
        message.extend(self.nonce.0);
        message.extend([TCP, 0, 0, 0]);
        message.extend(self.port.to_be_bytes());
        // The same port is wished for outside.
        message.extend(self.port.to_be_bytes());
        message.extend(wrapped(self.wished_address()));
        message
    }

    /// The address wished for outside: whatever address of IPv4 the router has, and in IPv6, where no address is translated, the
    /// node's own.
    fn wished_address(&self) -> IpAddr {
        match self.internal {
            IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            IpAddr::V6(_) => self.internal,
        }
    }

    /// What `datagram` answers to this question.
    ///
    /// # Errors
    ///
    /// [`Stray`] when it is not an answer to it.
    pub(super) fn read_answer(
        &self,
        datagram: &[u8],
    ) -> Result<Result<Mapping, MappingFailure>, Stray> {
        if nat_pmp::says_unsupported_version(datagram) {
            return Ok(Err(MappingFailure::UnsupportedVersion));
        }
        let answer = Answer::split(datagram).ok_or(Stray::TooSmall)?;
        if answer.version != VERSION || answer.command != ANSWER_BIT | MAP_COMMAND {
            return Err(Stray::OfAnotherCommand);
        }
        if answer.nonce != self.nonce {
            return Err(Stray::OfAnotherNonce);
        }
        if answer.transport != TCP || answer.internal_port != self.port {
            return Err(Stray::OfAnotherProtocolOrPort);
        }
        if answer.code != 0 {
            return Ok(Err(MappingFailure::Refused(Refusal {
                asked: Asked::PcpMapping,
                code: answer.code.into(),
            })));
        }
        Ok(Ok(Mapping {
            protocol: Protocol::Pcp,
            internal: SocketAddr::new(self.internal, self.port),
            external: SocketAddr::new(answer.external_address, answer.external_port),
            lifetime_seconds: answer.lifetime_seconds,
        }))
    }
}

/// The fields of an answer that the node reads (sections 7.2 and 11.1).
struct Answer {
    version: u8,
    command: u8,
    code: u8,
    lifetime_seconds: u32,
    nonce: Nonce,
    transport: u8,
    internal_port: u16,
    external_port: u16,
    external_address: IpAddr,
}

impl Answer {
    /// `None` when `datagram` is too short to hold them all.
    fn split(datagram: &[u8]) -> Option<Answer> {
        let ([version, command, _reserved, code], rest) = datagram.split_first_chunk()?;
        let (lifetime, rest) = rest.split_first_chunk()?;
        // The router's clock, and what is reserved.
        let (_epoch_and_reserved, rest) = rest.split_first_chunk::<16>()?;
        let (nonce, rest) = rest.split_first_chunk()?;
        let ([transport, _, _, _], rest) = rest.split_first_chunk()?;
        let (internal_port, rest) = rest.split_first_chunk()?;
        let (external_port, rest) = rest.split_first_chunk()?;
        let (external_address, _options) = rest.split_first_chunk::<16>()?;
        Some(Answer {
            version: *version,
            command: *command,
            code: *code,
            lifetime_seconds: u32::from_be_bytes(*lifetime),
            nonce: Nonce(*nonce),
            transport: *transport,
            internal_port: u16::from_be_bytes(*internal_port),
            external_port: u16::from_be_bytes(*external_port),
            external_address: Ipv6Addr::from(*external_address).to_canonical(),
        })
    }
}

/// `address` as the protocol writes it, one of IPv4 within an address of IPv6 (section 5).
fn wrapped(address: IpAddr) -> [u8; 16] {
    match address {
        IpAddr::V4(address) => address.to_ipv6_mapped().octets(),
        IpAddr::V6(address) => address.octets(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: Nonce = Nonce(*b"twelve bytes");
    const PORT: u16 = 8_333;

    fn request() -> MapRequest {
        MapRequest {
            nonce: NONCE,
            internal: "192.168.1.2".parse().unwrap(),
            port: PORT,
            lifetime_seconds: 2_400,
        }
    }

    /// The answer of a router that opens 203.0.114.7:9000 for 1 200 seconds.
    fn answer() -> Vec<u8> {
        let mut answer = vec![2, 0x81, 0, 0];
        answer.extend(1_200_u32.to_be_bytes());
        answer.extend([7; 16]);
        answer.extend(NONCE.0);
        answer.extend([6, 0, 0, 0]);
        answer.extend(PORT.to_be_bytes());
        answer.extend(9_000_u16.to_be_bytes());
        answer.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 114, 7]);
        answer
    }

    fn answer_with(position: usize, value: u8) -> Vec<u8> {
        let mut changed = answer();
        changed[position] = value;
        changed
    }

    /// Field by field, as section 11.1 draws it.
    #[test]
    fn passing_a_question_is_written_as_the_protocol_says() {
        let mut expected = vec![2, 1, 0, 0, 0, 0, 0x09, 0x60];
        expected.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 2]);
        expected.extend(*b"twelve bytes");
        expected.extend([6, 0, 0, 0, 0x20, 0x8d, 0x20, 0x8d]);
        expected.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0]);

        assert_eq!(request().encode(), expected);
        assert_eq!(expected.len(), MESSAGE_BYTES);
    }

    #[test]
    fn passing_an_answer_says_where_the_node_is_reached() {
        let mapping = request().read_answer(&answer()).unwrap().unwrap();

        assert_eq!(mapping.external, "203.0.114.7:9000".parse().unwrap());
        assert_eq!(
            mapping.to_string(),
            "pcp:203.0.114.7:9000 -> 192.168.1.2:8333 (for 1200s)"
        );
    }

    #[test]
    fn breaking_what_is_not_the_answer_awaited_is_set_aside() {
        let request = request();
        for length in 0..MESSAGE_BYTES {
            let cut = &answer()[..length];
            assert_eq!(request.read_answer(cut), Err(Stray::TooSmall), "{length}");
        }
        for (position, value, expected) in [
            (0, 1, Stray::OfAnotherCommand),
            (1, 0x01, Stray::OfAnotherCommand),
            (1, 0x82, Stray::OfAnotherCommand),
            (24, b'T', Stray::OfAnotherNonce),
            (35, b'S', Stray::OfAnotherNonce),
            (36, 17, Stray::OfAnotherProtocolOrPort),
            (41, 0x8e, Stray::OfAnotherProtocolOrPort),
        ] {
            let datagram = answer_with(position, value);
            assert_eq!(request.read_answer(&datagram), Err(expected), "{position}");
        }
    }

    #[test]
    fn breaking_a_refusal_keeps_its_code() {
        for (code, text, is_for_resources) in [
            (
                2,
                "pcp: Mapping failed with result NOT_AUTHORIZED (code 2)",
                false,
            ),
            (
                4,
                "pcp: Mapping failed with result UNSUPP_OPCODE (code 4)",
                false,
            ),
            (
                8,
                "pcp: Mapping failed with result NO_RESOURCES (code 8)",
                true,
            ),
            (
                200,
                "pcp: Mapping failed with result (unknown) (code 200)",
                false,
            ),
        ] {
            let answered = request().read_answer(&answer_with(3, code)).unwrap();
            let Err(MappingFailure::Refused(refusal)) = answered else {
                panic!("{answered:?}");
            };
            assert_eq!(refusal.to_string(), text);
            assert_eq!(refusal.is_for_lack_of_resources(), is_for_resources);
        }
    }

    /// A later version of the protocol may put options after the port: they are not read.
    #[test]
    fn neutral_what_follows_the_port_changes_nothing() {
        let mut longer = answer();
        longer.extend([0xff; 40]);

        let request = request();
        assert_eq!(request.read_answer(&longer), request.read_answer(&answer()));
    }

    /// In IPv6 the router translates no address: the node wishes to be reached where it is, and is told so.
    #[test]
    fn inverse_an_address_of_ipv6_is_written_and_read_back_as_it_is() {
        let internal: IpAddr = "2a00:1450::2".parse().unwrap();
        let request = MapRequest {
            internal,
            ..request()
        };
        let encoded = request.encode();
        assert_eq!(encoded[8..24], wrapped(internal));
        assert_eq!(encoded[44..], wrapped(internal));

        let mut answer = answer();
        answer.splice(44.., encoded[44..].iter().copied());
        let mapping = request.read_answer(&answer).unwrap().unwrap();
        assert_eq!(mapping.external, SocketAddr::new(internal, 9_000));
        assert_eq!(mapping.internal, SocketAddr::new(internal, PORT));
    }

    /// A router that knows NAT-PMP alone refuses the version of the question, in its own words.
    #[test]
    fn derived_a_router_of_the_older_protocol_is_told_from_one_that_refuses() {
        let older = [0, 0x81, 0, 1, 0, 0, 0, 9];
        let read = request().read_answer(&older);
        assert_eq!(read, Ok(Err(MappingFailure::UnsupportedVersion)));
    }
}
