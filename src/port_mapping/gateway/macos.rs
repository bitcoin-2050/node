//! What macOS says of its network: a question asked of the system on its routing socket (`man 4 route`), as `route get default` does.

#[cfg(target_os = "macos")]
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "macos")]
use std::time::Duration;

#[cfg(target_os = "macos")]
use rustix::io::FdFlags;
#[cfg(target_os = "macos")]
use rustix::net::sockopt::{Timeout, set_socket_timeout};
#[cfg(target_os = "macos")]
use rustix::net::{AddressFamily, SocketFlags, SocketType};

use super::RouterV6;

/// How long the system is waited for: it answers at once, or never when the question is not one.
#[cfg(target_os = "macos")]
const PATIENCE: Duration = Duration::from_secs(1);
/// The most messages read before the answer: the socket tells every change of the routes, to every program.
#[cfg(target_os = "macos")]
const MOST_OTHER_MESSAGES: usize = 64;
/// More than the longest message: its header and eight addresses.
#[cfg(target_os = "macos")]
const LONGEST_MESSAGE_BYTES: usize = 1_024;

/// `struct rt_msghdr`: its size, and the version of the messages that start with it.
const HEADER_BYTES: usize = 92;
const MESSAGE_VERSION: u8 = 5;
/// The question of the route to an address (`RTM_GET`), and what follows the header: that address and its mask (`RTA_DST`,
/// `RTA_NETMASK`). The router is the second address of the answer (`RTA_GATEWAY`).
const GET_ROUTE: u8 = 4;
const WITH_DESTINATION: u32 = 0x1;
const WITH_ROUTER: u32 = 0x2;
const WITH_MASK: u32 = 0x4;
/// The numbers of the families of addresses, and the sizes of `struct sockaddr_in` and `struct sockaddr_in6`.
const FAMILY_V4: u8 = 2;
const FAMILY_V6: u8 = 30;
const ADDRESS_V4_BYTES: u8 = 16;
const ADDRESS_V6_BYTES: u8 = 28;
/// The mask of everywhere: an address of no size, which takes four bytes all the same.
const MASK_OF_EVERYWHERE: [u8; 4] = [0; 4];

#[cfg(target_os = "macos")]
pub(super) fn default_routers() -> (Option<Ipv4Addr>, Option<RouterV6>) {
    let router_v4 = answer_to(Family::Ipv4).and_then(|answer| router_v4_of(&answer));
    let router_v6 = answer_to(Family::Ipv6).and_then(|answer| router_v6_of(&answer));
    (router_v4, router_v6)
}

/// The system refuses the question when there is no way out: the machine is then without a router.
#[cfg(target_os = "macos")]
fn answer_to(family: Family) -> Option<Vec<u8>> {
    ask_the_system(family).ok()
}

#[cfg(target_os = "macos")]
fn ask_the_system(family: Family) -> io::Result<Vec<u8>> {
    let flags = SocketFlags::empty();
    let socket = rustix::net::socket_with(AddressFamily::ROUTE, SocketType::RAW, flags, None)?;
    rustix::io::fcntl_setfd(&socket, FdFlags::CLOEXEC)?;
    set_socket_timeout(&socket, Timeout::Recv, Some(PATIENCE))?;
    let question = Question {
        family,
        process: std::process::id(),
    };
    rustix::io::write(&socket, &question.encode())?;
    for _ in 0..MOST_OTHER_MESSAGES {
        let mut message = vec![0; LONGEST_MESSAGE_BYTES];
        let length = rustix::io::read(&socket, message.as_mut_slice())?;
        message.truncate(length);
        if question.is_answered_by(&message) {
            return Ok(message);
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Ipv4,
    Ipv6,
}

/// The question of the route to everywhere.
struct Question {
    family: Family,
    process: u32,
}

impl Question {
    fn encode(&self) -> Vec<u8> {
        let (family, address_bytes) = match self.family {
            Family::Ipv4 => (FAMILY_V4, ADDRESS_V4_BYTES),
            Family::Ipv6 => (FAMILY_V6, ADDRESS_V6_BYTES),
        };
        let mut everywhere = vec![0; usize::from(address_bytes)];
        everywhere.splice(..2, [address_bytes, family]);
        let length = HEADER_BYTES + everywhere.len() + MASK_OF_EVERYWHERE.len();
        let length = u16::try_from(length).unwrap_or(u16::MAX);

        let mut message = Vec::from(length.to_ne_bytes());
        message.extend([MESSAGE_VERSION, GET_ROUTE]);
        // No interface, then no flag.
        message.extend([0; 8]);
        message.extend((WITH_DESTINATION | WITH_MASK).to_ne_bytes());
        message.extend(self.process.to_ne_bytes());
        // No number for the question: the process asks one for each socket.
        message.resize(HEADER_BYTES, 0);
        message.extend(everywhere);
        message.extend(MASK_OF_EVERYWHERE);
        message
    }

    /// Whether `message` is the answer to this question, asked by this process of a route of this family.
    fn is_answered_by(&self, message: &[u8]) -> bool {
        let Some(answer) = Answer::split(message) else {
            return false;
        };
        let is_of_the_family = match self.family {
            Family::Ipv4 => router_v4_of(message).is_some(),
            Family::Ipv6 => router_v6_of(message).is_some(),
        };
        answer.kind == GET_ROUTE && answer.process == self.process && is_of_the_family
    }
}

/// What the node reads of an answer.
struct Answer<'message> {
    kind: u8,
    /// Which addresses follow the header, one bit for each.
    addresses: u32,
    process: u32,
    after_the_header: &'message [u8],
}

impl<'message> Answer<'message> {
    fn split(message: &'message [u8]) -> Option<Answer<'message>> {
        let (header, after_the_header) = message.split_first_chunk::<HEADER_BYTES>()?;
        let ([_, _, version, kind], rest) = header.split_first_chunk()?;
        let (_interface_and_flags, rest) = rest.split_first_chunk::<8>()?;
        let (addresses, rest) = rest.split_first_chunk()?;
        let (process, _) = rest.split_first_chunk()?;
        (*version == MESSAGE_VERSION).then_some(Answer {
            kind: *kind,
            addresses: u32::from_ne_bytes(*addresses),
            process: u32::from_ne_bytes(*process),
            after_the_header,
        })
    }

    /// The router of the route, as a `struct sockaddr`.
    fn router(&self) -> Option<&'message [u8]> {
        let both = WITH_DESTINATION | WITH_ROUTER;
        if self.addresses & both != both {
            return None;
        }
        let destination_bytes = self.after_the_header.first()?;
        let router = self.after_the_header.get(place_of(*destination_bytes)..)?;
        router.get(..usize::from(*router.first()?))
    }
}

/// How many bytes an address of `size` takes in a message: whole groups of four, and at least one.
fn place_of(size: u8) -> usize {
    const GROUP_BYTES: usize = 4;
    usize::from(size).max(1).next_multiple_of(GROUP_BYTES)
}

/// The router that `message` names, when it is of IPv4.
fn router_v4_of(message: &[u8]) -> Option<Ipv4Addr> {
    let router = Answer::split(message)?.router()?;
    let ([_size, family, _, _], rest) = router.split_first_chunk()?;
    let (address, _) = rest.split_first_chunk::<4>()?;
    (*family == FAMILY_V4).then(|| Ipv4Addr::from(*address))
}

/// The same, when it is of IPv6.
fn router_v6_of(message: &[u8]) -> Option<RouterV6> {
    let router = Answer::split(message)?.router()?;
    let ([_size, family, _, _], rest) = router.split_first_chunk()?;
    let (_flow, rest) = rest.split_first_chunk::<4>()?;
    let (address, rest) = rest.split_first_chunk::<16>()?;
    let (interface, _) = rest.split_first_chunk()?;
    let named = RouterV6 {
        address: Ipv6Addr::from(*address),
        interface: u32::from_ne_bytes(*interface),
    };
    (*family == FAMILY_V6).then(|| with_its_interface_apart(named))
}

/// The system may write the number of the interface within an address of the local network, in its second group.
fn with_its_interface_apart(router: RouterV6) -> RouterV6 {
    let [first, interface, rest @ ..] = router.address.segments();
    if !router.address.is_unicast_link_local() || interface == 0 {
        return router;
    }
    let [third, fourth, fifth, sixth, seventh, eighth] = rest;
    RouterV6 {
        address: Ipv6Addr::new(first, 0, third, fourth, fifth, sixth, seventh, eighth),
        interface: interface.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROCESS: u32 = 4_242;

    const QUESTION_V4: Question = Question {
        family: Family::Ipv4,
        process: PROCESS,
    };
    const QUESTION_V6: Question = Question {
        family: Family::Ipv6,
        process: PROCESS,
    };

    /// The answer of the system to a question of `PROCESS`: a route to everywhere, through the `struct sockaddr` `router`.
    fn answer(question: &Question, router: &[u8]) -> Vec<u8> {
        let mut message = question.encode();
        let mask_at = message.len() - MASK_OF_EVERYWHERE.len();
        message.splice(mask_at..mask_at, router.iter().copied());
        let addresses = WITH_DESTINATION | WITH_ROUTER | WITH_MASK;
        message.splice(12..16, addresses.to_ne_bytes());
        message
    }

    fn answer_v4() -> Vec<u8> {
        let mut router = vec![ADDRESS_V4_BYTES, FAMILY_V4, 0, 0, 192, 168, 1, 1];
        router.resize(usize::from(ADDRESS_V4_BYTES), 0);
        answer(&QUESTION_V4, &router)
    }

    fn answer_v6(address: &str, interface: u32) -> Vec<u8> {
        let address: Ipv6Addr = address.parse().unwrap();
        let mut router = vec![ADDRESS_V6_BYTES, FAMILY_V6, 0, 0, 0, 0, 0, 0];
        router.extend(address.octets());
        router.extend(interface.to_ne_bytes());
        answer(&QUESTION_V6, &router)
    }

    #[test]
    fn passing_the_answer_of_the_system_names_the_router() {
        let router = Ipv4Addr::new(192, 168, 1, 1);
        assert_eq!(router_v4_of(&answer_v4()), Some(router));
        assert!(QUESTION_V4.is_answered_by(&answer_v4()));
    }

    /// The number of the interface comes apart from the address, or within it.
    #[test]
    fn passing_a_router_of_ipv6_comes_with_the_interface_that_leads_there() {
        let expected = RouterV6 {
            address: "fe80::1".parse().unwrap(),
            interface: 11,
        };
        for message in [answer_v6("fe80::1", 11), answer_v6("fe80:b::1", 0)] {
            assert_eq!(router_v6_of(&message), Some(expected));
            assert!(QUESTION_V6.is_answered_by(&message));
        }
    }

    /// A message of the system that is cut anywhere names no router, and stops nothing.
    #[test]
    fn breaking_a_message_cut_short_names_no_router() {
        let whole = answer_v4();
        let router_end = HEADER_BYTES + 2 * usize::from(ADDRESS_V4_BYTES);
        for length in 0..router_end {
            assert_eq!(router_v4_of(&whole[..length]), None, "{length}");
        }
        let whole_v6 = answer_v6("fe80::1", 11);
        for length in 0..whole_v6.len() - MASK_OF_EVERYWHERE.len() {
            assert_eq!(router_v6_of(&whole_v6[..length]), None, "{length}");
        }
    }

    #[test]
    fn breaking_a_message_of_another_is_not_the_answer() {
        let of_another_process = Question {
            process: PROCESS + 1,
            ..QUESTION_V4
        };
        assert!(!of_another_process.is_answered_by(&answer_v4()));
        assert!(!QUESTION_V6.is_answered_by(&answer_v4()));

        let mut a_route_added = answer_v4();
        a_route_added[3] = 1;
        assert!(!QUESTION_V4.is_answered_by(&a_route_added));
        // The question itself names no router.
        assert!(!QUESTION_V4.is_answered_by(&QUESTION_V4.encode()));
    }

    #[test]
    fn neutral_an_address_of_the_whole_network_keeps_its_second_group() {
        let router = router_v6_of(&answer_v6("2a00:1450::1", 0)).unwrap();
        assert_eq!(router.address, "2a00:1450::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(router.interface, 0);
    }

    /// The question is read as the system reads it: its length, its version, and the two addresses that follow the header.
    #[test]
    fn inverse_the_question_reads_back_as_that_of_the_route_to_everywhere() {
        for question in [QUESTION_V4, QUESTION_V6] {
            let message = question.encode();
            let length = u16::from_ne_bytes([message[0], message[1]]);
            assert_eq!(usize::from(length), message.len());

            let read = Answer::split(&message).unwrap();
            assert_eq!((read.kind, read.process), (GET_ROUTE, PROCESS));
            assert_eq!(read.addresses, WITH_DESTINATION | WITH_MASK);
            let (size, rest) = read.after_the_header.split_first().unwrap();
            assert_eq!(rest.len() + 1, place_of(*size) + MASK_OF_EVERYWHERE.len());
            assert!(rest[1..].iter().all(|byte| *byte == 0));
        }
    }

    #[test]
    fn derived_an_address_takes_whole_groups_of_four_bytes() {
        let places = [0, 1, 4, 5, 16, 28].map(place_of);
        assert_eq!(places, [4, 4, 4, 8, 16, 28]);
    }
}
