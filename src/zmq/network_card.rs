//! The address of a network card, by the name the system gives it: Linux tells it to who asks as rtnetlink(7) says.

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

/// A message's kind, from `linux/rtnetlink.h`: the addresses are asked for, then each is told.
const ASK_ADDRESSES: u16 = 22;
const ADDRESS_TOLD: u16 = 20;
/// The kinds that end an answer, from `linux/netlink.h`.
const REFUSED: u16 = 2;
const ALL_TOLD: u16 = 3;
/// A question, about all there is.
const QUESTION_FLAGS: u16 = 0x001 | 0x300;
/// The family of the IPv4 addresses.
const IPV4_FAMILY: u8 = 2;
/// What starts each message: its length, its kind, its flags, its number and who sends it.
const MESSAGE_HEADER_BYTES: usize = 16;
/// What starts the body of a message about an address, before what is told of it.
const ADDRESS_HEADER_BYTES: usize = 8;
/// What starts each thing told: its length and its kind.
const FACT_HEADER_BYTES: usize = 4;
/// The kinds of the things told of an address, from `linux/if_addr.h`: that of the other end of a link between two, its own, and the
/// name of its card.
const FACT_ADDRESS: u16 = 1;
const FACT_OWN_ADDRESS: u16 = 2;
const FACT_CARD_NAME: u16 = 3;
/// Messages, and the things told in them, start on a multiple of four bytes.
const ALIGNMENT_BYTES: usize = 4;
/// The most that Linux sends at once.
const ANSWER_BYTES: usize = 32 * 1024;
/// Linux answers at once.
const LONGEST_WAIT: Duration = Duration::from_secs(1);

/// The first IPv4 address of the card `name`; none when no card that has one goes by this name.
///
/// # Errors
///
/// The system's, where it does not say what addresses it has.
pub(super) fn address_of(name: &str) -> io::Result<Option<Ipv4Addr>> {
    // The protocol 0 of this family is the one about routes, cards and addresses.
    let protocol = None;
    let socket = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        protocol,
    )?;
    set_socket_timeout(&socket, Timeout::Recv, Some(LONGEST_WAIT))?;
    let system = SocketAddrNetlink::new(0, 0);
    rustix::net::sendto(&socket, &question(), SendFlags::empty(), &system)?;
    let mut buffer = vec![0; ANSWER_BYTES];
    loop {
        let (size, _) = rustix::net::recv(&socket, buffer.as_mut_slice(), RecvFlags::empty())?;
        let answer = buffer.get(..size).unwrap_or_default();
        match read_answer(answer, name)? {
            Answer::Found(address) => return Ok(Some(address)),
            Answer::Unfinished => {}
            Answer::Over => return Ok(None),
        }
    }
}

/// What a part of the answer says of the card.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Found(Ipv4Addr),
    /// More is to come.
    Unfinished,
    Over,
}

/// Asks for every IPv4 address.
fn question() -> Vec<u8> {
    let length = MESSAGE_HEADER_BYTES + ADDRESS_HEADER_BYTES;
    let mut question = Vec::with_capacity(length);
    let length = u32::try_from(length).unwrap_or(u32::MAX);
    question.extend_from_slice(&length.to_ne_bytes());
    question.extend_from_slice(&ASK_ADDRESSES.to_ne_bytes());
    question.extend_from_slice(&QUESTION_FLAGS.to_ne_bytes());
    // One question is asked, by whom the system knows: neither a number nor a sender.
    question.resize(MESSAGE_HEADER_BYTES, 0);
    question.push(IPV4_FAMILY);
    question.resize(MESSAGE_HEADER_BYTES + ADDRESS_HEADER_BYTES, 0);
    question
}

fn read_answer(mut answer: &[u8], name: &str) -> io::Result<Answer> {
    while let Some((kind, body, rest)) = next_message(answer) {
        match kind {
            ADDRESS_TOLD => {
                if let Some(address) = address_if_of(body, name) {
                    return Ok(Answer::Found(address));
                }
            }
            REFUSED => return Err(io::Error::other("the system does not tell its addresses")),
            ALL_TOLD => return Ok(Answer::Over),
            _ => {}
        }
        answer = rest;
    }
    Ok(Answer::Unfinished)
}

/// The address that `body` tells of, when it is one of the card `name`.
fn address_if_of(body: &[u8], name: &str) -> Option<Ipv4Addr> {
    let mut facts = body.get(ADDRESS_HEADER_BYTES..)?;
    let mut own_address = None;
    let mut other_address = None;
    let mut is_of_the_card = false;
    while let Some((kind, value, rest)) = next_fact(facts) {
        match kind {
            FACT_ADDRESS => other_address = value.first_chunk::<4>(),
            FACT_OWN_ADDRESS => own_address = value.first_chunk::<4>(),
            FACT_CARD_NAME => is_of_the_card = value.strip_suffix(&[0]) == Some(name.as_bytes()),
            _ => {}
        }
        facts = rest;
    }
    let address = own_address.or(other_address)?;
    is_of_the_card.then(|| Ipv4Addr::from(*address))
}

/// The first message of `bytes`: its kind, its body, and what follows it.
fn next_message(bytes: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    let (length, after_length) = bytes.split_first_chunk::<4>()?;
    let kind = after_length.first_chunk::<2>()?;
    let length = usize::try_from(u32::from_ne_bytes(*length)).ok()?;
    let (message, rest) = split_at_the_next(bytes, length)?;
    let body = message.get(MESSAGE_HEADER_BYTES..)?;
    Some((u16::from_ne_bytes(*kind), body, rest))
}

/// The first thing told in `bytes`: its kind, its value, and what follows it.
fn next_fact(bytes: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    let (length, after_length) = bytes.split_first_chunk::<2>()?;
    let kind = after_length.first_chunk::<2>()?;
    let length = usize::from(u16::from_ne_bytes(*length));
    let (fact, rest) = split_at_the_next(bytes, length)?;
    let value = fact.get(FACT_HEADER_BYTES..)?;
    Some((u16::from_ne_bytes(*kind), value, rest))
}

/// The first `length` bytes, and what starts at the next multiple of [`ALIGNMENT_BYTES`].
fn split_at_the_next(bytes: &[u8], length: usize) -> Option<(&[u8], &[u8])> {
    let entry = bytes.get(..length)?;
    let start_of_the_next = length.next_multiple_of(ALIGNMENT_BYTES);
    Some((entry, bytes.get(start_of_the_next..).unwrap_or_default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 5);
    const OTHER_END: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

    fn fact(kind: u16, value: &[u8]) -> Vec<u8> {
        let length = u16::try_from(FACT_HEADER_BYTES + value.len()).unwrap();
        let mut fact = length.to_ne_bytes().to_vec();
        fact.extend_from_slice(&kind.to_ne_bytes());
        fact.extend_from_slice(value);
        fact.resize(fact.len().next_multiple_of(ALIGNMENT_BYTES), 0);
        fact
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let length = u32::try_from(MESSAGE_HEADER_BYTES + body.len()).unwrap();
        let mut message = length.to_ne_bytes().to_vec();
        message.extend_from_slice(&kind.to_ne_bytes());
        message.resize(MESSAGE_HEADER_BYTES, 0);
        message.extend_from_slice(body);
        message
    }

    /// The card `eth0`, at [`HOME`], on a link whose other end is [`OTHER_END`].
    fn told_of_eth0() -> Vec<u8> {
        let mut body = vec![0; ADDRESS_HEADER_BYTES];
        body.extend(fact(FACT_ADDRESS, &OTHER_END.octets()));
        body.extend(fact(FACT_OWN_ADDRESS, &HOME.octets()));
        body.extend(fact(FACT_CARD_NAME, b"eth0\0"));
        message(ADDRESS_TOLD, &body)
    }

    #[test]
    fn passing_the_loopback_has_its_address() {
        assert_eq!(address_of("lo").unwrap(), Some(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn neutral_a_name_that_no_card_has_is_nobodys() {
        assert_eq!(address_of("no-such-card").unwrap(), None);
    }

    #[test]
    fn inverse_the_address_is_that_of_the_card_not_of_the_other_end() {
        let answer = told_of_eth0();

        let found = read_answer(&answer, "eth0").unwrap();

        assert_eq!(found, Answer::Found(HOME));
        assert_eq!(read_answer(&answer, "eth").unwrap(), Answer::Unfinished);
    }

    #[test]
    fn breaking_an_answer_that_refuses_is_an_error() {
        let refusal = read_answer(&message(REFUSED, &[0; 4]), "eth0").unwrap_err();

        let reason = "the system does not tell its addresses";
        assert_eq!(refusal.to_string(), reason);
    }

    /// Cut anywhere, an answer tells less, and nothing false.
    #[test]
    fn breaking_an_answer_cut_short_finds_nothing() {
        let answer = told_of_eth0();

        for length in 0..answer.len() {
            let cut = answer.get(..length).unwrap();
            let found = read_answer(cut, "eth0").unwrap();
            assert_eq!(found, Answer::Unfinished, "{length} bytes");
        }
    }

    #[test]
    fn derived_the_end_of_the_answer_is_seen_after_other_cards() {
        let mut answer = told_of_eth0();
        answer.extend(message(ALL_TOLD, &[0; 4]));

        assert_eq!(read_answer(&answer, "eth1").unwrap(), Answer::Over);
    }
}
