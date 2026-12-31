//! The ports the tests give to the nodes they start: many programs of tests run at once on a computer.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/local_ports.rs"]
mod local_ports;

use std::collections::HashSet;
use std::net::{Ipv4Addr, TcpListener, UdpSocket};

use local_ports::{two_unused_local_ports, unused_local_port};

const PORTS_DRAWN: usize = 100;

#[test]
fn passing_a_port_drawn_is_free_for_a_node() {
    let port = unused_local_port();

    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok());
}

/// Another program that draws the same port finds it held, before any node listens there.
#[test]
fn breaking_a_port_drawn_is_held_against_the_other_programs() {
    let port = unused_local_port();

    let refusal = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).unwrap_err();

    assert_eq!(refusal.kind(), std::io::ErrorKind::AddrInUse);
}

#[test]
fn derived_no_port_is_drawn_twice() {
    let mut drawn = HashSet::new();
    for _ in 0..PORTS_DRAWN {
        drawn.insert(unused_local_port());
    }
    let (first, second) = two_unused_local_ports();
    drawn.extend([first, second]);

    assert_eq!(second, first + 1);
    assert_eq!(drawn.len(), PORTS_DRAWN + 2);
}
