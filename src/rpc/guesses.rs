//! The wrong passwords, counted by who gives them.
//!
//! A pause on the connection that gave one slows nobody down who leaves without waiting for the answer, and calls again: the right one is answered at once,
//! and that is all he has to see. So each address has so many wrong passwords in the time of a pause, however many connections it opens, and the next one is
//! only looked at after that. Who calls from elsewhere does not wait for them.
//!
//! The calls of this computer are not counted. Its owner and whoever guesses there have the same address, and he would be kept out for as long as the other
//! goes on: he could not even stop his node.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use super::auth::AuthVerdict;
use crate::clock::Instant;

/// As many as the server has threads to answer calls, when nobody says otherwise: a server that holds one of them for each pause takes no more.
const WRONG_IN_A_PAUSE: usize = super::server::DEFAULT_WORKER_THREADS;

/// Who gave wrong passwords in the last pause, and when.
#[derive(Debug)]
pub(super) struct Guesses {
    given_at: Mutex<HashMap<IpAddr, Vec<Instant>>>,
    pause: Duration,
}

impl Guesses {
    pub(super) fn slowed_by(pause: Duration) -> Guesses {
        Guesses {
            given_at: Mutex::default(),
            pause,
        }
    }

    /// What `look` says of a password that comes from `address`. One at a time, so that many at once are no way around the count.
    ///
    /// # Errors
    ///
    /// How long to wait before asking again: too many were wrong.
    pub(super) fn look_at_one(
        &self,
        address: IpAddr,
        look: impl FnOnce() -> AuthVerdict,
    ) -> Result<AuthVerdict, Duration> {
        if address.to_canonical().is_loopback() {
            return Ok(look());
        }
        let now = Instant::now();
        let mut given_at = self.given_at.lock().unwrap_or_else(PoisonError::into_inner);
        given_at.retain(|_address, moments| {
            moments.retain(|moment| now.saturating_duration_since(*moment) < self.pause);
            !moments.is_empty()
        });
        let guesser = network_of(address);
        if let Some(moments) = given_at.get(&guesser)
            && moments.len() >= WRONG_IN_A_PAUSE
            && let Some(first) = moments.first()
        {
            return Err(self
                .pause
                .saturating_sub(now.saturating_duration_since(*first)));
        }
        let verdict = look();
        if verdict == AuthVerdict::Refused {
            given_at.entry(guesser).or_default().push(now);
        }
        Ok(verdict)
    }
}

/// Who is at `address`: with IPv6, one computer has every address of its network, 64 bits long.
fn network_of(address: IpAddr) -> IpAddr {
    const BITS_OF_THE_COMPUTER: u32 = 64;
    match address.to_canonical() {
        IpAddr::V6(address) => {
            let network = address.to_bits() >> BITS_OF_THE_COMPUTER << BITS_OF_THE_COMPUTER;
            Ipv6Addr::from_bits(network).into()
        }
        address @ IpAddr::V4(_) => address,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(3_600);

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn right() -> AuthVerdict {
        AuthVerdict::Authorized {
            user: "user".to_owned(),
        }
    }

    /// Gives as many wrong passwords from there as are looked at in a pause.
    fn guess_from(guesses: &Guesses, from: &str) {
        for _ in 0..WRONG_IN_A_PAUSE {
            let verdict = guesses.look_at_one(address(from), || AuthVerdict::Refused);
            assert_eq!(verdict, Ok(AuthVerdict::Refused));
        }
    }

    /// Whoever left without the answer, and calls again, learns nothing more: the right one is not looked at either.
    #[test]
    fn breaking_one_wrong_password_too_many_is_not_looked_at() {
        let guesses = Guesses::slowed_by(HOUR);
        guess_from(&guesses, "192.0.2.7");

        let next = guesses.look_at_one(address("192.0.2.7"), || panic!("it was looked at"));

        assert!(next.unwrap_err() > HOUR / 2);
    }

    /// One computer takes another address of its network whenever it wants.
    #[test]
    fn breaking_another_address_of_the_same_computer_is_no_way_around() {
        let guesses = Guesses::slowed_by(HOUR);
        guess_from(&guesses, "2001:db8::7");

        assert!(guesses.look_at_one(address("2001:db8::8"), right).is_err());
    }

    #[test]
    fn neutral_who_calls_from_elsewhere_does_not_wait() {
        let guesses = Guesses::slowed_by(HOUR);
        guess_from(&guesses, "192.0.2.7");
        guess_from(&guesses, "2001:db8::7");

        for elsewhere in ["127.0.0.1", "::1", "192.0.2.8", "2001:db8:0:1::7"] {
            assert_eq!(guesses.look_at_one(address(elsewhere), right), Ok(right()));
        }
    }

    /// Whatever another user of this computer gives, its owner is answered at once.
    #[test]
    fn neutral_the_calls_of_this_computer_never_wait() {
        let guesses = Guesses::slowed_by(HOUR);
        for here in ["127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"] {
            guess_from(&guesses, here);
            assert_eq!(guesses.look_at_one(address(here), right), Ok(right()));
        }
    }

    /// A program that calls a thousand times, a new connection each time.
    #[test]
    fn neutral_the_right_password_is_never_counted() {
        let guesses = Guesses::slowed_by(HOUR);
        for _ in 0..1_000 {
            assert_eq!(
                guesses.look_at_one(address("192.0.2.7"), right),
                Ok(right())
            );
        }
    }

    #[test]
    fn inverse_the_next_one_is_looked_at_after_the_pause() {
        let guesses = Guesses::slowed_by(Duration::from_millis(20));
        guess_from(&guesses, "192.0.2.7");

        std::thread::sleep(Duration::from_millis(20));

        assert_eq!(
            guesses.look_at_one(address("192.0.2.7"), right),
            Ok(right())
        );
    }
}
