//! The ways to authenticate, chosen and carried out.

use std::path::PathBuf;

use super::{AuthenticationError, ChosenMethod, CookieChallenge, OfferedMethods, password_command};
use crate::tor::ControlPassword;
use crate::tor::control_reply::ControlReply;

const COOKIE_FILE: &str = "/run/tor/control.authcookie";
/// The proofs another implementation makes of the cookie `00 01 … 1f`, the node's nonce of `11` and
/// Tor's of `22`.
const TOR_PROOF: &str = "2aecbf4d284befddbbacc3817b41959eda061ac7e156db0c734cb28aa5e903ed";
const NODE_PROOF: &str = "eea571786a3fd103b6aa1ffa46249c4c850c509d0c84c550ed9e41477511d2ba";

fn reply(lines: &[&str]) -> ControlReply {
    ControlReply {
        code: 250,
        lines: lines.iter().map(|line| line.as_bytes().to_vec()).collect(),
    }
}

fn offered(methods: &str) -> OfferedMethods {
    let line = format!("AUTH METHODS={methods} COOKIEFILE=\"{COOKIE_FILE}\"");
    OfferedMethods::of_reply(&reply(&["PROTOCOLINFO 1", &line, "OK"]))
}

fn challenge() -> CookieChallenge {
    let mut cookie = [0; 32];
    for (byte, value) in cookie.iter_mut().zip(0..) {
        *byte = value;
    }
    CookieChallenge::from_parts(cookie, [0x11; 32])
}

fn tor_answer(proof: &str) -> ControlReply {
    let nonce = "22".repeat(32);
    reply(&[&format!(
        "AUTHCHALLENGE SERVERHASH={proof} SERVERNONCE={nonce}"
    )])
}

fn password() -> ControlPassword {
    ControlPassword::new("a \"b\" \\c").unwrap()
}

#[test]
fn passing_the_node_proves_it_knows_the_cookie_without_sending_it() {
    let challenge = challenge();

    assert_eq!(
        challenge.command(),
        format!("AUTHCHALLENGE SAFECOOKIE {}", "11".repeat(32))
    );
    let answer = challenge.answer_to(&tor_answer(TOR_PROOF)).unwrap();
    assert_eq!(answer, format!("AUTHENTICATE {NODE_PROOF}"));
}

/// Whoever listens at the port without knowing the cookie gets no proof from the node.
#[test]
fn breaking_a_tor_that_does_not_know_the_cookie_gets_nothing() {
    let challenge = challenge();
    let other_proof = TOR_PROOF.replacen('2', "3", 1);

    assert_eq!(
        challenge.answer_to(&tor_answer(&other_proof)),
        Err(AuthenticationError::ProofMismatch)
    );
    for lines in [
        &[][..],
        &["OK"],
        &["AUTHCHALLENGE SERVERHASH=00"],
        &["AUTHCHALLENGE SERVERHASH=zz SERVERNONCE=22"],
    ] {
        assert_eq!(
            challenge.answer_to(&reply(lines)),
            Err(AuthenticationError::BadChallenge),
            "{lines:?}"
        );
    }
}

/// Each lack has its reason, which says what the operator can do.
#[test]
fn breaking_without_a_way_left_the_reason_is_told() {
    let choice = |methods: &str| offered(methods).choose(None);

    assert_eq!(
        choice("HASHEDPASSWORD"),
        Err(AuthenticationError::PasswordMissing)
    );
    assert_eq!(choice("COOKIE"), Err(AuthenticationError::NoKnownMethod));
    assert_eq!(choice(""), Err(AuthenticationError::NoKnownMethod));
    assert_eq!(
        offered("SAFECOOKIE").choose(Some(&password())),
        Err(AuthenticationError::PasswordNotTaken)
    );
    let absent = PathBuf::from("/nowhere/cookie");
    let unread = CookieChallenge::open(&absent).unwrap_err();
    assert_eq!(
        unread.to_string(),
        "the authentication cookie /nowhere/cookie cannot be read: entity not found; the node's user must be allowed to"
    );
}

/// A cookie of another size than a cookie's is no cookie: a file of the machine is never proved to
/// whoever names it.
#[test]
fn breaking_a_file_of_another_size_is_no_cookie() {
    let path = crate::test_folders::own_folder().join(format!("tor-cookie-{}", std::process::id()));
    for size in [0, 31, 33, 4_096] {
        std::fs::write(&path, vec![7; size]).unwrap();
        assert_eq!(
            CookieChallenge::open(&path),
            Err(AuthenticationError::CookieOfWrongSize { path: path.clone() }),
            "{size}"
        );
    }
    std::fs::write(&path, [7; 32]).unwrap();
    assert!(CookieChallenge::open(&path).is_ok());
    std::fs::remove_file(&path).ok();
}

#[test]
fn neutral_a_tor_that_asks_for_nothing_is_given_nothing() {
    assert_eq!(offered("NULL").choose(None), Ok(ChosenMethod::Open));
    let several = offered("NULL,SAFECOOKIE,HASHEDPASSWORD").choose(None);
    assert_eq!(several, Ok(ChosenMethod::Open));
}

/// The password goes first when one is given, the cookie otherwise.
#[test]
fn inverse_the_password_given_goes_before_the_cookie() {
    let both = offered("COOKIE,SAFECOOKIE,HASHEDPASSWORD");

    assert_eq!(
        both.choose(Some(&password())),
        Ok(ChosenMethod::Password(password()))
    );
    assert_eq!(
        both.choose(None),
        Ok(ChosenMethod::CookieProof(PathBuf::from(COOKIE_FILE)))
    );
}

#[test]
fn derived_the_password_is_quoted_and_nothing_of_the_secrets_is_shown() {
    assert_eq!(
        password_command(&password()),
        r#"AUTHENTICATE "a \"b\" \\c""#
    );
    assert_eq!(format!("{:?}", password()), "ControlPassword(..)");
    assert_eq!(format!("{:?}", challenge()), "CookieChallenge(..)");
    assert_eq!(ControlPassword::new(""), None);
}

/// The file is named by whoever answers at the control port: a pipe that nobody writes into would hold the node, and its stop with it.
#[cfg(unix)]
#[test]
fn breaking_a_pipe_named_as_the_cookie_does_not_hold_the_node() {
    let path =
        crate::test_folders::own_folder().join(format!("tor-cookie-pipe-{}", std::process::id()));
    std::fs::remove_file(&path).ok();
    let made = std::process::Command::new("mkfifo").arg(&path).status();
    assert!(made.unwrap().success());
    let (teller, answer) = std::sync::mpsc::channel();
    let named = path.clone();

    std::thread::spawn(move || teller.send(CookieChallenge::open(&named)));

    let answer = answer.recv_timeout(std::time::Duration::from_secs(20));
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        answer,
        Ok(Err(AuthenticationError::CookieOfWrongSize { path }))
    );
}
