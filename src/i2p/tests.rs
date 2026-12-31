//! What the node reads of a router of I2P, in the five families. The talk with one is played by `tests/i2p_peers.rs`.

use zeroize::Zeroizing;

use super::address::{I2pAddress, I2pAddressError};
use super::bridge::{Answer, I2pError};
use super::destination::{PrivateDestination, address_of_router_text};
use crate::rpc::json::base64_string;
use crate::test_folders::own_folder;
use crate::wallet::hashes::sha256;

/// An address of the documents of I2P.
const KNOWN: &str = "zsxwyo6qcn3chqzwxnseusqgsnuw3maqnztkiypyfxtya4snkoka.b32.i2p";
const PUBLIC_BYTES: usize = 391;

/// The keys of a destination whose certificate has four bytes, private ones after them.
fn private_bytes() -> Vec<u8> {
    let mut bytes = vec![0xfb; 679];
    bytes[384..PUBLIC_BYTES].copy_from_slice(&[5, 0, 4, 0, 7, 0, 0]);
    bytes
}

fn router_text(bytes: &[u8]) -> String {
    base64_string(bytes).replace('+', "-").replace('/', "~")
}

#[test]
fn passing_an_address_is_the_hash_of_the_public_part_of_the_keys() {
    let bytes = private_bytes();
    let expected = I2pAddress::from_hash(sha256(&bytes[..PUBLIC_BYTES]));

    let own = PrivateDestination::of_router_text(&router_text(&bytes)).unwrap();
    let of_a_peer = address_of_router_text(&router_text(&bytes[..PUBLIC_BYTES]));

    assert_eq!(own.address(), Ok(expected));
    assert_eq!(of_a_peer, Ok(expected));
}

#[test]
fn breaking_a_text_that_is_no_address_says_why() {
    let refusal = |text: &str| text.parse::<I2pAddress>().unwrap_err();

    assert_eq!(refusal("example.i2p"), I2pAddressError::MissingSuffix);
    let short = I2pAddressError::WrongLength { letter_count: 3 };
    assert_eq!(refusal("abc.b32.i2p"), short);
    let wrong_letter = KNOWN.replacen('z', "1", 1);
    assert_eq!(refusal(&wrong_letter), I2pAddressError::NotBase32);
    // Its last letter says more than the hash.
    let bits_left = KNOWN.replace("oka.", "okb.");
    assert_eq!(refusal(&bits_left), I2pAddressError::NotBase32);
}

/// Keys that say they are longer than they are, or that are of another alphabet, are none.
#[test]
fn breaking_keys_cut_short_are_refused() {
    let mut too_long_a_certificate = private_bytes();
    too_long_a_certificate[385..387].copy_from_slice(&[0xff, 0xff]);
    let texts = [
        router_text(&private_bytes()[..386]),
        router_text(&too_long_a_certificate),
        base64_string(&private_bytes()),
        String::new(),
    ];
    for text in texts {
        let refusal = PrivateDestination::of_router_text(&text).err();
        assert_eq!(refusal, Some(I2pError::NotADestination), "{text}");
    }
}

#[test]
fn neutral_the_letters_of_an_address_may_be_capitals() {
    let address: I2pAddress = KNOWN.parse().unwrap();

    assert_eq!(KNOWN.to_uppercase().parse(), Ok(address));
    assert_eq!(address.to_string(), KNOWN);
}

#[test]
fn inverse_the_keys_kept_are_read_back_by_their_owner_alone() {
    let path = own_folder().join(super::I2P_KEY_FILE_NAME);
    assert!(PrivateDestination::read(&path).unwrap().is_none());
    let text = router_text(&private_bytes());

    let drawn = PrivateDestination::of_router_text(&text).unwrap();
    drawn.keep(&path).unwrap();

    let kept = PrivateDestination::read(&path).unwrap().unwrap();
    assert_eq!(*kept.router_text(), text);
    assert_eq!(std::fs::read(&path).unwrap(), private_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

/// What the log says of a refusal never holds the keys of the node.
#[test]
fn derived_a_refusal_is_told_without_the_keys() {
    let said = "SESSION STATUS RESULT=DUPLICATED_DEST DESTINATION=keys-of-the-node MESSAGE=twice";
    let answer = Answer::new(Zeroizing::new(said.to_owned()), "SESSION CREATE");

    let refusal = answer.if_ok().err().unwrap();

    assert_eq!(
        refusal.to_string(),
        "the I2P router answers \"SESSION STATUS RESULT=DUPLICATED_DEST MESSAGE=twice\" to \"SESSION CREATE\""
    );
}
