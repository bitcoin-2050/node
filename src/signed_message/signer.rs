//! Whose key made an ECDSA signature (SEC 1, 4.1.6). Of a signature `(r, s)` over the number `z`, the
//! signer's point `R` has `r` for x coordinate, and the public key is `(s R - z G) / r`.
//!
//! Only the ordinary functions of the curve library are used, on what everyone may know. Its recovery
//! module does the same, but it is compiled with the library that checks the blocks and changes the
//! machine code of these checks.

use secp256k1::{Message, PublicKey, Scalar, SecretKey, ecdsa};

/// How many keys may have made one signature.
const CANDIDATE_COUNT: u8 = 4;
/// The bit of a candidate's number that says the Y of the point is odd.
const ODD_POINT_BIT: u8 = 0b01;
/// The bit that says its x coordinate is `r` plus the order: it did not fit below it.
const LARGE_COORDINATE_BIT: u8 = 0b10;
const EVEN_POINT_PREFIX: u8 = 0x02;
const NUMBER_BYTES: usize = 32;
/// A signature's two numbers.
pub(super) const NUMBERS_BYTES: usize = 2 * NUMBER_BYTES;
/// The order of the curve minus two: a number to this power is its inverse (Fermat).
const INVERSE_EXPONENT: [u8; NUMBER_BYTES] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x3f,
];

/// Which of the keys that may have made a signature did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Candidate(u8);

impl Candidate {
    /// The one that the two lowest bits of `flags` name.
    pub(super) const fn from_flags(flags: u8) -> Candidate {
        Candidate(flags & (ODD_POINT_BIT | LARGE_COORDINATE_BIT))
    }

    pub(super) const fn number(self) -> u8 {
        self.0
    }
}

/// The signature of `message` by `secret`, and which candidate its key is.
///
/// # Panics
///
/// Never: one of the candidates made the signature. The first is given if the library said otherwise.
pub(super) fn sign(message: Message, secret: &SecretKey) -> (Candidate, [u8; NUMBERS_BYTES]) {
    let numbers = ecdsa::sign(message, secret).serialize_compact();
    let public_key = secret.public_key();
    let made_it =
        |number: &u8| signer_of(&numbers, Candidate(*number), message) == Some(public_key);
    let number = (0..CANDIDATE_COUNT).find(made_it).unwrap_or(0);
    (Candidate(number), numbers)
}

/// The key that made the signature whose two numbers are `numbers`; `None` when no key can have.
pub(super) fn signer_of(
    numbers: &[u8; NUMBERS_BYTES],
    candidate: Candidate,
    message: Message,
) -> Option<PublicKey> {
    let ([coordinate, proof], []) = numbers.as_chunks::<NUMBER_BYTES>() else {
        return None;
    };
    // A number below the order and not zero is what a secret key is: its arithmetic serves here.
    let point_number = SecretKey::from_secret_bytes(*coordinate).ok()?;
    let proof_number = SecretKey::from_secret_bytes(*proof).ok()?;
    let point = signing_point(coordinate, candidate)?;
    // One digest in 2^128 is not below the order: no text is known to have one.
    let minus_digest = SecretKey::from_secret_bytes(*message.as_ref())
        .ok()?
        .negate();
    let sum = point
        .mul_tweak(&Scalar::from(proof_number))
        .ok()?
        .combine(&minus_digest.public_key())
        .ok()?;
    sum.mul_tweak(&Scalar::from(inverse_of(point_number)?)).ok()
}

/// The point whose x coordinate, less the order when it is beyond it, is `number`.
fn signing_point(number: &[u8; NUMBER_BYTES], candidate: Candidate) -> Option<PublicKey> {
    let coordinate = if candidate.0 & LARGE_COORDINATE_BIT == 0 {
        *number
    } else {
        plus_order(number)?
    };
    let mut serialized = vec![EVEN_POINT_PREFIX | (candidate.0 & ODD_POINT_BIT)];
    serialized.extend_from_slice(&coordinate);
    PublicKey::from_slice(&serialized).ok()
}

/// `number` plus the order of the curve, `None` beyond 256 bits.
fn plus_order(number: &[u8; NUMBER_BYTES]) -> Option<[u8; NUMBER_BYTES]> {
    let mut sum = [0; NUMBER_BYTES];
    let mut carry = 0;
    let digits = number.iter().zip(&secp256k1::constants::CURVE_ORDER);
    for (place, (left, right)) in sum.iter_mut().zip(digits).rev() {
        let total = u16::from(*left) + u16::from(*right) + carry;
        let [high, low] = total.to_be_bytes();
        *place = low;
        carry = u16::from(high);
    }
    (carry == 0).then_some(sum)
}

/// The number whose product with `number` is one: squared at each bit of the exponent, and multiplied at
/// those that are set.
fn inverse_of(number: SecretKey) -> Option<SecretKey> {
    let factor = Scalar::from(number);
    let mut power: Option<SecretKey> = None;
    for byte in INVERSE_EXPONENT {
        for place in (0..u8::BITS).rev() {
            let is_set = byte >> place & 1 == 1;
            power = match power {
                // The first bit of the exponent is set: the power starts there.
                None => is_set.then_some(number),
                Some(known) => {
                    let squared = known.mul_tweak(&Scalar::from(known)).ok()?;
                    if is_set {
                        Some(squared.mul_tweak(&factor).ok()?)
                    } else {
                        Some(squared)
                    }
                }
            };
        }
    }
    power
}

#[cfg(test)]
mod tests {
    use crate::chain::ChainName;
    use crate::rpc::json::hex_string;
    use crate::wallet::keys::PrivateKey;

    use super::*;
    use crate::rpc::json::decode_hex;

    /// The byte that fills the secret, the one that fills the digest, then which key and the numbers that
    /// the recovery module of the curve library gives for them.
    const SIGNED_BY_THE_LIBRARY: [(u8, u8, u8, &str); 4] = [
        (
            7,
            1,
            1,
            "8964e5a86ae770d76a0cb2be7d946fa4a286039af48f75bd4651eb068a74fc7a137695e117d53e4f1bd6050707d712c5dd185aee0265b4872a2c23d9dc460594",
        ),
        (
            9,
            2,
            1,
            "dc45145b4bd2df3030cc8f997c527fd5b8e854a6b884901bc8a464b596b41b9d59a4c193c0ffabaabe9718f76d0470dc9f3f874eda97bb533fdbebb4033a7231",
        ),
        (
            11,
            3,
            1,
            "b15b89a5241bccc51e51cf1a604208839d2c3fbbd6d5cac2c6bcef13cde944ea3861824ad9fed6d569f7aae6a18768a89afdc27b3beb8007d93dbfe62b9b9e76",
        ),
        (
            13,
            4,
            0,
            "512cf0a1c8a8ee844716961456483c7d37337b840ed666cb3338137b46aba2ed17946556cc6105215e34b9e5cc9510df5fcdb340ab55964415aa765e6084edc8",
        ),
    ];

    fn secret(byte: u8) -> SecretKey {
        SecretKey::from_secret_bytes([byte; 32]).unwrap()
    }

    #[test]
    fn passing_signatures_and_their_keys_are_those_of_the_library() {
        for (key_byte, digest_byte, number, numbers) in SIGNED_BY_THE_LIBRARY {
            let message = Message::from_digest([digest_byte; 32]);

            let signed = sign(message, &secret(key_byte));

            assert_eq!(signed.0, Candidate(number));
            assert_eq!(signed.1.to_vec(), decode_hex(numbers).unwrap());
        }
    }

    #[test]
    fn breaking_numbers_that_no_signature_has_name_nobody() {
        let message = Message::from_digest([1; 32]);
        let (candidate, numbers) = sign(message, &secret(7));
        let order = secp256k1::constants::CURVE_ORDER;
        for place in [0, NUMBER_BYTES] {
            for wrong in [[0; NUMBER_BYTES], order] {
                let mut damaged = numbers;
                damaged[place..place + NUMBER_BYTES].copy_from_slice(&wrong);
                assert_eq!(signer_of(&damaged, candidate, message), None);
            }
        }
        // Nearly every `r` plus the order goes beyond 256 bits: there is no such point.
        assert_eq!(
            signer_of(&numbers, Candidate(LARGE_COORDINATE_BIT), message),
            None
        );
    }

    #[test]
    fn neutral_only_two_bits_of_the_flags_name_the_key() {
        assert_eq!(Candidate::from_flags(0b1111_1101), Candidate(0b01));
        assert_eq!(Candidate::from_flags(4), Candidate(0));
    }

    /// The key found is one that the ordinary check of the library accepts, and the other candidate is not it.
    #[test]
    fn inverse_the_library_accepts_the_signature_for_the_key_found() {
        let message = Message::from_digest([5; 32]);
        let (candidate, numbers) = sign(message, &secret(21));
        let signature = ecdsa::Signature::from_compact(&numbers).unwrap();
        let other = Candidate(candidate.0 ^ ODD_POINT_BIT);

        let found = signer_of(&numbers, candidate, message).unwrap();
        let mirrored = signer_of(&numbers, other, message).unwrap();

        assert_eq!(found, secret(21).public_key());
        assert_ne!(mirrored, found);
        for key in [found, mirrored] {
            assert!(ecdsa::verify(&signature, message, &key).is_ok());
        }
    }

    /// A point whose x coordinate is beyond the order: no signature drawn at random ever has one (one in
    /// 2^127), so one is made by hand.
    #[test]
    fn derived_a_point_beyond_the_order_names_a_key_too() {
        let message = Message::from_digest([6; 32]);
        let mut numbers = [0; NUMBERS_BYTES];
        numbers[NUMBERS_BYTES - 1] = 9;
        let on_the_curve = (1..=u8::MAX).find_map(|small| {
            numbers[NUMBER_BYTES - 1] = small;
            signer_of(&numbers, Candidate(LARGE_COORDINATE_BIT), message)
        });

        let signature = ecdsa::Signature::from_compact(&numbers).unwrap();
        assert!(ecdsa::verify(&signature, message, &on_the_curve.unwrap()).is_ok());
    }

    /// The private keys, the message hashed twice, and what each signature is known to be: 27 and the number of its key among the
    /// candidates, then its two numbers.
    const KNOWN_SIGNATURES: [(&str, &str); 2] = [
        (
            "5HxWvvfubhXpYYpS3tJkw6fq9jE9j18THftkZjHHfmFiWtmAbrj",
            "1c5dbbddda71772d95ce91cd2d14b592cfbc1dd0aabd6a394b6c2d377bbe59d31d14ddda21494a4e221f0824f0b8b924c43fa43c0ad57dccdaa11f81a6bd4582f6",
        ),
        (
            "5KC4ejrDjv152FGwP386VD1i2NYc5KkfSMyv1nGy1VGDxGHqVY3",
            "1c52d8a32079c11e79db95af63bb9600c5b04f21a9ca33dc129c2bfa8ac9dc1cd561d8ae5e0f6c1a16bde3719c64c2fd70e404b6428ab9a69566962e8771b5944d",
        ),
    ];

    #[test]
    fn passing_every_known_key_signs_as_it_is_known_to() {
        let digest = crate::wallet::hashes::double_sha256(b"Very deterministic message");
        for (written, expected) in KNOWN_SIGNATURES {
            let key = PrivateKey::from_wif(written, ChainName::Mainnet).unwrap();
            let (candidate, numbers) = sign(Message::from_digest(digest), key.secret());
            let mut signature = vec![27 + candidate.number()];
            signature.extend_from_slice(&numbers);
            assert_eq!(hex_string(&signature), expected);
        }
    }
}
