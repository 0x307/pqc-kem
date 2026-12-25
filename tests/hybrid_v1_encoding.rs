//! Hybrid v1 does not bind its X25519 ephemeral encoding (finding K1, 2026-12-03).
//!
//! Profile v1 derives its key from `x25519_ss || mlkem_ss` only. X25519 ignores bit 255 of a
//! public key (RFC 7748 section 5), so a v1 ciphertext with that bit flipped is a different
//! ciphertext that decapsulates to the same key. These tests pin that behaviour, and show that
//! X-Wing and the sealed boxes do not have it. See SECURITY.md.

use pqc_kem::fips203::{HybridKemKeypair, XWingCiphertext, XWingKeypair};
use pqc_kem::types::HybridKemCiphertext;
use rand::rngs::OsRng;

fn flip_x25519_high_bit_v1(ct: &HybridKemCiphertext) -> HybridKemCiphertext {
    let mut eph = ct.x25519_bytes().unwrap();
    eph[31] ^= 0x80;
    HybridKemCiphertext::new(&eph, &ct.mlkem_bytes().unwrap())
}

#[test]
fn hybrid_v1_high_bit_flip_gives_a_different_ciphertext_with_the_same_key() {
    for _ in 0..16 {
        let recipient = HybridKemKeypair::generate(&mut OsRng).unwrap();
        let (ct, sender_ss) =
            HybridKemKeypair::encapsulate_to(&mut OsRng, &recipient.public_key()).unwrap();
        let flipped = flip_x25519_high_bit_v1(&ct);
        assert_ne!(ct, flipped, "the flipped ciphertext must differ");
        assert_ne!(ct.to_bytes().unwrap(), flipped.to_bytes().unwrap());
        let ss = recipient.decapsulate(&flipped).unwrap();
        assert_eq!(
            ss.as_bytes(), sender_ss.as_bytes(),
            "v1 does not bind the ephemeral's encoding"
        );
    }
}

#[test]
fn hybrid_v1_any_other_ephemeral_bit_changes_the_key() {
    // Control: the result above is specific to bit 255, not a key that ignores the ephemeral.
    let recipient = HybridKemKeypair::generate(&mut OsRng).unwrap();
    let (ct, sender_ss) =
        HybridKemKeypair::encapsulate_to(&mut OsRng, &recipient.public_key()).unwrap();
    let mut eph = ct.x25519_bytes().unwrap();
    eph[0] ^= 0x01;
    let other = HybridKemCiphertext::new(&eph, &ct.mlkem_bytes().unwrap());
    // A low-order point is refused, which also differs from the original key.
    if let Ok(ss) = recipient.decapsulate(&other) {
        assert_ne!(ss.as_bytes(), sender_ss.as_bytes());
    }
}

#[test]
fn xwing_binds_the_ephemeral_encoding() {
    for _ in 0..16 {
        let recipient = XWingKeypair::generate(&mut OsRng).unwrap();
        let (ct, sender_ss) =
            XWingKeypair::encapsulate(&mut OsRng, &recipient.public_key()).unwrap();
        let mut bytes = ct.to_bytes();
        let last = bytes.len() - 1; // ct = ct_M || ct_X, so ct_X's bit 255 is the last byte's top bit
        bytes[last] ^= 0x80;
        let flipped = XWingCiphertext::from_bytes(&bytes).unwrap();
        let ss = recipient.decapsulate(&flipped).unwrap();
        assert_ne!(ss.as_bytes(), sender_ss.as_bytes(), "X-Wing hashes ct_X into the key");
    }
}

#[cfg(feature = "aead-wrap")]
#[test]
fn a_sealed_hybrid_box_with_the_flipped_ephemeral_does_not_open() {
    use pqc_kem::aead_wrap::{open_hybrid, seal_hybrid};
    let recipient = HybridKemKeypair::generate(&mut OsRng).unwrap();
    let sealed = seal_hybrid(
        &mut OsRng,
        &recipient.public_key(),
        b"ctx",
        b"aad",
        b"hello",
    )
    .unwrap();
    assert!(
        open_hybrid(&recipient, &sealed, b"ctx", b"aad").is_ok(),
        "control: the original opens"
    );
    let mut tampered = sealed.clone();
    tampered.kem_ct[31] ^= 0x80; // v1 bytes: x25519_eph(32) || mlkem_ct(1088)
    assert!(
        open_hybrid(&recipient, &tampered, b"ctx", b"aad").is_err(),
        "kem_ct is in the AEAD's associated data"
    );
}
