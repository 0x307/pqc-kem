//! Integration tests for the Hybrid X25519 + ML-KEM-768 KEM.
//!
//! Tests cover:
//! - Keygen → encapsulate → decapsulate roundtrip
//! - Shared secret equality between encapsulator and decapsulator
//! - HybridPublicKey JSON serialization roundtrip
//! - HybridKemCiphertext JSON serialization roundtrip
//! - encapsulate_to() convenience method
//! - Two different encapsulations produce different ciphertexts (randomness)
//! - Two different encapsulations produce different shared secrets

use pqc_kem::fips203::HybridKemKeypair;
use pqc_kem::types::{HybridKemCiphertext, HybridPublicKey};
use rand::rngs::OsRng;

// ── Roundtrip ─────────────────────────────────────────────────────────────────

#[test]
fn hybrid_kem_roundtrip() {
    let recipient = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");

    let x25519_pub = recipient.x25519_public_bytes();
    let mlkem_pub = recipient.mlkem_public_bytes();

    let (ct, sender_ss) = HybridKemKeypair::encapsulate(&mut OsRng, &x25519_pub, &mlkem_pub)
        .expect("encapsulate failed");

    let recipient_ss = recipient.decapsulate(&ct).expect("decapsulate failed");

    assert_eq!(
        sender_ss.as_bytes(), recipient_ss.as_bytes(),
        "hybrid KEM: shared secrets must match"
    );
}

#[test]
fn hybrid_kem_shared_secret_is_32_bytes() {
    let recipient = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let x25519_pub = recipient.x25519_public_bytes();
    let mlkem_pub = recipient.mlkem_public_bytes();

    let (ct, ss) = HybridKemKeypair::encapsulate(&mut OsRng, &x25519_pub, &mlkem_pub)
        .expect("encapsulate failed");
    let recovered = recipient.decapsulate(&ct).expect("decapsulate failed");

    assert_eq!(ss.as_bytes().len(), 32, "shared secret must be 32 bytes");
    assert_eq!(recovered.as_bytes().len(), 32, "recovered shared secret must be 32 bytes");
}

// ── encapsulate_to() convenience method ──────────────────────────────────────

#[test]
fn hybrid_kem_encapsulate_to_roundtrip() {
    let recipient = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let pub_key = recipient.public_key();

    let (ct, sender_ss) = HybridKemKeypair::encapsulate_to(&mut OsRng, &pub_key)
        .expect("encapsulate_to failed");

    let recipient_ss = recipient.decapsulate(&ct).expect("decapsulate failed");

    assert_eq!(
        sender_ss.as_bytes(), recipient_ss.as_bytes(),
        "encapsulate_to: shared secrets must match"
    );
}

#[test]
fn hybrid_kem_encapsulate_to_matches_encapsulate() {
    // Both encapsulate() and encapsulate_to() should produce valid ciphertexts
    // that the same recipient can decapsulate.
    let recipient = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let pub_key = recipient.public_key();

    let (ct_via_to, ss_via_to) = HybridKemKeypair::encapsulate_to(&mut OsRng, &pub_key)
        .expect("encapsulate_to failed");

    let x25519_pub = recipient.x25519_public_bytes();
    let mlkem_pub = recipient.mlkem_public_bytes();
    let (ct_direct, ss_direct) = HybridKemKeypair::encapsulate(&mut OsRng, &x25519_pub, &mlkem_pub)
        .expect("encapsulate failed");

    // Both should decapsulate successfully
    let recovered_via_to = recipient.decapsulate(&ct_via_to).expect("decapsulate via_to failed");
    let recovered_direct = recipient.decapsulate(&ct_direct).expect("decapsulate direct failed");

    assert_eq!(ss_via_to.as_bytes(), recovered_via_to.as_bytes(), "encapsulate_to roundtrip");
    assert_eq!(ss_direct.as_bytes(), recovered_direct.as_bytes(), "encapsulate direct roundtrip");
}

// ── Randomness: different encapsulations produce different outputs ─────────────

#[test]
fn hybrid_kem_two_encapsulations_produce_different_ciphertexts() {
    let recipient = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let pub_key = recipient.public_key();

    let (ct1, _) = HybridKemKeypair::encapsulate_to(&mut OsRng, &pub_key)
        .expect("encapsulate 1 failed");
    let (ct2, _) = HybridKemKeypair::encapsulate_to(&mut OsRng, &pub_key)
        .expect("encapsulate 2 failed");

    // The X25519 ephemeral keys should differ (different random ephemeral each time)
    assert_ne!(
        ct1.classical_ct, ct2.classical_ct,
        "two encapsulations must produce different X25519 ephemeral keys"
    );
}

#[test]
fn hybrid_kem_two_encapsulations_produce_different_shared_secrets() {
    let recipient = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let pub_key = recipient.public_key();

    let (_, ss1) = HybridKemKeypair::encapsulate_to(&mut OsRng, &pub_key)
        .expect("encapsulate 1 failed");
    let (_, ss2) = HybridKemKeypair::encapsulate_to(&mut OsRng, &pub_key)
        .expect("encapsulate 2 failed");

    assert_ne!(
        ss1.as_bytes(), ss2.as_bytes(),
        "two encapsulations must produce different shared secrets"
    );
}

// ── HybridPublicKey JSON serialization ───────────────────────────────────────

#[test]
fn hybrid_public_key_json_roundtrip() {
    let keypair = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let pub_key = keypair.public_key();

    let json = pub_key.to_json().expect("to_json failed");
    assert!(!json.is_empty(), "JSON must not be empty");

    let restored = HybridPublicKey::from_json(&json).expect("from_json failed");

    assert_eq!(pub_key, restored, "JSON roundtrip must preserve HybridPublicKey");
}

#[test]
fn hybrid_public_key_json_contains_expected_fields() {
    let keypair = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let pub_key = keypair.public_key();
    let json = pub_key.to_json().expect("to_json failed");

    assert!(json.contains("x25519_key"), "JSON must contain x25519_key field");
    assert!(json.contains("mlkem_key"), "JSON must contain mlkem_key field");
    assert!(json.contains("x25519_multibase"), "JSON must contain x25519_multibase field");
    assert!(json.contains("mlkem_multibase"), "JSON must contain mlkem_multibase field");
}

#[test]
fn hybrid_public_key_multibase_prefix() {
    let keypair = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let pub_key = keypair.public_key();

    assert!(
        pub_key.x25519_multibase.starts_with('z'),
        "x25519_multibase must start with 'z' (base58btc)"
    );
    assert!(
        pub_key.mlkem_multibase.starts_with('z'),
        "mlkem_multibase must start with 'z' (base58btc)"
    );
}

#[test]
fn hybrid_public_key_bytes_roundtrip() {
    let keypair = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let pub_key = keypair.public_key();

    let x25519_bytes = pub_key.x25519_bytes().expect("x25519_bytes failed");
    let mlkem_bytes = pub_key.mlkem_bytes().expect("mlkem_bytes failed");

    assert_eq!(x25519_bytes.len(), 32, "X25519 public key must be 32 bytes");
    assert_eq!(mlkem_bytes.len(), 1184, "ML-KEM-768 public key must be 1184 bytes");

    // Verify they match the raw bytes from the keypair
    assert_eq!(
        x25519_bytes,
        keypair.x25519_public_bytes().to_vec(),
        "x25519_bytes must match keypair x25519_public_bytes"
    );
    assert_eq!(
        mlkem_bytes,
        keypair.mlkem_public_bytes(),
        "mlkem_bytes must match keypair mlkem_public_bytes"
    );
}

// ── HybridKemCiphertext JSON serialization ────────────────────────────────────

#[test]
fn hybrid_ciphertext_json_roundtrip() {
    let recipient = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let pub_key = recipient.public_key();

    let (ct, _) = HybridKemKeypair::encapsulate_to(&mut OsRng, &pub_key)
        .expect("encapsulate failed");

    let json = ct.to_json().expect("to_json failed");
    assert!(!json.is_empty(), "JSON must not be empty");

    let restored = HybridKemCiphertext::from_json(&json).expect("from_json failed");

    assert_eq!(ct, restored, "JSON roundtrip must preserve HybridKemCiphertext");
}

#[test]
fn hybrid_ciphertext_json_contains_expected_fields() {
    let recipient = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let pub_key = recipient.public_key();
    let (ct, _) = HybridKemKeypair::encapsulate_to(&mut OsRng, &pub_key)
        .expect("encapsulate failed");

    let json = ct.to_json().expect("to_json failed");

    assert!(json.contains("classical_ct"), "JSON must contain classical_ct field");
    assert!(json.contains("pqc_ct"), "JSON must contain pqc_ct field");
    assert!(json.contains("algorithm"), "JSON must contain algorithm field");
    assert!(json.contains("X25519+ML-KEM-768"), "JSON must contain algorithm value");
}

#[test]
fn hybrid_ciphertext_bytes_sizes() {
    let recipient = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let pub_key = recipient.public_key();
    let (ct, _) = HybridKemKeypair::encapsulate_to(&mut OsRng, &pub_key)
        .expect("encapsulate failed");

    let x25519_bytes = ct.x25519_bytes().expect("x25519_bytes failed");
    let mlkem_bytes = ct.mlkem_bytes().expect("mlkem_bytes failed");

    assert_eq!(x25519_bytes.len(), 32, "X25519 ephemeral key must be 32 bytes");
    assert_eq!(mlkem_bytes.len(), 1088, "ML-KEM-768 ciphertext must be 1088 bytes");
}

#[test]
fn hybrid_ciphertext_deserialized_still_decapsulates() {
    let recipient = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let pub_key = recipient.public_key();

    let (ct, sender_ss) = HybridKemKeypair::encapsulate_to(&mut OsRng, &pub_key)
        .expect("encapsulate failed");

    // Serialize and deserialize the ciphertext
    let json = ct.to_json().expect("to_json failed");
    let ct_restored = HybridKemCiphertext::from_json(&json).expect("from_json failed");

    // Decapsulate with the restored ciphertext
    let recipient_ss = recipient.decapsulate(&ct_restored).expect("decapsulate failed");

    assert_eq!(
        sender_ss.as_bytes(), recipient_ss.as_bytes(),
        "deserialized ciphertext must still decapsulate correctly"
    );
}

// ── Secret key serialization roundtrip ───────────────────────────────────────

#[test]
fn hybrid_kem_secret_key_serialization_roundtrip() {
    let keypair = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");

    let x25519_secret = keypair.x25519_secret();
    let mlkem_secret = keypair.mlkem_seed().expect("mlkem_seed failed");

    assert_eq!(x25519_secret.as_bytes().len(), 32, "X25519 secret must be 32 bytes");
    assert_eq!(mlkem_secret.as_bytes().len(), 64, "ML-KEM-768 seed must be 64 bytes");

    let restored = HybridKemKeypair::from_secret_key_bytes(x25519_secret.as_bytes(), mlkem_secret.as_bytes())
        .expect("from_secret_key_bytes failed");

    // Restored keypair must have the same public key
    assert_eq!(
        keypair.public_key(),
        restored.public_key(),
        "restored keypair must have same public key"
    );

    // And must be able to decapsulate ciphertexts
    let pub_key = keypair.public_key();
    let (ct, sender_ss) = HybridKemKeypair::encapsulate_to(&mut OsRng, &pub_key)
        .expect("encapsulate failed");
    let recovered = restored.decapsulate(&ct).expect("decapsulate with restored keypair failed");

    assert_eq!(
        sender_ss.as_bytes(), recovered.as_bytes(),
        "restored keypair must recover same shared secret"
    );
}

// ── K-5 / WP5: hybrid profile v1 byte-encoding API ───────────────────────────

#[test]
fn hybrid_public_key_v1_to_bytes_from_bytes_roundtrip() {
    let keypair = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let pub_key = keypair.public_key();

    let bytes = pub_key.to_bytes().expect("to_bytes failed");
    assert_eq!(bytes.len(), HybridPublicKey::BYTES);
    assert_eq!(bytes.len(), 1216);

    let restored = HybridPublicKey::from_bytes(&bytes).expect("from_bytes failed");
    assert_eq!(pub_key, restored, "v1 public key byte round-trip must be lossless");
}

#[test]
fn hybrid_ciphertext_v1_to_bytes_from_bytes_roundtrip() {
    let recipient = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let pub_key = recipient.public_key();
    let (ct, sender_ss) = HybridKemKeypair::encapsulate_to(&mut OsRng, &pub_key)
        .expect("encapsulate failed");

    let bytes = ct.to_bytes().expect("to_bytes failed");
    assert_eq!(bytes.len(), HybridKemCiphertext::BYTES);
    assert_eq!(bytes.len(), 1120);

    let restored = HybridKemCiphertext::from_bytes(&bytes).expect("from_bytes failed");
    assert_eq!(ct, restored, "v1 ciphertext byte round-trip must be lossless");

    let recovered = recipient.decapsulate(&restored).expect("decapsulate (restored ct) failed");
    assert_eq!(sender_ss.as_bytes(), recovered.as_bytes());
}

#[test]
fn hybrid_public_key_v1_from_bytes_wrong_length_rejected() {
    assert!(HybridPublicKey::from_bytes(&[0u8; 100]).is_err(), "wrong-length must be rejected, not panic");
    assert!(HybridPublicKey::from_bytes(&[0u8; 1217]).is_err());
    assert!(HybridPublicKey::from_bytes(&[]).is_err());
}

#[test]
fn hybrid_ciphertext_v1_from_bytes_wrong_length_rejected() {
    assert!(HybridKemCiphertext::from_bytes(&[0u8; 100]).is_err(), "wrong-length must be rejected, not panic");
    assert!(HybridKemCiphertext::from_bytes(&[0u8; 1121]).is_err());
    assert!(HybridKemCiphertext::from_bytes(&[]).is_err());
}

#[test]
fn hybrid_v1_secret_bytes_roundtrip() {
    let keypair = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let sk = keypair.to_secret_bytes().expect("to_secret_bytes failed");
    assert_eq!(sk.as_bytes().len(), 96, "v1 secret key must be 96 bytes (x25519_sk ‖ d ‖ z)");

    let restored = HybridKemKeypair::from_secret_bytes(sk.as_bytes()).expect("from_secret_bytes failed");
    assert_eq!(keypair.public_key(), restored.public_key());

    let pub_key = keypair.public_key();
    let (ct, sender_ss) = HybridKemKeypair::encapsulate_to(&mut OsRng, &pub_key)
        .expect("encapsulate failed");
    let recovered = restored.decapsulate(&ct).expect("decapsulate with restored keypair failed");
    assert_eq!(sender_ss.as_bytes(), recovered.as_bytes());
}

#[test]
fn hybrid_v1_secret_bytes_wrong_length_rejected() {
    assert!(HybridKemKeypair::from_secret_bytes(&[0u8; 50]).is_err());
    assert!(HybridKemKeypair::from_secret_bytes(&[0u8; 97]).is_err());
}

#[test]
fn hybrid_public_key_v1_json_shape_unchanged_after_byte_api_addition() {
    // Freezes the exact JSON field set (K-5 compatibility constraint: the
    // byte-encoding API added in 0.3.0 must not change the JSON wire shape
    // existing deployments consume today).
    let keypair = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let pub_key = keypair.public_key();
    let json = pub_key.to_json().expect("to_json failed");
    let value: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    let obj = value.as_object().expect("JSON object");
    let mut keys: Vec<&str> = obj.keys().map(|s| s.as_str()).collect();
    keys.sort();
    assert_eq!(
        keys,
        vec!["mlkem_key", "mlkem_multibase", "x25519_key", "x25519_multibase"],
        "HybridPublicKey JSON field set must be unchanged"
    );
}

#[test]
fn hybrid_ciphertext_v1_json_shape_unchanged_after_byte_api_addition() {
    let recipient = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let pub_key = recipient.public_key();
    let (ct, _) = HybridKemKeypair::encapsulate_to(&mut OsRng, &pub_key)
        .expect("encapsulate failed");
    let json = ct.to_json().expect("to_json failed");
    let value: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    let obj = value.as_object().expect("JSON object");
    let mut keys: Vec<&str> = obj.keys().map(|s| s.as_str()).collect();
    keys.sort();
    assert_eq!(
        keys,
        vec!["algorithm", "classical_ct", "pqc_ct"],
        "HybridKemCiphertext JSON field set must be unchanged"
    );
}

// ── K-5: HybridProfile enum / consts ─────────────────────────────────────────

#[test]
fn hybrid_profile_v1_matches_primary_algorithm_constants() {
    use pqc_kem::types::HybridProfile;
    assert_eq!(HybridProfile::V1.id(), pqc_kem::HYBRID_PROFILE_V1);
    assert_eq!(HybridProfile::V1.id(), pqc_kem::HYBRID_PROFILE_ID);
    assert_eq!(HybridProfile::V1.id(), "HybridKem-X25519-MLKEM768-v1");
    assert_eq!(HybridProfile::V1.pk_len(), 1216);
    assert_eq!(HybridProfile::V1.ct_len(), 1120);
    assert_eq!(HybridProfile::V1.sk_len(), 96);
}

#[test]
fn hybrid_profile_v2_xwing_constants() {
    use pqc_kem::types::HybridProfile;
    assert_eq!(HybridProfile::V2XWing.id(), pqc_kem::HYBRID_PROFILE_V2);
    assert_eq!(HybridProfile::V2XWing.id(), "HybridKem-X25519-MLKEM768-v2");
    assert_eq!(HybridProfile::V2XWing.pk_len(), 1216);
    assert_eq!(HybridProfile::V2XWing.ct_len(), 1120);
    assert_eq!(HybridProfile::V2XWing.sk_len(), 32);
}

// ── Low-order X25519 points (KEM-03) ──────────────────────────────────────────

/// X25519 u-coordinates that force an all-zero shared secret for every
/// (clamped) scalar: 0, 1, the two order-8 points, p-1, and the
/// non-canonical encodings p and p+1 (which reduce to 0 and 1).
const LOW_ORDER_POINTS: [[u8; 32]; 7] = [
    hex_literal::hex!("0000000000000000000000000000000000000000000000000000000000000000"),
    hex_literal::hex!("0100000000000000000000000000000000000000000000000000000000000000"),
    hex_literal::hex!("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
    hex_literal::hex!("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    hex_literal::hex!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hex_literal::hex!("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hex_literal::hex!("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
];

#[test]
fn encapsulate_refuses_low_order_recipient_x25519_key() {
    let recipient = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let mlkem_pub = recipient.mlkem_public_bytes();

    for point in LOW_ORDER_POINTS {
        let err = HybridKemKeypair::encapsulate(&mut OsRng, &point, &mlkem_pub)
            .expect_err("low-order recipient key must be refused");
        assert!(
            matches!(err, pqc_kem::KemError::Encapsulation(_)),
            "expected Encapsulation error, got {err:?}"
        );

        let pk = HybridPublicKey::new(&point, &mlkem_pub);
        assert!(HybridKemKeypair::encapsulate_to(&mut OsRng, &pk).is_err());
    }
}

#[test]
fn decapsulate_refuses_low_order_ephemeral_key() {
    let recipient = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let (honest_ct, _) = HybridKemKeypair::encapsulate_to(&mut OsRng, &recipient.public_key())
        .expect("encapsulate failed");
    let mlkem_ct = honest_ct.mlkem_bytes().expect("mlkem bytes");

    for point in LOW_ORDER_POINTS {
        let ct = HybridKemCiphertext::new(&point, &mlkem_ct);
        let err = recipient
            .decapsulate(&ct)
            .expect_err("low-order ephemeral key must be refused");
        assert!(
            matches!(err, pqc_kem::KemError::Decapsulation(_)),
            "expected Decapsulation error, got {err:?}"
        );
    }
}

/// Control for the two tests above: ordinary keypairs still round-trip, and
/// the same ML-KEM ciphertext with its honest ephemeral key still opens.
#[test]
fn normal_keypairs_still_round_trip_after_low_order_check() {
    for _ in 0..32 {
        let recipient = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
        let (ct, sender_ss) = HybridKemKeypair::encapsulate_to(&mut OsRng, &recipient.public_key())
            .expect("encapsulate failed");
        let rebuilt = HybridKemCiphertext::new(
            &ct.x25519_bytes().expect("x25519 bytes"),
            &ct.mlkem_bytes().expect("mlkem bytes"),
        );
        assert_eq!(recipient.decapsulate(&rebuilt).expect("decapsulate").as_bytes(), sender_ss.as_bytes());
    }
}

// ── Algorithm tag ────────────────────────────────────────────────────────────

/// A ciphertext whose `algorithm` tag names another scheme is refused, the
/// way the ML-KEM decapsulators refuse a mismatched tag. The untouched
/// ciphertext still decapsulates (positive control).
#[test]
fn hybrid_kem_decapsulate_rejects_wrong_algorithm_tag() {
    let recipient = HybridKemKeypair::generate(&mut OsRng).expect("keygen failed");
    let (ct, ss) = HybridKemKeypair::encapsulate(
        &mut OsRng,
        &recipient.x25519_public_bytes(),
        &recipient.mlkem_public_bytes(),
    )
    .expect("encapsulate failed");

    let ok = recipient.decapsulate(&ct).expect("untouched ciphertext must decapsulate");
    assert_eq!(ok.as_bytes(), ss.as_bytes());

    let mut relabelled = ct.clone();
    relabelled.algorithm = "X-Wing".into();
    assert!(
        recipient.decapsulate(&relabelled).is_err(),
        "a ciphertext tagged for another algorithm must be refused"
    );
}
