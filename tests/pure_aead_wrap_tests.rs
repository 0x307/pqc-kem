use pqc_kem::pure_aead_wrap::{
    open_ml_kem_1024, open_with_key_pure, seal_ml_kem_1024, seal_with_key_pure,
    unwrap_dek_ml_kem_1024_multi, wrap_dek_ml_kem_1024_multi,
};
use pqc_kem::MlKem1024Keypair;
use rand::rngs::OsRng;

#[test]
fn pure_ml_kem_1024_single_and_multi_recipient_roundtrip() {
    let owner = MlKem1024Keypair::generate(&mut OsRng).unwrap();
    let regulator = MlKem1024Keypair::generate(&mut OsRng).unwrap();
    let attacker = MlKem1024Keypair::generate(&mut OsRng).unwrap();

    // 1. Single-shot Level-5 seal/open
    let pt = b"pure-pq-level5-audit-payload";
    let mut boxed = seal_ml_kem_1024(
        &mut OsRng,
        &owner.public_key(),
        b"ctx-v1",
        b"aad-v1",
        pt,
    )
    .unwrap();
    let opened = open_ml_kem_1024(&owner, b"ctx-v1", b"aad-v1", &boxed).unwrap();
    assert_eq!(&*opened, pt);
    assert!(open_ml_kem_1024(&attacker, b"ctx-v1", b"aad-v1", &boxed).is_err());
    assert!(open_ml_kem_1024(&owner, b"wrong-ctx", b"aad-v1", &boxed).is_err());
    assert!(open_ml_kem_1024(&owner, b"ctx-v1", b"wrong-aad", &boxed).is_err());
    boxed.ciphertext[0] ^= 0xFF;
    assert!(open_ml_kem_1024(&owner, b"ctx-v1", b"aad-v1", &boxed).is_err());

    // 2. Multi-recipient DEK wrap (owner + regulator escrow)
    let dek = [0xABu8; 32];
    let owner_pk = owner.public_key();
    let reg_pk = regulator.public_key();
    let boxes = wrap_dek_ml_kem_1024_multi(
        &mut OsRng,
        &dek,
        &[("owner", &owner_pk), ("regulator", &reg_pk)],
        b"audit-dek-v1",
        b"chain-aad",
    )
    .unwrap();
    assert_eq!(boxes.len(), 2);
    assert_eq!(
        *unwrap_dek_ml_kem_1024_multi(&owner, &boxes, b"audit-dek-v1", b"chain-aad").unwrap(),
        dek
    );
    assert_eq!(
        *unwrap_dek_ml_kem_1024_multi(&regulator, &boxes, b"audit-dek-v1", b"chain-aad").unwrap(),
        dek
    );
    assert!(unwrap_dek_ml_kem_1024_multi(&attacker, &boxes, b"audit-dek-v1", b"chain-aad").is_err());

    // 3. Symmetric pure key sealing helper
    let sealed_key = seal_with_key_pure(&dek, b"custody-aad", b"secret-seed-bytes", &mut OsRng);
    let opened_key = open_with_key_pure(&dek, b"custody-aad", &sealed_key).unwrap();
    assert_eq!(&*opened_key, b"secret-seed-bytes");
    assert!(open_with_key_pure(&[0x00u8; 32], b"custody-aad", &sealed_key).is_err());
}
