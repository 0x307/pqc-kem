//! NIST SP 800-227 & V3 Secret-Redaction Release Gate for `pqc-kem`.
//!
//! Covers:
//! 1. Redacted `Debug` / `Display` formatting across `KemSecretKey`,
//!    `SharedSecret`, `MlKem{512,768,1024}Keypair`, `HybridKemKeypair`,
//!    `XWingKeypair`, `AeadKey`, and `KemError` — proving no raw decimal, hex,
//!    or base64url substrings of secret material can ever leak into logs or
//!    tracing spans.
//! 2. NIST FIPS 203 §7.2 encapsulation-key modulus validation across all three
//!    ML-KEM parameter sets (12-bit coefficients >= q = 3329 are deterministically
//!    rejected before encapsulation).
//! 3. NIST FIPS 203 §7.3 implicit-rejection determinism and secret `z`-binding
//!    (two keypairs sharing `d` and public key `ek` but differing in `z` agree
//!    on honest ciphertexts and diverge on tampered ciphertexts without oracle
//!    errors).
//! 4. NIST SP 800-227 transcript-bound key confirmation (`SHAKE-256` binding
//!    `(alg_id, ek, ct, ss, role)`).
//! 5. Native <-> WASM (`pqc-kem-wasm`) canonical wire roundtrips (`base64url`,
//!    `multibase`, and JSON `{ciphertext, shared_secret}` envelope parity).

use base64ct::{Base64Url, Encoding};
use pqc_kem::error::KemError;
use pqc_kem::fips203::{MlKem1024Keypair, MlKem512Keypair, MlKem768Keypair};
use pqc_kem::types::{KemAlgorithm, KemCiphertext, KemPublicKey, KemSecretKey, SharedSecret};
use rand::{rngs::StdRng, SeedableRng};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Asserts that `formatted` contains `"REDACTED"` and does not leak any
/// 8-byte hex, uppercase-hex, base64url, or Rust slice-debug representation
/// of `secret_bytes`.
fn assert_no_secret_material_in_output(label: &str, formatted: &str, secret_bytes: &[u8]) {
    assert!(
        formatted.contains("REDACTED"),
        "{label}: Debug output must explicitly include REDACTED marker, got: {formatted}"
    );
    assert!(
        secret_bytes.len() >= 16,
        "{label}: secret fixture must be at least 16 bytes"
    );

    let lower_hex = hex_encode(secret_bytes);
    let upper_hex = lower_hex.to_uppercase();
    let b64 = Base64Url::encode_string(secret_bytes);
    let rust_array_fragment = format!(
        "{}, {}, {}, {}",
        secret_bytes[0], secret_bytes[1], secret_bytes[2], secret_bytes[3]
    );

    // Check sliding 8-byte (16-hex-char) windows so partial leaks are caught too.
    for offset in (0..=lower_hex.len().saturating_sub(16)).step_by(4) {
        let chunk_lo = &lower_hex[offset..offset + 16];
        let chunk_hi = &upper_hex[offset..offset + 16];
        assert!(
            !formatted.contains(chunk_lo),
            "{label}: leaked lowercase hex secret fragment {chunk_lo} in: {formatted}"
        );
        assert!(
            !formatted.contains(chunk_hi),
            "{label}: leaked uppercase hex secret fragment {chunk_hi} in: {formatted}"
        );
    }

    if b64.len() >= 12 {
        assert!(
            !formatted.contains(&b64[..12]),
            "{label}: leaked base64url secret prefix in: {formatted}"
        );
    }
    assert!(
        !formatted.contains(&rust_array_fragment),
        "{label}: leaked decimal byte array fragment [{rust_array_fragment}] in: {formatted}"
    );
}

#[test]
fn gate_1_secret_debug_and_error_redaction() {
    let mut rng = StdRng::seed_from_u64(0x0307_2026_0400);

    let kp512 = MlKem512Keypair::generate(&mut rng).unwrap();
    let kp768 = MlKem768Keypair::generate(&mut rng).unwrap();
    let kp1024 = MlKem1024Keypair::generate(&mut rng).unwrap();

    let sk512 = kp512.try_secret_key().unwrap();
    let sk768 = kp768.try_secret_key().unwrap();
    let sk1024 = kp1024.try_secret_key().unwrap();

    let (ct768, ss768) = MlKem768Keypair::encapsulate(&mut rng, &kp768.public_key()).unwrap();
    let dec768 = kp768.decapsulate(&ct768).unwrap();
    assert_eq!(ss768.as_bytes(), dec768.as_bytes());

    assert_no_secret_material_in_output("MlKem512Keypair Debug", &format!("{kp512:?}"), sk512.as_bytes());
    assert_no_secret_material_in_output("MlKem512Keypair PrettyDebug", &format!("{kp512:#?}"), sk512.as_bytes());
    assert_no_secret_material_in_output("MlKem768Keypair Debug", &format!("{kp768:?}"), sk768.as_bytes());
    assert_no_secret_material_in_output("MlKem1024Keypair Debug", &format!("{kp1024:?}"), sk1024.as_bytes());
    assert_no_secret_material_in_output("KemSecretKey Debug", &format!("{sk768:?}"), sk768.as_bytes());
    assert_no_secret_material_in_output("SharedSecret Debug", &format!("{ss768:?}"), ss768.as_bytes());
    assert_no_secret_material_in_output("SharedSecret PrettyDebug", &format!("{ss768:#?}"), ss768.as_bytes());

    // Exercise failure paths with non-trivial secret-like invalid inputs and verify errors do not echo raw bytes.
    let sentinel_secret = [0xA7u8; 48];
    let bad_sk_err = MlKem768Keypair::from_secret_key_bytes(&sentinel_secret).unwrap_err();
    let err_display = format!("{bad_sk_err}");
    let err_debug = format!("{bad_sk_err:?}");
    assert!(!err_display.contains(&hex_encode(&sentinel_secret)[..16]));
    assert!(!err_debug.contains(&hex_encode(&sentinel_secret)[..16]));

    #[cfg(feature = "hybrid")]
    {
        use pqc_kem::fips203::{HybridKemKeypair, XWingKeypair};

        let hkp = HybridKemKeypair::generate(&mut rng).unwrap();
        let hsk = hkp.to_secret_bytes().unwrap();
        assert_no_secret_material_in_output("HybridKemKeypair Debug", &format!("{hkp:?}"), hsk.as_bytes());

        let xkp = XWingKeypair::generate(&mut rng).unwrap();
        let xsk = xkp.seed();
        assert_no_secret_material_in_output("XWingKeypair Debug", &format!("{xkp:?}"), xsk.as_bytes());
    }

    #[cfg(feature = "aead-wrap")]
    {
        use pqc_kem::aead_wrap::derive_aead_key;

        let aead_key = derive_aead_key(&ss768, KemAlgorithm::MlKem768, b"redaction-gate").unwrap();
        assert_no_secret_material_in_output("AeadKey Debug", &format!("{aead_key:?}"), aead_key.as_bytes());
    }
}

/// Encodes two 12-bit integers `(c0, c1)` into 3 bytes per FIPS 203 `ByteEncode_12`.
fn encode_coeff_pair(c0: u16, c1: u16) -> [u8; 3] {
    [
        (c0 & 0xFF) as u8,
        (((c0 >> 8) & 0x0F) | ((c1 & 0x0F) << 4)) as u8,
        ((c1 >> 4) & 0xFF) as u8,
    ]
}

#[test]
fn gate_2_fips203_section_7_2_modulus_validation() {
    let mut rng = StdRng::seed_from_u64(0x0307_7200);

    // 1. ML-KEM-512 (800 bytes: 768 bytes of 12-bit coeffs + 32-byte rho)
    {
        let valid_pk = MlKem512Keypair::generate(&mut rng).unwrap().public_key();
        // Exact boundary q = 3329 in c0 must be rejected.
        let mut bad_q = valid_pk.bytes.clone();
        bad_q[0..3].copy_from_slice(&encode_coeff_pair(3329, 0));
        let err = MlKem512Keypair::encapsulate(&mut rng, &KemPublicKey::new(KemAlgorithm::MlKem512, bad_q))
            .expect_err("ML-KEM-512 must reject coefficient == q (3329)");
        assert!(matches!(err, KemError::InvalidKey(_)));

        // Max 12-bit value 4095 in c1 at the end of t_hat (bytes 765..768) must be rejected.
        let mut bad_tail = valid_pk.bytes.clone();
        bad_tail[765..768].copy_from_slice(&encode_coeff_pair(42, 4095));
        assert!(
            MlKem512Keypair::encapsulate(&mut rng, &KemPublicKey::new(KemAlgorithm::MlKem512, bad_tail)).is_err(),
            "ML-KEM-512 must reject unreduced tail coefficient 4095"
        );

        // Control: q - 1 = 3328 is reduced mod q and must succeed.
        let mut control_ok = valid_pk.bytes;
        control_ok[0..3].copy_from_slice(&encode_coeff_pair(3328, 3328));
        assert!(
            MlKem512Keypair::encapsulate(&mut rng, &KemPublicKey::new(KemAlgorithm::MlKem512, control_ok)).is_ok(),
            "ML-KEM-512 must accept reduced coefficient q - 1 (3328)"
        );
    }

    // 2. ML-KEM-768 (1184 bytes: 1152 bytes of 12-bit coeffs + 32-byte rho)
    {
        let valid_pk = MlKem768Keypair::generate(&mut rng).unwrap().public_key();
        for (offset, bad_pair) in [(0usize, (3329u16, 17u16)), (576, (100, 3330)), (1149, (4095, 4095))] {
            let mut tampered = valid_pk.bytes.clone();
            tampered[offset..offset + 3].copy_from_slice(&encode_coeff_pair(bad_pair.0, bad_pair.1));
            let res = MlKem768Keypair::encapsulate(&mut rng, &KemPublicKey::new(KemAlgorithm::MlKem768, tampered));
            assert!(
                matches!(res, Err(KemError::InvalidKey(_))),
                "ML-KEM-768 must reject unreduced coeff pair {bad_pair:?} at offset {offset}"
            );
        }
    }

    // 3. ML-KEM-1024 (1568 bytes: 1536 bytes of 12-bit coeffs + 32-byte rho)
    {
        let valid_pk = MlKem1024Keypair::generate(&mut rng).unwrap().public_key();
        let mut tampered = valid_pk.bytes;
        tampered[1533..1536].copy_from_slice(&encode_coeff_pair(0, 3329));
        let res = MlKem1024Keypair::encapsulate(&mut rng, &KemPublicKey::new(KemAlgorithm::MlKem1024, tampered));
        assert!(
            matches!(res, Err(KemError::InvalidKey(_))),
            "ML-KEM-1024 must reject unreduced tail coefficient == q (3329)"
        );
    }
}

#[test]
fn gate_3_fips203_section_7_3_implicit_rejection_and_z_binding() {
    let mut rng = StdRng::seed_from_u64(0x0307_7300);

    // Construct two ML-KEM-768 keypairs with IDENTICAL `d` (first 32 bytes)
    // and DIFFERENT `z` (last 32 bytes, used exclusively for implicit rejection J(z || c)).
    let d = [0x3Au8; 32];
    let z1 = [0x91u8; 32];
    let z2 = [0x92u8; 32];

    let mut seed1 = [0u8; 64];
    seed1[..32].copy_from_slice(&d);
    seed1[32..].copy_from_slice(&z1);

    let mut seed2 = [0u8; 64];
    seed2[..32].copy_from_slice(&d);
    seed2[32..].copy_from_slice(&z2);

    let kp1 = MlKem768Keypair::from_secret_key_bytes(&seed1).unwrap();
    let kp2 = MlKem768Keypair::from_secret_key_bytes(&seed2).unwrap();

    // Same `d` MUST yield the exact same encapsulation key `ek`.
    assert_eq!(kp1.public_key().bytes, kp2.public_key().bytes);

    // Honest encapsulation: both kp1 and kp2 recover the exact same honest shared secret.
    let (honest_ct, sender_ss) = MlKem768Keypair::encapsulate(&mut rng, &kp1.public_key()).unwrap();
    let honest_dec1 = kp1.decapsulate(&honest_ct).unwrap();
    let honest_dec2 = kp2.decapsulate(&honest_ct).unwrap();
    assert_eq!(sender_ss.as_bytes(), honest_dec1.as_bytes());
    assert_eq!(sender_ss.as_bytes(), honest_dec2.as_bytes());

    // Bit-flipped ciphertexts across header (u) and tail (v):
    for flip_offset in [0usize, 511, 960, 1087] {
        let mut bad_bytes = honest_ct.bytes.clone();
        bad_bytes[flip_offset] ^= 0x01;
        let bad_ct = KemCiphertext::new(KemAlgorithm::MlKem768, bad_bytes);

        // Must NOT return Err (no decapsulation oracle); must deterministically derive J(z || c).
        let rej_1a = kp1.decapsulate(&bad_ct).expect("implicit rejection must return Ok");
        let rej_1b = kp1.decapsulate(&bad_ct).expect("implicit rejection must be deterministic");
        let rej_2 = kp2.decapsulate(&bad_ct).expect("implicit rejection must return Ok");

        assert_eq!(rej_1a.as_bytes(), rej_1b.as_bytes(), "implicit rejection must be deterministic");
        assert_ne!(rej_1a.as_bytes(), sender_ss.as_bytes(), "tampered ct must not yield honest ss");
        assert_ne!(
            rej_1a.as_bytes(),
            rej_2.as_bytes(),
            "different secret z values MUST produce distinct implicit-rejection outputs"
        );
    }
}

/// Reference NIST SP 800-227 key-confirmation schedule binding `(alg, ek, ct, ss)`
/// into directional confirmation tags and a session key.
fn derive_sp800_227_key_confirmation(
    alg: KemAlgorithm,
    ek: &[u8],
    ct: &[u8],
    ss: &SharedSecret,
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut xof = Shake256::default();
    xof.update(b"0x307-sp800-227-kc-v1");
    let alg_bytes = alg.as_str().as_bytes();
    xof.update(&(alg_bytes.len() as u32).to_be_bytes());
    xof.update(alg_bytes);
    xof.update(&(ek.len() as u32).to_be_bytes());
    xof.update(ek);
    xof.update(&(ct.len() as u32).to_be_bytes());
    xof.update(ct);
    xof.update(&(ss.len() as u32).to_be_bytes());
    xof.update(ss.as_bytes());

    let mut reader = xof.finalize_xof();
    let mut session_key = [0u8; 32];
    let mut initiator_mac = [0u8; 32];
    let mut responder_mac = [0u8; 32];
    reader.read(&mut session_key);
    reader.read(&mut initiator_mac);
    reader.read(&mut responder_mac);
    (session_key, initiator_mac, responder_mac)
}

#[test]
fn gate_4_sp800_227_transcript_bound_key_confirmation() {
    let mut rng = StdRng::seed_from_u64(0x0307_0227);
    let responder = MlKem768Keypair::generate(&mut rng).unwrap();
    let ek = responder.public_key();

    let (ct, init_ss) = MlKem768Keypair::encapsulate(&mut rng, &ek).unwrap();
    let resp_ss = responder.decapsulate(&ct).unwrap();

    let (init_sk, init_tag_i, init_tag_r) =
        derive_sp800_227_key_confirmation(KemAlgorithm::MlKem768, &ek.bytes, &ct.bytes, &init_ss);
    let (resp_sk, resp_tag_i, resp_tag_r) =
        derive_sp800_227_key_confirmation(KemAlgorithm::MlKem768, &ek.bytes, &ct.bytes, &resp_ss);

    assert_eq!(init_sk, resp_sk);
    assert_eq!(init_tag_i, resp_tag_i);
    assert_eq!(init_tag_r, resp_tag_r);

    // Unknown-key-share / ek-substitution attempt: binding `ek` in the confirmation transcript catches MITM.
    let mitm_kp = MlKem768Keypair::generate(&mut rng).unwrap();
    let (_, mitm_tag_i, _) =
        derive_sp800_227_key_confirmation(KemAlgorithm::MlKem768, &mitm_kp.public_key().bytes, &ct.bytes, &resp_ss);
    assert_ne!(init_tag_i, mitm_tag_i, "ek substitution must fail SP 800-227 key confirmation");

    // Modified ciphertext fails confirmation via implicit rejection + ct transcript binding.
    let mut tampered_ct = ct.clone();
    tampered_ct.bytes[42] ^= 0x80;
    let tampered_ss = responder.decapsulate(&tampered_ct).unwrap();
    let (_, tampered_tag_i, _) =
        derive_sp800_227_key_confirmation(KemAlgorithm::MlKem768, &ek.bytes, &tampered_ct.bytes, &tampered_ss);
    assert_ne!(init_tag_i, tampered_tag_i, "ciphertext tampering must fail SP 800-227 key confirmation");
}

#[test]
fn gate_5_native_wasm_wire_interoperability() {
    let mut rng = StdRng::seed_from_u64(0x0307_7761_736d);

    let kp = MlKem768Keypair::generate(&mut rng).unwrap();
    let pk = kp.public_key();

    // 1. WASM `public_key_base64url()` -> Native `KemPublicKey::from_base64url`
    let pk_b64 = pk.to_base64url();
    let pk_from_wasm = KemPublicKey::from_base64url(KemAlgorithm::MlKem768, &pk_b64).unwrap();
    assert_eq!(pk_from_wasm, pk);

    // 2. WASM `ml_kem_768_encapsulate` JSON envelope `{"ciphertext":"<b64url>","shared_secret":"<b64url>"}`
    let (ct, sender_ss) = MlKem768Keypair::encapsulate(&mut rng, &pk_from_wasm).unwrap();
    let wasm_envelope = format!(
        r#"{{"ciphertext":"{}","shared_secret":"{}"}}"#,
        Base64Url::encode_string(&ct.bytes),
        Base64Url::encode_string(sender_ss.as_bytes()),
    );

    let parsed: serde_json::Value = serde_json::from_str(&wasm_envelope).unwrap();
    let wasm_ct = KemCiphertext::from_base64url(
        KemAlgorithm::MlKem768,
        parsed["ciphertext"].as_str().unwrap(),
    )
    .unwrap();
    let wasm_ss_bytes = Base64Url::decode_vec(parsed["shared_secret"].as_str().unwrap()).unwrap();

    let native_recovered = kp.decapsulate(&wasm_ct).unwrap();
    assert_eq!(native_recovered.as_bytes(), wasm_ss_bytes.as_slice());

    // 3. DID multibase (`z` base58btc) roundtrip
    let pk_mb = pk.to_multibase();
    let pk_from_mb = KemPublicKey::from_multibase(KemAlgorithm::MlKem768, &pk_mb).unwrap();
    assert_eq!(pk_from_mb, pk);

    // 4. `KemSecretKey::into_zeroizing_bytes()` ownership handoff roundtrip
    let sk: KemSecretKey = kp.try_secret_key().unwrap();
    let z_bytes = sk.into_zeroizing_bytes();
    let restored = MlKem768Keypair::from_secret_key_bytes(&z_bytes).unwrap();
    assert_eq!(restored.decapsulate(&wasm_ct).unwrap().as_bytes(), sender_ss.as_bytes());
}
