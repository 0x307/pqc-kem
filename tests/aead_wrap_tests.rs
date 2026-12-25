//! Tests for the `aead-wrap` feature: KEM shared secret -> HKDF-SHA256 -> AEAD.
//!
//! Declared in Cargo.toml with `required-features = ["aead-wrap"]`, so cargo
//! does not build this file at all without the feature, rather than building
//! an empty binary that reports success.

use pqc_kem::aead_wrap::{
    derive_aead_key, open_hybrid, open_ml_kem_768, open_with_key, open_xwing, seal_hybrid, seal_hybrid_with_suite,
    seal_ml_kem_768, seal_ml_kem_768_with_suite, seal_with_key, seal_xwing, seal_xwing_with_suite, AeadSuite,
    SealedBox, AEAD_WRAP_INFO_V1, SEAL_WITH_KEY_OVERHEAD,
};
use pqc_kem::types::{KemAlgorithm, KemPublicKey, SharedSecret};
use pqc_kem::{HybridKemKeypair, KemError, MlKem768Keypair, XWingKeypair};
use rand::rngs::OsRng;

const CTX: &[u8] = b"test-protocol-v1";
const AAD: &[u8] = b"header: v1";
const MSG: &[u8] = b"a payload that only the recipient can read";

fn hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd-length hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn alg_from_name(name: &str) -> KemAlgorithm {
    match name {
        "ML-KEM-768" => KemAlgorithm::MlKem768,
        "X25519+ML-KEM-768" => KemAlgorithm::HybridX25519MlKem768,
        "X-Wing" => KemAlgorithm::XWing,
        other => panic!("vector names an algorithm this test does not map: {other}"),
    }
}

fn is_auth_failure(e: &KemError) -> bool {
    matches!(e, KemError::SymmetricCipher(_))
}

fn is_structural(e: &KemError) -> bool {
    matches!(e, KemError::InvalidCiphertext(_))
}

// ── key derivation ──────────────────────────────────────────────────────────

/// Frozen vectors computed by an independent HKDF-SHA256 implementation
/// (Python standard library, RFC 5869), not by this crate. See the file's
/// `provenance` field.
#[test]
fn derive_aead_key_matches_independent_vectors() {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("vectors/aead_wrap_v1.json")).expect("vector file parses");
    let vectors = doc["vectors"].as_array().expect("vectors array");
    assert!(vectors.len() >= 5, "expected at least 5 vectors, found {}", vectors.len());

    for (i, v) in vectors.iter().enumerate() {
        let ss = SharedSecret::new(hex(v["ss"].as_str().unwrap()));
        let alg = alg_from_name(v["kem_algorithm"].as_str().unwrap());
        let ctx = hex(v["context"].as_str().unwrap());
        let want = hex(v["key"].as_str().unwrap());
        let got = derive_aead_key(&ss, alg, &ctx).expect("derive");
        assert_eq!(got.as_bytes().to_vec(), want, "vector {i} ({}): key mismatch", v["description"]);
    }
}

/// The derivation, recomputed from its documented formula with the `hkdf`
/// crate directly, so the formula in the docs and the code cannot drift.
#[test]
fn derive_aead_key_matches_its_documented_formula() {
    use hkdf::Hkdf;
    use sha2::Sha256;

    let ss = SharedSecret::new((0u8..32).collect());
    let mut info = AEAD_WRAP_INFO_V1.to_vec();
    info.push(0);
    info.extend_from_slice(b"ML-KEM-768");
    info.push(0);
    info.extend_from_slice(CTX);
    let mut want = [0u8; 32];
    Hkdf::<Sha256>::new(None, ss.as_bytes()).expand(&info, &mut want).unwrap();

    assert_eq!(*derive_aead_key(&ss, KemAlgorithm::MlKem768, CTX).unwrap().as_bytes(), want);
}

/// RFC 5869 Appendix A.1, through the same `hkdf` crate the module uses.
#[test]
fn hkdf_sha256_passes_rfc5869_test_case_1() {
    use hkdf::Hkdf;
    use sha2::Sha256;

    let mut okm = [0u8; 42];
    Hkdf::<Sha256>::new(Some(&hex("000102030405060708090a0b0c")), &hex(&"0b".repeat(22)))
        .expand(&hex("f0f1f2f3f4f5f6f7f8f9"), &mut okm)
        .unwrap();
    assert_eq!(
        okm.to_vec(),
        hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
}

#[test]
fn suite_wire_names_are_the_ones_people_write() {
    assert_eq!(serde_json::to_string(&AeadSuite::XChaCha20Poly1305).unwrap(), "\"xchacha20-poly1305\"");
    assert_eq!(serde_json::to_string(&AeadSuite::ChaCha20Poly1305).unwrap(), "\"chacha20-poly1305\"");
}

#[test]
fn keys_are_separated_by_context_and_by_algorithm() {
    let ss = SharedSecret::new((0u8..32).collect());
    let a = *derive_aead_key(&ss, KemAlgorithm::MlKem768, b"protocol-a").unwrap().as_bytes();
    let b = *derive_aead_key(&ss, KemAlgorithm::MlKem768, b"protocol-b").unwrap().as_bytes();
    let h = *derive_aead_key(&ss, KemAlgorithm::HybridX25519MlKem768, b"protocol-a").unwrap().as_bytes();
    assert_ne!(a, b, "different contexts must give different keys");
    assert_ne!(a, h, "different KEMs must give different keys for the same secret");
}

// ── round trips ─────────────────────────────────────────────────────────────

#[test]
fn ml_kem_768_round_trips_under_both_suites() {
    let kp = MlKem768Keypair::generate(&mut OsRng).unwrap();
    for suite in [AeadSuite::XChaCha20Poly1305, AeadSuite::ChaCha20Poly1305] {
        let sealed = seal_ml_kem_768_with_suite(&mut OsRng, suite, &kp.public_key(), CTX, AAD, MSG).unwrap();
        assert_eq!(sealed.suite, suite);
        assert_eq!(sealed.kem_algorithm, KemAlgorithm::MlKem768);
        assert_eq!(sealed.kem_ct.len(), 1088);
        assert_eq!(sealed.nonce.len(), suite.nonce_len());
        assert_eq!(sealed.ciphertext.len(), MSG.len() + 16);
        let opened = open_ml_kem_768(&kp, &sealed, CTX, AAD).unwrap();
        assert_eq!(opened.as_slice(), MSG, "{suite:?}");
    }
}

#[test]
fn hybrid_round_trips_under_both_suites() {
    let kp = HybridKemKeypair::generate(&mut OsRng).unwrap();
    for suite in [AeadSuite::XChaCha20Poly1305, AeadSuite::ChaCha20Poly1305] {
        let sealed = seal_hybrid_with_suite(&mut OsRng, suite, &kp.public_key(), CTX, AAD, MSG).unwrap();
        assert_eq!(sealed.kem_algorithm, KemAlgorithm::HybridX25519MlKem768);
        assert_eq!(sealed.kem_ct.len(), 1120);
        let opened = open_hybrid(&kp, &sealed, CTX, AAD).unwrap();
        assert_eq!(opened.as_slice(), MSG, "{suite:?}");
    }
}

#[test]
fn the_default_suite_is_xchacha20() {
    let kp = MlKem768Keypair::generate(&mut OsRng).unwrap();
    let hk = HybridKemKeypair::generate(&mut OsRng).unwrap();
    assert_eq!(seal_ml_kem_768(&mut OsRng, &kp.public_key(), CTX, AAD, MSG).unwrap().suite, AeadSuite::XChaCha20Poly1305);
    assert_eq!(seal_hybrid(&mut OsRng, &hk.public_key(), CTX, AAD, MSG).unwrap().suite, AeadSuite::XChaCha20Poly1305);
}

#[test]
fn empty_plaintext_round_trips() {
    let kp = MlKem768Keypair::generate(&mut OsRng).unwrap();
    let sealed = seal_ml_kem_768(&mut OsRng, &kp.public_key(), CTX, AAD, b"").unwrap();
    assert_eq!(sealed.ciphertext.len(), 16, "an empty payload is just the tag");
    assert!(open_ml_kem_768(&kp, &sealed, CTX, AAD).unwrap().is_empty());
}

#[test]
fn two_seals_of_the_same_message_differ() {
    let kp = MlKem768Keypair::generate(&mut OsRng).unwrap();
    let a = seal_ml_kem_768(&mut OsRng, &kp.public_key(), CTX, AAD, MSG).unwrap();
    let b = seal_ml_kem_768(&mut OsRng, &kp.public_key(), CTX, AAD, MSG).unwrap();
    assert_ne!(a.kem_ct, b.kem_ct, "each seal must encapsulate afresh");
    assert_ne!(a.ciphertext, b.ciphertext);
}

#[test]
fn sealed_box_survives_a_json_round_trip() {
    let kp = HybridKemKeypair::generate(&mut OsRng).unwrap();
    let sealed = seal_hybrid(&mut OsRng, &kp.public_key(), CTX, AAD, MSG).unwrap();
    let json = serde_json::to_string(&sealed).unwrap();
    assert!(json.contains("\"suite\":\"xchacha20-poly1305\""), "wire name for the default suite: {json}");
    let back: SealedBox = serde_json::from_str(&json).unwrap();
    assert_eq!(back, sealed);
    assert_eq!(open_hybrid(&kp, &back, CTX, AAD).unwrap().as_slice(), MSG);
}

// ── tampering: every one must fail, and fail as an authentication failure ──

/// One way of corrupting a sealed box.
type Tamper = fn(&mut SealedBox);

fn sealed_768() -> (MlKem768Keypair, SealedBox) {
    let kp = MlKem768Keypair::generate(&mut OsRng).unwrap();
    let sealed = seal_ml_kem_768(&mut OsRng, &kp.public_key(), CTX, AAD, MSG).unwrap();
    (kp, sealed)
}

#[test]
fn tampering_with_any_part_fails_to_open() {
    let (kp, sealed) = sealed_768();
    let cases: [(&str, Tamper); 4] = [
        ("body", |s| s.ciphertext[0] ^= 1),
        ("tag", |s| {
            let n = s.ciphertext.len();
            s.ciphertext[n - 1] ^= 1
        }),
        ("nonce", |s| s.nonce[0] ^= 1),
        ("kem ciphertext", |s| s.kem_ct[0] ^= 1),
    ];
    for (what, tamper) in cases {
        let mut bad = sealed.clone();
        tamper(&mut bad);
        let err = open_ml_kem_768(&kp, &bad, CTX, AAD).expect_err(what);
        assert!(is_auth_failure(&err), "{what}: expected SymmetricCipher, got {err:?}");
    }
    // The untouched box still opens, so the failures above are the tampering.
    assert_eq!(open_ml_kem_768(&kp, &sealed, CTX, AAD).unwrap().as_slice(), MSG);
}

#[test]
fn wrong_context_or_aad_fails_to_open() {
    let (kp, sealed) = sealed_768();
    assert!(is_auth_failure(&open_ml_kem_768(&kp, &sealed, b"other-protocol-v1", AAD).unwrap_err()));
    assert!(is_auth_failure(&open_ml_kem_768(&kp, &sealed, CTX, b"header: v2").unwrap_err()));
}

#[test]
fn the_wrong_recipient_cannot_open() {
    let (_, sealed) = sealed_768();
    let stranger = MlKem768Keypair::generate(&mut OsRng).unwrap();
    assert!(is_auth_failure(&open_ml_kem_768(&stranger, &sealed, CTX, AAD).unwrap_err()));

    let hk = HybridKemKeypair::generate(&mut OsRng).unwrap();
    let hsealed = seal_hybrid(&mut OsRng, &hk.public_key(), CTX, AAD, MSG).unwrap();
    let hstranger = HybridKemKeypair::generate(&mut OsRng).unwrap();
    assert!(is_auth_failure(&open_hybrid(&hstranger, &hsealed, CTX, AAD).unwrap_err()));
}

/// The no-oracle property. A tampered KEM ciphertext goes through ML-KEM's
/// implicit rejection and becomes a wrong key; a tampered tag is a failed
/// AEAD check. An attacker must not be able to tell those apart, so they
/// must fail identically -- same variant *and* same message.
#[test]
fn a_bad_kem_ciphertext_and_a_bad_tag_are_indistinguishable() {
    let (kp, sealed) = sealed_768();
    let mut bad_kem = sealed.clone();
    bad_kem.kem_ct[100] ^= 1;
    let mut bad_tag = sealed.clone();
    let n = bad_tag.ciphertext.len();
    bad_tag.ciphertext[n - 1] ^= 1;

    let e1 = open_ml_kem_768(&kp, &bad_kem, CTX, AAD).unwrap_err();
    let e2 = open_ml_kem_768(&kp, &bad_tag, CTX, AAD).unwrap_err();
    assert_eq!(e1.to_string(), e2.to_string(), "the two failures must be indistinguishable");
}

// ── structural checks: public facts, reported precisely, before any crypto ──

#[test]
fn malformed_boxes_are_rejected_before_any_cryptography() {
    let (kp, sealed) = sealed_768();

    let mut wrong_alg = sealed.clone();
    wrong_alg.kem_algorithm = KemAlgorithm::HybridX25519MlKem768;
    assert!(is_structural(&open_ml_kem_768(&kp, &wrong_alg, CTX, AAD).unwrap_err()));

    let mut short_kem = sealed.clone();
    short_kem.kem_ct.pop();
    assert!(is_structural(&open_ml_kem_768(&kp, &short_kem, CTX, AAD).unwrap_err()));

    let mut wrong_nonce_len = sealed.clone();
    wrong_nonce_len.suite = AeadSuite::ChaCha20Poly1305; // 12-byte suite, 24-byte nonce
    assert!(is_structural(&open_ml_kem_768(&kp, &wrong_nonce_len, CTX, AAD).unwrap_err()));

    let mut no_tag = sealed.clone();
    no_tag.ciphertext.truncate(15);
    assert!(is_structural(&open_ml_kem_768(&kp, &no_tag, CTX, AAD).unwrap_err()));
}

#[test]
fn sealing_to_a_key_of_the_wrong_algorithm_is_refused() {
    let kp = MlKem768Keypair::generate(&mut OsRng).unwrap();
    let mut pk: KemPublicKey = kp.public_key();
    pk.algorithm = KemAlgorithm::MlKem512;
    let err = seal_ml_kem_768(&mut OsRng, &pk, CTX, AAD, MSG).unwrap_err();
    assert!(matches!(err, KemError::InvalidKey(_)), "got {err:?}");
}

// ── wire format: no version tag (KEM-04, docs/aead-wrap-format.md) ──────────

/// Pins the finding in docs/aead-wrap-format.md: a sealed box's only
/// encoding is this JSON object, with exactly these five fields and no
/// format or version field. If a field is ever added, this test fails and
/// the doc has to be updated with it.
#[test]
fn sealed_box_json_has_exactly_five_fields_and_no_version() {
    let kp = HybridKemKeypair::generate(&mut OsRng).unwrap();
    let sealed = seal_hybrid(&mut OsRng, &kp.public_key(), CTX, AAD, MSG).unwrap();
    let v: serde_json::Value = serde_json::to_value(&sealed).unwrap();
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["ciphertext", "kem_algorithm", "kem_ct", "nonce", "suite"]);
    assert_eq!(v["kem_algorithm"], "hybrid_x25519_ml_kem768");
    assert_eq!(v["suite"], "xchacha20-poly1305");
}

/// The other half of the finding: a reader on this version ignores a field
/// it doesn't know, so a `version` added later would be skipped, not
/// refused, by 0.3.x. Control: the same box opens with and without it.
#[test]
fn sealed_box_reader_ignores_an_unknown_version_field() {
    let kp = HybridKemKeypair::generate(&mut OsRng).unwrap();
    let sealed = seal_hybrid(&mut OsRng, &kp.public_key(), CTX, AAD, MSG).unwrap();
    let mut v: serde_json::Value = serde_json::to_value(&sealed).unwrap();
    v.as_object_mut().unwrap().insert("version".into(), serde_json::json!(2));
    let back: SealedBox = serde_json::from_value(v).expect("unknown field is ignored, not refused");
    assert_eq!(back, sealed);
    assert_eq!(open_hybrid(&kp, &back, CTX, AAD).unwrap().as_slice(), MSG);
}

// ── seal_with_key / open_with_key ────────────────────────────────────────────

/// An RNG that hands out a fixed byte string, so a seal is reproducible. It
/// panics if asked for more than it was given, and `unused()` shows whether
/// a call drew less, which together pin how much randomness a call uses.
struct FixedRng {
    bytes: Vec<u8>,
    pos: usize,
}

impl FixedRng {
    fn new(bytes: &[u8]) -> Self {
        Self { bytes: bytes.to_vec(), pos: 0 }
    }
    fn unused(&self) -> usize {
        self.bytes.len() - self.pos
    }
}

impl rand_core::RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let end = self.pos + dest.len();
        assert!(end <= self.bytes.len(), "FixedRng asked for more bytes than it holds");
        dest.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for FixedRng {}

const KEY: [u8; 32] = [0x11; 32];
const STORE_AD: &[u8] = b"aethel-owner/store/v1";

fn nonce_24() -> [u8; 24] {
    core::array::from_fn(|i| 0x40 + i as u8)
}

#[test]
fn seal_with_key_output_is_exactly_nonce_ciphertext_tag() {
    use chacha20poly1305::aead::{AeadInPlace, KeyInit};
    use chacha20poly1305::{Key, Tag, XChaCha20Poly1305, XNonce};

    for len in [0usize, 1, 15, 16, 17, 100, 4096] {
        let pt: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let mut rng = FixedRng::new(&nonce_24());
        let out = seal_with_key(&KEY, STORE_AD, &pt, &mut rng);

        // Length is plaintext + 40, with nothing added.
        assert_eq!(out.len(), len + 40, "len {len}");
        assert_eq!(out.len(), len + SEAL_WITH_KEY_OVERHEAD);
        // The call drew the 24 nonce bytes and not one more.
        assert_eq!(rng.unused(), 0, "len {len}: drew a different amount of randomness");
        // The first 24 bytes are the nonce the RNG gave, at offset 0: no header in front.
        assert_eq!(&out[..24], &nonce_24()[..], "len {len}");
        // The rest is exactly ciphertext || tag: a plain XChaCha20-Poly1305
        // decrypt of out[24..] under that nonce recovers the plaintext. Any
        // header, version or length byte anywhere would make this fail.
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&KEY));
        let mut got = out[24..24 + len].to_vec();
        cipher
            .decrypt_in_place_detached(XNonce::from_slice(&out[..24]), STORE_AD, &mut got, Tag::from_slice(&out[24 + len..]))
            .expect("independent decrypt of out[24..]");
        assert_eq!(got, pt, "len {len}");
        // And the AEAD output for the same inputs is byte-for-byte what we returned.
        let mut want = pt.clone();
        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(&nonce_24()), STORE_AD, &mut want)
            .unwrap();
        assert_eq!(&out[24..24 + len], &want[..], "len {len}");
        assert_eq!(&out[24 + len..], &tag[..], "len {len}");
    }
}

#[test]
fn seal_with_key_round_trips_and_is_randomized() {
    for len in [0usize, 1, 40, 1000] {
        let pt = vec![0xA5u8; len];
        let a = seal_with_key(&KEY, STORE_AD, &pt, &mut OsRng);
        let b = seal_with_key(&KEY, STORE_AD, &pt, &mut OsRng);
        assert_ne!(a, b, "two seals of the same message must differ (random nonce)");
        assert_ne!(a[..24], b[..24], "the nonce is fresh each time");
        assert_eq!(open_with_key(&KEY, STORE_AD, &a).unwrap().as_slice(), pt.as_slice());
        assert_eq!(open_with_key(&KEY, STORE_AD, &b).unwrap().as_slice(), pt.as_slice());
    }
}

/// Wrong key, wrong associated data, one flipped bit anywhere, and a
/// truncated or extended input all fail with one error whose text is
/// identical, so the failure does not say which. Control: the untouched
/// output opens.
#[test]
fn open_with_key_failures_are_all_the_same_error() {
    let pt = b"a short store body";
    let sealed = seal_with_key(&KEY, STORE_AD, pt, &mut OsRng);

    // Control first: the untouched case opens.
    assert_eq!(open_with_key(&KEY, STORE_AD, &sealed).unwrap().as_slice(), pt);

    let mut failures: Vec<(String, KemError)> = Vec::new();
    let mut expect_fail = |what: String, r: Result<(), KemError>| match r {
        Ok(()) => panic!("{what}: opened but must not"),
        Err(e) => failures.push((what, e)),
    };

    let mut wrong_key = KEY;
    wrong_key[0] ^= 1;
    expect_fail("wrong key".into(), open_with_key(&wrong_key, STORE_AD, &sealed).map(drop));
    expect_fail("wrong ad".into(), open_with_key(&KEY, b"aethel-owner/store/v2", &sealed).map(drop));
    expect_fail("empty ad".into(), open_with_key(&KEY, b"", &sealed).map(drop));

    // Every bit of every byte: nonce, body and tag.
    for byte in 0..sealed.len() {
        for bit in 0..8 {
            let mut bad = sealed.clone();
            bad[byte] ^= 1 << bit;
            expect_fail(format!("flip byte {byte} bit {bit}"), open_with_key(&KEY, STORE_AD, &bad).map(drop));
        }
    }

    // Truncation and extension, including inputs too short to hold nonce + tag.
    for cut in [0usize, 1, 23, 24, 39] {
        expect_fail(format!("first {cut} bytes"), open_with_key(&KEY, STORE_AD, &sealed[..cut]).map(drop));
    }
    expect_fail("drop last byte".into(), open_with_key(&KEY, STORE_AD, &sealed[..sealed.len() - 1]).map(drop));
    let mut longer = sealed.clone();
    longer.push(0);
    expect_fail("one byte appended".into(), open_with_key(&KEY, STORE_AD, &longer).map(drop));

    assert!(failures.len() > 8 * sealed.len(), "the loop above must have run");
    let (first_what, first) = &failures[0];
    for (what, e) in &failures {
        assert!(is_auth_failure(e), "{what}: expected SymmetricCipher, got {e:?}");
        assert_eq!(e.to_string(), first.to_string(), "{what}: error text differs from {first_what}");
    }
}

/// The 40-byte minimum (empty plaintext) opens: the length check is `< 40`,
/// not `<= 40`.
#[test]
fn open_with_key_accepts_the_empty_plaintext_at_exactly_40_bytes() {
    let sealed = seal_with_key(&KEY, b"", b"", &mut OsRng);
    assert_eq!(sealed.len(), 40);
    assert!(open_with_key(&KEY, b"", &sealed).unwrap().is_empty());
}

/// The plaintext comes back in a zeroizing wrapper, as the module's other
/// `open_*` functions do. A compile-time check; the wipe itself is the
/// `zeroize` crate's.
#[test]
fn open_with_key_returns_zeroizing_plaintext() {
    let sealed = seal_with_key(&KEY, STORE_AD, MSG, &mut OsRng);
    let pt: zeroize::Zeroizing<Vec<u8>> = open_with_key(&KEY, STORE_AD, &sealed).unwrap();
    assert_eq!(pt.as_slice(), MSG);
}

// ── X-Wing ───────────────────────────────────────────────────────────────────

fn sealed_xwing() -> (XWingKeypair, SealedBox) {
    let kp = XWingKeypair::generate(&mut OsRng).unwrap();
    let sealed = seal_xwing(&mut OsRng, &kp.public_key(), CTX, AAD, MSG).unwrap();
    (kp, sealed)
}

#[test]
fn xwing_round_trips_under_both_suites() {
    let kp = XWingKeypair::generate(&mut OsRng).unwrap();
    for suite in [AeadSuite::XChaCha20Poly1305, AeadSuite::ChaCha20Poly1305] {
        let sealed = seal_xwing_with_suite(&mut OsRng, suite, &kp.public_key(), CTX, AAD, MSG).unwrap();
        assert_eq!(sealed.suite, suite);
        assert_eq!(sealed.kem_algorithm, KemAlgorithm::XWing);
        assert_eq!(sealed.kem_ct.len(), 1120);
        assert_eq!(sealed.nonce.len(), suite.nonce_len());
        assert_eq!(sealed.ciphertext.len(), MSG.len() + 16);
        let opened = open_xwing(&kp, &sealed, CTX, AAD).unwrap();
        assert_eq!(opened.as_slice(), MSG, "{suite:?}");
    }
    // Empty plaintext, and the default suite is XChaCha20.
    let sealed = seal_xwing(&mut OsRng, &kp.public_key(), CTX, AAD, b"").unwrap();
    assert_eq!(sealed.suite, AeadSuite::XChaCha20Poly1305);
    assert!(open_xwing(&kp, &sealed, CTX, AAD).unwrap().is_empty());
}

/// `seal_xwing` is the X-Wing encapsulation, then `derive_aead_key` with
/// `KemAlgorithm::XWing`, then the AEAD over `kem_ct ‖ aad`. Rebuild each
/// step by hand from the box and the recipient's key and decrypt with the
/// raw AEAD: it only opens if every step matches. Control: the same steps
/// with the hybrid label derive a different key and fail.
#[test]
fn seal_xwing_uses_the_xwing_kem_and_the_xwing_derivation_label() {
    use chacha20poly1305::aead::{AeadInPlace, KeyInit};
    use chacha20poly1305::{Key, Tag, XChaCha20Poly1305, XNonce};
    use pqc_kem::fips203::XWingCiphertext;

    let (kp, sealed) = sealed_xwing();
    let ct = XWingCiphertext::from_bytes(&sealed.kem_ct).unwrap();
    let ss = kp.decapsulate(&ct).unwrap();

    let decrypt_with = |alg: KemAlgorithm| {
        let key = derive_aead_key(&ss, alg, CTX).unwrap();
        let split = sealed.ciphertext.len() - 16;
        let mut body = sealed.ciphertext[..split].to_vec();
        let mut aad = sealed.kem_ct.clone();
        aad.extend_from_slice(AAD);
        XChaCha20Poly1305::new(Key::from_slice(key.as_bytes()))
            .decrypt_in_place_detached(
                XNonce::from_slice(&sealed.nonce),
                &aad,
                &mut body,
                Tag::from_slice(&sealed.ciphertext[split..]),
            )
            .map(|()| body)
    };
    assert_eq!(decrypt_with(KemAlgorithm::XWing).expect("X-Wing label opens it"), MSG);
    assert!(decrypt_with(KemAlgorithm::HybridX25519MlKem768).is_err(), "hybrid label must not");
    assert!(decrypt_with(KemAlgorithm::MlKem768).is_err(), "ML-KEM label must not");
}

#[test]
fn an_xwing_box_does_not_open_as_a_hybrid_box_and_the_reverse_fails_too() {
    let (xk, xbox) = sealed_xwing();
    let hk = HybridKemKeypair::generate(&mut OsRng).unwrap();
    let hbox = seal_hybrid(&mut OsRng, &hk.public_key(), CTX, AAD, MSG).unwrap();

    // Controls: each opens with its own function.
    assert_eq!(open_xwing(&xk, &xbox, CTX, AAD).unwrap().as_slice(), MSG);
    assert_eq!(open_hybrid(&hk, &hbox, CTX, AAD).unwrap().as_slice(), MSG);

    // Each is refused by the other's function. The algorithm tag differs, so
    // this is the structural refusal, before any cryptography.
    assert!(is_structural(&open_hybrid(&hk, &xbox, CTX, AAD).unwrap_err()));
    assert!(is_structural(&open_xwing(&xk, &hbox, CTX, AAD).unwrap_err()));

    // Relabel the box so the algorithm tag and the 1120-byte length both pass
    // the structural checks (X-Wing and hybrid v1 ciphertexts are the same
    // size). It must still fail: the key derivation label and the KEM differ.
    let mut x_as_h = xbox.clone();
    x_as_h.kem_algorithm = KemAlgorithm::HybridX25519MlKem768;
    assert!(is_auth_failure(&open_hybrid(&hk, &x_as_h, CTX, AAD).unwrap_err()));
    let mut h_as_x = hbox.clone();
    h_as_x.kem_algorithm = KemAlgorithm::XWing;
    assert!(is_auth_failure(&open_xwing(&xk, &h_as_x, CTX, AAD).unwrap_err()));
}

#[test]
fn xwing_tampering_with_any_part_fails_to_open() {
    let (kp, sealed) = sealed_xwing();
    let cases: [(&str, Tamper); 4] = [
        ("body", |s| s.ciphertext[0] ^= 1),
        ("tag", |s| {
            let n = s.ciphertext.len();
            s.ciphertext[n - 1] ^= 1
        }),
        ("nonce", |s| s.nonce[0] ^= 1),
        ("kem ciphertext", |s| s.kem_ct[0] ^= 1),
    ];
    for (what, tamper) in cases {
        let mut bad = sealed.clone();
        tamper(&mut bad);
        let err = open_xwing(&kp, &bad, CTX, AAD).expect_err(what);
        assert!(is_auth_failure(&err), "{what}: expected SymmetricCipher, got {err:?}");
    }
    // The X25519 half of the ciphertext too (the last 32 bytes).
    let mut bad = sealed.clone();
    *bad.kem_ct.last_mut().unwrap() ^= 1;
    assert!(is_auth_failure(&open_xwing(&kp, &bad, CTX, AAD).unwrap_err()));
    // The untouched box still opens, so the failures above are the tampering.
    assert_eq!(open_xwing(&kp, &sealed, CTX, AAD).unwrap().as_slice(), MSG);
}

#[test]
fn xwing_wrong_context_aad_or_recipient_fails_to_open() {
    let (kp, sealed) = sealed_xwing();
    assert!(is_auth_failure(&open_xwing(&kp, &sealed, b"other-protocol", AAD).unwrap_err()));
    assert!(is_auth_failure(&open_xwing(&kp, &sealed, CTX, b"header: v2").unwrap_err()));
    let other = XWingKeypair::generate(&mut OsRng).unwrap();
    assert!(is_auth_failure(&open_xwing(&other, &sealed, CTX, AAD).unwrap_err()));
    assert_eq!(open_xwing(&kp, &sealed, CTX, AAD).unwrap().as_slice(), MSG);
}

#[test]
fn malformed_xwing_boxes_are_rejected_before_any_cryptography() {
    let (kp, sealed) = sealed_xwing();
    let mut short_ct = sealed.clone();
    short_ct.kem_ct.pop();
    assert!(is_structural(&open_xwing(&kp, &short_ct, CTX, AAD).unwrap_err()));
    let mut bad_nonce = sealed.clone();
    bad_nonce.nonce.pop();
    assert!(is_structural(&open_xwing(&kp, &bad_nonce, CTX, AAD).unwrap_err()));
    let mut no_tag = sealed.clone();
    no_tag.ciphertext.truncate(15);
    assert!(is_structural(&open_xwing(&kp, &no_tag, CTX, AAD).unwrap_err()));
    assert_eq!(open_xwing(&kp, &sealed, CTX, AAD).unwrap().as_slice(), MSG);
}

#[test]
fn xwing_box_survives_a_json_round_trip() {
    let (kp, sealed) = sealed_xwing();
    let back = SealedBox::from_json(&sealed.to_json().unwrap()).unwrap();
    assert_eq!(back, sealed);
    assert_eq!(open_xwing(&kp, &back, CTX, AAD).unwrap().as_slice(), MSG);
}

#[test]
fn xwing_keys_are_separated_from_the_other_algorithms_for_the_same_secret() {
    let ss = SharedSecret::new((0u8..32).collect());
    let x = *derive_aead_key(&ss, KemAlgorithm::XWing, b"protocol-a").unwrap().as_bytes();
    let h = *derive_aead_key(&ss, KemAlgorithm::HybridX25519MlKem768, b"protocol-a").unwrap().as_bytes();
    let m = *derive_aead_key(&ss, KemAlgorithm::MlKem768, b"protocol-a").unwrap().as_bytes();
    let x_b = *derive_aead_key(&ss, KemAlgorithm::XWing, b"protocol-b").unwrap().as_bytes();
    assert_ne!(x, h);
    assert_ne!(x, m);
    assert_ne!(x, x_b);
}

// ── fixed-randomness vectors ────────────────────────────────────────────────

fn seal_vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("vectors/aead_wrap_seal_v1.json")).expect("seal vector file parses")
}

/// `seal_with_key` against vectors computed with libsodium: key, nonce (the
/// RNG's only output), AD and plaintext in, the exact bytes out. A reader in
/// another language matches these without sharing any code with this crate.
#[test]
fn seal_with_key_matches_independent_vectors() {
    let doc = seal_vectors();
    let vectors = doc["seal_with_key"]["vectors"].as_array().expect("vectors array");
    assert!(vectors.len() >= 3, "expected at least 3 vectors, found {}", vectors.len());

    for (i, v) in vectors.iter().enumerate() {
        let key: [u8; 32] = hex(v["key"].as_str().unwrap()).try_into().expect("32-byte key");
        let nonce = hex(v["nonce"].as_str().unwrap());
        let ad = hex(v["ad"].as_str().unwrap());
        let pt = hex(v["plaintext"].as_str().unwrap());
        let want = hex(v["sealed"].as_str().unwrap());
        assert_eq!(nonce.len(), 24, "vector {i}");
        assert_eq!(want.len(), pt.len() + 40, "vector {i}: the file itself must show plaintext + 40");
        assert_eq!(&want[..24], &nonce[..], "vector {i}: nonce comes first, nothing before it");

        let mut rng = FixedRng::new(&nonce);
        let got = seal_with_key(&key, &ad, &pt, &mut rng);
        assert_eq!(got, want, "vector {i} ({}): seal output differs", v["description"]);
        assert_eq!(rng.unused(), 0, "vector {i}");

        // And it opens, with the AD it was sealed under and not another.
        assert_eq!(open_with_key(&key, &ad, &want).unwrap().as_slice(), pt.as_slice(), "vector {i}");
        let mut other_ad = ad.clone();
        other_ad.push(0);
        assert!(open_with_key(&key, &other_ad, &want).is_err(), "vector {i}: wrong AD must fail");
    }
}

/// `seal_xwing` against vectors whose KEM material comes from the X-Wing
/// draft's own published vectors (so the encapsulation is independent) and
/// whose key derivation and AEAD were computed by Python's standard library,
/// libsodium and `cryptography`. The RNG supplies the draft's `eseed`
/// (m, then the X25519 ephemeral) and then the AEAD nonce.
#[test]
fn seal_xwing_matches_independent_vectors() {
    let doc = seal_vectors();
    let vectors = doc["seal_xwing"]["vectors"].as_array().expect("vectors array");
    assert!(vectors.len() >= 3, "expected at least 3 vectors, found {}", vectors.len());
    let mut suites_seen = std::collections::BTreeSet::new();

    for (i, v) in vectors.iter().enumerate() {
        let seed: [u8; 32] = hex(v["recipient_seed"].as_str().unwrap()).try_into().expect("32-byte seed");
        let rng_bytes = hex(v["rng"].as_str().unwrap());
        let suite: AeadSuite = serde_json::from_value(v["suite"].clone()).expect("suite name");
        suites_seen.insert(format!("{suite:?}"));
        let ctx = hex(v["context"].as_str().unwrap());
        let aad = hex(v["aad"].as_str().unwrap());
        let pt = hex(v["plaintext"].as_str().unwrap());
        assert_eq!(rng_bytes.len(), 64 + suite.nonce_len(), "vector {i}: eseed then nonce");

        let kp = XWingKeypair::from_seed(&seed);
        let mut rng = FixedRng::new(&rng_bytes);
        let sealed = seal_xwing_with_suite(&mut rng, suite, &kp.public_key(), &ctx, &aad, &pt).unwrap();
        assert_eq!(rng.unused(), 0, "vector {i}: drew a different amount of randomness");

        assert_eq!(sealed.kem_ct, hex(v["kem_ct"].as_str().unwrap()), "vector {i}: kem_ct");
        assert_eq!(sealed.nonce, hex(v["nonce"].as_str().unwrap()), "vector {i}: nonce");
        assert_eq!(sealed.ciphertext, hex(v["ciphertext"].as_str().unwrap()), "vector {i}: ciphertext");
        assert_eq!(serde_json::to_value(&sealed).unwrap(), v["box"], "vector {i}: SealedBox JSON");

        // The shared secret and the AEAD key are the vector's.
        let ct = pqc_kem::fips203::XWingCiphertext::from_bytes(&sealed.kem_ct).unwrap();
        let ss = kp.decapsulate(&ct).unwrap();
        assert_eq!(ss.as_bytes(), hex(v["shared_secret"].as_str().unwrap()), "vector {i}: shared secret");
        let key = derive_aead_key(&ss, KemAlgorithm::XWing, &ctx).unwrap();
        assert_eq!(key.as_bytes().to_vec(), hex(v["aead_key"].as_str().unwrap()), "vector {i}: AEAD key");

        // A reader that only has the file's JSON object opens it.
        let from_file = SealedBox::from_json(&v["box"].to_string()).unwrap();
        assert_eq!(open_xwing(&kp, &from_file, &ctx, &aad).unwrap().as_slice(), pt.as_slice(), "vector {i}");
        // Control: the same box does not open under another context.
        assert!(open_xwing(&kp, &from_file, b"another-context", &aad).is_err(), "vector {i}");
    }
    assert_eq!(suites_seen.len(), 2, "both suites are covered: {suites_seen:?}");
}

#[test]
fn derive_aead_key_matches_independent_xwing_vectors() {
    let doc = seal_vectors();
    let vectors = doc["derive_aead_key_xwing"].as_array().expect("vectors array");
    assert!(vectors.len() >= 3);
    for (i, v) in vectors.iter().enumerate() {
        let ss = SharedSecret::new(hex(v["ss"].as_str().unwrap()));
        assert_eq!(alg_from_name(v["kem_algorithm"].as_str().unwrap()), KemAlgorithm::XWing);
        let ctx = hex(v["context"].as_str().unwrap());
        let got = derive_aead_key(&ss, KemAlgorithm::XWing, &ctx).unwrap();
        assert_eq!(got.as_bytes().to_vec(), hex(v["key"].as_str().unwrap()), "vector {i}");
    }
}
