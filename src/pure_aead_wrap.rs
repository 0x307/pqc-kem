//! `pure_aead_wrap`: 100% Pure Post-Quantum, Zero-SHA-2 (`ML-KEM-1024` + `SHAKE-256` SP 800-227
//! KDF + `XChaCha20-Poly1305`) single-shot, key-wrap, and multi-recipient DEK envelope sealing.
//!
//! Unlike the legacy `aead-wrap` v1 module (which uses `HKDF-SHA256` and `ML-KEM-768` / hybrids),
//! `pure_aead_wrap` binds `(shared_secret, kem_algorithm, recipient_public_key, kem_ciphertext,
//! context)` injectively into `SHAKE-256` (FIPS 202), supports NIST Level 5 `ML-KEM-1024`,
//! and provides a single auditable multi-recipient DEK envelope API for compliance escrow
//! (e.g. owner custody key + independent legal/financial regulator keys).

extern crate alloc;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Key, Tag, XChaCha20Poly1305, XNonce};
use digest::{ExtendableOutput, Update, XofReader};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha3::Shake256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{KemError, KemResult};
use crate::fips203::MlKem1024Keypair;
use crate::types::{KemAlgorithm, KemCiphertext, KemPublicKey, SharedSecret};

/// Domain-separation label for `pure_aead_wrap` SHAKE-256 key derivation.
pub const PURE_AEAD_WRAP_DOMAIN_V1: &[u8] = b"0x307:pqc-kem:pure-aead-wrap:v1";

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const ML_KEM_1024_CT_LEN: usize = 1568;

/// A 32-byte pure-PQ AEAD key derived via `SHAKE-256`, zeroized on drop and redacted in `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PureAeadKey([u8; 32]);

impl PureAeadKey {
    /// Borrow the raw 32-byte key.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for PureAeadKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PureAeadKey([REDACTED 32 bytes])")
    }
}

/// Per-recipient `ML-KEM-1024` wrapped 256-bit DEK box for multi-recipient sealing
/// (e.g. app owner custody key + optional independent regulator/auditor escrow keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientDekBox {
    /// Human/policy label identifying the recipient slot (e.g., `"owner-custody"` or `"regulator-1"`).
    pub recipient_tag: String,
    /// KEM algorithm (must be `KemAlgorithm::MlKem1024`).
    pub kem_algorithm: KemAlgorithm,
    /// Raw FIPS 203 `ML-KEM-1024` ciphertext (1568 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// 24-byte `XChaCha20-Poly1305` nonce.
    pub nonce: [u8; NONCE_LEN],
    /// AEAD-wrapped 32-byte DEK + 16-byte Poly1305 tag (48 bytes).
    pub wrapped_dek: Vec<u8>,
}

/// Single-shot pure-PQ Level-5 `ML-KEM-1024` sealed envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PureSealedBox {
    /// KEM algorithm (`KemAlgorithm::MlKem1024`).
    pub kem_algorithm: KemAlgorithm,
    /// 1568-byte `ML-KEM-1024` ciphertext.
    pub kem_ciphertext: Vec<u8>,
    /// 24-byte `XChaCha20-Poly1305` nonce.
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext `‖` 16-byte Poly1305 tag.
    pub ciphertext: Vec<u8>,
}

fn auth_failed() -> KemError {
    KemError::SymmetricCipher("pure-pq sealed box failed to open".into())
}

fn write_lp(xof: &mut Shake256, bytes: &[u8]) {
    xof.update(&(bytes.len() as u64).to_be_bytes());
    xof.update(bytes);
}

/// NIST SP 800-227 compliant pure-Keccak `SHAKE-256` KDF binding `(shared_secret, kem_alg,
/// recipient_public_key, kem_ciphertext, context)` injectively with length prefixes.
pub fn derive_pure_aead_key(
    shared_secret: &SharedSecret,
    kem_alg: KemAlgorithm,
    recipient_pk_bytes: &[u8],
    kem_ct_bytes: &[u8],
    context: &[u8],
) -> PureAeadKey {
    let mut xof = Shake256::default();
    write_lp(&mut xof, PURE_AEAD_WRAP_DOMAIN_V1);
    write_lp(&mut xof, shared_secret.as_bytes());
    write_lp(&mut xof, kem_alg.as_str().as_bytes());
    write_lp(&mut xof, recipient_pk_bytes);
    write_lp(&mut xof, kem_ct_bytes);
    write_lp(&mut xof, context);
    let mut key = [0u8; 32];
    xof.finalize_xof().read(&mut key);
    PureAeadKey(key)
}

/// Seal `plaintext` under a 32-byte key with `XChaCha20-Poly1305` (`nonce ‖ ciphertext ‖ tag`).
pub fn seal_with_key_pure<R: CryptoRng + RngCore>(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> Vec<u8> {
    let mut out = alloc::vec![0u8; NONCE_LEN];
    rng.fill_bytes(&mut out);
    out.reserve_exact(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);

    let (nonce, body) = out.split_at_mut(NONCE_LEN);
    let tag: Tag = XChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt_in_place_detached(XNonce::from_slice(nonce), aad, body)
        .expect("plaintext within XChaCha20-Poly1305 bounds");
    out.extend_from_slice(&tag);
    out
}

/// Open bytes produced by [`seal_with_key_pure`], returning uniform [`KemError::SymmetricCipher`]
/// on any authentication or length failure.
pub fn open_with_key_pure(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> KemResult<Zeroizing<Vec<u8>>> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(auth_failed());
    }
    let (nonce, rest) = sealed.split_at(NONCE_LEN);
    let (body, tag) = rest.split_at(rest.len() - TAG_LEN);
    let mut buf = Zeroizing::new(body.to_vec());
    XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt_in_place_detached(
            XNonce::from_slice(nonce),
            aad,
            &mut buf,
            Tag::from_slice(tag),
        )
        .map_err(|_| auth_failed())?;
    Ok(buf)
}

/// Seal `plaintext` directly to an `ML-KEM-1024` public key using `SHAKE-256` KDF +
/// `XChaCha20-Poly1305`.
pub fn seal_ml_kem_1024<R: CryptoRng + RngCore>(
    rng: &mut R,
    recipient_pk: &KemPublicKey,
    context: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> KemResult<PureSealedBox> {
    if recipient_pk.algorithm != KemAlgorithm::MlKem1024 {
        return Err(KemError::InvalidKey(alloc::format!(
            "expected ML-KEM-1024 public key, got {:?}",
            recipient_pk.algorithm
        )));
    }
    let (ct, ss) = MlKem1024Keypair::encapsulate(rng, recipient_pk)?;
    let key = derive_pure_aead_key(
        &ss,
        KemAlgorithm::MlKem1024,
        &recipient_pk.bytes,
        &ct.bytes,
        context,
    );
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);

    let mut buf = Zeroizing::new(plaintext.to_vec());
    let mut bound_aad = Vec::with_capacity(ct.bytes.len() + aad.len());
    bound_aad.extend_from_slice(&ct.bytes);
    bound_aad.extend_from_slice(aad);

    let tag: Tag = XChaCha20Poly1305::new(Key::from_slice(key.as_bytes()))
        .encrypt_in_place_detached(XNonce::from_slice(&nonce), &bound_aad, &mut buf)
        .map_err(|_| KemError::SymmetricCipher("ML-KEM-1024 sealing failed".into()))?;
    let mut ciphertext = core::mem::take(&mut *buf);
    ciphertext.extend_from_slice(&tag);
    Ok(PureSealedBox {
        kem_algorithm: KemAlgorithm::MlKem1024,
        kem_ciphertext: ct.bytes,
        nonce,
        ciphertext,
    })
}

/// Open a [`PureSealedBox`] produced by [`seal_ml_kem_1024`].
pub fn open_ml_kem_1024(
    keypair: &MlKem1024Keypair,
    context: &[u8],
    aad: &[u8],
    sealed: &PureSealedBox,
) -> KemResult<Zeroizing<Vec<u8>>> {
    if sealed.kem_algorithm != KemAlgorithm::MlKem1024
        || sealed.kem_ciphertext.len() != ML_KEM_1024_CT_LEN
        || sealed.ciphertext.len() < TAG_LEN
    {
        return Err(auth_failed());
    }
    let ct = KemCiphertext::new(KemAlgorithm::MlKem1024, sealed.kem_ciphertext.clone());
    let ss = keypair.decapsulate(&ct).map_err(|_| auth_failed())?;
    let pk_bytes = keypair.public_key().bytes;
    let key = derive_pure_aead_key(
        &ss,
        KemAlgorithm::MlKem1024,
        &pk_bytes,
        &ct.bytes,
        context,
    );

    let split = sealed.ciphertext.len() - TAG_LEN;
    let (body, tag) = sealed.ciphertext.split_at(split);
    let mut bound_aad = Vec::with_capacity(ct.bytes.len() + aad.len());
    bound_aad.extend_from_slice(&ct.bytes);
    bound_aad.extend_from_slice(aad);

    let mut buf = Zeroizing::new(body.to_vec());
    XChaCha20Poly1305::new(Key::from_slice(key.as_bytes()))
        .decrypt_in_place_detached(
            XNonce::from_slice(&sealed.nonce),
            &bound_aad,
            &mut buf,
            Tag::from_slice(tag),
        )
        .map_err(|_| auth_failed())?;
    Ok(buf)
}

/// Wrap a 32-byte DEK for one or more `ML-KEM-1024` recipients (e.g. owner custody + regulator escrow).
pub fn wrap_dek_ml_kem_1024_multi<R: CryptoRng + RngCore>(
    rng: &mut R,
    dek: &[u8; 32],
    recipients: &[(&str, &KemPublicKey)],
    context: &[u8],
    aad: &[u8],
) -> KemResult<Vec<RecipientDekBox>> {
    if recipients.is_empty() {
        return Err(KemError::InvalidKey(
            "at least one ML-KEM-1024 recipient is required".into(),
        ));
    }
    let mut out = Vec::with_capacity(recipients.len());
    for (tag, pk) in recipients {
        let sealed = seal_ml_kem_1024(rng, pk, context, aad, dek)?;
        out.push(RecipientDekBox {
            recipient_tag: (*tag).to_string(),
            kem_algorithm: KemAlgorithm::MlKem1024,
            kem_ciphertext: sealed.kem_ciphertext,
            nonce: sealed.nonce,
            wrapped_dek: sealed.ciphertext,
        });
    }
    Ok(out)
}

/// Unwrap a 32-byte DEK from a multi-recipient [`RecipientDekBox`] slice using `keypair`.
/// Returns uniform [`KemError::SymmetricCipher`] if `keypair` is unauthorized or any box is tampered.
pub fn unwrap_dek_ml_kem_1024_multi(
    keypair: &MlKem1024Keypair,
    boxes: &[RecipientDekBox],
    context: &[u8],
    aad: &[u8],
) -> KemResult<Zeroizing<[u8; 32]>> {
    for b in boxes {
        let sealed = PureSealedBox {
            kem_algorithm: b.kem_algorithm,
            kem_ciphertext: b.kem_ciphertext.clone(),
            nonce: b.nonce,
            ciphertext: b.wrapped_dek.clone(),
        };
        if let Ok(pt) = open_ml_kem_1024(keypair, context, aad, &sealed) {
            if pt.len() == 32 {
                let mut dek = Zeroizing::new([0u8; 32]);
                dek.copy_from_slice(&pt);
                return Ok(dek);
            }
        }
    }
    Err(auth_failed())
}
