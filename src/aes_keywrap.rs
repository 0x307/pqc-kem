//! CNSA 2.0-aligned `ML-KEM-1024` + `SHA3-512` KDF + `AES-256-GCM` KEM-DEM key-wrap helpers.
//!
//! Provides a standard, `no_std + alloc`, zeroizing KEM-DEM key-wrap primitive (`wrap_key` /
//! `unwrap_key`) binding `(shared_secret, kem_algorithm, recipient_public_key, kem_ciphertext,
//! context)` injectively via length-prefixed `SHA3-512` (truncated to 256 bits) and encrypting
//! key material with `AES-256-GCM` + caller AAD.

extern crate alloc;
use alloc::format;
use alloc::string::ToString;
use alloc::vec::Vec;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_512};
use zeroize::Zeroizing;

use crate::error::{KemError, KemResult};
use crate::fips203::MlKem1024Keypair;
use crate::types::{KemAlgorithm, KemCiphertext, KemPublicKey, SharedSecret};

/// Domain-separation label for `aes_keywrap` SHA3-512 KDF.
pub const AES_KEYWRAP_DOMAIN_V1: &[u8] = b"0x307:pqc-kem:aes256gcm-keywrap:v1";

/// AES-256-GCM nonce length in bytes (96-bit).
pub const AES_GCM_NONCE_LEN: usize = 12;
/// AES-256-GCM authentication tag length in bytes (128-bit).
pub const AES_GCM_TAG_LEN: usize = 16;
const ML_KEM_1024_CT_LEN: usize = 1568;

/// Wrapped key envelope produced by [`wrap_key`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Aes256GcmKeyWrap {
    /// KEM algorithm (strictly `KemAlgorithm::MlKem1024`).
    pub kem_algorithm: KemAlgorithm,
    /// Raw FIPS 203 `ML-KEM-1024` ciphertext (1568 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// 12-byte `AES-256-GCM` nonce.
    pub nonce: [u8; AES_GCM_NONCE_LEN],
    /// `AES-256-GCM` ciphertext `‖` 16-byte authentication tag.
    pub wrapped_key: Vec<u8>,
}

fn write_lp(hasher: &mut Sha3_512, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// Derive a 256-bit `AES-256-GCM` key-wrapping key via length-prefixed `SHA3-512`
/// binding `(shared_secret, kem_alg, recipient_pk_bytes, kem_ct_bytes, context)`.
pub fn derive_wrap_key_sha3_512(
    shared_secret: &SharedSecret,
    kem_alg: KemAlgorithm,
    recipient_pk_bytes: &[u8],
    kem_ct_bytes: &[u8],
    context: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_512::new();
    write_lp(&mut h, AES_KEYWRAP_DOMAIN_V1);
    write_lp(&mut h, shared_secret.as_bytes());
    write_lp(&mut h, kem_alg.as_str().as_bytes());
    write_lp(&mut h, recipient_pk_bytes);
    write_lp(&mut h, kem_ct_bytes);
    write_lp(&mut h, context);
    let mut digest = Zeroizing::new([0u8; 64]);
    digest.copy_from_slice(&h.finalize());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest[..32]);
    out
}

/// Encrypt `plaintext` under a 32-byte key with `AES-256-GCM` and caller-provided `aad`.
pub fn seal_aes256gcm_with_key<R: CryptoRng + RngCore>(
    rng: &mut R,
    key_32: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> KemResult<([u8; AES_GCM_NONCE_LEN], Vec<u8>)> {
    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let cipher = Aes256Gcm::new_from_slice(key_32)
        .map_err(|e| KemError::SymmetricCipher(format!("AES-256-GCM init failed: {e}")))?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| KemError::SymmetricCipher("AES-256-GCM seal failed".to_string()))?;
    Ok((nonce, ct))
}

/// Decrypt `AES-256-GCM` ciphertext under a 32-byte key, returning zeroizing plaintext.
pub fn open_aes256gcm_with_key(
    key_32: &[u8; 32],
    nonce: &[u8; AES_GCM_NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> KemResult<Zeroizing<Vec<u8>>> {
    if ciphertext.len() < AES_GCM_TAG_LEN {
        return Err(KemError::SymmetricCipher(
            "AES-256-GCM ciphertext shorter than tag".to_string(),
        ));
    }
    let cipher = Aes256Gcm::new_from_slice(key_32)
        .map_err(|e| KemError::SymmetricCipher(format!("AES-256-GCM init failed: {e}")))?;
    let pt = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| KemError::SymmetricCipher("AES-256-GCM authentication failed".to_string()))?;
    Ok(Zeroizing::new(pt))
}

/// Wrap arbitrary key material (e.g. a 32-byte DEK/KEK) to an `ML-KEM-1024` recipient public key
/// using `SHA3-512` KDF + `AES-256-GCM` + `Zeroizing`.
pub fn wrap_key<R: CryptoRng + RngCore>(
    rng: &mut R,
    recipient_pk: &KemPublicKey,
    key_material: &[u8],
    context: &[u8],
    aad: &[u8],
) -> KemResult<Aes256GcmKeyWrap> {
    if recipient_pk.algorithm != KemAlgorithm::MlKem1024 {
        return Err(KemError::InvalidKey(format!(
            "wrap_key requires ML-KEM-1024 public key, got {:?}",
            recipient_pk.algorithm
        )));
    }
    if key_material.is_empty() {
        return Err(KemError::InvalidKey(
            "key_material to wrap must be non-empty".to_string(),
        ));
    }

    let (ct, ss) = MlKem1024Keypair::encapsulate(rng, recipient_pk)?;
    let wrap_key = derive_wrap_key_sha3_512(
        &ss,
        KemAlgorithm::MlKem1024,
        &recipient_pk.bytes,
        &ct.bytes,
        context,
    );

    let mut bound_aad = Vec::with_capacity(ct.bytes.len() + aad.len());
    bound_aad.extend_from_slice(&ct.bytes);
    bound_aad.extend_from_slice(aad);

    let (nonce, wrapped_key) = seal_aes256gcm_with_key(rng, &wrap_key, &bound_aad, key_material)?;
    Ok(Aes256GcmKeyWrap {
        kem_algorithm: KemAlgorithm::MlKem1024,
        kem_ciphertext: ct.bytes,
        nonce,
        wrapped_key,
    })
}

/// Unwrap key material previously sealed with [`wrap_key`].
pub fn unwrap_key(
    keypair: &MlKem1024Keypair,
    wrapped: &Aes256GcmKeyWrap,
    context: &[u8],
    aad: &[u8],
) -> KemResult<Zeroizing<Vec<u8>>> {
    if wrapped.kem_algorithm != KemAlgorithm::MlKem1024
        || wrapped.kem_ciphertext.len() != ML_KEM_1024_CT_LEN
        || wrapped.wrapped_key.len() < AES_GCM_TAG_LEN
    {
        return Err(KemError::SymmetricCipher(
            "AES-256-GCM key unwrap failed".to_string(),
        ));
    }
    let ct = KemCiphertext::new(KemAlgorithm::MlKem1024, wrapped.kem_ciphertext.clone());
    let ss = keypair
        .decapsulate(&ct)
        .map_err(|_| KemError::SymmetricCipher("AES-256-GCM key unwrap failed".to_string()))?;
    let pk_bytes = keypair.public_key().bytes;
    let wrap_key =
        derive_wrap_key_sha3_512(&ss, KemAlgorithm::MlKem1024, &pk_bytes, &ct.bytes, context);

    let mut bound_aad = Vec::with_capacity(ct.bytes.len() + aad.len());
    bound_aad.extend_from_slice(&ct.bytes);
    bound_aad.extend_from_slice(aad);

    open_aes256gcm_with_key(&wrap_key, &wrapped.nonce, &bound_aad, &wrapped.wrapped_key)
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn ml_kem_1024_aes256gcm_wrap_unwrap_and_tamper_rejection() {
        let kp = MlKem1024Keypair::generate(&mut OsRng).unwrap();
        let wrong_kp = MlKem1024Keypair::generate(&mut OsRng).unwrap();
        let dek = [0x42u8; 32];

        let wrapped = wrap_key(
            &mut OsRng,
            &kp.public_key(),
            &dek,
            b"epoch-wrap-ctx",
            b"epoch-1",
        )
        .unwrap();

        let opened = unwrap_key(&kp, &wrapped, b"epoch-wrap-ctx", b"epoch-1").unwrap();
        assert_eq!(opened.as_slice(), &dek);

        // Wrong recipient, wrong context, wrong AAD, tampered ciphertext all fail closed.
        assert!(unwrap_key(&wrong_kp, &wrapped, b"epoch-wrap-ctx", b"epoch-1").is_err());
        assert!(unwrap_key(&kp, &wrapped, b"other-ctx", b"epoch-1").is_err());
        assert!(unwrap_key(&kp, &wrapped, b"epoch-wrap-ctx", b"epoch-2").is_err());

        let mut tampered = wrapped.clone();
        tampered.wrapped_key[0] ^= 0x01;
        assert!(unwrap_key(&kp, &tampered, b"epoch-wrap-ctx", b"epoch-1").is_err());
    }
}
