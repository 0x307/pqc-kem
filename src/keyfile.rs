//! Passphrase-protected at-rest key/seed sealing (`Argon2id` + `AES-256-GCM`, zeroizing).
//!
//! Centralizes encrypted keyfile sealing/opening inside `pqc-kem` so downstream applications
//! never touch raw `aes-gcm` or `argon2` primitives when persisting post-quantum keypairs.
//!
//! Wire layout produced by [`seal_keyfile_argon2id`](crate::keyfile::seal_keyfile_argon2id):
//! `magic_prefix (caller-chosen) || salt (16 bytes) || nonce (12 bytes) || aes256gcm_ct_and_tag`

extern crate alloc;
use alloc::format;
use alloc::string::ToString;
use alloc::vec::Vec;

use argon2::{Algorithm, Argon2, Params, Version};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::aes_keywrap::{
    open_aes256gcm_with_key, seal_aes256gcm_with_key, AES_GCM_NONCE_LEN, AES_GCM_TAG_LEN,
};
use crate::error::{KemError, KemResult};

/// Salt length in bytes (128-bit).
pub const KEYFILE_SALT_LEN: usize = 16;

/// `Argon2id` KDF cost parameters for passphrase-protected keyfiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2idParams {
    /// Memory cost in KiB (e.g. `19_456` for OWASP interactive 19 MiB).
    pub m_cost_kib: u32,
    /// Time cost / iterations (e.g. `2`).
    pub t_cost: u32,
    /// Parallelism / lanes (e.g. `1`).
    pub p_cost: u32,
}

impl Argon2idParams {
    /// OWASP recommended interactive parameters (`m = 19 MiB`, `t = 2`, `p = 1`).
    pub const fn owasp_interactive() -> Self {
        Self {
            m_cost_kib: 19_456,
            t_cost: 2,
            p_cost: 1,
        }
    }

    /// High-security parameters (`m = 64 MiB`, `t = 3`, `p = 1`).
    pub const fn high_security() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl Default for Argon2idParams {
    fn default() -> Self {
        Self::owasp_interactive()
    }
}

/// Derive a 256-bit key-encryption key from `passphrase` and `salt` via `Argon2id` v0x13.
pub fn derive_key_argon2id(
    passphrase: &[u8],
    salt: &[u8],
    params: Argon2idParams,
) -> KemResult<Zeroizing<[u8; 32]>> {
    if passphrase.is_empty() {
        return Err(KemError::KeyDerivation(
            "keyfile passphrase must be non-empty".to_string(),
        ));
    }
    if salt.len() < 8 {
        return Err(KemError::KeyDerivation(
            "keyfile salt must be at least 8 bytes".to_string(),
        ));
    }
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|e| KemError::KeyDerivation(format!("Argon2id params invalid: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|e| KemError::KeyDerivation(format!("Argon2id KDF failed: {e}")))?;
    Ok(key)
}

/// Seal secret seed/keyfile bytes at rest with `Argon2id` + `AES-256-GCM`.
///
/// Output format: `magic_prefix || salt[16] || nonce[12] || ciphertext_with_tag`.
pub fn seal_keyfile_argon2id<R: CryptoRng + RngCore>(
    rng: &mut R,
    passphrase: &[u8],
    magic_prefix: &[u8],
    aad: &[u8],
    params: Argon2idParams,
    plaintext_secret: &[u8],
) -> KemResult<Vec<u8>> {
    let mut salt = [0u8; KEYFILE_SALT_LEN];
    rng.fill_bytes(&mut salt);
    let kek = derive_key_argon2id(passphrase, &salt, params)?;
    let (nonce, ct) = seal_aes256gcm_with_key(rng, &kek, aad, plaintext_secret)?;

    let mut out =
        Vec::with_capacity(magic_prefix.len() + KEYFILE_SALT_LEN + AES_GCM_NONCE_LEN + ct.len());
    out.extend_from_slice(magic_prefix);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open an encrypted keyfile blob produced by [`seal_keyfile_argon2id`].
pub fn open_keyfile_argon2id(
    passphrase: &[u8],
    magic_prefix: &[u8],
    aad: &[u8],
    params: Argon2idParams,
    blob: &[u8],
) -> KemResult<Zeroizing<Vec<u8>>> {
    let header_len = magic_prefix.len() + KEYFILE_SALT_LEN + AES_GCM_NONCE_LEN;
    if blob.len() < header_len + AES_GCM_TAG_LEN || !blob.starts_with(magic_prefix) {
        return Err(KemError::SymmetricCipher(
            "invalid encrypted keyfile header or length".to_string(),
        ));
    }
    let salt_start = magic_prefix.len();
    let nonce_start = salt_start + KEYFILE_SALT_LEN;
    let salt = &blob[salt_start..nonce_start];
    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    nonce.copy_from_slice(&blob[nonce_start..header_len]);
    let ct = &blob[header_len..];

    let kek = derive_key_argon2id(passphrase, salt, params)?;
    open_aes256gcm_with_key(&kek, &nonce, aad, ct)
}

/// Open an encrypted keyfile blob using a caller-derived 256-bit key (e.g. legacy KDF dual-read).
///
/// Expects layout: `magic_prefix || salt[16] || nonce[12] || ciphertext_with_tag`.
pub fn open_keyfile_with_derived_key(
    magic_prefix: &[u8],
    aad: &[u8],
    key_32: &[u8; 32],
    blob: &[u8],
) -> KemResult<Zeroizing<Vec<u8>>> {
    let header_len = magic_prefix.len() + KEYFILE_SALT_LEN + AES_GCM_NONCE_LEN;
    if blob.len() < header_len + AES_GCM_TAG_LEN || !blob.starts_with(magic_prefix) {
        return Err(KemError::SymmetricCipher(
            "invalid encrypted keyfile header or length".to_string(),
        ));
    }
    let nonce_start = magic_prefix.len() + KEYFILE_SALT_LEN;
    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    nonce.copy_from_slice(&blob[nonce_start..header_len]);
    let ct = &blob[header_len..];
    open_aes256gcm_with_key(key_32, &nonce, aad, ct)
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn keyfile_argon2id_seal_open_and_tamper_rejection() {
        let secret = b"{\"sig_seed\":\"deadbeef\",\"kem_seed\":\"cafebabe\"}";
        let params = Argon2idParams::owasp_interactive();
        let blob = seal_keyfile_argon2id(
            &mut OsRng,
            b"correct-horse-battery-staple",
            b"RQKF\x02",
            b"therq.io/keyfile/v2",
            params,
            secret,
        )
        .unwrap();

        assert!(blob.starts_with(b"RQKF\x02"));
        let opened = open_keyfile_argon2id(
            b"correct-horse-battery-staple",
            b"RQKF\x02",
            b"therq.io/keyfile/v2",
            params,
            &blob,
        )
        .unwrap();
        assert_eq!(opened.as_slice(), secret);

        // Wrong passphrase, wrong AAD, wrong magic, or bit flip must all fail closed.
        assert!(open_keyfile_argon2id(
            b"wrong-passphrase",
            b"RQKF\x02",
            b"therq.io/keyfile/v2",
            params,
            &blob
        )
        .is_err());
        assert!(open_keyfile_argon2id(
            b"correct-horse-battery-staple",
            b"RQKF\x02",
            b"other-aad",
            params,
            &blob
        )
        .is_err());
        assert!(open_keyfile_argon2id(
            b"correct-horse-battery-staple",
            b"RQKF\x01",
            b"therq.io/keyfile/v2",
            params,
            &blob
        )
        .is_err());

        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(open_keyfile_argon2id(
            b"correct-horse-battery-staple",
            b"RQKF\x02",
            b"therq.io/keyfile/v2",
            params,
            &tampered
        )
        .is_err());
    }
}
