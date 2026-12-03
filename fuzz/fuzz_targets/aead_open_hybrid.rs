//! `aead_wrap::open_hybrid` with an arbitrary `SealedBox`, against a fixed keypair derived from constant seeds.
//! Never panic; every input is an error or a plaintext. The sealed box is built from the
//! fuzz bytes, and a one-time sweep covers the length edges around the 1120-byte KEM
//! ciphertext (profile v1 and X-Wing both use 1120), the nonce lengths and the 16-byte tag.
//!
//! Input layout: `flags(1) kem_ct_len(2, LE) kem_ct nonce_len(1) nonce ctx_len(1) ctx
//! aad_len(1) aad ciphertext(rest)`. flags bits 0-1 pick the box's `kem_algorithm`
//! (0 ML-KEM-768, 1 hybrid, 2 and 3 X-Wing), bit 2 picks the suite.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_kem::aead_wrap::{open_hybrid, AeadSuite, SealedBox};
use pqc_kem::KemAlgorithm;
use pqc_kem::HybridKemKeypair;
use std::sync::{Once, OnceLock};

fn keypair() -> &'static HybridKemKeypair {
    static KP: OnceLock<HybridKemKeypair> = OnceLock::new();
    KP.get_or_init(|| HybridKemKeypair::from_secret_key_bytes(&[0x11; 32], &[0x22; 64]).unwrap())
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> &'a [u8] {
    let n = n.min(data.len());
    let (head, tail) = data.split_at(n);
    *data = tail;
    head
}

fn run(sealed: &SealedBox, ctx: &[u8], aad: &[u8]) {
    let _ = open_hybrid(keypair(), sealed, ctx, aad);
}

fn sweep() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let fill: Vec<u8> = (0..3000usize).map(|i| (i * 7 + 1) as u8).collect();
        for algorithm in [KemAlgorithm::XWing, KemAlgorithm::HybridX25519MlKem768] {
            for suite in [AeadSuite::XChaCha20Poly1305, AeadSuite::ChaCha20Poly1305] {
                for ct_len in [0usize, 1, 1087, 1088, 1119, 1120, 1121, 2240] {
                    for nonce_len in [0usize, 11, 12, 13, 23, 24, 25] {
                        for body_len in [0usize, 15, 16, 17, 40] {
                            let sealed = SealedBox {
                                kem_algorithm: algorithm,
                                suite,
                                kem_ct: fill[..ct_len].to_vec(),
                                nonce: fill[..nonce_len].to_vec(),
                                ciphertext: fill[..body_len].to_vec(),
                            };
                            run(&sealed, b"", b"");
                        }
                    }
                }
            }
        }
    });
}

fuzz_target!(|data: &[u8]| {
    sweep();
    let mut rest = data;
    let flags = take(&mut rest, 1).first().copied().unwrap_or(0);
    let ct_len = {
        let b = take(&mut rest, 2);
        if b.len() < 2 { return; }
        u16::from_le_bytes([b[0], b[1]]) as usize
    };
    let kem_ct = take(&mut rest, ct_len).to_vec();
    let nonce_len = take(&mut rest, 1).first().copied().unwrap_or(0) as usize;
    let nonce = take(&mut rest, nonce_len).to_vec();
    let ctx_len = take(&mut rest, 1).first().copied().unwrap_or(0) as usize;
    let ctx = take(&mut rest, ctx_len);
    let aad_len = take(&mut rest, 1).first().copied().unwrap_or(0) as usize;
    let aad = take(&mut rest, aad_len);

    let kem_algorithm = match flags & 3 {
        0 => KemAlgorithm::MlKem768,
        1 => KemAlgorithm::HybridX25519MlKem768,
        _ => KemAlgorithm::XWing,
    };
    let suite = if flags & 4 == 0 {
        AeadSuite::XChaCha20Poly1305
    } else {
        AeadSuite::ChaCha20Poly1305
    };
    let sealed = SealedBox {
        kem_algorithm,
        suite,
        kem_ct,
        nonce,
        ciphertext: rest.to_vec(),
    };
    run(&sealed, ctx, aad);
});
