//! `HybridKemCiphertext::from_bytes` or `from_json`, then `HybridKemKeypair::decapsulate`
//! under a fixed keypair derived from constant seeds. Never panic.
//!
//! Input layout: `mode(1) payload(rest)`. Even mode: the payload is the canonical 1120-byte
//! encoding. Odd mode: the payload is the JSON wire form. Anything that parses is also run
//! through `to_bytes`, whose round trip must agree for a 1120-byte input.
//!
//! Hybrid v1 ciphertexts are malleable by design (SECURITY.md, "Known limitation"); this
//! target does not assert anything about that.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_kem::{HybridKemCiphertext, HybridKemKeypair};
use std::sync::OnceLock;

fn keypair() -> &'static HybridKemKeypair {
    static KP: OnceLock<HybridKemKeypair> = OnceLock::new();
    KP.get_or_init(|| HybridKemKeypair::from_secret_key_bytes(&[0x11; 32], &[0x22; 64]).unwrap())
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, payload)) = data.split_first() else {
        return;
    };
    let ct = if mode & 1 == 0 {
        match HybridKemCiphertext::from_bytes(payload) {
            Ok(ct) => {
                assert_eq!(payload.len(), HybridKemCiphertext::BYTES);
                assert_eq!(ct.to_bytes().expect("canonical bytes re-encode"), payload);
                ct
            }
            Err(_) => return,
        }
    } else {
        let Ok(text) = core::str::from_utf8(payload) else {
            return;
        };
        match HybridKemCiphertext::from_json(text) {
            Ok(ct) => ct,
            Err(_) => return,
        }
    };
    let _ = ct.to_bytes();
    let _ = keypair().decapsulate(&ct);
});
