//! `XWingCiphertext::from_bytes`, then `XWingKeypair::decapsulate` under a fixed keypair
//! derived from a constant seed. Never panic. A 1120-byte input must decode and round-trip;
//! every other length must be rejected.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_kem::fips203::xwing::XWingCiphertext;
use pqc_kem::XWingKeypair;
use std::sync::OnceLock;

fn keypair() -> &'static XWingKeypair {
    static KP: OnceLock<XWingKeypair> = OnceLock::new();
    KP.get_or_init(|| XWingKeypair::from_seed(&[0x33; 32]))
}

fuzz_target!(|data: &[u8]| {
    match XWingCiphertext::from_bytes(data) {
        Ok(ct) => {
            assert_eq!(data.len(), XWingCiphertext::BYTES);
            assert_eq!(ct.to_bytes(), data);
            let _ = keypair().decapsulate(&ct);
        }
        Err(_) => assert_ne!(data.len(), XWingCiphertext::BYTES),
    }
});
