//! `aead_wrap::open_with_key` with arbitrary associated data and sealed input, including every
//! length from 0 to 100 (the 40-byte overhead edge sits at 39, 40 and 41). Never panic, and an
//! accepted input must give a plaintext of exactly `len - 40` bytes.
//!
//! Input layout: `ad_len(1) ad sealed(rest)`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_kem::aead_wrap::{open_with_key, SEAL_WITH_KEY_OVERHEAD};
use std::sync::Once;

const KEY: [u8; 32] = [0x42; 32];

fn check(ad: &[u8], sealed: &[u8]) {
    match open_with_key(&KEY, ad, sealed) {
        Ok(pt) => assert_eq!(pt.len(), sealed.len() - SEAL_WITH_KEY_OVERHEAD),
        Err(_) => {}
    }
}

fn sweep() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let bytes: Vec<u8> = (0..=255u8).collect();
        for len in 0..=100usize {
            check(b"", &bytes[..len]);
            check(b"ad", &bytes[..len]);
            check(&bytes[..len], &bytes[..40.min(len)]);
        }
    });
}

fuzz_target!(|data: &[u8]| {
    sweep();
    let Some((&ad_len, rest)) = data.split_first() else {
        return;
    };
    let (ad, sealed) = rest.split_at((ad_len as usize).min(rest.len()));
    check(ad, sealed);
});
