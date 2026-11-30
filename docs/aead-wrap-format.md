# `aead-wrap` formats: what the bytes are, and which carry a version

This page covers the three things `aead-wrap` writes: a sealed box to an ML-KEM
or hybrid v1 key (since 0.3.1), a sealed box to an X-Wing key, and the raw
`seal_with_key` output (both since 0.3.3). The first question it answers is the
one that prompted it: does the output carry a format version?

**Answer (checked against 0.3.1, rechecked for 0.3.3): no, for any of them.** A
sealed box has no format or version tag, and `seal_with_key` output has no
header of any kind. Nothing in the bytes says which version of the `aead-wrap`
construction made them.

## `seal_with_key` output: nothing but the nonce, the ciphertext and the tag

`seal_with_key(key, ad, plaintext, rng)` seals with XChaCha20-Poly1305 under the
32-byte `key` as given (no KEM, no derivation) and a random 24-byte nonce. The
output is exactly:

```text
nonce (24 random bytes) ‖ ciphertext (same length as the plaintext) ‖ tag (16)
```

- **Length is `plaintext.len() + 40`.** There is no header, magic number,
  version, length field or padding. The first byte of the output is the first
  byte of the nonce.
- **The associated data is authenticated and never stored.** Both sides pass
  the same `ad` (a constant label such as `aethel-owner/store/v1` costs nothing
  on disk and binds the bytes to their purpose). The nonce is the only
  plaintext in the output, and it is random by construction.
- **Every byte is random or ciphertext.** That is the point of leaving out a
  header: a file made this way is indistinguishable from random bytes to anyone
  without the key. The cost is the same as for sealed boxes below: a format
  version cannot be read from the bytes. A reader tries the key it expects, and
  a future version that changes the layout has to use a different key label or
  `ad`.
- **Opening has one failure.** `open_with_key(key, ad, sealed)` returns the same
  `KemError::SymmetricCipher` for the wrong key, the wrong `ad`, any flipped bit
  in the nonce, body or tag, and an input shorter than 40 bytes. The error does
  not say which.
- **Nonce.** 24 random bytes from the caller's RNG, drawn once per call. At 192
  bits, random nonces are safe for any practical number of messages under one
  key. The key is never derived or checked: pass a uniformly random or properly
  derived 256-bit key, not a passphrase.

## What a sealed box is on the wire

`aead_wrap::SealedBox` has no binary encoding (`to_bytes`/`from_bytes`). Its
only encoding is the JSON object from `SealedBox::to_json` (serde), with
exactly five fields:

| Field | Content | Tags anything? |
|---|---|---|
| `kem_algorithm` | `KemAlgorithm`, e.g. `"ml_kem768"`, `"hybrid_x25519_ml_kem768"`, `"x_wing"` | Names the KEM, not the box format |
| `suite` | `"xchacha20-poly1305"` or `"chacha20-poly1305"` | Names the AEAD, not the box format |
| `kem_ct` | base64url KEM ciphertext: 1088 bytes (ML-KEM-768), 1120 (hybrid v1, `x25519 ‖ mlkem`, no tag byte) or 1120 (X-Wing, `ct_M ‖ ct_X`, ML-KEM first) | No |
| `nonce` | base64url, 24 or 12 bytes | No |
| `ciphertext` | base64url body followed by the 16-byte Poly1305 tag | No |

There is no `version` field, and no version byte in front of `kem_ct` or
`ciphertext`.

## X-Wing boxes

`seal_xwing` / `open_xwing` are the hybrid v1 pair for the X-Wing KEM
(`draft-connolly-cfrg-xwing-kem`, `KemAlgorithm::XWing`):

1. `XWingKeypair::encapsulate` to the recipient's 1216-byte public key gives the
   1120-byte `kem_ct` and a 32-byte shared secret.
2. `derive_aead_key(ss, KemAlgorithm::XWing, context)` gives the AEAD key:
   `HKDF-SHA256(ikm = ss, salt = none, info = "pqc-kem-aead-wrap-v1" ‖ 0x00 ‖
   "X-Wing" ‖ 0x00 ‖ context)`.
3. The AEAD seals the plaintext with authenticated data `kem_ct ‖ aad`, exactly
   as for the other KEMs.

X-Wing and hybrid v1 ciphertexts are both 1120 bytes, so length alone does not
tell the boxes apart. What keeps them apart is `kem_algorithm` (checked first,
before any cryptography) and, if that label is rewritten, the key derivation:
the `"X-Wing"` and `"X25519+ML-KEM-768"` labels give different keys for any
secret, and the two KEMs give different secrets for any ciphertext. An X-Wing
box therefore never opens with `open_hybrid`, and a hybrid box never with
`open_xwing`; `tests/aead_wrap_tests.rs` checks both directions with each
function's own box as the control.

## Where the version does live

The construction version is the HKDF label `AEAD_WRAP_INFO_V1 =
"pqc-kem-aead-wrap-v1"`, which goes into the key derivation, not into the
output. A box made under a future `-v2` derivation would look the same on the
wire as a v1 box. A v1 reader would derive a different key, and the box would
fail to open with the uniform `KemError::SymmetricCipher`, the same error as
tampering. So a version mismatch is safe (it can't decrypt to the wrong
plaintext) but it can't be told apart from a corrupted box.

Two more facts matter for adding a tag later:

- `SealedBox` doesn't use `#[serde(deny_unknown_fields)]`. A 0.3.x reader
  ignores a field it doesn't know, so a `version` field added later would be
  skipped by old readers, not refused.
- `kem_algorithm` and `suite` are already explicit, so a new KEM or AEAD can
  be added without a version tag. A tag is only needed to change the
  derivation, the AAD layout (`kem_ct ‖ aad`) or the field set.

Both facts are pinned by tests in `tests/aead_wrap_tests.rs`:
`sealed_box_json_has_exactly_five_fields_and_no_version` and
`sealed_box_reader_ignores_an_unknown_version_field`.

## Test vectors

Two files under `tests/vectors/` pin the bytes, so another implementation can
match them without reading this crate:

- **`aead_wrap_v1.json`**: `derive_aead_key` (HKDF-SHA256 with the label above),
  for ML-KEM-768 and hybrid v1.
- **`aead_wrap_seal_v1.json`**: fixed-randomness vectors for the two seals, and
  the `X-Wing` derivation.
  - `seal_with_key`: `key`, `nonce` (the RNG's only output), `ad` and
    `plaintext` in, `sealed = nonce ‖ ciphertext ‖ tag` out. Computed with
    libsodium (`crypto_aead_xchacha20poly1305_ietf`), including an empty
    plaintext (40 bytes out) and an empty `ad`.
  - `seal_xwing`: `recipient_seed` (the X-Wing decapsulation key seed), `rng`
    (the bytes the RNG yields, in order: `m` (32) and `ek_X` (32), which are the
    draft's `eseed`, then the AEAD nonce), `suite`, `context`, `aad`,
    `plaintext`, and out: `kem_ct`, `nonce`, `ciphertext` (body ‖ tag) and the
    `box` JSON object (padded base64url) that `SealedBox::to_json` writes. The KEM
    material (`kem_ct` and `shared_secret`) is the X-Wing draft's own published
    vector, so the encapsulation is not this crate's output; the key is
    HKDF-SHA256 from Python's standard library; the AEAD is libsodium for
    XChaCha20-Poly1305 and the `cryptography` package for ChaCha20-Poly1305. One
    vector per suite at least.
  - `derive_aead_key_xwing`: `ss`, `context` and the 32-byte key.

`tests/vectors/regenerate-aead-wrap-seal-vectors.py` rebuilds
`aead_wrap_seal_v1.json` byte for byte (it needs PyNaCl and `cryptography`).
The vectors are frozen: a change to a value means the wire bytes changed, which
needs a new label, not a new vector file.

The Rust tests that read them are `seal_with_key_matches_independent_vectors`,
`seal_xwing_matches_independent_vectors` and
`derive_aead_key_matches_independent_xwing_vectors`.

## What 0.3.3 does about versioning

Nothing on the wire for existing boxes. Adding a version tag changes the bytes
of every sealed box, which is a wire change, and 0.3.3 makes none: it adds the
X-Wing pair and `seal_with_key`, and leaves every ML-KEM and hybrid v1 box
byte-for-byte as before. A version tag for `SealedBox` is left for 0.4.0: add a
`version` field, decide whether a reader refuses a box without one, and consider
`deny_unknown_fields` at the same time. `seal_with_key` output will not get one
at all, by design.
