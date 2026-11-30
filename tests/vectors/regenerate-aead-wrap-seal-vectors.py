"""Regenerate tests/vectors/aead_wrap_seal_v1.json: python -I regenerate-aead-wrap-seal-vectors.py
(needs PyNaCl and cryptography). Uses libsodium (PyNaCl), `cryptography`
and the standard library only. Shares no code with pqc-kem. The X-Wing KEM material
(public key, ciphertext, shared secret) comes from the draft's own published vectors in
tests/vectors/xwing/xwing.json, not from this crate's output."""
import base64, hashlib, hmac, json, os
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt as xenc
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

HERE = os.path.dirname(os.path.abspath(__file__))
draft = json.load(open(os.path.join(HERE, 'xwing', 'xwing.json'), encoding='utf-8'))


def b64u(b):
    return base64.urlsafe_b64encode(b).decode()  # padded, as the crate writes it


def hkdf_sha256(ikm, info, n=32):
    prk = hmac.new(b'\x00' * 32, ikm, hashlib.sha256).digest()
    t, out, i = b'', b'', 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]


def aead_key(ss, alg, ctx):
    return hkdf_sha256(ss, b'pqc-kem-aead-wrap-v1\x00' + alg.encode() + b'\x00' + ctx)


# ---- seal_with_key ----
key = bytes(range(32))
nonce = bytes(range(0x40, 0x58))
swk = []
for d, ad, pt in [
    ('store label as AD, text plaintext', b'aethel-owner/store/v1', b'owner store plaintext, fixed-randomness vector'),
    ('empty plaintext, 40 bytes out', b'aethel-owner/keyslot/v1', b''),
    ('empty AD, 64 binary bytes', b'', bytes(range(255, 255 - 64, -1))),
]:
    out = nonce + xenc(pt, ad, nonce, key)
    assert len(out) == len(pt) + 40
    swk.append(dict(description=d, key=key.hex(), nonce=nonce.hex(), ad=ad.hex(), plaintext=pt.hex(), sealed=out.hex()))

# ---- seal_xwing ----
ctx = b'aethel-test/xwing-seal/v1'
aad = b'header: v1'
xw = []
cases = [
    (0, 'xchacha20-poly1305', 'draft vector 0, XChaCha20-Poly1305', b'a payload for the X-Wing recipient'),
    (1, 'chacha20-poly1305', 'draft vector 1, ChaCha20-Poly1305', b''),
    (2, 'xchacha20-poly1305', 'draft vector 2, XChaCha20-Poly1305, 300 bytes', bytes(i % 251 for i in range(300))),
]
derive = []
for idx, suite, desc, pt in cases:
    v = draft[idx]
    eseed = bytes.fromhex(v['eseed'])
    ss = bytes.fromhex(v['ss'])
    n = bytes(range(0x60, 0x60 + (24 if suite.startswith('x') else 12)))
    k = aead_key(ss, 'X-Wing', ctx)
    kem_ct = bytes.fromhex(v['ct'])
    internal_aad = kem_ct + aad
    if suite.startswith('x'):
        body_tag = xenc(pt, internal_aad, n, k)
    else:
        body_tag = ChaCha20Poly1305(k).encrypt(n, pt, internal_aad)
    assert len(body_tag) == len(pt) + 16
    xw.append(dict(
        description=desc,
        recipient_seed=v['seed'],
        rng=(eseed + n).hex(),
        suite=suite,
        context=ctx.hex(), aad=aad.hex(), plaintext=pt.hex(),
        shared_secret=v['ss'], aead_key=k.hex(),
        box=dict(kem_algorithm='x_wing', suite=suite, kem_ct=b64u(kem_ct), nonce=b64u(n), ciphertext=b64u(body_tag)),
        kem_ct=kem_ct.hex(), nonce=n.hex(), ciphertext=body_tag.hex(),
    ))
    derive.append(dict(ss=v['ss'], kem_algorithm='X-Wing', context=ctx.hex(), key=k.hex()))

doc = dict(
    description='Known-answer vectors for pqc_kem::aead_wrap::seal_with_key and seal_xwing, with fixed randomness.',
    provenance=('seal_with_key: computed with libsodium (PyNaCl crypto_aead_xchacha20poly1305_ietf), sharing no code with this crate. '
                'seal_xwing: the KEM material (recipient seed, encapsulation randomness eseed = m || ek_X, ciphertext, shared secret) is copied from '
                'the X-Wing draft-10 published vectors in tests/vectors/xwing/xwing.json; the key is HKDF-SHA256 from the Python standard library, '
                'and the AEAD is libsodium (XChaCha20-Poly1305) or the `cryptography` package (ChaCha20-Poly1305). Generated once and frozen: '
                'a change to these values means the wire bytes changed.'),
    encoding='all byte fields are lowercase hex; box is the SealedBox JSON object, whose byte fields are padded base64url',
    seal_with_key=dict(
        layout='nonce (24) || ciphertext || tag (16); no header, version or length; the AD is authenticated and not stored',
        randomness='the RNG supplies exactly the 24 nonce bytes',
        vectors=swk),
    seal_xwing=dict(
        layout='SealedBox JSON; AEAD key = HKDF-SHA256(ikm = ss, salt = none, info = "pqc-kem-aead-wrap-v1" 00 "X-Wing" 00 context); authenticated data = kem_ct || aad',
        randomness='the RNG supplies, in order: m (32), ek_X (32) for the X-Wing encapsulation (the draft eseed), then the AEAD nonce (24 for XChaCha20, 12 for ChaCha20)',
        vectors=xw),
    derive_aead_key_xwing=derive,
)
with open(os.path.join(HERE, 'aead_wrap_seal_v1.json'), 'w', encoding='utf-8', newline='\n') as f:
    json.dump(doc, f, indent=2)
    f.write('\n')
print('ok', len(swk), len(xw))
