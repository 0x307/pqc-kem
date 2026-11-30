# Security Policy

## Reporting a vulnerability

Email **security@0x307.com**. This address is monitored and routes to a human — not a
mailing list nobody reads.

Please do not open a public GitHub issue for a suspected vulnerability. Include as much
detail as you can: affected version, reproduction steps, and impact if known.

## Response window

Reports are acknowledged within **5 business days**. This is a best-effort
project with a single maintainer and no on-call rotation — see
[`STABILITY.md`](./STABILITY.md) for the full support posture. The response window above is
the one committed number in that posture; everything else is best-effort.

## Supported versions

This project ships `0.x`. Security fixes land on the latest published minor version. Older
`0.x` minors are not backported to, consistent with the stated stability policy.

## Dependency scanning

Dependencies are scanned with [`cargo-deny`](https://embarkstudios.github.io/cargo-deny/)
against the [`deny.toml`](./deny.toml) in this repo — advisories, licenses, bans, and
sources. It runs on every push to `main`, on pull requests, and on a weekly schedule
(Mondays 06:00 UTC), and a failure files a tracking issue rather than only turning a run
red. To reproduce locally:

```
cargo deny --config deny.toml check
```

`deny.toml` sets `all-features = true` on purpose. It scans the **full opt-in surface**,
not just the default build: a feature you *can* enable is one whose advisories you should
know about *before* you enable it, not after.

### Advisory history: the `mceliece`/`bike`-reachable PQClean advisories (resolved in 0.3.0)

Prior to 0.3.0, `cargo deny check` was expected to fail: three transitively-reachable
crates (`pqcrypto-traits`, `pqcrypto-internals`, `pqcrypto-classicmceliece`), pulled in
only by the non-default, never-implemented `mceliece` feature, carried `unmaintained`
advisories because the upstream [PQClean](https://github.com/PQClean/PQClean) project (the
C implementations behind the `pqcrypto-*` crate family) was
[being archived in or after July 2026](https://github.com/PQClean/PQClean/issues/604)
([announcement](https://github.com/rustpq/pqcrypto/issues/97)). That was a recorded
accept-and-document decision (P1-06, 2026-08-24; applied 2026-08-25, P2-07):
`advisories.ignore` in `deny.toml` stayed empty on purpose, and the three RUSTSEC IDs were
listed here with rationale instead of suppressed.

**0.3.0 (WP1, feature-surface hygiene) removed the root cause**, not just the symptom: the
`bike` and `mceliece` features and their `src/bike`/`src/mceliece` modules — each a
permanent `compile_error!` stub that never had a working implementation — were deleted
entirely, along with the `pqcrypto-classicmceliece` and `pqcrypto-traits` dependencies. As
of 0.3.0, none of the three advisories above are reachable through any configuration of
this crate, `--all-features` included. `cargo deny check` is expected to pass all four
checks (advisories, bans, licenses, sources) and is treated as a hard-fail CI gate going
forward — see `.github/workflows/cargo-deny.yml`.

(`hqc` moved off the `pqcrypto-*` family to `liboqs`/the `oqs` crate in 0.2.0, for an
unrelated reason — a correctness/panic-safety defect in `pqcrypto-hqc`'s `decapsulate()`,
documented in `CHANGELOG.md` and `src/hqc/mod.rs` module docs — and was already unaffected
by the advisories above.)

### Advisory history: RUSTSEC-2026-0620, `curve25519-dalek` AVX-512 (resolved in 0.3.3-rc.1)

`cargo deny` failed on `main` with RUSTSEC-2026-0620, a scalar-multiplication bug in
`curve25519-dalek`'s AVX-512 backend (fixed in 5.1.0). It was reported twice: for
`curve25519-dalek` 4.1.3, reached through `x25519-dalek` 2.0.1 (this crate's X25519), and for
5.0.0, reached through `x25519-dalek` 3.0.0 in the dev-only `x-wing` interop test. 0.3.3-rc.1
requires `x25519-dalek` 3, so both resolve to `curve25519-dalek` 5.1.0 and `advisories.ignore` is
still empty. Exposure was narrow in any case: only builds that opt into the AVX-512 backend were
affected, and X25519 uses x-only multiplication, which the advisory says is unaffected. The
fix changes no output: the RFC 7748 vectors (including the 1,000,000-iteration one), the hybrid
v1 vectors and the X-Wing draft vectors pass unchanged.

**If a new advisory appears:** record the decision (resolved, accepted, or blocking) in a
new section here, following the same shape as this one — don't silently add to
`advisories.ignore`.
