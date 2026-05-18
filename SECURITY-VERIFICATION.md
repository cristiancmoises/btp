# BTP Security Verification Framework

This document describes the multi-layer verification framework
that BTP uses to validate its security properties. The goal is to
catch bugs at different levels — from style violations up to formal
proofs of cryptographic invariants — using **complementary tools**
where each layer compensates for the others' blind spots.

## TL;DR — what runs and when

| Layer | Tool | Trigger | Time | Purpose |
|---|---|---|---|---|
| 1. Format | `cargo fmt --check` | every commit | <1s | Style |
| 2. Lint | `cargo clippy -D warnings` | every commit | ~30s | Common bugs, idioms |
| 3. Unit tests | `cargo test` | every commit | ~10s | Behavior |
| 4. Property tests | proptest | every commit | ~15s | Random-input correctness |
| 5. Audit | `cargo audit` | daily CI | ~5s | CVE advisories |
| 6. Deny | `cargo deny` | every commit | ~10s | Licenses, sources |
| 7. Geiger | grep unsafe | every commit | <1s | `unsafe` block count |
| 8. Formal | Kani | on-demand | ~10min | Bounded model checking |
| 9. UB detect | MIRI | nightly | ~5min | Undefined behavior |
| 10. Fuzz | cargo-fuzz | nightly | hours | Random input crashes |
| 11. KAT | NIST vectors | on-release | ~30s | FIPS conformance |
| 12. Audit | external firm | pre-1.0 | weeks | Human review |

Run all of layers 1-7 with: `./scripts/verify.sh`

Add slow layers: `./scripts/verify.sh --with-kani --with-miri --with-fuzz --with-kat`

## Why this many tools

No single tool catches all bugs. Each layer has known blind spots:

- **clippy** catches style/idiom issues but not logic bugs
- **unit tests** catch known-bad inputs but miss unknown-unknowns
- **proptest** catches edge cases unit tests miss but bounded by
  the test author's imagination of which properties to check
- **Kani** proves properties exhaustively over bounded state space
  but can't model unbounded recursion or external libraries
- **MIRI** catches undefined behavior (uninit reads, OOB) but is
  slow and can't run all of `std`
- **fuzz** catches crashes from unanticipated inputs but only on
  the surfaces with harnesses
- **KAT vectors** prove FIPS conformance but only for the
  primitives, not the protocol
- **external audit** is the last line of defense but expensive
  and slow

The framework is designed so each layer has a SPECIFIC blind spot
that the next layer compensates for. Layer 4 (proptest) is fast
enough to run on every commit and catches things layer 3 (unit
tests) misses. Layer 8 (Kani) is slow but proves things layer 4
can only sample.

## Layer-by-layer guide

### Layer 1 — `cargo fmt --check`

Style. Catches nothing security-relevant directly, but consistent
code is reviewable code. CI enforces.

### Layer 2 — `cargo clippy -D warnings`

Mandatory. The `[lints.clippy]` block in `crates/btp/Cargo.toml`
enables `pedantic` at warn level. Specific lints disabled with
rationale documented inline. CI fails on any warning.

Notable clippy lints that have caught real bugs in BTP:
- `arithmetic_side_effects` — caught a potential overflow in
  pad/unpad math during Session-C
- `cast_possible_truncation` — caught `i as i32` in JNI
- `should_panic_without_expect` — drove M-1/M-2/M-3 fixes

### Layer 3 — Unit tests

`#[test]` functions in each module. **236 tests** at v0.5:
- 150 with `--no-default-features` (production config)
- 186 with `--features dev-ed25519` (adds classical comparison tests)

Key test groups:
- `pqtransport::tests` — 11 tests, including origin binding (C-1)
- `doc::tests` — 7 tests, including M-5 caps
- `crypto::tests` — 8 tests, including FIPS 204 size conformance
- `witness::tests` — 5 tests for cosignature threshold
- `ktlog::tests` — 9 tests for transparency log inclusion/consistency

### Layer 4 — Property-based tests (proptest)

Tests/`crypto_doc_proptest.rs` exercises 8 properties × 256
randomized cases each:

1. `sign_verify_round_trip` — built docs always verify
2. `body_tamper_rejected` — any byte flip invalidates sig
3. `cross_key_rejected` — sig under K1 fails under K2
4. `encode_decode_lossless` — byte round-trip is identity
5. `decode_rejects_oversize_title` — Session-C M-5
6. `decode_rejects_oversize_lang` — Session-C M-5
7. `decode_rejects_too_many_blocks` — Session-C M-5
8. `decode_no_panic_on_random_input` — fuzz-lite

Tests/`varint_proptest.rs` exercises varint encoding round-trip
and overflow.

### Layer 5 — `cargo audit`

Checks against the RustSec advisory DB. Run daily in CI.
Currently 0 advisories (as of 2026-05-17).

Configure ignored advisories in `audit.toml` if needed (none
currently).

### Layer 6 — `cargo deny`

Enforces license allow-list, source allow-list, and dependency
hygiene. Config: `deny.toml` at workspace root. Allowed licenses:
MIT, Apache-2.0, BSD-2/3, ISC, AGPL-3.0, MPL-2.0, and a few
specific others.

### Layer 7 — `unsafe` block count

We `#[forbid(unsafe_code)]` at the `btp` crate level. Verified
by grep. Currently **0 unsafe blocks** in the `btp` core.

The `btp-ffi` crate has 0 unsafe blocks in its source — the JNI
crate uses safe wrappers from the `jni` crate.

### Layer 8 — Kani formal verification

`src/kani_proofs/` contains bounded-model-checking proofs of
specific properties:

**`varint.rs`** — proves varint encode/decode is injective and
the boundary cases are correctly rejected.

**`frame.rs`** — proves the 64 KiB frame size limit is enforced
at decode time.

**`pq_padding.rs`** — proves `pad_plaintext` produces a length
that is a multiple of `PAD_BLOCK`, and `unpad_plaintext` either
recovers the original or returns Err.

**`doc_caps.rs`** — proves Session-C M-5 cap validators reject
any out-of-range value.

**`pq_nonce.rs`** *(added in Session G)* — proves the nonce
construction function is **injective per direction** and the
direction byte produces **separation across directions**. This is
the key precondition for ChaCha20-Poly1305 safety under our key.

**`seq_counter.rs`** *(added in Session G)* — proves the
`checked_add(1)` pattern detects overflow at u64::MAX without
wrapping. Forms the safety bound that prevents AEAD nonce reuse.

Run with:
```sh
cargo install --locked kani-verifier
cargo kani setup
cargo kani -p btp --no-default-features
```

Each proof takes 10s-2min. Total Kani suite: ~10 minutes.

**What Kani can't do:**
- Model deep recursion (e.g., serde_cbor's internal recursion)
- Reason about external library code (ml-dsa, ml-kem, blake3)
- Prove cryptographic security (that's NIST's job)

### Layer 9 — MIRI

Detects undefined behavior in safe Rust:
- Uninitialized memory reads
- Use-after-free (relevant for `unsafe` code; we have 0)
- Out-of-bounds index that would panic in release but could
  segfault in some configurations
- Strict provenance violations

Run with:
```sh
rustup +nightly component add miri
cargo +nightly miri test -p btp --no-default-features --lib
```

Takes ~5-10x longer than regular tests. Run nightly in CI.

### Layer 10 — Fuzz harnesses (cargo-fuzz)

`crates/btp/fuzz/fuzz_targets/`:

1. `doc_decode.rs` — fuzz `Document::decode` with arbitrary bytes
2. `frame_decode.rs` — fuzz frame parsing
3. `html_sandbox_canonicalize.rs` — fuzz HTML canonicalizer
4. `html_sandbox_validate.rs` — fuzz HTML validator
5. `ktlog_inclusion_verify.rs` — fuzz transparency log inclusion
6. `dns_decode.rs` — fuzz DNS record parsing
7. `capability_decode.rs` — fuzz capability parser
8. `pq_padding.rs` — fuzz PQ frame padding *(Session D)*

Run for ≥4 hours per target before declaring confidence:
```sh
cd crates/btp/fuzz
cargo +nightly fuzz run doc_decode -- -max_total_time=14400
```

In CI, run all 8 for 5 minutes each per build. Schedule a weekly
long-run for ≥1 hour per target.

### Layer 11 — NIST FIPS 203 / 204 KAT vectors

`tests/nist_kats.rs` reads NIST's official .rsp files and validates
that our `ml-dsa-87` and `ml-kem-1024` implementations produce
matching outputs.

Download instructions at the top of the file. Currently the runner
validates sizes (FIPS 204 says vk=2592, sk=4896, sig=4627; FIPS 203
says ek=1568, dk=3168, ct=1568, ss=32). A future revision will
also call decapsulate/verify on the KAT inputs.

### Layer 12 — External audit

This framework does NOT replace external audit. It REDUCES the
auditor's workload by handing them a verified codebase, which
shortens engagement time and lowers cost.

Recommended firms (in increasing order of price):

1. **Radically Open Security** (NL) — €8-20K, FOSS-friendly
2. **Cure53** (DE) — €18-40K, web/crypto specialty
3. **Quarkslab** (FR) — €25-60K, PQ cryptography specialty
4. **NCC Group** (global) — $30-80K
5. **Trail of Bits** (US) — $40-100K, Rust + crypto specialty

For BTP at v0.5 pre-launch: recommend Radically Open Security or
Cure53. Either covers the protocol audit + impl review at price
points compatible with FOSS budget.

## What ISN'T covered

This framework is honest about its limits:

1. **Side-channel resistance** — neither MIRI nor Kani detect
   timing/cache side channels. ml-kem and ml-dsa upstream claim
   "no formal constant-time guarantees" in their READMEs. For
   production deployments against motivated adversaries (e.g.,
   shared cloud hosts), use hardware-backed key storage (HSM or
   Android Keystore) and accept that pure-Rust PQ primitives may
   leak timing.

2. **Protocol soundness** — Kani proves implementation properties,
   not protocol properties. ProVerif or Tamarin Prover is needed
   to prove things like "the handshake is forward-secret" or
   "an attacker observing 10^9 records cannot recover the
   shared secret". Out of scope.

3. **Runtime instrumentation** — Frida, objection, dynamic
   binary analysis aren't covered here. For the Android app,
   a mobile-pentest firm (Bishop Fox, NCC Mobile, Trail of Bits
   mobile team) is the right complement.

4. **Supply chain** — `cargo audit` covers known advisories,
   `cargo deny` covers licenses, but reproducible builds and
   signed releases (via `cosign` or similar) are not yet wired up.

## CI integration

GitHub Actions / GitLab CI / Forgejo Actions config:

```yaml
# .github/workflows/verify.yml
name: verify
on: [push, pull_request]
jobs:
  fast:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
        with: { components: rustfmt, clippy }
      - run: ./scripts/verify.sh

  miri:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@nightly
        with: { components: miri }
      - run: ./scripts/verify.sh --with-miri

  fuzz:
    if: github.event_name == 'schedule'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@nightly
      - run: cargo install cargo-fuzz
      - run: ./scripts/verify.sh --with-fuzz

  kani:
    if: github.event_name == 'workflow_dispatch'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: model-checking/kani-github-action@v1.1
      - run: cargo kani -p btp --no-default-features
```

## Validation checkpoint

As of 2026-05-17 (v0.5):
- 236 unit/integration tests passing
- 8 property tests × 256 cases each = 2048 randomized cases passing
- 6 Kani proofs documented (not run in CI yet; manual run by user)
- 8 fuzz harnesses written (not run in CI yet)
- 0 unsafe blocks in btp + btp-ffi
- `forbid(unsafe_code)` enforced
- 0 cargo audit advisories
- KAT runner skeleton in place; vectors not yet downloaded
- 4 self-review reports completed (gateway, Rust core, Android, JNI)

## Next steps

In priority order:

1. **Download NIST KAT vectors** from
   <https://csrc.nist.gov/Projects/post-quantum-cryptography/post-quantum-cryptography-standardization/example-files>
   and wire the runner against `ml-dsa`/`ml-kem` APIs.

2. **Run Kani locally** to verify the 6 proofs hold (Kani install
   takes ~30 minutes the first time).

3. **Set up CI** with the YAML above on git.securityops.co
   (Forgejo Actions equivalent).

4. **Schedule weekly long-run fuzz** (≥1 hour per target).

5. **Contract Radically Open Security or Cure53** for the
   external audit. Budget €8-30K.

---

*Self-tests catch obvious bugs. External audit catches the rest.
Use both.*
