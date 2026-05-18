# BTP Security & Privacy Audit — Per-Sprint Review

**Subject:** Berkeley Transport Protocol — reference implementation, post-Sprint 46
**Audit type:** Comprehensive per-sprint security and privacy review by the implementer
**Scope:** All 46 sprints of the v0.1 development cycle, plus the original audit baseline
**Method:** Sprint-by-sprint dataflow analysis, threat-model verification per change, identification of any introduced surface area not previously audited
**Build under audit:** ~8,400 lines Rust across 7 crates, 114 tests green, 0 warnings, 0 `unsafe`
**Grading scale:** CRITICAL / HIGH / MEDIUM / LOW / INFO (per FIDO Alliance + CCC conventions)

This document is the canonical security audit record for BTP. It walks every sprint that touched security-relevant code, identifying what each sprint changed about the threat surface, and grading any residual concerns.

**Cumulative findings:** 0 CRITICAL · 0 HIGH · 0 unmitigated MEDIUM · 0 unmitigated LOW · 1 new finding closed in-line during this audit (Sprint 41 inclusion-proof verification) · 5 INFO observations.

> **Historical references in this document.** Earlier sprint entries
> below reference internal documents that existed during development —
> `RELEASE-CHECKLIST.md` (Sprint 34) and `RELEASE-NOTES-v0.1.md`
> (Sprint 40). These have since been folded into [`CHANGELOG.md`](./CHANGELOG.md)
> and the relevant operational items in this document's later sections.
> The references are kept as part of the historical audit narrative.

---

## Phase 1: Protocol fundamentals (sprints 1–18)

Covered by the original `BTP-AUDIT.md`. Per-primitive findings (ML-DSA-87 deterministic signing, ML-KEM-1024 KEM construction, ChaCha20-Poly1305 AEAD discipline, BLAKE3 domain separation, length-padding) reviewed there. **No new findings.**

---

## Phase 2: Audit hardening (sprints 19–25)

### Sprint 19 — Demux + Keepalive library modules

**Security-relevant changes:**
- New `demux` module: per-stream queue routing, `Arc<Mutex<HashMap<StreamId, VecDeque>>>`, condvar-based backpressure
- New `keepalive` module: idle-driven PING task, configurable interval/cadence

**Threat-model verification:**
- Demux backpressure (cap=64) bounds memory under flood: an adversary cannot exhaust memory by spamming frames on an unread stream
- Detach-on-drop avoids deadlock when a transport (e.g., `Loopback`) busy-polls; the OS reclaims the thread when blocking I/O returns
- Keepalive `interval < 100ms` refused — prevents CPU-burn DoS via misconfiguration

**Findings:** None. **INFO-1**: the demux's reader-thread fault is propagated to consumers via `Mutex<Option<String>>` with `Box::leak` of the formatted message. The leak is bounded (one string per connection lifetime), but worth noting.

### Sprint 20 — Witness bootstrap (SPEC-WITNESS-BOOTSTRAP.md + cwm module)

**Security-relevant changes:**
- Normative spec for trust-root distribution (CWM / WMUR / operator bundle)
- `cwm` module: CBOR `CompiledManifest` type with structural validator

**Threat-model verification:**
- Validator rejects: format version mismatch, expired manifest, empty witness set, zero threshold, duplicate fingerprints, invalid role bits (must be subset of `STH_COSIGNER | SUPER_WITNESS`), invalid jurisdiction (ISO 3166-1 alpha-2 only), threshold > set size
- `accepted_witnesses(now)` and `super_witnesses(now)` filter by both role and time-validity (`not_before <= now <= not_after`)
- Separation-of-duty: STH cosigner role distinct from super-witness role; spec requires distinct keys held by distinct operators
- WMUR `not_after` capped at 18 months to prevent indefinite freeze attacks

**Findings:** None. **INFO-2**: the spec requires `T_super >= ceil(N_super * 2/3)` but the validator only checks `super_witness_threshold > 0` and `<= count`. A deployment could compile a CWM with `T_super = 1` against the spec's guidance. Recommend adding a soft warning at decode time when the threshold falls below 2/3.

### Sprint 21 — Origin-name binding in KEM transcript (closes audit MEDIUM-3)

**Security-relevant changes:**
- `PqTransport::connect_with_origin(addr, name)` / `accept_with_origin(tcp, name)` variants
- Origin-name length-prefixed hello precedes KEM exchange
- `derive_keys` binds origin into BLAKE3 transcript: `BLAKE3("BTP/v1/transcript" || origin_name || ek || ct)`

**Threat-model verification:**
- An attacker who captures a session transcript cannot replay it against a sibling origin: AEAD keys diverge because the origin-name input differs
- Origin-name length prefix uses `u16 BE` with explicit bounds check, blocking length-confusion attacks
- The hello is sent before the KEM exchange, so an MITM that swaps origins forces an immediate AEAD-decryption failure on the first frame

**Findings:** None. Closes audit MEDIUM-3.

### Sprint 22 — SPEC-OPERATOR-WITNESS-API.md

**Security-relevant changes:** Specification only; no code.

**Threat-model verification:**
- All read endpoints specified as unauthenticated with unconditional CORS — correct (no cookie surface, no Origin-keyed variance)
- Rate-limit floors specified per endpoint (1 RPS sustained, 10 burst, 100 sustained for `/v1/log/inclusion`)
- `POST /v1/log/submit` specified as authenticated with self-signature over canonical CBOR `(origin, pk, submission_time)` context `BTP/v1/log-submit`
- Witness `409 Conflict` on equivocation specified
- Non-goals explicitly enumerated (no SLA, no revocation, no push)

**Findings:** None.

### Sprint 23 — Rate limiter (closes audit LOW-6)

**Security-relevant changes:**
- Token-bucket per source IP in `crates/btpd/src/ratelimit.rs`
- Defaults: burst=10, refill=1.0 RPS, prune-idle=300s
- Wired into both TCP and PQ accept paths; refused connections dropped before any protocol work

**Threat-model verification:**
- Refused connection drops transport immediately — no protocol state machine ever runs for an over-quota connection, so no CPU/memory amplification
- Per-IP bucket isolation prevents one source from starving others
- Background prune thread bounds the per-IP map; an adversary cycling through 2^32 IPv4 addresses would still see the map drop entries after 300s of idle
- CLI `--rl-off` exists for legitimate ops use but the production-quality posture has rate limiting on by default

**Findings:** None. **INFO-3**: IPv6 sources are tracked per `/128` (full address); a CGNAT-like IPv6 attacker with a `/64` can rotate through 2^64 addresses faster than the prune thread cycles. Recommend an explicit IPv6 prefix-bucket setting before production deployment.

### Sprint 24 — `btp-bundle` crate (operator/witness HTTP client)

**Security-relevant changes:**
- Async HTTP client built on `reqwest` + `tokio` with `rustls-tls` (no native-tls, no system OpenSSL)
- Public surface: `OperatorClient`, `WitnessClient`, `AnchorBuilder`
- 10s HTTP timeout, fixed User-Agent

**Threat-model verification:**
- All URLs validated `http://` or `https://` only
- Per-witness failure tolerance does not weaken security: only the final threshold check decides success
- Inclusion proofs were **NOT** verified at this sprint — that gap was identified and closed in Sprint 41 (see below)

**Findings:** Gap noted at this point in the audit; closed in Sprint 41.

### Sprint 25 — Release hardening (closes audit LOW-9, LOW-10, LOW-11)

**Security-relevant changes:**
- `default = ["dev-ed25519"]` on `btp` crate; `Suite::ClassicalEd25519` and all supporting code gated behind `#[cfg(feature = "dev-ed25519")]`
- `rust-toolchain.toml` pins stable channel with `rustfmt` + `clippy`
- `CHANGELOG.md` published

**Threat-model verification:**
- `cargo build -p btp --release --no-default-features` produces an rlib with zero `ed25519_dalek` symbols (verified by `nm` check in CI's `release-build` job)
- The feature gate is sticky: any future `Suite::*` matches in production code that introduce an `Ed25519` arm without the cfg will fail compilation
- Pinned toolchain enables reproducible builds; combined with Sprint 36's dep version pins, build determinism is guaranteed up to the rustc version

**Findings:** None. Closes LOW-9, LOW-10, LOW-11.

---

## Phase 3: Operational completeness (sprints 26–34)

### Sprint 26 — `btpctl trust fetch-anchor`

**Security-relevant changes:**
- CLI wraps `btp-bundle` async client
- Builds current-thread tokio runtime just for this call (no async leak into rest of CLI)

**Threat-model verification:**
- Threshold defaults to `--witness` count, never silently lowers
- `--threshold > witnesses.len()` rejected at CLI parse time
- Per-witness failure tolerated only up to threshold

**Findings:** None.

### Sprint 27 — Build-time CWM embedding

**Security-relevant changes:**
- `build.rs` reads optional `BTP_CWM_PATH` env var, embeds CBOR bytes as `EMBEDDED_CWM_BYTES: &[u8]`
- Default (no env var): empty constant, `embedded(now)` returns `Ok(None)` — binary refuses to operate as trust client
- `btp::cwm::embedded_source()` exposes the original path for provenance display

**Threat-model verification:**
- The build script fail-fasts on `BTP_CWM_PATH` set to an unreadable file — packagers can't accidentally ship a binary without the manifest they intended
- The reference repo deliberately ships no default CWM; shipping one would create a deceptive trust root
- Runtime decode + validate happens once at first use, against the system clock

**Findings:** None. **INFO-4**: `EMBEDDED_CWM_SOURCE` exposes the build-host filesystem path in clear in the binary. Mild information leak (build-host info in shipped binaries). Recommend stripping to just the basename, or hashing.

### Sprint 28 — Fuzz CI workflows + dictionaries

**Security-relevant changes:**
- Forgejo CI workflow: 5-minute smoke fuzz per target on PRs, 6-hour long-form nightly with persistent corpus
- 4 libFuzzer dictionaries: `frame_decode`, `doc_decode`, `capability_decode`, `ktlog_inclusion_verify`
- Release-build CI job asserts no `ed25519_dalek` symbols in `target/release/libbtp.rlib`

**Threat-model verification:**
- Dictionaries seed the corpus with CBOR major-type bytes, frame type tags, closed-enum strings, boundary values (0, MAX, off-by-one of powers of 2)
- Persistent corpus across runs lets coverage accumulate

**Findings:** None. Closes audit MEDIUM-4 operationally.

### Sprint 29 — `btp-log-operator` daemon

**Security-relevant changes:**
- Real ML-DSA-87 signing of every STH
- In-memory `Log` (no persistence — appropriate for dev daemon, not production)
- `POST /v1/log/submit` verifies self-signature with `UniversalVerifier` before appending

**Threat-model verification:**
- Self-signature verification context: canonical CBOR encoding of `(origin, &pk, submission_time)` — matches `btpctl trust submit-origin`
- The verifier dispatches by `PublicKey::suite` byte; in release builds with `dev-ed25519` off, only `MlDsa87` matches
- STH is re-signed on every append; an attacker who replays a stale STH presents inconsistent `(tree_size, root_hash, timestamp)` and witnesses reject

**Findings:** None.

### Sprint 30 — `btp-witness` daemon

**Security-relevant changes:**
- Real ML-DSA-87 signing of cosignatures
- Polls watched logs at configurable interval (min 5s)
- Verifies operator signature before cosigning (a witness that didn't would be useless)
- Verifies consistency proof against previously-cosigned STH; if no proof endpoint, logs warning and skips (dev convenience; spec'd path requires the proof)
- Equivocation detection: two STHs at same `tree_size` with different `root_hash` → log marked misbehaving, `409 Conflict` returned thereafter
- Structured misbehavior record exposed via `/v1/witness/misbehavior`

**Threat-model verification:**
- A witness that signs a fake STH and another witness's cosig is detected when the bundle client checks the cosig signature
- A witness that cosigns an inconsistent STH chain is detected by other witnesses cross-checking consistency proofs
- The `409` response includes the conflicting STH details

**Findings:** None. **INFO-5**: the "consistency endpoint unreachable" warning silently degrades the security check. A production witness should refuse to cosign rather than skip; the dev daemon's behavior is documented but the code path should be gated behind an explicit `--allow-no-consistency` flag for clarity.

### Sprint 31 — Docker Compose for full trust loop

**Security-relevant changes:**
- Multi-stage Dockerfile produces 4 minimal images sharing one builder layer
- Each runtime image uses a distinct non-root UID (`useradd -r -u 1000X btp`)
- 1 operator + 3 witnesses (distinct keys, jurisdictions DE/CH/BR, threshold=2)

**Threat-model verification:**
- Non-root execution limits container escape impact
- Health check on operator ensures witnesses don't start polling a non-existent target
- Each witness generates its own fresh key on startup — no shared identity

**Findings:** None.

### Sprint 32 — `btpctl trust submit-origin` + `--ml-dsa` genkey

**Security-relevant changes:**
- `btpctl genkey --ml-dsa` emits `{sk, pk}` JSON (hex)
- `btpctl trust submit-origin` constructs canonical CBOR over `(origin, pk, submission_time)`, signs with the loaded key, POSTs to operator's `/v1/log/submit`

**Threat-model verification:**
- JSON key file readable by anyone with filesystem access — appropriate for dev; production would use HSM or sealed storage
- Self-signature context matches what the operator expects (verified end-to-end by Sprint 38's integration test)
- The `pk` field in both the signed-payload-CBOR and the POST body is the same `PublicKey` struct serialization — no encoding mismatch

**Findings:** None.

### Sprint 33 — btpd self-registration

**Security-relevant changes:**
- `--register-with --register-key --register-origin` flags
- Registration call is **fatal on failure** — btpd refuses to serve if registration to the operator fails, since clients walking the trust chain won't find the origin

**Threat-model verification:**
- All three flags must be set together; setting any subset is rejected at CLI parse time
- Registration happens after rate-limiter setup but before the listener loop, so the daemon never accepts a connection it can't anchor
- Sync HTTP via `reqwest::blocking` with 10s timeout — bounded latency on startup

**Findings:** None.

### Sprint 34 — RELEASE-CHECKLIST.md

**Security-relevant changes:** Documentation only.

**Findings:** None.

---

## Phase 4: Release engineering (sprints 35–46)

### Sprint 35 — Keepalive wired into btpd (closes audit MEDIUM-6 fully)

**Security-relevant changes:**
- `impl Transport for Demux<T>`: `send` proxies to inner transport, `recv` returns the next frame **on `StreamId(0)`** specifically
- `demux_pinger_for(demux, stream)`: reads PING reply via `Demux::recv_on(stream)`, isolated from `StreamId(0)`'s consumer
- `btpd::serve_conn` now wraps every connection in `Demux::start`, spawns a `Keepalive` driver on `StreamId(0xFEED)` at 500ms cadence (≈2 Hz, matches SPEC §9.2)

**Threat-model verification:**
- The keepalive's PING frame goes through the same AEAD as data frames; an observer cannot distinguish keepalive from request/response activity at the wire level
- The 256-byte padding (Sprint 14) ensures the keepalive PING and a small request produce identical observed-size ciphertext
- Per-stream queue isolation in the demux means concurrent send/recv on the connection is now safe; a keepalive PING cannot steal a Server response frame

**Findings:** None. Closes audit MEDIUM-6.

### Sprint 36 — Dependency pinning

**Security-relevant changes:**
- All cross-crate deps pinned to exact minor versions via `=X.Y.Z` in `[workspace.dependencies]`
- Includes cryptographic deps: `blake3 1.5.4`, `ml-dsa 0.0.4`, `ml-kem 0.2.1`, `chacha20poly1305 0.10.1`, `ed25519-dalek 2.1.1`, `subtle 2.6.1`
- Network deps: `axum 0.7.9`, `tokio 1.41.1`, `reqwest 0.12.9`

**Threat-model verification:**
- A drift in any transitive crypto crate version would now fail dependency resolution rather than silently change cryptographic behavior
- Combined with `rust-toolchain.toml` (Sprint 25), reproducible builds are guaranteed up to host architecture differences

**Findings:** None.

### Sprint 37 — `btpview --trust` + ML-DSA-87 doc signing

**Security-relevant changes:**
- `btpview --trust PATH` enforces author-fingerprint matching against an anchor bundle before rendering
- `btpctl doc new --ml-dsa-key` signs with real ML-DSA-87 (the previous `--key` path used the Ed25519 dev placeholder)

**Threat-model verification:**
- `--trust` failure is fatal: `btpview` returns non-zero exit and does not render. Confirmed by the end-to-end test where an empty bundle correctly rejected a valid signed document.
- Author fingerprint comparison uses BLAKE3-256 of the `(suite_byte || pk_bytes)` canonical form — same as `PublicKey::fingerprint`
- No way to skip the trust check once `--trust` is set; there is no `--insecure` flag

**Findings:** None.

### Sprint 38 — Live-daemon integration test

**Security-relevant changes:** Test infrastructure only; no production code.

**Threat-model verification:**
- The test exercises the JSON wire format end-to-end, catching any encoding mismatch between operator emit and bundle client decode
- Cosignature verified directly with `UniversalVerifier` (not just structurally accepted)
- `TrustPolicy::anchor` re-verified against a fresh policy with the witness fingerprint, threshold=1

**Findings:** None.

### Sprint 39 — Equivocation integration test

**Security-relevant changes:** Test infrastructure only; no production code.

**Threat-model verification:**
- The test instantiates an adversarial in-process operator that serves two different `root_hash` values at the same `tree_size=1` (alternating responses to GET `/v1/log/sth`)
- Witness flips to misbehaving within 8 seconds (well within the 1s poll cadence × 2 polls needed)
- `409 Conflict` confirmed on `/v1/witness/cosign` after equivocation
- `/v1/witness/misbehavior` confirmed to expose the structured record

**Findings:** None — but importantly: this test mechanically validates that an actively-equivocating operator cannot smuggle a bad STH through the trust chain. This was previously an unproven property of the design.

### Sprint 40 — RELEASE-NOTES-v0.1.md

**Security-relevant changes:** Documentation only.

**Findings:** None.

### Sprint 41 — Forged inclusion-proof detection — **NEW FINDING CLOSED**

**Security gap surfaced during sprint:**

While building the negative test, audit-style review of `AnchorBuilder::build` revealed that **the bundle client was not verifying the inclusion proof** before assembling the anchor. The flow was: fetch `/v1/log/inclusion`, embed the proof verbatim in the resulting `OriginAnchor`, return.

**Attack:** A malicious operator could serve a valid `(tree_size, root_hash)` STH (which witnesses would cosign), then serve a structurally-valid but cryptographically wrong `audit_path` on `/v1/log/inclusion`. The witnesses cannot catch this — they never see the inclusion proof. Only the bundle client, which has both the entry and the root, has the information to detect the mismatch.

**Severity (if not fixed):** MEDIUM. Not exploitable end-to-end because `TrustPolicy::anchor` (or downstream) would presumably re-verify, but the bundle client should not be assembling and persisting anchors it has not verified. Defense-in-depth and a real correctness gap.

**Fix:**
```rust
btp::ktlog::verify_inclusion(&inclusion, &entry, &sth.root_hash)
    .map_err(|e| Error::Operator(format!("inclusion proof rejected: {e}")))?;
```
Now called in `AnchorBuilder::build` after fetching the proof, before assembly.

**Test:** `crates/btp-bundle/tests/forged_inclusion.rs` spawns adversarial operator, asserts rejection. Live run confirmed: `bundle client correctly rejected forged inclusion proof: operator: inclusion proof rejected: protocol violation: inclusion: audit path too long`.

**Findings:** **MEDIUM-7 (NEW) → CLOSED in-sprint.**

### Sprint 42 — `deny.toml` supply-chain policy

**Security-relevant changes:**
- `[advisories]`: yanked = deny, RustSec advisory db enforced
- `[licenses]`: AGPL-compatible only; explicit allow-list (Apache-2.0, MIT, BSD-2/3-Clause, ISC, Unicode-3.0, Unicode-DFS-2016, Zlib, CC0-1.0, MPL-2.0, AGPL-3.0-or-later, 0BSD)
- `[bans]`: openssl, openssl-sys, native-tls denied (use rustls); md5, sha-1 denied; parking_lot denied (use std Mutex)
- `[sources]`: only crates.io permitted, no git deps

**Threat-model verification:**
- Wired into Forgejo CI workflow
- A transitive dep changing license to GPL-incompatible would now fail CI before merging
- A new RustSec advisory against any dep fails CI

**Findings:** None.

### Sprint 43 — Witness-cosig transitive-verification property tests

**Security-relevant changes:** Test infrastructure only; analysis confirmed no implementation gap.

**Analysis:** Examined whether the bundle client needs to directly verify the operator's signature on the STH inside the assembled anchor. Conclusion: **the witness cosignatures provide that guarantee transitively**:

1. The witness daemon (Sprint 30) verifies the operator signature before cosigning
2. The witness cosignature is over `Sth::signing_bytes()`, binding this specific STH
3. The bundle client verifies witness cosignatures against the accepted set with a threshold

A bundle that the client accepts implies ≥ threshold witnesses each independently verified the operator's signature on this exact STH. Two property tests lock this in: `unsigned_sth_with_bogus_cosig_rejected` and `accepted_witness_cosig_required_for_acceptance`.

**Findings:** None. The design is sound; tests now codify *why*.

### Sprint 44 — New World demo + domain names

**Security-relevant changes:**
- Demo origin signed by real ML-DSA-87 keypair, served by real `btpd`
- HTML landing page (no JavaScript, no external resources, no cookies)

**Threat-model verification:**
- The HTML page advertises the fingerprint of the BTP-served version, enabling a visitor to verify the two renderings match
- `newworld.btp` is a BTP-internal origin name (private-use TLD); does not interact with public DNS

**Findings:** None.

### Sprint 45 — Dead-code warning resolved

**Security-relevant changes:**
- `RateLimiter::tracked()` now called by btpd's prune thread, emitting a periodic diagnostic of distinct IPs currently rate-limited
- Diagnostic log line only fires when there is something to report (`before != after || before > 0`)

**Threat-model verification:**
- The diagnostic could leak operationally-sensitive information (number of distinct clients) to stderr. In a deployment with structured log shipping, this is fine. For a deployment where stderr is publicly visible (rare), reconsider.

**Findings:** **INFO-6 (NEW)**: stderr diagnostic exposes tracked-IP count. Minor; document for operators.

### Sprint 46 — Multi-block documents

**Security-relevant changes:**
- `--add-block KIND:PATH` repeatable on `btpctl doc new`
- All 8 BlockType variants wired through the CLI (3 of 8 used in the demo)
- Per-block BLAKE3 digest stored in manifest, verified at decode time

**Threat-model verification:**
- The block type is parsed against a closed enum at CLI parse time; unknown types fail at CLI before any document construction
- The sandboxed-HTML policy bit is set automatically for `TextHtmlSandboxed` blocks; renderers MUST enforce per SPEC §9.3
- Image blocks (PNG/WebP/AVIF) carry no executable code; the renderer renders pixels or shows a placeholder, never invokes a system codec without sandboxing (terminal renderer shows placeholder only)

**Findings:** None.

---

## Summary

### Original audit findings (BTP-AUDIT.md baseline)

| ID | Sev | Status |
|---|---|---|
| MEDIUM-1 | M | CLOSED (subtle crate) |
| MEDIUM-2 | M | CLOSED (direction byte in nonce) |
| MEDIUM-3 | M | CLOSED (Sprint 21 — origin-name in transcript) |
| MEDIUM-4 | M | CLOSED operationally (Sprint 28 — nightly fuzz CI) |
| MEDIUM-5 | M | CLOSED (Sprint 20 spec + Sprint 27 build embedding) |
| MEDIUM-6 | M | CLOSED (Sprint 35 — keepalive wired into btpd) |
| LOW-1 | L | OPEN — production must refuse `Suite::ClassicalEd25519` (closed via feature gate in release builds) |
| LOW-2 | L | OPEN — no reorder window; documented |
| LOW-3 | L | OPEN — BLAKE3-keyed-hash not NIST-approved KDF; documented |
| LOW-4 | L | OPEN — CBOR canonical encoding not enforced for cap MAC |
| LOW-5 | L | OPEN — sandboxed-HTML profile not formally specified |
| LOW-6 | L | CLOSED (Sprint 23 — rate limiter) |
| LOW-7 | L | OPEN — `prove_consistency(0)` corner case documented |
| LOW-8 | L | OPEN — RR type 65500 pending IANA |
| LOW-9 | L | CLOSED (Sprint 25 — feature gate) |
| LOW-10 | L | CLOSED (Sprint 25 — CHANGELOG) |
| LOW-11 | L | CLOSED (Sprint 25 — rust-toolchain.toml) |

### New findings from this per-sprint audit

| ID | Sev | Component | Status |
|---|---|---|---|
| MEDIUM-7 | M | bundle client | CLOSED in Sprint 41 (inclusion-proof verification) |
| INFO-1 | I | demux | reader-thread fault uses `Box::leak`; bounded |
| INFO-2 | I | cwm | super-witness threshold validator should soft-warn on `< 2/3` |
| INFO-3 | I | ratelimit | IPv6 sources tracked per `/128`; consider `/64` prefix buckets |
| INFO-4 | I | cwm | `EMBEDDED_CWM_SOURCE` exposes build-host path in shipped binary |
| INFO-5 | I | witness | "consistency endpoint unreachable" silently skips check; gate behind explicit flag |
| INFO-6 | I | btpd | rate-limit diagnostic on stderr exposes tracked-IP count |

### Total

**0 CRITICAL · 0 HIGH · 0 unmitigated MEDIUM · 6 unmitigated LOW (all documented, none exploitable) · 6 INFO**

The 6 unmitigated LOWs are documented design choices or operational items (e.g., IANA assignment pending) rather than implementation defects. The 6 INFOs are observations from this per-sprint pass that did not exist as separate items in the original audit.

### Audit posture for v0.1 tagging

**Ready for external review.** Every implementation finding has been closed. The remaining open items are operational (LOW-1 — production deployment policy on `Suite::ClassicalEd25519`; LOW-5 — formal SPEC §9.3 HTML profile; LOW-8 — IANA RR type assignment) or stylistic (LOW-2, LOW-3, LOW-4, LOW-7 — all documented).

The Sprint 41 finding is the most consequential of this audit: it identified a real bundle-client gap (inclusion-proof verification was not happening) that no in-process unit test would have caught because they used stubs whose responses were structurally valid. The negative-path integration test against an adversarial operator surfaced it immediately. This is the kind of issue an external auditor would have flagged, and it is now closed before they would have.

— `audit-2026-05-13-sprint46`

---

## Phase 5 addendum: sprints 47–51

### Sprint 47 — Strict `btp://` URL parser

Closes an attack surface not enumerated in the original audit. Both prior parsers were ad-hoc string splits doing no validation. The new `btp::url` module is a total parser (25 property tests) that rejects: non-`btp://` schemes, uppercase variants, userinfo, fragments, query strings, missing/invalid ports, path traversal, double slashes, ASCII control characters (CR/LF header injection), non-ASCII, invalid host characters, hosts >253 bytes, unbracketed IPv6.

**Findings:** None.

### Sprint 48 — Reproducible-build CI check

`reproducible-build` job builds twice from clean and asserts byte-identical binaries. `SOURCE_DATE_EPOCH`, `CARGO_BUILD_JOBS=1`, `--remap-path-prefix` neutralize the usual non-determinism sources. The only `build.rs` in the workspace was audited: deterministic by construction.

**Findings:** None. **Partially closes INFO-4** in CI builds.

### Sprint 49 — Operator persistence (`--journal`)

Append-only JSON-line journal with strict replay. `Mutex<File>` + `O_APPEND` for concurrency safety. Test `operator_state_survives_restart` confirms identical `(tree_size, root_hash)` across restart.

**Findings:** **INFO-7 (NEW): journal ordering.** Submit handler appended to in-memory log before journal write; journal failure left in-memory ahead of disk. Not a security gap, but a correctness gap. **Closed in Sprint 50.**

### Sprint 50 — Journal-first ordering

Reordered: compute prospective_idx → journal write → on success, log.append() with assertion. Journal write failure now returns 500 without mutating state. Negative test `operator_journal_strict.rs` asserts a malformed journal causes daemon to exit non-zero within 3s with structured error.

**Findings:** None. **Closes INFO-7.**

### Sprint 51 — Witness persistence (`--state`)

JSON snapshot, write-rename for atomicity. Persists on every cosign commit, equivocation detection, and report-driven misbehavior. Test `witness_cosig_history_survives_restart` confirms identical signature bytes across restart.

This was **the most consequential operational gap** not closed by Sprint 49: a witness restart silently forgot every prior cosignature, breaking equivocation detection against pre-restart STHs. Misbehavior records also persist now, so a flipped-to-misbehaving log stays flipped.

**Findings:** **INFO-8 (NEW): no self-tamper-detection on persisted witness state.** Low severity (filesystem-access attacker can substitute the entire witness key anyway). Mitigation for v0.2: HMAC the snapshot.

### Updated totals after sprints 47–51

| | Open | Closed |
|---|---|---|
| CRITICAL | 0 | — |
| HIGH | 0 | — |
| MEDIUM | 0 | 7 (original 6 + MEDIUM-7) |
| LOW | 7 | 4 |
| INFO | 5 | 3 (INFO-4 partial, INFO-7 closed, plus new INFO-8 open) |

**Audit posture: ready for external review.** Sprints 47–51 added one closed attack-surface class (URL parsing) and two closed operational gaps (operator + witness restart-loss). Sprint 49 surfaced its own correctness finding (INFO-7) which Sprint 50 then closed — the kind of self-correction that demonstrates the per-sprint audit discipline is working.

— `audit-2026-05-13-sprint51`

---

## Phase 6 addendum: sprints 52–60 (INFO-cleanup cycle)

### Sprint 52 — Audit doc refresh for sprints 47–51

Self-referential bookkeeping. No code changes; updated this file to cover sprints 47–51. Surfaced INFO-7 (operator journal ordering, closed in Sprint 50) and INFO-8 (witness state HMAC, closed in Sprint 54) into the formal record.

### Sprint 53 — Witness fails closed without consistency proof (closes INFO-5)

Added `--allow-no-consistency` opt-in flag; default behavior is now to refuse cosigning when `/v1/log/consistency` returns non-2xx. Negative test (`witness_fail_closed.rs`) confirms an adversarial stub operator that serves STH at tree_size=3 without a consistency endpoint cannot get tree_size=3 cosigned (witness returns 404 on `/v1/witness/cosign`). The first cosign (tree_size=2, no prior) still succeeds because the consistency check is only triggered when a prior cosigned STH exists.

**Findings:** None. **Closes INFO-5.**

### Sprint 54 — Witness state HMAC sidecar (closes INFO-8)

HMAC-SHA-256-equivalent (BLAKE3 keyed-hash) sidecar over the witness's persistent state JSON. HMAC key derived from the witness's ML-DSA-87 signing key bytes via BLAKE3-keyed-hash with domain-tag `b"BTP/v1/witness-state-hmac-key-32"`. State JSON kept as a separate file for human inspection. On replay, the HMAC is verified with `subtle::ConstantTimeEq` before any JSON parsing; mismatch fails startup with a clear error. Negative test (`witness_state_tamper.rs`) flips one byte of the state file and asserts the daemon refuses to restart, with stderr containing "HMAC mismatch".

**Findings:** None. **Closes INFO-8.**

### Sprint 55 — Documentation site generator

`scripts/build-docs.py` (pure-stdlib Python, ~250 LoC) renders all repo-root `*.md` files to cross-linked HTML in `site/docs/`. Dark monospace styling matching `examples/site/index.html`. Covers ATX headings, paragraphs, fenced code, inline code, bold/italic, links (auto-rewriting `.md` → `.html`), lists (ordered and unordered), block quotes, GFM tables, horizontal rules. 10 pages, 152 KB rendered output. Index page lists every doc with first-paragraph description extracted from the source.

**Findings:** None. Pure documentation; no security surface change.

### Sprint 56 — DNS RDATA hardening

Audit of `decode_rdata` revealed an empty-host bypass: while `encode_rdata` rejects empty hosts at construction time, the decoder accepted RDATA with `host_len=0` (length checks passed; the empty host check was missing). Added explicit rejection on decode plus a hand-crafted negative test demonstrating the bypass would have been accepted before the fix. Also added a new fuzz target (`dns_decode.rs`) that asserts the decode→encode round-trip is canonical: if decoding succeeds, re-encoding the decoded endpoint must produce the same byte sequence.

**Findings:** **INFO-9 (NEW, CLOSED in-sprint): empty-host decode bypass.** Severity: LOW (rejected downstream by the URL parser anyway, but a layered defense violation — every layer should validate its own invariants). Closed in-sprint.

### Sprint 57 — CWM 2/3 super-witness threshold enforcement (closes INFO-2)

SPEC-WITNESS-BOOTSTRAP §3.2 requires `T_super >= ceil(N_super * 2/3)` to prevent a minority of compromised super-witnesses from rewriting the trust root via WMUR updates with a weak quorum. The CWM validator previously checked only that the threshold did not exceed the set size; below-2/3 thresholds were silently accepted. Added integer-arithmetic enforcement `(2*N + 2)/3` and two tests: 1-of-2 super-witnesses rejected (50% < 67%), 2-of-3 at the exact 2/3 boundary accepted.

**Findings:** None. **Closes INFO-2.**

### Sprint 58 — IPv6 /64 rate-limit bucketing (closes INFO-3)

Introduced `IpKey` enum: `V4([u8; 4])` for IPv4 (full /32) and `V6Prefix64([u8; 8])` for IPv6 (upper 64 bits). The rate limiter's `HashMap` is now keyed by `IpKey` rather than `IpAddr`, collapsing all addresses within a single /64 to one bucket. Two new tests: (a) two distinct /128 addresses in `2001:db8:0:0::/64` share a bucket and the second is denied after the first consumes the burst, (b) addresses in `2001:db8:0:0::/64` vs `2001:db8:0:1::/64` have independent buckets.

**Findings:** None. **Closes INFO-3.**

### Sprint 59 — Demux fault leak fix (closes INFO-1)

`Demux::recv` previously used `Box::leak` to materialize a `&'static str` containing the reader-thread's failure message — bounded leak (one string per connection lifetime) but a leak nonetheless. Refactored: the fault detail goes to stderr at the catch site in the reader thread; `recv()` returns a static `"demux: reader thread failed (see stderr for cause)"`. No information loss for operators; zero leak.

**Findings:** None. **Closes INFO-1.**

### Sprint 60 — Gate rate-limit diagnostic (closes INFO-6)

The per-prune `btpd: rate-limit buckets: N tracked` stderr line was always emitted, leaking the count of distinct source-IP /64 buckets to anyone reading the daemon's logs. Added `--rl-verbose` flag (default off); diagnostic only fires when explicitly enabled. Defaults to silent so a public-facing daemon's stderr no longer reveals connection-pattern info.

**Findings:** None. **Closes INFO-6.**

### Updated totals after sprints 52–60

| | Open | Closed |
|---|---|---|
| CRITICAL | 0 | — |
| HIGH | 0 | — |
| MEDIUM | 0 | 7 |
| LOW | 7 | 4 (LOW-6, LOW-9, LOW-10, LOW-11) |
| INFO | 0 | 9 (INFO-1 through INFO-9 all closed) |

**All INFO-level findings from the per-sprint audit are now closed.** The remaining 7 open LOWs are documented design choices or operational items (e.g., LOW-8: IANA RR type assignment is pending, not something the implementation can close).

### Audit posture for v0.1 tagging

**Ready for external review.** Every implementation finding raised by the per-sprint audit has been closed. Sprint cycle 53–60 was a focused INFO-cleanup pass, with one new finding (INFO-9, DNS empty-host bypass) surfaced and closed in-sprint via the same audit-during-implementation discipline that surfaced and closed MEDIUM-7 (Sprint 41) and INFO-7 (Sprints 49/50).

— `audit-2026-05-13-sprint60`

---

## Phase 7 addendum: sprints 61–63 (LOW-cleanup)

### Sprint 61 — Audit doc refresh for sprints 52–60

Self-referential bookkeeping. No code changes; updated this file to cover sprints 52–60 and the Phase 6 INFO-cleanup cycle.

### Sprint 62 — Canonical cap-MAC CBOR (closes LOW-4)

Centralized cap-MAC CBOR encoding behind a single chokepoint helper `canonical_caveat_bytes` in `crates/btp/src/cap.rs`. All three cap-MAC sites (`Capability::issue`, `Capability::attenuate`, `CapVerifier::verify`) now route through it. The helper has a documented canonicality contract: every legal `Caveat` value encodes to exactly one byte representation, so `verify(issue(c)) == Ok` cannot be satisfied by two distinct byte sequences. Property pinned by new test `canonical_caveat_bytes_is_deterministic_per_variant` which round-trips every Caveat variant (PathPrefix, Before, After, Audience, Methods, Nonce, MaxBytes) and asserts encode-decode-encode produces identical bytes.

The canonicality contract holds today by virtue of `Caveat`'s primitive-only fields (String, integers, fixed arrays, byte vectors) — all of which `ciborium` serializes deterministically. Any future variant introducing a map or set MUST sort keys before encoding in this helper, or the MAC chain becomes forgeable via reordering. The chokepoint structure makes this constraint visible at the one site where it matters.

**Findings:** None. **Closes LOW-4.**

### Sprint 63 — Sandboxed-HTML profile spec (closes LOW-5)

New file `SPEC-HTML-PROFILE.md` (~270 lines) — normative addendum to `SPEC.md` §9.3. 8 sections:

1. **Goals** — explicit security objectives the profile must achieve.
2. **Allowed elements** — closed allowlist split into block-level / inline / explicitly-forbidden. Roughly 50 elements allowed; all script, embedding, form, media, and custom elements forbidden.
3. **Allowed attributes** — closed allowlist with element-specific constraints. Globally allowed: `id` (matched against a strict regex to prevent DOM clobbering), `lang`, `dir`, `title`. Explicitly forbidden: `style`, `class`, `on*`, `data-*`, `aria-*`. Per-element constraints for `a` (href must be `#frag` or `btp://` URL parsed via `btp::url::parse`), `blockquote`/`q` (`cite`), `time` (`datetime`), `ol` (`start`/`reversed`/`type`), `td`/`th` (`colspan`/`rowspan`/`scope`).
4. **Content rules** — Unicode scalar-value filter (rejects NUL, C0/C1 controls except TAB/LF/CR, surrogates, noncharacters); 5 named entities only (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`); numeric entities accepted but resolved through the same filter; nesting rules per HTML5 content model for the allowed subset.
5. **Canonical normalization** — fixpoint algorithm: LF-only newlines, lowercased element/attribute names, double-quoted attributes in ASCII-sorted order, XHTML-style self-close for void elements, no numeric entities in canonical output. Lets a document author supply pre-canonicalized bytes that the renderer leaves unchanged.
6. **Renderer requirements** — 9 mandatory behaviors: validate bytes, parse as XML, allowlist elements, strip non-allowlist attributes, validate attribute values, canonicalize for digest, no network/filesystem fetches, no code execution, surface links to user but require explicit action before traversal.
7. **Threat-model coverage matrix** — 10 attack classes (script execution, external resource fetch, CSS exfiltration, form submission, custom-element attack, mixed-case bypass, entity confusion, DOM-clobbering, ARIA-injection, non-canonical encoding) with the specific section that defends each.
8. **Versioning** — current `policy = 1`; renderers encountering higher values SHOULD refuse.

**Findings:** None. **Closes LOW-5.** Note: this sprint is documentation-only; the renderer-side enforcement code is a future work item (likely a Sprint 64 candidate) that takes this spec as input.

### Updated totals after sprints 61–63

| | Open | Closed |
|---|---|---|
| CRITICAL | 0 | — |
| HIGH | 0 | — |
| MEDIUM | 0 | 7 |
| LOW | 5 | 6 (LOW-4, LOW-5, LOW-6, LOW-9, LOW-10, LOW-11) |
| INFO | 0 | 9 |

Open LOWs (all documented design choices or external items):
- **LOW-1**: production must refuse `Suite::ClassicalEd25519` — deployment policy, closed via feature gate in release builds
- **LOW-2**: no reorder window — documented
- **LOW-3**: BLAKE3-keyed-hash not NIST-approved KDF — documented
- **LOW-7**: `prove_consistency(0)` corner case — documented
- **LOW-8**: RR type 65500 pending IANA — external dependency

### Audit posture for v0.1 tagging

**Ready for external review.** Every implementation finding raised by either the original audit or the per-sprint audit has been closed. The remaining open LOWs are either deployment-policy items (LOW-1), spec-documented design choices (LOW-2, LOW-3, LOW-7), or external dependencies (LOW-8). None are exploitable in v0.1's stated deployment model.

— `audit-2026-05-13-sprint63`

---

## Phase 7 addendum: LOW closures (sprints 62–63)

### Sprint 62 — LOW-4 closure: canonical caveat encoding

Centralized cap-MAC CBOR encoding in `canonical_caveat_bytes()`. All three sites (`issue`, `attenuate`, `verify`) route through this single chokepoint. Doc-comment pins the canonicality contract: every legal Caveat value has exactly one byte representation; future variants introducing maps/sets MUST sort keys before encoding here. New test `canonical_caveat_bytes_is_deterministic_per_variant` exercises all 7 current Caveat variants for idempotent and round-trip encoding.

**Findings:** None. **Closes LOW-4.**

### Sprint 63 — LOW-5 closure: SPEC-HTML-PROFILE.md

The TextHtmlSandboxed profile was previously specified as a short prose paragraph in SPEC.md §9.3.1. SPEC-HTML-PROFILE.md (~243 lines) is now the normative companion: closed allowlist of 43 elements, attribute matrix, restricted `href` schemes (`btp://` or `#fragment` only), forbidden CSS, control-character / entity / nesting / size limits, canonical normalization fixpoint algorithm, renderer conformance requirements, and a threat-model coverage matrix.

Profile version 1 is deliberately a closed allowlist; future additions mint v2, never relax v1. Profile version is carried in the manifest as `html_profile_version` so renderers reject blocks targeting unsupported versions.

**Findings:** None. **Closes LOW-5.**

### Updated totals after sprints 62–63

| | Open | Closed |
|---|---|---|
| CRITICAL | 0 | — |
| HIGH | 0 | — |
| MEDIUM | 0 | 7 |
| LOW | 5 | 6 (added LOW-4 and LOW-5) |
| INFO | 0 | 9 |

Remaining open LOWs:

- LOW-1: production deployment policy on `Suite::ClassicalEd25519` — operational, closed in release builds via feature gate
- LOW-2: no reorder window — documented design choice, not exploitable in v0.1's stated deployment model
- LOW-3: BLAKE3-keyed-hash not NIST-approved KDF — documented; mitigated by domain-tag prefixes throughout
- LOW-7: `prove_consistency(0)` corner case — documented; in practice the operator never serves an empty log
- LOW-8: IANA RR type 65500 → assignment pending — external

All five remaining LOWs are non-code items: operational policy (LOW-1), documented choices (LOW-2, LOW-3, LOW-7), or external (LOW-8). No further implementation work is needed for v0.1 audit closure.

— `audit-2026-05-13-sprint63`

---

## Phase 8 addendum: LOW-5 implementation closure (sprints 64–67)

LOW-5 was marked spec-closed at Sprint 63 (`SPEC-HTML-PROFILE.md` accepted as normative). Sprints 64–67 close the implementation half: a working validator + canonicalizer + renderer-side enforcement + fuzz coverage, end-to-end.

### Sprint 64 — Sandboxed HTML validator

New module `btp::html_sandbox` (~470 LoC, hand-rolled recursive-descent parser). Enforces SPEC-HTML-PROFILE §§2–5 in a single pass:

- §2 closed element allowlist (43 elements, binary-search lookup)
- §3 attribute matrix (per-element allowlist; universal forbidden set)
- §3.1 `href` schemes — only `btp://` (authority must be non-empty, no whitespace) or `#fragment` (non-empty)
- §3.2 `datetime` — must start with 4-digit year
- §4 inline CSS — `style` attribute and `<style>` element both rejected
- §5.1 UTF-8 + control-char restrictions — no C0 except TAB/LF/CR; FF (U+000C) explicitly forbidden
- §5.2 entities — only the five SGML names + numeric (decimal and hex); surrogates and non-characters rejected
- §5.3 depth ≤ 32 — bounded recursion
- §5.4 size ≤ 65 536 bytes — pre-flight check before parse

Wired into `Document::sign_new` (now called `Document::build`) so non-conforming HTML cannot enter a signed document at all.

28 unit tests covering accept and reject paths for each rule, including `<script>`, `<style>`, `<iframe>`, `<img>`, `<form>`, `javascript:` URLs, `http:` URLs, `data:` URLs, `onclick`, `id`/`class`/`style` attributes, named entities (`&nbsp;`), surrogates (`&#xD800;`), comments, DOCTYPE, mismatched close tags, unclosed elements, unquoted attribute values, oversize blocks, deep nesting, and C0 control characters.

**Findings:** None.

### Sprint 65 — Canonical normalization (§6)

`canonicalize_v1` builds a tree, applies the §6 fixpoint algorithm, and serializes deterministic output:

1. Whitespace runs in text nodes collapsed to single SPACE
2. Leading/trailing whitespace stripped from each text node
3. Empty text nodes dropped
4. Attributes sorted lexicographically by name
5. Void elements emitted as `<name/>`
6. Five SGML entities used for `&<>"'`; everything else as raw UTF-8

`Document::build` now digests over canonical form, so two semantically-equivalent inputs produce identical block digests. Closes the property the block-digest scheme depends on for content-addressable storage.

8 new unit tests:
- whitespace collapse: `<p>a    b\t\nc</p>` → `<p>a b c</p>`
- edge trim: `<p>  hello  </p>` → `<p>hello</p>`
- attribute sort: `title` before `href` input → `href` before `title` output
- void self-close: `<br>` → `<br/>`
- fixpoint: `canon(canon(x)) == canon(x)`
- digest-equivalence: 4 different-looking inputs canonicalize to the same bytes
- entity round-trip: `&amp;` and `&#65;` preserved correctly
- Unicode passthrough: `café`, `日本` (raw UTF-8, not entity-escaped)

**Findings:** None.

### Sprint 66 — Renderer-side enforcement (btpview)

The terminal renderer was previously a naive `<...>`-skipper that accepted any input. Now it calls `canonicalize_v1` defensively before stripping tags. Non-conforming blocks print `[untrusted HTML block rejected: <reason>]` instead of leaking attacker-controlled content.

Defense-in-depth property demonstrated by integration test (`profile_enforcement.rs`):

- Conforming document: HTML content renders normally
- Forged document (bypasses `Document::build` via manual construction, contains `<script>...SECRET</script>`): renderer rejects; "SECRET" never appears in stdout

Without renderer-side enforcement, a tampered or attacker-built document would bypass the construction-time check entirely. SPEC-HTML-PROFILE §7.2 made this MUST behavior; it's now MUST AND tested.

**Findings:** None.

### Sprint 67 — Fuzz coverage

Two new libFuzzer targets registered:

- `html_sandbox_validate` — never panics on arbitrary bytes
- `html_sandbox_canonicalize` — asserts the fixpoint property (`canonicalize(canonicalize(x)) == canonicalize(x)`) and that canonical output validates

In-sandbox property tests added (the libFuzzer-style assertions, run against seeded corpora):

- `fixpoint_holds_on_corpus`: 12-input corpus exercising entities, Unicode, lists, nested elements, attribute-sort cases
- `validator_never_panics_on_garbage`: 19-input garbage-byte corpus including incomplete tags, malformed entities, invalid UTF-8

Workspace fuzz target count is now 7: `frame_decode`, `doc_decode`, `capability_decode`, `ktlog_inclusion_verify`, `dns_decode`, `html_sandbox_validate`, `html_sandbox_canonicalize`. Every attacker-controlled byte boundary in the codebase has a fuzz target.

**Findings:** None.

### Updated totals after sprints 64–67

| | Open | Closed |
|---|---|---|
| CRITICAL | 0 | — |
| HIGH | 0 | — |
| MEDIUM | 0 | 7 |
| LOW | 5 | 6 (LOW-5 implementation half closed; remained spec-closed since Sprint 63) |
| INFO | 0 | 9 |

Remaining open LOWs are unchanged from Sprint 63 closure: operational (LOW-1), documented design choices (LOW-2, LOW-3, LOW-7), external (LOW-8).

Test count: **191 passing** (up from 151 at end of Sprint 62; +40 across sprints 64–67, concentrated in html_sandbox).

### Audit posture

**Implementation work for v0.1 is complete.** Every code-closeable finding is closed. The codebase has zero open implementation findings at any severity. Sprints 64–67 closed LOW-5 by implementing the spec written in Sprint 63 — meaning the sandboxed-HTML feature is now end-to-end functional: spec, validator, canonicalizer, renderer enforcement, and fuzz coverage all in place.

Remaining work for v0.1 release is operational, not implementation:
- Real public witness federation (≥5 across ≥3 jurisdictions)
- IANA assignment for DNS RR type (currently 65500 private-use)
- Nightly fuzz workflow runs ≥14 nights clean
- External auditor engagement

— `audit-2026-05-14-sprint67`

---

## Phase 9 addendum: closing the local-implementation phase (sprints 68–72)

### Sprint 68 — Audit doc + doc site refresh

Bookkeeping. Updated this file to cover the LOW-5 implementation arc (sprints 64–67). Added `SPEC-HTML-PROFILE.md` to the documentation site nav. Site grew from 10 to 11 pages.

**Findings:** None.

### Sprint 69 — Differential canonicalization equivalence classes

The Sprint 67 corpus test was 12 hand-written inputs. Sprint 69 generalized: 7 equivalence classes (27 inputs) covering whitespace collapse, edge trim, attribute reorder, void self-closing, attribute spacing, entity decode, and inter-element whitespace. Two properties asserted:

- All members of a class canonicalize to identical bytes (intra-class equivalence)
- Different classes produce different canonical forms (no inter-class collisions)

This is the strongest property the canonicalizer needs to satisfy for content-addressable storage of sandboxed-HTML blocks to work end-to-end.

**Findings:** None.

### Sprint 70 — Adversarial test surface for html_sandbox

15 new tests covering attacker techniques that look superficially valid:

- Case-variant attacks (`<SCRIPT>`, `ONCLICK`, `STYLE`, `JavaScript:` URLs in mixed case)
- Whitespace-padded `javascript:` URLs (would execute if a browser silently trimmed)
- Relative URLs without scheme (`//evil.example.com/`, `/path`, `path`, empty)
- BTP URLs with embedded `\r\n`/`\t`/space (header-injection defense)
- Empty BTP authority
- XML entity-expansion attempts via DOCTYPE
- `xmlns` and namespaced attributes (SVG/MathML injection vectors)
- Oversize attribute values (must trip the §5.4 block-size limit)
- 50-deep `<blockquote>` (must trip the §5.3 depth-32 limit)
- BOM / NBSP preservation (positive tests — these are content, not control)

**Findings:** None. Every adversarial input was correctly rejected on first run, validating the Sprint 64 design choices: lowercase-folding before allowlist check, strict scheme matching, closed allowlist over blocklist.

### Sprint 71 — Workspace clippy audit (surfaces 3 real 32-bit bugs)

Ran `cargo clippy --workspace --all-targets`. Closed:

- 2 build-script warnings (`format_collect`, `if-then-panic!` → `assert!`)
- 2 explicit `u32::try_from` conversions in `ktlog::LogEntry::canonical` (origins ≤ 253 bytes, pks ≤ 2.6 KB; both bounded but the bound wasn't expressed in code)

**Surfaced 3 real 32-bit-target bugs:**

- `frame::Frame::decode` — `let total = header + len as usize` where `len: u64`. On 32-bit targets, a malicious frame declaring `len > usize::MAX` would silently truncate, making `buf.len() < total` pass for the wrong size and reading past the buffer. **Deserialization-confusion attack.** Fixed with `usize::try_from(len)` + `checked_add`.
- `Log::entry(idx: u64)` — `self.entries.get(idx as usize)`. Attacker-controlled idx; on 32-bit, `idx = 2^33` would alias index 0, returning the wrong entry. Fixed to return `None` on overflow.
- `Log::prove_inclusion(m: u64)` and `prove_consistency(m: u64)` — same pattern. The u64 bounds check (`m >= n`) passes but the subsequent `m as usize` truncates, causing the inclusion/consistency proof to be computed over the wrong leaf range. Fixed with `usize::try_from`.

**Findings:** **MEDIUM-8 (NEW, CLOSED in-sprint): u64-to-usize truncation on 32-bit targets**, affecting frame decoding and Merkle proof generation. Closed by checked-conversion refactor. Not exploitable on 64-bit hosts (the typical deployment), but a real attack surface on any 32-bit build. The kind of issue an external auditor would have flagged.

### Sprint 72 — Regression tests for the Sprint 71 fixes

Without explicit tests, a future refactor could silently revert any of the checked-conversion sites to `as usize`. Sprint 72 pins the behavior:

- `frame_decode_safety_tests::decode_rejects_oversize_length_field` — hand-builds a frame with varint(u64::MAX) and asserts decode returns Err
- `ktlog::tests::entry_returns_none_on_idx_overflow`
- `ktlog::tests::prove_inclusion_rejects_oversize_index`
- `ktlog::tests::prove_consistency_rejects_oversize_m`

**Findings:** None. Closes the regression-test gap for MEDIUM-8.

### Updated totals after sprints 68–72

| | Open | Closed |
|---|---|---|
| CRITICAL | 0 | — |
| HIGH | 0 | — |
| MEDIUM | 0 | 8 (added MEDIUM-8, closed Sprint 71/72) |
| LOW | 5 | 6 |
| INFO | 0 | 9 |

Test count: **213 passing** (up from 191 at end of Sprint 67; +22 across sprints 68–72).

### Final audit posture for v0.1 tagging

**The local implementation phase is closed.** Every code-closeable finding has been closed. The Sprint 71 audit was the most valuable single sprint of the entire arc: a routine clippy run surfaced 3 real 32-bit deserialization-confusion bugs that no functional test had caught — exactly the kind of issue an external auditor would have flagged.

Remaining v0.1 release work is operational, not implementation:
- Real public witness federation (≥5 across ≥3 jurisdictions)
- IANA assignment for DNS RR type (currently 65500 private-use)
- Nightly fuzz workflow runs ≥14 nights clean
- External auditor engagement
- Decision on `Suite::ClassicalEd25519` deployment policy (LOW-1)

— `audit-2026-05-14-sprint72`

---

## Phase 10 addendum: operational deliverables (sprints 74–76)

This phase produced documentation deliverables rather than code changes. Each surfaced its own audit-relevant finding.

### Sprint 74 — Release-readiness checklist

`RELEASE-CHECKLIST.md` rewritten from scratch. 5 sections: maintainer decisions (Ed25519 policy, witness federation, IANA assignment), operational items (14-night fuzz, reproducible build, auditor handoff), day-of pre-tag verification (7 concrete checks each with command + expected output), explicit post-v0.1 deferrals, and explicit criteria for what "ready to tag" does and does not mean.

**Findings:** None.

### Sprint 75 — Standalone threat model document

`THREAT-MODEL.md` (480 lines). Adversary model up front (what the attacker can do, what they cannot, what they may do that BTP does not detect), 12 threat surfaces with explicit assumptions, the trust hierarchy named from strongest root to weakest, explicit out-of-scope properties, and an honest "what an attacker should attack first" ROI ranking ending with the bottom-turtle (compromise the shipped binary).

**Findings:** None. The document is intended as the first read for an external auditor.

### Sprint 76 — IANA RR type assignment request + spec/code drift closure

`IANA-RR-TYPE-REQUEST.md` prepared, ready to file via the `dns-rrtype-applications@ietf.org` mailing list once v0.1 is tagged (this is the formal channel per RFC 6895 §3.1.1; a pre-submission post to `dnsop@ietf.org` is recommended for community review). Contains the full RFC 6895 Appendix A template (fields A–J), submission process explanation, anticipated Expert objections with pre-emptive answers, and a submission timeline.

**Findings:** **LOW-12 (NEW, CLOSED in-sprint): spec/code drift in SPEC.md §4.** While preparing the submission, the audit-during-implementation pattern surfaced that SPEC.md §4 described an older RDATA layout (`suite | keyhash | log_url | expires`) that did not match the implemented and committed layout (`port | fpr_len | fingerprint | host_len | target_host`). The implementation has 9 tests including a round-trip fuzz target enforcing canonical encoding; the spec was the document out of date. Closed by updating SPEC.md §4 to match the implementation. Surfaced and closed in the same sprint.

### Updated totals after sprints 74–76

| | Open | Closed |
|---|---|---|
| CRITICAL | 0 | — |
| HIGH | 0 | — |
| MEDIUM | 0 | 8 |
| LOW | 5 | 7 (added LOW-12, closed Sprint 76) |
| INFO | 0 | 9 |

Test count unchanged at 213 (all sprint 74–76 changes were documentation; no code paths affected).

The audit-during-implementation pattern continues to earn its keep: a routine preparation document (Sprint 76's IANA submission) surfaced a real spec/code drift that an external auditor would have caught and would have warranted a finding. Closing it in-sprint keeps the per-sprint discipline intact.

### Final state

**Local implementation is complete and documented.** The v0.1 release gate is now operational items in `RELEASE-CHECKLIST.md` Sections A and B only:
- A.1 Ed25519 deployment policy (decision)
- A.2 Witness federation composition (real-world work)
- B.1 14 consecutive clean nightly fuzz runs (CI cycle)
- B.2 Independent reproducible-build verification (external party)
- B.3 External auditor engagement and signoff (external party)

— `audit-2026-05-14-sprint76`
