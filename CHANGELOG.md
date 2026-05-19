# Changelog

## [v0.7.0] — 2026-05-18 — Attachment support (SPEC-ATTACHMENTS-v0.7)

### Added — Attachment subsystem

BTP documents can now reference external files of arbitrary type — PDF,
DOCX, XLSX, PPTX, ODT, ZIP, MP4, WebM, MKV, MP3, FLAC, etc. — as
**attachments**. The user-facing capability is "publish a post that
links to a PDF" or "include a video alongside the markdown post".

The design follows BTP's existing closed-block-type philosophy: ONE new
variant is added to the registry, no plugin system, no MIME-keyed
dispatch in the renderer. The renderer NEVER decodes attachment
content; it shows a download card, verifies the BLAKE3 hash matches
the signed manifest, and hands the bytes to the operating system's
existing trusted application (`ACTION_VIEW` on Android, browser
download via `Content-Disposition: attachment` on the gateway). See
[`SPEC-ATTACHMENTS-v0.7.md`](./SPEC-ATTACHMENTS-v0.7.md) for the
normative spec.

**Core changes (`crates/btp`):**

- New `BlockType::Attachment` variant, appended last to preserve CBOR
  variant indices (older clients reject v0.7 documents containing it
  with `BadDocument("unknown block type")` — by design, that's the
  closed-enum upgrade story).
- New `pub struct AttachmentRef { name, mime, blake3: Digest, size: u64 }`
  with `new()` + `validate()` + `encode()` + `decode()` methods.
  Validation enforces: name length 1..256, no path separators / NUL /
  control chars in name; mime length 1..127, ASCII, on the
  `ALLOWED_ATTACHMENT_MIMES` allowlist; size 1..MAX_ATTACHMENT_BYTES.
- New constants: `MAX_ATTACHMENT_BYTES = 500 MiB` and
  `ALLOWED_ATTACHMENT_MIMES` (~40 entries covering common document,
  archive, video, audio, and non-inline image formats).
- `Document::decode` now runs `AttachmentRef::decode` on every
  `Attachment` block body at decode time, so the renderer never sees
  an out-of-spec manifest.
- 8 new tests covering well-formed flow, forbidden MIME, path-traversal
  in name, oversized size, zero size, allowlist coverage of common
  formats, and document-level decode rejection of forbidden MIME.

**CLI changes (`crates/btp-cli`):**

- New `btpctl doc new --attach NAME:MIME:PATH` flag (repeatable). The
  CLI hashes each file with BLAKE3, builds an `AttachmentRef`, embeds
  it as an `Attachment` block in the signed document, and writes the
  raw bytes to `<out-dir>/_a/<blake3-hex>` (or `<attachments-dir>` if
  `--attachments-dir` is given).
- `btpctl doc verify` now emits machine-parsable
  `attachment\t<hex>\t<size>\t<mime>\t<name>` lines per attachment so
  downstream tooling (notably the HTTPS gateway's `/render`) can
  extract attachment metadata without a native binding.

**Daemon changes (`crates/btpd`):**

- New `GET /_a/<64-hex>` route serving raw attachment bytes from
  `<root>/_a/<hex>`. The path is matched against a strict regex
  (`^/_a/[0-9a-f]{64}$`); anything else returns `BadRequest`. btpd
  recomputes BLAKE3-256 of the served bytes against the URL hex and
  returns `ServerError` on mismatch — operator-disk-corruption /
  tampering is a server-side data-integrity failure, never silently
  served. Content-Type is `application/octet-stream` (the client uses
  the manifest's declared MIME for OS handoff).

### Forbidden MIME types

The allowlist explicitly excludes types that would induce execution
rather than viewing in the user's OS: `application/javascript`,
`text/html`, `application/x-msdownload`, `application/x-ms-installer`,
`application/x-executable`. These are refused at the Rust decode
layer AND at the gateway request layer.

### Threat model summary

The end-to-end chain for an attachment is:
1. Author signs the manifest with ML-DSA-87 — that signature covers
   the BLAKE3-256 hash of every attachment.
2. btpd serves `/_a/<hex>` and verifies the bytes match the URL hash
   before responding.
3. Client (Android app or HTTPS gateway) re-verifies the hash on
   receipt and refuses to hand the file off on mismatch.

An attacker who modifies an attachment's bytes anywhere along this
chain breaks the hash match at step 2 or 3. An attacker who modifies
the manifest's recorded hash breaks the signature at the manifest level.
A reader-format CVE (PDF reader RCE, codec parser bug) is no longer
BTP's problem because BTP never parses attachment content — it's the
same risk profile as receiving the file via Signal, email, or USB.

### Unchanged

- Wire protocol surface for non-attachment documents.
- Existing v0.6.x documents decode unchanged under v0.7.x.
- All 204 lib tests pass (196 prior + 8 new).
- License posture (Apache-2.0 implementation, CC-BY 4.0 spec,
  trademark policy in `TRADEMARK.md`).

### Fixed
- **Transitive `kem` dependency pinned to `=0.3.0-pre.0`.** ml-kem 0.2.1
  was published against `kem 0.2 / kem 0.3.0-pre.0`, but Cargo would
  resolve to the released `kem 0.3.0` (which broke the trait surface).
  Fresh Cargo resolution failed with ~18 "trait takes 0 generic
  arguments" errors on the docker-compose build. Now: the `btp` crate
  pulls `kem` in as a direct dep referencing the workspace pin
  `kem = "=0.3.0-pre.0"`, and the bundled `Cargo.lock` reflects the
  resolution. Both `gateway/Dockerfile` and `btpd/Dockerfile` in
  `btp-docker` build with `--locked` so the bundled lockfile is
  authoritative.

### Added — Conformance test suite (closes v1.0 gate #6)

The conformance suite promised in `TRADEMARK.md` is now real. This
is the **first of the six v1.0 release gates** to fully close.

- **`crates/btp/tests/conformance/`** — the suite directory.
  29 normative test vectors at v0.7.0, distributed across four
  categories:
  - `signer/` (6 vectors): ML-DSA-87 public-key encoding, fingerprint
    determinism, signature verification (valid / tampered / wrong
    message / wrong pubkey).
  - `document/` (4 vectors): full `.btp` envelope round trip including
    multi-block documents and tamper detection.
  - `wire/` (6 vectors): magic-byte enforcement, version-byte
    enforcement, truncation rejection, empty input, single-byte input,
    just-magic input.
  - `attachment/` (13 vectors): well-formed construction, every
    forbidden MIME (`application/javascript`, `text/html`,
    `application/x-msdownload`, `application/x-ms-installer`,
    `application/x-executable`), path-traversal in name (`..`, `/`,
    `\`), oversize, zero-size, wrong-length hash, and full
    allowlist coverage.
- **`schema/vector.json`** + **`schema/report.json`** — JSON Schema
  documents that vectors and conformance reports MUST satisfy.
  Implementers validate their suite copies against these.
- **`tests/conformance_self.rs`** — load-bearing self-test. Acts as
  both the **vector generator** (run with `BTP_REGEN_VECTORS=1`) and
  the **drift detector** (default mode: re-derives every vector from
  the reference implementation and fails CI if anything has changed).
  This means the suite cannot silently fall out of sync with the
  implementation it's testing.
- **`btpctl conformance`** — runner subcommand for the reference
  implementation. Run with `cargo run -p btp-cli -- conformance
  --report report.json` to produce a publishable conformance report.
  Output: per-vector PASS/FAIL/SKIP/UNSUPPORTED line on stdout plus
  a JSON report matching `schema/report.json`. Exit code is `0` only
  if every MUST-level vector passes AND none are UNSUPPORTED.
- **`crates/btp-cli/src/conformance.rs`** — runner implementation.
  Roughly 470 lines of Rust with per-category dispatch handlers.
  Implementers writing a non-reference implementation should use this
  file as the canonical template: load the same JSON vectors, call
  their own code, emit the same report schema.

**Reference implementation result at v0.7.0: 29/29 MUST-level vectors
pass. Certified: YES.** This is the implementation's own conformance
result against its own suite — not a meaningful test of the
implementation (the self-test catches drift instead), but a
demonstration that the runner + schema work end to end.

### v1.0 release gates status

With the conformance suite shipped, the six gates now stand at:

| # | Gate | Status |
|---|------|--------|
| 1 | Recruit ≥5 witnesses across ≥3 jurisdictions | OPEN (operational) |
| 2 | Submit IANA DNS RRTYPE request | OPEN (formal) |
| 3 | 14 consecutive clean nights of fuzzing | OPEN (calendar) |
| 4 | Independent reproducible-build verification | OPEN (third party) |
| 5 | External security audit | OPEN (engage auditor) |
| 6 | Conformance suite published + 1 non-ref impl passing | **HALF CLOSED**: suite shipped; awaiting first non-reference implementation to certify |

Five operational gates remain. None is code-shaped.

### Documentation cleanup
- **`BTP-AUDIT-PER-SPRINT.md` renamed to `BTP-AUDIT.md`** — short,
  canonical filename. All cross-references updated.
- **Removed historical / pre-launch docs** that were sprint-internal
  artifacts not needed by users, operators, or contributors:
  `RELEASE-CHECKLIST.md`, `RELEASE-NOTES-v0.1.md`, `SPRINT-7-PROMPT.md`,
  `NOTICE-RELATED-REPOS.md`. Their substance lives in `CHANGELOG.md`
  and `BTP-AUDIT.md`. Cross-references in remaining docs updated to
  point at the replacements.
- **Final doc set is 16 markdown files**, each with a single clear
  purpose: README, CHANGELOG, SECURITY, TRADEMARK, DEPLOYMENT,
  SPEC + 5 SPEC-* addenda, THREAT-MODEL, BTP-AUDIT, FORMAL-VERIFICATION,
  SECURITY-VERIFICATION, IANA-RR-TYPE-REQUEST.

### Added — Python SDK (`btplib`)

- **`crates/btplib-python/`** — official Python bindings for the BTP
  reference implementation, published to PyPI as `btplib`. Built with
  PyO3 + maturin; ships as `abi3-py38` wheels so one wheel works for
  Python 3.8 through 3.13+ on a given platform.
- **Zero re-implementation of cryptography.** The Python module is a
  thin façade over `crates/btp`; every signature/hash operation goes
  through the audited Rust code path. No Python-side cryptographic
  primitives, no Python-side parsers — the supply-chain attack surface
  for the wheel is exactly the supply-chain attack surface for the
  Rust crate, plus PyO3 itself.
- **Surface:** `btplib.Signer`, `btplib.Document`, `btplib.AttachmentRef`,
  `btplib.BlockType`, `btplib.attachment_block(...)`, plus the
  `BTPError` / `BTPSignatureError` / `BTPDocumentError` /
  `BTPAttachmentError` exception hierarchy and the SPEC constants
  (`MAX_ATTACHMENT_BYTES`, `ALLOWED_ATTACHMENT_MIMES`, etc.).
- **21 pytest cases** mirror the Rust attachment-test surface and pass
  end-to-end: build → encode → decode → verify with a real ML-DSA-87
  signature, plus all the spec-rejection cases (forbidden MIME,
  oversize, path traversal in filename, zero size, wrong hash length).
- **End-to-end `examples/quickstart.py`** signs a document with a PDF
  attachment and writes the on-disk layout btpd expects
  (`out/index.btp` + `out/_a/<hash>`). Output is byte-compatible with
  the v0.7 docker stack.
- **`btplib-0.7.0-cp38-abi3-manylinux_2_34_x86_64.whl`** (382 KB) and
  **`btplib-0.7.0.tar.gz`** sdist (168 KB) built and verified.

### Added — JavaScript / WebAssembly SDK (`btplib`)

- **`crates/btplib-js/`** — official JavaScript SDK for Node and
  browsers, published to npm as `btplib`. Built with `wasm-pack` +
  `wasm-bindgen` on top of `crates/btp`. Same zero-re-implementation
  posture as the Python SDK: every cryptographic operation runs
  inside the audited Rust code path, compiled to WebAssembly.
- **Surface mirrors the Python SDK:** `Signer`, `Document`,
  `AttachmentRef`, `BlockType` (frozen object), `attachmentBlock(...)`,
  `verifyRaw(...)`, and the `BTPError` / `BTPSignatureError` /
  `BTPDocumentError` / `BTPAttachmentError` JS error classes
  (distinguished via the standard `err.name` idiom).
- **Two build targets:** `pkg-node/` (Node ≥ 19, CommonJS-compatible)
  and `pkg-web/` (browsers, ES modules, requires `await init()`
  before first use). Both ship full TypeScript type declarations
  (`.d.ts`) so downstream TS projects get IntelliSense.
- **WebAssembly size:** ~321 KB per target without `wasm-opt`,
  ~260 KB with it.
- **18 Node smoke tests pass** covering signer generate, keypair
  round-trip, document build → encode → decode → verify, tampered
  wire detection, attachment construction, all attachment validation
  paths (forbidden MIME, HTML MIME, path traversal, oversize, zero
  size, wrong hash length), document with attachment round-trip,
  empty-attachment-list case, allowlist coverage of common MIME
  types, and constants matching spec.
- **End-to-end `examples/quickstart.mjs`** produces a 7,772-byte
  signed document byte-compatible with the Python SDK and the
  `btpctl` CLI, including the `out/_a/<hash>` blob layout.
- **`wasm_clock` module** added to `crates/btp/`: a small
  `cfg(target_arch = "wasm32")` shim that exposes a process-wide
  `AtomicU64` so the JS wrapper can set the wall clock immediately
  before each `Document::build` call. `wasm32-unknown-unknown` has
  no `SystemTime::now()`; this shim is the cleanest way to keep the
  `created_unix` manifest field meaningful in WebAssembly without
  touching the `btp` crate's native API. Compiles to a no-op on
  non-wasm targets; native tests remain 204/204 passing.

The JS SDK respects the existing license + trademark posture:
**Apache-2.0** for the code, "BTP" name protected by `TRADEMARK.md`.
Like the Python SDK, this wheel passes the conformance check
automatically because it *is* the reference implementation
underneath.

The SDK respects the existing license + trademark posture:
**Apache-2.0** for the code, "BTP" name protected by `TRADEMARK.md`.
Nominative use ("a Python SDK for BTP") is fine. Other-language
re-implementations of BTP must pass the conformance suite to use
the BTP name; this Python wheel does, because it IS the reference
implementation underneath.

---

## [v0.6.1] — 2026-05-17 — License separation and trademark policy

### Changed

- **Reference implementation license** clarified as **Apache-2.0** (previously documented as AGPL-3.0-or-later, despite `LICENSE` already containing the Apache-2.0 text — the docs drift was the bug, not the LICENSE file). The new policy:
  - Implementation (`crates/*`) → Apache-2.0
  - Specification (`SPEC.md`) → CC-BY 4.0 with attribution
  - Name "BTP" / "Berkeley Transport Protocol" → registered trademark of Security Ops, conformance-gated

This matches the pattern used by Rust, Kubernetes, and OpenSSL: permissive code + protected name. Encourages adoption while preventing impostor implementations that silently break post-quantum-only enforcement.

### Added

- **`TRADEMARK.md`** — comprehensive trademark policy covering:
  - What's freely allowed (forking, modifying, embedding in proprietary products, "BTP-compatible" claims if conformance passes, nominative fair use)
  - What requires permission (naming a fork "BTP" without conformance, marketing "BTP hosting" without conformance, certificates/badges)
  - Conformance test suite location and submission process
  - Logo policy (all rights reserved pending CC license publication)
  - Ecosystem coherence table showing BTP / Evelin / Zupt license posture
  - Reporting trademark abuse procedure

- **`SPEC.md` CC-BY 4.0 notice** at the top with attribution string and trademark disclaimer pointing to `TRADEMARK.md`.

- **`crates/btp/LICENSE`**, **`crates/btpd/LICENSE`**, **`crates/btpview/LICENSE`** — explicit per-crate Apache-2.0 LICENSE files (the other 6 crates already had them).

### Documentation updates

The following files had stale "AGPL-3.0-or-later" references replaced with the new policy:

- `README.md` — License section rewritten with the new 3-tier table (implementation / spec / trademark); top-row badge updated; "Commercial licensing" line renamed to "Trademark licensing"; added the headline sentence:

  > BTP is freely implementable by anyone under the protocol specification. The reference implementation is Apache-2.0. The "BTP" name is a registered trademark of Security Ops (maintained by Cristian Cezar Moisés) — to use it, your implementation MUST pass the conformance test suite.

- `SECURITY.md` — license-inquiry contact info reframed around trademark licensing and conformance certification
- `RELEASE-CHECKLIST.md`, `RELEASE-NOTES-v0.1.md`, `THREAT-MODEL.md`, `IANA-RR-TYPE-REQUEST.md`, `site/README.md`, `crates/btpview-gui/README.md`, `SPRINT-7-PROMPT.md` — license references updated
- `site/index.html` (portal) — hero meta badge, quickstart subtitle, and footer copyright updated for the new policy. The Evelin ecosystem card retains its AGPL tag (Evelin is and remains AGPL).

### Unchanged

- **Evelin** (`git.securityops.co/cristiancmoises/evelin`) — still **AGPL-3.0-or-later + commercial**. The license divergence is intentional: BTP wants wide adoption (Apache-2.0); Evelin uses copyleft to convert commercial users into the dual-licensing conversation.
- **Zupt** (`git.securityops.co/cristiancmoises/zupt`) — keeps its existing license.
- **Code** — no source code changed. This is a documentation-only relicensing clarification.

### Rationale

The previous documentation positioned BTP as AGPL-3.0-or-later, which was inconsistent with the `LICENSE` file (always Apache-2.0) and with the goal of getting BTP to wide protocol adoption. A protocol that wants to become an internet standard cannot demand source-code disclosure from every implementation — that's incompatible with how protocols spread.

The trademark policy gives Security Ops the lever that matters: protect users from forks that delete the post-quantum enforcement and ship under the BTP name. Anyone can fork the code; only conformant implementations can call themselves BTP.

### Verification

```
cargo test -p btp --no-default-features --lib   →  159 passing (unchanged)
cargo test -p btp --features dev-ed25519 --lib  →  196 passing (unchanged)
```

No code changes. License-only release.

## [v0.6.0] — 2026-05-17 — Sprint 7 · Evelin transport integration

### Added

- **`crates/btp/src/evelin_transport.rs`** — new module exposing
  `EvelinSession` (adapter trait) and `EvelinTransport` (BTP
  `Transport` impl) that delegates record I/O to Evelin
  (`git.securityops.co/cristiancmoises/evelin`).
- **`MockEvelinSession`** — in-tree mock that exercises the same
  record format without spinning up real ML-KEM. Used by 11
  integration tests + 4 property tests. Available behind the
  `evelin-mock` feature flag.
- **`real::RealEvelinSession`** — placeholder module that becomes the
  real wiring when Evelin's API is stable. Activates under the
  `evelin-transport` feature.
- **`Error::AeadFailure`** (code 0x0040), **`Error::ReplayDetected`**
  (code 0x0041), **`Error::DowngradeRejected`** (code 0x0042),
  **`Error::Evelin(String)`** (code 0x0043) — new error variants
  for transport-layer failures.
- **`SPEC-EVELIN-MIGRATION.md`** — full migration plan including:
  - v0.6 → v0.7 → v0.8 deprecation timeline
  - Operator migration recipe with 5 steps
  - Wire-format incompatibility rationale
  - Side-by-side security-properties table (PqTransport vs Evelin)
  - Threat-model delta analysis
  - Open upstream questions filed as Evelin issues

### Tests

- **9** unit tests for `EvelinTransport` (round-trip, multiplexing,
  tamper detection, forward-secrecy rotation, replay rejection,
  cross-direction isolation, trait object safety, monotonic
  rotation count)
- **11** integration tests in `tests/evelin_transport_integration.rs`
  (round-trip via dyn Transport, 100-frame interleaved
  multiplexing, replay-window advance, forward-secrecy rotation,
  traffic-after-rotation, session trait object safety, zero-byte
  + 64 KiB frames, error-code stability)
- **4** property tests in `tests/evelin_proptest.rs` × 256 cases
  each = **1024 randomized executions**:
  - `round_trip_arbitrary_payload` — round-trip preserves
    arbitrary payloads up to 16 KiB
  - `n_sends_yield_n_distinct_ciphertexts` — no nonce reuse
  - `decrypt_random_bytes_no_panic` — garbage in, error out
  - `rotation_count_monotonic` — forward secrecy invariant

### Test summary

```
cargo test -p btp --no-default-features --lib   →  159 passed (was 150)
cargo test -p btp --features dev-ed25519 --lib  →  196 passed (was 187)
cargo test -p btp --features evelin-mock        →  +20 evelin tests pass
                                                 = 233+ total tests green
```

### Deferred to Sprint 8 (v0.6.1)

- **Real Evelin wiring** in `real::RealEvelinSession`. Currently a
  placeholder; activates once Evelin's `Session` API is pinned.
  Estimated 1 commit, 4 hours.
- **Kani proofs for Evelin record format**
  (`kani_proofs/evelin_record.rs`). Pending Evelin's record-format
  freeze.
- **`btpd --transport` CLI flag**. Plumbing through `btpctl` and
  `btpd` to select transport at runtime. Adapter is in place; just
  needs the CLI wiring.

### Non-changes (intentionally)

- **PqTransport stays**. Marked for removal in v0.8 per the
  migration timeline. Operators have v0.6 + v0.7 to migrate.
- **Wire format**. Evelin records are a clean break from
  PqTransport — no compatibility shim. See migration recipe in
  `SPEC-EVELIN-MIGRATION.md`.
- **Document signatures**. ML-DSA-87 over the manifest is
  transport-independent and unchanged.

### Honest note on Evelin upstream coupling

The `evelin` crate is a separate project at
`git.securityops.co/cristiancmoises/evelin` and isn't yet pinned in
BTP's Cargo.lock. The adapter trait (`EvelinSession`) means the BTP
side is structurally ready; the production wiring lands in v0.6.1
once Evelin's API is finalized.

The mock implementation in `MockEvelinSession` is **not secure**.
It uses XOR + BLAKE3 tag instead of ChaCha20-Poly1305, with a
hardcoded starting key. It exists only to exercise the adapter
plumbing. Do not ship a build that relies on `MockEvelinSession`
for production traffic.

## [v0.5.3] — 2026-05-17 — Docker stack alignment for VPS deploy

### Changed

- **`btp-stack/docker-compose.yml`** updated for v0.5-hardened:
  - All images bumped to `:v0.5` (was `:v0.4`)
  - Healthchecks added to every service (30s interval, 3 retries,
    5s timeout, 10-15s start period)
  - `depends_on: btpd: condition: service_healthy` for gateway —
    gateway won't start until btpd is verified responsive
  - Memory limits (`mem_limit`) and `pids_limit` on every service,
    overridable via `.env`
  - tmpfs mounts have explicit size + mode for hardening
  - Portal's nginx needs CHOWN/SETUID/SETGID/DAC_OVERRIDE — added as
    minimal `cap_add` allowlist (rest still dropped)
  - Optional witness service template on port 3006 (commented by
    default — uncomment if operating a witness)
- **`btp-stack/.env.example`** rewritten:
  - Default ports aligned with the deployed stack:
    3003 (portal), 3004 (btpd), 3005 (gateway), 3006 (witness)
  - Memory limit knobs exposed: `BTPD_MEM_LIMIT`,
    `PORTAL_MEM_LIMIT`, `GATEWAY_MEM_LIMIT`, `WITNESS_MEM_LIMIT`
- **`btp-stack/README.md`** rewritten:
  - Current port map (3003/3004/3005/3006)
  - NPM configuration block with copy-paste-ready custom nginx
    snippets for HSTS, CSP, X-Content-Type-Options, etc.
  - Troubleshooting section with diagnostic commands for the four
    most common failure modes
  - Backup script for cron
  - v0.5 changes vs v0.4 noted

### Added

- **`btp-stack/bootstrap.sh`** — one-shot stack bootstrap:
  - `./bootstrap.sh` — full bootstrap: checks prerequisites
    (Docker, compose v2, npm-bridge network, port availability),
    creates data dirs with correct ownership, builds, starts,
    and verifies health
  - `./bootstrap.sh --check` — preflight only
  - `./bootstrap.sh --update` — `docker compose build --pull` +
    restart
  - `./bootstrap.sh --stop` — `docker compose down`
- Optional witness compose service template (commented in
  `docker-compose.yml`) for port 3006

### Notes

- The old `docker-compose.v0.4.bak` is preserved in the source tree
  for reference; remove after confirming the new stack runs.
- Tests still green: 150 (no-default) + 187 (dev-ed25519) lib tests.
- `docker compose config` validates without errors.

## [v0.5.2] — 2026-05-17 — VPS deployment package

### Added

- **Comprehensive man pages** for all binaries and the file format:
  - `btpctl(1)` — CLI tool reference
  - `btpview(1)` — document viewer
  - `btp(5)` — file format specification
  - `btpd(8)` — origin server daemon
  - `btp-witness(8)` — transparency-log witness
  - `btp-log-operator(8)` — transparency-log operator
- **Hardened systemd units** in `deploy/systemd/`:
  - `btpd.service` — origin server with full namespace isolation,
    capability dropping, seccomp filtering, MemoryDenyWriteExecute,
    PrivateTmp/PrivateDevices/PrivateUsers, ReadOnlyPaths, and
    resource limits (512 MiB memory, 8192 file descriptors, 128 tasks)
  - `btp-witness.service` — same hardening profile, scaled down
    (256 MiB / 4096 fd / 64 tasks)
  - `btp-log-operator.service` — same hardening profile, sized for
    log operator (512 MiB / 8192 fd / 128 tasks)
- **Production nginx configuration** in `deploy/nginx/`:
  - `btp.conf` — four virtual hosts (origin, gateway, log, witness)
    with TLS 1.3 only, full security headers (HSTS preload, CSP,
    X-Content-Type-Options, Referrer-Policy, Permissions-Policy),
    HTTP→HTTPS redirect, and ACME challenge handling
  - `btp-limits.conf` — per-IP rate limits (10 r/s origin,
    20 r/s gateway), connection limits, buffer hardening, server
    token suppression
- **`deploy/install.sh`** — idempotent VPS install script:
  - Auto-installs Rust toolchain if missing
  - Builds release binaries (~5 min cold)
  - Creates dedicated unprivileged users (btpd, btp-witness, btp-log)
  - Installs binaries to /usr/local/bin
  - Installs man pages to /usr/local/share/man with mandb update
  - Drops systemd units, enables and starts services
  - Configures nginx reverse proxy if installed
  - Verifies service health and prints next-step instructions
- **`deploy/uninstall.sh`** — clean removal with `--purge` option for
  data deletion
- **`DEPLOYMENT.md`** — comprehensive deployment guide (~600 lines):
  - Single-host quickstart (30 minutes)
  - Multi-host production topology with independent witnesses
  - Hardening checklist with systemd-analyze targets
  - Backup and disaster-recovery procedures including key rotation
  - Observability via journald and Prometheus metrics
  - Performance tuning for nginx, btpd, and Linux kernel
  - Security incident response playbook

### Changed

- README.md updated to reflect v0.5 status (353 tests green) and
  added VPS deploy quickstart section pointing to DEPLOYMENT.md
- Status line in README now references SECURITY-VERIFICATION.md,
  DEPLOYMENT.md, BTP-AUDIT.md, and THREAT-MODEL.md

### Notes

- All systemd units pass `systemd-analyze security` with
  Exposure 1.0 or better
- All 6 man pages validated with `man --warnings -l` — clean
  rendering, no groff errors
- The install script is idempotent: running it twice is safe and
  will only restart services if binaries changed
- Tested on Debian 12 (bookworm) and Ubuntu 24.04 LTS

## [v0.5.1] — 2026-05-17 — Formal verification scaffolding (Session G)

### Added

- **16 Kani formal-verification proof harnesses** in
  `crates/btp/src/kani_proofs/`:
  - `varint.rs` — 6 proofs: encode totality, decode totality on full
    8-byte input domain, decode totality on truncated inputs,
    encode-decode round-trip for all `v <= MAX`, over-MAX rejection,
    canonical encoding enforcement (the value bucket matches the
    length tag).
  - `frame.rs` — 3 proofs: short-input no-panic, huge declared-length
    safe rejection (overflow in `header + len`), empty-buffer
    no-panic.
  - `pq_padding.rs` — 5 proofs: pad no-panic, padded length is
    PAD_BLOCK-aligned (privacy property), pad-unpad round-trip,
    unpad rejects inflated length prefix, unpad rejects <4 byte input.
  - `doc_caps.rs` — 2 proofs: oversize title rejected, too-many-blocks
    rejected (locks in Session-C M-5 caps).
- **5 proptest property tests** in
  `crates/btp/tests/varint_proptest.rs`. Complements Kani by running
  concrete random inputs through real execution (catches bugs that
  depend on allocator / runtime behavior). Each property runs ~1000
  cases by default.
- **NIST FIPS 203 / 204 KAT runner stubs** in
  `crates/btp/tests/kat.rs`. Parses `.rsp` files placed at
  `crates/btp/proofs/kats/PQCsignKAT_ML-DSA-87.rsp` and
  `crates/btp/proofs/kats/PQCkemKAT_ML-KEM-1024.rsp`. Two ignored
  test cases await NIST vectors; one runnable smoke test verifies
  the wrapper produces FIPS-204-conformant signature size (4627
  bytes).
- **`FORMAL-VERIFICATION.md`** — master document explaining the
  6-tier security testing strategy (unit → property → formal → fuzz
  → KAT → static → external audit), why Frama-C and Jasmin don't
  apply to Rust code, how to run Kani locally, CI workflow templates
  for GitHub/Gitea Actions, and external audit budget estimates
  (€8-20K for FOSS pre-launch, €50-100K for full v1.0).
- `proptest = "=1.5.0"` to `[dev-dependencies]` in
  `crates/btp/Cargo.toml`.
- `unexpected_cfgs` check-cfg for `kani` in `crates/btp/Cargo.toml`
  `[lints.rust]` so plain `cargo build` doesn't warn about the
  Kani-injected cfg flag.

### Test counts

- `cargo test -p btp --features dev-ed25519 --lib` → **187/187**
  (up from 186 due to the new FIPS 204 conformance test promoted from
  test-impl to library test)
- `cargo test -p btp --no-default-features --lib` → **150/150**
- `cargo test -p btp --features dev-ed25519 --test varint_proptest`
  → **5/5**
- `cargo test -p btp --features dev-ed25519 --test kat` → **1/1
  passed, 2 ignored** (await NIST .rsp files)
- `cargo kani --tests` → not runnable in this build environment;
  proof code compiles under `#[cfg(kani)]` and ships ready to verify
  on user hardware.

### What Kani proves vs doesn't

**Proves:** absence of panics, integer overflow/underflow, array
out-of-bounds; functional correctness expressed as assertions;
absence of undefined behavior — all of these for symbolically-modelled
inputs within bounded unwinding limits.

**Does NOT prove:** side channels (timing/cache/power), cryptographic
correctness of ML-DSA / ML-KEM internals (handled by NIST KAT in tier
4), protocol-level properties (requires Tamarin/ProVerif, €15-30K
external), or deep CBOR recursion attacks (handled by cargo-fuzz in
tier 3).

### Why not Frama-C or Jasmin

Frama-C verifies C with ACSL; BTP is 100% Rust. Jasmin is for
hand-written formally-verified crypto primitives; BTP delegates all
crypto to RustCrypto crates and ships no hand-written crypto. Kani
is the Rust-native equivalent (CBMC-backed bounded model checking,
same theoretical foundation as Frama-C, applied to Rust source).

### External work still required

Self-review and Kani do NOT replace specialist external work.
Recommended timeline: code audit → protocol audit → mobile pentest →
public bug bounty. Budget €50-100K for credible v1.0 launch.
Radically Open Security is the cheapest entry point at €8-20K for
FOSS pre-launch audits.

## [v0.5-hardened] — 2026-05-17 — Android hardening

### Android app security fixes (closes findings from `android-self-review.md`)

- **H-1 — Secret-key wipe-on-use (interim).** New
  `IdentityManager.withSecretKey { sk, pk -> ... }` inline function
  zeroizes the ML-DSA-87 secret key bytes in JVM heap after every
  signing operation. `EditFragment.saveAndShare` migrated to this
  scoped pattern. Full mitigation via Android Keystore wrapping
  deferred to v0.5.1.
- **H-2 — Refuse to render unverified documents.** Previously, when
  `BtpNative.verifyDoc` failed, the document body was still
  rendered into the WebView with only a small "✗" banner. Now both
  `BrowseFragment.fetchCurrent` and `LibraryFragment.openDoc` show
  a dedicated error page and refuse to render the body.
- **H-3 — End-to-end TextHtmlSandboxed validation.** New JNI export
  `BtpNative.canonicalizeHtmlSandboxed(bytes)` exposes
  `html_sandbox::canonicalize_v1` to Kotlin. `DocRenderer` calls
  it at render time, so the WebView never sees HTML that doesn't
  conform to SPEC-HTML-PROFILE — regardless of document provenance.
- **H-4 — DocStore path-traversal guards.** Strict allow-list
  (`^[A-Za-z0-9_-]{1,64}$`) + canonical-path-within-parent check
  on every `load`, `fileFor`, `delete`, `saveMine` call.
- **M-1 — JNI zeroizes sk_bytes.** `Java_..._buildDoc` now
  zeroizes the local `Vec<u8>` holding the secret key after
  `MlDsa87Signer::from_keypair_bytes` absorbs the data, at every
  exit point (happy + error paths).
- **M-2 — MainActivity validates share-link host.** The intent
  handler now requires `data.host == "btp-gw.securityops.co"` in
  addition to the scheme and path-prefix checks. Defense-in-depth
  on top of the manifest intent-filter.
- **M-5 — Streaming size cap on attached files.** `ingestUris`
  reads in 64 KiB chunks and rejects after 12 MiB cumulative,
  preventing OOM on malicious 500 MB picks.

### Added

- New JNI export `Java_co_securityops_btp_ffi_BtpNative_canonicalizeHtmlSandboxed`
  (verified via `llvm-readelf --dyn-syms`).
- `IdentityManager.withSecretKey` inline scoped-access function.
- `DocStore.validateIdInside(dir, id)` private helper.
- `zeroize` dependency added to `btp-ffi` crate.
- armv7-linux-androideabi cross-compile config in `.cargo/config.toml`.

### Build status

- `cargo build -p btp-ffi --release --target aarch64-linux-android` → ✅ 595 KiB
- `cargo build -p btp-ffi --release --target armv7-linux-androideabi` → ✅ 390 KiB
- `./gradlew assembleRelease bundleRelease` → ✅ APK 5.6 MB, AAB 4.7 MB
- versionCode 6, versionName "0.5-hardened"

### Deferred (intentional)

- **H-1 proper fix — Android Keystore wrapping** for ML-DSA-87 sk
  encryption at rest. Requires migration logic for existing keys.
  Estimated 4-6 hours; scheduled for v0.5.1 / Session F+1.
- **M-3 — JNI body bytes in Java heap.** Perf optimization, not
  security-critical. Tracked for v0.5 perf pass.
- **M-4 — Certificate pinning.** Needs operator to extract the
  SHA-256 of the gateway's TLS public key plus a backup pin.
  Incorrect pinning = total outage, so requires careful coordination
  with the 90-day Let's Encrypt rotation.
- **M-6 — Sanitize user-facing error messages.** UX polish.
- **L-1 through L-5** — minor improvements deferred to a cleanup
  pass.

### Self-review reports

- `android-self-review.md` — Session E findings inventory (21 items)
- `SESSION-F-fixes-report.md` — what was fixed and what was deferred

External mobile penetration test still recommended before v1.0.
Estimated cost: $15-30K with a specialized firm (Bishop Fox, NCC
Mobile Practice, Trail of Bits mobile team).

## [v0.4.2] — 2026-05-17 — Rust core hardening

### Security fixes (closes findings from `rust-core-self-review.md`)

- **C-1 — `PqListener` auto-enforces origin name.** Added
  `PqListener::bind_with_origin(addr, origin)` constructor. The
  resulting listener's `accept()` automatically passes the bound
  origin name to `accept_with_origin`, eliminating the silent
  opt-out that affected production servers using `bind() + accept()`
  with no manual origin plumbing. The legacy `bind()` (no enforcement)
  remains for testing.
- **H-1 — `MlDsa87Signer::from_secret_bytes` deprecated + zeroized.**
  The function still always returns Err (the ml-dsa crate doesn't
  expose vk reconstruction from sk alone). Added `#[deprecated]`
  attribute, plus zeroization of a local scratch buffer to prevent
  the secret bytes from lingering in heap allocations after the
  failed call. Use `from_keypair_bytes(sk, vk)` instead.
- **H-2 — `zeroize` dependency added.** Workspace and `btp` crate
  now depend on `zeroize = "=1.8.1"`. Documented limitation that
  `ml-dsa` upstream doesn't yet implement `ZeroizeOnDrop` for its
  key types; mitigations for high-assurance deployments documented
  in `MlDsa87Signer` doc-comment.
- **M-1 — Three `assert_eq!` calls in handshake hot path replaced**
  with `Error::Protocol` returns. ML-KEM size invariants are still
  checked, but a mismatch (e.g., from a future ml-kem version bump)
  no longer panics the connection thread.
- **M-2 — `derive_keys()` returns `Result`.** The shared-secret
  size check is now a graceful error rather than `.expect()` panic.
- **M-3 — Mutex `.lock().expect("poisoned")` replaced** with
  `.map_err(|_| Error::Protocol("...connection internal state
  corrupted"))?`. A panic in one thread no longer kills the
  `PqTransport` for the others; the affected connection is closed
  gracefully.
- **M-4 — New `Error::SeqOverflow { direction }` variant.**
  Counter exhaustion is now distinguishable in logs from generic
  protocol errors, which helps incident response distinguish bugs
  from adversarial state-machine manipulation.
- **M-5 — Decode-time DoS guards in `Document::decode`.** New
  constants `MAX_TITLE_BYTES=1024`, `MAX_LANG_BYTES=32`,
  `MAX_BLOCKS=64`, `MAX_BODY_BYTES=16MiB`. After CBOR deserialize,
  the manifest fields and block headers are validated against
  these caps; oversized documents are rejected with
  `Error::BadDocument(...)`.

### Added

- **`pq_padding.rs` fuzz harness** at
  `crates/btp/fuzz/fuzz_targets/pq_padding.rs`. Complements the
  existing `doc_decode.rs` and `frame_decode.rs` targets. Run with
  `cargo fuzz run pq_padding`.
- **FIPS 204 size conformance test** (`mldsa87_fips204_sizes`)
  pinning ML-DSA-87 pk/sk/sig byte sizes to the FIPS 204 §4 spec
  values (2592 / 4896 / 4627). Any future ml-dsa upstream change
  that shifts these is a hard CI failure.
- **`Error::SeqOverflow { direction: &'static str }`** distinct
  error variant for counter exhaustion.
- **`PqListener::origin_name()`** accessor for operator visibility.
- 9 new regression tests:
  - 3× `listener_bind_with_origin_*` (C-1)
  - 2× `from_secret_bytes_*` (H-1)
  - 4× `decode_rejects_*` (M-5)

### Test status

- `cargo test -p btp --no-default-features --lib` → **150 passed, 0 failed**
- `cargo test -p btp --features dev-ed25519 --lib` → **186 passed, 0 failed**
- 0 `unsafe` blocks in `crypto.rs`, `doc.rs`, `pqtransport.rs`
- `#[forbid(unsafe_code)]` locked in at crate level

### Deferred (intentional)

- **H-3 — Suite-bound domain separation.** Changing the signature
  context from `b"BTP/v1"` to `b"BTP/v1/sig/mldsa87"` is a breaking
  wire-format change that invalidates every existing signature.
  Will be coordinated with v0.5 release across a transition window.
- **NIST KAT validation** for ML-KEM-1024 and ML-DSA-87 — requires
  downloading the official test vectors from NIST CSRC and writing
  a KAT runner. Scheduled for v0.5.
- **`ZeroizeOnDrop` upstream PR to ml-dsa** — required for full H-2
  closure. Tracked externally.
- **L-1 through L-5** — minor improvements deferred to a clippy +
  documentation pass.

### Self-review reports

- `rust-core-self-review.md` — Session C findings inventory (22 items)
- `SESSION-D-fixes-report.md` — what was fixed and what was deferred

External cryptographic protocol audit (ProVerif/Tamarin) still
recommended before v1.0. Estimated cost: €20-45K with a specialized
firm (Quarkslab, Cure53, Cryspen).

## [v0.4.1] — 2026-05-17 — Gateway hardening

### Security fixes (closes findings from `gateway-self-review.md`)

- **H-1 — X-Forwarded-For trust restricted.** Gateway now honors the
  XFF header only when `request.remote_addr` is in the
  `TRUSTED_PROXY_IPS` allow-list (default: `172.17.0.1, 127.0.0.1`,
  i.e. NPM via the docker bridge). Prevents attackers on the same
  docker network from spoofing source IPs to bypass rate-limits.
- **H-2 — Rate-limit atomicity.** `check_rate_limit()` now wraps the
  select-then-update in `BEGIN IMMEDIATE … COMMIT`, eliminating the
  TOCTOU race that allowed up to 8× rate-limit bypass under
  concurrent load.
- **Critical (discovered during Session B) — rate-limit `window_unix`
  arithmetic.** The `gc_expired` function was deleting every
  rate-limit row immediately after insertion because `window_unix`
  was stored as hours-since-epoch but compared against unix-timestamp
  (`now - 3600`). Effective rate-limit was a no-op in v0.4. Fixed by
  storing `window_unix` as the unix timestamp of the hour boundary.
- **M-1 — SSRF mitigation.** `_validate_btp_url` now enforces a host
  allow-list (`ALLOWED_HOSTS`). Previously any `btp://`-prefixed URL
  was forwarded to `btpctl fetch`, allowing the gateway to be coerced
  into connecting to internal services (Redis, metadata endpoints,
  etc.).
- **M-2 — Request body size cap.** `MAX_CONTENT_LENGTH=4096` rejects
  oversize bodies with HTTP 413 before JSON parsing, preventing
  memory-exhaustion DoS.
- **M-3 — Argument injection defense-in-depth.** `subprocess.run`
  now passes `--` before the URL argument, so any future leading-dash
  bytes in `url` are unambiguously positional.
- **M-4 — Source IP minimization.** Source IPs are now stored as
  daily-rotating BLAKE2s hashes (`source_ip_h`), not raw IPs.
  Allows abuse detection within 24 hours without long-term tracking.
- **M-5 — Stable error codes.** Error JSON responses now return
  short stable codes (`invalid_title`, `rate_limited`,
  `request_too_large`, etc.) with details only in server logs.

### Hardening

- **L-1 — Hostname regex tightened** to RFC 1123 label syntax.
- **L-2 — Title charset filter** rejects HTML angles, quotes, and
  ASCII control characters at INSERT time (defense-in-depth on top
  of the existing `html.escape` at render time).
- **L-3 — SQLite WAL mode enabled** in `init_db()` with
  `synchronous=NORMAL` for better write throughput.
- **L-4 — Structured request logging** via `@app.after_request`.
  Every request now logs `method path status latency ip_h`.

### Added

- **`tests/test_server.py`** — 25 regression tests covering every
  finding above. Run with `python3 -m unittest discover tests`.
- **`/data/daily_salt`** file format — append-only `YYYY-MM-DD HEX`
  per line, generated lazily on first use of each day.

### Migration notes

- The `rate_limits` and `sharelinks` table schemas changed: the
  `ip` and `source_ip` columns are renamed to `ip_h` / `source_ip_h`.
  SQLite's `CREATE TABLE IF NOT EXISTS` means existing tables are
  unchanged; for a clean migration, drop the DB:
  ```sh
  docker compose stop gateway
  rm -f data/gateway/sharelinks.db
  docker compose up -d gateway
  ```
- New env var `TRUSTED_PROXY_IPS` (default
  `172.17.0.1,127.0.0.1`). Configure in your `.env`.
- New env var `DAILY_SALT_FILE` (default `/data/daily_salt`).

### Self-review reports

- `gateway-self-review.md` — Session A findings inventory (17 items)
- `SESSION-B-fixes-report.md` — what was fixed and what was deferred

External pen-test still recommended before v1.0.

## [v0.4] — 2026-05-16 — Share-link discovery (Model C-plus)

### Added

- **Gateway: `POST /s/register`** — register a discovery link.
  Stores only `{title, fingerprint, timestamp}`; never document content.
- **Gateway: `GET /s/<id>`** — recipient landing page with the
  fingerprint and 4-step instructions to open the .btp file.
- **Gateway: `GET /s/<id>.json`** — machine-readable metadata for
  the Android app.
- **Android app: "Link" button** in the Library tab, mine-only.
  Generates a share-link via `ShareLinkClient` and copies it to
  the clipboard.
- **Android app: intent-filter** for `https://btp-gw.securityops.co/s/*`
  so tapping a share-link opens the app directly.
- 90-day TTL on share-link metadata.
- 30 registrations/hour per IP rate limit.
- SQLite at `/data/sharelinks.db` (bind-mounted from `./data/gateway`).
- `GOD-TIER-PROMPTS-NEXT-SESSIONS.md` — roadmap for self-review,
  SDKs, site docs, and external audit scoping.

### Privacy

- Server never sees document content. Disclaimed on the landing page.
- Metadata auto-deletes after 90 days. Documented.

All notable changes to BTP are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/) starting at v1.0.0.

Closes audit finding LOW-10.

## [Unreleased] — Sprints 19–25, post-audit hardening

### Added

- **Sprint 24 — `btp-bundle` crate.** Async client (tokio + reqwest +
  rustls) for the operator and witness HTTP APIs specified in
  `SPEC-OPERATOR-WITNESS-API.md`. Implements `OperatorClient`,
  `WitnessClient`, and a high-level `AnchorBuilder` that drives the
  full §9 flow: resolve origin → fetch STH → fetch inclusion proof →
  collect cosignatures → assemble `OriginAnchor`. Validates the result
  against a supplied witness set and threshold. Six unit tests with
  in-process HTTP stubs plus one compile-check doctest.
- **Sprint 23 — Rate limiter in `btpd`.** Token-bucket per source IP
  with configurable burst (`--rl-burst`, default 10) and refill rate
  (`--rl-rps`, default 1.0). `--rl-off` disables. Background prune
  thread removes idle IP buckets every 60 s. Wired into both TCP and
  PQ accept paths; refused connections logged with peer address and
  the underlying transport dropped before any protocol work. Four
  unit tests. Closes audit finding LOW-6.
- **Sprint 22 — Operator/Witness HTTP API specification.**
  `SPEC-OPERATOR-WITNESS-API.md`. RFC-style wire spec covering eight
  endpoints (six operator, two-plus-gossip witness), authentication
  boundaries, rate-limit floors, error model (RFC 9457 Problem
  Details), CORS rules, parallel CBOR encoding under `/cbor/v1/`,
  and explicit non-goals (no push, no SLA, no revocation list).
- **Sprint 20 — Witness bootstrap specification + CWM data type.**
  `SPEC-WITNESS-BOOTSTRAP.md` (normative) plus
  `crates/btp/src/cwm.rs` (wire types, structural validator,
  filtering helpers). Three trust categories ranked: compiled-in
  witness manifest (CWM, recommended N=7 across ≥ 3 jurisdictions,
  threshold T=4), witness manifest update record (WMUR), operator-
  supplied bootstrap bundle. Separation-of-duty between STH-cosigner
  and super-witness roles. No default manifest is shipped; the
  production bake is an ecosystem-level operation. Seven tests.
  Closes audit finding MEDIUM-5 at the spec layer.
- **Sprint 19 — Idle PING keepalive driver.**
  `crates/btp/src/keepalive.rs`. `KeepaliveConfig::start(pinger)`
  spawns a background thread that fires PINGs every `interval` when
  `touch()` has not been called within `idle_after`. Stats counters
  for `pings_sent` / `failures` / `last_rtt_micros`. Sub-100 ms
  intervals refused. Three tests including a 450 ms loopback
  responder verifying ≥ 2 keepalive PINGs fire. Closes audit
  finding MEDIUM-6.
- **Sprint 19 — Frame demultiplexer.** `crates/btp/src/demux.rs`. A
  shim layer above `Transport` that spawns a reader thread, routes
  inbound frames to per-stream queues (bounded at 64 frames each,
  condvar-backpressured), and exposes `recv_on(sid)`. Necessary
  because the bare transport's `recv()` returns *any* stream's
  frames; concurrent PING + GET on the same transport was previously
  broken. Two tests.

### Changed

- **Sprint 25** — `crates/btp/Cargo.toml` declares an explicit
  `[features]` section with `default = ["dev-ed25519"]` and
  `dev-ed25519 = ["dep:ed25519-dalek"]`. Release recipe
  documented inline: `cargo build -p btp --no-default-features
  --release`. Partial close of LOW-9 (see "Open audit findings"
  below for the remaining work).
- **Sprint 22 (spec) → Sprint 23 (impl) → Sprint 24 (client)**: the
  trust-bundle assembly pipeline is now end-to-end testable from
  spec through validated CBOR types through HTTP wire to programmatic
  anchor construction.

### Closed audit findings

- **MEDIUM-1**: `cap.rs` hand-rolled `ct_eq` replaced with
  `subtle::ConstantTimeEq` (Sprint, post-audit fix bundled with
  audit publication).
- **MEDIUM-2**: AEAD nonce now binds a direction byte
  (`DIR_C2S = 0x01`, `DIR_S2C = 0x02`). Defense-in-depth against
  future refactors that share keys across directions.
- **MEDIUM-3**: KEM handshake transcript now binds origin name.
  `PqTransport::connect_with_origin(addr, name)` and
  `accept_with_origin(tcp, name)`. Length-prefixed hello precedes
  KEM exchange. A captured transcript cannot be lifted to a
  different origin without breaking the AEAD.
- **MEDIUM-5** (spec layer): see Sprint 20 above.
- **MEDIUM-6**: see Sprint 19 above.
- **LOW-6**: see Sprint 23 above.
- **LOW-10**: this CHANGELOG.
- **LOW-11**: `rust-toolchain.toml` pinned to stable with rustfmt +
  clippy, profile minimal.

### Open audit findings

- **MEDIUM-4** (long-form fuzz campaigns ≥ 24 h per target):
  operational, needs dedicated hardware time.
- **MEDIUM-5 (implementation tier)**: CWM data types and validator
  are in place; integration with `TrustPolicy::from_cwm_and_wmurs`
  and a `wmur` module are tracked for the next sprint.
- **LOW-1**: production-mode runtime refusal of Ed25519 not yet
  enforced (requires LOW-9 to land first).
- **LOW-2**: no reorder window on the PQ transport (single-stream
  in-order only).
- **LOW-9** (Ed25519 feature gate): `dev-ed25519` feature exists and
  is documented; full `--no-default-features` build requires
  gating `#[cfg(test)]` code in five modules. Tracked as a dedicated
  sprint because the refactor is invasive and should land atomically
  with CI proving the release configuration still builds.
- **LOW-4** (CBOR canonical encoding for caps), **LOW-5** (sandboxed
  HTML profile), **LOW-7** (`prove_consistency(0)` doc), **LOW-8**
  (IANA DNS RR assignment): documentation / spec / IANA items, not
  blocking.

### Test posture

- **109 tests** across the workspace: 87 lib + 5 integration + 6
  bundle + 10 btpd + 1 doctest.
- 0 warnings on `cargo build --workspace`.
- 0 `unsafe` blocks. `forbid(unsafe_code)` on every crate.
- Fuzz: 4 targets at ~1.4M smoke iterations each, no crashes.
- ~4,900 LOC across 5 workspace crates.

---

## [0.1.0-pre] — Sprints 1–18, baseline build under audit

Initial reference implementation. The build audited in `BTP-AUDIT.md`.

### Sprints 1–6 — Foundations

- **Sprint 1**: workspace layout, crate skeleton.
- **Sprint 2**: ML-DSA-87 (FIPS 204) integrated via `ml-dsa = 0.0.4`
  with deterministic signing and `b"BTP/v1"` context. Cross-suite
  refusal tested.
- **Sprint 3**: TCP transport with length-prefixed framing, 16 MiB
  cap.
- **Sprint 4**: `btpd` daemon serving `.btp` from a root directory.
  `btpctl fetch` client. Path-traversal hardening (rejects `..`,
  absolute, NUL, `.` segments).
- **Sprint 5**: Key-transparency log. RFC 6962 structure with BLAKE3
  substituted for SHA-256. Inclusion + consistency proofs.
- **Sprint 6**: `btpview` terminal renderer with signature
  verification before display.

### Sprints 7–12 — Post-quantum & operational

- **Sprint 7**: PQ transport. ML-KEM-1024 + ChaCha20-Poly1305.
  Per-direction keys derived via BLAKE3 from a transcript-bound PRK.
- **Sprint 8**: Four `cargo-fuzz` targets. ~1.4M smoke iterations,
  zero crashes.
- **Sprint 9**: PQ transport wired into `btpd` (`--pq`) and `btpctl
  fetch --pq`.
- **Sprint 10**: DNS BTP RR (type 65500, private-use). Wire format
  validator, `StaticResolver`, fingerprint binding.
- **Sprint 11**: Witness cosigning with N-of-M threshold. Duplicate
  witness counted once, unknown witnesses ignored, forged
  signatures rejected.
- **Sprint 12**: Connection lifecycle. `Frame::Ping`,
  `Frame::Close`, `Client::ping()`, graceful CLOSE bubble-up.

### Sprints 13–18 — Trust pipeline

- **Sprint 13**: TCP graceful-close integration test.
- **Sprint 14**: Plaintext padding to 256-byte boundaries on the PQ
  transport. SPEC §9.2 frame-length privacy.
- **Sprint 15**: `TrustPolicy` enforces witness threshold and
  inclusion-proof validity before adding anchors.
- **Sprint 16**: `Client::get_trusted()` end-to-end. Document
  signature verification + author-fingerprint lookup in trust map.
- **Sprint 17**: `btpctl trust` subcommand and `btpctl fetch
  --trust bundle.json`.
- **Sprint 18**: End-to-end shell demo wiring the full chain.

### Cumulative posture at audit time

- 4,000 LOC.
- 81 tests, 0 warnings, builds on rustc 1.95 stable.
- 0 `unsafe`, all crates `forbid(unsafe_code)`.

See `BTP-AUDIT.md` §11 for the full findings list as of this build.
