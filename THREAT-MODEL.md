# BTP Threat Model

**Status:** Companion to `SPEC.md` and `BTP-AUDIT.md`.
**Audience:** auditors, integrators, and anyone deploying BTP in
production.
**Last revised:** end of Sprint 74.

This document states what BTP v0.1 defends against, what it does
*not* defend against, and the assumptions every defense rests on.
Every assumption listed here is one an attacker can attack — knowing
which assumption is broken is the first step in any compromise
investigation.

The structure follows the standard STRIDE shape (Spoofing,
Tampering, Repudiation, Information disclosure, Denial of service,
Elevation of privilege), but the substance is BTP-specific: the
adversary is more powerful than the typical web threat model
because BTP is designed for a future where TLS-style PKIs are
either compromised, coerced, or unavailable.

---

## 1. Adversary model

### 1.1 What the adversary can do

A BTP-grade adversary is assumed capable of:

1. **Full passive network observation.** Every packet on every link
   is visible.
2. **Full active network manipulation.** The adversary can drop,
   replay, reorder, and inject packets. This includes DNS
   responses, HTTPS responses (for transcript publication),
   operator HTTP API responses, and witness HTTP API responses.
3. **Compromise of any single witness.** The adversary can fully
   control the signing key and behavior of any one (or more, see
   §3.2) witnesses in the federation.
4. **Compromise of any single transparency-log operator.** Same
   as above for any one (or more, see §3.4) log operators.
5. **Compromise of any single CA in any existing PKI.** BTP must
   not depend on any CA, including a hypothetical "BTP CA".
6. **Quantum computational resources.** Sufficient to break
   factoring, discrete log (including over elliptic curves), and
   anything else covered by Shor's algorithm. Symmetric primitives
   and lattice-based primitives are assumed to remain hard.
7. **Coercion of physical parties.** Subpoenas, NSLs, and
   equivalent compulsion processes in any single jurisdiction.

### 1.2 What the adversary cannot do

A BTP-grade adversary is assumed incapable of:

1. **Breaking ML-KEM-1024 (NIST FIPS 203).** If this is broken,
   BTP's confidentiality property is gone. v0.1 does not implement
   hybrid encryption with a classical KEM as a hedge; see §6.3.
2. **Breaking ML-DSA-87 (NIST FIPS 204).** If this is broken,
   BTP's signature property is gone.
3. **Breaking BLAKE3.** Specifically: finding collisions, or
   finding preimages for 32-byte outputs, in less than ~2^128
   work. If broken, the entire transparency log structure collapses.
4. **Breaking ChaCha20-Poly1305.** Specifically: distinguishing
   ciphertext from random, or forging a MAC, in less than ~2^128
   work for confidentiality or ~2^64 work for integrity.
5. **Simultaneous compromise of >1/3 of super-witnesses across
   >1 jurisdiction.** This is the central trust assumption (§3.2).
   Federations sized below this threshold are explicitly out of
   scope for v0.1.
6. **Compromising the user's local device.** Endpoint security is
   out of scope; BTP defends data in transit and at the trust-anchor
   layer, not at rest on the user's machine.

### 1.3 What the adversary may do, but BTP does not detect

A BTP-grade adversary may also:

1. **Run a side-channel attack against a witness or operator
   process.** BTP makes no constant-time guarantee about its
   network-facing daemons beyond what `subtle::ConstantTimeEq`
   provides for capability-MAC comparison. Cache-timing,
   power-analysis, and acoustic side channels are out of scope.
2. **Mount a traffic-analysis attack.** Connection patterns, byte
   counts, and timing are observable. BTP does not pad traffic or
   delay frames; it is not Tor.
3. **Selectively delay individual packets.** As long as the
   adversary stays within the keepalive interval, no anomaly is
   detected.

If an integrator's threat model includes these, they need a layer
above BTP (Tor, padding, mixnet) to handle them.

---

## 2. Threat surfaces and their defenses

Each subsection describes a threat, the defense BTP provides, and
the assumption the defense rests on. **The assumption is the
attack surface.**

### 2.1 Server impersonation

**Threat.** An attacker controls the network path between the user
and the intended origin, and tries to convince the user's BTP
client that the attacker is the origin.

**Defense.** The origin's ML-DSA-87 public key is committed in a
transparency log entry signed by the operator and cosigned by
witnesses. The client refuses to connect to any origin whose
current public key does not match a verified log entry with a valid
witness cosignature chain back to the embedded CWM trust root.

**Assumption.** The CWM embedded in the client binary at build time
truthfully names the witnesses the user trusts. This is the bottom
turtle. A maintainer who ships a CWM containing
attacker-controlled witnesses can impersonate any origin to that
build's users.

**Mitigation of the assumption.** Reproducible builds (Sprint 48 +
the reproducible-build section of `BTP-AUDIT.md`) make it possible for any party to
verify that a shipped binary contains the CWM the source claims.
Diverse independent verifiers raise the cost of a tampered binary
to "all verifiers compromised simultaneously".

### 2.2 Transcript tampering (passive observer)

**Threat.** An attacker reads the user-to-origin transcript and
recovers the cleartext.

**Defense.** ML-KEM-1024 wraps a session key; ChaCha20-Poly1305
encrypts every frame on the channel with a counter-based nonce
that includes a direction byte (Sprint 21 / MEDIUM-2 closure). The
origin name is bound into the KEM transcript (Sprint 21 / MEDIUM-3
closure) so a transcript from one origin cannot be replayed against
another.

**Assumption.** ML-KEM-1024 and ChaCha20-Poly1305 remain hard
under the adversary's quantum capability.

**Mitigation of the assumption.** Algorithm agility is in the
protocol: the `Suite` byte (0x01 for ML-DSA-87, 0xFE for Ed25519,
others reserved) lets v0.2 introduce a hybrid suite without
breaking the wire format. The v0.1 line does not implement hybrid
encryption (§6.3).

### 2.3 Transcript tampering (active man-in-the-middle)

**Threat.** An attacker rewrites bytes in flight.

**Defense.** Same as §2.2 — every frame is AEAD-protected. A
modified ciphertext fails the Poly1305 tag check; the client tears
down the connection. Replay across directions is prevented by the
direction byte in the nonce.

**Assumption.** The MAC forgery probability of ChaCha20-Poly1305
is ~2^-64 per attempt. After 2^32 attempts the probability
approaches 1; in practice each connection is short and a forgery
attempt requires re-keying.

### 2.4 Equivocation by a transparency-log operator

**Threat.** A compromised log operator serves two different STHs
(Signed Tree Heads) for the same tree size to different clients —
one with the legitimate origin's public key, one with the
attacker's substitute.

**Defense.** Every STH is fetched by witnesses, which cosign it.
A client requires N (per CWM) cosignatures from distinct
witnesses for any STH it trusts. If the operator equivocates,
witnesses see two STHs with the same tree size but different root
hashes; the witness that signed the second one flips into
"misbehaving operator" mode and refuses to cosign further.

**Assumption.** At least N witnesses are honest. At least one of
them sees both STHs (i.e., the attacker cannot perfectly partition
the witness network). In practice the assumption holds because
witnesses are operationally independent (different hosting, admins,
jurisdictions).

**Closes since Sprint 53:** witness now fails closed when
`/v1/log/consistency` is unreachable rather than silently skipping
the consistency check. This was INFO-5.

**Mitigation of the assumption.** Witness persistence (Sprint 51 +
HMAC-protected state, Sprint 54): a witness restart cannot wipe
its cosignature history, so equivocation against pre-restart STHs
is still detected. Operator persistence (Sprint 49 + journal-first
ordering, Sprint 50): an operator restart cannot lose log entries.

### 2.5 Compromised witness producing forged cosignatures

**Threat.** An attacker compromises a witness's signing key and
produces cosignatures the witness never actually issued.

**Defense.** The CWM trust root requires a quorum of cosignatures
(typically T_super >= ceil(N_super * 2/3)). A single compromised
witness cannot meet the quorum alone.

**Assumption.** No more than (N_super - T_super) super-witnesses
are compromised simultaneously. With T_super = ceil(2N/3), an
attacker must compromise more than 1/3 of the super-witness set.

**Closes since Sprint 57:** the 2/3 threshold is hard-enforced in
the CWM validator (`(2*N+2)/3`). This was INFO-2.

**Limit.** If 1/3+ of super-witnesses across multiple jurisdictions
are simultaneously compromised, BTP's trust model fails. This is
not a gap in BTP per se — it's the security/availability trade-off
of any Byzantine fault tolerant system.

### 2.6 Compromised CWM-shipping party

**Threat.** The maintainer who ships the binary substitutes
attacker-controlled witnesses into the CWM.

**Defense.** **None at the protocol level.** This is the bottom
turtle.

**Mitigation.** Defense in depth via independent verification:
- Reproducible builds (Sprint 48)
- Diverse rebuilds by independent parties (`BTP-AUDIT.md`
  B.2)
- Source-code transparency (Apache-2.0 reference implementation) so anyone can read
  the CWM from a built binary and check it against the source
- Public CWM publication: the maintainer commits to publishing the
  CWM at a well-known URL before each release, so users can
  cross-check `nm $(which btpd) | grep EMBEDDED_CWM_BYTES`
  against the published value

### 2.7 Capability forgery

**Threat.** A user receives an attenuated capability and tries to
extend it back to a stronger one, or create a brand-new capability
that verifies.

**Defense.** Macaroon-style HMAC chain: each caveat extends the
chain via `tag = MAC(prev_tag, canonical-cbor(caveat))`. Without
the root key (held only by the issuing origin), an attacker can
attenuate (extend the chain) but cannot drop caveats or alter
existing ones.

**Assumption.** BLAKE3 keyed-hash is a secure MAC. The root key is
secret to the origin. The CBOR encoding of caveats is canonical.

**Closes since Sprint 62:** the CBOR encoding goes through a single
chokepoint (`canonical_caveat_bytes`) with a documented contract,
preventing future Caveat variants from introducing non-canonical
encodings that would let an attacker craft two different caveat
sequences with the same MAC. This was LOW-4.

**Constant-time MAC compare:** `subtle::ConstantTimeEq` since
Sprint Audit-1 (MEDIUM-1 closure).

### 2.8 Sandboxed HTML escape

**Threat.** A document author embeds HTML in a TextHtmlSandboxed
block intending to (a) execute JavaScript in the renderer, (b)
exfiltrate data via image/link loads, (c) phish via spoofed UI
chrome, or (d) crash the renderer.

**Defense.** SPEC-HTML-PROFILE v1 enforces a closed allowlist of
43 elements and a per-element attribute matrix. No `<script>`, no
`<style>`, no `<img>`, no `<iframe>`, no `<form>`, no inline CSS,
no `javascript:` URLs, no `data:` URLs, no remote loads of any
kind. Profile-conforming HTML cannot reach the network. Renderer
content is visually distinguished from document content.

**Assumption.** The validator (`btp::html_sandbox::validate_v1`)
correctly enforces the profile. Renderer-side enforcement
(Sprint 66) re-validates incoming documents so a tampered
document cannot bypass producer-side validation.

**Adversarial test coverage:** Sprint 70 added 15 tests covering
case-variant attacks (`<SCRIPT>`, `JavaScript:`), whitespace-padded
URLs (` javascript:`), namespaced attributes (`xlink:href`,
`xmlns`), and deep-nesting / oversize-content limits.

**Limit.** Profile v1 forbids tables. If an attacker can convince
a renderer to ship v2 prematurely, they get tables — which open
a small layout-side-channel surface (cells of attacker-chosen width
can leak information via observable layout). v2 is post-v0.1.

### 2.9 Frame deserialization confusion

**Threat.** An attacker sends a malformed frame whose declared
length is larger than its actual content, hoping to overread into
adjacent memory or cause a length-confusion attack downstream.

**Defense.** Every frame decode does explicit length validation
before any slice access. `usize::try_from(declared_length)` is
used instead of `as usize` to defend 32-bit targets (Sprint 71 /
MEDIUM-8 closure). `checked_add` prevents header+length overflow.

**Regression coverage:** Sprint 72 added a test that hand-builds a
frame declaring `varint(u64::MAX)` and asserts decode returns Err
rather than panicking.

**Limit.** ciborium itself is the CBOR parser. BTP trusts
ciborium's bounds-checking. Pinned at a specific version
(`=X.Y.Z` workspace deps); a future ciborium vulnerability would
warrant a coordinated update.

### 2.10 Merkle proof manipulation

**Threat.** A log operator constructs an inclusion or consistency
proof that verifies against the published STH but does not
actually correspond to the claimed leaf.

**Defense.** RFC 6962-style domain-separated leaf hashing (`0x00`
prefix) and inner hashing (`0x01` prefix) prevent second-preimage
attacks across layers. Proof verification reconstructs the root
hash from the leaf and audit path; any deviation produces a
different root.

**Assumption.** BLAKE3 second-preimage resistance.

**32-bit defense:** Sprint 71 hardened `Log::prove_inclusion(m)`
and `prove_consistency(m)` against `m as usize` truncation; the
bug would have let an attacker request a proof for a small leaf
index and have the daemon compute the proof against a different,
smaller index on 32-bit targets.

### 2.11 Rate-limit evasion

**Threat.** An attacker mounts a connection-rate attack from a
range of IPs they control, hoping to exhaust the operator or
witness daemon.

**Defense.** Per-IP token bucket in `btpd::ratelimit`. IPv4 keyed
per /32; IPv6 keyed per /64 (Sprint 58 / INFO-3 closure) so an
attacker controlling a single /64 allocation cannot cycle through
2^64 source addresses to evade the limit.

**Assumption.** The attacker does not control a contiguous IPv6
block larger than /64. (This is generally true; ISPs allocate /48
to /56 to customers, then /64 per home network. An attacker with
a /56 has 256 buckets to work with, not 2^64.)

**Info-leak fix:** Sprint 60 (INFO-6 closure) gates the
"buckets-tracked" diagnostic behind `--rl-verbose` so the daemon's
stderr does not leak the count of distinct sources to anyone
reading the log.

### 2.12 URL parsing attacks

**Threat.** An attacker provides a `btp://` URL designed to confuse
the parser into one of: header injection (via CR/LF), path
traversal (via `..`), port confusion (port 0 or >65535), or
IPv6-ambiguity.

**Defense.** Strict total `btp::url::parse` (Sprint 47). 25
property tests cover the documented rejection cases. The parser
rejects: uppercase scheme variants, userinfo, fragments, query
strings, missing/invalid ports, path traversal, ASCII control
chars, non-ASCII bytes, hosts >253 bytes, unbracketed/unterminated
IPv6, IPv6 without explicit port.

**Sandboxed HTML defense in depth:** `href` validation in
`html_sandbox` (Sprint 64) restricts schemes to `btp://` or
`#fragment` only; rejects `javascript:`, `http:`, `data:`, all
case variants.

---

## 3. The trust hierarchy

Every BTP defense ultimately reduces to one of these trust roots.
Compromising the root invalidates every defense above it.

### 3.1 Embedded CWM (the strongest root)

The CWM is the named set of trusted witnesses. It is embedded into
the client binary at build time and cannot be changed without
rebuilding. Trusting BTP means trusting:

1. The maintainer who builds the binary you run, OR
2. Your own reproducible-build verification of the source they
   claim to have built from

This is identical to trusting any rooted system (apt key, distro
signing key, browser's CA store) — but with the explicit goal of
making the trust root small enough that an independent verifier
can read all of it.

### 3.2 Super-witness quorum

Inside the CWM, super-witnesses have the authority to mint WMUR
(Witness Manifest Update Record) updates that replace the CWM
itself. The threshold T_super >= ceil(N_super * 2/3) means an
attacker must compromise > 1/3 of super-witnesses simultaneously.

The 2/3 ratio is the BFT minimum: any lower and a minority partition
could falsely claim authority.

### 3.3 Origin signing key

The origin's ML-DSA-87 key signs every served document and every
session-establishment transcript. Compromise of an origin's
signing key compromises that origin's content but no others —
isolation by design.

**Key rotation:** the protocol supports it via a new log entry
with the new public key, but v0.1 does not script the rotation
procedure. Manual rotation works today; automated rotation is
post-v0.1.

### 3.4 Log operator signing key

The operator signs every STH. Compromise of an operator key lets
the attacker mint arbitrary STHs — but those STHs need witness
cosignatures to be trusted, so a key compromise alone is not
sufficient. The attacker also needs to compromise the witness
threshold.

---

## 4. Out-of-scope explicitly

BTP v0.1 does **not** provide:

1. **Anonymity.** The user's IP address is visible to every hop.
   BTP must be tunneled through Tor / I2P / similar for anonymity.
2. **Traffic analysis resistance.** Connection sizes, durations,
   and timing patterns are observable. No padding, no mixing, no
   chaff frames.
3. **Forward secrecy after long key compromise.** Each session
   has its own KEM-derived key, so a transcript captured today
   cannot be decrypted by compromising the long-term key
   tomorrow. But: an attacker who logs every transcript and then
   compromises ML-KEM-1024 itself can decrypt them all
   retroactively. Forward secrecy is per-session, not against
   primitive-level cryptanalytic advances.
4. **Endpoint security.** Malware on the user's device, a
   compromised CPU microcode, or a kernel-level attacker reading
   process memory all bypass BTP entirely.
5. **Availability under DDoS beyond per-/64 rate limiting.**
   Volumetric attacks at the network layer are out of scope; BTP
   assumes upstream infrastructure (anycast, scrubbers) handles
   them.
6. **Resistance to legal compulsion across multiple jurisdictions
   simultaneously.** Federation across 3+ jurisdictions raises
   the cost but does not eliminate it. A coordinated subpoena
   campaign targeting 1/3+ of super-witnesses across all
   federation jurisdictions breaks the trust model.
7. **Cryptographic agility for primitives BTP currently uses.**
   The `Suite` byte allows new suites in v0.2+, but v0.1 itself
   is locked to ML-KEM-1024 + ML-DSA-87 + ChaCha20-Poly1305 +
   BLAKE3. If any one of those is broken before v0.2 ships,
   v0.1 fails.

---

## 5. What an attacker should attack first

If you are an attacker reading this document to plan an attack on
a BTP deployment, the following are the highest-yield targets,
ordered by expected return on effort:

1. **The shipped binary.** Compromise the maintainer's build
   environment and substitute a CWM. Defeats every defense in
   one move. Counter: reproducible builds, diverse verification.
2. **One super-witness at a time, over time.** Wait for federation
   members to make individual mistakes (key leaks, server
   compromises). Once you have 1/3+ of super-witnesses, you can
   mint WMUR updates and rotate the CWM at will. Counter: 2/3
   threshold (Sprint 57), persistent witness state (Sprint 51),
   independent jurisdictions.
3. **The user's device.** Endpoint compromise bypasses BTP
   entirely. Counter: out of scope — handled by the user's OS
   security posture.
4. **A primitive break.** Cryptanalytic breakthrough on ML-KEM-1024
   or ML-DSA-87 retroactively breaks every captured transcript.
   Counter: post-v0.1 hybrid suites, transcript-retention policies.

---

## 6. Known weaknesses (the LOW findings list, explained)

These are the 5 documented LOWs still open after Sprint 72. None
are exploitable as currently deployed; all are documented design
choices or external dependencies.

### 6.1 LOW-1: Ed25519 deployment policy

`Suite::ClassicalEd25519` exists in the codebase for dev builds.
Release builds compiled `--no-default-features` contain zero
Ed25519 symbols (verified via `nm`). The shipped v0.1 binary will
be the release build per `BTP-AUDIT.md`.

**Why it's open:** the maintainer hasn't formally committed to
the release-build policy in writing. The recommendation in the
release checklist is "refuse Ed25519 in v0.1"; once that's
documented in `CHANGELOG.md`, LOW-1 closes.

### 6.2 LOW-2: no reorder window in STH cosigning

Witnesses cosign STHs in the order they fetch them. If a witness
fetches STH(n+1) before STH(n), it might cosign the later one
first. This is not a security gap — the consistency-proof check
(Sprint 53 closure of INFO-5) catches any actual inconsistency.

**Why it's open:** it's a documented operational quirk, not an
exploit.

### 6.3 LOW-3: BLAKE3-keyed-hash is not a NIST KDF

Several BTP key derivations (witness state HMAC, capability MAC,
transcript binding) use BLAKE3 keyed-hash with domain-tag prefixes
rather than HKDF-SHA256 or a NIST-approved KDF.

**Why it's open and why it's acceptable.** BLAKE3 keyed-hash is
not in the NIST-approved KDF list, but it is a secure PRF under
the same assumptions as the rest of BLAKE3 (which we already trust
for the entire Merkle tree). The domain-tag prefixes prevent
cross-purpose collisions. A more conservative deployment that
needs NIST-FIPS conformance can swap to HKDF-SHA256 in v0.2 via
the suite-byte mechanism.

### 6.4 LOW-7: `prove_consistency(0)` corner case

`Log::prove_consistency(0)` errors rather than returning an empty
proof. This is intentional — a tree of size 0 has no entries —
but the operator HTTP endpoint should ideally surface "tree empty"
as a distinct status. v0.1 treats it as a generic 400.

**Why it's open:** UI polish, not security.

### 6.5 LOW-8: DNS RR type 65500

Currently using a private-use code point pending IANA assignment.
Coexistence with other private-use protocols on the same code
point is unlikely (private use is per-network) but not guaranteed.

**Why it's open:** waiting on IANA Expert Review. The submission
is in `BTP-AUDIT.md`.

---

## 7. How to report a finding

This is v0.1; the disclosure process is informal:

- Open a private issue on the project repository at
  https://git.securityops.co/cristiancmoises/btp/issues with the `security`
  label (visible only to maintainers)
- Or email the maintainer (PGP key fingerprint in `SECURITY.md`)
- Coordinated disclosure: 90 days from confirmed receipt to public
  disclosure, with a hotfix sprint cut against the most-recent
  release tag

The audit-doc cadence (one entry per sprint) means any reported
finding will get a sprint number and a closure record.

---

## 8. Reading list for an auditor

If you are an external auditor evaluating BTP, read these documents
in order:

1. **This file.** Sets the threat model up front so the spec's
   defensive choices make sense.
2. **`SPEC.md`.** The wire format and protocol logic.
3. **`SPEC-WITNESS-BOOTSTRAP.md`.** The CWM / WMUR layer that
   makes everything else trustable.
4. **`SPEC-OPERATOR-WITNESS-API.md`.** The HTTP APIs that operators
   and witnesses expose.
5. **`SPEC-HTML-PROFILE.md`.** The renderer threat surface for
   sandboxed HTML.
6. **`BTP-AUDIT.md`.** The per-sprint narrative — what
   was built, what was found, what was closed. Read this last
   because the spec docs above are needed to understand the
   findings.
7. **`crates/btp/src/`** — the core library. Read in this order:
   `error.rs`, `crypto.rs`, `frame.rs`, `ktlog.rs`, `cwm.rs`,
   `cap.rs`, `pqtransport.rs`, `dns.rs`, `url.rs`, `html_sandbox.rs`,
   `demux.rs`, `keepalive.rs`, `doc.rs`.
8. **The test suite.** `cargo test --workspace` runs 213 tests in
   18 groups, including 6 live-daemon integration tests that
   exercise equivocation detection, forged inclusion proofs,
   tampered persistent state, and renderer-side HTML profile
   enforcement.

Expect 40–80 hours for a competent auditor to develop independent
confidence in the v0.1 implementation. Less than that means
they've trusted the audit doc without verifying; more than that
suggests they've found something worth a sprint.

---

*BTP — Berkeley Transport Protocol. Reference implementation: Apache-2.0. Specification: CC-BY 4.0. "BTP" is a registered trademark of Security Ops.
In Code We Trust.*
