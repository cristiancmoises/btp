# BTP Operator and Witness HTTP APIs

**Status:** Draft, intended for inclusion in `SPEC.md` §10 alongside the witness bootstrap spec.
**Applies to BTP/v1.**

## 1. Purpose

The BTP trust chain (CWM → witnessed STH → KT log inclusion proof → signed `.btp` document) requires a client to assemble several pieces of evidence before it can `get_trusted` a resource. This document specifies the minimal set of HTTP endpoints that **log operators** and **witnesses** expose so a client (or a third-party auditor) can fetch those pieces from the network.

The endpoints described here are **out-of-band relative to BTP itself**. They are served over conventional HTTPS — the security of each endpoint's responses rests on signatures inside the responses, not on the transport. A client that fetches an STH over plaintext HTTP and verifies its operator+witness signatures is no less safe than one that fetches it over HTTPS, although it leaks more metadata to observers.

A reference Rust client for this API lives at `crates/btp-bundle/` (Sprint 23 work item — not yet implemented).

## 2. Notational conventions

- `MUST`, `SHOULD`, `MAY` per RFC 2119.
- Content type for all JSON payloads: `application/json`.
- All binary fields (keys, signatures, digests) are **lowercase hex** in JSON; CBOR variants of these endpoints use the corresponding `bytes` types directly and live under a parallel `/cbor/v1/` path tree. JSON is normative for human inspectability; CBOR is provided for compactness.
- Time values are unsigned 64-bit Unix seconds.
- All error responses follow [RFC 9457 Problem Details for HTTP APIs](https://www.rfc-editor.org/rfc/rfc9457.html).

## 3. Operator API

### 3.1 `GET /v1/log/sth`

Returns the operator's current Signed Tree Head.

**Response 200:**

```json
{
  "tree_size": 4129,
  "root_hash": "a1b2c3...",
  "timestamp": 1715616000,
  "operator_signature": {
    "suite": 1,
    "bytes": "..."
  }
}
```

The `operator_signature` is over `Sth::signing_bytes()` (8-byte tree_size BE || 32-byte root_hash || 8-byte timestamp BE = 48 bytes) under the operator's published ML-DSA-87 key. The operator's PK is fetched from `/v1/log/identity`.

The operator MUST NOT serve an STH whose `tree_size` is smaller than any previously-served STH's `tree_size`. A client that observes a non-monotone `tree_size` MAY report the operator to the witness gossip layer (§5).

### 3.2 `GET /v1/log/identity`

Returns the operator's identity — its long-lived ML-DSA-87 public key plus metadata.

**Response 200:**

```json
{
  "operator_name": "Acme Log Co",
  "pk": { "suite": 1, "bytes": "..." },
  "not_before": 1700000000,
  "not_after": 1731536000,
  "log_url": "https://acme-log.example/"
}
```

Operators rotate this identity every ≤ 12 months. The new identity is announced via a CWM/WMUR update (`SPEC-WITNESS-BOOTSTRAP.md` §2.2).

### 3.3 `GET /v1/log/entry?index={n}`

Returns the leaf entry at log position `n`.

**Response 200:**

```json
{
  "entry": {
    "origin": "example.btp",
    "pk": "0x...",
    "timestamp": 1714000000
  }
}
```

`origin` is the BLAKE3 fingerprint hex of the origin's authoritative ML-DSA-87 public key OR the human-readable origin name; operators choose a policy and document it under `/v1/log/identity`. Mixing modes within one log is forbidden.

### 3.4 `GET /v1/log/inclusion?index={n}&tree_size={m}`

Returns an inclusion proof for leaf `n` against tree size `m`. The client typically passes the `tree_size` from a freshly-fetched STH.

**Response 200:**

```json
{
  "leaf_index": 4128,
  "tree_size": 4129,
  "audit_path": ["a1b2...", "c3d4...", "..."]
}
```

### 3.5 `GET /v1/log/consistency?first={m1}&second={m2}`

Returns a consistency proof between tree sizes `m1` and `m2`, with `1 ≤ m1 ≤ m2`. Verifiable client-side via `ktlog::verify_consistency`.

**Response 200:**

```json
{
  "first_size": 4000,
  "second_size": 4129,
  "path": ["...", "..."]
}
```

### 3.6 `GET /v1/log/find?origin={o}`

Returns the leaf indices at which `origin` was recorded (an origin may have multiple entries over its lifetime — key rotations).

**Response 200:**

```json
{ "origin": "example.btp", "indices": [3217, 4128] }
```

Clients use the most recent index whose timestamp falls within their accepted validity window.

### 3.7 `POST /v1/log/submit`

**Authenticated.** Submits a new origin-key binding for inclusion. Restricted to origin operators; authentication mechanism is operator policy (typically HTTP Basic over HTTPS, or a separate ML-DSA-87 client-auth signature). Out of scope for this spec.

**Request body:**

```json
{
  "origin": "example.btp",
  "pk": "...",
  "self_sig": "...",
  "submission_time": 1714000000
}
```

`self_sig` is an ML-DSA-87 signature by the submitted `pk` over the canonical CBOR encoding of `(origin, pk, submission_time)` with context `b"BTP/v1/log-submit"`. This proves the submitter holds the private key. Operators MUST verify before appending.

**Response 200:**

```json
{ "index": 4129, "sth": { ... } }
```

The returned STH is what the operator commits to after the append. Witnesses subsequently cosign this STH (§4).

## 4. Witness API

### 4.1 `GET /v1/witness/identity`

Returns the witness's identity.

**Response 200:**

```json
{
  "witness_name": "Witness Alpha",
  "jurisdiction": "DE",
  "role": 1,
  "pk": { "suite": 1, "bytes": "..." },
  "not_before": 1700000000,
  "not_after": 1731536000,
  "watches_logs": ["https://acme-log.example/"]
}
```

`role` matches the byte set used in the CWM (`0x01` STH cosigner, `0x02` super-witness, `0x03` both).

### 4.2 `GET /v1/witness/cosign?log={log_url}&tree_size={n}`

Returns a witness's cosignature for a specific STH if (and only if) the witness has independently verified that STH's consistency with the last STH it cosigned for the same log.

**Response 200:**

```json
{
  "log_url": "https://acme-log.example/",
  "sth": {
    "tree_size": 4129,
    "root_hash": "...",
    "timestamp": 1715616000
  },
  "cosignature": {
    "witness_pk": { "suite": 1, "bytes": "..." },
    "signature": { "suite": 1, "bytes": "..." }
  }
}
```

**Response 409 Conflict:** the witness has observed an inconsistency between this STH and a previously-cosigned one for the same log. The response body is a `Problem Details` document whose `extension` includes the conflicting prior STH.

**Response 404:** the witness has not yet cosigned the requested STH. The witness's polling cycle determines latency; SHOULD be ≤ 60 s after the STH is published.

### 4.3 `GET /v1/witness/history?log={log_url}&since={timestamp}`

Returns all cosignatures this witness has issued for the given log since `timestamp`, in tree-size order.

Used by:
- Other witnesses for gossip / split-brain detection.
- Long-running clients that want to follow a log's history without polling per STH.
- Auditors.

**Response 200:**

```json
{
  "log_url": "...",
  "cosignatures": [
    { "sth": { ... }, "cosignature": { ... } },
    { "sth": { ... }, "cosignature": { ... } },
    ...
  ]
}
```

Pagination: clients pass the `timestamp` of the last entry from the previous page.

## 5. Gossip endpoints

### 5.1 `POST /v1/witness/report`

Lets any party report a suspected log misbehavior to a witness.

**Request body:**

```json
{
  "log_url": "...",
  "evidence_type": "two_sths_same_size",
  "evidence": [ { "sth": ..., "operator_signature": ... }, { "sth": ..., "operator_signature": ... } ]
}
```

The witness verifies both signatures; if both verify and they assert different `root_hash` for the same `tree_size`, the witness immediately publishes a misbehavior notice at `/v1/witness/misbehavior` and ceases cosigning that log.

Evidence types: `two_sths_same_size`, `non_monotone_tree_size`, `inconsistent_consistency_proof`.

### 5.2 `GET /v1/witness/misbehavior`

Lists logs the witness has marked as compromised, with attached evidence.

## 6. Rate limits and authentication

The read endpoints (§3.1–3.6, §4.1–4.3, §5.2) MUST be served without authentication and SHOULD NOT require captchas, rate-limit-bypass tokens, or accept-language fingerprinting. They are public infrastructure.

Operators and witnesses MAY rate-limit by IP. Limits SHOULD allow at minimum:

- 1 RPS sustained per IP per endpoint
- 10 RPS burst per IP per endpoint
- 100 RPS sustained per IP for `/v1/log/inclusion`, the most-fetched endpoint

Lower limits SHOULD return `429 Too Many Requests` with `Retry-After`. Limits SHOULD NOT silently drop requests.

## 7. CORS

All read endpoints MUST set:

```
Access-Control-Allow-Origin: *
Access-Control-Allow-Methods: GET
```

There is no cookie surface, no `Origin`-keyed response variance, and no authentication on read endpoints, so unconditional CORS is safe.

## 8. What this spec does NOT do

- It does not specify operator-to-witness push notifications. Witnesses poll. Push is an optimization left to deployments.
- It does not specify a SLA. Witnesses with sub-60s cosign latency are useful; witnesses with hour-scale latency are still useful for long-lived anchors; witnesses with day-scale latency are not useful for interactive browsing but may still serve auditors.
- It does not specify pricing or rate-limiting policy in detail. Operating these services costs money; the protocol is silent on who pays.
- It does not specify revocation. A compromised origin key's mitigation is to log a *new* origin entry binding the same origin name to a new key, after which clients prefer the most recent. There is no "revocation list" because there is no expectation of revocation freshness — clients pin anchors and rotate at their own cadence.

## 9. Interaction with the implementation

A future `crates/btp-bundle/` library exposes:

```rust
pub async fn build_anchor(
    operator: &OperatorClient,    // wraps §3 endpoints
    witnesses: &[WitnessClient],  // each wraps §4 endpoints
    origin_name: &str,
    cwm: &CompiledManifest,
) -> Result<OriginAnchor>;
```

The function:
1. Looks up origin via `GET /v1/log/find?origin=...`.
2. Fetches a current STH (`GET /v1/log/sth`).
3. Fetches inclusion proof for the most-recent index.
4. Queries each witness in `witnesses` for cosignature.
5. Assembles `OriginAnchor { entry, inclusion, witnessed_sth }`.
6. Validates the result against the CWM-derived witness set and threshold.

The returned anchor is what `btpctl fetch --trust` (Sprint 17) consumes.

Async runtime: `tokio` 1.x with `reqwest`. The library is gated behind a `bundle-client` feature flag so the core `btp` crate stays runtime-free.
