# BTP Protocol Specification

**Version:** 1 (draft)
**Status:** experimental
**Date:** 2026-05
**Editor:** Cristian Cezar Moisés &lt;sac@securityops.co&gt;
**License:** [CC-BY 4.0](https://creativecommons.org/licenses/by/4.0/) — you may copy, redistribute, remix, transform, and build upon this specification for any purpose, including commercially, with attribution to "Cristian Cezar Moisés / Security Ops, https://btp.securityops.co".

> The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
> **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in
> this document are to be interpreted as described in RFC 2119 / RFC 8174.

> **Trademark notice:** The names "BTP" and "Berkeley Transport Protocol" are trademarks of Security Ops. The reference implementation in `crates/` is Apache-2.0 — fork freely. To call YOUR implementation "BTP", your implementation MUST pass the conformance test suite in `crates/btp/tests/conformance/`. See [`TRADEMARK.md`](./TRADEMARK.md).


---

## 1. Introduction

BTP is an application-layer protocol designed to supersede HTTP and
HTTPS. It runs on top of the Evelin transport, which provides
post-quantum confidentiality, integrity, and authenticity using
ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204), and ChaCha20-Poly1305.

This document specifies the wire format, request/response semantics,
authorization model, document format, and threat model of BTP
version 1.

### 1.1 Goals

1. **Resist quantum adversaries.** No classical-only cryptography appears
   anywhere in the normative path.
2. **Resist a hostile origin.** Responses are content-addressed and
   signed; clients verify independently of who delivered them.
3. **Resist a hostile network.** Inherited from Evelin.
4. **Resist a hostile content author.** Documents declare their content
   types from a closed registry; sandboxed HTML rejects scripts and
   network access.
5. **Be implementable in a small library.** Closed schema, fixed-enum
   methods and statuses, no header soup.

### 1.2 Non-goals

- Backwards compatibility with HTTP/1, HTTP/2, HTTP/3, TLS, or cookies.
- Anonymity (handled by separate overlay networks such as Tor; BTP
  is privacy-respecting but does not aim to hide the client IP).
- Application-layer transcoding (this is Zupt's job).

### 1.3 Relationship to Evelin

BTP requires the underlying transport to provide:

- AEAD per-packet confidentiality and integrity under fresh keys derived
  from a hybrid KEM (post-quantum + classical) handshake.
- Replay protection (sliding sequence-number window).
- Independent stream multiplexing with per-stream ordering.
- A liveness mechanism (keepalive).

Evelin satisfies these. BTP implementations **MUST NOT** present
themselves as BTP-conforming if the transport beneath them does not
provide all of the above; in particular, classical-only TLS is not
acceptable.

---

## 2. Notation

- `u8`, `u16`, `u32`, `u64`: unsigned big-endian integers.
- `varint`: QUIC variable-length integer (RFC 9000 §16); two MSBs of the
  first byte encode length (1, 2, 4, or 8 bytes). Maximum value 2^62 − 1.
- `cbor(T)`: canonical CBOR encoding (RFC 8949) of structure `T`.
- `blake3(x)`: 32-byte BLAKE3 keyed or unkeyed hash of `x`.
- `||`: byte-string concatenation.
- `MAC(k, m) = blake3-keyed(k, m)` truncated to 32 bytes.

---

## 3. URL scheme

The URL scheme is `btp`. Authority is the origin name. Paths are
percent-decoded by the client before being placed in REQUEST frames.

```
btp-URL = "btp://" authority path-absolute [ "?" query ]
```

Default port: **4434/udp** (reserved here, IANA registration pending).

Clients **MUST NOT** automatically dereference `btp:` URLs without an
origin's public key being verifiable against either:

- DNSSEC-validated `BTP` resource records (see §4), **or**
- a user-configured trust anchor with a fingerprint pin.

There is no "trust on first use" without an explicit pin operation.

---

## 4. Origin discovery — the `BTP` RR

A new DNS resource record carries an origin's signing-key fingerprint
and the network endpoint where its BTP daemon listens. The endpoint
is independent of the owner name so a BTP origin can be served from
infrastructure independent of its DNS authority.

```
BTP  RDATA = {
    port              : u16         ; network byte order. port 0 reserved.
    fpr_len           : u8          ; MUST equal 32 in this version.
    origin_fingerprint: bytes[32]   ; BLAKE3-256 of the ML-DSA-87 public key.
    host_len          : u8          ; MUST be > 0 and ≤ 253.
    target_host       : ASCII bytes ; hostname (no trailing dot, no NUL,
                                      no whitespace).
}
```

Total RDATA length = 36 + `host_len` bytes ∈ [37, 289].

The `origin_fingerprint` is *not* a trust anchor in itself — it is a
key-transparency log lookup key. Clients **MUST** retrieve the full
public key from the operator's KT log (discovered out-of-band, see
§3) and verify (a) the full key's BLAKE3-256 matches the
`origin_fingerprint`, (b) the log entry binding the key to the origin
name is included in an STH cosigned per the trusted CWM
(`SPEC-WITNESS-BOOTSTRAP.md`).

Clients **MUST** validate the `BTP` record via DNSSEC. If DNSSEC is
not available, clients **MUST** fall back to a configured
BTP-Discovery service over a BTP connection to a trust-anchor origin.

The RR type code point is provisionally `TYPE65500` from the IANA
private-use range pending Expert Review; see `IANA-RR-TYPE-REQUEST.md`.

---

## 5. Connection lifecycle

1. **Resolve.** Client resolves the authority, fetches and validates the
   `BTP` record, retrieves the transparency-log inclusion proof for
   `keyhash`, and pins the public key for this connection.
2. **Handshake.** Client initiates an Evelin handshake to the resolved
   endpoint. The Evelin handshake binds the post-quantum KEM exchange to
   the origin's identity via a `Bind` extension carrying `keyhash`.
3. **Operate.** Client and server exchange BTP frames over Evelin
   streams.
4. **Close.** Either party MAY emit a `CLOSE` frame on any stream, or
   the underlying transport's connection close.

A BTP connection is bound to **exactly one origin**. Clients **MUST
NOT** coalesce streams across origins on a single transport.

---

## 6. Frame format

BTP frames are carried inside Evelin streams. Each frame on the wire is:

```
frame = type:u8 || length:varint || body:cbor
```

The `length` is the byte length of the CBOR `body`. The CBOR body's
structure is determined by `type`. Clients **MUST** reject frames whose
CBOR contains keys not present in this specification.

### 6.1 Type registry

| Tag  | Name        | Direction        | Body                                                      |
|------|-------------|------------------|-----------------------------------------------------------|
| 0x01 | REQUEST     | client → server  | method, path, capability?, if_none_match?                 |
| 0x02 | RESPONSE    | server → client  | status, content_digest?, content_type?, length?           |
| 0x03 | DATA        | both             | payload (bytes), fin (bool)                               |
| 0x04 | SIGCHAIN    | server → client  | signature, log_proof                                      |
| 0x05 | CLOSE       | both             | reason_code (u16), message (string)                       |
| 0x06 | CAP_OFFER   | server → client  | macaroon (cbor-encoded Capability)                        |
| 0x07 | PING        | both             | nonce (16 bytes)                                          |
| 0x08 | ATTENUATE   | server → client  | original (digest), attenuated (cbor-encoded Capability)   |

### 6.2 REQUEST

```
Request {
    method          : Method,
    path            : string,
    capability      : Option<Digest>,   ; blake3 of the macaroon
    if_none_match   : Option<Digest>,   ; content-digest from a prior response
}

Method enum {
    GET    = 0x01,
    PUT    = 0x02,
    DELETE = 0x03,
    SUBMIT = 0x04,    ; form-style; idempotency-keyed (see §6.2.1)
}
```

There are no other methods. There is no method tunneling. Clients **MUST
NOT** send `Method` values not listed above.

#### 6.2.1 SUBMIT idempotency

A `SUBMIT` request **MUST** carry a freshly generated 16-byte nonce in
its capability's `Nonce` caveat. The server **MUST** treat repeated
SUBMITs with the same nonce as duplicates and return the original
response.

### 6.3 RESPONSE

```
Response {
    status          : Status,
    content_digest  : Option<Digest>,   ; blake3 of the concatenated body
    content_type    : Option<string>,   ; e.g. "application/btp"
    length          : Option<u64>,
}

Status enum {
    OK                   = 200,
    CREATED              = 201,
    NO_CONTENT           = 204,
    REDIRECT             = 301,
    NOT_MODIFIED         = 304,
    BAD_REQUEST          = 400,
    UNAUTHORIZED         = 401,   ; capability missing
    FORBIDDEN            = 403,   ; capability rejected
    NOT_FOUND            = 404,
    GONE                 = 410,
    PAYLOAD_TOO_LARGE    = 413,
    TOO_MANY_REQUESTS    = 429,
    SERVER_ERROR         = 500,
    NOT_IMPLEMENTED      = 501,
    UNAVAILABLE          = 503,
    CAPABILITY_REQUIRED  = 511,
}
```

The status registry is **closed**. No `2xx`/`4xx`/`5xx` extension. New
statuses require a spec revision.

### 6.4 DATA

```
Data {
    payload : bytes,
    fin     : bool,
}
```

Servers **MUST** pad payloads to a 64-byte boundary in production
profiles (see §11.2 for the rationale and exact rule).

### 6.5 CLOSE — reason-code registry

Reason codes are 16-bit; the upper byte is a category, the lower byte
is a refinement.

| Code   | Meaning                                |
|--------|----------------------------------------|
| 0x0001 | transport error                        |
| 0x0002 | malformed frame                        |
| 0x0003 | unknown frame type                     |
| 0x0004 | unsupported protocol version           |
| 0x0010 | signature verification failed          |
| 0x0011 | transparency proof missing/invalid     |
| 0x0012 | content digest mismatch                |
| 0x0020 | capability rejected                    |
| 0x0030 | document format invalid                |
| 0x0040 | rate limit                             |
| 0x00FF | application closed normally            |

---

## 7. Stream identifiers

Stream IDs are 62-bit varints with the following bit assignments:

- bit 0 (LSB): `0` = client-initiated, `1` = server-initiated
- bit 1: `0` = bidirectional, `1` = unidirectional
- bits 2..62: monotonic counter per (role, directionality) pair

This mirrors QUIC's allocation but is reapplied at the BTP layer for
strict accounting. The two layers do not share counters.

---

## 8. Capabilities

BTP **does not** use cookies, bearer tokens, or session identifiers.
Authorization is granted via **capabilities** — macaroon-style tokens
that bind a server-only root key to a list of typed caveats through a
chained HMAC.

### 8.1 Encoding

```
Capability {
    root_id  : string,           ; opaque server-key identifier
    caveats  : list<Caveat>,
    tag      : 32 bytes,          ; MAC chain final value
}
```

The tag is computed as:

```
tag0  = MAC(root_key, root_id)
tag_i = MAC(tag_{i-1}, cbor(caveat_i))
```

### 8.2 Caveat registry

Caveats are typed predicates. Unknown caveats **MUST** be rejected.

| Variant      | Body                | Predicate                                            |
|--------------|---------------------|------------------------------------------------------|
| PathPrefix   | `prefix: string`    | request path starts with `prefix`                    |
| Before       | `unix_secs: u64`    | request time < `unix_secs`                           |
| After        | `unix_secs: u64`    | request time ≥ `unix_secs`                           |
| Audience     | `id: string`        | server identity fingerprint hex == `id`              |
| Methods      | `allow: bytes`      | request method ∈ `allow`                             |
| Nonce        | `nonce: 16 bytes`   | server-tracked uniqueness (replay defense)           |
| MaxBytes     | `bytes: u64`        | bytes delivered under this cap ≤ `bytes`             |

### 8.3 Attenuation

Any holder of a capability MAY produce an **attenuated** capability by
appending a new caveat and extending the HMAC chain. Attenuation is
monotonic: caveats can only *restrict* — never relax — the cap.

### 8.4 Verification

A server **MUST**:

1. Recompute the HMAC chain using its root key for `root_id`.
2. Compare the final value to `tag` in constant time.
3. Evaluate every caveat predicate against the request context.
4. Reject if any check fails. The CLOSE reason on the relevant stream
   is `0x0020`.

---

## 9. The `.btp` document format

A `.btp` file is the primary content type carried by BTP. It is
binary, signed, and content-addressed at the block level.

### 9.1 Layout

```
file = magic || cbor(Document)
magic = "BTP\x01"

Document {
    manifest    : Manifest,
    bodies      : list<bytes>,        ; same length and order as manifest.blocks
    signature   : Signature,           ; over the canonical hash
}

Manifest {
    title         : string,
    lang          : string,
    author        : PublicKey,
    blocks        : list<BlockHeader>,
    created_unix  : Option<u64>,
}

BlockHeader {
    kind     : BlockType,
    digest   : 32 bytes,                ; blake3 of body
    size     : u64,
    policy   : Option<u16>,             ; for sandboxed HTML, profile version
}
```

### 9.2 Canonical hash

The hash signed by the author is:

```
H = blake3( magic || cbor(manifest) || body_1 || body_2 || ... || body_n )
```

Clients **MUST** recompute `H` and verify `signature` against
`manifest.author` before rendering.

### 9.3 Block-type registry

| Variant              | Description                                                   |
|----------------------|---------------------------------------------------------------|
| TextPlain            | UTF-8 plain text                                              |
| TextMarkdown         | CommonMark + GFM tables; no raw HTML                          |
| TextHtmlSandboxed    | HTML rendered under a strict sandbox (see §9.3.1)             |
| ImagePng / Webp / Avif | Bitmap; dimensions declared, max size enforced              |
| LinkBTP           | Outbound link to another `btp:` URL                        |
| EmbedBTP          | Inline include of another `.btp` document                     |

#### 9.3.1 Sandboxed HTML

Profile version 1 forbids:

- `<script>`, event-handler attributes (`onload`, etc.), `javascript:` URIs
- `<iframe>`, `<object>`, `<embed>`, `<applet>`
- Any remote resource (`href`/`src` pointing to schemes other than
  `btp:` or `data:` with explicit author signature)
- Web fonts loaded over the network
- WebAssembly, WebRTC, WebUSB, all browser-Web-* APIs

Renderers **MUST** enforce these constraints at parse time, not by CSP
header. CSP is a defense in depth, not the boundary.

---

## 10. Key transparency

Every origin signing key **MUST** be witnessed in a public Merkle log.
Servers append a SIGCHAIN frame to each RESPONSE that includes:

- the ML-DSA-87 signature over the canonical response content hash, and
- a Merkle inclusion proof for the signer's `keyhash` against a recent
  log root.

Clients **MUST** maintain a recent set of acceptable log roots (either
out-of-band pinned or fetched from a witness quorum) and reject responses
whose proof does not chain to one of those roots.

Logs are append-only. Origins **MUST NOT** rotate keys without first
publishing a "key-rotation" record signed by the prior key.

---

## 11. Privacy and side-channel hygiene

### 11.1 Banned identifiers

A BTP implementation **MUST NOT** send any of the following at any
layer:

- Cookies, set-cookie equivalents, persistent client state keyed to origin
- A `User-Agent`-equivalent string
- A `Referer`-equivalent header
- Any persistent client-side identifier beyond what is necessary for an
  in-flight transaction

User preferences (language, accessibility) are negotiated via
content-side mechanisms inside `.btp`, not via per-request headers.

### 11.2 Padding

In the "Production" profile (enabled by default), all DATA payloads
**MUST** be padded with zero bytes to the next 64-byte boundary. The
padding length is conveyed by the `length` field in RESPONSE; bytes
beyond `length` are discarded by the client. The transport's AEAD
masks the padding bytes from observers.

### 11.3 Constant-rate idle

Connections SHOULD emit PING frames at a configurable constant rate
during idle periods to mask user activity from the path. Default cadence:
2 Hz with 32-byte random nonces.

---

## 12. Threat model

Adversaries BTP is designed to defeat:

1. **Quantum adversary** (offline harvest-now-decrypt-later) — mitigated
   by the post-quantum cipher suite end-to-end.
2. **Hostile CA / hostile DNS** — mitigated by BTP-RR + DNSSEC and
   transparency log inclusion proofs.
3. **Hostile origin serving inconsistent content** — mitigated by content
   addressing plus signed transparency logs of served digests.
4. **Network adversary** — mitigated by Evelin AEAD and replay window.
5. **Cross-origin tracker** — mitigated by per-origin connection
   isolation, banned identifiers, and capabilities replacing cookies.
6. **Malicious document author** — mitigated by closed block-type
   registry, sandboxed HTML profile, no scripting.

Adversaries BTP does **not** defeat:

- A compromised endpoint (your machine is captured): no protocol can
  help here.
- A traffic analysis adversary with packet-level metadata access over
  long periods: BTP's padding and constant-rate idle raise the cost
  but do not eliminate this.
- Anonymity from the server (use Tor or similar).

---

## 13. Versioning

The `VERSION` constant in this specification is `1`. Future versions
**MUST** be expressed as new specification documents and **MUST NOT**
silently reinterpret existing frame types or caveat variants. Servers
that speak multiple versions advertise them via separate transport
ALPN-equivalent codes.

---

## 14. IANA considerations

- URL scheme: `btp`
- Default UDP port: 4434 (reserved here; permanent allocation requested)
- DNS RR type: `BTP` (numeric code to be assigned)

---

## 15. References

- RFC 2119 / RFC 8174 — Requirement keywords.
- RFC 8949 — Concise Binary Object Representation (CBOR).
- RFC 9000 — QUIC (varint encoding, stream-id convention).
- FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard.
- FIPS 204 — Module-Lattice-Based Digital Signature Standard.
- "Macaroons: Cookies with Contextual Caveats for Decentralized
  Authorization in the Cloud", Birgisson et al., NDSS 2014.

---

## Appendix A. Errata

None yet — this is the first published draft.

## Appendix B. Implementation notes

The reference implementation lives in the `btp` Rust crate alongside
this specification. The `btp-cli` binary (`btpctl`) exercises every
non-transport part of the protocol. The `Loopback` transport in
`btp::transport` is a synchronous in-memory queue and is **not** a
conforming Evelin substitute — wire the real Evelin transport for
network deployments.
