# btplib (JavaScript / WebAssembly)

> **B**erkeley **T**ransport **P**rotocol — a post-quantum signed-document protocol.
>
> *Compress everything. Trust nothing. Encrypt always.*

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D19-339933.svg)]()
[![WASM](https://img.shields.io/badge/wasm-bundled-654FF0.svg)]()

`btplib` is the official JavaScript SDK for the **Berkeley Transport
Protocol**. It lets Node.js and browser applications create, sign,
verify, and parse `.btp` documents — including post-quantum-secure
attachments per SPEC-ATTACHMENTS-v0.7.

This package is a **thin wrapper around a WebAssembly build of the
audited Rust reference implementation** (`crates/btp` in the BTP
source tree). Every cryptographic operation runs inside the same
audited code path that powers `btpctl`, `btpd`, and the Android
client. **No cryptography is re-implemented in JS or in the binding
layer.**

## Install

```sh
npm install btplib
```

The package ships pre-built WebAssembly binaries for both Node and
browser targets — no Rust toolchain required at install time.

## Quickstart (Node)

```js
import * as btplib from "btplib";

// 1. Generate an ML-DSA-87 keypair (NIST FIPS 204).
const signer = btplib.Signer.generate();
console.log(signer.fingerprint());  // 64-hex origin identifier

// 2. Build a signed document.
const doc = btplib.Document.build(signer, "Hello, BTP", [
    [btplib.BlockType.TextMarkdown, new TextEncoder().encode("# Welcome\n\nHi.")],
]);

// 3. Serialize to wire bytes.
const wire = doc.encode();          // Uint8Array

// 4. On the receiving side: decode and verify.
const doc2 = btplib.Document.decode(wire);
doc2.verify();                      // throws BTPSignatureError on failure
console.log(doc2.title, doc2.fingerprint);
```

## Quickstart (browser, with a modern bundler)

```js
import init, * as btplib from "btplib/web";

await init();   // load the .wasm; required once before any other call

const signer = btplib.Signer.generate();
const doc = btplib.Document.build(signer, "Hi", [
    [btplib.BlockType.TextMarkdown, new TextEncoder().encode("# Hi")],
]);
const wire = doc.encode();
// ... same API as Node from here.
```

The `init()` call is the browser target's one quirk: WebAssembly
modules must be explicitly fetched before use. The Node target
auto-initialises on import.

## Saving and loading a keypair

```js
const signer = btplib.Signer.generate();
const sk = signer.secretBytes();    // Uint8Array, 4896 bytes
const pk = signer.publicBytes();    // Uint8Array, 2592 bytes

// Persist. Encrypt sk at rest in production code.
import { writeFile, readFile } from "node:fs/promises";
await writeFile("origin.sk", sk);
await writeFile("origin.pk", pk);

// Zeroise the in-memory copy.
sk.fill(0);

// ... later, reload:
const skLoaded = new Uint8Array(await readFile("origin.sk"));
const pkLoaded = new Uint8Array(await readFile("origin.pk"));
const same = btplib.Signer.fromKeypairBytes(skLoaded, pkLoaded);
```

## Attachments (SPEC-ATTACHMENTS-v0.7)

A BTP document can reference arbitrary files — PDF, Office, video,
audio, archives — as **attachments**. The author embeds a
`{name, mime, blake3, size}` record in the signed manifest; the
actual bytes live as a content-addressed blob at
`<origin>/_a/<blake3-hex>`. The recipient verifies the BLAKE3 hash
matches the manifest before doing anything with the file.

```js
import { blake3 } from "@noble/hashes/blake3";

const pdfBytes = new Uint8Array(/* ... */);

const aref = new btplib.AttachmentRef(
    "report.pdf",
    "application/pdf",
    blake3(pdfBytes),       // 32-byte BLAKE3 digest
    pdfBytes.length,
);
const [attachKind, attachBody] = btplib.attachmentBlock(aref);

const doc = btplib.Document.build(signer, "Q3 update", [
    [btplib.BlockType.TextMarkdown, new TextEncoder().encode("# Q3\n\nSee attachment.")],
    [attachKind, attachBody],
]);

// Upload pdfBytes to <origin>/_a/<aref.blake3Hex> separately.
```

The `AttachmentRef` constructor validates every field against the
spec at construction time. Forbidden MIME types
(`application/javascript`, `text/html`, executables) and
path-traversal in filenames are rejected here — malformed refs never
reach a signature.

## Reading a document's attachments

```js
const doc = btplib.Document.decode(wireBytes);
doc.verify();

for (const aref of doc.attachments()) {
    console.log(`${aref.name} (${aref.mime}, ${aref.size} bytes)`);
    console.log(`  fetch from: <origin>/_a/${aref.blake3Hex}`);
}
```

## Error handling

JS doesn't have a real exception hierarchy. Every error this module
throws is a plain `Error` instance with `.name` set to one of:

```
BTPError                 // base — generic protocol error
BTPSignatureError        // verify() failed; signature/digest mismatch
BTPDocumentError         // wire bytes rejected; structure invalid
BTPAttachmentError       // AttachmentRef out of spec
```

```js
try {
    doc.verify();
} catch (err) {
    if (err.name === "BTPSignatureError") {
        console.error("bad signature; do not trust this document");
    } else if (err.name === "BTPDocumentError") {
        console.error("malformed document; reject");
    } else {
        throw err;  // unknown — propagate
    }
}
```

## API reference

### Classes

| Class           | Description |
|-----------------|-------------|
| `Signer`        | ML-DSA-87 keypair. `generate()`, `fromKeypairBytes(sk, pk)`, `secretBytes()`, `publicBytes()`, `fingerprint()`. |
| `Document`      | Signed BTP document. `build(...)`, `decode(bytes)`, `verify()`, `encode()`, `attachments()`. Getters: `title`, `lang`, `fingerprint`, `blocks`. |
| `AttachmentRef` | Single attachment metadata. `new AttachmentRef(name, mime, blake3, size)`. Getters: `name`, `mime`, `blake3`, `blake3Hex`, `size`. |

### BlockType (frozen object)

```js
btplib.BlockType.TextPlain          // 0
btplib.BlockType.TextMarkdown       // 1
btplib.BlockType.TextHtmlSandboxed  // 2
btplib.BlockType.ImagePng           // 3
btplib.BlockType.ImageWebp          // 4
btplib.BlockType.ImageAvif          // 5
btplib.BlockType.LinkBTP            // 6
btplib.BlockType.EmbedBTP           // 7
btplib.BlockType.ImageJpeg          // 8
btplib.BlockType.ImageGif           // 9
btplib.BlockType.VideoWebm          // 10
btplib.BlockType.Attachment         // 11
```

### Functions

| Function                       | Description |
|--------------------------------|-------------|
| `attachmentBlock(aref)`        | Returns `[BlockType.Attachment, bodyBytes]` ready for `Document.build`. |
| `verifyRaw(pk, msg, sig)`      | Low-level ML-DSA-87 verify. Most code wants `Document.verify()`. |

### Constants

| Name                          | Value |
|-------------------------------|-------|
| `VERSION`                     | `"0.7.0"` |
| `SPEC_ATTACHMENTS_VERSION`    | `"0.7"` |
| `MAX_ATTACHMENT_BYTES`        | `524288000` (500 MiB) |
| `MAX_BLOCKS`                  | `64` |
| `MAX_BODY_BYTES`              | `16777216` (16 MiB) |
| `ALLOWED_ATTACHMENT_MIMES`    | frozen array of allowlisted MIME types |

## What's NOT included

`btplib` is deliberately small. Out of scope:

- **PQ transport (Evelin).** Browsers can't open raw TCP sockets,
  and Node can but the session machinery is stateful enough that an
  ergonomic JS API would be a substantial extra design pass. Use
  the HTTPS gateway shim (`https://<gateway>/raw?url=btp://...`)
  from a browser, or `btpctl fetch` via subprocess from Node.
- **Witness / KT log internals.** Operator territory; exposed by the
  `btp-bundle` / `btp-witness` crates in the main repo.
- **Document rendering.** Markdown-to-HTML, attachment-card UI,
  etc. are application concerns and out of the SDK's mandate.

## Building from source

```sh
git clone https://git.securityops.com.br/cristiancmoises/btp.git
cd btp/crates/btplib-js
npm run build              # builds both Node and Web targets
node tests/test_btplib.mjs # 18/18 should pass
```

The build uses [`wasm-pack`](https://github.com/rustwasm/wasm-pack)
on top of stable Rust. First-time builds also fetch
[`wasm-opt`](https://github.com/WebAssembly/binaryen) from GitHub
to shave the final .wasm by ~20%; if egress is blocked, the build
falls back to unoptimised release-mode output (around 320 KB vs
260 KB), which still works correctly.

## Compatibility matrix

| Runtime         | Status   | Notes |
|-----------------|----------|-------|
| Node ≥ 19       | ✅ tested | `globalThis.crypto` exposed natively |
| Node 18         | ⚠️ partial | needs `--experimental-global-webcrypto` flag |
| Modern browsers | ✅ supported | Chrome 95+, Firefox 96+, Safari 15+ |
| Deno            | ⚠️ untested | should work via the Web target |
| Bun             | ⚠️ untested | should work via the Node target |

The ML-DSA-87 keygen and other crypto operations rely on
`crypto.getRandomValues` (the Web Crypto API). Any runtime that
exposes that should work.

## License

Apache-2.0. See [`LICENSE`](./LICENSE).

**Trademark.** "BTP" and "Berkeley Transport Protocol" are
registered trademarks of Security Ops, maintained by Cristian
Cezar Moisés. The trademark policy lives in
[`TRADEMARK.md`](https://git.securityops.com.br/cristiancmoises/btp/src/branch/main/TRADEMARK.md)
in the main BTP repository.

Nominative use is fine — "this library implements BTP", "I built
a BTP server" — that's protected. What's NOT fine without
permission: naming a fork "BTP" without passing the conformance
test suite, producing "official BTP" branded products or
certificates, or using the BTP logo (logo rights reserved).

## Reporting vulnerabilities

Security issues: please report **privately** to `sac@securityops.co`.
PGP key at <https://securityops.co/.well-known/security.asc>.

Do not file public issues for security findings.

## Project links

- **BTP project:** <https://btp.securityops.co>
- **Source code:** <https://git.securityops.com.br/cristiancmoises/btp>
- **Issues:** <https://git.securityops.com.br/cristiancmoises/btp/issues>
- **Author:** Cristian Cezar Moisés — `sac@securityops.co` —
  [LinkedIn](https://linkedin.com/in/cristiancezarmoises)
- **Python SDK** (mirror of this API): `pip install btplib`

---

*Part of the Security Ops ecosystem. In Code We Trust.*
