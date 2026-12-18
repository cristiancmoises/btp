# btplib — Python bindings for BTP

> **B**erkeley **T**ransport **P**rotocol — a post-quantum signed-document protocol.
>
> *Compress everything. Trust nothing. Encrypt always.*

[![PyPI](https://img.shields.io/pypi/v/btplib.svg)](https://pypi.org/project/btplib/)
[![Python](https://img.shields.io/pypi/pyversions/btplib.svg)](https://pypi.org/project/btplib/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)

`btplib` is the Python SDK for the **Berkeley Transport Protocol**. It
lets Python applications create, sign, verify, and parse `.btp`
documents — including post-quantum-secure attachments per
SPEC-ATTACHMENTS-v0.7.

This package is a **thin façade over the audited Rust reference
implementation** (`crates/btp` in the BTP source tree). Every
cryptographic operation calls into that implementation. **No
cryptography is re-implemented in Python.** The package ships a
self-contained native extension built with [PyO3](https://pyo3.rs)
and [maturin](https://www.maturin.rs); the only runtime dependency
is CPython itself.

## Install

```sh
pip install btplib
```

Pre-built wheels are published for:

- **Linux** — manylinux2014, x86_64 + aarch64
- **macOS** — universal2 (Intel + Apple Silicon), Python 3.8+
- **Windows** — x86_64, Python 3.8+

The wheels are **abi3-py38**: one wheel works for Python 3.8 through
3.13+ on a given platform.

## Quickstart

```python
import btplib

# 1. Generate a signing keypair (ML-DSA-87, NIST FIPS 204).
signer = btplib.Signer.generate()
print(signer.fingerprint())  # 64-hex origin identifier

# 2. Build a signed document.
doc = btplib.Document.build(
    signer,
    title="Hello, BTP",
    blocks=[
        (btplib.BlockType.TextMarkdown, b"# Welcome\n\nThis is BTP."),
    ],
)

# 3. Serialize to wire bytes.
wire = doc.encode()

# 4. On the receiving side: decode and verify.
doc2 = btplib.Document.decode(wire)
doc2.verify()  # raises BTPSignatureError on failure
print(doc2.title, doc2.fingerprint)
```

## Saving and loading a keypair

The signer's secret material is sensitive — store it encrypted at
rest. The `secret_bytes()` returned by the signer is what you save;
`public_bytes()` is what you publish.

```python
import os

signer = btplib.Signer.generate()
sk = signer.secret_bytes()
pk = signer.public_bytes()

# Save to disk. In production, encrypt sk before writing.
with open("origin.sk", "wb") as f:
    f.write(sk)
with open("origin.pk", "wb") as f:
    f.write(pk)

# Zeroise the in-memory copy. Python bytes are immutable so this is the
# best you can do — re-bind sk to release the reference promptly.
sk = b""

# ... later, load back:
with open("origin.sk", "rb") as f:
    sk_bytes = f.read()
with open("origin.pk", "rb") as f:
    pk_bytes = f.read()

signer = btplib.Signer.from_keypair_bytes(sk_bytes, pk_bytes)
```

## Attachments (SPEC-ATTACHMENTS-v0.7)

A BTP document can reference arbitrary files — PDF, DOCX, video,
audio, archives — as **attachments**. The author embeds a `{name,
mime, blake3, size}` record in the signed manifest; the actual bytes
live as a content-addressed blob at `<origin>/_a/<blake3-hex>`. The
recipient verifies the BLAKE3 hash matches the manifest before doing
anything with the file. The BTP renderer never decodes attachment
content — that's the user's existing trusted OS application's job.

```python
import blake3  # pip install blake3

with open("report.pdf", "rb") as f:
    pdf_bytes = f.read()

aref = btplib.AttachmentRef(
    name="report.pdf",
    mime="application/pdf",
    blake3=blake3.blake3(pdf_bytes).digest(),
    size=len(pdf_bytes),
)
attach_kind, attach_body = btplib.attachment_block(aref)

doc = btplib.Document.build(
    signer,
    title="Q3 update",
    blocks=[
        (btplib.BlockType.TextMarkdown, b"# Q3\n\nSee attachment."),
        (attach_kind, attach_body),
    ],
)

# Upload the raw bytes to <origin>/_a/<aref.blake3_hex> separately.
import shutil
import os
os.makedirs("data/site/_a", exist_ok=True)
with open(f"data/site/_a/{aref.blake3_hex}", "wb") as f:
    f.write(pdf_bytes)

# Save the signed document.
with open("data/site/index.btp", "wb") as f:
    f.write(doc.encode())
```

`AttachmentRef.__init__` validates every field against the spec
(MIME allowlist, size cap, no path-traversal in filenames). The full
allowlist of accepted MIME types is exposed as
`btplib.ALLOWED_ATTACHMENT_MIMES`.

Forbidden types are refused outright: `application/javascript`,
`text/html`, `application/x-msdownload`,
`application/x-ms-installer`, `application/x-executable`. These would
induce execution rather than viewing in the user's OS reader.

## Reading a document's attachments

```python
doc = btplib.Document.decode(wire_bytes)
doc.verify()

for aref in doc.attachments():
    print(f"{aref.name} ({aref.mime}, {aref.size} bytes)")
    print(f"  fetch from: <origin>/_a/{aref.blake3_hex}")
```

## Surface reference

### Classes

| Class | Description |
|-------|-------------|
| `Signer` | ML-DSA-87 keypair. `generate()`, `from_keypair_bytes(sk, pk)`, `secret_bytes()`, `public_bytes()`, `fingerprint()`. |
| `Document` | Signed BTP document. `build(...)`, `decode(bytes)`, `verify()`, `encode()`, `attachments()`. Properties: `.title`, `.lang`, `.fingerprint`, `.blocks`. |
| `AttachmentRef` | Single attachment reference. `AttachmentRef(name, mime, blake3, size)`. Properties: `.name`, `.mime`, `.blake3`, `.blake3_hex`, `.size`. |
| `BlockType` | Enum: `TextPlain`, `TextMarkdown`, `TextHtmlSandboxed`, `ImagePng`, `ImageJpeg`, `ImageWebp`, `ImageAvif`, `ImageGif`, `VideoWebm`, `LinkBTP`, `EmbedBTP`, `Attachment`. |

### Functions

| Function | Description |
|----------|-------------|
| `attachment_block(aref)` | Returns `(BlockType.Attachment, body_bytes)` ready to put into `Document.build(blocks=...)`. |
| `verify_raw(pk, msg, sig)` | Low-level ML-DSA-87 verification. Most code wants `Document.verify()` instead. |

### Exceptions

```
BTPError                                       # base
├── BTPSignatureError    # verify() / signature decode failed
├── BTPDocumentError     # document structure rejected
└── BTPAttachmentError   # AttachmentRef out of spec
```

### Constants

- `__version__` — package version
- `__spec_attachments_version__` — `"0.7"`
- `MAX_ATTACHMENT_BYTES` — `500 * 1024 * 1024`
- `MAX_BLOCKS` — `64`
- `MAX_BODY_BYTES` — `16 * 1024 * 1024`
- `ALLOWED_ATTACHMENT_MIMES` — tuple of MIME strings

## What's NOT included

`btplib` is deliberately small. It handles **document construction,
serialisation, and verification.** Out of scope for this package:

- **PQ transport (Evelin).** Establishing a `btp://` connection is
  stateful and benefits from a dedicated daemon. Use `btpctl fetch`
  via subprocess for now, or the HTTPS gateway shim
  (`https://<gateway>/raw?url=btp://...`) for browser-style access.
- **Witness / log internals.** That's operator territory and exposed
  by the separate `btp-bundle` / `btp-witness` crates.
- **Document rendering.** Markdown-to-HTML, attachment-card UI, etc.
  are application concerns and out of the SDK's mandate.

## Building from source

```sh
git clone https://git.securityops.com.br/cristiancmoises/btp.git
cd btp/crates/btplib-python
python -m venv .venv && . .venv/bin/activate
pip install maturin
maturin develop --release
python -c "import btplib; print(btplib.__version__)"
```

To build a publishable wheel:

```sh
maturin build --release --strip
# Wheel lands in ../../target/wheels/
```

## License

Apache-2.0. See [`LICENSE`](./LICENSE).

**Trademark notice.** "BTP" and "Berkeley Transport Protocol" are
registered trademarks of Security Ops (maintained by Cristian Cezar
Moisés). The trademark policy lives in
[`TRADEMARK.md`](https://git.securityops.com.br/cristiancmoises/btp/src/branch/main/TRADEMARK.md)
in the main BTP repository.

Nominative fair use is fine — "this library implements BTP", "I built
a BTP server" — that's protected. What's NOT fine without permission:

- Naming a fork or competing implementation "BTP" without passing the
  conformance test suite at `crates/btp/tests/conformance/`.
- Producing "official BTP" branded products or certificates.
- Use of the BTP logo (logo rights reserved).

See the trademark policy linked above for the full text. If in
doubt, email `sac@securityops.co`.

## Reporting vulnerabilities

Security issues: please report **privately** to `sac@securityops.co`.
PGP key at <https://securityops.co/.well-known/security.asc>.

Do not file public GitHub/Forgejo issues for security findings.

## Project links

- **BTP project:** <https://btp.securityops.co>
- **Source code:** <https://git.securityops.com.br/cristiancmoises/btp>
- **Issues:** <https://git.securityops.com.br/cristiancmoises/btp/issues>
- **Author:** Cristian Cezar Moisés — `sac@securityops.co` —
  [LinkedIn](https://linkedin.com/in/cristiancezarmoises)

---

*Part of the Security Ops ecosystem.*

*In Code We Trust.*
