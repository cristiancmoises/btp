# SPEC-ATTACHMENTS-v0.7

> *Companion spec to `SPEC.md`. Defines the attachment subsystem added in*
> *BTP v0.7. Normative MUST/SHOULD/MAY follow RFC 2119.*

## 1. Goals and non-goals

### 1.1 Goals

- Allow a signed `.btp` document to reference arbitrary file types
  (PDF, DOCX, XLSX, MP4, MP3, ZIP, etc.) as **attachments** that the
  client can download.
- Preserve the existing security model end to end: every byte the
  user receives MUST be content-addressed by a hash that is itself
  covered by the document's ML-DSA-87 signature.
- Make the rendering pipeline of those attachments **explicit**:
  attachments are handed off to the operating system's existing
  trusted applications (`ACTION_VIEW` on Android, browser download
  on the gateway). The BTP renderer MUST NOT decode the file content.
- Keep the document format closed: one new `BlockType` variant only,
  no plugin system, no MIME-keyed dispatch in the renderer.

### 1.2 Non-goals

- BTP MUST NOT embed a PDF / DOCX / video / audio decoder. Inline
  rendering of these formats would inherit the attack surface of
  those decoders (RCE in PDF.js, OLE exploits in Office formats,
  codec parser bugs in video) and is forbidden by this spec.
- BTP MUST NOT execute scripts inside attachments.
- BTP MUST NOT preview attachment content beyond the manifest-declared
  fields (`name`, `mime`, `size`, `blake3`).

## 2. Wire format

### 2.1 New block type

`BlockType::Attachment` is appended to the `BlockType` enum.

Per the existing rule that variants are appended at the end so that
existing CBOR serialisations remain valid, this variant takes the next
available index. Implementations of any prior spec version MUST reject
documents containing this block type as `BadDocument("unknown block
type")`.

### 2.2 Block body

The body of an `Attachment` block is a CBOR-encoded `AttachmentRef`:

```cddl
AttachmentRef = {
    name:   tstr .size (1..256),    ; display filename, must not contain
                                    ; '/', '\', NUL, or control chars
    mime:   tstr .size (1..127),    ; RFC 6838 media type, ASCII only,
                                    ; MUST be on the registered list (§5)
    blake3: bstr .size 32,          ; BLAKE3-256 of the attachment bytes
    size:   uint .size 8            ; declared size in bytes,
                                    ; MUST equal the actual size,
                                    ; MUST NOT exceed MAX_ATTACHMENT_BYTES
}
```

The `BlockHeader.digest` field of an `Attachment` block is the
BLAKE3-256 hash of the **CBOR-encoded `AttachmentRef`**, not of the
attachment file itself. The file's own hash lives in
`AttachmentRef.blake3`. This is intentional: both hashes are
independently covered by the document's signature.

### 2.3 Size cap

```
MAX_ATTACHMENT_BYTES = 500 * 1024 * 1024   ; 500 MiB
```

Decoders MUST reject any document whose `AttachmentRef.size` exceeds
this limit. Operators MAY configure btpd to enforce a lower limit on
incoming requests; clients MAY refuse to download attachments above
their own configured threshold (defaults: gateway 100 MiB, Android
app 200 MiB).

### 2.4 Per-document caps

A single document MAY reference multiple attachments. The existing
`MAX_BLOCKS = 64` cap applies to the **combined** count of all blocks
(text + image + attachment); a document MUST NOT have more than 64
blocks total.

## 3. Storage and serving

### 3.1 On-disk layout

When `btpctl doc new --attach …` produces a document, it MUST also
write each attachment's raw bytes to a sibling directory:

```
data/site/index.btp
data/site/_a/<blake3-hex>          ; raw bytes, no extension
```

The `_a/` directory name is reserved. btpd MUST NOT serve any path
under `/_a/...` except as defined in §3.2.

### 3.2 Wire endpoint

btpd exposes an additional native route per origin:

```
GET /_a/<64-hex-blake3>
```

Behaviour:

1. The path MUST match `/_a/[0-9a-f]{64}` exactly. Anything else
   returns `BadRequest`.
2. The server resolves the path to `<root>/_a/<hex>` and reads the
   file. If absent, returns `NotFound`.
3. The server MUST recompute the BLAKE3-256 of the bytes read and
   compare to the hex in the path. On mismatch the server returns
   `ServerError` (this is a data-integrity failure: the operator's
   disk is corrupted or someone modified the file behind their back).
4. The response `Content-Type` is `application/octet-stream`. The
   client is expected to know the declared MIME from the parent
   document's `AttachmentRef.mime`; serving the manifest-declared
   MIME from `/_a/…` would let an attacker who controlled only the
   file (but not the manifest) coax the client into rendering with
   a different MIME than the manifest authorized.

### 3.3 Gateway endpoint

The HTTPS gateway exposes a parallel route:

```
GET /attachments/<blake3-hex>?from=<btp-doc-url>
```

The gateway MUST:

1. Fetch the parent document at `from=` via the normal BTP path.
2. Verify the document signature.
3. Find an `Attachment` block whose `AttachmentRef.blake3` matches
   the URL hex.
4. Fetch `/_a/<hex>` from the same origin.
5. Verify the BLAKE3 hash of the fetched bytes matches.
6. Stream the bytes to the browser with headers:
   ```
   Content-Type: application/octet-stream
   Content-Disposition: attachment; filename="<name>"
   Cache-Control: public, max-age=31536000, immutable
   X-Content-Type-Options: nosniff
   ```
   `Content-Disposition: attachment` is normative — the gateway MUST
   NOT serve attachments inline, even when the client's `Accept`
   header would otherwise allow it.

If any verification step fails, the gateway returns `502 Bad Gateway`
with an error page explaining which step failed.

### 3.4 Range requests

btpd and the gateway SHOULD support HTTP/1.1 Range requests on
attachment endpoints so OS-level media players can seek without
downloading the whole file. When serving a range:

- The hash of the **full** file MUST still be verified against the
  manifest before any range bytes are returned. Implementations MAY
  cache the verified file on first request and serve subsequent
  ranges from cache.
- The server MUST NOT serve ranges of an unverified file.

## 4. Renderer behaviour

### 4.1 Display contract

When a renderer encounters an `Attachment` block it MUST:

1. Display a download card with at minimum:
   - The declared `name`
   - The declared `mime`
   - The declared `size` (rendered human-readable)
   - A short prefix of the `blake3` hash (for user-level inspection)
2. Provide an explicit user action that triggers download. There MUST
   be no automatic download on render.
3. After download, the renderer MUST recompute BLAKE3 of the bytes
   and refuse to hand the file to the OS if the hash does not match
   the manifest.

### 4.2 What the renderer MUST NOT do

- MUST NOT decode the attachment content for preview.
- MUST NOT trust the bytes' magic-number-derived MIME over the
  manifest-declared MIME.
- MUST NOT pass the bytes to an in-process parser library.

The renderer's only legitimate operations on the bytes are:
(a) hash verification, and (b) handoff to the operating system.

### 4.3 OS handoff

On Android, handoff uses
`Intent.ACTION_VIEW + FileProvider URI + grantUriPermission`. The
target app is chosen by the system based on the manifest-declared
MIME.

On the HTTPS gateway, handoff is simply browser download via
`Content-Disposition: attachment`.

On `btpview` (CLI), the file is written to `~/Downloads/` and a path
is printed; no exec.

## 5. MIME allowlist

Implementations SHOULD limit `AttachmentRef.mime` to the following
registered set. Documents declaring other MIME types MAY be rejected
at decode time, MUST be rejected at render time:

| Category | Allowed MIME types |
|----------|--------------------|
| Documents | `application/pdf`, `application/vnd.openxmlformats-officedocument.wordprocessingml.document` (.docx), `application/msword` (.doc), `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet` (.xlsx), `application/vnd.ms-excel` (.xls), `application/vnd.openxmlformats-officedocument.presentationml.presentation` (.pptx), `application/vnd.oasis.opendocument.text` (.odt), `application/vnd.oasis.opendocument.spreadsheet` (.ods), `application/epub+zip`, `text/plain`, `text/csv`, `text/markdown` |
| Archives | `application/zip`, `application/x-tar`, `application/gzip`, `application/x-7z-compressed` |
| Video | `video/mp4`, `video/webm`, `video/x-matroska`, `video/quicktime`, `video/avi` |
| Audio | `audio/mpeg` (.mp3), `audio/mp4` (.m4a), `audio/ogg`, `audio/wav`, `audio/flac`, `audio/opus` |
| Images (non-inline) | `image/svg+xml`, `image/tiff`, `image/bmp`, `image/heic` |

The image types **already inlinable** as block types (`ImagePng`,
`ImageJpeg`, `ImageGif`, `ImageWebp`, `ImageAvif`) are NOT in this
list; use the inline block instead.

`application/javascript`, `text/html`, `application/x-msdownload`,
`application/x-ms-installer`, and `application/x-executable` are
explicitly forbidden. The renderer MUST refuse documents containing
attachments with these MIME types.

## 6. Threat model

### 6.1 Threats this design defeats

- **Origin compromise after signing.** The attacker who controls only
  the origin server cannot modify any attachment because the BLAKE3
  hash is signed in the manifest. Modified bytes fail the hash check
  at the client.
- **In-flight tampering.** BTP transport already provides AEAD, so
  in-flight tampering is detected; even without it, the per-attachment
  hash check at the client closes the gap.
- **MIME confusion.** The manifest's declared MIME is the only MIME
  the renderer uses; the bytes are never sniffed.
- **Attachment-format RCEs.** None of these can reach the BTP renderer
  because the BTP renderer never parses attachment content. The same
  CVE in libpdfium or ffmpeg is now the OS-level reader's problem, not
  BTP's — and crucially, the OS reader is the user's chosen, updated,
  isolated tool.

### 6.2 Threats this design does NOT defeat

- **The OS-level reader has a vulnerability and the user opens the
  attachment.** Out of scope: this is identical to receiving a file
  by Signal, email, or USB. BTP does not improve over those channels
  for this case.
- **The author of the document is malicious.** If an author signs a
  PDF that exploits a PDF reader CVE, the chain of trust is intact;
  the user simply trusted the wrong author. The fingerprint pinning
  story applies: do not download attachments from origins you do not
  trust.
- **Disk exhaustion via large attachments.** Operators must apply the
  per-origin and per-document caps in §2.3 / §2.4.

## 7. Backwards compatibility

A v0.6 client receiving a v0.7 document containing an `Attachment`
block MUST reject the document with an "unknown block type" error
(the existing closed-enum decode behaviour). v0.7 clients MUST accept
v0.6 documents unchanged. There is no per-document version field
because the variant set is the version.

## 8. Implementation checklist

| Component       | Change |
|-----------------|--------|
| `btp/doc.rs`    | Append `Attachment` variant; add `AttachmentRef` struct + cap constant; add encode/verify support |
| `btp/doc.rs`    | Decode-time MIME-allowlist enforcement |
| `btp-cli`       | `doc new --attach NAME:MIME:PATH` flag (repeatable); writes `_a/<hash>` sibling files |
| `btpd`          | Route `GET /_a/<hex>` with hash re-verification |
| `gateway`       | Route `GET /attachments/<hex>?from=<url>` with full chain verification |
| `btpview` (CLI) | Render attachment cards in the terminal; `--save-attachments <dir>` flag |
| `btp-app`       | Render attachment cards; `ACTION_VIEW` handoff after BLAKE3 verify |

Each MUST be accompanied by tests covering: well-formed flow,
hash-mismatch rejection, oversized rejection, forbidden-MIME rejection,
and traversal-attempt rejection on the `/_a/` route.

---

*Status: implemented in v0.7.0. See `CHANGELOG.md`.*
