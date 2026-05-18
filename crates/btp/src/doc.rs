//! `.btp` — the BTP document format.
//!
//! A `.btp` file is a binary, signed structured document. The format is
//! deliberately small and closed: see `SPEC.md` §9 for the registry of
//! block types. New types require a spec revision (no `X-` extension
//! soup, no informal "experimental" types).
//!
//! ## Layout
//!
//! ```text
//!  magic     = "BTP\x01"            (4 bytes)
//!  manifest  = CBOR(Manifest)        (length-prefixed by serializer)
//!  blocks*   = each: CBOR(BlockHdr) || raw bytes
//!  signature = CBOR(Signature)       (over the canonical hash of
//!                                     magic || manifest_bytes || all blocks)
//! ```
//!
//! The author MUST sign with their ML-DSA-87 identity key, and that key
//! MUST be present in the transparency log. Clients MUST verify both before
//! rendering.

use crate::crypto::{Digest, PublicKey, Signature, Signer, UniversalVerifier, Verifier};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

pub const MAGIC: &[u8] = b"BTP\x01";

// ── Decode-time DoS guards (Session-C M-5) ─────────────────────────
// These bound the resources a malicious document can demand from
// `Document::decode`. They are deliberately tight; a real document
// should not approach these limits.

/// Maximum length, in bytes, of `Manifest.title`. Documents with a
/// longer title are rejected at decode time. UTF-8, so for typical
/// human-readable titles 1024 bytes is plenty of room.
pub const MAX_TITLE_BYTES: usize = 1024;

/// Maximum length, in bytes, of `Manifest.lang`. BCP 47 language tags
/// are at most ~12 bytes; 32 is plenty.
pub const MAX_LANG_BYTES: usize = 32;

/// Maximum number of blocks in a manifest. A document with more than
/// this many blocks is rejected at decode time. 64 is plenty for any
/// realistic mixed-media document.
pub const MAX_BLOCKS: usize = 64;

/// Maximum declared body size for a single block in `BlockHeader.size`.
/// 16 MiB. Larger bodies must be split across multiple blocks (or
/// served as a side-channel) — this protects the decoder from over-
/// allocating on a forged header.
pub const MAX_BODY_BYTES: u64 = 16 * 1024 * 1024;

/// Registered block types. Closed enum — unknown types are rejected.
///
/// New variants MUST be appended at the end so that existing CBOR
/// serialisations remain valid (serde_cbor encodes enums by variant
/// index when using the default repr).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockType {
    TextPlain,
    TextMarkdown,
    /// Sandboxed HTML — no scripts, no remote resources, no iframes.
    /// Renderer MUST enforce. See SPEC §9.3.
    TextHtmlSandboxed,
    ImagePng,
    ImageWebp,
    ImageAvif,
    /// Outbound link to another btp document.
    LinkBTP,
    /// Inline include of another btp document.
    EmbedBTP,
    /// JPEG image — added in v0.1.1 for mobile compatibility (Android
    /// camera default). Renderers MUST decode via a hardened JPEG
    /// decoder; never trust EXIF.
    ImageJpeg,
    /// GIF image, including animated. Renderers MAY display only the
    /// first frame.
    ImageGif,
    /// WebM video (VP8 or VP9 video codec, Vorbis or Opus audio).
    /// Renderers MUST autoplay only on explicit user gesture.
    VideoWebm,
    /// External attachment reference. Body is CBOR(`AttachmentRef`).
    /// The referenced file lives at `<origin>/_a/<blake3-hex>`.
    ///
    /// Per SPEC-ATTACHMENTS-v0.7: renderers MUST NOT inline-decode
    /// attachment content. They MUST display a download card and hand
    /// the downloaded bytes to the operating system after BLAKE3
    /// verification.
    ///
    /// Added in v0.7. New variant — clients on older spec revisions
    /// MUST reject documents containing this block type with
    /// `Error::BadDocument("unknown block type")`.
    Attachment,
}

/// Body payload for a [`BlockType::Attachment`] block.
///
/// Encoded as CBOR; the encoded bytes are what gets hashed for the
/// block's `BlockHeader.digest`. The actual file content is fetched
/// separately from `/_a/<blake3>` on the origin and verified against
/// `AttachmentRef.blake3` at the client.
///
/// See SPEC-ATTACHMENTS-v0.7 §2.2.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttachmentRef {
    /// Display filename. MUST NOT contain `/`, `\`, NUL, or control
    /// characters (validated at construction time).
    pub name: String,
    /// Manifest-declared MIME type. The renderer uses this verbatim
    /// and never sniffs the bytes.
    pub mime: String,
    /// BLAKE3-256 of the attachment file's raw bytes.
    pub blake3: Digest,
    /// Declared size in bytes. MUST equal the actual file size.
    pub size: u64,
}

/// Maximum size of a single attachment file referenced by an
/// `AttachmentRef`. Operators MAY enforce a lower cap; clients MAY
/// refuse downloads above their own configured threshold. See
/// SPEC-ATTACHMENTS-v0.7 §2.3.
pub const MAX_ATTACHMENT_BYTES: u64 = 500 * 1024 * 1024;

/// Allowlisted MIME types for `AttachmentRef.mime`. Anything outside
/// this list is rejected at decode time. See SPEC-ATTACHMENTS-v0.7 §5.
///
/// Notably forbidden: `application/javascript`, `text/html`,
/// `application/x-msdownload`, `application/x-ms-installer`,
/// `application/x-executable` — these are explicit refusals because
/// the renderer's safety contract assumes the user's OS handler is
/// what opens the file, and these MIME types would induce execution
/// rather than viewing.
pub const ALLOWED_ATTACHMENT_MIMES: &[&str] = &[
    // Documents
    "application/pdf",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/msword",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.ms-excel",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.ms-powerpoint",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.presentation",
    "application/epub+zip",
    "application/rtf",
    "text/plain",
    "text/csv",
    "text/markdown",
    // Archives
    "application/zip",
    "application/x-tar",
    "application/gzip",
    "application/x-7z-compressed",
    "application/x-bzip2",
    "application/x-xz",
    // Video (non-inline; users open in OS player)
    "video/mp4",
    "video/webm",
    "video/x-matroska",
    "video/quicktime",
    "video/x-msvideo",
    "video/x-ms-wmv",
    "video/mpeg",
    // Audio
    "audio/mpeg",
    "audio/mp4",
    "audio/ogg",
    "audio/wav",
    "audio/flac",
    "audio/opus",
    "audio/x-m4a",
    "audio/aac",
    // Images that aren't already inlinable block types
    "image/svg+xml",
    "image/tiff",
    "image/bmp",
    "image/heic",
    "image/heif",
];

impl AttachmentRef {
    /// Construct a new AttachmentRef with validation of every field.
    /// This is the only legitimate construction path; documents arriving
    /// over the wire are decoded as `AttachmentRef` values that go through
    /// [`AttachmentRef::validate`] before any handler logic.
    pub fn new(
        name: impl Into<String>,
        mime: impl Into<String>,
        blake3: Digest,
        size: u64,
    ) -> Result<Self> {
        let r = Self {
            name: name.into(),
            mime: mime.into(),
            blake3,
            size,
        };
        r.validate()?;
        Ok(r)
    }

    /// Apply every constraint from SPEC-ATTACHMENTS-v0.7 §2.2 + §5.
    pub fn validate(&self) -> Result<()> {
        if self.name.is_empty() || self.name.len() > 256 {
            return Err(Error::BadDocument(
                "AttachmentRef.name length must be 1..256",
            ));
        }
        for ch in self.name.chars() {
            // No path separators, no NUL, no control chars.
            if ch == '/' || ch == '\\' || ch == '\0' || ch.is_control() {
                return Err(Error::BadDocument(
                    "AttachmentRef.name contains forbidden character",
                ));
            }
        }
        if self.mime.is_empty() || self.mime.len() > 127 {
            return Err(Error::BadDocument(
                "AttachmentRef.mime length must be 1..127",
            ));
        }
        // ASCII-only MIME per RFC 6838.
        if !self.mime.is_ascii() {
            return Err(Error::BadDocument("AttachmentRef.mime must be ASCII"));
        }
        if !ALLOWED_ATTACHMENT_MIMES.contains(&self.mime.as_str()) {
            return Err(Error::BadDocument(
                "AttachmentRef.mime not in allowlist (SPEC-ATTACHMENTS-v0.7 §5)",
            ));
        }
        if self.size == 0 || self.size > MAX_ATTACHMENT_BYTES {
            return Err(Error::BadDocument(
                "AttachmentRef.size out of range (must be 1..=MAX_ATTACHMENT_BYTES)",
            ));
        }
        Ok(())
    }

    /// Encode this ref as CBOR for use as the block body of an
    /// `Attachment` block.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(self, &mut out)?;
        Ok(out)
    }

    /// Decode a CBOR-encoded attachment ref. Validates every field
    /// per §2.2 + §5; an out-of-spec ref returns `BadDocument`.
    pub fn decode(body: &[u8]) -> Result<Self> {
        let r: Self = ciborium::de::from_reader(body)?;
        r.validate()?;
        Ok(r)
    }
}

/// Top-of-document manifest.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub title: String,
    pub lang: String,
    /// Author's public key (must match the signature below).
    pub author: PublicKey,
    /// Ordered list of block headers — type, digest, size.
    pub blocks: Vec<BlockHeader>,
    /// Optional creation time (unix seconds).
    pub created_unix: Option<u64>,
}

/// Header describing a block. The block body is content-addressed by
/// `digest` and may be stored separately (e.g. served from a CDN).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockHeader {
    pub kind: BlockType,
    pub digest: Digest,
    pub size: u64,
    /// For sandboxed HTML: declared safe-mode policy version.
    pub policy: Option<u16>,
}

/// A whole document: manifest + bodies + signature.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Document {
    pub manifest: Manifest,
    /// Block bodies in the same order as `manifest.blocks`.
    pub bodies: Vec<Vec<u8>>,
    pub signature: Signature,
}

impl Document {
    /// Compute the canonical hash that must be signed: BLAKE3 over the
    /// concatenation of magic, CBOR(manifest), and every block body in order.
    pub fn canonical_hash(manifest: &Manifest, bodies: &[Vec<u8>]) -> Result<Digest> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MAGIC);
        let mut m_bytes = Vec::new();
        ciborium::ser::into_writer(manifest, &mut m_bytes)?;
        hasher.update(&m_bytes);
        for b in bodies {
            hasher.update(b);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(hasher.finalize().as_bytes());
        Ok(Digest(out))
    }

    /// Build, sign, and return a document. Each body's digest is computed
    /// here and stored in the corresponding `BlockHeader`.
    pub fn build(
        title: impl Into<String>,
        lang: impl Into<String>,
        signer: &dyn Signer,
        blocks: Vec<(BlockType, Vec<u8>)>,
    ) -> Result<Self> {
        let mut headers = Vec::with_capacity(blocks.len());
        let mut bodies = Vec::with_capacity(blocks.len());
        for (kind, body) in blocks {
            // Enforce SPEC-HTML-PROFILE v1 on sandboxed HTML blocks
            // at document-construction time. Returns the canonical
            // form (§6) so the block digest is over canonical bytes;
            // semantically-equivalent inputs produce equal digests.
            let body = if matches!(kind, BlockType::TextHtmlSandboxed) {
                crate::html_sandbox::canonicalize_v1(&body)?
            } else {
                body
            };
            let digest = Digest::of(&body);
            let size = body.len() as u64;
            let policy = matches!(kind, BlockType::TextHtmlSandboxed).then_some(1);
            headers.push(BlockHeader {
                kind,
                digest,
                size,
                policy,
            });
            bodies.push(body);
        }
        let manifest = Manifest {
            title: title.into(),
            lang: lang.into(),
            author: signer.public_key(),
            blocks: headers,
            created_unix: Some(crate::cap::now_unix()),
        };
        let canon = Self::canonical_hash(&manifest, &bodies)?;
        let signature = signer.sign(&canon.0);
        Ok(Self {
            manifest,
            bodies,
            signature,
        })
    }

    /// Verify that:
    /// 1. The number of bodies matches the manifest.
    /// 2. Each body's digest matches its declared header digest.
    /// 3. The signature over the canonical hash is valid under `manifest.author`.
    ///
    /// Note: transparency-log proof verification is a separate concern
    /// handled by the client when fetching documents.
    pub fn verify(&self) -> Result<()> {
        if self.bodies.len() != self.manifest.blocks.len() {
            return Err(Error::BadDocument("body count != header count"));
        }
        for (i, body) in self.bodies.iter().enumerate() {
            let want = self.manifest.blocks[i].digest;
            let got = Digest::of(body);
            if got != want {
                return Err(Error::DigestMismatch {
                    expected: want.hex(),
                    got: got.hex(),
                });
            }
        }
        let canon = Self::canonical_hash(&self.manifest, &self.bodies)?;
        UniversalVerifier.verify(&self.manifest.author, &canon.0, &self.signature)
    }

    /// Encode the whole document to bytes (magic-prefixed).
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        ciborium::ser::into_writer(self, &mut out)?;
        Ok(out)
    }

    /// Decode from bytes; validates the magic prefix.
    ///
    /// **DoS guards (Session-C M-5):** after CBOR deserialization, the
    /// manifest title/lang/blocks-count and each block's declared size
    /// are validated against `MAX_TITLE_BYTES`, `MAX_LANG_BYTES`,
    /// `MAX_BLOCKS`, `MAX_BODY_BYTES`. A document violating any cap is
    /// rejected with `Error::BadDocument`. Note these are caps on the
    /// *manifest*-declared values; body validation (digest match) happens
    /// later in `verify()`.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < MAGIC.len() || &buf[..MAGIC.len()] != MAGIC {
            return Err(Error::BadDocument("bad magic"));
        }
        let doc: Document = ciborium::de::from_reader(&buf[MAGIC.len()..])?;

        // M-5: bound manifest sizes before doing any further work.
        if doc.manifest.title.len() > MAX_TITLE_BYTES {
            return Err(Error::BadDocument("title exceeds MAX_TITLE_BYTES"));
        }
        if doc.manifest.lang.len() > MAX_LANG_BYTES {
            return Err(Error::BadDocument("lang exceeds MAX_LANG_BYTES"));
        }
        if doc.manifest.blocks.len() > MAX_BLOCKS {
            return Err(Error::BadDocument("manifest blocks exceed MAX_BLOCKS"));
        }
        for hdr in &doc.manifest.blocks {
            if hdr.size > MAX_BODY_BYTES {
                return Err(Error::BadDocument("block size exceeds MAX_BODY_BYTES"));
            }
        }
        // Bodies count must match headers (also checked again in verify()).
        if doc.bodies.len() != doc.manifest.blocks.len() {
            return Err(Error::BadDocument("body count != header count"));
        }

        // SPEC-ATTACHMENTS-v0.7: validate each Attachment block's CBOR
        // payload at decode time so the renderer never sees a doc that
        // declares a forbidden MIME, an oversized attachment, or a
        // malformed AttachmentRef. Catching this here, before
        // signature-verification, is fine because validate() is a pure
        // function of the manifest contents and only narrows the set
        // of acceptable documents (it never accepts an invalid one).
        for (hdr, body) in doc.manifest.blocks.iter().zip(doc.bodies.iter()) {
            if matches!(hdr.kind, BlockType::Attachment) {
                AttachmentRef::decode(body)?;
            }
        }

        Ok(doc)
    }
}

#[cfg(all(test, feature = "dev-ed25519"))]
mod tests {
    use super::*;
    use crate::crypto::ClassicalEd25519;

    #[test]
    fn build_and_verify_simple_doc() {
        let signer = ClassicalEd25519::generate();
        let doc = Document::build(
            "Hello, BTP",
            "en",
            &signer,
            vec![
                (
                    BlockType::TextMarkdown,
                    b"# Welcome\n\nThis is a BTP document.".to_vec(),
                ),
                (BlockType::TextPlain, b"Plain footer.".to_vec()),
            ],
        )
        .unwrap();
        doc.verify().unwrap();
    }

    #[test]
    fn tampered_body_fails_verify() {
        let signer = ClassicalEd25519::generate();
        let mut doc = Document::build(
            "T",
            "en",
            &signer,
            vec![(BlockType::TextPlain, b"original".to_vec())],
        )
        .unwrap();
        doc.bodies[0] = b"tampered".to_vec();
        assert!(doc.verify().is_err());
    }

    #[test]
    fn encode_decode_round_trip() {
        let signer = ClassicalEd25519::generate();
        let doc = Document::build(
            "Round-trip",
            "en",
            &signer,
            vec![(BlockType::TextMarkdown, b"Hi.".to_vec())],
        )
        .unwrap();
        let bytes = doc.encode().unwrap();
        let doc2 = Document::decode(&bytes).unwrap();
        doc2.verify().unwrap();
        assert_eq!(doc.manifest.title, doc2.manifest.title);
    }

    // ── Session-C M-5: decode-time DoS guards ───────────────────────

    #[test]
    fn decode_rejects_oversize_title() {
        let signer = ClassicalEd25519::generate();
        let big_title = "x".repeat(MAX_TITLE_BYTES + 1);
        let doc = Document::build(
            big_title,
            "en",
            &signer,
            vec![(BlockType::TextPlain, b"body".to_vec())],
        )
        .unwrap();
        let bytes = doc.encode().unwrap();
        let r = Document::decode(&bytes);
        assert!(r.is_err(), "decode must reject oversize title");
    }

    #[test]
    fn decode_rejects_oversize_lang() {
        let signer = ClassicalEd25519::generate();
        let big_lang = "x".repeat(MAX_LANG_BYTES + 1);
        let doc = Document::build(
            "ok",
            big_lang,
            &signer,
            vec![(BlockType::TextPlain, b"body".to_vec())],
        )
        .unwrap();
        let bytes = doc.encode().unwrap();
        let r = Document::decode(&bytes);
        assert!(r.is_err(), "decode must reject oversize lang");
    }

    #[test]
    fn decode_rejects_too_many_blocks() {
        let signer = ClassicalEd25519::generate();
        let blocks: Vec<(BlockType, Vec<u8>)> = (0..(MAX_BLOCKS + 1))
            .map(|i| (BlockType::TextPlain, format!("{i}").into_bytes()))
            .collect();
        let doc = Document::build("ok", "en", &signer, blocks).unwrap();
        let bytes = doc.encode().unwrap();
        let r = Document::decode(&bytes);
        assert!(
            r.is_err(),
            "decode must reject manifests with too many blocks"
        );
    }

    #[test]
    fn decode_within_caps_succeeds() {
        // Sanity: a document at the boundary should decode fine.
        let signer = ClassicalEd25519::generate();
        let doc = Document::build(
            "x".repeat(MAX_TITLE_BYTES), // exactly at cap
            "en",
            &signer,
            vec![(BlockType::TextPlain, b"body".to_vec())],
        )
        .unwrap();
        let bytes = doc.encode().unwrap();
        Document::decode(&bytes).expect("at-cap title must decode");
    }

    // ── SPEC-ATTACHMENTS-v0.7 tests ─────────────────────────────────

    fn make_attachment_block(name: &str, mime: &str, content: &[u8]) -> (BlockType, Vec<u8>) {
        let r = AttachmentRef::new(name, mime, Digest::of(content), content.len() as u64)
            .expect("test fixture should construct");
        (BlockType::Attachment, r.encode().unwrap())
    }

    #[test]
    fn doc_with_well_formed_attachment_roundtrips() {
        let signer = ClassicalEd25519::generate();
        let pdf_bytes = b"%PDF-1.7 fake content for test";
        let doc = Document::build(
            "Doc with attachment",
            "en",
            &signer,
            vec![
                (BlockType::TextMarkdown, b"# See the attachment.".to_vec()),
                make_attachment_block("report.pdf", "application/pdf", pdf_bytes),
            ],
        )
        .unwrap();
        let bytes = doc.encode().unwrap();
        let decoded = Document::decode(&bytes).expect("must decode");
        decoded.verify().expect("must verify");
        // Confirm the attachment block survives the round-trip.
        assert!(matches!(
            decoded.manifest.blocks[1].kind,
            BlockType::Attachment
        ));
        let r = AttachmentRef::decode(&decoded.bodies[1]).unwrap();
        assert_eq!(r.name, "report.pdf");
        assert_eq!(r.mime, "application/pdf");
        assert_eq!(r.size, pdf_bytes.len() as u64);
        assert_eq!(r.blake3, Digest::of(pdf_bytes));
    }

    #[test]
    fn attachment_rejects_forbidden_mime() {
        // application/javascript is explicitly forbidden: it would
        // induce execution on the OS reader side.
        let err = AttachmentRef::new(
            "evil.js",
            "application/javascript",
            Digest::of(b"alert(1)"),
            8,
        )
        .unwrap_err();
        assert!(matches!(err, Error::BadDocument(_)));
    }

    #[test]
    fn attachment_rejects_html_mime() {
        // text/html is forbidden: HTML must be a TextHtmlSandboxed
        // block subject to the sandbox policy, never a free-form
        // attachment.
        let err = AttachmentRef::new("evil.html", "text/html", Digest::of(b"<script>"), 8)
            .unwrap_err();
        assert!(matches!(err, Error::BadDocument(_)));
    }

    #[test]
    fn attachment_rejects_path_traversal_in_name() {
        for bad_name in [
            "../etc/passwd",
            "a/b.pdf",
            "a\\b.pdf",
            "evil\0.pdf",
            "evil\x01.pdf",
        ] {
            let err =
                AttachmentRef::new(bad_name, "application/pdf", Digest::of(b"x"), 1).unwrap_err();
            assert!(
                matches!(err, Error::BadDocument(_)),
                "expected rejection of {bad_name:?}"
            );
        }
    }

    #[test]
    fn attachment_rejects_oversize() {
        let err = AttachmentRef::new(
            "huge.bin",
            "application/zip",
            Digest::of(b"x"),
            MAX_ATTACHMENT_BYTES + 1,
        )
        .unwrap_err();
        assert!(matches!(err, Error::BadDocument(_)));
    }

    #[test]
    fn attachment_rejects_zero_size() {
        let err = AttachmentRef::new("empty.pdf", "application/pdf", Digest::of(b""), 0)
            .unwrap_err();
        assert!(matches!(err, Error::BadDocument(_)));
    }

    #[test]
    fn document_decode_rejects_attachment_with_forbidden_mime() {
        // Construct a doc with a hand-rolled malicious AttachmentRef
        // body (bypassing AttachmentRef::new's check) and ensure
        // Document::decode catches it.
        let signer = ClassicalEd25519::generate();
        // build raw CBOR for a malformed AttachmentRef (forbidden MIME)
        #[derive(Serialize)]
        struct EvilRef<'a> {
            name: &'a str,
            mime: &'a str,
            blake3: Digest,
            size: u64,
        }
        let evil = EvilRef {
            name: "x.exe",
            mime: "application/x-msdownload",
            blake3: Digest::of(b"x"),
            size: 1,
        };
        let mut body = Vec::new();
        ciborium::ser::into_writer(&evil, &mut body).unwrap();

        let doc = Document::build(
            "Sneaky",
            "en",
            &signer,
            vec![(BlockType::Attachment, body)],
        )
        .unwrap();
        let bytes = doc.encode().unwrap();
        let r = Document::decode(&bytes);
        assert!(
            r.is_err(),
            "decode must reject documents with forbidden attachment MIME"
        );
    }

    #[test]
    fn attachment_mime_allowlist_covers_common_formats() {
        // Smoke test that the common formats users will reach for are
        // accepted. If any of these break, downstream users see broken
        // documents, so guard them with a test.
        for mime in [
            "application/pdf",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "video/mp4",
            "audio/mpeg",
            "application/zip",
        ] {
            assert!(
                ALLOWED_ATTACHMENT_MIMES.contains(&mime),
                "common MIME {mime:?} missing from allowlist"
            );
        }
    }
}
