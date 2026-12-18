//! `btplib-js` — JavaScript / WebAssembly bindings for BTP.
//!
//! Mirrors the surface of `btplib-python` so that users moving between
//! languages have a consistent mental model. Every cryptographic
//! operation calls through to `crates/btp` — no crypto is
//! re-implemented in JS or in this binding layer.
//!
//! ## Surface (JS-facing names)
//!
//! - `Signer`         — ML-DSA-87 keypair.
//! - `AttachmentRef`  — single attachment metadata, validated at construction.
//! - `Document`       — signed BTP document.
//! - `BlockType`      — block-kind constants exposed as a frozen object.
//! - `attachmentBlock(aref)` → `{ kind, body }` helper.
//! - Exceptions are JS `Error` instances with `.name` set to
//!   `BTPError`, `BTPSignatureError`, `BTPDocumentError`, or
//!   `BTPAttachmentError`. Callers do `err instanceof Error` and
//!   inspect `err.name` to distinguish kinds (same pattern Node uses
//!   for `TypeError`, `RangeError`, etc.).
//! - Constants: `MAX_ATTACHMENT_BYTES`, `MAX_BLOCKS`, `MAX_BODY_BYTES`,
//!   `ALLOWED_ATTACHMENT_MIMES`, `VERSION`, `SPEC_ATTACHMENTS_VERSION`.
//!
//! ## What is NOT exposed
//!
//! - The PQ transport. A browser-side BTP client speaking the real
//!   wire protocol requires raw socket access (TCP), which browsers
//!   don't provide. Use the HTTPS gateway shim from a browser, or
//!   `btpd` directly from Node with `net.Socket` and the wire bytes
//!   produced by `Document.encode()`.
//! - Witness / log internals. Operator territory.
//! - Raw key bytes via getters that survive past their need. We
//!   surface `secretBytes()` for users who want to persist a keypair,
//!   but the JS-side bytes are a `Uint8Array` and the caller is
//!   responsible for overwriting them.

use btp::crypto::{Digest, MlDsa87Signer, PublicKey, Signer as SignerTrait, UniversalVerifier};
use btp::doc::{
    AttachmentRef as RustAttachmentRef, BlockType as RustBlockType, Document as RustDocument,
    ALLOWED_ATTACHMENT_MIMES, MAX_ATTACHMENT_BYTES, MAX_BLOCKS, MAX_BODY_BYTES,
};
use btp::Error;
use std::convert::TryInto;
use wasm_bindgen::prelude::*;

// ── Module init ─────────────────────────────────────────────────────
//
// Called automatically when the .wasm is instantiated. Installs the
// panic hook so a Rust panic shows up as a readable stack trace in
// the browser devtools rather than the cryptic "unreachable" trap.

#[wasm_bindgen(start)]
pub fn init() {
    #[cfg(feature = "console_error_panic_hook")]
    console_error_panic_hook::set_once();
}

// ── Error mapping ───────────────────────────────────────────────────
//
// JS doesn't have a real exception hierarchy, so we use the standard
// idiom: throw an `Error` with `.name` set to the specific class.
// Callers do `if (err.name === "BTPSignatureError")` to dispatch.
//
// JsValue is wasm-bindgen's universal type that crosses the FFI;
// throwing it from a wasm-bindgen function becomes a JS `throw`.

fn js_error(name: &str, msg: &str) -> JsValue {
    let err = js_sys::Error::new(msg);
    err.set_name(name);
    err.into()
}

fn map_err(e: Error) -> JsValue {
    match e {
        Error::BadSignature => js_error("BTPSignatureError", "BTP signature invalid"),
        Error::DigestMismatch { expected, got } => js_error(
            "BTPSignatureError",
            &format!("BTP digest mismatch: expected {expected}, got {got}"),
        ),
        Error::BadDocument(msg) => {
            if msg.contains("Attachment") || msg.contains("attachment") {
                js_error(
                    "BTPAttachmentError",
                    &format!("BTP attachment error: {msg}"),
                )
            } else {
                js_error("BTPDocumentError", &format!("BTP document error: {msg}"))
            }
        }
        Error::Protocol(msg) => js_error("BTPError", &format!("BTP protocol error: {msg}")),
        other => js_error("BTPError", &format!("BTP error: {other:?}")),
    }
}

// ── BlockType ───────────────────────────────────────────────────────
//
// We expose BlockType as numeric constants rather than a TypeScript
// enum because wasm-bindgen's enum support is limited and produces
// awkward JS API. A frozen JS object {TextPlain: 0, ...} maps cleanly
// to `import { BlockType } from "btplib"; BlockType.TextMarkdown`.

#[wasm_bindgen]
#[derive(Clone, Copy)]
pub enum BlockType {
    TextPlain = 0,
    TextMarkdown = 1,
    TextHtmlSandboxed = 2,
    ImagePng = 3,
    ImageWebp = 4,
    ImageAvif = 5,
    LinkBTP = 6,
    EmbedBTP = 7,
    ImageJpeg = 8,
    ImageGif = 9,
    VideoWebm = 10,
    Attachment = 11,
}

impl BlockType {
    fn from_rust(r: &RustBlockType) -> Self {
        match r {
            RustBlockType::TextPlain => BlockType::TextPlain,
            RustBlockType::TextMarkdown => BlockType::TextMarkdown,
            RustBlockType::TextHtmlSandboxed => BlockType::TextHtmlSandboxed,
            RustBlockType::ImagePng => BlockType::ImagePng,
            RustBlockType::ImageWebp => BlockType::ImageWebp,
            RustBlockType::ImageAvif => BlockType::ImageAvif,
            RustBlockType::LinkBTP => BlockType::LinkBTP,
            RustBlockType::EmbedBTP => BlockType::EmbedBTP,
            RustBlockType::ImageJpeg => BlockType::ImageJpeg,
            RustBlockType::ImageGif => BlockType::ImageGif,
            RustBlockType::VideoWebm => BlockType::VideoWebm,
            RustBlockType::Attachment => BlockType::Attachment,
        }
    }

    fn to_rust(self) -> RustBlockType {
        match self {
            BlockType::TextPlain => RustBlockType::TextPlain,
            BlockType::TextMarkdown => RustBlockType::TextMarkdown,
            BlockType::TextHtmlSandboxed => RustBlockType::TextHtmlSandboxed,
            BlockType::ImagePng => RustBlockType::ImagePng,
            BlockType::ImageWebp => RustBlockType::ImageWebp,
            BlockType::ImageAvif => RustBlockType::ImageAvif,
            BlockType::LinkBTP => RustBlockType::LinkBTP,
            BlockType::EmbedBTP => RustBlockType::EmbedBTP,
            BlockType::ImageJpeg => RustBlockType::ImageJpeg,
            BlockType::ImageGif => RustBlockType::ImageGif,
            BlockType::VideoWebm => RustBlockType::VideoWebm,
            BlockType::Attachment => RustBlockType::Attachment,
        }
    }

    fn try_from_u8(v: u8) -> Result<BlockType, JsValue> {
        match v {
            0 => Ok(BlockType::TextPlain),
            1 => Ok(BlockType::TextMarkdown),
            2 => Ok(BlockType::TextHtmlSandboxed),
            3 => Ok(BlockType::ImagePng),
            4 => Ok(BlockType::ImageWebp),
            5 => Ok(BlockType::ImageAvif),
            6 => Ok(BlockType::LinkBTP),
            7 => Ok(BlockType::EmbedBTP),
            8 => Ok(BlockType::ImageJpeg),
            9 => Ok(BlockType::ImageGif),
            10 => Ok(BlockType::VideoWebm),
            11 => Ok(BlockType::Attachment),
            other => Err(js_error(
                "BTPDocumentError",
                &format!("invalid block kind: {other}"),
            )),
        }
    }
}

// ── Signer ──────────────────────────────────────────────────────────

#[wasm_bindgen]
pub struct Signer {
    inner: MlDsa87Signer,
}

#[wasm_bindgen]
impl Signer {
    /// Generate a fresh ML-DSA-87 keypair using the Web Crypto API
    /// (`crypto.getRandomValues` under the hood).
    ///
    /// In a worker or browser context: just call. In Node: requires
    /// Node ≥ 19, where `globalThis.crypto` is exposed automatically.
    /// On older Node, the build will still load but `Signer.generate()`
    /// will throw a JS error sourced from the getrandom shim.
    #[wasm_bindgen(js_name = generate)]
    pub fn generate_js() -> Signer {
        Signer {
            inner: MlDsa87Signer::generate(),
        }
    }

    /// Reconstruct a Signer from its encoded secret + public bytes.
    ///
    /// Both halves are required; ML-DSA doesn't expose secret-to-public
    /// derivation. Pass `Uint8Array`s previously returned by
    /// `secretBytes()` / `publicBytes()`.
    #[wasm_bindgen(js_name = fromKeypairBytes)]
    pub fn from_keypair_bytes_js(sk_bytes: &[u8], pk_bytes: &[u8]) -> Result<Signer, JsValue> {
        let inner = MlDsa87Signer::from_keypair_bytes(sk_bytes, pk_bytes).map_err(map_err)?;
        Ok(Signer { inner })
    }

    /// Encoded secret key (4896 bytes for ML-DSA-87).
    ///
    /// **Caller is responsible for clearing the returned bytes after
    /// use.** JS doesn't have explicit zeroize, so overwrite the
    /// `Uint8Array` with `.fill(0)` when done.
    #[wasm_bindgen(js_name = secretBytes)]
    pub fn secret_bytes_js(&self) -> Vec<u8> {
        self.inner.secret_bytes()
    }

    /// Encoded public verifying key.
    #[wasm_bindgen(js_name = publicBytes)]
    pub fn public_bytes_js(&self) -> Vec<u8> {
        self.inner.public_key().bytes.clone()
    }

    /// BLAKE3-256 fingerprint of the public key, lowercase hex.
    /// This is the value you publish to identify a BTP origin.
    pub fn fingerprint(&self) -> String {
        self.inner.public_key().fingerprint().hex()
    }
}

// ── AttachmentRef ───────────────────────────────────────────────────

#[wasm_bindgen]
pub struct AttachmentRef {
    inner: RustAttachmentRef,
}

#[wasm_bindgen]
impl AttachmentRef {
    /// Construct an AttachmentRef per SPEC-ATTACHMENTS-v0.7 §2.2.
    ///
    /// Validation runs at construction: forbidden MIME types
    /// (`application/javascript`, `text/html`, executables) and
    /// path-traversal in `name` are rejected here, BEFORE the doc
    /// is built. Malformed AttachmentRefs never reach the signature.
    ///
    /// Arguments:
    ///   name (string):   filename, 1..256 bytes, no /, \, NUL, controls.
    ///   mime (string):   RFC 6838 MIME, on the v0.7 allowlist.
    ///   blake3 (Uint8Array): exactly 32 bytes (BLAKE3-256 of file).
    ///   size (number):   file size in bytes, 1..MAX_ATTACHMENT_BYTES.
    #[wasm_bindgen(constructor)]
    pub fn new(
        name: String,
        mime: String,
        blake3: &[u8],
        size: f64,
    ) -> Result<AttachmentRef, JsValue> {
        if blake3.len() != 32 {
            return Err(js_error(
                "BTPAttachmentError",
                "blake3 must be exactly 32 bytes",
            ));
        }
        if size <= 0.0 || size > MAX_ATTACHMENT_BYTES as f64 || size.fract() != 0.0 {
            return Err(js_error(
                "BTPAttachmentError",
                &format!("size out of range: {size}"),
            ));
        }
        let digest = Digest(blake3.try_into().expect("length checked above"));
        let inner = RustAttachmentRef::new(name, mime, digest, size as u64).map_err(map_err)?;
        Ok(AttachmentRef { inner })
    }

    #[wasm_bindgen(getter)]
    pub fn name(&self) -> String {
        self.inner.name.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn mime(&self) -> String {
        self.inner.mime.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn blake3(&self) -> Vec<u8> {
        self.inner.blake3.0.to_vec()
    }

    /// Lowercase 64-hex of the BLAKE3 hash. Convenience for building
    /// `/_a/<hex>` URLs in fetch calls.
    #[wasm_bindgen(getter, js_name = blake3Hex)]
    pub fn blake3_hex(&self) -> String {
        self.inner.blake3.hex()
    }

    #[wasm_bindgen(getter)]
    pub fn size(&self) -> f64 {
        self.inner.size as f64
    }
}

// ── Document ────────────────────────────────────────────────────────

#[wasm_bindgen]
pub struct Document {
    inner: RustDocument,
}

#[wasm_bindgen]
impl Document {
    /// Build, sign, and return a fresh document.
    ///
    /// Arguments:
    ///   signer (Signer): the signing keypair.
    ///   title (string):  ≤ 1024 bytes.
    ///   blocksJson (string): JSON array of [kindNum, bytesBase64] pairs.
    ///                        Wire JSON because Uint8Array doesn't cross
    ///                        wasm-bindgen cleanly in arrays.
    ///   lang (string):   BCP 47 (default "en").
    ///
    /// The JS-side wrapper in btplib.js converts a friendlier
    /// `[BlockType, Uint8Array]` array into this JSON form, so callers
    /// don't usually call build_raw directly.
    #[wasm_bindgen(js_name = buildRaw)]
    pub fn build_raw(
        signer: &Signer,
        title: String,
        blocks_json: String,
        lang: String,
    ) -> Result<Document, JsValue> {
        // Parse JSON: [[kindInt, base64Body], ...]
        let parsed: Vec<(u8, String)> = serde_json::from_str(&blocks_json)
            .map_err(|e| js_error("BTPDocumentError", &format!("invalid blocks JSON: {e}")))?;

        let mut rust_blocks = Vec::with_capacity(parsed.len());
        for (kind_u8, body_b64) in parsed {
            let kind = BlockType::try_from_u8(kind_u8)?.to_rust();
            // Decode body base64 (we use the standard alphabet)
            let body = base64_decode(&body_b64)
                .map_err(|e| js_error("BTPDocumentError", &format!("body decode: {e}")))?;
            rust_blocks.push((kind, body));
        }

        let inner =
            RustDocument::build(title, &lang, &signer.inner, rust_blocks).map_err(map_err)?;
        Ok(Document { inner })
    }

    /// Decode wire bytes back into a Document. Performs structural
    /// validation including attachment-block allowlist enforcement.
    /// Does NOT verify the signature; call `verify()` for that.
    pub fn decode(bytes: &[u8]) -> Result<Document, JsValue> {
        let inner = RustDocument::decode(bytes).map_err(map_err)?;
        Ok(Document { inner })
    }

    /// Verify signature and per-block digests.
    /// Throws BTPSignatureError on failure.
    pub fn verify(&self) -> Result<(), JsValue> {
        self.inner.verify().map_err(map_err)
    }

    /// Encode the signed document to wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>, JsValue> {
        self.inner.encode().map_err(map_err)
    }

    #[wasm_bindgen(getter)]
    pub fn title(&self) -> String {
        self.inner.manifest.title.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn lang(&self) -> String {
        self.inner.manifest.lang.clone()
    }

    /// 64-hex BLAKE3 fingerprint of the author's public key.
    #[wasm_bindgen(getter)]
    pub fn fingerprint(&self) -> String {
        self.inner.manifest.author.fingerprint().hex()
    }

    /// Returns JSON: `[[kindInt, base64Body], ...]`. The JS-side
    /// wrapper unpacks to `[BlockType, Uint8Array]`.
    #[wasm_bindgen(js_name = blocksRaw)]
    pub fn blocks_raw(&self) -> String {
        let pairs: Vec<(u8, String)> = self
            .inner
            .manifest
            .blocks
            .iter()
            .zip(self.inner.bodies.iter())
            .map(|(hdr, body)| {
                let kind_u8 = match BlockType::from_rust(&hdr.kind) {
                    BlockType::TextPlain => 0,
                    BlockType::TextMarkdown => 1,
                    BlockType::TextHtmlSandboxed => 2,
                    BlockType::ImagePng => 3,
                    BlockType::ImageWebp => 4,
                    BlockType::ImageAvif => 5,
                    BlockType::LinkBTP => 6,
                    BlockType::EmbedBTP => 7,
                    BlockType::ImageJpeg => 8,
                    BlockType::ImageGif => 9,
                    BlockType::VideoWebm => 10,
                    BlockType::Attachment => 11,
                };
                (kind_u8, base64_encode(body))
            })
            .collect();
        serde_json::to_string(&pairs).expect("vec of tuples is always valid JSON")
    }

    /// Decoded AttachmentRefs in declaration order. Empty array if
    /// the document has no attachment blocks.
    pub fn attachments(&self) -> Result<Vec<AttachmentRef>, JsValue> {
        let mut out = Vec::new();
        for (hdr, body) in self
            .inner
            .manifest
            .blocks
            .iter()
            .zip(self.inner.bodies.iter())
        {
            if matches!(hdr.kind, RustBlockType::Attachment) {
                let r = RustAttachmentRef::decode(body).map_err(map_err)?;
                out.push(AttachmentRef { inner: r });
            }
        }
        Ok(out)
    }
}

// ── Free functions ──────────────────────────────────────────────────

/// Build an attachment block body (CBOR-encoded AttachmentRef).
/// Returns `[kindInt, bytes]`.
#[wasm_bindgen(js_name = attachmentBlockRaw)]
pub fn attachment_block_raw(aref: &AttachmentRef) -> Result<JsValue, JsValue> {
    let body = aref.inner.encode().map_err(map_err)?;
    let arr = js_sys::Array::new();
    arr.push(&JsValue::from(11u8)); // BlockType.Attachment = 11
    arr.push(&js_sys::Uint8Array::from(body.as_slice()).into());
    Ok(arr.into())
}

/// Low-level ML-DSA-87 verification without document framing.
/// Most code wants `Document.verify()` instead. This exists for
/// witness-protocol tooling and similar.
#[wasm_bindgen(js_name = verifyRaw)]
pub fn verify_raw(pk_bytes: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), JsValue> {
    use btp::crypto::{Signature, Suite, Verifier};
    let pk = PublicKey {
        suite: Suite::MlDsa87,
        bytes: pk_bytes.to_vec(),
    };
    let sig = Signature {
        suite: Suite::MlDsa87,
        bytes: sig.to_vec(),
    };
    UniversalVerifier.verify(&pk, msg, &sig).map_err(map_err)
}

// ── Constants ───────────────────────────────────────────────────────
//
// Constants are exposed via getter functions because wasm-bindgen
// doesn't have first-class support for module-level constants. The
// JS-side wrapper turns these into a frozen object so consumers see
// `btplib.MAX_ATTACHMENT_BYTES` as a plain number.

#[wasm_bindgen(js_name = maxAttachmentBytes)]
pub fn max_attachment_bytes() -> f64 {
    MAX_ATTACHMENT_BYTES as f64
}

#[wasm_bindgen(js_name = maxBlocks)]
pub fn max_blocks() -> u32 {
    MAX_BLOCKS as u32
}

#[wasm_bindgen(js_name = maxBodyBytes)]
pub fn max_body_bytes() -> f64 {
    MAX_BODY_BYTES as f64
}

#[wasm_bindgen(js_name = allowedAttachmentMimes)]
pub fn allowed_attachment_mimes() -> Vec<JsValue> {
    ALLOWED_ATTACHMENT_MIMES
        .iter()
        .map(|s| JsValue::from_str(s))
        .collect()
}

#[wasm_bindgen(js_name = version)]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[wasm_bindgen(js_name = specAttachmentsVersion)]
pub fn spec_attachments_version() -> String {
    "0.7".to_string()
}

/// Set the wall-clock timestamp the next `Document.build` call will use.
///
/// `wasm32-unknown-unknown` has no system clock; `SystemTime::now()`
/// panics. The btp crate falls back to a process-wide AtomicU64 that
/// this function sets. The JS wrapper (`js/btplib.mjs`) calls this
/// immediately before every `Document.build` with `Math.floor(Date.now() / 1000)`,
/// so users see no difference from the native APIs.
///
/// Safe to call any time; if you never call it the manifest's
/// `created_unix` is recorded as 0 (acceptable for tests, suboptimal
/// for production documents you want to date).
#[wasm_bindgen(js_name = setTimestamp)]
pub fn set_timestamp(seconds: f64) {
    if seconds.is_finite() && seconds >= 0.0 {
        btp::wasm_clock::set_current(seconds as u64);
    }
}

// ── Internal: minimal base64 (so we don't pull in a 50 KB crate
//     for what is one-time use during block serialisation across
//     the wasm-bindgen FFI boundary). Standard alphabet, no padding
//     handling beyond what RFC 4648 requires.

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let b0 = bytes[i] as u32;
        let b1 = bytes[i + 1] as u32;
        let b2 = bytes[i + 2] as u32;
        let triplet = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((triplet >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((triplet >> 12) & 0x3F) as usize] as char);
        out.push(ALPHABET[((triplet >> 6) & 0x3F) as usize] as char);
        out.push(ALPHABET[(triplet & 0x3F) as usize] as char);
        i += 3;
    }
    match bytes.len() - i {
        1 => {
            let b0 = bytes[i] as u32;
            out.push(ALPHABET[((b0 >> 2) & 0x3F) as usize] as char);
            out.push(ALPHABET[((b0 << 4) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let b0 = bytes[i] as u32;
            let b1 = bytes[i + 1] as u32;
            let pair = (b0 << 8) | b1;
            out.push(ALPHABET[((pair >> 10) & 0x3F) as usize] as char);
            out.push(ALPHABET[((pair >> 4) & 0x3F) as usize] as char);
            out.push(ALPHABET[((pair << 2) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    fn from_char(c: u8) -> Result<u8, String> {
        match c {
            b'A'..=b'Z' => Ok(c - b'A'),
            b'a'..=b'z' => Ok(c - b'a' + 26),
            b'0'..=b'9' => Ok(c - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(format!("invalid base64 char: {c:?}")),
        }
    }
    let bytes = s.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err("base64 length not multiple of 4".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let mut i = 0;
    while i < bytes.len() {
        let c0 = bytes[i];
        let c1 = bytes[i + 1];
        let c2 = bytes[i + 2];
        let c3 = bytes[i + 3];
        let v0 = from_char(c0)? as u32;
        let v1 = from_char(c1)? as u32;
        let triple = (v0 << 18) | (v1 << 12);
        if c2 == b'=' {
            out.push((triple >> 16) as u8);
            break;
        }
        let v2 = from_char(c2)? as u32;
        let triple = triple | (v2 << 6);
        if c3 == b'=' {
            out.push((triple >> 16) as u8);
            out.push((triple >> 8) as u8);
            break;
        }
        let v3 = from_char(c3)? as u32;
        let triple = triple | v3;
        out.push((triple >> 16) as u8);
        out.push((triple >> 8) as u8);
        out.push(triple as u8);
        i += 4;
    }
    Ok(out)
}
