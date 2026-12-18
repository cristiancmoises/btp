//! `btplib` — Python bindings for BTP (Berkeley Transport Protocol).
//!
//! This crate is a thin façade over `crates/btp`. Every cryptographic
//! operation calls into the audited Rust implementation; this file
//! adds only the Python type marshalling, exception mapping, and a
//! pythonic naming scheme.
//!
//! ## Surface
//!
//! - `btplib.Signer` — ML-DSA-87 keypair. `generate()`, `secret_bytes()`,
//!   `public_bytes()`, `fingerprint()`, `from_keypair_bytes()`.
//! - `btplib.AttachmentRef` — `(name, mime, blake3, size)` validated
//!   per SPEC-ATTACHMENTS-v0.7 §2.2 + §5.
//! - `btplib.Document` — `build(...)`, `decode(bytes)`, `verify()`,
//!   `encode()`, `.title`, `.lang`, `.fingerprint`, `.blocks`.
//! - `btplib.BlockType` — enum mirror of `btp::doc::BlockType`.
//! - Exceptions: `BTPError` (base), `BTPSignatureError`,
//!   `BTPDocumentError`, `BTPAttachmentError`.
//! - Constants: `MAX_ATTACHMENT_BYTES`, `ALLOWED_ATTACHMENT_MIMES`,
//!   `__version__`, `__spec_attachments_version__`.
//!
//! ## What is NOT exposed
//!
//! - Transport (PQ session, Evelin) — too stateful for a 1.0 ergonomic
//!   Python API. Use `btpctl fetch` via subprocess or call the gateway's
//!   HTTPS shim.
//! - Witness / transparency log internals — those are operator-facing,
//!   not application-developer-facing.
//! - Raw access to `MlDsaSk` internals — exposed via opaque keypair
//!   bytes only. Python code never holds raw `ml-dsa` types.
//!
//! ## Memory safety
//!
//! `Signer.secret_bytes()` returns a fresh `bytes` object. The caller
//! is responsible for zeroing it after use (e.g. by overwriting the
//! variable). PyO3 doesn't expose a zeroizing-bytes wrapper, and a
//! Python `bytes` is immutable, so we cannot zero the buffer from Rust
//! after handing it to Python. This is the same constraint that any
//! Python crypto binding has (cryptography.io, pynacl, etc.).

// pyo3 0.22's #[pymethods] expansion converts PyErr into itself, which
// newer Clippy flags in this crate rather than in pyo3.
#![allow(clippy::useless_conversion)]

use std::convert::TryInto;

use btp::crypto::{Digest, MlDsa87Signer, PublicKey, Signer as SignerTrait, UniversalVerifier};
use btp::doc::{
    AttachmentRef as RustAttachmentRef, BlockType as RustBlockType, Document as RustDocument,
    ALLOWED_ATTACHMENT_MIMES, MAX_ATTACHMENT_BYTES, MAX_BLOCKS, MAX_BODY_BYTES,
};
use btp::Error;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyList, PyTuple, PyType};

// ── Exception hierarchy ─────────────────────────────────────────────
//
// Python users get a clean exception tree. All BTP errors inherit from
// BTPError so callers can do `except btplib.BTPError` to catch
// everything from this module without also catching arbitrary
// RuntimeErrors that came from elsewhere.

// pyo3 0.22's create_exception! checks a `gil-refs` feature this crate
// does not declare.
#[allow(unexpected_cfgs)]
mod exceptions {
    use pyo3::create_exception;

    create_exception!(btplib, BTPError, pyo3::exceptions::PyException);
    create_exception!(btplib, BTPSignatureError, BTPError);
    create_exception!(btplib, BTPDocumentError, BTPError);
    create_exception!(btplib, BTPAttachmentError, BTPError);
}
pub use exceptions::{BTPAttachmentError, BTPDocumentError, BTPError, BTPSignatureError};

/// Map a `btp::Error` to the most-specific Python exception we can.
///
/// Centralised here so adding new error variants only needs one edit.
fn map_err(e: Error) -> PyErr {
    match e {
        Error::BadSignature => BTPSignatureError::new_err("BTP signature invalid"),
        Error::DigestMismatch { expected, got } => BTPSignatureError::new_err(format!(
            "BTP digest mismatch: expected {expected}, got {got}"
        )),
        Error::BadDocument(msg) => {
            // BadDocument with an attachment-related message → route
            // to BTPAttachmentError so callers can catch attachment
            // misuse separately. We pattern-match on the message; the
            // strings here are stable (controlled by SPEC-ATTACHMENTS-v0.7).
            if msg.contains("Attachment") || msg.contains("attachment") {
                BTPAttachmentError::new_err(format!("BTP attachment error: {msg}"))
            } else {
                BTPDocumentError::new_err(format!("BTP document error: {msg}"))
            }
        }
        Error::Protocol(msg) => BTPError::new_err(format!("BTP protocol error: {msg}")),
        // Catch-all. Stringify via Debug rather than Display so we never
        // accidentally lose context.
        other => BTPError::new_err(format!("BTP error: {other:?}")),
    }
}

// ── BlockType enum ──────────────────────────────────────────────────

/// Mirror of `btp::doc::BlockType`. Closed enum; new variants require
/// a spec revision on the Rust side.
///
/// Exposed as an `IntEnum`-shaped class. Python users pattern-match on
/// `block.kind == btplib.BlockType.TEXT_MARKDOWN`.
#[pyclass(name = "BlockType", eq, eq_int)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BlockType {
    TextPlain,
    TextMarkdown,
    TextHtmlSandboxed,
    ImagePng,
    ImageWebp,
    ImageAvif,
    LinkBTP,
    EmbedBTP,
    ImageJpeg,
    ImageGif,
    VideoWebm,
    Attachment,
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
}

// ── Signer ──────────────────────────────────────────────────────────

/// ML-DSA-87 keypair (NIST FIPS 204). Post-quantum digital signature.
///
/// **Production use:** `Signer.generate()` to create a fresh keypair,
/// then save `secret_bytes()` + `public_bytes()` to disk (the secret
/// MUST be stored encrypted at rest — this binding does not enforce
/// that). Reload with `Signer.from_keypair_bytes(sk, pk)`.
///
/// The fingerprint (`fingerprint()` → 64-hex string) is the public,
/// publishable identifier for an origin.
#[pyclass(name = "Signer")]
pub struct PySigner {
    inner: MlDsa87Signer,
}

#[pymethods]
impl PySigner {
    /// Generate a fresh ML-DSA-87 keypair using OS RNG.
    #[classmethod]
    fn generate(_cls: &Bound<'_, PyType>) -> Self {
        PySigner {
            inner: MlDsa87Signer::generate(),
        }
    }

    /// Reconstruct a Signer from its encoded secret + public bytes.
    ///
    /// Both halves are required; the underlying `ml-dsa` crate doesn't
    /// expose a way to derive the verifying key from the signing key
    /// alone. Pass the bytes returned previously by `secret_bytes()`
    /// and `public_bytes()`.
    #[classmethod]
    fn from_keypair_bytes(
        _cls: &Bound<'_, PyType>,
        sk_bytes: &[u8],
        pk_bytes: &[u8],
    ) -> PyResult<Self> {
        let inner = MlDsa87Signer::from_keypair_bytes(sk_bytes, pk_bytes).map_err(map_err)?;
        Ok(PySigner { inner })
    }

    /// Secret signing key, encoded (4896 bytes for ML-DSA-87).
    ///
    /// **Caller MUST zero the returned bytes after use.** Python's
    /// `bytes` is immutable so we cannot zero from Rust after return;
    /// overwrite the binding (`sk = b""`) as soon as you're done.
    fn secret_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        let v = self.inner.secret_bytes();
        PyBytes::new_bound(py, &v)
    }

    /// Public verifying key, encoded.
    fn public_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        let pk = self.inner.public_key();
        PyBytes::new_bound(py, &pk.bytes)
    }

    /// BLAKE3-256 fingerprint of the public key, lowercase hex.
    /// This is the value you publish to identify an origin.
    fn fingerprint(&self) -> String {
        self.inner.public_key().fingerprint().hex()
    }

    fn __repr__(&self) -> String {
        format!("Signer(fingerprint={})", self.fingerprint())
    }
}

// ── AttachmentRef ───────────────────────────────────────────────────

/// External attachment reference, per SPEC-ATTACHMENTS-v0.7.
///
/// Constructed at document-build time and stored inside the document's
/// signed manifest. The actual attachment bytes live separately on the
/// origin at `<origin>/_a/<blake3-hex>`.
///
/// Validation runs at construction: forbidden MIME types (HTML, JS,
/// executables) and oversized files are rejected here, NOT at sign
/// time. This means malformed AttachmentRefs never make it into a
/// signed document.
#[pyclass(name = "AttachmentRef")]
#[derive(Clone)]
pub struct PyAttachmentRef {
    inner: RustAttachmentRef,
}

#[pymethods]
impl PyAttachmentRef {
    /// Construct an AttachmentRef.
    ///
    /// Arguments:
    ///   name (str): display filename. Must not contain `/`, `\`, NUL,
    ///       or control characters. Length 1..256.
    ///   mime (str): RFC 6838 MIME type from the SPEC-ATTACHMENTS-v0.7
    ///       allowlist (`btplib.ALLOWED_ATTACHMENT_MIMES`).
    ///   blake3 (bytes): 32-byte BLAKE3-256 hash of the file contents.
    ///   size (int): file size in bytes, 1..MAX_ATTACHMENT_BYTES.
    ///
    /// Raises:
    ///   BTPAttachmentError: any field out of spec.
    #[new]
    fn new(name: String, mime: String, blake3: &[u8], size: u64) -> PyResult<Self> {
        if blake3.len() != 32 {
            return Err(BTPAttachmentError::new_err(
                "blake3 must be exactly 32 bytes",
            ));
        }
        let digest = Digest(blake3.try_into().expect("len-checked above"));
        let inner = RustAttachmentRef::new(name, mime, digest, size).map_err(map_err)?;
        Ok(PyAttachmentRef { inner })
    }

    #[getter]
    fn name(&self) -> &str {
        &self.inner.name
    }

    #[getter]
    fn mime(&self) -> &str {
        &self.inner.mime
    }

    #[getter]
    fn blake3<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new_bound(py, &self.inner.blake3.0)
    }

    /// Lowercase 64-char hex of the BLAKE3 hash. Convenience for
    /// building the `/_a/<hex>` URL.
    #[getter]
    fn blake3_hex(&self) -> String {
        self.inner.blake3.hex()
    }

    #[getter]
    fn size(&self) -> u64 {
        self.inner.size
    }

    fn __repr__(&self) -> String {
        format!(
            "AttachmentRef(name={:?}, mime={:?}, size={}, blake3={}…)",
            self.inner.name,
            self.inner.mime,
            self.inner.size,
            &self.inner.blake3.hex()[..16],
        )
    }
}

// ── Document ────────────────────────────────────────────────────────

/// A signed BTP document.
///
/// Construct with `Document.build(signer, title, blocks)`, encode to
/// wire bytes with `encode()`, decode with `Document.decode(bytes)`,
/// verify signature with `verify()`.
#[pyclass(name = "Document")]
pub struct PyDocument {
    inner: RustDocument,
}

#[pymethods]
impl PyDocument {
    /// Build, sign, and return a fresh document.
    ///
    /// Arguments:
    ///   signer (Signer): the signing keypair.
    ///   title (str): human-readable title (≤ MAX_TITLE_BYTES bytes).
    ///   blocks (list[tuple[BlockType, bytes]]): ordered list of
    ///       (kind, body) pairs.
    ///   lang (str, optional): BCP 47 language tag. Defaults to "en".
    ///
    /// For attachment blocks: the `body` MUST be the CBOR-encoded
    /// `AttachmentRef`. Use `attachment_block(attachment_ref)` to
    /// build it conveniently.
    #[classmethod]
    #[pyo3(signature = (signer, title, blocks, lang="en"))]
    fn build(
        _cls: &Bound<'_, PyType>,
        signer: &PySigner,
        title: String,
        blocks: Vec<(BlockType, Vec<u8>)>,
        lang: &str,
    ) -> PyResult<Self> {
        let rust_blocks: Vec<(RustBlockType, Vec<u8>)> =
            blocks.into_iter().map(|(k, b)| (k.to_rust(), b)).collect();
        let inner =
            RustDocument::build(title, lang, &signer.inner, rust_blocks).map_err(map_err)?;
        Ok(PyDocument { inner })
    }

    /// Decode wire bytes back into a Document.
    ///
    /// Performs full structural validation, including attachment
    /// allowlist enforcement on any `Attachment` blocks. Does NOT
    /// verify the signature — call `verify()` for that.
    #[classmethod]
    fn decode(_cls: &Bound<'_, PyType>, bytes: &[u8]) -> PyResult<Self> {
        let inner = RustDocument::decode(bytes).map_err(map_err)?;
        Ok(PyDocument { inner })
    }

    /// Verify the document's signature and per-block digests.
    ///
    /// Raises:
    ///   BTPSignatureError: signature invalid or digest mismatch.
    fn verify(&self) -> PyResult<()> {
        self.inner.verify().map_err(map_err)
    }

    /// Encode the signed document to wire bytes for transmission /
    /// storage.
    fn encode<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let v = self.inner.encode().map_err(map_err)?;
        Ok(PyBytes::new_bound(py, &v))
    }

    #[getter]
    fn title(&self) -> &str {
        &self.inner.manifest.title
    }

    #[getter]
    fn lang(&self) -> &str {
        &self.inner.manifest.lang
    }

    /// 64-hex BLAKE3 fingerprint of the author's public key.
    #[getter]
    fn fingerprint(&self) -> String {
        self.inner.manifest.author.fingerprint().hex()
    }

    /// List of (BlockType, body_bytes) tuples in order. Useful for
    /// rendering / extracting attachment metadata. Note that for
    /// `Attachment` blocks, the body is the CBOR-encoded
    /// AttachmentRef; use `attachments()` for a parsed view.
    #[getter]
    fn blocks<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let items: Vec<Bound<'_, PyTuple>> = self
            .inner
            .manifest
            .blocks
            .iter()
            .zip(self.inner.bodies.iter())
            .map(|(hdr, body)| {
                let kind = Py::new(py, BlockType::from_rust(&hdr.kind))?;
                let body_b = PyBytes::new_bound(py, body);
                let tup =
                    PyTuple::new_bound(py, &[kind.into_any().bind(py).clone(), body_b.into_any()]);
                Ok(tup)
            })
            .collect::<PyResult<_>>()?;
        Ok(PyList::new_bound(py, items))
    }

    /// Parsed list of AttachmentRefs in this document, in declaration
    /// order. Empty if the document has no attachment blocks.
    fn attachments(&self) -> PyResult<Vec<PyAttachmentRef>> {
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
                out.push(PyAttachmentRef { inner: r });
            }
        }
        Ok(out)
    }

    fn __repr__(&self) -> String {
        format!(
            "Document(title={:?}, blocks={}, fingerprint={}…)",
            self.inner.manifest.title,
            self.inner.manifest.blocks.len(),
            &self.inner.manifest.author.fingerprint().hex()[..16],
        )
    }
}

// ── Module-level free functions ─────────────────────────────────────

/// Encode an AttachmentRef as a block body (CBOR). Convenience for
/// `Document.build(...)`: pair the returned bytes with
/// `BlockType.Attachment` in the blocks list.
#[pyfunction]
fn attachment_block<'py>(
    py: Python<'py>,
    aref: &PyAttachmentRef,
) -> PyResult<(BlockType, Bound<'py, PyBytes>)> {
    let body = aref.inner.encode().map_err(map_err)?;
    Ok((BlockType::Attachment, PyBytes::new_bound(py, &body)))
}

/// Verify a signature against a public key without constructing a
/// full Document. Mostly useful for the auxiliary signing surfaces
/// (witness cosignatures, log submissions). Most users want
/// `Document.verify()` instead.
#[pyfunction]
fn verify_raw(pk_bytes: &[u8], msg: &[u8], sig: &[u8]) -> PyResult<()> {
    // The public_key needs to round-trip via CBOR to construct PublicKey,
    // because PublicKey carries the suite tag. We use Ed25519 as a
    // shortcut for the "untyped" case — but production callers should
    // really go through `Document.verify()` instead. This function
    // exists to enable witness-protocol-level tooling.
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

// ── Module entry point ──────────────────────────────────────────────

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();

    // Classes
    m.add_class::<BlockType>()?;
    m.add_class::<PySigner>()?;
    m.add_class::<PyAttachmentRef>()?;
    m.add_class::<PyDocument>()?;

    // Free functions
    m.add_function(wrap_pyfunction!(attachment_block, m)?)?;
    m.add_function(wrap_pyfunction!(verify_raw, m)?)?;

    // Exceptions (need to be added explicitly for `from btplib import BTPError`)
    m.add("BTPError", py.get_type_bound::<BTPError>())?;
    m.add(
        "BTPSignatureError",
        py.get_type_bound::<BTPSignatureError>(),
    )?;
    m.add("BTPDocumentError", py.get_type_bound::<BTPDocumentError>())?;
    m.add(
        "BTPAttachmentError",
        py.get_type_bound::<BTPAttachmentError>(),
    )?;

    // Constants
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add("__spec_attachments_version__", "0.7")?;
    m.add("MAX_ATTACHMENT_BYTES", MAX_ATTACHMENT_BYTES)?;
    m.add("MAX_BLOCKS", MAX_BLOCKS as u64)?;
    m.add("MAX_BODY_BYTES", MAX_BODY_BYTES)?;
    m.add(
        "ALLOWED_ATTACHMENT_MIMES",
        ALLOWED_ATTACHMENT_MIMES.to_vec(),
    )?;

    Ok(())
}
