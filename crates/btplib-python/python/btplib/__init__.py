"""
btplib — Python bindings for BTP (Berkeley Transport Protocol).

BTP is a post-quantum signed-document protocol. Each .btp document is
ML-DSA-87 signed, content-addressed with BLAKE3, and verifiable
end-to-end without certificate authorities.

This package is a thin façade over the audited Rust reference
implementation (`crates/btp` in the BTP source tree). Every
cryptographic operation calls into that implementation; no crypto is
re-implemented in Python.

Quickstart:

    import btplib

    # 1. Generate a signing keypair (ML-DSA-87, NIST FIPS 204).
    signer = btplib.Signer.generate()
    print(signer.fingerprint())  # 64-hex origin identifier

    # 2. Build a signed document.
    doc = btplib.Document.build(
        signer,
        title="Hello, BTP",
        blocks=[
            (btplib.BlockType.TextMarkdown, b"# Welcome\\n\\nThis is BTP."),
        ],
    )

    # 3. Serialize to wire bytes.
    wire = doc.encode()

    # 4. On the receiving side: decode and verify.
    doc2 = btplib.Document.decode(wire)
    doc2.verify()                # raises BTPSignatureError on failure
    print(doc2.title, doc2.fingerprint)

Attachments (SPEC-ATTACHMENTS-v0.7):

    import blake3                       # pip install blake3

    pdf = open("report.pdf", "rb").read()
    aref = btplib.AttachmentRef(
        name="report.pdf",
        mime="application/pdf",
        blake3=blake3.blake3(pdf).digest(),
        size=len(pdf),
    )
    body_kind, body_bytes = btplib.attachment_block(aref)

    doc = btplib.Document.build(
        signer,
        title="Q3 update",
        blocks=[
            (btplib.BlockType.TextMarkdown, b"# Q3\\n\\nSee attachment."),
            (body_kind, body_bytes),
        ],
    )
    # Then upload `pdf` to <origin>/_a/<aref.blake3_hex> separately.

Exceptions:

    BTPError                — base class for everything raised here
    BTPSignatureError       — verify() or signature decode failed
    BTPDocumentError        — document structure rejected
    BTPAttachmentError      — AttachmentRef out of spec
"""

# All real types live in the compiled native module. We re-export them
# from the package root so users `import btplib` and get the flat API.
from . import _native

# Classes
Signer = _native.Signer
AttachmentRef = _native.AttachmentRef
Document = _native.Document
BlockType = _native.BlockType

# Functions
attachment_block = _native.attachment_block
verify_raw = _native.verify_raw

# Exceptions
BTPError = _native.BTPError
BTPSignatureError = _native.BTPSignatureError
BTPDocumentError = _native.BTPDocumentError
BTPAttachmentError = _native.BTPAttachmentError

# Constants
__version__ = _native.__version__
__spec_attachments_version__ = _native.__spec_attachments_version__
MAX_ATTACHMENT_BYTES = _native.MAX_ATTACHMENT_BYTES
MAX_BLOCKS = _native.MAX_BLOCKS
MAX_BODY_BYTES = _native.MAX_BODY_BYTES
ALLOWED_ATTACHMENT_MIMES = tuple(_native.ALLOWED_ATTACHMENT_MIMES)

__all__ = [
    # Classes
    "Signer",
    "AttachmentRef",
    "Document",
    "BlockType",
    # Functions
    "attachment_block",
    "verify_raw",
    # Exceptions
    "BTPError",
    "BTPSignatureError",
    "BTPDocumentError",
    "BTPAttachmentError",
    # Constants
    "MAX_ATTACHMENT_BYTES",
    "MAX_BLOCKS",
    "MAX_BODY_BYTES",
    "ALLOWED_ATTACHMENT_MIMES",
    "__version__",
    "__spec_attachments_version__",
]
