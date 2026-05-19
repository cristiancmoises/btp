"""
Type stubs for btplib. Hand-written to match the PyO3 surface in
src/lib.rs. Keep in sync when changing the Rust API.
"""

from typing import List, Tuple
from enum import IntEnum


__version__: str
__spec_attachments_version__: str

MAX_ATTACHMENT_BYTES: int
MAX_BLOCKS: int
MAX_BODY_BYTES: int
ALLOWED_ATTACHMENT_MIMES: Tuple[str, ...]


class BTPError(Exception): ...
class BTPSignatureError(BTPError): ...
class BTPDocumentError(BTPError): ...
class BTPAttachmentError(BTPError): ...


class BlockType(IntEnum):
    TextPlain: "BlockType"
    TextMarkdown: "BlockType"
    TextHtmlSandboxed: "BlockType"
    ImagePng: "BlockType"
    ImageWebp: "BlockType"
    ImageAvif: "BlockType"
    LinkBTP: "BlockType"
    EmbedBTP: "BlockType"
    ImageJpeg: "BlockType"
    ImageGif: "BlockType"
    VideoWebm: "BlockType"
    Attachment: "BlockType"


class Signer:
    @classmethod
    def generate(cls) -> "Signer": ...
    @classmethod
    def from_keypair_bytes(cls, sk_bytes: bytes, pk_bytes: bytes) -> "Signer": ...
    def secret_bytes(self) -> bytes: ...
    def public_bytes(self) -> bytes: ...
    def fingerprint(self) -> str: ...


class AttachmentRef:
    def __init__(
        self,
        name: str,
        mime: str,
        blake3: bytes,
        size: int,
    ) -> None: ...
    @property
    def name(self) -> str: ...
    @property
    def mime(self) -> str: ...
    @property
    def blake3(self) -> bytes: ...
    @property
    def blake3_hex(self) -> str: ...
    @property
    def size(self) -> int: ...


class Document:
    @classmethod
    def build(
        cls,
        signer: Signer,
        title: str,
        blocks: List[Tuple[BlockType, bytes]],
        lang: str = "en",
    ) -> "Document": ...
    @classmethod
    def decode(cls, bytes_in: bytes) -> "Document": ...
    def verify(self) -> None: ...
    def encode(self) -> bytes: ...
    def attachments(self) -> List[AttachmentRef]: ...
    @property
    def title(self) -> str: ...
    @property
    def lang(self) -> str: ...
    @property
    def fingerprint(self) -> str: ...
    @property
    def blocks(self) -> List[Tuple[BlockType, bytes]]: ...


def attachment_block(aref: AttachmentRef) -> Tuple[BlockType, bytes]: ...
def verify_raw(pk_bytes: bytes, msg: bytes, sig: bytes) -> None: ...
