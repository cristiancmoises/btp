"""
quickstart.py — end-to-end example.

Build a signed BTP document with one Markdown block and one PDF
attachment, write everything to disk in the layout btpd expects,
then verify by re-loading the wire bytes.

Run:
    python examples/quickstart.py /tmp/example.pdf

Or without an argument to use a synthetic 8-KB "PDF" stub.
"""
import hashlib
import os
import sys
from pathlib import Path

import btplib


def main():
    # 1. Generate a fresh origin keypair.
    signer = btplib.Signer.generate()
    print(f"origin fingerprint: {signer.fingerprint()}")

    # 2. Load the attachment we want to ship.
    if len(sys.argv) > 1:
        attachment_path = Path(sys.argv[1])
        attachment_bytes = attachment_path.read_bytes()
        attachment_name = attachment_path.name
    else:
        attachment_path = None
        attachment_bytes = b"%PDF-1.7\n" + b"\x00" * 8000  # 8 KB stub
        attachment_name = "example.pdf"

    # 3. Hash with BLAKE3. The `blake3` package is the canonical way;
    # for this example we use hashlib SHA-256 as a stand-in if blake3
    # isn't installed — the document still verifies because we sign
    # whatever hash we put here. In real use install:
    #     pip install blake3
    try:
        import blake3 as _blake3

        digest = _blake3.blake3(attachment_bytes).digest()
        hash_name = "BLAKE3"
    except ImportError:
        digest = hashlib.sha256(attachment_bytes).digest()
        hash_name = "SHA-256 (fallback; install `blake3` for real use)"
    print(f"attachment hash ({hash_name}): {digest.hex()}")

    # 4. Build the AttachmentRef. This validates name/mime/size at
    # construction — a forbidden MIME or oversized file raises
    # BTPAttachmentError here, before signing.
    aref = btplib.AttachmentRef(
        name=attachment_name,
        mime="application/pdf",
        blake3=digest,
        size=len(attachment_bytes),
    )
    attach_kind, attach_body = btplib.attachment_block(aref)

    # 5. Compose the signed document. Markdown block + attachment block.
    doc = btplib.Document.build(
        signer,
        title="Quarterly update with attachment",
        blocks=[
            (
                btplib.BlockType.TextMarkdown,
                b"# Q3 update\n\nSee attachment below.",
            ),
            (attach_kind, attach_body),
        ],
    )
    wire = doc.encode()
    print(f"signed document: {len(wire)} bytes")

    # 6. Write everything in the layout btpd expects.
    out = Path("out")
    out.mkdir(exist_ok=True)
    (out / "index.btp").write_bytes(wire)
    (out / "_a").mkdir(exist_ok=True)
    (out / "_a" / aref.blake3_hex).write_bytes(attachment_bytes)
    print(f"wrote: out/index.btp")
    print(f"wrote: out/_a/{aref.blake3_hex}")

    # 7. Verify the round-trip.
    loaded = btplib.Document.decode((out / "index.btp").read_bytes())
    loaded.verify()
    print(f"verified ✓ — author {loaded.fingerprint}")
    for a in loaded.attachments():
        print(f"  attachment: {a.name} ({a.mime}, {a.size} bytes)")

    # 8. Save the origin key for future signings.
    (out / "origin.sk").write_bytes(signer.secret_bytes())
    (out / "origin.pk").write_bytes(signer.public_bytes())
    print("wrote: out/origin.sk, out/origin.pk")
    print()
    print("In production, encrypt origin.sk before storing.")
    print("origin.pk's fingerprint is publishable — see signer.fingerprint().")


if __name__ == "__main__":
    main()
