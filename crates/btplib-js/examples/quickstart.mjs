// quickstart.mjs — end-to-end BTP signing example for Node.
//
// Build a signed BTP document with one Markdown block and one
// attachment, write everything to disk in the layout btpd expects,
// then verify by reloading the wire bytes.
//
// Run:
//     node examples/quickstart.mjs [path/to/file.pdf]
//
// With no argument, uses a synthetic 8-KB stub.

import * as btplib from "../js/btplib.mjs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";

async function main() {
    // 1. Generate a fresh origin keypair.
    const signer = btplib.Signer.generate();
    console.log(`origin fingerprint: ${signer.fingerprint()}`);

    // 2. Load (or synthesise) the attachment.
    let attachmentBytes, attachmentName;
    if (process.argv[2]) {
        attachmentBytes = new Uint8Array(await readFile(process.argv[2]));
        attachmentName = process.argv[2].split("/").pop();
    } else {
        // 8 KB "PDF" stub for the example.
        attachmentBytes = new Uint8Array(8192);
        attachmentBytes.set(new TextEncoder().encode("%PDF-1.7\n"));
        attachmentName = "example.pdf";
    }

    // 3. Hash the attachment. Real BLAKE3 would be preferred; for this
    //    standalone example without extra deps, SHA-256 is fine because
    //    the document signs whatever hash we record here, and we never
    //    actually fetch a /_a/<hash> URL in the demo.
    //
    //    For production: `npm install @noble/hashes` and use blake3.
    const digest = new Uint8Array(
        createHash("sha256").update(attachmentBytes).digest()
    );
    console.log(`attachment hash (sha256 stand-in): ${
        Array.from(digest).map(b => b.toString(16).padStart(2, "0")).join("")
    }`);

    // 4. Build the AttachmentRef. Construction validates everything.
    const aref = new btplib.AttachmentRef(
        attachmentName,
        "application/pdf",
        digest,
        attachmentBytes.length,
    );
    const [attachKind, attachBody] = btplib.attachmentBlock(aref);

    // 5. Compose the signed document.
    const doc = btplib.Document.build(signer, "Quarterly update with attachment", [
        [
            btplib.BlockType.TextMarkdown,
            new TextEncoder().encode("# Q3 update\n\nSee attachment below."),
        ],
        [attachKind, attachBody],
    ]);
    const wire = doc.encode();
    console.log(`signed document: ${wire.length} bytes`);

    // 6. Write in the layout btpd expects.
    await mkdir("out/_a", { recursive: true });
    await writeFile("out/index.btp", wire);
    await writeFile(`out/_a/${aref.blake3Hex}`, attachmentBytes);
    console.log(`wrote: out/index.btp`);
    console.log(`wrote: out/_a/${aref.blake3Hex}`);

    // 7. Verify the round-trip.
    const reloaded = btplib.Document.decode(
        new Uint8Array(await readFile("out/index.btp"))
    );
    reloaded.verify();
    console.log(`verified ✓ — author ${reloaded.fingerprint}`);
    for (const a of reloaded.attachments()) {
        console.log(`  attachment: ${a.name} (${a.mime}, ${a.size} bytes)`);
    }

    // 8. Persist the origin key for future signings.
    await writeFile("out/origin.sk", signer.secretBytes());
    await writeFile("out/origin.pk", signer.publicBytes());
    console.log("wrote: out/origin.sk, out/origin.pk");
    console.log("");
    console.log("In production, encrypt origin.sk before storing.");
    console.log("origin.pk's fingerprint is publishable.");
}

main().catch(err => {
    console.error(`error: ${err.message}`);
    if (err.name) console.error(`  type: ${err.name}`);
    process.exit(1);
});
