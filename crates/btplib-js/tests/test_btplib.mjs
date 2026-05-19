// Smoke test for btplib-js. Run with: node tests/test_btplib.mjs
//
// Uses the JS wrapper (../js/btplib.mjs) which re-exports the
// wasm-bindgen surface with the ergonomic API. The wasm itself
// lives in pkg-node/.

import * as btplib from "../js/btplib.mjs";
import { strict as assert } from "node:assert";

let passed = 0, failed = 0;

function test(name, fn) {
    try {
        fn();
        console.log(`  ✓ ${name}`);
        passed++;
    } catch (e) {
        console.log(`  ✗ ${name}: ${e.message}`);
        if (e.stack) console.log(e.stack.split("\n").slice(0, 4).join("\n"));
        failed++;
    }
}

console.log(`btplib v${btplib.VERSION} — Node smoke test`);
console.log(`spec attachments version: ${btplib.SPEC_ATTACHMENTS_VERSION}`);
console.log("");

// ── basic construction ─────────────────────────────────────────────

test("VERSION matches package", () => {
    assert.equal(btplib.VERSION, "0.7.0");
});

test("BlockType is frozen and has all 12 members", () => {
    assert.ok(Object.isFrozen(btplib.BlockType));
    assert.equal(btplib.BlockType.TextPlain, 0);
    assert.equal(btplib.BlockType.Attachment, 11);
});

test("constants match spec", () => {
    assert.equal(btplib.MAX_ATTACHMENT_BYTES, 500 * 1024 * 1024);
    assert.equal(btplib.MAX_BLOCKS, 64);
    assert.equal(btplib.MAX_BODY_BYTES, 16 * 1024 * 1024);
});

test("Signer.generate produces a keypair", () => {
    const s = btplib.Signer.generate();
    const sk = s.secretBytes();
    const pk = s.publicBytes();
    assert.ok(sk.length > 0, "sk not empty");
    assert.ok(pk.length > 0, "pk not empty");
    assert.equal(s.fingerprint().length, 64);
});

test("Signer round-trip via bytes", () => {
    const s1 = btplib.Signer.generate();
    const sk = s1.secretBytes();
    const pk = s1.publicBytes();
    const s2 = btplib.Signer.fromKeypairBytes(sk, pk);
    assert.equal(s2.fingerprint(), s1.fingerprint());
});

// ── document round-trip ────────────────────────────────────────────

test("build → encode → decode → verify", () => {
    const signer = btplib.Signer.generate();
    const doc = btplib.Document.build(signer, "Hello, BTP", [
        [btplib.BlockType.TextMarkdown, new TextEncoder().encode("# Welcome")],
    ]);
    const wire = doc.encode();
    assert.ok(wire.length > 100, "should contain a real signature");

    const doc2 = btplib.Document.decode(wire);
    doc2.verify();  // throws on failure
    assert.equal(doc2.title, "Hello, BTP");
    assert.equal(doc2.fingerprint, signer.fingerprint());
});

test("blocks getter unpacks correctly", () => {
    const signer = btplib.Signer.generate();
    const original = new TextEncoder().encode("# md content");
    const doc = btplib.Document.build(signer, "T", [
        [btplib.BlockType.TextMarkdown, original],
    ]);
    const decoded = btplib.Document.decode(doc.encode());
    const blocks = decoded.blocks;
    assert.equal(blocks.length, 1);
    const [kind, body] = blocks[0];
    assert.equal(kind, btplib.BlockType.TextMarkdown);
    assert.deepEqual(Array.from(body), Array.from(original));
});

test("tampered wire fails verify", () => {
    const signer = btplib.Signer.generate();
    const doc = btplib.Document.build(signer, "T", [
        [btplib.BlockType.TextPlain, new TextEncoder().encode("orig")],
    ]);
    const wire = doc.encode();
    wire[wire.length - 30] ^= 0xFF;
    const decoded = btplib.Document.decode(wire);
    let threw = false;
    try { decoded.verify(); }
    catch (e) {
        threw = true;
        assert.equal(e.name, "BTPSignatureError");
    }
    assert.ok(threw, "verify should have thrown");
});

// ── attachments ────────────────────────────────────────────────────

function makeDigest32(seed) {
    // Deterministic 32-byte buffer for tests; not a real BLAKE3.
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) out[i] = (seed + i) & 0xFF;
    return out;
}

test("AttachmentRef valid construction", () => {
    const aref = new btplib.AttachmentRef(
        "report.pdf", "application/pdf", makeDigest32(1), 12345,
    );
    assert.equal(aref.name, "report.pdf");
    assert.equal(aref.mime, "application/pdf");
    assert.equal(aref.size, 12345);
    assert.equal(aref.blake3.length, 32);
    assert.equal(aref.blake3Hex.length, 64);
});

test("forbidden MIME rejected", () => {
    let caught;
    try {
        new btplib.AttachmentRef("evil.js", "application/javascript", makeDigest32(1), 1);
    } catch (e) { caught = e; }
    assert.ok(caught, "should reject application/javascript");
    assert.equal(caught.name, "BTPAttachmentError");
});

test("HTML MIME rejected", () => {
    let caught;
    try {
        new btplib.AttachmentRef("evil.html", "text/html", makeDigest32(1), 1);
    } catch (e) { caught = e; }
    assert.ok(caught);
    assert.equal(caught.name, "BTPAttachmentError");
});

test("path-traversal name rejected", () => {
    for (const bad of ["../etc/passwd", "a/b.pdf", "a\\b.pdf"]) {
        let caught;
        try {
            new btplib.AttachmentRef(bad, "application/pdf", makeDigest32(1), 1);
        } catch (e) { caught = e; }
        assert.ok(caught, `should reject name=${bad}`);
        assert.equal(caught.name, "BTPAttachmentError");
    }
});

test("oversize attachment rejected", () => {
    let caught;
    try {
        new btplib.AttachmentRef(
            "huge.bin", "application/zip",
            makeDigest32(1), btplib.MAX_ATTACHMENT_BYTES + 1,
        );
    } catch (e) { caught = e; }
    assert.ok(caught);
});

test("zero-size attachment rejected", () => {
    let caught;
    try {
        new btplib.AttachmentRef("empty.pdf", "application/pdf", makeDigest32(0), 0);
    } catch (e) { caught = e; }
    assert.ok(caught);
});

test("wrong-length hash rejected", () => {
    let caught;
    try {
        new btplib.AttachmentRef(
            "bad.pdf", "application/pdf",
            new Uint8Array(16), 1,
        );
    } catch (e) { caught = e; }
    assert.ok(caught);
});

test("document with attachment round-trips", () => {
    const signer = btplib.Signer.generate();
    const aref = new btplib.AttachmentRef(
        "doc.pdf", "application/pdf", makeDigest32(7), 16,
    );
    const [k, body] = btplib.attachmentBlock(aref);
    assert.equal(k, btplib.BlockType.Attachment);

    const doc = btplib.Document.build(signer, "With attach", [
        [btplib.BlockType.TextMarkdown, new TextEncoder().encode("# Doc")],
        [k, body],
    ]);
    const wire = doc.encode();
    const decoded = btplib.Document.decode(wire);
    decoded.verify();

    const arefs = decoded.attachments();
    assert.equal(arefs.length, 1);
    assert.equal(arefs[0].name, "doc.pdf");
    assert.equal(arefs[0].mime, "application/pdf");
    assert.equal(arefs[0].size, 16);
});

test("documents without attachments return empty array", () => {
    const signer = btplib.Signer.generate();
    const doc = btplib.Document.build(signer, "T", [
        [btplib.BlockType.TextPlain, new TextEncoder().encode("hi")],
    ]);
    const decoded = btplib.Document.decode(doc.encode());
    assert.deepEqual(decoded.attachments(), []);
});

test("ALLOWED_ATTACHMENT_MIMES covers common formats", () => {
    const common = [
        "application/pdf",
        "video/mp4",
        "application/zip",
        "audio/mpeg",
    ];
    for (const m of common) {
        assert.ok(
            btplib.ALLOWED_ATTACHMENT_MIMES.includes(m),
            `missing ${m}`,
        );
    }
});

// ── summary ────────────────────────────────────────────────────────

console.log("");
console.log(`Passed: ${passed}`);
console.log(`Failed: ${failed}`);
if (failed > 0) process.exit(1);
