/**
 * btplib — JavaScript SDK for BTP (Berkeley Transport Protocol).
 *
 * This is a thin wrapper around the WebAssembly module built with
 * wasm-bindgen. It exists to:
 *
 *   1. Convert the wasm-bindgen surface (which uses JSON for some
 *      types because nested Uint8Array doesn't cross cleanly) into
 *      an ergonomic JS API that takes/returns Uint8Array directly.
 *   2. Expose constants as a single frozen object instead of N free
 *      functions.
 *   3. Give consumers something importable with a stable shape, so
 *      future wasm-bindgen rearrangements don't break user code.
 *
 * Usage (Node ≥ 19 or modern browsers):
 *
 *     import * as btplib from "btplib";
 *     const signer = btplib.Signer.generate();
 *     const doc = btplib.Document.build(signer, "Hello", [
 *         [btplib.BlockType.TextMarkdown, new TextEncoder().encode("# Hi")],
 *     ]);
 *     const wire = doc.encode();
 *     const doc2 = btplib.Document.decode(wire);
 *     doc2.verify();  // throws BTPSignatureError on failure
 *
 * Error handling: all errors thrown by this module are JS `Error`
 * instances. Use `.name` to distinguish:
 *
 *     try { doc.verify(); }
 *     catch (err) {
 *         if (err.name === "BTPSignatureError") { ... }
 *         else if (err.name === "BTPAttachmentError") { ... }
 *         else if (err.name === "BTPDocumentError") { ... }
 *         else if (err.name === "BTPError") { ... }
 *         else throw err;  // unknown — re-throw
 *     }
 */

import * as wasm from "../pkg-node/btplib.js";

// ── BlockType frozen object ─────────────────────────────────────────
// Mirrors the enum in src/lib.rs. Numeric values are part of the
// public API (the wire-level CBOR variant indices are the same as
// these JS values — keep in sync if Rust adds new variants).
export const BlockType = Object.freeze({
    TextPlain: 0,
    TextMarkdown: 1,
    TextHtmlSandboxed: 2,
    ImagePng: 3,
    ImageWebp: 4,
    ImageAvif: 5,
    LinkBTP: 6,
    EmbedBTP: 7,
    ImageJpeg: 8,
    ImageGif: 9,
    VideoWebm: 10,
    Attachment: 11,
});

// ── Re-export wasm-bindgen classes with method-name fixups ─────────
// wasm-bindgen names methods as we declared them via `#[wasm_bindgen(js_name = ...)]`.
// `generate` and `fromKeypairBytes` are static methods; we mirror them on the JS class.

export class Signer {
    constructor(inner) { this._inner = inner; }

    static generate() {
        return new Signer(wasm.Signer.generate());
    }

    static fromKeypairBytes(skBytes, pkBytes) {
        return new Signer(wasm.Signer.fromKeypairBytes(skBytes, pkBytes));
    }

    secretBytes() { return this._inner.secretBytes(); }
    publicBytes() { return this._inner.publicBytes(); }
    fingerprint() { return this._inner.fingerprint(); }

    // Pass-through so wasm-side code can identify the inner handle.
    get _wasm() { return this._inner; }
}

export class AttachmentRef {
    /**
     * @param {string} name        filename, 1..256 bytes
     * @param {string} mime        RFC 6838 MIME on the v0.7 allowlist
     * @param {Uint8Array} blake3  exactly 32 bytes
     * @param {number} size        file size 1..MAX_ATTACHMENT_BYTES
     */
    constructor(name, mime, blake3, size) {
        // Construction goes through the wasm-bindgen class. Validation
        // runs Rust-side at construction; if it fails, the wasm-bindgen
        // wrapper throws our JS-style error.
        if (name instanceof wasm.AttachmentRef) {
            this._inner = name;
            return;
        }
        this._inner = new wasm.AttachmentRef(name, mime, blake3, size);
    }

    get name()      { return this._inner.name; }
    get mime()      { return this._inner.mime; }
    get blake3()    { return this._inner.blake3; }
    get blake3Hex() { return this._inner.blake3Hex; }
    get size()      { return this._inner.size; }
}

export class Document {
    constructor(inner) { this._inner = inner; }

    /**
     * Build a signed document.
     *
     * @param {Signer} signer
     * @param {string} title
     * @param {Array<[number, Uint8Array]>} blocks  array of [BlockType, body]
     * @param {string} [lang="en"]
     * @returns {Document}
     */
    static build(signer, title, blocks, lang = "en") {
        // wasm32-unknown-unknown has no system clock. Set the wall
        // time JS-side so the manifest carries a real Unix timestamp
        // instead of 0. The Rust binding pushes this into a static
        // atomic that `crate::cap::now_unix()` reads on wasm targets.
        wasm.setTimestamp(Math.floor(Date.now() / 1000));

        // Convert the friendlier [kind, Uint8Array] form to the JSON
        // wire form the wasm-bindgen entry takes.
        const wire = blocks.map(([k, body]) => {
            if (typeof k !== "number") {
                const err = new Error(`block kind must be number, got ${typeof k}`);
                err.name = "BTPDocumentError";
                throw err;
            }
            if (!(body instanceof Uint8Array)) {
                const err = new Error(`block body must be Uint8Array`);
                err.name = "BTPDocumentError";
                throw err;
            }
            return [k, u8ToBase64(body)];
        });
        const json = JSON.stringify(wire);
        const inner = wasm.Document.buildRaw(signer._wasm, title, json, lang);
        return new Document(inner);
    }

    static decode(bytes) {
        return new Document(wasm.Document.decode(bytes));
    }

    verify() { this._inner.verify(); }
    encode() { return this._inner.encode(); }

    get title()       { return this._inner.title; }
    get lang()        { return this._inner.lang; }
    get fingerprint() { return this._inner.fingerprint; }

    /**
     * @returns {Array<[number, Uint8Array]>}
     */
    get blocks() {
        const json = this._inner.blocksRaw();
        const pairs = JSON.parse(json);
        return pairs.map(([k, b64]) => [k, base64ToU8(b64)]);
    }

    /**
     * @returns {AttachmentRef[]}
     */
    attachments() {
        const arefs = this._inner.attachments();
        return arefs.map(a => new AttachmentRef(a));
    }
}

/**
 * Build the (kind, body) tuple for an attachment block. Pair the
 * return value with the AttachmentRef-bearing slot in your blocks list.
 *
 * @param {AttachmentRef} aref
 * @returns {[number, Uint8Array]}
 */
export function attachmentBlock(aref) {
    return wasm.attachmentBlockRaw(aref._inner);
}

/**
 * Low-level ML-DSA-87 verification. Most callers want Document.verify().
 */
export function verifyRaw(pkBytes, msg, sig) {
    return wasm.verifyRaw(pkBytes, msg, sig);
}

// ── Constants ───────────────────────────────────────────────────────

export const VERSION = wasm.version();
export const SPEC_ATTACHMENTS_VERSION = wasm.specAttachmentsVersion();
export const MAX_ATTACHMENT_BYTES = wasm.maxAttachmentBytes();
export const MAX_BLOCKS = wasm.maxBlocks();
export const MAX_BODY_BYTES = wasm.maxBodyBytes();
export const ALLOWED_ATTACHMENT_MIMES = Object.freeze(wasm.allowedAttachmentMimes());

// ── base64 helpers (Node + browser compatible) ──────────────────────
// Node has `Buffer`; browsers have `btoa`/`atob`. We dispatch.

function u8ToBase64(u8) {
    if (typeof Buffer !== "undefined") {
        // Node path
        return Buffer.from(u8).toString("base64");
    }
    // Browser path. Build a binary string in chunks to avoid the
    // call-stack overflow for large inputs.
    let s = "";
    const chunk = 0x8000;
    for (let i = 0; i < u8.length; i += chunk) {
        s += String.fromCharCode.apply(null, u8.subarray(i, i + chunk));
    }
    return btoa(s);
}

function base64ToU8(s) {
    if (typeof Buffer !== "undefined") {
        const b = Buffer.from(s, "base64");
        return new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
    }
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}
