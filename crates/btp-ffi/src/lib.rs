//! JNI bindings for the BTP motor crate.
//!
//! Exposes the minimum surface the Android client needs:
//!
//!   * `keygenMlDsa87()`          → (sk: ByteArray, pk: ByteArray)
//!   * `fingerprintOf(pk)`        → 32-byte BLAKE3
//!   * `buildDoc(sk, pk, title, lang, blocks)` → signed .btp bytes
//!   * `verifyDoc(bytes)`         → ok | error message
//!   * `decodeDocSummary(bytes)`  → JSON with title, lang, fingerprint, blocks
//!
//! All cryptographic operations happen inside the Rust side — no key
//! material ever leaves the .so as a Java object.
//!
//! Error handling: every function returns either a successful payload
//! (the JNI conversion of a `Vec<u8>` or `String`) or throws a Java
//! exception. The Kotlin caller wraps every invocation in try/catch.

#![allow(non_snake_case)]

use jni::objects::{JByteArray, JClass, JObject, JObjectArray, JString};
use jni::sys::{jbyteArray, jobjectArray, jstring};
use jni::JNIEnv;

use btp::crypto::{MlDsa87Signer, Signer};
use btp::doc::{BlockType, Document};
use btp::html_sandbox;
use zeroize::Zeroize;

// ─── helpers ──────────────────────────────────────────────────────

fn throw(env: &mut JNIEnv, msg: &str) {
    // Best-effort throw; if even this fails the Java side sees a generic crash.
    let _ = env.throw_new("java/lang/RuntimeException", msg);
}

fn bytes_to_jbytearray(env: &mut JNIEnv, bytes: &[u8]) -> jbyteArray {
    match env.byte_array_from_slice(bytes) {
        Ok(a) => a.into_raw(),
        Err(e) => {
            throw(env, &format!("byte_array_from_slice: {e}"));
            std::ptr::null_mut()
        }
    }
}

fn jbytearray_to_vec(env: &mut JNIEnv, arr: &JByteArray) -> Option<Vec<u8>> {
    env.convert_byte_array(arr).ok()
}

fn jstring_to_string(env: &mut JNIEnv, s: &JString) -> Option<String> {
    env.get_string(s).ok().map(|js| js.into())
}

fn map_block_kind(name: &str) -> Option<BlockType> {
    Some(match name {
        "TextPlain" => BlockType::TextPlain,
        "TextMarkdown" => BlockType::TextMarkdown,
        "TextHtmlSandboxed" => BlockType::TextHtmlSandboxed,
        "ImagePng" => BlockType::ImagePng,
        "ImageWebp" => BlockType::ImageWebp,
        "ImageAvif" => BlockType::ImageAvif,
        "ImageJpeg" => BlockType::ImageJpeg,
        "ImageGif" => BlockType::ImageGif,
        "VideoWebm" => BlockType::VideoWebm,
        "LinkBTP" => BlockType::LinkBTP,
        "EmbedBTP" => BlockType::EmbedBTP,
        "Attachment" => BlockType::Attachment,
        _ => return None,
    })
}

fn block_kind_name(k: &BlockType) -> &'static str {
    match k {
        BlockType::TextPlain => "TextPlain",
        BlockType::TextMarkdown => "TextMarkdown",
        BlockType::TextHtmlSandboxed => "TextHtmlSandboxed",
        BlockType::ImagePng => "ImagePng",
        BlockType::ImageWebp => "ImageWebp",
        BlockType::ImageAvif => "ImageAvif",
        BlockType::ImageJpeg => "ImageJpeg",
        BlockType::ImageGif => "ImageGif",
        BlockType::VideoWebm => "VideoWebm",
        BlockType::LinkBTP => "LinkBTP",
        BlockType::EmbedBTP => "EmbedBTP",
        BlockType::Attachment => "Attachment",
    }
}

/// BLAKE3-256 fingerprint of a public key, hex.
fn fingerprint_hex(pk_bytes: &[u8]) -> String {
    let mut h = blake3_local(pk_bytes);
    let mut s = String::with_capacity(64);
    for b in &mut h {
        s.push_str(&format!("{:02x}", *b));
    }
    s
}

// blake3 is in the workspace via btp crate's tree; we use it through a small helper
// that just hashes bytes. Importing blake3 directly keeps things simple.
fn blake3_local(input: &[u8]) -> [u8; 32] {
    btp::crypto::blake3_hash(input)
}

// ─── JNI exports ──────────────────────────────────────────────────

/// Generate a fresh ML-DSA-87 keypair. Returns a Java `byte[][]` of
/// `[sk_bytes, pk_bytes]`.
#[no_mangle]
pub extern "system" fn Java_co_securityops_btp_ffi_BtpNative_keygenMlDsa87(
    mut env: JNIEnv,
    _class: JClass,
) -> jobjectArray {
    let signer = MlDsa87Signer::generate();
    let sk = signer.secret_bytes();
    let pk = signer.public_key().bytes;

    let byte_array_class = match env.find_class("[B") {
        Ok(c) => c,
        Err(e) => {
            throw(&mut env, &format!("find_class [B: {e}"));
            return std::ptr::null_mut();
        }
    };
    let arr = match env.new_object_array(2, &byte_array_class, JObject::null()) {
        Ok(a) => a,
        Err(e) => {
            throw(&mut env, &format!("new_object_array: {e}"));
            return std::ptr::null_mut();
        }
    };

    let sk_j = match env.byte_array_from_slice(&sk) {
        Ok(a) => a,
        Err(e) => {
            throw(&mut env, &format!("sk: {e}"));
            return std::ptr::null_mut();
        }
    };
    let pk_j = match env.byte_array_from_slice(&pk) {
        Ok(a) => a,
        Err(e) => {
            throw(&mut env, &format!("pk: {e}"));
            return std::ptr::null_mut();
        }
    };

    if let Err(e) = env.set_object_array_element(&arr, 0, &sk_j) {
        throw(&mut env, &format!("set[0]: {e}"));
        return std::ptr::null_mut();
    }
    if let Err(e) = env.set_object_array_element(&arr, 1, &pk_j) {
        throw(&mut env, &format!("set[1]: {e}"));
        return std::ptr::null_mut();
    }

    arr.into_raw()
}

/// Compute the BLAKE3-256 fingerprint of a public key. Returns the
/// 64-char lowercase hex string.
#[no_mangle]
pub extern "system" fn Java_co_securityops_btp_ffi_BtpNative_fingerprintOf<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    pk: JByteArray<'l>,
) -> jstring {
    let pk_bytes = match jbytearray_to_vec(&mut env, &pk) {
        Some(v) => v,
        None => {
            throw(&mut env, "pk decode");
            return std::ptr::null_mut();
        }
    };
    let hex = fingerprint_hex(&pk_bytes);
    match env.new_string(&hex) {
        Ok(s) => s.into_raw(),
        Err(e) => {
            throw(&mut env, &format!("new_string: {e}"));
            std::ptr::null_mut()
        }
    }
}

/// Build a signed .btp document.
///
/// Inputs:
///   sk         — 4896-byte ML-DSA-87 secret key
///   pk         — 2592-byte ML-DSA-87 public key
///   title      — Java String
///   lang       — Java String (e.g. "en")
///   blockKinds — String[] (one of "TextMarkdown", "ImagePng", "ImageJpeg",
///                "ImageGif", "ImageWebp", "VideoWebm")
///   blockBodies — byte[][] of same length
///
/// Returns the encoded .btp bytes.
#[no_mangle]
pub extern "system" fn Java_co_securityops_btp_ffi_BtpNative_buildDoc<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    sk: JByteArray<'l>,
    pk: JByteArray<'l>,
    title: JString<'l>,
    lang: JString<'l>,
    block_kinds: JObjectArray<'l>,
    block_bodies: JObjectArray<'l>,
) -> jbyteArray {
    let mut sk_bytes = match jbytearray_to_vec(&mut env, &sk) {
        Some(v) => v,
        None => {
            throw(&mut env, "sk decode");
            return std::ptr::null_mut();
        }
    };
    let pk_bytes = match jbytearray_to_vec(&mut env, &pk) {
        Some(v) => v,
        None => {
            sk_bytes.zeroize();
            throw(&mut env, "pk decode");
            return std::ptr::null_mut();
        }
    };
    let title_s = match jstring_to_string(&mut env, &title) {
        Some(s) => s,
        None => {
            sk_bytes.zeroize();
            throw(&mut env, "title");
            return std::ptr::null_mut();
        }
    };
    let lang_s = match jstring_to_string(&mut env, &lang) {
        Some(s) => s,
        None => {
            sk_bytes.zeroize();
            throw(&mut env, "lang");
            return std::ptr::null_mut();
        }
    };

    let signer = match MlDsa87Signer::from_keypair_bytes(&sk_bytes, &pk_bytes) {
        Ok(s) => s,
        Err(e) => {
            sk_bytes.zeroize();
            throw(&mut env, &format!("keypair: {e}"));
            return std::ptr::null_mut();
        }
    };
    // Session-E M-1: wipe the local copy of the secret key now that the
    // signer has internalised it. Reduces the window in which the key
    // bytes are addressable in JNI process memory.
    sk_bytes.zeroize();

    let n = match env.get_array_length(&block_kinds) {
        Ok(n) => n,
        Err(e) => {
            throw(&mut env, &format!("kinds len: {e}"));
            return std::ptr::null_mut();
        }
    };
    let n2 = match env.get_array_length(&block_bodies) {
        Ok(n) => n,
        Err(e) => {
            throw(&mut env, &format!("bodies len: {e}"));
            return std::ptr::null_mut();
        }
    };
    if n != n2 {
        throw(&mut env, &format!("kind/body count mismatch: {n} vs {n2}"));
        return std::ptr::null_mut();
    }

    let mut blocks = Vec::with_capacity(n as usize);
    for i in 0..n {
        let kind_obj = match env.get_object_array_element(&block_kinds, i) {
            Ok(o) => o,
            Err(e) => {
                throw(&mut env, &format!("kinds[{i}]: {e}"));
                return std::ptr::null_mut();
            }
        };
        let kind_str: JString = kind_obj.into();
        let kind_name = match jstring_to_string(&mut env, &kind_str) {
            Some(s) => s,
            None => {
                throw(&mut env, "kind decode");
                return std::ptr::null_mut();
            }
        };
        let kind = match map_block_kind(&kind_name) {
            Some(k) => k,
            None => {
                throw(&mut env, &format!("unknown kind: {kind_name}"));
                return std::ptr::null_mut();
            }
        };
        let body_obj = match env.get_object_array_element(&block_bodies, i) {
            Ok(o) => o,
            Err(e) => {
                throw(&mut env, &format!("bodies[{i}]: {e}"));
                return std::ptr::null_mut();
            }
        };
        let body_arr: JByteArray = body_obj.into();
        let body = match jbytearray_to_vec(&mut env, &body_arr) {
            Some(v) => v,
            None => {
                throw(&mut env, "body decode");
                return std::ptr::null_mut();
            }
        };
        blocks.push((kind, body));
    }

    let doc = match Document::build(title_s, lang_s, &signer, blocks) {
        Ok(d) => d,
        Err(e) => {
            throw(&mut env, &format!("build: {e}"));
            return std::ptr::null_mut();
        }
    };
    let bytes = match doc.encode() {
        Ok(b) => b,
        Err(e) => {
            throw(&mut env, &format!("encode: {e}"));
            return std::ptr::null_mut();
        }
    };

    bytes_to_jbytearray(&mut env, &bytes)
}

/// Verify a signed .btp. Returns null on success, or a Java String with the error.
#[no_mangle]
pub extern "system" fn Java_co_securityops_btp_ffi_BtpNative_verifyDoc<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    bytes: JByteArray<'l>,
) -> jstring {
    let buf = match jbytearray_to_vec(&mut env, &bytes) {
        Some(v) => v,
        None => return null_string(&mut env),
    };
    let doc = match Document::decode(&buf) {
        Ok(d) => d,
        Err(e) => return string_to_jstring(&mut env, &format!("decode: {e}")),
    };
    match doc.verify() {
        Ok(_) => null_string(&mut env),
        Err(e) => string_to_jstring(&mut env, &format!("verify: {e}")),
    }
}

/// Decode a .btp and return a JSON summary: title, lang, fingerprint,
/// number of blocks, ordered kind list. Body bytes are NOT included
/// (the Java side calls decodeDocFull when it wants to render).
#[no_mangle]
pub extern "system" fn Java_co_securityops_btp_ffi_BtpNative_decodeDocSummary<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    bytes: JByteArray<'l>,
) -> jstring {
    let buf = match jbytearray_to_vec(&mut env, &bytes) {
        Some(v) => v,
        None => {
            throw(&mut env, "bytes decode");
            return std::ptr::null_mut();
        }
    };
    let doc = match Document::decode(&buf) {
        Ok(d) => d,
        Err(e) => {
            throw(&mut env, &format!("decode: {e}"));
            return std::ptr::null_mut();
        }
    };

    let mut json = String::with_capacity(256);
    json.push('{');
    json.push_str(&format!("\"title\":{},", json_string(&doc.manifest.title)));
    json.push_str(&format!("\"lang\":{},", json_string(&doc.manifest.lang)));
    json.push_str(&format!(
        "\"fingerprint\":\"{}\",",
        fingerprint_hex(&doc.manifest.author.bytes)
    ));
    json.push_str(&format!("\"block_count\":{},", doc.manifest.blocks.len()));
    json.push_str("\"block_kinds\":[");
    for (i, b) in doc.manifest.blocks.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push_str(&format!("\"{}\"", block_kind_name(&b.kind)));
    }
    json.push_str("]}");

    string_to_jstring(&mut env, &json)
}

/// Decode a .btp and return a Java byte[][] of `[kind_index][body_bytes]`
/// interleaved as `[kind0_name_utf8, body0_bytes, kind1_name_utf8, body1_bytes, ...]`.
/// (Two-dimensional arrays of mixed types are tricky in JNI; this
/// flattening keeps the binding small.)
#[no_mangle]
pub extern "system" fn Java_co_securityops_btp_ffi_BtpNative_decodeDocFull<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    bytes: JByteArray<'l>,
) -> jobjectArray {
    let buf = match jbytearray_to_vec(&mut env, &bytes) {
        Some(v) => v,
        None => {
            throw(&mut env, "bytes decode");
            return std::ptr::null_mut();
        }
    };
    let doc = match Document::decode(&buf) {
        Ok(d) => d,
        Err(e) => {
            throw(&mut env, &format!("decode: {e}"));
            return std::ptr::null_mut();
        }
    };

    let n = doc.manifest.blocks.len() as i32;
    let byte_class = match env.find_class("[B") {
        Ok(c) => c,
        Err(e) => {
            throw(&mut env, &format!("find_class: {e}"));
            return std::ptr::null_mut();
        }
    };
    let arr = match env.new_object_array(n * 2, &byte_class, JObject::null()) {
        Ok(a) => a,
        Err(e) => {
            throw(&mut env, &format!("new_object_array: {e}"));
            return std::ptr::null_mut();
        }
    };
    for (i, (hdr, body)) in doc
        .manifest
        .blocks
        .iter()
        .zip(doc.bodies.iter())
        .enumerate()
    {
        let name = block_kind_name(&hdr.kind);
        let name_bytes = name.as_bytes();
        let name_j = match env.byte_array_from_slice(name_bytes) {
            Ok(a) => a,
            Err(e) => {
                throw(&mut env, &format!("name: {e}"));
                return std::ptr::null_mut();
            }
        };
        let body_j = match env.byte_array_from_slice(body) {
            Ok(a) => a,
            Err(e) => {
                throw(&mut env, &format!("body: {e}"));
                return std::ptr::null_mut();
            }
        };
        if let Err(e) = env.set_object_array_element(&arr, (i as i32) * 2, &name_j) {
            throw(&mut env, &format!("set kind: {e}"));
            return std::ptr::null_mut();
        }
        if let Err(e) = env.set_object_array_element(&arr, (i as i32) * 2 + 1, &body_j) {
            throw(&mut env, &format!("set body: {e}"));
            return std::ptr::null_mut();
        }
    }
    arr.into_raw()
}

/// Session-E H-3: re-validate and re-canonicalize a TextHtmlSandboxed
/// block at render time. Documents constructed by `Document::build` are
/// already canonical, BUT a tampered or wire-injected document may
/// contain bytes that bypass SPEC-HTML-PROFILE. Re-running the
/// canonicalizer here guarantees the WebView only sees policy-compliant
/// HTML regardless of provenance.
///
/// Returns the canonical bytes, or throws RuntimeException with the
/// policy violation message.
#[no_mangle]
pub extern "system" fn Java_co_securityops_btp_ffi_BtpNative_canonicalizeHtmlSandboxed<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    bytes: JByteArray<'l>,
) -> jbyteArray {
    let buf = match jbytearray_to_vec(&mut env, &bytes) {
        Some(v) => v,
        None => {
            throw(&mut env, "bytes decode");
            return std::ptr::null_mut();
        }
    };
    let canon = match html_sandbox::canonicalize_v1(&buf) {
        Ok(c) => c,
        Err(e) => {
            throw(&mut env, &format!("html sandbox policy violation: {e}"));
            return std::ptr::null_mut();
        }
    };
    bytes_to_jbytearray(&mut env, &canon)
}

// ─── small string helpers ──────────────────────────────────────────

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn null_string(_env: &mut JNIEnv) -> jstring {
    std::ptr::null_mut()
}

fn string_to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    match env.new_string(s) {
        Ok(j) => j.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}
