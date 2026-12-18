//! btpview — terminal renderer for .btp documents.
//!
//! Reads a document either from disk or by fetching it over BTP from a
//! `btp://host:port/path` URL, verifies its embedded signature, and
//! renders each block to the terminal.
//!
//! Block rendering policy (matches SPEC §9.3):
//!
//! - `TextPlain`           → printed verbatim
//! - `TextMarkdown`        → printed with a tiny markdown-to-ANSI pass
//! - `TextHtmlSandboxed`   → printed with HTML tags stripped (PoC). A
//!   production renderer would enforce the sandboxed-HTML profile (no
//!   scripts, no remote resources, no iframes).
//! - Images / links / embeds → rendered as a placeholder line citing
//!   kind + digest + size, since this is a terminal renderer.
//! - Attachments → a card with the validated name, MIME, size and
//!   BLAKE3 digest. Nothing is fetched or written to disk.

use btp::doc::{AttachmentRef, BlockType, Document};
use btp::proto::Client;
use btp::transport::TcpTransport;
use clap::Parser;

#[derive(Parser, Debug)]
#[command(name = "btpview", version, about = "BTP terminal renderer")]
struct Cli {
    /// URL (btp://host:port/path) or local file path. If both `--url` and
    /// `--file` are absent, falls back to stdin.
    target: Option<String>,

    /// Force interpretation of `target` as a local file path.
    #[arg(long)]
    file: bool,

    /// Skip ANSI styling (useful for piping into a file).
    #[arg(long)]
    no_color: bool,

    /// Path to a trust bundle JSON file (as produced by `btpctl trust
    /// fetch-anchor`). If set, btpview refuses to render any document
    /// whose author public-key fingerprint is not anchored by the
    /// bundle. This is the production-grade verification mode.
    #[arg(long)]
    trust: Option<std::path::PathBuf>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    let bytes = match cli.target.as_deref() {
        Some(t) if t.starts_with("btp://") && !cli.file => fetch_url(t)?,
        Some(t) => std::fs::read(t).map_err(|e| format!("read {t}: {e}"))?,
        None => {
            use std::io::Read;
            let mut buf = Vec::new();
            std::io::stdin().read_to_end(&mut buf)?;
            buf
        }
    };

    let doc = Document::decode(&bytes)?;
    doc.verify()
        .map_err(|e| format!("signature verification failed: {e}"))?;

    if let Some(bundle_path) = &cli.trust {
        let bundle_bytes =
            std::fs::read_to_string(bundle_path).map_err(|e| format!("read trust bundle: {e}"))?;
        let anchors: Vec<btp::trust::OriginAnchor> =
            serde_json::from_str(&bundle_bytes).map_err(|e| format!("parse trust bundle: {e}"))?;
        let author_fpr = doc.manifest.author.fingerprint();
        let anchored = anchors.iter().any(|a| {
            let pk = btp::crypto::PublicKey {
                suite: btp::crypto::Suite::MlDsa87,
                bytes: a.entry.pk.clone(),
            };
            pk.fingerprint() == author_fpr
        });
        if !anchored {
            return Err(format!(
                "trust: author {author_fpr} is NOT anchored by {}",
                bundle_path.display()
            )
            .into());
        }
        eprintln!(
            "trust: ✓ author {author_fpr} anchored ({} entry/entries in bundle)",
            anchors.len()
        );
    }

    render(&doc, !cli.no_color);
    Ok(())
}

fn fetch_url(url: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let parsed = btp::url::parse(url).map_err(|e| format!("url: {e}"))?;
    let authority = parsed.authority();
    let transport =
        TcpTransport::connect(&authority).map_err(|e| format!("connect {authority}: {e}"))?;
    let client = Client::new(transport);
    let resp = client.get(&parsed.path, None)?;
    if format!("{:?}", resp.status) != "Ok" {
        return Err(format!("server returned {:?}", resp.status).into());
    }
    Ok(resp.body)
}

fn render(doc: &btp::doc::Document, color: bool) {
    let m = &doc.manifest;
    let bold = if color { "\x1b[1m" } else { "" };
    let dim = if color { "\x1b[2m" } else { "" };
    let reset = if color { "\x1b[0m" } else { "" };

    println!("{bold}{}{reset}", m.title);
    println!(
        "{dim}lang: {} · author: {} · blocks: {} · sig: ✓{reset}",
        m.lang,
        m.author.fingerprint(),
        m.blocks.len()
    );
    println!();

    for (i, (header, body)) in m.blocks.iter().zip(doc.bodies.iter()).enumerate() {
        match header.kind {
            BlockType::TextPlain => print_text_plain(body),
            BlockType::TextMarkdown => print_markdown(body, color),
            BlockType::TextHtmlSandboxed => print_html_stripped(body),
            BlockType::ImagePng
            | BlockType::ImageWebp
            | BlockType::ImageAvif
            | BlockType::ImageJpeg
            | BlockType::ImageGif => {
                println!(
                    "{dim}[image #{i}: {:?}, {} bytes, digest {}…]{reset}",
                    header.kind,
                    header.size,
                    &header.digest.hex()[..16]
                );
            }
            BlockType::VideoWebm => {
                println!(
                    "{dim}[video #{i}: {:?}, {} bytes, digest {}…]{reset}",
                    header.kind,
                    header.size,
                    &header.digest.hex()[..16]
                );
            }
            BlockType::LinkBTP => {
                let dest = std::str::from_utf8(body).unwrap_or("<non-utf8>");
                println!("{dim}[link → {}]{reset}", dest);
            }
            BlockType::EmbedBTP => {
                println!(
                    "{dim}[embed of btp document, digest {}…]{reset}",
                    &header.digest.hex()[..16]
                );
            }
            // Name and MIME are validated by `AttachmentRef::decode`
            // (no control characters, allowlisted MIME), so printing
            // them cannot inject terminal escapes.
            BlockType::Attachment => match AttachmentRef::decode(body) {
                Ok(a) => println!(
                    "{dim}[attachment #{i}: {} ({}, {} bytes, blake3 {}…)]{reset}",
                    a.name,
                    a.mime,
                    a.size,
                    &a.blake3.hex()[..16]
                ),
                Err(_) => println!("{dim}[attachment #{i}: invalid reference]{reset}"),
            },
        }
        println!();
    }
}

fn print_text_plain(body: &[u8]) {
    println!("{}", String::from_utf8_lossy(body));
}

/// Tiny markdown → ANSI pass. Handles headings (#, ##, ###), bold (**…**),
/// italic (*…*), inline code (`…`), and leaves everything else as-is.
/// This is intentionally minimal — a production renderer would use a
/// full markdown parser with security-relevant input limits.
fn print_markdown(body: &[u8], color: bool) {
    let text = String::from_utf8_lossy(body);
    for line in text.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("### ") {
            println!(
                "{}{}{}",
                style(color, "\x1b[1;36m"),
                rest,
                style(color, "\x1b[0m")
            );
        } else if let Some(rest) = trimmed.strip_prefix("## ") {
            println!(
                "{}{}{}",
                style(color, "\x1b[1;35m"),
                rest,
                style(color, "\x1b[0m")
            );
        } else if let Some(rest) = trimmed.strip_prefix("# ") {
            println!(
                "{}{}{}",
                style(color, "\x1b[1;33m"),
                rest,
                style(color, "\x1b[0m")
            );
        } else {
            println!("{}", inline_md(line, color));
        }
    }
}

fn style(color: bool, code: &str) -> &str {
    if color {
        code
    } else {
        ""
    }
}

fn inline_md(line: &str, color: bool) -> String {
    // Single-pass tokenizer: ` for code, ** for bold, * for italic.
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '`' {
            push_until(&mut out, &mut chars, '`', "\x1b[7m", "\x1b[27m", color);
        } else if c == '*' && chars.peek() == Some(&'*') {
            chars.next();
            push_until_2(&mut out, &mut chars, '*', '*', "\x1b[1m", "\x1b[22m", color);
        } else if c == '*' {
            push_until(&mut out, &mut chars, '*', "\x1b[3m", "\x1b[23m", color);
        } else {
            out.push(c);
        }
    }
    out
}

fn push_until(
    out: &mut String,
    chars: &mut std::iter::Peekable<std::str::Chars>,
    end: char,
    on: &str,
    off: &str,
    color: bool,
) {
    if color {
        out.push_str(on);
    }
    for c in chars.by_ref() {
        if c == end {
            break;
        }
        out.push(c);
    }
    if color {
        out.push_str(off);
    }
}

fn push_until_2(
    out: &mut String,
    chars: &mut std::iter::Peekable<std::str::Chars>,
    e1: char,
    e2: char,
    on: &str,
    off: &str,
    color: bool,
) {
    if color {
        out.push_str(on);
    }
    while let Some(c) = chars.next() {
        if c == e1 && chars.peek() == Some(&e2) {
            chars.next();
            break;
        }
        out.push(c);
    }
    if color {
        out.push_str(off);
    }
}

/// Strip HTML tags for the sandboxed-HTML PoC. A production renderer
/// would parse against the SPEC §9.3 sandbox grammar and refuse non-
/// conforming markup.
fn print_html_stripped(body: &[u8]) {
    // SPEC-HTML-PROFILE §7.2: renderers MUST reject non-conforming
    // blocks with a clearly-marked placeholder. Even though
    // Document::sign_new validates at construction, a document
    // received over the wire could be tampered with or built by a
    // non-conforming producer. Defense-in-depth.
    let canonical = match btp::html_sandbox::canonicalize_v1(body) {
        Ok(bytes) => bytes,
        Err(e) => {
            // Use the dim style if available — but this function
            // doesn't currently have `color` plumbed in; keep it
            // simple and visible.
            println!("[untrusted HTML block rejected: {e}]");
            return;
        }
    };
    let text = std::str::from_utf8(&canonical).expect("canonicalize_v1 returns valid UTF-8");
    // Strip tags from canonical form. After §6 normalization the
    // input is well-formed (single quotes, attrs sorted, void tags
    // self-closed) so a simple <...> skipper is correct.
    let mut in_tag = false;
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    // Decode the five SGML entities the canonicalizer emits.
    // `&amp;` must be decoded LAST — otherwise input `&amp;lt;` would
    // become `&lt;` and then `<`, double-decoding.
    let decoded = out
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&");
    println!("{decoded}");
}
