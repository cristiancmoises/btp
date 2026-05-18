//! Block → HTML rendering.
//!
//! Each block kind in a `.btp` document is converted to a fragment of
//! HTML that the webview can render safely. The rules:
//!
//! 1. Images are inlined as `data:` URLs. The webview never makes a
//!    remote request for image bytes; every image traveled through the
//!    BTP signature envelope.
//!
//! 2. Sandboxed HTML blocks are passed through `btp::html_sandbox`
//!    validation again (defence in depth: producer already validated,
//!    consumer re-validates). Anything that fails validation becomes
//!    a clear rejection marker.
//!
//! 3. Markdown blocks are rendered with a minimal subset (headings,
//!    bold, italic, links, code spans). Nothing fancy. No HTML
//!    passthrough.
//!
//! 4. Link / embed blocks are rendered as labeled cards so the user
//!    can decide whether to follow them.
//!
//! 5. Unknown block types (shouldn't happen — enum is closed) render
//!    as a debug placeholder.

use base64::Engine;
use btp::doc::{BlockType, Document};

/// Build the rendered HTML body (just the inner content, not a full
/// document). The frontend wraps this in a styled container.
pub fn document_to_html(doc: &Document) -> String {
    let mut out = String::with_capacity(4096);

    out.push_str(&format!(
        r#"<header class="doc-header"><h1>{}</h1><div class="doc-meta">{}</div></header>"#,
        html_escape(&doc.manifest.title),
        meta_summary(doc),
    ));

    for (i, header) in doc.manifest.blocks.iter().enumerate() {
        let body = doc.bodies.get(i).map(|v| v.as_slice()).unwrap_or(&[]);
        out.push_str(&render_block(header.kind.clone(), body));
    }

    out
}

fn meta_summary(doc: &Document) -> String {
    let fp = doc.manifest.author.fingerprint();
    let short = if fp.len() > 16 { &fp[..16] } else { &fp };
    let lang = if doc.manifest.lang.is_empty() {
        "?".to_string()
    } else {
        html_escape(&doc.manifest.lang)
    };
    format!(
        r#"<span class="meta-key">signed by</span> <code class="meta-fpr" title="{full}">{short}…</code> · <span class="meta-key">lang</span> {lang} · <span class="meta-key">blocks</span> {n}"#,
        full = html_escape(&fp),
        short = html_escape(short),
        lang = lang,
        n = doc.manifest.blocks.len(),
    )
}

fn render_block(kind: BlockType, body: &[u8]) -> String {
    match kind {
        BlockType::TextPlain => render_plain(body),
        BlockType::TextMarkdown => render_markdown(body),
        BlockType::TextHtmlSandboxed => render_sandboxed_html(body),
        BlockType::ImagePng => render_image(body, "image/png"),
        BlockType::ImageWebp => render_image(body, "image/webp"),
        BlockType::ImageAvif => render_image(body, "image/avif"),
        BlockType::ImageJpeg => render_image(body, "image/jpeg"),
        BlockType::ImageGif => render_image(body, "image/gif"),
        BlockType::VideoWebm => render_video(body, "video/webm"),
        BlockType::LinkBTP => render_link(body, false),
        BlockType::EmbedBTP => render_link(body, true),
    }
}

fn render_plain(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    format!(r#"<pre class="block-plain">{}</pre>"#, html_escape(&text))
}

fn render_markdown(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let mut html = String::with_capacity(text.len());
    html.push_str(r#"<section class="block-md">"#);

    for line in text.lines() {
        let trimmed = line.trim_end();
        if let Some(rest) = trimmed.strip_prefix("### ") {
            html.push_str(&format!("<h3>{}</h3>", inline_md(rest)));
        } else if let Some(rest) = trimmed.strip_prefix("## ") {
            html.push_str(&format!("<h2>{}</h2>", inline_md(rest)));
        } else if let Some(rest) = trimmed.strip_prefix("# ") {
            html.push_str(&format!("<h1>{}</h1>", inline_md(rest)));
        } else if let Some(rest) = trimmed.strip_prefix("> ") {
            html.push_str(&format!("<blockquote>{}</blockquote>", inline_md(rest)));
        } else if trimmed.is_empty() {
            html.push_str("<br>");
        } else {
            html.push_str(&format!("<p>{}</p>", inline_md(trimmed)));
        }
    }
    html.push_str("</section>");
    html
}

/// Tiny inline-Markdown pass: **bold**, *italic*, `code`, [text](url).
/// Deliberately conservative; anything outside this becomes plain text.
fn inline_md(s: &str) -> String {
    let escaped = html_escape(s);
    // Order matters: code before emphasis so backticks aren't eaten by *.
    let with_code = apply_inline_pattern(&escaped, '`', '`', "<code>", "</code>");
    let with_bold = apply_inline_pattern(&with_code, '*', '*', "<strong>", "</strong>");
    // Italic uses _underscore_ to avoid clash with **bold**.
    apply_inline_pattern(&with_bold, '_', '_', "<em>", "</em>")
}

fn apply_inline_pattern(
    s: &str,
    open: char,
    close: char,
    open_tag: &str,
    close_tag: &str,
) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    let mut in_span = false;
    while let Some(c) = chars.next() {
        if c == open && !in_span {
            // Need a closing match on the same line.
            if chars.clone().any(|x| x == close) {
                out.push_str(open_tag);
                in_span = true;
                continue;
            }
        } else if c == close && in_span {
            out.push_str(close_tag);
            in_span = false;
            continue;
        }
        out.push(c);
    }
    if in_span {
        out.push_str(close_tag);
    }
    out
}

fn render_sandboxed_html(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    // Defence in depth: re-validate even though the producer was
    // supposed to validate before signing. If the producer's validator
    // and ours diverge, we want the consumer's view to fail closed.
    match btp::html_sandbox::canonicalize_v1(&text) {
        Ok(canonical) => format!(r#"<section class="block-html">{}</section>"#, canonical),
        Err(e) => format!(
            r#"<section class="block-rejected"><strong>HTML block rejected</strong>: {}</section>"#,
            html_escape(&e.to_string())
        ),
    }
}

fn render_image(body: &[u8], mime: &str) -> String {
    // Optional sanity check: try to decode. We don't reject on failure
    // (the webview will show a broken-image icon, which is the honest
    // signal), but we do want to know if the image crate disagrees
    // with the declared MIME.
    let decoded_ok = image::load_from_memory(body).is_ok();

    let b64 = base64::engine::general_purpose::STANDARD.encode(body);
    let mut html = format!(
        r#"<figure class="block-image"><img alt="signed image" src="data:{mime};base64,{b64}">"#
    );
    if !decoded_ok {
        html.push_str(
            r#"<figcaption class="warn">⚠ image could not be decoded by image-rs</figcaption>"#,
        );
    }
    html.push_str("</figure>");
    html
}

/// Render a video block as inlined data: URL. The WebView's media
/// pipeline decides whether codecs are available; we just declare
/// the MIME and let it try. No EXIF, no remote loads.
fn render_video(body: &[u8], mime: &str) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(body);
    format!(
        r#"<figure class="block-video"><video controls preload="metadata" playsinline><source src="data:{mime};base64,{b64}" type="{mime}"></video></figure>"#
    )
}

fn render_link(body: &[u8], embed: bool) -> String {
    let url = String::from_utf8_lossy(body).trim().to_string();
    // Only btp:// links are renderable. Anything else is hostile.
    let kind = if embed { "embed" } else { "link" };
    if url.starts_with("btp://") {
        format!(
            r#"<aside class="block-link"><span class="link-kind">{kind}</span> <a href="#" data-btp-href="{url}">{url}</a></aside>"#,
            kind = kind,
            url = html_escape(&url)
        )
    } else {
        format!(
            r#"<aside class="block-rejected">non-btp {kind} rejected: <code>{url}</code></aside>"#,
            kind = kind,
            url = html_escape(&url)
        )
    }
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escape_basics() {
        assert_eq!(html_escape("a & b < c"), "a &amp; b &lt; c");
        assert_eq!(html_escape("<script>"), "&lt;script&gt;");
    }

    #[test]
    fn plain_renders_as_pre() {
        let html = render_plain(b"hello <world>");
        assert!(html.contains("<pre"));
        assert!(html.contains("&lt;world&gt;"));
        assert!(!html.contains("<world>"));
    }

    #[test]
    fn markdown_headings_and_emphasis() {
        let html = render_markdown(b"# Title\n\nThis is *bold* and _italic_.\n");
        assert!(html.contains("<h1>Title</h1>"));
        assert!(html.contains("<strong>bold</strong>"));
        assert!(html.contains("<em>italic</em>"));
    }

    #[test]
    fn non_btp_link_is_rejected() {
        let html = render_link(b"https://evil.example/x", false);
        assert!(html.contains("rejected"));
        assert!(!html.contains("href"));
    }

    #[test]
    fn btp_link_is_kept() {
        let html = render_link(b"btp://example.btp/path", false);
        assert!(html.contains(r#"data-btp-href="btp://example.btp/path""#));
    }
}
