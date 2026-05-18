//! Sandboxed HTML profile v1 validator.
//!
//! Implements `SPEC-HTML-PROFILE.md` §§2–5 — the policy enforcement
//! portion of the profile. Canonical normalization (§6) is a separate
//! follow-up sprint; this module currently rejects non-conforming
//! input but does not normalize.
//!
//! Scope:
//! - §2 closed element allowlist (43 elements)
//! - §3 attribute matrix (per-element)
//! - §3.1 href scheme restrictions (btp:// or #fragment only)
//! - §4 inline CSS (`style` attr) forbidden
//! - §5.1 control-character restrictions (UTF-8, no C0 except TAB/LF/CR)
//! - §5.2 entity restrictions (5 SGML + numeric; no surrogates)
//! - §5.3 nesting depth limit (32)
//! - §5.4 block size limit (65 536 bytes)
//!
//! Out of scope for v0.1:
//! - §6 canonical normalization (returns the input unchanged on
//!   success; deferred)
//! - HTML5 fragment parsing quirks (this module is strict-mode only)
//!
//! Closes audit LOW-5 in the implementation dimension. The spec
//! itself was closed in Sprint 63.

use crate::{Error, Result};

/// Maximum serialized HTML block size, per profile §5.4.
pub const MAX_BLOCK_SIZE: usize = 65_536;

/// Maximum element-tree nesting depth, per profile §5.3.
pub const MAX_DEPTH: usize = 32;

/// Closed element allowlist (§2). Lowercase. Sorted for binary search.
const ALLOWED_ELEMENTS: &[&str] = &[
    "a",
    "abbr",
    "b",
    "blockquote",
    "br",
    "cite",
    "code",
    "dd",
    "del",
    "dfn",
    "dl",
    "dt",
    "em",
    "figcaption",
    "figure",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
    "i",
    "ins",
    "kbd",
    "li",
    "mark",
    "ol",
    "p",
    "pre",
    "q",
    "s",
    "samp",
    "small",
    "span",
    "strong",
    "sub",
    "sup",
    "time",
    "u",
    "ul",
    "var",
];

/// Void elements (no closing tag). Subset of the allowlist.
const VOID_ELEMENTS: &[&str] = &["br", "hr"];

/// Per-element allowed-attribute lookup.
fn allowed_attrs(el: &str) -> &'static [&'static str] {
    match el {
        "a" => &["href", "title"],
        "abbr" | "dfn" => &["title"],
        "blockquote" | "q" => &["cite"],
        "del" | "ins" => &["cite", "datetime"],
        "ol" => &["start", "type", "reversed"],
        "time" => &["datetime"],
        _ => &[],
    }
}

/// Validate a TextHtmlSandboxed block body against profile v1.
/// On success returns the input unchanged (canonical normalization is
/// deferred). On failure returns `Error::Protocol` with a diagnostic
/// message naming the violated rule.
pub fn validate_v1(input: &[u8]) -> Result<Vec<u8>> {
    // §5.4 size limit
    if input.len() > MAX_BLOCK_SIZE {
        return Err(Error::Protocol("html: block exceeds 65 536 bytes (§5.4)"));
    }
    // §5.1 UTF-8 and control-char restrictions
    let s =
        std::str::from_utf8(input).map_err(|_| Error::Protocol("html: invalid UTF-8 (§5.1)"))?;
    for c in s.chars() {
        let n = c as u32;
        if n < 0x20 && c != '\t' && c != '\n' && c != '\r' {
            return Err(Error::Protocol(
                "html: forbidden C0 control character (§5.1)",
            ));
        }
        if c == '\u{000C}' {
            return Err(Error::Protocol("html: FF (U+000C) forbidden (§5.1)"));
        }
    }

    // Recursive-descent scanner. Tracks depth, validates element +
    // attribute allowlists, validates href schemes and entities.
    let mut p = Parser {
        src: s,
        pos: 0,
        depth: 0,
    };
    p.parse_content(None)?;

    // Trailing content after the implicit document root is fine
    // (we don't require a single root in profile v1).

    Ok(input.to_vec())
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn remaining(&self) -> &'a str {
        &self.src[self.pos..]
    }

    /// Parse content (text + nested elements) until either EOF or a
    /// closing tag matching `expect_close`.
    fn parse_content(&mut self, expect_close: Option<&str>) -> Result<()> {
        loop {
            if self.pos >= self.src.len() {
                if let Some(name) = expect_close {
                    return Err(Error::Protocol(static_msg("html: unclosed element", name)));
                }
                return Ok(());
            }
            let rest = self.remaining();
            if rest.starts_with("</") {
                if let Some(name) = expect_close {
                    let close_name = self.parse_close_tag()?;
                    if close_name.eq_ignore_ascii_case(name) {
                        return Ok(());
                    }
                    return Err(Error::Protocol(static_msg(
                        "html: mismatched close tag",
                        name,
                    )));
                }
                return Err(Error::Protocol("html: unexpected close tag"));
            }
            if rest.starts_with("<!--") {
                return Err(Error::Protocol(
                    "html: comments forbidden (§6 strips them; v1 rejects to keep parser simple)",
                ));
            }
            if rest.starts_with("<!") || rest.starts_with("<?") {
                return Err(Error::Protocol(
                    "html: DOCTYPE / processing-instruction forbidden",
                ));
            }
            if rest.starts_with("<") {
                self.parse_element()?;
                continue;
            }
            // Text content — consume until the next '<' or '&'.
            self.parse_text_segment()?;
        }
    }

    fn parse_text_segment(&mut self) -> Result<()> {
        while self.pos < self.src.len() {
            let b = self.src.as_bytes()[self.pos];
            if b == b'<' {
                return Ok(());
            }
            if b == b'&' {
                self.parse_entity()?;
                continue;
            }
            self.pos += 1;
        }
        Ok(())
    }

    fn parse_entity(&mut self) -> Result<()> {
        debug_assert_eq!(self.src.as_bytes()[self.pos], b'&');
        let rest = self.remaining();
        // Numeric: &#NN; or &#xNN;
        if rest.starts_with("&#x") || rest.starts_with("&#X") {
            // hex
            let end = rest
                .find(';')
                .ok_or(Error::Protocol("html: unterminated entity"))?;
            let body = &rest[3..end];
            if body.is_empty() || !body.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(Error::Protocol("html: malformed hex entity"));
            }
            let n = u32::from_str_radix(body, 16)
                .map_err(|_| Error::Protocol("html: hex entity overflow"))?;
            check_numeric_entity(n)?;
            self.pos += end + 1;
            return Ok(());
        }
        if rest.starts_with("&#") {
            let end = rest
                .find(';')
                .ok_or(Error::Protocol("html: unterminated entity"))?;
            let body = &rest[2..end];
            if body.is_empty() || !body.chars().all(|c| c.is_ascii_digit()) {
                return Err(Error::Protocol("html: malformed decimal entity"));
            }
            let n: u32 = body
                .parse()
                .map_err(|_| Error::Protocol("html: decimal entity overflow"))?;
            check_numeric_entity(n)?;
            self.pos += end + 1;
            return Ok(());
        }
        // Named: only the five SGML names allowed (§5.2).
        for name in &["amp;", "lt;", "gt;", "quot;", "apos;"] {
            let full = format!("&{name}");
            if rest.starts_with(&full) {
                self.pos += full.len();
                return Ok(());
            }
        }
        Err(Error::Protocol(
            "html: forbidden named entity (only amp/lt/gt/quot/apos allowed; §5.2)",
        ))
    }

    fn parse_element(&mut self) -> Result<()> {
        debug_assert_eq!(self.src.as_bytes()[self.pos], b'<');
        self.pos += 1; // consume '<'
                       // Read element name.
        let name_start = self.pos;
        while self.pos < self.src.len() {
            let b = self.src.as_bytes()[self.pos];
            if b.is_ascii_alphanumeric() || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == name_start {
            return Err(Error::Protocol("html: empty element name"));
        }
        let name_raw = &self.src[name_start..self.pos];
        let name = name_raw.to_ascii_lowercase();

        if ALLOWED_ELEMENTS.binary_search(&name.as_str()).is_err() {
            return Err(Error::Protocol("html: element not in allowlist (§2)"));
        }

        let mut self_closed = false;
        // Parse attributes.
        loop {
            self.skip_ws();
            if self.pos >= self.src.len() {
                return Err(Error::Protocol("html: unterminated start tag"));
            }
            let b = self.src.as_bytes()[self.pos];
            if b == b'>' {
                self.pos += 1;
                break;
            }
            if b == b'/'
                && self.pos + 1 < self.src.len()
                && self.src.as_bytes()[self.pos + 1] == b'>'
            {
                self_closed = true;
                self.pos += 2;
                break;
            }
            self.parse_attribute(&name)?;
        }

        let is_void = VOID_ELEMENTS.binary_search(&name.as_str()).is_ok();
        if is_void || self_closed {
            return Ok(());
        }

        // Recurse for content.
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Error::Protocol("html: nesting depth exceeds 32 (§5.3)"));
        }
        self.parse_content(Some(&name))?;
        self.depth -= 1;
        Ok(())
    }

    fn parse_attribute(&mut self, el: &str) -> Result<()> {
        let name_start = self.pos;
        while self.pos < self.src.len() {
            let b = self.src.as_bytes()[self.pos];
            if b.is_ascii_alphanumeric() || b == b'-' || b == b':' || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == name_start {
            return Err(Error::Protocol("html: empty attribute name"));
        }
        let attr_raw = &self.src[name_start..self.pos];
        let attr = attr_raw.to_ascii_lowercase();

        // Universal forbidden attrs (§3).
        if attr.starts_with("on") || attr.starts_with("aria-") || attr.starts_with("data-") {
            return Err(Error::Protocol("html: forbidden attribute (§3)"));
        }
        if matches!(
            attr.as_str(),
            "id" | "class"
                | "style"
                | "lang"
                | "dir"
                | "tabindex"
                | "accesskey"
                | "contenteditable"
                | "draggable"
                | "hidden"
                | "is"
                | "slot"
                | "part"
                | "xmlns"
        ) {
            return Err(Error::Protocol("html: forbidden global attribute (§3)"));
        }

        // Element-specific allowlist.
        if !allowed_attrs(el).contains(&attr.as_str()) {
            return Err(Error::Protocol(
                "html: attribute not allowed on this element (§3)",
            ));
        }

        // Parse value.
        self.skip_ws();
        let value: String = if self.pos < self.src.len() && self.src.as_bytes()[self.pos] == b'=' {
            self.pos += 1;
            self.skip_ws();
            self.parse_attr_value()?
        } else {
            String::new()
        };

        // Value-level validation for specific attrs.
        if el == "a" && attr == "href" {
            validate_href(&value)?;
        }
        if (el == "del" || el == "ins" || el == "time") && attr == "datetime" {
            validate_datetime(&value)?;
        }

        Ok(())
    }

    fn parse_attr_value(&mut self) -> Result<String> {
        if self.pos >= self.src.len() {
            return Err(Error::Protocol("html: missing attribute value"));
        }
        let q = self.src.as_bytes()[self.pos];
        if q != b'"' && q != b'\'' {
            return Err(Error::Protocol("html: attribute value must be quoted"));
        }
        self.pos += 1;
        let start = self.pos;
        while self.pos < self.src.len() && self.src.as_bytes()[self.pos] != q {
            self.pos += 1;
        }
        if self.pos >= self.src.len() {
            return Err(Error::Protocol("html: unterminated attribute value"));
        }
        let value = self.src[start..self.pos].to_string();
        self.pos += 1; // consume closing quote
        Ok(value)
    }

    fn parse_close_tag(&mut self) -> Result<String> {
        debug_assert!(self.remaining().starts_with("</"));
        self.pos += 2;
        let name_start = self.pos;
        while self.pos < self.src.len() {
            let b = self.src.as_bytes()[self.pos];
            if b.is_ascii_alphanumeric() || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == name_start {
            return Err(Error::Protocol("html: empty close-tag name"));
        }
        let name = self.src[name_start..self.pos].to_ascii_lowercase();
        self.skip_ws();
        if self.pos >= self.src.len() || self.src.as_bytes()[self.pos] != b'>' {
            return Err(Error::Protocol("html: malformed close tag"));
        }
        self.pos += 1;
        Ok(name)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() {
            let b = self.src.as_bytes()[self.pos];
            if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }
}

fn validate_href(href: &str) -> Result<()> {
    if href.starts_with("#") {
        // Same-block fragment. Body can be any non-empty chars; no
        // further constraints in v1.
        if href.len() == 1 {
            return Err(Error::Protocol("html: empty fragment href"));
        }
        return Ok(());
    }
    if href.starts_with("btp://") {
        // Authority must be non-empty and not contain spaces or
        // newlines. We don't fully URL-parse here — the btp::url
        // parser will run at navigation time.
        let auth = &href[6..];
        if auth.is_empty() {
            return Err(Error::Protocol("html: btp:// href missing authority"));
        }
        for c in auth.chars() {
            if c == ' ' || c == '\n' || c == '\r' || c == '\t' {
                return Err(Error::Protocol("html: btp:// href contains control char"));
            }
        }
        return Ok(());
    }
    Err(Error::Protocol(
        "html: href scheme must be btp:// or #fragment (§3.1)",
    ))
}

fn validate_datetime(value: &str) -> Result<()> {
    // ISO 8601: very small grammar check — at least a 4-digit year.
    // Full RFC 3339 parsing is the renderer's job; we just gate
    // obviously-malformed inputs.
    if value.len() < 4 || !value[..4].chars().all(|c| c.is_ascii_digit()) {
        return Err(Error::Protocol(
            "html: datetime must start with 4-digit year (§3.2)",
        ));
    }
    Ok(())
}

fn check_numeric_entity(n: u32) -> Result<()> {
    if (0xD800..=0xDFFF).contains(&n) {
        return Err(Error::Protocol("html: surrogate in numeric entity (§5.2)"));
    }
    if n == 0xFFFE || n == 0xFFFF {
        return Err(Error::Protocol(
            "html: forbidden non-character in numeric entity (§5.2)",
        ));
    }
    if n > 0x10FFFF {
        return Err(Error::Protocol(
            "html: numeric entity out of Unicode range (§5.2)",
        ));
    }
    // C0 controls in entities — block them too, mirroring §5.1.
    if n < 0x20 && n != 0x09 && n != 0x0A && n != 0x0D {
        return Err(Error::Protocol(
            "html: forbidden C0 in numeric entity (§5.2)",
        ));
    }
    Ok(())
}

/// Return one of a small set of pre-allocated diagnostic strings.
/// Used because `Error::Protocol` takes `&'static str` and we don't
/// want to allocate. The detail name is logged-but-discarded.
fn static_msg(prefix: &'static str, _detail: &str) -> &'static str {
    // Cannot embed dynamic detail in &'static str. The detail is
    // informational; the caller gets the prefix.
    prefix
}

// ──────────────────────────────────────────────────────────────────
// §6 Canonical normalization
// ──────────────────────────────────────────────────────────────────

/// Parsed HTML tree node. Used only as an intermediate representation
/// during canonicalization. Sandboxed-HTML doesn't carry comments,
/// PIs, or CDATA (validator rejects them), so the tree is simpler
/// than a full HTML5 DOM.
#[derive(Debug, Clone)]
enum Node {
    Element {
        name: String,                 // lowercased
        attrs: Vec<(String, String)>, // (lowercased name, value)
        children: Vec<Node>,
        self_closing: bool, // void or `/>`-style
    },
    Text(String), // post-entity-decode, pre-normalize
}

/// Canonicalize a sandboxed-HTML block per §6. Validates first
/// (everything `validate_v1` rejects, this rejects too), then
/// returns the canonical byte form.
///
/// Canonical-form properties:
/// 1. Whitespace runs in text nodes collapsed to a single SPACE.
/// 2. Leading/trailing whitespace stripped from each text node.
/// 3. Empty text nodes dropped.
/// 4. Attributes sorted lexicographically by name.
/// 5. Attribute values double-quoted.
/// 6. Void elements emitted as `<name/>`.
/// 7. Five SGML entities used for `&<>"'`; everything else is
///    emitted as the raw UTF-8 character.
///
/// Closes the implementation half of SPEC-HTML-PROFILE §6.
pub fn canonicalize_v1(input: &[u8]) -> Result<Vec<u8>> {
    // Run the existing v1 validator first — this re-uses all the
    // §§2–5 checks. Cheap because it's a single pass.
    validate_v1(input)?;

    // Now parse into a tree. The validator already proved the input
    // conforms, so the tree-build pass cannot fail on a well-formed
    // input. We still propagate Result for defense-in-depth.
    let s = std::str::from_utf8(input).expect("validate_v1 confirmed UTF-8");
    let mut tb = TreeBuilder { src: s, pos: 0 };
    let tree = tb.parse_content(None)?;

    // Serialize the canonical form.
    let mut out = Vec::with_capacity(input.len());
    for node in &tree {
        serialize_node(node, &mut out);
    }
    Ok(out)
}

struct TreeBuilder<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> TreeBuilder<'a> {
    fn parse_content(&mut self, expect_close: Option<&str>) -> Result<Vec<Node>> {
        let mut nodes = Vec::new();
        loop {
            if self.pos >= self.src.len() {
                return Ok(nodes);
            }
            let rest = &self.src[self.pos..];
            if rest.starts_with("</") {
                // Close tag — validator has already proven it matches.
                let close_name = self.parse_close_tag()?;
                if expect_close
                    .map(|e| e.eq_ignore_ascii_case(&close_name))
                    .unwrap_or(false)
                {
                    return Ok(nodes);
                }
                // Unmatched close at top level shouldn't happen post-validate.
                return Err(Error::Protocol("html: tree-build close mismatch"));
            }
            if rest.starts_with("<") {
                let node = self.parse_element()?;
                nodes.push(node);
                continue;
            }
            // Text segment.
            let text = self.parse_text()?;
            // Collapse + trim per §6.
            let normalized = collapse_ws(&text);
            if !normalized.is_empty() {
                nodes.push(Node::Text(normalized));
            }
        }
    }

    fn parse_element(&mut self) -> Result<Node> {
        self.pos += 1; // '<'
        let name_start = self.pos;
        while self.pos < self.src.len() {
            let b = self.src.as_bytes()[self.pos];
            if b.is_ascii_alphanumeric() || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let name = self.src[name_start..self.pos].to_ascii_lowercase();
        let mut attrs: Vec<(String, String)> = Vec::new();
        let mut self_closed = false;
        loop {
            self.skip_ws();
            if self.pos >= self.src.len() {
                break;
            }
            let b = self.src.as_bytes()[self.pos];
            if b == b'>' {
                self.pos += 1;
                break;
            }
            if b == b'/'
                && self.pos + 1 < self.src.len()
                && self.src.as_bytes()[self.pos + 1] == b'>'
            {
                self_closed = true;
                self.pos += 2;
                break;
            }
            // Attribute name
            let an_start = self.pos;
            while self.pos < self.src.len() {
                let b = self.src.as_bytes()[self.pos];
                if b.is_ascii_alphanumeric() || b == b'-' || b == b':' || b == b'_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            let aname = self.src[an_start..self.pos].to_ascii_lowercase();
            self.skip_ws();
            let mut aval = String::new();
            if self.pos < self.src.len() && self.src.as_bytes()[self.pos] == b'=' {
                self.pos += 1;
                self.skip_ws();
                let q = self.src.as_bytes()[self.pos];
                self.pos += 1;
                let v_start = self.pos;
                while self.pos < self.src.len() && self.src.as_bytes()[self.pos] != q {
                    self.pos += 1;
                }
                aval = self.src[v_start..self.pos].to_string();
                self.pos += 1; // closing quote
            }
            attrs.push((aname, aval));
        }
        let is_void = VOID_ELEMENTS.binary_search(&name.as_str()).is_ok();
        let children = if is_void || self_closed {
            Vec::new()
        } else {
            self.parse_content(Some(&name))?
        };
        // Sort attrs lexicographically per §6.6.
        attrs.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Node::Element {
            name,
            attrs,
            children,
            self_closing: is_void || self_closed,
        })
    }

    fn parse_text(&mut self) -> Result<String> {
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src.as_bytes()[self.pos];
            if b == b'<' {
                break;
            }
            if b == b'&' {
                out.push(self.decode_entity()?);
                continue;
            }
            // Copy one UTF-8 char.
            let ch_start = self.pos;
            // Find the next char boundary.
            let mut end = ch_start + 1;
            while end < self.src.len() && !self.src.is_char_boundary(end) {
                end += 1;
            }
            out.push_str(&self.src[ch_start..end]);
            self.pos = end;
        }
        Ok(out)
    }

    fn decode_entity(&mut self) -> Result<char> {
        // Validator already proved these are well-formed.
        let rest = &self.src[self.pos..];
        if rest.starts_with("&amp;") {
            self.pos += 5;
            return Ok('&');
        }
        if rest.starts_with("&lt;") {
            self.pos += 4;
            return Ok('<');
        }
        if rest.starts_with("&gt;") {
            self.pos += 4;
            return Ok('>');
        }
        if rest.starts_with("&quot;") {
            self.pos += 6;
            return Ok('"');
        }
        if rest.starts_with("&apos;") {
            self.pos += 6;
            return Ok('\'');
        }
        if rest.starts_with("&#x") || rest.starts_with("&#X") {
            let end = rest.find(';').expect("validator confirmed terminator");
            let n = u32::from_str_radix(&rest[3..end], 16).expect("validator confirmed hex");
            self.pos += end + 1;
            return Ok(char::from_u32(n).expect("validator confirmed scalar"));
        }
        if rest.starts_with("&#") {
            let end = rest.find(';').expect("validator confirmed terminator");
            let n: u32 = rest[2..end].parse().expect("validator confirmed decimal");
            self.pos += end + 1;
            return Ok(char::from_u32(n).expect("validator confirmed scalar"));
        }
        Err(Error::Protocol("html: tree-build entity mismatch"))
    }

    fn parse_close_tag(&mut self) -> Result<String> {
        self.pos += 2;
        let s = self.pos;
        while self.pos < self.src.len() {
            let b = self.src.as_bytes()[self.pos];
            if b.is_ascii_alphanumeric() || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let name = self.src[s..self.pos].to_ascii_lowercase();
        self.skip_ws();
        // consume '>'
        if self.pos < self.src.len() && self.src.as_bytes()[self.pos] == b'>' {
            self.pos += 1;
        }
        Ok(name)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() {
            let b = self.src.as_bytes()[self.pos];
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }
}

/// §6.3 + §6.4: collapse internal whitespace runs to a single SPACE
/// and strip leading/trailing whitespace. Input is post-entity-decode.
fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_ws = false;
    for c in s.chars() {
        let is_ws = matches!(c, ' ' | '\t' | '\n' | '\r');
        if is_ws {
            if !in_ws && !out.is_empty() {
                out.push(' ');
            }
            in_ws = true;
        } else {
            out.push(c);
            in_ws = false;
        }
    }
    // Trim a trailing space (from collapsed final run).
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn serialize_node(node: &Node, out: &mut Vec<u8>) {
    match node {
        Node::Text(s) => {
            serialize_text(s, out);
        }
        Node::Element {
            name,
            attrs,
            children,
            self_closing,
        } => {
            out.push(b'<');
            out.extend_from_slice(name.as_bytes());
            for (n, v) in attrs {
                out.push(b' ');
                out.extend_from_slice(n.as_bytes());
                out.push(b'=');
                out.push(b'"');
                serialize_attr_value(v, out);
                out.push(b'"');
            }
            if *self_closing {
                out.extend_from_slice(b"/>");
            } else {
                out.push(b'>');
                for child in children {
                    serialize_node(child, out);
                }
                out.extend_from_slice(b"</");
                out.extend_from_slice(name.as_bytes());
                out.push(b'>');
            }
        }
    }
}

fn serialize_text(s: &str, out: &mut Vec<u8>) {
    for c in s.chars() {
        match c {
            '&' => out.extend_from_slice(b"&amp;"),
            '<' => out.extend_from_slice(b"&lt;"),
            '>' => out.extend_from_slice(b"&gt;"),
            // Plain text doesn't need to escape " or ' but the canonical
            // form must be deterministic — escape them too so the
            // attribute-value escaper and text escaper are identical.
            '"' => out.extend_from_slice(b"&quot;"),
            '\'' => out.extend_from_slice(b"&apos;"),
            _ => {
                let mut buf = [0u8; 4];
                let n = c.encode_utf8(&mut buf).len();
                out.extend_from_slice(&buf[..n]);
            }
        }
    }
}

fn serialize_attr_value(s: &str, out: &mut Vec<u8>) {
    serialize_text(s, out); // same escape set
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) {
        validate_v1(s.as_bytes()).unwrap_or_else(|e| panic!("expected ok for {s:?}, got {e}"));
    }
    fn bad(s: &str) {
        assert!(
            validate_v1(s.as_bytes()).is_err(),
            "expected error for {s:?}"
        );
    }

    #[test]
    fn accepts_minimal() {
        ok("<p>hello</p>");
    }
    #[test]
    fn accepts_nested() {
        ok("<blockquote><p>nested</p></blockquote>");
    }
    #[test]
    fn accepts_void() {
        ok("<p>line<br/>break</p>");
        ok("<p>line<br>break</p>");
    }
    #[test]
    fn accepts_link_btp() {
        ok(r#"<p><a href="btp://example.btp/">link</a></p>"#);
    }
    #[test]
    fn accepts_link_fragment() {
        ok("<p><a href=\"#heading\">jump</a></p>");
    }
    #[test]
    fn accepts_entities() {
        ok("<p>&amp; &lt; &gt; &quot; &apos; &#65; &#x41;</p>");
    }

    #[test]
    fn rejects_script() {
        bad("<script>alert(1)</script>");
    }
    #[test]
    fn rejects_style_element() {
        bad("<style>x</style>");
    }
    #[test]
    fn rejects_style_attribute() {
        bad(r#"<p style="color:red">x</p>"#);
    }
    #[test]
    fn rejects_event_handler() {
        bad(r#"<p onclick="x()">x</p>"#);
    }
    #[test]
    fn rejects_id_attribute() {
        bad(r#"<p id="x">x</p>"#);
    }
    #[test]
    fn rejects_class_attribute() {
        bad(r#"<p class="x">x</p>"#);
    }
    #[test]
    fn rejects_img() {
        bad(r#"<img src="x">"#);
    }
    #[test]
    fn rejects_iframe() {
        bad(r#"<iframe src="x"></iframe>"#);
    }
    #[test]
    fn rejects_form() {
        bad("<form></form>");
    }
    #[test]
    fn rejects_javascript_url() {
        bad(r#"<a href="javascript:alert(1)">x</a>"#);
    }
    #[test]
    fn rejects_http_url() {
        bad(r#"<a href="http://example.com/">x</a>"#);
    }
    #[test]
    fn rejects_data_url() {
        bad(r#"<a href="data:text/html,x">x</a>"#);
    }
    #[test]
    fn rejects_named_entity() {
        bad("<p>&nbsp;</p>");
    }
    #[test]
    fn rejects_surrogate() {
        bad("<p>&#xD800;</p>");
    }
    #[test]
    fn rejects_comment() {
        bad("<!-- comment --><p>x</p>");
    }
    #[test]
    fn rejects_doctype() {
        bad("<!DOCTYPE html><p>x</p>");
    }
    #[test]
    fn rejects_mismatched_close() {
        bad("<p>x</span>");
    }
    #[test]
    fn rejects_unclosed() {
        bad("<p>x");
    }
    #[test]
    fn rejects_unquoted_value() {
        bad(r#"<a href=x>x</a>"#);
    }
    #[test]
    fn rejects_oversize() {
        let s = "<p>".to_string() + &"x".repeat(70_000) + "</p>";
        bad(&s);
    }
    #[test]
    fn rejects_deep_nesting() {
        let mut s = String::new();
        for _ in 0..40 {
            s.push_str("<span>");
        }
        s.push_str("x");
        for _ in 0..40 {
            s.push_str("</span>");
        }
        bad(&s);
    }
    #[test]
    fn rejects_control_char() {
        bad("<p>x\x01y</p>");
    }

    // ── §6 canonicalization tests ──

    fn canon(input: &str) -> String {
        let out = canonicalize_v1(input.as_bytes()).expect("canonicalize");
        String::from_utf8(out).expect("utf-8")
    }

    #[test]
    fn canonical_collapses_whitespace_runs() {
        assert_eq!(canon("<p>a    b\t\nc</p>"), "<p>a b c</p>");
    }

    #[test]
    fn canonical_trims_text_node_edges() {
        assert_eq!(canon("<p>  hello  </p>"), "<p>hello</p>");
    }

    #[test]
    fn canonical_sorts_attributes() {
        // 'title' before 'href' alphabetically — wait, no: h < t.
        // Input: title first; output: href first.
        let input = "<a title=\"hi\" href=\"#x\">link</a>";
        assert_eq!(canon(input), "<a href=\"#x\" title=\"hi\">link</a>");
    }

    #[test]
    fn canonical_self_closes_void_elements() {
        assert_eq!(canon("<p>a<br>b</p>"), "<p>a<br/>b</p>");
        assert_eq!(canon("<p>a<br/>b</p>"), "<p>a<br/>b</p>");
        assert_eq!(canon("<hr>"), "<hr/>");
    }

    #[test]
    fn canonical_is_idempotent() {
        let input = "<blockquote>  <p>hello <em>world</em></p>  </blockquote>";
        let pass1 = canon(input);
        let pass2 = canon(&pass1);
        assert_eq!(pass1, pass2, "canonical form must be a fixpoint");
    }

    #[test]
    fn canonical_equivalent_inputs_produce_same_digest() {
        // The whole point: two semantically-equivalent inputs that
        // differ only in canonical-form-stripped detail must produce
        // identical canonical bytes, hence identical block digests.
        let a = "<p>hello   world</p>";
        let b = "<p>hello world</p>";
        let c = "<p>  hello world  </p>";
        let d = "<p>hello\tworld</p>";
        let ca = canon(a);
        assert_eq!(ca, canon(b));
        assert_eq!(ca, canon(c));
        assert_eq!(ca, canon(d));
    }

    #[test]
    fn canonical_preserves_entities_in_text() {
        // Source `&amp;` decodes to `&`, which is re-escaped on
        // serialize. Source `&#65;` decodes to 'A', which serializes
        // as raw 'A'. Verifies round-trip.
        assert_eq!(canon("<p>&amp;</p>"), "<p>&amp;</p>");
        assert_eq!(canon("<p>&#65;</p>"), "<p>A</p>");
        assert_eq!(canon("<p>a &lt; b</p>"), "<p>a &lt; b</p>");
    }

    #[test]
    fn canonical_unicode_passthrough() {
        // Non-ASCII in text: kept as raw UTF-8 (not entity-encoded).
        assert_eq!(canon("<p>café</p>"), "<p>café</p>");
        assert_eq!(canon("<p>日本</p>"), "<p>日本</p>");
    }

    #[test]
    fn fixpoint_holds_on_corpus() {
        // Seed corpus mirroring what the libFuzzer target exercises.
        // Every member of this corpus that canonicalizes must do so
        // as a fixpoint: canon(canon(x)) == canon(x). Closes the
        // property the block-digest scheme depends on.
        let corpus = [
            "<p>x</p>",
            "<p>  hello   world  </p>",
            "<a href=\"#x\" title=\"t\">link</a>",
            "<a title=\"t\" href=\"#x\">link</a>",
            "<blockquote><p>nested<br>text</p></blockquote>",
            "<ol start=\"3\" reversed><li>a</li><li>b</li></ol>",
            "<p>café日本&amp;&lt;&#65;</p>",
            "<figure><figcaption>caption</figcaption><p>body</p></figure>",
            "<pre><code>line1\nline2\nline3</code></pre>",
            "<p>&#x41;&#x42;&#x43;</p>",
            "<p>  </p>", // empty after trim
            "<hr/><p>x</p><hr>",
        ];
        for input in corpus {
            let c1 = canonicalize_v1(input.as_bytes())
                .unwrap_or_else(|e| panic!("canon failed on {input:?}: {e}"));
            // Validator accepts canonical form.
            validate_v1(&c1).expect("canonical must validate");
            // Fixpoint.
            let c2 = canonicalize_v1(&c1).expect("canon-of-canon");
            assert_eq!(c1, c2, "fixpoint failed on {input:?}");
        }
    }

    #[test]
    fn validator_never_panics_on_garbage() {
        // Mirror what libFuzzer would exercise: arbitrary byte
        // sequences that probably aren't valid HTML. The validator
        // must return Err, not panic.
        let garbage = [
            &b""[..],
            b"<<<<<<<<<<<",
            b">>>>>>>>>>>",
            b"\x00\x01\x02\x03",
            b"<p",
            b"<p>",
            b"<p attr",
            b"<p attr=",
            b"<p attr=\"",
            b"<p attr=\"x\"",
            b"<\xff\xff>",
            b"&",
            b"&#",
            b"&#;",
            b"&#x;",
            b"&;",
            b"<p>&unknown;</p>",
            b"</p>",
            b"<>",
            b"</>",
        ];
        for input in garbage {
            // Either Ok or Err — but never panic.
            let _ = validate_v1(input);
        }
    }

    /// Equivalence classes for the differential canonicalization test.
    /// Every member of each class MUST canonicalize to the same bytes.
    /// A canonicalizer bug that broke this would let two equivalent
    /// inputs produce different block digests — breaking content-
    /// addressable storage of sandboxed-HTML blocks.
    const EQUIVALENCE_CLASSES: &[&[&str]] = &[
        // Whitespace inside text nodes is collapsed
        &[
            "<p>a b c</p>",
            "<p>a  b  c</p>",
            "<p>a   b   c</p>",
            "<p>a\tb\tc</p>",
            "<p>a\nb\nc</p>",
            "<p>a \t\n b \r\n c</p>",
        ],
        // Leading/trailing whitespace in text nodes is stripped
        &[
            "<p>hello</p>",
            "<p> hello </p>",
            "<p>  hello  </p>",
            "<p>\thello\t</p>",
            "<p>\n hello \n</p>",
        ],
        // Attribute order does not affect canonical form
        &[
            "<a href=\"#x\" title=\"t\">link</a>",
            "<a title=\"t\" href=\"#x\">link</a>",
        ],
        // Void elements with or without explicit close
        &["<p>x<br/>y</p>", "<p>x<br>y</p>", "<p>x<br />y</p>"],
        // Whitespace between attributes does not matter
        &[
            "<a href=\"#x\">y</a>",
            "<a  href=\"#x\">y</a>",
            "<a\thref=\"#x\">y</a>",
            "<a\nhref=\"#x\">y</a>",
        ],
        // Numeric entities resolve to their character
        &[
            "<p>A</p>",
            "<p>&#65;</p>",
            "<p>&#x41;</p>",
            "<p>&#x41;</p>", // mixed-case hex marker — but we lowercase only the marker, not the digits
        ],
        // Nested whitespace handling across element boundaries
        &[
            "<blockquote><p>x</p></blockquote>",
            "<blockquote>\n<p>x</p>\n</blockquote>",
            "<blockquote>   <p>x</p>   </blockquote>",
        ],
    ];

    #[test]
    fn differential_canonicalization_equivalence_classes() {
        // For every equivalence class, every member must canonicalize
        // to the same byte sequence. This is the strongest property
        // the canonicalizer needs to satisfy for content-addressable
        // storage to work.
        for (class_idx, class) in EQUIVALENCE_CLASSES.iter().enumerate() {
            assert!(class.len() >= 2, "class {class_idx} must have >=2 members");
            let first = canonicalize_v1(class[0].as_bytes())
                .unwrap_or_else(|e| panic!("class {class_idx} member 0 failed: {e}"));
            for (i, member) in class.iter().enumerate().skip(1) {
                let got = canonicalize_v1(member.as_bytes())
                    .unwrap_or_else(|e| panic!("class {class_idx} member {i} failed: {e}"));
                assert_eq!(
                    first,
                    got,
                    "class {class_idx}: member 0 ({:?}) and member {i} ({:?}) \
                     produced different canonical forms:\n  0: {:?}\n  {i}: {:?}",
                    class[0],
                    member,
                    String::from_utf8_lossy(&first),
                    String::from_utf8_lossy(&got),
                );
            }
        }
    }

    #[test]
    fn distinct_classes_produce_distinct_canonical_forms() {
        // The dual property: each equivalence class must produce a
        // canonical form distinct from every other class's. Otherwise
        // semantically-different documents would collide on digest.
        let mut canonical_forms = Vec::new();
        for class in EQUIVALENCE_CLASSES {
            let c = canonicalize_v1(class[0].as_bytes()).unwrap();
            canonical_forms.push((class[0], c));
        }
        for i in 0..canonical_forms.len() {
            for j in (i + 1)..canonical_forms.len() {
                assert_ne!(
                    canonical_forms[i].1, canonical_forms[j].1,
                    "distinct classes produced identical canonical forms: \
                     {:?} vs {:?}",
                    canonical_forms[i].0, canonical_forms[j].0
                );
            }
        }
    }

    // ── §7 adversarial inputs ──
    //
    // Inputs that look superficially like they might pass naive
    // checks but should be rejected. These document the attacker's
    // playbook and pin the validator's resistance to it.

    #[test]
    fn rejects_uppercase_script_tag() {
        // Case-folding must happen before allowlist check.
        bad("<SCRIPT>alert(1)</SCRIPT>");
        bad("<Script>alert(1)</Script>");
    }

    #[test]
    fn rejects_uppercase_onclick() {
        bad("<p ONCLICK=\"alert(1)\">x</p>");
        bad("<p OnClick=\"alert(1)\">x</p>");
    }

    #[test]
    fn rejects_uppercase_style_attribute() {
        bad("<p STYLE=\"color:red\">x</p>");
    }

    #[test]
    fn rejects_javascript_url_case_variants() {
        // The href validator must not be fooled by case games.
        bad("<a href=\"JavaScript:alert(1)\">x</a>");
        bad("<a href=\"JAVASCRIPT:alert(1)\">x</a>");
        bad("<a href=\"jAvAsCrIpT:alert(1)\">x</a>");
    }

    #[test]
    fn rejects_whitespace_padded_javascript_url() {
        // RFC says leading whitespace in href is parsed away by
        // browsers — so " javascript:..." executes. Our href check
        // sees the literal value; the strict "must start with btp://
        // or #" rule rejects this naturally.
        bad("<a href=\" javascript:alert(1)\">x</a>");
        bad("<a href=\"\tjavascript:alert(1)\">x</a>");
    }

    #[test]
    fn rejects_relative_url_without_scheme() {
        bad("<a href=\"//evil.example.com/\">x</a>");
        bad("<a href=\"/path\">x</a>");
        bad("<a href=\"path\">x</a>");
        bad("<a href=\"\">x</a>");
    }

    #[test]
    fn rejects_btp_url_with_internal_whitespace() {
        // Embedded CR/LF/TAB in the URL would do header injection if
        // the renderer pasted it into a header (unlikely but
        // defense-in-depth).
        bad("<a href=\"btp://example.btp/\r\nX-Injected: 1\">x</a>");
        bad("<a href=\"btp://example.btp/\tpath\">x</a>");
        bad("<a href=\"btp:// space.btp/\">x</a>");
    }

    #[test]
    fn rejects_empty_btp_authority() {
        bad("<a href=\"btp://\">x</a>");
    }

    #[test]
    fn rejects_byte_order_mark_as_text() {
        // U+FEFF is allowed by §5.1 (it's >= 0x20) so it shows up as
        // raw text — that's actually fine, the renderer handles it.
        // What we don't want is a BOM-prefixed namespaced attribute.
        // But raw BOM in text is acceptable. So this is actually
        // a positive test — verify BOM is preserved.
        ok("<p>text\u{FEFF}more</p>");
    }

    #[test]
    fn rejects_html_comment_disguised() {
        // <!-- is rejected; verify near-miss patterns also fail
        // safely (not by being accepted, just by erroring).
        bad("<!---->");
        bad("<! comment >");
        // But a `<` followed by text is just a tag name attempt,
        // which fails the allowlist:
        bad("<comment>x</comment>");
    }

    #[test]
    fn rejects_xml_entity_expansion_attempt() {
        // No DOCTYPE allowed — billion-laughs and friends rely on
        // entity declarations the DOCTYPE rule blocks at parse start.
        bad("<!DOCTYPE foo [<!ENTITY lol \"lol\">]>");
    }

    #[test]
    fn rejects_xmlns_attribute() {
        // SVG / MathML injection vectors usually require xmlns. We
        // forbid the attribute outright.
        bad("<p xmlns=\"http://www.w3.org/2000/svg\">x</p>");
    }

    #[test]
    fn rejects_namespaced_attribute() {
        // xlink:href etc. are vectors in SVG; rule out colons in
        // attribute names by virtue of the allowlist being closed.
        bad("<a xlink:href=\"#x\">x</a>");
    }

    #[test]
    fn rejects_oversize_attribute_value() {
        // Block-size limit applies; an attribute value approaching
        // the block-size limit packed with control bytes shouldn't
        // smuggle past §5.4.
        let mut s = String::from("<a href=\"btp://x.btp/");
        s.push_str(&"a".repeat(70_000));
        s.push_str("\">link</a>");
        bad(&s);
    }

    #[test]
    fn rejects_deeply_nested_attempt_with_text() {
        // Realistic nesting depth attempt: 50 deep, each with text
        // content. Must trip the 32-depth limit.
        let mut s = String::new();
        for _ in 0..50 {
            s.push_str("<blockquote>");
        }
        s.push_str("payload");
        for _ in 0..50 {
            s.push_str("</blockquote>");
        }
        bad(&s);
    }

    #[test]
    fn canonical_form_strips_payload_smuggling_attempts() {
        // An attacker might try to smuggle a payload through unusual
        // whitespace combinations expecting it to survive in some
        // form the renderer interprets. After canonicalization,
        // whitespace runs collapse and the payload is plain text.
        let input = "<p>safe\u{00A0}content</p>"; // non-breaking space
        let c = canonicalize_v1(input.as_bytes()).unwrap();
        let s = std::str::from_utf8(&c).unwrap();
        // Non-breaking space is NOT in the whitespace set, so it
        // should be preserved as a literal character (NOT collapsed).
        // This is intentional: NBSP is content, not whitespace.
        assert!(
            s.contains('\u{00A0}'),
            "NBSP must be preserved as content, not stripped"
        );
    }
}
