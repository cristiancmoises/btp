//! Strict `btp://` URL parser.
//!
//! BTP URLs have the form:
//!
//! ```text
//! btp://HOST:PORT/PATH
//! ```
//!
//! with these strict requirements:
//!
//! - Scheme MUST be exactly `btp://` (lowercase). No upper-case variants,
//!   no scheme aliases.
//! - Userinfo (`user[:pass]@`) MUST NOT appear. BTP has no notion of
//!   credentials in URLs; auth flows through capability tokens carried
//!   in request frames.
//! - HOST must be either a DNS name (letters, digits, `-`, `.`),
//!   a bracketed IPv6 literal `[...]`, or an IPv4 dotted quad.
//! - PORT must be 1–65535 (the privileged-range `1..1024` is permitted
//!   because BTP origins may legitimately run on low ports; what's
//!   rejected is `0` and anything `> 65535`).
//! - PATH must start with `/`. Empty path is normalized to `/`.
//! - Fragments (`#...`) MUST NOT appear; BTP documents are blocks
//!   addressed by digest, not anchor.
//! - Control characters (U+0000..U+001F, U+007F) MUST NOT appear
//!   anywhere — defense against header-injection in transit and
//!   shell-meta in error messages.
//! - Path traversal (`..` segments, `/./`, `//` runs) is rejected at
//!   parse time; server-side enforcement remains as defense-in-depth.
//!
//! The parser is total: it returns `Result<BtpUrl, UrlError>` without
//! panicking on any input. Adversarial inputs are an in-scope threat —
//! see the property tests at the end of this file.

use crate::error::{Error, Result};

/// A parsed `btp://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtpUrl {
    /// Host as written, without surrounding brackets if IPv6.
    pub host: String,
    /// `true` if `host` was given as a bracketed IPv6 literal.
    pub ipv6: bool,
    /// Port, 1..=65535.
    pub port: u16,
    /// Path starting with `/`. Never empty.
    pub path: String,
}

impl BtpUrl {
    /// Render back to the canonical wire form.
    pub fn to_wire(&self) -> String {
        if self.ipv6 {
            format!("btp://[{}]:{}{}", self.host, self.port, self.path)
        } else {
            format!("btp://{}:{}{}", self.host, self.port, self.path)
        }
    }

    /// The `host:port` pair suitable for passing to a TCP connector.
    /// IPv6 literals are returned in bracketed form.
    pub fn authority(&self) -> String {
        if self.ipv6 {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Parse a `btp://...` URL with strict validation. See module docs.
pub fn parse(url: &str) -> Result<BtpUrl> {
    // Reject ASCII control characters anywhere in the input.
    if url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::Protocol("url: control character in input"));
    }
    // Reject any byte > 0x7E (non-ASCII). DNS names and IPv6 literals
    // are pure ASCII; IDNs must be punycode-encoded by the caller.
    if url.bytes().any(|b| b > 0x7e) {
        return Err(Error::Protocol("url: non-ASCII byte in input"));
    }

    let rest = url
        .strip_prefix("btp://")
        .ok_or(Error::Protocol("url: must start with btp://"))?;

    // Reject fragments — BTP has no anchor concept.
    if rest.contains('#') {
        return Err(Error::Protocol("url: fragments not permitted"));
    }
    // Reject query strings — BTP requests carry parameters in frames,
    // not URLs. (A future revision may relax this; for v0.1 we don't.)
    if rest.contains('?') {
        return Err(Error::Protocol("url: query strings not permitted"));
    }

    // Split authority and path on the first `/` after the scheme.
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(Error::Protocol("url: empty authority"));
    }

    // Reject userinfo — `@` in authority means user[:pass]@host.
    if authority.contains('@') {
        return Err(Error::Protocol("url: userinfo not permitted"));
    }

    // Parse host:port. Handle bracketed IPv6 specifically.
    let (host, ipv6, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or(Error::Protocol("url: unterminated IPv6 bracket"))?;
        let h = &rest[..close];
        let after = &rest[close + 1..];
        let p = after
            .strip_prefix(':')
            .ok_or(Error::Protocol("url: IPv6 authority must specify :port"))?;
        (h.to_string(), true, p.to_string())
    } else {
        // Find the LAST `:` — but reject if there's more than one
        // unbracketed `:`, which would mean an unbracketed IPv6.
        let colon_count = authority.bytes().filter(|&b| b == b':').count();
        if colon_count == 0 {
            return Err(Error::Protocol("url: authority must include :port"));
        }
        if colon_count > 1 {
            return Err(Error::Protocol(
                "url: multiple ':' in authority — IPv6 must be bracketed",
            ));
        }
        let i = authority.rfind(':').expect("checked > 0");
        (
            authority[..i].to_string(),
            false,
            authority[i + 1..].to_string(),
        )
    };

    if host.is_empty() {
        return Err(Error::Protocol("url: empty host"));
    }
    if !ipv6 {
        // DNS name / IPv4: letters, digits, `-`, `.`. No leading/trailing
        // `.` or `-`. No consecutive `.`.
        validate_dns_or_ipv4(&host)?;
    } else {
        // IPv6 literal: hex digits and `:`. Don't try to fully validate
        // the address here — std's IpAddr parser will catch malformed
        // literals when the caller resolves. We just check the character
        // set so no shell-meta sneaks through.
        if !host
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' | b':' | b'.'))
        {
            return Err(Error::Protocol("url: invalid character in IPv6 literal"));
        }
    }

    // Parse port. Reject 0 (well-known invalid) and anything > 65535.
    let port: u16 = port_str
        .parse()
        .map_err(|_| Error::Protocol("url: port must be a u16"))?;
    if port == 0 {
        return Err(Error::Protocol("url: port 0 not permitted"));
    }

    // Path validation.
    if !path.starts_with('/') {
        return Err(Error::Protocol("url: path must start with /"));
    }
    if path.contains("//") {
        return Err(Error::Protocol("url: empty path segment"));
    }
    for seg in path.split('/') {
        if seg == ".." {
            return Err(Error::Protocol("url: '..' segment not permitted"));
        }
        if seg == "." {
            return Err(Error::Protocol("url: '.' segment not permitted"));
        }
    }

    Ok(BtpUrl {
        host,
        ipv6,
        port,
        path: path.to_string(),
    })
}

fn validate_dns_or_ipv4(host: &str) -> Result<()> {
    if host.starts_with('.') || host.ends_with('.') {
        return Err(Error::Protocol("url: host must not start/end with '.'"));
    }
    if host.starts_with('-') || host.ends_with('-') {
        return Err(Error::Protocol("url: host must not start/end with '-'"));
    }
    if host.contains("..") {
        return Err(Error::Protocol("url: consecutive '.' in host"));
    }
    for b in host.bytes() {
        if !matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.') {
            return Err(Error::Protocol("url: invalid character in host"));
        }
    }
    if host.len() > 253 {
        return Err(Error::Protocol("url: host > 253 bytes"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happy_path_dns() {
        let u = parse("btp://newworld.btp:14439/").unwrap();
        assert_eq!(u.host, "newworld.btp");
        assert!(!u.ipv6);
        assert_eq!(u.port, 14439);
        assert_eq!(u.path, "/");
        assert_eq!(u.authority(), "newworld.btp:14439");
        assert_eq!(u.to_wire(), "btp://newworld.btp:14439/");
    }

    #[test]
    fn happy_path_with_path() {
        let u = parse("btp://example.btp:443/docs/spec").unwrap();
        assert_eq!(u.host, "example.btp");
        assert_eq!(u.port, 443);
        assert_eq!(u.path, "/docs/spec");
    }

    #[test]
    fn happy_path_ipv4() {
        let u = parse("btp://192.0.2.1:14439/").unwrap();
        assert_eq!(u.host, "192.0.2.1");
        assert_eq!(u.port, 14439);
    }

    #[test]
    fn happy_path_ipv6() {
        let u = parse("btp://[2001:db8::1]:14439/").unwrap();
        assert_eq!(u.host, "2001:db8::1");
        assert!(u.ipv6);
        assert_eq!(u.port, 14439);
        assert_eq!(u.authority(), "[2001:db8::1]:14439");
        assert_eq!(u.to_wire(), "btp://[2001:db8::1]:14439/");
    }

    #[test]
    fn happy_path_path_normalized() {
        // Missing trailing path normalizes to "/".
        let u = parse("btp://example.btp:443").unwrap();
        assert_eq!(u.path, "/");
    }

    // ---------- adversarial inputs ----------

    #[test]
    fn rejects_http_scheme() {
        assert!(parse("http://example.com:80/").is_err());
        assert!(parse("https://example.com:443/").is_err());
    }

    #[test]
    fn rejects_uppercase_scheme() {
        // RFC 3986 says schemes are case-insensitive; we are intentionally
        // stricter to avoid case-folding-confusion attacks downstream.
        assert!(parse("BTP://example.btp:443/").is_err());
        assert!(parse("Btp://example.btp:443/").is_err());
    }

    #[test]
    fn rejects_userinfo() {
        assert!(parse("btp://user@example.btp:443/").is_err());
        assert!(parse("btp://user:pass@example.btp:443/").is_err());
    }

    #[test]
    fn rejects_fragment() {
        assert!(parse("btp://example.btp:443/#anchor").is_err());
        assert!(parse("btp://example.btp:443/path#frag").is_err());
    }

    #[test]
    fn rejects_query() {
        assert!(parse("btp://example.btp:443/?q=1").is_err());
    }

    #[test]
    fn rejects_missing_port() {
        assert!(parse("btp://example.btp/").is_err());
        assert!(parse("btp://example.btp").is_err());
    }

    #[test]
    fn rejects_port_zero() {
        assert!(parse("btp://example.btp:0/").is_err());
    }

    #[test]
    fn rejects_port_out_of_range() {
        assert!(parse("btp://example.btp:65536/").is_err());
        assert!(parse("btp://example.btp:99999/").is_err());
    }

    #[test]
    fn rejects_non_numeric_port() {
        assert!(parse("btp://example.btp:abc/").is_err());
        assert!(parse("btp://example.btp:/").is_err());
    }

    #[test]
    fn rejects_path_traversal() {
        assert!(parse("btp://example.btp:443/../etc/passwd").is_err());
        assert!(parse("btp://example.btp:443/a/../b").is_err());
        assert!(parse("btp://example.btp:443/./foo").is_err());
    }

    #[test]
    fn rejects_double_slash_in_path() {
        assert!(parse("btp://example.btp:443//foo").is_err());
        assert!(parse("btp://example.btp:443/a//b").is_err());
    }

    #[test]
    fn rejects_control_chars() {
        assert!(parse("btp://example.btp:443/\n").is_err());
        assert!(parse("btp://example.btp:443/\r\nHost: evil").is_err());
        assert!(parse("btp://example.btp:443/\0").is_err());
        assert!(parse("btp://example.btp:443/\x7f").is_err());
    }

    #[test]
    fn rejects_non_ascii() {
        // IDNs must be punycode-encoded before reaching the parser.
        assert!(parse("btp://例え.jp:443/").is_err());
    }

    #[test]
    fn rejects_invalid_host_chars() {
        assert!(parse("btp://exa mple.btp:443/").is_err());
        assert!(parse("btp://exa_mple.btp:443/").is_err());
        assert!(parse("btp://exa$mple.btp:443/").is_err());
    }

    #[test]
    fn rejects_host_boundary_chars() {
        assert!(parse("btp://.example.btp:443/").is_err());
        assert!(parse("btp://example.btp.:443/").is_err());
        assert!(parse("btp://-example.btp:443/").is_err());
        assert!(parse("btp://example.btp-:443/").is_err());
        assert!(parse("btp://example..btp:443/").is_err());
    }

    #[test]
    fn rejects_unbracketed_ipv6() {
        // Bare IPv6 would have multiple `:` and ambiguous port boundary.
        assert!(parse("btp://2001:db8::1:443/").is_err());
    }

    #[test]
    fn rejects_unterminated_ipv6_bracket() {
        assert!(parse("btp://[2001:db8::1:443/").is_err());
    }

    #[test]
    fn rejects_ipv6_without_port() {
        assert!(parse("btp://[2001:db8::1]/").is_err());
    }

    #[test]
    fn rejects_huge_host() {
        let mut s = String::from("btp://");
        s.push_str(&"a".repeat(300));
        s.push_str(":443/");
        assert!(parse(&s).is_err());
    }

    #[test]
    fn rejects_empty_url() {
        assert!(parse("").is_err());
        assert!(parse("btp://").is_err());
    }
}
