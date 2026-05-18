# SPEC-HTML-PROFILE — Sandboxed HTML Profile for BTP Documents

**Status:** Normative addendum to `SPEC.md` §9.3.
**Version:** 1 (v0.1).
**Editor:** berkeley.

This document specifies the exact subset of HTML that BTP renderers
MUST accept inside a `TextHtmlSandboxed` block. It closes audit
finding LOW-5 (sandboxed-HTML profile not formally specified).

## 1. Goals

The sandboxed-HTML profile exists so that a signed BTP document can
carry rich formatting without dragging in the security surface of
arbitrary HTML. The profile MUST:

1. Allow common semantic markup (headings, paragraphs, lists,
   emphasis, links, tables, code blocks, blockquotes).
2. Forbid all script execution.
3. Forbid all resource fetches that would reach the network or
   filesystem (no `src`, `href` to external schemes other than the
   intra-document anchor form, no `<img>` with remote URLs, no
   `<iframe>`, no `<object>`, no `<embed>`).
4. Forbid every construct whose effect depends on browser state
   (forms, autofocus, accesskey, contenteditable).
5. Be losslessly normalizable to a single canonical byte form so a
   renderer can verify the block's BLAKE3 digest unambiguously.

The profile is intentionally smaller than HTML5. A document that
needs functionality outside the profile MUST use a different block
type (Markdown is the usual escape hatch) rather than expand the
sandbox.

## 2. Allowed elements

The following element names are accepted. Any other element MUST
be rejected at parse time.

### 2.1 Block-level

- `p`, `div`, `section`, `article`, `aside`, `header`, `footer`
- `h1`, `h2`, `h3`, `h4`, `h5`, `h6`
- `ul`, `ol`, `li`
- `dl`, `dt`, `dd`
- `blockquote`, `pre`
- `hr`
- `table`, `thead`, `tbody`, `tfoot`, `tr`, `th`, `td`, `caption`
- `figure`, `figcaption`

### 2.2 Inline

- `a` (constrained — see §3.2)
- `span`
- `strong`, `em`, `b`, `i`, `u`, `s`, `mark`, `small`, `sub`, `sup`
- `code`, `kbd`, `samp`, `var`
- `br`
- `cite`, `q`, `abbr`, `dfn`, `time`

### 2.3 Explicitly forbidden

- `script`, `style`, `link`, `meta`, `base` — execution / state
- `iframe`, `frame`, `frameset`, `object`, `embed`, `applet` — embedding
- `form`, `input`, `textarea`, `select`, `button`, `option`, `label`,
  `fieldset`, `legend`, `datalist`, `output`, `progress`, `meter` — forms
- `img`, `picture`, `source`, `video`, `audio`, `track`, `canvas`,
  `svg`, `math` — external resources or programmable surfaces
- `template`, `slot`, `dialog`, `details`, `summary` — interactivity
- Any HTML5 custom element (containing `-`)

## 3. Allowed attributes

Attributes not on the explicit allowlist below MUST be stripped.
This is a closed set, not an exclusion list. Anything unrecognised
goes away.

### 3.1 Global (allowed on any allowed element)

- `id` — must match `^[A-Za-z][A-Za-z0-9_-]{0,63}$`. Used for
  intra-document fragment links only.
- `lang` — must match BCP 47, validated against the same character
  class the document manifest uses.
- `dir` — `ltr` or `rtl` only.
- `title` — plain text, max 256 bytes after normalization.

Explicitly forbidden globally: `style`, `class`, `tabindex`,
`accesskey`, `contenteditable`, `draggable`, `spellcheck`,
`autofocus`, every `on*` event handler, every `data-*` attribute,
every `aria-*` attribute (the profile is not yet ARIA-aware;
future version may add a vetted subset).

### 3.2 Element-specific

- `a`:
  - `href` REQUIRED, MUST match one of:
    - `^#[A-Za-z][A-Za-z0-9_-]{0,63}$` — intra-document fragment
    - `^btp://` and parse via `btp::url::parse` — cross-origin link
  - No `target`, no `rel`, no `download`. The renderer chooses the
    target and applies `rel=noopener noreferrer` for any `btp://` link.

- `blockquote`:
  - `cite` OPTIONAL, must parse via `btp::url::parse` if present.

- `q`:
  - `cite` OPTIONAL, same constraint.

- `time`:
  - `datetime` OPTIONAL, must match ISO 8601 date or date-time.

- `ol`:
  - `start` OPTIONAL, must be a decimal integer in 1..=10000.
  - `reversed` OPTIONAL, boolean attribute (no value).
  - `type` OPTIONAL, one of `1 a A i I`.

- `td`, `th`:
  - `colspan`, `rowspan` OPTIONAL, decimal integers in 1..=1000.
  - `scope` (on `th`) OPTIONAL, one of `row col rowgroup colgroup`.

- `code`, `pre`:
  - No attributes beyond global.

All other elements: no element-specific attributes; only global.

## 4. Content rules

### 4.1 Text content

Text is UTF-8. Any byte that decodes to a Unicode scalar in the
following ranges MUST be rejected at parse time:

- U+0000 (NUL)
- U+0001..U+0008 (control)
- U+000B (vertical tab)
- U+000C (form feed)
- U+000E..U+001F (control)
- U+007F (DEL)
- U+0080..U+009F (C1 controls)
- Surrogates U+D800..U+DFFF
- Noncharacters: U+FDD0..U+FDEF, U+FFFE, U+FFFF, and the
  U+nFFFE/U+nFFFF for n=1..16

U+0009 (tab), U+000A (LF), U+000D (CR) are permitted.

### 4.2 Entity references

Only these named entities MUST be honoured: `&amp;`, `&lt;`,
`&gt;`, `&quot;`, `&apos;`. Numeric entities (`&#NN;`, `&#xHH;`)
MUST be accepted but the resolved scalar MUST pass the §4.1
filter. All other named entities (`&nbsp;`, `&copy;`, etc.) MUST
be rejected at parse time — the source MUST use the UTF-8
character directly.

### 4.3 Nesting

The profile inherits HTML5's content model for the allowed
elements. Specifically:

- Block-level elements MUST NOT appear inside inline elements
- `li` MUST appear only inside `ul` or `ol`
- `dt`/`dd` MUST appear only inside `dl`
- `tr` MUST appear only inside `table`/`thead`/`tbody`/`tfoot`
- `th`/`td` MUST appear only inside `tr`
- `caption`, `thead`, `tbody`, `tfoot` MUST appear only inside `table`

A renderer encountering a nesting violation MUST treat the block
as malformed and refuse to render it.

## 5. Canonical normalization

Before computing or verifying the block's BLAKE3 digest, the
sandboxed-HTML bytes MUST be normalized to canonical form:

1. **Newlines.** All `\r\n` and `\r` sequences MUST become `\n`.
2. **Element/attribute case.** Element and attribute names MUST be
   ASCII-lowercased. (The profile is XML-shaped: case-sensitive
   after normalization.)
3. **Attribute quoting.** Attribute values MUST be double-quoted.
   Single quotes around an attribute value MUST be re-emitted as
   double quotes, with embedded `"` becoming `&quot;`.
4. **Attribute order.** Attributes on a given element MUST be
   emitted in ASCII-sort order.
5. **Whitespace inside tags.** Exactly one space between attribute
   pairs; no whitespace before `>` or `/>`.
6. **Self-closing.** Void elements (`br`, `hr`) MUST be emitted
   as `<br />` and `<hr />` (XHTML-style self-close). No other
   element MUST self-close.
7. **Entity output.** Encode `&`, `<`, `>` always; encode `"`
   inside attribute values; do not encode `'`. No numeric
   entities in the canonical output — write the UTF-8 character.

This normalization is fixpoint: applying it twice produces the
same bytes. A renderer MAY compute the digest over the canonical
form. A document author MAY supply pre-canonicalized bytes; the
renderer's normalization will leave them unchanged.

## 6. Renderer requirements

A conforming renderer:

1. MUST validate every input byte against §4.1 before parsing.
2. MUST parse the byte stream as if it were XML (well-formedness
   required: every opening tag has a matching close, attributes
   are quoted, etc.). A non-well-formed input MUST be rejected.
3. MUST reject any element not in §2.1–2.2.
4. MUST strip any attribute not in §3.1–3.2.
5. MUST validate every allowed attribute value against the
   constraints in §3.
6. MUST canonicalize per §5 if it computes the block digest
   itself; otherwise it MUST treat the input bytes as canonical
   and refuse to render if they don't match the digest in the
   manifest.
7. MUST NOT make any network or filesystem fetch driven by the
   HTML content.
8. MUST NOT execute any code attached to the HTML.
9. MUST surface intra-document fragment links (`href="#id"`) and
   `btp://` cross-origin links to the user, but MUST traverse a
   `btp://` link only after user action (no preloading, no
   prefetch).

## 7. Threat-model coverage

| Attack | Defense |
|---|---|
| Script execution | `script`/`on*`/`javascript:` URLs all forbidden in §2.3, §3.1 |
| External resource fetch | `img`/`iframe`/`link`/`@import` forbidden; `href` constrained to `#frag` or `btp://` only |
| CSS-based exfiltration | `style` attribute and `<style>` element forbidden |
| Form submission | Every form element forbidden in §2.3 |
| Custom-element attack | `-` in element names rejected in §2.3 |
| Mixed-case bypass | Element/attr names lowercased before allowlist check (§5.2) |
| Entity confusion | Named entities restricted to 5 known-safe; numeric entities resolved through §4.1 filter |
| DOM-clobbering via `id` | `id` restricted to ASCII `^[A-Za-z][A-Za-z0-9_-]{0,63}$` |
| ARIA-injection | All `aria-*` and `data-*` attributes forbidden |
| Non-canonical encoding | §5 canonical normalization makes block digest unforgeable |

## 8. Versioning

Future revisions of this profile increment the version number
and are referenced by the `policy` byte in the manifest's
`BlockHeader` for `TextHtmlSandboxed`. The current value is `1`.
A document MUST set `policy = 1`; a renderer encountering a
higher policy value SHOULD refuse to render unless it understands
the newer profile.

— `spec-2026-05-13-html-profile-v1`
