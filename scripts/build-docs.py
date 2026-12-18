#!/usr/bin/env python3
"""
BTP documentation site generator.

Converts every *.md at the repo root into a styled HTML file under
site/docs/. Produces a cross-linked dark-monospace site matching the
aesthetic of examples/site/index.html. No external deps — pure stdlib.

Markdown coverage:
- ATX headings (#, ##, ###, ####)
- Paragraphs separated by blank lines
- Fenced code blocks (```...```)
- Inline code (`...`)
- Inline emphasis (**bold**, *italic*)
- Inline links [text](url)
- Unordered lists (- item)
- Ordered lists (1. item)
- Block quotes (> ...)
- GFM tables (| ... |)
- Horizontal rules (---)
- Auto-rewrites .md links to .html inside cross-references
"""

import html
import re
import sys
from pathlib import Path


CSS = """
:root {
  --bg:#0a0e14; --fg:#cdd9e5; --dim:#6c7986; --accent:#5fb3b3;
  --code-bg:#11161c; --hl:#ffcc66; --border:#1a2028;
}
html { background:var(--bg); color:var(--fg);
       font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
       line-height:1.55; font-size:14.5px; }
body { max-width: 820px; margin: 2rem auto; padding: 0 1.25rem 4rem; }
nav.top { border-bottom:1px solid var(--border); padding-bottom:0.75rem;
          margin-bottom:2rem; font-size:0.85rem; }
nav.top a { color:var(--dim); margin-right:1rem; text-decoration:none; }
nav.top a:hover { color:var(--hl); }
nav.top a.current { color:var(--accent); }
h1 { color:var(--accent); font-size:1.9rem; letter-spacing:-0.01em; margin-top:0; }
h2 { color:var(--hl); font-size:1.25rem; margin-top:2.5rem;
     border-bottom:1px solid var(--border); padding-bottom:0.35rem; }
h3 { color:var(--fg); font-size:1.05rem; margin-top:1.75rem; }
h4 { color:var(--dim); font-size:0.95rem; margin-top:1.25rem;
     text-transform:uppercase; letter-spacing:0.04em; }
p { margin: 0.75rem 0; }
a { color:var(--accent); }
a:hover { color:var(--hl); }
code { background:var(--code-bg); padding:0.1rem 0.35rem; border-radius:3px;
       color:var(--hl); font-size:0.9em; }
pre { background:var(--code-bg); padding:0.9rem 1rem; border-radius:5px;
      overflow-x:auto; border-left:3px solid var(--accent);
      font-size:0.85rem; line-height:1.45; }
pre code { background:transparent; padding:0; color:var(--fg); font-size:1em; }
ul, ol { padding-left:1.4rem; }
li { margin:0.25rem 0; }
blockquote { border-left:3px solid var(--dim); margin:1rem 0;
             padding:0.4rem 1rem; color:var(--dim); }
hr { border:none; border-top:1px solid var(--border); margin:2rem 0; }
table { border-collapse:collapse; width:100%; margin:1rem 0; font-size:0.9rem; }
th, td { border:1px solid var(--border); padding:0.4rem 0.7rem; text-align:left; }
th { background:var(--code-bg); color:var(--hl); }
strong { color:var(--fg); }
em { color:var(--dim); }
footer { margin-top:3rem; padding-top:1rem; border-top:1px solid var(--border);
         color:var(--dim); font-size:0.8rem; }
"""

# Files to include, in nav order. Title shown in nav + h1 are derived
# from the file's first heading if any, otherwise the filename stem.
NAV_ORDER = [
    ("index.html", "Home"),
    ("README.html", "README"),
    ("SPEC.html", "Spec"),
    ("SPEC-ATTACHMENTS-v0.7.html", "Attachments"),
    ("SPEC-WITNESS-BOOTSTRAP.html", "Witness bootstrap"),
    ("SPEC-OPERATOR-WITNESS-API.html", "Operator + witness API"),
    ("SPEC-HTML-PROFILE.html", "HTML profile"),
    ("THREAT-MODEL.html", "Threat model"),
    ("DEPLOYMENT.html", "Deployment"),
    ("SECURITY.html", "Security"),
    ("TRADEMARK.html", "Trademark"),
    ("CHANGELOG.html", "Changelog"),
]


def md_to_html(md: str) -> str:
    """Render markdown to HTML body. Handles the subset we use."""
    lines = md.split("\n")
    out = []
    i = 0
    n = len(lines)

    def inline(s: str) -> str:
        # Escape first, then re-introduce known constructs.
        s = html.escape(s, quote=False)
        # Code spans
        s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
        # Bold (greedy-safe with non-greedy)
        s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
        # Italic - avoid clobbering ** by requiring a single * boundary
        s = re.sub(r"(?<![*\w])\*([^*\n]+)\*(?!\w)", r"<em>\1</em>", s)
        # Links [text](url). Rewrite .md → .html inside.
        def linksub(m):
            text, url = m.group(1), m.group(2)
            if url.endswith(".md"):
                url = url[:-3] + ".html"
            return f'<a href="{url}">{text}</a>'
        s = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", linksub, s)
        return s

    while i < n:
        line = lines[i]

        # Fenced code block
        m = re.match(r"^```(\w*)\s*$", line)
        if m:
            i += 1
            code_lines = []
            while i < n and not re.match(r"^```\s*$", lines[i]):
                code_lines.append(lines[i])
                i += 1
            i += 1  # consume closing fence
            body = html.escape("\n".join(code_lines), quote=False)
            out.append(f'<pre><code>{body}</code></pre>')
            continue

        # Horizontal rule
        if re.match(r"^---+\s*$", line):
            out.append("<hr>")
            i += 1
            continue

        # Headings
        m = re.match(r"^(#{1,6})\s+(.+?)\s*$", line)
        if m:
            level = len(m.group(1))
            out.append(f"<h{level}>{inline(m.group(2))}</h{level}>")
            i += 1
            continue

        # Table
        if "|" in line and i + 1 < n and re.match(r"^\s*\|?[\s\-:|]+\|?\s*$", lines[i + 1]):
            header_cells = [c.strip() for c in line.strip().strip("|").split("|")]
            i += 2  # skip header + separator
            rows = []
            while i < n and "|" in lines[i] and lines[i].strip():
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                rows.append(cells)
                i += 1
            tbl = ["<table>", "<thead><tr>"]
            tbl.extend(f"<th>{inline(c)}</th>" for c in header_cells)
            tbl.append("</tr></thead><tbody>")
            for row in rows:
                tbl.append("<tr>")
                tbl.extend(f"<td>{inline(c)}</td>" for c in row)
                tbl.append("</tr>")
            tbl.append("</tbody></table>")
            out.append("".join(tbl))
            continue

        # Block quote
        if line.startswith("> "):
            qlines = []
            while i < n and lines[i].startswith("> "):
                qlines.append(lines[i][2:])
                i += 1
            out.append(f"<blockquote>{inline(' '.join(qlines))}</blockquote>")
            continue

        # Unordered list
        if re.match(r"^[-*]\s+", line):
            items = []
            while i < n and re.match(r"^[-*]\s+", lines[i]):
                items.append(re.sub(r"^[-*]\s+", "", lines[i]))
                i += 1
            out.append("<ul>" + "".join(f"<li>{inline(it)}</li>" for it in items) + "</ul>")
            continue

        # Ordered list
        if re.match(r"^\d+\.\s+", line):
            items = []
            while i < n and re.match(r"^\d+\.\s+", lines[i]):
                items.append(re.sub(r"^\d+\.\s+", "", lines[i]))
                i += 1
            out.append("<ol>" + "".join(f"<li>{inline(it)}</li>" for it in items) + "</ol>")
            continue

        # Blank line → paragraph break (collapsed naturally)
        if not line.strip():
            i += 1
            continue

        # Paragraph: consume until blank line / structural break
        para = [line]
        i += 1
        while i < n and lines[i].strip() and not re.match(
            r"^(#{1,6}\s|```|---+\s*$|>|[-*]\s|\d+\.\s)", lines[i]
        ):
            para.append(lines[i])
            i += 1
        out.append(f"<p>{inline(' '.join(para))}</p>")

    return "\n".join(out)


def make_page(title: str, body_html: str, current_filename: str, output_dir: Path) -> str:
    nav = []
    for fname, label in NAV_ORDER:
        cls = ' class="current"' if fname == current_filename else ""
        # If the target file wasn't generated, skip the link.
        if fname != "index.html" and not (output_dir / fname).exists() and fname != current_filename:
            continue
        nav.append(f'<a href="{fname}"{cls}>{label}</a>')
    nav_html = "".join(nav)

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(title)} — BTP docs</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>{CSS}</style>
</head>
<body>
<nav class="top">{nav_html}</nav>
{body_html}
<footer>
  <p><em>In Code We Trust.</em></p>
  <p>BTP — Berkeley Transport Protocol. Apache-2.0 (implementation) · CC-BY 4.0 (specification).<br>
     <a href="https://btp.securityops.co">btp.securityops.co</a> ·
     <a href="https://git.securityops.com.br/cristiancmoises/btp">git.securityops.com.br/cristiancmoises/btp</a> ·
     <a href="mailto:sac@securityops.co">sac@securityops.co</a> ·
     <a href="https://securityops.co/.well-known/security.asc">PGP</a></p>
</footer>
</body>
</html>
"""


def first_h1(md: str, fallback: str) -> str:
    for line in md.split("\n"):
        m = re.match(r"^#\s+(.+?)\s*$", line)
        if m:
            return m.group(1)
    return fallback


def make_index(repo_root: Path, output_dir: Path) -> str:
    items = []
    for fname, label in NAV_ORDER:
        if fname == "index.html":
            continue
        if (output_dir / fname).exists():
            md_name = fname[:-5] + ".md"
            md_path = repo_root / md_name
            desc = ""
            if md_path.exists():
                # Grab first paragraph after the title.
                lines = md_path.read_text().split("\n")
                for j, line in enumerate(lines):
                    if re.match(r"^#\s+", line):
                        for k in range(j + 1, min(j + 10, len(lines))):
                            s = lines[k].strip()
                            if s and not s.startswith("#") and not s.startswith("*"):
                                desc = s.split(".")[0][:120]
                                break
                        break
            items.append(f'<li><a href="{fname}"><strong>{label}</strong></a>'
                         + (f' — <em>{html.escape(desc)}</em>' if desc else '')
                         + '</li>')
    body = f"""<h1>BTP Documentation</h1>
<p>The Berkeley Transport Protocol — post-quantum, capability-secured,
no certificate authorities. v0.7.0 reference implementation.</p>

<h2>Read</h2>
<ul>{"".join(items)}</ul>

<h2>Source</h2>
<p>Canonical repository: <a href="https://git.securityops.com.br/cristiancmoises/btp">git.securityops.com.br/cristiancmoises/btp</a></p>
<p>Mirrors: <a href="https://codeberg.org/berkeley/btp">Codeberg</a> · <a href="https://github.com/cristiancmoises/btp">GitHub</a></p>
<p>Demo origin: <code>btp://newworld.btp/</code></p>
<p>Project page: <a href="https://btp.securityops.co/">btp.securityops.co</a></p>

<h2>Contact &amp; security</h2>
<p>General contact: <a href="mailto:sac@securityops.co">sac@securityops.co</a></p>
<p>Vulnerability disclosure: see <a href="SECURITY.html">SECURITY</a> and <a href="https://securityops.co/.well-known/security.txt">security.txt</a></p>
<p>OpenPGP key (for encrypted reports): <a href="https://securityops.co/.well-known/security.asc">securityops.co/.well-known/security.asc</a></p>
"""
    return body


def main():
    repo_root = Path(__file__).resolve().parent.parent
    output_dir = repo_root / "site" / "docs"
    output_dir.mkdir(parents=True, exist_ok=True)

    # Render each .md → .html
    rendered = []
    for fname, _label in NAV_ORDER:
        if fname == "index.html":
            continue
        md_name = fname[:-5] + ".md"
        md_path = repo_root / md_name
        if not md_path.exists():
            print(f"  skip (missing): {md_name}", file=sys.stderr)
            continue
        md_text = md_path.read_text()
        title = first_h1(md_text, md_name)
        body = md_to_html(md_text)
        page = make_page(title, body, fname, output_dir)
        (output_dir / fname).write_text(page)
        rendered.append((fname, title, len(md_text)))
        print(f"  wrote {fname} ({len(md_text)} bytes md → {len(page)} bytes html)")

    # Index page
    index_body = make_index(repo_root, output_dir)
    index_page = make_page("BTP Documentation", index_body, "index.html", output_dir)
    (output_dir / "index.html").write_text(index_page)
    print(f"  wrote index.html")

    print(f"\nGenerated {len(rendered) + 1} pages in {output_dir}")


if __name__ == "__main__":
    main()
