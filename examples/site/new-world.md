# New World!

**The first website on the post-quantum web.**

You are looking at a real document delivered over BTP — the Berkeley Transport Protocol. There is no HTTP between us. There is no TLS. There is no certificate authority. There are no cookies, no User-Agent, no Referer, and no JavaScript.

What got this page to you instead:

- **ML-KEM-1024** (FIPS 203) established the session key.
- **ChaCha20-Poly1305** encrypted every byte of the response, with the plaintext padded to a 256-byte boundary so the response length leaks nothing.
- **ML-DSA-87** (FIPS 204) signed this document's manifest.
- **BLAKE3-256** content-addressed each block so any tampered byte would fail verification before render.
- **A witness federation** independently cosigned the Signed Tree Head that anchors this origin's public key. The renderer refused to display anything until that anchor checked out.

## Why "New World"

The web we have now was designed in a hurry, in the 1990s, by people who knew it would be terrible and shipped it anyway because shipping it terrible was better than not shipping it. Thirty years of patches later, every piece of the stack — DNS, TLS, HTTP, cookies, JavaScript, certificate authorities — has been bent into a shape its designers never intended, with security properties that depend on every other shape staying exactly where it is.

BTP is what happens if you start over with the threat model we actually have, in the cryptography we actually have, today.

## What you can do here

- **Read this document**, which is signed and anchored and verifiable end-to-end. No "is this the real site" question to answer.
- **Inspect the bytes** with `btpctl fetch btp://newworld.btp/` — the response is a binary `.btp` container, not HTML. Render it with `btpview`.
- **Run your own origin** with `btpd --bind 0.0.0.0:4434 --root ./site`. Sign your documents with `btpctl doc new --ml-dsa-key key.json --title "..." --input doc.md --out site/index.btp`.
- **Anchor your origin** by registering with a log operator and waiting for witnesses to cosign the resulting STH. `btpctl trust submit-origin` does this in one command.

## Where this is going

This is v0.1. There is no real public witness federation yet. There are no real log operators serving live traffic. The renderer is a terminal program; the browser is a project for later.

What there is, right now:

- A complete reference implementation in ~8,000 lines of Rust.
- A formal first-pass security audit (`BTP-AUDIT.md`).
- A full Docker Compose setup (1 operator + 3 witnesses + 1 origin) you can run locally.
- 114 automated tests, three of which spawn real daemons and drive the full HTTP wire protocol end-to-end — including a negative test that catches an actively-equivocating operator within seconds.

## Reading list

- `README.md` — overview
- `SPEC.md` — normative protocol
- `SPEC-WITNESS-BOOTSTRAP.md` — how trust roots are distributed
- `SPEC-OPERATOR-WITNESS-API.md` — log operator + witness HTTP wire format
- `BTP-AUDIT.md` — security & privacy audit
- `CHANGELOG.md` — full version history

---

*In Code We Trust.*

— berkeley
   `btp://newworld.btp/`
   `https://btp.securityops.co/`
