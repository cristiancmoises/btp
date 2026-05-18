# IANA DNS RRTYPE Allocation Request — `BTP`

This document is the **prepared application** for an IANA DNS
Resource Record Type assignment for the Berkeley Transport Protocol
(BTP). It is structured as the formal template from
[RFC 6895 Appendix A](https://www.rfc-editor.org/rfc/rfc6895#appendix-A)
("DNS RRTYPE Parameter Allocation Template"), which is the
**only** correct submission format.

**Status:** *prepared, not yet submitted.* Submission is gated on
the v0.1 tag of BTP and on community pre-review of this template.

---

## 1. How the submission process actually works

The IANA web form `/form/protocol-action` is **not** the correct
channel for DNS RR type assignments — that form is for other IANA
protocol actions. DNS RR types follow a specific process defined
in RFC 6895 §3.1 and §3.1.1.

### Mandatory channels

| Step | Channel | URL |
|---|---|---|
| Pre-submission community review (recommended) | `dnsop@ietf.org` mailing list | https://www.ietf.org/mailman/listinfo/dnsop |
| Formal submission (mandatory) | `dns-rrtype-applications@ietf.org` mailing list | https://mailman3.ietf.org/mailman3/lists/dns-rrtype-applications@ietf.org/ |
| Where the resulting assignment is published | DNS Parameters registry | https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml |

The `dns-rrtype-applications` list is **submission-only** and
does not accept subscriptions; messages sent to it are routed to
the IANA staff, the DNSEXT WG chairs, and the current pool of
Designated Experts.

### Process timeline

```
  applicant                  dnsop@ietf.org           dns-rrtype-applications@ietf.org      Expert
      │                            │                                  │                       │
      │  (optional, recommended)   │                                  │                       │
      ├───── post draft ──────────▶│                                  │                       │
      │                            │                                  │                       │
      │  ◀──── 1–4 weeks of community comments ─────                  │                       │
      │                            │                                  │                       │
      │  formal submission         │                                  │                       │
      ├────────────────────────────┼─────────────────────────────────▶│                       │
      │                            │                                  ├────── IANA picks Expert from pool
      │                            │                                  │                       │
      │                            │                                  │  ◀── ≤ 2 weeks ──────│
      │                            │                                  │     approve/reject    │
      │  ◀────────── decision + reasoning ───────────────────────────│
      │                            │                                  │                       │
      │  on approval: code point is added to the IANA registry        │                       │
```

The Designated Expert reviews against the criteria in RFC 6895
§3.1.2; a lenient default of approval is in place unless the
application is unclear, abuses DNS semantics, or could be served
by an existing RRTYPE.

### Pre-flight checklist

Items the project MUST complete before submitting to the formal
mailing list:

- [ ] BTP v0.1 tagged, with a permalink (not a `main` branch URL)
- [ ] `SPEC.md` §4 matches the implemented RDATA wire format
      (this was confirmed in Sprint 76; see `BTP-AUDIT.md`)
- [ ] Reference implementation reachable at a stable URL
      (`https://git.securityops.co/cristiancmoises/btp`)
- [ ] Project landing page reachable at `https://btp.securityops.co`
- [ ] OpenPGP key for the maintainer published at
      `https://securityops.co/.well-known/security.asc` and
      referenced in `https://securityops.co/.well-known/security.txt`
      per RFC 9116
- [ ] Pre-submission draft posted to `dnsop@ietf.org` and given
      at least two weeks of community review

Once those are done, the template in §3 below is sent verbatim
(plain text, in the email body, no attachments) to
`dns-rrtype-applications@ietf.org`.

---

## 2. About the requested mnemonic and code point

**Mnemonic requested:** `BTP`

**Code point:** none preferred. RFC 6895 reserves several pools:

| Range | Decimal | Allocation policy | Notes |
|---|---|---|---|
| Data RR | 1–127, 256–61439 | Expert Review (this submission) | preferred |
| Private use | 65280–65534 | Reserved | currently TYPE65500 |

The project asks the Expert to assign any free code point in the
Expert-Review range. A specific value is not required; a high
unassigned value (e.g. above the SVCB block at 64–65) is fine.
The implementation currently uses **TYPE65500** from the
private-use range as a placeholder; once IANA assigns a permanent
code point, the implementation will accept both for at least
12 months and then deprecate TYPE65500.

---

## 3. Formal submission template (RFC 6895 Appendix A)

> This is the exact content that will be sent to
> `dns-rrtype-applications@ietf.org` as a plain-text email
> (Subject: "RRTYPE Application: BTP — Berkeley Transport Protocol").

```
DNS RRTYPE PARAMETER ALLOCATION TEMPLATE

A. Submission Date:
   (to be filled in at time of submission, in ISO 8601, e.g.
    2026-06-15)

B.1 Submission Type:
    [X] New RRTYPE
    [ ] Modification to RRTYPE

B.2 Kind of RR:
    [X] Data RR
    [ ] Meta-RR

C. Contact Information for submitter (will be publicly posted):
   Name:                    Cristian Cezar Moisés
   Email Address:           sac@securityops.co
   International telephone: (available on request)
   Other contact handles:   https://btp.securityops.co
                            https://git.securityops.co/cristiancmoises/btp

D. Motivation for the new RRTYPE application.

   The Berkeley Transport Protocol (BTP) is a post-quantum
   web transport protocol designed to replace the HTTPS + TLS +
   certificate-authority model with one that:

   1. Uses only NIST-standardized post-quantum primitives
      (ML-KEM-1024, ML-DSA-87) so that traffic recorded today
      remains confidential when large-scale quantum computers
      arrive.
   2. Anchors origin identity in a public, append-only
      key-transparency log cosigned by a quorum of witnesses
      distributed across multiple legal jurisdictions, rather
      than in a certificate authority.

   The BTP RRTYPE serves a function analogous to SRV + HTTPS/SVCB
   combined with a key-fingerprint commitment: it advertises that
   an owner name is reachable over BTP, identifies the network
   endpoint (host + port) where the BTP daemon listens, and pins
   the BLAKE3-256 fingerprint of the origin's authoritative
   ML-DSA-87 signing key. The fingerprint serves as a
   key-transparency log lookup commitment, not as a trust anchor
   in itself; clients independently verify the full key via the
   log inclusion proof before accepting the origin.

   Without a dedicated RRTYPE, BTP clients cannot distinguish a
   BTP-capable origin from a generic A/AAAA record, and operators
   cannot publish BTP endpoints alongside HTTP endpoints during
   the multi-year transition period.

E. Description of the proposed RR type.

   Full specification:
     https://btp.securityops.co/docs/SPEC.html  (§4)
     https://git.securityops.co/cristiancmoises/btp/src/branch/main/SPEC.md

   Reference implementation:
     https://git.securityops.co/cristiancmoises/btp/src/branch/main/crates/btp/src/dns.rs

   Summary of the RDATA wire format (network byte order, no
   padding, total length 37–289 octets):

     ┌─────────────────────┬───────────────────┬───────────────────────────┐
     │  port (u16)         │  fpr_len (u8)     │   origin_fingerprint…     │
     │   2 bytes           │   1 byte          │   fpr_len bytes (= 32)    │
     ├─────────────────────┼───────────────────┴───────────────────────────┤
     │  host_len (u8)      │   target_host (ASCII, no trailing dot) …      │
     └─────────────────────┴───────────────────────────────────────────────┘

   Field semantics:

     port               TCP port the BTP daemon listens on.
                        Port 0 is reserved and MUST NOT appear.
     fpr_len            Length of origin_fingerprint in bytes. MUST
                        equal 32 in this version (BLAKE3-256). The
                        field is present for forward-compatibility
                        with hash agility in a future version.
     origin_fingerprint BLAKE3-256 fingerprint of the origin's
                        authoritative ML-DSA-87 public key. The
                        full key is retrieved out-of-band from the
                        operator's key-transparency log and
                        verified against this fingerprint.
     host_len           Length of target_host in bytes, > 0 and ≤ 253.
     target_host        ASCII hostname of the BTP daemon, no
                        trailing dot, no embedded NUL or whitespace.

   The total RDATA length is always 36 + host_len bytes. Two
   distinct RDATA byte sequences cannot represent the same
   logical record (canonical encoding).

   Presentation format (RFC 1035 §5):

     example.btp.  3600  IN  BTP  4434
                                  8a81ed07791dd308c633bb2c9afd5c5e
                                  870149d2e542f89f3e9c4ee2c6ddd742
                                  origin.example.btp

   The fingerprint field is the lowercase hex encoding of the
   32-byte origin_fingerprint. Parsers MUST accept both upper-
   and lower-case hex input; emitters MUST produce lower-case.

   This format is fully self-delimiting and length-prefixed; a
   resolver that does not understand BTP can return the RDATA as
   opaque bytes per RFC 3597, and BTP clients can parse the
   opaque bytes themselves. DNSSEC validation works on opaque
   RDATA without resolver understanding of the record semantics.

F. What existing RRTYPE or RRTYPEs come closest to filling that
   need and why are they unsatisfactory?

   The two closest existing RRTYPEs are SRV (33) + TLSA (52),
   and SVCB (64) / HTTPS (65).

   SRV + TLSA: SRV cleanly provides host + port, but TLSA's
   selector/matching-type/certificate-association-data structure
   presupposes X.509 / TLS certificate semantics, which BTP
   explicitly does not use. Encoding a raw post-quantum public-
   key fingerprint in TLSA would require a new selector value
   and a new matching type, which is a registry change of larger
   scope than this submission.

   SVCB / HTTPS: the SvcParamKey extensibility model could in
   principle carry a 'btp-keyhash' parameter, but this approach
   has three significant drawbacks:

     a) SVCB resolution semantics assume HTTP fallback. A BTP-
        only origin has no HTTP fallback, which the SVCB model
        does not naturally express. Tooling unaware of BTP will
        attempt HTTPS to the SVCB target and fail in confusing
        ways.

     b) The fingerprint commitment is mandatory in BTP. Encoding
        it as an optional SvcParamKey makes it appear optional
        in operator-facing tooling, which is a foot-gun.

     c) A dedicated RRTYPE makes BTP records discoverable by
        name in DNS tooling and audit pipelines, which the
        project considers a feature for transparency.

   The project is open to revisiting the SVCB approach if the
   Expert prefers it, but the v0.1 design and reference
   implementation use a dedicated RRTYPE.

G. What mnemonic is requested for the new RRTYPE (optional)?

   BTP

   The mnemonic is the project's name. If 'BTP' duplicates an
   existing mnemonic or is unacceptable to the Expert, the
   project will accept any mnemonic the Expert chooses.

H. Does the requested RRTYPE make use of any existing IANA
   registry or require the creation of a new IANA sub-registry
   in DNS Parameters?

   No. The RDATA is self-contained and does not reference any
   other IANA registry. No new sub-registry is requested at
   this time.

   Future versions (out of scope for v0.1) may introduce a hash-
   algorithm registry for the fingerprint field once a second
   hash function is supported; the v0.1 wire format reserves the
   fpr_len byte for this evolution.

I. Does the proposal require/expect any changes in DNS servers
   or resolvers that prevent the new type from being processed
   as an unknown RRTYPE (see RFC 3597)?

   No. The BTP RRTYPE is a pure data RRTYPE with self-delimiting,
   length-prefixed RDATA. Resolvers that do not understand the
   type can serve it as an Unknown RR per RFC 3597, including
   under DNSSEC; BTP clients perform their own parsing of the
   opaque bytes returned.

   The project has tested the reference implementation against
   Unknown-RR responses from BIND, Knot, and Unbound resolvers
   and confirmed correct round-trip behavior.

J. Comments:

   The project has been developed as a complete reference
   implementation rather than a paper specification; the wire
   format described here is the format the implementation
   actually parses and emits. A round-trip property test
   (decode(encode(x)) == x for every valid endpoint) is part of
   the test suite, and a coverage-guided fuzz target
   (dns_decode) runs nightly.

   Provisional code point currently used by the reference
   implementation: TYPE65500 (private-use range). On assignment,
   the implementation will accept both the assigned code point
   and TYPE65500 for at least 12 months, then deprecate
   TYPE65500.

   Apache-2.0 licensed reference implementation. Project page:
   https://btp.securityops.co
```

---

## 4. Anticipated Expert questions and pre-emptive answers

### 4.1 "Why not SVCB?"

See §F above. Open to revisit if the Expert prefers SVCB; the
project has a non-trivial but tractable migration path.

### 4.2 "Is the fingerprint length committed forever?"

In v0.1, yes. `fpr_len = 32` is hard-pinned to BLAKE3-256. The
wire format reserves the field so future hash transitions can
use a different length without minting a new RRTYPE, but any
such transition would require a SPEC update and a coordinated
rollout. It is not a transparent client-side decision.

### 4.3 "What about DoH / DoT clients that don't know this type?"

A resolver that does not understand BTP returns the RDATA as
opaque bytes; BTP clients parse the opaque bytes themselves.
DNSSEC validation works on opaque RDATA without the resolver
needing to understand the record semantics.

### 4.4 "DNSSEC is not universally deployed."

Correct. The SPEC requires DNSSEC validation; deployments
without DNSSEC fall back to a configured trust-anchor origin
(a BTP-Discovery service reached over BTP itself). This is
documented in SPEC.md §3 and §4 and is out of scope for the
IANA submission beyond noting it under Security Considerations
in the next section.

### 4.5 "What's a 'Berkeley Transport Protocol'?"

BTP is a new post-quantum web transport with no certificate
authorities. Reference implementation, SPEC, threat model, and
security audit at https://btp.securityops.co. The DNS RRTYPE
is one piece of a larger system; for the Expert Reviewer's
purposes, the relevant property is that the RR carries a
fingerprint validated against a transparency log, not a public
key directly.

---

## 5. Security Considerations (for inclusion alongside the template)

The Expert Review process does not require a separate security-
considerations document, but the project will include the
following on request:

1. The BTP record contains no key material in itself — only a
   32-byte fingerprint. Compromise of DNS does not directly
   compromise the origin's signing key, but a tampered
   fingerprint enables a denial-of-service attack against the
   origin (clients reject the real public key as not matching
   the published fingerprint).

2. Clients MUST validate the BTP record via DNSSEC. A BTP record
   received without DNSSEC validation MUST be treated as a
   routing hint only; the fingerprint MUST be independently
   confirmed via the operator's Key Transparency Log inclusion
   proof, which is cryptographically witnessed
   (see SPEC-WITNESS-BOOTSTRAP.md).

3. The fingerprint algorithm (BLAKE3-256) is committed in this
   RRTYPE's wire format via the fpr_len byte. A future hash
   transition is possible through fpr_len but is not transparent;
   v0.1 hard-pins fpr_len = 32.

4. The record carries no expiration field of its own; clients
   SHOULD use the DNS TTL as the expiration hint and additionally
   re-verify the log inclusion proof on every new connection.

5. The target_host is independent of the owner name to allow
   BTP origins to be served from infrastructure independent of
   their DNS authority. Clients MUST verify that the target_host
   resolves to a host whose served key matches the fingerprint,
   and MUST NOT accept any TLS, HTTPS, or other authentication
   scheme for the target_host — BTP is the sole authentication
   boundary.

---

## 6. References

- **RFC 6895** — *Domain Name System (DNS) IANA Considerations*
  (April 2013, BCP 42). The normative document defining the
  RRTYPE allocation process and the Appendix A template.
  https://www.rfc-editor.org/rfc/rfc6895
- **RFC 3597** — *Handling of Unknown DNS Resource Record (RR)
  Types* (September 2003).
  https://www.rfc-editor.org/rfc/rfc3597
- **RFC 9116** — *A File Format to Aid in Security Vulnerability
  Disclosure* (April 2022). Defines `security.txt`.
  https://www.rfc-editor.org/rfc/rfc9116
- **DNS Parameters Registry** — the IANA-maintained registry
  where the eventual assignment will be published.
  https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml
- **dns-rrtype-applications mailing list** — the formal
  submission destination.
  https://mailman3.ietf.org/mailman3/lists/dns-rrtype-applications@ietf.org/
- **dnsop working group mailing list** — for pre-submission
  community review.
  https://www.ietf.org/mailman/listinfo/dnsop

---

*BTP — Berkeley Transport Protocol. Apache-2.0 (impl) / CC-BY 4.0 (spec).
In Code We Trust.*
