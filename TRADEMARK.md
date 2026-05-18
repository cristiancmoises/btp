# BTP Trademark Policy

**Last updated:** 2026-05-17
**Authority:** Cristian Cezar Moisés (Security Ops) · sac@securityops.co

## TL;DR

- The **BTP protocol** is freely implementable by anyone, under the
  protocol specification (`SPEC.md`, licensed CC-BY 4.0).
- The **BTP reference implementation** in this repository is licensed
  under **Apache-2.0**. You can fork, modify, redistribute, embed in
  proprietary products, and ship it commercially.
- The name **"BTP"**, **"Berkeley Transport Protocol"**, and the
  combination thereof are trademarks of Security Ops (Cristian Cezar
  Moisés). To call your implementation "BTP" or claim compatibility,
  you must pass the conformance test suite.
- All commercial uses of the name, including SaaS offerings,
  hardware appliances, and managed services, require either passing
  the conformance suite OR a separate trademark license. Contact
  sac@securityops.co.

This is the same pattern used by **Rust** (Rust Foundation),
**Kubernetes** (CNCF), **OpenSSL** (OpenSSL Software Foundation),
**Linux** (Linus Torvalds / LMI), and most production-grade open
protocols: permissive code license + protected trademark.

## Why a trademark policy

The reason BTP needs a trademark policy is not to restrict use.
It's to prevent harm to users.

If someone forks BTP, deletes the post-quantum-only enforcement,
adds an Ed25519 fallback for "compatibility", and ships it under
the BTP name, end users have no way to tell that the protocol they
think they're using ("BTP — the post-quantum web") doesn't match
what they're actually using ("BTP-but-with-classical-fallback").

A trademark policy prevents that specific failure mode while
leaving the protocol itself fully forkable. You can fork the code,
implement your variant, and call it whatever you want — just not
"BTP".

## What's freely allowed (no permission needed)

✅ Forking this repository under Apache-2.0
✅ Implementing the BTP specification in any language
✅ Distributing modified versions of the reference implementation
✅ Embedding the reference implementation in proprietary products
✅ Commercial use of the reference implementation (Apache-2.0)
✅ Describing your software as "BTP-compatible" — IF it passes the
   conformance suite
✅ Saying your software "implements the BTP protocol" — IF it does
✅ Citing "BTP" in academic papers, blog posts, comparisons, and
   reviews (nominative fair use)
✅ Using "BTP" in URLs and package names that refer to the official
   project (e.g., `github.com/yourcompany/btp-go-client`)

## What requires permission (write to sac@securityops.co)

❌ Naming a fork "BTP" or "Berkeley Transport Protocol" without
   passing the conformance suite
❌ Marketing a service as "BTP hosting" or "BTP servers" without
   conformance
❌ Selling hardware devices labeled "BTP" or "BTP-ready" without
   conformance
❌ Using "BTP" in your company name, product name, or domain in a
   way that implies official affiliation
❌ Modifying the BTP logo, even for non-commercial use
❌ Producing certificates, badges, or seals that claim BTP
   conformance without independent testing

When in doubt, ask. The trademark exists to prevent confusion, not
to gate-keep. Reasonable requests for clarification are answered
within 5 business days.

## Conformance test suite

The conformance suite proves that an implementation satisfies the
normative requirements in `SPEC.md`. Test vectors and a runner are
distributed with this repository at:

```
crates/btp/tests/conformance/        # test vectors
crates/btp-cli/src/conformance.rs    # runner
```

To certify your implementation:

1. Run the conformance suite against your implementation.
2. Achieve 100% pass rate on the MUST-level requirements.
3. Submit the results to sac@securityops.co with reproduction
   instructions.

We publish a public list of certified-conformant implementations at
<https://btp.securityops.co/conformance>. The list is maintained at
the operator's discretion; entries can be removed if subsequent
testing finds non-conformance.

## Nominative fair use

You may use the name "BTP" or "Berkeley Transport Protocol"
without permission in the following contexts, which are protected
under nominative fair use:

- News reporting and journalism
- Academic publications
- Technical comparisons and reviews
- Educational materials
- Critique, parody, or commentary
- Mention of compatibility ("our product works with BTP")

You may NOT use the name in a way that implies endorsement,
sponsorship, or origin from Security Ops when none exists.

## Logo

The current BTP logo (the small diamond mark used in the portal at
`btp.securityops.co`) is © Cristian Cezar Moisés, all rights
reserved. Until a formal logo license is published, you may NOT
use the logo without written permission.

We are working on a Creative Commons logo license. Watch this file
for updates.

## Ecosystem coherence

The BTP trademark is administered together with related Security
Ops projects:

| Project | License | Trademark holder |
|---|---|---|
| **BTP** (this repo) | Apache-2.0 (impl) + CC-BY 4.0 (spec) | Security Ops |
| **Evelin** (separate repo) | AGPL-3.0-or-later + commercial | Security Ops |
| **Zupt** (separate repo) | Existing license | Security Ops |

A future Security Ops Foundation (in formation) will eventually
hold all trademarks on the project's behalf. Until then, Cristian
Cezar Moisés is the sole authority for trademark licensing
decisions.

## Reporting trademark abuse

If you find a project using "BTP" or "Berkeley Transport Protocol"
in a way that violates this policy, please write to
sac@securityops.co. We do not have time or budget to litigate, but
we will publicly disclaim affiliation with any non-conformant
project that uses the name without permission.

## Changes to this policy

This policy may be updated over time. Changes will be announced in
`CHANGELOG.md` and on the BTP portal at btp.securityops.co. The
spirit will not change: protect users from impostor implementations
while keeping the protocol fully forkable.

## Contact

- **Trademark licensing:** sac@securityops.co
- **Conformance certification:** sac@securityops.co
- **Reporting abuse:** sac@securityops.co

---

*In Code We Trust.*
