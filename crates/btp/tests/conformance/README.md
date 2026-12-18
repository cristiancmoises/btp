# BTP Conformance Test Suite v0.7.0

This directory is the **normative conformance test suite** for the
Berkeley Transport Protocol. Implementations claiming BTP-compatibility
under `TRADEMARK.md` MUST pass every MUST-level test in this suite.

> **Status:** v0.7.0. The suite stabilises with the protocol; major
> wire-format revisions bump both. Test vectors carry the version
> they were generated under; a v0.7.0 vector is valid against v0.7.x
> implementations until a wire-incompatible revision.

## What this suite tests

The suite is organised around `SPEC.md` and the family of
`SPEC-*.md` addenda. Each test vector targets a specific normative
requirement, identified by a stable identifier like
`doc.encode.001` or `attach.mime.forbidden.002`.

| Category | Targets | Vector count |
|----------|---------|--------------|
| `signer/`     | ML-DSA-87 keypair, signature, fingerprint per FIPS 204 + SPEC.md §4 | 8 |
| `document/`   | `.btp` envelope, CBOR manifest, BLAKE3 canonical hash per SPEC.md §5 | 12 |
| `wire/`       | Frame parser limits, varint decoding, magic byte enforcement per SPEC.md §3 | 6 |
| `attachment/` | AttachmentRef validation, MIME allowlist, size limits per SPEC-ATTACHMENTS-v0.7 | 14 |

**Total: 40 normative test vectors at v0.7.0.** The suite grows as
normative requirements are added; never removed without a major
version bump.

## RFC 2119 conformance levels

Every vector carries a `level` field. The interpretation matches RFC 2119:

| Level | Meaning | Gates certification? |
|-------|---------|---------------------|
| `MUST` | Implementation MUST satisfy this requirement | **Yes** |
| `SHOULD` | Implementation should satisfy this; non-conformance is allowed if justified | No (reported only) |
| `MAY` | Implementation may exhibit either behaviour | No (informational) |

**Certification requires 100% pass on MUST-level vectors.** SHOULD
and MAY results are reported in the conformance report but do not
gate certification.

## Vector file format

Every vector is a single JSON file in one of the `vectors/<category>/`
subdirectories. Required schema (validated against
[`schema/vector.json`](./schema/vector.json)):

```json
{
  "id": "doc.encode.001",
  "level": "MUST",
  "category": "document",
  "spec_ref": "SPEC.md §5.2",
  "description": "Empty document with title encodes to canonical bytes",
  "input": { ... category-specific input ... },
  "expected": { ... category-specific expected output ... }
}
```

The `input` and `expected` shapes are category-specific; see the
README in each subdirectory.

## Binary fixtures

Binary inputs (signed documents, large attachment bodies, etc.) live
under `fixtures/` and are referenced by relative path from vectors:

```json
{
  "input": { "wire": "fixtures/canonical_doc_001.btp" },
  "expected": { "title": "Hello", "blocks_count": 1 }
}
```

This keeps JSON files small and lets implementers diff binary outputs
directly.

## Running the suite

### Against the reference implementation

```sh
cargo run --bin btpctl -- conformance --suite crates/btp/tests/conformance/
```

The runner emits one line per vector (`PASS`, `FAIL`, `SKIP`, or
`UNSUPPORTED`) and a final summary. Exit code is `0` only if every
MUST-level vector passed.

### Against your own implementation

Implementers may either:

1. **Embed the runner** — the JSON vector format is stable and
   implementation-agnostic. Write a runner in your implementation's
   language that loads each vector and exercises the corresponding
   code path. The reference runner (`crates/btp-cli/src/conformance.rs`)
   is the canonical example.

2. **Use the reference runner via a wire bridge** — implement a
   thin BTP-protocol shim that the reference runner connects to and
   exercises end-to-end.

Option 1 is more thorough and the recommended path. Option 2 is
faster to set up but tests less of the implementation.

## Submitting conformance results

Per `TRADEMARK.md` §"Conformance test suite":

1. Run the suite against your implementation.
2. Achieve **100% pass rate on MUST-level requirements**.
3. Submit results to `sac@securityops.co` with:
   - A copy of the report JSON (see `schema/report.json`).
   - Reproduction instructions: exact commit hash of the suite,
     toolchain versions, command line used.
   - Source code (or, for closed-source implementations,
     unambiguous proof of operational control).
4. Once verified, your implementation is added to the public
   conformance list at <https://btp.securityops.co/conformance>.

The list is maintained at the project's discretion; entries can be
removed if subsequent testing finds non-conformance.

## Adding a new vector (maintainers only)

1. Pick a stable ID (`<category>.<area>.<sequence>`).
2. Reference a specific `SPEC*.md` section in `spec_ref`.
3. Provide deterministic `input` — if randomness is involved,
   include the seed and the expected outputs.
4. Run `cargo test --test conformance_check` to validate the JSON
   against the schema and confirm the reference implementation
   passes.
5. Update `vectors/<category>/README.md` with the new vector's
   description and rationale.

Vectors MUST NOT be removed once published — they are part of the
public conformance contract. Vectors found to be incorrect are
*deprecated* (kept in the suite but flagged); a corrected vector
gets a new ID.

## Versioning

The suite version tracks the protocol version. A v0.7.0 suite tests
v0.7.x protocol implementations. Wire-format breaking changes bump
both the protocol minor (e.g. v0.7 → v0.8) and the suite minor;
implementations must re-certify against the new suite.

## License

The suite (test vectors and runner code) is part of the BTP project
and is licensed identically: Apache-2.0 for the runner, CC-BY 4.0
for the test vectors (since vectors are arguably "specification" in
the same sense as `SPEC.md`).

## Reporting bugs in the suite

A buggy vector is worse than a missing vector. If you find a vector
that contradicts `SPEC.md`, or accepts behaviour that should be
rejected, report immediately:

- For security issues: `sac@securityops.co` (private).
- For interoperability issues: open a public issue at
  <https://git.securityops.com.br/cristiancmoises/btp/issues> with the
  vector ID and the contradicting spec reference.
