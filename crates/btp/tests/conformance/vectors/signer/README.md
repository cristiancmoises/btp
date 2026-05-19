# signer/ — ML-DSA-87 keypair conformance

Tests that an implementation correctly handles ML-DSA-87 keypair
operations per FIPS 204 and SPEC.md §4.

## Vector input shape

```json
{
  "input": {
    "operation": "fingerprint" | "verify_known_signature" | "encode_pubkey",
    "public_key_hex": "<5184-char hex>",       // for fingerprint, encode_pubkey
    "message_hex":    "<hex>",                  // for verify_known_signature
    "signature_hex":  "<9254-char hex>"         // for verify_known_signature
  }
}
```

## Vector expected shape

```json
{
  "expected": {
    "fingerprint_hex": "<64-char hex>",        // for fingerprint
    "verification":    "VALID" | "INVALID",    // for verify_known_signature
    "encoded_length":  2592                    // for encode_pubkey
  }
}
```

## Why we don't test keygen output

ML-DSA-87 keygen is non-deterministic (consumes 32 bytes of OS
randomness for the seed plus internal RNG calls). A vector that
expects a specific keypair from random input would fail trivially
on any correctly-randomised implementation. Instead, we test:

- **Round-trip:** an implementation generates a keypair, encodes
  it, decodes it, and verifies a signature it itself produced.
  Tested by `signer.roundtrip.001`.
- **Cross-implementation:** the reference implementation produces
  a signature; the implementation under test verifies it. Tested
  by `signer.verify.cross.001`.
- **Public key encoding:** every ML-DSA-87 public key encodes to
  exactly 2592 bytes per FIPS 204. Tested by `signer.encode.001`.
- **Fingerprint stability:** the fingerprint function is
  deterministic given a public key. Tested by `signer.fingerprint.001`.

## Adding vectors

The fingerprint formula is `BLAKE3(0x02 || pk_bytes)`. To add a
fingerprint vector, generate a keypair with the reference
implementation, record `(pk_hex, fingerprint_hex)`, and add a vector
that asserts the same pk → same fingerprint.
