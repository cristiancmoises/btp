# Security Policy

## Reporting a vulnerability

**Email:** [sac@securityops.co](mailto:sac@securityops.co)

**OpenPGP key:** <https://securityops.co/.well-known/security.asc>

**Disclosure metadata** (RFC 9116 `security.txt`):
<https://securityops.co/.well-known/security.txt>

Public issue tracker: **do NOT use for vulnerability reports.** Use the email channel above. Vulnerability reports MUST be encrypted to the OpenPGP key referenced above; unencrypted reports will be acknowledged but reporters will be asked to resend with encryption before any specific finding is discussed.

We acknowledge reports within **3 business days** and aim for a fix within **90 days** depending on severity. Reports that include a reproducible test case or fuzz seed are prioritised.

## Threat model

For the full threat model — what BTP defends against, what it does not, and the assumptions every defense rests on — see [`THREAT-MODEL.md`](THREAT-MODEL.md). Reports that demonstrate a defense failure against the stated adversary model are highest priority; reports targeting explicitly-out-of-scope properties (anonymity, traffic analysis, endpoint security) will be acknowledged but not necessarily acted upon.

## Scope

In scope:

- All crates in this repository (`btp`, `btp-cli`, `btpd`, `btpview`).
- Protocol-level cryptographic findings (signature forgery, KEM key confusion, AEAD nonce reuse, BLAKE3 collisions on labelled inputs).
- Side channels reachable through the public API of these crates.
- Memory-safety findings in the (currently zero) `unsafe` blocks.

Out of scope:

- Side channels in upstream crates (`ml-dsa`, `ml-kem`, `chacha20poly1305`, `blake3`, `ed25519-dalek`). Report those to each crate's upstream maintainers via their published security contact.
- Operational issues in a third-party deployment (a CDN's misconfigured `btpd`, an operator's leaked witness key). Report those to the deployment operator.
- Cryptanalytic results against the underlying FIPS 203, FIPS 204, RFC 8439, or BLAKE3. Report those to NIST and the academic community.

## Severity classification

We use the [FIRST CVSS v3.1](https://www.first.org/cvss/v3-1/) framework augmented by the audit grading in `BTP-AUDIT.md`. Findings are triaged as CRITICAL / HIGH / MEDIUM / LOW / INFO with the same definitions used in the audit.

## Coordinated disclosure

We follow a 90-day coordinated-disclosure window from the date of acknowledged receipt to the date of public disclosure, subject to:

- Earlier disclosure if a patch is shipped sooner and there is no embargo benefit to delaying.
- Extension of up to 30 days for findings whose mitigation requires upstream-crate changes (`ml-kem`, `ml-dsa`).
- Immediate disclosure if the finding is already public.

Credit is given by name and affiliation in the release notes unless the reporter requests otherwise.

## Out-of-band channel

If the reporter cannot use email, leave an issue on the public bug tracker that says only "security report pending" with a contact handle. We will respond with an encrypted channel within 24 hours.

## What this protocol does *not* protect against

Documented honestly so reporters and operators set correct expectations:

- **Endpoint compromise.** If either peer's process is compromised, no transport-level protocol can prevent it from leaking, signing, or modifying content.
- **Witness collusion at or above threshold.** Identity guarantees degrade gracefully when more than `witness_threshold` witnesses collude with the log operator.
- **Side channels in the host's cryptographic libraries.** Mitigation is delegated upstream.
- **Traffic-analysis correlation across observed sessions.** Per-frame padding mitigates length leakage; aggregate timing remains observable.

These are not vulnerabilities in BTP; they are statements of the threat model. Reports invoking them will be acknowledged but not treated as defects.

---

## License

BTP separates implementation license (Apache-2.0, see `LICENSE`) from the protocol specification license (CC-BY 4.0, see `SPEC.md`) and the trademark policy (see `TRADEMARK.md`). The reference implementation is permissively licensed; the name "BTP" requires passing the conformance test suite. For trademark licensing or conformance certification, write to <sac@securityops.co>.

Security disclosure policy is identical under both licenses.
