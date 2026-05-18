# BTP Witness Set Bootstrap

**Status:** Draft, intended for inclusion in `SPEC.md` §10 (Key Transparency).
**Closes audit finding MEDIUM-5.**
**Applies to BTP/v1.**

## 1. Problem statement

The BTP trust model requires that every origin's signing key appear in a Merkle log whose Signed Tree Heads (STHs) are cosigned by a threshold of *witnesses* trusted by the client. A client cannot verify a witness cosignature without first knowing the witness's public key. This document specifies how clients obtain that knowledge.

The problem is foundational: the BTP protocol *cannot* bootstrap its own trust root in a single round. Any attempt to do so reduces to the question "how do you trust the channel that delivered the bootstrap data?", which is the question the protocol exists to answer. The bootstrap therefore must rely on **out-of-band trust** at some clearly-marked layer.

This document identifies that layer, specifies its wire format, and constrains the operational practices that make it tractable.

## 2. Trust roots

A BTP client recognises three categories of trust root, in decreasing order of weight:

### 2.1 Compiled-in witness manifest (CWM)

A list of witness identities and their long-lived ML-DSA-87 public keys, **compiled into the client binary at build time**. The build artifact's integrity is verified by the user's package manager / signed-release tooling out of band.

A CWM is the only category that does not require out-of-band action by an end user. It MUST contain at least 5 distinct witnesses operated by independent legal entities in at least 3 distinct jurisdictions. The recommended minimum compiled set is **N=7, threshold T=4**.

CWMs are versioned and timestamped. A client that has been offline longer than `cwm.expiry_unix - now()` MUST refuse to accept any STH until it has obtained an updated manifest via §2.2 or §2.3.

### 2.2 Witness manifest update record (WMUR)

A signed manifest delivered over the network. Each WMUR is a CBOR document carrying:

```
WMUR := {
  serial:        u64,                // monotonically increasing
  not_before:    u64,                // unix seconds
  not_after:     u64,                // unix seconds
  added:         [WitnessEntry],     // witnesses being added
  removed:       [PublicKeyFpr],     // witnesses being removed
  signatures:    [SuperWitnessSig],  // see §3
}
```

WMURs are signed by a **super-witness quorum** (§3). A client accepts a WMUR only if:

- `serial` is strictly greater than the serial of any previously accepted WMUR;
- `not_before <= now <= not_after`;
- The signatures include at least T_super distinct super-witnesses recognised by the CWM.

WMURs are the only channel by which a client's witness set may legitimately change after install. WMURs are *not* delivered via a BTP fetch: they are distributed by package-manager updates, signed-release feeds, and (optionally) DNS TXT records — see §4.

### 2.3 Operator-supplied bootstrap bundle

When a user connects to an origin for the first time and has no anchor for that origin, the origin's operator MAY deliver a bootstrap bundle containing the witnessed STH plus inclusion proof for the origin's identity entry. The bundle is structurally identical to the `OriginAnchor` type in the implementation; it is accepted only if its witness cosignatures verify under the CWM/WMUR-derived set.

The operator-supplied bundle is the weakest trust input: an operator can withhold or substitute it. The client mitigates this by:

- Refusing any operator bundle whose `witnessed_sth.cosigs` count fewer than `witness_threshold` accepted-witness signatures;
- Pinning anchors on first successful use (TOFU on the *combination* of origin name and author fingerprint — never on a single value alone).

## 3. Super-witnesses

A super-witness is a witness with the additional, narrowly-scoped power to sign WMURs. Super-witness keys SHOULD be:

- Kept offline (HSM, air-gapped signer) and used only to sign WMURs;
- Distinct from the witness's day-to-day STH-cosigning key;
- Operated by a different person/role than the witness's STH operator (separation of duty).

The compiled-in manifest distinguishes super-witness keys from STH-cosigning keys via a `role` field on each entry:

```
WitnessEntry := {
  name:        string,        // human-readable identity
  jurisdiction: string,       // ISO 3166-1 alpha-2
  role:        u8,            // 0x01 = sth_cosigner, 0x02 = super_witness, 0x03 = both
  pk:          PublicKey,     // ML-DSA-87
  not_before:  u64,
  not_after:   u64,
}
```

`SuperWitnessSig` is a regular ML-DSA-87 signature over the canonical CBOR encoding of the WMUR's `(serial, not_before, not_after, added, removed)` fields under the super-witness's `role >= 0x02` key.

### 3.1 Quorum sizing

`T_super >= ceil(N_super * 2 / 3)`. With the recommended N=7 starting set and (say) 5 super-witnesses, `T_super = 4`.

### 3.2 Rotation cadence

WMURs are issued at least every 12 months even if no membership changes — fresh `not_after` values prevent indefinite freeze attacks. A WMUR with a `not_after` of more than 18 months from `not_before` is rejected.

## 4. Distribution channels

WMURs are delivered through *every* channel below in parallel. The client accepts the highest-serial WMUR that signature-checks. This redundancy resists single-channel suppression.

| Channel | Authority root | Privacy properties |
|---|---|---|
| Package manager | OS/distro signing | Identifies the user to the distro |
| Signed-release HTTPS | TLS PKI + GPG/age sig | Identifies the user to the release host |
| DNS TXT under `_witness-update.btp.` | DNSSEC if available | Recursive resolver sees the query |
| BTP origin at `witness-update.btp` | Bootstrap by §2.3 | BTP-native; only after first anchor |

**No channel is trusted unconditionally.** A WMUR is only as good as its signatures; the channel's only job is delivery.

## 5. Compromise recovery

If a witness key is compromised, the super-witness quorum issues a WMUR that `removed`s the compromised key. Clients that consume the WMUR will refuse to count the compromised witness's cosignatures from that point forward.

If the super-witness quorum itself is compromised below `T_super`, the protocol has no in-band recovery. The compromise must be announced out of band (signed-release feeds, ecosystem-wide notice) and clients must update their CWM by accepting a new binary build. This is the same failure mode as Certificate Authority root compromise in WebPKI, and the mitigation is the same: keep the offline keys actually offline, distribute them across jurisdictions, and have a credible emergency-update story.

## 6. Test-only configuration

For tests and local development, clients MAY accept a CWM provided via the environment variable `BTP_CWM_OVERRIDE=path/to/cwm.cbor`. Binaries built with the `release` profile MUST refuse this override; the override flag is gated on `cfg(debug_assertions)` in the reference implementation.

## 7. What this specification does *not* do

- It does not specify how super-witnesses are *chosen*. That is an ecosystem-level question requiring multistakeholder consultation; the protocol can only require their existence.
- It does not specify a WMUR transparency log. (A natural extension: super-witness actions are themselves logged in a BTP-managed Merkle tree, watched by every witness as well as every client. Future work.)
- It does not solve the "first-install" problem in the absence of a trusted binary distributor. A user who downloads a `btpctl` binary from a hostile mirror has no recourse from inside the protocol.

## 8. Failure modes addressed

| Adversary capability (audit §2) | Bootstrap mechanism that defends |
|---|---|
| A4 — compromised log operator | Witness threshold (§2.1, §2.2) |
| A5 — compromised DNS resolver | WMUR signatures (§2.2), not DNS itself |
| A6 — compromised single witness | Threshold > 1 (CWM-enforced) |
| Up-to-(T-1) witnesses compromised | Threshold T |
| ≥ T witnesses compromised | Degrades gracefully; super-witness WMUR removes them |
| ≥ T_super super-witnesses compromised | Out-of-band recovery only (no in-band path) |

## 9. Interaction with the implementation

The reference implementation's `trust::TrustPolicy` accepts the witness set as a constructor argument (`HashSet<Digest>`). To wire this specification in:

1. Add `btp::cwm::CompiledManifest` with a `pub const CWM: CompiledManifest = ...` baked at build time from a CBOR file in `crates/btp/build/cwm.cbor`.
2. Add `btp::wmur::Wmur` decoder + signature verifier.
3. Add `btp::trust::TrustPolicy::from_cwm_and_wmurs(cwm, wmurs)` that constructs the `accepted_witnesses` set from the merged view.
4. The `--trust` CLI flag accepts a `.bundle.json` *only after* a valid CWM has been loaded; otherwise the operation is refused.

Tracked separately as Sprint 21 (implementation of this spec).
