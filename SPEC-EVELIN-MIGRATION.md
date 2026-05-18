# SPEC-EVELIN-MIGRATION — BTP transport migration to Evelin

**Status:** Draft v0.6 · Sprint 7 deliverable
**Authors:** Cristian Cezar Moisés <sac@securityops.co>
**Affects:** `crates/btp/src/pqtransport.rs`, `crates/btp/src/evelin_transport.rs`, all consumers of `btp::Transport`
**Timeline:** v0.6 (both supported) → v0.7 (Evelin default) → v0.8 (PqTransport removed)

---

## Why migrate

The in-tree `PqTransport` (815 lines, Sessions C/D) was BTP's first
post-quantum transport. It works, it has 150 lib tests and 6 Kani
proofs, and it has been hardened through Sessions A through G.

But it conflates two concerns:

1. The **BTP application protocol** (signed documents, capabilities,
   transparency-log proofs)
2. The **transport-layer crypto** (ML-KEM handshake, ChaCha20-Poly1305
   records, replay window, sequence counters)

Concern #2 is a generic post-quantum transport that other protocols
need too. So Cristian wrote it as a standalone library: **Evelin**
(`git.securityops.co/cristiancmoises/evelin`).

Sprint 7 refactors BTP to use Evelin as its transport, so that:

- Audit effort on transport crypto happens once, in Evelin
- BTP's surface shrinks (less to audit, fewer footguns)
- Other protocols (e.g., gRPC-over-Evelin, future SecChat) can
  reuse the same hardened transport
- Forward-secrecy rotation is a session-layer concern handled in
  one place

## The adapter pattern

To avoid hard-coupling BTP to Evelin's evolving API, BTP defines a
minimal trait — `btp::evelin_transport::EvelinSession` — and wires
its `Transport` trait through that. The actual `evelin::Session`
type implements `EvelinSession` (via a thin `RealEvelinSession`
wrapper in `crates/btp/src/evelin_transport.rs`'s `real` module),
and an in-tree `MockEvelinSession` provides a fast deterministic
loopback for tests.

This means:

- **Audit:** the EvelinSession trait is the API surface to audit
- **Test speed:** tests don't have to spin up ML-KEM handshakes
- **API stability:** Evelin can evolve internally as long as it
  keeps satisfying the trait
- **Optional dependency:** the `evelin` crate is only pulled in
  when the `evelin-transport` feature is enabled

## Wire-format compatibility

PqTransport and Evelin records are **not wire-compatible**. They
use different framing, different nonce derivation, and different
key schedules. A peer running PqTransport CANNOT speak with a peer
running Evelin.

This is intentional: keeping them format-compatible would either
constrain Evelin to PqTransport's choices or force PqTransport to
silently change semantics. Either is worse than a clean break.

The migration plan below ensures operators have a transition window
where they can run both, gated by the `--transport` flag, then cut
over once their fleet is uniform.

## Migration timeline

### v0.6 — both supported (current sprint)

- `btpd --transport evelin` (default): uses `EvelinTransport`
- `btpd --transport pq`: uses the deprecated `PqTransport` (warns
  at startup that it will be removed in v0.8)
- `btpd --transport loopback`: testing only
- Operators can run both daemons on different ports during cutover

CLI clients (`btpctl fetch`, `btpview`) accept `--transport` with
the same semantics.

The `evelin` crate is added as an optional dependency. The default
feature set enables it. `cargo build --no-default-features`
produces a binary without Evelin (PqTransport only).

### v0.7 — Evelin default, PqTransport deprecated

- `--transport evelin` is the only documented option
- `--transport pq` still works but emits a deprecation warning on
  every connection
- The transparency log's witness cosignatures begin requiring
  Evelin for new entries (existing entries grandfathered)

### v0.8 — PqTransport removed

- `crates/btp/src/pqtransport.rs` deleted
- `--transport pq` errors at startup with a migration guide URL
- The `evelin-transport` feature becomes mandatory (it's part of
  default, no longer optional)

## Operator migration recipe

### Step 1 — Upgrade to v0.6, keep `pq` transport

```sh
# On the VPS
cd /opt/btp
git fetch origin
git checkout v0.6.0
cd btp-stack
docker compose build
docker compose up -d btpd  # restarts btpd with --transport pq (current default for backward compat)
```

Verify clients still connect:

```sh
btpctl fetch btp://btp.example.com:3004/index --transport pq
```

### Step 2 — Upgrade clients to v0.6+

Distribute `btpctl`, `btpview`, and the Android app v0.6 to your
client population. These speak both transports.

### Step 3 — Cutover

Update `btp-stack/docker-compose.yml` to set `--transport evelin`:

```yaml
command:
  - "--transport"
  - "evelin"
  - "--bind"
  - "0.0.0.0:4434"
  # ... rest unchanged
```

Restart `btpd`:

```sh
docker compose up -d btpd
```

Verify with an Evelin-speaking client:

```sh
btpctl fetch btp://btp.example.com:3004/index --transport evelin
```

### Step 4 — Watchdog (24 hours)

Monitor logs for connection failures:

```sh
docker compose logs btpd | grep -i "transport mismatch"
```

If any stragglers remain on PqTransport, you'll see "client offered
pq transport, server is evelin-only" errors. Either upgrade those
clients or roll back temporarily to `--transport pq`.

### Step 5 — Confirm and lock

Once 0 connection failures for 24 hours, the cutover is complete.
You can safely upgrade to v0.7+ when released.

## Linking against Evelin

The `evelin-transport` feature in `crates/btp/Cargo.toml` currently
contains only a placeholder `real` module. To link against the
actual Evelin crate:

```toml
# crates/btp/Cargo.toml
[dependencies]
evelin = { git = "https://git.securityops.co/cristiancmoises/evelin", tag = "v0.1.0" }
# Or for local development:
# evelin = { path = "../../evelin" }

[features]
default = ["dev-ed25519", "evelin-transport"]
evelin-transport = ["dep:evelin"]
```

Then implement `RealEvelinSession` in
`crates/btp/src/evelin_transport.rs`'s `real` module:

```rust
#[cfg(feature = "evelin-transport")]
pub mod real {
    use super::{EvelinSession, Result};
    use crate::Error;

    pub struct RealEvelinSession {
        inner: evelin::Session,
    }

    impl EvelinSession for RealEvelinSession {
        fn send_record(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
            self.inner.send(plaintext).map_err(|e| Error::Evelin(e.to_string()))
        }
        fn recv_record(&self, _ignored: &[u8]) -> Result<Vec<u8>> {
            self.inner.recv().map_err(|e| match e {
                evelin::Error::AeadFailure => Error::AeadFailure,
                evelin::Error::Replay(seq) => Error::ReplayDetected { seq },
                other => Error::Evelin(other.to_string()),
            })
        }
        fn rotation_count(&self) -> u64 {
            self.inner.rotation_count()
        }
        fn force_rotation(&self) -> Result<u64> {
            self.inner.rotate().map_err(|e| Error::Evelin(e.to_string()))
        }
    }
}
```

Once Evelin's API is finalized, this wiring is done in one commit
and v0.6.1 ships with real Evelin under the same `EvelinTransport`
adapter.

## Security properties preserved across the migration

Both PqTransport and Evelin provide:

| Property | PqTransport | Evelin |
|---|---|---|
| ML-KEM-1024 KEM | ✓ | ✓ |
| ChaCha20-Poly1305 AEAD | ✓ | ✓ |
| ML-DSA-87 peer auth | ✓ | ✓ |
| Replay window | ✓ | ✓ |
| Domain-separated nonces | ✓ | ✓ |
| Counter overflow detection | ✓ | ✓ |
| Forward secrecy via rotation | partial | ✓ (every 2^20 records) |
| Argon2id PSK derivation | ✗ | ✓ |
| Constant-time tag comparison | ✓ | ✓ |
| Zeroization on drop | ✓ | ✓ |

Evelin adds Argon2id and improves forward secrecy. Everything else
is at parity.

## Threat model deltas

Nothing in BTP's threat model changes. Specifically:

- Compromise of Evelin's record crypto compromises BTP transport
  confidentiality (same as PqTransport)
- Document signatures (ML-DSA-87 over the .btp manifest) are
  unaffected — they don't rely on the transport
- Transparency log proofs are unaffected
- Capability tokens are unaffected

If Evelin is compromised, the witness-cosigned transparency log
ensures clients still detect malicious documents because the
signature chain is independent of the transport.

## Verification

Sprint 7 adds the following tests:

- 9 unit tests in `crates/btp/src/evelin_transport.rs`
- 11 integration tests in `crates/btp/tests/evelin_transport_integration.rs`
- 4 property tests (× 256 cases each = 1024 executions) in
  `crates/btp/tests/evelin_proptest.rs`

All 233+ tests pass on v0.6.

For Kani proofs covering the record-format invariants, see
`crates/btp/src/kani_proofs/evelin_record.rs` (when Evelin's record
format is stable).

## Open questions for Evelin upstream

These are filed as issues at
`git.securityops.co/cristiancmoises/evelin/issues`:

1. **Public API for forward-secrecy observation:** does
   `evelin::Session` expose `rotation_count()`?
2. **Argon2id parameters:** are the defaults (m=64MiB, t=3, p=4)
   chosen for desktop or server profile? BTP needs server profile.
3. **Wire format stability:** is the v0.1 record format frozen, or
   can we expect changes before BTP v0.6 ships?

## License

The migration spec is published under CC-BY-4.0. The reference
implementation under AGPL-3.0-or-later.

---

*Sprint 7 author: Cristian Cezar Moisés (sac@securityops.co)*
*BTP: <https://btp.securityops.co>*
*Evelin: <https://git.securityops.co/cristiancmoises/evelin>*

*In Code We Trust.*
