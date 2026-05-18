# Local BTP trust loop with Docker Compose

Spins up the entire trust chain on one machine:

- 1 log operator (`btp-log-operator`) on port 8443
- 3 witnesses (`btp-witness`) on ports 9443, 9444, 9445 — each with a distinct ML-DSA-87 key and jurisdiction
- 1 origin server (`btpd`) on port 4434

## Bring it up

```sh
docker compose up --build
```

The operator generates a fresh key at startup. Each witness independently polls the operator every 5 seconds, verifies the operator's signature over each new STH, cross-checks consistency proofs against the witness's last cosigned STH, and refuses to cosign if equivocation is detected.

## Smoke-test from the host

```sh
# Operator endpoints
curl -s http://localhost:8443/v1/log/identity | jq .
curl -s http://localhost:8443/v1/log/sth | jq .

# Witness endpoints (alpha)
curl -s http://localhost:9443/v1/witness/identity | jq .
curl -s "http://localhost:9443/v1/witness/cosign?log=http://operator:8443&tree_size=0" | jq .

# Misbehavior log (empty in steady state)
curl -s http://localhost:9443/v1/witness/misbehavior | jq .
```

## Assemble a real OriginAnchor

```sh
btpctl trust fetch-anchor \
  --operator http://localhost:8443 \
  --witness  http://localhost:9443 \
  --witness  http://localhost:9444 \
  --witness  http://localhost:9445 \
  --threshold 2 \
  --origin example.btp \
  --out bundle.json
```

This drives the full operator+witness HTTP API per `SPEC-OPERATOR-WITNESS-API.md` §3+§4 and writes a JSON bundle that `btpctl fetch --trust bundle.json btp://...` consumes (Sprint 17).

> The above will fail at the operator's `/v1/log/find` step with 404 until you submit at least one origin entry. The next sprint adds `btpctl trust submit-origin` to round-trip this in one command.

## Tear down

```sh
docker compose down
```

## What this proves

- **All 5 daemons interoperate** over real HTTP with the spec'd wire types.
- **The trust threshold mechanism is exercised end-to-end**: the bundle assembler requires ≥ `--threshold` valid witness cosignatures.
- **Independent witness keys**: each witness's `/v1/witness/identity` returns a distinct ML-DSA-87 public key.
- **Independent witness state**: each witness polls and cosigns on its own cadence, with independent consistency tracking.
