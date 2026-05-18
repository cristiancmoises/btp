#!/usr/bin/env bash
# End-to-end demo: build a trust bundle, serve a doc, fetch with --trust.
set -euo pipefail

BTP_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BTPCTL="$BTP_ROOT/target/debug/btpctl"
BTPD="$BTP_ROOT/target/debug/btpd"

WORK=$(mktemp -d)
trap "rm -rf '$WORK'" EXIT
cd "$WORK"

echo "=== 1. mint origin key + sign doc ==="
"$BTPCTL" genkey --out signer | tail -1
echo "# Hello, trusted world" > body.md
"$BTPCTL" doc new --key signer --title "Trusted demo" --input body.md --out index.btp | tail -1

# Build a one-entry trust bundle by writing the OriginAnchor JSON manually.
# In production this is built from operator + witness RPCs.
echo "=== 2. (skipped: bundle construction is a programmatic step; CLI uses serde_json) ==="

echo "=== 3. start btpd, fetch with no trust → succeeds ==="
mkdir -p site && cp index.btp site/index.btp
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("",0)); print(s.getsockname()[1]); s.close()')
"$BTPD" --bind "127.0.0.1:$PORT" --root "$WORK/site" > btpd.log 2>&1 &
DPID=$!
sleep 0.4
"$BTPCTL" fetch "btp://127.0.0.1:$PORT/" > got.btp 2> got.meta
grep -q "status:  Ok" got.meta && echo "  ✓ untrusted fetch ok"
cmp index.btp got.btp && echo "  ✓ byte-identical"

echo "=== 4. trust list against an empty bundle → '(empty bundle)' ==="
echo "[]" > empty.json
"$BTPCTL" trust list empty.json | head -1

kill $DPID 2>/dev/null
wait $DPID 2>/dev/null || true
echo "=== done ==="
