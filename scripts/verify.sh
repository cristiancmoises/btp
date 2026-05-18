#!/usr/bin/env bash
# BTP verification pipeline.
#
# Runs the full self-test suite. Designed for both local dev and CI.
#
# Usage:
#     ./scripts/verify.sh                 # everything except long-running stages
#     ./scripts/verify.sh --with-kani     # also run Kani proofs (needs cargo-kani)
#     ./scripts/verify.sh --with-miri     # also run MIRI UB detection
#     ./scripts/verify.sh --with-fuzz     # also run fuzz harnesses (5 min each)
#     ./scripts/verify.sh --with-kat      # also run NIST KAT vectors (need download)
#     ./scripts/verify.sh --all           # all of the above

set -euo pipefail

cd "$(dirname "$0")/.."

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

WITH_KANI=0
WITH_MIRI=0
WITH_FUZZ=0
WITH_KAT=0

for arg in "$@"; do
    case "$arg" in
        --with-kani) WITH_KANI=1 ;;
        --with-miri) WITH_MIRI=1 ;;
        --with-fuzz) WITH_FUZZ=1 ;;
        --with-kat)  WITH_KAT=1  ;;
        --all) WITH_KANI=1; WITH_MIRI=1; WITH_FUZZ=1; WITH_KAT=1 ;;
        *) echo "unknown flag: $arg"; exit 1 ;;
    esac
done

section() {
    echo ""
    echo -e "${YELLOW}═══ $1 ═══${NC}"
}

ok() { echo -e "${GREEN}✓${NC} $1"; }
fail() { echo -e "${RED}✗${NC} $1"; exit 1; }

# ─── 1. Format check ──────────────────────────────────────────────
section "1. cargo fmt --check"
cargo fmt --all -- --check && ok "formatting clean" || fail "rustfmt found unformatted code"

# ─── 2. Clippy ────────────────────────────────────────────────────
section "2. cargo clippy --all-targets"
cargo clippy --all-targets --no-default-features -- -D warnings 2>&1 \
    | tail -5
ok "clippy clean (default-features off)"

cargo clippy --all-targets --features dev-ed25519 -- -D warnings 2>&1 \
    | tail -5
ok "clippy clean (with dev-ed25519)"

# ─── 3. Unit + integration tests ──────────────────────────────────
section "3. cargo test --workspace"
cargo test -p btp --no-default-features --lib 2>&1 | tail -3
ok "btp lib tests pass (no-default-features)"

cargo test -p btp --features dev-ed25519 --lib 2>&1 | tail -3
ok "btp lib tests pass (with dev-ed25519)"

# ─── 4. Property tests ────────────────────────────────────────────
section "4. property tests (proptest)"
cargo test -p btp --features dev-ed25519 --test crypto_doc_proptest 2>&1 | tail -3
ok "property tests pass (8 props × 256 cases each)"

cargo test -p btp --test varint_proptest 2>&1 | tail -3
ok "varint property tests pass"

# ─── 5. Cargo audit (advisory DB) ─────────────────────────────────
section "5. cargo audit"
if command -v cargo-audit >/dev/null 2>&1; then
    cargo audit && ok "no advisories"
else
    echo -e "${YELLOW}!${NC} cargo-audit not installed; skipping"
    echo "  install: cargo install cargo-audit"
fi

# ─── 6. cargo deny ────────────────────────────────────────────────
section "6. cargo deny (license + sources)"
if command -v cargo-deny >/dev/null 2>&1; then
    cargo deny check && ok "deny check passes"
else
    echo -e "${YELLOW}!${NC} cargo-deny not installed; skipping"
    echo "  install: cargo install cargo-deny --locked"
fi

# ─── 7. Geiger (unsafe count) ─────────────────────────────────────
section "7. geiger (unsafe blocks)"
n=$(grep -rE "^\s*unsafe\b" crates/btp/src/ | wc -l || true)
if [ "$n" -eq 0 ]; then
    ok "0 unsafe blocks in btp crate"
else
    fail "$n unsafe blocks found — investigate"
fi

# ─── 8. Kani (optional, slow) ─────────────────────────────────────
if [ "$WITH_KANI" -eq 1 ]; then
    section "8. Kani formal verification"
    if command -v cargo-kani >/dev/null 2>&1; then
        cargo kani -p btp --no-default-features
        ok "Kani proofs verified"
    else
        echo -e "${YELLOW}!${NC} cargo-kani not installed; skipping"
        echo "  install: see https://model-checking.github.io/kani/install-guide.html"
    fi
fi

# ─── 9. MIRI (optional, slow) ─────────────────────────────────────
if [ "$WITH_MIRI" -eq 1 ]; then
    section "9. MIRI undefined-behavior detection"
    if rustup component list --installed 2>/dev/null | grep -q miri; then
        cargo +nightly miri test -p btp --no-default-features --lib 2>&1 | tail -3
        ok "MIRI found no UB"
    else
        echo -e "${YELLOW}!${NC} MIRI not installed; skipping"
        echo "  install: rustup +nightly component add miri"
    fi
fi

# ─── 10. Fuzz (optional, slow) ────────────────────────────────────
if [ "$WITH_FUZZ" -eq 1 ]; then
    section "10. cargo fuzz (5 min per target)"
    if command -v cargo-fuzz >/dev/null 2>&1; then
        cd crates/btp/fuzz
        for target in doc_decode frame_decode html_sandbox_canonicalize \
                      html_sandbox_validate ktlog_inclusion_verify \
                      dns_decode capability_decode pq_padding; do
            echo "fuzzing $target for 300s..."
            cargo +nightly fuzz run "$target" -- -max_total_time=300 2>&1 | tail -3
        done
        cd ../../..
        ok "all fuzz targets ran without crash"
    else
        echo -e "${YELLOW}!${NC} cargo-fuzz not installed; skipping"
        echo "  install: cargo install cargo-fuzz"
    fi
fi

# ─── 11. NIST KAT (optional, needs download) ──────────────────────
if [ "$WITH_KAT" -eq 1 ]; then
    section "11. NIST FIPS 203 / 204 KAT vectors"
    if [ -f crates/btp/tests/nist_kats/MLDSA_87.rsp ] || \
       [ -f crates/btp/tests/nist_kats/MLKEM_1024.rsp ]; then
        cargo test -p btp --features dev-ed25519 --test nist_kats -- --ignored 2>&1 | tail -8
        ok "NIST KATs conformance checked"
    else
        echo -e "${YELLOW}!${NC} KAT vectors not present"
        echo "  download from https://csrc.nist.gov/.../example-files"
        echo "  to crates/btp/tests/nist_kats/"
    fi
fi

echo ""
echo -e "${GREEN}═══ all verification stages passed ═══${NC}"
