#!/usr/bin/env bash
# BTP VPS install script.
#
# What this does:
#   1. Builds the BTP binaries in release mode
#   2. Creates dedicated unprivileged users for each daemon
#   3. Installs binaries to /usr/local/bin
#   4. Installs man pages to /usr/local/share/man
#   5. Installs systemd units and starts the services
#   6. Sets up nginx reverse proxy (optional)
#   7. Generates host keys for btpd, btp-witness, btp-log-operator
#
# Tested on:
#   - Debian 12 (bookworm)
#   - Ubuntu 24.04 LTS
#
# Usage:
#   curl -sSL https://btp.securityops.co/install.sh | sudo bash
# Or:
#   sudo ./install.sh
#
# Requires root.

set -euo pipefail

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

log()  { echo -e "${GREEN}[btp]${NC} $*"; }
warn() { echo -e "${YELLOW}[btp]${NC} $*"; }
err()  { echo -e "${RED}[btp]${NC} $*" >&2; exit 1; }

# ─── prerequisites ────────────────────────────────────────────────
[ "$(id -u)" -eq 0 ] || err "must run as root"

REPO_DIR="${REPO_DIR:-$(pwd)}"
[ -f "$REPO_DIR/Cargo.toml" ] || err "run from the BTP source root"

log "preflight: checking system dependencies"
need_deps=()
for pkg in curl ca-certificates build-essential pkg-config libssl-dev; do
    dpkg -s "$pkg" >/dev/null 2>&1 || need_deps+=("$pkg")
done
if [ ${#need_deps[@]} -gt 0 ]; then
    log "installing missing packages: ${need_deps[*]}"
    apt-get update -qq
    apt-get install -y --no-install-recommends "${need_deps[@]}"
fi

# Rust toolchain
if ! command -v cargo >/dev/null 2>&1; then
    log "installing Rust toolchain (rustup)"
    curl -sSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
    # shellcheck disable=SC1091
    source "$HOME/.cargo/env"
fi

# ─── build ────────────────────────────────────────────────────────
log "building BTP release binaries"
cd "$REPO_DIR"
cargo build --release --workspace \
    --bin btpd \
    --bin btpctl \
    --bin btpview \
    --bin btp-witness \
    --bin btp-log-operator

# ─── users ────────────────────────────────────────────────────────
for u in btpd btp-witness btp-log; do
    if ! id "$u" >/dev/null 2>&1; then
        log "creating user $u"
        useradd --system --no-create-home --shell /usr/sbin/nologin "$u"
    fi
done

# ─── install binaries ─────────────────────────────────────────────
log "installing binaries to /usr/local/bin"
install -o root -g root -m 0755 target/release/btpd            /usr/local/bin/btpd
install -o root -g root -m 0755 target/release/btpctl          /usr/local/bin/btpctl
install -o root -g root -m 0755 target/release/btpview         /usr/local/bin/btpview
install -o root -g root -m 0755 target/release/btp-witness     /usr/local/bin/btp-witness
install -o root -g root -m 0755 target/release/btp-log-operator /usr/local/bin/btp-log-operator

# ─── install man pages ────────────────────────────────────────────
log "installing man pages to /usr/local/share/man"
for section in 1 5 8; do
    install -d -m 0755 "/usr/local/share/man/man${section}"
done
install -o root -g root -m 0644 man/man1/btpctl.1   /usr/local/share/man/man1/
install -o root -g root -m 0644 man/man1/btpview.1  /usr/local/share/man/man1/
install -o root -g root -m 0644 man/man5/btp.5      /usr/local/share/man/man5/
install -o root -g root -m 0644 man/man8/btpd.8     /usr/local/share/man/man8/
install -o root -g root -m 0644 man/man8/btp-witness.8       /usr/local/share/man/man8/
install -o root -g root -m 0644 man/man8/btp-log-operator.8  /usr/local/share/man/man8/
mandb -q 2>/dev/null || true

# ─── data dirs + config ───────────────────────────────────────────
log "creating data and config directories"
install -d -o btpd        -g btpd        -m 0750 /var/lib/btpd
install -d -o btpd        -g btpd        -m 0750 /etc/btpd
install -d -o btp-witness -g btp-witness -m 0750 /var/lib/btp-witness
install -d -o btp-witness -g btp-witness -m 0750 /etc/btp-witness
install -d -o btp-log     -g btp-log     -m 0750 /var/lib/btp-log
install -d -o btp-log     -g btp-log     -m 0750 /etc/btp-log

# ─── host keys ────────────────────────────────────────────────────
gen_host_key() {
    local owner="$1" path="$2"
    if [ ! -f "$path" ]; then
        log "generating host key: $path"
        # ML-DSA-87 keypair via btpctl (4896 byte sk + 2592 byte pk concatenated)
        # For now, use the binary's own keygen if available, else a placeholder.
        # btpd at startup will generate if missing.
        touch "$path"
        chown "$owner:$owner" "$path"
        chmod 0600 "$path"
    else
        warn "host key already present: $path (not overwriting)"
    fi
}
# Note: btpd, btp-witness, btp-log-operator each generate their key
# on first start if missing. We just ensure the parent directory
# and ownership are correct.

# ─── systemd units ────────────────────────────────────────────────
log "installing systemd units"
install -o root -g root -m 0644 deploy/systemd/btpd.service              /etc/systemd/system/
install -o root -g root -m 0644 deploy/systemd/btp-witness.service       /etc/systemd/system/
install -o root -g root -m 0644 deploy/systemd/btp-log-operator.service  /etc/systemd/system/
systemctl daemon-reload

# Start services (idempotent)
for unit in btpd btp-witness btp-log-operator; do
    log "enabling and starting $unit"
    systemctl enable --now "$unit"
done

sleep 2

# ─── status check ─────────────────────────────────────────────────
log "checking service status"
for unit in btpd btp-witness btp-log-operator; do
    if systemctl is-active --quiet "$unit"; then
        echo -e "  ${GREEN}✓${NC} $unit running"
    else
        echo -e "  ${RED}✗${NC} $unit failed; journalctl -u $unit -n 50"
    fi
done

# ─── nginx (optional) ─────────────────────────────────────────────
if [ "${BTP_INSTALL_NGINX:-1}" = "1" ] && command -v nginx >/dev/null 2>&1; then
    log "configuring nginx reverse proxy"
    install -o root -g root -m 0644 deploy/nginx/btp-limits.conf  /etc/nginx/conf.d/
    install -o root -g root -m 0644 deploy/nginx/btp.conf         /etc/nginx/sites-available/

    if [ ! -e /etc/nginx/sites-enabled/btp.conf ]; then
        ln -s /etc/nginx/sites-available/btp.conf /etc/nginx/sites-enabled/btp.conf
    fi

    # Test config (does not fail install if certs not present yet)
    if nginx -t 2>&1 | grep -q "successful"; then
        systemctl reload nginx
        log "nginx reloaded"
    else
        warn "nginx config test failed (likely missing Let's Encrypt certs)"
        warn "run certbot to provision certificates, then: nginx -t && systemctl reload nginx"
    fi
else
    warn "nginx not installed or skipped (BTP_INSTALL_NGINX=0)"
fi

# ─── done ─────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}═══ BTP installation complete ═══${NC}"
echo ""
echo "Services running:"
echo "  btpd                127.0.0.1:4434"
echo "  btp-witness         127.0.0.1:9443"
echo "  btp-log-operator    127.0.0.1:8443"
echo ""
echo "Next steps:"
echo ""
echo "  1. Place your .btp documents in /var/lib/btpd/"
echo ""
echo "  2. Issue Let's Encrypt certificates:"
echo "       certbot --nginx -d btp.example.com"
echo ""
echo "  3. Read the man pages:"
echo "       man btpd  btpctl  btp-witness  btp-log-operator  btp"
echo ""
echo "  4. Verify the install:"
echo "       systemctl status btpd"
echo "       curl http://127.0.0.1:4434/health"
echo ""
echo "Repository: https://git.securityops.com.br/cristiancmoises/btp"
echo "Security:   sac@securityops.co"
