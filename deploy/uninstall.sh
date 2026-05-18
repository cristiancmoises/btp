#!/usr/bin/env bash
# BTP VPS uninstall script.
#
# Removes binaries, users, systemd units, nginx config, and
# optionally data directories.
#
# Usage:
#   sudo ./uninstall.sh           # keep data
#   sudo ./uninstall.sh --purge   # delete /var/lib/btpd etc.
#
# Requires root.

set -euo pipefail

PURGE=0
case "${1:-}" in
    --purge) PURGE=1 ;;
    --help|-h)
        cat <<EOF
Usage: $0 [--purge]

  --purge   Also delete /var/lib/btpd, /var/lib/btp-witness,
            /var/lib/btp-log, /etc/btpd, /etc/btp-witness,
            /etc/btp-log (PERMANENT).
EOF
        exit 0
        ;;
esac

[ "$(id -u)" -eq 0 ] || { echo "must run as root"; exit 1; }

echo "[btp] stopping services"
for unit in btpd btp-witness btp-log-operator; do
    systemctl stop "$unit" 2>/dev/null || true
    systemctl disable "$unit" 2>/dev/null || true
done

echo "[btp] removing systemd units"
rm -f /etc/systemd/system/btpd.service \
      /etc/systemd/system/btp-witness.service \
      /etc/systemd/system/btp-log-operator.service
systemctl daemon-reload

echo "[btp] removing binaries"
rm -f /usr/local/bin/btpd \
      /usr/local/bin/btpctl \
      /usr/local/bin/btpview \
      /usr/local/bin/btp-witness \
      /usr/local/bin/btp-log-operator

echo "[btp] removing man pages"
rm -f /usr/local/share/man/man1/btpctl.1   \
      /usr/local/share/man/man1/btpview.1  \
      /usr/local/share/man/man5/btp.5      \
      /usr/local/share/man/man8/btpd.8     \
      /usr/local/share/man/man8/btp-witness.8 \
      /usr/local/share/man/man8/btp-log-operator.8
mandb -q 2>/dev/null || true

echo "[btp] removing nginx config"
rm -f /etc/nginx/sites-enabled/btp.conf \
      /etc/nginx/sites-available/btp.conf \
      /etc/nginx/conf.d/btp-limits.conf
systemctl reload nginx 2>/dev/null || true

if [ "$PURGE" -eq 1 ]; then
    echo "[btp] PURGE: removing data and config"
    rm -rf /var/lib/btpd /var/lib/btp-witness /var/lib/btp-log \
           /etc/btpd /etc/btp-witness /etc/btp-log

    echo "[btp] removing users"
    for u in btpd btp-witness btp-log; do
        userdel "$u" 2>/dev/null || true
    done
else
    echo "[btp] data preserved at /var/lib/btp{d,-witness,-log}"
    echo "[btp] config preserved at /etc/btp{d,-witness,-log}"
    echo "[btp] use --purge to delete these too"
fi

echo "[btp] uninstall complete"
