# BTP VPS Deployment Guide

This document is the canonical guide for deploying BTP on a Linux VPS.
It covers single-host and multi-host deployments, hardening, observability,
backup, and disaster recovery.

**Target audience:** systems engineers deploying BTP on Debian 12 or
Ubuntu 24.04 LTS, behind a TLS-terminating reverse proxy.

**Estimated time:** 30 minutes for a single-host deployment.

---

## Architecture

A complete BTP trust loop has four components:

```
                     ┌─────────────────────┐
                     │  Clients (browsers, │
                     │  Android app, CLI)  │
                     └──────────┬──────────┘
                                │
                       HTTPS / BTP wire
                                │
              ┌─────────────────┴──────────────────┐
              │                                    │
              │           Nginx (TLS)              │
              │     defense-in-depth wrapper       │
              │                                    │
              └─────┬─────────┬──────────┬─────────┘
                    │         │          │
                    ▼         ▼          ▼
              ┌─────────┐ ┌─────────┐ ┌─────────────┐
              │  btpd   │ │ gateway │ │ btp-log-op  │
              │  :4434  │ │  :8088  │ │   :8443     │
              └─────────┘ └─────────┘ └──────┬──────┘
                                             │
                                       cosign HTTP POST
                                             │
                                  ┌──────────┴──────────┐
                                  ▼          ▼          ▼
                              ┌──────┐  ┌──────┐  ┌──────┐
                              │ w1   │  │ w2   │  │ w3   │
                              │:9443 │  │:9444 │  │:9445 │
                              └──────┘  └──────┘  └──────┘
                              (independently operated)
```

For production, the witnesses MUST be hosted by parties independent
of the log operator. Hosting all three on the same VPS defeats
the trust property.

For development/staging, all four components can co-exist on a
single host using different ports.

---

## Single-host deployment (development / staging)

### 1. Provision the VPS

Recommended specs:

- 2 vCPU
- 4 GB RAM
- 40 GB disk
- Debian 12 or Ubuntu 24.04 LTS
- Public IPv4 + IPv6
- Open ports: 22 (ssh), 80 (HTTP→HTTPS), 443 (HTTPS)

### 2. DNS records

Point the following to your VPS:

```
btp.example.com       A     203.0.113.10
btp.example.com       AAAA  2001:db8::1
gw.btp.example.com    A     203.0.113.10
log.btp.example.com   A     203.0.113.10
w1.btp.example.com    A     203.0.113.10
```

### 3. Clone and install

```sh
ssh root@btp.example.com
apt update && apt install -y git
git clone https://git.securityops.co/cristiancmoises/btp /opt/btp
cd /opt/btp
./deploy/install.sh
```

The install script:
1. Installs Rust if missing
2. Builds release binaries (~5 min)
3. Creates `btpd`, `btp-witness`, `btp-log` system users
4. Installs binaries to `/usr/local/bin`
5. Installs man pages to `/usr/local/share/man`
6. Installs systemd units to `/etc/systemd/system`
7. Configures nginx if installed
8. Starts services

Verify:

```sh
systemctl status btpd btp-witness btp-log-operator
man btpd
curl http://127.0.0.1:4434/health
```

### 4. TLS certificates

```sh
apt install -y certbot python3-certbot-nginx
certbot --nginx \
    -d btp.example.com \
    -d gw.btp.example.com \
    -d log.btp.example.com \
    -d w1.btp.example.com \
    --agree-tos --email admin@example.com --non-interactive
```

Certbot auto-renews via the systemd timer; verify:

```sh
systemctl status certbot.timer
certbot certificates
```

### 5. Publish a document

```sh
btpctl genkey > /tmp/identity.txt
SK=$(grep '^sk=' /tmp/identity.txt | cut -d= -f2-)
PK=$(grep '^pk=' /tmp/identity.txt | cut -d= -f2-)

echo "Hello, world." > /tmp/hello.txt
btpctl doc new "Welcome" en \
    --add-block "TextPlain:/tmp/hello.txt" \
    "$SK" "$PK" \
    > /var/lib/btpd/index.btp
chown btpd:btpd /var/lib/btpd/index.btp

systemctl reload btpd
```

Verify externally:

```sh
btpctl fetch btp://btp.example.com/index | btpctl doc verify /dev/stdin
```

---

## Multi-host production deployment

For production, the four components should be on separate hosts under
separate administrative authority:

- **Host A** (origin operator): runs `btpd` and the website
- **Host B** (log operator): runs `btp-log-operator`
- **Hosts C, D, E** (witnesses): one `btp-witness` each, in different
  jurisdictions if possible

### Witness key distribution

Each witness generates its own ML-DSA-87 key at first start. The
public key must be communicated out-of-band to:

1. The log operator (`--known-operator` arg)
2. The clients (via the trust bundle)

```sh
# On each witness host:
cat /etc/btp-witness/pubkey.hex
# Send to log operator + publish on witness's website
```

### Operator → witness submission

The operator submits new STHs to each registered witness:

```sh
# On operator host:
systemctl edit btp-log-operator
# Add:
#   ExecStart=
#   ExecStart=/usr/local/bin/btp-log-operator \
#       --bind 127.0.0.1:8443 \
#       --key /etc/btp-log/key.bin \
#       --tree /var/lib/btp-log \
#       --witness https://w1.example.com \
#       --witness https://w2.example.com \
#       --witness https://w3.example.com \
#       --witness-threshold 2
```

### Trust bundle distribution

Clients fetch a trust bundle to anchor verification:

```sh
btpctl trust fetch-anchor \
    --operator https://log.example.com \
    --witness  https://w1.example.com \
    --witness  https://w2.example.com \
    --witness  https://w3.example.com \
    --threshold 2 \
    --origin btp.example.com \
    --out /etc/btpd/trust-bundle.json
```

This bundle should be:
1. Cached locally on each client
2. Re-fetched periodically (e.g., daily)
3. Verified for split-view consistency at each fetch

---

## Hardening checklist

The shipped systemd units already apply these settings. Verify with:

```sh
systemd-analyze security btpd
```

Aim for **Exposure: 1.0 OK** or better.

| Hardening | Setting | Why |
|---|---|---|
| Unprivileged user | `User=btpd` | Avoid root |
| Filesystem | `ProtectSystem=strict`, `ReadWritePaths=` | Read-only / write only data |
| Capabilities | `CapabilityBoundingSet=`, `AmbientCapabilities=` | No CAP_* |
| Namespaces | `PrivateTmp=true`, `PrivateDevices=true`, `PrivateUsers=true` | Isolation |
| Network | `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` | No other socket types |
| Kernel | `ProtectKernelTunables=true`, `ProtectKernelModules=true` | No tunables |
| Memory | `MemoryDenyWriteExecute=true`, `LockPersonality=true` | No W^X bypass |
| Syscalls | `SystemCallFilter=@system-service` | seccomp |
| Limits | `MemoryMax=512M`, `LimitNOFILE=8192` | Resource caps |

### Firewall

```sh
# UFW (Ubuntu default)
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw enable
```

Or with `nftables` (recommended): see `deploy/nftables.conf` in the
source tree.

### SSH hardening

```sh
# /etc/ssh/sshd_config
PermitRootLogin prohibit-password
PasswordAuthentication no
PubkeyAuthentication yes
AllowUsers your-admin-user
```

### Automatic updates

```sh
apt install -y unattended-upgrades
dpkg-reconfigure unattended-upgrades
```

---

## Observability

### Logs

All daemons log to journald. View with:

```sh
journalctl -u btpd -f
journalctl -u btp-witness -f
journalctl -u btp-log-operator -f
```

Set log level via the service file environment:

```sh
systemctl edit btpd
# [Service]
# Environment=BTP_LOG=btpd=debug,btp=info
systemctl restart btpd
```

### Metrics

The daemons expose Prometheus-format metrics on `/metrics` (HTTP).
Scrape with:

```yaml
# prometheus.yml
scrape_configs:
  - job_name: 'btp'
    static_configs:
      - targets:
          - '127.0.0.1:4434'  # btpd
          - '127.0.0.1:8443'  # btp-log-operator
          - '127.0.0.1:9443'  # btp-witness
```

Key metrics:

- `btp_requests_total{kind,status}` — request counter
- `btp_request_duration_seconds` — latency histogram
- `btp_documents_served_total` — docs served by `btpd`
- `btp_signatures_verified_total{result}` — verify outcomes
- `btp_log_tree_size` — operator's tree size
- `btp_witness_cosigns_total` — witness signing count

### Health checks

```sh
curl -fsS http://127.0.0.1:4434/health
# {"status":"ok","version":"0.5-hardened","uptime_s":86400}
```

---

## Backup

### What to back up

| Path | Frequency | Critical? |
|---|---|---|
| `/etc/btpd/host_key.bin` | once at provision | **YES** |
| `/etc/btp-witness/key.bin` | once at provision | **YES** |
| `/etc/btp-log/key.bin` | once at provision | **YES** |
| `/var/lib/btp-log/tree/` | daily | YES |
| `/var/lib/btp-log/sths/` | daily | YES |
| `/var/lib/btp-witness/cosigns/` | daily | recommended |
| `/var/lib/btpd/*.btp` | on change | depends on origin |

### Backup procedure

```sh
# Daily cron job
DATE=$(date +%Y%m%d)
BACKUP_DIR=/srv/backups/btp/$DATE
mkdir -p "$BACKUP_DIR"

systemctl stop btp-log-operator btp-witness
tar czf "$BACKUP_DIR/btp-log.tar.gz"     -C /var/lib btp-log
tar czf "$BACKUP_DIR/btp-witness.tar.gz" -C /var/lib btp-witness
tar czf "$BACKUP_DIR/btp-keys.tar.gz"    -C /etc btpd btp-witness btp-log
systemctl start btp-log-operator btp-witness

# Encrypt with age and ship offsite
age -r age1xxx... -o "$BACKUP_DIR/btp-keys.tar.gz.age" \
    "$BACKUP_DIR/btp-keys.tar.gz"
rm "$BACKUP_DIR/btp-keys.tar.gz"

# Upload to object storage
rclone copy "$BACKUP_DIR" remote:btp-backups/
```

### Restore

```sh
systemctl stop btpd btp-witness btp-log-operator
tar xzf btp-log.tar.gz     -C /var/lib
tar xzf btp-witness.tar.gz -C /var/lib
age -d -i age-key.txt btp-keys.tar.gz.age | tar xz -C /etc
chown -R btp-log:btp-log         /var/lib/btp-log /etc/btp-log
chown -R btp-witness:btp-witness /var/lib/btp-witness /etc/btp-witness
chown -R btpd:btpd               /etc/btpd
systemctl start btpd btp-witness btp-log-operator
```

---

## Disaster recovery

### Compromised host key

If a daemon's key is compromised:

1. **Witnesses:** rotate the witness key, publish new pubkey out-of-band,
   update the trust bundle. Old cosigns remain valid; new ones use new key.
2. **Log operator:** publish a final STH stating "key rotation at tree size N",
   start a new log with a new key. Bridge clients via the operator's
   well-known URI.
3. **Origin (btpd):** publish a key-rotation document signed by the
   old key revoking it and authorizing the new key. Submit revocation
   to the transparency log. Update DNS records pointing to the origin.

### Witness split-view detection

If a client receives two STHs from the operator with the same tree
size but different roots:

1. Save both STHs and their witness cosignatures
2. Email security@operator.example.com with both
3. Publish the split-view evidence
4. Anyone holding either STH can independently verify the operator
   misbehaved

This is exactly the property witnesses provide: **detection**, not
prevention.

---

## Updating BTP

```sh
cd /opt/btp
git fetch origin
git checkout v0.6     # or whatever tag
./deploy/install.sh
```

The install script is idempotent and will rebuild, reinstall, and
restart services in-place.

For zero-downtime updates of `btpd`, use the dual-running pattern:

```sh
# Build new version separately
cargo build --release
# Move to /usr/local/bin/btpd.new
# Swap atomically:
mv /usr/local/bin/btpd /usr/local/bin/btpd.old
mv /usr/local/bin/btpd.new /usr/local/bin/btpd
systemctl reload btpd  # if btpd supports SIGHUP for re-exec
# Or:
systemctl restart btpd  # brief downtime
```

---

## Troubleshooting

### `btpd` won't start

```sh
journalctl -u btpd -n 50
# Common causes:
#   - Port 4434 in use:  ss -lntp | grep 4434
#   - /var/lib/btpd permissions:  ls -la /var/lib/btpd
#   - Trust bundle malformed:  jq . /etc/btpd/trust-bundle.json
```

### nginx 502 Bad Gateway

```sh
# btpd not listening?
ss -lntp | grep 4434
# Wrong upstream in nginx config?
grep proxy_pass /etc/nginx/sites-enabled/btp.conf
# Test directly:
curl http://127.0.0.1:4434/health
```

### Witness cosign requests failing

```sh
journalctl -u btp-witness -f
# Common causes:
#   - Operator pubkey mismatch:  recheck --known-operator
#   - Split-view detected:  GOOD — investigate operator
#   - Clock skew:  ntpq -p
```

### Verification failures on the client

```sh
btpctl doc verify suspect.btp
# Exit 2 = signature failure
# Inspect:
btpctl doc show suspect.btp
# Compare author key to expected:
cat /etc/btpd/trust-bundle.json | jq '.origins["btp.example.com"]'
```

---

## Performance tuning

### nginx

```nginx
worker_processes auto;
worker_rlimit_nofile 65536;
events {
    worker_connections 4096;
    multi_accept on;
    use epoll;
}
```

### btpd

For high-traffic sites, increase the connection cap:

```ini
# /etc/systemd/system/btpd.service.d/override.conf
[Service]
ExecStart=
ExecStart=/usr/local/bin/btpd \
    --bind 127.0.0.1:4434 \
    --root /var/lib/btpd \
    --pq --verify-on-load \
    --max-conns 4096
LimitNOFILE=65536
TasksMax=512
```

### Linux kernel

```sh
# /etc/sysctl.d/99-btp.conf
net.core.somaxconn = 4096
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_tw_reuse = 1
fs.file-max = 200000

sysctl -p /etc/sysctl.d/99-btp.conf
```

---

## Security incident response

If you suspect compromise:

1. **Preserve evidence:** `tar czf evidence-$(date +%s).tar.gz /var/log /var/lib/btp*`
2. **Isolate:** `systemctl stop btpd btp-witness btp-log-operator nginx`
3. **Notify:** sac@securityops.co
4. **Rotate:** all keys (see "Compromised host key" above)
5. **Document:** publish a post-mortem

The transparency log makes silent compromise impossible IF witnesses
are independent and clients verify trust bundles regularly.

---

## Further reading

- `man btpd btpctl btpview btp btp-witness btp-log-operator`
- `SPEC.md` — wire-format specification
- `THREAT-MODEL.md` — adversary model
- `SECURITY-VERIFICATION.md` — verification framework
- `CHANGELOG.md` — release history
- audit-reports/*.md — six self-review reports

For commercial support, audit reports, or custom integrations:
sac@securityops.co.

---

*In Code We Trust — but verify, formally, with experts and independent
witnesses.*
