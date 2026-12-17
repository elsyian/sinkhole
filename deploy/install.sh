#!/usr/bin/env bash
# Install sinkhole as a systemd service on a Raspberry Pi (Raspberry Pi OS / Debian / Ubuntu).
#
#   git clone https://github.com/elsyian/sinkhole && cd sinkhole
#   sudo ./deploy/install.sh
#
# Layout:
#   /opt/sinkhole/venv            Python virtualenv with sinkhole installed
#   /etc/sinkhole/sinkhole.toml   config (kept if it already exists)
#   /etc/sinkhole/blocklists/     sample + category lists
#   /var/lib/sinkhole/            downloaded lists, allow/block lists, query log
#
# Re-running the script upgrades the code and keeps your config and data.
set -euo pipefail

PREFIX=/opt/sinkhole
ETC=/etc/sinkhole
DATA=/var/lib/sinkhole
SVC_USER=sinkhole

info() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root: sudo $0"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ -f "$REPO/pyproject.toml" ]] || die "run this from a sinkhole checkout"

info "checking Python"
command -v python3 >/dev/null || { apt-get update -q && apt-get install -y -q python3; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || die "Python 3.10+ required"
python3 -c 'import venv, ensurepip' 2>/dev/null || { apt-get update -q && apt-get install -y -q python3-venv; }

info "creating service user '$SVC_USER'"
if ! id -u "$SVC_USER" >/dev/null 2>&1; then
    useradd --system --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
fi

info "installing into $PREFIX/venv"
install -d -m 755 "$PREFIX"
[[ -x "$PREFIX/venv/bin/python" ]] || python3 -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install --quiet --upgrade pip
"$PREFIX/venv/bin/pip" install --quiet --upgrade "$REPO"
ln -sf "$PREFIX/venv/bin/sinkhole" /usr/local/bin/sinkhole

info "installing config and lists into $ETC"
install -d -m 755 "$ETC" "$ETC/blocklists"
install -m 644 "$REPO"/blocklists/* "$ETC/blocklists/"
if [[ -f "$ETC/sinkhole.toml" ]]; then
    warn "keeping existing $ETC/sinkhole.toml"
else
    sed -e 's#^data_dir = .*#data_dir = "/var/lib/sinkhole"#' \
        -e 's#"\.\./blocklists/#"/etc/sinkhole/blocklists/#g' \
        "$REPO/config/sinkhole.toml" > "$ETC/sinkhole.toml"
    chown root:"$SVC_USER" "$ETC/sinkhole.toml"
    chmod 640 "$ETC/sinkhole.toml"
fi
install -d -o "$SVC_USER" -g "$SVC_USER" -m 750 "$DATA"

info "downloading blocklists (sinkhole update)"
runuser -u "$SVC_USER" -- "$PREFIX/venv/bin/sinkhole" --config "$ETC/sinkhole.toml" update \
    || warn "list download failed; the sample lists still work. Retry with: sudo -u $SVC_USER sinkhole update"

info "installing weekly list refresh (/etc/cron.weekly/sinkhole-update)"
cat > /etc/cron.weekly/sinkhole-update <<EOF
#!/bin/sh
exec runuser -u $SVC_USER -- $PREFIX/venv/bin/sinkhole --config $ETC/sinkhole.toml update >/dev/null
EOF
chmod 755 /etc/cron.weekly/sinkhole-update

info "installing systemd unit"
install -m 644 "$REPO/deploy/sinkhole.service" /etc/systemd/system/sinkhole.service
systemctl daemon-reload

if command -v ss >/dev/null && ss -H -lnu 'sport = :53' 2>/dev/null | grep -q .; then
    if ! systemctl is-active --quiet sinkhole; then
        warn "something is already listening on UDP port 53:"
        ss -lnup 'sport = :53' >&2 || true
        warn "if it is systemd-resolved, see README 'Freeing port 53', then run: sudo systemctl enable --now sinkhole"
        exit 0
    fi
fi

systemctl enable --now sinkhole
systemctl restart sinkhole
sleep 1
systemctl --no-pager --lines=5 status sinkhole || true

IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
cat <<EOF

sinkhole is running.
  Test it:       sinkhole query doubleclick.net -s ${IP:-127.0.0.1}:53
  Dashboard:     http://127.0.0.1:8053/  (set [dashboard] bind in $ETC/sinkhole.toml to reach it from the LAN)
  Logs:          journalctl -u sinkhole -f
  Allow/block:   sudo -u $SVC_USER sinkhole allow example.com
Next: point your router's DHCP "DNS server" setting at ${IP:-this Pi}.
EOF
