#!/usr/bin/env bash
set -euo pipefail

# 1-Command Linux Host Installer for OpenH2C Home Personal Cloud (`h2c-homed` + systemd)
DOMAIN="${H2C_HOME_DOMAIN:-#my-home}"
MODE="${H2C_PLATFORM_MODE:-homelab}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
    echo "Run with sudo: sudo H2C_HOME_DOMAIN='#my-home' bash ${SCRIPT_DIR}/install.sh" >&2
    exit 1
fi

if ! id -u h2c >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/h2c-homed --shell /usr/sbin/nologin h2c
fi

mkdir -p /etc/h2c /var/lib/h2c-homed
chown -R h2c:h2c /etc/h2c /var/lib/h2c-homed
chmod 0750 /etc/h2c /var/lib/h2c-homed

if [[ -x "${SCRIPT_DIR}/../target/release/h2c-homed" ]]; then
    install -m 0755 "${SCRIPT_DIR}/../target/release/h2c-homed" /usr/local/bin/h2c-homed
elif command -v h2c-homed >/dev/null 2>&1; then
    install -m 0755 "$(command -v h2c-homed)" /usr/local/bin/h2c-homed
else
    echo "h2c-homed binary not found; build with 'cargo build --release -p h2c-homed' or 'cargo install h2c-homed' first." >&2
    exit 1
fi

if [[ ! -f /etc/h2c/h2c-homed.env ]]; then
    cat > /etc/h2c/h2c-homed.env <<EOF
H2C_HOME_DOMAIN=${DOMAIN}
H2C_PLATFORM_MODE=${MODE}
EOF
    chown h2c:h2c /etc/h2c/h2c-homed.env
    chmod 0640 /etc/h2c/h2c-homed.env
fi

install -m 0644 "${SCRIPT_DIR}/systemd/h2c-homed.service" /etc/systemd/system/h2c-homed.service
systemctl daemon-reload
systemctl enable --now h2c-homed.service

echo "[ok] h2c-homed installed and active — open http://localhost:9801 to complete first-boot setup!"
