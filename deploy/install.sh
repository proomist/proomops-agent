#!/usr/bin/env bash
set -euo pipefail

# Proomops Agent kurulum betigi (06 D-35, 08 §7.4)
# Kullanim: curl -fsSL https://get.proomops.com/install.sh -o install.sh && less install.sh && sudo bash install.sh <TOKEN>

TOKEN="${1:-}"
BASE_URL="${PROOMOPS_DOWNLOAD_URL:-https://get.proomops.com}"
BIN_PATH="/usr/local/bin/proomops-agent"
CONF_DIR="/etc/proomops-agent"
STATE_DIR="/var/lib/proomops-agent"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Hata: root yetkisi gerekir (sudo ile calistirin)." >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "Desteklenmeyen mimari: $ARCH" >&2; exit 1 ;;
esac

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

ART="proomops-agent-linux-${GOARCH}"
curl -fsSL "${BASE_URL}/${ART}" -o "${TMP_DIR}/${ART}"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"

(cd "$TMP_DIR" && grep " ${ART}\$" SHA256SUMS | sha256sum -c -)

if ! id -u proomops-agent >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin proomops-agent
fi

install -d -m 0750 -o root -g proomops-agent "$CONF_DIR"
install -d -m 0700 -o proomops-agent -g proomops-agent "$STATE_DIR"
install -m 0755 -o root -g root "${TMP_DIR}/${ART}" "$BIN_PATH"

if [[ ! -f "${CONF_DIR}/actions.yaml" ]]; then
  curl -fsSL "${BASE_URL}/actions.example.yaml" -o "${CONF_DIR}/actions.yaml"
  chown root:proomops-agent "${CONF_DIR}/actions.yaml"
  chmod 0640 "${CONF_DIR}/actions.yaml"
fi

if [[ -n "$TOKEN" ]]; then
  printf '%s' "$TOKEN" | sudo -u proomops-agent "$BIN_PATH" enroll --stdin
fi

curl -fsSL "${BASE_URL}/proomops-agent.service" -o /etc/systemd/system/proomops-agent.service
systemctl daemon-reload
systemctl enable --now proomops-agent
echo "proomops-agent kuruldu ve baslatildi."
