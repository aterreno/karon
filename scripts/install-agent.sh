#!/bin/sh
# Karon Agent Installer for Legacy & Modern Linux (RHEL 6/7/8/9, CentOS 7, Ubuntu 18.04+, Debian, Alpine)
# Zero dependencies: downloads a single static CGO_ENABLED=0 binary from GitHub Releases.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/aterreno/karon/main/scripts/install-agent.sh | \
#     sudo KARON_SERVER_URL="https://karon.internal:8080" KARON_APP_NAME="warehouse-erp" KARON_ENV="prod" sh
#
# Optional env vars:
#   KARON_VERSION    - Release tag (default: latest)
#   KARON_SERVER_URL - Central karon-server URL (default: http://localhost:8080)
#   KARON_API_KEY    - Optional Bearer token for snapshot submission
#   KARON_APP_NAME   - Application name (default: hostname)
#   KARON_ENV        - Environment: prod, staging, uat, dev (default: prod)
#   KARON_TEAM       - Owning team (default: platform)
#   KARON_INTERVAL   - Scan interval in daemon mode (default: 300s)
#   KARON_MODE       - auto | systemd | cron | binary-only (default: auto)

set -eu

REPO="aterreno/karon"
VERSION="${KARON_VERSION:-latest}"
SERVER_URL="${KARON_SERVER_URL:-http://localhost:8080}"
API_KEY="${KARON_API_KEY:-}"
HOSTNAME_VAL="$(hostname 2>/dev/null || echo unknown-host)"
APP_NAME="${KARON_APP_NAME:-$HOSTNAME_VAL}"
ENV_NAME="${KARON_ENV:-prod}"
TEAM_NAME="${KARON_TEAM:-platform}"
INTERVAL="${KARON_INTERVAL:-300s}"
MODE="${KARON_MODE:-auto}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
if [ "$OS" != "linux" ]; then
  echo "ERROR: install-agent.sh targets Linux hosts (detected: $OS)." >&2
  exit 1
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  s390x) ARCH="s390x" ;;
  ppc64le) ARCH="ppc64le" ;;
  *)
    echo "ERROR: Unsupported architecture: $ARCH_RAW" >&2
    exit 1
    ;;
esac

if [ "$VERSION" = "latest" ]; then
  BIN_URL="https://github.com/${REPO}/releases/latest/download/karon-agent-linux-${ARCH}"
else
  BIN_URL="https://github.com/${REPO}/releases/download/${VERSION}/karon-agent-linux-${ARCH}"
fi

echo "==> Installing karon-agent (${VERSION}, linux/${ARCH})..."
TMP_BIN="$(mktemp)"
trap 'rm -f "$TMP_BIN"' EXIT

if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$BIN_URL" -o "$TMP_BIN"
elif command -v wget >/dev/null 2>&1; then
  wget -qO "$TMP_BIN" "$BIN_URL"
else
  echo "ERROR: Neither curl nor wget found." >&2
  exit 1
fi

mkdir -p /usr/local/bin /etc/karon
install -m 0755 "$TMP_BIN" /usr/local/bin/karon-agent

if [ ! -f /etc/karon/agent.yaml ]; then
  cat >/etc/karon/agent.yaml <<EOF
agent_id: "karon-${HOSTNAME_VAL}"
server_url: "${SERVER_URL}"
$( [ -n "$API_KEY" ] && printf 'api_key: "%s"\n' "$API_KEY" )
interval: ${INTERVAL}

app:
  name: "${APP_NAME}"
  environment: "${ENV_NAME}"
  team: "${TEAM_NAME}"
  criticality: "tier-2"

scan:
  scan_os_packages: true
  scan_served_dirs: true
  scan_tls_certs: true
  use_syft: true
EOF
  chmod 0640 /etc/karon/agent.yaml
  echo "==> Wrote /etc/karon/agent.yaml"
else
  echo "==> Keeping existing /etc/karon/agent.yaml"
fi

if [ "$MODE" = "auto" ]; then
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    MODE="systemd"
  else
    MODE="cron"
  fi
fi

case "$MODE" in
  systemd)
    # Create dedicated unprivileged karon user where useradd is available
    RUN_USER="root"
    CAP_LINES=""
    if command -v useradd >/dev/null 2>&1; then
      if ! id -u karon >/dev/null 2>&1; then
        useradd --system --no-create-home --shell /sbin/nologin karon 2>/dev/null || true
      fi
      if id -u karon >/dev/null 2>&1; then
        chown root:karon /etc/karon /etc/karon/agent.yaml 2>/dev/null || true
        chmod 0750 /etc/karon 2>/dev/null || true
        chmod 0640 /etc/karon/agent.yaml 2>/dev/null || true
        RUN_USER="karon"
        CAP_LINES="AmbientCapabilities=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH"
      fi
    fi

    cat >/etc/systemd/system/karon-agent.service <<EOF
[Unit]
Description=Karon Runtime & SBOM Discovery Agent (Read-Only)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/karon-agent --config /etc/karon/agent.yaml
Restart=always
RestartSec=15
User=${RUN_USER}
${CAP_LINES}
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true
StateDirectory=karon
Nice=19
IOSchedulingClass=idle
CPUQuota=10%
MemoryHigh=96M
MemoryMax=128M

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now karon-agent
    echo "==> Started hardened karon-agent systemd service (user=${RUN_USER}, CPUQuota=10%, MemoryMax=128M)"
    ;;
  cron)
    mkdir -p /etc/cron.d
    cat >/etc/cron.d/karon-agent <<'EOF'
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

*/15 * * * * root /usr/local/bin/karon-agent --config /etc/karon/agent.yaml --once >/var/log/karon-agent.log 2>&1
EOF
    chmod 0644 /etc/cron.d/karon-agent
    echo "==> Installed zero-daemon cron job at /etc/cron.d/karon-agent (runs every 15m)"
    echo "==> Running initial scan now..."
    /usr/local/bin/karon-agent --config /etc/karon/agent.yaml --once || true
    ;;
  binary-only)
    echo "==> Installed binary at /usr/local/bin/karon-agent (run manually with --once or --dry-run)"
    ;;
  *)
    echo "ERROR: Unknown KARON_MODE=$MODE (use auto, systemd, cron, or binary-only)" >&2
    exit 1
    ;;
esac

echo "==> Done! Karon agent is reporting to ${SERVER_URL}"
