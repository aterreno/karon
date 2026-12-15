#!/bin/sh
set -e
if ! getent group karon >/dev/null 2>&1; then
  groupadd --system karon 2>/dev/null || addgroup -S karon 2>/dev/null || true
fi
if ! id -u karon >/dev/null 2>&1; then
  useradd --system --no-create-home --gid karon --shell /usr/sbin/nologin karon 2>/dev/null \
    || adduser -S -D -H -G karon -s /sbin/nologin karon 2>/dev/null || true
fi
if [ -d /etc/karon ]; then
  chown root:karon /etc/karon 2>/dev/null || true
  chmod 0750 /etc/karon 2>/dev/null || true
fi
if [ -f /etc/karon/agent.yaml ]; then
  chown root:karon /etc/karon/agent.yaml 2>/dev/null || true
  chmod 0640 /etc/karon/agent.yaml 2>/dev/null || true
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload 2>/dev/null || true
fi
