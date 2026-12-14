#!/usr/bin/env bash
set -euo pipefail

docker rm -f karon-ibm-z-s390x karon-zosmf-sim >/dev/null 2>&1 || true
docker network rm karon-mf-net >/dev/null 2>&1 || true
echo "==> Stopped IBM Z Mainframe Lab."
