#!/bin/sh
# Karon Ultra-Legacy POSIX Probe (Zero Dependencies — No Go, No Python, No glibc required)
# Designed for hosts too old for modern static Go binaries:
#   - Linux kernel 2.6.x (SLES 10, openSUSE 11.1, RHEL 5/6, CentOS 5/6)
#   - IBM AIX 7.1 (and older AIX 6.1)
#
# Usage (direct on host with curl):
#   KARON_SERVER_URL="https://karon.internal:8080" KARON_APP_NAME="legacy-erp" KARON_ENV="prod" \
#     sh karon-legacy-probe.sh
#
# Usage (100% agentless over SSH — zero files installed on the legacy host!):
#   ssh readonly@sles10-box 'KARON_APP_NAME=legacy-erp KARON_ENV=prod sh -s -- --dry-run' \
#     < scripts/karon-legacy-probe.sh \
#     | curl -fsSL -X POST -H "Content-Type: application/json" --data-binary @- \
#       "https://karon.internal:8080/api/v1/snapshots"

set -eu

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
  esac
done

SERVER_URL="${KARON_SERVER_URL:-http://localhost:8080}"
API_KEY="${KARON_API_KEY:-}"
HOSTNAME_VAL="$(hostname 2>/dev/null || uname -n 2>/dev/null || echo unknown-host)"
APP_NAME="${KARON_APP_NAME:-$HOSTNAME_VAL}"
ENV_NAME="${KARON_ENV:-prod}"
TEAM_NAME="${KARON_TEAM:-legacy-ops}"
BU_NAME="${KARON_BUSINESS_UNIT:-Core Operations}"
CRIT_VAL="${KARON_CRITICALITY:-tier-2}"
MAX_PKGS="${KARON_MAX_PKGS:-400}"

json_escape() {
  # Append trailing newline for IBM AIX sed compatibility, then flatten whitespace
  printf '%s\n' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n\r\t' '   ' | sed 's/ $//'
}

redact_cmd() {
  printf '%s\n' "$1" | sed \
    -e 's|\([a-zA-Z][a-zA-Z0-9+.-]*://[^/ :@]*:\)[^/ @]*@|\1REDACTED@|g' \
    -e 's|\([pP][aA][sS][sS][wW][oO][rR][dD]=[ ]*\)[^ ]*|\1REDACTED|g' \
    -e 's|\([tT][oO][kK][eE][nN]=[ ]*\)[^ ]*|\1REDACTED|g' \
    -e 's|\([sS][eE][cC][rR][eE][tT]=[ ]*\)[^ ]*|\1REDACTED|g' \
    -e 's|\([aA][pP][iI][_-]*[kK][eE][yY]=[ ]*\)[^ ]*|\1REDACTED|g' \
    -e 's|\(--[a-zA-Z0-9_-]*\(password\|secret\|token\|api-key\) \)[^ ]*|\1REDACTED|g' \
    -e 's|\(Authorization: *[Bb][ea][ar][er][er]* \)[^ ]*|\1REDACTED|g' | tr -d '\n'
}

purl_encode_ver() {
  printf '%s\n' "$1" | sed 's/:/%3A/g; s/+/%2B/g' | tr -d '\n'
}

OS_RAW="$(uname -s 2>/dev/null | tr '[:upper:]' '[:lower:]' || echo unix)"
ARCH_RAW="$(uname -m 2>/dev/null || echo unknown)"
KERNEL_VER="$(uname -r 2>/dev/null || echo unknown)"
COLLECTED_AT="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo '2026-01-01T00:00:00Z')"

OS_NAME="$OS_RAW"
OS_VER=""
OS_DISTRO="$OS_RAW"
PLATFORM="bare-metal"

if [ "$OS_RAW" = "aix" ]; then
  OS_NAME="IBM AIX"
  OS_DISTRO="aix"
  PLATFORM="aix"
  ARCH_RAW="ppc64"
  if command -v oslevel >/dev/null 2>&1; then
    LVL="$(oslevel -s 2>/dev/null || oslevel 2>/dev/null || echo '')"
    KERNEL_VER="$LVL"
    OS_VER="$(printf '%s\n' "$LVL" | awk '{ if ($0 ~ /^[0-9][0-9][0-9][0-9]/) printf "%s.%s", substr($0,1,1), substr($0,2,1); else print $0 }')"
  fi
elif [ "$OS_RAW" = "linux" ]; then
  case "$ARCH_RAW" in
    x86_64) ARCH_RAW="amd64" ;;
    i386|i686) ARCH_RAW="386" ;;
    aarch64) ARCH_RAW="arm64" ;;
  esac
  if [ -f /etc/os-release ]; then
    OS_NAME="$(awk -F= '/^PRETTY_NAME=/{gsub(/"/,"",$2); print $2; exit}' /etc/os-release)"
    OS_VER="$(awk -F= '/^VERSION_ID=/{gsub(/"/,"",$2); print $2; exit}' /etc/os-release)"
    OS_DISTRO="$(awk -F= '/^ID=/{gsub(/"/,"",$2); print tolower($2); exit}' /etc/os-release)"
  elif [ -f /etc/SuSE-release ]; then
    FIRST_LINE="$(head -n 1 /etc/SuSE-release 2>/dev/null || echo SUSE Linux)"
    VER_NUM="$(awk -F= '/^VERSION/{gsub(/[ \t]/,"",$2); print $2; exit}' /etc/SuSE-release)"
    PL_NUM="$(awk -F= '/^PATCHLEVEL/{gsub(/[ \t]/,"",$2); print $2; exit}' /etc/SuSE-release)"
    OS_NAME="$FIRST_LINE"
    if [ -n "$PL_NUM" ] && [ "$PL_NUM" != "0" ]; then
      OS_VER="${VER_NUM}.${PL_NUM}"
    else
      OS_VER="$VER_NUM"
    fi
    case "$(printf '%s' "$FIRST_LINE" | tr '[:upper:]' '[:lower:]')" in
      *opensuse*) OS_DISTRO="opensuse" ;;
      *) OS_DISTRO="sles" ;;
    esac
  elif [ -f /etc/redhat-release ]; then
    OS_NAME="$(head -n 1 /etc/redhat-release 2>/dev/null || echo Red Hat Enterprise Linux)"
    OS_VER="$(printf '%s' "$OS_NAME" | sed 's/[^0-9.]*\([0-9][0-9.]*\).*/\1/')"
    OS_DISTRO="rhel"
  fi
  if [ -r /sys/class/dmi/id/sys_vendor ]; then
    VEND="$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null | tr '[:upper:]' '[:lower:]')"
    case "$VEND" in
      *vmware*) PLATFORM="vmware" ;;
      *kvm*|*qemu*|*xen*) PLATFORM="vm" ;;
    esac
  fi
fi

# Collect running application processes via POSIX ps -eo (immune to 2-token STIME column shifts on >24h processes)
PROCS_JSON=""
PROC_SEP=""
TMP_PS="$(mktemp 2>/dev/null || echo "/tmp/karon-ps-$$")"
TMP_PKGS=""
trap 'rm -f "$TMP_PS" "$TMP_PKGS"' EXIT

if command -v ps >/dev/null 2>&1; then
  ps -eo user=,pid=,ppid=,args= 2>/dev/null > "$TMP_PS" || ps -ef 2>/dev/null | awk 'NR>1 {cmd=""; for(i=8;i<=NF;i++) cmd=cmd (i>8?" ":"") $i; print $1, $2, $3, cmd}' > "$TMP_PS" || true
elif [ "$OS_RAW" = "linux" ] && [ -d /proc ]; then
  for pdir in /proc/[0-9]*; do
    [ -r "$pdir/cmdline" ] || continue
    pid_num="${pdir#/proc/}"
    cmd_str="$(tr '\000' ' ' < "$pdir/cmdline" 2>/dev/null | sed 's/ *$//' || true)"
    [ -n "$cmd_str" ] || continue
    printf 'root %s 1 %s\n' "$pid_num" "$cmd_str" >> "$TMP_PS"
  done
fi

while IFS= read -r line; do
  # Skip header and self
  case "$line" in
    UID*|USER*|*karon-legacy-probe*) continue ;;
  esac
  P_USER="$(printf '%s\n' "$line" | awk '{print $1}')"
  P_PID="$(printf '%s\n' "$line" | awk '{print $2}')"
  P_PPID="$(printf '%s\n' "$line" | awk '{print $3}')"
  P_CMD="$(printf '%s\n' "$line" | awk '{for(i=4;i<=NF;i++) printf "%s%s",$i,(i<NF?" ":"")}')"
  case "$P_PID" in
    ''|*[!0-9]*) continue ;;
  esac

  CMD_LC="$(printf '%s' "$P_CMD" | tr '[:upper:]' '[:lower:]')"
  RT=""
  FW=""
  case "$CMD_LC" in
    *java*) RT="java" ;;
    *node\ *|*/node\ *) RT="nodejs" ;;
    *python*) RT="python" ;;
    *php*) RT="php" ;;
    *ruby*) RT="ruby" ;;
    *nginx*) RT="nginx" ;;
    *httpd*|*apache2*) RT="apache" ;;
    *postgres*) RT="postgres" ;;
    *mysqld*) RT="mysql" ;;
    *cobrun*|*rts64*|*rts32*|*casstart*|*cobcrun*) RT="cobol"; FW="COBOL Runtime" ;;
    *db2sysc*) RT="db2"; FW="IBM Db2" ;;
    *tnslsnr*|*ora_pmon*) RT="oracle-db"; FW="Oracle Database" ;;
    *) continue ;;
  esac

  CWD_VAL=""
  if [ "$OS_RAW" = "linux" ] && [ -L "/proc/${P_PID}/cwd" ]; then
    CWD_VAL="$(readlink "/proc/${P_PID}/cwd" 2>/dev/null || true)"
  elif [ "$OS_RAW" = "aix" ] && command -v procwdx >/dev/null 2>&1; then
    CWD_VAL="$(procwdx "$P_PID" 2>/dev/null | awk '{print $2}' | sed 's:/*$::')"
  fi

  P_EXE="$(printf '%s\n' "$P_CMD" | awk '{print $1}')"
  P_NAME="$(printf '%s\n' "$P_EXE" | sed 's:.*/::')"
  RT_VER=""
  # Only execute version probes for binaries in immutable trusted system directories (prevents local privilege escalation)
  RESOLVED_EXE=""
  if [ -n "$P_EXE" ]; then
    RESOLVED_EXE="$(command -v "$P_EXE" 2>/dev/null || true)"
  fi
  case "$RESOLVED_EXE" in
    /usr/bin/*|/bin/*|/usr/sbin/*|/usr/local/bin/*|/usr/opt/*|/opt/freeware/*|/usr/java*)
      case "$RT" in
        python) RT_VER="$("$RESOLVED_EXE" --version 2>&1 | sed -n 's/^Python \([0-9][0-9.]*\).*/\1/p' | head -n 1 || true)" ;;
        nodejs) RT_VER="$("$RESOLVED_EXE" -v 2>&1 | sed -n 's/^v\([0-9][0-9.]*\).*/\1/p' | head -n 1 || true)" ;;
        java)   RT_VER="$("$RESOLVED_EXE" -version 2>&1 | sed -n 's/.*version "\([^"]*\)".*/\1/p' | head -n 1 || true)" ;;
        php)    RT_VER="$("$RESOLVED_EXE" -v 2>&1 | sed -n 's/^PHP \([0-9][0-9.]*\).*/\1/p' | head -n 1 || true)" ;;
        ruby)   RT_VER="$("$RESOLVED_EXE" -v 2>&1 | sed -n 's/^ruby \([0-9][0-9.]*\).*/\1/p' | head -n 1 || true)" ;;
        nginx)  RT_VER="$("$RESOLVED_EXE" -v 2>&1 | sed -n 's/.*nginx\/\([0-9][0-9.]*\).*/\1/p' | head -n 1 || true)" ;;
      esac
      ;;
  esac

  SAFE_CMD="$(redact_cmd "$(printf '%s' "$P_CMD" | cut -c1-400)")"
  E_USER="$(json_escape "$P_USER")"
  E_NAME="$(json_escape "$P_NAME")"
  E_CMD="$(json_escape "$SAFE_CMD")"
  E_CWD="$(json_escape "$CWD_VAL")"
  E_FW="$(json_escape "$FW")"
  E_RTVER="$(json_escape "$RT_VER")"

  PROCS_JSON="${PROCS_JSON}${PROC_SEP}{\"pid\":${P_PID},\"ppid\":${P_PPID:-1},\"user\":\"${E_USER}\",\"name\":\"${E_NAME}\",\"cmdline\":\"${E_CMD}\",\"cwd\":\"${E_CWD}\",\"served_dir\":\"${E_CWD}\",\"runtime\":\"${RT}\",\"runtime_version\":\"${E_RTVER}\",\"framework\":\"${E_FW}\",\"app_name\":\"$(json_escape "$APP_NAME")\"}"
  PROC_SEP=","
done < "$TMP_PS"

# Collect OS packages (rpm on legacy Linux, lslpp on AIX) into CycloneDX 1.5 components
COMPS_JSON=""
COMP_SEP=""
PKG_COUNT=0

if [ "$OS_RAW" = "aix" ] && command -v lslpp >/dev/null 2>&1; then
  TMP_PKGS="$(mktemp 2>/dev/null || echo "/tmp/karon-pkgs-$$")"
  lslpp -Lc 2>/dev/null | awk -F: '!/^#/ && NF>=3 {print $2 "\t" $3}' | head -n "$MAX_PKGS" > "$TMP_PKGS" || true
  while IFS="$(printf '\t')" read -r P_N P_V; do
    [ -z "$P_N" ] && continue
    E_N="$(json_escape "$P_N")"
    E_V="$(json_escape "$P_V")"
    PURL="pkg:generic/aix/${E_N}@${E_V}"
    COMPS_JSON="${COMPS_JSON}${COMP_SEP}{\"bom-ref\":\"${PURL}\",\"type\":\"operating-system\",\"name\":\"${E_N}\",\"version\":\"${E_V}\",\"purl\":\"${PURL}\",\"properties\":[{\"name\":\"karon:ecosystem\",\"value\":\"IBM-AIX-LPP\"},{\"name\":\"karon:scanner\",\"value\":\"legacy-probe-lslpp\"}]}"
    COMP_SEP=","
    PKG_COUNT=$((PKG_COUNT + 1))
  done < "$TMP_PKGS"
  rm -f "$TMP_PKGS"
elif command -v rpm >/dev/null 2>&1; then
  TMP_PKGS="$(mktemp 2>/dev/null || echo "/tmp/karon-pkgs-$$")"
  rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n' 2>/dev/null | head -n "$MAX_PKGS" > "$TMP_PKGS" || true
  while IFS="$(printf '\t')" read -r P_N P_V; do
    [ -z "$P_N" ] && continue
    E_N="$(json_escape "$P_N")"
    E_V="$(json_escape "$P_V")"
    PURL="pkg:rpm/${OS_DISTRO}/${E_N}@$(purl_encode_ver "$E_V")"
    COMPS_JSON="${COMPS_JSON}${COMP_SEP}{\"bom-ref\":\"${PURL}\",\"type\":\"operating-system\",\"name\":\"${E_N}\",\"version\":\"${E_V}\",\"purl\":\"${PURL}\",\"properties\":[{\"name\":\"karon:ecosystem\",\"value\":\"RPM\"},{\"name\":\"karon:scanner\",\"value\":\"legacy-probe-rpm\"}]}"
    COMP_SEP=","
    PKG_COUNT=$((PKG_COUNT + 1))
  done < "$TMP_PKGS"
  rm -f "$TMP_PKGS"
elif command -v dpkg-query >/dev/null 2>&1; then
  TMP_PKGS="$(mktemp 2>/dev/null || echo "/tmp/karon-pkgs-$$")"
  dpkg-query -W -f='${Package}\t${Version}\n' 2>/dev/null | head -n "$MAX_PKGS" > "$TMP_PKGS" || true
  while IFS="$(printf '\t')" read -r P_N P_V; do
    [ -z "$P_N" ] && continue
    E_N="$(json_escape "$P_N")"
    E_V="$(json_escape "$P_V")"
    PURL="pkg:deb/${OS_DISTRO}/${E_N}@$(purl_encode_ver "$E_V")"
    COMPS_JSON="${COMPS_JSON}${COMP_SEP}{\"bom-ref\":\"${PURL}\",\"type\":\"operating-system\",\"name\":\"${E_N}\",\"version\":\"${E_V}\",\"purl\":\"${PURL}\",\"properties\":[{\"name\":\"karon:ecosystem\",\"value\":\"Debian\"},{\"name\":\"karon:scanner\",\"value\":\"legacy-probe-dpkg\"}]}"
    COMP_SEP=","
    PKG_COUNT=$((PKG_COUNT + 1))
  done < "$TMP_PKGS"
  rm -f "$TMP_PKGS"
fi

PAYLOAD="$(cat <<EOF
{
  "schema_version": "1.0",
  "agent_id": "karon-legacy-$(json_escape "$HOSTNAME_VAL")",
  "agent_version": "1.1.0-posix",
  "collected_at": "${COLLECTED_AT}",
  "app": {
    "name": "$(json_escape "$APP_NAME")",
    "environment": "$(json_escape "$ENV_NAME")",
    "team": "$(json_escape "$TEAM_NAME")",
    "business_unit": "$(json_escape "$BU_NAME")",
    "criticality": "$(json_escape "$CRIT_VAL")"
  },
  "host": {
    "hostname": "$(json_escape "$HOSTNAME_VAL")",
    "machine_id": "legacy-$(json_escape "$HOSTNAME_VAL")",
    "os": "$(json_escape "$OS_RAW")",
    "os_name": "$(json_escape "$OS_NAME")",
    "os_version": "$(json_escape "$OS_VER")",
    "os_distro": "$(json_escape "$OS_DISTRO")",
    "kernel_version": "$(json_escape "$KERNEL_VER")",
    "arch": "$(json_escape "$ARCH_RAW")",
    "platform": "$(json_escape "$PLATFORM")"
  },
  "processes": [${PROCS_JSON}],
  "sbom": {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "components": [${COMPS_JSON}]
  },
  "scanner": {
    "syft_available": false,
    "syft_version": "posix-legacy-probe",
    "duration_ms": 0
  }
}
EOF
)"

if [ "$DRY_RUN" -eq 1 ]; then
  printf '%s\n' "$PAYLOAD"
  exit 0
fi

TARGET="${SERVER_URL%/}/api/v1/snapshots"
if command -v curl >/dev/null 2>&1; then
  if [ -n "$API_KEY" ]; then
    printf '%s' "$PAYLOAD" | curl -fsSL -X POST \
      -H "Content-Type: application/json" \
      -H "Authorization: Bearer ${API_KEY}" \
      --data-binary @- "$TARGET"
  else
    printf '%s' "$PAYLOAD" | curl -fsSL -X POST \
      -H "Content-Type: application/json" \
      --data-binary @- "$TARGET"
  fi
  echo ""
else
  echo "ERROR: curl not found on host. Run with --dry-run over SSH and pipe to curl on a modern collector host." >&2
  exit 1
fi
