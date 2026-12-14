#!/usr/bin/env bash
set -euo pipefail

# PreToolUse safety gate for Karon Agentic SDLC.
# Reads Antigravity PreToolUse camelCase JSON from stdin and emits decision JSON to stdout.

python3 -c '
import json, re, sys

try:
    payload = json.load(sys.stdin)
except Exception:
    print(json.dumps({"decision": "allow"}))
    sys.exit(0)

cmd = payload.get("toolCall", {}).get("args", {}).get("CommandLine", "")

blocked_patterns = [
    (r"(^|\s)rm\s+-rf\s+(/|\~|/Users|/etc|/var)(\s|$)", "Blocked destructive rm -rf against system or home path."),
    (r"git\s+push\s+.*(--force|-f)(\s|$)", "Force-pushing requires explicit manual execution by the user."),
    (r"git\s+reset\s+--hard(\s|$)", "Hard git reset requires explicit confirmation to avoid losing work."),
]

for pattern, reason in blocked_patterns:
    if re.search(pattern, cmd):
        print(json.dumps({"decision": "ask", "reason": reason}))
        sys.exit(0)

print(json.dumps({"decision": "allow"}))
'
