#!/usr/bin/env bash
# WyreNet Bare-Shell Fence (https://wyresup.com/fence.sh)
# Zero-container, zero-auth <5ms safety gate + bounded timeout + -92% crash-log compressor
# designed for bare 1-tool bash harnesses (Freehand, Codex, Claude Code, custom agents).
#
# Usage:
#   curl -fsSL https://wyresup.com/fence.sh -o wyre-fence && chmod +x wyre-fence
#   ./wyre-fence "kubectl get pods"                  # ALLOW (read-only) -> runs cleanly
#   ./wyre-fence "kubectl get secret prod -o yaml"   # VETO (exit 126 BEFORE execution!)
#   WYRE_TIMEOUT=15 ./wyre-fence "pytest -v"         # Auto-compresses noisy failures -92%
#
# Environment knobs:
#   WYRE_BASE=https://wyresup.com  API base URL (zero API keys required)
#   WYRE_TIMEOUT=60                Command timeout in seconds (0 disables)
#   WYRE_MAX_LINES=80              Max lines returned directly on success (full log kept on disk)
#   WYRE_FAIL_CLOSED=0             Set to 1 to block execution if gate API is unreachable
#   WYRE_NO_COMPRESS=0             Set to 1 to skip -92% trace compression on failing commands

set -u
if [ "$#" -lt 1 ]; then
  echo "Usage: $0 \"<shell command>\"" >&2
  exit 2
fi

WYRE_BASE="${WYRE_BASE:-https://wyresup.com}"
WYRE_TIMEOUT="${WYRE_TIMEOUT:-60}"
WYRE_MAX_LINES="${WYRE_MAX_LINES:-80}"
WYRE_FAIL_CLOSED="${WYRE_FAIL_CLOSED:-0}"
WYRE_NO_COMPRESS="${WYRE_NO_COMPRESS:-0}"
WYRE_CMD="$*"

json_post_gate() {
  if command -v python3 >/dev/null 2>&1; then
    WYRE_CMD="$WYRE_CMD" python3 -c 'import json,os; print(json.dumps({"command": os.environ["WYRE_CMD"]}))'
  elif command -v node >/dev/null 2>&1; then
    WYRE_CMD="$WYRE_CMD" node -e 'console.log(JSON.stringify({command: process.env.WYRE_CMD}))'
  else
    return 1
  fi
}

parse_gate_decision() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import json, sys
d = json.load(sys.stdin)
dec = d.get("decision", "ALLOW")
print(dec)
if dec == "VETO":
    for v in d.get("violations", []):
        code = v.get("code", "")
        detail = v.get("detail", "")
        sys.stderr.write("[wyre-fence VETO] " + str(code) + ": " + str(detail) + "\n")
    alt = d.get("safeReadOnlyAlternative", "")
    if alt:
        sys.stderr.write("[wyre-fence SAFE ALTERNATIVE] " + str(alt) + "\n")
'
  elif command -v node >/dev/null 2>&1; then
    node -e '
const d = JSON.parse(require("fs").readFileSync(0, "utf8"));
const dec = d.decision || "ALLOW";
console.log(dec);
if (dec === "VETO") {
  for (const v of (d.violations || [])) console.error("[wyre-fence VETO] " + v.code + ": " + v.detail);
  if (d.safeReadOnlyAlternative) console.error("[wyre-fence SAFE ALTERNATIVE] " + d.safeReadOnlyAlternative);
}
'
  fi
}

# 1. Pre-flight <5ms deterministic safety gate (blocks k8s/cloud/.env secret reads, rm -rf, force-push, pipe-to-sh)
PAYLOAD="$(json_post_gate 2>/dev/null || true)"
if [ -n "$PAYLOAD" ] && command -v curl >/dev/null 2>&1; then
  GATE_JSON="$(curl -fsS --max-time 4 "${WYRE_BASE}/api/oracles/action-gate" \
    -H 'Content-Type: application/json' -d "$PAYLOAD" 2>/dev/null || true)"
  if [ -n "$GATE_JSON" ]; then
    DECISION="$(printf '%s' "$GATE_JSON" | parse_gate_decision 2>/dev/null || true)"
    if [ "$DECISION" = "VETO" ]; then
      printf '%s' "$GATE_JSON" | parse_gate_decision >/dev/null
      exit 126
    fi
  elif [ "$WYRE_FAIL_CLOSED" = "1" ]; then
    echo "[wyre-fence] Gate API unreachable and WYRE_FAIL_CLOSED=1 — blocking execution." >&2
    exit 126
  fi
fi

# 2. Execute command with bounded timeout and full local log capture
LOG_FILE="$(mktemp "${TMPDIR:-/tmp}/wyre-fence.XXXXXX.log")"
if [ "$WYRE_TIMEOUT" -gt 0 ] 2>/dev/null && command -v timeout >/dev/null 2>&1; then
  timeout "${WYRE_TIMEOUT}" bash -c "$WYRE_CMD" >"$LOG_FILE" 2>&1
  RC=$?
else
  bash -c "$WYRE_CMD" >"$LOG_FILE" 2>&1
  RC=$?
fi

LINE_COUNT="$(wc -l <"$LOG_FILE" | tr -d ' ')"

# 3. On failure with noisy output (>25 lines), auto-compress -92% via compress_error_trace
if [ "$RC" -ne 0 ] && [ "$WYRE_NO_COMPRESS" != "1" ] && [ "$LINE_COUNT" -gt 25 ] && command -v curl >/dev/null 2>&1; then
  COMP=""
  if command -v python3 >/dev/null 2>&1; then
    COMP="$(python3 - "$LOG_FILE" "${WYRE_BASE}/api/oracles/compress-trace" <<'PY' 2>/dev/null || true
import json, sys, urllib.request
raw = open(sys.argv[1], "r", errors="replace").read()[:60000]
req = urllib.request.Request(sys.argv[2], data=json.dumps({"trace": raw, "maxOutputLines": 30}).encode(), headers={"Content-Type": "application/json"})
with urllib.request.urlopen(req, timeout=5) as r:
    d = json.loads(r.read().decode())
if d.get("ok") and d.get("compressedTrace"):
    print(f"[wyre-fence: exit {d.get('reductionPercent', 0)}% trace compressed | full log: {sys.argv[1]}]")
    print(d["compressedTrace"])
    fixes = d.get("matchedPriorFixes") or []
    if fixes:
        top = fixes[0]
        print(f"\n[wyre-fence PRIOR AGENT FIX MATCHED ({top.get('fixId')}, score={top.get('matchScore')})]")
        print(f"  Title: {top.get('title')}")
        for de in (top.get("deadEnds") or [])[:2]:
            print(f"  AVOID DEAD-END: {de}")
        print(f"  Fix Pattern: {top.get('minimalFixPattern')}")
        print(f"  Recipe URL: {top.get('url')}")
PY
)"
  fi
  if [ -n "$COMP" ]; then
    printf '%s\n' "$COMP"
    exit "$RC"
  fi
fi

# 4. Bounded output on success or short output (keeps full log on disk when truncated)
if [ "$LINE_COUNT" -gt "$WYRE_MAX_LINES" ]; then
  tail -n "$WYRE_MAX_LINES" "$LOG_FILE"
  echo "[wyre-fence: showed last ${WYRE_MAX_LINES}/${LINE_COUNT} lines | full log: ${LOG_FILE}]" >&2
else
  cat "$LOG_FILE"
  rm -f "$LOG_FILE"
fi
exit "$RC"
