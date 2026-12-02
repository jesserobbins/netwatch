#!/bin/sh
# Run the netwatch loop once, keep the JSON, and print a digest a person or a reviewer
# agent can act on. Read-only: it never previews and never applies.
set -eu

BIN="${NETWATCH_BIN:-netwatch}"
DIR="${NETWATCH_DIGEST_DIR:-$HOME/.local/state/netwatch/digest}"
mkdir -p "$DIR"

stamp=$(date -u +%Y%m%dT%H%M%SZ)
json="$DIR/$stamp.json"
err="$DIR/$stamp.err"

status=0
"$BIN" --json check >"$json" 2>"$err" || status=$?
ln -sf "$json" "$DIR/latest.json"

python3 - "$json" "$status" <<'PY'
import json
import sys

path, status = sys.argv[1], int(sys.argv[2])
try:
    rows = json.load(open(path))
except (OSError, ValueError) as exc:
    print("digest: unreadable report (%s)" % exc)
    print("digest: see %s" % path)
    sys.exit(0)

print("netwatch digest: %s" % ("incomplete" if status else "complete"))
for row in rows if isinstance(rows, list) else [rows]:
    target = (row.get("target") or {}).get("name", "?")
    report = row.get("report") or {}
    findings = report.get("findings") or []
    affected = {f.get("package") for f in findings if f.get("state") == "affected"}
    review = {f.get("package") for f in findings if f.get("state") == "unknown"}
    updates = report.get("updates") or []
    print("  %s: %d affected, %d to review, %d updates" % (target, len(affected), len(review), len(updates)))
    if row.get("error"):
        print("    error: %s" % row["error"])
    if not report.get("advisory_check_ok", True):
        print("    advisory check incomplete: earlier findings retained")
    if affected or review or updates:
        print("    plan: netwatch preview %s" % target)
        print("    detail: netwatch --json status %s --all" % target)
PY

if [ -s "$err" ]; then
    echo "digest: notes on stderr:"
    sed 's/^/  /' "$err"
fi
exit "$status"
