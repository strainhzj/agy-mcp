#!/bin/bash
# W1 generation transaction for the local pi deployment.
#
# Modes:
#   --fresh-state            archive job state, rotate the workspace epoch and
#                            restart with the same instance id
#   --downgrade-to-readonly  archive job state, rotate the epoch, lower the
#                            access ceiling and restart without opsd
#
# The transaction set is backed up before mutation. Any failure restores the
# complete previous generation. --fail-at N is an oracle hook: it fails after
# checkpoint N so W0-6c can prove every boundary rolls back.
set -euo pipefail

REPO=${REPO:-/srv/workspaces/agy-mcp}
W=${W1_ROOT:-$REPO/run/pi-review}
UNIT=${W1_UNIT:-agy-mcp-pi@pi-review}
OPS_UNIT=${W1_OPS_UNIT:-agy-opsd@pi-review}
MODE=
FAIL_AT=0

die() { echo "w1-generation: $*" >&2; exit 1; }

while [ "$#" -gt 0 ]; do
    case "$1" in
        --fresh-state) MODE=fresh; shift ;;
        --downgrade-to-readonly) MODE=downgrade; shift ;;
        --fail-at) [ "$#" -ge 2 ] || die "--fail-at needs a checkpoint"; FAIL_AT=$2; shift 2 ;;
        -h|--help)
            echo "usage: $0 (--fresh-state | --downgrade-to-readonly) [--fail-at N]"
            echo "environment: REPO, W1_ROOT, W1_UNIT, W1_OPS_UNIT"
            exit 0 ;;
        *) die "unknown argument $1" ;;
    esac
done
[ -n "$MODE" ] || die "choose --fresh-state or --downgrade-to-readonly"
case "$FAIL_AT" in ''|*[!0-9]*) die "--fail-at must be a non-negative integer" ;; esac

[ -f "$W/pi.env" ] || die "missing $W/pi.env"
[ -f "$W/control/instance-id" ] || die "missing instance id"
[ -d "$W/state" ] || die "missing state directory"
[ -x "$REPO/run/bin/agy-mcp" ] || die "missing deployed binary"

# Refuse to archive a generation with an in-flight or unsentinelled job. The
# restart oracle is a separate, deliberate operation; generation changes must
# never silently discard live work.
if [ -d "$W/state/jobs" ]; then
    while IFS= read -r job; do
        [ -n "$job" ] || continue
        if [ -f "$job/exit_code" ]; then
            continue
        fi
        # A supervisor killed by restart has no sentinel, but manager recovery
        # may already have written complete terminal audit evidence. That is a
        # terminal job, not in-flight work, and is safe to archive (W0-6a-1).
        if python3 - "$job" <<'PYRECOVERED'
import json, os, sys
job = sys.argv[1]
try:
    audit = json.load(open(os.path.join(job, "audit.json")))
except (OSError, ValueError):
    raise SystemExit(1)
phases = set(audit.get("phases", []))
receipt = os.path.join(job, "terminal", "receipt.json")
raise SystemExit(0 if audit.get("audit_complete") is True and "terminal_captured" in phases and os.path.isfile(receipt) else 1)
PYRECOVERED
        then
            continue
        fi
        die "job has no completion sentinel or recovered terminal evidence: $job"
    done <<JOBS
$(find "$W/state/jobs" -mindepth 1 -maxdepth 1 -type d -print)
JOBS
fi

TS=$(date +%Y%m%d-%H%M%S)
B="$W/backups/generation-$MODE-$TS"
mkdir -p "$B"
chmod 700 "$B"
OPS_WAS_ACTIVE=0
systemctl is-active --quiet "$OPS_UNIT" 2>/dev/null && OPS_WAS_ACTIVE=1 || true
ORIGINAL_CEILING=$(awk -F= '$1 == "PI_ACCESS_CEILING" {print $2}' "$W/pi.env" | tail -1)
[ -n "$ORIGINAL_CEILING" ] || die "PI_ACCESS_CEILING missing from pi.env"

rollback() {
    rc=$?
    trap - EXIT
    echo "w1-generation: ROLLBACK restoring $B" >&2
    systemctl stop "$UNIT" 2>/dev/null || true
    systemctl stop "$OPS_UNIT" 2>/dev/null || true
    if [ -d "$B/state" ]; then
        rm -rf "$W/state"
        mv "$B/state" "$W/state"
    fi
    [ ! -f "$B/pi.env" ] || cp -a "$B/pi.env" "$W/pi.env"
    [ ! -f "$B/project-manifest.json" ] || cp -a "$B/project-manifest.json" "$W/control/project-manifest.json"
    [ ! -f "$B/workspace-epoch" ] || cp -a "$B/workspace-epoch" "$W/control/workspace-epoch"
    [ ! -f "$B/opsd.json" ] || cp -a "$B/opsd.json" "$W/opsd.json"
    [ ! -f "$B/agy-mcp" ] || install -m 755 "$B/agy-mcp" "$REPO/run/bin/agy-mcp"
    [ ! -f "$B/launch-pi.sh" ] || install -m 755 "$B/launch-pi.sh" "$REPO/deploy/launch-pi.sh"
    if [ "$OPS_WAS_ACTIVE" = 1 ]; then
        systemctl start "$OPS_UNIT" 2>/dev/null || true
    fi
    systemctl start "$UNIT" 2>/dev/null || true
    echo "w1-generation: ROLLBACK_DONE (original exit $rc)" >&2
    exit "$rc"
}
trap rollback EXIT

checkpoint() {
    n=$1
    name=$2
    echo "w1-generation: checkpoint $n $name"
    if [ "$FAIL_AT" = "$n" ]; then
        die "injected failure at checkpoint $n ($name)"
    fi
}

echo "w1-generation: backup $B"
cp -a "$W/pi.env" "$B/pi.env"
cp -a "$W/control/project-manifest.json" "$B/project-manifest.json"
cp -a "$W/control/instance-id" "$B/instance-id"
[ ! -f "$W/control/workspace-epoch" ] || cp -a "$W/control/workspace-epoch" "$B/workspace-epoch"
[ ! -f "$W/opsd.json" ] || cp -a "$W/opsd.json" "$B/opsd.json"
cp -a "$REPO/run/bin/agy-mcp" "$B/agy-mcp"
cp -a "$REPO/deploy/launch-pi.sh" "$B/launch-pi.sh"
checkpoint 1 backup

systemctl stop "$UNIT"
systemctl stop "$OPS_UNIT" 2>/dev/null || true
checkpoint 2 stopped

mv "$W/state" "$B/state"
mv "$W/control/project-manifest.json" "$B/live-project-manifest.json"
checkpoint 3 archived

if [ "$MODE" = downgrade ]; then
    python3 - "$W/pi.env" <<'PY'
import sys
path = sys.argv[1]
lines = open(path).read().splitlines()
out = []
seen = False
for line in lines:
    if line.startswith("PI_ACCESS_CEILING="):
        out.append("PI_ACCESS_CEILING=read-only")
        seen = True
    else:
        out.append(line)
if not seen:
    out.append("PI_ACCESS_CEILING=read-only")
open(path, "w").write("\n".join(out) + "\n")
PY
fi
od -An -N16 -tx1 /dev/urandom | tr -d ' \n' > "$W/control/workspace-epoch"
chmod 600 "$W/control/workspace-epoch"
checkpoint 4 mutated

if [ "$MODE" = fresh ] && [ "$ORIGINAL_CEILING" = ops ]; then
    systemctl start "$OPS_UNIT"
    for _ in $(seq 1 100); do
        [ -S "$W/opsd/ctl.sock" ] && break
        sleep 0.1
    done
    [ -S "$W/opsd/ctl.sock" ] || die "opsd socket did not appear"
fi
systemctl start "$UNIT"
checkpoint 5 started

TOKEN=$(tr -d '\n' < "$W/control/token")
HTTP=000
for _ in $(seq 1 60); do
    HTTP=$(curl -sS --noproxy '*' --interface 127.0.0.8 -m 3 -o "$B/health.json" -w '%{http_code}' \
        -X POST http://127.0.0.8:8765/mcp \
        -H "Authorization: Bearer $TOKEN" \
        -H 'Content-Type: application/json' \
        -H 'Accept: application/json, text/event-stream' \
        -H 'Connection: close' \
        -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"w1-generation","version":"1"}}}' 2>/dev/null || true)
    [ "$HTTP" = 200 ] && break
    sleep 1
done
[ "$HTTP" = 200 ] || { cat "$B/health.json" 2>/dev/null || true; die "health check failed HTTP=$HTTP"; }
checkpoint 6 healthy

python3 - "$W" "$MODE" "$ORIGINAL_CEILING" "$B" <<'PY'
import json, sys
root, mode, original, backup = sys.argv[1:]
manifest = json.load(open(root + "/control/project-manifest.json"))
record = json.load(open(root + "/state/instance.json"))
old_manifest = json.load(open(backup + "/project-manifest.json"))
old_id = open(backup + "/instance-id").read().strip()
if record["instance_id"] != old_id:
    raise SystemExit("instance id changed during a same-instance generation")
if mode == "fresh" and manifest["access_ceiling"] != original:
    raise SystemExit("fresh-state changed the access ceiling")
if mode == "downgrade" and manifest["access_ceiling"] != "read-only":
    raise SystemExit("downgrade did not lower the access ceiling")
if manifest["workspace_epoch"] == old_manifest["workspace_epoch"]:
    raise SystemExit("workspace epoch did not rotate")
if manifest["workspace_epoch"] != record["workspace_epoch"]:
    raise SystemExit("manifest and deployment record epochs differ")
print("GENERATION_VERIFY_OK", record["instance_id"], manifest["workspace_epoch"], manifest["access_ceiling"])
PY

trap - EXIT
echo "W1_GENERATION_READY mode=$MODE backup=$B"
