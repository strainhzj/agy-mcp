#!/bin/sh
# launch-pi.sh: controlled launcher for a protected single-project agy-mcp
# instance (the pi profile).
#
# What it assembles, per the hardening plan (section 4.6):
#
#   outer bubblewrap namespace (the control plane)
#     agy-mcp (HTTP, bearer token, pi profile)
#       run-job supervisor (spawned by agy-mcp)
#         worker wrapper (AGY_MCP_AGY_PATH points here)
#           inner bubblewrap namespace (the worker view)
#             real agy, read-only snapshot, private HOME and /tmp
#
# The outer namespace gives the control plane a minimal host view: the
# read-only snapshot, its own state dir, the staged binaries and the bare
# shared libraries and certificate files agy needs. Host personal directories
# (~/.gemini, ~/.ssh, ~/.gnupg, ~/.aws, ~/.config, ~/.pi) are never bound, so
# neither the control plane nor anything it spawns can open them.
#
# The inner namespace takes the worker's view further: no state dir, no
# control-plane stage, no token file, a fresh HOME and a private /tmp, so a
# workspace hook or an agy tool cannot read control-plane storage even though
# MEASURED workspace hooks run on the host outside agy's own sandbox (agy
# 1.5.17, Phase 0 T3). The worker's environment is rebuilt from a whitelist,
# so the bearer token cannot reach agy or anything it spawns even before the
# mount boundary applies.
#
# The launcher is fail closed: every precondition is checked before the
# server starts, and a missing tool, snapshot or binary aborts rather than
# degrading. The bearer token is generated once, stored 0600 in the
# control-plane dir, and read by the server from a file inside the namespace:
# it never appears in an argv.
#
# Isolation claims this script does NOT make: the mount set has been
# smoke-tested (nested bwrap starts, masked directories stay masked), not
# deployment-verified. The worker namespace is a PID namespace, so when the
# worker's bwrap exits (cancel, timeout, supervisor death) the kernel reaps
# every process left inside it, including setsid descendants no process-group
# kill could reach; that reclaim path and the rest of the boundary still
# belong to the Phase 1 acceptance checklist in deploy/README.md. Until that
# checklist passes on your host, treat this file as a template, not a proven
# boundary.

set -eu

# Failure helper: defined before any check that can trigger it (sh resolves
# functions at call time, so a late definition would turn the first refused
# precondition into "die: not found" and lose the diagnosis).
die() {
    printf 'launch-pi: %s\n' "$1" >&2
    exit 1
}

# ---------------------------------------------------------------------------
# Configuration, all from the environment (see pi.env.example).
# ---------------------------------------------------------------------------

: "${PI_PROJECT_ID:?set PI_PROJECT_ID (the deployment-assigned project id)}"
# The charset is the project-manifest contract, not a shell convenience: the
# server validates project_id against lowercase letters, digits, dot, dash and
# underscore, so an id the launcher accepts but the manifest would refuse is a
# launch that dies at startup with a confusing message. Refuse it here, where
# the operator is looking.
case "$PI_PROJECT_ID" in
    *[!a-z0-9._-]*) die "PI_PROJECT_ID must be lowercase letters, digits, dot, dash or underscore; the project manifest validates the same shape" ;;
esac
: "${PI_SNAPSHOT_DIR:?set PI_SNAPSHOT_DIR (the host directory the read-only snapshot is served from)}"
: "${PI_STATE_DIR:?set PI_STATE_DIR (this instance's private job-state directory)}"
: "${PI_CONTROL_DIR:?set PI_CONTROL_DIR (the launcher's private control-plane directory)}"
# The default is this instance's DEDICATED loopback address: the loopback /8
# is per-instance address space, and the unit's egress drop-in admits exactly
# this one address, so a worker that dials any other host loopback service is
# denied by the kernel. The shared 127.0.0.1 cannot give that guarantee (on
# it the allowlist cannot tell this endpoint from every other host service),
# which is why it is refused below.
: "${PI_LISTEN_ADDR:=127.0.0.8:8765}"
PI_AGY_BIN="${PI_AGY_BIN:-$(command -v agy || true)}"
PI_BWRAP="${PI_BWRAP:-$(command -v bwrap || true)}"
PI_AGY_MCP_BIN="${PI_AGY_MCP_BIN:-$(command -v agy-mcp || true)}"
PI_AGY_CONFIG_DIR="${PI_AGY_CONFIG_DIR:-}"
PI_PROXY_URL="${PI_PROXY_URL:-}"
PI_MAX_TIMEOUT="${PI_MAX_TIMEOUT:-20m}"
PI_MAX_CONCURRENCY="${PI_MAX_CONCURRENCY:-2}"
PI_SYNC_WAIT_CAP="${PI_SYNC_WAIT_CAP:-50s}"
PI_SESSION_POLICY="${PI_SESSION_POLICY:-disabled}"
PI_SESSION_TTL="${PI_SESSION_TTL:-168h}"
PI_GEMINI_TMPFS_SIZE="${PI_GEMINI_TMPFS_SIZE:-256MiB}"
PI_SESSION_OUT_SIZE="${PI_SESSION_OUT_SIZE:-128MiB}"
# Optional cgroup subtree the whole instance tree self-enrolls into (resource
# caps plus the nft egress whitelist scope). Prepared by the root-side setup
# script on hosts without systemd; unset keeps upstream behavior.
PI_CGROUP="${PI_CGROUP:-}"

# W1 writable workspace contract. The defaults are the v1 snapshot/read-only
# shape, so an existing deployment generates byte-identical records and mounts.
PI_WORKSPACE_KIND="${PI_WORKSPACE_KIND:-snapshot}"
PI_ACCESS_CEILING="${PI_ACCESS_CEILING:-read-only}"
PI_WORKSPACE_SRC="${PI_WORKSPACE_SRC:-}"
PI_CLIENT_ACL="${PI_CLIENT_ACL:-}"
PI_TOOLCHAIN_DIR="${PI_TOOLCHAIN_DIR:-}"
PI_GOCACHE_SIZE="${PI_GOCACHE_SIZE:-512MiB}"
PI_WORKSPACE_MIN_FREE="${PI_WORKSPACE_MIN_FREE:-1073741824}"
PI_OPSD_SOCKET="${PI_OPSD_SOCKET:-}"
case "$PI_WORKSPACE_KIND" in snapshot|copy|live) ;; *) die "PI_WORKSPACE_KIND must be snapshot, copy or live" ;; esac
# W2 extra mounts. PI_MOUNTS is a semicolon-separated list of
# id:host_path:read_only:min_access rows (read_only = ro|rw; min_access =
# read-only|workspace-write|ops). One canonical spelling keeps the manifest
# JSON, the epoch input and the wrapper mounts derived from one source.
PI_MOUNTS="${PI_MOUNTS:-}"
MOUNT_IDS=""
MOUNT_HOSTS=""
MOUNT_ROS=""
MOUNT_MINACC=""
MOUNT_JSON="BEGIN"
MOUNT_BODY=""
MOUNT_OUTER_BINDS=""
if [ -n "$PI_MOUNTS" ]; then
    seen_mount_ids=" "
    seen_mount_paths=" "
    row=0
    while IFS= read -r spec; do
        [ -n "$spec" ] || continue
        row=$((row+1))
        id=${spec%%:*}
        rest=${spec#*:}
        host=${rest%%:*}
        rest2=${rest#*:}
        ro=${rest2%%:*}
        minacc=${rest2#*:}
        [ "$id" != "$spec" ] || die "PI_MOUNTS row $row: want id:host_path:read_only:min_access"
        [ "$rest2" != "$rest2#*" ] || true
        case "$rest2" in *:*) ;; *) die "PI_MOUNTS row $row ($id): want id:host_path:read_only:min_access" ;; esac
        case "$id" in [a-z0-9]*) [ ${#id} -le 32 ] || die "PI_MOUNTS row $row: id too long" ;;
            *) die "PI_MOUNTS row $row: id '$id' must match [a-z0-9][a-z0-9._-]{0,31}" ;; esac
        case "$id" in *[!a-z0-9._-]*) die "PI_MOUNTS row $row: id '$id' has forbidden characters" ;; esac
        case "$host" in /*) ;; *) die "PI_MOUNTS row $row ($id): host_path must be absolute" ;; esac
        case "$host" in
            ""|*[[:space:]]*) die "PI_MOUNTS row $row ($id): host_path must not contain whitespace" ;;
        esac
        # The generated wrapper splices the mount binds through one unquoted
        # expansion of a generated variable under set -f, so the baked host
        # path must stay inside a conservative character set: anything else
        # (quotes, dollar, glob metacharacters) would land in the generated
        # shell unguarded, and is refused here where the operator is looking.
        host_extra=$(printf '%s' "$host" | tr -d 'A-Za-z0-9./_+-')
        [ -z "$host_extra" ] || die "PI_MOUNTS row $row ($id): host_path carries characters outside A-Za-z0-9./_+- ('$host_extra')"
        case "$ro" in ro|rw) ;; *) die "PI_MOUNTS row $row ($id): read_only must be ro or rw" ;; esac
        case "$minacc" in read-only|workspace-write|ops) ;; *) die "PI_MOUNTS row $row ($id): min_access must be read-only, workspace-write or ops" ;; esac
        if [ "$ro" = ro ] && [ "$minacc" != read-only ]; then
            die "PI_MOUNTS row $row ($id): read_only with min_access $minacc is contradictory"
        fi
        case "$seen_mount_ids" in *" $id "*) die "PI_MOUNTS row $row: duplicate id $id" ;; esac
        seen_mount_ids="$seen_mount_ids$id "
        host_canon=$(cd "$host" 2>/dev/null && pwd -P) || die "PI_MOUNTS row $row ($id): host_path $host does not exist"
        case "$seen_mount_paths" in *" $host_canon "*) die "PI_MOUNTS row $row: duplicate host_path $host_canon" ;; esac
        seen_mount_paths="$seen_mount_paths$host_canon "
        case "$PI_SNAPSHOT_DIR/|" in "$host_canon/|"*) die "PI_MOUNTS row $row ($id): host_path nests the served workspace" ;; esac
        case "$host_canon/|" in "$PI_SNAPSHOT_DIR/|"*) die "PI_MOUNTS row $row ($id): host_path is inside the served workspace" ;; esac
        for other in $MOUNT_HOSTS; do
            case "$other/|" in "$host_canon/|"*) die "PI_MOUNTS row $row ($id): host_path nests mount $other" ;; esac
            case "$host_canon/|" in "$other/|"*) die "PI_MOUNTS row $row ($id): host_path inside mount $other" ;; esac
        done
        MOUNT_IDS="$MOUNT_IDS $id"
        MOUNT_HOSTS="$MOUNT_HOSTS $host_canon"
        MOUNT_ROS="$MOUNT_ROS $ro"
        MOUNT_MINACC="$MOUNT_MINACC $minacc"
        # The outer namespace must carry the host tree itself: the inner
        # wrapper binds it at /mounts/<id> and the server resolves caller
        # paths against the host spelling, but both run inside the outer
        # namespace where unbound host paths do not exist.
        MOUNT_OUTER_BINDS="$MOUNT_OUTER_BINDS --bind $host_canon $host_canon"
    done <<MOUNTROWS
$(printf '%s\n' "$PI_MOUNTS" | tr ';' '\n')
MOUNTROWS
    first=y
    i=0
    for id in $MOUNT_IDS; do
        i=$((i+1))
        host=$(eval "echo \$MOUNT_HOSTS" | cut -d' ' -f$i)
        ro=$(eval "echo \$MOUNT_ROS" | cut -d' ' -f$i)
        minacc=$(eval "echo \$MOUNT_MINACC" | cut -d' ' -f$i)
        [ -n "$host" ] && [ -n "$ro" ] && [ -n "$minacc" ] || die "internal mount parse error"
        if [ "$first" = y ]; then first=n; else MOUNT_BODY="$MOUNT_BODY,"; fi
        MOUNT_BODY="$MOUNT_BODY{\"id\":\"$id\",\"host_path\":\"$host\",\"read_only\":$([ "$ro" = ro ] && echo true || echo false),\"min_access\":\"$minacc\"}"
    done
    # Publish the array only when rows were parsed; the BEGIN sentinel means
    # "no mounts" everywhere downstream (manifest emission and epoch input).
    if [ -n "$MOUNT_BODY" ]; then
        MOUNT_JSON="$MOUNT_BODY"
    fi
fi
if [ -n "$PI_MOUNTS" ] && [ "$PI_WORKSPACE_KIND" = snapshot ]; then
    die "PI_MOUNTS requires a copy or live workspace; a snapshot instance serves no writable tree to mount beside"
fi
case "$PI_ACCESS_CEILING" in read-only|workspace-write|ops) ;; *) die "PI_ACCESS_CEILING must be read-only, workspace-write or ops" ;; esac
# Rank order of the access levels, shared by this ceiling check and the
# per-mount blocks baked into the generated wrapper.
mount_rank() {
    case "$1" in
        read-only) printf '1\n' ;;
        workspace-write) printf '2\n' ;;
        ops) printf '3\n' ;;
        *) printf '0\n' ;;
    esac
}
# A mount row above the instance ceiling could never be mounted by any job
# the instance admits; refuse the configuration instead of silently serving a
# mount list that lies (the manifest would advertise an access level no job
# can reach).
ci=0
for cid in $MOUNT_IDS; do
    ci=$((ci+1))
    cminacc=$(printf '%s\n' $MOUNT_MINACC | sed -n "${ci}p")
    if [ "$(mount_rank "$cminacc")" -gt "$(mount_rank "$PI_ACCESS_CEILING")" ]; then
        die "PI_MOUNTS row ($cid): min_access $cminacc exceeds the instance access ceiling $PI_ACCESS_CEILING; no admitted job could ever mount it"
    fi
done
if [ "$PI_WORKSPACE_KIND" = snapshot ] && [ "$PI_ACCESS_CEILING" != read-only ]; then
    die "a snapshot workspace is always read-only"
fi
if [ "$PI_WORKSPACE_KIND" != snapshot ]; then
    : "${PI_WORKSPACE_SRC:?set PI_WORKSPACE_SRC for a copy or live workspace}"
    : "${PI_CLIENT_ACL:?set PI_CLIENT_ACL for a writable instance}"
    : "${AGY_MCP_GIT_BIN:?set AGY_MCP_GIT_BIN to the absolute trusted Git binary}"
    : "${AGY_MCP_OPS_ISSUED_FILE:?set AGY_MCP_OPS_ISSUED_FILE to the absolute monotonic marker path}"
    case "$AGY_MCP_GIT_BIN" in /*) ;; *) die "AGY_MCP_GIT_BIN must be absolute" ;; esac
    case "$AGY_MCP_OPS_ISSUED_FILE" in /*) ;; *) die "AGY_MCP_OPS_ISSUED_FILE must be absolute" ;; esac
    [ "$AGY_MCP_OPS_ISSUED_FILE" = "$PI_CONTROL_DIR/interlock/ops-issued" ] || die "AGY_MCP_OPS_ISSUED_FILE must be $PI_CONTROL_DIR/interlock/ops-issued so the launcher can mount the same monotonic marker"
    [ -x "$AGY_MCP_GIT_BIN" ] || die "trusted Git binary $AGY_MCP_GIT_BIN is not executable"
    [ -f "$PI_CLIENT_ACL" ] || die "caller ACL $PI_CLIENT_ACL does not exist"
    case "$PI_WORKSPACE_MIN_FREE" in ''|*[!0-9]*) die "PI_WORKSPACE_MIN_FREE must be a positive byte count" ;; esac
    [ "$PI_WORKSPACE_MIN_FREE" -gt 0 ] || die "PI_WORKSPACE_MIN_FREE must be positive"
    if [ -n "$PI_TOOLCHAIN_DIR" ]; then
        case "$PI_TOOLCHAIN_DIR" in /*) ;; *) die "PI_TOOLCHAIN_DIR must be absolute" ;; esac
        [ -d "$PI_TOOLCHAIN_DIR" ] || die "toolchain dir $PI_TOOLCHAIN_DIR does not exist"
    fi
    if [ "$PI_ACCESS_CEILING" = ops ]; then
        : "${PI_OPSD_SOCKET:?set PI_OPSD_SOCKET for an ops-capable instance}"
        case "$PI_OPSD_SOCKET" in /*) ;; *) die "PI_OPSD_SOCKET must be absolute" ;; esac
        [ -S "$PI_OPSD_SOCKET" ] || die "opsd socket $PI_OPSD_SOCKET does not exist or is not a socket"
        # The per-job gateway sockets: bound into the outer namespace at a
        # fixed private path, from where each worker's wrapper binds exactly
        # its own job's socket. ctl.sock never reaches any worker namespace;
        # the jobs directory reaches only the outer (control-plane) view.
        : "${PI_OPSD_JOB_SOCKET_DIR:?set PI_OPSD_JOB_SOCKET_DIR for an ops-capable instance}"
        case "$PI_OPSD_JOB_SOCKET_DIR" in /*) ;; *) die "PI_OPSD_JOB_SOCKET_DIR must be absolute" ;; esac
        [ -d "$PI_OPSD_JOB_SOCKET_DIR" ] || die "opsd job socket dir $PI_OPSD_JOB_SOCKET_DIR does not exist"
    fi
fi

# Model-decision routing (agy-mcp AGY_MCP_MODEL_DECISION). off keeps upstream
# behavior and exports no topology; suggest/enforce require the endpoint and a
# bearer-token file, staged 0400 into the namespace for the server process
# only (the worker env whitelist below never carries it).
AGY_MCP_MODEL_DECISION="${AGY_MCP_MODEL_DECISION:-off}"
AGY_MCP_MODEL_DECISION_ON_FAILURE="${AGY_MCP_MODEL_DECISION_ON_FAILURE:-degraded}"
AGY_MCP_DECISION_ENDPOINT="${AGY_MCP_DECISION_ENDPOINT:-}"
AGY_MCP_DECISION_TOKEN_FILE="${AGY_MCP_DECISION_TOKEN_FILE:-}"
AGY_MCP_DECISION_POLICY_ID="${AGY_MCP_DECISION_POLICY_ID:-agy-model-selection}"
AGY_MCP_DECISION_SCENARIO="${AGY_MCP_DECISION_SCENARIO:-model_selection}"
AGY_MCP_DECISION_TASK="${AGY_MCP_DECISION_TASK:-execute}"
AGY_MCP_DECISION_TIMEOUT="${AGY_MCP_DECISION_TIMEOUT:-5s}"
case "$AGY_MCP_MODEL_DECISION" in
    off|suggest|enforce) ;;
    *) die "AGY_MCP_MODEL_DECISION must be off, suggest or enforce" ;;
esac
case "$AGY_MCP_MODEL_DECISION_ON_FAILURE" in
    degraded|refuse) ;;
    *) die "AGY_MCP_MODEL_DECISION_ON_FAILURE must be degraded or refuse" ;;
esac
case "$AGY_MCP_DECISION_TASK" in
    plan|review_code|review_plan|execute|investigate) ;;
    *) die "AGY_MCP_DECISION_TASK must be one of the model_selection scenario tasks" ;;
esac
# These values are baked single-quoted into the generated launch script; a
# single quote in any of them would break out of that quoting, so refuse it
# here where the operator is looking.
for v in "$AGY_MCP_DECISION_ENDPOINT" "$AGY_MCP_DECISION_POLICY_ID" "$AGY_MCP_DECISION_SCENARIO" "$AGY_MCP_DECISION_TASK" "$AGY_MCP_DECISION_TIMEOUT"; do
    case "$v" in
        *"'"*) die "decision settings must not contain single quotes" ;;
    esac
done
if [ "$AGY_MCP_MODEL_DECISION" != off ]; then
    case "$AGY_MCP_DECISION_ENDPOINT" in
        http://*|https://*) ;;
        *) die "AGY_MCP_MODEL_DECISION=$AGY_MCP_MODEL_DECISION requires AGY_MCP_DECISION_ENDPOINT (an http(s) URL)" ;;
    esac
    [ -n "$AGY_MCP_DECISION_TOKEN_FILE" ] || die "AGY_MCP_MODEL_DECISION=$AGY_MCP_MODEL_DECISION requires AGY_MCP_DECISION_TOKEN_FILE"
    [ -f "$AGY_MCP_DECISION_TOKEN_FILE" ] || die "AGY_MCP_DECISION_TOKEN_FILE $AGY_MCP_DECISION_TOKEN_FILE does not exist"
    [ -s "$AGY_MCP_DECISION_TOKEN_FILE" ] || die "AGY_MCP_DECISION_TOKEN_FILE $AGY_MCP_DECISION_TOKEN_FILE is empty"
fi

# Locale and timezone are baked into the generated scripts, so their values
# must be ones a single-quoted shell string can carry safely; anything odd
# falls back to a safe default instead of reaching the sandbox.
sanitize_word() {
    case "$1" in
        "") printf '%s\n' "$2" ;;
        *[!A-Za-z0-9._@/+-]*) printf '%s\n' "$2" ;;
        *) printf '%s\n' "$1" ;;
    esac
}
PI_LANG=$(sanitize_word "${LANG:-}" "C.UTF-8")
PI_TZ=$(sanitize_word "${TZ:-}" "UTC")
if [ -n "$PI_PROXY_URL" ]; then
    case "$PI_PROXY_URL" in
        http://*|https://*) ;;
        *) die "PI_PROXY_URL must be an http(s) URL" ;;
    esac
    case "$PI_PROXY_URL" in
        # note: no '&' in the allowed set; dash cannot parse it in a case
        # pattern and a proxy URL with a query string can be percent-encoded.
        *[!A-Za-z0-9.:/_?=%@+-]*) die "PI_PROXY_URL contains characters the launcher will not bake into a script" ;;
    esac
fi

# ---------------------------------------------------------------------------
# Precondition checks (fail closed).
# ---------------------------------------------------------------------------

[ -n "$PI_BWRAP" ] || die "bwrap not found on PATH; the pi profile requires the bubblewrap isolation layer"
[ -x "$PI_BWRAP" ] || die "bwrap at $PI_BWRAP is not executable"
[ -n "$PI_AGY_BIN" ] || die "agy not found on PATH; set PI_AGY_BIN to the pinned agy binary"
[ -x "$PI_AGY_BIN" ] || die "agy at $PI_AGY_BIN is not executable"
[ -n "$PI_AGY_MCP_BIN" ] || die "agy-mcp not found on PATH; set PI_AGY_MCP_BIN to the server binary"
[ -x "$PI_AGY_MCP_BIN" ] || die "agy-mcp at $PI_AGY_MCP_BIN is not executable"
if [ ! -d "$PI_SNAPSHOT_DIR" ]; then
    [ "$PI_WORKSPACE_KIND" = copy ] || die "snapshot dir $PI_SNAPSHOT_DIR does not exist"
fi
if [ "$PI_WORKSPACE_KIND" = copy ] && [ ! -d "$PI_SNAPSHOT_DIR" ]; then
    PI_SNAPSHOT_DIR="$(cd "$(dirname "$PI_SNAPSHOT_DIR")" && pwd -P)/$(basename "$PI_SNAPSHOT_DIR")"
else
    PI_SNAPSHOT_DIR=$(cd "$PI_SNAPSHOT_DIR" && pwd -P)
fi
case "$PI_LISTEN_ADDR" in
    127.0.0.1:*|localhost:*)
        die "PI_LISTEN_ADDR must name this instance's dedicated loopback address (for example 127.0.0.8:8765), never the shared 127.0.0.1 or localhost: the unit's egress allowlist can only isolate a dedicated address, and on a shared one the worker could reach every other host loopback service" ;;
    127.*:*) ;;
    *) die "PI_LISTEN_ADDR must be a loopback 127.x.x.x address; publish the endpoint with a dedicated bridge instead" ;;
esac
case "$PI_SESSION_POLICY" in
    disabled|managed-only) ;;
    *) die "PI_SESSION_POLICY must be disabled or managed-only" ;;
esac
# managed-only serializes every job through one session slot; the server
# refuses a higher AGY_MCP_MAX_CONCURRENCY anyway, so failing here names the
# conflict where the operator is looking.
if [ "$PI_SESSION_POLICY" = managed-only ] && [ "$PI_MAX_CONCURRENCY" != "1" ]; then
    die "PI_SESSION_POLICY=managed-only serializes every job through one session slot; set PI_MAX_CONCURRENCY=1"
fi
if [ -n "$PI_CGROUP" ]; then
    case "$PI_CGROUP" in /*) ;; *) die "PI_CGROUP must be an absolute path" ;; esac
    [ -d "$PI_CGROUP" ] || die "PI_CGROUP $PI_CGROUP does not exist; run the root-side setup (deploy/setup-pi-local-root.sh) first"
    [ -w "$PI_CGROUP/cgroup.procs" ] || die "PI_CGROUP $PI_CGROUP is not writable by this user; the root-side setup must chown the subtree to the running user"
    if [ "$PI_WORKSPACE_KIND" != snapshot ]; then
        mkdir -p "$PI_CGROUP/control" "$PI_CGROUP/jobs"
    fi
fi

mkdir -p "$PI_CONTROL_DIR"
chmod 700 "$PI_CONTROL_DIR"

# A launcher owns this instance for its whole lifetime, including after exec
# replaces the shell with the server. A second launcher must fail before it
# rewrites state, the manifest, staging or the trusted binary copies (W0-6b-2).
# Linux uses flock; the mkdir/PID fallback keeps the check fail-closed on hosts
# without flock and reclaims only a lock whose owner is demonstrably dead.
if command -v flock >/dev/null 2>&1; then
    exec 9<>"$PI_CONTROL_DIR/launcher.lock"
    flock -n 9 || die "another launcher or supervisor already owns $PI_CONTROL_DIR"
else
    lock_dir="$PI_CONTROL_DIR/launcher.lock.d"
    if ! mkdir "$lock_dir" 2>/dev/null; then
        lock_pid=$(cat "$lock_dir/pid" 2>/dev/null || true)
        if [ -n "$lock_pid" ] && kill -0 "$lock_pid" 2>/dev/null; then
            die "another launcher or supervisor already owns $PI_CONTROL_DIR"
        fi
        rm -rf "$lock_dir"
        mkdir "$lock_dir" || die "cannot acquire launcher lock"
    fi
    printf '%s\n' "$$" > "$lock_dir/pid"
fi

# A dead supervisor does not make a populated delegated domain safe to reuse.
# Refuse before staging or probing when any job cgroup still reports processes
# (W0-6b-3). systemd normally empties these on stop; this catches detached or
# externally reparented remnants. cgroup.procs is the authoritative population
# signal (the v2 interface has no populated field on every host; MEASURED,
# W0-8): a leftover process file with content dies outright, while
# cgroup.events is only a second opinion consulted where the populated field
# actually exists.
if [ -n "${PI_CGROUP:-}" ] && [ -d "$PI_CGROUP/jobs" ]; then
    procs_list=$(find "$PI_CGROUP/jobs" -name cgroup.procs -type f -print 2>/dev/null || true)
    while IFS= read -r procs; do
        [ -n "$procs" ] || continue
        if [ -n "$(cat "$procs" 2>/dev/null || true)" ]; then
            die "delegated job cgroup is not empty: $procs holds processes"
        fi
    done <<PROCS
$procs_list
PROCS
    events_list=$(find "$PI_CGROUP/jobs" -name cgroup.events -type f -print 2>/dev/null || true)
    while IFS= read -r events; do
        [ -n "$events" ] || continue
        populated=$(awk '$1 == "populated" {print $2}' "$events" 2>/dev/null || true)
        if [ -n "$populated" ] && [ "$populated" != "0" ]; then
            die "delegated job cgroup is not empty: $events (populated=$populated)"
        fi
    done <<EVENTS
$events_list
EVENTS
fi

mkdir -p "$PI_STATE_DIR"
chmod 700 "$PI_STATE_DIR"

# W1 preflight runs before any destructive workspace/staging change. The
# snapshot/v1 path keeps its historical ordering; writable deployments refuse
# here if nesting, source shape or path separation cannot be established.
if [ "$PI_WORKSPACE_KIND" != snapshot ]; then
    "$PI_BWRAP" --ro-bind / / /bin/true >/dev/null 2>&1 || die "nested bubblewrap test failed"
    [ -d "$PI_WORKSPACE_SRC" ] || die "workspace source $PI_WORKSPACE_SRC does not exist"
    PI_WORKSPACE_SRC=$(cd "$PI_WORKSPACE_SRC" && pwd -P)
    [ "$PI_WORKSPACE_SRC" != "$PI_SNAPSHOT_DIR" ] || die "workspace source and served directory must differ"
    case "$PI_SNAPSHOT_DIR/" in "$PI_WORKSPACE_SRC/"*) die "served directory must not be inside the workspace source" ;; esac
    case "$PI_WORKSPACE_SRC/" in "$PI_SNAPSHOT_DIR/"*) die "workspace source must not be inside the served directory" ;; esac
    if find "$PI_WORKSPACE_SRC" -type l -print -quit | grep -q .; then
        die "writable workspace source contains symlinks; strip them in the deployment pipeline first"
    fi
    [ -f "$PI_WORKSPACE_SRC/.git/config" ] || die "writable workspace has no .git/config"
    if grep -Eiq '^[[:space:]]*(hookspath|fsmonitor|include|partialclone|promisor|filter\.|credential)' "$PI_WORKSPACE_SRC/.git/config"; then
        die "writable workspace Git config contains a forbidden executable or fetch key"
    fi
    if [ "$PI_WORKSPACE_KIND" = copy ]; then
        copy_tmp="$PI_SNAPSHOT_DIR.new.$$"
        rm -rf "$copy_tmp"
        mkdir -p "$copy_tmp"
        # --hard-dereference materializes source hard links as independent
        # files; the postcondition rejects any link the archiver preserved.
        copy_archive="$PI_SNAPSHOT_DIR.archive.$$"
        rm -f "$copy_archive"
        tar -C "$PI_WORKSPACE_SRC" --hard-dereference -cf "$copy_archive" . || { rm -rf "$copy_tmp"; die "workspace copy archive failed"; }
        tar -C "$copy_tmp" -xf "$copy_archive" || { rm -f "$copy_archive"; rm -rf "$copy_tmp"; die "workspace copy extraction failed"; }
        rm -f "$copy_archive"
        if find "$copy_tmp" -type f -links +1 -print -quit | grep -q .; then
            rm -rf "$copy_tmp"
            die "copy workspace retained a hard link; refusing a write-through alias"
        fi
        if [ -d "$PI_SNAPSHOT_DIR" ]; then
            mv "$PI_SNAPSHOT_DIR" "$PI_SNAPSHOT_DIR.old.$$"
        fi
        mv "$copy_tmp" "$PI_SNAPSHOT_DIR"
        rm -rf "$PI_SNAPSHOT_DIR.old.$$"
        # The worker overlays the trusted hooks directory even when the
        # source has none. A read-only cold-start root cannot create that
        # mountpoint, so the copy owns an empty .agents directory.
        mkdir -p "$PI_SNAPSHOT_DIR/.agents"
    else
        PI_SNAPSHOT_DIR="$PI_WORKSPACE_SRC"
        [ -d "$PI_SNAPSHOT_DIR/.agents" ] || die "live workspace must contain an .agents directory for the trusted hooks mountpoint"
        if find "$PI_SNAPSHOT_DIR" -type f -links +1 -print -quit | grep -q .; then
            die "live workspace contains multiply-linked files; refusing a possible write-through alias"
        fi
    fi
fi

if [ -n "$PI_AGY_CONFIG_DIR" ]; then
    [ -d "$PI_AGY_CONFIG_DIR" ] || die "PI_AGY_CONFIG_DIR $PI_AGY_CONFIG_DIR does not exist"
    # The service identity is staged under the control dir so the outer
    # namespace can mount it at a fixed path for the worker view; the
    # launcher re-points its snapshot at the staged copy. Replace the staged
    # copy whole: a cp -a into an existing directory would nest a second
    # .gemini inside the old one instead of updating it.
    mkdir -p "$PI_CONTROL_DIR"
    rm -rf "$PI_CONTROL_DIR/gemini"
    cp -a "$PI_AGY_CONFIG_DIR" "$PI_CONTROL_DIR/gemini"
fi

# Fingerprint the snapshot the deployment serves. The fingerprint binds job
# ownership and idempotent replay to one snapshot version (the server refuses
# both across versions), so it must change when the served CONTENT changes.
#
# The hash therefore covers each file's contents, not only its metadata: a
# metadata-only digest (path, size, mtime) survives an in-place edit that keeps
# the size and restores the timestamps, which is exactly the shape a redeploy
# produces when a controlled pipeline rewrites a file. Cost is one content pass
# over the snapshot at launch time, which is the price of making a redeploy a
# new deployment instead of a silent continuation of stale answers.
#
# Files are hashed by ONE xargs-driven sha256sum per batch, not per file:
# a per-file loop forks five processes per file, and on a snapshot of this
# size that is hundreds of thousands of forks, which a pids-capped service
# tree cannot sustain (MEASURED 2026-12-03: the loop died with "Cannot fork"
# under the unit's task limit, and the truncated digest it still produced
# poisoned the deployment record so every later start mismatched). The whole
# sorted "digest  path" lines plus the directory paths are hashed, so the
# result covers content AND path, independent of iteration order.
# Symlinks are skipped rather than followed: a link pointing outside the
# snapshot is a deployment error the snapshot pipeline is responsible for
# stripping, and following it here would fold outside content into this
# deployment's identity.
#
# The pass must be all-or-nothing: stderr is captured and any report (an
# unreadable file, a vanished entry, a fork failure) is fatal, because a
# truncated digest must never become this deployment's identity.
# The fingerprint pass writes its stderr under the control dir, so the
# control dir must exist before it runs (it used to be created later, and a
# first run without a staged identity failed the pass on the missing file).
mkdir -p "$PI_CONTROL_DIR" "$PI_STATE_DIR"
chmod 700 "$PI_CONTROL_DIR" "$PI_STATE_DIR"
fp_err="$PI_CONTROL_DIR/.fingerprint.err"
PI_SNAPSHOT_FINGERPRINT=$(cd "$PI_SNAPSHOT_DIR" && {
    find . -xdev -type d -print
    find . -xdev -type f -print0 | LC_ALL=C sort -z -S 64M | xargs -0 -r sha256sum
} 2>"$fp_err" | LC_ALL=C sort -S 64M | sha256sum | cut -d' ' -f1)
if [ -s "$fp_err" ]; then
    cat "$fp_err" >&2
    rm -f "$fp_err"
    die "the snapshot fingerprint pass reported errors; fix or strip them before deploying (see above)"
fi
rm -f "$fp_err"
[ -n "$PI_SNAPSHOT_FINGERPRINT" ] || die "cannot fingerprint the snapshot dir $PI_SNAPSHOT_DIR"
PI_SNAPSHOT_FINGERPRINT="sha256:$PI_SNAPSHOT_FINGERPRINT"

# W1 epoch: snapshot uses the content fingerprint; copy/live bind project,
# kind, canonical served directory, ceiling and a persistent random nonce.
if [ "$PI_WORKSPACE_KIND" = snapshot ]; then
    PI_WORKSPACE_EPOCH="$PI_SNAPSHOT_FINGERPRINT"
    PI_RECORD_CONTRACT=1
else
    epoch_nonce_file="$PI_CONTROL_DIR/workspace-epoch"
    if [ ! -s "$epoch_nonce_file" ]; then
        od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n' > "$epoch_nonce_file" || true
        [ -s "$epoch_nonce_file" ] || die "cannot generate workspace epoch nonce"
        chmod 600 "$epoch_nonce_file"
    fi
    epoch_nonce=$(cat "$epoch_nonce_file")
    # The epoch input keeps its pre-W2 spelling when no mounts are declared,
    # so a mounts-less redeploy keeps the same generation value (the epoch
    # names the workspace generation, and an algorithm change must not
    # silently rotate every existing instance).
    if [ "$MOUNT_JSON" = BEGIN ]; then
        PI_WORKSPACE_EPOCH="sha256:$(printf '%s' "$PI_PROJECT_ID|$PI_WORKSPACE_KIND|$PI_SNAPSHOT_DIR|$PI_ACCESS_CEILING|$epoch_nonce" | sha256sum | cut -d' ' -f1)"
    else
        PI_WORKSPACE_EPOCH="sha256:$(printf '%s' "$PI_PROJECT_ID|$PI_WORKSPACE_KIND|$PI_SNAPSHOT_DIR|$PI_ACCESS_CEILING|$MOUNT_JSON|$epoch_nonce" | sha256sum | cut -d' ' -f1)"
    fi
    PI_RECORD_CONTRACT=2
fi

# Nested namespaces: the worker view nests bwrap. MEASURED against this
# host's bwrap build: nesting starts and one masked directory stays masked
# (Phase 0 T5); refuse early if this build cannot nest at all. The worker's
# .gemini tmpfs is bounded with --size, so this build must also know that
# option: a tmpfs without a size limit is only as bounded as the unit's
# memory cap, and the disk-bound guarantee wants the kernel-enforced one.
"$PI_BWRAP" --ro-bind / / /bin/true >/dev/null 2>&1 \
    || die "nested bubblewrap test failed; this build cannot host the two-level isolation"
"$PI_BWRAP" --help 2>&1 | grep -q -- '--size' \
    || die "this bubblewrap has no --size option; the worker's .gemini tmpfs and the capture slot cannot be bounded"

# size_bytes converts 256MiB-style suffixes (case-insensitive) or a
# bare byte count to bytes, so PI_GEMINI_TMPFS_SIZE and PI_SESSION_OUT_SIZE
# read like a size.
size_bytes() {
    v=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
    case "$v" in
        *kib) mul=1024; v=${v%kib} ;;
        *mib) mul=1048576; v=${v%mib} ;;
        *gib) mul=1073741824; v=${v%gib} ;;
        *tib) mul=1099511627776; v=${v%tib} ;;
        *b) mul=1; v=${v%b} ;;
        *) mul=1 ;;
    esac
    case "$v" in ''|*[!0-9]*) return 1 ;;
    esac
    echo $((v * mul))
}
PI_GEMINI_TMPFS_BYTES=$(size_bytes "$PI_GEMINI_TMPFS_SIZE") \
    || die "PI_GEMINI_TMPFS_SIZE must be like 256MiB or a plain byte count"
[ "$PI_GEMINI_TMPFS_BYTES" -gt 0 ] || die "PI_GEMINI_TMPFS_SIZE must be positive"
PI_SESSION_OUT_BYTES=$(size_bytes "$PI_SESSION_OUT_SIZE") \
    || die "PI_SESSION_OUT_SIZE must be like 128MiB or a plain byte count"
[ "$PI_SESSION_OUT_BYTES" -gt 0 ] || die "PI_SESSION_OUT_SIZE must be positive"
PI_GOCACHE_BYTES=$(size_bytes "$PI_GOCACHE_SIZE") \
    || die "PI_GOCACHE_SIZE must be like 512MiB or a plain byte count"
[ "$PI_GOCACHE_BYTES" -gt 0 ] || die "PI_GOCACHE_SIZE must be positive"

# The fixed neutral path the OUTER namespace binds the host snapshot at, and
# what the project manifest names as its snapshot root. It is deliberately not
# /workspace: the control plane runs in the host view, where no such mount
# exists, and the mapping from the worker view (/workspace) onto this path is
# exactly what the server implements from the manifest. The worker's inner
# namespace binds this path at /workspace.
PI_SNAPSHOT_MOUNT="/snapshot"

# The HTTP Host allowlist the server enforces. No default: it names the
# published endpoint the client actually reaches and this instance's own listen
# address, and guessing either would lock the real client out or admit an
# endpoint nobody chose. The server refuses to start under the profile without
# it, so a missing value here is a deployment error, not a silent widening.
: "${PI_ALLOWED_HOSTS:?set PI_ALLOWED_HOSTS (comma-separated host[:port]: the published endpoint and this instance's listen address, e.g. 192.168.5.45:8865,127.0.0.8:8765)}"
case "$PI_ALLOWED_HOSTS" in
    *,*|*:*) ;;
    *) die "PI_ALLOWED_HOSTS must name at least the published endpoint and this instance's listen address (host:port), comma-separated" ;;
esac
for h in $(printf '%s' "$PI_ALLOWED_HOSTS" | tr ',' ' '); do
    case "$h" in
        *[!A-Za-z0-9.:_-]*|'') die "PI_ALLOWED_HOSTS entry $h: want host[:port] with no scheme, path or whitespace" ;;
    esac
done

# ---------------------------------------------------------------------------
# Instance identity and bearer token, both control-plane private.
# ---------------------------------------------------------------------------

# The instance id is created once and reused across restarts of the same
# instance; a rebuilt isolation boundary or a moved instance gets a fresh
# control dir and therefore a fresh id, which is the contract: an instance
# keeps its identity, a new one never inherits it.
instance_file="$PI_CONTROL_DIR/instance-id"
if [ ! -s "$instance_file" ]; then
    od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n' > "$instance_file" || true
    [ -s "$instance_file" ] || die "cannot generate an instance id from /dev/urandom"
    chmod 600 "$instance_file"
fi
PI_INSTANCE_ID=$(cat "$instance_file")

# The deployment record is the server's proof that this state dir belongs to
# this launcher-written deployment (project, instance and snapshot version).
# The server refuses to start without a matching record, so a bare start of
# the profile, two instances sharing one state dir, and a snapshot change
# reusing an old identity are all refused before any job exists. Written
# atomically; an existing record for a different deployment aborts the launch
# instead of being overwritten.
record_tmp="$PI_STATE_DIR/.instance.json.tmp"
if [ "$PI_RECORD_CONTRACT" = 1 ]; then
    printf '{"contract":1,"project_id":"%s","instance_id":"%s","snapshot_fingerprint":"%s"}\n' \
        "$PI_PROJECT_ID" "$PI_INSTANCE_ID" "$PI_SNAPSHOT_FINGERPRINT" > "$record_tmp"
else
    printf '{"contract":2,"project_id":"%s","instance_id":"%s","snapshot_fingerprint":"%s","workspace_kind":"%s","access_ceiling":"%s","workspace_epoch":"%s"}\n' \
        "$PI_PROJECT_ID" "$PI_INSTANCE_ID" "$PI_SNAPSHOT_FINGERPRINT" \
        "$PI_WORKSPACE_KIND" "$PI_ACCESS_CEILING" "$PI_WORKSPACE_EPOCH" > "$record_tmp"
fi
if [ -s "$PI_STATE_DIR/instance.json" ] && ! cmp -s "$record_tmp" "$PI_STATE_DIR/instance.json"; then
    die "state dir $PI_STATE_DIR holds a deployment record for another project, instance or snapshot; use a fresh state dir for a new deployment"
fi
mv "$record_tmp" "$PI_STATE_DIR/instance.json"
chmod 600 "$PI_STATE_DIR/instance.json"

# ---------------------------------------------------------------------------
# Project manifest: the deployment-side statement of what this instance serves.
# ---------------------------------------------------------------------------

# The manifest is what the server loads at startup to learn the project it
# serves and where the snapshot lives. It is written HERE rather than read from
# the workspace so that nothing a workspace write can reach can change it, and
# it lives in the control dir rather than the state dir because it is
# deployment configuration, not job state: the job-store budget and GC must not
# account for it, and a manifest inside the state dir is refused at startup.
#
# snapshot_root names the path the CONTROL PLANE resolves. The outer namespace
# binds the host snapshot at the fixed neutral path below (never at /workspace:
# the control plane runs in the host view, where no such mount exists, and that
# is exactly the mapping the server implements). PI_SNAPSHOT_DIR stays the host
# path, used as the bind source and recorded for the operator.
manifest_file="$PI_CONTROL_DIR/project-manifest.json"
manifest_tmp="$manifest_file.tmp"
if [ "$PI_WORKSPACE_KIND" = snapshot ]; then
    printf '{"schema_version":1,"project_id":"%s","snapshot_root":"%s","snapshot_fingerprint":"%s","worker_mount":"/workspace","read_only":true}\n' \
        "$PI_PROJECT_ID" "$PI_SNAPSHOT_MOUNT" "$PI_SNAPSHOT_FINGERPRINT" > "$manifest_tmp"
else
    if [ "$MOUNT_JSON" = BEGIN ]; then
        printf '{"schema_version":2,"project_id":"%s","snapshot_root":"%s","snapshot_fingerprint":"%s","worker_mount":"/workspace","read_only":true,"workspace_kind":"%s","access_ceiling":"%s","workspace_epoch":"%s"}\n' \
            "$PI_PROJECT_ID" "$PI_SNAPSHOT_MOUNT" "$PI_SNAPSHOT_FINGERPRINT" \
            "$PI_WORKSPACE_KIND" "$PI_ACCESS_CEILING" "$PI_WORKSPACE_EPOCH" > "$manifest_tmp"
    else
        printf '{"schema_version":2,"project_id":"%s","snapshot_root":"%s","snapshot_fingerprint":"%s","worker_mount":"/workspace","read_only":true,"workspace_kind":"%s","access_ceiling":"%s","workspace_epoch":"%s","mounts":[%s]}\n' \
            "$PI_PROJECT_ID" "$PI_SNAPSHOT_MOUNT" "$PI_SNAPSHOT_FINGERPRINT" \
            "$PI_WORKSPACE_KIND" "$PI_ACCESS_CEILING" "$PI_WORKSPACE_EPOCH" "$MOUNT_JSON" > "$manifest_tmp"
    fi
fi
if [ -s "$manifest_file" ] && ! cmp -s "$manifest_tmp" "$manifest_file"; then
    die "control dir $PI_CONTROL_DIR holds a manifest for another project or snapshot; use a fresh control dir for a new deployment"
fi
mv "$manifest_tmp" "$manifest_file"
# Read-only for everyone but the owner: the server only reads it, and a
# group- or world-writable manifest is refused at startup.
chmod 440 "$manifest_file"

# The bearer token is generated once and handed only to the server process,
# which reads it from a file inside the namespace. It never appears in an
# argv, and the worker wrapper below rebuilds agy's environment from a
# whitelist, so it cannot reach agy or anything agy spawns.
token_file="$PI_CONTROL_DIR/token"
if [ ! -s "$token_file" ]; then
    od -An -N32 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n' > "$token_file" || true
    [ -s "$token_file" ] || die "cannot generate a bearer token from /dev/urandom"
    chmod 600 "$token_file"
fi

# ---------------------------------------------------------------------------
# Staging directory: the read-only view the sandboxes mount.
# ---------------------------------------------------------------------------

stage="$PI_CONTROL_DIR/stage"
rm -rf "$stage"
mkdir -p "$stage/bin" "$stage/run-control"
cp "$token_file" "$stage/run-control/token"
chmod 400 "$stage/run-control/token"
chmod 700 "$stage" "$stage/bin" "$stage/run-control"

# W1 control-plane inputs: the caller ACL is staged read-only; hooks and Git
# config/hooks are trusted deployment copies mounted over the writable tree.
if [ "$PI_WORKSPACE_KIND" != snapshot ]; then
    cp "$PI_CLIENT_ACL" "$stage/client-acl.json"
    chmod 440 "$stage/client-acl.json"
    mkdir -p "$stage/hooks" "$stage/git-hooks"
    if [ -d "$PI_SNAPSHOT_DIR/.agents" ]; then
        cp -r "$PI_SNAPSHOT_DIR/.agents/." "$stage/hooks/" && chmod -R u+rwX "$stage/hooks"
    fi
    [ -f "$PI_SNAPSHOT_DIR/.git/config" ] || die "writable workspace has no .git/config"
    if grep -Eiq '^[[:space:]]*(hookspath|fsmonitor|include|partialclone|promisor|filter\.|credential)' "$PI_SNAPSHOT_DIR/.git/config"; then
        die "writable workspace Git config contains a forbidden executable or fetch key"
    fi
    cp "$PI_SNAPSHOT_DIR/.git/config" "$stage/git-config"
    chmod 440 "$stage/git-config"
    if [ -d "$PI_SNAPSHOT_DIR/.git/hooks" ]; then
        cp -r "$PI_SNAPSHOT_DIR/.git/hooks/." "$stage/git-hooks/" && chmod -R u+rwX "$stage/git-hooks"
    fi
    mkdir -p "$PI_CONTROL_DIR/interlock"
    chmod 700 "$PI_CONTROL_DIR/interlock"
fi

# The project manifest rides into the namespace read-only, next to the token:
# the server reads it at startup and nothing else may write it. It is staged
# rather than pointed at directly so the control plane's only view of it is the
# read-only one the sandbox mounts.
cp "$manifest_file" "$stage/project-manifest.json"
chmod 400 "$stage/project-manifest.json"

# Decision-service bearer token: staged for the server process only, like the
# control token. The worker namespaces mount no control-plane view and their
# env is rebuilt from a whitelist, so this file and its path never reach agy.
if [ "$AGY_MCP_MODEL_DECISION" != off ]; then
    cp "$AGY_MCP_DECISION_TOKEN_FILE" "$stage/decision-token"
    chmod 400 "$stage/decision-token"
fi

# Pin the binaries at launch time: the worker view mounts the real agy at a
# fixed path, and a host-side upgrade mid-run cannot swap binaries under the
# sandbox (the supervisor is the same server binary re-executed).
cp "$PI_AGY_BIN" "$stage/bin/agy-real"
chmod 555 "$stage/bin/agy-real"
cp "$PI_AGY_MCP_BIN" "$stage/bin/agy-mcp"
chmod 555 "$stage/bin/agy-mcp"
if [ "$PI_ACCESS_CEILING" = ops ]; then
    # The worker-side narrow ops client is this same binary under a name
    # that dispatches to ops-call only (argv0 dispatch in main.go). It is
    # staged and bound into the worker view only for ops-ceiling instances;
    # RO/RW workers never see it, and it can reach only the fixed job socket
    # path the wrapper binds for its own job.
    cp "$PI_AGY_MCP_BIN" "$stage/bin/agy-ops"
    chmod 555 "$stage/bin/agy-ops"
fi

# agy-wrapped: the supervisor execs whatever AGY_MCP_AGY_PATH names, so this
# wrapper is how the worker gets its own namespace without touching the
# supervisor. It rebuilds agy's environment from a short whitelist (nothing
# the control plane holds survives), then starts agy inside the inner
# namespace: shared read-only system files, the read-only snapshot, a private
# HOME and /tmp, and no control-plane mounts at all. The inner namespace is a
# PID namespace: from inside it, the control plane's processes do not exist
# (no /proc handles into their mounts, no signal can address them), and when
# this bwrap exits (cancel, timeout, or the supervisor dying) the kernel SIGKILLs
# everything left inside the namespace, including setsid descendants a
# process-group kill would never reach.
#
# Every generated line goes through printf with a single-quoted format, so
# each trailing double-backslash lands as one literal backslash continuation
# in the generated script and every path is baked in at write time: the
# generated wrapper runs with an empty PI_* environment, so nothing may stay
# symbolic.
{
    printf '#!/bin/sh\n'
    printf '# Worker wrapper written by launch-pi.sh; do not edit in place.\n'
    printf 'set -eu\n'
    # Everything the v1 snapshot wrapper must not carry sits between the two
    # marker lines: the sed pass below deletes the whole range for snapshot
    # deployments, which serve one fixed read-only bind and consume no access
    # variable at all.
    printf '#__agy_access_begin\n'
    printf 'set -f\n'
    printf 'access="${AGY_WORKER_ACCESS:-read-only}"\n'
    printf 'case "$access" in read-only|workspace-write|ops) ;; *) exit 126 ;; esac\n'
    # Rank of the job's access level; the mount blocks below compare it with
    # each mount's min rank, so a job only ever receives the mounts its
    # admission level allows (a read-only job never sees a rw mount; an ops
    # mount only exists for an ops job).
    printf 'access_rank() {\n'
    printf '    case "$1" in\n'
    printf '        read-only) echo 1 ;;\n'
    printf '        workspace-write) echo 2 ;;\n'
    printf '        ops) echo 3 ;;\n'
    printf '        *) exit 126 ;;\n'
    printf '    esac\n'
    printf '}\n'
    printf 'arank=$(access_rank "$access")\n'
    # The pre-release handshake (design section 4.0-9): a write or ops worker
    # blocks here until the supervisor releases it with one G on fd 3; EOF
    # refuses the job before the namespace even exists. Read-only jobs and
    # the cold-start probe never touch fd 3. The read is one byte; the close
    # guarantees agy never holds the handshake pipe.
    printf 'if [ "$access" = workspace-write ] || [ "$access" = ops ]; then\n'
    printf '    tok=$(dd bs=1 count=1 <&3 2>/dev/null) || true\n'
    printf '    [ "$tok" = G ] || exit 125\n'
    printf '    exec 3<&-\n'
    printf 'fi\n'
    printf 'root_flag="--ro-bind"\n'
    printf 'if [ "$access" = workspace-write ] || [ "$access" = ops ]; then root_flag="--bind"; fi\n'
    printf 'mount_args=""\n'
    # The ops gateway socket of THIS job, bound only when the resolved access
    # is ops and the supervisor recorded this job's id. The variable stays
    # empty for every other access level (and when the daemon has not opened
    # the socket): the worker then runs with no ops socket at all, and
    # agy-ops calls fail at connect. The id is consumed by the wrapper and
    # unset before agy execs; the fixed /run/agy-ops/job.sock target is what
    # the narrow client dials, so no host path or other job's socket ever
    # exists in the worker view.
    printf 'ops_bind=""\n'
    # AGY_OPS_JOBS_DIR overrides the jobs dir only for launch fixtures that
    # run the wrapper without the namespace; it is never set in production
    # (the default is the namespaced path), and the supervisor's strict
    # worker env allowlist means the worker cannot inject it either: the
    # bind happens here, from the supervisor-provided environment, before
    # agy exists.
    printf 'jobs_dir="${AGY_OPS_JOBS_DIR:-/run/agy-ops/jobs}"\n'
    printf 'if [ "$access" = ops ] && [ -n "${AGY_WORKER_OPS_JOB_ID:-}" ] && [ -S "$jobs_dir/$AGY_WORKER_OPS_JOB_ID.sock" ]; then\n'
    printf '    ops_bind="--bind $jobs_dir/$AGY_WORKER_OPS_JOB_ID.sock /run/agy-ops/job.sock"\n'
    printf 'fi\n'
    printf '#__agy_access_end\n'
    if [ "$PI_WORKSPACE_KIND" != snapshot ]; then
        # Per-mount bind blocks: each mount is baked with the min rank its
        # row declared, and the wrapper appends it to mount_args only when
        # the job's access reaches that rank (ro rows always bind read-only;
        # rw rows bind read-write for every job that can see them, since a
        # read-only job's rank never reaches their min). The accumulated
        # variable is spliced UNQUOTED into the exec line on purpose: every
        # path in it passed the launcher's character-set check, and set -f
        # (top of script) makes the expansion split-and-no-glob. The blocks
        # sit BEFORE the exec: a comment or if-statement landing inside the
        # backslash-continued exec command would terminate the logical line
        # (MEASURED 2026-12-03) and truncate the mount set out of it.
        mount_idx=0
        for mount_id in $MOUNT_IDS; do
            mount_idx=$((mount_idx+1))
            host=$(printf '%s\n' $MOUNT_HOSTS | sed -n "${mount_idx}p")
            ro=$(printf '%s\n' $MOUNT_ROS | sed -n "${mount_idx}p")
            minacc=$(printf '%s\n' $MOUNT_MINACC | sed -n "${mount_idx}p")
            minrank=$(mount_rank "$minacc")
            printf '# mount %s: min_access %s\n' "$mount_id" "$minacc"
            printf 'if [ "$arank" -ge %d ]; then\n' "$minrank"
            if [ "$ro" = ro ]; then
                printf '    mount_args="$mount_args --ro-bind %s /mounts/%s"\n' "$host" "$mount_id"
            else
                printf '    if [ "$access" = read-only ]; then mbind="--ro-bind"; else mbind="--bind"; fi\n'
                printf '    mount_args="$mount_args $mbind %s /mounts/%s"\n' "$host" "$mount_id"
            fi
            printf 'fi\n'
        done
    fi
    printf 'export HOME=/home/worker\n'
    printf 'export PATH=/usr/local/bin:/usr/bin:/bin\n'
    if [ "$PI_WORKSPACE_KIND" != snapshot ] && [ -n "$PI_TOOLCHAIN_DIR" ]; then
        printf 'export PATH=/opt/go/bin:/usr/local/bin:/usr/bin:/bin\n'
    fi
    printf "export LANG='%s'\n" "$PI_LANG"
    printf "export TZ='%s'\n" "$PI_TZ"
    if [ -n "$PI_PROXY_URL" ]; then
        printf "export HTTPS_PROXY='%s'\n" "$PI_PROXY_URL"
        printf "export HTTP_PROXY='%s'\n" "$PI_PROXY_URL"
        printf "export NO_PROXY=localhost,127.0.0.1,::1\n"
    fi
    printf 'exec "%s" \\\n' "$PI_BWRAP"
    printf '  --ro-bind /usr /usr \\\n'
    printf '  --ro-bind-try /lib /lib \\\n'
    printf '  --ro-bind-try /lib64 /lib64 \\\n'
    printf '  --ro-bind-try /bin /bin \\\n'
    printf '  --dev /dev \\\n'
    printf '  --unshare-pid \\\n'
    printf '  --proc /proc \\\n'
    printf '  --cap-drop ALL \\\n'
    printf '  --die-with-parent \\\n'
    printf '  --ro-bind-try /etc/ssl /etc/ssl \\\n'
    printf '  --ro-bind-try /etc/resolv.conf /etc/resolv.conf \\\n'
    printf '  --ro-bind-try /etc/hosts /etc/hosts \\\n'
    printf '  --tmpfs /tmp \\\n'
    printf '  --tmpfs /run \\\n'
    printf '  --tmpfs /home \\\n'
    printf '  --tmpfs /home/worker \\\n'
    # The worker's view of the project: the neutral mount point agy and the
    # caller's --add-dir arguments speak. It is bound from the outer
    # namespace's snapshot mount, never from the host path, so nothing
    # inside the worker can name the host directory the snapshot came from.
    printf '  "$root_flag" /snapshot /workspace \\\n'
    if [ "$PI_WORKSPACE_KIND" != snapshot ]; then
        printf '  --ro-bind /stage/hooks /workspace/.agents \\\n'
        printf '  --ro-bind /stage/git-config /workspace/.git/config \\\n'
        printf '  --ro-bind /stage/git-hooks /workspace/.git/hooks \\\n'
        printf '  $mount_args \\\n'
        printf '  --size %s --tmpfs /gocache \\\n' "$PI_GOCACHE_BYTES"
        printf '  --setenv GOPROXY off \\\n'
        printf '  --setenv GOSUMDB off \\\n'
        printf '  --setenv GOTOOLCHAIN local \\\n'
        printf '  --setenv PIP_NO_INDEX 1 \\\n'
        printf '  --setenv NPM_CONFIG_OFFLINE true \\\n'
        printf '  --setenv GOCACHE /gocache \\\n'
    fi
    if [ "$PI_WORKSPACE_KIND" != snapshot ] && [ -n "$PI_TOOLCHAIN_DIR" ]; then
        printf '  --ro-bind %s /opt/go \\\n' "$PI_TOOLCHAIN_DIR"
    fi
    if [ -n "$PI_AGY_CONFIG_DIR" ]; then
        # The service identity is the worker's own, but it never arrives as a
        # writable host mount: /seed is the READ-ONLY staged copy (bound by
        # the outer namespace), and each job starts with a fresh copy of it
        # on a size-limited tmpfs (the seed line below runs inside the
        # namespace before agy). A stuck or malicious job therefore cannot
        # fill the host disk through its agy config, and no job's writes
        # (token refreshes included) survive into the next job; re-provision
        # the service identity if a provider rotates refresh tokens between
        # jobs (see README.md).
        printf '  --ro-bind-try /seed /seed \\\n'
        # The session channels exist only under managed-only: binding them
        # into a disabled worker would hand it the retained live session
        # subset and a writable control-plane directory after a Phase
        # 3.4 rollback to disabled (the rollback must close path B, not keep
        # its mounts). The capture slot is the tmpfs-backed sessions-out
        # subtree (the outer namespace mounts it over /state/sessions-out
        # with a kernel-enforced --size): the worker still sees it under the
        # neutral writable /sessout/current spelling, but a flooding or
        # injected worker hits ENOSPC on the tmpfs instead of filling the
        # host disk, and the control plane's budget never has to evict
        # sessions-out to make that true. It is never bound otherwise.
        if [ "$PI_SESSION_POLICY" = managed-only ]; then
            printf '  --ro-bind-try /sesslive/current /sesslive/current \\\n'
            printf '  --bind-try /state/sessions-out/current /sessout/current \\\n'
        fi
        printf '  --size %s --tmpfs /home/worker/.gemini \\\n' "$PI_GEMINI_TMPFS_BYTES"
    else
        # No service identity provisioned: agy starts unconfigured, and the
        # cold-start check in the entrypoint refuses the service when agy
        # cannot answer in that state. The tmpfs is still size-bounded: an
        # unconfigured agy must not become the one unbounded writable path.
        printf '  --size %s --tmpfs /home/worker/.gemini \\\n' "$PI_GEMINI_TMPFS_BYTES"
    fi
    printf '  --ro-bind /stage/bin/agy-real /agy/agy \\\n'
    if [ "$PI_ACCESS_CEILING" = ops ]; then
        # The narrow worker-side ops client and this job's own gateway
        # socket. Both lines are generation-time conditional on the ops
        # ceiling: RO/RW wrappers carry neither, and $ops_bind stays empty
        # at runtime for every non-ops access level (set -f makes the empty
        # unquoted expansion zero words).
        printf '  --ro-bind /stage/bin/agy-ops /agy/agy-ops \\\n'
        printf '  $ops_bind \\\n'
    fi
    printf '  -- \\\n'
    if [ -n "$PI_AGY_CONFIG_DIR" ]; then
        # Seed the fresh .gemini from the read-only staged copy, then exec
        # agy with the wrapper's own arguments. The cp is best effort: a
        # missing /seed leaves an empty .gemini, which the cold-start check
        # would already have refused the service over.
        # The cd lands agy in the job's worker-view cwd: the control plane no
        # longer binds the snapshot at /workspace, so the supervisor cannot
        # exec with that directory and hands the spelling over via
        # AGY_WORKER_CWD instead (unset falls back to the project root).
        # The session block (AGY_SESSION_IN/OUT, managed-only) merges the
        # handle's stored subset over the seed after the seed copy, and after
        # agy exits copies the whitelisted subset back into the capture outbox
        # (path B, docs/pi-sandbox-hardening.md §3 T6). Without those vars the
        # block is exactly the old shape: seed, exec, exit with agy's code.
        # The three control-plane variables are unset before agy execs: they
        # are the wrapper's and the generated entrypoint's to consume, never
        # the worker's environment (the capture code stashes the outbox path
        # in a shell variable first). Both stages also apply in the
        # no-identity branch below.
        printf '  /bin/sh -c '\''unset AGY_WORKER_ACCESS; cd "${AGY_WORKER_CWD:-/workspace}" 2>/dev/null || true; cp -a /seed/. /home/worker/.gemini/ 2>/dev/null || true; if [ -n "${AGY_SESSION_IN:-}" ] && [ -d "$AGY_SESSION_IN" ]; then cp -a "$AGY_SESSION_IN/." /home/worker/.gemini/ 2>/dev/null || true; fi; if [ -z "${AGY_SESSION_OUT:-}" ]; then unset AGY_WORKER_CWD AGY_SESSION_IN AGY_SESSION_OUT AGY_WORKER_OPS_JOB_ID; exec /agy/agy "$@"; fi; SESSION_OUT_DIR=$AGY_SESSION_OUT; unset AGY_WORKER_CWD AGY_SESSION_IN AGY_SESSION_OUT AGY_WORKER_OPS_JOB_ID; /agy/agy "$@"; rc=$?; mkdir -p "$SESSION_OUT_DIR/antigravity-cli/cache" 2>/dev/null; for d in brain conversations implicit; do cp -a "/home/worker/.gemini/antigravity-cli/$d" "$SESSION_OUT_DIR/antigravity-cli/" 2>/dev/null; done; cp -a "/home/worker/.gemini/antigravity-cli/jetbox_summaries_proto.pb" "$SESSION_OUT_DIR/antigravity-cli/jetbox_summaries_proto.pb" 2>/dev/null; cp -a "/home/worker/.gemini/antigravity-cli/cache/last_conversations.json" "$SESSION_OUT_DIR/antigravity-cli/cache/last_conversations.json" 2>/dev/null; exit $rc'\'' agy "$@"\n'
    else
        printf '  /bin/sh -c '\''unset AGY_WORKER_ACCESS; cd "${AGY_WORKER_CWD:-/workspace}" 2>/dev/null || true; unset AGY_WORKER_CWD AGY_SESSION_IN AGY_SESSION_OUT AGY_WORKER_OPS_JOB_ID; exec /agy/agy "$@"'\'' agy "$@"\n'
    fi
} > "$stage/bin/agy-wrapped"
chmod 555 "$stage/bin/agy-wrapped"
# Preserve the v1 wrapper shape: the access selector, the rank helper, the
# fd 3 handshake barrier and the mount machinery exist only for writable
# workspaces. Snapshot deployments keep the historical fixed RO bind and do
# not consume an access variable, so the whole marked access block is
# deleted; the root bind line falls back to its literal spelling.
if [ "$PI_WORKSPACE_KIND" = snapshot ]; then
    sed -i \
        -e '/^#__agy_access_begin$/,/^#__agy_access_end$/d' \
        -e 's|"$root_flag" /snapshot|--ro-bind /snapshot|' \
        -e 's/unset AGY_WORKER_ACCESS; //' \
        "$stage/bin/agy-wrapped"
fi

# launch.sh: the control-plane entrypoint inside the outer namespace. It
# reads the token from the mounted control file (never from an argv), runs
# the cold-start worker check, and only then execs the server. A worker that
# cannot even start its own namespace refuses the service here, before any
# job exists.
{
    printf '#!/bin/sh\n'
    printf '# Control-plane entrypoint written by launch-pi.sh; do not edit in place.\n'
    printf 'set -eu\n'
    printf 'export HOME=/home\n'
    printf 'export PATH=/usr/local/bin:/usr/bin:/bin\n'
    printf "export LANG='%s'\n" "$PI_LANG"
    printf "export TZ='%s'\n" "$PI_TZ"
    if [ -n "$PI_CGROUP" ]; then
        printf '# Enroll this process tree into the prepared cgroup subtree BEFORE the
'
        printf '# cold-start probe: resource caps and the nft egress whitelist scope apply
'
        printf '# from here on, worker included (membership is inherited), so the probe
'
        printf '# itself is bounded and egress-scoped like every later job.
'
        # The supervisor spawns job groups as children of this cgroup.
        # Enrolling in control/ would make jobs/ a sibling, which the kernel
        # rejects for CLONE_INTO_CGROUP; keep the supervisor at the delegated
        # unit root and use control/ only as a reserved layout directory.
        printf 'echo "$$" > /cgroup/cgroup.procs\n'
    fi
    printf '# Cold start: the worker path (wrapper, inner namespace, pinned agy) must\n'
    printf '# answer before the service opens its port. This runs BEFORE any\n'
    printf '# AGY_MCP_* variable is exported, so the probe proves the worker starts\n'
    printf '# without ever holding the bearer token in its environment.\n'
    printf '/stage/bin/agy-wrapped --version >/dev/null\n'
    printf 'export AGY_MCP_PROFILE=pi\n'
    if [ "$PI_WORKSPACE_KIND" != snapshot ]; then
        printf 'export AGY_MCP_CLIENT_ACL=/stage/client-acl.json\n'
        printf "export AGY_MCP_GIT_BIN='%s'\n" "$AGY_MCP_GIT_BIN"
        if [ "$PI_ACCESS_CEILING" != read-only ]; then
            printf 'export AGY_MCP_WORKSPACE_MIN_FREE=%s\n' "$PI_WORKSPACE_MIN_FREE"
        fi
        printf 'export AGY_MCP_OPS_ISSUED_FILE=/control-interlock/ops-issued\n'
        if [ "$PI_ACCESS_CEILING" = ops ]; then
            printf 'export AGY_MCP_OPSD_SOCKET=/run/agy-ops/ctl.sock\n'
        fi
    fi
    printf "export AGY_MCP_PROJECT_ID='%s'\n" "$PI_PROJECT_ID"
    printf "export AGY_MCP_INSTANCE_ID='%s'\n" "$PI_INSTANCE_ID"
    printf 'export AGY_MCP_STATE_DIR=/state\n'
    printf 'export AGY_MCP_ALLOWED_ROOTS=/workspace\n'
    printf 'export AGY_MCP_DEFAULT_CWD=/workspace\n'
    printf 'export AGY_MCP_FORCE_SANDBOX=true\n'
    # The project manifest is how the control plane learns the project it
    # serves and where the snapshot lives. Without it the profile refuses to
    # start, so a bare start outside the controlled pipeline cannot serve.
    printf 'export AGY_MCP_PROJECT_MANIFEST=/stage/project-manifest.json\n'
    printf "export AGY_MCP_SNAPSHOT_FINGERPRINT='%s'\n" "$PI_SNAPSHOT_FINGERPRINT"
    # The Host allowlist the bridge deployment publishes. The bridge forwards
    # the client's Host header, so the server must admit the published endpoint
    # and its own listen address, and refuse anything else.
    printf "export AGY_MCP_HTTP_ALLOWED_HOSTS='%s'\n" "$PI_ALLOWED_HOSTS"
    # Agent selection is off by default under the profile: an agent name is a
    # host-side concept a caller cannot be trusted to pick. Opening it is a
    # deliberate act that also names the whitelist.
    printf 'export AGY_MCP_DISABLE_AGENT_SELECTION=true\n'
    printf "export AGY_MCP_SESSION_POLICY='%s'\n" "$PI_SESSION_POLICY"
    if [ "$PI_SESSION_POLICY" = managed-only ]; then
        printf "export AGY_MCP_SESSION_TTL='%s'\n" "$PI_SESSION_TTL"
    fi
    printf 'export AGY_MCP_DISABLE_CONTINUE_LATEST=true\n'
    printf "export AGY_MCP_MAX_TIMEOUT='%s'\n" "$PI_MAX_TIMEOUT"
    printf "export AGY_MCP_MAX_CONCURRENCY='%s'\n" "$PI_MAX_CONCURRENCY"
    printf "export AGY_MCP_SYNC_WAIT_CAP='%s'\n" "$PI_SYNC_WAIT_CAP"
    printf 'export AGY_MCP_REQUIRE_HTTP_TOKEN=true\n'
    printf 'export AGY_MCP_HTTP_TOKEN="$(cat /stage/run-control/token)"\n'
    # Model-decision routing. Mode and failure semantics are always exported
    # (the server validates them); the endpoint, token and policy settings
    # only when routing is on, so an off deployment carries no decision
    # topology in the environment at all.
    printf "export AGY_MCP_MODEL_DECISION='%s'\n" "$AGY_MCP_MODEL_DECISION"
    printf "export AGY_MCP_MODEL_DECISION_ON_FAILURE='%s'\n" "$AGY_MCP_MODEL_DECISION_ON_FAILURE"
    if [ "$AGY_MCP_MODEL_DECISION" != off ]; then
        printf "export AGY_MCP_DECISION_ENDPOINT='%s'\n" "$AGY_MCP_DECISION_ENDPOINT"
        printf 'export AGY_MCP_DECISION_TOKEN_FILE=/stage/decision-token\n'
        printf "export AGY_MCP_DECISION_POLICY_ID='%s'\n" "$AGY_MCP_DECISION_POLICY_ID"
        printf "export AGY_MCP_DECISION_SCENARIO='%s'\n" "$AGY_MCP_DECISION_SCENARIO"
        printf "export AGY_MCP_DECISION_TASK='%s'\n" "$AGY_MCP_DECISION_TASK"
        printf "export AGY_MCP_DECISION_TIMEOUT='%s'\n" "$AGY_MCP_DECISION_TIMEOUT"
    fi
    printf 'export AGY_MCP_AGY_PATH=/stage/bin/agy-wrapped\n'
    printf 'exec /stage/bin/agy-mcp -http "%s"\n' "$PI_LISTEN_ADDR"
} > "$stage/launch.sh"
chmod 555 "$stage/launch.sh"

# Stage a private copy of the host resolver configuration and bind THAT into
# the outer namespace, never the live /etc/resolv.conf: NetworkManager (and
# friends) replace that file by rename or bind-slap, and a host-side mount
# event propagates into this long-lived namespace and covers the pinned bind
# (MEASURED 2026-12-04: a 10:26 rewrite left the running instance's outer
# bind dangling; every worker spawn then failed with bwrap "Can't bind mount
# ... resolv.conf ... No such file or directory" until the next service
# restart). A staged copy owned by the launcher's user is immune to host-side
# mount churn and refreshes on every restart, which is the only moment the
# outer namespace is rebuilt anyway. The copy is mandatory when the host file
# exists: a silently missing resolver config would degrade every worker.
if [ -e /etc/resolv.conf ]; then
    cp /etc/resolv.conf "$stage/resolv.conf" || die "staging /etc/resolv.conf failed"
else
    : > "$stage/resolv.conf" || die "creating $stage/resolv.conf failed"
fi

# Path B session channels: per-handle capture outboxes and the live injection
# subset, both under the state dir. The control plane populates live/ and
# reads out/ through /state; the inner worker namespace gets live/ read-only
# and out/ writable through the two fixed binds in the generated wrapper
# (managed-only injects through AGY_SESSION_IN/OUT; disabled/allow instances
# leave them empty and the channels stay inert). Under managed-only the
# sessions-out subtree is additionally covered by the outer namespace's
# size-bounded tmpfs above, so the host dir created here stays empty and
# only backs the mountpoint.
mkdir -p "$PI_STATE_DIR/sessions-live" "$PI_STATE_DIR/sessions-out" \
    || die "creating session channel dirs failed"

# The capture slot must not be a writable host directory: a stuck or injected
# worker that finds /sessout/current through /proc/self/mountinfo could fill
# the host partition, and no control-plane sweep bounds it in flight
# (enforceStateBudget removes only terminal jobs/<id> dirs; the periodic sweep
# runs at JobTTL/2, so the slot and lagging outboxes are unbounded between
# sweeps). Under managed-only the outer namespace therefore mounts a
# size-bounded tmpfs over the state dir's sessions-out subdir, so the slot
# and every archived outbox live in kernel-bounded memory charged to this
# unit's MemoryMax: a flooding worker hits ENOSPC instead of the host disk.
# The control plane reads the same subtree through /state, so no manager
# path changes. MEASURED (sandbox bwrap, 2026-12-05): the tmpfs composes
# over the earlier --bind, hides the host dir, and enforces the size.
# The trade is explicit: outboxes that were never synced (a completed job
# whose Status was never polled) are lost on a service restart, while minted
# handles and their injected subsets (sessions/, on the state disk) are
# unaffected. run_sync and run+wait sync the outbox within the completing
# call, so the normal paths never sit in that window.
SESSION_OUT_TMPFS=""
if [ "$PI_SESSION_POLICY" = managed-only ]; then
    SESSION_OUT_TMPFS="--size $PI_SESSION_OUT_BYTES --tmpfs /state/sessions-out"
fi

# ---------------------------------------------------------------------------
# Launch the control plane inside the outer namespace.
# ---------------------------------------------------------------------------

# The instance's cgroup subtree is bound read-write into the control plane's
# view (at the fixed path /cgroup) so the generated entrypoint can enroll the
# server into it; membership is inherited by every child, worker included.
# The worker's inner namespace binds none of it.
CG_BIND=""
if [ -n "$PI_CGROUP" ]; then
    CG_BIND="--bind $PI_CGROUP /cgroup"
fi
WORKSPACE_BIND="--ro-bind"
if [ "$PI_WORKSPACE_KIND" != snapshot ]; then
    WORKSPACE_BIND="--bind"
fi
INTERLOCK_BIND=""
CGROUP_SELF_BIND=""
if [ "$PI_WORKSPACE_KIND" != snapshot ]; then
    INTERLOCK_BIND="--bind $PI_CONTROL_DIR/interlock /control-interlock"
    if [ -n "$PI_CGROUP" ]; then
        CGROUP_SELF_BIND="--bind $PI_CGROUP $PI_CGROUP"
    fi
fi
OPSD_BIND=""
OPSD_JOBS_BIND=""
if [ "$PI_ACCESS_CEILING" = ops ]; then
    # The outer namespace's /run is a private tmpfs, so the daemon socket is
    # bound by its host path at the same in-namespace location. The per-job
    # sockets directory is bound at the matching private path: workers reach
    # their own socket only through the wrapper's single-socket bind, and
    # the control socket stays reachable from the control plane alone.
    OPSD_BIND="--bind $PI_OPSD_SOCKET /run/agy-ops/ctl.sock"
    OPSD_JOBS_BIND="--bind $PI_OPSD_JOB_SOCKET_DIR /run/agy-ops/jobs"
fi

# The snapshot is bound at the neutral path the project manifest names as
# its snapshot root, NOT at /workspace: the control plane runs in the host
# view, where no /workspace mount exists, and the mapping from the worker
# view (/workspace) onto this path is what the server implements from the
# manifest. Binding it at /workspace here would give the control plane the
# very mount the mapping is meant to abstract away. The comment lives ABOVE
# the exec because a comment line inside a backslash-continued command
# terminates the logical line (MEASURED 2026-12-03: bwrap ran without the
# snapshot bind and the command tail and printed its usage instead).
exec "$PI_BWRAP" \
    --clearenv \
    --ro-bind /usr /usr \
    --ro-bind-try /lib /lib \
    --ro-bind-try /lib64 /lib64 \
    --ro-bind-try /bin /bin \
    --dev /dev \
    --proc /proc \
    --ro-bind-try /etc/ssl /etc/ssl \
    --ro-bind "$stage/resolv.conf" /etc/resolv.conf \
    --ro-bind-try /etc/hosts /etc/hosts \
    --ro-bind-try /etc/nsswitch.conf /etc/nsswitch.conf \
    --ro-bind-try /etc/passwd /etc/passwd \
    --tmpfs /tmp \
    --tmpfs /home \
    --tmpfs /run \
    --ro-bind-try /sys /sys \
    $WORKSPACE_BIND "$PI_SNAPSHOT_DIR" "$PI_SNAPSHOT_MOUNT" \
    --bind "$PI_STATE_DIR" /state \
    $SESSION_OUT_TMPFS \
    --ro-bind "$stage" /stage \
    --ro-bind-try "$PI_CONTROL_DIR/gemini" /seed \
    --bind "$PI_STATE_DIR/sessions-live" /sesslive \
    $CG_BIND \
    $INTERLOCK_BIND \
    $CGROUP_SELF_BIND \
    $OPSD_BIND \
    $OPSD_JOBS_BIND \
    $MOUNT_OUTER_BINDS \
    --die-with-parent \
    --new-session \
    -- \
    /bin/sh /stage/launch.sh
