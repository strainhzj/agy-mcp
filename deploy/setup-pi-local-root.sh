#!/bin/sh
# setup-pi-local-root.sh: one-time (idempotent) root-side preparation for a
# protected pi instance on a host WITHOUT systemd (a container): a writable
# cgroup subtree with resource limits, owned by the running user, plus an
# nftables egress whitelist scoped to that subtree. Everything the instance
# does afterwards runs as the unprivileged user; this script only prepares
# the kernel boundaries the systemd unit would otherwise enforce.
#
#   sudo ./setup-pi-local-root.sh [cgroup-path] [run-user] [proxy-port]
#
# Defaults: /sys/fs/cgroup/agy-pi-review, piagent, 3128.
# The launcher enrolls itself when PI_CGROUP names the subtree (it refuses a
# set-but-unusable PI_CGROUP, so ordering matters: run this first).
#
# PI_SETUP_DRY_RUN=1 validates the derived nftables ruleset with nft --check
# against the host kernel and exits without touching the cgroup hierarchy or
# the live ruleset: the precheck a deployment run should start with.
#
# If the container runtime forbids remounting the cgroup hierarchy
# read-write, resource caps AND the cgroup-scoped egress rules are
# unavailable: the deployment falls back to the residuals documented in
# README.md and the endpoint must not be exposed without accepting them.
set -eu

CG=${1:-/sys/fs/cgroup/agy-pi-review}
RUN_USER=${2:-piagent}
PROXY_PORT=${3:-3128}
# Comma-separated outbound TCP port whitelist (defaults to the proxy port).
# On a host where agy reaches the model endpoints directly, pass 443 here
# (and keep the proxy port if one is used); the whitelist is destination
# port only, so keep the list to exactly what the model traffic needs.
ALLOW_TCP=${PI_SETUP_ALLOW_TCP:-$PROXY_PORT}
# Optional destination IP the allowed TCP ports may connect to (for example
# the proxy host, 192.168.5.60). Without it the whitelist stays
# destination-port-only, which lets the instance reach ANY host on those
# ports; set it whenever the egress peer is a fixed address.
ALLOW_DST=${PI_SETUP_DST:-}
MEM_MAX=${PI_SETUP_MEM_MAX:-1G}
CPU_MAX=${PI_SETUP_CPU_MAX:-200000 100000}
PIDS_MAX=${PI_SETUP_PIDS_MAX:-128}
# The nft table is recreated on every run, so each instance of a multi-project
# deployment needs its own table name or a second run would delete the first
# instance's egress whitelist. Default keeps the historical single-instance
# name; a second instance passes its own (for example PI_SETUP_TABLE=agy_pi_p2).
TABLE=${PI_SETUP_TABLE:-agy_pi_review}
# PI_SETUP_DRY_RUN=1: derive everything, parse the ruleset with nft --check,
# print it, and exit before any real mutation (no remount, no controller
# enablement, no limits, no ownership, no live table replacement). Because
# the kernel resolves socket cgroupv2 paths during check mode, the dry run
# DOES create the empty target subtree (mkdir only) and removes it again if
# it created it: without that, every rule fails the path check on a fresh
# host and the precheck cannot run before the real setup.
DRY_RUN=${PI_SETUP_DRY_RUN:-}

die() {
    printf 'setup-pi-local-root: %s\n' "$1" >&2
    exit 1
}

[ "$(id -u)" = 0 ] || die "run as root (sudo)"
command -v nft >/dev/null || die "nft not found"
if [ -z "$DRY_RUN" ]; then
    command -v mountpoint >/dev/null || die "mountpoint not found"
fi
id "$RUN_USER" >/dev/null || die "user $RUN_USER does not exist"

# Validate CG's position under the cgroup2 root BEFORE any mutation (the
# order matters: the cgroup block below mkdirs, writes limits into and
# chowns "$CG", so a bad argument must die here rather than act first and
# validate later).
# Both the level and the path of a socket cgroupv2 match are relative to the
# cgroup2 mount root, so both derive from CG's position under the asserted
# mountpoint: a hardcoded level silently misses any nested subtree, and a
# basename mismatches once the subtree is nested (or collides with a
# same-named directory elsewhere).
CG_ROOT=/sys/fs/cgroup
case "$CG" in
    "") die "cgroup path is empty" ;;
    "$CG_ROOT") die "cgroup $CG is the cgroup2 root; the egress whitelist needs a subtree" ;;
    "$CG_ROOT"/*) ;;
    *) die "cgroup $CG is not under the cgroup2 root $CG_ROOT" ;;
esac
# Normalize trailing slashes: they would otherwise inflate the level count
# and produce a path nft cannot match.
while [ "${CG%/}" != "$CG" ]; do CG=${CG%/}; done
CG_REL=${CG#"$CG_ROOT"/}
[ -n "$CG_REL" ] || die "cgroup $CG is the cgroup2 root; the egress whitelist needs a subtree"
LVL=$(printf '%s' "$CG_REL" | awk '{ n = 1; for (i = 1; i <= length($0); i++) if (substr($0, i, 1) == "/") n++; print n }')

if [ -z "$DRY_RUN" ]; then
# --- cgroup subtree with limits -------------------------------------------
mountpoint -q /sys/fs/cgroup || die "/sys/fs/cgroup is not a mountpoint"
if ! mount -o remount,rw /sys/fs/cgroup 2>/dev/null; then
    die "cannot remount /sys/fs/cgroup rw; the runtime forbids mount, so resource caps and the cgroup-scoped egress rules cannot work (see README.md residuals)"
fi
for c in memory cpu pids; do
    grep -qw "$c" /sys/fs/cgroup/cgroup.controllers \
        || die "$c controller not available at the container's cgroup root"
done
# Enable the controllers for the subtree we are about to create. The
# no-internal-process constraint does not apply to the hierarchy root, which
# in the container is this deployment's own service cgroup.
for c in memory cpu pids; do
    grep -qw "$c" /sys/fs/cgroup/cgroup.subtree_control || echo "+$c" > /sys/fs/cgroup/cgroup.subtree_control
done
mkdir -p "$CG"
echo "$MEM_MAX" > "$CG/memory.max"
echo "$CPU_MAX" > "$CG/cpu.max"
echo "$PIDS_MAX" > "$CG/pids.max"
chown -R "$RUN_USER" "$CG"
chmod 700 "$CG"
fi

# --- nftables egress whitelist scoped to the instance cgroup ---------------
# The whole instance tree (server, supervisor, worker, hooks) lives in the
# subtree above, so these rules are the network boundary for everything the
# instance spawns. The chain policy stays accept because the chain sees the
# whole host's output; every rule below is scoped to this instance's cgroup.
# The shape is: accept the instance's own established/related traffic (its
# HTTP replies leave from the same cgroup and are otherwise dropped by the
# final rule), accept exactly the outbound it needs, then drop everything
# else it sends. UDP 53 stays open for resolver traffic (unpinned: it
# reaches any destination over UDP/53 and both IP families; the deployment
# talks to the model proxy by IP literal, so nothing here needs DNS, and a
# stricter deployment should pin ip daddr or drop this rule); when
# ALLOW_DST names the egress peer, TCP is further pinned to that address.
# A separate IPv6 drop is unnecessary: the final rule is family inet, which
# already matches IPv6, and with ALLOW_DST set the TCP accept is ip daddr
# only, so IPv6 egress falls through to the drop.
# Known container caveat (see deploy/README.md): the cgroup block above was
# written for a privileged container whose /sys/fs/cgroup IS the hierarchy
# root it enrolls into; on cgroup-namespaced runtimes the controller and
# delegation steps and the socket cgroupv2 level derivation need rework
# before this path is usable.
case "$ALLOW_TCP" in
    *,*) PORT_MATCH="{ $ALLOW_TCP }" ;;
    *)   PORT_MATCH="$ALLOW_TCP" ;;
esac
# The ruleset is staged into a file before nft sees it: command substitution
# strips trailing newlines, and an inline heredoc that interpolates a
# captured rule line fuses it with the next one into a syntax error
# (MEASURED shape: the remediation review's R-1). nft --check parses the
# file against the real kernel before anything is applied, so a syntax or
# semantic error refuses the setup without touching the live ruleset.
RULES_FILE=$(mktemp "${TMPDIR:-/tmp}/agy-nft-rules.XXXXXX")
# The kernel validates socket cgroupv2 paths during nft --check, so the
# subtree must exist even in check mode. A dry run creates it empty (mkdir
# only: no controllers enabled, no limits written, no ownership) and removes
# again exactly the directories it created; a pre-existing subtree (a real
# setup ran before) is validated as-is and left alone.
CG_CREATED=""
cg_cleanup() {
    rm -f "$RULES_FILE"
    if [ -n "$CG_CREATED" ]; then
        d="$CG"
        while [ "$d" != "$CG_ROOT" ] && [ "$d" != "/" ] && [ -n "$d" ]; do
            rmdir "$d" 2>/dev/null || break
            d=$(dirname "$d")
        done
    fi
}
trap cg_cleanup EXIT
if [ -n "$DRY_RUN" ] && [ ! -d "$CG" ]; then
    mkdir -p "$CG" || die "dry-run cannot create the validation subtree $CG"
    CG_CREATED=1
fi
{
    printf 'table inet %s {\n' "$TABLE"
    printf '\tchain egress {\n'
    printf '\t\ttype filter hook output priority filter; policy accept;\n'
    printf '\t\tsocket cgroupv2 level %s "%s" ct state established,related counter accept\n' "$LVL" "$CG_REL"
    case "$ALLOW_DST" in
        '')
            printf '\t\tsocket cgroupv2 level %s "%s" tcp dport %s counter accept\n' "$LVL" "$CG_REL" "$PORT_MATCH"
            ;;
        *)
            printf '\t\tsocket cgroupv2 level %s "%s" ip daddr %s tcp dport %s counter accept\n' "$LVL" "$CG_REL" "$ALLOW_DST" "$PORT_MATCH"
            ;;
    esac
    printf '\t\tsocket cgroupv2 level %s "%s" udp dport 53 counter accept\n' "$LVL" "$CG_REL"
    printf '\t\tsocket cgroupv2 level %s "%s" counter drop\n' "$LVL" "$CG_REL"
    printf '\t}\n'
    printf '}\n'
} > "$RULES_FILE"
nft -c -f "$RULES_FILE"
if [ -n "$DRY_RUN" ]; then
    printf 'dry-run: ruleset parsed clean (cgroup %s, level %s, path "%s"), staged at %s; nothing applied\n' "$CG" "$LVL" "$CG_REL" "$RULES_FILE"
    cat "$RULES_FILE"
    exit 0
fi
nft list table inet "$TABLE" >/dev/null 2>&1 && nft delete table inet "$TABLE"
nft -f "$RULES_FILE"

printf 'ok: cgroup %s (memory=%s cpu=%s pids=%s) owned by %s\n' "$CG" "$MEM_MAX" "$CPU_MAX" "$PIDS_MAX" "$RUN_USER"
printf 'ok: nft egress whitelist active for table "%s" (cgroup "%s" level %s): established/related accept, tcp %s accept%s, udp/53 accept, rest dropped\n' "$TABLE" "$CG_REL" "$LVL" "$PORT_MATCH" "$([ -n "$ALLOW_DST" ] && printf ' to %s' "$ALLOW_DST" || printf '')"
printf 'verify (as %s, after the instance starts): a probe from inside the\n' "$RUN_USER"
printf 'instance to an unrelated port must hang/deny while the proxy path works;\n'
printf 'a probe that SUCCEEDS means the boundary is absent and the endpoint must\n'
printf 'not be exposed.\n'
