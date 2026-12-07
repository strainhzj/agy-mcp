#!/usr/bin/env python3
"""Route a caller cwd to the right protected agy-mcp instance and drive it.

Discovery reads every run/*/pi.env under the repo: PI_SNAPSHOT_SRC names the
workspace the instance serves, PI_ALLOWED_HOSTS names the published endpoint,
and control/token carries the bearer. Resolution picks the instance whose
snapshot source is the longest ancestor of the caller cwd, maps the remainder
onto the worker view (/workspace/<rel>), and refuses without fallback when no
instance claims the cwd (docs/pi-sandbox-hardening.md 4.7: Pi picks the
authorized project endpoint; never guesses or falls back to another one).

The MCP transport is streamable HTTP: initialize once, then tools/call for
agy_run / agy_wait / agy_status / agy_cancel. agy_wait blocks server-side for
its wait argument, so per-request HTTP timeouts exceed it.

Examples:
  agyroute.py route --cwd /srv/workspaces/agy-mcp/internal/config --dry-run
  agyroute.py run --cwd /srv/workspaces/agy-mcp --prompt "..." --timeout 20m --wait-mins 25
  agyroute.py wait --cwd /srv/workspaces/agy-mcp --job-id J --wait 45s --deadline-mins 25
  agyroute.py status --job-id J
  agyroute.py cancel --job-id J
"""

import argparse
import glob
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

REPO = "/srv/workspaces/agy-mcp"
MOUNT = "/workspace"


def parse_env(path):
    env = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            env[key.strip()] = val.strip().strip('"')
    return env


def discover():
    """Return instance records: [{name, src, snapdir, endpoint, token_path}]."""
    found = []
    for path in sorted(glob.glob(os.path.join(REPO, "run", "*", "pi.env"))):
        env = parse_env(path)
        src = env.get("PI_WORKSPACE_SRC") or env.get("PI_SNAPSHOT_SRC")
        snapdir = env.get("PI_SNAPSHOT_DIR")
        hosts = env.get("PI_ALLOWED_HOSTS", "")
        if not (src and snapdir and hosts):
            continue
        ext = [h for h in hosts.split(",") if h and not h.startswith("127.")]
        if not ext:
            continue
        token_path = os.path.join(os.path.dirname(path), "control", "token")
        if not os.path.exists(token_path):
            # Never-started instance: no control token, nothing to route to.
            continue
        found.append({
            "name": env.get("PI_PROJECT_ID", os.path.basename(os.path.dirname(path))),
            "envfile": path,
            "src": os.path.realpath(src),
            "snapdir": snapdir,
            "endpoint": "http://%s/mcp" % ext[0],
            "token_path": token_path,
        })
    return found


def endpoint_alive(inst, token_override=None):
    """POST a ping; only a 200 means the instance is usable right now."""
    try:
        token = token_override or load_token(inst["token_path"])
    except (OSError, SystemExit):
        return False
    req = urllib.request.Request(
        inst["endpoint"],
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode(),
        headers={"Content-Type": "application/json",
                 "Accept": "application/json, text/event-stream",
                 "Authorization": "Bearer " + token},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status == 200
    except (urllib.error.URLError, urllib.error.HTTPError, OSError):
        return False


def route(cwd, instances, token_override=None):
    """Longest-prefix match of cwd against snapshot sources."""
    real = os.path.realpath(cwd)
    best = None
    for inst in instances:
        if real == inst["src"] or real.startswith(inst["src"] + os.sep):
            if best is None or len(inst["src"]) > len(best["src"]):
                best = inst
    if best is None:
        avail = ", ".join(i["src"] for i in instances) or "(none discovered)"
        raise SystemExit(
            "refused: no authorized instance serves cwd %s; served roots: %s"
            % (cwd, avail)
        )
    ties = [i for i in instances if i["src"] == best["src"]]
    if len(ties) > 1:
        alive = [i for i in ties if endpoint_alive(i)]
        if len(alive) == 1:
            best = alive[0]
        elif not alive:
            raise SystemExit(
                "instances %s claim %s but none is reachable; start one or"
                " remove the stale one" % (", ".join(i["name"] for i in ties), best["src"]))
        else:
            raise SystemExit(
                "ambiguous: instances %s are all live for %s; remove the"
                " redundant one" % (", ".join(i["name"] for i in alive), best["src"]))
    rel = os.path.relpath(real, best["src"])
    worker_cwd = MOUNT if rel == "." else MOUNT + "/" + rel.replace(os.sep, "/")
    if rel != ".":
        served = os.path.join(best["snapdir"], rel)
        if not os.path.isdir(served):
            raise SystemExit(
                "refused: %s is not in the served snapshot of %s; the instance"
                " snapshot is stale relative to the worktree. Re-run"
                " run/%s/prepare-snapshot.sh (piagent) and restart the unit."
                % (rel, best["name"], os.path.basename(os.path.dirname(best["envfile"])))
            )
    return best, worker_cwd


class Client:
    def __init__(self, endpoint, token):
        self.endpoint = endpoint
        self.token = token
        self.session = None
        self.next_id = 1

    def _post(self, payload, timeout=120):
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": "Bearer " + self.token,
        }
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        req = urllib.request.Request(
            self.endpoint, data=json.dumps(payload).encode("utf-8"),
            headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                sid = resp.headers.get("Mcp-Session-Id") or self.session
                ctype = resp.headers.get("Content-Type", "")
                body = resp.read().decode("utf-8", "replace")
                code = resp.status
        except urllib.error.HTTPError as err:
            raise SystemExit("http %s from %s: %s" % (err.code, self.endpoint, err.read()[:400]))
        self.session = sid
        want_id = payload.get("id")
        msg = None
        if "text/event-stream" in ctype:
            for line in body.splitlines():
                if not line.startswith("data:"):
                    continue
                try:
                    cand = json.loads(line[5:].strip())
                except ValueError:
                    continue
                if want_id is None or cand.get("id") == want_id:
                    msg = cand
        elif body.strip():
            msg = json.loads(body)
        if msg is None and want_id is not None:
            # Notifications legitimately get 202 with an empty body; only
            # requests (which carry an id) must come back with a response.
            raise SystemExit("no JSON-RPC response (http %s, %s): %.400s" % (code, ctype, body))
        if want_id is not None:
            return msg.get("result") if isinstance(msg, dict) else msg
        return msg
        if "error" in msg:
            raise SystemExit("jsonrpc error: %s" % json.dumps(msg["error"], ensure_ascii=False))
        return msg.get("result")

    def start(self):
        result = self._post({
            "jsonrpc": "2.0", "id": self.next_id, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                        "clientInfo": {"name": "agyroute", "version": "1.0"}}}, timeout=30)
        self.next_id += 1
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return result

    def call(self, tool, args, timeout=120):
        payload = {"jsonrpc": "2.0", "id": self.next_id,
                   "method": "tools/call", "params": {"name": tool, "arguments": args}}
        self.next_id += 1
        return self._post(payload, timeout=timeout)


def result_text(result):
    if not result:
        return ""
    parts = result.get("content") or []
    texts = [p.get("text", "") for p in parts if isinstance(p, dict)]
    return "\n".join(t for t in texts if t)


def load_token(path):
    with open(path, encoding="utf-8") as fh:
        token = fh.read().strip()
    if not token:
        raise SystemExit("empty token at %s; has the instance been started?" % path)
    return token


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["route", "run", "wait", "status", "cancel"])
    ap.add_argument("--cwd", default=os.getcwd())
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--prompt", required=False)
    ap.add_argument("--timeout", default="20m")
    ap.add_argument("--model", default=None)
    ap.add_argument("--job-id", default=None)
    ap.add_argument("--wait", default="45s")
    ap.add_argument("--wait-mins", type=int, default=25)
    ap.add_argument("--access", choices=["read-only", "workspace-write", "ops"], default="read-only")
    tokens = ap.add_mutually_exclusive_group()
    tokens.add_argument("--token-file", default=None, help="per-caller bearer token file (ACL instances)")
    tokens.add_argument("--token-env", default=None, help="environment variable holding the per-caller bearer token")
    args = ap.parse_args()

    token_override = None
    if args.token_file:
        token_override = load_token(args.token_file)
    elif args.token_env:
        token_override = os.environ.get(args.token_env, "").strip()
        if not token_override:
            raise SystemExit("token environment variable %s is empty or unset" % args.token_env)

    instances = discover()
    inst, worker_cwd = route(args.cwd, instances, token_override)
    print("instance=%s endpoint=%s" % (inst["name"], inst["endpoint"]))
    print("caller_cwd=%s worker_cwd=%s access=%s" % (args.cwd, worker_cwd or "(default /workspace)", args.access))

    if args.action == "route":
        return
    if args.dry_run:
        print("dry-run: no request sent")
        return

    token = token_override or load_token(inst["token_path"])
    client = Client(inst["endpoint"], token)
    client.start()

    run_args = {"prompt": args.prompt, "timeout": args.timeout, "access": args.access}
    if worker_cwd:
        run_args["cwd"] = worker_cwd
    if args.model:
        run_args["model"] = args.model

    if args.action == "run":
        result = client.call("agy_run", run_args)
        print(result_text(result))
        job_id = None
        try:
            structured = result.get("structuredContent") or {}
            job_id = structured.get("job_id") or structured.get("jobId")
        except AttributeError:
            pass
        if job_id is None:
            for line in result_text(result).splitlines():
                if "job_id" in line:
                    job_id = line.split(":", 1)[-1].strip().strip('"')
        if job_id is None:
            raise SystemExit("no job_id in agy_run response: %.800s" % json.dumps(result, ensure_ascii=False))
        args.job_id = job_id
        print("job_id=%s" % job_id)

    if args.action in ("run", "wait"):
        if not args.job_id:
            raise SystemExit("--job-id required")
        deadline = time.time() + args.wait_mins * 60
        final = None
        terminal = re.compile(r'"(state|status)"\s*:\\?"?\s*(done|SUCCESS|COMPLETED|FAILED|CANCELLED|TIMEOUT)\\?"?', re.I)
        while time.time() < deadline:
            result = client.call("agy_wait", {"job_id": args.job_id, "wait": args.wait})
            text = result_text(result)
            print(text)
            status = ""
            structured = result.get("structuredContent") if isinstance(result, dict) else None
            if isinstance(structured, dict):
                status = str(structured.get("state") or structured.get("status") or "")
            match = terminal.search(text)
            if match:
                status = match.group(2)
            if status.lower() in ("done", "success", "completed", "failed", "cancelled", "timeout"):
                final = text
                break
            time.sleep(2)
        if final is None:
            raise SystemExit("deadline exceeded; check agy_status later")
        return

    if args.action == "status":
        print(result_text(client.call("agy_status", {"job_id": args.job_id})))
    elif args.action == "cancel":
        print(result_text(client.call("agy_cancel", {"job_id": args.job_id})))


if __name__ == "__main__":
    main()
