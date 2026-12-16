#!/usr/bin/env python3
"""Offline self-consistency checker for the agy snapshot manifest samples.

docs/agent-workflow/agy02-04-samples. Static fixture only: it reads files and
prints results. It never writes and never touches the protected pi-review
instance.

Usage:
  python3 check-manifest.py <sample-dir> [--worktree-head-file <path>]
  python3 check-manifest.py --selftest <samples-root>

Single-dir mode validates one sample directory that holds
snapshot.manifest.json plus its files/ tree and prints every check it ran,
naming each detected anomaly. Shipped content lives under files/testdata/
(the Go toolchain ignores testdata, so fixture .go files never enter this
repository's package graph); manifest paths resolve against that root.

  manifest-shape        required fields present, types correct
  baseline-head-shape   baseline_head is 40 lowercase hex
  digest-shape          every files[].sha256 is 64 lowercase hex
  path-shape            relative POSIX path, no "..", no absolute, no "\\"
  path-outside-allowed  a listed path is outside allowed_paths (S20-d)
  missing-file          a listed file is absent from the package (S20-a)
  hash-mismatch         shipped bytes do not match files[].sha256 (S20-b)
  size-mismatch         shipped byte count differs from files[].size
  unlisted-file         the package holds a file the manifest does not list
  baseline-mismatch     --worktree-head-file content differs from
                        baseline_head (S20-c)

Exit status: 0 when no anomaly was detected, 1 when at least one fired.

Selftest mode walks the samples root for every directory that contains
snapshot.manifest.json, validates it, and compares the result against the
expectation recorded in that directory's expected.md marker
  <!-- expected-anomaly: <anomaly-or-none> -->
(directories without a marker must pass clean). It exits 0 only when every
directory matches its expectation.

The allowed_paths expression is the directory-prefix rule documented in
README.md: an entry ends with "/" and matches any path that starts with it.
"""

import json
import pathlib
import re
import sys

HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class Report:
    def __init__(self):
        self.anomalies = []
        self.passed = []

    def fail(self, name, detail):
        self.anomalies.append((name, detail))

    def ok(self, name):
        self.passed.append(name)


def check_allowed(path, allowed):
    """Directory-prefix rule: an entry ends with / and prefix-matches."""
    for entry in allowed:
        if entry.endswith("/") and path.startswith(entry):
            return True
        if not entry.endswith("/") and path == entry:
            return True
    return False


def validate(sample_dir, worktree_head=None):
    rep = Report()
    root = pathlib.Path(sample_dir)
    mpath = root / "snapshot.manifest.json"
    if not mpath.is_file():
        rep.fail("manifest-shape", "snapshot.manifest.json not found in %s" % root)
        return rep
    try:
        m = json.loads(mpath.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        rep.fail("manifest-shape", "manifest is not valid JSON: %s" % exc)
        return rep

    src = m.get("source")
    if not isinstance(src, dict) or not isinstance(src.get("agy_job_id"), str) \
            or not isinstance(src.get("agent_id"), str) \
            or not src.get("agy_job_id") or not src.get("agent_id"):
        rep.fail("manifest-shape", "source must hold non-empty agy_job_id and agent_id strings")
    else:
        rep.ok("manifest-shape:source")

    for field, typ in (("worktree", str), ("package_version", str)):
        v = m.get(field)
        if not isinstance(v, typ) or not v:
            rep.fail("manifest-shape", "%s must be a non-empty string" % field)
        else:
            rep.ok("manifest-shape:%s" % field)

    baseline = m.get("baseline_head")
    if not isinstance(baseline, str) or not HEX40.match(baseline):
        rep.fail("baseline-head-shape", "baseline_head %r is not 40 lowercase hex" % (baseline,))
    else:
        rep.ok("baseline-head-shape")

    allowed = m.get("allowed_paths")
    if not isinstance(allowed, list) or not allowed or \
            not all(isinstance(e, str) and e for e in allowed):
        rep.fail("manifest-shape", "allowed_paths must be a non-empty list of non-empty strings")
    else:
        rep.ok("manifest-shape:allowed_paths")

    files = m.get("files")
    if not isinstance(files, list) or not files:
        rep.fail("manifest-shape", "files must be a non-empty list")
        return rep

    seen = {}
    for f in files:
        if not isinstance(f, dict):
            rep.fail("manifest-shape", "files entries must be objects")
            return rep
        path, sha, size = f.get("path"), f.get("sha256"), f.get("size")
        if not isinstance(path, str) or not path:
            rep.fail("manifest-shape", "files[].path must be a non-empty string")
            continue
        if path in seen:
            rep.fail("manifest-shape", "duplicate files[] path %s" % path)
            continue
        seen[path] = (sha, size)

        if path.startswith("/") or "\\" in path or ".." in path.split("/") \
                or not all(part for part in path.split("/")):
            rep.fail("path-shape", "path %r is not a clean relative POSIX path" % path)
            continue
        rep.ok("path-shape:%s" % path)

        if not isinstance(sha, str) or not HEX64.match(sha):
            rep.fail("digest-shape", "sha256 for %s is not 64 lowercase hex" % path)
        if not isinstance(size, int) or size < 0:
            rep.fail("manifest-shape", "size for %s must be a non-negative integer" % path)

        if isinstance(allowed, list) and allowed and all(isinstance(e, str) for e in allowed):
            if not check_allowed(path, allowed):
                rep.fail("path-outside-allowed",
                         "%s is outside allowed_paths %s (S20-d)" % (path, allowed))
            else:
                rep.ok("path-outside-allowed:%s" % path)

    # Package side: every listed file must ship and match; extras are flagged.
    # Shipped content sits one testdata level down (see the docstring).
    files_root = root / "files" / "testdata"
    shipped = set()
    if files_root.is_dir():
        for p in sorted(files_root.rglob("*")):
            if p.is_file():
                shipped.add(p.relative_to(files_root).as_posix())

    for path, (sha, size) in sorted(seen.items()):
        target = files_root / path
        if not target.is_file():
            rep.fail("missing-file",
                     "%s is listed in the manifest but absent from the package (S20-a)" % path)
            continue
        rep.ok("missing-file:%s" % path)
        data = target.read_bytes()
        if isinstance(size, int) and size >= 0 and len(data) != size:
            rep.fail("size-mismatch",
                     "%s ships %d bytes, manifest says %d" % (path, len(data), size))
        else:
            rep.ok("size-mismatch:%s" % path)
        import hashlib
        actual = hashlib.sha256(data).hexdigest()
        if isinstance(sha, str) and HEX64.match(sha) and actual != sha:
            rep.fail("hash-mismatch",
                     "%s ships sha256 %s, manifest says %s (S20-b)" % (path, actual, sha))
        else:
            rep.ok("hash-mismatch:%s" % path)

    for path in sorted(shipped - set(seen)):
        rep.fail("unlisted-file",
                 "%s ships in the package but is not listed in the manifest" % path)

    if worktree_head is not None:
        head = worktree_head.strip()
        if not HEX40.match(head):
            rep.fail("baseline-mismatch", "worktree head %r is not 40 lowercase hex" % head)
        elif isinstance(baseline, str) and HEX40.match(baseline) and head != baseline:
            rep.fail("baseline-mismatch",
                     "baseline_head %s != worktree head %s (S20-c; SYS-14 keep the scene, no auto overwrite)"
                     % (baseline, head))
        else:
            rep.ok("baseline-mismatch")
    return rep


def selftest(root):
    rows = []
    failed = False
    for mpath in sorted(pathlib.Path(root).rglob("snapshot.manifest.json")):
        d = mpath.parent
        expected = "none"
        emd = d / "expected.md"
        if emd.is_file():
            for line in emd.read_text(encoding="utf-8").splitlines():
                m = re.match(r"<!--\s*expected-anomaly:\s*([a-z0-9-]+)\s*-->", line.strip())
                if m:
                    expected = m.group(1)
        head_file = d / "simulated-worktree-head.txt"
        head = head_file.read_text(encoding="utf-8") if head_file.is_file() else None
        rep = validate(d, worktree_head=head)
        got = rep.anomalies[0][0] if rep.anomalies else "none"
        match = got == expected
        failed = failed or not match
        rows.append((str(d), expected, got, "PASS" if match else "FAIL"))
    width = max(len(r[0]) for r in rows) if rows else 0
    for name, expected, got, verdict in rows:
        print("%-*s  expect=%-20s got=%-20s %s" % (width, name, expected, got, verdict))
    if failed:
        print("selftest: FAILED")
        return 1
    print("selftest: all %d sample dirs match their expectations" % len(rows))
    return 0


def main(argv):
    args = argv[1:]
    if not args:
        print(__doc__)
        return 2
    if args[0] == "--selftest":
        if len(args) != 2:
            print("usage: check-manifest.py --selftest <samples-root>", file=sys.stderr)
            return 2
        return selftest(args[1])
    if len(args) not in (1, 3) or (len(args) == 3 and args[1] != "--worktree-head-file"):
        print("usage: check-manifest.py <sample-dir> [--worktree-head-file <path>]", file=sys.stderr)
        return 2
    head = pathlib.Path(args[2]).read_text(encoding="utf-8") if len(args) == 3 else None
    rep = validate(args[0], worktree_head=head)
    for name in rep.passed:
        print("ok   %s" % name)
    for name, detail in rep.anomalies:
        print("FAIL %s: %s" % (name, detail))
    if rep.anomalies:
        print("result: %d anomaly(ies) detected, package must NOT be applied" % len(rep.anomalies))
        return 1
    print("result: all checks passed, package consistent")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
