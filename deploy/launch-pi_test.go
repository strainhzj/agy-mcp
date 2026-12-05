package deploy_test

import (
	"os"
	"strings"
	"testing"
)

// TestLauncherSessionCapturePreservesWhitelistRoot pins the wrapper's capture
// shape against the control-plane whitelist: files must land under
// antigravity-cli/ inside the outbox, not at its root. The first pilot proved
// that a root-level capture is silently filtered to an empty subset. Removing
// the antigravity-cli destination prefix from launch-pi.sh turns this red.
//
// The capture reads the outbox path from the wrapper-local SESSION_OUT_DIR,
// not from AGY_SESSION_OUT directly: the control-plane AGY_* variables are
// unset before agy execs, so they never reach the worker's environment.
func TestLauncherSessionCapturePreservesWhitelistRoot(t *testing.T) {
	b, err := os.ReadFile("launch-pi.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	must := []string{
		`SESSION_OUT_DIR=$AGY_SESSION_OUT`,
		`unset AGY_WORKER_CWD AGY_SESSION_IN AGY_SESSION_OUT`,
		`mkdir -p "$SESSION_OUT_DIR/antigravity-cli/cache"`,
		`cp -a "/home/worker/.gemini/antigravity-cli/$d" "$SESSION_OUT_DIR/antigravity-cli/"`,
		`"$SESSION_OUT_DIR/antigravity-cli/jetbox_summaries_proto.pb"`,
		`"$SESSION_OUT_DIR/antigravity-cli/cache/last_conversations.json"`,
	}
	for _, fragment := range must {
		if !strings.Contains(s, fragment) {
			t.Errorf("launch-pi.sh missing capture fragment %q", fragment)
		}
	}
	forbidden := `cp -a "/home/worker/.gemini/antigravity-cli/$d" "$SESSION_OUT_DIR/"`
	if strings.Contains(s, forbidden) {
		t.Error("launch-pi.sh still captures session directories at the outbox root, where the whitelist filters them all out")
	}
	// The control-plane variables must not survive into the worker's exec:
	// only the unset-then-exec (no outbox) and stash-then-unset (with outbox)
	// shapes are allowed to reach agy.
	if strings.Contains(s, `exec /agy/agy "$@"; fi; /agy/agy "$@"`) ||
		strings.Contains(s, "\n  /agy/agy \"$@\"") ||
		strings.Contains(s, "printf '  /agy/agy") {
		t.Error("launch-pi.sh execs agy with the control-plane AGY_* variables still in the environment")
	}
}

// TestLauncherSessionsOutIsSizeBoundedTmpfs pins the F-02 shape: under
// managed-only the capture slot is a kernel-bounded tmpfs the outer namespace
// mounts over the state dir's sessions-out subdir, and the worker's neutral
// /sessout/current bind sources that tmpfs subpath instead of a host
// directory. A writable host bind with no size bound let a stuck or injected
// worker fill the host partition through /sessout/current, and no control
// plane sweep bounds sessions-out in flight (the budget's removable set is
// terminal jobs/<id> dirs only). Removing the outer tmpfs mount, its size,
// the size parsing, or reverting the worker bind source to the old host path
// turns this red.
func TestLauncherSessionsOutIsSizeBoundedTmpfs(t *testing.T) {
	b, err := os.ReadFile("launch-pi.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	must := []string{
		// The slot size parses and fails closed.
		`PI_SESSION_OUT_SIZE="${PI_SESSION_OUT_SIZE:-128MiB}"`,
		`PI_SESSION_OUT_BYTES=$(size_bytes "$PI_SESSION_OUT_SIZE")`,
		// The outer namespace mounts the bounded tmpfs over the state dir's
		// sessions-out subdir (after --bind /state; the exec composes mounts
		// in order).
		`SESSION_OUT_TMPFS="--size $PI_SESSION_OUT_BYTES --tmpfs /state/sessions-out"`,
		// The worker's neutral bind sources the tmpfs subpath through the
		// outer namespace's /state view.
		`--bind-try /state/sessions-out/current /sessout/current`,
	}
	for _, fragment := range must {
		if !strings.Contains(s, fragment) {
			t.Errorf("launch-pi.sh missing sessions-out tmpfs fragment %q", fragment)
		}
	}
	for _, stale := range []string{
		// The old worker bind sourced a plain host directory.
		`--bind-try /sessout/current /sessout/current`,
		// The old outer alias bind pointed at the host dir; after the tmpfs
		// covers /state/sessions-out it would name a stale, divergent view.
		`--bind "$PI_STATE_DIR/sessions-out" /sessout`,
	} {
		if strings.Contains(s, stale) {
			t.Errorf("launch-pi.sh still carries the unbounded sessions-out host bind %q", stale)
		}
	}
}
