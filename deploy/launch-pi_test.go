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
func TestLauncherSessionCapturePreservesWhitelistRoot(t *testing.T) {
	b, err := os.ReadFile("launch-pi.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	must := []string{
		`mkdir -p "$AGY_SESSION_OUT/antigravity-cli/cache"`,
		`cp -a "/home/worker/.gemini/antigravity-cli/$d" "$AGY_SESSION_OUT/antigravity-cli/"`,
		`"$AGY_SESSION_OUT/antigravity-cli/jetbox_summaries_proto.pb"`,
		`"$AGY_SESSION_OUT/antigravity-cli/cache/last_conversations.json"`,
	}
	for _, fragment := range must {
		if !strings.Contains(s, fragment) {
			t.Errorf("launch-pi.sh missing capture fragment %q", fragment)
		}
	}
	forbidden := `cp -a "/home/worker/.gemini/antigravity-cli/$d" "$AGY_SESSION_OUT/"`
	if strings.Contains(s, forbidden) {
		t.Error("launch-pi.sh still captures session directories at the outbox root, where the whitelist filters them all out")
	}
}
