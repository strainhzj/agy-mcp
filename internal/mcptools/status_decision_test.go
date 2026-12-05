package mcptools

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/manager"
)

// The decision audit reaches the wire with every field, and stays absent when
// the run never consulted the service. Removing the Decision mapping in
// toStatusOutput turns this red.
func TestStatusOutputDecisionRoundTrip(t *testing.T) {
	rec := &jobstore.DecisionRecord{
		Mode:        "suggest",
		DecisionID:  "d_wire",
		PolicyID:    "agy-model-selection",
		PolicyHash:  "hash1",
		PolicyLabel: "v1(hash1)",
		Model:       "gemini-4-neon-xhigh",
		Channel:     "GEMINI_SUB",
		Recommended: "glm5.3",
		Degraded:    "no ranked model within this server's model whitelist",
	}
	out := toStatusOutput(manager.Status{State: manager.StateDone, Model: "gemini-4-neon-xhigh", Decision: rec})
	if out.Decision == nil {
		t.Fatal("decision absent from the wire output")
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		`"decision":{`, `"mode":"suggest"`, `"decision_id":"d_wire"`,
		`"policy_id":"agy-model-selection"`, `"policy_hash":"hash1"`, `"policy_label":"v1(hash1)"`,
		`"model":"gemini-4-neon-xhigh"`, `"channel":"GEMINI_SUB"`,
		`"recommended_model":"glm5.3"`, `"degraded":"no ranked model within this server's model whitelist"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("wire output missing %s in %s", want, s)
		}
	}
}

func TestStatusOutputDecisionAbsentWhenNil(t *testing.T) {
	out := toStatusOutput(manager.Status{State: manager.StateDone, Model: "m"})
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "decision") {
		t.Errorf("wire output carries a decision block for a routing-off run: %s", b)
	}
}
