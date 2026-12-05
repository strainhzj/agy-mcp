package jobstore

import (
	"testing"
	"time"
)

// The decision audit trail must round-trip the job dir untouched: meta.json is
// the only durable record of how a run's model was chosen, and a decode that
// dropped any field would silently corrupt that audit. Removing Decision from
// Meta (or any field from DecisionRecord) turns this red.
func TestMetaDecisionRoundTrip(t *testing.T) {
	s := New(t.TempDir())
	want := &DecisionRecord{
		Mode:        "suggest",
		DecisionID:  "d_roundtrip",
		PolicyID:    "agy-model-selection",
		PolicyHash:  "hash1",
		PolicyLabel: "v1(hash1)",
		Model:       "gemini-4-neon-xhigh",
		Channel:     "GEMINI_SUB",
		Recommended: "glm5.3",
		Degraded:    "no ranked model within this server's model whitelist",
	}
	meta := Meta{ID: "j-dec-1", Prompt: "p", StartedAt: time.Now().UTC(), Decision: want}
	if _, err := s.Create(meta); err != nil {
		t.Fatalf("Create: %v", err)
	}
	got, err := s.Load("j-dec-1")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Decision == nil {
		t.Fatal("decision record lost across the round trip")
	}
	if *got.Decision != *want {
		t.Errorf("decision = %+v, want %+v", *got.Decision, *want)
	}
}

// A meta without a decision decodes with a nil record, and old metas (written
// before the field existed) must keep loading: the field is optional both ways.
func TestMetaWithoutDecisionLoads(t *testing.T) {
	s := New(t.TempDir())
	meta := Meta{ID: "j-dec-0", Prompt: "p", StartedAt: time.Now().UTC()}
	if _, err := s.Create(meta); err != nil {
		t.Fatalf("Create: %v", err)
	}
	got, err := s.Load("j-dec-0")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Decision != nil {
		t.Errorf("decision = %+v, want nil", got.Decision)
	}
}
