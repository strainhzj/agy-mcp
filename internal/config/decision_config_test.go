package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// resolveDecisionConfigOnly runs the decision resolver against the given
// environment, isolated from the machine's real variables.
func resolveDecisionConfigOnly(t *testing.T, env map[string]string) (DecisionConfig, error) {
	t.Helper()
	decisionEnv := []string{
		EnvModelDecision, EnvModelDecisionOnFailure, EnvDecisionEndpoint,
		EnvDecisionTokenFile, EnvDecisionPolicyID, EnvDecisionScenario,
		EnvDecisionTask, EnvDecisionTimeout,
	}
	for _, k := range decisionEnv {
		t.Setenv(k, "")
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	var c Config
	err := resolveDecisionConfig(&c)
	return c.Decision, err
}

// Upstream behavior: with nothing set the mode is off and nothing else is
// required or resolved.
func TestDecisionDefaultOff(t *testing.T) {
	d, err := resolveDecisionConfigOnly(t, nil)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if d.Enabled() {
		t.Fatalf("mode %q enabled with no configuration", d.Mode)
	}
	if d.Endpoint != "" || d.TokenFile != "" {
		t.Errorf("off resolve carried endpoint/token: %+v", d)
	}
}

// Enabling fills the defaults the deployment relies on: the agy-dedicated
// policy, the model_selection scenario, the execute task, and the 5s budget.
func TestDecisionEnabledDefaults(t *testing.T) {
	d, err := resolveDecisionConfigOnly(t, map[string]string{
		EnvModelDecision:    DecisionModeSuggest,
		EnvDecisionEndpoint: "http://192.168.5.42:8340/mcp",
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if d.Mode != DecisionModeSuggest || d.OnFailure != DecisionOnFailureDegraded {
		t.Errorf("mode/failure = %s/%s", d.Mode, d.OnFailure)
	}
	if d.PolicyID != DefaultDecisionPolicyID || d.Scenario != DefaultDecisionScenario || d.Task != DefaultDecisionTask {
		t.Errorf("policy/scenario/task = %s/%s/%s", d.PolicyID, d.Scenario, d.Task)
	}
	if d.Timeout != DefaultDecisionTimeout {
		t.Errorf("timeout = %s, want %s", d.Timeout, DefaultDecisionTimeout)
	}
}

// An enabled decision without an endpoint is a startup refusal, never a
// silent no-op routing.
func TestDecisionEnabledRequiresEndpoint(t *testing.T) {
	_, err := resolveDecisionConfigOnly(t, map[string]string{EnvModelDecision: DecisionModeEnforce})
	if err == nil || !containsAll(err.Error(), EnvModelDecision, EnvDecisionEndpoint) {
		t.Fatalf("err = %v, want a refusal naming both variables", err)
	}
}

func TestDecisionBadValues(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
	}{
		{"bad mode", map[string]string{EnvModelDecision: "always", EnvDecisionEndpoint: "http://x/mcp"}},
		{"bad failure", map[string]string{EnvModelDecision: "suggest", EnvModelDecisionOnFailure: "ignore", EnvDecisionEndpoint: "http://x/mcp"}},
		{"bad task", map[string]string{EnvModelDecision: "suggest", EnvDecisionTask: "chat", EnvDecisionEndpoint: "http://x/mcp"}},
		{"bad timeout", map[string]string{EnvModelDecision: "suggest", EnvDecisionTimeout: "0s", EnvDecisionEndpoint: "http://x/mcp"}},
		{"non-duration timeout", map[string]string{EnvModelDecision: "suggest", EnvDecisionTimeout: "five", EnvDecisionEndpoint: "http://x/mcp"}},
		{"non-http endpoint", map[string]string{EnvModelDecision: "suggest", EnvDecisionEndpoint: "ftp://x/mcp"}},
		{"hostless endpoint", map[string]string{EnvModelDecision: "suggest", EnvDecisionEndpoint: "http:///mcp"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := resolveDecisionConfigOnly(t, tc.env); err == nil {
				t.Fatal("resolve succeeded, want a startup refusal")
			}
		})
	}
}

// Refuse semantics parse, and a positive custom timeout overrides the default.
func TestDecisionRefuseAndTimeout(t *testing.T) {
	d, err := resolveDecisionConfigOnly(t, map[string]string{
		EnvModelDecision:          DecisionModeEnforce,
		EnvModelDecisionOnFailure: DecisionOnFailureRefuse,
		EnvDecisionEndpoint:       "https://decision.example/mcp",
		EnvDecisionTimeout:        "3s",
		EnvDecisionTask:           "review_code",
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if !d.RefuseOnFailure() || d.Timeout != 3*time.Second || d.Task != "review_code" {
		t.Errorf("resolved = %+v", d)
	}
}

// The token file is not validated at resolve (it is read per call so it can
// rotate), but readTokenFile fails loudly on a wrong file. These live next to
// the loader; see the decision package's own tests for the shape checks.

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}

// The token file's per-call read lives in the decision package; the resolve
// side only carries the path. Guard against an accidental eager read here by
// pinning that a missing token file under an otherwise valid config still
// resolves.
func TestDecisionMissingTokenFileStillResolves(t *testing.T) {
	d, err := resolveDecisionConfigOnly(t, map[string]string{
		EnvModelDecision:     DecisionModeSuggest,
		EnvDecisionEndpoint:  "http://x/mcp",
		EnvDecisionTokenFile: filepath.Join(t.TempDir(), "absent-token"),
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if _, err := os.Stat(d.TokenFile); !os.IsNotExist(err) {
		t.Errorf("token file unexpectedly present: %v", err)
	}
}
