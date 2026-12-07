package mcptools

import (
	"maps"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/agy-mcp/v2/internal/config"
	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
	"github.com/tphakala/agy-mcp/v2/internal/manager"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
	"github.com/tphakala/agy-mcp/v2/internal/proc"
)

// TestProtectedToolsListHidesForbiddenFields pins the schema half of the
// parameter contract: under a protected profile the run tools must not
// advertise a parameter the server refuses. A field that always fails is not a
// constraint, it is a trap: the model reads the schema, sends the field, and
// burns a tool call learning it was refused. Removing the protected input
// types (or registering runInput for a protected server) turns this red.
func TestProtectedToolsListHidesForbiddenFields(t *testing.T) {
	root := canonicalTempDir(t)
	cs := connect(t, protectedManager(t, root), nil)
	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	for _, name := range []string{toolAgyRun, toolAgyRunSync} {
		var tool *mcp.Tool
		for _, candidate := range tools.Tools {
			if candidate.Name == name {
				tool = candidate
				break
			}
		}
		if tool == nil {
			t.Fatalf("tool %s missing from tools/list", name)
		}
		schema, ok := tool.InputSchema.(map[string]any)
		if !ok {
			t.Fatalf("tool %s input schema has type %T, want object", name, tool.InputSchema)
		}
		props, ok := schema["properties"].(map[string]any)
		if !ok {
			t.Fatalf("tool %s schema properties have type %T", name, schema["properties"])
		}
		for _, forbidden := range []string{"mode", "json_schema", "continue_latest", "conversation_id"} {
			if _, present := props[forbidden]; present {
				t.Errorf("protected %s schema still advertises %q", name, forbidden)
			}
		}
		// The fields a protected run does accept must still be there, or the
		// pruning went too far and the tool became unusable.
		for _, want := range []string{"prompt", "cwd", "timeout", "priority", "idempotency_key"} {
			if _, present := props[want]; !present {
				t.Errorf("protected %s schema lost the accepted field %q", name, want)
			}
		}
	}
}

// TestW1bProtectedToolsListMatchesEnabledFields pins all four independent
// combinations. Removing a handler registration branch or putting the fields
// back on protectedRunBase makes at least one schema assertion fail.
func TestW1bProtectedToolsListMatchesEnabledFields(t *testing.T) {
	root := canonicalTempDir(t)
	for _, tc := range []struct {
		name    string
		mode    bool
		schema  bool
		managed bool
	}{
		{"neither", false, false, false},
		{"mode only", true, false, false},
		{"schema only", false, true, false},
		{"both", true, true, false},
		{"managed neither", false, false, true},
		{"managed mode only", true, false, true},
		{"managed schema only", false, true, true},
		{"managed both", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pol := writableProtectedPolicy(t, root)
			if tc.managed {
				pol.SessionPolicy = policy.SessionPolicyManagedOnly
			}
			pol.Mode.DisableClientMode = !tc.mode
			if !tc.mode {
				pol.Mode.ClientAllowedModes = nil
			}
			pol.InlineJSONSchemaOnly = tc.schema
			pol.DisableJSONSchema = !tc.schema
			m := manager.New(config.Config{StateDir: t.TempDir(), Policy: pol})
			cs := connect(t, m, nil)
			tools, err := cs.ListTools(t.Context(), nil)
			if err != nil {
				t.Fatalf("list tools: %v", err)
			}
			for _, name := range []string{toolAgyRun, toolAgyRunSync} {
				var tool *mcp.Tool
				for _, candidate := range tools.Tools {
					if candidate.Name == name {
						tool = candidate
						break
					}
				}
				if tool == nil {
					t.Fatalf("tool %s missing", name)
				}
				props := tool.InputSchema.(map[string]any)["properties"].(map[string]any)
				for key, want := range map[string]bool{"mode": tc.mode, "json_schema": tc.schema} {
					_, got := props[key]
					if got != want {
						t.Errorf("%s %s presence = %v, want %v", name, key, got, want)
					}
				}
				if _, present := props["conversation_id"]; present != tc.managed {
					t.Errorf("%s conversation_id presence = %v, want %v", name, present, tc.managed)
				}
				if _, present := props["continue_latest"]; present {
					t.Errorf("%s still advertises continue_latest", name)
				}
			}
		})
	}
}

// TestW1bTypedProtectedConversionsKeepTheWhitelistAndInlineBoundary pins the
// typed conversion layer in addition to the manager backstop. Removing either
// conversion check lets an out-of-whitelist mode or a path-like schema reach
// StartJob when the field is enabled.
func TestW1bTypedProtectedConversionsKeepTheWhitelistAndInlineBoundary(t *testing.T) {
	root := canonicalTempDir(t)
	pol := writableProtectedPolicy(t, root)
	modeInput := protectedModeRunInput{protectedModeRunBase: protectedModeRunBase{
		protectedRunBase: protectedRunBase{Prompt: "p"},
		Mode:             "review",
	}}
	if _, err := modeInput.toStartRequest(pol); err != nil {
		t.Fatalf("whitelisted mode conversion refused: %v", err)
	}
	modeInput.Mode = "plan"
	if _, err := modeInput.toStartRequest(pol); err == nil {
		t.Fatal("typed conversion accepted a mode outside the whitelist")
	}

	for _, tc := range []struct {
		name   string
		schema string
		wantOK bool
	}{
		{"object", `{"type":"object"}`, true},
		{"file path", "/etc/hosts", false},
		{"array", `[]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := protectedSchemaRunInput{protectedSchemaRunBase: protectedSchemaRunBase{
				protectedRunBase: protectedRunBase{Prompt: "p"},
				JSONSchema:       tc.schema,
			}}
			_, err := in.toStartRequest(pol)
			if (err == nil) != tc.wantOK {
				t.Fatalf("schema %q conversion error = %v, wantOK=%v", tc.schema, err, tc.wantOK)
			}
		})
	}
	for _, raw := range []string{`{"mode":""}`, `{"mode":null}`, `{"mode":"plan"}`, `{"json_schema":null}`, `{"json_schema":"[]"}`} {
		if err := validateEnabledRunKeys(pol, []byte(raw)); err == nil {
			t.Fatalf("raw enabled-field value %s was accepted", raw)
		}
	}
}

// TestProtectedToolsListAdvertisesHandleUnderManagedOnly pins the managed-only
// shape: the continuation field comes back, but described as this server's
// opaque handle rather than a native conversation id.
func TestProtectedToolsListAdvertisesHandleUnderManagedOnly(t *testing.T) {
	root := canonicalTempDir(t)
	pol := protectedManagerPolicy(t, root)
	pol.SessionPolicy = policy.SessionPolicyManagedOnly
	m := manager.New(config.Config{
		StateDir: t.TempDir(),
		Policy:   pol,
	})
	cs := connect(t, m, nil)
	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	for _, name := range []string{toolAgyRun, toolAgyRunSync} {
		var tool *mcp.Tool
		for _, candidate := range tools.Tools {
			if candidate.Name == name {
				tool = candidate
				break
			}
		}
		if tool == nil {
			t.Fatalf("tool %s missing from tools/list", name)
		}
		schema := tool.InputSchema.(map[string]any)
		props := schema["properties"].(map[string]any)
		field, present := props["conversation_id"]
		if !present {
			t.Fatalf("managed-only %s schema lost conversation_id; handles must be passable", name)
		}
		desc, _ := field.(map[string]any)["description"].(string)
		if !strings.Contains(desc, "handle") {
			t.Errorf("managed-only %s conversation_id description = %q; want it to name the handle", name, desc)
		}
		for _, forbidden := range []string{"mode", "json_schema", "continue_latest"} {
			if _, present := props[forbidden]; present {
				t.Errorf("managed-only %s schema still advertises %q", name, forbidden)
			}
		}
	}
}

// TestProtectedRunRefusesModeKeyPresence is the presence half of the contract:
// the policy refuses the mode key whatever its value, including the empty
// string and null, which a typed decode cannot distinguish from absence. The
// refusal must happen before a job directory exists, so the store stays empty.
func TestProtectedRunRefusesModeKeyPresence(t *testing.T) {
	if !proc.Supported {
		t.Skip("job supervision unsupported on this platform")
	}
	root := canonicalTempDir(t)
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"value", map[string]any{"mode": "accept-edits"}},
		{"empty string", map[string]any{"mode": ""}},
		{"null", map[string]any{"mode": nil}},
		{"wrong type", map[string]any{"mode": 7}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Each subtest owns its manager and state dir, so "no job was created"
			// is a statement about this refusal alone.
			state := t.TempDir()
			m := manager.New(config.Config{
				StateDir: state,
				Policy:   protectedManagerPolicy(t, root),
			})
			cs := connect(t, m, nil)
			args := map[string]any{"prompt": "contract evidence only"}
			maps.Copy(args, tc.args)
			res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: toolAgyRun, Arguments: args})
			if err == nil && (res == nil || !res.IsError) {
				t.Fatalf("mode=%v accepted under a protected profile", tc.args["mode"])
			}
			if msg := toolErrorText(err, res); !strings.Contains(msg, "mode") {
				t.Fatalf("mode refusal = %q, want it to name mode", msg)
			}
			// The refusal must precede job creation: no dir, no worker.
			ids, lerr := jobstore.New(state).List()
			if lerr != nil {
				t.Fatalf("list jobs: %v", lerr)
			}
			if len(ids) != 0 {
				t.Fatalf("refused mode request created job dirs %q", ids)
			}
		})
	}
}

// TestManagedOnlyConversationIDReachesHandleResolver pins the tool gate:
// managed-only advertises conversation_id, so the disabled-key preflight must
// let it reach the manager's opaque-handle resolver. An invalid handle is
// refused there (before any job exists), not misreported as a disabled
// parameter. Removing the managed-only exemption in disabledRunKeys turns
// this red.
func TestManagedOnlyConversationIDReachesHandleResolver(t *testing.T) {
	if !proc.Supported {
		t.Skip("job supervision unsupported on this platform")
	}
	root := canonicalTempDir(t)
	pol := protectedManagerPolicy(t, root)
	pol.SessionPolicy = policy.SessionPolicyManagedOnly
	state := t.TempDir()
	m := manager.New(config.Config{StateDir: state, Policy: pol})
	cs := connect(t, m, nil)
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      toolAgyRunSync,
		Arguments: map[string]any{"prompt": "p", "conversation_id": "not-a-handle"},
	})
	msg := toolErrorText(err, res)
	if !strings.Contains(msg, "not a valid session handle") {
		t.Fatalf("managed-only invalid handle refusal = %q, want resolver error", msg)
	}
	if strings.Contains(msg, "refuses the request parameter") {
		t.Fatalf("managed-only conversation_id was rejected by the disabled-key gate: %q", msg)
	}
	ids, lerr := jobstore.New(state).List()
	if lerr != nil {
		t.Fatal(lerr)
	}
	if len(ids) != 0 {
		t.Fatalf("invalid handle created job dirs %q", ids)
	}
}

// TestProtectedRunSyncRefusesDisabledKeys covers the same gate on
// agy_run_sync, so the two run tools cannot drift on it: each disabled key is
// refused by name and leaves no job behind.
func TestProtectedRunSyncRefusesDisabledKeys(t *testing.T) {
	if !proc.Supported {
		t.Skip("job supervision unsupported on this platform")
	}
	root := canonicalTempDir(t)
	for _, tc := range []struct {
		key  string
		args map[string]any
	}{
		{"mode", map[string]any{"mode": "accept-edits"}},
		{"json_schema", map[string]any{"json_schema": `{"type":"object"}`}},
		{"continue_latest", map[string]any{"continue_latest": true}},
		{"conversation_id", map[string]any{"conversation_id": "native-looking-id"}},
	} {
		t.Run(tc.key, func(t *testing.T) {
			state := t.TempDir()
			m := manager.New(config.Config{
				StateDir: state,
				Policy:   protectedManagerPolicy(t, root),
			})
			cs := connect(t, m, nil)
			args := map[string]any{"prompt": "p"}
			maps.Copy(args, tc.args)
			res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: toolAgyRunSync, Arguments: args})
			if err == nil && (res == nil || !res.IsError) {
				t.Fatalf("%s accepted under a protected profile", tc.key)
			}
			if msg := toolErrorText(err, res); !strings.Contains(msg, tc.key) {
				t.Fatalf("%s refusal = %q, want it to name %s", tc.key, msg, tc.key)
			}
			ids, lerr := jobstore.New(state).List()
			if lerr != nil {
				t.Fatalf("list jobs: %v", lerr)
			}
			if len(ids) != 0 {
				t.Fatalf("refused %s request created job dirs %q", tc.key, ids)
			}
		})
	}
}

// TestUnrestrictedRunKeepsModeField pins the upstream-compat half: with no
// policy the run schema still advertises mode, and the raw-key gate is a
// no-op. Without this, the protected pruning could not be told apart from a
// blanket removal.
func TestUnrestrictedRunKeepsModeField(t *testing.T) {
	cs := connect(t, nil, nil)
	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	for _, name := range []string{toolAgyRun, toolAgyRunSync} {
		var tool *mcp.Tool
		for _, candidate := range tools.Tools {
			if candidate.Name == name {
				tool = candidate
				break
			}
		}
		if tool == nil {
			t.Fatalf("tool %s missing from tools/list", name)
		}
		props := tool.InputSchema.(map[string]any)["properties"].(map[string]any)
		for _, want := range []string{"mode", "json_schema", "continue_latest", "conversation_id"} {
			if _, present := props[want]; !present {
				t.Errorf("unrestricted %s schema lost %q; upstream behavior must be unchanged", name, want)
			}
		}
	}
}
