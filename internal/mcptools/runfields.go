package mcptools

// The protected (pi profile) run-tool inputs and the raw-key gate they need.
//
// Two things make a protected deployment's parameter surface different from
// the unrestricted one, and both are load-bearing:
//
//  1. The schema must not advertise a parameter the server refuses. A field
//     that always fails is not a constraint, it is a trap: the model reads the
//     schema, sends the field, and burns a tool call learning it was refused.
//     So a protected server registers a different input type whose fields stop
//     at what the policy accepts.
//
//  2. Presence must be detectable, not just value. Go's typed decode cannot
//     tell "absent" from "present and empty" from "present and null", so a
//     policy that refuses a key has to look at the raw JSON object before the
//     typed decode runs. rejectDisabledRunKeys is that check.
//
// The embedded protectedRunBase carries the shared fields. W1b adds mode and
// json_schema through separate input types so each tool schema exposes only
// fields the resolved policy accepts; managed-only variants add the one opaque
// continuation handle.

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/agy-mcp/v2/internal/manager"
	"github.com/tphakala/agy-mcp/v2/internal/policy"
)

// protectedRunBase is the shared run input for a protected deployment. The
// registration layer adds mode and json_schema only when W1b opens them, and
// adds conversation_id only for managed-only sessions.
//
// The field descriptions are rewritten for the single-project deployment:
// paths stay inside the served workspace, and read-only access remains the
// default even when the deployment can grant a writable tier.
type protectedRunBase struct {
	Prompt         string   `json:"prompt" jsonschema:"the complete task for the delegated agent: what to do, the context needed to do it, and the output wanted back; the agent cannot see this conversation, so the prompt must stand alone. It is sent to agy literally, so a leading slash-command or skill name (a prompt starting with /) is treated as text, not expanded"`
	Model          string   `json:"model,omitempty" jsonschema:"agy model id, e.g. gemini-3.1-pro-high; omit to use the server's default model, or agy's own default when the server sets none. When the server routes model selection through the decision service (AGY_MCP_MODEL_DECISION), an omitted model is decided by that policy, and in enforce mode even an explicit model can be overridden (it becomes the decision's first preference). Call list_models for the accepted values and pass one from its models field, not a display label from model_details, because agy rejects a display label whenever effort is also set. Not every id accepts every effort either, and some accept none, so omit effort unless you need a specific one"`
	Effort         string   `json:"effort,omitempty" jsonschema:"reasoning effort for this run (agy --effort): low, medium, high or xhigh. xhigh needs a model that offers it, such as gemini-4-hydrogen (agy 1.5.8 and later, per agy's changelog). Omit to use agy's default"`
	Agent          string   `json:"agent,omitempty" jsonschema:"name of a specific agy agent to run for this session (agy --agent). Refused on this server unless it publishes an agent whitelist; list_agents then names the accepted values, and returns nothing when agent selection is off"`
	Sandbox        bool     `json:"sandbox,omitempty" jsonschema:"run the agent with agy's sandbox (terminal restrictions) enabled (agy --sandbox). This server forces it on, so the value is ignored: passing it changes nothing"`
	Dirs           []string `json:"dirs,omitempty" jsonschema:"extra directories to grant the agent beyond cwd (agy --add-dir), e.g. a subdirectory of the served workspace. Every entry must resolve inside the same workspace; a path outside it, or a symlink leading outside it, is refused. Each entry is also an agy workspace, so its own rule files and hooks load regardless of project_rules"`
	ProjectRules   *bool    `json:"project_rules,omitempty" jsonschema:"load the workspace's agy rule files (AGENTS.md) by passing cwd to agy as a workspace (agy --add-dir). On by default. Setting false only omits that --add-dir; agy 1.2.16 and 1.4.8 (measured) load cwd's rules and hooks regardless, so it does not keep workspace rules out"`
	Cwd            string   `json:"cwd,omitempty" jsonschema:"absolute path inside the served project workspace, in the worker view this server publishes (the workspace root itself, or a subdirectory of it). Omit to run at the workspace root; a relative path, a path outside the workspace, or a path whose symlink leads outside it is refused. Access is read-only by default; request workspace-write or ops only when this deployment and your caller identity grant it"`
	Timeout        string   `json:"timeout,omitempty" jsonschema:"max wall-clock duration for the whole run (Go duration, e.g. 20m); a value over the server's configured maximum, or over 24h, is rejected. On expiry the job normally ends in state failed with failure_reason timeout. Omit to use the server's default"`
	Priority       string   `json:"priority,omitempty" jsonschema:"normal (default) or optional. optional marks work that may be skipped, such as a peer review, a second opinion or a rubber-duck pass: when the run's model belongs to a quota group at low, critical or exhausted per agy_usage, the run is refused before any job starts, as a tool error naming the group, level, remaining percent and reset time, and the right response is to report the skip rather than retry. Quota that cannot be read, a stale reading, an omitted model with no server default, or a model outside a known group never refuses; normal always runs. Not forwarded to agy, and not part of idempotency_key matching: a retry whose key already names a job returns that job whatever the priority"`
	IdempotencyKey string   `json:"idempotency_key,omitempty" jsonschema:"optional retry token for agy-mcp job creation. Reusing the same key with the same normalized run request returns the existing job instead of starting another; reusing it with a different request is rejected. Keys are remembered while the job remains in the job store. Use this when a transport failure could leave it ambiguous whether a run already started"`
	Access         string   `json:"access,omitempty" jsonschema:"requested access level for this run: read-only (default), workspace-write, or ops when the server grants it. The server caps the request by its own ceiling and by your caller identity's maximum; exceeding either refuses the run. An omitted access is read-only"`
}

// toStartRequest converts the protected input into a StartRequest. It is the
// same conversion the unrestricted input performs, minus the fields the
// profile does not accept; the effort and priority validation is shared so the
// two surfaces cannot drift on a value both accept.
func (in protectedRunBase) toStartRequest() (manager.StartRequest, error) {
	req := manager.StartRequest{
		Prompt: in.Prompt, Model: in.Model, Dirs: in.Dirs,
		Cwd: in.Cwd, Effort: in.Effort, Agent: in.Agent,
		IdempotencyKey: in.IdempotencyKey,
		Priority:       in.Priority,
		Access:         in.Access,
		// project_rules defaults to true, so only an explicit false opts out.
		SkipProjectRules: in.ProjectRules != nil && !*in.ProjectRules,
	}
	if in.Effort != "" && !slices.Contains(agyEfforts, in.Effort) {
		return manager.StartRequest{}, fmt.Errorf("invalid effort %q: want one of %s", in.Effort, strings.Join(agyEfforts, ", "))
	}
	if in.Priority != "" && in.Priority != manager.PriorityNormal && in.Priority != manager.PriorityOptional {
		return manager.StartRequest{}, fmt.Errorf("invalid priority %q: want %s or %s", in.Priority, manager.PriorityNormal, manager.PriorityOptional)
	}
	if in.Timeout != "" {
		d, err := parsePositiveDuration("timeout", in.Timeout, "20m")
		if err != nil {
			return manager.StartRequest{}, err
		}
		if d > maxJobTimeout {
			return manager.StartRequest{}, fmt.Errorf("timeout %q exceeds the maximum of %s", in.Timeout, maxJobTimeout)
		}
		req.Timeout = d
	}
	return req, nil
}

// protectedModeRunBase adds the independently enabled client mode field.
type protectedModeRunBase struct {
	protectedRunBase
	Mode string `json:"mode,omitempty" jsonschema:"agy agent execution mode for this run (agy --mode); omit to use the server default. The protected writable deployment accepts only a value from its configured AGY_MCP_ALLOWED_MODES whitelist"`
}

// protectedSchemaRunBase adds the independently enabled inline-only schema
// field. The field is a string containing the inline JSON object, as agy
// expects, not a JSON object value on the MCP wire.
type protectedSchemaRunBase struct {
	protectedRunBase
	JSONSchema string `json:"json_schema,omitempty" jsonschema:"optional inline JSON object schema for the run's structured result; at most 64 KiB. File paths, non-object JSON and values over the limit are refused"`
}

// protectedWritableRunBase carries both optional fields for the combination
// where W1b opened both controls.
type protectedWritableRunBase struct {
	protectedRunBase
	Mode       string `json:"mode,omitempty" jsonschema:"agy agent execution mode for this run (agy --mode); omit to use the server default. The protected writable deployment accepts only a value from its configured AGY_MCP_ALLOWED_MODES whitelist"`
	JSONSchema string `json:"json_schema,omitempty" jsonschema:"optional inline JSON object schema for the run's structured result; at most 64 KiB. File paths, non-object JSON and values over the limit are refused"`
}

func protectedOptionsToStartRequest(base protectedRunBase, pol policy.Policy, mode, schema string) (manager.StartRequest, error) {
	req, err := base.toStartRequest()
	if err != nil {
		return manager.StartRequest{}, err
	}
	if err := pol.Mode.CheckClientMode(mode); err != nil {
		return manager.StartRequest{}, err
	}
	trimmed, err := pol.CheckJSONSchema(schema)
	if err != nil {
		return manager.StartRequest{}, err
	}
	req.Mode = mode
	req.JSONSchema = trimmed
	return req, nil
}

func (in protectedModeRunBase) toStartRequest(pol policy.Policy) (manager.StartRequest, error) {
	return protectedOptionsToStartRequest(in.protectedRunBase, pol, in.Mode, "")
}

func (in protectedSchemaRunBase) toStartRequest(pol policy.Policy) (manager.StartRequest, error) {
	return protectedOptionsToStartRequest(in.protectedRunBase, pol, "", in.JSONSchema)
}

func (in protectedWritableRunBase) toStartRequest(pol policy.Policy) (manager.StartRequest, error) {
	return protectedOptionsToStartRequest(in.protectedRunBase, pol, in.Mode, in.JSONSchema)
}

// protectedRunInput is the agy_run input under SessionPolicy=disabled: no
// continuation field at all, because a disabled policy accepts no conversation
// identifier in either direction.
type protectedRunInput struct {
	protectedRunBase
}

func (in protectedRunInput) toStartRequest() (manager.StartRequest, error) {
	return in.protectedRunBase.toStartRequest()
}

type protectedModeRunInput struct{ protectedModeRunBase }

func (in protectedModeRunInput) toStartRequest(pol policy.Policy) (manager.StartRequest, error) {
	return in.protectedModeRunBase.toStartRequest(pol)
}

type protectedSchemaRunInput struct{ protectedSchemaRunBase }

func (in protectedSchemaRunInput) toStartRequest(pol policy.Policy) (manager.StartRequest, error) {
	return in.protectedSchemaRunBase.toStartRequest(pol)
}

type protectedWritableRunInput struct{ protectedWritableRunBase }

func (in protectedWritableRunInput) toStartRequest(pol policy.Policy) (manager.StartRequest, error) {
	return in.protectedWritableRunBase.toStartRequest(pol)
}

// managedRunInput is the agy_run input under SessionPolicy=managed-only: the
// only continuation field is the opaque handle this instance issued. A native
// agy id is refused by the manager's session policy, so the schema description
// says exactly what the field accepts.
type managedRunInput struct {
	protectedRunBase
	ConversationID string `json:"conversation_id,omitempty" jsonschema:"opaque continuation handle this server issued for a completed run in this project; pass it back to continue that conversation. Nothing else is accepted: a native agy conversation id, a handle from another project, instance or snapshot version, or an expired handle is refused, so start a fresh run and restate the context instead. Handles are bound to this server's project and snapshot version and expire"`
}

func (in managedRunInput) toStartRequest() (manager.StartRequest, error) {
	req, err := in.protectedRunBase.toStartRequest()
	if err != nil {
		return manager.StartRequest{}, err
	}
	req.ConversationID = in.ConversationID
	return req, nil
}

type managedModeRunInput struct {
	protectedModeRunBase
	ConversationID string `json:"conversation_id,omitempty" jsonschema:"opaque continuation handle this server issued for a completed run in this project; pass it back to continue that conversation. Native agy ids and handles from another project, instance or snapshot version are refused"`
}

func (in managedModeRunInput) toStartRequest(pol policy.Policy) (manager.StartRequest, error) {
	req, err := in.protectedModeRunBase.toStartRequest(pol)
	if err != nil {
		return manager.StartRequest{}, err
	}
	req.ConversationID = in.ConversationID
	return req, nil
}

type managedSchemaRunInput struct {
	protectedSchemaRunBase
	ConversationID string `json:"conversation_id,omitempty" jsonschema:"opaque continuation handle this server issued for a completed run in this project; pass it back to continue that conversation. Native agy ids and handles from another project, instance or snapshot version are refused"`
}

func (in managedSchemaRunInput) toStartRequest(pol policy.Policy) (manager.StartRequest, error) {
	req, err := in.protectedSchemaRunBase.toStartRequest(pol)
	if err != nil {
		return manager.StartRequest{}, err
	}
	req.ConversationID = in.ConversationID
	return req, nil
}

type managedWritableRunInput struct {
	protectedWritableRunBase
	ConversationID string `json:"conversation_id,omitempty" jsonschema:"opaque continuation handle this server issued for a completed run in this project; pass it back to continue that conversation. Native agy ids and handles from another project, instance or snapshot version are refused"`
}

func (in managedWritableRunInput) toStartRequest(pol policy.Policy) (manager.StartRequest, error) {
	req, err := in.protectedWritableRunBase.toStartRequest(pol)
	if err != nil {
		return manager.StartRequest{}, err
	}
	req.ConversationID = in.ConversationID
	return req, nil
}

// protectedSyncInput is the agy_run_sync input under a disabled session policy.
type protectedSyncInput struct {
	protectedRunInput
	Wait string `json:"wait,omitempty" jsonschema:"max time to block inline (Go duration); a larger value is silently clamped to the inline-wait ceiling this server is configured with. Caps only the inline wait, not the job itself: on overrun the job keeps running and the returned job_id can be waited on with agy_wait or polled with agy_status, so never re-send the prompt"`
}

func (in protectedSyncInput) toStartRequest() (manager.StartRequest, error) {
	return in.protectedRunInput.toStartRequest()
}

type protectedModeSyncInput struct {
	protectedModeRunInput
	Wait string `json:"wait,omitempty" jsonschema:"max time to block inline (Go duration); a larger value is silently clamped to the inline-wait ceiling. Caps only the inline wait, not the job itself: on overrun the job keeps running and the returned job_id can be waited on or polled, so never re-send the prompt"`
}

func (in protectedModeSyncInput) toStartRequest(pol policy.Policy) (manager.StartRequest, error) {
	return in.protectedModeRunInput.toStartRequest(pol)
}

type protectedSchemaSyncInput struct {
	protectedSchemaRunInput
	Wait string `json:"wait,omitempty" jsonschema:"max time to block inline (Go duration); a larger value is silently clamped to the inline-wait ceiling. Caps only the inline wait, not the job itself: on overrun the job keeps running and the returned job_id can be waited on or polled, so never re-send the prompt"`
}

func (in protectedSchemaSyncInput) toStartRequest(pol policy.Policy) (manager.StartRequest, error) {
	return in.protectedSchemaRunInput.toStartRequest(pol)
}

type protectedWritableSyncInput struct {
	protectedWritableRunInput
	Wait string `json:"wait,omitempty" jsonschema:"max time to block inline (Go duration); a larger value is silently clamped to the inline-wait ceiling. Caps only the inline wait, not the job itself: on overrun the job keeps running and the returned job_id can be waited on or polled, so never re-send the prompt"`
}

func (in protectedWritableSyncInput) toStartRequest(pol policy.Policy) (manager.StartRequest, error) {
	return in.protectedWritableRunInput.toStartRequest(pol)
}

// managedSyncInput is the agy_run_sync input under managed-only.
type managedSyncInput struct {
	managedRunInput
	Wait string `json:"wait,omitempty" jsonschema:"max time to block inline (Go duration); a larger value is silently clamped to the inline-wait ceiling this server is configured with. Caps only the inline wait, not the job itself: on overrun the job keeps running and the returned job_id can be waited on with agy_wait or polled with agy_status, so never re-send the prompt"`
}

func (in managedSyncInput) toStartRequest() (manager.StartRequest, error) {
	return in.managedRunInput.toStartRequest()
}

type managedModeSyncInput struct {
	managedModeRunInput
	Wait string `json:"wait,omitempty" jsonschema:"max time to block inline (Go duration); a larger value is silently clamped to the inline-wait ceiling. Caps only the inline wait, not the job itself: on overrun the job keeps running and the returned job_id can be waited on or polled, so never re-send the prompt"`
}

func (in managedModeSyncInput) toStartRequest(pol policy.Policy) (manager.StartRequest, error) {
	return in.managedModeRunInput.toStartRequest(pol)
}

type managedSchemaSyncInput struct {
	managedSchemaRunInput
	Wait string `json:"wait,omitempty" jsonschema:"max time to block inline (Go duration); a larger value is silently clamped to the inline-wait ceiling. Caps only the inline wait, not the job itself: on overrun the job keeps running and the returned job_id can be waited on or polled, so never re-send the prompt"`
}

func (in managedSchemaSyncInput) toStartRequest(pol policy.Policy) (manager.StartRequest, error) {
	return in.managedSchemaRunInput.toStartRequest(pol)
}

type managedWritableSyncInput struct {
	managedWritableRunInput
	Wait string `json:"wait,omitempty" jsonschema:"max time to block inline (Go duration); a larger value is silently clamped to the inline-wait ceiling. Caps only the inline wait, not the job itself: on overrun the job keeps running and the returned job_id can be waited on or polled, so never re-send the prompt"`
}

func (in managedWritableSyncInput) toStartRequest(pol policy.Policy) (manager.StartRequest, error) {
	return in.managedWritableRunInput.toStartRequest(pol)
}

// disabledRunKeys maps a run parameter to the reason this deployment refuses
// it. The reasons are policy-derived rather than hard-coded per tool, so a
// deployment that relaxes one knob keeps the upstream field instead of losing
// it, and an unrestricted server produces an empty map (the gate is then a
// no-op).
func protectedModeEnabled(pol policy.Policy) bool {
	return pol.Protected() && pol.WritableParametersAllowed() && !pol.Mode.DisableClientMode && len(pol.Mode.ClientAllowedModes) > 0
}

func protectedJSONSchemaEnabled(pol policy.Policy) bool {
	return pol.Protected() && pol.WritableParametersAllowed() && pol.InlineJSONSchemaOnly && !pol.DisableJSONSchema
}

func modeEnabled(pol policy.Policy) bool {
	if pol.Protected() {
		return protectedModeEnabled(pol)
	}
	return !pol.Mode.DisableClientMode
}

func jsonSchemaEnabled(pol policy.Policy) bool {
	if pol.Protected() {
		return protectedJSONSchemaEnabled(pol)
	}
	return !pol.DisableJSONSchema
}

func disabledRunKeys(pol policy.Policy) map[string]string {
	refused := map[string]string{}
	if !modeEnabled(pol) {
		refused["mode"] = "this server does not accept the mode parameter; it decides whether agy runs with a mode"
	}
	if !jsonSchemaEnabled(pol) {
		refused["json_schema"] = "this server does not accept json_schema; describe the expected output shape in the prompt instead"
	}
	if pol.DisableContinueLatest {
		refused["continue_latest"] = "this server does not accept continue_latest; start a fresh run and restate the context you need"
	}
	if !pol.SessionsAllowed() && pol.SessionPolicy != policy.SessionPolicyManagedOnly {
		refused["conversation_id"] = "this server's session policy does not accept conversation_id; start a fresh run and restate the context you need"
	}
	return refused
}

// rejectDisabledRunKeys refuses a request that carries a key the policy does
// not accept, before any typed decode, before a StartRequest is built, and
// therefore before a job directory exists or a worker is spawned.
//
// It works on the raw JSON object because that is the only place presence is
// observable: "mode" present with an empty string, with null, or with a
// non-string value all decode to the same zero value a typed struct reports
// for an absent field, so a policy that only checked the decoded value would
// wave all three through. The schema no longer advertises the key, so a
// well-behaved client never sends it; this is the confused-deputy backstop for
// one that does.
func rejectDisabledRunKeys(pol policy.Policy, raw json.RawMessage) error {
	refused := disabledRunKeys(pol)
	if len(refused) == 0 || len(raw) == 0 {
		return nil
	}
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) == nil {
		return refuseDisabledKeys(refused, keys)
	}
	// Not a JSON object: the typed decode reports the shape, and its error
	// names what is actually wrong, so there is nothing for this gate to
	// refuse. Stepping aside keeps the clearer error in front of the caller.
	return nil
}

// validateEnabledRunKeys keeps the enabled W1b fields fail-closed at the raw
// JSON boundary too. A typed string field would otherwise decode null as an
// empty value, making an explicitly supplied invalid value indistinguishable
// from omission.
func validateEnabledRunKeys(pol policy.Policy, raw json.RawMessage) error {
	if !pol.Protected() || len(raw) == 0 || (!protectedModeEnabled(pol) && !protectedJSONSchemaEnabled(pol)) {
		return nil
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil || keys == nil {
		return nil
	}
	if protectedModeEnabled(pol) {
		if value, present := keys["mode"]; present {
			var mode string
			if err := json.Unmarshal(value, &mode); err != nil || mode == "" {
				return fmt.Errorf("mode must be a non-empty string from the client-mode whitelist")
			}
			if err := pol.Mode.CheckClientMode(mode); err != nil {
				return err
			}
		}
	}
	if protectedJSONSchemaEnabled(pol) {
		if value, present := keys["json_schema"]; present {
			var schema string
			if err := json.Unmarshal(value, &schema); err != nil || schema == "" {
				return fmt.Errorf("json_schema must be a non-empty string containing an inline JSON object")
			}
			if _, err := pol.CheckJSONSchema(schema); err != nil {
				return err
			}
		}
	}
	return nil
}

// refuseDisabledKeys builds the refusal for a decoded request object that
// carries at least one disabled key. present is sorted so the message is
// deterministic, and each key names its reason, so a caller that sent two
// refused parameters learns both in one round trip.
func refuseDisabledKeys(refused map[string]string, keys map[string]json.RawMessage) error {
	var present []string
	for key := range refused {
		if _, ok := keys[key]; ok {
			present = append(present, key)
		}
	}
	if len(present) == 0 {
		return nil
	}
	slices.Sort(present)
	parts := make([]string, 0, len(present))
	for _, key := range present {
		parts = append(parts, fmt.Sprintf("%s (%s)", key, refused[key]))
	}
	return fmt.Errorf("this server refuses the request parameter(s) %s; the call was refused before any job was created", strings.Join(parts, ", "))
}

// managedSession reports whether the policy advertises the continuation-handle
// field (managed-only) rather than dropping the field entirely (disabled).
func managedSession(pol policy.Policy) bool {
	return pol.Protected() && pol.SessionPolicy == policy.SessionPolicyManagedOnly
}

// registerRun adds agy_run with the input schema the policy selects. The three
// registrations share one handler body (runHandler) so they cannot drift on
// what they do with a request they accept; only the input type, and therefore
// the schema, differs.
func registerRun(s *mcp.Server, mgr *manager.Manager, pol policy.Policy) {
	tool := &mcp.Tool{
		Name:        toolAgyRun,
		Title:       "Delegate to agy (async)",
		Annotations: annDelegate,
		Description: runDescription(pol, agyRunDefaultDescription, protectedAgyRunDescription, protectedAgyRunManagedDescription),
	}
	if !pol.Protected() {
		mcp.AddTool(s, tool, runHandler(mgr, pol, func(in runInput) (manager.StartRequest, error) { return in.toStartRequest() }))
		return
	}
	mode, schema := protectedModeEnabled(pol), protectedJSONSchemaEnabled(pol)
	switch {
	case managedSession(pol) && mode && schema:
		mcp.AddTool(s, tool, runHandler(mgr, pol, func(in managedWritableRunInput) (manager.StartRequest, error) { return in.toStartRequest(pol) }))
	case managedSession(pol) && mode:
		mcp.AddTool(s, tool, runHandler(mgr, pol, func(in managedModeRunInput) (manager.StartRequest, error) { return in.toStartRequest(pol) }))
	case managedSession(pol) && schema:
		mcp.AddTool(s, tool, runHandler(mgr, pol, func(in managedSchemaRunInput) (manager.StartRequest, error) { return in.toStartRequest(pol) }))
	case managedSession(pol):
		mcp.AddTool(s, tool, runHandler(mgr, pol, func(in managedRunInput) (manager.StartRequest, error) { return in.toStartRequest() }))
	case mode && schema:
		mcp.AddTool(s, tool, runHandler(mgr, pol, func(in protectedWritableRunInput) (manager.StartRequest, error) { return in.toStartRequest(pol) }))
	case mode:
		mcp.AddTool(s, tool, runHandler(mgr, pol, func(in protectedModeRunInput) (manager.StartRequest, error) { return in.toStartRequest(pol) }))
	case schema:
		mcp.AddTool(s, tool, runHandler(mgr, pol, func(in protectedSchemaRunInput) (manager.StartRequest, error) { return in.toStartRequest(pol) }))
	default:
		mcp.AddTool(s, tool, runHandler(mgr, pol, func(in protectedRunInput) (manager.StartRequest, error) { return in.toStartRequest() }))
	}
}

// registerRunSyncTool adds agy_run_sync with the policy-selected schema. The
// exported entry point is registerRunSync in run_sync.go, which resolves the
// policy from the manager (including its nil shape) and calls this.
func registerRunSyncTool(s *mcp.Server, mgr *manager.Manager, pol policy.Policy) {
	tool := &mcp.Tool{
		Name:        toolAgyRunSync,
		Title:       "Delegate to agy (wait inline)",
		Annotations: annDelegate,
		Description: runDescription(pol, agyRunSyncDefaultDescription, protectedAgyRunSyncDescription, protectedAgyRunSyncManagedDescription),
	}
	if !pol.Protected() {
		mcp.AddTool(s, tool, runSyncHandler(mgr, pol, func(in runSyncInput) (manager.StartRequest, time.Duration, error) {
			req, err := in.toStartRequest()
			if err != nil {
				return manager.StartRequest{}, 0, err
			}
			wait, err := parseWait(mgr, in.Wait)
			return req, wait, err
		}))
		return
	}
	mode, schema := protectedModeEnabled(pol), protectedJSONSchemaEnabled(pol)
	switch {
	case managedSession(pol) && mode && schema:
		mcp.AddTool(s, tool, runSyncHandler(mgr, pol, func(in managedWritableSyncInput) (manager.StartRequest, time.Duration, error) {
			req, err := in.toStartRequest(pol)
			if err != nil {
				return manager.StartRequest{}, 0, err
			}
			wait, err := parseWait(mgr, in.Wait)
			return req, wait, err
		}))
	case managedSession(pol) && mode:
		mcp.AddTool(s, tool, runSyncHandler(mgr, pol, func(in managedModeSyncInput) (manager.StartRequest, time.Duration, error) {
			req, err := in.toStartRequest(pol)
			if err != nil {
				return manager.StartRequest{}, 0, err
			}
			wait, err := parseWait(mgr, in.Wait)
			return req, wait, err
		}))
	case managedSession(pol) && schema:
		mcp.AddTool(s, tool, runSyncHandler(mgr, pol, func(in managedSchemaSyncInput) (manager.StartRequest, time.Duration, error) {
			req, err := in.toStartRequest(pol)
			if err != nil {
				return manager.StartRequest{}, 0, err
			}
			wait, err := parseWait(mgr, in.Wait)
			return req, wait, err
		}))
	case managedSession(pol):
		mcp.AddTool(s, tool, runSyncHandler(mgr, pol, func(in managedSyncInput) (manager.StartRequest, time.Duration, error) {
			req, err := in.toStartRequest()
			if err != nil {
				return manager.StartRequest{}, 0, err
			}
			wait, err := parseWait(mgr, in.Wait)
			return req, wait, err
		}))
	case mode && schema:
		mcp.AddTool(s, tool, runSyncHandler(mgr, pol, func(in protectedWritableSyncInput) (manager.StartRequest, time.Duration, error) {
			req, err := in.toStartRequest(pol)
			if err != nil {
				return manager.StartRequest{}, 0, err
			}
			wait, err := parseWait(mgr, in.Wait)
			return req, wait, err
		}))
	case mode:
		mcp.AddTool(s, tool, runSyncHandler(mgr, pol, func(in protectedModeSyncInput) (manager.StartRequest, time.Duration, error) {
			req, err := in.toStartRequest(pol)
			if err != nil {
				return manager.StartRequest{}, 0, err
			}
			wait, err := parseWait(mgr, in.Wait)
			return req, wait, err
		}))
	case schema:
		mcp.AddTool(s, tool, runSyncHandler(mgr, pol, func(in protectedSchemaSyncInput) (manager.StartRequest, time.Duration, error) {
			req, err := in.toStartRequest(pol)
			if err != nil {
				return manager.StartRequest{}, 0, err
			}
			wait, err := parseWait(mgr, in.Wait)
			return req, wait, err
		}))
	default:
		mcp.AddTool(s, tool, runSyncHandler(mgr, pol, func(in protectedSyncInput) (manager.StartRequest, time.Duration, error) {
			req, err := in.toStartRequest()
			if err != nil {
				return manager.StartRequest{}, 0, err
			}
			wait, err := parseWait(mgr, in.Wait)
			return req, wait, err
		}))
	}
}

// runHandler is the shared agy_run body. The raw-key gate runs first, so a
// request the policy refuses never reaches StartJob and leaves no job dir.
// callerID extracts the caller identity the auth layer resolved for this
// request (design section 4.2-2): the SDK middleware verifies the bearer
// token against the caller ACL table and fills Extra.TokenInfo per request;
// UserID is the caller row's id. A nil TokenInfo (stdio transport, or an
// instance without an ACL table) means no caller, which the manager treats
// as the v1 single-tenant shape.
func callerID(req *mcp.CallToolRequest) string {
	if req != nil && req.Extra != nil && req.Extra.TokenInfo != nil {
		return req.Extra.TokenInfo.UserID
	}
	return ""
}

func runHandler[In any](mgr *manager.Manager, pol policy.Policy, conv func(In) (manager.StartRequest, error)) func(context.Context, *mcp.CallToolRequest, In) (*mcp.CallToolResult, runOutput, error) {
	return func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, runOutput, error) {
		if err := rejectDisabledRunKeys(pol, req.Params.Arguments); err != nil {
			return nil, runOutput{}, err
		}
		if err := validateEnabledRunKeys(pol, req.Params.Arguments); err != nil {
			return nil, runOutput{}, err
		}
		start, err := conv(in)
		if err != nil {
			return nil, runOutput{}, err
		}
		// The caller identity is transport-resolved (never a tool parameter)
		// and normalize refuses a protected instance whose table does not know
		// it; the resolved access level is checked in the same step.
		start.Caller = callerID(req)
		job, err := mgr.StartJob(start)
		if err != nil {
			return nil, runOutput{}, err
		}
		// agy_run returns before the job produces anything else, so this is the
		// one tool that waits for agy to name a fresh conversation. The tools
		// that report a run's conversation fill it from a Status read, which
		// costs nothing extra because they were reading the status anyway.
		return nil, runOutput{JobID: job.ID, ConversationID: mgr.AwaitConversationID(ctx, job), State: job.State, Quota: quotaFor(mgr)}, nil
	}
}

// runSyncHandler is the shared agy_run_sync body: the same gate, then the
// inline wait the caller asked for (clamped by parseWait).
func runSyncHandler[In any](mgr *manager.Manager, pol policy.Policy, conv func(In) (manager.StartRequest, time.Duration, error)) func(context.Context, *mcp.CallToolRequest, In) (*mcp.CallToolResult, runSyncOutput, error) {
	return func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, runSyncOutput, error) {
		if err := rejectDisabledRunKeys(pol, req.Params.Arguments); err != nil {
			return nil, runSyncOutput{}, err
		}
		if err := validateEnabledRunKeys(pol, req.Params.Arguments); err != nil {
			return nil, runSyncOutput{}, err
		}
		start, wait, err := conv(in)
		if err != nil {
			return nil, runSyncOutput{}, err
		}
		start.Caller = callerID(req)
		job, err := mgr.StartJob(start)
		if err != nil {
			return nil, runSyncOutput{}, err
		}
		out, err := awaitJob(ctx, req, mgr, job.ID, time.Now().Add(wait), callerScope(req))
		if err != nil {
			return nil, runSyncOutput{}, err
		}
		return nil, out, nil
	}
}
