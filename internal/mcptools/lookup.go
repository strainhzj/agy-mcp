package mcptools

import (
	"context"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/agy-mcp/v2/internal/manager"
)

// lookupInput is the input for agy_lookup_by_key.
type lookupInput struct {
	IdempotencyKey string `json:"idempotency_key" jsonschema:"the exact idempotency_key the run was created with; required and non-empty. Any non-empty string is a legal key, which is the same rule agy_run applies, so a key a run accepted is always legal here too; an unknown key is answered found: false, never an error"`
}

// lookupOutput is the agy_lookup_by_key answer. A miss is exactly
// {"found": false}; every other field is omitted, so a caller cannot mistake
// a miss for a hit. A hit sources its fields from the same status projection
// agy_status reads, minus the fields a reconciliation loop has no use for.
type lookupOutput struct {
	Found bool   `json:"found" jsonschema:"whether this caller's own job for the key was found. false is the answer for an unknown key AND for a key bound by a different caller, so it carries no information about anyone else's jobs"`
	JobID string `json:"job_id,omitempty" jsonschema:"the existing job's id; pass it to agy_status or agy_wait to collect the outcome. Present only when found is true"`
	State string `json:"state,omitempty" jsonschema:"running, done, failed or cancelled; present only when found is true. running means collect it with agy_wait rather than re-sending the prompt"`
	// Partial follows agy_status's meaning: true when result is not the
	// verified final answer.
	Partial        bool            `json:"partial,omitempty" jsonschema:"true when result is not the verified final answer (streamed fallback text, or a terminal payload agy marked as ended early); present only when found is true and set"`
	FailureReason  string          `json:"failure_reason,omitempty" jsonschema:"a stable, machine-readable category for why the job failed (the same closed set agy_status reports); present only when found is true and state is failed"`
	ActionDenied   bool            `json:"action_denied,omitempty" jsonschema:"true when agy's result payload carried refused tool actions (issue #244), so the failure needs a different prompt, not a retry; present only when found is true and set"`
	Result         string          `json:"result,omitempty" jsonschema:"the delegated agent's output, present only when found is true and the job reached a terminal state whose text could be recovered; check partial first"`
	Model          string          `json:"model,omitempty" jsonschema:"the model id the run resolved to; present only when found is true and the server pinned one"`
	ConversationID string          `json:"conversation_id,omitempty" jsonschema:"conversation this run belongs to, through this server's normal output gate (a managed-only protected server reports its opaque continuation handle, withholding any that was never issued); present only when found is true and reportable"`
	Decision       *decisionOutput `json:"decision,omitempty" jsonschema:"how this run's model was chosen when the server routes model selection through the decision service (AGY_MCP_MODEL_DECISION); present only when found is true and routing applied"`
	CreatedAt      string          `json:"created_at,omitempty" jsonschema:"when the job was created (RFC 3339); present only when found is true"`
	FinishedAt     string          `json:"finished_at,omitempty" jsonschema:"when the job reached its terminal state (RFC 3339); present only when found is true and it has finished"`
}

// agyLookupDescription is the unrestricted agy_lookup_by_key description.
const agyLookupDescription = "Find this caller's own agy job again by the idempotency_key it was created with, without starting or changing anything. Use it when the agy_run response was lost before its job_id was recorded: the same key returns the existing job's id and current state, so the run can be collected instead of re-sent, which is the only safe reconciliation for an ambiguous start. Pure read: it never creates a job, never resumes one, never changes any job's state, and repeated calls answer identically. Scope is strict: only jobs created by your own caller identity are searched, so another caller's key answers found: false with no detail, and nothing about other callers' jobs leaks. On a hit the fields match what agy_status would report for that job_id; for the full result text, error detail and usage, call agy_status with the returned job_id (or agy_wait while it is still running)."

// registerLookup adds agy_lookup_by_key. It is registered on every shape of
// server, protected or not: it is a pure status read, and the read-only
// ceiling it needs is the one every deployment already grants.
func registerLookup(s *mcp.Server, mgr *manager.Manager) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        toolAgyLookup,
		Title:       "Look up an agy job by idempotency key",
		Annotations: annReadLocal,
		Description: agyLookupDescription,
	}, func(ctx context.Context, req *mcp.CallToolRequest, in lookupInput) (*mcp.CallToolResult, lookupOutput, error) {
		// Parity with agy_run: the key is any non-empty string, compared
		// verbatim (no trimming or case-folding, and no length or character
		// rules beyond non-empty, which is exactly the validation agy_run
		// applies - anything else could refuse a key a run already stored).
		if in.IdempotencyKey == "" {
			return nil, lookupOutput{}, fmt.Errorf("idempotency_key must be a non-empty string: it is the exact token the run was created with")
		}
		res, found, err := mgr.LookupForKey(callerScope(req), in.IdempotencyKey)
		if err != nil {
			return nil, lookupOutput{}, err
		}
		if !found {
			return nil, lookupOutput{Found: false}, nil
		}
		st := res.Status
		out := lookupOutput{
			Found:          true,
			JobID:          res.JobID,
			State:          st.State,
			Partial:        st.Partial,
			FailureReason:  st.FailureReason,
			ActionDenied:   st.ActionDenied,
			Result:         st.Result,
			Model:          st.Model,
			ConversationID: st.ConversationID,
			Decision:       toDecisionOutput(st.Decision),
		}
		if !res.CreatedAt.IsZero() {
			out.CreatedAt = res.CreatedAt.Format(time.RFC3339Nano)
		}
		if !res.FinishedAt.IsZero() {
			out.FinishedAt = res.FinishedAt.Format(time.RFC3339Nano)
		}
		return nil, out, nil
	})
}
