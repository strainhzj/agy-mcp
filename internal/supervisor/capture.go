package supervisor

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/tphakala/agy-mcp/v2/internal/gitproof"
	"github.com/tphakala/agy-mcp/v2/internal/jobstore"
)

// captureGeneration runs one trusted export into a fresh job-owned
// directory. The source is the host-side served root recorded by the manager,
// never the worker-view cwd. Empty coordinates mean the deployment has not
// enabled copy capture yet (the W1 library can be tested without a launcher).
func captureGeneration(m jobstore.Meta, jobDir, phase string) (string, error) {
	if m.ExportRoot == "" {
		return "", nil
	}
	if m.GitPath == "" || !safeCaptureJobID(m.ID) {
		return "", fmt.Errorf("trusted capture requires a Git binary and valid job id")
	}
	out := filepath.Join(jobDir, phase)
	scratch := filepath.Join(jobDir, "scratch-"+phase)
	result, err := gitproof.ExportSnapshot(gitproof.ExportOptions{
		GitPath: m.GitPath, SourceRoot: m.ExportRoot,
		OutputDir: out, ScratchDir: scratch,
		Epoch: m.ID + ":" + phase, CommitMessage: "agy " + phase + " capture",
		ExpectedHooksSHA256: m.HooksSHA256,
	})
	if err != nil {
		return "", fmt.Errorf("trusted %s capture: %w", phase, err)
	}
	return result.ReceiptPath, nil
}

func safeCaptureJobID(id string) bool {
	return id != "" && id != "." && id != ".." && !strings.ContainsAny(id, "/\\")
}
