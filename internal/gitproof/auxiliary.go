package gitproof

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// AuxiliaryDiff is explicitly untrusted output from the isolated Git sandbox.
// It may help a person inspect an export, but no trusted receipt or admission
// decision may derive from it (design section 4.0-7).
type AuxiliaryDiff struct {
	Untrusted bool   `json:"untrusted"`
	SHA256    string `json:"sha256"`
	Size      int    `json:"size"`
	Diff      []byte `json:"-"`
}

// BuildAuxiliaryDiff runs one fixed git diff in a nested bubblewrap sandbox.
// The private gitdir and source worktree are read-only, scratch is the only
// writable mount, network and PID namespaces are new, capabilities are
// dropped, and the environment is positive. The shell entry closes every
// inherited descriptor above 2 before exec because bubblewrap 0.11 passes
// extra descriptors through by default (MEASURED, W0-7).
//
// Failure is returned to the caller, which may treat it as a non-fatal
// auxiliary warning; trusted export facts never depend on this function.
func BuildAuxiliaryDiff(bwrapPath, gitPath string, tg *TrustedGit, worktreeRoot, scratchParent string) (AuxiliaryDiff, error) {
	var result AuxiliaryDiff
	if !filepath.IsAbs(bwrapPath) || !filepath.IsAbs(gitPath) || !filepath.IsAbs(tg.gitDir) || !filepath.IsAbs(worktreeRoot) || !filepath.IsAbs(scratchParent) {
		return result, fmt.Errorf("sandbox paths must be absolute")
	}
	if err := os.MkdirAll(scratchParent, 0o700); err != nil {
		return result, err
	}
	scratch, err := os.MkdirTemp(scratchParent, "aux-")
	if err != nil {
		return result, err
	}
	defer os.RemoveAll(scratch)
	closeFDs := `for n in /proc/self/fd/*; do n=${n##*/}; case "$n" in 0|1|2) ;; *) eval "exec $n>&-" ;; esac; done; exec "$@"`
	args := []string{
		"--ro-bind", "/usr", "/usr",
		"--ro-bind-try", "/lib", "/lib",
		"--ro-bind-try", "/lib64", "/lib64",
		"--ro-bind-try", "/bin", "/bin",
		"--dev", "/dev", "--proc", "/proc",
		"--unshare-pid", "--unshare-net", "--new-session",
		"--cap-drop", "ALL", "--die-with-parent",
		"--clearenv",
		"--setenv", "HOME", scratch,
		"--setenv", "PATH", "/usr/bin:/bin",
		"--setenv", "LC_ALL", "C",
		"--setenv", "GIT_DIR", tg.gitDir,
		"--setenv", "GIT_INDEX_FILE", tg.index,
		"--setenv", "GIT_CONFIG_NOSYSTEM", "1",
		"--setenv", "GIT_CONFIG_GLOBAL", "/dev/null",
		"--setenv", "GIT_NO_REPLACE_OBJECTS", "1",
		"--setenv", "GIT_NO_LAZY_FETCH", "1",
		"--setenv", "GIT_TERMINAL_PROMPT", "0",
		"--setenv", "GIT_OPTIONAL_LOCKS", "0",
		"--size", "67108864", "--tmpfs", "/tmp",
		"--ro-bind", tg.gitDir, tg.gitDir,
		"--ro-bind", worktreeRoot, worktreeRoot,
		"--bind", scratch, scratch,
		"--chdir", worktreeRoot,
		"--", "/bin/sh", "-c", closeFDs, "aux-git",
		gitPath, "diff", "--no-ext-diff", "--no-textconv", "--binary", "--",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cancelCh := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			close(cancelCh)
		case <-finished:
		}
	}()
	defer close(finished)
	cmd := exec.Command(bwrapPath, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.WaitDelay = 5 * time.Second
	var stdout, stderr limitedBuffer
	stdout.limit, stderr.limit = 8<<20, 1<<20
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := runTracked(cmd, cancelCh); err != nil {
		if ctx.Err() != nil {
			return result, fmt.Errorf("sandbox git diff timed out")
		}
		return result, fmt.Errorf("sandbox git diff: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if stdout.exceeded || stderr.exceeded {
		return result, fmt.Errorf("sandbox git diff exceeded output limits")
	}
	diff := append([]byte(nil), stdout.Bytes()...)
	return AuxiliaryDiff{Untrusted: true, SHA256: SHA256Hex(diff), Size: len(diff), Diff: diff}, nil
}

// WriteAuxiliaryDiff publishes auxiliary output with its explicit trust label.
func WriteAuxiliaryDiff(path string, diff AuxiliaryDiff) error {
	if !diff.Untrusted || diff.SHA256 != SHA256Hex(diff.Diff) || diff.Size != len(diff.Diff) {
		return fmt.Errorf("auxiliary artifact has an invalid trust label or digest")
	}
	body, err := jsonMarshalAux(diff)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func jsonMarshalAux(diff AuxiliaryDiff) ([]byte, error) {
	// Diff bytes stay out of the trust-label metadata.
	var b bytes.Buffer
	fmt.Fprintf(&b, "{\"untrusted\":true,\"sha256\":%q,\"size\":%d}\n", diff.SHA256, diff.Size)
	return b.Bytes(), nil
}
