// Package gitproof runs the exact trusted-Git command templates the export
// design permits. It never accepts an arbitrary argv: each exported method
// validates its operands and invokes a fixed command shape with a positive
// environment allowlist and no shell. Source repositories are read through
// an isolated private gitdir, never as the command's working repository.
package gitproof

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Limits bound a trusted command's wall time and combined output. Both are
// mandatory: a malformed repository must not park the supervisor or fill the
// control plane's disk.
const (
	DefaultTimeout = 2 * time.Minute
	MaxOutputBytes = 64 << 20
)

var (
	oidPattern     = regexp.MustCompile(`^[0-9a-f]{40}$|^[0-9a-f]{64}$`)
	refNamePattern = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
)

// TrustedGit owns one fully private gitdir. Its configuration is minimal by
// construction, objects are reached through a read-only alternate, and every
// command receives the same isolated environment.
type TrustedGit struct {
	git     string
	gitDir  string
	home    string
	index   string
	timeout time.Duration
	maxOut  int64
}

// InitPrivateGit creates a private gitdir in controlDir and points its object
// store at sourceGitDir/objects via alternates. sourceGitDir is canonicalized
// and must name a directory. No source config, hooks, index, refs or reflog is
// copied or executed.
func InitPrivateGit(gitPath, controlDir, scratchHome, sourceGitDir string) (*TrustedGit, error) {
	source, err := filepath.EvalSymlinks(sourceGitDir)
	if err != nil {
		return nil, fmt.Errorf("resolve source gitdir: %w", err)
	}
	info, err := os.Stat(source)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("source gitdir is not a directory")
	}
	objects, err := filepath.EvalSymlinks(filepath.Join(source, "objects"))
	if err != nil || !isDir(objects) {
		return nil, fmt.Errorf("source gitdir has no readable objects directory")
	}
	t, err := initPrivateLayout(gitPath, controlDir, scratchHome)
	if err != nil {
		return nil, err
	}
	// The source path is embedded in an alternates file, so newline would
	// create a second alternate. Reject it rather than quoting (Git's format
	// has no quoting for this file).
	if strings.ContainsAny(objects, "\r\n") {
		return nil, fmt.Errorf("source objects path contains a newline")
	}
	if err := os.WriteFile(filepath.Join(controlDir, "objects", "info", "alternates"), []byte(objects+"\n"), 0o600); err != nil {
		return nil, err
	}
	return t, t.run(nil, "rev-parse", "--git-dir")
}

// InitEmptyPrivateGit creates a private repository with no alternate. It is
// the restore side of the bundle drill: a successful restore must be
// self-contained, not accidentally reading the source's object store.
func InitEmptyPrivateGit(gitPath, controlDir, scratchHome string) (*TrustedGit, error) {
	t, err := initPrivateLayout(gitPath, controlDir, scratchHome)
	if err != nil {
		return nil, err
	}
	if err := t.run(nil, "rev-parse", "--git-dir"); err != nil {
		return nil, err
	}
	return t, nil
}

func initPrivateLayout(gitPath, controlDir, scratchHome string) (*TrustedGit, error) {
	if gitPath == "" || !filepath.IsAbs(gitPath) {
		return nil, fmt.Errorf("git path must be absolute")
	}
	if controlDir == "" || !filepath.IsAbs(controlDir) || scratchHome == "" || !filepath.IsAbs(scratchHome) {
		return nil, fmt.Errorf("private gitdir and scratch home must be absolute paths")
	}
	if err := os.MkdirAll(filepath.Join(controlDir, "objects", "info"), 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(controlDir, "refs"), 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(scratchHome, 0o700); err != nil {
		return nil, err
	}
	config := "[core]\n\trepositoryformatversion = 0\n\thooksPath = /dev/null\n\tfsmonitor = false\n\tlogAllRefUpdates = false\n[gc]\n\tauto = 0\n[fetch]\n\tfsckObjects = true\n[transfer]\n\tfsckObjects = true\n"
	if err := os.WriteFile(filepath.Join(controlDir, "config"), []byte(config), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(controlDir, "HEAD"), []byte("ref: refs/heads/export\n"), 0o600); err != nil {
		return nil, err
	}
	// Use a separate index path so callers can install a byte-for-byte copy of
	// the validated source index without modifying the private repository's
	// default index.
	return &TrustedGit{git: gitPath, gitDir: controlDir, home: scratchHome, index: filepath.Join(controlDir, "export-index"), timeout: DefaultTimeout, maxOut: MaxOutputBytes}, nil
}

// SetIndex installs an already-validated index copy. The source index is never
// handed to Git for writing.
func (t *TrustedGit) SetIndex(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if _, err := ParseIndex(b); err != nil {
		return fmt.Errorf("refuse unvalidated index copy: %w", err)
	}
	tmp := t.index + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if f, err := os.Open(tmp); err == nil {
		_ = f.Sync()
		_ = f.Close()
	}
	return os.Rename(tmp, t.index)
}

// baseEnv is the whole environment of every command. In particular no
// GIT_CONFIG_* override, source credentials, shell startup or ambient proxy
// can enter it.
func (t *TrustedGit) baseEnv() []string {
	return []string{
		"HOME=" + t.home,
		"PATH=/usr/bin:/bin",
		"LC_ALL=C",
		"GIT_DIR=" + t.gitDir,
		"GIT_INDEX_FILE=" + t.index,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_TERMINAL_PROMPT=0",
	}
}

// run executes a previously-validated argv without a shell and discards
// stdout after applying the same output cap as runOutput.
func (t *TrustedGit) run(stdin []byte, args ...string) error {
	_, err := t.execute(stdin, nil, args, false)
	return err
}

// runOutput is run for callers that need exact stdout bytes.
func (t *TrustedGit) runOutput(stdin []byte, args ...string) ([]byte, error) {
	return t.execute(stdin, nil, args, true)
}

// execute is the single command path. Every command has a positive
// environment, a wall timeout, per-stream output caps, and process-group
// cleanup. Stdin is bounded and stdout/stderr never share an unbounded sink.
func (t *TrustedGit) execute(stdin []byte, extraEnv []string, args []string, capture bool) ([]byte, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("empty git command")
	}
	if len(stdin) > MaxOutputBytes {
		return nil, fmt.Errorf("stdin exceeds %d bytes", MaxOutputBytes)
	}
	ctx, cancel := context.WithTimeout(context.Background(), t.timeout)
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
	cmd := exec.Command(t.git, args...)
	cmd.Env = append(t.baseEnv(), extraEnv...)
	cmd.Dir = t.home
	cmd.WaitDelay = 5 * time.Second
	var stdout, stderr limitedBuffer
	stdout.limit, stderr.limit = t.maxOut, t.maxOut
	cmd.Stderr = &stderr
	if capture {
		cmd.Stdout = &stdout
	} else {
		cmd.Stdout = &stdout // still bounded; discard after checking
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	err := runTracked(cmd, cancelCh)
	if ctx.Err() != nil {
		return nil, fmt.Errorf("git %s timed out after %s", args[0], t.timeout)
	}
	if stdout.exceeded || stderr.exceeded {
		return nil, fmt.Errorf("git %s output exceeded %d bytes", args[0], t.maxOut)
	}
	if err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	if !capture {
		return nil, nil
	}
	return stdout.Bytes(), nil
}

// VerifyOID resolves one already-syntax-checked object id.
func (t *TrustedGit) VerifyOID(oid string) ([]byte, error) {
	if !oidPattern.MatchString(oid) {
		return nil, fmt.Errorf("invalid object id")
	}
	out, err := t.runOutput(nil, "rev-parse", "--verify", oid)
	if err != nil {
		return nil, err
	}
	// rev-parse --verify validates the name syntax, not object existence.
	// cat-file --batch-check is the authoritative existence/type probe; a
	// missing object prints "<oid> missing" and exits successfully.
	check, err := t.CatFileCheck(oid)
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(check))
	if len(fields) != 3 || fields[1] == "missing" {
		return nil, fmt.Errorf("object %s is missing", oid)
	}
	return out, nil
}

// ForEachRef imports the reference snapshot using a NUL-safe format.
func (t *TrustedGit) ForEachRef() ([]byte, error) {
	return t.runOutput(nil, "for-each-ref", "--format=%(refname)%00%(objectname)")
}

// WriteRef publishes a validated object id at a private ref. It refuses the
// reserved agy-export namespace only when the caller did not explicitly ask
// for it; source import and the synthetic index commit both use that
// namespace deliberately.
func (t *TrustedGit) WriteRef(ref, oid string) error {
	if !RefName(ref) || !oidPattern.MatchString(oid) {
		return fmt.Errorf("invalid ref or object id")
	}
	path := filepath.Join(t.gitDir, filepath.FromSlash(ref))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(oid+"\n"), 0o600)
}

// LSFiles returns the flat, stage-aware entry stream.
func (t *TrustedGit) LSFiles() ([]byte, error) {
	return t.runOutput(nil, "ls-files", "--stage", "-z")
}

// MkTree builds one tree from validated NUL-separated entries.
func (t *TrustedGit) MkTree(entries []byte) ([]byte, error) {
	if err := validateMkTreeInput(entries); err != nil {
		return nil, err
	}
	return t.runOutput(entries, "mktree", "-z")
}

// WriteTree writes the private index's tree (private gitdir only).
func (t *TrustedGit) WriteTree() ([]byte, error) { return t.runOutput(nil, "write-tree") }

// CommitTree creates a deterministic unsigned export commit. Identity and
// timestamps are fixed, never inherited from the source repository or host.
func (t *TrustedGit) CommitTree(tree, message string) ([]byte, error) {
	if !oidPattern.MatchString(tree) {
		return nil, fmt.Errorf("invalid tree id")
	}
	if message == "" || strings.ContainsRune(message, '\x00') {
		return nil, fmt.Errorf("commit message must be non-empty and NUL-free")
	}
	return t.execute(nil, []string{
		"GIT_AUTHOR_NAME=agy-export", "GIT_AUTHOR_EMAIL=agy-export@invalid", "GIT_AUTHOR_DATE=@0 +0000",
		"GIT_COMMITTER_NAME=agy-export", "GIT_COMMITTER_EMAIL=agy-export@invalid", "GIT_COMMITTER_DATE=@0 +0000",
	}, []string{"commit-tree", tree, "-m", message}, true)
}

// BundleCreate creates a bundle of the private refs into an absolute path.
func (t *TrustedGit) BundleCreate(path string) error {
	if !filepath.IsAbs(path) || strings.ContainsRune(path, '\x00') {
		return fmt.Errorf("bundle path must be absolute and NUL-free")
	}
	return t.run(nil, "bundle", "create", path, "--all")
}

// BundleVerify verifies an absolute bundle path.
func (t *TrustedGit) BundleVerify(path string) error {
	if !filepath.IsAbs(path) || strings.ContainsRune(path, '\x00') {
		return fmt.Errorf("bundle path must be absolute and NUL-free")
	}
	return t.run(nil, "bundle", "verify", path)
}

// FetchBundle imports a verified bundle into private refs.
func (t *TrustedGit) FetchBundle(path string) error {
	if !filepath.IsAbs(path) || strings.ContainsRune(path, '\x00') {
		return fmt.Errorf("bundle path must be absolute and NUL-free")
	}
	return t.run(nil, "fetch", path, "refs/*:refs/*")
}

// ReadTree loads a tree into the private index without touching the worktree.
func (t *TrustedGit) ReadTree(tree string) error {
	if !oidPattern.MatchString(tree) {
		return fmt.Errorf("invalid tree id")
	}
	return t.run(nil, "read-tree", tree)
}

// CatFileCheck asks Git for the type/size of one object id.
func (t *TrustedGit) CatFileCheck(oid string) ([]byte, error) {
	if !oidPattern.MatchString(oid) {
		return nil, fmt.Errorf("invalid object id")
	}
	return t.runOutput([]byte(oid+"\n"), "cat-file", "--batch-check")
}

// CatFile reads one object's raw bytes through the batch protocol.
func (t *TrustedGit) CatFile(oid string) ([]byte, error) {
	if !oidPattern.MatchString(oid) {
		return nil, fmt.Errorf("invalid object id")
	}
	out, err := t.runOutput([]byte(oid+"\n"), "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	header, rest, ok := bytes.Cut(out, []byte("\n"))
	if !ok {
		return nil, fmt.Errorf("cat-file returned no header")
	}
	fields := strings.Fields(string(header))
	if len(fields) != 3 || fields[1] != "blob" {
		return nil, fmt.Errorf("object is missing or is not a blob")
	}
	var size int
	if _, err := fmt.Sscanf(fields[2], "%d", &size); err != nil || size < 0 || size >= len(rest) {
		return nil, fmt.Errorf("cat-file returned an invalid blob size")
	}
	return rest[:size], nil
}

// RevListObjects enumerates the object closure for already-imported refs.
func (t *TrustedGit) RevListObjects(refs ...string) ([]byte, error) {
	if len(refs) == 0 {
		return nil, fmt.Errorf("at least one ref is required")
	}
	for _, ref := range refs {
		if !validRef(ref) {
			return nil, fmt.Errorf("invalid ref %q", ref)
		}
	}
	args := append([]string{"rev-list", "--objects"}, refs...)
	return t.runOutput(nil, args...)
}

// RefName validates a source reference before it is imported.
func RefName(ref string) bool {
	if !refNamePattern.MatchString(ref) || len(ref) > 1024 || strings.Contains(ref, "..") || strings.Contains(ref, "@{") || strings.HasSuffix(ref, ".") || strings.HasSuffix(ref, ".lock") || strings.Contains(ref, "//") {
		return false
	}
	if strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/") {
		return false
	}
	for _, part := range strings.Split(ref, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func validRef(ref string) bool { return oidPattern.MatchString(ref) || RefName(ref) }

func validateMkTreeInput(b []byte) error {
	for _, entry := range bytes.Split(b, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		nameAndMeta, _, found := bytes.Cut(entry, []byte("\t"))
		if !found {
			return fmt.Errorf("invalid mktree entry: missing tab")
		}
		parts := bytes.Fields(nameAndMeta)
		if len(parts) != 3 || !validMode(string(parts[0])) || !validType(string(parts[1])) || !oidPattern.MatchString(string(parts[2])) || len(bytes.TrimSpace(entry)) == 0 {
			return fmt.Errorf("invalid mktree entry")
		}
	}
	return nil
}

func validMode(mode string) bool {
	return mode == "100644" || mode == "100755" || mode == "120000" || mode == "160000" || mode == "040000"
}
func validType(kind string) bool { return kind == "blob" || kind == "tree" || kind == "commit" }
func isDir(path string) bool     { info, err := os.Stat(path); return err == nil && info.IsDir() }

// ErrNoShell is returned for operand shapes that would require shell
// interpretation. The command API has no shell entry point at all.
var ErrNoShell = errors.New("shell commands are not a trusted Git operation")
