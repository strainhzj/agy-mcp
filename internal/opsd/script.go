package opsd

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

var (
	ErrScriptChanged = errors.New("registered script changed; explicit re-registration is required")
	ErrScriptPolicy  = errors.New("script violates the execution-domain policy")
)

// CapabilitySet names the five Linux capability sets. W3 requires every set
// to be empty. Keeping the fields explicit prevents a future caller from
// smuggling an ambient or bounding capability through a single "caps" bit.
type CapabilitySet struct {
	Inheritable []string `json:"inheritable,omitempty"`
	Permitted   []string `json:"permitted,omitempty"`
	Effective   []string `json:"effective,omitempty"`
	Bounding    []string `json:"bounding,omitempty"`
	Ambient     []string `json:"ambient,omitempty"`
}

func (c CapabilitySet) Empty() bool {
	return len(c.Inheritable) == 0 && len(c.Permitted) == 0 && len(c.Effective) == 0 && len(c.Bounding) == 0 && len(c.Ambient) == 0
}

// ScriptSpec is deployment-owned configuration. FixedArgv is registered with
// the script and cannot be supplied or changed by a job request.
type ScriptSpec struct {
	Name                string        `json:"name"`
	Path                string        `json:"path"`
	FixedArgv           []string      `json:"argv,omitempty"`
	UID                 int           `json:"uid"`
	GID                 int           `json:"gid"`
	SupplementaryGroups []uint32      `json:"supplementary_groups,omitempty"`
	NoNewPrivs          bool          `json:"no_new_privs"`
	Capabilities        CapabilitySet `json:"capabilities,omitempty"`
}

// RegisteredScript is an immutable registration snapshot and its file
// identity. The inode and content digest are checked before every execution.
type RegisteredScript struct {
	ScriptSpec
	Device        uint64 `json:"device"`
	Inode         uint64 `json:"inode"`
	ContentSHA256 string `json:"content_sha256"`
	Mode          uint32 `json:"mode"`
	Size          int64  `json:"size"`
}

func (s RegisteredScript) CanonicalAction() string { return "script/" + s.Name }

// ScriptRegistry is a deployment-time allowlist. There is intentionally no
// runtime register endpoint: registering a changed path is an explicit control
// plane operation that creates a new review snapshot.
type ScriptRegistry struct {
	mu      sync.RWMutex
	root    string
	runner  ScriptExecutor
	scripts map[string]RegisteredScript
}

func NewScriptRegistry(root string, runner ScriptExecutor) (*ScriptRegistry, error) {
	if root != "" {
		if !filepath.IsAbs(root) {
			return nil, fmt.Errorf("script root must be absolute")
		}
		canonical, err := filepath.EvalSymlinks(root)
		if err != nil {
			return nil, fmt.Errorf("script root: %w", err)
		}
		rootInfo, err := os.Stat(canonical)
		if err != nil || !rootInfo.IsDir() || rootInfo.Mode().Perm()&0o022 != 0 {
			return nil, fmt.Errorf("%w: script root must be a non-writable directory", ErrScriptPolicy)
		}
		root = canonical
	}
	return &ScriptRegistry{root: root, runner: runner, scripts: map[string]RegisteredScript{}}, nil
}

func (r *ScriptRegistry) Register(spec ScriptSpec) (RegisteredScript, error) {
	if err := validateScriptSpec(spec); err != nil {
		return RegisteredScript{}, err
	}
	path, err := canonicalScriptPath(r.root, spec.Path)
	if err != nil {
		return RegisteredScript{}, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return RegisteredScript{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 || info.Mode().Perm()&0o022 != 0 {
		return RegisteredScript{}, fmt.Errorf("%w: %s must be a private regular executable and not a symlink", ErrScriptPolicy, path)
	}
	if info.Size() > 8<<20 {
		return RegisteredScript{}, fmt.Errorf("%w: %s exceeds the 8 MiB registration limit", ErrScriptPolicy, path)
	}
	digest, err := hashScript(path)
	if err != nil {
		return RegisteredScript{}, err
	}
	device, inode := scriptFileIdentity(info)
	registered := RegisteredScript{
		ScriptSpec:    cloneScriptSpec(spec, path),
		Device:        device,
		Inode:         inode,
		ContentSHA256: digest,
		Mode:          uint32(info.Mode().Perm()),
		Size:          info.Size(),
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.scripts == nil {
		r.scripts = map[string]RegisteredScript{}
	}
	r.scripts[spec.Name] = registered
	return registered, nil
}

func (r *ScriptRegistry) Lookup(name string) (RegisteredScript, error) {
	if !safeID(name) {
		return RegisteredScript{}, fmt.Errorf("%w: invalid script name", ErrScriptPolicy)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	script, ok := r.scripts[name]
	if !ok {
		return RegisteredScript{}, fmt.Errorf("%w: script %q is not registered", ErrScriptPolicy, name)
	}
	return cloneRegisteredScript(script), nil
}

func (r *ScriptRegistry) CheckFresh(script RegisteredScript) error {
	resolved, err := filepath.EvalSymlinks(script.Path)
	if err != nil || resolved != script.Path {
		return fmt.Errorf("%w: script path or parent directory is symlinked", ErrScriptChanged)
	}
	info, err := os.Lstat(script.Path)
	if err != nil {
		return fmt.Errorf("%w: stat %s: %v", ErrScriptChanged, script.Path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 || info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: script path is no longer a private regular executable", ErrScriptChanged)
	}
	device, inode := scriptFileIdentity(info)
	if device != script.Device || inode != script.Inode || int64(info.Mode().Perm()) != int64(script.Mode) || info.Size() != script.Size {
		return fmt.Errorf("%w: path/inode/mode/size changed", ErrScriptChanged)
	}
	digest, err := hashScript(script.Path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrScriptChanged, err)
	}
	if digest != script.ContentSHA256 {
		return fmt.Errorf("%w: content SHA-256 changed", ErrScriptChanged)
	}
	return nil
}

func (r *ScriptRegistry) Snapshot() []RegisteredScript {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]RegisteredScript, 0, len(r.scripts))
	for _, script := range r.scripts {
		out = append(out, cloneRegisteredScript(script))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func validateScriptSpec(spec ScriptSpec) error {
	if !safeID(spec.Name) || strings.Contains(spec.Name, "/") {
		return fmt.Errorf("%w: invalid script name", ErrScriptPolicy)
	}
	if !filepath.IsAbs(spec.Path) {
		return fmt.Errorf("%w: script path must be absolute", ErrScriptPolicy)
	}
	if hasParentPath(spec.Path) {
		return fmt.Errorf("%w: path traversal is not allowed", ErrScriptPolicy)
	}
	if spec.UID <= 0 || spec.GID <= 0 {
		return fmt.Errorf("%w: UID and GID must be non-root fixed identities", ErrScriptPolicy)
	}
	if !spec.NoNewPrivs {
		return fmt.Errorf("%w: NoNewPrivs must be enabled", ErrScriptPolicy)
	}
	if !spec.Capabilities.Empty() {
		return fmt.Errorf("%w: all five capability sets must be empty", ErrScriptPolicy)
	}
	seenGroups := map[uint32]bool{}
	for _, gid := range spec.SupplementaryGroups {
		if gid == 0 || seenGroups[gid] {
			return fmt.Errorf("%w: supplementary groups must be non-root and unique", ErrScriptPolicy)
		}
		seenGroups[gid] = true
	}
	for _, arg := range spec.FixedArgv {
		if strings.ContainsRune(arg, 0) {
			return fmt.Errorf("%w: fixed argv contains NUL", ErrScriptPolicy)
		}
	}
	return nil
}

func canonicalScriptPath(root, path string) (string, error) {
	if !filepath.IsAbs(path) || hasParentPath(path) {
		return "", fmt.Errorf("%w: script path must be absolute and contain no parent traversal", ErrScriptPolicy)
	}
	clean := filepath.Clean(path)
	if root != "" {
		rel, err := filepath.Rel(root, clean)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return "", fmt.Errorf("%w: script path is outside the registered root", ErrScriptPolicy)
		}
	}
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", fmt.Errorf("%w: resolve script path: %v", ErrScriptPolicy, err)
	}
	if resolved != clean {
		return "", fmt.Errorf("%w: script path or parent directory is symlinked", ErrScriptPolicy)
	}
	return clean, nil
}

func hasParentPath(path string) bool {
	for _, part := range strings.FieldsFunc(filepath.ToSlash(path), func(r rune) bool { return r == '/' }) {
		if part == ".." {
			return true
		}
	}
	return false
}

func hashScript(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 8<<20+1)); err != nil {
		return "", err
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum), nil
}

func cloneScriptSpec(spec ScriptSpec, path string) ScriptSpec {
	spec.Path = path
	spec.FixedArgv = append([]string(nil), spec.FixedArgv...)
	spec.SupplementaryGroups = append([]uint32(nil), spec.SupplementaryGroups...)
	return spec
}

func cloneRegisteredScript(script RegisteredScript) RegisteredScript {
	script.ScriptSpec = cloneScriptSpec(script.ScriptSpec, script.Path)
	return script
}
