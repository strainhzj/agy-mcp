package opsd

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// RunScriptHelper is the narrow child entry point used by ExecScriptRunner.
// It is not a shell gateway: the first argument is one registered executable
// path and the remaining arguments are the deployment-fixed argv.
func RunScriptHelper(args []string) error {
	if os.Getenv("AGY_OPSD_SCRIPT_HELPER") != "1" {
		return fmt.Errorf("script helper proof is missing")
	}
	if len(args) == 0 || !filepath.IsAbs(args[0]) || hasParentPath(args[0]) || strings.ContainsRune(args[0], 0) {
		return fmt.Errorf("invalid script helper path")
	}
	info, err := os.Lstat(args[0])
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("script helper target is not a regular executable")
	}
	if err := verifyScriptHelperIdentity(args[0], info); err != nil {
		return err
	}
	if got, want := fixedArgvDigest(args[1:]), os.Getenv("AGY_OPSD_SCRIPT_ARGV_SHA256"); want == "" || got != want {
		return fmt.Errorf("script helper fixed argv proof is missing or changed")
	}
	if err := applyScriptDomain(); err != nil {
		return fmt.Errorf("apply script execution domain: %w", err)
	}
	return execScriptTarget(args[0], append([]string{args[0]}, args[1:]...))
}

// ScriptExitError preserves the registered program's exit status while the
// helper remains the process that the gateway waits and reaps.
type ScriptExitError struct{ Code int }

func (e *ScriptExitError) Error() string { return fmt.Sprintf("script exited with status %d", e.Code) }

func ScriptExitCode(err error) (int, bool) {
	exit, ok := err.(*ScriptExitError)
	if !ok {
		return 0, false
	}
	return exit.Code, true
}

func fixedArgvDigest(argv []string) string {
	sum := sha256.Sum256([]byte(strings.Join(argv, "\x00")))
	return hex.EncodeToString(sum[:])
}

func verifyScriptHelperIdentity(path string, info os.FileInfo) error {
	device, inode := scriptFileIdentity(info)
	expectedDevice, err := strconv.ParseUint(os.Getenv("AGY_OPSD_SCRIPT_DEVICE"), 10, 64)
	if err != nil {
		return fmt.Errorf("script helper identity proof is missing: device")
	}
	expectedInode, err := strconv.ParseUint(os.Getenv("AGY_OPSD_SCRIPT_INODE"), 10, 64)
	if err != nil {
		return fmt.Errorf("script helper identity proof is missing: inode")
	}
	expectedMode, err := strconv.ParseUint(os.Getenv("AGY_OPSD_SCRIPT_MODE"), 8, 32)
	if err != nil {
		return fmt.Errorf("script helper identity proof is missing: mode")
	}
	expectedSize, err := strconv.ParseInt(os.Getenv("AGY_OPSD_SCRIPT_SIZE"), 10, 64)
	if err != nil {
		return fmt.Errorf("script helper identity proof is missing: size")
	}
	if device != expectedDevice || inode != expectedInode || uint64(info.Mode().Perm()) != expectedMode || info.Size() != expectedSize {
		return fmt.Errorf("script helper identity changed before exec")
	}
	digest, err := hashScript(path)
	if err != nil {
		return fmt.Errorf("script helper digest: %w", err)
	}
	if digest != os.Getenv("AGY_OPSD_SCRIPT_SHA256") {
		return fmt.Errorf("script helper content digest changed before exec")
	}
	return nil
}
