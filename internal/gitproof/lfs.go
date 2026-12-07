package gitproof

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxAttributesBytes = 1 << 20
	maxLFSBlobBytes    = 1024
	maxLFSChecks       = 1_000_000
)

// CheckSourceLFS performs the source-shape half of the conservative LFS gate
// (design section 4.0-5). It scans every .gitattributes/info/attributes for
// filter=lfs, the config for filter.lfs/lfs settings, and the well-known LFS
// paths. A positive result refuses the export before any Git command runs.
func CheckSourceLFS(workspaceRoot, sourceGitDir string) error {
	if sourceGitDir != "" {
		if err := scanLFSAttributes(filepath.Join(sourceGitDir, "info", "attributes"), "attributes"); err != nil {
			return err
		}
		for _, rel := range []string{"lfs", "config"} {
			path := filepath.Join(sourceGitDir, rel)
			if rel == "config" {
				if err := scanLFSConfig(path); err != nil {
					return err
				}
			} else if _, err := os.Stat(path); err == nil {
				return fmt.Errorf("LFS source shape: %s is present", path)
			} else if !os.IsNotExist(err) {
				return err
			}
		}
	}
	return filepath.WalkDir(workspaceRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path == sourceGitDir || entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		name := entry.Name()
		if name != ".gitattributes" && name != "attributes" && name != ".lfsconfig" {
			return nil
		}
		if name == "attributes" && filepath.Base(filepath.Dir(path)) != "info" {
			return nil
		}
		return scanLFSAttributes(path, name)
	})
}

func scanLFSAttributes(path, name string) error {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("LFS source shape: %s is not a regular file", path)
	}
	if info.Size() > maxAttributesBytes {
		return fmt.Errorf("LFS source shape: %s exceeds %d bytes", path, maxAttributesBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(io.LimitReader(f, maxAttributesBytes+1))
	scanner.Buffer(make([]byte, 4096), maxAttributesBytes)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "filter=lfs") || (name == ".lfsconfig" && strings.Contains(lower, "lfs")) {
			return fmt.Errorf("LFS source shape: %s contains %q", path, line)
		}
	}
	return scanner.Err()
}

func scanLFSConfig(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > maxAttributesBytes {
		return fmt.Errorf("LFS source shape: config is not a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if strings.HasPrefix(line, "[filter \"lfs\"") || strings.HasPrefix(line, "[lfs") || strings.HasPrefix(line, "filter.lfs") || strings.HasPrefix(line, "lfs.") {
			return fmt.Errorf("LFS source shape: config contains %q", line)
		}
	}
	return scanner.Err()
}

// CheckObjectClosureLFS scans the imported refs' complete object closure for
// LFS pointers and missing/promisor objects (design section 4.0-5). Git is run
// with lazy fetch disabled, so a partial clone cannot silently download an
// object during the check.
func (t *TrustedGit) CheckObjectClosureLFS(refs ...string) error {
	objects, err := t.RevListObjects(refs...)
	if err != nil {
		return err
	}
	scanner := bufio.NewScanner(bytes.NewReader(objects))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	checked := 0
	for scanner.Scan() {
		checked++
		if checked > maxLFSChecks {
			return fmt.Errorf("LFS closure exceeds %d objects", maxLFSChecks)
		}
		outputFields := strings.Fields(scanner.Text())
		if len(outputFields) == 0 {
			return fmt.Errorf("empty rev-list output line")
		}
		oid := outputFields[0]
		if !oidPattern.MatchString(oid) {
			return fmt.Errorf("invalid object id in rev-list output")
		}
		header, err := t.CatFileCheck(oid)
		if err != nil {
			return err
		}
		fields := strings.Fields(string(header))
		if len(fields) != 3 || fields[1] == "missing" {
			return fmt.Errorf("object closure contains missing object %s (partial clones are refused)", oid)
		}
		if fields[1] != "blob" {
			continue
		}
		var size int
		if _, err := fmt.Sscanf(fields[2], "%d", &size); err != nil {
			return fmt.Errorf("invalid object size for %s", oid)
		}
		if size > maxLFSBlobBytes {
			continue
		}
		blob, err := t.CatFile(oid)
		if err != nil {
			return err
		}
		if IsLFSPointer(blob) {
			return fmt.Errorf("LFS pointer found in object %s; LFS repositories are refused", oid)
		}
	}
	return scanner.Err()
}

// IsLFSPointer recognizes the canonical Git LFS pointer. The version and all
// three lines are required, so an ordinary file merely mentioning git-lfs is
// not classified as a pointer.
func IsLFSPointer(b []byte) bool {
	if len(b) > maxLFSBlobBytes {
		return false
	}
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	if len(lines) < 3 {
		return false
	}
	return strings.TrimSpace(lines[0]) == "version https://git-lfs.github.com/spec/v1" &&
		strings.HasPrefix(strings.TrimSpace(lines[1]), "oid sha256:") &&
		strings.HasPrefix(strings.TrimSpace(lines[2]), "size ")
}
