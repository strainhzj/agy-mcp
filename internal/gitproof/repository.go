package gitproof

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// CheckSourceRepository validates the source Git shape before any trusted Git
// command runs (design section 4.0-5). It rejects worktree gitfiles, submodule
// stores, alternates, symlinked metadata, nested includes and settings that
// can execute source-controlled code or fetch missing objects.
func CheckSourceRepository(sourceRoot string, live bool) error {
	gitDir := filepath.Join(sourceRoot, ".git")
	info, err := os.Lstat(gitDir)
	if err != nil {
		return fmt.Errorf("source .git: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("source .git is not a directory")
	}
	for _, rel := range []string{"modules", "objects/info/alternates", "objects/info/http-alternates"} {
		if _, err := os.Lstat(filepath.Join(gitDir, filepath.FromSlash(rel))); err == nil {
			return fmt.Errorf("source Git shape refuses %s", rel)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if err := filepath.WalkDir(gitDir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("source Git metadata contains symlink %s", path)
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("source Git metadata contains special file %s", path)
		}
		if entry.Name() == "config" {
			return checkSourceConfig(path)
		}
		return nil
	}); err != nil {
		return err
	}
	if live {
		return filepath.WalkDir(sourceRoot, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if path == gitDir {
				return filepath.SkipDir
			}
			if entry.IsDir() {
				return nil
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("live worktree contains symlink %s", path)
			}
			if entry.Type().IsRegular() {
				info, err := entry.Info()
				if err != nil {
					return err
				}
				if linkCount(info.Sys()) > 1 {
					return fmt.Errorf("live worktree file %s has multiple hard links", path)
				}
			}
			return nil
		})
	}
	return nil
}

func checkSourceConfig(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		line := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		for _, forbidden := range []string{"hookspath", "fsmonitor", "include", "partialclone", "promisor", "filter.", "credential", "core.sshcommand", "core.gitproxy"} {
			if strings.HasPrefix(line, forbidden) {
				return fmt.Errorf("source config sets forbidden key %q", line)
			}
		}
	}
	return scanner.Err()
}

// SHA256File hashes an artifact without loading it into memory.
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
