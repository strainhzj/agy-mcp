// Package gitproof exports a worktree without invoking Git: one native walk
// produces both the raw tar fact source and its byte manifest (design section
// 4.9). All source access goes through os.Root and O_NOFOLLOW, directories are
// read through opened descriptors, and every materialized file is checked for
// identity and stability across the read.
package gitproof

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	worktreeSchemaVersion = 1
	maxWorktreeFiles      = 1_000_000
	maxWorktreeBytes      = int64(8 << 30)
	maxWorktreeFileBytes  = int64(512 << 20)
)

// WorktreeOptions controls the source shape accepted by the walk.
type WorktreeOptions struct {
	// RejectHardlinks is required for a live source: a multiply-linked file
	// may name data outside the served tree. Copy exports dereference links
	// into independent regular files instead.
	RejectHardlinks bool
	// RejectSymlinks refuses instead of stripping symlinks. Copy uses false;
	// live uses true so the served view cannot change shape mid-export.
	RejectSymlinks bool
}

// ManifestEntry is one materialized file or directory. Directories carry an
// empty digest; symlinks stripped from a copy are listed separately so the
// manifest still explains the source shape.
type ManifestEntry struct {
	Path string `json:"path"`
	Type string `json:"type"`
	Mode uint32 `json:"mode"`
	Size int64  `json:"size"`
	Hash string `json:"sha256,omitempty"`
}

// WorktreeManifest is the raw worktree fact source.
type WorktreeManifest struct {
	Version          int             `json:"version"`
	CreatedAt        time.Time       `json:"created_at"`
	Entries          []ManifestEntry `json:"entries"`
	StrippedSymlinks []string        `json:"stripped_symlinks,omitempty"`
}

// ExportWorktree writes tarPath and manifestPath atomically. The tar contains
// regular files and directories only, never .git, symlinks or hard links. A
// file that changes during the read aborts the export; partial temporary
// files are removed and previously published artifacts are left untouched.
func ExportWorktree(sourceRoot, tarPath, manifestPath string, opts WorktreeOptions) (WorktreeManifest, error) {
	empty := WorktreeManifest{}
	canonical, err := filepath.EvalSymlinks(sourceRoot)
	if err != nil {
		return empty, fmt.Errorf("resolve worktree root: %w", err)
	}
	root, err := os.OpenRoot(canonical)
	if err != nil {
		return empty, err
	}
	defer root.Close()
	if err := os.MkdirAll(filepath.Dir(tarPath), 0o700); err != nil {
		return empty, err
	}
	if err := os.MkdirAll(filepath.Dir(manifestPath), 0o700); err != nil {
		return empty, err
	}
	tarTmp := tarPath + ".tmp"
	manifestTmp := manifestPath + ".tmp"
	tarFile, err := os.OpenFile(tarTmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return empty, err
	}
	defer func() { _ = tarFile.Close(); _ = os.Remove(tarTmp); _ = os.Remove(manifestTmp) }()
	tw := tar.NewWriter(tarFile)
	manifest := WorktreeManifest{Version: worktreeSchemaVersion, CreatedAt: time.Now().UTC()}
	stats := walkStats{}
	if err := walkWorktree(root, "", tw, &manifest, opts, &stats); err != nil {
		return empty, err
	}
	if err := tw.Close(); err != nil {
		return empty, fmt.Errorf("close tar: %w", err)
	}
	if err := tarFile.Sync(); err != nil {
		return empty, err
	}
	if err := tarFile.Close(); err != nil {
		return empty, err
	}
	sort.Strings(manifest.StrippedSymlinks)
	body, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return empty, err
	}
	if err := os.WriteFile(manifestTmp, body, 0o600); err != nil {
		return empty, err
	}
	if f, err := os.Open(manifestTmp); err == nil {
		_ = f.Sync()
		_ = f.Close()
	}
	if err := os.Rename(tarTmp, tarPath); err != nil {
		return empty, err
	}
	if err := os.Rename(manifestTmp, manifestPath); err != nil {
		return empty, err
	}
	return manifest, nil
}

type walkStats struct {
	files int
	bytes int64
}

type tarWriter interface {
	WriteHeader(*tar.Header) error
	Write([]byte) (int, error)
}

func walkWorktree(root *os.Root, prefix string, tw tarWriter, manifest *WorktreeManifest, opts WorktreeOptions, stats *walkStats) error {
	name := prefix
	if name == "" {
		name = "."
	}
	dir, err := root.OpenFile(name, os.O_RDONLY|openDirectory, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if entry.Name() == ".git" {
			continue
		}
		rel := entry.Name()
		if prefix != "" {
			rel = prefix + "/" + entry.Name()
		}
		if entry.Type()&os.ModeSymlink != 0 {
			if opts.RejectSymlinks {
				return fmt.Errorf("worktree symlink %s is not accepted", rel)
			}
			manifest.StrippedSymlinks = append(manifest.StrippedSymlinks, rel)
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("stat worktree entry %s: %w", rel, err)
		}
		switch {
		case info.IsDir():
			if err := tw.WriteHeader(&tar.Header{Name: rel + "/", Typeflag: tar.TypeDir, Mode: int64(info.Mode().Perm()), ModTime: info.ModTime()}); err != nil {
				return err
			}
			manifest.Entries = append(manifest.Entries, ManifestEntry{Path: rel, Type: "dir", Mode: uint32(info.Mode().Perm())})
			if err := walkWorktree(root, rel, tw, manifest, opts, stats); err != nil {
				return err
			}
		case info.Mode().IsRegular():
			if opts.RejectHardlinks && info.Sys() != nil && linkCount(info.Sys()) > 1 {
				return fmt.Errorf("worktree file %s has multiple hard links", rel)
			}
			if err := exportRegular(root, rel, info, tw, manifest, stats); err != nil {
				return err
			}
		default:
			return fmt.Errorf("worktree entry %s has unsupported file type %s", rel, info.Mode())
		}
	}
	return nil
}

func exportRegular(root *os.Root, rel string, info os.FileInfo, tw tarWriter, manifest *WorktreeManifest, stats *walkStats) error {
	stats.files++
	if stats.files > maxWorktreeFiles || info.Size() > maxWorktreeFileBytes || stats.bytes+info.Size() > maxWorktreeBytes {
		return fmt.Errorf("worktree export exceeds file, file-size or total-size limits")
	}
	f, err := root.OpenFile(rel, os.O_RDONLY|openNoFollow, 0)
	if err != nil {
		return fmt.Errorf("open worktree file %s: %w", rel, err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return fmt.Errorf("worktree file %s changed identity during export", rel)
	}
	hash := sha256.New()
	counting := io.TeeReader(f, hash)
	header := &tar.Header{Name: rel, Typeflag: tar.TypeReg, Mode: int64(opened.Mode().Perm()), Size: opened.Size(), ModTime: opened.ModTime()}
	if err := tw.WriteHeader(header); err != nil {
		return err
	}
	n, err := io.CopyN(tw, counting, opened.Size())
	if err != nil {
		return fmt.Errorf("read worktree file %s: %w", rel, err)
	}
	if n != opened.Size() {
		return fmt.Errorf("worktree file %s changed size during export", rel)
	}
	var extra [1]byte
	if n, err := f.Read(extra[:]); n != 0 || err != io.EOF {
		return fmt.Errorf("worktree file %s grew during export", rel)
	}
	after, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(opened, after) || opened.Size() != after.Size() || !opened.ModTime().Equal(after.ModTime()) {
		return fmt.Errorf("worktree file %s changed during export", rel)
	}
	stats.bytes += n
	manifest.Entries = append(manifest.Entries, ManifestEntry{Path: rel, Type: "file", Mode: uint32(opened.Mode().Perm()), Size: n, Hash: hex.EncodeToString(hash.Sum(nil))})
	return nil
}

// RestoreWorktree extracts a trusted export into an empty destination. It
// accepts only regular files and directories, rejects absolute/traversing
// paths, duplicate entries, .git components, links and special files, and
// enforces the same size limits as the export.
func RestoreWorktree(tarPath, destination string) error {
	if err := os.Mkdir(destination, 0o700); err != nil {
		return fmt.Errorf("create restore destination: %w", err)
	}
	root, err := os.OpenRoot(destination)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := os.Open(tarPath)
	if err != nil {
		return err
	}
	defer f.Close()
	tr := tar.NewReader(f)
	seen := map[string]bool{}
	var total int64
	files := 0
	for {
		header, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read restore tar: %w", err)
		}
		name := strings.TrimSuffix(header.Name, "/")
		if !safeArchivePath(name) || seen[name] {
			return fmt.Errorf("unsafe or duplicate archive path %q", header.Name)
		}
		seen[name] = true
		switch header.Typeflag {
		case tar.TypeDir:
			if header.Size != 0 {
				return fmt.Errorf("directory %s carries data", name)
			}
			if err := root.Mkdir(name, os.FileMode(header.Mode).Perm()); err != nil {
				// Existing parents are fine, but an existing non-directory is not.
				if info, statErr := root.Stat(name); statErr != nil || !info.IsDir() {
					return fmt.Errorf("create restore directory %s: %w", name, err)
				}
			}
			if err := root.Chmod(name, os.FileMode(header.Mode).Perm()); err != nil {
				return fmt.Errorf("set restore directory mode %s: %w", name, err)
			}
		case tar.TypeReg:
			if header.Size < 0 || header.Size > maxWorktreeFileBytes {
				return fmt.Errorf("restore file %s exceeds size limit", name)
			}
			files++
			total += header.Size
			if files > maxWorktreeFiles || total > maxWorktreeBytes {
				return fmt.Errorf("restore exceeds aggregate limits")
			}
			if err := root.Mkdir(path.Dir(name), 0o700); err != nil {
				// path.Dir("file") is ".", which exists.
				if name == "file" {
					_ = err
				} else if info, statErr := root.Stat(path.Dir(name)); statErr != nil || !info.IsDir() {
					return fmt.Errorf("create restore parent for %s: %w", name, err)
				}
			}
			out, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY|openNoFollow, os.FileMode(header.Mode).Perm())
			if err != nil {
				return fmt.Errorf("create restore file %s: %w", name, err)
			}
			n, copyErr := io.CopyN(out, tr, header.Size)
			if copyErr == nil {
				copyErr = out.Chmod(os.FileMode(header.Mode).Perm())
			}
			closeErr := out.Close()
			if copyErr != nil || n != header.Size || closeErr != nil {
				return fmt.Errorf("restore file %s was truncated or could not be closed", name)
			}
		default:
			return fmt.Errorf("archive entry %s has forbidden type %d", name, header.Typeflag)
		}
	}
}

func safeArchivePath(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, "\x00") {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." || part == ".git" {
			return false
		}
	}
	return path.Clean(name) == name
}

// ReadWorktreeManifest strictly decodes a manifest, including duplicate-key
// rejection at every object level.
func ReadWorktreeManifest(path string) (WorktreeManifest, error) {
	var m WorktreeManifest
	info, err := os.Stat(path)
	if err != nil {
		return m, err
	}
	if !info.Mode().IsRegular() || info.Size() > MaxIndexBytes {
		return m, fmt.Errorf("worktree manifest is not a bounded regular file")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}
	if err := strictJSON(b, &m); err != nil {
		return m, err
	}
	if m.Version != worktreeSchemaVersion {
		return m, fmt.Errorf("unsupported worktree manifest version %d", m.Version)
	}
	seen := map[string]bool{}
	for _, entry := range m.Entries {
		if !safeArchivePath(entry.Path) || seen[entry.Path] {
			return m, fmt.Errorf("unsafe or duplicate manifest path %q", entry.Path)
		}
		seen[entry.Path] = true
		if entry.Type != "file" && entry.Type != "dir" {
			return m, fmt.Errorf("unsupported manifest entry type %q", entry.Type)
		}
		if entry.Type == "file" && (entry.Size < 0 || len(entry.Hash) != 64) {
			return m, fmt.Errorf("malformed file entry %q", entry.Path)
		}
	}
	return m, nil
}

func strictJSON(b []byte, target any) error {
	if err := checkDuplicateJSON(b); err != nil {
		return err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("trailing JSON data")
	}
	return nil
}

func checkDuplicateJSON(b []byte) error {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	return consumeJSONValue(dec)
}

func consumeJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || seen[name] {
				return fmt.Errorf("duplicate or invalid JSON key %q", name)
			}
			seen[name] = true
			if err := consumeJSONValue(dec); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := consumeJSONValue(dec); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unexpected JSON delimiter")
	}
	_, err = dec.Token()
	return err
}

// VerifyWorktree re-walks root and compares its logical facts with manifest.
// It detects additions, deletions, content changes, mode changes and symlink
// shape changes; CreatedAt is deliberately not compared.
func VerifyWorktree(sourceRoot string, manifest WorktreeManifest) error {
	canonical, err := filepath.EvalSymlinks(sourceRoot)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(canonical)
	if err != nil {
		return err
	}
	defer root.Close()
	got := WorktreeManifest{Version: worktreeSchemaVersion}
	stats := walkStats{}
	if err := walkWorktree(root, "", discardTar{}, &got, WorktreeOptions{}, &stats); err != nil {
		return err
	}
	sort.Strings(got.StrippedSymlinks)
	if len(got.Entries) != len(manifest.Entries) || len(got.StrippedSymlinks) != len(manifest.StrippedSymlinks) {
		return fmt.Errorf("worktree entry count differs from the manifest")
	}
	for i := range got.Entries {
		if got.Entries[i] != manifest.Entries[i] {
			return fmt.Errorf("worktree entry %d differs: got %+v want %+v", i, got.Entries[i], manifest.Entries[i])
		}
	}
	for i := range got.StrippedSymlinks {
		if got.StrippedSymlinks[i] != manifest.StrippedSymlinks[i] {
			return fmt.Errorf("worktree symlink shape differs at %d", i)
		}
	}
	return nil
}

type discardTar struct{}

func (discardTar) WriteHeader(*tar.Header) error { return nil }
func (discardTar) Write(p []byte) (int, error)   { return len(p), nil }
