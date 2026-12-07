package gitproof

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// RefSnapshot is the native reference import record. HEAD is kept separately
// because it may be symbolic; every other ref is imported by its validated
// object id.
type RefSnapshot struct {
	Refs       map[string]string
	HeadSymbol string
	HeadOID    string
}

// ReadSourceRefs reads loose refs, packed-refs and HEAD without invoking Git
// against the source repository (design section 4.0-7). Symlinks, malformed
// names, malformed ids, refs in the reserved export namespace and oversized
// files are refused.
func ReadSourceRefs(sourceGitDir string) (RefSnapshot, error) {
	snap := RefSnapshot{Refs: map[string]string{}}
	symbolic := map[string]string{}
	refsDir := filepath.Join(sourceGitDir, "refs")
	if isDir(refsDir) {
		err := filepath.WalkDir(refsDir, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("source ref %s is not a regular file", path)
			}
			if info.Size() > 4096 {
				return fmt.Errorf("source ref %s is oversized", path)
			}
			rel, err := filepath.Rel(sourceGitDir, path)
			if err != nil || !RefName(filepath.ToSlash(rel)) {
				return fmt.Errorf("source ref has an invalid name %q", rel)
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			value := strings.TrimSpace(string(b))
			ref := filepath.ToSlash(rel)
			if strings.HasPrefix(value, "ref:") {
				target := strings.TrimSpace(strings.TrimPrefix(value, "ref:"))
				if !RefName(target) || !strings.HasPrefix(target, "refs/") {
					return fmt.Errorf("source ref %s has an invalid symbolic target", ref)
				}
				symbolic[ref] = target
				return nil
			}
			if !oidPattern.MatchString(value) {
				return fmt.Errorf("source ref %s has an invalid object id", ref)
			}
			return addSnapshotRef(&snap, ref, value)
		})
		if err != nil {
			return RefSnapshot{}, err
		}
	}
	packed := filepath.Join(sourceGitDir, "packed-refs")
	if info, err := os.Lstat(packed); err == nil {
		if !info.Mode().IsRegular() || info.Size() > 64<<20 {
			return RefSnapshot{}, fmt.Errorf("packed-refs is not a bounded regular file")
		}
		if err := readPackedRefs(&snap, packed); err != nil {
			return RefSnapshot{}, err
		}
	} else if !os.IsNotExist(err) {
		return RefSnapshot{}, err
	}
	// Resolve non-HEAD symbolic refs after loose and packed refs are loaded.
	for len(symbolic) != 0 {
		progress := false
		for ref, target := range symbolic {
			oid, ok := snap.Refs[target]
			if !ok {
				continue
			}
			if err := addSnapshotRef(&snap, ref, oid); err != nil {
				return RefSnapshot{}, err
			}
			delete(symbolic, ref)
			progress = true
		}
		if !progress {
			return RefSnapshot{}, fmt.Errorf("source symbolic refs are cyclic or point at missing refs")
		}
	}
	symbol, oid, err := readSourceHEAD(sourceGitDir)
	if err != nil {
		return RefSnapshot{}, err
	}
	snap.HeadSymbol, snap.HeadOID = symbol, oid
	return snap, nil
}

func addSnapshotRef(snap *RefSnapshot, ref, oid string) error {
	if !RefName(ref) || !oidPattern.MatchString(oid) {
		return fmt.Errorf("invalid source ref %q", ref)
	}
	if strings.HasPrefix(ref, "refs/agy-export/") || ref == "refs/agy-export" {
		return fmt.Errorf("source ref %s uses the reserved agy-export namespace", ref)
	}
	if old, exists := snap.Refs[ref]; exists && old != oid {
		return fmt.Errorf("source ref %s is defined twice with different object ids", ref)
	}
	snap.Refs[ref] = oid
	return nil
}

func readPackedRefs(snap *RefSnapshot, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 8192)
	packedSeen := map[string]bool{}
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "^") {
			// Peeled tags are redundant: the ref line names the tag object,
			// whose object closure carries the target.
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return fmt.Errorf("malformed packed-refs line")
		}
		if packedSeen[fields[1]] {
			return fmt.Errorf("packed-refs defines %s more than once", fields[1])
		}
		packedSeen[fields[1]] = true
		// Loose refs override packed-refs in Git. A different packed value
		// for a name already loaded from refs/ is therefore normal, not a
		// conflicting definition.
		if _, loose := snap.Refs[fields[1]]; loose {
			continue
		}
		if err := addSnapshotRef(snap, fields[1], fields[0]); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func readSourceHEAD(sourceGitDir string) (symbol, oid string, err error) {
	path := filepath.Join(sourceGitDir, "HEAD")
	info, err := os.Lstat(path)
	if err != nil {
		return "", "", fmt.Errorf("read source HEAD: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		return "", "", fmt.Errorf("source HEAD is not a bounded regular file")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	value := strings.TrimSpace(string(b))
	if strings.HasPrefix(value, "ref:") {
		symbol = strings.TrimSpace(strings.TrimPrefix(value, "ref:"))
		if !RefName(symbol) || !strings.HasPrefix(symbol, "refs/") {
			return "", "", fmt.Errorf("source HEAD has an invalid symbolic target")
		}
		return symbol, "", nil
	}
	if !oidPattern.MatchString(value) {
		return "", "", fmt.Errorf("source HEAD has an invalid detached object id")
	}
	return "", value, nil
}

// ImportRefs verifies every imported object exists, publishes the refs in the
// private gitdir, and records HEAD in the same symbolic/detached shape.
func (t *TrustedGit) ImportRefs(snap RefSnapshot) error {
	if len(snap.Refs) == 0 && snap.HeadSymbol == "" && snap.HeadOID == "" {
		return fmt.Errorf("source has no references or HEAD to import")
	}
	for ref, oid := range snap.Refs {
		if !RefName(ref) || strings.HasPrefix(ref, "refs/agy-export/") || !oidPattern.MatchString(oid) {
			return fmt.Errorf("invalid source ref %q", ref)
		}
		if _, err := t.VerifyOID(oid); err != nil {
			return fmt.Errorf("source ref %s: %w", ref, err)
		}
	}
	if snap.HeadOID != "" {
		if _, err := t.VerifyOID(snap.HeadOID); err != nil {
			return fmt.Errorf("source HEAD: %w", err)
		}
	}
	for ref, oid := range snap.Refs {
		if err := t.WriteRef(ref, oid); err != nil {
			return err
		}
	}
	var head string
	if snap.HeadSymbol != "" {
		if _, ok := snap.Refs[snap.HeadSymbol]; !ok {
			return fmt.Errorf("source HEAD points at missing ref %s", snap.HeadSymbol)
		}
		head = "ref: " + snap.HeadSymbol + "\n"
	} else {
		if !oidPattern.MatchString(snap.HeadOID) {
			return fmt.Errorf("source HEAD has no object id")
		}
		if _, err := t.VerifyOID(snap.HeadOID); err != nil {
			return fmt.Errorf("source HEAD: %w", err)
		}
		if err := t.WriteRef("refs/agy-export/head", snap.HeadOID); err != nil {
			return err
		}
		head = snap.HeadOID + "\n"
	}
	return os.WriteFile(filepath.Join(t.gitDir, "HEAD"), []byte(head), 0o600)
}

// IndexExport is the receipt produced by rebuilding the staged tree from
// entries. Tree is the staged tree, Commit is the synthetic index commit,
// and Entries is the validated flat index list.
type IndexExport struct {
	Tree    string
	Commit  string
	Entries []Entry
}

// ExportIndex rebuilds the staged tree from the private index's entries. It
// never reads a TREE/cache-tree extension: directories are recreated bottom
// up with mktree, so a poisoned or stale cache-tree cannot change the result.
// The synthetic commit and ref are deterministic.
func (t *TrustedGit) ExportIndex(message string) (IndexExport, error) {
	raw, err := t.LSFiles()
	if err != nil {
		return IndexExport{}, err
	}
	entries, err := ParseLSFiles(raw)
	if err != nil {
		return IndexExport{}, err
	}
	tree, err := t.buildTree(entries, "")
	if err != nil {
		return IndexExport{}, err
	}
	commit, err := t.CommitTree(tree, message)
	if err != nil {
		return IndexExport{}, err
	}
	commitOID := strings.TrimSpace(string(commit))
	if err := t.WriteRef("refs/agy-export/index", commitOID); err != nil {
		return IndexExport{}, err
	}
	return IndexExport{Tree: tree, Commit: commitOID, Entries: entries}, nil
}

// ParseLSFiles parses the NUL-delimited ls-files --stage protocol.
func ParseLSFiles(raw []byte) ([]Entry, error) {
	if len(raw) == 0 {
		return []Entry{}, nil
	}
	records := bytes.Split(raw, []byte{0})
	if len(records[len(records)-1]) != 0 {
		return nil, fmt.Errorf("ls-files stream is not NUL-terminated")
	}
	entries := make([]Entry, 0, len(records)-1)
	for _, record := range records[:len(records)-1] {
		meta, path, ok := bytes.Cut(record, []byte("\t"))
		if !ok || len(path) == 0 {
			return nil, fmt.Errorf("malformed ls-files record")
		}
		fields := bytes.Fields(meta)
		if len(fields) != 3 || string(fields[2]) != "0" {
			return nil, fmt.Errorf("ls-files returned a non-stage-zero entry")
		}
		mode := string(fields[0])
		if !validMode(mode) || !oidPattern.MatchString(string(fields[1])) {
			return nil, fmt.Errorf("ls-files returned an invalid mode or object id")
		}
		if bytes.IndexByte(path, '\\') >= 0 {
			return nil, fmt.Errorf("ls-files path contains a backslash")
		}
		for _, part := range bytes.Split(path, []byte("/")) {
			if len(part) == 0 || string(part) == "." || string(part) == ".." || string(part) == ".git" {
				return nil, fmt.Errorf("ls-files path is unsafe")
			}
		}
		entries = append(entries, Entry{Mode: mode, OID: string(fields[1]), Path: string(path)})
	}
	return entries, nil
}

func (t *TrustedGit) buildTree(entries []Entry, prefix string) (string, error) {
	var flat []byte
	dirs := map[string][]Entry{}
	for _, entry := range entries {
		name := strings.TrimPrefix(entry.Path, prefix)
		if name == entry.Path && prefix != "" {
			continue
		}
		first, rest, nested := strings.Cut(name, "/")
		if first == "" || first == "." || first == ".." || first == ".git" {
			return "", fmt.Errorf("unsafe index path %q", entry.Path)
		}
		if nested {
			dirs[first] = append(dirs[first], Entry{Mode: entry.Mode, OID: entry.OID, Path: prefix + first + "/" + rest})
		} else {
			flat = append(flat, []byte(entry.Mode+" blob "+entry.OID+"\t"+first+"\x00")...)
		}
	}
	for dir, children := range dirs {
		tree, err := t.buildTree(children, prefix+dir+"/")
		if err != nil {
			return "", err
		}
		flat = append(flat, []byte("040000 tree "+tree+"\t"+dir+"\x00")...)
	}
	out, err := t.MkTree(flat)
	if err != nil {
		return "", fmt.Errorf("build tree at %q: %w", prefix, err)
	}
	return strings.TrimSpace(string(out)), nil
}
