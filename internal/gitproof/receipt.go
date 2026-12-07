package gitproof

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ReceiptVersion is the metadata receipt contract for the W1 export drill.
const ReceiptVersion = 1

// Receipt records the logical facts a restore must reproduce (design section
// 4.9). Hashes identify artifacts; logical fields decide whether their
// contents still match, so an unchanged bundle hash alone is never mistaken
// for an unchanged repository.
type Receipt struct {
	Version        int               `json:"version"`
	Epoch          string            `json:"epoch"`
	HeadSymbol     string            `json:"head_symbol,omitempty"`
	HeadOID        string            `json:"head_oid"`
	Refs           map[string]string `json:"refs"`
	IndexTree      string            `json:"index_tree"`
	IndexCommit    string            `json:"index_commit"`
	ManifestSHA256 string            `json:"manifest_sha256"`
	BundleSHA256   string            `json:"bundle_sha256"`
	AuxSHA256      string            `json:"aux_sha256,omitempty"`
}

// NewReceipt computes the receipt from the imported snapshot, the rebuilt
// index export, the raw worktree manifest bytes and the bundle artifact.
// auxSHA is optional and is always labeled auxiliary by its field name.
func NewReceipt(epoch string, snap RefSnapshot, exported IndexExport, manifest, bundle []byte, auxSHA string) (Receipt, error) {
	head := snap.HeadOID
	if head == "" && snap.HeadSymbol != "" {
		head = snap.Refs[snap.HeadSymbol]
	}
	if !oidPattern.MatchString(head) {
		return Receipt{}, fmt.Errorf("receipt HEAD has no valid object id")
	}
	if epoch == "" {
		return Receipt{}, fmt.Errorf("receipt epoch is empty")
	}
	if !oidPattern.MatchString(exported.Tree) || !oidPattern.MatchString(exported.Commit) {
		return Receipt{}, fmt.Errorf("receipt index export is incomplete")
	}
	refs := make(map[string]string, len(snap.Refs))
	for ref, oid := range snap.Refs {
		refs[ref] = oid
	}
	return Receipt{
		Version: ReceiptVersion, Epoch: epoch,
		HeadSymbol: snap.HeadSymbol, HeadOID: head, Refs: refs,
		IndexTree: exported.Tree, IndexCommit: exported.Commit,
		ManifestSHA256: SHA256Hex(manifest), BundleSHA256: SHA256Hex(bundle), AuxSHA256: auxSHA,
	}, nil
}

// SHA256Hex returns the lowercase digest of b.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// WriteReceipt publishes the receipt atomically and durably.
func WriteReceipt(path string, receipt Receipt) error {
	b, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if f, err := os.Open(tmp); err == nil {
		_ = f.Sync()
		_ = f.Close()
	}
	return os.Rename(tmp, path)
}

// ReadReceipt loads and validates one receipt.
func ReadReceipt(path string) (Receipt, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Receipt{}, err
	}
	var r Receipt
	if err := json.Unmarshal(b, &r); err != nil {
		return Receipt{}, err
	}
	if r.Version != ReceiptVersion || !oidPattern.MatchString(r.HeadOID) || !oidPattern.MatchString(r.IndexTree) || !oidPattern.MatchString(r.IndexCommit) {
		return Receipt{}, fmt.Errorf("receipt has an unsupported version or malformed object id")
	}
	if _, err := hex.DecodeString(r.ManifestSHA256); err != nil || len(r.ManifestSHA256) != 64 {
		return Receipt{}, fmt.Errorf("receipt has a malformed manifest hash")
	}
	if _, err := hex.DecodeString(r.BundleSHA256); err != nil || len(r.BundleSHA256) != 64 {
		return Receipt{}, fmt.Errorf("receipt has a malformed bundle hash")
	}
	return r, nil
}

// RestoreDrill verifies a bundle in an empty private repository and checks
// every logical receipt fact: ref mapping, HEAD object, index tree identity and
// the bundle hash. It never consults the source repository.
func RestoreDrill(gitPath, restoreDir, scratchHome, bundlePath string, receipt Receipt) error {
	bundle, err := os.ReadFile(bundlePath)
	if err != nil {
		return err
	}
	if SHA256Hex(bundle) != receipt.BundleSHA256 {
		return fmt.Errorf("bundle hash does not match the receipt")
	}
	t, err := InitEmptyPrivateGit(gitPath, restoreDir, scratchHome)
	if err != nil {
		return err
	}
	if err := t.BundleVerify(bundlePath); err != nil {
		return fmt.Errorf("restore bundle verify: %w", err)
	}
	if err := t.FetchBundle(bundlePath); err != nil {
		return fmt.Errorf("restore fetch: %w", err)
	}
	rawRefs, err := t.ForEachRef()
	if err != nil {
		return err
	}
	gotRefs := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(rawRefs)), "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\x00", 2)
		if len(parts) != 2 {
			return fmt.Errorf("malformed restored ref record")
		}
		gotRefs[parts[0]] = parts[1]
	}
	expected := make(map[string]string, len(receipt.Refs)+2)
	for ref, oid := range receipt.Refs {
		expected[ref] = oid
	}
	expected["refs/agy-export/index"] = receipt.IndexCommit
	if receipt.HeadSymbol == "" {
		expected["refs/agy-export/head"] = receipt.HeadOID
	}
	if len(gotRefs) != len(expected) {
		return fmt.Errorf("restored ref count = %d, want %d", len(gotRefs), len(expected))
	}
	for ref, oid := range expected {
		if gotRefs[ref] != oid {
			return fmt.Errorf("restored ref %s = %q, want %q", ref, gotRefs[ref], oid)
		}
	}
	if gotRefs["refs/agy-export/index"] != receipt.IndexCommit {
		return fmt.Errorf("restored synthetic index commit differs")
	}
	// Bundle transport carries refs/agy-export/head for a detached source;
	// HEAD itself is restored from the receipt's logical shape.
	head := receipt.HeadOID + "\n"
	if receipt.HeadSymbol != "" {
		head = "ref: " + receipt.HeadSymbol + "\n"
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "HEAD"), []byte(head), 0o600); err != nil {
		return err
	}
	if _, err := t.VerifyOID(receipt.HeadOID); err != nil {
		return fmt.Errorf("restored HEAD object: %w", err)
	}
	if err := t.ReadTree(receipt.IndexTree); err != nil {
		return err
	}
	tree, err := t.WriteTree()
	if err != nil || strings.TrimSpace(string(tree)) != receipt.IndexTree {
		return fmt.Errorf("restored index tree = %q (%v), want %s", tree, err, receipt.IndexTree)
	}
	return nil
}
