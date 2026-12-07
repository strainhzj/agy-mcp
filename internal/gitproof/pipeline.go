package gitproof

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

// Artifact names inside one export generation directory.
const (
	TarArtifact      = "worktree.tar"
	ManifestArtifact = "worktree-manifest.json"
	BundleArtifact   = "export.bundle"
	ReceiptArtifact  = "receipt.json"
)

// ExportOptions describes one trusted export generation.
type ExportOptions struct {
	GitPath    string
	SourceRoot string
	OutputDir  string
	ScratchDir string
	Epoch      string
	// ExpectedHooksSHA256 binds the export to the hooks identity admission
	// vetted. Empty disables this additional check (library-only callers).
	ExpectedHooksSHA256 string
	Live                bool
	CommitMessage       string
	// Auxiliary enables the explicitly untrusted sandbox diff. BwrapPath is
	// required only when Auxiliary is true; failure is a warning, never a
	// trusted-export failure.
	Auxiliary bool
	BwrapPath string
}

// ExportResult identifies the published generation artifacts.
type ExportResult struct {
	Receipt          Receipt
	TarPath          string
	ManifestPath     string
	BundlePath       string
	ReceiptPath      string
	AuxiliaryPath    string
	AuxiliaryWarning string
}

// ExportSnapshot runs the full trusted pipeline and publishes one generation
// directory. The directory must be new (or empty): callers implement atomic
// generation rotation at the directory level, never by mixing files from two
// exports. The source is re-checked after the expensive phases, so a change
// during export refuses the generation instead of producing a mixed snapshot.
func ExportSnapshot(opts ExportOptions) (ExportResult, error) {
	var result ExportResult
	if opts.Epoch == "" || opts.SourceRoot == "" || opts.OutputDir == "" || opts.ScratchDir == "" {
		return result, fmt.Errorf("epoch, source, output and scratch paths are required")
	}
	if !filepath.IsAbs(opts.SourceRoot) || !filepath.IsAbs(opts.OutputDir) || !filepath.IsAbs(opts.ScratchDir) {
		return result, fmt.Errorf("source, output and scratch paths must be absolute")
	}
	if err := os.MkdirAll(opts.OutputDir, 0o700); err != nil {
		return result, fmt.Errorf("create export generation: %w", err)
	}
	entries, err := os.ReadDir(opts.OutputDir)
	if err != nil {
		return result, err
	}
	if len(entries) != 0 {
		return result, fmt.Errorf("export generation directory is not empty")
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(opts.OutputDir)
		}
	}()
	sourceRoot, err := filepath.EvalSymlinks(opts.SourceRoot)
	if err != nil {
		return result, err
	}
	sourceGit := filepath.Join(sourceRoot, ".git")
	if err := CheckSourceRepository(sourceRoot, opts.Live); err != nil {
		return result, err
	}
	if err := CheckSourceLFS(sourceRoot, sourceGit); err != nil {
		return result, err
	}
	indexPath := filepath.Join(sourceGit, "index")
	indexInfo, err := os.Stat(indexPath)
	if err != nil {
		return result, err
	}
	if !indexInfo.Mode().IsRegular() || indexInfo.Size() > MaxIndexBytes {
		return result, fmt.Errorf("source index is not a bounded regular file")
	}
	indexBytes, err := os.ReadFile(indexPath)
	if err != nil {
		return result, fmt.Errorf("read source index: %w", err)
	}
	if _, err := ParseIndex(indexBytes); err != nil {
		return result, err
	}
	initialRefs, err := ReadSourceRefs(sourceGit)
	if err != nil {
		return result, err
	}
	privateDir := filepath.Join(opts.ScratchDir, "private")
	home := filepath.Join(opts.ScratchDir, "home")
	tg, err := InitPrivateGit(opts.GitPath, privateDir, home, sourceGit)
	if err != nil {
		return result, err
	}
	if err := tg.SetIndex(indexPath); err != nil {
		return result, err
	}
	if err := tg.ImportRefs(initialRefs); err != nil {
		return result, err
	}
	if err := tg.CheckObjectClosureLFS(refNames(initialRefs)...); err != nil {
		return result, err
	}
	exported, err := tg.ExportIndex(opts.CommitMessage)
	if err != nil {
		return result, err
	}
	// The index may contain staged blobs not reachable from any source ref;
	// scan the synthetic index ref too before publishing the generation.
	if err := tg.CheckObjectClosureLFS("refs/agy-export/index"); err != nil {
		return result, err
	}
	tarPath := filepath.Join(opts.OutputDir, TarArtifact)
	manifestPath := filepath.Join(opts.OutputDir, ManifestArtifact)
	if _, err := ExportWorktree(sourceRoot, tarPath, manifestPath, WorktreeOptions{RejectHardlinks: opts.Live, RejectSymlinks: opts.Live}); err != nil {
		return result, err
	}
	manifest, err := ReadWorktreeManifest(manifestPath)
	if err != nil {
		return result, err
	}
	bundlePath := filepath.Join(opts.OutputDir, BundleArtifact)
	if err := tg.BundleCreate(bundlePath); err != nil {
		return result, err
	}
	// Final re-validation: all logical source facts must still name the same
	// generation. A bundle hash alone would miss source drift.
	if err := CheckSourceRepository(sourceRoot, opts.Live); err != nil {
		return result, err
	}
	if err := CheckSourceLFS(sourceRoot, sourceGit); err != nil {
		return result, err
	}
	if err := checkExpectedHooks(sourceRoot, opts.ExpectedHooksSHA256); err != nil {
		return result, err
	}
	finalIndex, err := os.ReadFile(indexPath)
	if err != nil {
		return result, err
	}
	if SHA256Hex(finalIndex) != SHA256Hex(indexBytes) {
		return result, fmt.Errorf("source index changed during export")
	}
	finalRefs, err := ReadSourceRefs(sourceGit)
	if err != nil {
		return result, err
	}
	if !reflect.DeepEqual(initialRefs, finalRefs) {
		return result, fmt.Errorf("source refs or HEAD changed during export")
	}
	if err := VerifyWorktree(sourceRoot, manifest); err != nil {
		return result, fmt.Errorf("source worktree changed during export: %w", err)
	}
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		return result, err
	}
	bundleHash, err := SHA256File(bundlePath)
	if err != nil {
		return result, err
	}
	receipt, err := NewReceipt(opts.Epoch, initialRefs, exported, manifestBytes, nil, "")
	if err != nil {
		return result, err
	}
	receipt.BundleSHA256 = bundleHash
	var auxiliaryPath, auxiliaryWarning string
	if opts.Auxiliary {
		auxPath := filepath.Join(opts.OutputDir, "auxiliary-diff.json")
		aux, auxErr := BuildAuxiliaryDiff(opts.BwrapPath, opts.GitPath, tg, sourceRoot, filepath.Join(opts.ScratchDir, "auxiliary"))
		if auxErr == nil {
			auxErr = WriteAuxiliaryDiff(auxPath, aux)
		}
		if auxErr != nil {
			auxiliaryWarning = auxErr.Error()
		} else {
			auxiliaryPath = auxPath
			receipt.AuxSHA256 = aux.SHA256
		}
	}
	receiptPath := filepath.Join(opts.OutputDir, ReceiptArtifact)
	if err := WriteReceipt(receiptPath, receipt); err != nil {
		return result, err
	}
	published = true
	return ExportResult{Receipt: receipt, TarPath: tarPath, ManifestPath: manifestPath, BundlePath: bundlePath, ReceiptPath: receiptPath, AuxiliaryPath: auxiliaryPath, AuxiliaryWarning: auxiliaryWarning}, nil
}

func refNames(snap RefSnapshot) []string {
	refs := make([]string, 0, len(snap.Refs)+1)
	for ref := range snap.Refs {
		refs = append(refs, ref)
	}
	if snap.HeadSymbol != "" {
		refs = append(refs, snap.HeadSymbol)
	} else if snap.HeadOID != "" {
		refs = append(refs, snap.HeadOID)
	}
	return refs
}

// RefreshOptions controls the refresh comparison.
type RefreshOptions struct {
	ExportOptions
	ExistingDir      string
	DiscardWorkspace bool
}

// RefreshSnapshot exports into a candidate generation and compares logical
// facts with the existing receipt. Git/ref drift always refuses. Worktree
// drift refuses unless DiscardWorkspace is explicit. On success the candidate
// directory replaces the existing generation; on refusal the existing
// generation remains intact.
func RefreshSnapshot(opts RefreshOptions) (ExportResult, error) {
	var result ExportResult
	existing, err := ReadReceipt(filepath.Join(opts.ExistingDir, ReceiptArtifact))
	if err != nil {
		return result, err
	}
	if existing.Epoch != opts.Epoch {
		return result, fmt.Errorf("refresh epoch differs from the existing generation")
	}
	candidate, err := os.MkdirTemp(filepath.Dir(opts.ExistingDir), ".export-candidate-")
	if err != nil {
		return result, err
	}
	defer os.RemoveAll(candidate)
	candidateScratch, err := os.MkdirTemp(filepath.Dir(opts.ExistingDir), ".export-scratch-")
	if err != nil {
		return result, err
	}
	defer os.RemoveAll(candidateScratch)
	candidateOpts := opts.ExportOptions
	candidateOpts.OutputDir = candidate
	candidateOpts.ScratchDir = candidateScratch
	exported, err := ExportSnapshot(candidateOpts)
	if err != nil {
		return result, err
	}
	gitChanged := !reflect.DeepEqual(existing.Refs, exported.Receipt.Refs) ||
		existing.HeadOID != exported.Receipt.HeadOID || existing.HeadSymbol != exported.Receipt.HeadSymbol ||
		existing.IndexTree != exported.Receipt.IndexTree || existing.IndexCommit != exported.Receipt.IndexCommit
	worktreeChanged := existing.ManifestSHA256 != exported.Receipt.ManifestSHA256
	if gitChanged || (worktreeChanged && !opts.DiscardWorkspace) {
		return result, fmt.Errorf("refresh refused: source facts changed (git=%v worktree=%v); use --discard-workspace only for intentional worktree changes", gitChanged, worktreeChanged)
	}
	if !gitChanged && !worktreeChanged {
		return ExportResult{Receipt: existing, TarPath: filepath.Join(opts.ExistingDir, TarArtifact), ManifestPath: filepath.Join(opts.ExistingDir, ManifestArtifact), BundlePath: filepath.Join(opts.ExistingDir, BundleArtifact), ReceiptPath: filepath.Join(opts.ExistingDir, ReceiptArtifact)}, nil
	}
	backup := opts.ExistingDir + ".old"
	if err := os.Rename(opts.ExistingDir, backup); err != nil {
		return result, err
	}
	if err := os.Rename(candidate, opts.ExistingDir); err != nil {
		_ = os.Rename(backup, opts.ExistingDir)
		return result, err
	}
	if err := os.RemoveAll(backup); err != nil {
		return result, fmt.Errorf("new generation published but old backup cleanup failed: %w", err)
	}
	return exported, nil
}

// RestoreSnapshot restores both metadata and the raw worktree into a new
// directory. The worktree never supplies .git; the private Git repository is
// restored separately from the bundle.
func RestoreSnapshot(gitPath, bundlePath, tarPath, manifestPath, receiptPath, destination string) error {
	if _, err := os.Lstat(destination); err == nil {
		return fmt.Errorf("restore destination already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	receipt, err := ReadReceipt(receiptPath)
	if err != nil {
		return err
	}
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	if SHA256Hex(manifestBytes) != receipt.ManifestSHA256 {
		return fmt.Errorf("manifest artifact hash differs from receipt")
	}
	if err := RestoreDrill(gitPath, filepath.Join(destination, "git"), filepath.Join(destination, "scratch"), bundlePath, receipt); err != nil {
		return err
	}
	manifest, err := ReadWorktreeManifest(manifestPath)
	if err != nil {
		return err
	}
	worktree := filepath.Join(destination, "worktree")
	if err := RestoreWorktree(tarPath, worktree); err != nil {
		return err
	}
	return VerifyWorktree(worktree, manifest)
}

// RefList is a diagnostic helper for receipts and logs.
func RefList(snap RefSnapshot) string {
	refs := refNames(snap)
	return strings.Join(refs, ", ")
}

func checkExpectedHooks(root, expected string) error {
	if expected != "" && hooksDigest(root) != expected {
		return fmt.Errorf("hooks identity changed after admission")
	}
	return nil
}

func hooksDigest(root string) string {
	b, err := os.ReadFile(filepath.Join(root, ".agents", "hooks.json"))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
