//go:build linux

package opsd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCgroupDomainEmpty(t *testing.T) {
	root := t.TempDir()
	job := filepath.Join(root, "job-1")
	if err := os.Mkdir(job, 0o700); err != nil {
		t.Fatal(err)
	}
	procs := filepath.Join(job, "cgroup.procs")
	if err := os.WriteFile(procs, []byte("123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if empty, err := CgroupDomainEmpty(job); err != nil || empty {
		t.Fatalf("populated group = %v (%v)", empty, err)
	}
	if err := os.WriteFile(procs, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if empty, err := CgroupDomainEmpty(job); err != nil || !empty {
		t.Fatalf("empty group = %v (%v)", empty, err)
	}
	if empty, err := CgroupDomainEmpty(filepath.Join(root, "missing")); err != nil || !empty {
		t.Fatalf("missing group = %v (%v)", empty, err)
	}
}
