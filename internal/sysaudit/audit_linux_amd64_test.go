//go:build linux && amd64

package sysaudit

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunRecordsExecAndConnect(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	code, err := Run(ctx, logPath, []string{"/bin/sh", "-c", "exec /bin/true"})
	if err != nil || code != 0 {
		t.Fatalf("audited command = %d (%v)", code, err)
	}
	events := readEvents(t, logPath)
	if !hasExec(events, "/bin/sh") || !hasExec(events, "/bin/true") {
		t.Fatalf("exec events missing: %+v", events)
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	connectLog := filepath.Join(t.TempDir(), "connect.jsonl")
	script := fmt.Sprintf("import socket; s=socket.socket(); s.connect(('127.0.0.1', %d))", port)
	code, err = Run(ctx, connectLog, []string{"python3", "-c", script})
	if err != nil || code != 0 {
		t.Fatalf("audited connect = %d (%v)", code, err)
	}
	events = readEvents(t, connectLog)
	want := fmt.Sprintf("127.0.0.1:%d", port)
	found := false
	for _, event := range events {
		if event.Syscall == "connect" && event.Address == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("connect %s missing: %+v", want, events)
	}
}

func hasExec(events []Event, path string) bool {
	for _, event := range events {
		if event.Syscall == "execve" && event.Path == path {
			return true
		}
	}
	return false
}

func readEvents(t *testing.T, path string) []Event {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var events []Event
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var event Event
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 || strings.TrimSpace(fmt.Sprint(events)) == "" {
		t.Fatal("audit log is empty")
	}
	return events
}

func TestRunRecordsTrustedGitWithoutShellOrConnect(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	repo := filepath.Join(t.TempDir(), "repo")
	logPath := filepath.Join(t.TempDir(), "git.jsonl")
	code, err := Run(context.Background(), logPath, []string{git, "init", "-q", repo})
	if err != nil || code != 0 {
		t.Fatalf("audited git init = %d (%v)", code, err)
	}
	events := readEvents(t, logPath)
	if !hasExec(events, git) {
		t.Fatalf("git exec missing: %+v", events)
	}
	for _, event := range events {
		if event.Syscall == "connect" {
			t.Fatalf("trusted git init attempted connect: %+v", event)
		}
		if event.Syscall == "execve" && (event.Path == "/bin/sh" || strings.HasSuffix(event.Path, "/sh")) {
			t.Fatalf("trusted git init spawned a shell: %+v", event)
		}
	}
}
