//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestExecFirstFallsThroughRealExecve checks that failed execve calls leave
// the process able to try the next candidate.
func TestExecFirstFallsThroughRealExecve(t *testing.T) {
	if os.Getenv("GINIT_EXEC_FIRST_HELPER") == "1" {
		dir := os.Getenv("GINIT_EXEC_FIRST_DIR")
		err := execFirst([][]string{
			{filepath.Join(dir, "missing")},
			{filepath.Join(dir, "not-executable")},
			{filepath.Join(dir, "bad-interpreter")},
			{"/bin/sh", "-c", "echo fallback-ran"},
		}, os.Environ(), syscall.Exec)
		t.Fatalf("execFirst returned: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "not-executable"), []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad-interpreter"), []byte("#!/does/not/exist\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestExecFirstFallsThroughRealExecve$")
	cmd.Env = append(os.Environ(), "GINIT_EXEC_FIRST_HELPER=1", "GINIT_EXEC_FIRST_DIR="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "fallback-ran") {
		t.Fatalf("helper err=%v output:\n%s", err, out)
	}
	for _, skipped := range []string{"missing", "not-executable", "bad-interpreter"} {
		if !strings.Contains(string(out), skipped) {
			t.Fatalf("candidate %s was not reported as skipped:\n%s", skipped, out)
		}
	}
}
