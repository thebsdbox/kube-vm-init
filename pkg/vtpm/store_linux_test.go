//go:build linux

package vtpm

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDirStore(t *testing.T) {
	root := t.TempDir()
	s, err := OpenDirStore(root, "/var/lib/ginit/vtpm")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if data, err := s.Load(); err != nil || data != nil {
		t.Fatalf("Load of an empty store = %q, %v", data, err)
	}
	for _, want := range []string{"first", "second"} {
		if err := s.Save([]byte(want)); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Load(); err != nil || string(got) != want {
			t.Fatalf("Load = %q, %v; want %q", got, err, want)
		}
	}

	dir := filepath.Join(root, "var/lib/ginit/vtpm")
	for path, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, stateFile): 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s has mode %v, want %v", path, got, want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, stateTmpFile)); !os.IsNotExist(err) {
		t.Errorf("temporary state file left behind: %v", err)
	}

	// Reopening finds the saved state.
	again, err := OpenDirStore(root, "var/lib/ginit/vtpm")
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if got, err := again.Load(); err != nil || string(got) != "second" {
		t.Fatalf("Load after reopen = %q, %v", got, err)
	}
}

func TestDirStoreRefusesSymlinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "var")); err != nil {
		t.Fatal(err)
	}
	if s, err := OpenDirStore(root, "/var/lib/vtpm"); err == nil {
		s.Close()
		t.Fatal("OpenDirStore followed a symlinked directory")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("OpenDirStore created %v outside the root", entries)
	}

	if _, err := OpenDirStore(root, "/state/../../escape"); err == nil {
		t.Fatal("OpenDirStore accepted ..")
	}

	s, err := OpenDirStore(root, "/state")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	target := filepath.Join(outside, "target")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "state", stateFile)); err != nil {
		t.Fatal(err)
	}
	if data, err := s.Load(); err == nil {
		t.Fatalf("Load followed a symlinked state file and read %q", data)
	}
	if err := s.Save([]byte("new")); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(target); string(data) != "secret" {
		t.Fatalf("Save wrote through a symlink: target now %q", data)
	}
}
