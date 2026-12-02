//go:build linux

package vtpm

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	stateFile    = "state.json"
	stateTmpFile = "state.json.tmp"
	maxStateSize = 4 << 20
)

// DirStore keeps the TPM state in a single file inside a directory that
// only root can access. Every Save is written to a temporary file, synced
// and renamed into place, so a crash leaves either the old or new state.
type DirStore struct {
	dir int
}

// OpenDirStore opens the directory path below root, creating missing
// components with mode 0700. Symlinks are never followed, so a path inside
// an untrusted guest filesystem cannot redirect the state elsewhere.
func OpenDirStore(root, path string) (*DirStore, error) {
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", root, err)
	}
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			unix.Close(fd)
			return nil, fmt.Errorf("state path %q must not contain ..", path)
		}
		next, err := openDirAt(fd, part)
		unix.Close(fd)
		if err != nil {
			return nil, fmt.Errorf("open state directory %q: %w", path, err)
		}
		fd = next
	}
	dir, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	unix.Close(fd)
	if err != nil {
		return nil, fmt.Errorf("open state directory %q: %w", path, err)
	}
	if err := unix.Fchmod(dir, 0o700); err != nil {
		unix.Close(dir)
		return nil, fmt.Errorf("restrict state directory %q: %w", path, err)
	}
	return &DirStore{dir: dir}, nil
}

func openDirAt(parent int, name string) (int, error) {
	const flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Openat(parent, name, flags, 0)
	if errors.Is(err, unix.ENOENT) {
		if err := unix.Mkdirat(parent, name, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
			return -1, err
		}
		fd, err = unix.Openat(parent, name, flags, 0)
	}
	return fd, err
}

// Load implements Store.
func (s *DirStore) Load() ([]byte, error) {
	fd, err := unix.Openat(s.dir, stateFile, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), stateFile)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", stateFile)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxStateSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxStateSize {
		return nil, fmt.Errorf("%s is too large", stateFile)
	}
	return data, nil
}

// Save implements Store.
func (s *DirStore) Save(data []byte) error {
	if err := unix.Unlinkat(s.dir, stateTmpFile, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	fd, err := unix.Openat(s.dir, stateTmpFile, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), stateTmpFile)
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		unix.Unlinkat(s.dir, stateTmpFile, 0)
		return err
	}
	if err := unix.Renameat(s.dir, stateTmpFile, s.dir, stateFile); err != nil {
		return err
	}
	return unix.Fsync(s.dir)
}

// Close releases the directory.
func (s *DirStore) Close() error { return unix.Close(s.dir) }
