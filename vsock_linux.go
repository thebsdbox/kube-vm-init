//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"log/slog"
)

const maxSocketPath = 4096

type vsockProxy struct {
	fd int
}

func startVSockProxy(portString string) (*vsockProxy, error) {
	port, err := strconv.ParseUint(portString, 10, 32)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("invalid ginit.vsock_port %q", portString)
	}
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
	if err != nil {
		return nil, fmt.Errorf("open vsock: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: uint32(port)}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("bind vsock port %d: %w", port, err)
	}
	if err := unix.Listen(fd, 16); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("listen on vsock port %d: %w", port, err)
	}
	proxy := &vsockProxy{fd: fd}
	go proxy.serve()
	return proxy, nil
}

func (p *vsockProxy) Close() error { return unix.Close(p.fd) }

func (p *vsockProxy) serve() {
	for {
		fd, peer, err := unix.Accept(p.fd)
		if err != nil {
			if !errors.Is(err, unix.EBADF) && !errors.Is(err, unix.EINVAL) {
				slog.Error(fmt.Sprintf("vsock accept: %v", err))
			}
			return
		}
		if addr, ok := peer.(*unix.SockaddrVM); !ok || addr.CID != unix.VMADDR_CID_HOST {
			unix.Close(fd)
			slog.Error("vsock: rejected non-host peer")
			continue
		}
		go func() {
			conn := os.NewFile(uintptr(fd), "vsock")
			defer conn.Close()
			if err := proxyVSockConnection(fd, conn, "/"); err != nil {
				slog.Error(fmt.Sprintf("vsock proxy connection: %v", err))
			}
		}()
	}
}

func guestSocketPath(root, path string) (string, error) {
	if !filepath.IsAbs(path) || strings.ContainsRune(path, 0) || path == "/" {
		return "", fmt.Errorf("guest Unix socket path must be absolute")
	}
	return filepath.Join(root, strings.TrimPrefix(filepath.Clean(path), "/")), nil
}

func proxyVSockConnection(fd int, conn io.ReadWriter, root string) error {
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return fmt.Errorf("read socket path length: %w", err)
	}
	n := binary.LittleEndian.Uint16(length[:])
	if n == 0 {
		if fd >= 0 {
			timeout := unix.NsecToTimeval(int64(30 * 1e9))
			if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
				return proxyError(conn, fmt.Errorf("set injection read timeout: %w", err))
			}
			if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &timeout); err != nil {
				return proxyError(conn, fmt.Errorf("set injection write timeout: %w", err))
			}
		}
		return receiveMemoryFile(conn, root)
	}
	if n > maxSocketPath {
		return proxyError(conn, fmt.Errorf("invalid socket path length %d", n))
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(conn, raw); err != nil {
		return fmt.Errorf("read socket path: %w", err)
	}
	target, err := guestSocketPath(root, string(raw))
	if err != nil {
		return proxyError(conn, err)
	}
	unixConn, err := dialGuestSocket(target, string(raw))
	if err != nil {
		return proxyError(conn, fmt.Errorf("connect %s: %w", raw, err))
	}
	defer unixConn.Close()
	if _, err := conn.Write([]byte{0}); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(unixConn, conn)
		_ = unixConn.(*net.UnixConn).CloseWrite()
		done <- err
	}()
	_, outErr := io.Copy(conn, unixConn)
	if fd >= 0 {
		_ = unix.Shutdown(fd, unix.SHUT_WR)
	}
	inErr := <-done
	if outErr != nil {
		return outErr
	}
	return inErr
}

// initRoot is the initramfs root, opened before the chroot into the guest OS.
// Services started by kube-vm-init itself (for example Tetragon) keep their
// sockets there, out of sight of the chrooted proxy.
var initRoot *os.File

// dialGuestSocket connects to a socket in the guest OS, falling back to the
// same path in the initramfs root when the guest OS has no such socket.
func dialGuestSocket(target, path string) (net.Conn, error) {
	conn, err := net.Dial("unix", target)
	if err == nil || initRoot == nil || !errors.Is(err, unix.ENOENT) {
		return conn, err
	}
	// RESOLVE_IN_ROOT keeps symlinks and ".." inside the initramfs root.
	fd, openErr := unix.Openat2(int(initRoot.Fd()), strings.TrimPrefix(path, "/"), &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT,
	})
	if openErr != nil {
		return nil, err
	}
	defer unix.Close(fd)
	return net.Dial("unix", fmt.Sprintf("/proc/self/fd/%d", fd))
}

func proxyError(conn io.Writer, err error) error {
	message := strings.NewReplacer("\n", " ", "\r", " ").Replace(err.Error())
	if len(message) > 4000 {
		message = message[:4000]
	}
	_, writeErr := fmt.Fprintf(conn, "\x01%s\n", message)
	if writeErr != nil {
		return fmt.Errorf("%w (report error: %v)", err, writeErr)
	}
	return err
}
