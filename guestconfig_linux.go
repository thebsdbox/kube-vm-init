//go:build linux

package main

import (
	"io"
	"time"

	"github.com/thebsdbox/ginit/pkg/realm"
	"golang.org/x/sys/unix"
)

const guestConfigReadTimeout = 5 * time.Second

// dialHostConfig connects to the host configuration service (CID 2). The
// socket is close-on-exec and reads time out so a stalled host cannot block
// boot.
func dialHostConfig(port uint32) (io.ReadCloser, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	timeout := unix.NsecToTimeval(guestConfigReadTimeout.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if err := unix.Connect(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_HOST, Port: port}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	// The protocol is host-to-guest only.
	_ = unix.Shutdown(fd, unix.SHUT_WR)
	return &vsockReader{fd: fd}, nil
}

type vsockReader struct{ fd int }

func (r *vsockReader) Read(p []byte) (int, error) {
	for {
		n, err := unix.Read(r.fd, p)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return 0, err
		}
		if n == 0 && len(p) > 0 {
			return 0, io.EOF
		}
		return n, nil
	}
}

func (r *vsockReader) Close() error { return unix.Close(r.fd) }

// interfaceConfigs converts the typed network to realm configurations.
func interfaceConfigs(ifaces []GuestInterface) []realm.InterfaceConfig {
	out := make([]realm.InterfaceConfig, 0, len(ifaces))
	for _, iface := range ifaces {
		out = append(out, realm.InterfaceConfig{
			Name:      iface.Name,
			MAC:       iface.MAC,
			Mode:      iface.Mode,
			Addresses: iface.Addresses,
			Gateway:   iface.Gateway,
			MTU:       iface.MTU,
		})
	}
	return out
}
