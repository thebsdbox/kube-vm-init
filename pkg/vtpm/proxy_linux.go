//go:build linux

package vtpm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux vTPM proxy driver interface (include/uapi/linux/vtpm_proxy.h).
const (
	vtpmProxyIOCNewDev = 0xC014A100
	vtpmProxyFlagTPM2  = 1
)

type vtpmProxyNewDev struct {
	Flags  uint32
	TPMNum uint32
	FD     uint32
	Major  uint32
	Minor  uint32
}

// NewProxyDevice asks the vTPM proxy driver (normally /dev/vtpmx) for a new
// TPM 2.0 device. It returns the server side of the device and N, where
// the guest sees /dev/tpmN and /dev/tpmrmN. The kernel immediately starts
// sending commands, so the caller must start Serve without delay.
func NewProxyDevice(vtpmx string) (*os.File, uint32, error) {
	ctl, err := os.OpenFile(vtpmx, os.O_RDWR, 0)
	if err != nil {
		return nil, 0, err
	}
	defer ctl.Close()
	dev := vtpmProxyNewDev{Flags: vtpmProxyFlagTPM2}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, ctl.Fd(), vtpmProxyIOCNewDev, uintptr(unsafe.Pointer(&dev))); errno != 0 {
		return nil, 0, fmt.Errorf("VTPM_PROXY_IOC_NEW_DEV: %w", errno)
	}
	unix.CloseOnExec(int(dev.FD))
	return os.NewFile(uintptr(dev.FD), "vtpm-proxy"), dev.TPMNum, nil
}

// Serve executes the commands the kernel forwards from the proxy device
// until the device is removed.
func Serve(dev io.ReadWriter, t *TPM) error {
	buf := make([]byte, maxCommandSize)
	for {
		n, err := dev.Read(buf)
		if err != nil {
			if errors.Is(err, unix.EPIPE) || errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("read vTPM request: %w", err)
		}
		if _, err := dev.Write(t.handleProxy(buf[:n])); err != nil {
			if errors.Is(err, unix.EPIPE) {
				return nil
			}
			return fmt.Errorf("write vTPM response: %w", err)
		}
	}
}

// handleProxy intercepts the locality change the driver sends ahead of
// commands. The driver refuses this command code from user space, so only
// the kernel can change the locality.
func (t *TPM) handleProxy(cmd []byte) []byte {
	if len(cmd) == 11 && binary.BigEndian.Uint16(cmd) == stSessions &&
		binary.BigEndian.Uint32(cmd[2:]) == 11 && binary.BigEndian.Uint32(cmd[6:]) == ccSetLocality {
		if err := t.SetLocality(cmd[10]); err != nil {
			return errorResponse(rcParamN(rcValue, 1))
		}
		return errorResponse(rcSuccess)
	}
	return t.Execute(cmd)
}
