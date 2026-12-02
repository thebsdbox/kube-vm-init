//go:build linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

const (
	shirudoBinary  = "/usr/bin/shirudo"
	shirudoSysroot = "/sysroot"
	initrdRelease  = "/etc/initrd-release"
)

// shirudoMode is the value of ginit.shirudo on the kernel command line.
//
//	init  run "shirudo init" before the entrypoint; a failure powers the guest off
//	try   run "shirudo init" but continue booting when it fails
type shirudoMode string

func shirudoModeFromCmdline(args map[string]string) (shirudoMode, error) {
	switch m := strings.ToLower(args["ginit.shirudo"]); m {
	case "":
		return "", nil
	case "init", "try":
		return shirudoMode(m), nil
	default:
		return "", fmt.Errorf("invalid ginit.shirudo %q (want init or try)", args["ginit.shirudo"])
	}
}

// runShirudoInit bootstraps Shirudo from the initramfs the way its dracut
// unit does: the root volume is exposed at /sysroot, /etc/initrd-release marks
// the initramfs, and the TPM is already available.
func runShirudoInit(root string) error {
	if _, err := os.Stat(shirudoBinary); err != nil {
		return fmt.Errorf("%s is not in the initramfs: %w", shirudoBinary, err)
	}
	if err := os.MkdirAll(shirudoSysroot, 0o755); err != nil {
		return err
	}
	if err := syscall.Mount(root, shirudoSysroot, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("bind %s on %s: %w", root, shirudoSysroot, err)
	}
	defer syscall.Unmount(shirudoSysroot, syscall.MNT_DETACH)
	// Shirudo refuses configuration below a directory another user could
	// write, and an archive made from a umask-002 tree leaves / group-writable.
	if err := os.Chmod("/", 0o755); err != nil {
		return fmt.Errorf("chmod /: %w", err)
	}
	if _, err := os.Stat(initrdRelease); os.IsNotExist(err) {
		if err := os.WriteFile(initrdRelease, []byte("ID=ginit\n"), 0o644); err != nil {
			return err
		}
	}
	// Shirudo refuses to run without unlimited locked memory.
	lim := syscall.Rlimit{Cur: ^uint64(0), Max: ^uint64(0)}
	if err := syscall.Setrlimit(8 /* RLIMIT_MEMLOCK */, &lim); err != nil {
		return fmt.Errorf("raise RLIMIT_MEMLOCK: %w", err)
	}

	cmd := exec.Command(shirudoBinary, "init")
	cmd.Env = []string{"PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		slog.Info("shirudo: " + sc.Text())
	}
	io.Copy(io.Discard, out)
	if err := cmd.Wait(); err != nil {
		return err
	}
	// The runtime image and the private bpffs live below /run. Systemd keeps an
	// existing /run mount, as it does after a dracut switch-root, so the guest
	// can run the authenticated runtime and re-adopt the state.
	if err := os.MkdirAll(root+"/run", 0o755); err != nil {
		return err
	}
	if err := syscall.Mount("/run", root+"/run", "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("carry /run into %s: %w", root, err)
	}
	return nil
}

// startShirudo runs "shirudo init" when ginit.shirudo asks for it. It reports
// whether boot may continue.
func startShirudo(args map[string]string, rootMounted bool) bool {
	mode, err := shirudoModeFromCmdline(args)
	if err != nil {
		slog.Error(err.Error())
		return false
	}
	if mode == "" {
		return true
	}
	if !rootMounted {
		slog.Error("shirudo: root volume is not mounted")
		return mode == "try"
	}
	if err := runShirudoInit(vtpmRoot); err != nil {
		slog.Error(fmt.Sprintf("shirudo init failed: %v", err))
		return mode == "try"
	}
	slog.Info("shirudo init completed")
	return true
}
