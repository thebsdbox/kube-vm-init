//go:build linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	shirudoBinary   = "/usr/bin/shirudo"
	shirudoSysroot  = "/sysroot"
	initrdRelease   = "/etc/initrd-release"
	shirudoReadyEnv = "GINIT_SHIRUDO_READY"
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
	if err := checkShirudoRuntime("/"); err != nil {
		return fmt.Errorf("Shirudo exited without a usable runtime: %w", err)
	}
	// Shirudo now enforces BPF access and protects its own pins/mounts.
	// The generic bind guard would kill systemd's service sandbox setup.
	if bpffsGuard != nil {
		if err := bpffsGuard.Close(); err != nil {
			return fmt.Errorf("hand bpffs enforcement to Shirudo: %w", err)
		}
		bpffsGuard = nil
		slog.Info("bpffs enforcement handed to Shirudo")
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
	// A fresh sysfs in the root phase hides securityfs, making Shirudo's
	// preflight incorrectly report that the BPF LSM is disabled.
	if err := os.MkdirAll(root+"/sys", 0o755); err != nil {
		return err
	}
	if err := syscall.Mount("/sys", root+"/sys", "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("carry /sys into %s: %w", root, err)
	}
	return checkShirudoRuntime(root)
}

// checkShirudoRuntime checks actual mounts and files, not a dangling command
// link or just the bootstrap process's exit status. It also runs after chroot
// in the guest mount namespace, before the entrypoint can start workloads.
func checkShirudoRuntime(root string) error {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	defer f.Close()
	if err := validateShirudoMounts(f, root); err != nil {
		return err
	}
	for _, path := range []string{
		"run/shirudo/runtime/usr/bin/shirudo",
		"run/shirudo/runtime/etc/shirudo/shirudo.conf",
		"run/shirudo/config/etc/shirudo/shirudo.conf",
	} {
		file := filepath.Join(root, path)
		st, err := os.Stat(file)
		if err != nil {
			return fmt.Errorf("runtime file %s: %w", file, err)
		}
		if !st.Mode().IsRegular() || st.Size() == 0 {
			return fmt.Errorf("runtime file %s is not a nonempty regular file", file)
		}
		if strings.HasSuffix(path, "/usr/bin/shirudo") && st.Mode().Perm()&0o111 == 0 {
			return fmt.Errorf("runtime binary %s is not executable", file)
		}
	}
	return nil
}

func validateShirudoMounts(r io.Reader, root string) error {
	required := map[string]string{
		filepath.Join(root, "run"):                 "tmpfs",
		filepath.Join(root, "sys"):                 "sysfs",
		filepath.Join(root, "sys/kernel/security"): "securityfs",
		filepath.Join(root, "run/shirudo/runtime"): "ext4",
		filepath.Join(root, "run/shirudo/config"):  "ext4",
		filepath.Join(root, "run/shirudo/bpffs"):   "bpf",
	}
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), " - ", 2)
		if len(parts) != 2 {
			continue
		}
		fields, fs := strings.Fields(parts[0]), strings.Fields(parts[1])
		if len(fields) < 6 || len(fs) < 1 {
			continue
		}
		point := unescape.Replace(fields[4])
		if want, ok := required[point]; ok {
			if fs[0] != want {
				return fmt.Errorf("mount %s has type %s, want %s", point, fs[0], want)
			}
			if fs[0] == "ext4" && !strings.Contains(","+fields[5]+",", ",ro,") {
				return fmt.Errorf("Shirudo image mount %s is not read-only", point)
			}
			delete(required, point)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if len(required) != 0 {
		return fmt.Errorf("missing Shirudo boot mounts %v; boot the matching signed initramdisk with ginit.shirudo=init", required)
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
		if rootMounted {
			if _, err := os.Stat(vtpmRoot + "/var/lib/shirudo/images/runtime.img"); err == nil {
				slog.Warn("Shirudo images are installed but initramfs bootstrap is disabled; boot the matching Shirudo initramdisk with ginit.shirudo=init")
			}
		}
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
	if err := os.Setenv(shirudoReadyEnv, "1"); err != nil {
		slog.Error(fmt.Sprintf("Shirudo handoff marker: %v", err))
		return false
	}
	slog.Info("shirudo init completed")
	return true
}
