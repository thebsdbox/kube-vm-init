//go:build linux

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/thebsdbox/ginit/pkg/vtpm"
	"golang.org/x/sys/unix"
)

const (
	vtpmServiceEnv   = "GINIT_VTPM_SERVICE"
	vtpmStateEnv     = "GINIT_VTPM_STATE"
	vtpmRoot         = "/mnt"
	defaultVTPMState = "/var/lib/ginit/vtpm"
	vtpmReadyTimeout = 30 * time.Second
)

type vtpmConfig struct {
	enabled bool
	// state is the directory below the root volume that holds the TPM
	// state. It is empty for an ephemeral TPM.
	state string
}

// vtpmConfigFromCmdline reads ginit.vtpm and ginit.vtpm_state.
//
//	ginit.vtpm=1|true|yes       persistent TPM, state on the root volume
//	ginit.vtpm=ephemeral        TPM state is discarded at power off
//	ginit.vtpm_state=/some/dir  state directory on the root volume
func vtpmConfigFromCmdline(args map[string]string) (vtpmConfig, error) {
	var cfg vtpmConfig
	switch strings.ToLower(args["ginit.vtpm"]) {
	case "", "0", "false", "no":
		return cfg, nil
	case "1", "true", "yes":
		cfg.enabled = true
		cfg.state = defaultVTPMState
		if s, ok := args["ginit.vtpm_state"]; ok {
			cfg.state = s
		}
	case "ephemeral":
		cfg.enabled = true
		return cfg, nil
	default:
		return cfg, fmt.Errorf("invalid ginit.vtpm %q", args["ginit.vtpm"])
	}
	if !path.IsAbs(cfg.state) || path.Clean(cfg.state) == "/" || strings.ContainsRune(cfg.state, 0) {
		return vtpmConfig{}, fmt.Errorf("ginit.vtpm_state must be an absolute directory below /, got %q", cfg.state)
	}
	for _, part := range strings.Split(cfg.state, "/") {
		if part == ".." {
			return vtpmConfig{}, fmt.Errorf("ginit.vtpm_state must not contain .., got %q", cfg.state)
		}
	}
	cfg.state = path.Clean(cfg.state)
	return cfg, nil
}

// startVTPM launches the vTPM when the kernel command line asks for one.
// Failures are logged and the guest boots without a TPM.
func startVTPM(args map[string]string, rootMounted bool) {
	cfg, err := vtpmConfigFromCmdline(args)
	if err != nil {
		slog.Error(fmt.Sprintf("vTPM: %v", err))
		return
	}
	if !cfg.enabled {
		return
	}
	if cfg.state != "" && !rootMounted {
		// Without the root volume the state would silently land in the
		// initramfs and be lost, so refuse rather than hand out a TPM whose
		// keys disappear.
		slog.Error("vTPM: root volume is not mounted, not starting a persistent vTPM")
		return
	}
	num, err := launchVTPMService(cfg)
	if err != nil {
		slog.Error(fmt.Sprintf("vTPM: %v", err))
		return
	}
	slog.Info(fmt.Sprintf("vTPM available as /dev/tpm%d and /dev/tpmrm%d", num, num))
}

// launchVTPMService starts the vTPM in a separate process that stays in
// init's PID and mount namespaces, out of reach of the guest's PID
// namespace. It returns once the kernel has registered /dev/tpmN.
func launchVTPMService(cfg vtpmConfig) (int, error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return 0, fmt.Errorf("create vTPM readiness pipe: %w", err)
	}
	defer reader.Close()
	defer writer.Close()
	cmd := exec.Command("/proc/self/exe")
	cmd.Env = append(os.Environ(), vtpmServiceEnv+"=1", vtpmStateEnv+"="+cfg.state)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.ExtraFiles = []*os.File{writer}
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("start vTPM service: %w", err)
	}
	writer.Close()
	fail := func(err error) (int, error) {
		cmd.Process.Kill()
		cmd.Wait()
		return 0, err
	}
	if err := reader.SetReadDeadline(time.Now().Add(vtpmReadyTimeout)); err != nil {
		return fail(fmt.Errorf("set vTPM readiness deadline: %w", err))
	}
	line, err := bufio.NewReader(io.LimitReader(reader, 16)).ReadString('\n')
	if err != nil {
		return fail(fmt.Errorf("wait for vTPM service: %w", err))
	}
	num, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		return fail(fmt.Errorf("invalid vTPM readiness %q", line))
	}
	go func() {
		err := cmd.Wait()
		slog.Error(fmt.Sprintf("vTPM service exited: %v", err))
	}()
	return num, nil
}

// runVTPMService is the body of the vTPM service process.
func runVTPMService() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return fmt.Errorf("disable core dumps: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("disable dumping: %w", err)
	}
	// Keep seeds and keys out of guest-controlled swap.
	if err := unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE | unix.MCL_ONFAULT); err != nil {
		slog.Warn(fmt.Sprintf("vTPM: lock memory: %v", err))
	}
	var store vtpm.Store = &vtpm.MemoryStore{}
	if state := os.Getenv(vtpmStateEnv); state != "" {
		dir, err := vtpm.OpenDirStore(vtpmRoot, state)
		if err != nil {
			return err
		}
		defer dir.Close()
		store = dir
	}
	tpm, err := vtpm.New(vtpm.Options{Store: store})
	if err != nil {
		return fmt.Errorf("load TPM state: %w", err)
	}
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, syscall.SIGTERM, syscall.SIGINT)
	dev, num, err := vtpm.NewProxyDevice("/dev/vtpmx")
	if err != nil {
		return fmt.Errorf("create vTPM device: %w", err)
	}
	// The kernel registers the chip by sending commands to the new device,
	// so serve before waiting for the device nodes.
	done := make(chan error, 1)
	go func() { done <- vtpm.Serve(dev, tpm) }()
	if err := waitForTPMDevice(num, done); err != nil {
		return err
	}
	ready := os.NewFile(3, "vtpm-ready")
	if _, err := fmt.Fprintf(ready, "%d\n", num); err != nil {
		return fmt.Errorf("report vTPM readiness: %w", err)
	}
	ready.Close()
	select {
	case err := <-done:
		if err == nil {
			err = errors.New("device closed")
		}
		return err
	case <-sigc:
		return tpm.Flush()
	}
}

func waitForTPMDevice(num uint32, done <-chan error) error {
	node := fmt.Sprintf("/dev/tpmrm%d", num)
	deadline := time.Now().Add(vtpmReadyTimeout - time.Second)
	for {
		if _, err := os.Stat(node); err == nil {
			return nil
		}
		select {
		case err := <-done:
			return fmt.Errorf("vTPM device closed during registration: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %s", node)
		}
	}
}
