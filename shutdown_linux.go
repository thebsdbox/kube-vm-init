package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/thebsdbox/ginit/pkg/realm"
	"golang.org/x/sys/unix"
)

const (
	shutdownTimeoutCmdline = "ginit.shutdown_timeout"
	defaultShutdownTimeout = 30 * time.Second
	// processTermGrace bounds how long helpers get to exit after SIGTERM.
	processTermGrace = 5 * time.Second
	// processKillGrace bounds the wait for SIGKILLed processes to go away.
	processKillGrace = 2 * time.Second
	// shutdownFinalGrace is how long the final sync may run past the
	// deadline before the watchdog restarts the machine regardless.
	shutdownFinalGrace = 10 * time.Second
	// glibcSIGRTMIN is SIGRTMIN as seen by glibc programs such as systemd.
	glibcSIGRTMIN = 34
	pfKthread     = 0x00200000
)

type shutdownAction int

const (
	actionReboot shutdownAction = iota
	actionPowerOff
	actionHalt
)

func (a shutdownAction) String() string {
	switch a {
	case actionPowerOff:
		return "poweroff"
	case actionHalt:
		return "halt"
	default:
		return "reboot"
	}
}

// finish asks the kernel to carry out the action. It only returns if the
// reboot system call failed and the rescue shell exited.
//
// The VMM exposes no power controller (no ACPI), so a kernel power off or halt
// leaves every vCPU spinning in HLT and the VM never stops. A restart with
// reboot=t triple-faults instead, which the VMM treats as the VM exiting, so
// all actions end that way.
func (a shutdownAction) finish() {
	realm.Reboot()
}

// shutdownTimeoutFromCmdline reads ginit.shutdown_timeout, given as seconds
// or a Go duration such as "1m30s".
func shutdownTimeoutFromCmdline(args map[string]string) time.Duration {
	value := args[shutdownTimeoutCmdline]
	if value == "" {
		return defaultShutdownTimeout
	}
	timeout, err := parseShutdownTimeout(value)
	if err != nil {
		slog.Warn("Ignoring invalid shutdown timeout", "value", value, "error", err, "default", defaultShutdownTimeout)
		return defaultShutdownTimeout
	}
	return timeout
}

func parseShutdownTimeout(value string) (time.Duration, error) {
	var timeout time.Duration
	if seconds, err := strconv.Atoi(value); err == nil {
		timeout = time.Duration(seconds) * time.Second
	} else if timeout, err = time.ParseDuration(value); err != nil {
		return 0, err
	}
	if timeout <= 0 {
		return 0, fmt.Errorf("%s must be positive", shutdownTimeoutCmdline)
	}
	return timeout, nil
}

// signalAction maps signals sent to init onto shutdown requests. The kernel
// sends SIGINT for Ctrl-Alt-Del. SIGUSR1 is left to the DHCP client, which
// rebinds its lease on it.
func signalAction(sig os.Signal) (shutdownAction, bool) {
	switch sig {
	case syscall.SIGTERM, syscall.SIGINT:
		return actionReboot, true
	case syscall.SIGUSR2, syscall.SIGPWR:
		return actionPowerOff, true
	}
	return actionReboot, false
}

// guestExitAction reports the shutdown the guest asked for. reboot(2) in a
// child PID namespace kills the namespace init with SIGHUP to restart and
// SIGINT to power off or halt; any other exit was not a shutdown request.
func guestExitAction(state *os.ProcessState) (shutdownAction, bool) {
	if state == nil {
		return actionReboot, false
	}
	status, ok := state.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() {
		return actionReboot, false
	}
	switch status.Signal() {
	case syscall.SIGHUP:
		return actionReboot, true
	case syscall.SIGINT:
		return actionPowerOff, true
	}
	return actionReboot, false
}

// guestStopSignal picks the signal asking the guest init to shut down.
// systemd re-executes itself on SIGTERM, so it gets the signal that starts
// the matching shutdown target instead.
func guestStopSignal(comm string, action shutdownAction) syscall.Signal {
	if comm != "systemd" {
		return syscall.SIGTERM
	}
	switch action {
	case actionPowerOff:
		return syscall.Signal(glibcSIGRTMIN + 4)
	case actionHalt:
		return syscall.Signal(glibcSIGRTMIN + 3)
	default:
		return syscall.Signal(glibcSIGRTMIN + 5)
	}
}

// safeShutdown stops the guest and helper processes, flushes and releases
// the disks, then performs the action. Every step is bounded by timeout and
// a watchdog forces the action if the kernel stops making progress.
// guest and guestDone describe the guest init; guest may be nil.
func safeShutdown(action shutdownAction, timeout time.Duration, guest *os.Process, guestDone <-chan struct{}) {
	start := time.Now()
	deadline := start.Add(timeout)
	slog.Info("Shutting down", "action", action, "timeout", timeout)
	time.AfterFunc(timeout+shutdownFinalGrace, func() {
		slog.Error("Shutdown did not finish in time, forcing it", "action", action)
		action.finish()
	})

	if guest != nil && !closed(guestDone) {
		stopGuest(guest, guestDone, action, start.Add(timeout*2/3), deadline)
	}
	terminateProcesses(deadline)
	slog.Info("Syncing filesystems")
	unix.Sync()
	releaseFilesystems(deadline)
	unix.Sync()
	slog.Info("Shutdown complete", "action", action, "elapsed", time.Since(start).Round(time.Millisecond))
	action.finish()
}

func closed(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

func waitUntil(done <-chan struct{}, until time.Time) bool {
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// stopGuest asks the guest init to shut down and kills its PID namespace if
// it is still running at graceDeadline. The kernel only reports the
// namespace init as exited once every process in the namespace is gone.
func stopGuest(guest *os.Process, done <-chan struct{}, action shutdownAction, graceDeadline, deadline time.Time) {
	comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", guest.Pid))
	sig := guestStopSignal(strings.TrimSpace(string(comm)), action)
	// A namespace init only receives signals it handles; anything else is
	// dropped, so waiting for it would only burn the timeout.
	if caught, err := signalCaught(guest.Pid, sig); err == nil && !caught {
		sig = syscall.SIGKILL
	}
	slog.Info("Stopping guest", "pid", guest.Pid, "signal", sig)
	if err := guest.Signal(sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
		slog.Warn("Could not signal guest", "error", err)
	}
	if waitUntil(done, graceDeadline) {
		return
	}
	slog.Warn("Guest did not stop in time, killing it", "pid", guest.Pid)
	if err := guest.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		slog.Warn("Could not kill guest", "error", err)
	}
	if !waitUntil(done, deadline) {
		slog.Error("Guest is still running at the shutdown deadline", "pid", guest.Pid)
	}
}

func signalCaught(pid int, sig syscall.Signal) (bool, error) {
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return false, err
	}
	mask, err := parseSigCgt(string(status))
	if err != nil {
		return false, err
	}
	return mask&(1<<(uint(sig)-1)) != 0, nil
}

func parseSigCgt(status string) (uint64, error) {
	for _, line := range strings.Split(status, "\n") {
		if value, ok := strings.CutPrefix(line, "SigCgt:"); ok {
			return strconv.ParseUint(strings.TrimSpace(value), 16, 64)
		}
	}
	return 0, errors.New("SigCgt not found")
}

// terminateProcesses stops everything left outside the guest, such as the
// vTPM service, which flushes its state to the root volume on SIGTERM.
func terminateProcesses(deadline time.Time) {
	if signalAndWait(syscall.SIGTERM, earliest(deadline, time.Now().Add(processTermGrace))) {
		return
	}
	signalAndWait(syscall.SIGKILL, time.Now().Add(processKillGrace))
}

// signalAndWait signals every process except init and reports whether they
// all exited by until.
func signalAndWait(sig syscall.Signal, until time.Time) bool {
	pids := remainingProcesses("/proc")
	if len(pids) == 0 {
		return true
	}
	slog.Info("Signalling remaining processes", "signal", sig, "pids", pids)
	if err := unix.Kill(-1, sig); err != nil && !errors.Is(err, unix.ESRCH) {
		slog.Warn("Could not signal processes", "signal", sig, "error", err)
	}
	for {
		pids = remainingProcesses("/proc")
		if len(pids) == 0 {
			return true
		}
		if time.Now().After(until) {
			slog.Warn("Processes still running", "signal", sig, "pids", pids)
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func earliest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// remainingProcesses lists live user-space processes other than this one.
// Zombies are skipped as they no longer hold files or mounts.
func remainingProcesses(procDir string) []int {
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return nil
	}
	self := os.Getpid()
	var pids []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == self {
			continue
		}
		stat, err := os.ReadFile(fmt.Sprintf("%s/%d/stat", procDir, pid))
		if err != nil {
			continue
		}
		state, flags, err := parseProcStat(string(stat))
		if err != nil || flags&pfKthread != 0 || state == 'Z' || state == 'X' {
			continue
		}
		pids = append(pids, pid)
	}
	return pids
}

// parseProcStat returns the state and flags fields of /proc/<pid>/stat.
func parseProcStat(stat string) (byte, uint64, error) {
	end := strings.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, 0, errors.New("malformed stat")
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 7 || fields[0] == "" {
		return 0, 0, errors.New("malformed stat")
	}
	flags, err := strconv.ParseUint(fields[6], 10, 64)
	if err != nil {
		return 0, 0, err
	}
	return fields[0][0], flags, nil
}

type mountEntry struct {
	point    string
	fstype   string
	block    bool
	readOnly bool
}

func parseMountinfo(r io.Reader) ([]mountEntry, error) {
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	var mounts []mountEntry
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), " - ", 2)
		if len(parts) != 2 {
			continue
		}
		fields, fs := strings.Fields(parts[0]), strings.Fields(parts[1])
		if len(fields) < 5 || len(fs) < 2 {
			continue
		}
		major, _, _ := strings.Cut(fields[2], ":")
		superOpts := ","
		if len(fs) > 2 {
			superOpts += fs[2] + ","
		}
		mounts = append(mounts, mountEntry{
			point:    unescape.Replace(fields[4]),
			fstype:   fs[0],
			block:    major != "0" || strings.HasPrefix(fs[1], "/dev/"),
			readOnly: strings.Contains(superOpts, ",ro,"),
		})
	}
	return mounts, sc.Err()
}

// teardownOrder selects the mounts to release: those backed by a block
// device and anything stacked beneath them, deepest first. The initramfs
// root and its /dev, /proc and /sys stay until the machine goes down.
func teardownOrder(mounts []mountEntry) []mountEntry {
	keep := func(point string) bool {
		if point == "/" {
			return true
		}
		for _, dir := range []string{"/dev", "/proc", "/sys"} {
			if point == dir || strings.HasPrefix(point, dir+"/") {
				return true
			}
		}
		return false
	}
	var blockPoints []string
	for _, m := range mounts {
		if m.block && !keep(m.point) {
			blockPoints = append(blockPoints, m.point)
		}
	}
	under := func(point string) bool {
		for _, parent := range blockPoints {
			if point == parent || strings.HasPrefix(point, parent+"/") {
				return true
			}
		}
		return false
	}
	var order []mountEntry
	// Later mounts sit on top of earlier ones, so walk backwards.
	for i := len(mounts) - 1; i >= 0; i-- {
		if m := mounts[i]; !keep(m.point) && (m.block || under(m.point)) {
			order = append(order, m)
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		return strings.Count(order[i].point, "/") > strings.Count(order[j].point, "/")
	})
	return order
}

// releaseFilesystems remounts block-backed filesystems read-only, which
// commits their journals even if another reference keeps the superblock
// alive, then unmounts them, retrying busy mounts until the deadline.
func releaseFilesystems(deadline time.Time) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		slog.Error("Could not read mounts", "error", err)
		return
	}
	mounts, err := parseMountinfo(f)
	f.Close()
	if err != nil {
		slog.Error("Could not parse mounts", "error", err)
		return
	}
	order := teardownOrder(mounts)
	remountReadOnly(order, false)
	pending := order
	for {
		var busy []mountEntry
		for _, m := range pending {
			err := unix.Unmount(m.point, 0)
			switch {
			case err == nil:
				slog.Info("Unmounted", "path", m.point, "type", m.fstype)
			case errors.Is(err, unix.EINVAL), errors.Is(err, unix.ENOENT):
				// Already gone, for example together with a parent.
			case errors.Is(err, unix.EBUSY):
				busy = append(busy, m)
			default:
				slog.Warn("Could not unmount", "path", m.point, "error", err)
			}
		}
		if len(busy) == 0 {
			return
		}
		if time.Now().After(deadline) {
			for _, m := range busy {
				slog.Warn("Mount still busy at the shutdown deadline", "path", m.point)
			}
			remountReadOnly(busy, true)
			return
		}
		pending = busy
		time.Sleep(100 * time.Millisecond)
	}
}

func remountReadOnly(mounts []mountEntry, report bool) {
	for _, m := range mounts {
		if !m.block || m.readOnly {
			continue
		}
		err := unix.Mount("", m.point, "", unix.MS_REMOUNT|unix.MS_RDONLY, "")
		switch {
		case err == nil:
			slog.Info("Remounted read-only", "path", m.point)
		case report:
			slog.Error("Could not remount read-only", "path", m.point, "error", err)
		default:
			slog.Debug("Could not remount read-only yet", "path", m.point, "error", err)
		}
	}
}
