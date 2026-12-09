package main

import (
	"os"
	"os/exec"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseShutdownTimeout(t *testing.T) {
	for value, want := range map[string]time.Duration{
		"45":    45 * time.Second,
		"1m30s": 90 * time.Second,
	} {
		got, err := parseShutdownTimeout(value)
		if err != nil || got != want {
			t.Errorf("parseShutdownTimeout(%q) = %v, %v; want %v", value, got, err, want)
		}
	}
	for _, value := range []string{"0", "-5", "soon", "-1s"} {
		if _, err := parseShutdownTimeout(value); err == nil {
			t.Errorf("parseShutdownTimeout(%q) succeeded", value)
		}
	}
	if got := shutdownTimeoutFromCmdline(map[string]string{}); got != defaultShutdownTimeout {
		t.Errorf("default timeout = %v", got)
	}
	if got := shutdownTimeoutFromCmdline(map[string]string{shutdownTimeoutCmdline: "bad"}); got != defaultShutdownTimeout {
		t.Errorf("invalid timeout = %v, want default", got)
	}
}

func TestSignalAction(t *testing.T) {
	tests := map[os.Signal]shutdownAction{
		syscall.SIGTERM: actionReboot,
		syscall.SIGINT:  actionReboot,
		syscall.SIGUSR2: actionPowerOff,
		syscall.SIGPWR:  actionPowerOff,
	}
	for sig, want := range tests {
		if got, ok := signalAction(sig); !ok || got != want {
			t.Errorf("signalAction(%v) = %v, %v; want %v", sig, got, ok, want)
		}
	}
	for _, sig := range []os.Signal{syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1} {
		if _, ok := signalAction(sig); ok {
			t.Errorf("signalAction(%v) requested a shutdown", sig)
		}
	}
}

func exitState(t *testing.T, script string) *os.ProcessState {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", script)
	_ = cmd.Run()
	if cmd.ProcessState == nil {
		t.Fatalf("%q did not run", script)
	}
	return cmd.ProcessState
}

func TestGuestExitAction(t *testing.T) {
	tests := []struct {
		script    string
		want      shutdownAction
		requested bool
	}{
		{"kill -HUP $$", actionReboot, true},
		{"kill -INT $$", actionPowerOff, true},
		{"kill -KILL $$", actionReboot, false},
		{"exit 0", actionReboot, false},
		{"exit 3", actionReboot, false},
	}
	for _, tt := range tests {
		got, requested := guestExitAction(exitState(t, tt.script))
		if got != tt.want || requested != tt.requested {
			t.Errorf("%q: got %v, %v; want %v, %v", tt.script, got, requested, tt.want, tt.requested)
		}
	}
	if _, requested := guestExitAction(nil); requested {
		t.Error("missing process state requested a shutdown")
	}
}

func TestGuestStopSignal(t *testing.T) {
	if got := guestStopSignal("nginx", actionPowerOff); got != syscall.SIGTERM {
		t.Errorf("non-systemd guest got %v", got)
	}
	for action, want := range map[shutdownAction]syscall.Signal{
		actionReboot:   39,
		actionPowerOff: 38,
		actionHalt:     37,
	} {
		if got := guestStopSignal("systemd", action); got != want {
			t.Errorf("systemd %v got %d, want %d", action, got, want)
		}
	}
}

func TestParseSigCgt(t *testing.T) {
	status := "Name:\tsystemd\nSigIgn:\t0000000000001000\nSigCgt:\t00000001000004ec\n"
	mask, err := parseSigCgt(status)
	if err != nil || mask != 0x1000004ec {
		t.Fatalf("parseSigCgt = %#x, %v", mask, err)
	}
	if _, err := parseSigCgt("Name:\tx\n"); err == nil {
		t.Error("missing SigCgt accepted")
	}
}

func TestParseProcStat(t *testing.T) {
	state, flags, err := parseProcStat("42 (odd ) name) S 1 42 42 0 -1 4194560 100 0")
	if err != nil || state != 'S' || flags != 4194560 {
		t.Fatalf("parseProcStat = %c, %d, %v", state, flags, err)
	}
	if _, flags, _ := parseProcStat("2 (kthreadd) S 0 0 0 0 -1 2129984 0"); flags&pfKthread == 0 {
		t.Error("kernel thread flag not reported")
	}
	if _, _, err := parseProcStat("garbage"); err == nil {
		t.Error("malformed stat accepted")
	}
}

func TestRemainingProcessesSkipsKernelThreadsAndZombies(t *testing.T) {
	dir := t.TempDir()
	write := func(pid, stat string) {
		if err := os.MkdirAll(dir+"/"+pid, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+"/"+pid+"/stat", []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("2", "2 (kthreadd) S 0 0 0 0 -1 2129984 0")
	write("99999990", "99999990 (vtpm) S 1 10 10 0 -1 4194560 0")
	write("99999991", "99999991 (gone) Z 1 11 11 0 -1 4194560 0")
	if err := os.Mkdir(dir+"/self", 0o755); err != nil {
		t.Fatal(err)
	}
	if got := remainingProcesses(dir); !reflect.DeepEqual(got, []int{99999990}) {
		t.Fatalf("remainingProcesses = %v, want [99999990]", got)
	}
}

const shutdownMountinfo = `1 0 0:2 / / rw - rootfs rootfs rw
20 1 0:5 / /dev rw,nosuid - devtmpfs devtmpfs rw
21 1 0:20 / /proc rw - proc proc rw
22 1 0:21 / /run rw,nosuid,nodev - tmpfs tmpfs rw
23 1 0:22 / /sys rw - sysfs sysfs rw
24 23 0:23 / /sys/fs/bpf rw - bpf bpf rw
30 1 254:1 / /mnt rw,relatime - ext4 /dev/vda1 rw
31 30 0:5 / /mnt/dev rw - devtmpfs devtmpfs rw
32 30 0:20 / /mnt/proc rw - proc proc rw
33 30 0:21 / /mnt/run rw - tmpfs tmpfs rw
34 33 253:0 / /mnt/run/shirudo/runtime ro - ext4 /dev/mapper/runtime ro
35 22 253:0 / /run/shirudo/runtime ro - ext4 /dev/mapper/runtime ro
36 1 0:40 / /var rw - tmpfs tmpfs rw
37 30 254:1 /data /mnt/my\040data rw - ext4 /dev/vda1 rw
`

func TestParseMountinfo(t *testing.T) {
	mounts, err := parseMountinfo(strings.NewReader(shutdownMountinfo))
	if err != nil {
		t.Fatal(err)
	}
	if len(mounts) != 14 {
		t.Fatalf("parsed %d mounts", len(mounts))
	}
	if m := mounts[6]; m.point != "/mnt" || !m.block || m.readOnly || m.fstype != "ext4" {
		t.Errorf("root mount = %+v", m)
	}
	if m := mounts[10]; !m.block || !m.readOnly {
		t.Errorf("verity mount = %+v", m)
	}
	if m := mounts[2]; m.block {
		t.Errorf("proc reported as block-backed: %+v", m)
	}
	if got := mounts[13].point; got != "/mnt/my data" {
		t.Errorf("escaped mount point = %q", got)
	}
}

func TestTeardownOrder(t *testing.T) {
	mounts, err := parseMountinfo(strings.NewReader(shutdownMountinfo))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range teardownOrder(mounts) {
		got = append(got, m.point)
	}
	want := []string{
		"/mnt/run/shirudo/runtime",
		"/run/shirudo/runtime",
		"/mnt/my data",
		"/mnt/run",
		"/mnt/proc",
		"/mnt/dev",
		"/mnt",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("teardownOrder = %q\nwant %q", got, want)
	}
}
