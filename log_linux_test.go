//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

type fakeLogConn struct {
	buf    *bytes.Buffer
	fail   bool
	closed bool
}

func (c *fakeLogConn) Write(p []byte) (int, error) {
	if c.fail {
		return 0, errors.New("broken")
	}
	return c.buf.Write(p)
}

func (c *fakeLogConn) Close() error { c.closed = true; return nil }

type fakeLogHost struct {
	received bytes.Buffer
	dials    []uint32
	dialErr  error
	conns    []*fakeLogConn
}

func (h *fakeLogHost) dial(port uint32) (io.WriteCloser, error) {
	h.dials = append(h.dials, port)
	if h.dialErr != nil {
		return nil, h.dialErr
	}
	c := &fakeLogConn{buf: &h.received}
	h.conns = append(h.conns, c)
	return c, nil
}

func TestVSockLogWriterHoldsRecordsUntilConfigured(t *testing.T) {
	host := &fakeLogHost{}
	w := newVSockLogWriter(host.dial)
	for i := 0; i < maxPendingLogs+3; i++ {
		fmt.Fprintf(w, "%d\n", i)
	}
	if len(host.dials) != 0 {
		t.Fatalf("dialed before a port was configured: %v", host.dials)
	}
	w.configure(1025)
	lines := strings.Split(strings.TrimSpace(host.received.String()), "\n")
	if len(lines) != maxPendingLogs || lines[0] != "3" || lines[len(lines)-1] != fmt.Sprint(maxPendingLogs+2) {
		t.Fatalf("flushed %d lines %q..%q, want the newest %d in order", len(lines), lines[0], lines[len(lines)-1], maxPendingLogs)
	}
	if len(host.dials) != 1 || host.dials[0] != 1025 {
		t.Fatalf("dials = %v, want [1025]", host.dials)
	}
	fmt.Fprintln(w, "later")
	if !strings.HasSuffix(host.received.String(), "later\n") || len(host.dials) != 1 {
		t.Fatalf("later record not sent on the existing stream: %q dials=%v", host.received.String(), host.dials)
	}
}

func TestVSockLogWriterDisableDropsRecords(t *testing.T) {
	host := &fakeLogHost{}
	w := newVSockLogWriter(host.dial)
	fmt.Fprintln(w, "early")
	w.disable()
	if n, err := fmt.Fprintln(w, "after"); err != nil || n != len("after\n") {
		t.Fatalf("Write after disable = %d, %v", n, err)
	}
	if len(host.dials) != 0 || host.received.Len() != 0 || len(w.pending) != 0 {
		t.Fatalf("disabled writer kept or sent records: dials=%v received=%q pending=%d", host.dials, host.received.String(), len(w.pending))
	}
}

func TestVSockLogWriterRetriesAfterFailures(t *testing.T) {
	now := time.Unix(100, 0)
	host := &fakeLogHost{dialErr: errors.New("no host")}
	w := newVSockLogWriter(host.dial)
	w.now = func() time.Time { return now }
	w.configure(1025)
	if n, err := fmt.Fprintln(w, "one"); err != nil || n != 4 {
		t.Fatalf("Write with unreachable host = %d, %v; want success", n, err)
	}
	fmt.Fprintln(w, "two")
	if len(host.dials) != 1 {
		t.Fatalf("dialed %d times inside the retry delay, want 1", len(host.dials))
	}
	host.dialErr = nil
	now = now.Add(logRetryDelay)
	fmt.Fprintln(w, "three")
	if got := host.received.String(); got != "one\ntwo\nthree\n" {
		t.Fatalf("received %q after reconnect", got)
	}

	host.conns[0].fail = true
	fmt.Fprintln(w, "four")
	if !host.conns[0].closed || w.conn != nil {
		t.Fatal("failed stream was not closed")
	}
	now = now.Add(logRetryDelay)
	fmt.Fprintln(w, "five")
	if got := host.received.String(); got != "one\ntwo\nthree\nfour\nfive\n" || len(host.conns) != 2 {
		t.Fatalf("received %q over %d streams after write failure", got, len(host.conns))
	}
}

func TestVSockLogWriterBoundsRecords(t *testing.T) {
	host := &fakeLogHost{}
	w := newVSockLogWriter(host.dial)
	w.configure(1025)
	big := strings.Repeat("x", maxLogRecord*2) + "\n"
	if n, err := io.WriteString(w, big); err != nil || n != len(big) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if got := host.received.Len(); got != maxLogRecord || !strings.HasSuffix(host.received.String(), "\n") {
		t.Fatalf("sent %d bytes, want %d ending in a newline", got, maxLogRecord)
	}
}

func TestInitLoggerForwardsAllLevelsAsJSON(t *testing.T) {
	host := &fakeLogHost{}
	w := newVSockLogWriter(host.dial)
	logger := newInitLogger("chroot", w)
	logger.Debug("debugging", "detail", "mount options")
	logger.Info("starting", "disk", "/dev/vda")
	logger.Warn("retrying", "attempt", 2)
	logger.Error("mount failed", "error", "no such device")
	if host.received.Len() != 0 {
		t.Fatal("logs sent before port configuration")
	}
	w.configure(1025)

	hostLines := strings.Split(strings.TrimSpace(host.received.String()), "\n")
	want := []struct {
		level, msg, key string
		value           any
	}{
		{"DEBUG", "debugging", "detail", "mount options"},
		{"INFO", "starting", "disk", "/dev/vda"},
		{"WARN", "retrying", "attempt", float64(2)},
		{"ERROR", "mount failed", "error", "no such device"},
	}
	if len(hostLines) != len(want) {
		t.Fatalf("host received %q, want all four levels", host.received.String())
	}
	for i, line := range hostLines {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
		expected := want[i]
		if record["level"] != expected.level || record["msg"] != expected.msg || record[expected.key] != expected.value || record["stage"] != "chroot" || record["time"] == nil {
			t.Fatalf("host record %d = %v", i, record)
		}
	}
}

func TestTruncateLogValueKeepsJSONValid(t *testing.T) {
	var host bytes.Buffer
	logger := newInitLogger("init", &host)
	logger.Error(strings.Repeat("é", maxLogValue))
	var record map[string]string
	if err := json.Unmarshal(host.Bytes(), &record); err != nil {
		t.Fatalf("truncated record is not JSON: %v", err)
	}
	msg := record["msg"]
	if len(msg) > maxLogValue+3 || !strings.HasSuffix(msg, "...") || !utf8.ValidString(msg) {
		t.Fatalf("msg has %d bytes, valid UTF-8 %v", len(msg), utf8.ValidString(msg))
	}
}

func TestInitLoggerPreservesGroups(t *testing.T) {
	var buf bytes.Buffer
	logger := newInitLogger("init", &buf)
	logger.WithGroup("g").With("a", 1).Warn("hello", "b", "two words", slog.Group("n", "c", ""))
	var record struct {
		Stage string `json:"stage"`
		G     struct {
			A int               `json:"a"`
			B string            `json:"b"`
			N map[string]string `json:"n"`
		} `json:"g"`
	}
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	if record.Stage != "init" || record.G.A != 1 || record.G.B != "two words" || record.G.N["c"] != "" || len(record.G.N) != 1 {
		t.Fatalf("host record = %s", buf.String())
	}
}

func TestInitLoggerRoutesStandardLogToHost(t *testing.T) {
	saved, output, flags, prefix := slog.Default(), log.Writer(), log.Flags(), log.Prefix()
	t.Cleanup(func() {
		slog.SetDefault(saved)
		log.SetOutput(output)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	})
	var console, host bytes.Buffer
	log.SetOutput(&console)
	log.SetPrefix("")
	slog.SetDefault(newInitLogger("init", &host))
	log.Print("dependency diagnostic")
	if console.Len() != 0 {
		t.Fatalf("standard log wrote to console: %q", console.String())
	}
	var record map[string]any
	if err := json.Unmarshal(host.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	if record["msg"] != "dependency diagnostic" || record["stage"] != "init" {
		t.Fatalf("host record = %v", record)
	}
}

func TestConfigureHostLogRejectsInvalidPorts(t *testing.T) {
	saved, savedDefault := hostLog, slog.Default()
	t.Cleanup(func() { hostLog = saved; slog.SetDefault(savedDefault) })
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, port := range []string{"", "0", "abc", "-1", "4294967295", "4294967296"} {
		host := &fakeLogHost{}
		hostLog = newVSockLogWriter(host.dial)
		configureHostLog(port)
		if hostLog.port() != 0 || !hostLog.disabled {
			t.Fatalf("configureHostLog(%q) enabled port %d", port, hostLog.port())
		}
	}
	hostLog = newVSockLogWriter((&fakeLogHost{}).dial)
	configureHostLog("1025")
	if hostLogPort() != "1025" {
		t.Fatalf("hostLogPort() = %q", hostLogPort())
	}
}

func TestParseCmdLineTrimsTrailingNewline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cmdline")
	if err := os.WriteFile(path, []byte("console=hvc0 ginit.vsock_port=1024 ginit.log_port=1025\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ParseCmdLine(path)
	if err != nil {
		t.Fatal(err)
	}
	if got["ginit.vsock_port"] != "1024" || got[logPortCmdline] != "1025" {
		t.Fatalf("ParseCmdLine() = %q", got)
	}
}
