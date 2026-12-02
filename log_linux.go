//go:build linux

package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	// logPortCmdline is the kernel command line key kube-vm sets when it
	// collects init logs over vsock.
	logPortCmdline = "ginit.log_port"
	// logPortEnv passes the log port to the chroot stage and vsock service.
	logPortEnv = "GINIT_LOG_PORT"
	// vsockLogLevel is the lowest level forwarded to the host.
	vsockLogLevel = slog.LevelDebug
	// maxPendingLogs bounds records kept while the port is unknown or the
	// host cannot be reached.
	maxPendingLogs = 64
	// maxLogRecord keeps records within the host's per-line limit.
	maxLogRecord    = 8 << 10
	maxLogValue     = 2 << 10
	logWriteTimeout = 2 * time.Second
	logRetryDelay   = 5 * time.Second
)

// hostLog sends init log records to the host. It is nil-safe until
// setupLogging runs.
var hostLog *vsockLogWriter

// setupLogging routes all init logs exclusively to the host over vsock.
// Re-executed stages receive the port through GINIT_LOG_PORT. PID 1 learns
// it from the kernel command
// line once /proc is mounted, so its earlier records are held (bounded) until
// configureHostLog is called.
func setupLogging(stage string) {
	hostLog = newVSockLogWriter(dialHostLog)
	slog.SetDefault(newInitLogger(stage, hostLog))
	if port, ok := os.LookupEnv(logPortEnv); ok {
		configureHostLog(port)
	} else if stage != "init" {
		hostLog.disable()
	}
}

// newInitLogger writes every record of Debug and above, tagged with stage,
// as JSON lines to host. There is no console logging sink.
func newInitLogger(stage string, host io.Writer) *slog.Logger {
	vsock := slog.NewJSONHandler(host, &slog.HandlerOptions{
		Level:       vsockLogLevel,
		ReplaceAttr: truncateLogValue,
	}).WithAttrs([]slog.Attr{slog.String("stage", stage)})
	return slog.New(vsock)
}

// truncateLogValue keeps long strings from pushing a record past the host's
// line limit, which would otherwise split its JSON.
func truncateLogValue(_ []string, a slog.Attr) slog.Attr {
	if a.Value.Kind() != slog.KindString {
		return a
	}
	v := a.Value.String()
	if len(v) <= maxLogValue {
		return a
	}
	cut := maxLogValue
	for cut > 0 && !utf8.RuneStart(v[cut]) {
		cut--
	}
	return slog.String(a.Key, v[:cut]+"...")
}

// configureHostLog enables host logging on port, or disables it when port is
// empty or invalid. Pending records are flushed on success.
func configureHostLog(port string) {
	if hostLog == nil {
		return
	}
	if port == "" {
		hostLog.disable()
		return
	}
	n, err := strconv.ParseUint(port, 10, 32)
	if err != nil || n == 0 || n == unix.VMADDR_PORT_ANY {
		hostLog.disable()
		slog.Error(fmt.Sprintf("invalid %s %q", logPortCmdline, port))
		return
	}
	hostLog.configure(uint32(n))
}

// hostLogPort returns the configured port for child process environments.
func hostLogPort() string {
	if hostLog == nil {
		return ""
	}
	if port := hostLog.port(); port != 0 {
		return strconv.FormatUint(uint64(port), 10)
	}
	return ""
}

type logDialer func(port uint32) (io.WriteCloser, error)

// vsockLogWriter is a best-effort, lazily connected stream to the host. Each
// Write is one complete JSON record from slog. Writes never fail, so init
// can continue when the host is unreachable.
type vsockLogWriter struct {
	mu       sync.Mutex
	dial     logDialer
	hostPort uint32
	disabled bool
	conn     io.WriteCloser
	pending  [][]byte
	retryAt  time.Time
	now      func() time.Time
}

func newVSockLogWriter(dial logDialer) *vsockLogWriter {
	return &vsockLogWriter{dial: dial, now: time.Now}
}

func (w *vsockLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.disabled {
		return len(p), nil
	}
	record := append([]byte(nil), p...)
	if len(record) > maxLogRecord {
		record = append(record[:maxLogRecord-1], '\n')
	}
	if len(w.pending) == maxPendingLogs {
		w.pending = append(w.pending[:0], w.pending[1:]...)
	}
	w.pending = append(w.pending, record)
	w.flushLocked()
	return len(p), nil
}

func (w *vsockLogWriter) configure(port uint32) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.conn != nil {
		w.conn.Close()
		w.conn = nil
	}
	w.hostPort, w.disabled, w.retryAt = port, false, time.Time{}
	w.flushLocked()
}

func (w *vsockLogWriter) disable() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.conn != nil {
		w.conn.Close()
		w.conn = nil
	}
	w.hostPort, w.disabled, w.pending = 0, true, nil
}

func (w *vsockLogWriter) port() uint32 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.hostPort
}

func (w *vsockLogWriter) flushLocked() {
	if w.hostPort == 0 || len(w.pending) == 0 {
		return
	}
	if w.conn == nil {
		if w.now().Before(w.retryAt) {
			return
		}
		conn, err := w.dial(w.hostPort)
		if err != nil {
			w.retryAt = w.now().Add(logRetryDelay)
			return
		}
		w.conn = conn
	}
	for len(w.pending) > 0 {
		if _, err := w.conn.Write(w.pending[0]); err != nil {
			w.conn.Close()
			w.conn = nil
			w.retryAt = w.now().Add(logRetryDelay)
			return
		}
		w.pending[0] = nil
		w.pending = w.pending[1:]
	}
	w.pending = nil
}

// dialHostLog connects to the host (CID 2). The socket is close-on-exec so
// guest entrypoints never inherit it, and writes time out so a stalled host
// cannot block init.
func dialHostLog(port uint32) (io.WriteCloser, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	timeout := unix.NsecToTimeval(logWriteTimeout.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &timeout); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if err := unix.Connect(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_HOST, Port: port}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	// Init never reads from the host; a full receive buffer must not
	// stall the stream.
	_ = unix.Shutdown(fd, unix.SHUT_RD)
	return &vsockStream{fd: fd}, nil
}

type vsockStream struct{ fd int }

func (s *vsockStream) Write(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		n, err := unix.Write(s.fd, p[written:])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return written, err
		}
		written += n
	}
	return written, nil
}

func (s *vsockStream) Close() error { return unix.Close(s.fd) }
