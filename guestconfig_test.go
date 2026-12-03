package main

import (
	"errors"
	"io"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDecodeGuestConfig(t *testing.T) {
	cfg, err := decodeGuestConfig(strings.NewReader(`{"version":1,"hostname":"web","future":true,
		"network":{"interfaces":[{"name":"eth0"},{"mac":"02:00:00:00:00:01","mode":"static","addresses":["10.0.0.5/24"]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Hostname != "web" || cfg.Network.Interfaces[0].Mode != "dhcp" || !cfg.hasTypedNetwork() {
		t.Fatalf("decoded %+v", cfg)
	}
	for name, doc := range map[string]string{
		"version":  `{"version":2}`,
		"mode":     `{"network":{"interfaces":[{"name":"eth0","mode":"bridge"}]}}`,
		"selector": `{"network":{"interfaces":[{"mode":"dhcp"}]}}`,
		"json":     `{`,
		"oversize": `{"hostname":"` + strings.Repeat("a", guestConfigMaxBytes) + `"}`,
	} {
		if _, err := decodeGuestConfig(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: accepted %.40s", name, doc)
		}
	}
}

func TestFetchGuestConfig(t *testing.T) {
	noSleep := func(time.Duration) {}
	if cfg, err := fetchGuestConfig("", nil, noSleep); cfg != nil || err != nil {
		t.Fatalf("empty port = %v, %v", cfg, err)
	}
	if _, err := fetchGuestConfig("nope", nil, noSleep); err == nil {
		t.Fatal("accepted an invalid port")
	}
	calls := 0
	dial := func(port uint32) (io.ReadCloser, error) {
		calls++
		if port != 1026 {
			t.Fatalf("port = %d", port)
		}
		if calls < 3 {
			return nil, syscall.ECONNRESET
		}
		return io.NopCloser(strings.NewReader(`{"hostname":"web"}` + "\n")), nil
	}
	cfg, err := fetchGuestConfig("1026", dial, noSleep)
	if err != nil || cfg.Hostname != "web" || calls != 3 {
		t.Fatalf("fetch = %+v, %v after %d calls", cfg, err, calls)
	}
	calls = 0
	bad := func(uint32) (io.ReadCloser, error) {
		calls++
		return io.NopCloser(strings.NewReader(`{"version":9}`)), nil
	}
	if _, err := fetchGuestConfig("1026", bad, noSleep); err == nil || calls != 1 {
		t.Fatalf("decode error retried: calls=%d err=%v", calls, err)
	}
	calls = 0
	down := func(uint32) (io.ReadCloser, error) { calls++; return nil, errors.New("down") }
	if _, err := fetchGuestConfig("1026", down, noSleep); err == nil || calls != guestConfigAttempts {
		t.Fatalf("unreachable host: calls=%d err=%v", calls, err)
	}
}

func TestApplyGuestConfig(t *testing.T) {
	args := map[string]string{"hostname": "cmdline", "dns": "9.9.9.9", "ginit.log_port": "1025", "shirudo": "false"}
	applyGuestConfig(args, &GuestConfig{
		Hostname: "typed", Root: "/dev/vdb",
		Params:  map[string]string{"shirudo": "true", "hostname": "param", "ginit.log_port": "1"},
		Network: &GuestNetwork{Nameservers: []string{"1.1.1.1"}},
	})
	want := map[string]string{"hostname": "typed", "dns": "1.1.1.1", "ginit.log_port": "1025", "shirudo": "true", "newroot": "/dev/vdb"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("args = %v, want %v", args, want)
	}
}

func TestEntrypointCandidates(t *testing.T) {
	for _, tc := range []struct {
		name string
		args map[string]string
		cfg  *GuestConfig
		want [][]string
	}{
		{"cmdline only", map[string]string{"entrypoint": `/bin/sh -c "echo hi"`}, nil, [][]string{{"/bin/sh", "-c", "echo hi"}}},
		{"cmdline fallbacks", map[string]string{"entrypoint": "/sbin/init", "ginit.entrypoints": "/init, /sbin/init,relative,/bin/sh"}, nil,
			[][]string{{"/sbin/init"}, {"/init"}, {"/bin/sh"}}},
		{"typed replaces cmdline", map[string]string{"entrypoint": "/old", "ginit.entrypoints": "/cmdline-fallback"},
			&GuestConfig{Entrypoint: []string{"/sbin/init", "--x"}, Entrypoints: [][]string{{"/init"}, {}}},
			[][]string{{"/sbin/init", "--x"}, {"/init"}}},
		{"typed fallbacks only", map[string]string{"entrypoint": "/cmdline"}, &GuestConfig{Entrypoints: [][]string{{"/init"}}},
			[][]string{{"/cmdline"}, {"/init"}}},
		{"none", map[string]string{}, nil, [][]string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := entrypointCandidates(tc.args, tc.cfg); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("candidates = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestChrootEntrypoints(t *testing.T) {
	encoded, err := encodeEntrypoints([][]string{{"/sbin/init"}, {"/bin/sh", "-c", "a b"}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := chrootEntrypoints(encoded, "/ignored")
	if err != nil || !reflect.DeepEqual(got, [][]string{{"/sbin/init"}, {"/bin/sh", "-c", "a b"}}) {
		t.Fatalf("chrootEntrypoints = %q, %v", got, err)
	}
	got, err = chrootEntrypoints("", `/bin/sh -c "x y"`)
	if err != nil || !reflect.DeepEqual(got, [][]string{{"/bin/sh", "-c", "x y"}}) {
		t.Fatalf("legacy = %q, %v", got, err)
	}
	for _, env := range [][2]string{{"", ""}, {"[]", ""}, {"[[]]", ""}, {"{", ""}} {
		if _, err := chrootEntrypoints(env[0], env[1]); err == nil {
			t.Errorf("accepted %q/%q", env[0], env[1])
		}
	}
}

func TestExecFirst(t *testing.T) {
	var tried []string
	execve := func(path string, argv, env []string) error {
		tried = append(tried, path)
		switch path {
		case "/sbin/init":
			return syscall.ENOENT
		case "/init":
			return syscall.EACCES
		}
		return nil // exec replaced the process
	}
	if err := execFirst([][]string{{"/sbin/init"}, {"/init"}, {"/bin/sh"}, {"/never"}}, nil, execve); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(tried, []string{"/sbin/init", "/init", "/bin/sh"}) {
		t.Fatalf("tried %q", tried)
	}
	err := execFirst([][]string{{"/a"}, {"/b"}}, nil, func(string, []string, []string) error { return syscall.ENOENT })
	if err == nil || !errors.Is(err, syscall.ENOENT) || !strings.Contains(err.Error(), "/a") || !strings.Contains(err.Error(), "/b") {
		t.Fatalf("all failed error = %v", err)
	}
}
