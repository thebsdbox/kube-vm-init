package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"time"
)

const (
	// configPortCmdline is the kernel command line key kube-vm sets when it
	// serves a guest configuration over vsock.
	configPortCmdline = "ginit.config_port"
	// entrypointsCmdline lists fallback programs (comma separated absolute
	// paths without arguments) tried after entrypoint= in order.
	entrypointsCmdline = "ginit.entrypoints"
	// entrypointsEnv passes the ordered candidate argument vectors to the
	// chroot stage as JSON. It takes precedence over GINIT_ENTRYPOINT.
	entrypointsEnv = "GINIT_ENTRYPOINTS"
	maxEntrypoints = 16
	// guestConfigMaxBytes bounds the document read from the host.
	guestConfigMaxBytes   = 64 << 10
	guestConfigVersion    = 1
	guestConfigAttempts   = 10
	guestConfigRetryDelay = 300 * time.Millisecond
)

// GuestConfig is the boot configuration served by kube-vm on host CID 2,
// port ginit.config_port. Unknown fields are ignored so newer hosts can add
// options without breaking older inits.
type GuestConfig struct {
	Version    int      `json:"version"`
	Hostname   string   `json:"hostname,omitempty"`
	Root       string   `json:"root,omitempty"`
	Entrypoint []string `json:"entrypoint,omitempty"`
	// Entrypoints are fallback commands tried in order when Entrypoint (or
	// the command line entrypoint=) cannot be executed.
	Entrypoints [][]string        `json:"entrypoints,omitempty"`
	Network     *GuestNetwork     `json:"network,omitempty"`
	Params      map[string]string `json:"params,omitempty"`
}

// GuestNetwork describes the guest's interfaces and resolver.
type GuestNetwork struct {
	Interfaces  []GuestInterface `json:"interfaces,omitempty"`
	Nameservers []string         `json:"nameservers,omitempty"`
	Search      []string         `json:"search,omitempty"`
}

// GuestInterface configures one link, matched by MAC when set, else name.
type GuestInterface struct {
	Name      string   `json:"name,omitempty"`
	MAC       string   `json:"mac,omitempty"`
	Mode      string   `json:"mode"`
	Addresses []string `json:"addresses,omitempty"`
	Gateway   string   `json:"gateway,omitempty"`
	MTU       int      `json:"mtu,omitempty"`
}

// decodeGuestConfig parses one bounded JSON document from the host.
func decodeGuestConfig(r io.Reader) (*GuestConfig, error) {
	data, err := io.ReadAll(io.LimitReader(r, guestConfigMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > guestConfigMaxBytes {
		return nil, fmt.Errorf("guest configuration exceeds %d bytes", guestConfigMaxBytes)
	}
	var cfg GuestConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("decode guest configuration: %w", err)
	}
	if cfg.Version > guestConfigVersion {
		return nil, fmt.Errorf("unsupported guest configuration version %d", cfg.Version)
	}
	if cfg.Network != nil {
		for i, iface := range cfg.Network.Interfaces {
			switch iface.Mode {
			case "dhcp", "static", "none":
			case "":
				cfg.Network.Interfaces[i].Mode = "dhcp"
			default:
				return nil, fmt.Errorf("interface %d: unsupported mode %q", i, iface.Mode)
			}
			if iface.Name == "" && iface.MAC == "" {
				return nil, fmt.Errorf("interface %d needs a name or mac", i)
			}
		}
	}
	return &cfg, nil
}

// configDialer opens a stream to the host's configuration service.
type configDialer func(port uint32) (io.ReadCloser, error)

// fetchGuestConfig retrieves the guest configuration when the command line
// advertises a port. It returns nil, nil when none is configured. The vsock
// transport may still be probing early in boot, so connection failures are
// retried briefly before giving up.
func fetchGuestConfig(portText string, dial configDialer, sleep func(time.Duration)) (*GuestConfig, error) {
	if portText == "" {
		return nil, nil
	}
	port, err := strconv.ParseUint(portText, 10, 32)
	if err != nil || port == 0 || port == 0xffffffff {
		return nil, fmt.Errorf("invalid %s %q", configPortCmdline, portText)
	}
	var lastErr error
	for attempt := 0; attempt < guestConfigAttempts; attempt++ {
		if attempt > 0 {
			sleep(guestConfigRetryDelay)
		}
		conn, err := dial(uint32(port))
		if err != nil {
			lastErr = err
			continue
		}
		cfg, err := decodeGuestConfig(conn)
		conn.Close()
		if err != nil {
			// The host answered with something unusable; retrying will not help.
			return nil, err
		}
		return cfg, nil
	}
	return nil, fmt.Errorf("fetch guest configuration from port %d: %w", port, lastErr)
}

// applyGuestConfig overlays the configuration on the parsed command line.
// Precedence is: command line, then params, then typed fields.
func applyGuestConfig(args map[string]string, cfg *GuestConfig) {
	if cfg == nil {
		return
	}
	for key, value := range cfg.Params {
		if strings.HasPrefix(key, "ginit.") && strings.HasSuffix(key, "_port") {
			continue // host-managed transport ports
		}
		args[key] = value
	}
	if cfg.Hostname != "" {
		args["hostname"] = cfg.Hostname
	}
	if cfg.Root != "" {
		args["newroot"] = cfg.Root
	}
	if cfg.Network != nil && len(cfg.Network.Nameservers) > 0 {
		args["dns"] = cfg.Network.Nameservers[0]
	}
}

// hasTypedNetwork reports whether the configuration replaces the legacy
// dhcp=true handling.
func (cfg *GuestConfig) hasTypedNetwork() bool {
	return cfg != nil && cfg.Network != nil && len(cfg.Network.Interfaces) > 0
}

// entrypointCandidates returns the ordered commands the chroot stage tries.
// A typed entrypoint replaces entrypoint=, and typed fallbacks replace
// ginit.entrypoints. Duplicates and relative programs are dropped.
func entrypointCandidates(args map[string]string, cfg *GuestConfig) [][]string {
	var candidates [][]string
	if cfg != nil && len(cfg.Entrypoint) > 0 {
		candidates = append(candidates, cfg.Entrypoint)
	} else if argv := splitQuotedFields(args["entrypoint"]); len(argv) > 0 {
		candidates = append(candidates, argv)
	}
	if cfg != nil && len(cfg.Entrypoints) > 0 {
		candidates = append(candidates, cfg.Entrypoints...)
	} else {
		for _, program := range strings.Split(args[entrypointsCmdline], ",") {
			if program = strings.TrimSpace(program); program != "" {
				candidates = append(candidates, []string{program})
			}
		}
	}
	out := make([][]string, 0, len(candidates))
	seen := make(map[string]bool, len(candidates))
	for _, argv := range candidates {
		if len(argv) == 0 || !strings.HasPrefix(argv[0], "/") {
			continue
		}
		key := strings.Join(argv, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, argv)
		if len(out) == maxEntrypoints {
			break
		}
	}
	return out
}

// encodeEntrypoints renders candidate argument vectors for entrypointsEnv.
func encodeEntrypoints(candidates [][]string) (string, error) {
	if len(candidates) == 0 {
		return "", nil
	}
	data, err := json.Marshal(candidates)
	return string(data), err
}

// chrootEntrypoints resolves the candidates for the chroot stage, preferring
// the JSON list and otherwise the legacy quoted GINIT_ENTRYPOINT string.
func chrootEntrypoints(candidatesJSON, legacy string) ([][]string, error) {
	var candidates [][]string
	if candidatesJSON != "" {
		if err := json.Unmarshal([]byte(candidatesJSON), &candidates); err != nil {
			return nil, fmt.Errorf("decode %s: %w", entrypointsEnv, err)
		}
	} else if argv := splitQuotedFields(legacy); len(argv) > 0 {
		candidates = [][]string{argv}
	}
	out := candidates[:0]
	for _, argv := range candidates {
		if len(argv) > 0 && argv[0] != "" {
			out = append(out, argv)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no entrypoint configured (set entrypoint= or ginit.entrypoints=)")
	}
	return out, nil
}

// execFirst executes the first candidate that the kernel accepts. A failed
// execve leaves the process intact, so the next candidate can be tried. It
// only returns when every candidate failed.
func execFirst(candidates [][]string, env []string, execve func(string, []string, []string) error) error {
	errs := make([]error, 0, len(candidates))
	for _, argv := range candidates {
		err := execve(argv[0], argv, env)
		if err == nil {
			return nil
		}
		slog.Warn("entrypoint failed, trying next", "entrypoint", argv[0], "error", err)
		errs = append(errs, fmt.Errorf("%s: %w", argv[0], err))
	}
	return fmt.Errorf("no entrypoint could be executed: %w", errors.Join(errs...))
}
