package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode"

	"log/slog"

	"github.com/thebsdbox/ginit/pkg/bpffsguard"
	"github.com/thebsdbox/ginit/pkg/realm"
	"golang.org/x/sys/unix"
)

// bpffsGuard keeps the generic guard attached until init exits or Shirudo
// takes over enforcement.
var bpffsGuard *bpffsguard.Guard

func main() {
	if os.Getenv(vtpmServiceEnv) != "" {
		if err := runVTPMService(); err != nil {
			slog.Error(fmt.Sprintf("vTPM service: %v", err))
			os.Exit(1)
		}
		os.Exit(0)
	}
	setupLogging(initStage())
	if port := os.Getenv("GINIT_VSOCK_SERVICE"); port != "" {
		if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
			slog.Error(fmt.Sprintf("disable vsock service core dumps: %v", err))
			os.Exit(1)
		}
		if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
			slog.Error(fmt.Sprintf("disable vsock service dumping: %v", err))
			os.Exit(1)
		}
		if os.Getenv("GINIT_VSOCK_INITROOT") == "4" {
			initRoot = os.NewFile(4, "initramfs-root")
		}
		listener, err := startVSockProxy(port)
		if err != nil {
			slog.Error(fmt.Sprintf("vsock service: %v", err))
			os.Exit(1)
		}
		defer listener.Close()
		ready := os.NewFile(3, "vsock-ready")
		if _, err := ready.Write([]byte{0}); err != nil {
			slog.Error(fmt.Sprintf("report vsock readiness: %v", err))
			os.Exit(1)
		}
		ready.Close()
		select {}
	}
	if err := enterChrootStage(); err != nil {
		slog.Error(fmt.Sprintf("chroot stage error: %v", err))
		os.Exit(1)
	}

	// Fuck it

	//cmd.Execute()
	m := realm.DefaultMounts()
	d := realm.DefaultDevices()
	dev := m.GetMount("dev")
	dev.CreateMount = true
	dev.EnableMount = true

	proc := m.GetMount("proc")
	proc.CreateMount = true
	proc.EnableMount = true

	tmp := m.GetMount("tmp")
	tmp.CreateMount = true
	tmp.EnableMount = true

	run := m.GetMount("run")
	run.CreateMount = true
	run.EnableMount = true

	sys := m.GetMount("sys")
	sys.CreateMount = true
	sys.EnableMount = true

	varF := m.GetMount("var")
	varF.CreateMount = true
	varF.EnableMount = true

	// Create all folders
	m.CreateFolder()
	// Ensure that /dev is mounted (first)
	err := m.MountNamed("dev", true)
	if err != nil {
		slog.Error(fmt.Sprintf("Error mounting dev: [%v]", err))
	}

	// Create all devices
	err = d.CreateDevice()
	if err != nil {
		slog.Error(fmt.Sprintf("Error creating device: [%v]", err))
	}

	// Mount any additional mounts
	err = m.MountAll()
	if err != nil {
		slog.Error(fmt.Sprintf("Error mounting: [%v]", err))
	}

	// Catch shutdown signals before anything else can send them: Go's
	// default action would exit init and panic the kernel.
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc,
		syscall.SIGHUP,
		syscall.SIGINT,
		syscall.SIGTERM,
		syscall.SIGQUIT,
		syscall.SIGUSR2,
		syscall.SIGPWR)
	// Have Ctrl-Alt-Del send SIGINT to init instead of restarting at once
	// without syncing the disks.
	if err := unix.Reboot(unix.LINUX_REBOOT_CMD_CAD_OFF); err != nil {
		slog.Warn("Could not route Ctrl-Alt-Del to init", "error", err)
	}

	// HERE IS WHERE THE MAIN CODE GOES
	slog.Info("Starting ginit")
	//time.Sleep(time.Second * 2)

	//	log.Infoln("Beginning provisioning process")

	mac, err := realm.GetMAC()
	if err != nil {
		slog.Error(err.Error())
		//realm.Shell()
	}
	slog.Info(fmt.Sprintf("eth0 mac %s", mac))

	stuffs, err := ParseCmdLine(CmdlinePath)
	configureHostLog(stuffs[logPortCmdline])
	if err != nil {
		slog.Error(err.Error())
	}

	guestCfg, err := fetchGuestConfig(stuffs[configPortCmdline], dialHostConfig, time.Sleep)
	if err != nil {
		slog.Error(fmt.Sprintf("guest configuration unavailable, using kernel command line: [%v]", err))
	} else if guestCfg != nil {
		slog.Info("Loaded guest configuration over vsock")
		applyGuestConfig(stuffs, guestCfg)
	}
	shutdownTimeout := shutdownTimeoutFromCmdline(stuffs)

	if guestCfg.hasTypedNetwork() {
		if err := realm.ConfigureInterfaces(interfaceConfigs(guestCfg.Network.Interfaces)); err != nil {
			slog.Error(fmt.Sprintf("Error configuring interfaces: [%v]", err))
		}
	} else if stuffs["dhcp"] == "true" {
		slog.Info("Starting DHCP client")
		go realm.DHCPClient()
	}

	// Make every mount private before spawning anything. The chroot stage
	// inherits private copies, so it no longer changes propagation itself
	// (which the bpffs guard would deny for non-exempt processes).
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		slog.Error(fmt.Sprintf("Error marking mounts private: [%v]", err))
	}

	bpffsGuard, err = bpffsguard.Start(bpffsguard.Options{})
	if err != nil {
		slog.Error(fmt.Sprintf("bpffs guard error: [%v]", err))
	} else {
		slog.Info(fmt.Sprintf("bpffs bind mount guard active (%s)", bpffsGuard.Mode()))
	}

	err = startTetragon()
	if err != nil {
		slog.Error(fmt.Sprintf("Tetragon error: [%v]", err))
	}

	rootDevice := stuffs["newroot"]
	rootMounts, err := realm.MountRootVolume(rootDevice)
	if err != nil {
		slog.Error(fmt.Sprintf("Disk Error: [%v]", err))
	}
	rootMounted := err == nil
	if rootMounted && stuffs["ginit.resize_root"] != "0" {
		if err := realm.GrowExt4(rootDevice, rootMounts.GetMount("root").Path); err != nil {
			slog.Warn("Could not grow ext4 root filesystem; continuing boot", "device", rootDevice, "error", err)
		}
	}
	startVTPM(stuffs, rootMounted)
	if !startShirudo(stuffs, rootMounted) {
		slog.Error("Shirudo is required but did not start, powering off")
		safeShutdown(actionPowerOff, shutdownTimeout, nil, nil)
	}

	if stuffs["hostname"] != "" {
		slog.Info(fmt.Sprintf("Setting hostname to %s", stuffs["hostname"]))
		err = realm.SetHostname(stuffs["hostname"])
		if err != nil {
			slog.Error(fmt.Sprintf("Error setting hostname: [%v]", err))
		}
	}

	if guestCfg != nil && guestCfg.Network != nil && (len(guestCfg.Network.Nameservers) > 0 || len(guestCfg.Network.Search) > 0) {
		slog.Info("Setting DNS from guest configuration", "nameservers", guestCfg.Network.Nameservers, "search", guestCfg.Network.Search)
		if err := realm.SetResolver(guestCfg.Network.Nameservers, guestCfg.Network.Search); err != nil {
			slog.Error(fmt.Sprintf("Error setting DNS: [%v]", err))
		}
	} else if stuffs["dns"] != "" {
		slog.Info(fmt.Sprintf("Setting DNS to %s", stuffs["dns"]))
		err = realm.SetDNS(stuffs["dns"])
		if err != nil {
			slog.Error(fmt.Sprintf("Error setting DNS: [%v]", err))
		}
	}
	entrypoints, err := encodeEntrypoints(entrypointCandidates(stuffs, guestCfg))
	if err != nil {
		slog.Error(fmt.Sprintf("Error encoding entrypoints: [%v]", err))
	}
	self, err := os.Executable()
	if err != nil {
		slog.Error(fmt.Sprintf("unable to resolve current executable: [%v]", err))
		realm.Shell()
		safeShutdown(actionReboot, shutdownTimeout, nil, nil)
	}

	cmd := exec.Command(self)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(),
		"GINIT_CHROOT=/mnt",
		fmt.Sprintf("GINIT_ENTRYPOINT=%s", stuffs["entrypoint"]),
		fmt.Sprintf("%s=%s", entrypointsEnv, entrypoints),
		fmt.Sprintf("GINIT_VSOCK_PORT=%s", stuffs["ginit.vsock_port"]),
		fmt.Sprintf("%s=%s", logPortEnv, hostLogPort()),
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWPID | syscall.CLONE_NEWNS,
	}
	guestDone := make(chan struct{})
	if err := cmd.Start(); err != nil {
		slog.Error(fmt.Sprintf("command error [%v]", err))
		close(guestDone)
	} else {
		go func() {
			if err := cmd.Wait(); err != nil {
				slog.Error(fmt.Sprintf("error [%v]", err))
			}
			close(guestDone)
		}()
	}

	for {
		select {
		case s := <-sigc:
			action, ok := signalAction(s)
			if !ok {
				slog.Info("received signal", "signal", s.String())
				continue
			}
			slog.Info("Shutdown requested", "signal", s.String(), "action", action)
			safeShutdown(action, shutdownTimeout, cmd.Process, guestDone)
		case <-guestDone:
			action, requested := guestExitAction(cmd.ProcessState)
			slog.Info("Guest init exited", "shutdown_requested", requested, "action", action)
			if !requested {
				// The guest stopped without asking for a shutdown; keep
				// the rescue shell before restarting.
				realm.Shell()
			}
			safeShutdown(action, shutdownTimeout, nil, guestDone)
		}
	}
}

// initStage names the running process for host log records.
func initStage() string {
	switch {
	case os.Getenv("GINIT_VSOCK_SERVICE") != "":
		return "vsock-service"
	case os.Getenv("GINIT_CHROOT") != "":
		return "chroot"
	default:
		return "init"
	}
}

func enterChrootStage() error {
	newRoot := os.Getenv("GINIT_CHROOT")
	if newRoot == "" {
		return nil
	}

	candidates, err := chrootEntrypoints(os.Getenv(entrypointsEnv), os.Getenv("GINIT_ENTRYPOINT"))
	if err != nil {
		return err
	}

	var initramfsRoot *os.File
	if os.Getenv("GINIT_VSOCK_PORT") != "" {
		initramfsRoot, err = os.Open("/")
		if err != nil {
			return fmt.Errorf("open initramfs root: %w", err)
		}
		defer initramfsRoot.Close()
	}

	if err := syscall.Chroot(newRoot); err != nil {
		return fmt.Errorf("chroot to %s: %w", newRoot, err)
	}

	if err := os.Chdir("/"); err != nil {
		return fmt.Errorf("change directory to new root: %w", err)
	}

	if err := syscall.Unmount("/proc", syscall.MNT_DETACH); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOENT) {
		return fmt.Errorf("unmount proc: %w", err)
	}

	if err := syscall.Mount("proc", "/proc", "proc", 0, ""); err != nil {
		return fmt.Errorf("mount proc: %w", err)
	}
	if os.Getenv(shirudoReadyEnv) == "1" {
		if err := checkShirudoRuntime("/"); err != nil {
			return fmt.Errorf("Shirudo runtime lost during root handoff: %w", err)
		}
	}
	if port := os.Getenv("GINIT_VSOCK_PORT"); port != "" {
		if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
			return fmt.Errorf("disable guest entrypoint core dumps: %w", err)
		}
		if err := launchVSockService(port, initramfsRoot); err != nil {
			return err
		}
	}
	return execFirst(candidates, os.Environ(), syscall.Exec)
}

func splitQuotedFields(input string) []string {
	quoted := false
	fields := strings.FieldsFunc(input, func(r rune) bool {
		if r == '"' {
			quoted = !quoted
			return true
		}
		return !quoted && r == ' '
	})

	for i := range fields {
		fields[i] = strings.Trim(fields[i], "\"")
	}

	return fields
}

// CmdlinePath is the default location for the cmdline
const CmdlinePath = "/proc/cmdline"

// ParseCmdLine will read through the command line and return the source and destination
func ParseCmdLine(path string) (m map[string]string, err error) {
	// allow path override
	if path == "" {
		path = CmdlinePath
	}

	m = make(map[string]string)
	// Read the file
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	quoted := false
	a := strings.FieldsFunc(string(b), func(r rune) bool {
		if r == '"' {
			quoted = !quoted
		}
		// /proc/cmdline ends in a newline, which must not stick to the
		// last value.
		return !quoted && unicode.IsSpace(r)
	})

	for x := range a {
		kv := strings.Split(a[x], "=")
		if len(kv) == 2 {
			m[kv[0]] = kv[1]
		}
	}
	return
}

func startTetragon() error {
	cmd := exec.Command("/usr/local/bin/tetragon", "--kernel", "6.1")
	logger := slog.Default().With("component", "tetragon")
	cmd.Stdout = slog.NewLogLogger(logger.Handler(), slog.LevelInfo).Writer()
	cmd.Stderr = slog.NewLogLogger(logger.Handler(), slog.LevelWarn).Writer()
	err := cmd.Start()
	if err != nil {
		return err
	}

	slog.Info("Secured by Tetragon", "url", "https://tetragon.io")
	go func() {
		if err := cmd.Wait(); err != nil {
			logger.Error("Tetragon exited", "error", err)
		}
	}()
	return nil
}
