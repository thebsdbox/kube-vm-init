//go:build linux

package main

import (
	"strings"
	"syscall"
	"testing"

	"github.com/thebsdbox/ginit/pkg/realm"
)

func TestShirudoModeFromCmdline(t *testing.T) {
	for _, tc := range []struct {
		value   string
		want    shirudoMode
		wantErr bool
	}{
		{"", "", false},
		{"init", "init", false},
		{"TRY", "try", false},
		{"yes", "", true},
	} {
		got, err := shirudoModeFromCmdline(map[string]string{"ginit.shirudo": tc.value})
		if got != tc.want || (err != nil) != tc.wantErr {
			t.Errorf("ginit.shirudo=%q: got %q, %v", tc.value, got, err)
		}
	}
}

func TestShirudoRuntimeMounts(t *testing.T) {
	const mounts = "1 0 0:1 / /run rw,nosuid,nodev - tmpfs tmpfs rw\n" +
		"2 1 253:0 / /run/shirudo/runtime ro,nosuid,nodev - ext4 /dev/dm-0 ro\n" +
		"3 1 253:1 / /run/shirudo/config ro,nosuid,nodev,noexec - ext4 /dev/dm-1 ro\n" +
		"4 1 0:2 / /run/shirudo/bpffs rw,nosuid,nodev,noexec - bpf bpf rw\n" +
		"5 0 0:3 / /sys rw - sysfs sysfs rw\n" +
		"6 5 0:4 / /sys/kernel/security rw - securityfs securityfs rw\n"
	for _, tc := range []struct {
		name    string
		info    string
		root    string
		wantErr bool
	}{
		{"initramfs", mounts, "/", false},
		{"carried into OS root", strings.NewReplacer(" /run", " /mnt/run", " /sys", " /mnt/sys").Replace(mounts), "/mnt", false},
		{"escaped root", strings.NewReplacer(" /run", ` /guest\040root/run`, " /sys", ` /guest\040root/sys`).Replace(mounts), "/guest root", false},
		{"no runtime", "", "/", true},
		{"directories without mounts", "1 0 0:1 / /run rw - tmpfs tmpfs rw\n", "/", true},
		{"wrong namespace", mounts, "/mnt", true},
		{"non tmpfs run", strings.ReplaceAll(mounts, "- tmpfs", "- rootfs"), "/", true},
		{"writable runtime", strings.Replace(mounts, "/runtime ro,", "/runtime rw,", 1), "/", true},
		{"wrong runtime filesystem", strings.Replace(mounts, "- ext4", "- tmpfs", 1), "/", true},
		{"missing bpffs", strings.ReplaceAll(mounts, "- bpf", "- tmpfs"), "/", true},
		{"hidden securityfs", strings.ReplaceAll(mounts, "- securityfs", "- sysfs"), "/", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateShirudoMounts(strings.NewReader(tc.info), tc.root); (err != nil) != tc.wantErr {
				t.Fatalf("validateShirudoMounts() = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestShirudoRunMountDefinition(t *testing.T) {
	run := realm.DefaultMounts().GetMount("run")
	if run == nil || run.Path != "/run" || run.FSType != "tmpfs" ||
		run.Mode != 0o755 || run.Flags != syscall.MS_NOSUID|syscall.MS_NODEV {
		t.Fatalf("unexpected /run mount definition: %+v", run)
	}
}
