# ginit

I 100% blame Mr Ellis for this..

## What is this?

Good question .. to understand this, we need to understand the boot process!

## The Linux Boot process

`tl;dr` Once a kernel "sorts out" the hardware it does one last thing and that is to start process **1**, which is 🥁 ... the `init` process! 

**Note**: if this `init` process unexpectedly dies (without telling the kernel to reboot or power off), then you'll get a kernel panic! So don't attempt to kill init PEOPLE!

```
[   10.032969] ---[ end Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000200 ]---
```

The job of `init` is to set up the Linux environment by doing the following:

1. Creating a virtual filesystem
2. Mounting various devices
3. Mounting root filesystems
4. Perhaps do some networking
5. Make a lovely brew
6. Start another process, that may start others (such as systemd)
7. Then wait to be told to power off or reboot etc.. but never die!

## `ginit`

The `ginit` is actually a few things.. but the main part is some go code that will execute as `/init` and set up the environment for you.. in most cases it will then drop to a `busybox` shell. There is where you can modify it to do what ever you like!

### Creating everything!

Run [ginit.sh](ginit.sh) with Bash from the repository root (requires Docker
with Buildx). It builds the static init and Busybox binaries, downloads
Tetragon, and extracts three gzip-compressed cpio initramdisks into the output
directory:

| Archive | Contents |
| --- | --- |
| `initramfs-init.cpio.gz` | Only `/init` |
| `initramfs-busybox.cpio.gz` | `/init` and static Busybox with its applet symlinks |
| `initramfs.cpio.gz` | `/init`, Busybox, and Tetragon's `/usr` files |

The full image keeps its original name for compatibility. Select the desired
archive with QEMU's `-initrd` option. The init-only image has no emergency
shell; the two smaller images do not include Tetragon. Build the kernel
separately using [kernel/build.sh](kernel/build.sh).

The final image built by [initrd.Dockerfile](initrd.Dockerfile) contains all
three archives. `make getramdisk` extracts all three into the repository root.

### Creating a disk image from a container!

The `image2disk.sh <name:tag>` script will pull a docker image and convert it to a `raw` disk you can then start with `ginit` etc..

### Release builds

Publishing a GitHub release runs [the release workflow](.github/workflows/release.yml)
against the release tag. It runs the same containerized build as
`make release-assets`: the stock kernel, base initramdisks, Shirudo-patched
kernel, signed bootstrap and matching runtime are built in Docker. Signing
and runtime preparation use Ubuntu 26.04 with OpenSSL ML-DSA support; the
runner does not need that Ubuntu version or any native build toolchains.
All builds and checksum verification must succeed before publishing:

- `linux-<kernel-version>-amd64` — bootable kernel image (bzImage).
- `initramfs-init.cpio.gz` — init-only initramfs.
- `initramfs-busybox.cpio.gz` — initramfs with init and Busybox.
- `initramfs.cpio.gz` — full initramfs with init, Busybox, and Tetragon.
- `linux-shirudo-amd64` — Shirudo-patched bootable kernel.
- `initramfs-shirudo.cpio.gz` — ginit, Busybox, and signed Shirudo bootstrap settings.
- `shirudo-runtime.tar.gz` — matching signed runtime/config images and target userland installation tree.
- `SHA256SUMS` — SHA-256 checksums for all release assets.

The kernel configuration ([kernel/.config](kernel/.config)) is a slim,
virtual-machine-only configuration for KVM-based hypervisors such as QEMU,
cloud-hypervisor, and Firecracker. It keeps virtio devices (block, net,
console, vsock, fs, balloon, rng, IOMMU), the emulated devices QEMU uses by
default (AHCI/PIIX disks, the 8250 serial console), TPM, and the BPF, BTF, and
tracing features that Tetragon needs. It also builds in the NIC drivers that
hypervisors and clouds present to VMs: the emulated e1000, e1000e, igb, e100,
rtl8139, ne2k_pci, pcnet32, and tulip models, the Intel SR-IOV virtual
functions (igbvf, ixgbevf, iavf), Google gVNIC, and Amazon ENA. Nested
virtualization stays enabled (KVM for Intel and AMD, vhost-net, vhost-vsock,
TUN, and bridging). The networking that VM hosts and Kubernetes nodes rely on
is built in: tc qdiscs, classifiers, and actions (including clsact and BPF),
macvlan/macvtap, ipvlan, VLAN, bonding, dummy, ifb, VRF, WireGuard, tunnels
(VXLAN, GENEVE, GRE, IPIP), IPsec, iptables, ipset, IPVS, and socket
diagnostics. Bare-metal hardware support, such as USB, graphics,
sound, wireless, HP iLO, watchdogs, and CPU frequency scaling, is removed.

`kernel/build.sh` builds only `bzImage`. Options that resolve to `=m` are left
out of the kernel rather than built in, and the build fails if Kconfig would
still build any of them in. To include a feature, set it to `=y` in
`kernel/.config`.

The kernel version defaults to **7.3.6**. Set the repository Actions variable
`KERNEL_VERSION` to change the version used for new releases. The workflow also
supports manual runs with an existing `release_tag` and an optional
`kernel_version` override. Reruns replace assets with the same names.
The selected kernel version must be available on kernel.org.

### Experimental Shirudo artifacts

Build **all seven release assets and their checksums locally**, without
GitHub Actions, using [shirudo/build.sh](shirudo/build.sh):

```sh
# Install Docker Engine and Buildx; allow the current user to use Docker.
make shirudo-check            # Docker daemon / Buildx access only
JOBS=8 make release-assets    # build in Docker, then extract completed assets
```

The host needs Bash, coreutils and Docker with Buildx—not Ubuntu 26.04,
OpenSSL, LLVM, Go, libguestfs or signing tools. The build always targets
`linux/amd64`. [initrd.Dockerfile](initrd.Dockerfile) supplies an Ubuntu 26.04
toolchain/signing environment, verifies ML-DSA support, and uses the existing
base-ramdisk stages. The default target used by [ginit.sh](ginit.sh) still
builds only the original three ramdisks.

`OUTPUT_DIR` selects where kernels and ramdisks are extracted (`./output`
by default). Other generated assets live under `./shirudo`. Compiler objects and downloads stay in Docker's
build cache, so allow tens of GiB in Docker's storage. `JOBS` limits jobs per
kernel build; BuildKit may build the two kernels concurrently. The daemon
must permit unlimited memlock for the signing tools. No privileged container,
host Docker socket mount, host kernel or KVM device is required: libguestfs
uses QEMU software emulation inside the build. The runtime preparation can
therefore be slow. This still downloads public source snapshots and an
Ubuntu cloud image; it does not require successful Actions jobs or `gh` access.

The unified script builds the stock kernel and three base ramdisks, then the
pinned, checksum-verified [Shirudo](https://github.com/shirudo-dev/shirudo)
kernel with [shirudo/kernel.config](shirudo/kernel.config). The signed bundle
is built entirely inside Ubuntu from the pinned revision against **that kernel's BTF**, not
a separately downloaded kernel. It packages `/usr/bin/shirudo`, the trusted
certificate and authenticated settings into the Busybox ramdisk and exports
the matching public runtime/config images, target executable, systemd units,
authenticated-runtime drop-ins, initrd tools and public bootstrap inputs.
Private signing keys are not in
the final artifact image, runtime archive or checksum manifest. They are
removed before the signed build layer is committed. These are experimental
test-bundle assets, not production policy.

Like [ginit.sh](ginit.sh), the driver loads the finished image, creates a
stopped container and copies out its artifacts. Extraction is staged and
checksum-verified before replacing old outputs; the container is removed
even if extraction fails. `bash shirudo/build.sh checksums` verifies a completed
export. Former host-native build subcommands are replaced by the one Docker
build. See [shirudo/README.md](shirudo/README.md) for overrides, artifact
contents, containerized tests and VM commands.

Use `bash shirudo/build.sh disk` to install the image blobs **and** the target
userland, bootstrap inputs, enabled services/timers and runtime drop-ins on
the guest root disk, publishing it atomically at
`/var/lib/kube-vm/base-disks/shirudo-verity.img`. The archive is no longer just eight image blobs: its
`target/` tree must be installed relative to the guest root, not copied
under the images directory. The disk step recreates the disk from its base;
preserve guest changes first. Boot the kernel, initramfs and runtime from the **same build** with
the command line in [shirudo/README.md](shirudo/README.md).
Pass
`ginit.vtpm=ephemeral` for a disposable TPM, or `ginit.vtpm=1` with a
writable `newroot=` volume for persistent state, and `ginit.shirudo=init` to
run the bootstrap hook. Packaging alone does not establish a measured boot
or attestation chain. For production integration, follow Shirudo's
[boot integration guide](https://docs.shirudo.dev/operate/deploy/boot-integration.html).


### Running Shirudo with the vTPM

`ginit.vtpm=ephemeral|1` serves a software TPM 2.0 and `ginit.shirudo=init|try`
runs `shirudo init` from the initramfs before the guest's init starts.
`bash shirudo/build.sh all` builds every asset, prepares a root disk, boots a VM under
kube-vm and exercises `shirudo upatch` and `shirudo attest`. All Shirudo build
scripts are now consolidated in that one entry point; see
[shirudo/README.md](shirudo/README.md).

## Starting

```
qemu-system-x86_64 -nographic \
  -kernel ./linux \
   -append "entrypoint=/docker-entrypoint.sh newroot=/dev/sda console=ttyS0" \
  -initrd ./initramfs.cpio.gz \
  -hda ./disk.img \
  -m 1G
```

Note: the `-append` is where we pass things to be read at runtime.. the k/v entrypoint=.. is where you pass what you want to start from the disk image!

### Fallback entrypoints

When the image's init program is not known in advance, list fallbacks with
`ginit.entrypoints=/sbin/init,/init,/bin/sh` (comma-separated absolute paths,
no arguments). After `chroot`, ginit tries `entrypoint=` first and then each
fallback in order, executing the first one the kernel accepts. Missing files,
non-executable files and scripts whose interpreter is missing are logged and
skipped. A program that starts and later exits is not retried. The vsock
guest configuration below can also supply them (`entrypoints`, with arguments).

### Guest configuration over virtio-vsock

The kernel command line keeps working unchanged. When kube-vm also sets
`ginit.config_port=N`, ginit connects to host CID 2, port N early in boot and
reads one JSON document (at most 64 KiB; retried briefly while the transport
comes up). If it cannot be fetched, ginit continues with the command line
alone.

```json
{
  "version": 1,
  "hostname": "web-01",
  "root": "/dev/vda",
  "entrypoint": ["/sbin/init"],
  "entrypoints": [["/init"], ["/bin/sh", "-l"]],
  "network": {
    "interfaces": [
      {"name": "eth0", "mode": "dhcp"},
      {"mac": "02:5a:11:20:30:40", "mode": "static", "addresses": ["192.168.50.10/24"],
       "gateway": "192.168.50.1", "mtu": 1450}
    ],
    "nameservers": ["1.1.1.1"],
    "search": ["lab.internal"]
  },
  "params": {"ginit.resize_root": "0"}
}
```

- Values are overlaid on `/proc/cmdline`: `params` first, then the typed
  fields (`hostname`, `root` → `newroot`, `entrypoint`/`entrypoints`).
  `ginit.*_port` params are ignored.
- When `network.interfaces` is present it replaces `dhcp=true`: each interface
  (matched by `mac`, else `name`) is brought up with `dhcp`, `static`
  addresses plus an optional default `gateway`, or `none` (link up only), and
  an optional `mtu`. Without it, the legacy `dhcp=true` handling on eth0 runs.
- `nameservers`/`search` are written to the new root's `/etc/resolv.conf`
  instead of `dns=`.
- Unknown fields are ignored so newer hosts stay compatible; a newer
  `version` is rejected and the command line is used.

### Growing the root filesystem

When `newroot=` points to an ext4 block device that the host has already
enlarged, ginit grows the mounted filesystem to use the extra space before
starting vTPM, Shirudo, or the guest entrypoint. This uses the Linux ext4
resize ioctl directly; the guest does not need `resize2fs` or `e2fsprogs`.
It does not grow the block device, rewrite partition tables, extend LVM
volumes, or shrink a filesystem. If `newroot=` names a partition or an LV,
that device must already expose the larger capacity. Resize errors are
logged and do not stop boot.

Pass `ginit.resize_root=0` to disable automatic growth. Large expansions
can exhaust ext4's reserved group-descriptor space and cause the kernel to
enable `meta_bg`. Disable automatic growth if your disk inspector cannot
read that layout and retaining compatibility is required.

### Shutting down

ginit never restarts or powers off the VM without first flushing the disks.
The shutdown runs when:

- The guest calls `reboot(2)`, for example through `systemctl poweroff` or
  `reboot`. A restart request restarts the VM, and a halt or power-off
  request powers it off.
- ginit receives a signal: `SIGTERM` or `SIGINT` restarts the VM, and
  `SIGUSR2` or `SIGPWR` powers it off. ginit routes Ctrl-Alt-Del to
  `SIGINT`, so it uses the same path.
- The guest entrypoint exits on its own. ginit opens the rescue shell, as
  before, and then restarts the VM.
- A required Shirudo fails to start. ginit powers the VM off.

ginit performs these steps in order:

1. If the guest is still running, ginit asks it to stop.
   - systemd receives `SIGRTMIN+3`, `SIGRTMIN+4` or `SIGRTMIN+5`, which
     start its halt, power-off or reboot target.
   - Other entrypoints receive `SIGTERM`.
   - An entrypoint that does not handle the signal is killed immediately.
     As PID 1 of its namespace, it would otherwise never see the signal.
   - If the guest is still running after two thirds of the timeout, ginit
     kills its whole PID namespace.
2. ginit sends `SIGTERM` to its remaining helpers, then `SIGKILL` after
   5 seconds. The helpers are Tetragon and the vTPM service, which writes
   persistent TPM state to the root volume on `SIGTERM`.
3. ginit syncs the filesystems.
4. ginit remounts each block-backed filesystem read-only, which commits the
   ext4 journal. These include the `newroot=` volume and Shirudo's
   dm-verity mounts.
5. ginit unmounts those filesystems and everything mounted beneath them,
   deepest first. It retries busy mounts until the timeout.
6. ginit syncs again and calls `reboot(2)`.

Set the overall limit with `ginit.shutdown_timeout=`, in seconds (`45`) or
as a Go duration (`1m30s`). The default is 30 seconds. If the kernel stops
making progress, for example on a hung disk, a watchdog carries out the
restart or power-off 10 seconds after the limit.

## bpffs bind mount guard

Before starting Tetragon, `ginit` (PID 1) loads the eBPF programs in
`pkg/bpffsguard` to stop any other process from bind mounting the BPF
filesystem (`/sys/fs/bpf`, which holds Tetragon's pinned maps and programs).
Linux never passes the resolved source of a `mount --bind` to an LSM hook, so
the guard works in layers:

1. Every bpffs mount is marked `MS_UNBINDABLE` (`/sys/fs/bpf` is mounted first
   if needed). The kernel then rejects `--bind`, `--rbind` and
   `open_tree(OPEN_TREE_CLONE)` of it with `EINVAL`, and recursive binds of a
   parent skip it.
2. With BPF LSM active (`CONFIG_BPF_LSM=y` and `bpf` in `lsm=`, e.g.
   `lsm=lockdown,capability,landlock,yama,apparmor,bpf`), `lsm/sb_mount` denies
   (`EPERM`) `mount(2)` propagation changes that would clear that flag on a bpffs
   mount, directly or via `MS_REC` on a parent. `lsm/capable` denies
   `mount_setattr(2)` propagation changes (other than to unbindable), because
   that syscall has no mount LSM hook.
3. `fentry/__do_loopback` sends `SIGKILL` to any process that starts a bind of a
   bpffs mount that is still bindable. Without BPF LSM this is the only
   enforcement, and it detects rather than prevents: the bind can still land in
   a mount namespace that other processes share.

Only ginit itself is exempt, so the chroot stage no longer makes its mounts
private itself (PID 1 does it before spawning). Denials and kills are logged.
Known limits: a `mount_setattr` caller racing another thread to rewrite its
`struct mount_attr` can bypass layer 2, though a later bind is still caught by
layer 3. bpffs instances mounted later by other processes stay bindable and are
covered only by layer 3.

The compiled objects are committed. Run `make generate` after changing
`pkg/bpffsguard/bpf/*.c` (needs clang and libbpf headers). To run the
integration test (root, disposable environment):

```
BPFFSGUARD_INTEGRATION=1 unshare -m --propagation private go test ./pkg/bpffsguard/
```

## Troubleshooting..

Just cross your fingers it works first time?
# Unix socket forwarding over virtio-vsock

When the VM is launched with a virtio-vsock device, append
`ginit.vsock_port=1024` to its kernel command line (use the same port selected
by the VM's `--vsock` flag). The init listens on that port after mounting the
root filesystem. Each connection specifies an absolute path in the guest root
as a two-byte little-endian length followed by the path; the init connects to
that Unix socket and replies with `0` on success, or `1` and a newline-terminated
error on failure. It then forwards bytes in both directions. The proxy is
disabled when the command-line option is absent.

On the host, `kube-vmctl vsock --uid VM --listen /tmp/app.sock /run/app.sock`
provides a local Unix socket connected to `/run/app.sock` in the guest. Restrict
access to the host socket: callers can select any guest Unix socket path.

The service runs as a separate process inside the OS entrypoint's chroot and
mount namespace. It survives the entrypoint exec so files mounted after boot
are visible in the running OS, including when its mounts are private. Only the
host vsock CID is accepted. Startup errors are reported before the entrypoint
is executed.

## Init logs over virtio-vsock

When `ginit.log_port=PORT` is on the kernel command line, init sends all
`DEBUG`, `INFO`, `WARN`, and `ERROR` records exclusively to the host over
virtio-vsock (CID 2, port `PORT`). kube-vm adds `ginit.log_port=1025` when a VM
has a guest vsock port, collects the records, and shows them with
`kubevmctl init-logs VM` and on the VM's **Init logs** tab in the web UI.

Records are log/slog JSON lines (`time`, `level`, `msg` plus attributes) with a
`stage` attribute: `init` (PID 1), `chroot` (the stage that executes the
entrypoint) or `vsock-service`. PID 1 reads the port once `/proc` is mounted
and then sends records logged before that point. Sending is best effort: up
to 64 unsent records are retained and retried at most every 5 seconds when
new records arrive, writes
time out after 2 seconds, and long string values are shortened to 2 KiB. The
socket is close-on-exec, so the entrypoint never inherits it. Without the
option, init logs are discarded. There is no console fallback. Standard Go
`log` output, disk-helper diagnostics, and Tetragon output also use this
mechanism. The guest entrypoint and interactive emergency shell retain their
console streams; their output and kernel messages are not init log records.

## Memory-only file injection

An updated `kubevmctl` can send live data over the same vsock port:

```sh
kubevmctl inject-file --uid VM --source - \
  --guest-uid 1000 --guest-gid 1000 /home/ubuntu/token.conf < /secure/token
```

Pipe a token provider to stdin instead if the source must not exist on host
storage. The maximum size is 1 MiB; empty and binary files are supported.
The guest parent directory must already exist and have its final OS mount in
place. Paths must be clean and absolute, with no symlink components; the target
must be absent or a regular file. Ownership defaults to root; `--mode` defaults
to `0400` and only read-only modes such as `0440` are accepted.

Data is received into a memory-locked memfd, which is sealed after transfer.
Linux rejects binding a memfd directly because its internal shmem mount is
outside the mount namespace.
The service therefore locks a private tmpfs file's mapping before copying the
contents into it, binds that file read-only with `nosuid,nodev,noexec`, and removes
the temporary source mount. The service retains the locked mapping until VM
shutdown, keeping its pages in RAM even when guest swap is enabled.
The vsock service must remain alive while injected mounts are in use; terminating
it releases the locks even though the bind mounts may remain.
Neither the base image nor its CoW overlay receives any payload. A new on-disk
mount point is empty; an existing file is covered without changing its original
contents. Re-injection stacks a replacement mount, so covered versions and
already-open descriptors may retain previous values until shutdown.

The incoming memfd is locked before the host is asked to send payload bytes.
Injected data, including replaced versions, consumes locked RAM until the VM
shuts down; the service fails closed if the OS cannot lock the required pages.
`memfd_secret` cannot directly back the guest's normal file path, and copying its
contents into tmpfs would require locking that separate projection too. `mlock`
prevents swapping but does not exclude pages from hibernation, so keep hibernation
disabled as well as piped guest core-dump handlers (which can ignore a zero
core-size limit). The paired host
CLI must first obtain the daemon's `protect-memory` acknowledgment, which
rejects host swap and permanently disables both disk-backed pause (including
automatic idle RAM spill) and snapshots for that VM. This handshake is a
trusted-host responsibility, not guest authentication of the host daemon.
In-memory pause/resume remains supported. Service core dumps are disabled;
the entrypoint inherits a zero core-size limit when vsock is enabled.

Keep hibernation, kernel crash dumps and piped guest core-dump handlers disabled
throughout the VM's lifetime. Guest swap may remain enabled for paging the rest
of the system; injected files remain locked in RAM. This is not protection against
privileged host/guest administrators, memory forensics, or guest applications
writing the tokens to persistent files or logs. Restrict access to the host
bridge socket; its callers can inject files as guest root.

### Wire protocol

Legacy Unix-socket requests are unchanged. A zero two-byte path length selects
memory-file injection, followed by the following fields in order:

| Field | Encoding |
| --- | --- |
| Magic/version | 8 bytes: `KVMFILE1` |
| Path length | little-endian uint16, 1-4096 |
| Payload length | little-endian uint32, 0-1048576 |
| Mode | little-endian uint32, nonzero subset of `0444` |
| Owner UID | little-endian uint32, excluding 4294967295 |
| Owner GID | little-endian uint32, excluding 4294967295 |
| Destination | exactly path-length bytes, no terminator |

The guest validates metadata, checks swap, opens the destination parent without
following symlinks, and allocates the memfd before replying with byte `0`.
Only then does the host send exactly payload-length bytes. After mounting, the
guest replies with byte `0` again. At either stage a failure is byte `1` followed
by a bounded, newline-terminated error. A legacy init rejects the zero-length
request, so a new host does not send its sensitive payload to an old init.
Injection socket reads/writes have a 30-second timeout; the host uses a
30-second overall deadline. An interrupted or truncated transfer is never
mounted. A lost final acknowledgment is ambiguous: the mount may have succeeded.

### Validation

`go test . -run 'Test(MemoryFile|FillMemoryFile|MapLockedMemory|Proxy|GuestSocket)'`
covers framing, errors, bounds, locked-memory accounting, memfd seals, and actual
Linux mount behavior. The mount integration test creates a private mount namespace
and needs `CAP_SYS_ADMIN`; restricted environments skip that test. It verifies
read-only mounts, binary and empty uploads, replacement, symlink rejection,
truncation, and unchanged on-disk contents after unmounting.

Set `GINIT_KUBEVMCTL` to the absolute path of a built companion `kubevmctl`
binary to additionally exercise the real CLI against the guest handler through
a Unix transport bridge, with a stub control daemon. This checks cross-project
wire compatibility and mount visibility across exec; it does not boot a VM or
exercise virtio-vsock hardware.
