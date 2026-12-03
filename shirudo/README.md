# Shirudo with a ginit software TPM

Run all commands from the repository root. The single driver,
[`build.sh`](build.sh), handles host operations and Docker's internal build
stages. Former `shirudo.sh`, `shirudo-vm.sh` and `scripts/shirudo-*.sh`
entrypoints have been consolidated here.

## Build and run

Install Docker Engine and Buildx and allow your user to access the daemon.
No native Go, LLVM, OpenSSL, signing tools or libguestfs are needed on the
host. Disk creation also needs `sudo`, e2fsprogs (`mkfs.ext4`) and loop mounts;
VM operations need `kubevmctl` and Python 3.

```bash
bash shirudo/build.sh check
JOBS=8 bash shirudo/build.sh build     # also: JOBS=8 make release-assets
bash shirudo/build.sh checksums
bash shirudo/build.sh disk
bash shirudo/build.sh start
bash shirudo/build.sh example
bash shirudo/build.sh test
# bash shirudo/build.sh stop          # deletes this test VM and its overlay
```

`all` runs build, disk, start, example and test. `start` defaults to VM UID
`shirudo-vtpm`; choose an unused `VM_NAME` or stop/delete an earlier test VM
explicitly. It never silently deletes an existing VM. All commands using a VM
must use the same `VM_NAME`.

The Docker build uses Ubuntu 26.04 with ML-DSA-capable OpenSSL, the pinned
Shirudo revision in [`../initrd.Dockerfile`](../initrd.Dockerfile), and a
checksum-verified patched kernel snapshot identified in `build.sh`.
[`kernel.config`](kernel.config) augments upstream's kernel fragments.
The signed bundle uses **that kernel's BTF**. Use kernel, initramdisk, runtime
and examples from the same build; rebuilding generates new development keys.

Reserve tens of GiB for Docker's cache. BuildKit can compile both kernels
concurrently; set `JOBS` accordingly. The builder needs unlimited memlock
(`--ulimit memlock=-1:-1`). Libguestfs uses QEMU TCG inside Docker, without
privileged containers, host `/dev/kvm`, loop devices or a nested Docker daemon.
The first build downloads kernels, toolchains and an Ubuntu cloud image.
Signing keys are erased before the signing layer commits and never exported.
Keep intermediate build images/cache trusted.

## Files and defaults

| Location | Contents |
| --- | --- |
| `output/linux-<KERNEL_VERSION>-amd64` | Stock kernel, using `kernel/.config` (including nested KVM support) |
| `output/linux-shirudo-amd64` | Pinned Shirudo-patched kernel |
| `output/initramfs-{init,busybox}.cpio.gz` | ginit only; ginit plus Busybox |
| `output/initramfs.cpio.gz` | ginit, Busybox and Tetragon |
| `output/initramfs-shirudo.cpio.gz` | ginit, Busybox, static Shirudo and public bootstrap inputs |
| `output/SHA256SUMS` | Checksums for the six kernels/ramdisks |
| `shirudo/shirudo-runtime.tar.gz` | Eight signed runtime/config files and allowlisted target installation |
| `shirudo/SHA256SUMS` | Runtime archive checksum |
| `shirudo/base.img` | Cached, unmodified Ubuntu root disk |
| `shirudo/examples/` | Signed public upatches and attestation evidence |
| `shirudo/logs/` | Init logs, JSON status and attestation verification |
| `/var/lib/kube-vm/base-disks/shirudo-verity.img` | Ready-to-boot, root-owned reusable base disk |

Generated Shirudo files are ignored by Git. Kernel sources, BTF, bundles and
private signing work normally stay inside Docker, not in the repository.
`disk` builds the cached OS disk using [`ubuntu.Dockerfile`](ubuntu.Dockerfile)
and Docker export plus `mkfs.ext4 -d` (no separate kube-vm-builder service),
installs the deployment into a temporary copy, unmounts it, then atomically
publishes the finished base disk. Failed installation leaves the existing
base untouched. Running VMs keep their existing backing inode/CoW overlay;
new VMs use the new image. Rebuilding the base does not upgrade existing VMs.

The default Ubuntu image is for **development only**, with password
`ubuntu` for user `ubuntu` and passwordless sudo. Set `DOCKERFILE` to your own
systemd/sshd image and `SSH_USER`/`SSH_PASSWORD` to match. To refresh the cached
OS disk, select a new `BASE_DISK` path or remove only `shirudo/base.img`.
The image includes D-Bus for unprivileged `systemctl` queries.

Overrides: `OUTPUT_DIR` (kernels/ramdisks), `SHIRUDO_DIR` (generated Shirudo
assets), `DISK_DIR` (published base directory), `BASE_DISK`, `DISK`, `DOCKERFILE`,
`KERNEL`, `INITRAMFS`, `RUNTIME`, `EXAMPLE_DIR`, `DISK_SIZE` (2500M), `VM_NAME`, `VM_MEM` (2048),
`VM_CPU` (2), `SSH_USER`, `SSH_PASSWORD`, `GINIT_SHIRUDO` (`init`).
Paths default relative to the repository; explicit relative directory
overrides resolve against the caller's current directory.
`KERNEL_VERSION` (7.3.6), `JOBS`, `LLVM` (-20) and `SHIRUDO_REF` are Docker
build arguments, not host checkout/toolchain paths.
`SHIRUDO_IMAGE`, `SHIRUDO_TOOLS_IMAGE` and `SHIRUDO_OS_IMAGE`
(`shirudo-ubuntu:local`) select local image tags.

## Configure a VM manually

Installing a base disk alone does **not** configure its kernel, initramdisk or
command line. In kube-vm's UI or CLI, select all three matching assets:

```bash
sudo kubevmctl start --uid shirudo-manual \
  --kernel "$PWD/output/linux-shirudo-amd64" \
  --initrd "$PWD/output/initramfs-shirudo.cpio.gz" \
  --base-disk shirudo-verity.img \
  --mem 2048 --cpu 2 --nat --vsock 1024 -d \
  --cmdline 'reboot=t hostname=shirudo dhcp=true ip=dhcp dns=8.8.8.8 lsm=bpf bpf.keyring_unsealed=1 dm_verity.keyring_unsealed=1 newroot=/dev/vda entrypoint=/lib/systemd/systemd ginit.vsock_port=1024 ginit.log_port=1025 ginit.vtpm=ephemeral ginit.shirudo=init'
```

Do not select the obsolete `initramfs-shirudo-init.cpio.gz`, a normal Busybox
ramdisk, or omit `ginit.shirudo=init`. Omit `console=`/`--serial-console` with
this patched kernel; use vsock init logs and SSH.

`ginit.vtpm=ephemeral` gives a disposable TPM; `ginit.vtpm=1` stores TPM state
on the writable root volume across boots. The keyring arguments allow
Shirudo to enroll its keys and then seal the keyrings. `ginit.shirudo=init`
fails closed on bootstrap errors; `try` is a diagnostic, non-enforcing mode.

The deployment includes the static target binary, initrd tools, completion,
udev rule, public bootstrap config/certificates, upstream services/timers
and authenticated-runtime drop-ins. The root-phase preflight certificate is
also installed at `/var/lib/shirudo/keys/cert.der`. No operator keys are
installed. ginit runs the initrd phase directly, preserves `/run` and
securityfs during root handoff, and hands BPF enforcement from the generic
bpffs bind guard to Shirudo only after successful bootstrap. Shirudo protects
its own pins/mounts while allowing systemd's service sandbox setup. Boots
without Shirudo retain the generic guard. The OS service adopts the initrd state.
`/usr/local/bin/shirudo` links to the authenticated executable at
`/run/shirudo/runtime/usr/bin/shirudo`; use `sudo shirudo`, not the packaged
`/usr/bin/shirudo`, for operations after enforcement.

## Diagnose and verify

```bash
sudo kubevmctl init-logs --uid shirudo-manual
sudo kubevmctl ssh shirudo-manual -l ubuntu --insecure-ignore-host-key
# Inside the guest:
cat /proc/cmdline
sudo shirudo status
systemctl status shirudo.service
sudo journalctl -b -u shirudo.service -u shirudo-bpm-repo-update.service
```

Expect `shirudo init completed`, an active `shirudo.service`, `Status: ok`,
`LsmAttached: OK`, `TpmMeasured: OK`, and an intact eventlog chain.
An empty `/run/shirudo`, `lsm-off`, or `203/EXEC` for runtime services means
bootstrap/handoff did not complete, even if SSH works. A TPM device alone is
not proof that Shirudo initialized it. The initial kernel TPM self-test
message followed by manual startup can be normal; check Shirudo's TPM
measurement and attestation instead.

`test` loads/lists/unloads a signed upatch, reloads it, generates evidence
and verifies it in the Ubuntu operator image. Success ends in `verdict: ok`.
This development software TPM has no manufacturer endorsement certificate,
so verification pins the evidence's AK name. PCR 11 has no measured-UKI
phase measurement; this is **not** a production hardware-backed measured
boot trust chain. See the upstream
[boot integration guide](https://docs.shirudo.dev/operate/deploy/boot-integration.html).

`make shirudo-script-tests` runs offline packaging/driver tests in Docker.
With GNU cpio/gzip installed, `bash tests/shirudo-build_test.sh` runs them
directly. These tests use mock Docker/sudo; only the real VM workflow proves
TPM, enforcement, root handoff and attestation work together.
