# Running Shirudo under kube-vm with the ginit vTPM

[Shirudo](https://github.com/shirudo-dev/shirudo) needs a TPM 2.0. Its own VM
test bed uses QEMU and swtpm; kube-vm has no TPM, so `ginit` serves a software
TPM (`pkg/vtpm`) through `/dev/vtpmx` and can run `shirudo init` itself before it
hands over to the guest's init. `shirudo-vm.sh` automates the whole flow.

## Quick start

```bash
bash shirudo.sh kernel                       # Shirudo kernel (see README)
bash ginit.sh ...                            # busybox initramfs, then shirudo.sh initramfs
bash shirudo-vm.sh prereqs                   # host packages (apt)
bash shirudo-vm.sh all                       # bundle, initramfs, disk, boot, example, test
```

`all` ends with `verdict: ok` from `shirudo attest verify` on the operator side.
Each step also runs alone: `bundle`, `initramfs`, `disk`, `start`, `example`,
`test` and `stop`. Paths and names are environment variables at the top of the
script (`SHIRUDO_SRC`, `KERNEL`, `BASE_INITRAMFS`, `DOCKERFILE`, `VM_NAME`, ...).
`kubevmctl` runs through `sudo`, because the control socket is root-only.

## What the steps do

| Step | Result |
| --- | --- |
| `bundle` | Builds Shirudo in its container, fetches the pinned CI kernel artifact for the BTF, and runs `make -C testing test-vm-bundle`. This produces the operator keys, a dm-verity **runtime image**, signed **config images** and a bootstrap `shirudo.conf`. |
| `initramfs` | Takes the Shirudo initramfs, replaces `/init` with a fresh static `ginit`, and adds `/usr/bin/shirudo`, `/etc/shirudo/keys/cert.der` and `/etc/shirudo/shirudo.conf` (the authenticated bootstrap settings). |
| `disk` | Builds an Ubuntu disk with systemd and sshd (`kubevmctl build-disk`) and copies the runtime and config images to `/var/lib/shirudo/images`. |
| `start` | Boots the guest. `ginit` mounts the root disk, starts the vTPM, runs `shirudo init`, and carries `/run` into the new root. |
| `example` | Builds `basic.upatch` and its signed unload directive with the operator key the runtime trusts. |
| `test` | `status`, `upatch load`, `list`, `unload`, reload, `attest`, and `attest verify` on the operator. |

## Kernel command line

```
lsm=bpf bpf.keyring_unsealed=1 dm_verity.keyring_unsealed=1 \
newroot=/dev/vda entrypoint=/lib/systemd/systemd \
ginit.vtpm=ephemeral ginit.shirudo=init
```

* `ginit.vtpm=ephemeral|1` turns the vTPM on. `1` keeps its state on the root
  volume, `ephemeral` discards it at power off. A real deployment needs the
  persistent form, otherwise the NV register does not survive a reboot.
* `ginit.shirudo=init` runs `shirudo init` from the initramfs, the way Shirudo's
  dracut unit does: the root volume appears at `/sysroot`, `/etc/initrd-release`
  marks the initramfs, and `RLIMIT_MEMLOCK` is unlimited. A failure powers the
  guest off. `ginit.shirudo=try` logs the failure and keeps booting.
* `bpf.keyring_unsealed=1 dm_verity.keyring_unsealed=1` leave the kernel keyrings
  open until `shirudo init` enrols the certificates and seals them.
* Leave out `console=` and `--serial-console`. With the Shirudo kernel, ttyS0
  writes stall after the first byte and systemd never reaches sshd.

After `init`, use the authenticated runtime, not a copy of the binary:
`/run/shirudo/runtime/usr/bin/shirudo status --show-full`.

## vTPM commands Shirudo needed

Shirudo failed on the first TPM call, and then on each missing command, so the
vTPM gained:

* audit sessions (`TPMA_SESSION_AUDIT` on HMAC sessions) - `ReadClock` returned
  `TPM_RC_ATTRIBUTES` (0x982) without it;
* `PolicyNvWritten`, `PolicySigned` and `NV_Certify` - without them `shirudo init`
  stopped with `register policy assertion: rc=0x000b0143`, the kernel resource
  manager's form of `TPM_RC_COMMAND_CODE`.

## Limits

* The TPM has no manufacturer endorsement certificate, so use
  `attest verify --ak-name` (as `test` does) rather than an EK CA bundle.
* PCR 11 holds no phase measurement, which `shirudo init` reports as a note.
* The bundle build downloads an Ubuntu 26.04 cloud image (about 600 MB) and
  needs `libguestfs-tools`, `dracut-core`, `swtpm` and Docker.
