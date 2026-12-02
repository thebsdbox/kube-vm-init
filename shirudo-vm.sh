#!/usr/bin/env bash
# Run Shirudo under kube-vm with the ginit vTPM: build the signed bundle,
# repack the initramfs, prepare an OS disk, boot it and exercise Shirudo.
#
#   bash shirudo-vm.sh prereqs     install host packages (needs sudo, apt)
#   bash shirudo-vm.sh bundle      build Shirudo and its dm-verity bundle
#   bash shirudo-vm.sh initramfs   repack the Shirudo initramfs around ginit
#   bash shirudo-vm.sh disk        build an OS disk that carries the images
#   bash shirudo-vm.sh start       boot the VM (runs `shirudo init`)
#   bash shirudo-vm.sh example     sign the example upatches
#   bash shirudo-vm.sh test        status, load, unload, attest and verify
#   bash shirudo-vm.sh stop        stop and delete the VM
#   bash shirudo-vm.sh all         bundle, initramfs, disk, start, example, test
#
# See docs/shirudo-vtpm.md.
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
out=${OUTPUT_DIR:-"$repo/output"}

SHIRUDO_SRC=${SHIRUDO_SRC:-$HOME/shirudo}
KERNEL=${KERNEL:-$out/linux-shirudo-amd64}
BASE_INITRAMFS=${BASE_INITRAMFS:-$out/initramfs-shirudo.cpio.gz}
INITRAMFS=${INITRAMFS:-$out/initramfs-shirudo-init.cpio.gz}
VM_NAME=${VM_NAME:-shirudo-vtpm}
VM_MEM=${VM_MEM:-2048}
VM_CPU=${VM_CPU:-2}
DISK_DIR=${DISK_DIR:-/tmp/shirudo-vm}
BASE_DISK=${BASE_DISK:-$DISK_DIR/base.img}
DISK=${DISK:-$DISK_DIR/shirudo-verity.img}
# Dockerfile with systemd and sshd, used to build the OS disk.
DOCKERFILE=${DOCKERFILE:-$HOME/kube-vm/Dockerfiles/Dockerfile_ubuntu}
SSH_USER=${SSH_USER:-ubuntu}
SSH_PASSWORD=${SSH_PASSWORD:-ubuntu}
# "init" powers the guest off when `shirudo init` fails, "try" keeps booting.
GINIT_SHIRUDO=${GINIT_SHIRUDO:-init}
EXAMPLE_DIR=${EXAMPLE_DIR:-$out/shirudo-example}

bundle_dir=$SHIRUDO_SRC/build/test-vm/host-bundle-bpf-next-verity
operator_keys=${OPERATOR_KEYS:-/tmp/shirudo-test-vm-private-$(id -u)/operator-keys/keys}
runtime_bin=/run/shirudo/runtime/usr/bin/shirudo
log=$out/shirudo-vm.log

die() {
    echo "shirudo-vm: $*" >&2
    exit 1
}

note() { echo "shirudo-vm: $*" >&2; }

require() {
    for tool in "$@"; do
        command -v "$tool" >/dev/null || die "required command not found: $tool"
    done
}

kubevm() { sudo kubevmctl "$@"; }

build_image() {
    docker images shirudo-build --format '{{.Repository}}:{{.Tag}}' | head -n1
}

# shirudo_container runs a command in Shirudo's build container. The operator
# binary is dynamic, and Shirudo refuses to run without unlimited locked memory.
shirudo_container() {
    local image
    image=$(build_image)
    [[ -n "$image" ]] || die "no shirudo-build image; run '$0 bundle' first"
    docker run --rm --user "$(id -u):$(id -g)" --ulimit memlock=-1:-1 \
        -e "PATH=$SHIRUDO_SRC/tools/shirudo-build:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
        -v "$SHIRUDO_SRC:$SHIRUDO_SRC" -v "$out:$out" -v "$HOME:$HOME" -w "$SHIRUDO_SRC" \
        "$image" "$@"
}

cmd_prereqs() {
    sudo apt-get install -y --no-install-recommends libguestfs-tools dracut-core \
        swtpm swtpm-tools qemu-utils isc-dhcp-client cryptsetup-bin e2fsprogs cpio gzip
}

cmd_bundle() {
    require docker make git
    [[ -d "$SHIRUDO_SRC/.git" ]] ||
        git clone https://github.com/shirudo-dev/shirudo "$SHIRUDO_SRC"
    cd -- "$SHIRUDO_SRC"
    # Pinned CI kernel artifact: it carries the vmlinux BTF the bundle builds against.
    testing/vm/kernel-artifact.sh fetch
    make -C testing test-vm-bundle
    [[ -s "$bundle_dir/verity/runtime.img" ]] || die "bundle build left no runtime image"
    # The operator binary and signer for `shirudo example`.
    docker run --rm --user "$(id -u):$(id -g)" --ulimit memlock=-1:-1 -v "$PWD:$PWD" -w "$PWD" \
        "$(build_image)" sh -c 'make -j"$(nproc)" all shirudo-build'
    note "bundle ready: $bundle_dir"
}

cmd_initramfs() {
    require go cpio gzip
    [[ -s "$BASE_INITRAMFS" ]] || die "base initramfs not found: $BASE_INITRAMFS"
    [[ -d "$bundle_dir/verity" ]] || die "no bundle; run '$0 bundle' first"
    local stage
    stage=$(mktemp -d)
    trap 'rm -rf -- "$stage"' RETURN
    mkdir -p "$out"
    # An unprivileged unpack cannot create device nodes; ginit mounts devtmpfs.
    (cd -- "$stage" && zcat -- "$BASE_INITRAMFS" | cpio -id --quiet --no-absolute-filenames 2>/dev/null || true)
    [[ -e "$stage/bin/busybox" ]] || die "unpacking $BASE_INITRAMFS failed"
    (cd -- "$repo" && CGO_ENABLED=0 go build -ldflags '-s -w -extldflags -static' -o "$stage/init" .)
    # The bootstrap binary, the operator certificate it trusts and the
    # authenticated bootstrap settings, as Shirudo's dracut module installs them.
    install -m 0755 "$bundle_dir/root/usr/local/bin/shirudo" "$stage/usr/bin/shirudo"
    install -d -m 0755 "$stage/etc/shirudo/keys"
    install -m 0644 "$bundle_dir/fixtures/cert.der" "$stage/etc/shirudo/keys/cert.der"
    install -m 0644 "$bundle_dir/verity/bootstrap.conf" "$stage/etc/shirudo/shirudo.conf"
    # Shirudo refuses configuration below a directory another user can write.
    chmod 0755 "$stage"
    (cd -- "$stage" && find . | cpio -o -H newc --owner 0:0 --quiet | gzip -9) >"$INITRAMFS"
    note "wrote $INITRAMFS"
}

cmd_disk() {
    require sudo kubevmctl
    mkdir -p "$DISK_DIR"
    if [[ ! -s "$BASE_DISK" ]]; then
        [[ -f "$DOCKERFILE" ]] || die "Dockerfile not found: $DOCKERFILE"
        kubevm build-disk -t shirudo-ubuntu -f "$DOCKERFILE" \
            --disk-dir "$DISK_DIR" --disk-image "$(basename "$BASE_DISK")"
        sudo chown "$(id -u)" "$BASE_DISK"
    fi
    cp --sparse=always -- "$BASE_DISK" "$DISK"
    local mnt images
    mnt=$(mktemp -d)
    # shellcheck disable=SC2064
    trap "sudo umount '$mnt' 2>/dev/null || true; rmdir '$mnt'" RETURN
    sudo mount -o loop "$DISK" "$mnt"
    images=$mnt/var/lib/shirudo/images
    sudo mkdir -p "$images"
    for ext in img verity p7s roothash; do
        sudo install -m 0644 "$bundle_dir/verity/runtime.$ext" "$images/runtime.$ext"
    done
    for f in "$bundle_dir"/verity/config-boot-keys.*; do
        sudo install -m 0600 "$f" "$images/"
    done
    sudo umount "$mnt"
    # --auto-cow needs a disk the calling user owns.
    sudo chown "$(id -u)" "$DISK"
    note "wrote $DISK"
}

vm_ip() {
    kubevm list 2>/dev/null | awk -v n="$VM_NAME" '$0 ~ n { for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) { print $i; exit } }'
}

vm_ssh() {
    local ip
    ip=$(vm_ip)
    [[ -n "$ip" ]] || die "VM $VM_NAME has no address"
    sudo KUBEVM_SSH_PASSWORD="$SSH_PASSWORD" kubevmctl ssh "$ip" -l "$SSH_USER" \
        --insecure-ignore-host-key -- "$@"
}

cmd_start() {
    require sudo kubevmctl
    for f in "$KERNEL" "$INITRAMFS" "$DISK"; do
        [[ -s "$f" ]] || die "missing $f"
    done
    kubevm delete --uid "$VM_NAME" >/dev/null 2>&1 || true
    # No console= and no --serial-console: with this kernel ttyS0 writes stall,
    # which blocks systemd before sshd starts.
    kubevm start --uid "$VM_NAME" --kernel "$KERNEL" --initrd "$INITRAMFS" \
        --block "$DISK" --auto-cow --mem "$VM_MEM" --cpu "$VM_CPU" --nat --vsock 1024 -d \
        --cmdline "reboot=t hostname=shirudo dhcp=true dns=8.8.8.8 ip=dhcp lsm=bpf bpf.keyring_unsealed=1 dm_verity.keyring_unsealed=1 newroot=/dev/vda entrypoint=/lib/systemd/systemd ginit.vsock_port=1024 ginit.vtpm=ephemeral ginit.shirudo=$GINIT_SHIRUDO"
    local i
    for i in $(seq 1 60); do
        if kubevm init-logs --uid "$VM_NAME" 2>/dev/null | grep -q 'shirudo init completed'; then
            break
        fi
        sleep 1
    done
    kubevm init-logs --uid "$VM_NAME" | grep -E 'shirudo|vTPM' | tee "$log" | tail -n 8
    grep -q 'shirudo init completed' "$log" || die "shirudo init did not complete (see $log)"
    for i in $(seq 1 60); do
        vm_ssh true 2>/dev/null && return 0
        sleep 2
    done
    die "ssh did not come up"
}

cmd_example() {
    mkdir -p "$EXAMPLE_DIR"
    local keys=$EXAMPLE_DIR/keys payload
    # Use the operator key the bundle's runtime trusts.
    mkdir -p "$keys"
    cp -- "$operator_keys"/* "$keys/"
    cp -- "$SHIRUDO_SRC/testing/fixtures/basic.bpf.c" "$EXAMPLE_DIR/basic.bpf.c"
    shirudo_container ./shirudo build testing/fixtures/basic.bpf.c --keys-dir "$keys" \
        --vmlinux vendor/linux/vmlinux.h -o "$EXAMPLE_DIR/basic.upatch"
    # The unload directive names the payload digest of the upatch it removes.
    payload=$(shirudo_container ./shirudo upatch info "$EXAMPLE_DIR/basic.upatch" --json |
        python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')
    shirudo_container ./shirudo build --unload basic --payload-sha256 "$payload" \
        --keys-dir "$keys" -o "$EXAMPLE_DIR/basic.unload.upatch"
}

cmd_test() {
    local nonce=00112233445566778899aabbccddeeff ak
    for f in basic.upatch basic.unload.upatch; do
        [[ -s "$EXAMPLE_DIR/$f" ]] || die "missing $EXAMPLE_DIR/$f; run '$0 example'"
        vm_ssh "cat > /tmp/$f" <"$EXAMPLE_DIR/$f"
    done
    vm_ssh "sudo $runtime_bin status | sed -n 1,16p"
    vm_ssh "sudo $runtime_bin upatch load /tmp/basic.upatch"
    vm_ssh "sudo $runtime_bin upatch list"
    vm_ssh "sudo $runtime_bin upatch unload /tmp/basic.unload.upatch"
    vm_ssh "sudo $runtime_bin upatch load /tmp/basic.upatch"
    vm_ssh "sudo $runtime_bin attest --nonce=$nonce | cat" >"$EXAMPLE_DIR/evidence.json"
    ak=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['ak']['name'])" "$EXAMPLE_DIR/evidence.json")
    shirudo_container ./shirudo attest verify --evidence="$EXAMPLE_DIR/evidence.json" \
        --nonce="$nonce" --ak-name="$ak" | tee "$out/shirudo-verify.log" | tail -n 12
    grep -q '^verdict: ok' "$out/shirudo-verify.log" || die "attestation did not verify"
    note "ok"
}

cmd_stop() {
    kubevm stop --uid "$VM_NAME" >/dev/null 2>&1 || true
    kubevm delete --uid "$VM_NAME" >/dev/null 2>&1 || true
}

case "${1:-}" in
    prereqs) cmd_prereqs ;;
    bundle) cmd_bundle ;;
    initramfs) cmd_initramfs ;;
    disk) cmd_disk ;;
    start) cmd_start ;;
    example) cmd_example ;;
    test) cmd_test ;;
    stop) cmd_stop ;;
    all)
        cmd_bundle
        cmd_initramfs
        cmd_disk
        cmd_start
        cmd_example
        cmd_test
        ;;
    *) die "usage: $0 prereqs|bundle|initramfs|disk|start|example|test|stop|all" ;;
esac
