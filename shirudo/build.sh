#!/usr/bin/env bash
# Unified host driver and internal Docker build stages.
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
out=$(realpath -m -- "${OUTPUT_DIR:-$repo/output}")
assets=$(realpath -m -- "${SHIRUDO_DIR:-$repo/shirudo}")
KERNEL_VERSION=${KERNEL_VERSION:-7.3.6}
SHIRUDO_IMAGE=${SHIRUDO_IMAGE:-shirudo-assets:local}
SHIRUDO_TOOLS_IMAGE=${SHIRUDO_TOOLS_IMAGE:-shirudo-tools:local}
SHIRUDO_OS_IMAGE=${SHIRUDO_OS_IMAGE:-shirudo-ubuntu:local}
KERNEL=${KERNEL:-$out/linux-shirudo-amd64}
INITRAMFS=${INITRAMFS:-$out/initramfs-shirudo.cpio.gz}
RUNTIME=${RUNTIME:-$assets/shirudo-runtime.tar.gz}
VM_NAME=${VM_NAME:-shirudo-vtpm}
VM_MEM=${VM_MEM:-2048}
VM_CPU=${VM_CPU:-2}
DISK_DIR=$(realpath -m -- "${DISK_DIR:-/var/lib/kube-vm/base-disks}")
BASE_DISK=${BASE_DISK:-$assets/base.img}
DISK=${DISK:-$DISK_DIR/shirudo-verity.img}
DOCKERFILE=${DOCKERFILE:-$repo/shirudo/ubuntu.Dockerfile}
SSH_USER=${SSH_USER:-ubuntu}
SSH_PASSWORD=${SSH_PASSWORD:-ubuntu}
GINIT_SHIRUDO=${GINIT_SHIRUDO:-init}
EXAMPLE_DIR=$(realpath -m -- "${EXAMPLE_DIR:-$assets/examples}")
runtime_bin=/run/shirudo/runtime/usr/bin/shirudo
log=$assets/logs/vm.log

die() { echo "shirudo: $*" >&2; exit 1; }
note() { echo "shirudo: $*" >&2; }
require() {
    local tool
    for tool in "$@"; do command -v "$tool" >/dev/null || die "required command not found: $tool"; done
}

shirudo_periodic_services() {
    printf '%s\n' shirudo-keepalive shirudo-map-export shirudo-bpm-repo-update \
        shirudo-bpm-tree-sync shirudo-xdp-reconcile
}

shirudo_target_files() {
    local service
    printf '%s\n' usr/bin/shirudo usr/bin/shirudo-gen-initrd \
        usr/share/bash-completion/completions/shirudo \
        usr/lib/dracut/modules.d/90shirudo/module-setup.sh \
        usr/lib/udev/rules.d/90-shirudo-xdp-reconcile.rules \
        usr/lib/systemd/system/shirudo.service \
        usr/lib/systemd/system/shirudo-initrd.service \
        etc/shirudo/shirudo.conf etc/shirudo/keys/cert.der \
        var/lib/shirudo/keys/cert.der \
        etc/systemd/system/shirudo.service.d/runtime.conf
    while IFS= read -r service; do
        printf '%s\n' "usr/lib/systemd/system/$service.service" \
            "usr/lib/systemd/system/$service.timer" \
            "etc/systemd/system/$service.service.d/runtime.conf"
    done < <(shirudo_periodic_services)
}

release_assets() {
    printf '%s\n' "linux-$KERNEL_VERSION-amd64" \
        initramfs-init.cpio.gz initramfs-busybox.cpio.gz initramfs.cpio.gz \
        linux-shirudo-amd64 initramfs-shirudo.cpio.gz shirudo-runtime.tar.gz
}

cmd_check() {
    require docker sha256sum
    [[ "$KERNEL_VERSION" =~ ^([3-9]|[1-9][0-9]+)\.[0-9]+(\.[0-9]+)?$ ]] || die "invalid KERNEL_VERSION"
    [[ -z "${JOBS:-}" || "${JOBS:-}" =~ ^[1-9][0-9]*$ ]] || die "JOBS must be a positive integer"
    docker buildx version >/dev/null
    docker info >/dev/null
    note "Docker/Buildx ready; Ubuntu 26.04, OpenSSL ML-DSA and all build tools are provided by the image"
}

build_image() {
    local target=$1 image=$2
    local -a args=(--platform linux/amd64 --load --ulimit memlock=-1:-1
        --target "$target" --tag "$image" --file "$repo/initrd.Dockerfile"
        --build-arg "KERNEL_VERSION=$KERNEL_VERSION")
    if [[ -n "${JOBS:-}" ]]; then args+=(--build-arg "JOBS=$JOBS"); fi
    if [[ -n "${LLVM:-}" ]]; then args+=(--build-arg "LLVM=$LLVM"); fi
    if [[ -n "${SHIRUDO_REF:-}" ]]; then args+=(--build-arg "SHIRUDO_REF=$SHIRUDO_REF"); fi
    docker buildx build "${args[@]}" "$repo"
}

cmd_build() {
    cmd_check
    build_image shirudo-assets "$SHIRUDO_IMAGE"
    mkdir -p -- "$out" "$assets"
    (
        stage=$(mktemp -d "$out/.shirudo-export.XXXXXXXX")
        exporter=
        cleanup() {
            if [[ -n "$exporter" ]]; then docker rm -f "$exporter" >/dev/null 2>&1 || true; fi
            rm -rf -- "$stage"
        }
        trap cleanup EXIT
        # Like ginit.sh: create a stopped container, copy its files, remove it.
        exporter=$(docker create "$SHIRUDO_IMAGE" null)
        docker cp "$exporter:/artifacts/." "$stage/"
        while IFS= read -r asset; do
            [[ -s "$stage/$asset" ]] || die "missing container artifact: $asset"
        done < <(release_assets)
        (cd -- "$stage" && sha256sum --check SHA256SUMS)
        # Failed builds/copies leave previous outputs untouched. Once all new
        # files validate, replace the assets and publish the manifest last.
        rm -f -- "$out/SHA256SUMS" "$assets/SHA256SUMS"
        while IFS= read -r asset; do
            if [[ "$asset" == shirudo-runtime.tar.gz ]]; then
                mv -f -- "$stage/$asset" "$assets/$asset"
            else
                mv -f -- "$stage/$asset" "$out/$asset"
            fi
        done < <(release_assets)
        grep -v '  shirudo-runtime.tar.gz$' "$stage/SHA256SUMS" > "$out/SHA256SUMS"
        grep '  shirudo-runtime.tar.gz$' "$stage/SHA256SUMS" > "$assets/SHA256SUMS"
    )
    note "kernels/ramdisks: $out; signed runtime: $assets"
}

cmd_checksums() {
    require sha256sum
    (cd -- "$out" && sha256sum --check SHA256SUMS)
    (cd -- "$assets" && sha256sum --check SHA256SUMS)
}

cmd_prereqs() {
    note "Install Docker Engine and its Buildx plugin, then run '$0 check'."
    note "No host Ubuntu 26.04, OpenSSL, LLVM, Go, libguestfs or signing tools are needed."
    note "Use a Docker daemon/builder that permits --ulimit memlock=-1:-1."
}

kubevm() { sudo kubevmctl "$@"; }

install_disk_runtime() {
    local root=$1 source=$2 name ext file mode service
    local images=$root/var/lib/shirudo/images
    local command=$root/usr/local/bin/shirudo
    local -a files=()
    for name in runtime config-boot-keys; do
        for ext in img verity p7s roothash; do files+=("$name.$ext"); done
    done
    for file in "${files[@]}"; do
        [[ -f "$source/$file" && -s "$source/$file" && ! -L "$source/$file" ]] || die "invalid runtime file: $file"
    done
    while IFS= read -r file; do
        [[ -f "$source/target/$file" && -s "$source/target/$file" && ! -L "$source/target/$file" ]] ||
            die "missing target userland: $file; rebuild the Shirudo assets"
    done < <(shirudo_target_files)
    sudo install -d -m 0700 "$root/var/lib/shirudo" "$images" "$root/var/lib/shirudo/keys"
    sudo install -d -m 0755 "$root/usr/local/bin"
    for file in "${files[@]}"; do
        sudo install -m 0600 "$source/$file" "$images/$file"
        sudo cmp -- "$source/$file" "$images/$file" || die "disk copy verification failed: $file"
    done
    while IFS= read -r file; do
        mode=0644
        case "$file" in
            usr/bin/*|usr/lib/dracut/*) mode=0755 ;;
            etc/shirudo/shirudo.conf) mode=0600 ;;
        esac
        sudo install -D -m "$mode" "$source/target/$file" "$root/$file"
        sudo cmp -- "$source/target/$file" "$root/$file" || die "target copy verification failed: $file"
    done < <(shirudo_target_files)
    sudo install -d -m 0755 "$root/etc/systemd/system/sysinit.target.wants" \
        "$root/etc/systemd/system/timers.target.wants"
    sudo ln -sfnT /usr/lib/systemd/system/shirudo.service \
        "$root/etc/systemd/system/sysinit.target.wants/shirudo.service"
    while IFS= read -r service; do
        sudo ln -sfnT "/usr/lib/systemd/system/$service.timer" \
            "$root/etc/systemd/system/timers.target.wants/$service.timer"
    done < <(shirudo_periodic_services)
    # Keep the executable inside the authenticated dm-verity filesystem.
    # This absolute guest link is intentionally dangling on an offline disk;
    # ginit carries the verified /run mount into the guest root at boot.
    sudo ln -sfnT -- "$runtime_bin" "$command"
    [[ "$(sudo readlink -- "$command")" == "$runtime_bin" ]] || die "Shirudo command link was not installed"
}

build_os_disk() {
    require docker truncate mkfs.ext4
    [[ -f "$DOCKERFILE" ]] || die "Dockerfile not found: $DOCKERFILE"
    docker buildx build --platform linux/amd64 --load --tag "$SHIRUDO_OS_IMAGE" \
        --file "$DOCKERFILE" "$repo"
    (
        local stage exporter=
        stage=$(mktemp -d "$assets/.shirudo-os.XXXXXXXX")
        cleanup() {
            if [[ -n "$exporter" ]]; then docker rm -f "$exporter" >/dev/null 2>&1 || true; fi
            sudo rm -rf -- "$stage"
        }
        trap cleanup EXIT
        mkdir "$stage/root"
        exporter=$(docker create "$SHIRUDO_OS_IMAGE" null)
        docker export "$exporter" | sudo tar -xpf - --numeric-owner -C "$stage/root"
        truncate -s "${DISK_SIZE:-2500M}" "$stage/base.img"
        sudo mkfs.ext4 -q -F -d "$stage/root" "$stage/base.img"
        sudo chmod 0600 "$stage/base.img"
        sudo chown root:root "$stage/base.img"
        sudo mv -f -- "$stage/base.img" "$BASE_DISK"
    )
}

cmd_disk() {
    require sudo tar cmp readlink mount umount
    [[ -s "$RUNTIME" ]] || die "missing $RUNTIME; run '$0 build' first"
    [[ "$BASE_DISK" != "$DISK" ]] || die "BASE_DISK and DISK must differ"
    local status
    (
        local stage mnt name ext pending= mounted=false
        local -a files=()
        stage=$(mktemp -d)
        mnt=$stage/mnt
        mkdir "$mnt" "$stage/images"
        cleanup() {
            if [[ "$mounted" == true ]]; then sudo umount "$mnt" || return; fi
            if [[ -n "$pending" ]]; then sudo rm -f -- "$pending"; fi
            rm -rf -- "$stage"
        }
        trap cleanup EXIT
        for name in runtime config-boot-keys; do
            for ext in img verity p7s roothash; do files+=("$name.$ext"); done
        done
        while IFS= read -r name; do files+=("target/$name"); done < <(shirudo_target_files)
        tar -xzf "$RUNTIME" -C "$stage/images" --no-same-owner -- "${files[@]}" ||
            die "runtime archive lacks the target deployment; rebuild with '$0 build'"
        for name in "${files[@]}"; do
            [[ -f "$stage/images/$name" && -s "$stage/images/$name" && ! -L "$stage/images/$name" ]] || die "invalid runtime file: $name"
        done
        mkdir -p -- "$assets" "$(dirname "$BASE_DISK")"
        sudo install -d -m 0755 "$DISK_DIR"
        if ! sudo test -s "$BASE_DISK"; then
            build_os_disk
        fi
        # Publish a new inode only after successful installation/unmount. VMs
        # already using the previous base keep their original backing file.
        pending=$(sudo mktemp "$DISK_DIR/.shirudo-disk.XXXXXXXX")
        sudo cp --sparse=always -- "$BASE_DISK" "$pending" || die "copy base disk failed"
        sudo mount -o loop "$pending" "$mnt" || die "mount disk failed"
        mounted=true
        install_disk_runtime "$mnt" "$stage/images"
        sudo umount "$mnt" || die "unmount disk failed"
        mounted=false
        sudo chmod 0600 "$pending" || die "chmod disk failed"
        sudo chown root:root "$pending" || die "chown disk failed"
        sudo mv -f -- "$pending" "$DISK" || die "publish disk failed"
        pending=
    )
    status=$?
    [[ "$status" == 0 ]] || return "$status"
    note "wrote $DISK"
    note "installed and verified all eight signed runtime/config files in /var/lib/shirudo/images"
    note "installed target executable, bootstrap config/certificate, initrd tools, systemd services/timers and runtime drop-ins"
    note "installed /usr/local/bin/shirudo -> $runtime_bin (available after successful Shirudo bootstrap)"
}

vm_ssh() {
    sudo KUBEVM_SSH_PASSWORD="$SSH_PASSWORD" kubevmctl ssh "$VM_NAME" -l "$SSH_USER" \
        --insecure-ignore-host-key -- "$@"
}

cmd_start() {
    require sudo kubevmctl python3
    local file i
    for file in "$KERNEL" "$INITRAMFS" "$DISK"; do sudo test -s "$file" || die "missing $file"; done
    mkdir -p -- "${log%/*}"
    # ttyS0 writes stall with this kernel; deliberately omit console=.
    kubevm start --uid "$VM_NAME" --kernel "$KERNEL" --initrd "$INITRAMFS" \
        --block "$DISK" --auto-cow --mem "$VM_MEM" --cpu "$VM_CPU" --nat --vsock 1024 -d \
        --cmdline "reboot=t hostname=shirudo dhcp=true dns=8.8.8.8 ip=dhcp lsm=bpf bpf.keyring_unsealed=1 dm_verity.keyring_unsealed=1 newroot=/dev/vda entrypoint=/lib/systemd/systemd ginit.vsock_port=1024 ginit.log_port=1025 ginit.vtpm=ephemeral ginit.shirudo=$GINIT_SHIRUDO" || return
    for i in {1..60}; do
        if kubevm init-logs --uid "$VM_NAME" 2>/dev/null | grep -q 'shirudo init completed'; then break; fi
        sleep 1
    done
    kubevm init-logs --uid "$VM_NAME" | tee "$log" | grep -E 'shirudo|vTPM' | tail -n 8
    grep -q 'shirudo init completed' "$log" || die "shirudo init did not complete (see $log)"
    for i in {1..60}; do
        if vm_ssh true 2>/dev/null; then
            vm_ssh "sudo test -x '$runtime_bin' && sudo systemctl is-active --quiet shirudo.service" ||
                die "guest booted without the authenticated runtime or active shirudo.service; inspect init/journal logs"
            vm_ssh "sudo '$runtime_bin' status --json" > "$assets/logs/status.json"
            python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); sys.exit(0 if s["status"] == "ok" else 1)' \
                "$assets/logs/status.json" || die "Shirudo status is not ok; see $assets/logs/status.json"
            return 0
        fi
        sleep 2
    done
    die "ssh did not come up"
}

cmd_example() {
    require docker
    docker image inspect "$SHIRUDO_IMAGE" >/dev/null || die "build the matching local asset image first"
    mkdir -p -- "$EXAMPLE_DIR"
    (
        exporter=$(docker create "$SHIRUDO_IMAGE" null)
        trap 'docker rm -f "$exporter" >/dev/null 2>&1 || true' EXIT
        docker cp "$exporter:/test-fixtures/." "$EXAMPLE_DIR/"
    )
    note "matching signed example upatches extracted to $EXAMPLE_DIR (no private keys)"
}

cmd_test() {
    require docker python3
    mkdir -p -- "$assets/logs"
    local nonce=00112233445566778899aabbccddeeff ak file
    for file in basic.upatch basic.unload.upatch; do
        [[ -s "$EXAMPLE_DIR/$file" ]] || die "missing $EXAMPLE_DIR/$file; run '$0 example'"
        vm_ssh "cat > /tmp/$file" < "$EXAMPLE_DIR/$file"
    done
    vm_ssh "sudo test -x /usr/local/bin/shirudo && test \"\$(readlink /usr/local/bin/shirudo)\" = '$runtime_bin'"
    vm_ssh "sudo /usr/local/bin/shirudo status | sed -n 1,16p"
    vm_ssh "sudo $runtime_bin upatch load /tmp/basic.upatch"
    vm_ssh "sudo $runtime_bin upatch list"
    vm_ssh "sudo $runtime_bin upatch unload /tmp/basic.unload.upatch"
    vm_ssh "sudo $runtime_bin upatch load /tmp/basic.upatch"
    vm_ssh "sudo $runtime_bin attest --nonce=$nonce | cat" > "$EXAMPLE_DIR/evidence.json"
    ak=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ak"]["name"])' "$EXAMPLE_DIR/evidence.json")
    # Only the optional VM test needs the operator image. BuildKit reuses the
    # same cached Ubuntu stage; the host never needs its OpenSSL or libraries.
    build_image shirudo-tools "$SHIRUDO_TOOLS_IMAGE"
    docker run --rm --ulimit memlock=-1:-1 -v "$EXAMPLE_DIR:/evidence:ro" "$SHIRUDO_TOOLS_IMAGE" \
        attest verify --evidence=/evidence/evidence.json --nonce="$nonce" --ak-name="$ak" |
        tee "$assets/logs/verify.log" | tail -n 12
    grep -q '^verdict: ok' "$assets/logs/verify.log" || die "attestation did not verify"
    note "ok"
}

cmd_stop() {
    kubevm stop --uid "$VM_NAME" >/dev/null 2>&1 || true
    kubevm delete --uid "$VM_NAME" >/dev/null 2>&1 || true
}

usage() {
    cat <<'EOF'
Usage: bash shirudo/build.sh COMMAND
  check            Check Docker/Buildx access (no host compiler/OpenSSL checks)
  prereqs          Show the Docker-only build prerequisites
  build            Build all release assets in Ubuntu 26.04; extract on success
  checksums        Verify the extracted SHA256SUMS manifest
  disk             Publish a ready-to-boot base disk in /var/lib/kube-vm/base-disks
  start            Boot the Shirudo VM and wait for bootstrap/SSH
  example          Extract matching signed public upatches from the asset image
  test             Exercise the VM; verify attestation in the Ubuntu tools image
  stop             Stop and delete the test VM
  all              build, disk, start, example, test

Defaults: OUTPUT_DIR=<repository>/output, KERNEL_VERSION=7.3.6,
SHIRUDO_IMAGE=shirudo-assets:local. JOBS, LLVM and SHIRUDO_REF are Docker
build arguments, not host toolchains/checkouts. Runtime, examples and logs
live in ./shirudo. See shirudo/README.md.
EOF
}

internal_setup() {
    out=${OUTPUT_DIR:-/work/output}
    SHIRUDO_SRC=${SHIRUDO_SRC:-/opt/shirudo}
    LLVM=${LLVM:--20}
    bundle_dir=${TEST_VM_HOST_BUNDLE:-/work/bundle}
    kernel_btf=${BPF_VMLINUX_BTF:-/work/vmlinux}
    BASE_INITRAMFS=$out/initramfs-busybox.cpio.gz
    INITRAMFS=$out/initramfs-shirudo.cpio.gz
    kernel_run=45212180772
    kernel_checksum=9f5e9a11af8e92b09cbdaf09a049e5b0c94d5491f0171f4a6174c421d45327b1
}

build_standard_kernel() {
    bash "$repo/kernel/build.sh" "$KERNEL_VERSION"
    install -m 0644 "$repo/kernel/build-$KERNEL_VERSION/arch/x86/boot/bzImage" \
        "$out/linux-$KERNEL_VERSION-amd64"
}

build_kernel() {
    local work=/work/shirudo-kernel-$kernel_run
    local archive=$work/kernel-ci-source.tar.zst src=$work/linux obj=$work/obj
    local config=$obj/.config fragments=$work/testing/kernel
    local -a kmake=(make -C "$src" O="$obj" ARCH=x86_64 LLVM="$LLVM" LOCALVERSION=)
    mkdir -p -- "$obj"
    if [[ ! -s "$archive" ]]; then
        curl --fail --location --retry 3 --output "$archive.part" \
            "https://github.com/shirudo-dev/shirudo/releases/download/test-kernel-$kernel_run/kernel-ci-source.tar.zst"
        mv -- "$archive.part" "$archive"
    fi
    printf '%s  %s\n' "$kernel_checksum" "$archive" | sha256sum --check
    if [[ ! -f "$work/source-ready" ]]; then
        tar --use-compress-program=zstd -xf "$archive" -C "$work"
        touch "$work/source-ready"
    fi
    "${kmake[@]}" allnoconfig
    (cd -- "$obj" && KCONFIG_CONFIG="$config" "$src/scripts/kconfig/merge_config.sh" \
        -m "$config" "$fragments/kernel-ci.conf" "$fragments/kernel-ci.x86-64.conf" \
        "$repo/shirudo/kernel.config")
    "$src/scripts/config" --file "$config" --set-str LOCALVERSION -shirudo-kube-vm
    "${kmake[@]}" olddefconfig
    local setting
    while IFS= read -r setting; do
        grep -Fxq -- "$setting" "$config" || die "kernel did not enable $setting"
    done < "$repo/shirudo/kernel.config"
    "${kmake[@]}" -j"${JOBS:-$(nproc)}" bzImage
    install -m 0644 "$obj/arch/x86/boot/bzImage" "$out/linux-shirudo-amd64"
    install -m 0644 "$obj/vmlinux" "$kernel_btf"
}

build_bundle() {
    [[ -s "$kernel_btf" && -s "$out/linux-shirudo-amd64" ]] || die "matching Shirudo kernel/BTF missing"
    BUILD_CONTAINER=0 TEST_VM_ARCH=x86_64 BPF_VMLINUX_BTF="$kernel_btf" \
        TEST_VM_HOST_BUNDLE="$bundle_dir" bash "$SHIRUDO_SRC/testing/vm/build-bundle.sh"
    [[ -s "$bundle_dir/verity/runtime.img" ]] || die "bundle build left no runtime image"
}

build_initramfs() {
    require cpio gzip readelf
    local binary=$bundle_dir/root/usr/local/bin/shirudo
    local cert=$bundle_dir/fixtures/cert.der config=$bundle_dir/verity/bootstrap.conf
    local file elf
    for file in "$BASE_INITRAMFS" "$binary" "$cert" "$config"; do
        [[ -s "$file" ]] || die "missing input: $file"
    done
    [[ -x "$binary" ]] || die "not an executable: $binary"
    gzip -t -- "$BASE_INITRAMFS"
    elf=$(LC_ALL=C readelf -W -h -l -d -- "$binary")
    if ! grep -Eq 'Machine:[[:space:]]+Advanced Micro Devices X86-64$' <<<"$elf" ||
        ! grep -Eq 'Type:[[:space:]]+(EXEC|DYN)[[:space:]]' <<<"$elf" ||
        grep -Eq '^[[:space:]]+INTERP[[:space:]]|\(NEEDED\)' <<<"$elf"; then
        die "expected a statically linked x86-64 Shirudo executable"
    fi
    (
        stage=$(mktemp -d "$out/.shirudo-initrd.XXXXXXXX")
        trap 'rm -rf -- "$stage"' EXIT
        install -d -m 0755 "$stage/root" "$stage/root/usr" "$stage/root/usr/bin" \
            "$stage/root/etc" "$stage/root/etc/shirudo" "$stage/root/etc/shirudo/keys"
        install -m 0755 "$binary" "$stage/root/usr/bin/shirudo"
        install -m 0644 "$cert" "$stage/root/etc/shirudo/keys/cert.der"
        install -m 0644 "$config" "$stage/root/etc/shirudo/shirudo.conf"
        cat -- "$BASE_INITRAMFS" > "$stage/archive"
        (cd -- "$stage/root" && find . -print0 |
            cpio --null --quiet --create --format=newc --owner=0:0 | gzip -n) >> "$stage/archive"
        gzip -t -- "$stage/archive"
        mv -f -- "$stage/archive" "$INITRAMFS"
    )
}

build_runtime() {
    local name ext status
    local -a images=()
    for name in runtime config-boot-keys; do
        for ext in img verity p7s roothash; do
            [[ -s "$bundle_dir/verity/$name.$ext" ]] || die "missing signed image: $name.$ext"
            images+=("$name.$ext")
        done
    done
    (
        local stage path input mode service
        stage=$(mktemp -d "$out/.shirudo-target.XXXXXXXX")
        trap 'rm -rf -- "$stage"' EXIT
        local -a deployment=()
        while IFS= read -r path; do
            case "$path" in
                etc/systemd/*) continue ;;
                etc/shirudo/shirudo.conf) input=$bundle_dir/verity/bootstrap.conf ;;
                etc/shirudo/keys/cert.der|var/lib/shirudo/keys/cert.der) input=$bundle_dir/fixtures/cert.der ;;
                usr/bin/*) input=$bundle_dir/root/usr/local/bin/${path##*/} ;;
                usr/share/*) input=$bundle_dir/root/usr/local/share/${path#usr/share/} ;;
                *) input=$bundle_dir/root/$path ;;
            esac
            [[ -f "$input" && -s "$input" && ! -L "$input" ]] || die "missing target package file: $input"
            mode=0644
            case "$path" in
                usr/bin/*|usr/lib/dracut/*) mode=0755 ;;
                etc/shirudo/shirudo.conf) mode=0600 ;;
            esac
            install -D -m "$mode" "$input" "$stage/target/$path"
            if [[ "$path" == usr/lib/systemd/system/*.service ]]; then
                sed -i 's|/usr/local/bin/shirudo|/usr/bin/shirudo|g' "$stage/target/$path"
            fi
        done < <(shirudo_target_files)
        install -D -m 0644 "$bundle_dir/verity/runtime-service.conf" \
            "$stage/target/etc/systemd/system/shirudo.service.d/runtime.conf"
        while IFS= read -r service; do
            path=$stage/target/etc/systemd/system/$service.service.d/runtime.conf
            mkdir -p "${path%/*}"
            printf '[Service]\nExecStart=\n' > "$path"
            grep '^ExecStart=' "$stage/target/usr/lib/systemd/system/$service.service" |
                sed 's|/usr/bin/shirudo|/run/shirudo/runtime/usr/bin/shirudo|g' >> "$path"
        done < <(shirudo_periodic_services)
        while IFS= read -r path; do
            [[ -s "$stage/target/$path" ]] || die "missing deployment file: $path"
            deployment+=("target/$path")
        done < <(shirudo_target_files)
        tar -czf "$out/shirudo-runtime.tar.gz" -C "$bundle_dir/verity" "${images[@]}" \
            -C "$stage" "${deployment[@]}"
    )
    status=$?
    [[ "$status" == 0 ]] || return "$status"
    gzip -t -- "$out/shirudo-runtime.tar.gz"
}

build_examples() {
    local examples=${TEST_FIXTURES_DIR:-/work/test-fixtures}
    local keys=$TEST_VM_HOST_PRIVATE_DIR/operator-keys/keys payload
    mkdir -p "$examples"
    (
        cd -- "$SHIRUDO_SRC"
        export PATH="$SHIRUDO_SRC/tools/shirudo-build:$PATH"
        ./shirudo build testing/fixtures/basic.bpf.c --keys-dir "$keys" \
            --vmlinux vendor/linux/vmlinux.h -o "$examples/basic.upatch"
        payload=$(./shirudo upatch info "$examples/basic.upatch" --json |
            python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')
        ./shirudo build --unload basic --payload-sha256 "$payload" \
            --keys-dir "$keys" -o "$examples/basic.unload.upatch"
    )
}

build_checksums() {
    local file
    while IFS= read -r file; do
        [[ -s "$out/$file" ]] || die "missing release asset: $file"
        if [[ "$file" == *.gz ]]; then gzip -t -- "$out/$file"; fi
    done < <(release_assets)
    (cd -- "$out" && release_assets | xargs sha256sum -- > SHA256SUMS && sha256sum --check SHA256SUMS)
}

internal_main() {
    [[ $# == 1 ]] || die "expected an internal build stage"
    internal_setup
    mkdir -p -- "$out"
    case "$1" in
        standard-kernel) build_standard_kernel ;;
        kernel) build_kernel ;;
        signed)
            [[ "${TEST_VM_HOST_PRIVATE_DIR:-}" == /work/private ]] || die "unexpected private directory"
            trap 'rm -rf -- /work/private' EXIT
            build_bundle
            build_initramfs
            build_runtime
            build_examples
            build_checksums
            ;;
        *) die "unknown internal build stage: $1" ;;
    esac
}

main() {
    if [[ "${1:-}" == _build ]]; then shift; internal_main "$@"; return; fi
    case "${1:---help}:$#" in
        --help:*|-h:*|help:*) usage ;;
        check:1|prereqs:1|build:1|checksums:1|disk:1|start:1|example:1|test:1|stop:1) "cmd_$1" ;;
        all:1) cmd_build; cmd_disk; cmd_start; cmd_example; cmd_test ;;
        *) die "expected one command; see '$0 --help' (build stages now run only inside Docker)" ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi