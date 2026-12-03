#!/usr/bin/env bash
# Offline tests. The Docker test target supplies cpio/gzip; Docker itself,
# downloads, host compilers, sudo, VM boots and real kernels are not needed.
set -euo pipefail

project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export OUTPUT_DIR="$work/output with spaces"
export SHIRUDO_DIR="$work/shirudo assets"
export SHIRUDO_SRC="$work/source"
export TEST_VM_HOST_BUNDLE="$work/bundle"
export BPF_VMLINUX_BTF="$work/vmlinux"
export TEST_VM_HOST_PRIVATE_DIR="$work/private"
export TEST_FIXTURES_DIR="$work/examples"
unset JOBS LLVM SHIRUDO_REF
# shellcheck source=../shirudo/build.sh
source "$project/shirudo/build.sh"
internal_setup
require bash cpio gzip tar sha256sum cmp stat
mkdir -p "$out"

# Eight signed blobs plus an explicitly allowlisted public target deployment.
# No operator secrets or arbitrary files from the build tree may escape.
mkdir -p "$bundle_dir/verity" "$bundle_dir/root/usr/local/bin" "$bundle_dir/fixtures"
printf 'test static shirudo\n' > "$bundle_dir/root/usr/local/bin/shirudo"
printf '#!/bin/bash\n# test initrd generator\n' > "$bundle_dir/root/usr/local/bin/shirudo-gen-initrd"
chmod 0755 "$bundle_dir/root/usr/local/bin/"*
printf 'public test certificate\n' > "$bundle_dir/fixtures/cert.der"
printf 'authenticated test settings\n' > "$bundle_dir/verity/bootstrap.conf"
printf '[Service]\nEnvironmentFile=\nExecStart=\nExecStart=/run/shirudo/runtime/usr/bin/shirudo init\n' \
    > "$bundle_dir/verity/runtime-service.conf"
for path in usr/local/share/bash-completion/completions/shirudo \
    usr/lib/dracut/modules.d/90shirudo/module-setup.sh \
    usr/lib/udev/rules.d/90-shirudo-xdp-reconcile.rules; do
    mkdir -p "${bundle_dir}/root/${path%/*}"
    printf 'test target support file\n' > "$bundle_dir/root/$path"
done
mkdir -p "$bundle_dir/root/usr/lib/systemd/system"
for service in shirudo shirudo-initrd shirudo-keepalive shirudo-map-export \
    shirudo-bpm-repo-update shirudo-bpm-tree-sync shirudo-xdp-reconcile; do
    case "$service" in
        shirudo|shirudo-initrd) args=init ;;
        shirudo-keepalive) args='status --otel' ;;
        shirudo-map-export) args='upatch map --all' ;;
        shirudo-bpm-repo-update) args='bpm upgrade' ;;
        shirudo-bpm-tree-sync) args='bpm tree sync' ;;
        shirudo-xdp-reconcile) args='upatch reconcile' ;;
    esac
    printf '[Service]\nExecStart=/usr/local/bin/shirudo %s\n' "$args" \
        > "$bundle_dir/root/usr/lib/systemd/system/$service.service"
    if [[ "$service" != shirudo && "$service" != shirudo-initrd ]]; then
        printf '[Timer]\nOnBootSec=2min\n' > "$bundle_dir/root/usr/lib/systemd/system/$service.timer"
    fi
done
printf 'operator secret\n' > "$bundle_dir/root/signing_key.pem"
for name in runtime config-boot-keys; do
    for ext in img verity p7s roothash; do
        printf '%s\n' "$name.$ext" > "$bundle_dir/verity/$name.$ext"
    done
done
printf 'PRIVATE TEST FIXTURE\n' > "$bundle_dir/verity/signing_key.pem"
build_runtime
tar -tzf "$out/shirudo-runtime.tar.gz" | sort > "$work/runtime-files"
{
    printf '%s\n' config-boot-keys.{img,verity,p7s,roothash} runtime.{img,verity,p7s,roothash}
    shirudo_target_files | sed 's|^|target/|'
} | sort > "$work/expected-files"
cmp "$work/runtime-files" "$work/expected-files"
mkdir "$work/deployment"
tar -xzf "$out/shirudo-runtime.tar.gz" -C "$work/deployment"
cmp "$bundle_dir/root/usr/local/bin/shirudo" "$work/deployment/target/usr/bin/shirudo"
cmp "$bundle_dir/verity/runtime-service.conf" "$work/deployment/target/etc/systemd/system/shirudo.service.d/runtime.conf"
for service in shirudo-keepalive shirudo-map-export shirudo-bpm-repo-update shirudo-bpm-tree-sync shirudo-xdp-reconcile; do
    grep -q '^ExecStart=/run/shirudo/runtime/usr/bin/shirudo ' \
        "$work/deployment/target/etc/systemd/system/$service.service.d/runtime.conf"
done
cp "$out/shirudo-runtime.tar.gz" "$work/previous-runtime.tar.gz"
mv "$bundle_dir/root/usr/local/bin/shirudo-gen-initrd" "$work/generator"
# Keep the prior valid archive in place: its successful gzip check must not
# mask the packaging subshell's failure when `if` disables Bash errexit.
if (build_runtime) > "$work/missing-userland.log" 2>&1; then die "missing target userland was accepted"; fi
grep -Fq 'missing target package file:' "$work/missing-userland.log"
grep -Fq 'shirudo-gen-initrd' "$work/missing-userland.log"
cmp "$work/previous-runtime.tar.gz" "$out/shirudo-runtime.tar.gz"
[[ -z "$(find "$out" -maxdepth 1 -name '.shirudo-target.*' -print)" ]]
mv "$work/generator" "$bundle_dir/root/usr/local/bin/shirudo-gen-initrd"
mv "$bundle_dir/verity/runtime.p7s" "$work/runtime.p7s"
if (build_runtime) > /dev/null 2>&1; then die "missing signed image was accepted"; fi
cmp "$work/previous-runtime.tar.gz" "$out/shirudo-runtime.tar.gz"
mv "$work/runtime.p7s" "$bundle_dir/verity/runtime.p7s"

# Signed overlay preserves the base and includes both public trust inputs.
# readelf is deliberately stubbed: the fixture is not a real executable.
mkdir -p "$work/base/bin" "$bundle_dir/root/usr/local/bin" "$bundle_dir/fixtures"
printf 'test init\n' > "$work/base/init"
printf 'test busybox\n' > "$work/base/bin/busybox"
(cd "$work/base" && find . -print0 | cpio --null -o -H newc --quiet | gzip -n) > "$BASE_INITRAMFS"
printf 'test static shirudo\n' > "$bundle_dir/root/usr/local/bin/shirudo"
chmod 0755 "$bundle_dir/root/usr/local/bin/shirudo"
printf 'public test certificate\n' > "$bundle_dir/fixtures/cert.der"
printf 'authenticated test settings\n' > "$bundle_dir/verity/bootstrap.conf"
(
    readelf() { printf '  Type: EXEC (Executable file)\n  Machine: Advanced Micro Devices X86-64\n'; }
    build_initramfs
)
gzip -t "$INITRAMFS"
base_size=$(stat -c %s "$BASE_INITRAMFS")
cmp -n "$base_size" "$BASE_INITRAMFS" "$INITRAMFS"
mkdir "$work/unpacked"
dd if="$INITRAMFS" bs=1 skip="$base_size" status=none | gzip -dc |
    (cd "$work/unpacked" && cpio -id --quiet --no-absolute-filenames)
cmp "$bundle_dir/root/usr/local/bin/shirudo" "$work/unpacked/usr/bin/shirudo"
cmp "$bundle_dir/fixtures/cert.der" "$work/unpacked/etc/shirudo/keys/cert.der"
cmp "$bundle_dir/verity/bootstrap.conf" "$work/unpacked/etc/shirudo/shirudo.conf"
[[ "$(stat -c %a "$work/unpacked/etc/shirudo")" == 755 ]]
if (
    readelf() { printf '  Type: EXEC (Executable file)\n  Machine: Advanced Micro Devices X86-64\n  (NEEDED) libc.so\n'; }
    build_initramfs
) > /dev/null 2>&1; then die "a dynamically linked bootstrap was accepted"; fi

# Upstream builder must run directly, using exactly the local kernel BTF.
mkdir -p "$SHIRUDO_SRC/testing/vm"
printf 'local kernel BTF\n' > "$kernel_btf"
printf 'local kernel\n' > "$out/linux-shirudo-amd64"
cat > "$SHIRUDO_SRC/testing/vm/build-bundle.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "$BUILD_CONTAINER" == 0 && "$TEST_VM_ARCH" == x86_64 ]]
[[ "$BPF_VMLINUX_BTF" == "$EXPECTED_BTF" && -s "$BPF_VMLINUX_BTF" ]]
[[ -s "$TEST_VM_HOST_BUNDLE/verity/runtime.img" ]]
printf 'direct-build-with-local-btf\n' > "$OUTPUT_DIR/bundle-check"
EOF
EXPECTED_BTF=$kernel_btf build_bundle
grep -qx 'direct-build-with-local-btf' "$out/bundle-check"

# Manifest validates exactly the seven public release artifacts.
printf 'stock kernel\n' > "$out/linux-$KERNEL_VERSION-amd64"
for name in initramfs-init.cpio.gz initramfs.cpio.gz; do
    cp "$BASE_INITRAMFS" "$out/$name"
done
build_checksums
[[ "$(wc -l < "$out/SHA256SUMS")" == 7 ]]

# Host driver: mock Docker, but use real file copies/checksum validation.
# Launch it in fresh Bash processes so expected failure checks cannot disable
# errexit inside the functions under test.
export FAKE_ASSETS="$work/image-artifacts" FAKE_DOCKER_LOG="$work/docker.log"
mkdir "$FAKE_ASSETS"
cp "$out/"*.cpio.gz "$out/"linux-*-amd64 "$out/shirudo-runtime.tar.gz" "$out/SHA256SUMS" "$FAKE_ASSETS/"
docker() {
    printf '%s\n' "$*" >> "$FAKE_DOCKER_LOG"
    case "$1:${2:-}" in
        buildx:version|info:|image:inspect) return 0 ;;
        buildx:build) [[ "${FAKE_DOCKER_FAIL:-}" != build ]] ;;
        create:*) printf 'test-container\n' ;;
        cp:*)
            [[ "${FAKE_DOCKER_FAIL:-}" != copy ]] || return 9
            [[ "$2" == test-container:/artifacts/. ]] || return 8
            cp -a "$FAKE_ASSETS/." "$3"
            ;;
        rm:*) return 0 ;;
        *) echo "unexpected Docker command: $*" >&2; return 10 ;;
    esac
}
export -f docker
export OUTPUT_DIR="$work/extracted assets"
(cd / && bash "$project/shirudo/build.sh" --help) > "$work/help"
if bash "$project/shirudo/build.sh" not-a-command > /dev/null 2>&1; then die "invalid command succeeded"; fi
JOBS=2 bash "$project/shirudo/build.sh" build
grep -q -- '--platform linux/amd64 --load --ulimit memlock=-1:-1' "$FAKE_DOCKER_LOG"
grep -q -- '--target shirudo-assets' "$FAKE_DOCKER_LOG"
grep -q -- '--build-arg JOBS=2' "$FAKE_DOCKER_LOG"
grep -q -- 'rm -f test-container' "$FAKE_DOCKER_LOG"
[[ "$(wc -l < "$OUTPUT_DIR/SHA256SUMS")" == 6 ]]
[[ "$(wc -l < "$SHIRUDO_DIR/SHA256SUMS")" == 1 ]]
[[ ! -e "$OUTPUT_DIR/shirudo-runtime.tar.gz" ]]
cp "$OUTPUT_DIR/SHA256SUMS" "$work/kernel-sums"
cp "$SHIRUDO_DIR/SHA256SUMS" "$work/runtime-sums"
(cd "$OUTPUT_DIR" && sha256sum --check SHA256SUMS)
(cd "$SHIRUDO_DIR" && sha256sum --check SHA256SUMS)
bash "$project/shirudo/build.sh" checksums

for failure in build copy; do
    if FAKE_DOCKER_FAIL=$failure bash "$project/shirudo/build.sh" build > /dev/null 2>&1; then
        die "Docker $failure failure was ignored"
    fi
    cmp "$work/kernel-sums" "$OUTPUT_DIR/SHA256SUMS"
    cmp "$work/runtime-sums" "$SHIRUDO_DIR/SHA256SUMS"
done
printf 'corrupt image artifact\n' >> "$FAKE_ASSETS/linux-shirudo-amd64"
if bash "$project/shirudo/build.sh" build > /dev/null 2>&1; then die "corrupt extraction was accepted"; fi
[[ -z "$(find "$OUTPUT_DIR" -maxdepth 1 -name '.shirudo-export.*' -print)" ]]
(cd "$OUTPUT_DIR" && sha256sum --check SHA256SUMS)
if JOBS=0 bash "$project/shirudo/build.sh" check > /dev/null 2>&1; then die "invalid JOBS accepted"; fi

# Reject an old image-only archive before overwriting an existing guest disk.
# sudo is a hard failure here so the fixture can never perform a real mount.
printf 'base disk fixture\n' > "$work/base.img"
printf 'preserve existing guest changes\n' > "$work/guest.img"
cp "$work/guest.img" "$work/expected-guest.img"
tar -czf "$work/legacy-runtime.tar.gz" -C "$bundle_dir/verity" \
    runtime.{img,verity,p7s,roothash} config-boot-keys.{img,verity,p7s,roothash}
if BASE_DISK="$work/base.img" DISK="$work/guest.img" DISK_DIR="$work" \
    RUNTIME="$work/legacy-runtime.tar.gz" bash -c '
        source "$1/shirudo/build.sh"
        sudo() { echo "unexpected privileged command" >&2; exit 99; }
        kubevmctl() { return 0; }
        cmd_disk
    ' bash "$project" > /dev/null 2>&1; then die "legacy deployment was accepted"; fi
cmp "$work/expected-guest.img" "$work/guest.img"

# Install into a fake mounted root using real copy/link operations. Only sudo
# is stubbed: no root privileges, loop device, actual disk or VM is needed.
(
    # shellcheck source=../shirudo/build.sh
    source "$project/shirudo/build.sh"
    sudo() { "$@"; }
    root="$work/guest disk"
    install_disk_runtime "$root" "$work/deployment"
    for name in runtime config-boot-keys; do
        for ext in img verity p7s roothash; do
            file=$root/var/lib/shirudo/images/$name.$ext
            cmp "$bundle_dir/verity/$name.$ext" "$file"
            [[ "$(stat -c %a "$file")" == 600 ]]
        done
    done
    [[ -L "$root/usr/local/bin/shirudo" ]]
    [[ "$(readlink "$root/usr/local/bin/shirudo")" == /run/shirudo/runtime/usr/bin/shirudo ]]
    [[ -x "$root/usr/bin/shirudo" && ! -L "$root/usr/bin/shirudo" ]]
    [[ -x "$root/usr/bin/shirudo-gen-initrd" ]]
    [[ ! -e "$root/var/lib/shirudo/images/signing_key.pem" && ! -e "$root/signing_key.pem" ]]
    [[ "$(stat -c %a "$root/etc/shirudo/shirudo.conf")" == 600 ]]
    [[ "$(stat -c %a "$root/var/lib/shirudo/images")" == 700 ]]
    cmp "$bundle_dir/fixtures/cert.der" "$root/var/lib/shirudo/keys/cert.der"
    [[ "$(stat -c %a "$root/var/lib/shirudo/keys")" == 700 ]]
    while IFS= read -r file; do cmp "$work/deployment/target/$file" "$root/$file"; done < <(shirudo_target_files)
    [[ "$(readlink "$root/etc/systemd/system/sysinit.target.wants/shirudo.service")" == /usr/lib/systemd/system/shirudo.service ]]
    while IFS= read -r service; do
        [[ "$(readlink "$root/etc/systemd/system/timers.target.wants/$service.timer")" == "/usr/lib/systemd/system/$service.timer" ]]
    done < <(shirudo_periodic_services)
    # Re-running repairs an outdated launcher and remains idempotent.
    ln -sfnT /old/shirudo "$root/usr/local/bin/shirudo"
    install_disk_runtime "$root" "$work/deployment"
    [[ "$(readlink "$root/usr/local/bin/shirudo")" == "$runtime_bin" ]]
    mkdir "$work/missing-runtime"
    if (install_disk_runtime "$work/rejected-root" "$work/missing-runtime") > /dev/null 2>&1; then
        die "disk installer accepted missing signed files"
    fi
    [[ ! -e "$work/rejected-root" ]]
    if (install_disk_runtime "$work/rejected-root" "$bundle_dir/verity") > /dev/null 2>&1; then
        die "old image-only deployment was accepted without target userland"
    fi
    [[ ! -e "$work/rejected-root" ]]
    # Verification must reject a copy that succeeds but writes wrong bytes.
    if (
        sudo() {
            "$@" || return
            if [[ "$1" == install && "${2:-}" == -m ]]; then
                printf 'corruption\n' >> "${@: -1}"
            fi
        }
        install_disk_runtime "$work/corrupt-root" "$work/deployment"
    ) > /dev/null 2>&1; then die "disk copy corruption was not detected"; fi
)

# Disk publishing must retain an existing base on installation failure and
# publish only after unmounting, without making the finished image writable.
(
    source "$project/shirudo/build.sh"
    DISK_DIR="$work/published disks"
    BASE_DISK="$work/base.img"
    DISK="$DISK_DIR/shirudo-verity.img"
    RUNTIME="$work/previous-runtime.tar.gz"
    mkdir -p "$DISK_DIR"
    printf 'previous base\n' > "$DISK"
    cp "$DISK" "$work/previous-base"
    kubevmctl() { return 99; }
    sudo() {
        case "$1" in
            mount) printf 'mount\n' >> "$work/publish-order" ;;
            umount) printf 'umount\n' >> "$work/publish-order" ;;
            chown) return 0 ;;
            mv) printf 'publish\n' >> "$work/publish-order"; "$@" ;;
            *) "$@" ;;
        esac
    }
    if (
        install_disk_runtime() { die "injected installation failure"; }
        cmd_disk
    ) > /dev/null 2>&1; then die "installation failure was ignored"; fi
    cmp "$work/previous-base" "$DISK"
    [[ -z "$(find "$DISK_DIR" -name '.shirudo-disk.*' -print)" ]]
    : > "$work/publish-order"
    cmd_disk
    cmp "$BASE_DISK" "$DISK"
    [[ "$(stat -c %a "$DISK")" == 600 ]]
    [[ "$(cat "$work/publish-order")" == $'mount\numount\npublish' ]]
    [[ -z "$(find "$DISK_DIR" -name '.shirudo-disk.*' -print)" ]]
)

# Launch never deletes an existing VM, and always chooses the full bootstrap
# arguments and the new ramdisk rather than the obsolete binary-only overlay.
(
    source "$project/shirudo/build.sh"
    KERNEL="$work/launch-kernel"
    INITRAMFS="$work/launch-initramfs"
    DISK="$work/launch-disk"
    printf 'asset\n' | tee "$KERNEL" "$INITRAMFS" > "$DISK"
    kubevmctl() { return 99; }
    sudo() { "$@"; }
    kubevm() {
        printf '%s\n' "$*" >> "$work/launch-args"
        case "$1" in
            start) [[ "${FAIL_START:-0}" == 0 ]] ;;
            init-logs) printf 'shirudo init completed\n' ;;
            *) die "unexpected VM operation: $*" ;;
        esac
    }
    vm_ssh() {
        if [[ "$*" == *'status --json'* ]]; then
            printf '{"status":"ok"}\n'
        fi
    }
    python3() { grep -q '"status":"ok"' "$3"; }
    cmd_start
    grep -Fq -- "--initrd $INITRAMFS" "$work/launch-args"
    grep -Fq -- "--block $DISK --auto-cow" "$work/launch-args"
    grep -Fq -- 'ginit.vtpm=ephemeral ginit.shirudo=init' "$work/launch-args"
    grep -Fq -- 'bpf.keyring_unsealed=1 dm_verity.keyring_unsealed=1' "$work/launch-args"
    if (FAIL_START=1 cmd_start) > /dev/null 2>&1; then die "failed VM launch was ignored"; fi
    if (
        python3() { return 1; }
        cmd_start
    ) > /dev/null 2>&1; then die "unhealthy Shirudo status was accepted"; fi
)

echo 'Shirudo container build script tests passed'