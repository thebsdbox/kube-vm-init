#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
out=${OUTPUT_DIR:-"$repo/output"}

die() {
    echo "shirudo: $*" >&2
    exit 1
}

require() {
    for tool in "$@"; do
        command -v "$tool" >/dev/null || die "required command not found: $tool"
    done
}

build_kernel() {
    require curl sha256sum tar zstd make flex bison bc pahole openssl xz
    local llvm=${LLVM:-1} prefix= suffix=
    case "$llvm" in
        1) ;;
        */) prefix=$llvm ;;
        -*)
            [[ "$llvm" =~ ^-[0-9]+$ ]] || die "invalid LLVM version suffix: $llvm"
            suffix=$llvm
            ;;
        *) die "LLVM must be 1, a version suffix (e.g. -20), or a toolchain directory ending in /" ;;
    esac
    require "${prefix}clang${suffix}" "${prefix}ld.lld${suffix}" \
        "${prefix}llvm-ar${suffix}" "${prefix}llvm-nm${suffix}" \
        "${prefix}llvm-objcopy${suffix}" "${prefix}llvm-objdump${suffix}" \
        "${prefix}llvm-readelf${suffix}" "${prefix}llvm-strip${suffix}"
    local run=45212180772
    local checksum=9f5e9a11af8e92b09cbdaf09a049e5b0c94d5491f0171f4a6174c421d45327b1
    local work="$out/shirudo-kernel-$run"
    local archive="$work/kernel-ci-source.tar.zst"
    local src="$work/linux" obj="$work/obj"
    local config="$obj/.config" fragments="$work/testing/kernel"
    local -a kmake=(make -C "$src" O="$obj" ARCH=x86_64 LLVM="$llvm" LOCALVERSION=)

    mkdir -p -- "$obj"
    if [[ ! -f "$archive" ]]; then
        curl --fail --location --retry 3 --output "$archive.part" \
            "https://github.com/shirudo-dev/shirudo/releases/download/test-kernel-$run/kernel-ci-source.tar.zst"
        mv -- "$archive.part" "$archive"
    fi
    printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check
    if [[ ! -f "$work/source-ready" ]]; then
        tar --use-compress-program=zstd -xf "$archive" -C "$work"
        touch "$work/source-ready"
    fi

    "${kmake[@]}" allnoconfig
    (cd -- "$obj" && KCONFIG_CONFIG="$config" "$src/scripts/kconfig/merge_config.sh" \
        -m "$config" "$fragments/kernel-ci.conf" "$fragments/kernel-ci.x86-64.conf" \
        "$repo/kernel/shirudo.config")
    "$src/scripts/config" --file "$config" --set-str LOCALVERSION -shirudo-kube-vm
    "${kmake[@]}" olddefconfig
    while IFS= read -r setting; do
        grep -Fxq -- "$setting" "$config" || die "kernel did not enable $setting"
    done < "$repo/kernel/shirudo.config"
    "${kmake[@]}" -j"${JOBS:-$(nproc)}" bzImage
    install -m 0644 "$obj/arch/x86/boot/bzImage" "$out/linux-shirudo-amd64"
}

build_initramfs() {
    require cpio gzip readelf
    local base=$1 binary=$2 elf
    [[ -s "$base" ]] || die "base initramfs not found: $base"
    [[ -f "$binary" && -x "$binary" ]] || die "not an executable file: $binary"
    gzip -t -- "$base"
    elf=$(LC_ALL=C readelf -W -h -l -d -- "$binary")
    if ! grep -Eq 'Machine:[[:space:]]+Advanced Micro Devices X86-64$' <<<"$elf" ||
        ! grep -Eq 'Type:[[:space:]]+(EXEC|DYN)[[:space:]]' <<<"$elf" ||
        grep -Eq '^[[:space:]]+INTERP[[:space:]]|\(NEEDED\)' <<<"$elf"; then
        die "expected a statically linked x86-64 Shirudo executable"
    fi

    mkdir -p -- "$out"
    (
        stage=$(mktemp -d "$out/.shirudo-initrd.XXXXXXXX")
        trap 'rm -f -- "$stage/usr/bin/shirudo" "$stage/archive"; rmdir -- "$stage/usr/bin" "$stage/usr" "$stage"' EXIT
        install -d -m 0755 "$stage/usr" "$stage/usr/bin"
        install -m 0755 "$binary" "$stage/usr/bin/shirudo"
        # Linux unpacks concatenated gzip-compressed newc archives in order.
        cat -- "$base" > "$stage/archive"
        (cd -- "$stage" && printf '%s\n' usr usr/bin usr/bin/shirudo |
            cpio --quiet --create --format=newc --owner=0:0 | gzip -n) >> "$stage/archive"
        mv -f -- "$stage/archive" "$out/initramfs-shirudo.cpio.gz"
    )
}

case "${1:-}:$#" in
    kernel:1)
        mkdir -p -- "$out"
        out=$(cd -- "$out" && pwd)
        build_kernel
        ;;
    initramfs:3)
        build_initramfs "$2" "$3"
        ;;
    *)
        die "usage: $0 kernel | initramfs <initramfs-busybox.cpio.gz> <shirudo-target>"
        ;;
esac
