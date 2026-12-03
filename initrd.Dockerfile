# syntax=docker/dockerfile:1


# Build ginit as an init
FROM golang:1.24-alpine AS dev
RUN apk add --no-cache git ca-certificates gcc linux-headers musl-dev
COPY . /go/src/github.com/thebsdbox/ginit/
WORKDIR /go/src/github.com/thebsdbox/ginit
ENV GO111MODULE=on
RUN --mount=type=cache,sharing=locked,id=gomod,target=/go/pkg/mod/cache \
    --mount=type=cache,sharing=locked,id=goroot,target=/root/.cache/go-build \
    CGO_ENABLED=1 GOOS=linux go build -a -ldflags "-linkmode external -extldflags '-static' -s -w" -o init
    
# Shared build and packaging tools (never copied into a ramdisk).
FROM gcc:12 AS tools
RUN apt-get update && apt-get install -y --no-install-recommends cpio \
    && rm -rf /var/lib/apt/lists/*

# Build Busybox once, including its applet symlinks.
FROM tools AS busybox
RUN curl -fLO https://busybox.net/downloads/busybox-1.32.1.tar.bz2 \
    && tar -xf busybox-1.32.1.tar.bz2
WORKDIR /busybox-1.32.1
RUN make defconfig && make LDFLAGS=-static CONFIG_PREFIX=./initramfs install

# Fetch Tetragon separately so it cannot leak into the smaller ramdisks.
FROM tools AS tetragon
WORKDIR /tetragon
RUN curl -fLO https://github.com/cilium/tetragon/releases/download/v1.7.0/tetragon-v1.7.0-amd64.tar.gz \
    && tar -xzvf tetragon-v1.7.0-amd64.tar.gz \
    && rm tetragon-v1.7.0-amd64.tar.gz

# Assemble the three root filesystems independently of their archives.
FROM tools AS init-rootfs
WORKDIR /initramfs
COPY --from=dev /go/src/github.com/thebsdbox/ginit/init ./init

FROM init-rootfs AS busybox-rootfs
COPY --from=busybox /busybox-1.32.1/initramfs/ ./

FROM busybox-rootfs AS tetragon-rootfs
COPY --from=tetragon /tetragon/tetragon-v1.7.0-amd64/usr/ ./usr/

# Only files under /initramfs are packaged, not the build tools.
FROM init-rootfs AS init-ramdisk
RUN find . -print0 | cpio --null -ov --format=newc > /initramfs.cpio \
    && gzip -n -c /initramfs.cpio > /initramfs-init.cpio.gz \
    && rm /initramfs.cpio

FROM busybox-rootfs AS busybox-ramdisk
RUN find . -print0 | cpio --null -ov --format=newc > /initramfs.cpio \
    && gzip -n -c /initramfs.cpio > /initramfs-busybox.cpio.gz \
    && rm /initramfs.cpio

FROM tetragon-rootfs AS tetragon-ramdisk
RUN find . -print0 | cpio --null -ov --format=newc > /initramfs.cpio \
    && gzip -n -c /initramfs.cpio > /initramfs.cpio.gz \
    && rm /initramfs.cpio

# Full release build. All signing and runtime preparation takes place on
# Ubuntu 26.04 (OpenSSL with ML-DSA); no host toolchains or Docker-in-Docker.
FROM ubuntu:26.04 AS shirudo-script-tests
RUN apt-get update && apt-get install -y --no-install-recommends cpio gzip diffutils \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src/ginit
COPY shirudo/build.sh ./shirudo/build.sh
COPY tests/shirudo-build_test.sh ./tests/shirudo-build_test.sh
RUN for script in shirudo/build.sh tests/shirudo-build_test.sh; do \
        bash -n "$script" || exit; \
    done \
    && bash tests/shirudo-build_test.sh && touch /tests-passed

FROM ubuntu:26.04 AS shirudo-build-tools
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git build-essential clang-20 lld-20 llvm-20 \
    flex bison bc pahole zstd xz-utils openssl libelf-dev libssl-dev \
    pkgconf cpio binutils rsync kmod gzip python3 \
    libguestfs-tools qemu-utils qemu-system-x86 linux-image-generic \
    isc-dhcp-client dracut-core swtpm swtpm-tools cryptsetup-bin e2fsprogs \
    && apt-get install -y --no-install-recommends "gcc-$(gcc -dumpversion)-plugin-dev"
ARG SHIRUDO_REF=958c5beca2e806b35c110b988895cdd23bb7ecf5
RUN git clone --no-checkout https://github.com/shirudo-dev/shirudo /opt/shirudo \
    && git -C /opt/shirudo checkout --detach "$SHIRUDO_REF"
# Use the pinned project's own dependency list/toolchain installers so that
# BUILD_CONTAINER=0 has the same userland toolchain as its usual build image.
RUN apt-get update \
    && xargs -r apt-get install -y --no-install-recommends < /opt/shirudo/testing/container/packages \
    && sh /opt/shirudo/.github/scripts/install-static-libcrypto-deps.sh \
    && sh /opt/shirudo/.github/scripts/install-clang.sh \
    && openssl list -public-key-algorithms | grep -i 'ML-DSA' > /dev/null \
    && rm -rf /var/lib/apt/lists/*
ENV OUTPUT_DIR=/work/output \
    SHIRUDO_SRC=/opt/shirudo \
    TEST_VM_HOST_BUNDLE=/work/bundle \
    TEST_VM_HOST_PRIVATE_DIR=/work/private \
    TEST_VM_ARCH=x86_64 \
    BUILD_CONTAINER=0 \
    BPF_VMLINUX_BTF=/work/vmlinux \
    LIBGUESTFS_BACKEND=direct \
    LIBGUESTFS_BACKEND_SETTINGS=force_tcg \
    LIBGUESTFS_HV=/usr/bin/qemu-system-x86_64
WORKDIR /src/ginit
COPY kernel/.config kernel/build.sh ./kernel/
COPY shirudo/kernel.config ./shirudo/kernel.config
COPY shirudo/build.sh ./shirudo/build.sh

FROM shirudo-build-tools AS release-stock-kernel
ARG KERNEL_VERSION=7.3.6
ARG JOBS
ENV KERNEL_VERSION=$KERNEL_VERSION JOBS=$JOBS
RUN bash shirudo/build.sh _build standard-kernel

FROM shirudo-build-tools AS release-shirudo-kernel
ARG LLVM=-20
ARG JOBS
ENV LLVM=$LLVM JOBS=$JOBS
RUN bash shirudo/build.sh _build kernel

FROM shirudo-build-tools AS release-shirudo-signed
ARG KERNEL_VERSION=7.3.6
ENV KERNEL_VERSION=$KERNEL_VERSION
COPY --from=shirudo-script-tests /tests-passed /tests-passed
COPY --from=release-stock-kernel /work/output/ /work/output/
COPY --from=release-shirudo-kernel /work/output/linux-shirudo-amd64 /work/output/
COPY --from=release-shirudo-kernel /work/vmlinux /work/vmlinux
COPY --from=init-ramdisk /initramfs-init.cpio.gz /work/output/
COPY --from=busybox-ramdisk /initramfs-busybox.cpio.gz /work/output/
COPY --from=tetragon-ramdisk /initramfs.cpio.gz /work/output/
RUN bash shirudo/build.sh _build signed

# Optional operator image for the existing VM attestation test. The signed
# stage has already erased private keys; nothing is mounted from the host.
FROM release-shirudo-signed AS shirudo-tools
RUN make -C /opt/shirudo install-operator
ENV PATH="/usr/local/libexec/shirudo/gen-image:/usr/local/libexec/shirudo:${PATH}" \
    SHIRUDO_BUILD=/usr/local/libexec/shirudo/shirudo-build
ENTRYPOINT ["/usr/local/bin/shirudo"]

# Public release assets only; no toolchains, vmlinux, source, or signing keys.
FROM scratch AS shirudo-assets
COPY --from=release-shirudo-signed /work/output/ /artifacts/
COPY --from=release-shirudo-signed /work/test-fixtures/ /test-fixtures/

# Default target remains the original three ginit ramdisks for ginit.sh.
FROM scratch AS ramdisks
COPY --from=init-ramdisk /initramfs-init.cpio.gz /
COPY --from=busybox-ramdisk /initramfs-busybox.cpio.gz /
COPY --from=tetragon-ramdisk /initramfs.cpio.gz /
