# syntax=docker/dockerfile:experimental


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

# Keep the original filename for the full init + Busybox + Tetragon image.
FROM scratch AS ramdisks
COPY --from=init-ramdisk /initramfs-init.cpio.gz /
COPY --from=busybox-ramdisk /initramfs-busybox.cpio.gz /
COPY --from=tetragon-ramdisk /initramfs.cpio.gz /
