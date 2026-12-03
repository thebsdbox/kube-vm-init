#!/bin/bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
out=$(realpath -m -- "${OUTPUT_DIR:-$repo/output}")

#Lines from Tron: Legacy
echo "$ whoami"
echo "flynn"
sleep 0.5
echo "$ uname -a"
echo "SolarOS 4.0.1 Generic_50203-02 sun4m i386"
echo "Unknown.Unknown"
sleep 0.5
echo "$ login -n root"
echo "Login incorrect"
sleep 0.5
echo "login:backdoor"
echo "No home directory specified in password file!"
echo "Logging in with home=/"

echo "#"
echo "# bin/build_world"
sleep 3

echo "Creating your ramdisks (init, init+busybox, init+busybox+tetragon)"
mkdir -p -- "$out"
docker buildx build --platform linux/amd64 --load -t ginit:0.0 -f "$repo/initrd.Dockerfile" "$repo"
exporter=$(docker create ginit:0.0 null)
trap 'docker rm -f "$exporter" >/dev/null 2>&1 || true' EXIT
for ramdisk in initramfs-init.cpio.gz initramfs-busybox.cpio.gz initramfs.cpio.gz; do
	docker cp "$exporter:/$ramdisk" "$out/$ramdisk"
done
docker rm "$exporter"
trap - EXIT
echo "Ramdisks written to $out/ (initramfs.cpio.gz includes Tetragon)"
echo "Here is a command you can run"
printf 'qemu-system-x86_64 -nographic -kernel ./linux -append "root=/dev/sda console=ttyS0" -initrd "%s/initramfs.cpio.gz"\n' "$out"
