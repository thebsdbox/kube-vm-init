#!/bin/bash
set -euo pipefail

usage() {
    echo "Usage: $0 [ramdisk.cpio.gz|ramdisk.cpio] [output.raw]"
    echo "Defaults to ./output/initramfs.cpio.gz; output defaults to the archive path with a .raw extension."
}

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    usage
    exit 0
fi
if (( $# > 2 )); then
    usage >&2
    exit 1
fi

archive=${1:-./output/initramfs.cpio.gz}
if [[ ! -f "$archive" ]]; then
    echo "Ramdisk not found: $archive. Run ginit.sh first or specify an existing archive." >&2
    exit 1
fi

case "$archive" in
    *.cpio.gz) default_output=${archive%.cpio.gz}.raw ;;
    *.cpio) default_output=${archive%.cpio}.raw ;;
    *) echo "Expected a .cpio.gz or .cpio ramdisk: $archive" >&2; exit 1 ;;
esac

archive=$(realpath -- "$archive")
image=$(realpath -m -- "${2:-$default_output}")
if [[ "$archive" == "$image" || "$archive" -ef "$image" ]]; then
    echo "The output image must not overwrite the input archive." >&2
    exit 1
fi

echo "Converting $archive to $image"
mkdir -p -- "$(dirname -- "$image")"
truncate -s 500M -- "$image"
mkfs.ext4 -F "$image"

mountpoint=$(mktemp -d /tmp/ginit-rawfs.XXXXXX)
mounted=false
cleanup() {
    if [[ "$mounted" == true ]]; then
        sudo umount "$mountpoint" || return
    fi
    rmdir -- "$mountpoint"
}
trap cleanup EXIT

sudo mount -o loop "$image" "$mountpoint"
mounted=true
if [[ "$archive" == *.gz ]]; then
    gzip -dc -- "$archive" | sudo cpio -idmv --no-absolute-filenames -D "$mountpoint"
else
    sudo cpio -idmv --no-absolute-filenames -D "$mountpoint" < "$archive"
fi
sudo mkdir -p -- "$mountpoint/dev"
sudo umount "$mountpoint"
mounted=false
echo "Created $image"