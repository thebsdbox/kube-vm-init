package realm

import (
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// EXT4_IOC_RESIZE_FS = _IOW('f', 16, __u64), 0x40086610 on x86 and ARM.
// Reuse the _IOW direction bits from BLKBSZSET for other Linux architectures.
const ext4IOCResizeFS = (uintptr(unix.BLKBSZSET) & 0xe0000000) | 0x00086610

// GrowExt4 takes the capacity of an already-expanded block device and grows
// its mounted ext4 filesystem online. It does not resize partitions or LVs.
func GrowExt4(device, mountpoint string) error {
	root, err := os.OpenFile(mountpoint, os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer root.Close()
	dev, err := os.OpenFile(device, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer dev.Close()

	var rootStat, devStat unix.Stat_t
	if err := unix.Fstat(int(root.Fd()), &rootStat); err != nil {
		return fmt.Errorf("stat mounted root: %w", err)
	}
	if err := unix.Fstat(int(dev.Fd()), &devStat); err != nil {
		return fmt.Errorf("stat root device: %w", err)
	}
	if rootStat.Mode&unix.S_IFMT != unix.S_IFDIR || devStat.Mode&unix.S_IFMT != unix.S_IFBLK || rootStat.Dev != devStat.Rdev {
		return fmt.Errorf("%s is not a directory on block device %s", mountpoint, device)
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(root.Fd()), &fs); err != nil {
		return fmt.Errorf("stat root filesystem: %w", err)
	}
	if fs.Type != unix.EXT4_SUPER_MAGIC {
		return fmt.Errorf("%s is not ext4", mountpoint)
	}

	var capacity uint64
	if err := ioctlUint64(dev.Fd(), unix.BLKGETSIZE64, &capacity); err != nil {
		return fmt.Errorf("read root device capacity: %w", err)
	}
	current, target, err := ext4ResizeBlocks(dev, capacity)
	if err != nil {
		return err
	}
	if target <= current {
		return nil
	}
	if fs.Flags&unix.ST_RDONLY != 0 {
		return fmt.Errorf("%s is read-only", mountpoint)
	}
	if err := ioctlUint64(root.Fd(), ext4IOCResizeFS, &target); err != nil {
		return fmt.Errorf("EXT4_IOC_RESIZE_FS (%d to %d blocks): %w", current, target, err)
	}
	actual, _, err := ext4ResizeBlocks(dev, capacity)
	if err != nil {
		return fmt.Errorf("verify resized filesystem: %w", err)
	}
	if actual > current {
		slog.Info("Grew ext4 root filesystem", "device", device, "old_blocks", current, "blocks", actual, "target_blocks", target)
	}
	return nil
}

func ioctlUint64(fd, request uintptr, value *uint64) error {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, request, uintptr(unsafe.Pointer(value)))
	if errno != 0 {
		return errno
	}
	return nil
}

func ext4ResizeBlocks(device io.ReaderAt, capacity uint64) (current, target uint64, err error) {
	// statfs normally excludes metadata; use the superblock's exact block count
	// so a filesystem already filling its device won't be resized every boot.
	var sb [1024]byte
	if _, err := device.ReadAt(sb[:], 1024); err != nil {
		return 0, 0, fmt.Errorf("read ext4 superblock: %w", err)
	}
	if binary.LittleEndian.Uint16(sb[0x38:]) != unix.EXT4_SUPER_MAGIC {
		return 0, 0, fmt.Errorf("invalid ext4 superblock magic")
	}
	blockLog := binary.LittleEndian.Uint32(sb[0x18:])
	if blockLog > 6 { // ext4 supports block sizes from 1 KiB to 64 KiB.
		return 0, 0, fmt.Errorf("invalid ext4 block size shift %d", blockLog)
	}
	current = uint64(binary.LittleEndian.Uint32(sb[0x04:]))
	if binary.LittleEndian.Uint32(sb[0x60:])&0x80 != 0 { // INCOMPAT_64BIT
		current |= uint64(binary.LittleEndian.Uint32(sb[0x150:])) << 32
	}
	if current == 0 {
		return 0, 0, fmt.Errorf("invalid ext4 block count")
	}
	allocationLog := blockLog
	if binary.LittleEndian.Uint32(sb[0x64:])&0x200 != 0 { // RO_COMPAT_BIGALLOC
		allocationLog = binary.LittleEndian.Uint32(sb[0x1c:])
		if allocationLog < blockLog || allocationLog > 18 { // 256 MiB maximum cluster size.
			return 0, 0, fmt.Errorf("invalid ext4 cluster size shift %d", allocationLog)
		}
	}
	// Round down to whole allocation clusters, then convert to ext4 blocks.
	target = (capacity >> (10 + allocationLog)) << (allocationLog - blockLog)
	return current, target, nil
}
