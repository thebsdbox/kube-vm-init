package realm

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestExt4ResizeBlocks(t *testing.T) {
	const gib = 1 << 30
	for _, tt := range []struct {
		name                  string
		blockLog, clusterLog  uint32
		incompat, roCompat    uint32
		blocks, capacity      uint64
		wantBlocks, wantLimit uint64
		wantErr               bool
	}{
		{name: "3 GiB to 10 GiB", blockLog: 2, blocks: 3 * gib / 4096, capacity: 10 * gib, wantBlocks: 3 * gib / 4096, wantLimit: 10 * gib / 4096},
		{name: "already fills device", blocks: 4096, capacity: 4096*1024 + 512, wantBlocks: 4096, wantLimit: 4096},
		{name: "smaller device", blocks: 4096, capacity: 4095 * 1024, wantBlocks: 4096, wantLimit: 4095},
		{name: "64-bit blocks", blockLog: 2, incompat: 0x80, blocks: 1<<32 + 128, capacity: (1<<32 + 1024) * 4096, wantBlocks: 1<<32 + 128, wantLimit: 1<<32 + 1024},
		{name: "ignore high count without 64-bit feature", blocks: 1<<32 + 128, capacity: 256 * 1024, wantBlocks: 128, wantLimit: 256},
		{name: "bigalloc rounds down to cluster", blockLog: 2, clusterLog: 4, roCompat: 0x200, blocks: 64, capacity: 71 * 4096, wantBlocks: 64, wantLimit: 68},
		{name: "invalid block size", blockLog: 7, blocks: 128, wantErr: true},
		{name: "invalid cluster size", blockLog: 2, clusterLog: 1, roCompat: 0x200, blocks: 128, wantErr: true},
		{name: "zero block count", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var disk [2048]byte
			sb := disk[1024:]
			binary.LittleEndian.PutUint16(sb[0x38:], 0xef53)
			binary.LittleEndian.PutUint32(sb[0x04:], uint32(tt.blocks))
			binary.LittleEndian.PutUint32(sb[0x150:], uint32(tt.blocks>>32))
			binary.LittleEndian.PutUint32(sb[0x18:], tt.blockLog)
			binary.LittleEndian.PutUint32(sb[0x1c:], tt.clusterLog)
			binary.LittleEndian.PutUint32(sb[0x60:], tt.incompat)
			binary.LittleEndian.PutUint32(sb[0x64:], tt.roCompat)

			blocks, limit, err := ext4ResizeBlocks(bytes.NewReader(disk[:]), tt.capacity)
			if (err != nil) != tt.wantErr || blocks != tt.wantBlocks || limit != tt.wantLimit {
				t.Fatalf("got (%d, %d, %v), want (%d, %d, error=%t)", blocks, limit, err, tt.wantBlocks, tt.wantLimit, tt.wantErr)
			}
		})
	}
}

func TestExt4ResizeBlocksRejectsInvalidSuperblock(t *testing.T) {
	for _, size := range []int{1024, 2048} { // Truncated and wrong magic.
		if _, _, err := ext4ResizeBlocks(bytes.NewReader(make([]byte, size)), 4096); err == nil {
			t.Errorf("accepted invalid superblock on %d-byte image", size)
		}
	}
}

func TestGrowExt4RejectsRegularFile(t *testing.T) {
	root := t.TempDir()
	device := filepath.Join(root, "disk.img")
	if err := os.WriteFile(device, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := GrowExt4(device, root); err == nil {
		t.Fatal("accepted a regular file as the mounted block device")
	}
}
