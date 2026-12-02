//go:build linux

package vtpm

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestServeOverSeqpacket drives Serve the way the vTPM proxy driver does:
// one command per message, with locality changes sent as a vendor command.
func TestServeOverSeqpacket(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	server, kernel := os.NewFile(uintptr(fds[0]), "server"), os.NewFile(uintptr(fds[1]), "kernel")
	defer server.Close()
	tpm, err := New(Options{Store: &MemoryStore{}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- Serve(server, tpm) }()

	roundTrip := func(cmd []byte) []byte {
		t.Helper()
		if _, err := kernel.Write(cmd); err != nil {
			t.Fatal(err)
		}
		resp := make([]byte, maxResponseSize)
		n, err := kernel.Read(resp)
		if err != nil {
			t.Fatal(err)
		}
		return resp[:n]
	}
	rcOf := func(resp []byte) uint32 { return binary.BigEndian.Uint32(resp[6:]) }
	setLocality := func(l uint8) []byte {
		w := &writer{}
		w.u16(stSessions)
		w.u32(11)
		w.u32(ccSetLocality)
		w.u8(l)
		return w.b
	}

	if resp := roundTrip(setLocality(3)); !bytes.Equal(resp, errorResponse(rcSuccess)) {
		t.Fatalf("set locality 3: %x", resp)
	}
	if tpm.locality != 3 {
		t.Fatalf("locality is %d, want 3", tpm.locality)
	}
	if rc := rcOf(roundTrip(setLocality(5))); rc != rcParamN(rcValue, 1) {
		t.Fatalf("set locality 5: rc %#x", rc)
	}
	if tpm.locality != 3 {
		t.Fatalf("invalid locality changed the locality to %d", tpm.locality)
	}

	startup := &writer{}
	startup.u16(stNoSessions)
	startup.u32(12)
	startup.u32(ccStartup)
	startup.u16(suClear)
	if rc := rcOf(roundTrip(startup.b)); rc != rcSuccess {
		t.Fatalf("Startup: rc %#x", rc)
	}
	getRandom := &writer{}
	getRandom.u16(stNoSessions)
	getRandom.u32(12)
	getRandom.u32(ccGetRandom)
	getRandom.u16(16)
	resp := roundTrip(getRandom.b)
	if rc := rcOf(resp); rc != rcSuccess || len(resp) != 10+2+16 || binary.BigEndian.Uint32(resp[2:]) != uint32(len(resp)) {
		t.Fatalf("GetRandom: %x", resp)
	}

	kernel.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v after the peer closed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after the peer closed")
	}
}
