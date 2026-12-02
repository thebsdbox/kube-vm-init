package vtpm

import "encoding/binary"

// reader decodes big-endian TPM wire data. Any short read marks the reader
// bad so that callers can decode a whole structure and check once.
type reader struct {
	b   []byte
	bad bool
}

func newReader(b []byte) *reader { return &reader{b: b} }

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	v := r.b[:n:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) u8() uint8 {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (r *reader) u16() uint16 {
	b := r.take(2)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func (r *reader) u32() uint32 {
	b := r.take(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (r *reader) u64() uint64 {
	b := r.take(8)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

// tpm2b reads a size-prefixed buffer and returns a private copy.
func (r *reader) tpm2b() []byte {
	n := r.u16()
	b := r.take(int(n))
	if r.bad {
		return nil
	}
	return append([]byte{}, b...)
}

// sized returns a reader over a size-prefixed structure.
func (r *reader) sized() *reader {
	n := r.u16()
	b := r.take(int(n))
	return &reader{b: b, bad: r.bad}
}

func (r *reader) empty() bool { return len(r.b) == 0 }

// done reports TPM_RC_INSUFFICIENT for truncated input and TPM_RC_SIZE for
// trailing bytes.
func (r *reader) done() uint32 {
	if r.bad {
		return rcInsufficient
	}
	if len(r.b) != 0 {
		return rcSize
	}
	return rcSuccess
}

type writer struct{ b []byte }

func (w *writer) u8(v uint8)   { w.b = append(w.b, v) }
func (w *writer) u16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *writer) u32(v uint32) { w.b = binary.BigEndian.AppendUint32(w.b, v) }
func (w *writer) u64(v uint64) { w.b = binary.BigEndian.AppendUint64(w.b, v) }
func (w *writer) raw(b []byte) { w.b = append(w.b, b...) }

func (w *writer) tpm2b(b []byte) {
	w.u16(uint16(len(b)))
	w.raw(b)
}

// sized writes a structure with a two-byte size prefix.
func (w *writer) sized(f func(*writer)) {
	start := len(w.b)
	w.u16(0)
	f(w)
	binary.BigEndian.PutUint16(w.b[start:], uint16(len(w.b)-start-2))
}

func u32be(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func u16be(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }

// Format-one response codes can carry a handle, parameter or session number.
func isFmt1(rc uint32) bool { return rc&rcFmt1 != 0 }

func rcHandleN(rc uint32, n int) uint32 {
	if rc == rcReferenceH0 {
		return rc + uint32(n-1)
	}
	if !isFmt1(rc) || rc&0xF00 != 0 {
		return rc
	}
	return rc | uint32(n)<<8
}

func rcParamN(rc uint32, n int) uint32 {
	if !isFmt1(rc) || rc&0xF40 != 0 {
		return rc
	}
	return rc | rcP | uint32(n)<<8
}

func rcSessN(rc uint32, n int) uint32 {
	if rc == rcReferenceS0 {
		return rc + uint32(n-1)
	}
	if !isFmt1(rc) || rc&0xF00 != 0 {
		return rc
	}
	return rc | rcS | uint32(n)<<8
}

func trimZeros(b []byte) []byte {
	n := len(b)
	for n > 0 && b[n-1] == 0 {
		n--
	}
	return b[:n]
}

func clone(b []byte) []byte {
	if b == nil {
		return nil
	}
	return append([]byte{}, b...)
}
