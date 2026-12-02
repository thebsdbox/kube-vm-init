package vtpm

import (
	"crypto/aes"
	"crypto/cipher"
)

const (
	ctxKindObject  = 1
	ctxKindSession = 2

	ctxObjectHandle  uint32 = 0x80000000
	ctxStClearHandle uint32 = 0x80000002
)

func (t *TPM) contextAEAD() cipher.AEAD {
	b, err := aes.NewCipher(t.ctxKey)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return g
}

// contextAAD binds a context blob to its TPMS_CONTEXT header and, for
// objects, to the current proof of the hierarchy so that contexts do not
// survive TPM2_Clear or a TPM Reset of the null hierarchy.
func (t *TPM) contextAAD(seq uint64, handle, hierarchy uint32) []byte {
	var w writer
	w.u64(seq)
	w.u32(handle)
	w.u32(hierarchy)
	if uint8(handle>>24) == htTransient {
		w.raw(hashBytes(algSHA256, t.proof(hierarchy)))
	}
	return w.b
}

func (t *TPM) seal(seq uint64, handle, hierarchy uint32, plain []byte) []byte {
	g := t.contextAEAD()
	nonce := t.random(g.NonceSize())
	return g.Seal(nonce, nonce, plain, t.contextAAD(seq, handle, hierarchy))
}

func (t *TPM) open(seq uint64, handle, hierarchy uint32, blob []byte) ([]byte, bool) {
	g := t.contextAEAD()
	if len(blob) < g.NonceSize() {
		return nil, false
	}
	plain, err := g.Open(nil, blob[:g.NonceSize()], blob[g.NonceSize():], t.contextAAD(seq, handle, hierarchy))
	return plain, err == nil
}

func cmdContextSave(c *cmdCtx) uint32 {
	t := c.t
	h := c.handles[0]
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	t.ctxSeq++
	seq := t.ctxSeq
	var w writer
	var saved, hierarchy uint32
	switch uint8(h >> 24) {
	case htTransient:
		o := t.objects[h]
		saved, hierarchy = ctxObjectHandle, o.hierarchy
		if o.pub.has(objStClear) {
			saved = ctxStClearHandle
		}
		w.u8(ctxKindObject)
		w.tpm2b(o.pub.bytes())
		if o.sens != nil {
			w.u8(1)
			w.tpm2b(o.sens.bytes())
		} else {
			w.u8(0)
		}
		w.tpm2b(o.qn)
		if o.external {
			w.u8(1)
		} else {
			w.u8(0)
		}
	case htHMACSess, htPolicySess:
		s := t.sessions[h]
		saved, hierarchy = h, rhNull
		s.saved = true
		s.seq = seq
		w.u8(ctxKindSession)
		w.u32(h)
	default:
		return rcHandleN(rcValue, 1)
	}
	c.out.u64(seq)
	c.out.u32(saved)
	c.out.u32(hierarchy)
	c.out.tpm2b(t.seal(seq, saved, hierarchy, w.b))
	return rcSuccess
}

func cmdContextLoad(c *cmdCtx) uint32 {
	t := c.t
	seq := c.p.u64()
	saved := c.p.u32()
	hierarchy := c.p.u32()
	blob := c.p.tpm2b()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	switch uint8(saved >> 24) {
	case htHMACSess, htPolicySess:
	case htTransient:
		if saved != ctxObjectHandle && saved != ctxStClearHandle {
			return rcParamN(rcHandle, 1)
		}
	default:
		return rcParamN(rcHandle, 1)
	}
	if !isHierarchy(hierarchy) {
		return rcParamN(rcHierarchy, 1)
	}
	plain, ok := t.open(seq, saved, hierarchy, blob)
	if !ok {
		return rcParamN(rcIntegrity, 1)
	}
	r := newReader(plain)
	switch r.u8() {
	case ctxKindSession:
		h := r.u32()
		s := t.sessions[h]
		if h != saved || s == nil || !s.saved || s.seq != seq {
			return rcParamN(rcHandle, 1)
		}
		s.saved = false
		c.rHandle = h
		return rcSuccess
	case ctxKindObject:
		pub, rc := readPublic2B(r)
		if rc != rcSuccess {
			return rcFailure
		}
		var sens *sensitive
		if r.u8() == 1 {
			sr := r.sized()
			if sens = readSensitive(sr); sens == nil {
				return rcFailure
			}
		}
		qn := r.tpm2b()
		external := r.u8() == 1
		if r.done() != rcSuccess {
			return rcFailure
		}
		o, rc := newObject(pub, sens, hierarchy, nil)
		if rc != rcSuccess {
			return rcFailure
		}
		o.qn, o.external = qn, external
		h, rc := t.allocTransient(o)
		if rc != rcSuccess {
			return rc
		}
		c.rHandle = h
		return rcSuccess
	}
	return rcFailure
}

func cmdFlushContext(c *cmdCtx) uint32 {
	t := c.t
	h := c.p.u32()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	switch uint8(h >> 24) {
	case htTransient:
		if t.objects[h] == nil {
			return rcParamN(rcHandle, 1)
		}
		delete(t.objects, h)
	case htHMACSess, htPolicySess:
		if t.sessions[h] == nil {
			return rcParamN(rcHandle, 1)
		}
		delete(t.sessions, h)
	default:
		return rcParamN(rcValue, 1)
	}
	return rcSuccess
}

func init() {
	register(ccContextSave, 1, 0, fNoSessions, cmdContextSave)
	register(ccContextLoad, 0, 0, fNoSessions|fRHandle, cmdContextLoad)
	register(ccFlushContext, 0, 0, fNoSessions, cmdFlushContext)
}
