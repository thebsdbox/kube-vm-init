package vtpm

import "encoding/binary"

type nvIndex struct {
	pub  *nvPublic
	auth []byte
	data []byte
}

func (n *nvIndex) name() []byte { return computeName(n.pub.nameAlg, n.pub.bytes()) }

func (n *nvIndex) has(a uint32) bool { return n.pub.attrs&a != 0 }

// nvWriteCommands are the commands that use the write access attributes of
// an index; everything else uses the read attributes.
var nvWriteCommands = map[uint32]bool{
	ccNVWrite: true, ccNVIncrement: true, ccNVSetBits: true, ccNVExtend: true, ccNVWriteLock: true,
}

// nvAuthAvailable checks that an index used as its own authorization
// handle allows the kind of authorization being attempted.
func (c *cmdCtx) nvAuthAvailable(n *nvIndex, policy bool) bool {
	write := nvWriteCommands[c.cmd.cc]
	switch {
	case write && policy:
		return n.has(nvPolicyWrite)
	case write:
		return n.has(nvAuthWrite)
	case policy:
		return n.has(nvPolicyRead)
	default:
		return n.has(nvAuthRead)
	}
}

func (c *cmdCtx) nvIndexAt(i int) (*nvIndex, uint32) {
	h := c.handles[i]
	if uint8(h>>24) != htNVIndex {
		return nil, rcHandleN(rcValue, i+1)
	}
	return c.t.nv[h], rcSuccess
}

// nvAuthHandle validates the TPMI_RH_NV_AUTH handle of an NV command.
func (c *cmdCtx) nvAuthHandle() uint32 {
	h := c.handles[0]
	if h == rhOwner || h == rhPlatform || uint8(h>>24) == htNVIndex {
		return rcSuccess
	}
	return rcHandleN(rcValue, 1)
}

// nvAuthHandleAt validates a TPMI_RH_NV_AUTH handle at position i.
func (c *cmdCtx) nvAuthHandleAt(i int) uint32 {
	h := c.handles[i]
	if h == rhOwner || h == rhPlatform || uint8(h>>24) == htNVIndex {
		return rcSuccess
	}
	return rcHandleN(rcValue, i+1)
}

func nvWriteChecks(auth, idx uint32, n *nvIndex) uint32 {
	if n.has(nvWriteLocked) {
		return rcNVLocked
	}
	switch auth {
	case rhOwner:
		if !n.has(nvOwnerWrite) {
			return rcNVAuthz
		}
	case rhPlatform:
		if !n.has(nvPPWrite) {
			return rcNVAuthz
		}
	default:
		if auth != idx {
			return rcNVAuthz
		}
	}
	return rcSuccess
}

func nvReadChecks(auth, idx uint32, n *nvIndex) uint32 {
	if n.has(nvReadLocked) {
		return rcNVLocked
	}
	switch auth {
	case rhOwner:
		if !n.has(nvOwnerRead) {
			return rcNVAuthz
		}
	case rhPlatform:
		if !n.has(nvPPRead) {
			return rcNVAuthz
		}
	default:
		if auth != idx {
			return rcNVAuthz
		}
	}
	if !n.has(nvWritten) {
		return rcNVUninit
	}
	return rcSuccess
}

// nvStartup applies the TPM Reset / TPM Restart attribute rules.
func (t *TPM) nvStartup(reset bool) {
	for _, n := range t.nv {
		a := n.pub.attrs
		a &^= nvReadLocked
		if n.pub.nvType() != ntCounter && (a&nvClearSTClear != 0 || a&nvOrderly != 0 && reset) {
			a &^= nvWritten
		}
		if a&nvWritten == 0 || a&nvWriteDefine == 0 {
			a &^= nvWriteLocked
		}
		if a != n.pub.attrs {
			n.pub.attrs = a
			t.dirty = true
		}
	}
}

func validateNVPublic(p *nvPublic, platform bool) uint32 {
	if uint8(p.index>>24) != htNVIndex {
		return rcValue
	}
	if hashSize(p.nameAlg) == 0 {
		return rcHash
	}
	if len(p.authPolicy) != 0 && len(p.authPolicy) != hashSize(p.nameAlg) {
		return rcSize
	}
	a := p.attrs
	if a&nvReserved != 0 {
		return rcAttributes
	}
	if a&(nvWriteLocked|nvReadLocked|nvWritten) != 0 {
		return rcAttributes
	}
	if (a&nvPlatformCreat != 0) != platform {
		return rcAttributes
	}
	if a&nvPolicyDelete != 0 {
		// Deletion by policy needs TPM2_NV_UndefineSpaceSpecial.
		return rcAttributes
	}
	if a&(nvPPWrite|nvOwnerWrite|nvAuthWrite|nvPolicyWrite) == 0 ||
		a&(nvPPRead|nvOwnerRead|nvAuthRead|nvPolicyRead) == 0 {
		return rcAttributes
	}
	switch p.nvType() {
	case ntOrdinary:
		if int(p.dataSize) > maxNVIndexSize {
			return rcSize
		}
	case ntCounter, ntBits:
		if p.dataSize != 8 {
			return rcSize
		}
		if p.nvType() == ntCounter && a&nvClearSTClear != 0 {
			return rcAttributes
		}
	case ntExtend:
		if int(p.dataSize) != hashSize(p.nameAlg) {
			return rcSize
		}
	default:
		return rcAttributes
	}
	return rcSuccess
}

func cmdNVDefineSpace(c *cmdCtx) uint32 {
	t := c.t
	h := c.handles[0]
	if h != rhOwner && h != rhPlatform {
		return rcHandleN(rcValue, 1)
	}
	auth := c.p.tpm2b()
	pub, rc := readNVPublic2B(c.p)
	if rc != rcSuccess {
		if c.p.bad {
			return rcInsufficient
		}
		return rcParamN(rc, 2)
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if rc := validateNVPublic(pub, h == rhPlatform); rc != rcSuccess {
		return rcParamN(rc, 2)
	}
	if len(trimZeros(auth)) > hashSize(pub.nameAlg) {
		return rcParamN(rcSize, 1)
	}
	if t.nv[pub.index] != nil {
		return rcNVDefined
	}
	if len(t.nv) >= maxNVIndices {
		return rcNVSpace
	}
	n := &nvIndex{pub: pub, auth: clone(trimZeros(auth))}
	if pub.nvType() == ntOrdinary {
		n.data = make([]byte, pub.dataSize)
		for i := range n.data {
			n.data[i] = 0xFF
		}
	}
	t.nv[pub.index] = n
	t.dirty = true
	return rcSuccess
}

func cmdNVUndefineSpace(c *cmdCtx) uint32 {
	t := c.t
	h := c.handles[0]
	if h != rhOwner && h != rhPlatform {
		return rcHandleN(rcValue, 1)
	}
	n, rc := c.nvIndexAt(1)
	if rc != rcSuccess {
		return rc
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if h == rhOwner && n.has(nvPlatformCreat) {
		return rcNVAuthz
	}
	delete(t.nv, c.handles[1])
	t.dirty = true
	return rcSuccess
}

func cmdNVReadPublic(c *cmdCtx) uint32 {
	n, rc := c.nvIndexAt(0)
	if rc != rcSuccess {
		return rc
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	c.out.sized(func(w *writer) { n.pub.marshal(w) })
	c.out.tpm2b(n.name())
	return rcSuccess
}

// nvWriteTarget performs the common handle and access checks of the
// commands that modify an index.
func (c *cmdCtx) nvWriteTarget(typ uint32) (*nvIndex, uint32) {
	if rc := c.nvAuthHandle(); rc != rcSuccess {
		return nil, rc
	}
	n, rc := c.nvIndexAt(1)
	if rc != rcSuccess {
		return nil, rc
	}
	if rc := nvWriteChecks(c.handles[0], c.handles[1], n); rc != rcSuccess {
		return nil, rc
	}
	if n.pub.nvType() != typ {
		return nil, rcHandleN(rcAttributes, 2)
	}
	return n, rcSuccess
}

func (t *TPM) nvWritten(n *nvIndex) {
	n.pub.attrs |= nvWritten
	t.dirty = true
}

func cmdNVWrite(c *cmdCtx) uint32 {
	data := c.p.tpm2b()
	offset := c.p.u16()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if len(data) > maxNVBuffer {
		return rcParamN(rcSize, 1)
	}
	n, rc := c.nvWriteTarget(ntOrdinary)
	if rc != rcSuccess {
		return rc
	}
	size := int(n.pub.dataSize)
	if int(offset) > size {
		return rcParamN(rcValue, 2)
	}
	if len(data) > size-int(offset) {
		return rcNVRange
	}
	if n.has(nvWriteAll) && len(data) < size {
		return rcNVRange
	}
	copy(n.data[offset:], data)
	c.t.nvWritten(n)
	return rcSuccess
}

func (n *nvIndex) u64() uint64 {
	if len(n.data) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(n.data)
}

func cmdNVIncrement(c *cmdCtx) uint32 {
	t := c.t
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	n, rc := c.nvWriteTarget(ntCounter)
	if rc != rcSuccess {
		return rc
	}
	v := t.st.MaxNVCounter
	if n.has(nvWritten) {
		v = n.u64()
	}
	v++
	n.data = binary.BigEndian.AppendUint64(nil, v)
	if v > t.st.MaxNVCounter {
		t.st.MaxNVCounter = v
	}
	t.nvWritten(n)
	return rcSuccess
}

func cmdNVExtend(c *cmdCtx) uint32 {
	data := c.p.tpm2b()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if len(data) > maxNVBuffer {
		return rcParamN(rcSize, 1)
	}
	n, rc := c.nvWriteTarget(ntExtend)
	if rc != rcSuccess {
		return rc
	}
	old := n.data
	if !n.has(nvWritten) {
		old = make([]byte, hashSize(n.pub.nameAlg))
	}
	n.data = hashBytes(n.pub.nameAlg, old, data)
	c.t.nvWritten(n)
	return rcSuccess
}

func cmdNVSetBits(c *cmdCtx) uint32 {
	bits := c.p.u64()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	n, rc := c.nvWriteTarget(ntBits)
	if rc != rcSuccess {
		return rc
	}
	var v uint64
	if n.has(nvWritten) {
		v = n.u64()
	}
	n.data = binary.BigEndian.AppendUint64(nil, v|bits)
	c.t.nvWritten(n)
	return rcSuccess
}

func cmdNVWriteLock(c *cmdCtx) uint32 {
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if rc := c.nvAuthHandle(); rc != rcSuccess {
		return rc
	}
	n, rc := c.nvIndexAt(1)
	if rc != rcSuccess {
		return rc
	}
	if rc := nvWriteChecks(c.handles[0], c.handles[1], n); rc != rcSuccess {
		if rc == rcNVAuthz {
			return rc
		}
		return rcSuccess
	}
	if !n.has(nvWriteDefine) && !n.has(nvWriteSTClear) {
		return rcHandleN(rcAttributes, 2)
	}
	n.pub.attrs |= nvWriteLocked
	c.t.dirty = true
	return rcSuccess
}

func cmdNVReadLock(c *cmdCtx) uint32 {
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if rc := c.nvAuthHandle(); rc != rcSuccess {
		return rc
	}
	n, rc := c.nvIndexAt(1)
	if rc != rcSuccess {
		return rc
	}
	switch nvReadChecks(c.handles[0], c.handles[1], n) {
	case rcNVAuthz:
		return rcNVAuthz
	case rcNVLocked:
		return rcSuccess
	}
	if !n.has(nvReadSTClear) {
		return rcHandleN(rcAttributes, 2)
	}
	n.pub.attrs |= nvReadLocked
	c.t.dirty = true
	return rcSuccess
}

func cmdNVRead(c *cmdCtx) uint32 {
	size := c.p.u16()
	offset := c.p.u16()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if rc := c.nvAuthHandle(); rc != rcSuccess {
		return rc
	}
	n, rc := c.nvIndexAt(1)
	if rc != rcSuccess {
		return rc
	}
	if rc := nvReadChecks(c.handles[0], c.handles[1], n); rc != rcSuccess {
		return rc
	}
	if int(size) > maxNVBuffer {
		return rcParamN(rcValue, 1)
	}
	if int(offset) > len(n.data) {
		return rcParamN(rcValue, 2)
	}
	if int(size) > len(n.data)-int(offset) {
		return rcNVRange
	}
	c.out.tpm2b(n.data[offset : int(offset)+int(size)])
	return rcSuccess
}

func cmdNVCertify(c *cmdCtx) uint32 {
	signer, rc := c.attestKey(0)
	if rc != rcSuccess {
		return rc
	}
	if rc := c.nvAuthHandleAt(1); rc != rcSuccess {
		return rc
	}
	n, rc := c.nvIndexAt(2)
	if rc != rcSuccess {
		return rc
	}
	extra := c.p.tpm2b()
	s, rc := c.attestScheme(signer)
	if rc != rcSuccess {
		return rc
	}
	size := c.p.u16()
	offset := c.p.u16()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if len(extra) > maxDigest+2 {
		return rcParamN(rcSize, 1)
	}
	if rc := nvReadChecks(c.handles[1], c.handles[2], n); rc != rcSuccess {
		return rc
	}
	if int(size) > maxNVBuffer {
		return rcParamN(rcValue, 3)
	}
	if int(offset) > len(n.data) {
		return rcParamN(rcValue, 4)
	}
	if int(size) > len(n.data)-int(offset) {
		return rcNVRange
	}
	data := c.attest(signer, stAttestNV, extra, func(w *writer) {
		w.tpm2b(c.names[2])
		w.u16(offset)
		w.tpm2b(n.data[offset : int(offset)+int(size)])
	})
	return c.signAttest(signer, s, data)
}

func init() {
	register(ccNVCertify, 3, 2, fEncIn|fEncOut, cmdNVCertify)
	register(ccNVDefineSpace, 1, 1, fEncIn|fNV, cmdNVDefineSpace)
	register(ccNVUndefineSpace, 2, 1, fNV, cmdNVUndefineSpace)
	register(ccNVReadPublic, 1, 0, fEncOut, cmdNVReadPublic)
	register(ccNVWrite, 2, 1, fEncIn|fNV, cmdNVWrite)
	register(ccNVIncrement, 2, 1, fNV, cmdNVIncrement)
	register(ccNVExtend, 2, 1, fEncIn|fNV, cmdNVExtend)
	register(ccNVSetBits, 2, 1, fNV, cmdNVSetBits)
	register(ccNVWriteLock, 2, 1, fNV, cmdNVWriteLock)
	register(ccNVReadLock, 2, 1, fNV, cmdNVReadLock)
	register(ccNVRead, 2, 1, fEncOut, cmdNVRead)
}
