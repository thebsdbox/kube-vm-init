package vtpm

import "bytes"

const numPCRs = 24

// pcrBank holds the PCR values of one hash algorithm.
type pcrBank struct {
	alg  uint16
	pcrs [numPCRs][]byte
}

// PC Client Platform TPM Profile PCR attributes, as bitmaps of localities.
var (
	pcrResetLocality = [numPCRs]uint8{
		16: 0x0F, 17: 0x10, 18: 0x10, 19: 0x10, 20: 0x14, 21: 0x04, 22: 0x04, 23: 0x0F,
	}
	pcrExtendLocality = [numPCRs]uint8{
		0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F,
		0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F,
		0x1F, 0x1C, 0x1C, 0x0C, 0x0E, 0x04, 0x04, 0x1F,
	}
)

// pcrBanks lists the allocated banks.
var pcrBanks = []uint16{algSHA256}

// pcrNoIncrement reports PCRs whose changes do not bump pcrUpdateCounter.
func pcrNoIncrement(i int) bool { return i == 16 || i == 21 || i == 22 || i == 23 }

// pcrSaved reports PCRs that TPM2_Startup(STATE) restores.
func pcrSaved(i int) bool { return i < 16 }

func pcrInitial(alg uint16, i int) []byte {
	v := make([]byte, hashSize(alg))
	if i >= 17 && i <= 22 {
		for j := range v {
			v[j] = 0xFF
		}
	}
	return v
}

// resetPCRs sets every PCR to its power-on value. saved, when non-nil,
// supplies the values of PCRs restored by Startup(STATE).
func (t *TPM) resetPCRs(saved map[uint16][][]byte) {
	t.banks = t.banks[:0]
	for _, alg := range pcrBanks {
		b := &pcrBank{alg: alg}
		for i := range b.pcrs {
			b.pcrs[i] = pcrInitial(alg, i)
			if s := saved[alg]; pcrSaved(i) && i < len(s) && len(s[i]) == hashSize(alg) {
				b.pcrs[i] = clone(s[i])
			}
		}
		t.banks = append(t.banks, b)
	}
	t.pcrCounter = 0
}

func (t *TPM) savePCRs() map[uint16][][]byte {
	m := map[uint16][][]byte{}
	for _, b := range t.banks {
		vals := make([][]byte, numPCRs)
		for i := range b.pcrs {
			vals[i] = clone(b.pcrs[i])
		}
		m[b.alg] = vals
	}
	return m
}

func (t *TPM) bank(alg uint16) *pcrBank {
	for _, b := range t.banks {
		if b.alg == alg {
			return b
		}
	}
	return nil
}

// pcrDigest hashes the selected PCR values in selection order. Selections
// of unallocated banks contribute nothing.
func (t *TPM) pcrDigest(alg uint16, sels []pcrSelection) []byte {
	var buf bytes.Buffer
	for _, s := range sels {
		b := t.bank(s.hash)
		if b == nil {
			continue
		}
		for i := 0; i < numPCRs; i++ {
			if s.mask&(1<<i) != 0 {
				buf.Write(b.pcrs[i])
			}
		}
	}
	return hashBytes(alg, buf.Bytes())
}

func (t *TPM) extendPCR(i int, alg uint16, digest []byte) {
	b := t.bank(alg)
	if b == nil {
		return
	}
	b.pcrs[i] = hashBytes(alg, b.pcrs[i], digest)
	if !pcrNoIncrement(i) {
		t.pcrCounter++
	}
}

// pcrForWrite checks the locality rules for a PCR handle and returns the
// index, or -1 for TPM_RH_NULL.
func (c *cmdCtx) pcrForWrite(table *[numPCRs]uint8) (int, uint32) {
	h := c.handles[0]
	if h == rhNull {
		return -1, rcSuccess
	}
	if uint8(h>>24) != htPCR {
		return 0, rcHandleN(rcValue, 1)
	}
	i := int(h)
	if table[i]&(1<<c.t.locality) == 0 {
		return 0, rcLocality
	}
	return i, rcSuccess
}

type digestValue struct {
	alg    uint16
	digest []byte
}

func cmdPCRExtend(c *cmdCtx) uint32 {
	t := c.t
	n := c.p.u32()
	if n > uint32(len(implementedHashes)) {
		if c.p.bad {
			return rcInsufficient
		}
		return rcParamN(rcSize, 1)
	}
	var vals []digestValue
	for i := uint32(0); i < n; i++ {
		alg := c.p.u16()
		size := hashSize(alg)
		if size == 0 {
			if c.p.bad {
				return rcInsufficient
			}
			return rcParamN(rcHash, 1)
		}
		vals = append(vals, digestValue{alg, c.p.take(size)})
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	i, rc := c.pcrForWrite(&pcrExtendLocality)
	if rc != rcSuccess || i < 0 {
		return rc
	}
	for _, v := range vals {
		t.extendPCR(i, v.alg, v.digest)
	}
	return rcSuccess
}

func cmdPCREvent(c *cmdCtx) uint32 {
	t := c.t
	data := c.p.tpm2b()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if len(data) > maxBuffer {
		return rcParamN(rcSize, 1)
	}
	i, rc := c.pcrForWrite(&pcrExtendLocality)
	if rc != rcSuccess {
		return rc
	}
	c.out.u32(uint32(len(implementedHashes)))
	for _, alg := range implementedHashes {
		d := hashBytes(alg, data)
		if i >= 0 {
			t.extendPCR(i, alg, d)
		}
		c.out.u16(alg)
		c.out.raw(d)
	}
	return rcSuccess
}

func cmdPCRReset(c *cmdCtx) uint32 {
	t := c.t
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if c.handles[0] == rhNull {
		return rcHandleN(rcValue, 1)
	}
	i, rc := c.pcrForWrite(&pcrResetLocality)
	if rc != rcSuccess {
		return rc
	}
	for _, b := range t.banks {
		b.pcrs[i] = make([]byte, hashSize(b.alg))
	}
	if !pcrNoIncrement(i) {
		t.pcrCounter++
	}
	return rcSuccess
}

const maxPCRReadDigests = 8

func cmdPCRRead(c *cmdCtx) uint32 {
	t := c.t
	sels, rc := readPCRSelections(c.p)
	if rc != rcSuccess {
		if c.p.bad {
			return rcInsufficient
		}
		return rcParamN(rc, 1)
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	var vals [][]byte
	for j := range sels {
		b := t.bank(sels[j].hash)
		if b == nil {
			sels[j].mask = 0
			continue
		}
		for i := 0; i < numPCRs; i++ {
			if sels[j].mask&(1<<i) == 0 {
				continue
			}
			if len(vals) == maxPCRReadDigests {
				sels[j].mask &^= 1 << i
				continue
			}
			vals = append(vals, b.pcrs[i])
		}
	}
	c.out.u32(t.pcrCounter)
	marshalPCRSelections(&c.out, sels)
	c.out.u32(uint32(len(vals)))
	for _, v := range vals {
		c.out.tpm2b(v)
	}
	return rcSuccess
}

func init() {
	register(ccPCRExtend, 1, 1, 0, cmdPCRExtend)
	register(ccPCREvent, 1, 1, fEncIn, cmdPCREvent)
	register(ccPCRRead, 0, 0, 0, cmdPCRRead)
	register(ccPCRReset, 1, 1, 0, cmdPCRReset)
}
