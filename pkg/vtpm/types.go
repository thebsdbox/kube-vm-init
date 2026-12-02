package vtpm

// symDef is TPMT_SYM_DEF / TPMT_SYM_DEF_OBJECT. For XOR, keyBits holds the
// hash algorithm.
type symDef struct {
	alg     uint16
	keyBits uint16
	mode    uint16
}

func readSymDef(r *reader, allowXOR bool) (symDef, uint32) {
	s := symDef{alg: r.u16()}
	switch s.alg {
	case algNull:
	case algAES:
		s.keyBits = r.u16()
		s.mode = r.u16()
		if s.keyBits != 128 && s.keyBits != 192 && s.keyBits != 256 {
			return s, rcKeySize
		}
		if s.mode != algCFB {
			return s, rcMode
		}
	case algXOR:
		if !allowXOR {
			return s, rcSymmetric
		}
		s.keyBits = r.u16()
		if hashSize(s.keyBits) == 0 {
			return s, rcHash
		}
	default:
		return s, rcSymmetric
	}
	return s, rcSuccess
}

func (s symDef) marshal(w *writer) {
	w.u16(s.alg)
	switch s.alg {
	case algAES:
		w.u16(s.keyBits)
		w.u16(s.mode)
	case algXOR:
		w.u16(s.keyBits)
	}
}

// scheme covers the TPMT_*_SCHEME structures, which all carry a hash for the
// non-NULL schemes this TPM understands.
type scheme struct {
	alg   uint16
	hash  uint16
	count uint16
	kdf   uint16
}

func schemeHasHash(alg uint16) bool {
	switch alg {
	case algRSASSA, algRSAPSS, algOAEP, algECDSA, algECDH, algECDAA, algSM2,
		algECSchnorr, algECMQV, algHMAC, algKDF1_56A, algKDF2, algKDF1_108,
		algMGF1, algXOR:
		return true
	}
	return false
}

func readScheme(r *reader, allowed ...uint16) (scheme, uint32) {
	s := scheme{alg: r.u16()}
	if s.alg != algNull {
		ok := false
		for _, a := range allowed {
			if a == s.alg {
				ok = true
				break
			}
		}
		if !ok {
			return s, rcScheme
		}
	}
	if schemeHasHash(s.alg) {
		s.hash = r.u16()
		if hashSize(s.hash) == 0 {
			return s, rcHash
		}
	}
	switch s.alg {
	case algECDAA:
		s.count = r.u16()
	case algXOR:
		s.kdf = r.u16()
	}
	return s, rcSuccess
}

func (s scheme) marshal(w *writer) {
	w.u16(s.alg)
	if schemeHasHash(s.alg) {
		w.u16(s.hash)
	}
	switch s.alg {
	case algECDAA:
		w.u16(s.count)
	case algXOR:
		w.u16(s.kdf)
	}
}

var (
	keyedHashSchemes = []uint16{algHMAC, algXOR}
	rsaSchemes       = []uint16{algRSASSA, algRSAPSS, algRSAES, algOAEP}
	eccSchemes       = []uint16{algECDSA, algECDH, algECDAA, algSM2, algECSchnorr, algECMQV}
	kdfSchemes       = []uint16{algKDF1_56A, algKDF2, algKDF1_108, algMGF1}
	sigSchemes       = []uint16{algRSASSA, algRSAPSS, algECDSA, algECDAA, algSM2, algECSchnorr, algHMAC}
	rsaDecSchemes    = []uint16{algRSAES, algOAEP}
)

// public is TPMT_PUBLIC.
type public struct {
	typ        uint16
	nameAlg    uint16
	attrs      uint32
	authPolicy []byte
	sym        symDef
	scheme     scheme
	keyBits    uint16
	exponent   uint32
	curve      uint16
	kdf        scheme
	unique     []byte
	x, y       []byte
}

func readPublicParms(r *reader, p *public) uint32 {
	var rc uint32
	switch p.typ {
	case algKeyedHash:
		p.scheme, rc = readScheme(r, keyedHashSchemes...)
	case algSymCipher:
		p.sym, rc = readSymDef(r, false)
		if rc == rcSuccess && p.sym.alg == algNull {
			rc = rcSymmetric
		}
	case algRSA:
		if p.sym, rc = readSymDef(r, false); rc != rcSuccess {
			return rc
		}
		if p.scheme, rc = readScheme(r, rsaSchemes...); rc != rcSuccess {
			return rc
		}
		p.keyBits = r.u16()
		p.exponent = r.u32()
	case algECC:
		if p.sym, rc = readSymDef(r, false); rc != rcSuccess {
			return rc
		}
		if p.scheme, rc = readScheme(r, eccSchemes...); rc != rcSuccess {
			return rc
		}
		p.curve = r.u16()
		p.kdf, rc = readScheme(r, kdfSchemes...)
		if rc != rcSuccess {
			return rcKDF
		}
	default:
		return rcType
	}
	return rc
}

func readPublic(r *reader) (*public, uint32) {
	p := &public{typ: r.u16(), nameAlg: r.u16(), attrs: r.u32(), authPolicy: r.tpm2b()}
	if rc := readPublicParms(r, p); rc != rcSuccess {
		return nil, rc
	}
	switch p.typ {
	case algKeyedHash, algSymCipher, algRSA:
		p.unique = r.tpm2b()
	case algECC:
		p.x = r.tpm2b()
		p.y = r.tpm2b()
	}
	if r.bad {
		return nil, rcInsufficient
	}
	return p, rcSuccess
}

// readPublic2B reads TPM2B_PUBLIC, which must be exactly the size declared.
func readPublic2B(r *reader) (*public, uint32) {
	sr := r.sized()
	if r.bad {
		return nil, rcInsufficient
	}
	if len(sr.b) == 0 {
		return nil, rcSize
	}
	p, rc := readPublic(sr)
	if rc != rcSuccess {
		return nil, rc
	}
	if !sr.empty() {
		return nil, rcSize
	}
	return p, rcSuccess
}

func (p *public) marshalParms(w *writer) {
	switch p.typ {
	case algKeyedHash:
		p.scheme.marshal(w)
	case algSymCipher:
		p.sym.marshal(w)
	case algRSA:
		p.sym.marshal(w)
		p.scheme.marshal(w)
		w.u16(p.keyBits)
		w.u32(p.exponent)
	case algECC:
		p.sym.marshal(w)
		p.scheme.marshal(w)
		w.u16(p.curve)
		p.kdf.marshal(w)
	}
}

func (p *public) marshal(w *writer) {
	w.u16(p.typ)
	w.u16(p.nameAlg)
	w.u32(p.attrs)
	w.tpm2b(p.authPolicy)
	p.marshalParms(w)
	if p.typ == algECC {
		w.tpm2b(p.x)
		w.tpm2b(p.y)
	} else {
		w.tpm2b(p.unique)
	}
}

func (p *public) bytes() []byte {
	var w writer
	p.marshal(&w)
	return w.b
}

func (p *public) copy() *public {
	c := *p
	c.authPolicy = clone(p.authPolicy)
	c.unique = clone(p.unique)
	c.x = clone(p.x)
	c.y = clone(p.y)
	return &c
}

func (p *public) has(a uint32) bool { return p.attrs&a != 0 }

// isStorageParent reports whether objects can be created under p.
func (p *public) isStorageParent() bool {
	return p.has(objRestricted) && p.has(objDecrypt) && !p.has(objSign) &&
		(p.typ == algRSA || p.typ == algECC || p.typ == algSymCipher)
}

func publicName(p *public) []byte {
	return computeName(p.nameAlg, p.bytes())
}

func computeName(alg uint16, data []byte) []byte {
	return append(u16be(alg), hashBytes(alg, data)...)
}

// sensitive is TPMT_SENSITIVE.
type sensitive struct {
	typ       uint16
	authValue []byte
	seedValue []byte
	sensitive []byte
}

func readSensitive(r *reader) *sensitive {
	s := &sensitive{typ: r.u16(), authValue: r.tpm2b(), seedValue: r.tpm2b(), sensitive: r.tpm2b()}
	if r.bad {
		return nil
	}
	return s
}

func (s *sensitive) marshal(w *writer) {
	w.u16(s.typ)
	w.tpm2b(s.authValue)
	w.tpm2b(s.seedValue)
	w.tpm2b(s.sensitive)
}

func (s *sensitive) bytes() []byte {
	var w writer
	s.marshal(&w)
	return w.b
}

// pcrSelection is one TPMS_PCR_SELECTION.
type pcrSelection struct {
	hash uint16
	mask uint32
}

const maxPCRSelections = 16

func readPCRSelections(r *reader) ([]pcrSelection, uint32) {
	n := r.u32()
	if n > maxPCRSelections {
		return nil, rcSize
	}
	sels := make([]pcrSelection, 0, n)
	for i := uint32(0); i < n; i++ {
		s := pcrSelection{hash: r.u16()}
		size := r.u8()
		if size > 4 {
			return nil, rcValue
		}
		b := r.take(int(size))
		for j, v := range b {
			s.mask |= uint32(v) << (8 * j)
		}
		if r.bad {
			return nil, rcInsufficient
		}
		if hashSize(s.hash) == 0 {
			return nil, rcHash
		}
		s.mask &= 1<<numPCRs - 1
		sels = append(sels, s)
	}
	return sels, rcSuccess
}

func marshalPCRSelections(w *writer, sels []pcrSelection) {
	w.u32(uint32(len(sels)))
	for _, s := range sels {
		w.u16(s.hash)
		w.u8(3)
		w.u8(uint8(s.mask))
		w.u8(uint8(s.mask >> 8))
		w.u8(uint8(s.mask >> 16))
	}
}

// signature is TPMT_SIGNATURE.
type signature struct {
	alg  uint16
	hash uint16
	sig  []byte
	r, s []byte
}

func readSignature(r *reader) (*signature, uint32) {
	s := &signature{alg: r.u16()}
	switch s.alg {
	case algRSASSA, algRSAPSS:
		s.hash = r.u16()
		s.sig = r.tpm2b()
	case algECDSA, algECDAA, algSM2, algECSchnorr:
		s.hash = r.u16()
		s.r = r.tpm2b()
		s.s = r.tpm2b()
	case algHMAC:
		s.hash = r.u16()
		n := hashSize(s.hash)
		if n == 0 {
			return nil, rcHash
		}
		s.sig = clone(r.take(n))
	case algNull:
	default:
		return nil, rcScheme
	}
	if r.bad {
		return nil, rcInsufficient
	}
	if s.alg != algNull && hashSize(s.hash) == 0 {
		return nil, rcHash
	}
	return s, rcSuccess
}

func (s *signature) marshal(w *writer) {
	w.u16(s.alg)
	switch s.alg {
	case algRSASSA, algRSAPSS:
		w.u16(s.hash)
		w.tpm2b(s.sig)
	case algECDSA, algECDAA, algSM2, algECSchnorr:
		w.u16(s.hash)
		w.tpm2b(s.r)
		w.tpm2b(s.s)
	case algHMAC:
		w.u16(s.hash)
		w.raw(s.sig)
	}
}

// ticket is any of the TPMT_TK_* structures.
type ticket struct {
	tag       uint16
	hierarchy uint32
	digest    []byte
}

func readTicket(r *reader) ticket {
	return ticket{tag: r.u16(), hierarchy: r.u32(), digest: r.tpm2b()}
}

func (t ticket) marshal(w *writer) {
	w.u16(t.tag)
	w.u32(t.hierarchy)
	w.tpm2b(t.digest)
}

// nvPublic is TPMS_NV_PUBLIC.
type nvPublic struct {
	index      uint32
	nameAlg    uint16
	attrs      uint32
	authPolicy []byte
	dataSize   uint16
}

func readNVPublic2B(r *reader) (*nvPublic, uint32) {
	sr := r.sized()
	if r.bad {
		return nil, rcInsufficient
	}
	if len(sr.b) == 0 {
		return nil, rcSize
	}
	p := &nvPublic{index: sr.u32(), nameAlg: sr.u16(), attrs: sr.u32(), authPolicy: sr.tpm2b(), dataSize: sr.u16()}
	if sr.bad {
		return nil, rcInsufficient
	}
	if !sr.empty() {
		return nil, rcSize
	}
	return p, rcSuccess
}

func (p *nvPublic) marshal(w *writer) {
	w.u32(p.index)
	w.u16(p.nameAlg)
	w.u32(p.attrs)
	w.tpm2b(p.authPolicy)
	w.u16(p.dataSize)
}

func (p *nvPublic) bytes() []byte {
	var w writer
	p.marshal(&w)
	return w.b
}

func (p *nvPublic) nvType() uint32 { return (p.attrs & nvTypeMask) >> nvTypeShift }

// eccPoint marshals a TPMS_ECC_POINT.
func marshalECCPoint(w *writer, x, y []byte) {
	w.tpm2b(x)
	w.tpm2b(y)
}
