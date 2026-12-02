package vtpm

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"io"
	"math/big"
)

type object struct {
	pub       *public
	sens      *sensitive
	name      []byte
	qn        []byte
	hierarchy uint32
	external  bool

	rsaPub  *rsa.PublicKey
	rsaPriv *rsa.PrivateKey
	curve   *curveInfo
	ecPub   *ecdsa.PublicKey
	ecPriv  *ecdsa.PrivateKey
}

// newObject checks that the public and sensitive areas are consistent and
// builds the key material.
func newObject(pub *public, sens *sensitive, hierarchy uint32, parentQN []byte) (*object, uint32) {
	o := &object{pub: pub, sens: sens, hierarchy: hierarchy, name: publicName(pub)}
	o.qn = computeName(pub.nameAlg, append(clone(parentQN), o.name...))
	if sens != nil {
		if sens.typ != pub.typ {
			return nil, rcType
		}
		if len(trimZeros(sens.authValue)) > hashSize(pub.nameAlg) {
			return nil, rcSize
		}
		if len(sens.seedValue) > hashSize(pub.nameAlg) {
			return nil, rcSize
		}
	}
	switch pub.typ {
	case algRSA:
		if len(pub.unique) != int(pub.keyBits)/8 {
			return nil, rcKey
		}
		e := int(pub.exponent)
		if e == 0 {
			e = rsaDefaultExponent
		}
		o.rsaPub = &rsa.PublicKey{N: new(big.Int).SetBytes(pub.unique), E: e}
		if sens != nil {
			priv, err := rsaFromPublicAndPrime(o.rsaPub.N, e, new(big.Int).SetBytes(sens.sensitive))
			if err != nil {
				return nil, rcBinding
			}
			o.rsaPriv = priv
		}
	case algECC:
		o.curve = curveFor(pub.curve)
		if o.curve == nil {
			return nil, rcCurve
		}
		if _, err := eccPublicKey(o.curve, pub.x, pub.y); err != nil {
			return nil, rcECCPoint
		}
		o.ecPub = &ecdsa.PublicKey{Curve: o.curve.ec, X: new(big.Int).SetBytes(pub.x), Y: new(big.Int).SetBytes(pub.y)}
		if sens != nil {
			priv, err := eccFromScalar(o.curve, sens.sensitive)
			if err != nil || priv.X.Cmp(o.ecPub.X) != 0 || priv.Y.Cmp(o.ecPub.Y) != 0 {
				return nil, rcBinding
			}
			o.ecPriv = priv
		}
	case algKeyedHash, algSymCipher:
		if sens != nil {
			if pub.typ == algSymCipher && len(sens.sensitive) != int(pub.sym.keyBits)/8 {
				return nil, rcKeySize
			}
			if !hmac.Equal(pub.unique, hashBytes(pub.nameAlg, sens.seedValue, sens.sensitive)) {
				return nil, rcBinding
			}
		}
	}
	return o, rcSuccess
}

func (o *object) isStorage() bool { return o.pub.isStorageParent() && o.sens != nil }

func (o *object) symBits() int { return int(o.pub.sym.keyBits) }

// checkParms validates the algorithm parameters of a public area.
func checkParms(p *public, generate bool) uint32 {
	switch p.typ {
	case algRSA:
		switch p.keyBits {
		case 1024, 2048, 3072, 4096:
		default:
			return rcKeySize
		}
		if generate && p.keyBits < 2048 {
			return rcKeySize
		}
		if p.exponent != 0 && (p.exponent < 3 || p.exponent%2 == 0 || generate && p.exponent != rsaDefaultExponent) {
			return rcValue
		}
		switch p.scheme.alg {
		case algNull, algRSASSA, algRSAPSS, algRSAES, algOAEP:
		default:
			return rcScheme
		}
	case algECC:
		if curveFor(p.curve) == nil {
			return rcCurve
		}
		switch p.scheme.alg {
		case algNull, algECDSA, algECDH:
		default:
			return rcScheme
		}
		if p.kdf.alg != algNull {
			return rcKDF
		}
	case algKeyedHash:
		if p.scheme.alg == algXOR && p.scheme.kdf != algKDF1_108 {
			return rcKDF
		}
	}
	return rcSuccess
}

// validatePublic applies the attribute and scheme consistency rules of
// TPM 2.0 Part 1, 27 and Part 3, 12.1 to a template or loaded public area.
func validatePublic(p *public, parent *object) uint32 {
	if hashSize(p.nameAlg) == 0 {
		return rcHash
	}
	if p.attrs&objReserved != 0 {
		return rcAttributes
	}
	if len(p.authPolicy) != 0 && len(p.authPolicy) != hashSize(p.nameAlg) {
		return rcSize
	}
	if parent == nil || parent.pub.has(objFixedTPM) {
		if p.has(objFixedParent) != p.has(objFixedTPM) {
			return rcAttributes
		}
	} else if p.has(objFixedTPM) {
		return rcAttributes
	}
	sign, decrypt, restricted := p.has(objSign), p.has(objDecrypt), p.has(objRestricted)
	if sign == decrypt {
		if restricted {
			return rcAttributes
		}
		if p.typ != algKeyedHash && !sign {
			return rcAttributes
		}
	}
	if p.has(objFixedTPM) && p.has(objEncryptedDup) {
		return rcAttributes
	}
	if parent != nil && !parent.pub.has(objFixedTPM) && p.has(objEncryptedDup) != parent.pub.has(objEncryptedDup) {
		return rcAttributes
	}
	switch p.typ {
	case algSymCipher:
		if sign {
			return rcAttributes
		}
	case algKeyedHash:
		switch {
		case sign == decrypt:
			if p.scheme.alg != algNull {
				return rcScheme
			}
		case sign:
			if p.scheme.alg != algHMAC {
				return rcScheme
			}
		default:
			if p.scheme.alg != algXOR {
				return rcScheme
			}
		}
	case algRSA, algECC:
		s := p.scheme.alg
		switch {
		case sign == decrypt:
			if s != algNull {
				return rcScheme
			}
		case sign:
			isSign := s == algRSASSA || s == algRSAPSS || s == algECDSA
			if !isSign && (restricted || s != algNull) {
				return rcScheme
			}
		case restricted:
			if s != algNull {
				return rcScheme
			}
		default:
			if s != algNull && s != algRSAES && s != algOAEP && s != algECDH {
				return rcScheme
			}
		}
		if s == algRSASSA || s == algRSAPSS || s == algRSAES || s == algOAEP {
			if p.typ != algRSA {
				return rcScheme
			}
		} else if s != algNull && p.typ != algECC {
			return rcScheme
		}
		if (!restricted || !decrypt) && p.sym.alg != algNull {
			return rcSymmetric
		}
	}
	if restricted && decrypt && (p.typ == algRSA || p.typ == algECC || p.typ == algSymCipher) {
		if p.sym.alg == algNull {
			return rcSymmetric
		}
		if p.has(objFixedParent) && parent != nil {
			if p.nameAlg != parent.pub.nameAlg {
				return rcHash
			}
			if p.sym != parent.pub.sym {
				return rcSymmetric
			}
		}
	}
	if restricted && decrypt && p.typ == algKeyedHash {
		// Derivation parents are not implemented.
		return rcAttributes
	}
	return rcSuccess
}

// createChecks adds the rules that only apply when the TPM generates the
// object.
func createChecks(p *public, parent *object, dataSize int) uint32 {
	origin := p.has(objSensitiveDataOrigin)
	if !origin && dataSize == 0 {
		return rcAttributes
	}
	if parent != nil && origin && dataSize != 0 {
		return rcAttributes
	}
	switch p.typ {
	case algKeyedHash, algSymCipher:
		if p.typ == algKeyedHash && !p.has(objSign) && !p.has(objDecrypt) && origin {
			return rcAttributes
		}
		if p.has(objRestricted) && !origin && (p.has(objFixedParent) || p.has(objFixedTPM)) {
			return rcAttributes
		}
		if p.typ == algSymCipher && !origin && dataSize != int(p.sym.keyBits)/8 {
			return rcKeySize
		}
		if p.typ == algKeyedHash && dataSize > 128 {
			return rcSize
		}
	default:
		if !origin {
			return rcAttributes
		}
	}
	if rc := checkParms(p, true); rc != rcSuccess {
		return rc
	}
	return validatePublic(p, parent)
}

// generate fills in the unique field of p and returns the sensitive area.
// For primary objects rnd is a deterministic stream from the hierarchy seed.
func generate(p *public, data []byte, rnd io.Reader) *sensitive {
	s := &sensitive{typ: p.typ}
	seedSize := hashSize(p.nameAlg)
	switch p.typ {
	case algRSA:
		e := int(p.exponent)
		if e == 0 {
			e = rsaDefaultExponent
		}
		key := deriveRSA(rnd, int(p.keyBits), e)
		p.unique = key.N.FillBytes(make([]byte, p.keyBits/8))
		s.sensitive = key.Primes[0].FillBytes(make([]byte, p.keyBits/16))
		if p.has(objRestricted) && p.has(objDecrypt) {
			s.seedValue = readFull(rnd, seedSize)
		}
	case algECC:
		c := curveFor(p.curve)
		key := deriveECC(rnd, c)
		p.x = key.X.FillBytes(make([]byte, c.size))
		p.y = key.Y.FillBytes(make([]byte, c.size))
		s.sensitive = key.D.FillBytes(make([]byte, c.size))
		if p.has(objRestricted) && p.has(objDecrypt) {
			s.seedValue = readFull(rnd, seedSize)
		}
	case algKeyedHash, algSymCipher:
		switch {
		case !p.has(objSensitiveDataOrigin):
			s.sensitive = clone(data)
		case p.typ == algSymCipher:
			s.sensitive = readFull(rnd, int(p.sym.keyBits)/8)
		case p.scheme.alg == algHMAC:
			s.sensitive = readFull(rnd, hashSize(p.scheme.hash))
		default:
			s.sensitive = readFull(rnd, seedSize)
		}
		s.seedValue = readFull(rnd, seedSize)
		p.unique = hashBytes(p.nameAlg, s.seedValue, s.sensitive)
	}
	return s
}

type cachedPrimary struct {
	key  []byte
	pub  *public
	sens *sensitive
}

const maxCachedPrimaries = 16

type createIn struct {
	auth, data []byte
	pub        *public
	template   []byte
	outside    []byte
	sels       []pcrSelection
	selsRaw    []byte
}

func (c *cmdCtx) readCreate() (*createIn, uint32) {
	in := &createIn{}
	sr := c.p.sized()
	in.auth = sr.tpm2b()
	in.data = sr.tpm2b()
	if c.p.bad || sr.bad {
		return nil, rcInsufficient
	}
	if !sr.empty() {
		return nil, rcParamN(rcSize, 1)
	}
	start := c.p.b
	pub, rc := readPublic2B(c.p)
	if rc != rcSuccess {
		if c.p.bad {
			return nil, rcInsufficient
		}
		return nil, rcParamN(rc, 2)
	}
	in.pub = pub
	in.template = start[2 : len(start)-len(c.p.b)]
	in.outside = c.p.tpm2b()
	if len(in.outside) > 64 {
		return nil, rcParamN(rcSize, 3)
	}
	start = c.p.b
	if in.sels, rc = readPCRSelections(c.p); rc != rcSuccess {
		if c.p.bad {
			return nil, rcInsufficient
		}
		return nil, rcParamN(rc, 4)
	}
	in.selsRaw = start[:len(start)-len(c.p.b)]
	if rc := c.p.done(); rc != rcSuccess {
		return nil, rc
	}
	if len(trimZeros(in.auth)) > hashSize(pub.nameAlg) {
		return nil, rcParamN(rcSize, 1)
	}
	return in, rcSuccess
}

func (c *cmdCtx) creationOutputs(o *object, in *createIn, parentNameAlg uint16, parentName, parentQN []byte) {
	t := c.t
	var cd writer
	marshalPCRSelections(&cd, in.sels)
	cd.tpm2b(t.pcrDigest(o.pub.nameAlg, in.sels))
	cd.u8(1 << t.locality)
	cd.u16(parentNameAlg)
	cd.tpm2b(parentName)
	cd.tpm2b(parentQN)
	cd.tpm2b(in.outside)
	creationHash := hashBytes(o.pub.nameAlg, cd.b)
	c.out.sized(func(w *writer) { o.pub.marshal(w) })
	c.out.tpm2b(cd.b)
	c.out.tpm2b(creationHash)
	ticket{
		tag:       stCreation,
		hierarchy: o.hierarchy,
		digest:    t.ticketDigest(o.hierarchy, u16be(stCreation), o.name, creationHash),
	}.marshal(&c.out)
}

func (t *TPM) allocTransient(o *object) (uint32, uint32) {
	for i := uint32(0); i < maxTransient; i++ {
		h := transientFirst + i
		if t.objects[h] == nil {
			t.objects[h] = o
			return h, rcSuccess
		}
	}
	return 0, rcObjectMemory
}

func cmdCreatePrimary(c *cmdCtx) uint32 {
	t := c.t
	h := c.handles[0]
	if !isHierarchy(h) {
		return rcHandleN(rcValue, 1)
	}
	in, rc := c.readCreate()
	if rc != rcSuccess {
		return rc
	}
	if rc := createChecks(in.pub, nil, len(in.data)); rc != rcSuccess {
		return rcParamN(rc, 2)
	}
	seed := t.hierarchySeed(h)
	key := hashBytes(algSHA256, seed, u32be(uint32(len(in.template))), in.template, in.data)
	var pub *public
	var sens *sensitive
	for _, e := range t.primaries {
		if bytes.Equal(e.key, key) {
			pub, sens = e.pub.copy(), &sensitive{typ: e.sens.typ, seedValue: e.sens.seedValue, sensitive: e.sens.sensitive}
			break
		}
	}
	if pub == nil {
		pub = in.pub
		th := sha256.Sum256(in.template)
		dh := sha256.Sum256(in.data)
		sens = generate(pub, in.data, newKDFStream(seed, "ginit vTPM primary", th[:], dh[:]))
		t.primaries = append(t.primaries, &cachedPrimary{key: key, pub: pub.copy(), sens: sens})
		if len(t.primaries) > maxCachedPrimaries {
			t.primaries = t.primaries[1:]
		}
		sens = &sensitive{typ: sens.typ, seedValue: sens.seedValue, sensitive: sens.sensitive}
	}
	sens.authValue = clone(trimZeros(in.auth))
	o, rc := newObject(pub, sens, h, u32be(h))
	if rc != rcSuccess {
		return rcFailure
	}
	handle, rc := t.allocTransient(o)
	if rc != rcSuccess {
		return rc
	}
	c.rHandle = handle
	c.creationOutputs(o, in, algNull, u32be(h), u32be(h))
	c.out.tpm2b(o.name)
	return rcSuccess
}

func (c *cmdCtx) storageParent(i int) (*object, uint32) {
	p := c.t.object(c.handles[i])
	if p == nil || !p.isStorage() {
		return nil, rcHandleN(rcType, i+1)
	}
	return p, rcSuccess
}

func cmdCreate(c *cmdCtx) uint32 {
	t := c.t
	parent, rc := c.storageParent(0)
	if rc != rcSuccess {
		return rc
	}
	in, rc := c.readCreate()
	if rc != rcSuccess {
		return rc
	}
	if rc := createChecks(in.pub, parent, len(in.data)); rc != rcSuccess {
		return rcParamN(rc, 2)
	}
	pub := in.pub
	sens := generate(pub, in.data, t.rand)
	sens.authValue = clone(trimZeros(in.auth))
	o, rc := newObject(pub, sens, parent.hierarchy, parent.qn)
	if rc != rcSuccess {
		return rcFailure
	}
	c.out.tpm2b(protect(parent.pub.nameAlg, parent.sens.seedValue, parent.symBits(), o.name, sens.bytes()))
	c.creationOutputs(o, in, parent.pub.nameAlg, parent.name, parent.qn)
	return rcSuccess
}

func cmdLoad(c *cmdCtx) uint32 {
	t := c.t
	parent, rc := c.storageParent(0)
	if rc != rcSuccess {
		return rc
	}
	priv := c.p.tpm2b()
	pub, rc := readPublic2B(c.p)
	if rc != rcSuccess {
		if c.p.bad {
			return rcInsufficient
		}
		return rcParamN(rc, 2)
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if rc := checkParms(pub, false); rc != rcSuccess {
		return rcParamN(rc, 2)
	}
	if rc := validatePublic(pub, parent); rc != rcSuccess {
		return rcParamN(rc, 2)
	}
	name := publicName(pub)
	inner, rc := unprotect(parent.pub.nameAlg, parent.sens.seedValue, parent.symBits(), name, priv)
	if rc != rcSuccess {
		return rcParamN(rc, 1)
	}
	sr := newReader(inner)
	sens := readSensitive(sr)
	if sens == nil || !sr.empty() {
		return rcParamN(rcIntegrity, 1)
	}
	o, rc := newObject(pub, sens, parent.hierarchy, parent.qn)
	if rc != rcSuccess {
		return rcParamN(rc, 2)
	}
	h, rc := t.allocTransient(o)
	if rc != rcSuccess {
		return rc
	}
	c.rHandle = h
	c.out.tpm2b(o.name)
	return rcSuccess
}

func cmdLoadExternal(c *cmdCtx) uint32 {
	t := c.t
	privRd := c.p.sized()
	pub, rc := readPublic2B(c.p)
	if rc != rcSuccess {
		if c.p.bad {
			return rcInsufficient
		}
		return rcParamN(rc, 2)
	}
	hierarchy := c.p.u32()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	var sens *sensitive
	if len(privRd.b) != 0 {
		if sens = readSensitive(privRd); sens == nil || !privRd.empty() {
			return rcParamN(rcSize, 1)
		}
	}
	if !isHierarchy(hierarchy) {
		return rcParamN(rcValue, 3)
	}
	if rc := checkParms(pub, false); rc != rcSuccess {
		return rcParamN(rc, 2)
	}
	if sens != nil {
		if hierarchy != rhNull {
			return rcParamN(rcHierarchy, 3)
		}
		if pub.has(objFixedTPM) || pub.has(objFixedParent) {
			return rcParamN(rcAttributes, 2)
		}
		if rc := validatePublic(pub, nil); rc != rcSuccess {
			return rcParamN(rc, 2)
		}
	} else if hashSize(pub.nameAlg) == 0 {
		return rcParamN(rcHash, 2)
	}
	o, rc := newObject(pub, sens, hierarchy, u32be(hierarchy))
	if rc != rcSuccess {
		if sens != nil && (rc == rcBinding || rc == rcType || rc == rcKeySize || rc == rcSize) {
			return rcParamN(rc, 1)
		}
		return rcParamN(rc, 2)
	}
	o.external = true
	h, rc := t.allocTransient(o)
	if rc != rcSuccess {
		return rc
	}
	c.rHandle = h
	c.out.tpm2b(o.name)
	return rcSuccess
}

func (c *cmdCtx) objectAt(i int) (*object, uint32) {
	o := c.t.object(c.handles[i])
	if o == nil {
		return nil, rcHandleN(rcValue, i+1)
	}
	return o, rcSuccess
}

func cmdReadPublic(c *cmdCtx) uint32 {
	o, rc := c.objectAt(0)
	if rc != rcSuccess {
		return rc
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	c.out.sized(func(w *writer) { o.pub.marshal(w) })
	c.out.tpm2b(o.name)
	c.out.tpm2b(o.qn)
	return rcSuccess
}

func cmdObjectChangeAuth(c *cmdCtx) uint32 {
	o, rc := c.objectAt(0)
	if rc != rcSuccess {
		return rc
	}
	newAuth := c.p.tpm2b()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	parent := c.t.object(c.handles[1])
	if parent == nil || !parent.isStorage() || o.sens == nil ||
		!bytes.Equal(o.qn, computeName(o.pub.nameAlg, append(clone(parent.qn), o.name...))) {
		return rcHandleN(rcType, 2)
	}
	if len(trimZeros(newAuth)) > hashSize(o.pub.nameAlg) {
		return rcParamN(rcSize, 1)
	}
	sens := *o.sens
	sens.authValue = clone(trimZeros(newAuth))
	c.out.tpm2b(protect(parent.pub.nameAlg, parent.sens.seedValue, parent.symBits(), o.name, sens.bytes()))
	return rcSuccess
}

func cmdEvictControl(c *cmdCtx) uint32 {
	t := c.t
	auth := c.handles[0]
	if auth != rhOwner && auth != rhPlatform {
		return rcHandleN(rcValue, 1)
	}
	oh := c.handles[1]
	o, rc := c.objectAt(1)
	if rc != rcSuccess {
		return rc
	}
	ph := c.p.u32()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if uint8(ph>>24) != htPersistent {
		return rcParamN(rcValue, 1)
	}
	if uint8(oh>>24) == htPersistent {
		if ph != oh {
			return rcParamN(rcHandle, 1)
		}
		if auth == rhOwner && ph >= platformPersist {
			return rcHierarchy
		}
		delete(t.persistent, oh)
		t.dirty = true
		return rcSuccess
	}
	if o.external {
		return rcHandleN(rcAttributes, 2)
	}
	if o.pub.has(objStClear) {
		return rcHandleN(rcAttributes, 2)
	}
	if auth == rhOwner && ph >= platformPersist || auth == rhPlatform && ph < platformPersist {
		return rcParamN(rcRange, 1)
	}
	if auth == rhPlatform && o.hierarchy != rhPlatform || auth == rhOwner && o.hierarchy == rhPlatform {
		return rcHandleN(rcHierarchy, 2)
	}
	if o.hierarchy == rhNull {
		return rcHandleN(rcHierarchy, 2)
	}
	if t.persistent[ph] != nil {
		return rcNVDefined
	}
	if len(t.persistent) >= maxPersistent {
		return rcNVSpace
	}
	cp := *o
	t.persistent[ph] = &cp
	t.dirty = true
	return rcSuccess
}

// Signing.

func isSignScheme(alg uint16) bool {
	return alg == algRSASSA || alg == algRSAPSS || alg == algECDSA || alg == algHMAC
}

// signScheme picks the scheme to use for a signing operation: the key's
// own scheme, or the caller's when the key does not fix one.
func signScheme(o *object, in scheme) (scheme, uint32) {
	ks := o.pub.scheme
	if ks.alg != algNull {
		if in.alg != algNull && (in.alg != ks.alg || in.hash != ks.hash) {
			return ks, rcScheme
		}
		return ks, rcSuccess
	}
	if in.alg == algNull || !isSignScheme(in.alg) {
		return in, rcScheme
	}
	switch o.pub.typ {
	case algRSA:
		if in.alg != algRSASSA && in.alg != algRSAPSS {
			return in, rcScheme
		}
	case algECC:
		if in.alg != algECDSA {
			return in, rcScheme
		}
	case algKeyedHash:
		if in.alg != algHMAC {
			return in, rcScheme
		}
	}
	return in, rcSuccess
}

func (t *TPM) sign(o *object, s scheme, digest []byte) (*signature, uint32) {
	if len(digest) != hashSize(s.hash) {
		return nil, rcSize
	}
	sig := &signature{alg: s.alg, hash: s.hash}
	var err error
	switch s.alg {
	case algRSASSA:
		sig.sig, err = rsa.SignPKCS1v15(t.rand, o.rsaPriv, cryptoHash(s.hash), digest)
	case algRSAPSS:
		sig.sig, err = rsa.SignPSS(t.rand, o.rsaPriv, cryptoHash(s.hash), digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case algECDSA:
		var r, ss *big.Int
		r, ss, err = ecdsa.Sign(t.rand, o.ecPriv, digest)
		if err == nil {
			sig.r = r.FillBytes(make([]byte, o.curve.size))
			sig.s = ss.FillBytes(make([]byte, o.curve.size))
		}
	case algHMAC:
		sig.sig = hmacBytes(s.hash, o.sens.sensitive, digest)
	default:
		return nil, rcScheme
	}
	if err != nil {
		return nil, rcFailure
	}
	return sig, rcSuccess
}

func verify(o *object, digest []byte, sig *signature) bool {
	h := cryptoHash(sig.hash)
	switch sig.alg {
	case algRSASSA:
		return o.rsaPub != nil && rsa.VerifyPKCS1v15(o.rsaPub, h, digest, sig.sig) == nil
	case algRSAPSS:
		return o.rsaPub != nil && rsa.VerifyPSS(o.rsaPub, h, digest, sig.sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}) == nil
	case algECDSA:
		return o.ecPub != nil && ecdsa.Verify(o.ecPub, digest, new(big.Int).SetBytes(sig.r), new(big.Int).SetBytes(sig.s))
	case algHMAC:
		return o.sens != nil && hmac.Equal(sig.sig, hmacBytes(sig.hash, o.sens.sensitive, digest))
	}
	return false
}

func (c *cmdCtx) signingKey(i int) (*object, uint32) {
	o := c.t.object(c.handles[i])
	if o == nil {
		return nil, rcHandleN(rcValue, i+1)
	}
	if !o.pub.has(objSign) || o.sens == nil || o.pub.typ == algSymCipher {
		return nil, rcHandleN(rcKey, i+1)
	}
	return o, rcSuccess
}

func cmdSign(c *cmdCtx) uint32 {
	t := c.t
	o, rc := c.signingKey(0)
	if rc != rcSuccess {
		return rc
	}
	digest := c.p.tpm2b()
	in, rc := readScheme(c.p, sigSchemes...)
	if rc != rcSuccess && !c.p.bad {
		return rcParamN(rc, 2)
	}
	tk := readTicket(c.p)
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	s, rc := signScheme(o, in)
	if rc != rcSuccess {
		return rcParamN(rc, 2)
	}
	if len(digest) != hashSize(s.hash) {
		return rcParamN(rcSize, 1)
	}
	if o.pub.has(objRestricted) {
		if tk.tag != stHashCheck || tk.hierarchy == rhNull || !isHierarchy(tk.hierarchy) ||
			!hmac.Equal(tk.digest, t.ticketDigest(tk.hierarchy, u16be(stHashCheck), digest)) {
			return rcParamN(rcTicket, 3)
		}
	}
	sig, rc := t.sign(o, s, digest)
	if rc != rcSuccess {
		return rc
	}
	sig.marshal(&c.out)
	return rcSuccess
}

func cmdVerifySignature(c *cmdCtx) uint32 {
	t := c.t
	o, rc := c.objectAt(0)
	if rc != rcSuccess {
		return rc
	}
	if !o.pub.has(objSign) {
		return rcHandleN(rcAttributes, 1)
	}
	digest := c.p.tpm2b()
	sig, rc := readSignature(c.p)
	if rc != rcSuccess && !c.p.bad {
		return rcParamN(rc, 2)
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if ks := o.pub.scheme; ks.alg != algNull && (ks.alg != sig.alg || ks.hash != sig.hash) {
		return rcParamN(rcScheme, 2)
	}
	if !verify(o, digest, sig) {
		return rcParamN(rcSignature, 2)
	}
	tk := ticket{tag: stVerified, hierarchy: o.hierarchy}
	if o.hierarchy != rhNull {
		tk.digest = t.ticketDigest(o.hierarchy, u16be(stVerified), digest, o.name)
	}
	tk.marshal(&c.out)
	return rcSuccess
}

func cmdHash(c *cmdCtx) uint32 {
	t := c.t
	data := c.p.tpm2b()
	alg := c.p.u16()
	hierarchy := c.p.u32()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if len(data) > maxBuffer {
		return rcParamN(rcSize, 1)
	}
	if hashSize(alg) == 0 {
		return rcParamN(rcHash, 2)
	}
	if !isHierarchy(hierarchy) {
		return rcParamN(rcValue, 3)
	}
	digest := hashBytes(alg, data)
	c.out.tpm2b(digest)
	tk := ticket{tag: stHashCheck, hierarchy: rhNull}
	generated := len(data) >= 4 && u32be(generatedValue) != nil && bytes.Equal(data[:4], u32be(generatedValue))
	if hierarchy != rhNull && !generated {
		tk.hierarchy = hierarchy
		tk.digest = t.ticketDigest(hierarchy, u16be(stHashCheck), digest)
	}
	tk.marshal(&c.out)
	return rcSuccess
}

func cmdHMAC(c *cmdCtx) uint32 {
	o, rc := c.objectAt(0)
	if rc != rcSuccess {
		return rc
	}
	if o.pub.typ != algKeyedHash || !o.pub.has(objSign) || o.sens == nil {
		return rcHandleN(rcType, 1)
	}
	if o.pub.has(objRestricted) {
		return rcHandleN(rcAttributes, 1)
	}
	buf := c.p.tpm2b()
	alg := c.p.u16()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if len(buf) > maxBuffer {
		return rcParamN(rcSize, 1)
	}
	if ks := o.pub.scheme; ks.alg == algHMAC {
		if alg != algNull && alg != ks.hash {
			return rcParamN(rcValue, 2)
		}
		alg = ks.hash
	}
	if hashSize(alg) == 0 {
		return rcParamN(rcValue, 2)
	}
	c.out.tpm2b(hmacBytes(alg, o.sens.sensitive, buf))
	return rcSuccess
}

func cmdUnseal(c *cmdCtx) uint32 {
	o, rc := c.objectAt(0)
	if rc != rcSuccess {
		return rc
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if o.pub.typ != algKeyedHash {
		return rcHandleN(rcType, 1)
	}
	if o.pub.has(objSign) || o.pub.has(objDecrypt) || o.pub.has(objRestricted) || o.sens == nil {
		return rcHandleN(rcAttributes, 1)
	}
	c.out.tpm2b(o.sens.sensitive)
	return rcSuccess
}

// RSA encryption.

func (c *cmdCtx) rsaParams(o *object) (scheme, []byte, uint32) {
	in, rc := readScheme(c.p, rsaDecSchemes...)
	if rc != rcSuccess && !c.p.bad {
		return in, nil, rcParamN(rc, 2)
	}
	label := c.p.tpm2b()
	if rc := c.p.done(); rc != rcSuccess {
		return in, nil, rc
	}
	s := o.pub.scheme
	if s.alg == algNull {
		s = in
	} else if in.alg != algNull && (in.alg != s.alg || in.hash != s.hash) {
		return s, nil, rcParamN(rcScheme, 2)
	}
	if s.alg != algNull && s.alg != algRSAES && s.alg != algOAEP {
		return s, nil, rcParamN(rcScheme, 2)
	}
	if len(label) > 0 && label[len(label)-1] != 0 {
		return s, nil, rcParamN(rcValue, 3)
	}
	return s, label, rcSuccess
}

func (c *cmdCtx) rsaKey() (*object, uint32) {
	o, rc := c.objectAt(0)
	if rc != rcSuccess {
		return nil, rc
	}
	if o.pub.typ != algRSA {
		return nil, rcHandleN(rcKey, 1)
	}
	if !o.pub.has(objDecrypt) || o.pub.has(objRestricted) {
		return nil, rcHandleN(rcAttributes, 1)
	}
	return o, rcSuccess
}

func cmdRSAEncrypt(c *cmdCtx) uint32 {
	t := c.t
	o, rc := c.rsaKey()
	if rc != rcSuccess {
		return rc
	}
	msg := c.p.tpm2b()
	s, label, rc := c.rsaParams(o)
	if rc != rcSuccess {
		return rc
	}
	var out []byte
	var err error
	switch s.alg {
	case algOAEP:
		out, err = rsa.EncryptOAEP(cryptoHash(s.hash).New(), t.rand, o.rsaPub, msg, label)
	case algRSAES:
		out, err = rsa.EncryptPKCS1v15(t.rand, o.rsaPub, msg)
	default:
		m := new(big.Int).SetBytes(msg)
		if len(msg) > o.rsaPub.Size() || m.Cmp(o.rsaPub.N) >= 0 {
			return rcParamN(rcValue, 1)
		}
		out = m.Exp(m, big.NewInt(int64(o.rsaPub.E)), o.rsaPub.N).FillBytes(make([]byte, o.rsaPub.Size()))
	}
	if err != nil {
		return rcParamN(rcValue, 1)
	}
	c.out.tpm2b(out)
	return rcSuccess
}

func cmdRSADecrypt(c *cmdCtx) uint32 {
	o, rc := c.rsaKey()
	if rc != rcSuccess {
		return rc
	}
	if o.rsaPriv == nil {
		return rcHandleN(rcHandle, 1)
	}
	ct := c.p.tpm2b()
	s, label, rc := c.rsaParams(o)
	if rc != rcSuccess {
		return rc
	}
	if len(ct) != o.rsaPub.Size() {
		return rcParamN(rcSize, 1)
	}
	var out []byte
	var err error
	switch s.alg {
	case algOAEP:
		out, err = rsa.DecryptOAEP(cryptoHash(s.hash).New(), nil, o.rsaPriv, ct, label)
	case algRSAES:
		out, err = rsa.DecryptPKCS1v15(nil, o.rsaPriv, ct)
	default:
		m := new(big.Int).SetBytes(ct)
		if m.Cmp(o.rsaPub.N) >= 0 {
			return rcParamN(rcValue, 1)
		}
		out = m.Exp(m, o.rsaPriv.D, o.rsaPub.N).FillBytes(make([]byte, o.rsaPub.Size()))
	}
	if err != nil {
		return rcParamN(rcValue, 1)
	}
	c.out.tpm2b(out)
	return rcSuccess
}

// Secrets for salted sessions and credentials.

func checkSecretKey(o *object) uint32 {
	if o.pub.typ != algRSA && o.pub.typ != algECC {
		return rcType
	}
	if !o.pub.has(objDecrypt) {
		return rcAttributes
	}
	return rcSuccess
}

func (t *TPM) decryptSecret(o *object, secret []byte, label string) ([]byte, uint32) {
	if o.sens == nil {
		return nil, rcHandle
	}
	nameAlg := o.pub.nameAlg
	switch o.pub.typ {
	case algRSA:
		if s := o.pub.scheme; s.alg != algNull && (s.alg != algOAEP || s.hash != nameAlg) {
			return nil, rcScheme
		}
		seed, err := rsa.DecryptOAEP(cryptoHash(nameAlg).New(), nil, o.rsaPriv, secret, labelBytes(label))
		if err != nil || len(seed) > hashSize(nameAlg) {
			return nil, rcValue
		}
		return seed, rcSuccess
	case algECC:
		r := newReader(secret)
		x, y := r.tpm2b(), r.tpm2b()
		if r.done() != rcSuccess {
			return nil, rcSize
		}
		z, err := eccShared(o.curve, o.ecPriv.D, x, y)
		if err != nil {
			return nil, rcECCPoint
		}
		return kdfe(nameAlg, z, label, x, o.pub.x, hashSize(nameAlg)*8), rcSuccess
	}
	return nil, rcType
}

func (t *TPM) encryptSecret(o *object, label string) (seed, secret []byte, rc uint32) {
	nameAlg := o.pub.nameAlg
	switch o.pub.typ {
	case algRSA:
		seed = t.random(hashSize(nameAlg))
		ct, err := rsa.EncryptOAEP(cryptoHash(nameAlg).New(), t.rand, o.rsaPub, seed, labelBytes(label))
		if err != nil {
			return nil, nil, rcValue
		}
		return seed, ct, rcSuccess
	case algECC:
		d, x, y, err := eccEphemeral(t.rand, o.curve)
		if err != nil {
			return nil, nil, rcFailure
		}
		z, err := eccShared(o.curve, d, o.pub.x, o.pub.y)
		if err != nil {
			return nil, nil, rcKey
		}
		var w writer
		marshalECCPoint(&w, x, y)
		return kdfe(nameAlg, z, label, x, o.pub.x, hashSize(nameAlg)*8), w.b, rcSuccess
	}
	return nil, nil, rcType
}

func credentialKey(o *object) bool {
	return (o.pub.typ == algRSA || o.pub.typ == algECC) && o.pub.has(objRestricted) && o.pub.has(objDecrypt)
}

func cmdMakeCredential(c *cmdCtx) uint32 {
	t := c.t
	o, rc := c.objectAt(0)
	if rc != rcSuccess {
		return rc
	}
	if !credentialKey(o) {
		return rcHandleN(rcType, 1)
	}
	cred := c.p.tpm2b()
	objName := c.p.tpm2b()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if len(cred) > hashSize(o.pub.nameAlg) {
		return rcParamN(rcSize, 1)
	}
	if len(objName) < 2 {
		return rcParamN(rcSize, 2)
	}
	seed, secret, rc := t.encryptSecret(o, "IDENTITY")
	if rc != rcSuccess {
		return rcHandleN(rc, 1)
	}
	c.out.tpm2b(protect(o.pub.nameAlg, seed, o.symBits(), objName, cred))
	c.out.tpm2b(secret)
	return rcSuccess
}

func cmdActivateCredential(c *cmdCtx) uint32 {
	t := c.t
	act, rc := c.objectAt(0)
	if rc != rcSuccess {
		return rc
	}
	key, rc := c.objectAt(1)
	if rc != rcSuccess {
		return rc
	}
	if !credentialKey(key) || key.sens == nil {
		return rcHandleN(rcType, 2)
	}
	blob := c.p.tpm2b()
	secret := c.p.tpm2b()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	seed, rc := t.decryptSecret(key, secret, "IDENTITY")
	if rc != rcSuccess {
		return rcParamN(rc, 2)
	}
	cred, rc := unprotect(key.pub.nameAlg, seed, key.symBits(), act.name, blob)
	if rc != rcSuccess {
		return rcParamN(rc, 1)
	}
	if len(cred) > hashSize(key.pub.nameAlg) {
		return rcParamN(rcSize, 1)
	}
	c.out.tpm2b(cred)
	return rcSuccess
}

// Attestation.

const firmwareVersion = uint64(0x00010000) << 32

func (c *cmdCtx) attest(signer *object, typ uint16, extra []byte, body func(*writer)) []byte {
	t := c.t
	var w writer
	w.u32(generatedValue)
	w.u16(typ)
	if signer != nil {
		w.tpm2b(signer.qn)
	} else {
		w.u16(0)
	}
	w.tpm2b(extra)
	reset, restart, fw := t.st.ResetCount, t.restartCount, firmwareVersion
	if signer != nil && signer.hierarchy != rhEndorsement && signer.hierarchy != rhPlatform {
		ob := kdfa(algSHA256, t.st.SHProof, "OBFUSCATE", signer.name, nil, 128)
		reset += u32(ob[0:4])
		restart += u32(ob[4:8])
		fw += uint64(u32(ob[8:12]))<<32 | uint64(u32(ob[12:16]))
	}
	w.u64(t.clockMs())
	w.u32(reset)
	w.u32(restart)
	if t.clockSafe {
		w.u8(1)
	} else {
		w.u8(0)
	}
	w.u64(fw)
	body(&w)
	return w.b
}

func u32(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// signAttest resolves the scheme for an attestation key (which may be the
// NULL handle) and writes TPM2B_ATTEST followed by TPMT_SIGNATURE.
func (c *cmdCtx) signAttest(signer *object, in scheme, data []byte) uint32 {
	c.out.tpm2b(data)
	if signer == nil {
		(&signature{alg: algNull}).marshal(&c.out)
		return rcSuccess
	}
	s, _ := signScheme(signer, in)
	sig, rc := c.t.sign(signer, s, hashBytes(s.hash, data))
	if rc != rcSuccess {
		return rc
	}
	sig.marshal(&c.out)
	return rcSuccess
}

func (c *cmdCtx) attestKey(i int) (*object, uint32) {
	if c.handles[i] == rhNull {
		return nil, rcSuccess
	}
	return c.signingKey(i)
}

func (c *cmdCtx) attestScheme(signer *object) (scheme, uint32) {
	in, rc := readScheme(c.p, sigSchemes...)
	if rc != rcSuccess {
		if c.p.bad {
			return in, rcInsufficient
		}
		return in, rcParamN(rc, 2)
	}
	if signer == nil {
		return in, rcSuccess
	}
	s, rc := signScheme(signer, in)
	if rc != rcSuccess {
		return s, rcParamN(rc, 2)
	}
	if signer.pub.has(objRestricted) && s.alg == algHMAC {
		return s, rcParamN(rcScheme, 2)
	}
	return s, rcSuccess
}

func cmdQuote(c *cmdCtx) uint32 {
	t := c.t
	signer, rc := c.attestKey(0)
	if rc != rcSuccess {
		return rc
	}
	extra := c.p.tpm2b()
	s, rc := c.attestScheme(signer)
	if rc != rcSuccess {
		return rc
	}
	sels, rc := readPCRSelections(c.p)
	if rc != rcSuccess {
		if c.p.bad {
			return rcInsufficient
		}
		return rcParamN(rc, 3)
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if len(extra) > maxDigest+2 {
		return rcParamN(rcSize, 1)
	}
	hash := s.hash
	if signer == nil {
		hash = algSHA256
	}
	data := c.attest(signer, stAttestQuote, extra, func(w *writer) {
		marshalPCRSelections(w, sels)
		w.tpm2b(t.pcrDigest(hash, sels))
	})
	return c.signAttest(signer, s, data)
}

func cmdCertify(c *cmdCtx) uint32 {
	o, rc := c.objectAt(0)
	if rc != rcSuccess {
		return rc
	}
	signer, rc := c.attestKey(1)
	if rc != rcSuccess {
		return rc
	}
	extra := c.p.tpm2b()
	s, rc := c.attestScheme(signer)
	if rc != rcSuccess {
		return rc
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if len(extra) > maxDigest+2 {
		return rcParamN(rcSize, 1)
	}
	data := c.attest(signer, stAttestCert, extra, func(w *writer) {
		w.tpm2b(o.name)
		w.tpm2b(o.qn)
	})
	return c.signAttest(signer, s, data)
}

func init() {
	register(ccCreatePrimary, 1, 1, fRHandle|fEncIn|fEncOut, cmdCreatePrimary)
	register(ccCreate, 1, 1, fEncIn|fEncOut, cmdCreate)
	register(ccLoad, 1, 1, fRHandle|fEncIn|fEncOut, cmdLoad)
	register(ccLoadExternal, 0, 0, fRHandle|fEncIn|fEncOut, cmdLoadExternal)
	register(ccReadPublic, 1, 0, fEncOut, cmdReadPublic)
	register(ccObjectChangeAuth, 2, 1, fEncIn|fEncOut|fAdmin, cmdObjectChangeAuth)
	register(ccEvictControl, 2, 1, fNV, cmdEvictControl)
	register(ccSign, 1, 1, fEncIn, cmdSign)
	register(ccVerifySignature, 1, 0, fEncIn, cmdVerifySignature)
	register(ccHash, 0, 0, fEncIn|fEncOut, cmdHash)
	register(ccHMAC, 1, 1, fEncIn|fEncOut, cmdHMAC)
	register(ccUnseal, 1, 1, fEncOut, cmdUnseal)
	register(ccRSAEncrypt, 1, 0, fEncIn|fEncOut, cmdRSAEncrypt)
	register(ccRSADecrypt, 1, 1, fEncIn|fEncOut, cmdRSADecrypt)
	register(ccMakeCredential, 1, 0, fEncIn|fEncOut, cmdMakeCredential)
	register(ccActivateCredential, 2, 2, fEncIn|fEncOut|fAdmin, cmdActivateCredential)
	register(ccQuote, 1, 1, fEncIn|fEncOut, cmdQuote)
	register(ccCertify, 2, 2, fEncIn|fEncOut|fAdmin, cmdCertify)
}
