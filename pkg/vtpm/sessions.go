package vtpm

import (
	"crypto/hmac"
	"time"
)

type session struct {
	handle   uint32
	typ      uint8
	authHash uint16
	sym      symDef
	key      []byte
	nonceTPM []byte

	bound     bool
	boundName []byte
	boundAuth []byte

	saved bool
	seq   uint64

	// audit is set once a command used the session with the audit attribute;
	// auditDigest then chains each command and response hash.
	audit       bool
	auditDigest []byte

	digest          []byte
	authValueNeeded bool
	passwordNeeded  bool
	ccSet           bool
	cc              uint32
	cpHash          []byte
	pcrSet          bool
	pcrCounter      uint32
	localitySet     bool
	localities      uint8
	nvWrittenSet    bool
	nvWritten       bool
	timeout         time.Time
}

// isBoundTo reports whether an HMAC session was bound to the entity with this
// name and (current) authValue, in which case the authValue is already part
// of the session key.
func (s *session) isBoundTo(name, auth []byte) bool {
	return s.bound && hmac.Equal(s.boundName, name) && hmac.Equal(s.boundAuth, trimZeros(auth))
}

func (s *session) resetPolicy() {
	s.digest = make([]byte, hashSize(s.authHash))
	s.authValueNeeded = false
	s.passwordNeeded = false
	s.ccSet = false
	s.cc = 0
	s.cpHash = nil
	s.pcrSet = false
	s.pcrCounter = 0
	s.localitySet = false
	s.localities = 0
	s.nvWrittenSet = false
	s.nvWritten = false
	s.timeout = time.Time{}
}

// update extends the policy digest as PolicyUpdate() in Part 3 describes.
func (s *session) update(cc uint32, parts ...[]byte) {
	in := append([][]byte{s.digest, u32be(cc)}, parts...)
	s.digest = hashBytes(s.authHash, in...)
}

func (t *TPM) allocSession(typ uint8) (uint32, uint32) {
	prefix := uint32(htHMACSess) << 24
	if typ != seHMAC {
		prefix = uint32(htPolicySess) << 24
	}
	for i := uint32(0); i < maxActive; i++ {
		if t.sessions[uint32(htHMACSess)<<24|i] == nil && t.sessions[uint32(htPolicySess)<<24|i] == nil {
			return prefix | i, rcSuccess
		}
	}
	return 0, rcSessionMemory
}

func isEntity(h uint32) bool {
	switch uint8(h >> 24) {
	case htPCR, htNVIndex, htPermanent, htTransient, htPersistent:
		return true
	}
	return false
}

func cmdStartAuthSession(c *cmdCtx) uint32 {
	t := c.t
	tpmKey, bind := c.handles[0], c.handles[1]
	nonceCaller := c.p.tpm2b()
	salt := c.p.tpm2b()
	typ := c.p.u8()
	sym, rc := readSymDef(c.p, true)
	if rc != rcSuccess && !c.p.bad {
		return rcParamN(rc, 4)
	}
	authHash := c.p.u16()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if tpmKey != rhNull && t.object(tpmKey) == nil {
		return rcHandleN(rcValue, 1)
	}
	if !isEntity(bind) {
		return rcHandleN(rcValue, 2)
	}
	if hashSize(authHash) == 0 {
		return rcParamN(rcHash, 5)
	}
	if typ != seHMAC && typ != sePolicy && typ != seTrial {
		return rcParamN(rcValue, 3)
	}
	if len(nonceCaller) < 16 || len(nonceCaller) > hashSize(authHash) {
		return rcParamN(rcSize, 1)
	}
	var seed []byte
	if tpmKey != rhNull {
		key := t.object(tpmKey)
		if rc := checkSecretKey(key); rc != rcSuccess {
			return rcHandleN(rc, 1)
		}
		if seed, rc = t.decryptSecret(key, salt, "SECRET"); rc != rcSuccess {
			return rcParamN(rc, 2)
		}
	} else if len(salt) != 0 {
		return rcParamN(rcValue, 2)
	}
	h, rc := t.allocSession(typ)
	if rc != rcSuccess {
		return rc
	}
	s := &session{handle: h, typ: typ, authHash: authHash, sym: sym, nonceTPM: t.random(len(nonceCaller))}
	var bindAuth []byte
	if bind != rhNull {
		bindAuth = clone(trimZeros(t.entityAuth(bind)))
		if typ == seHMAC {
			s.bound = true
			s.boundName = clone(t.entityName(bind))
			s.boundAuth = bindAuth
		}
	}
	if bind != rhNull || len(seed) > 0 {
		s.key = kdfa(authHash, append(clone(bindAuth), seed...), "ATH", s.nonceTPM, nonceCaller, hashSize(authHash)*8)
	}
	s.resetPolicy()
	t.sessions[h] = s
	c.rHandle = h
	c.out.tpm2b(s.nonceTPM)
	return rcSuccess
}

// policySession returns the policy or trial session in handle slot i.
func (c *cmdCtx) policySession(i int) (*session, uint32) {
	h := c.handles[i]
	if uint8(h>>24) != htPolicySess {
		return nil, rcHandleN(rcValue, i+1)
	}
	return c.t.sessions[h], rcSuccess
}

func cmdPolicyRestart(c *cmdCtx) uint32 {
	s, rc := c.policySession(0)
	if rc != rcSuccess {
		return rc
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	s.resetPolicy()
	return rcSuccess
}

func cmdPolicyGetDigest(c *cmdCtx) uint32 {
	s, rc := c.policySession(0)
	if rc != rcSuccess {
		return rc
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	c.out.tpm2b(s.digest)
	return rcSuccess
}

func cmdPolicyAuthValue(c *cmdCtx) uint32 {
	s, rc := c.policySession(0)
	if rc != rcSuccess {
		return rc
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	s.update(ccPolicyAuthValue)
	s.authValueNeeded = true
	s.passwordNeeded = false
	return rcSuccess
}

func cmdPolicyPassword(c *cmdCtx) uint32 {
	s, rc := c.policySession(0)
	if rc != rcSuccess {
		return rc
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	// PolicyPassword deliberately produces the same digest as PolicyAuthValue.
	s.update(ccPolicyAuthValue)
	s.passwordNeeded = true
	s.authValueNeeded = false
	return rcSuccess
}

func cmdPolicyCommandCode(c *cmdCtx) uint32 {
	s, rc := c.policySession(0)
	if rc != rcSuccess {
		return rc
	}
	code := c.p.u32()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if commands[code] == nil {
		return rcParamN(rcPolicyCC, 1)
	}
	if s.ccSet && s.cc != code {
		return rcParamN(rcValue, 1)
	}
	s.update(ccPolicyCommandCode, u32be(code))
	s.ccSet = true
	s.cc = code
	return rcSuccess
}

func cmdPolicyLocality(c *cmdCtx) uint32 {
	s, rc := c.policySession(0)
	if rc != rcSuccess {
		return rc
	}
	loc := c.p.u8()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	// Extended localities (32 and above) are not supported.
	if loc == 0 || loc >= 32 {
		return rcParamN(rcRange, 1)
	}
	if s.localitySet {
		if s.localities&loc == 0 {
			return rcParamN(rcRange, 1)
		}
		loc &= s.localities
	}
	s.update(ccPolicyLocality, []byte{loc})
	s.localitySet = true
	s.localities = loc
	return rcSuccess
}

func cmdPolicyOR(c *cmdCtx) uint32 {
	s, rc := c.policySession(0)
	if rc != rcSuccess {
		return rc
	}
	n := c.p.u32()
	if n < 2 || n > 8 {
		if c.p.bad {
			return rcInsufficient
		}
		return rcParamN(rcSize, 1)
	}
	var list [][]byte
	for i := uint32(0); i < n; i++ {
		list = append(list, c.p.tpm2b())
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if s.typ != seTrial {
		match := false
		for _, d := range list {
			if hmac.Equal(d, s.digest) {
				match = true
				break
			}
		}
		if !match {
			return rcParamN(rcValue, 1)
		}
	}
	s.digest = make([]byte, hashSize(s.authHash))
	s.update(ccPolicyOR, list...)
	return rcSuccess
}

func cmdPolicyPCR(c *cmdCtx) uint32 {
	t := c.t
	s, rc := c.policySession(0)
	if rc != rcSuccess {
		return rc
	}
	pcrDigest := c.p.tpm2b()
	start := c.p.b
	sels, rc := readPCRSelections(c.p)
	if rc != rcSuccess {
		if c.p.bad {
			return rcInsufficient
		}
		return rcParamN(rc, 2)
	}
	raw := start[:len(start)-len(c.p.b)]
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if s.typ != seTrial {
		if s.pcrSet && s.pcrCounter != t.pcrCounter {
			return rcPCRChanged
		}
		cur := t.pcrDigest(s.authHash, sels)
		if len(pcrDigest) != 0 && !hmac.Equal(pcrDigest, cur) {
			return rcParamN(rcValue, 1)
		}
		pcrDigest = cur
		s.pcrSet = true
		s.pcrCounter = t.pcrCounter
	} else if len(pcrDigest) == 0 {
		pcrDigest = t.pcrDigest(s.authHash, sels)
	}
	s.update(ccPolicyPCR, raw, pcrDigest)
	return rcSuccess
}

func cmdPolicySecret(c *cmdCtx) uint32 {
	t := c.t
	s, rc := c.policySession(1)
	if rc != rcSuccess {
		return rc
	}
	nonceTPM := c.p.tpm2b()
	cpHashA := c.p.tpm2b()
	policyRef := c.p.tpm2b()
	expiration := int32(c.p.u32())
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if len(nonceTPM) != 0 && !hmac.Equal(nonceTPM, s.nonceTPM) {
		return rcParamN(rcNonce, 1)
	}
	if len(cpHashA) != 0 {
		if len(cpHashA) != hashSize(s.authHash) {
			return rcParamN(rcSize, 2)
		}
		if s.cpHash != nil && !hmac.Equal(s.cpHash, cpHashA) {
			return rcCpHash
		}
	}
	if len(policyRef) > maxDigest {
		return rcParamN(rcSize, 3)
	}
	if expiration < 0 && len(nonceTPM) == 0 {
		return rcParamN(rcExpired, 4)
	}
	var timeout []byte
	if expiration != 0 {
		secs := int64(expiration)
		if secs < 0 {
			secs = -secs
		}
		deadline := time.Now().Add(time.Duration(secs) * time.Second)
		if s.typ != seTrial && (s.timeout.IsZero() || deadline.Before(s.timeout)) {
			s.timeout = deadline
		}
		timeout = binaryU64(t.timeMs() + uint64(secs)*1000)
	}
	if len(cpHashA) != 0 {
		s.cpHash = cpHashA
	}
	s.update(ccPolicySecret, c.names[0])
	s.update2(policyRef)
	c.out.tpm2b(timeout)
	// Policy tickets (TPM2_PolicyTicket) are not supported, so the ticket
	// is always the NULL ticket.
	ticket{tag: stAuthSecret, hierarchy: rhNull}.marshal(&c.out)
	return rcSuccess
}

// update2 is the second half of PolicyUpdate(): digest := H(digest || ref).
func (s *session) update2(ref []byte) {
	s.digest = hashBytes(s.authHash, s.digest, ref)
}

func binaryU64(v uint64) []byte {
	var w writer
	w.u64(v)
	return w.b
}

func cmdPolicyAuthorize(c *cmdCtx) uint32 {
	t := c.t
	s, rc := c.policySession(0)
	if rc != rcSuccess {
		return rc
	}
	approved := c.p.tpm2b()
	policyRef := c.p.tpm2b()
	keySign := c.p.tpm2b()
	tk := readTicket(c.p)
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if len(keySign) < 2 {
		return rcParamN(rcSize, 3)
	}
	keyAlg := uint16(keySign[0])<<8 | uint16(keySign[1])
	if hashSize(keyAlg) == 0 {
		return rcParamN(rcHash, 3)
	}
	if len(keySign)-2 != hashSize(keyAlg) {
		return rcParamN(rcSize, 3)
	}
	if s.typ != seTrial {
		if !hmac.Equal(approved, s.digest) {
			return rcParamN(rcValue, 1)
		}
		aHash := hashBytes(keyAlg, approved, policyRef)
		if tk.tag != stVerified || tk.hierarchy == rhNull || !isHierarchy(tk.hierarchy) ||
			!hmac.Equal(tk.digest, t.ticketDigest(tk.hierarchy, u16be(stVerified), aHash, keySign)) {
			return rcParamN(rcValue, 4)
		}
	}
	s.digest = make([]byte, hashSize(s.authHash))
	s.update(ccPolicyAuthorize, keySign)
	s.update2(policyRef)
	return rcSuccess
}

func cmdPolicyNvWritten(c *cmdCtx) uint32 {
	s, rc := c.policySession(0)
	if rc != rcSuccess {
		return rc
	}
	b := c.p.u8()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if b > 1 {
		return rcParamN(rcValue, 1)
	}
	written := b == 1
	if s.nvWrittenSet && s.nvWritten != written {
		return rcParamN(rcValue, 1)
	}
	s.update(ccPolicyNvWritten, []byte{b})
	s.nvWrittenSet = true
	s.nvWritten = written
	return rcSuccess
}

func cmdPolicySigned(c *cmdCtx) uint32 {
	t := c.t
	o, rc := c.objectAt(0)
	if rc != rcSuccess {
		return rc
	}
	s, rc := c.policySession(1)
	if rc != rcSuccess {
		return rc
	}
	nonceTPM := c.p.tpm2b()
	cpHashA := c.p.tpm2b()
	policyRef := c.p.tpm2b()
	expiration := int32(c.p.u32())
	sig, rc := readSignature(c.p)
	if rc != rcSuccess && !c.p.bad {
		return rcParamN(rc, 5)
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if !o.pub.has(objSign) || o.pub.typ == algSymCipher {
		return rcHandleN(rcScheme, 1)
	}
	if len(nonceTPM) != 0 && !hmac.Equal(nonceTPM, s.nonceTPM) {
		return rcParamN(rcNonce, 1)
	}
	if len(cpHashA) != 0 {
		if len(cpHashA) != hashSize(s.authHash) {
			return rcParamN(rcSize, 2)
		}
		if s.cpHash != nil && !hmac.Equal(s.cpHash, cpHashA) {
			return rcCpHash
		}
	}
	if len(policyRef) > maxDigest {
		return rcParamN(rcSize, 3)
	}
	if expiration < 0 && len(nonceTPM) == 0 {
		return rcParamN(rcExpired, 4)
	}
	if hashSize(sig.hash) == 0 && sig.alg != algNull {
		return rcParamN(rcHash, 5)
	}
	if ks := o.pub.scheme; ks.alg != algNull && (ks.alg != sig.alg || ks.hash != sig.hash) {
		return rcParamN(rcScheme, 5)
	}
	// The signed digest is H(nonceTPM || expiration || cpHashA || policyRef).
	aHash := hashBytes(sig.hash, nonceTPM, u32be(uint32(expiration)), cpHashA, policyRef)
	if !verify(o, aHash, sig) {
		return rcParamN(rcSignature, 5)
	}
	var timeout []byte
	if expiration != 0 {
		secs := int64(expiration)
		if secs < 0 {
			secs = -secs
		}
		deadline := time.Now().Add(time.Duration(secs) * time.Second)
		if s.typ != seTrial && (s.timeout.IsZero() || deadline.Before(s.timeout)) {
			s.timeout = deadline
		}
		timeout = binaryU64(t.timeMs() + uint64(secs)*1000)
	}
	if len(cpHashA) != 0 {
		s.cpHash = cpHashA
	}
	s.update(ccPolicySigned, c.names[0])
	s.update2(policyRef)
	c.out.tpm2b(timeout)
	// Policy tickets are not supported, so the ticket is the NULL ticket.
	ticket{tag: stAuthSigned, hierarchy: rhNull}.marshal(&c.out)
	return rcSuccess
}

func init() {
	register(ccPolicyNvWritten, 1, 0, 0, cmdPolicyNvWritten)
	register(ccPolicySigned, 2, 0, fEncIn|fEncOut, cmdPolicySigned)
	register(ccStartAuthSession, 2, 0, fRHandle|fEncIn|fEncOut, cmdStartAuthSession)
	register(ccPolicyRestart, 1, 0, 0, cmdPolicyRestart)
	register(ccPolicyGetDigest, 1, 0, fEncOut, cmdPolicyGetDigest)
	register(ccPolicyAuthValue, 1, 0, 0, cmdPolicyAuthValue)
	register(ccPolicyPassword, 1, 0, 0, cmdPolicyPassword)
	register(ccPolicyCommandCode, 1, 0, 0, cmdPolicyCommandCode)
	register(ccPolicyLocality, 1, 0, 0, cmdPolicyLocality)
	register(ccPolicyOR, 1, 0, 0, cmdPolicyOR)
	register(ccPolicyPCR, 1, 0, fEncIn, cmdPolicyPCR)
	register(ccPolicySecret, 2, 1, fEncIn|fEncOut, cmdPolicySecret)
	register(ccPolicyAuthorize, 1, 0, fEncIn, cmdPolicyAuthorize)
}
