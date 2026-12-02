package vtpm

// A small TPM 2.0 client used by the tests. The session, HMAC, KDF and
// parameter-encryption code here is written from the specification rather
// than shared with the engine, so the tests compare the engine against an
// independent implementation.

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"testing"
)

type testTPM struct {
	t     *testing.T
	tpm   *TPM
	store Store
}

func newTestTPM(t *testing.T) *testTPM {
	t.Helper()
	c := loadTestTPM(t, &MemoryStore{})
	c.ok(c.call(ccStartup, nil, nil, u16be(suClear)))
	return c
}

// loadTestTPM simulates a power cycle: the new TPM only shares the store.
func loadTestTPM(t *testing.T, store Store) *testTPM {
	t.Helper()
	tpm, err := New(Options{Store: store})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return &testTPM{t: t, tpm: tpm, store: store}
}

// exec bypasses Execute's panic recovery so panics fail the test with a
// stack trace.
func (c *testTPM) exec(cmd []byte) []byte {
	c.tpm.mu.Lock()
	defer c.tpm.mu.Unlock()
	resp, rc := c.tpm.execute(cmd)
	if rc != rcSuccess {
		return errorResponse(rc)
	}
	return resp
}

type testSession struct {
	handle    uint32
	typ       uint8
	alg       uint16
	key       []byte
	nonceTPM  []byte
	boundName []byte
	boundAuth []byte
	authValue bool // PolicyAuthValue has been executed
	password  bool // PolicyPassword has been executed
}

// use is one entry of a command's authorization area.
type use struct {
	s     *testSession // nil for a password session
	auth  []byte       // authValue of the authorized entity
	attrs uint8        // sessDecrypt and/or sessEncrypt
	end   bool         // clear continueSession
}

func pw(auth []byte) use { return use{auth: auth} }

type result struct {
	rc     uint32
	handle uint32
	r      *reader
}

func (c *testTPM) ok(res result) result {
	c.t.Helper()
	if res.rc != rcSuccess {
		c.t.Fatalf("unexpected response code %#x", res.rc)
	}
	return res
}

func (c *testTPM) wantRC(res result, rc uint32) {
	c.t.Helper()
	if res.rc != rc {
		c.t.Fatalf("response code %#x, want %#x", res.rc, rc)
	}
}

func (c *testTPM) name(h uint32) []byte {
	c.t.Helper()
	switch uint8(h >> 24) {
	case htTransient, htPersistent:
		r := c.ok(c.call(ccReadPublic, []uint32{h}, nil, nil)).r
		r.tpm2b()
		return r.tpm2b()
	case htNVIndex:
		r := c.ok(c.call(ccNVReadPublic, []uint32{h}, nil, nil)).r
		r.tpm2b()
		return r.tpm2b()
	}
	return u32be(h)
}

func (c *testTPM) hmacKey(u use, auth bool, name []byte) []byte {
	key := clone(u.s.key)
	if !auth {
		return key
	}
	switch u.s.typ {
	case seHMAC:
		bound := u.s.boundName != nil && bytes.Equal(u.s.boundName, name) &&
			bytes.Equal(trimZeros(u.s.boundAuth), trimZeros(u.auth))
		if !bound {
			key = append(key, trimZeros(u.auth)...)
		}
	case sePolicy:
		if u.s.authValue {
			key = append(key, trimZeros(u.auth)...)
		}
	}
	return key
}

// call sends one command. Parameter encryption, command HMACs, response
// HMAC verification and response decryption are handled here.
func (c *testTPM) call(cc uint32, handles []uint32, uses []use, params []byte) result {
	c.t.Helper()
	def := commands[cc]
	nAuth := 0
	if def != nil {
		nAuth = def.auth
	}
	var names [][]byte
	for _, u := range uses {
		if u.s != nil {
			for _, h := range handles {
				names = append(names, c.name(h))
			}
			break
		}
	}
	params = clone(params)
	nonces := make([][]byte, len(uses))
	dec, enc := -1, -1
	for i, u := range uses {
		if u.s != nil {
			nonces[i] = randomBytes(testHash(u.s.alg).Size())
		}
		if u.attrs&sessDecrypt != 0 {
			dec = i
		}
		if u.attrs&sessEncrypt != 0 {
			enc = i
		}
	}
	cryptKey := func(i int) []byte {
		key := clone(uses[i].s.key)
		if i < nAuth {
			key = append(key, trimZeros(uses[i].auth)...)
		}
		return key
	}
	if dec >= 0 {
		n := int(binary.BigEndian.Uint16(params))
		u := uses[dec]
		copy(params[2:], cfb(u.s.alg, cryptKey(dec), nonces[dec], u.s.nonceTPM, params[2:2+n], true))
	}
	var cp []byte
	if len(names) > 0 || len(uses) > 0 {
		h := sha256.New()
		h.Write(u32be(cc))
		for _, n := range names {
			h.Write(n)
		}
		h.Write(params)
		cp = h.Sum(nil)
	}

	var w writer
	tag := stNoSessions
	if len(uses) > 0 {
		tag = stSessions
	}
	w.u16(tag)
	w.u32(0)
	w.u32(cc)
	for _, h := range handles {
		w.u32(h)
	}
	keys := make([][]byte, len(uses))
	attrs := make([]uint8, len(uses))
	if len(uses) > 0 {
		var a writer
		for i, u := range uses {
			attrs[i] = u.attrs
			if !u.end {
				attrs[i] |= sessContinue
			}
			if u.s == nil {
				a.u32(rsPW)
				a.tpm2b(nil)
				a.u8(attrs[i])
				a.tpm2b(u.auth)
				continue
			}
			a.u32(u.s.handle)
			a.tpm2b(nonces[i])
			a.u8(attrs[i])
			if u.s.password && i < nAuth {
				a.tpm2b(u.auth)
				continue
			}
			var name []byte
			if i < len(names) {
				name = names[i]
			}
			keys[i] = c.hmacKey(u, i < nAuth, name)
			parts := [][]byte{cp, nonces[i], u.s.nonceTPM}
			if i == 0 {
				if dec > 0 {
					parts = append(parts, uses[dec].s.nonceTPM)
				}
				if enc > 0 && enc != dec {
					parts = append(parts, uses[enc].s.nonceTPM)
				}
			}
			parts = append(parts, []byte{attrs[i]})
			a.tpm2b(testHMAC(u.s.alg, keys[i], parts...))
		}
		w.u32(uint32(len(a.b)))
		w.raw(a.b)
	}
	w.raw(params)
	binary.BigEndian.PutUint32(w.b[2:], uint32(len(w.b)))

	resp := c.exec(w.b)
	r := newReader(resp)
	rtag, size, rc := r.u16(), r.u32(), r.u32()
	if int(size) != len(resp) {
		c.t.Fatalf("response size %d, header says %d", len(resp), size)
	}
	if rc != rcSuccess {
		if rtag != stNoSessions || len(resp) != 10 {
			c.t.Fatalf("malformed error response % x", resp)
		}
		return result{rc: rc}
	}
	if rtag != tag {
		c.t.Fatalf("response tag %#x, want %#x", rtag, tag)
	}
	res := result{}
	if def.has(fRHandle) {
		res.handle = r.u32()
	}
	rparams := r.b
	if tag == stSessions {
		rparams = r.take(int(r.u32()))
		rp := sha256.Sum256(append(append(u32be(rcSuccess), u32be(cc)...), rparams...))
		for i, u := range uses {
			nonceTPM, rattrs, mac := r.tpm2b(), r.u8(), r.tpm2b()
			if u.s == nil {
				if len(nonceTPM) != 0 || len(mac) != 0 || rattrs != sessContinue {
					c.t.Fatalf("bad password session response")
				}
				continue
			}
			if rattrs != attrs[i] {
				c.t.Fatalf("session %d attributes %#x, want %#x", i, rattrs, attrs[i])
			}
			u.s.nonceTPM = nonceTPM
			if u.s.password && i < nAuth {
				if len(mac) != 0 {
					c.t.Fatalf("policy password session returned an HMAC")
				}
				continue
			}
			want := testHMAC(u.s.alg, keys[i], rp[:], nonceTPM, nonces[i], []byte{rattrs})
			if !hmac.Equal(mac, want) {
				c.t.Fatalf("session %d response HMAC mismatch", i)
			}
		}
		if r.bad || !r.empty() {
			c.t.Fatalf("malformed response authorization area")
		}
	}
	if enc >= 0 {
		n := int(binary.BigEndian.Uint16(rparams))
		u := uses[enc]
		copy(rparams[2:], cfb(u.s.alg, cryptKey(enc), u.s.nonceTPM, nonces[enc], rparams[2:2+n], false))
	}
	res.r = newReader(rparams)
	return res
}

// startSession starts an HMAC or policy session, optionally salted with
// tpmKey and bound to bind, with AES-128-CFB parameter encryption.
func (c *testTPM) startSession(typ uint8, tpmKey, bind uint32, bindAuth []byte) *testSession {
	c.t.Helper()
	nonceCaller := randomBytes(sha256.Size)
	var salt, encSalt []byte
	if tpmKey != rhNull {
		r := c.ok(c.call(ccReadPublic, []uint32{tpmKey}, nil, nil)).r
		pub, rc := readPublic2B(r)
		if rc != rcSuccess {
			c.t.Fatalf("parse public: %#x", rc)
		}
		salt, encSalt = makeSecret(c.t, pub, "SECRET", sha256.Size)
	}
	var p writer
	p.tpm2b(nonceCaller)
	p.tpm2b(encSalt)
	p.u8(typ)
	p.u16(algAES)
	p.u16(128)
	p.u16(algCFB)
	p.u16(algSHA256)
	res := c.ok(c.call(ccStartAuthSession, []uint32{tpmKey, bind}, nil, p.b))
	s := &testSession{handle: res.handle, typ: typ, alg: algSHA256, nonceTPM: res.r.tpm2b()}
	if len(s.nonceTPM) != len(nonceCaller) {
		c.t.Fatalf("nonceTPM is %d bytes", len(s.nonceTPM))
	}
	if bind != rhNull {
		s.boundName = c.name(bind)
		s.boundAuth = bindAuth
	}
	if tpmKey != rhNull || bind != rhNull {
		s.key = tKDFa(algSHA256, append(clone(trimZeros(bindAuth)), salt...), "ATH", s.nonceTPM, nonceCaller, 256)
	}
	return s
}

// makeSecret creates a seed for key and the encrypted form the TPM expects
// (TPM 2.0 Part 1, Annex B.10 and C.6).
func makeSecret(t *testing.T, key *public, label string, size int) ([]byte, []byte) {
	t.Helper()
	switch key.typ {
	case algRSA:
		seed := randomBytes(size)
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(key.unique), E: 65537}
		enc, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, seed, append([]byte(label), 0))
		if err != nil {
			t.Fatal(err)
		}
		return seed, enc
	case algECC:
		if key.curve != curveP256 {
			t.Fatalf("unsupported curve %#x", key.curve)
		}
		peer, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, key.x...), key.y...))
		if err != nil {
			t.Fatal(err)
		}
		eph, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		z, err := eph.ECDH(peer)
		if err != nil {
			t.Fatal(err)
		}
		pt := eph.PublicKey().Bytes()
		ex, ey := pt[1:33], pt[33:]
		seed := tKDFe(z, label, ex, key.x, size*8)
		var w writer
		w.tpm2b(ex)
		w.tpm2b(ey)
		return seed, w.b
	}
	t.Fatalf("unsupported key type %#x", key.typ)
	return nil, nil
}

func testHash(alg uint16) crypto.Hash {
	switch alg {
	case algSHA1:
		return crypto.SHA1
	case algSHA256:
		return crypto.SHA256
	case algSHA384:
		return crypto.SHA384
	case algSHA512:
		return crypto.SHA512
	}
	panic("unsupported hash")
}

func testHMAC(alg uint16, key []byte, parts ...[]byte) []byte {
	m := hmac.New(testHash(alg).New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

func sha(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func tKDFa(alg uint16, key []byte, label string, u, v []byte, bits int) []byte {
	var out []byte
	for i := uint32(1); len(out) < (bits+7)/8; i++ {
		out = append(out, testHMAC(alg, key, u32be(i), []byte(label), []byte{0}, u, v, u32be(uint32(bits)))...)
	}
	return out[:(bits+7)/8]
}

func tKDFe(z []byte, label string, u, v []byte, bits int) []byte {
	var out []byte
	for i := uint32(1); len(out) < (bits+7)/8; i++ {
		out = append(out, sha(u32be(i), z, []byte(label), []byte{0}, u, v)...)
	}
	return out[:(bits+7)/8]
}

// cfb is the session parameter encryption of TPM 2.0 Part 1, 21.3.
func cfb(alg uint16, key, newer, older, data []byte, encrypt bool) []byte {
	k := tKDFa(alg, key, "CFB", newer, older, 256)
	return testAESCFB(k[:16], k[16:], data, encrypt)
}

func testAESCFB(key, iv, data []byte, encrypt bool) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	iv = clone(iv)
	out := make([]byte, len(data))
	ks := make([]byte, 16)
	for i := 0; i < len(data); i += 16 {
		block.Encrypt(ks, iv)
		end := min(i+16, len(data))
		for j := i; j < end; j++ {
			out[j] = data[j] ^ ks[j-i]
		}
		if encrypt {
			copy(iv, out[i:end])
		} else {
			copy(iv, data[i:end])
		}
	}
	return out
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// Templates and structure builders.

const (
	attrsStorage = objFixedTPM | objFixedParent | objSensitiveDataOrigin | objUserWithAuth | objNoDA | objRestricted | objDecrypt
	attrsSign    = objFixedTPM | objFixedParent | objSensitiveDataOrigin | objUserWithAuth | objSign
	attrsAK      = attrsSign | objRestricted
	attrsSeal    = objFixedTPM | objFixedParent
)

func symAES(w *writer) {
	w.u16(algAES)
	w.u16(128)
	w.u16(algCFB)
}

func symNull(w *writer) { w.u16(algNull) }

func rsaTemplate(attrs uint32, sym func(*writer), schemeAlg uint16, policy []byte) []byte {
	var w writer
	w.u16(algRSA)
	w.u16(algSHA256)
	w.u32(attrs)
	w.tpm2b(policy)
	sym(&w)
	w.u16(schemeAlg)
	if schemeAlg != algNull {
		w.u16(algSHA256)
	}
	w.u16(2048)
	w.u32(0)
	w.tpm2b(nil)
	return w.b
}

func eccTemplate(attrs uint32, sym func(*writer), schemeAlg uint16, policy []byte) []byte {
	var w writer
	w.u16(algECC)
	w.u16(algSHA256)
	w.u32(attrs)
	w.tpm2b(policy)
	sym(&w)
	w.u16(schemeAlg)
	if schemeAlg != algNull {
		w.u16(algSHA256)
	}
	w.u16(curveP256)
	w.u16(algNull)
	w.tpm2b(nil)
	w.tpm2b(nil)
	return w.b
}

func sealTemplate(attrs uint32, policy []byte) []byte {
	var w writer
	w.u16(algKeyedHash)
	w.u16(algSHA256)
	w.u32(attrs)
	w.tpm2b(policy)
	w.u16(algNull)
	w.tpm2b(nil)
	return w.b
}

func sensitiveCreate(userAuth, data []byte) []byte {
	var w writer
	w.sized(func(w *writer) {
		w.tpm2b(userAuth)
		w.tpm2b(data)
	})
	return w.b
}

func pcrSel(pcrs ...int) []byte {
	var w writer
	w.u32(1)
	w.u16(algSHA256)
	w.u8(3)
	var mask [3]byte
	for _, p := range pcrs {
		mask[p/8] |= 1 << (p % 8)
	}
	w.raw(mask[:])
	return w.b
}

type created struct {
	handle uint32
	pub    []byte // TPM2B_PUBLIC contents
	name   []byte
	priv   []byte // TPM2B_PRIVATE contents, for Create
}

func (c *testTPM) createPrimary(hierarchy uint32, u use, template, userAuth []byte) created {
	c.t.Helper()
	var p writer
	p.raw(sensitiveCreate(userAuth, nil))
	p.tpm2b(template)
	p.tpm2b(nil)
	p.u32(0)
	res := c.ok(c.call(ccCreatePrimary, []uint32{hierarchy}, []use{u}, p.b))
	out := created{handle: res.handle, pub: res.r.tpm2b()}
	res.r.tpm2b()
	res.r.tpm2b()
	res.r.u16()
	res.r.u32()
	res.r.tpm2b()
	out.name = res.r.tpm2b()
	if res.r.bad || !res.r.empty() {
		c.t.Fatalf("malformed CreatePrimary response")
	}
	if want := append(u16be(algSHA256), sha(out.pub)...); !bytes.Equal(out.name, want) {
		c.t.Fatalf("object name is not nameAlg || H(public)")
	}
	return out
}

func (c *testTPM) create(parent uint32, u use, template, userAuth, data []byte) created {
	c.t.Helper()
	var p writer
	p.raw(sensitiveCreate(userAuth, data))
	p.tpm2b(template)
	p.tpm2b(nil)
	p.u32(0)
	res := c.ok(c.call(ccCreate, []uint32{parent}, []use{u}, p.b))
	return created{priv: res.r.tpm2b(), pub: res.r.tpm2b()}
}

func (c *testTPM) load(parent uint32, u use, obj created) uint32 {
	c.t.Helper()
	var p writer
	p.tpm2b(obj.priv)
	p.tpm2b(obj.pub)
	return c.ok(c.call(ccLoad, []uint32{parent}, []use{u}, p.b)).handle
}

func (c *testTPM) flush(h uint32) {
	c.t.Helper()
	c.ok(c.call(ccFlushContext, nil, nil, u32be(h)))
}

// signDigest signs digest with the key's default scheme.
func (c *testTPM) signDigest(key uint32, u use, digest []byte) result {
	c.t.Helper()
	var p writer
	p.tpm2b(digest)
	p.u16(algNull)
	p.u16(stHashCheck)
	p.u32(rhNull)
	p.tpm2b(nil)
	return c.call(ccSign, []uint32{key}, []use{u}, p.b)
}

// verifyECDSA checks a TPMT_SIGNATURE from r against the ECC key pub.
func verifyECDSA(t *testing.T, pubArea []byte, digest []byte, r *reader) {
	t.Helper()
	pub, rc := readPublic(newReader(pubArea))
	if rc != rcSuccess {
		t.Fatalf("parse public: %#x", rc)
	}
	if alg, hash := r.u16(), r.u16(); alg != algECDSA || hash != algSHA256 {
		t.Fatalf("signature scheme %#x/%#x", alg, hash)
	}
	sr, ss := new(big.Int).SetBytes(r.tpm2b()), new(big.Int).SetBytes(r.tpm2b())
	key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(pub.x), Y: new(big.Int).SetBytes(pub.y)}
	if !ecdsa.Verify(key, digest, sr, ss) {
		t.Fatalf("ECDSA signature does not verify")
	}
}

func (c *testTPM) readPCR(pcr int) []byte {
	c.t.Helper()
	r := c.ok(c.call(ccPCRRead, nil, nil, pcrSel(pcr))).r
	r.u32()
	if _, rc := readPCRSelections(r); rc != rcSuccess {
		c.t.Fatalf("parse PCR selection: %#x", rc)
	}
	if n := r.u32(); n != 1 {
		c.t.Fatalf("PCR_Read returned %d digests", n)
	}
	return r.tpm2b()
}

func (c *testTPM) extendPCR(pcr uint32, digest []byte) result {
	c.t.Helper()
	var p writer
	p.u32(1)
	p.u16(algSHA256)
	p.raw(digest)
	return c.call(ccPCRExtend, []uint32{pcr}, []use{pw(nil)}, p.b)
}

// policyPCR runs TPM2_PolicyPCR with an empty pcrDigest, so the TPM uses
// the current PCR values.
func (c *testTPM) policyPCR(s *testSession, pcrs ...int) result {
	c.t.Helper()
	var p writer
	p.tpm2b(nil)
	p.raw(pcrSel(pcrs...))
	return c.call(ccPolicyPCR, []uint32{s.handle}, nil, p.b)
}

func (c *testTPM) policyDigest(s *testSession) []byte {
	c.t.Helper()
	return c.ok(c.call(ccPolicyGetDigest, []uint32{s.handle}, nil, nil)).r.tpm2b()
}

func (c *testTPM) policySecret(auth uint32, u use, s *testSession) result {
	c.t.Helper()
	var p writer
	p.tpm2b(s.nonceTPM)
	p.tpm2b(nil)
	p.tpm2b(nil)
	p.u32(0)
	return c.call(ccPolicySecret, []uint32{auth, s.handle}, []use{u}, p.b)
}

func (c *testTPM) unseal(h uint32, u use) result {
	c.t.Helper()
	return c.call(ccUnseal, []uint32{h}, []use{u}, nil)
}

type nvDef struct {
	index uint32
	attrs uint32
	size  uint16
	auth  []byte
	// policy is the authPolicy of the index.
	policy []byte
}

func (d nvDef) public() []byte {
	var w writer
	w.u32(d.index)
	w.u16(algSHA256)
	w.u32(d.attrs)
	w.tpm2b(d.policy)
	w.u16(d.size)
	return w.b
}

func (c *testTPM) nvDefine(d nvDef) {
	c.t.Helper()
	var p writer
	p.tpm2b(d.auth)
	p.tpm2b(d.public())
	c.ok(c.call(ccNVDefineSpace, []uint32{rhOwner}, []use{pw(nil)}, p.b))
}

func (c *testTPM) nvWrite(auth, index uint32, u use, data []byte, offset uint16) result {
	c.t.Helper()
	var p writer
	p.tpm2b(data)
	p.u16(offset)
	return c.call(ccNVWrite, []uint32{auth, index}, []use{u}, p.b)
}

func (c *testTPM) nvRead(auth, index uint32, u use, size, offset uint16) result {
	c.t.Helper()
	var p writer
	p.u16(size)
	p.u16(offset)
	return c.call(ccNVRead, []uint32{auth, index}, []use{u}, p.b)
}

func (c *testTPM) getCapability(capability, property, count uint32) *reader {
	c.t.Helper()
	var p writer
	p.u32(capability)
	p.u32(property)
	p.u32(count)
	r := c.ok(c.call(ccGetCapability, nil, nil, p.b)).r
	if more := r.u8(); more > 1 {
		c.t.Fatalf("moreData = %d", more)
	}
	if got := r.u32(); got != capability {
		c.t.Fatalf("capability %d, want %d", got, capability)
	}
	return r
}
