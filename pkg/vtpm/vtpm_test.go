package vtpm

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"math/big"
	"testing"
)

// fmt1 strips the parameter/handle/session number from a format-one code.
func fmt1(rc uint32) uint32 { return rc & 0xBF }

func TestKernelStartupSequence(t *testing.T) {
	c := loadTestTPM(t, &MemoryStore{})
	// tpm2_auto_startup sends SelfTest first and expects TPM_RC_INITIALIZE.
	c.wantRC(c.call(ccSelfTest, nil, nil, []byte{1}), rcInitialize)
	c.ok(c.call(ccStartup, nil, nil, u16be(suClear)))
	c.wantRC(c.call(ccStartup, nil, nil, u16be(suClear)), rcInitialize)
	c.ok(c.call(ccSelfTest, nil, nil, []byte{1}))

	r := c.getCapability(capTPMProps, ptTotalCommands, 1)
	if n, prop := r.u32(), r.u32(); n != 1 || prop != ptTotalCommands {
		t.Fatalf("TPM_PT_TOTAL_COMMANDS not returned")
	}
	total := r.u32()
	if int(total) != len(commands) {
		t.Fatalf("TPM_PT_TOTAL_COMMANDS = %d, want %d", total, len(commands))
	}
	// tpm2_get_cc_attrs_tbl requires every command in a single response.
	r = c.getCapability(capCommands, 0x11F, total)
	if n := r.u32(); n != total {
		t.Fatalf("GetCapability(COMMANDS) returned %d of %d", n, total)
	}
	prev := uint32(0)
	for i := uint32(0); i < total; i++ {
		attrs := r.u32()
		cc := attrs & 0xFFFF
		def := commands[cc]
		if cc <= prev || def == nil {
			t.Fatalf("command %#x out of order or unknown", cc)
		}
		prev = cc
		if int(attrs>>25&7) != def.handles || (attrs&(1<<28) != 0) != def.has(fRHandle) {
			t.Fatalf("command %#x attributes %#x do not match its handles", cc, attrs)
		}
	}
	if contextLoad := commands[ccContextLoad].attributes(); contextLoad&(1<<28) == 0 {
		t.Fatalf("ContextLoad must report a response handle")
	}

	r = c.getCapability(capPCRs, 0, 1)
	sels, rc := readPCRSelections(r)
	if rc != rcSuccess || len(sels) != 1 || sels[0].hash != algSHA256 || sels[0].mask != 0xFFFFFF {
		t.Fatalf("unexpected PCR allocation %+v", sels)
	}

	// The kernel hwrng reads through TPM2_GetRandom.
	if got := c.ok(c.call(ccGetRandom, nil, nil, u16be(32))).r.tpm2b(); len(got) != 32 {
		t.Fatalf("GetRandom returned %d bytes", len(got))
	}
}

func TestPCRExtendResetAndLocality(t *testing.T) {
	c := newTestTPM(t)
	zero := make([]byte, 32)
	if !bytes.Equal(c.readPCR(0), zero) || !bytes.Equal(c.readPCR(17), bytes.Repeat([]byte{0xFF}, 32)) {
		t.Fatalf("unexpected initial PCR values")
	}
	d := sha([]byte("measurement"))
	c.ok(c.extendPCR(0, d))
	if got := c.readPCR(0); !bytes.Equal(got, sha(zero, d)) {
		t.Fatalf("PCR 0 = %x", got)
	}
	var p writer
	p.tpm2b([]byte("event"))
	c.ok(c.call(ccPCREvent, []uint32{1}, []use{pw(nil)}, p.b))
	if got := c.readPCR(1); !bytes.Equal(got, sha(zero, sha([]byte("event")))) {
		t.Fatalf("PCR 1 = %x", got)
	}

	c.wantRC(c.call(ccPCRReset, []uint32{0}, []use{pw(nil)}, nil), rcLocality)
	c.ok(c.extendPCR(16, d))
	c.ok(c.call(ccPCRReset, []uint32{16}, []use{pw(nil)}, nil))
	if !bytes.Equal(c.readPCR(16), zero) {
		t.Fatalf("PCR 16 was not reset")
	}
	// PCR 17 is the D-RTM PCR: reset from locality 4, extend from 2-4.
	c.wantRC(c.extendPCR(17, d), rcLocality)
	c.wantRC(c.call(ccPCRReset, []uint32{17}, []use{pw(nil)}, nil), rcLocality)
	if err := c.tpm.SetLocality(4); err != nil {
		t.Fatal(err)
	}
	c.ok(c.call(ccPCRReset, []uint32{17}, []use{pw(nil)}, nil))
	c.ok(c.extendPCR(17, d))
	if got := c.readPCR(17); !bytes.Equal(got, sha(zero, d)) {
		t.Fatalf("PCR 17 = %x", got)
	}
	if err := c.tpm.SetLocality(5); err == nil {
		t.Fatalf("locality 5 accepted")
	}
}

func TestPrimaryKeysAreDeterministicAndSign(t *testing.T) {
	for _, tc := range []struct {
		name     string
		template []byte
	}{
		{"RSA", rsaTemplate(attrsSign, symNull, algRSASSA, nil)},
		{"ECC", eccTemplate(attrsSign, symNull, algECDSA, nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestTPM(t)
			a := c.createPrimary(rhOwner, pw(nil), tc.template, nil)
			// The authValue is not part of the derivation.
			b := c.createPrimary(rhOwner, pw(nil), tc.template, []byte("other auth"))
			e := c.createPrimary(rhEndorsement, pw(nil), tc.template, nil)
			if !bytes.Equal(a.pub, b.pub) {
				t.Fatalf("the same template produced different keys")
			}
			if bytes.Equal(a.pub, e.pub) {
				t.Fatalf("different hierarchies produced the same key")
			}

			digest := sha([]byte("message"))
			res := c.ok(c.signDigest(a.handle, pw(nil), digest))
			sig := clone(res.r.b)
			if tc.name == "RSA" {
				pub, _ := readPublic(newReader(a.pub))
				if alg, hash := res.r.u16(), res.r.u16(); alg != algRSASSA || hash != algSHA256 {
					t.Fatalf("signature scheme %#x/%#x", alg, hash)
				}
				key := &rsa.PublicKey{N: new(big.Int).SetBytes(pub.unique), E: 65537}
				if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest, res.r.tpm2b()); err != nil {
					t.Fatalf("RSASSA signature: %v", err)
				}
			} else {
				verifyECDSA(t, a.pub, digest, res.r)
			}

			var p writer
			p.tpm2b(digest)
			p.raw(sig)
			r := c.ok(c.call(ccVerifySignature, []uint32{a.handle}, nil, p.b)).r
			if tag := r.u16(); tag != stVerified {
				t.Fatalf("VerifySignature ticket tag %#x", tag)
			}
			p = writer{}
			p.tpm2b(sha([]byte("other message")))
			p.raw(sig)
			if rc := c.call(ccVerifySignature, []uint32{a.handle}, nil, p.b).rc; fmt1(rc) != rcSignature {
				t.Fatalf("bad signature accepted: %#x", rc)
			}
		})
	}
}

func TestSealUnsealWithPCRPolicy(t *testing.T) {
	c := newTestTPM(t)
	srk := c.createPrimary(rhOwner, pw(nil), eccTemplate(attrsStorage, symAES, algNull, nil), nil)

	policy := sha(make([]byte, 32), u32be(ccPolicyPCR), pcrSel(7), sha(c.readPCR(7)))
	trial := c.startSession(seTrial, rhNull, rhNull, nil)
	c.ok(c.policyPCR(trial, 7))
	if got := c.policyDigest(trial); !bytes.Equal(got, policy) {
		t.Fatalf("PolicyPCR digest %x, want %x", got, policy)
	}
	c.flush(trial.handle)

	secret := []byte("disk encryption key")
	h := c.load(srk.handle, pw(nil), c.create(srk.handle, pw(nil), sealTemplate(attrsSeal, policy), nil, secret))
	// userWithAuth is clear, so the authValue cannot be used.
	c.wantRC(c.unseal(h, pw(nil)), rcAuthUnavail)

	s := c.startSession(sePolicy, rhNull, rhNull, nil)
	c.ok(c.policyPCR(s, 7))
	if got := c.ok(c.unseal(h, use{s: s})).r.tpm2b(); !bytes.Equal(got, secret) {
		t.Fatalf("unsealed %q", got)
	}

	c.ok(c.policyPCR(s, 7))
	c.ok(c.extendPCR(7, sha([]byte("untrusted bootloader"))))
	c.wantRC(c.unseal(h, use{s: s}), rcPCRChanged)
	c.ok(c.call(ccPolicyRestart, []uint32{s.handle}, nil, nil))
	c.ok(c.policyPCR(s, 7))
	c.wantRC(c.unseal(h, use{s: s}), 0x99D) // TPM_RC_POLICY_FAIL, session 1
}

func TestSaltedBoundSessionParameterEncryption(t *testing.T) {
	for _, tc := range []struct {
		name     string
		template []byte
	}{
		{"ECC", eccTemplate(attrsStorage, symAES, algNull, nil)},
		{"RSA", rsaTemplate(attrsStorage, symAES, algNull, nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestTPM(t)
			ownerAuth := []byte("owner-secret")
			var p writer
			p.tpm2b(ownerAuth)
			c.ok(c.call(ccHierarchyChangeAuth, []uint32{rhOwner}, []use{pw(nil)}, p.b))
			c.wantRC(c.call(ccHierarchyChangeAuth, []uint32{rhOwner}, []use{pw(nil)}, p.b), 0x9A2) // TPM_RC_BAD_AUTH

			srk := c.createPrimary(rhOwner, pw(ownerAuth), tc.template, nil)
			s := c.startSession(seHMAC, srk.handle, rhOwner, ownerAuth)

			// Authorizing the bind entity: the HMAC key omits the owner
			// authValue while the encryption key includes it.
			objAuth := []byte("object-auth")
			secret := []byte("sealed under an encrypted session")
			p = writer{}
			p.raw(sensitiveCreate(objAuth, secret))
			p.tpm2b(sealTemplate(attrsSeal|objUserWithAuth, nil))
			p.tpm2b(nil)
			p.u32(0)
			res := c.ok(c.call(ccCreatePrimary, []uint32{rhOwner}, []use{{s: s, auth: ownerAuth, attrs: sessDecrypt | sessEncrypt}}, p.b))
			pub := res.r.tpm2b()
			res.r.tpm2b()
			res.r.tpm2b()
			res.r.u16()
			res.r.u32()
			res.r.tpm2b()
			if name := res.r.tpm2b(); !bytes.Equal(name, append(u16be(algSHA256), sha(pub)...)) {
				t.Fatalf("encrypted outPublic did not decrypt to the object")
			}
			obj := res.handle

			r := c.ok(c.call(ccUnseal, []uint32{obj}, []use{{s: s, auth: objAuth, attrs: sessEncrypt}}, nil)).r
			if got := r.tpm2b(); !bytes.Equal(got, secret) {
				t.Fatalf("unsealed %q", got)
			}
			// A second session that only encrypts; its nonce is part of the
			// first session's HMAC.
			s2 := c.startSession(seHMAC, srk.handle, rhNull, nil)
			r = c.ok(c.call(ccUnseal, []uint32{obj}, []use{{s: s, auth: objAuth}, {s: s2, attrs: sessEncrypt}}, nil)).r
			if got := r.tpm2b(); !bytes.Equal(got, secret) {
				t.Fatalf("unsealed %q", got)
			}
			c.wantRC(c.call(ccUnseal, []uint32{obj}, []use{{s: s, auth: []byte("wrong")}}, nil), 0x98E) // TPM_RC_AUTH_FAIL
			// A session that is not continued is flushed.
			c.ok(c.call(ccUnseal, []uint32{obj}, []use{{s: s2, auth: objAuth, end: true}}, nil))
			c.wantRC(c.call(ccUnseal, []uint32{obj}, []use{{s: s2, auth: objAuth}}, nil), rcReferenceS0)
		})
	}
}

func TestCredentialActivation(t *testing.T) {
	c := newTestTPM(t)
	// TCG EK Credential Profile policy: PolicySecret(TPM_RH_ENDORSEMENT).
	ekPolicy, _ := hex.DecodeString("837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa")
	trial := c.startSession(seTrial, rhNull, rhNull, nil)
	c.ok(c.policySecret(rhEndorsement, pw(nil), trial))
	if got := c.policyDigest(trial); !bytes.Equal(got, ekPolicy) {
		t.Fatalf("EK policy %x", got)
	}
	c.flush(trial.handle)

	const ekAttrs = objFixedTPM | objFixedParent | objSensitiveDataOrigin | objAdminWithPolicy | objRestricted | objDecrypt
	for _, tc := range []struct {
		name     string
		template []byte
	}{
		{"ECC", eccTemplate(ekAttrs, symAES, algNull, ekPolicy)},
		{"RSA", rsaTemplate(ekAttrs, symAES, algNull, ekPolicy)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := *c
			c.t = t
			ek := c.createPrimary(rhEndorsement, pw(nil), tc.template, nil)
			ak := c.createPrimary(rhOwner, pw(nil), eccTemplate(attrsAK, symNull, algECDSA, nil), nil)
			defer c.flush(ek.handle)
			defer c.flush(ak.handle)
			ekPub, _ := readPublic(newReader(ek.pub))

			activate := func(blob, secret []byte) result {
				s := c.startSession(sePolicy, rhNull, rhNull, nil)
				c.ok(c.policySecret(rhEndorsement, pw(nil), s))
				var p writer
				p.tpm2b(blob)
				p.tpm2b(secret)
				return c.call(ccActivateCredential, []uint32{ak.handle, ek.handle}, []use{pw(nil), {s: s, end: true}}, p.b)
			}

			credential := []byte("attestation credential")
			var p writer
			p.tpm2b(credential)
			p.tpm2b(ak.name)
			r := c.ok(c.call(ccMakeCredential, []uint32{ek.handle}, nil, p.b)).r
			blob, secret := r.tpm2b(), r.tpm2b()
			if got := c.ok(activate(blob, secret)).r.tpm2b(); !bytes.Equal(got, credential) {
				t.Fatalf("activated %q", got)
			}

			// A credential built off-TPM as described in Part 1, 24.
			seed, encSeed := makeSecret(t, ekPub, "IDENTITY", 32)
			symKey := tKDFa(algSHA256, seed, "STORAGE", ak.name, nil, 128)
			encIdentity := testAESCFB(symKey, make([]byte, 16), append(u16be(uint16(len(credential))), credential...), true)
			var id writer
			id.tpm2b(testHMAC(algSHA256, tKDFa(algSHA256, seed, "INTEGRITY", nil, nil, 256), encIdentity, ak.name))
			id.raw(encIdentity)
			if got := c.ok(activate(id.b, encSeed)).r.tpm2b(); !bytes.Equal(got, credential) {
				t.Fatalf("activated %q", got)
			}

			// Bound to another name, the credential is rejected.
			p = writer{}
			p.tpm2b(credential)
			p.tpm2b(ek.name)
			r = c.ok(c.call(ccMakeCredential, []uint32{ek.handle}, nil, p.b)).r
			if rc := activate(r.tpm2b(), r.tpm2b()).rc; fmt1(rc) != rcIntegrity {
				t.Fatalf("credential for another key: %#x", rc)
			}
		})
	}
}

func TestQuote(t *testing.T) {
	c := newTestTPM(t)
	c.ok(c.extendPCR(0, sha([]byte("firmware"))))
	ak := c.createPrimary(rhOwner, pw(nil), eccTemplate(attrsAK, symNull, algECDSA, nil), nil)
	nonce := randomBytes(16)
	var p writer
	p.tpm2b(nonce)
	p.u16(algNull)
	p.raw(pcrSel(0, 1, 2))
	r := c.ok(c.call(ccQuote, []uint32{ak.handle}, []use{pw(nil)}, p.b)).r
	quoted := r.tpm2b()
	verifyECDSA(t, ak.pub, sha(quoted), r)

	q := newReader(quoted)
	if magic, typ := q.u32(), q.u16(); magic != generatedValue || typ != stAttestQuote {
		t.Fatalf("attestation header %#x/%#x", magic, typ)
	}
	if signer := q.tpm2b(); !bytes.Equal(signer, append(u16be(algSHA256), sha(u32be(rhOwner), ak.name)...)) {
		t.Fatalf("qualifiedSigner %x", signer)
	}
	if extra := q.tpm2b(); !bytes.Equal(extra, nonce) {
		t.Fatalf("extraData %x", extra)
	}
	q.u64()
	q.u32()
	q.u32()
	q.u8()
	q.u64()
	if _, rc := readPCRSelections(q); rc != rcSuccess {
		t.Fatalf("pcrSelect: %#x", rc)
	}
	want := sha(c.readPCR(0), c.readPCR(1), c.readPCR(2))
	if got := q.tpm2b(); !bytes.Equal(got, want) || q.bad || !q.empty() {
		t.Fatalf("pcrDigest %x, want %x", got, want)
	}

	// A restricted key must not sign a digest the TPM did not produce,
	// or it could forge a quote.
	if rc := c.signDigest(ak.handle, pw(nil), sha(quoted)).rc; fmt1(rc) != rcTicket {
		t.Fatalf("restricted key signed an external digest: %#x", rc)
	}
}

func TestNVIndices(t *testing.T) {
	store := &MemoryStore{}
	c := loadTestTPM(t, store)
	c.ok(c.call(ccStartup, nil, nil, u16be(suClear)))
	auth := []byte("nv-auth")
	const rw = nvOwnerWrite | nvOwnerRead | nvAuthWrite | nvAuthRead | nvNoDA

	ord := nvDef{index: 0x01500001, attrs: rw, size: 16, auth: auth}
	c.nvDefine(ord)
	r := c.ok(c.call(ccNVReadPublic, []uint32{ord.index}, nil, nil)).r
	if pub, name := r.tpm2b(), r.tpm2b(); !bytes.Equal(pub, ord.public()) || !bytes.Equal(name, append(u16be(algSHA256), sha(pub)...)) {
		t.Fatalf("NV_ReadPublic returned %x / %x", pub, name)
	}
	c.wantRC(c.nvRead(ord.index, ord.index, pw(auth), 16, 0), rcNVUninit)
	c.ok(c.nvWrite(rhOwner, ord.index, pw(nil), []byte("abcdefgh"), 4))
	if got := c.ok(c.nvRead(ord.index, ord.index, pw(auth), 8, 4)).r.tpm2b(); string(got) != "abcdefgh" {
		t.Fatalf("NV_Read returned %q", got)
	}
	c.wantRC(c.nvWrite(ord.index, ord.index, pw(auth), []byte("abcdefgh"), 12), rcNVRange)
	c.wantRC(c.nvRead(ord.index, ord.index, pw([]byte("wrong")), 1, 0), 0x9A2) // noDA index: TPM_RC_BAD_AUTH
	written := ord
	written.attrs |= nvWritten
	if got := c.name(ord.index); !bytes.Equal(got, append(u16be(algSHA256), sha(written.public())...)) {
		t.Fatalf("name does not reflect TPMA_NV_WRITTEN")
	}

	ctr := nvDef{index: 0x01500002, attrs: rw | ntCounter<<nvTypeShift, size: 8}
	c.nvDefine(ctr)
	c.ok(c.call(ccNVIncrement, []uint32{ctr.index, ctr.index}, []use{pw(nil)}, nil))
	first := c.ok(c.nvRead(ctr.index, ctr.index, pw(nil), 8, 0)).r.tpm2b()
	c.ok(c.call(ccNVIncrement, []uint32{ctr.index, ctr.index}, []use{pw(nil)}, nil))
	second := c.ok(c.nvRead(ctr.index, ctr.index, pw(nil), 8, 0)).r.tpm2b()
	if new(big.Int).SetBytes(second).Uint64() != new(big.Int).SetBytes(first).Uint64()+1 {
		t.Fatalf("counter went from %x to %x", first, second)
	}
	c.wantRC(c.nvWrite(ctr.index, ctr.index, pw(nil), make([]byte, 8), 0), rcHandleN(rcAttributes, 2))

	bits := nvDef{index: 0x01500003, attrs: rw | ntBits<<nvTypeShift, size: 8}
	c.nvDefine(bits)
	for _, v := range []uint64{0x1, 0x4} {
		c.ok(c.call(ccNVSetBits, []uint32{bits.index, bits.index}, []use{pw(nil)}, binaryU64(v)))
	}
	if got := c.ok(c.nvRead(bits.index, bits.index, pw(nil), 8, 0)).r.tpm2b(); !bytes.Equal(got, binaryU64(5)) {
		t.Fatalf("bit field %x", got)
	}

	ext := nvDef{index: 0x01500004, attrs: rw | ntExtend<<nvTypeShift, size: 32}
	c.nvDefine(ext)
	var p writer
	p.tpm2b([]byte("log entry"))
	c.ok(c.call(ccNVExtend, []uint32{ext.index, ext.index}, []use{pw(nil)}, p.b))
	if got := c.ok(c.nvRead(ext.index, ext.index, pw(nil), 32, 0)).r.tpm2b(); !bytes.Equal(got, sha(make([]byte, 32), []byte("log entry"))) {
		t.Fatalf("extend index %x", got)
	}

	locks := nvDef{index: 0x01500005, attrs: rw | nvWriteSTClear | nvReadSTClear, size: 4}
	c.nvDefine(locks)
	c.ok(c.nvWrite(locks.index, locks.index, pw(nil), []byte("data"), 0))
	c.ok(c.call(ccNVWriteLock, []uint32{locks.index, locks.index}, []use{pw(nil)}, nil))
	c.wantRC(c.nvWrite(locks.index, locks.index, pw(nil), []byte("more"), 0), rcNVLocked)
	c.ok(c.call(ccNVReadLock, []uint32{locks.index, locks.index}, []use{pw(nil)}, nil))
	c.wantRC(c.nvRead(locks.index, locks.index, pw(nil), 4, 0), rcNVLocked)

	// Locks clear on the next TPM Reset; the data survives.
	c = loadTestTPM(t, store)
	c.ok(c.call(ccStartup, nil, nil, u16be(suClear)))
	if got := c.ok(c.nvRead(locks.index, locks.index, pw(nil), 4, 0)).r.tpm2b(); string(got) != "data" {
		t.Fatalf("NV data after restart %q", got)
	}
	c.ok(c.nvWrite(locks.index, locks.index, pw(nil), []byte("more"), 0))
	if got := c.ok(c.nvRead(ord.index, ord.index, pw(auth), 8, 4)).r.tpm2b(); string(got) != "abcdefgh" {
		t.Fatalf("NV data after restart %q", got)
	}

	c.ok(c.call(ccNVUndefineSpace, []uint32{rhOwner, ord.index}, []use{pw(nil)}, nil))
	c.wantRC(c.call(ccNVReadPublic, []uint32{ord.index}, nil, nil), rcHandle|1<<8)
}

func TestContextSaveAndLoad(t *testing.T) {
	c := newTestTPM(t)
	// The resource manager treats REFERENCE_H0 as "already flushed".
	c.wantRC(c.call(ccContextSave, []uint32{0x80FFFFFF}, nil, nil), rcReferenceH0)

	key := c.createPrimary(rhOwner, pw(nil), eccTemplate(attrsSign, symNull, algECDSA, nil), nil)
	ctx := c.ok(c.call(ccContextSave, []uint32{key.handle}, nil, nil)).r.b
	c.flush(key.handle)
	h := c.ok(c.call(ccContextLoad, nil, nil, ctx)).handle
	digest := sha([]byte("after reload"))
	verifyECDSA(t, key.pub, digest, c.ok(c.signDigest(h, pw(nil), digest)).r)

	s := c.startSession(seHMAC, rhNull, rhNull, nil)
	sctx := c.ok(c.call(ccContextSave, []uint32{s.handle}, nil, nil)).r.b
	c.wantRC(c.signDigest(h, use{s: s}, digest), rcReferenceS0)
	if got := c.ok(c.call(ccContextLoad, nil, nil, sctx)).handle; got != s.handle {
		t.Fatalf("session reloaded as %#x, want %#x", got, s.handle)
	}
	c.ok(c.signDigest(h, use{s: s}, digest))
	// A session context can be loaded only once, and a tampered blob is
	// rejected. Both must map to the codes tpm2_load_context expects.
	for _, blob := range [][]byte{sctx, tamper(ctx)} {
		rc := c.call(ccContextLoad, nil, nil, blob).rc
		if rc == rcSuccess || (rc&rcHandle != rcHandle && rc != rcReferenceH0 && fmt1(rc) != rcIntegrity) {
			t.Fatalf("ContextLoad returned %#x", rc)
		}
	}
	c.ok(c.call(ccContextSave, []uint32{s.handle}, nil, nil))
	c.flush(s.handle)
	c.wantRC(c.call(ccContextLoad, nil, nil, sctx), rcHandle|rcP|1<<8)
}

func tamper(ctx []byte) []byte {
	b := clone(ctx)
	b[len(b)-1] ^= 1
	return b
}

func TestStateSurvivesPowerCycle(t *testing.T) {
	store := &MemoryStore{}
	c := loadTestTPM(t, store)
	c.ok(c.call(ccStartup, nil, nil, u16be(suClear)))
	key := c.createPrimary(rhOwner, pw(nil), eccTemplate(attrsSign, symNull, algECDSA, nil), nil)
	var p writer
	p.u32(0x81000001)
	c.ok(c.call(ccEvictControl, []uint32{rhOwner, key.handle}, []use{pw(nil)}, p.b))
	c.ok(c.extendPCR(3, sha([]byte("state"))))
	pcr3 := c.readPCR(3)
	c.ok(c.call(ccShutdown, nil, nil, u16be(suState)))

	// TPM Resume restores PCRs 0-15 only.
	c = loadTestTPM(t, store)
	c.ok(c.call(ccStartup, nil, nil, u16be(suState)))
	if !bytes.Equal(c.readPCR(3), pcr3) {
		t.Fatalf("PCR 3 not restored by Startup(STATE)")
	}
	if got := c.name(0x81000001); !bytes.Equal(got, key.name) {
		t.Fatalf("persistent key name changed")
	}
	digest := sha([]byte("persistent"))
	verifyECDSA(t, key.pub, digest, c.ok(c.signDigest(0x81000001, pw(nil), digest)).r)

	// Without an orderly shutdown only Startup(CLEAR) is possible.
	c = loadTestTPM(t, store)
	if rc := c.call(ccStartup, nil, nil, u16be(suState)).rc; rc == rcSuccess {
		t.Fatalf("Startup(STATE) accepted after a disorderly shutdown")
	}
	c.ok(c.call(ccStartup, nil, nil, u16be(suClear)))
	if !bytes.Equal(c.readPCR(3), make([]byte, 32)) {
		t.Fatalf("PCR 3 survived a TPM Reset")
	}
	c.name(0x81000001)

	p = writer{}
	p.u32(0x81000001)
	c.ok(c.call(ccEvictControl, []uint32{rhOwner, 0x81000001}, []use{pw(nil)}, p.b))
	c.wantRC(c.call(ccReadPublic, []uint32{0x81000001}, nil, nil), rcHandle|1<<8)
}

func TestClearResetsOwnerHierarchy(t *testing.T) {
	c := newTestTPM(t)
	tmpl := eccTemplate(attrsSign, symNull, algECDSA, nil)
	owner := c.createPrimary(rhOwner, pw(nil), tmpl, nil)
	endorsement := c.createPrimary(rhEndorsement, pw(nil), tmpl, nil)
	var p writer
	p.u32(0x81000002)
	c.ok(c.call(ccEvictControl, []uint32{rhOwner, owner.handle}, []use{pw(nil)}, p.b))
	c.nvDefine(nvDef{index: 0x01500010, attrs: nvOwnerWrite | nvOwnerRead, size: 4})
	p = writer{}
	p.tpm2b([]byte("owner"))
	c.ok(c.call(ccHierarchyChangeAuth, []uint32{rhOwner}, []use{pw(nil)}, p.b))
	p = writer{}
	p.tpm2b([]byte("lockout"))
	c.ok(c.call(ccHierarchyChangeAuth, []uint32{rhLockout}, []use{pw(nil)}, p.b))
	c.flush(owner.handle)
	c.flush(endorsement.handle)

	c.ok(c.call(ccClear, []uint32{rhLockout}, []use{pw([]byte("lockout"))}, nil))
	c.wantRC(c.call(ccReadPublic, []uint32{0x81000002}, nil, nil), rcHandle|1<<8)
	c.wantRC(c.call(ccNVReadPublic, []uint32{0x01500010}, nil, nil), rcHandle|1<<8)
	if again := c.createPrimary(rhOwner, pw(nil), tmpl, nil); bytes.Equal(again.pub, owner.pub) {
		t.Fatalf("TPM2_Clear did not change the storage primary seed")
	}
	if again := c.createPrimary(rhEndorsement, pw(nil), tmpl, nil); !bytes.Equal(again.pub, endorsement.pub) {
		t.Fatalf("TPM2_Clear changed the endorsement primary seed")
	}

	c.ok(c.call(ccClearControl, []uint32{rhLockout}, []use{pw(nil)}, []byte{1}))
	c.wantRC(c.call(ccClear, []uint32{rhLockout}, []use{pw(nil)}, nil), rcDisabled)
}

func TestPolicyAuthorize(t *testing.T) {
	c := newTestTPM(t)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var pub writer
	pub.u16(algECC)
	pub.u16(algSHA256)
	pub.u32(objUserWithAuth | objSign)
	pub.tpm2b(nil)
	pub.u16(algNull)
	pub.u16(algECDSA)
	pub.u16(algSHA256)
	pub.u16(curveP256)
	pub.u16(algNull)
	pub.tpm2b(signer.X.FillBytes(make([]byte, 32)))
	pub.tpm2b(signer.Y.FillBytes(make([]byte, 32)))
	var p writer
	p.u16(0)
	p.tpm2b(pub.b)
	p.u32(rhOwner)
	res := c.ok(c.call(ccLoadExternal, nil, nil, p.b))
	keyHandle, keyName := res.handle, res.r.tpm2b()
	if !bytes.Equal(keyName, append(u16be(algSHA256), sha(pub.b)...)) {
		t.Fatalf("LoadExternal name %x", keyName)
	}

	ref := []byte("release 1")
	authorized := sha(sha(make([]byte, 32), u32be(ccPolicyAuthorize), keyName), ref)
	secret := []byte("rotatable secret")
	srk := c.createPrimary(rhOwner, pw(nil), eccTemplate(attrsStorage, symAES, algNull, nil), nil)
	sealed := c.load(srk.handle, pw(nil), c.create(srk.handle, pw(nil), sealTemplate(attrsSeal, authorized), nil, secret))

	approved := sha(make([]byte, 32), u32be(ccPolicyPCR), pcrSel(7), sha(c.readPCR(7)))
	aHash := sha(approved, ref)
	sr, ss, err := ecdsa.Sign(rand.Reader, signer, aHash)
	if err != nil {
		t.Fatal(err)
	}
	p = writer{}
	p.tpm2b(aHash)
	p.u16(algECDSA)
	p.u16(algSHA256)
	p.tpm2b(sr.Bytes())
	p.tpm2b(ss.Bytes())
	ticket := c.ok(c.call(ccVerifySignature, []uint32{keyHandle}, nil, p.b)).r.b

	authorize := func(s *testSession, approved []byte) result {
		var p writer
		p.tpm2b(approved)
		p.tpm2b(ref)
		p.tpm2b(keyName)
		p.raw(ticket)
		return c.call(ccPolicyAuthorize, []uint32{s.handle}, nil, p.b)
	}
	s := c.startSession(sePolicy, rhNull, rhNull, nil)
	c.ok(c.policyPCR(s, 7))
	c.ok(authorize(s, approved))
	if got := c.policyDigest(s); !bytes.Equal(got, authorized) {
		t.Fatalf("PolicyAuthorize digest %x", got)
	}
	if got := c.ok(c.unseal(sealed, use{s: s})).r.tpm2b(); !bytes.Equal(got, secret) {
		t.Fatalf("unsealed %q", got)
	}

	// After PCR 7 changes the approved policy no longer matches.
	c.ok(c.extendPCR(7, sha([]byte("update"))))
	c.ok(c.policyPCR(s, 7))
	if rc := authorize(s, approved).rc; fmt1(rc) != rcValue {
		t.Fatalf("PolicyAuthorize accepted a different policy: %#x", rc)
	}
}

func TestDictionaryAttackLockout(t *testing.T) {
	c := newTestTPM(t)
	var p writer
	p.u32(2)
	p.u32(1000)
	p.u32(1000)
	c.ok(c.call(ccDAParameters, []uint32{rhLockout}, []use{pw(nil)}, p.b))

	auth := []byte("key-auth")
	tmpl := eccTemplate(attrsSign&^objNoDA, symNull, algECDSA, nil)
	key := c.createPrimary(rhOwner, pw(nil), tmpl, auth)
	digest := sha([]byte("x"))
	for i := 0; i < 2; i++ {
		c.wantRC(c.signDigest(key.handle, pw([]byte("guess")), digest), 0x98E)
	}
	c.wantRC(c.signDigest(key.handle, pw(auth), digest), rcLockout)
	// The lockout state persists across a power cycle.
	c = loadTestTPM(t, c.store)
	c.ok(c.call(ccStartup, nil, nil, u16be(suClear)))
	key = c.createPrimary(rhOwner, pw(nil), tmpl, auth)
	c.wantRC(c.signDigest(key.handle, pw(auth), digest), rcLockout)

	c.ok(c.call(ccDALockReset, []uint32{rhLockout}, []use{pw(nil)}, nil))
	c.ok(c.signDigest(key.handle, pw(auth), digest))

	// A wrong lockoutAuth locks out the lockout hierarchy itself.
	c.wantRC(c.call(ccDALockReset, []uint32{rhLockout}, []use{pw([]byte("guess"))}, nil), 0x98E)
	c.wantRC(c.call(ccDALockReset, []uint32{rhLockout}, []use{pw(nil)}, nil), rcLockout)
}

func TestAuditSession(t *testing.T) {
	c := newTestTPM(t)
	srk := c.createPrimary(rhOwner, pw(nil), eccTemplate(attrsStorage, symAES, algNull, nil), nil)
	s := c.startSession(seHMAC, srk.handle, rhNull, nil)

	// shirudo reads the clock and NV indices under an audit HMAC session.
	c.ok(c.call(ccReadClock, nil, []use{{s: s, attrs: sessContinue | sessAudit}}, nil))
	c.ok(c.call(ccReadClock, nil, []use{{s: s, attrs: sessContinue | sessAudit}}, nil))
	// Once audited, every use must keep the attribute.
	c.wantRC(c.call(ccReadClock, nil, []use{{s: s, attrs: sessContinue}}, nil), 0x982)
	// Password sessions and policy sessions cannot audit.
	c.wantRC(c.call(ccReadClock, nil, []use{{attrs: sessAudit}}, nil), 0x982)
	p := c.startSession(sePolicy, srk.handle, rhNull, nil)
	c.wantRC(c.call(ccReadClock, nil, []use{{s: p, attrs: sessContinue | sessAudit}}, nil), 0x982)
}

func TestPolicyNvWritten(t *testing.T) {
	c := newTestTPM(t)
	zero := make([]byte, 32)
	notWritten := sha(zero, u32be(ccPolicyNvWritten), []byte{0})
	idx := nvDef{index: 0x01500010, attrs: nvPolicyWrite | nvPolicyRead | nvNoDA, size: 8, policy: notWritten}
	c.nvDefine(idx)

	trial := c.startSession(seTrial, rhNull, rhNull, nil)
	c.ok(c.call(ccPolicyNvWritten, []uint32{trial.handle}, nil, []byte{0}))
	if got := c.policyDigest(trial); !bytes.Equal(got, notWritten) {
		t.Fatalf("PolicyNvWritten digest %x", got)
	}
	c.wantRC(c.call(ccPolicyNvWritten, []uint32{trial.handle}, nil, []byte{1}), rcParamN(rcValue, 1))

	s := c.startSession(sePolicy, rhNull, rhNull, nil)
	c.ok(c.call(ccPolicyNvWritten, []uint32{s.handle}, nil, []byte{0}))
	c.ok(c.nvWrite(idx.index, idx.index, use{s: s}, []byte("12345678"), 0))

	// The index is written now, so the assertion made earlier no longer holds.
	s = c.startSession(sePolicy, rhNull, rhNull, nil)
	c.ok(c.call(ccPolicyNvWritten, []uint32{s.handle}, nil, []byte{0}))
	c.wantRC(c.nvRead(idx.index, idx.index, use{s: s}, 8, 0), rcSessN(rcPolicyFail, 1))
}

func TestNVCertify(t *testing.T) {
	c := newTestTPM(t)
	ak := c.createPrimary(rhOwner, pw(nil), eccTemplate(attrsSign, symNull, algECDSA, nil), nil)
	idx := nvDef{index: 0x01500011, attrs: nvOwnerWrite | nvOwnerRead | nvNoDA, size: 16}
	c.nvDefine(idx)
	var p writer
	p.tpm2b(nil)
	p.u16(algNull)
	p.u16(4)
	p.u16(2)
	c.wantRC(c.call(ccNVCertify, []uint32{ak.handle, rhOwner, idx.index}, []use{pw(nil), pw(nil)}, p.b), rcNVUninit)
	c.ok(c.nvWrite(rhOwner, idx.index, pw(nil), []byte("0123456789abcdef"), 0))

	p = writer{}
	p.tpm2b([]byte("nonce"))
	p.u16(algNull)
	p.u16(4)
	p.u16(2)
	r := c.ok(c.call(ccNVCertify, []uint32{ak.handle, rhOwner, idx.index}, []use{pw(nil), pw(nil)}, p.b)).r
	attest := r.tpm2b()
	verifyECDSA(t, ak.pub, sha(attest), r)
	a := newReader(attest)
	if a.u32() != generatedValue || a.u16() != stAttestNV {
		t.Fatal("not a TPMS_ATTEST of type NV")
	}
	a.tpm2b() // qualifiedSigner
	if got := a.tpm2b(); string(got) != "nonce" {
		t.Fatalf("extraData %q", got)
	}
	a.u64()
	a.u32()
	a.u32()
	a.u8()
	a.u64()
	if got := a.tpm2b(); !bytes.Equal(got, c.name(idx.index)) {
		t.Fatalf("index name %x", got)
	}
	if off, data := a.u16(), a.tpm2b(); off != 2 || string(data) != "2345" {
		t.Fatalf("offset %d contents %q", off, data)
	}
}

func TestPolicySigned(t *testing.T) {
	c := newTestTPM(t)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var pub writer
	pub.u16(algECC)
	pub.u16(algSHA256)
	pub.u32(objUserWithAuth | objSign)
	pub.tpm2b(nil)
	pub.u16(algNull)
	pub.u16(algECDSA)
	pub.u16(algSHA256)
	pub.u16(curveP256)
	pub.u16(algNull)
	pub.tpm2b(signer.X.FillBytes(make([]byte, 32)))
	pub.tpm2b(signer.Y.FillBytes(make([]byte, 32)))
	var p writer
	p.u16(0)
	p.tpm2b(pub.b)
	p.u32(rhOwner)
	res := c.ok(c.call(ccLoadExternal, nil, nil, p.b))
	key, name := res.handle, res.r.tpm2b()

	ref := []byte("writer 1")
	want := sha(sha(make([]byte, 32), u32be(ccPolicySigned), name), ref)
	policySigned := func(s *testSession, signedRef []byte) result {
		aHash := sha(s.nonceTPM, u32be(0), nil, signedRef)
		sr, ss, err := ecdsa.Sign(rand.Reader, signer, aHash)
		if err != nil {
			t.Fatal(err)
		}
		var p writer
		p.tpm2b(s.nonceTPM)
		p.tpm2b(nil)
		p.tpm2b(ref)
		p.u32(0)
		p.u16(algECDSA)
		p.u16(algSHA256)
		p.tpm2b(sr.Bytes())
		p.tpm2b(ss.Bytes())
		return c.call(ccPolicySigned, []uint32{key, s.handle}, nil, p.b)
	}
	s := c.startSession(sePolicy, rhNull, rhNull, nil)
	c.ok(policySigned(s, ref))
	if got := c.policyDigest(s); !bytes.Equal(got, want) {
		t.Fatalf("PolicySigned digest %x", got)
	}
	s = c.startSession(sePolicy, rhNull, rhNull, nil)
	c.wantRC(policySigned(s, []byte("other")), rcParamN(rcSignature, 5))
}
