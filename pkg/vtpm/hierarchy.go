package vtpm

const (
	orderlyNone  = 0
	orderlyClear = 1
	orderlyState = 2
)

func cmdStartup(c *cmdCtx) uint32 {
	t := c.t
	typ := c.p.u16()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	st := t.st
	switch typ {
	case suClear:
		if st.Orderly == orderlyState {
			// TPM Restart.
			t.restartCount++
			t.nvStartup(false)
		} else {
			// TPM Reset.
			st.ResetCount++
			t.restartCount = 0
			t.nvStartup(true)
			if st.LockoutRecovery == 0 {
				st.LockoutLocked = false
			}
		}
		t.resetPCRs(nil)
	case suState:
		if st.Orderly != orderlyState || st.SavedPCRs == nil {
			return rcParamN(rcValue, 1)
		}
		// TPM Resume.
		t.restartCount++
		t.resetPCRs(st.SavedPCRs)
	default:
		return rcParamN(rcValue, 1)
	}
	t.nullSeed = t.random(seedSize)
	t.nullProof = t.random(proofSize)
	t.phAuth, t.phPolicy, t.phPolicyAlg = nil, nil, algNull
	t.clockSafe = st.Orderly != orderlyNone
	st.Orderly = orderlyNone
	st.SavedPCRs = nil
	t.started = true
	t.dirty = true
	return rcSuccess
}

func cmdShutdown(c *cmdCtx) uint32 {
	t := c.t
	typ := c.p.u16()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	switch typ {
	case suClear:
		t.st.Orderly = orderlyClear
		t.st.SavedPCRs = nil
	case suState:
		t.st.Orderly = orderlyState
		t.st.SavedPCRs = t.savePCRs()
	default:
		return rcParamN(rcValue, 1)
	}
	t.dirty = true
	return rcSuccess
}

func cmdSelfTest(c *cmdCtx) uint32 {
	c.p.u8()
	return c.p.done()
}

func cmdIncrementalSelfTest(c *cmdCtx) uint32 {
	n := c.p.u32()
	if n > uint32(len(algProperties)) {
		if c.p.bad {
			return rcInsufficient
		}
		return rcParamN(rcSize, 1)
	}
	for i := uint32(0); i < n; i++ {
		c.p.u16()
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	c.out.u32(0)
	return rcSuccess
}

func cmdGetTestResult(c *cmdCtx) uint32 {
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	c.out.u16(0)
	c.out.u32(rcSuccess)
	return rcSuccess
}

func cmdGetRandom(c *cmdCtx) uint32 {
	n := int(c.p.u16())
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if n > maxDigest {
		n = maxDigest
	}
	c.out.tpm2b(c.t.random(n))
	return rcSuccess
}

func cmdStirRandom(c *cmdCtx) uint32 {
	data := c.p.tpm2b()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if len(data) > 128 {
		return rcParamN(rcSize, 1)
	}
	// The kernel CSPRNG backs all randomness; extra entropy is not needed.
	return rcSuccess
}

func cmdReadClock(c *cmdCtx) uint32 {
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	c.out.u64(c.t.timeMs())
	c.t.clockInfo(&c.out)
	return rcSuccess
}

func cmdTestParms(c *cmdCtx) uint32 {
	p := &public{typ: c.p.u16()}
	rc := readPublicParms(c.p, p)
	if rc != rcSuccess {
		if c.p.bad {
			return rcInsufficient
		}
		return rcParamN(rc, 1)
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if rc := checkParms(p, false); rc != rcSuccess {
		return rcParamN(rc, 1)
	}
	return rcSuccess
}

func isPermanentAuth(h uint32) bool {
	return h == rhOwner || h == rhEndorsement || h == rhLockout || h == rhPlatform
}

func cmdHierarchyChangeAuth(c *cmdCtx) uint32 {
	t := c.t
	h := c.handles[0]
	if !isPermanentAuth(h) {
		return rcHandleN(rcValue, 1)
	}
	auth := c.p.tpm2b()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	auth = clone(trimZeros(auth))
	if len(auth) > maxDigest {
		return rcParamN(rcSize, 1)
	}
	switch h {
	case rhOwner:
		t.st.OwnerAuth = auth
	case rhEndorsement:
		t.st.EndorsementAuth = auth
	case rhLockout:
		t.st.LockoutAuth = auth
	case rhPlatform:
		t.phAuth = auth
		return rcSuccess
	}
	t.dirty = true
	return rcSuccess
}

func cmdSetPrimaryPolicy(c *cmdCtx) uint32 {
	t := c.t
	h := c.handles[0]
	if !isPermanentAuth(h) {
		return rcHandleN(rcValue, 1)
	}
	policy := c.p.tpm2b()
	alg := c.p.u16()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if alg != algNull && hashSize(alg) == 0 {
		return rcParamN(rcHash, 2)
	}
	if len(policy) != hashSize(alg) {
		return rcParamN(rcSize, 1)
	}
	if alg == algNull {
		policy = nil
	}
	switch h {
	case rhOwner:
		t.st.OwnerPolicy, t.st.OwnerPolicyAlg = policy, alg
	case rhEndorsement:
		t.st.EndorsementPolicy, t.st.EndorsementPolicyAlg = policy, alg
	case rhLockout:
		t.st.LockoutPolicy, t.st.LockoutPolicyAlg = policy, alg
	case rhPlatform:
		t.phPolicy, t.phPolicyAlg = policy, alg
		return rcSuccess
	}
	t.dirty = true
	return rcSuccess
}

func cmdClear(c *cmdCtx) uint32 {
	t := c.t
	h := c.handles[0]
	if h != rhLockout && h != rhPlatform {
		return rcHandleN(rcValue, 1)
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	st := t.st
	if st.DisableClear {
		return rcDisabled
	}
	st.SPS = t.random(seedSize)
	st.SHProof = t.random(proofSize)
	st.EHProof = t.random(proofSize)
	st.OwnerAuth, st.EndorsementAuth, st.LockoutAuth = nil, nil, nil
	st.OwnerPolicy, st.EndorsementPolicy, st.LockoutPolicy = nil, nil, nil
	st.OwnerPolicyAlg, st.EndorsementPolicyAlg, st.LockoutPolicyAlg = algNull, algNull, algNull
	st.FailedTries = 0
	for _, m := range []map[uint32]*object{t.objects, t.persistent} {
		for handle, o := range m {
			if o.hierarchy == rhOwner || o.hierarchy == rhEndorsement {
				delete(m, handle)
			}
		}
	}
	for idx, n := range t.nv {
		if !n.has(nvPlatformCreat) {
			delete(t.nv, idx)
		}
	}
	t.primaries = nil
	t.dirty = true
	return rcSuccess
}

func cmdClearControl(c *cmdCtx) uint32 {
	t := c.t
	h := c.handles[0]
	if h != rhLockout && h != rhPlatform {
		return rcHandleN(rcValue, 1)
	}
	disable := c.p.u8()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if disable > 1 {
		return rcParamN(rcValue, 1)
	}
	if h == rhLockout && disable == 0 {
		return rcAuthFail
	}
	t.st.DisableClear = disable == 1
	t.dirty = true
	return rcSuccess
}

func cmdDALockReset(c *cmdCtx) uint32 {
	if c.handles[0] != rhLockout {
		return rcHandleN(rcValue, 1)
	}
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	c.t.st.FailedTries = 0
	c.t.dirty = true
	return rcSuccess
}

func cmdDAParameters(c *cmdCtx) uint32 {
	if c.handles[0] != rhLockout {
		return rcHandleN(rcValue, 1)
	}
	maxTries, recovery, lockoutRecovery := c.p.u32(), c.p.u32(), c.p.u32()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	st := c.t.st
	st.MaxTries, st.RecoveryTime, st.LockoutRecovery = maxTries, recovery, lockoutRecovery
	c.t.dirty = true
	return rcSuccess
}

func init() {
	register(ccStartup, 0, 0, fNoSessions, cmdStartup)
	register(ccShutdown, 0, 0, 0, cmdShutdown)
	register(ccSelfTest, 0, 0, 0, cmdSelfTest)
	register(ccIncrementalSelfTest, 0, 0, 0, cmdIncrementalSelfTest)
	register(ccGetTestResult, 0, 0, fEncOut, cmdGetTestResult)
	register(ccGetRandom, 0, 0, fEncOut, cmdGetRandom)
	register(ccStirRandom, 0, 0, fEncIn|fNV, cmdStirRandom)
	register(ccReadClock, 0, 0, 0, cmdReadClock)
	register(ccTestParms, 0, 0, 0, cmdTestParms)
	register(ccHierarchyChangeAuth, 1, 1, fEncIn|fNV, cmdHierarchyChangeAuth)
	register(ccSetPrimaryPolicy, 1, 1, fEncIn|fNV, cmdSetPrimaryPolicy)
	register(ccClear, 1, 1, fNV, cmdClear)
	register(ccClearControl, 1, 1, fNV, cmdClearControl)
	register(ccDALockReset, 1, 1, fNV, cmdDALockReset)
	register(ccDAParameters, 1, 1, fNV, cmdDAParameters)
}
