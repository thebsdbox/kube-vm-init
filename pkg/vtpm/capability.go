package vtpm

import "sort"

// TPMA_ALGORITHM bits.
const (
	aaAsymmetric = 1 << 0
	aaSymmetric  = 1 << 1
	aaHash       = 1 << 2
	aaObject     = 1 << 3
	aaSigning    = 1 << 8
	aaEncrypting = 1 << 9
	aaMethod     = 1 << 10
)

var algProperties = []struct {
	alg   uint16
	attrs uint32
}{
	{algRSA, aaAsymmetric | aaObject},
	{algSHA1, aaHash},
	{algHMAC, aaHash | aaSigning},
	{algAES, aaSymmetric},
	{algMGF1, aaHash | aaMethod},
	{algKeyedHash, aaHash | aaObject},
	{algXOR, aaSymmetric | aaHash},
	{algSHA256, aaHash},
	{algSHA384, aaHash},
	{algSHA512, aaHash},
	{algNull, 0},
	{algRSASSA, aaAsymmetric | aaSigning},
	{algRSAES, aaAsymmetric | aaEncrypting},
	{algRSAPSS, aaAsymmetric | aaSigning},
	{algOAEP, aaAsymmetric | aaEncrypting},
	{algECDSA, aaAsymmetric | aaSigning | aaMethod},
	{algECDH, aaAsymmetric | aaMethod},
	{algKDF1_56A, aaHash | aaMethod},
	{algKDF1_108, aaHash | aaMethod},
	{algECC, aaAsymmetric | aaObject},
	{algSymCipher, aaObject},
	{algCFB, aaSymmetric | aaEncrypting},
}

// TPM_PT values.
const (
	ptFixed            = 0x100
	ptFamilyIndicator  = ptFixed + 0
	ptTotalCommands    = ptFixed + 41
	ptVar              = 0x200
	ptPermanent        = ptVar + 0
	ptStartupClear     = ptVar + 1
	ptPCRCount         = ptFixed + 18
	manufacturerID     = 0x47494E54 // "GINT"
	specRevision       = 138
	specYear           = 2016
	specDayOfYear      = 273
	firmwareVersion1   = 0x00010000
	maxCapBuffer       = 1024
	maxContextSize     = 2048
	maxSessionContext  = 64
	maxCapabilityCount = 254
)

func be32(s string) uint32 {
	b := []byte(s + "\x00\x00\x00\x00")
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

type tagged struct{ tag, value uint32 }

func (t *TPM) properties() []tagged {
	st := t.st
	var permanent uint32
	if len(st.OwnerAuth) != 0 {
		permanent |= 1 << 0
	}
	if len(st.EndorsementAuth) != 0 {
		permanent |= 1 << 1
	}
	if len(st.LockoutAuth) != 0 {
		permanent |= 1 << 2
	}
	if st.DisableClear {
		permanent |= 1 << 8
	}
	if t.inLockout() {
		permanent |= 1 << 9
	}
	permanent |= 1 << 10 // tpmGeneratedEPS
	startup := uint32(0xF)
	if t.clockSafe {
		startup |= 1 << 31
	}
	var loaded, saved, counters uint32
	for _, s := range t.sessions {
		if s.saved {
			saved++
		} else {
			loaded++
		}
	}
	for _, n := range t.nv {
		if n.pub.nvType() == ntCounter {
			counters++
		}
	}
	return []tagged{
		{ptFamilyIndicator, be32("2.0")},
		{ptFixed + 1, 0},
		{ptFixed + 2, specRevision},
		{ptFixed + 3, specDayOfYear},
		{ptFixed + 4, specYear},
		{ptFixed + 5, manufacturerID},
		{ptFixed + 6, be32("gini")},
		{ptFixed + 7, be32("t vT")},
		{ptFixed + 8, be32("PM")},
		{ptFixed + 9, 0},
		{ptFixed + 10, 0},
		{ptFixed + 11, firmwareVersion1},
		{ptFixed + 12, 0},
		{ptFixed + 13, maxBuffer},
		{ptFixed + 14, maxTransient},
		{ptFixed + 15, maxPersistent},
		{ptFixed + 16, maxActive},
		{ptFixed + 17, maxActive},
		{ptPCRCount, numPCRs},
		{ptFixed + 19, 3},
		{ptFixed + 20, 0xFFFF},
		{ptFixed + 22, 0},
		{ptFixed + 23, maxNVIndexSize},
		{ptFixed + 24, 0x6},
		{ptFixed + 25, 0x1000},
		{ptFixed + 26, uint32(algSHA512)},
		{ptFixed + 27, uint32(algAES)},
		{ptFixed + 28, 256},
		{ptFixed + 29, 0xFF},
		{ptFixed + 30, maxCommandSize},
		{ptFixed + 31, maxResponseSize},
		{ptFixed + 32, maxDigest},
		{ptFixed + 33, maxContextSize},
		{ptFixed + 34, maxSessionContext},
		{ptFixed + 35, 1},
		{ptFixed + 36, 0},
		{ptFixed + 37, 0x100},
		{ptFixed + 38, specDayOfYear},
		{ptFixed + 39, specYear},
		{ptFixed + 40, 0},
		{ptTotalCommands, uint32(len(commands))},
		{ptFixed + 42, uint32(len(commands))},
		{ptFixed + 43, 0},
		{ptFixed + 44, maxNVBuffer},
		{ptFixed + 45, 0},
		{ptFixed + 46, maxCapBuffer},
		{ptPermanent, permanent},
		{ptStartupClear, startup},
		{ptVar + 2, uint32(len(t.nv))},
		{ptVar + 3, loaded},
		{ptVar + 4, maxActive - loaded},
		{ptVar + 5, loaded + saved},
		{ptVar + 6, maxActive - loaded - saved},
		{ptVar + 7, maxTransient - uint32(len(t.objects))},
		{ptVar + 8, uint32(len(t.persistent))},
		{ptVar + 9, maxPersistent - uint32(len(t.persistent))},
		{ptVar + 10, counters},
		{ptVar + 11, maxNVIndices - uint32(len(t.nv))},
		{ptVar + 12, 0},
		{ptVar + 13, uint32(len(curves))},
		{ptVar + 14, st.FailedTries},
		{ptVar + 15, st.MaxTries},
		{ptVar + 16, st.RecoveryTime},
		{ptVar + 17, st.LockoutRecovery},
		{ptVar + 18, 0},
		{ptVar + 19, 0},
		{ptVar + 20, 0},
	}
}

// TPM_PT_PCR values and the matching PCR attribute bitmaps.
func pcrProperties() []struct {
	tag  uint32
	mask uint32
} {
	var save, noInc, drtm uint32
	var ext, rst [5]uint32
	for i := 0; i < numPCRs; i++ {
		bit := uint32(1) << i
		if pcrSaved(i) {
			save |= bit
		}
		if pcrNoIncrement(i) {
			noInc |= bit
		}
		if pcrResetLocality[i]&0x10 != 0 {
			drtm |= bit
		}
		for l := 0; l < 5; l++ {
			if pcrExtendLocality[i]&(1<<l) != 0 {
				ext[l] |= bit
			}
			if pcrResetLocality[i]&(1<<l) != 0 {
				rst[l] |= bit
			}
		}
	}
	out := []struct{ tag, mask uint32 }{{0, save}}
	for l := 0; l < 5; l++ {
		out = append(out, struct{ tag, mask uint32 }{uint32(1 + 2*l), ext[l]}, struct{ tag, mask uint32 }{uint32(2 + 2*l), rst[l]})
	}
	out = append(out, struct{ tag, mask uint32 }{0x11, noInc}, struct{ tag, mask uint32 }{0x12, drtm})
	return out
}

func (t *TPM) handleList(start uint32) ([]uint32, bool) {
	var hs []uint32
	switch uint8(start >> 24) {
	case htPCR:
		for i := uint32(0); i < numPCRs; i++ {
			hs = append(hs, i)
		}
	case htNVIndex:
		for h := range t.nv {
			hs = append(hs, h)
		}
	case htHMACSess, htPolicySess:
		// For GetCapability these are TPM_HT_LOADED_SESSION and
		// TPM_HT_SAVED_SESSION; each lists sessions of both kinds.
		wantSaved := uint8(start>>24) == htPolicySess
		for h, s := range t.sessions {
			if s.saved == wantSaved && h&0xFFFFFF >= start&0xFFFFFF {
				hs = append(hs, h)
			}
		}
		sort.Slice(hs, func(i, j int) bool { return hs[i]&0xFFFFFF < hs[j]&0xFFFFFF })
		return hs, true
	case htPermanent:
		hs = []uint32{rhOwner, rhNull, rsPW, rhLockout, rhEndorsement, rhPlatform}
	case htTransient:
		for h := range t.objects {
			hs = append(hs, h)
		}
	case htPersistent:
		for h := range t.persistent {
			hs = append(hs, h)
		}
	default:
		return nil, false
	}
	sort.Slice(hs, func(i, j int) bool { return hs[i] < hs[j] })
	var out []uint32
	for _, h := range hs {
		if h >= start {
			out = append(out, h)
		}
	}
	return out, true
}

func cmdGetCapability(c *cmdCtx) uint32 {
	t := c.t
	capability := c.p.u32()
	property := c.p.u32()
	count := c.p.u32()
	if rc := c.p.done(); rc != rcSuccess {
		return rc
	}
	if count > maxCapabilityCount {
		count = maxCapabilityCount
	}
	var body writer
	more := false
	// emit writes up to count items from n candidates via f.
	emit := func(n int, f func(i int)) {
		k := n
		if uint32(k) > count {
			k = int(count)
			more = true
		}
		body.u32(uint32(k))
		for i := 0; i < k; i++ {
			f(i)
		}
	}
	switch capability {
	case capAlgs:
		var list []int
		for i, a := range algProperties {
			if uint32(a.alg) >= property {
				list = append(list, i)
			}
		}
		emit(len(list), func(i int) {
			body.u16(algProperties[list[i]].alg)
			body.u32(algProperties[list[i]].attrs)
		})
	case capHandles:
		hs, ok := t.handleList(property)
		if !ok {
			return rcParamN(rcHandle, 2)
		}
		emit(len(hs), func(i int) { body.u32(hs[i]) })
	case capCommands:
		var list []uint32
		for _, cc := range commandOrder {
			if cc >= property {
				list = append(list, cc)
			}
		}
		emit(len(list), func(i int) { body.u32(commands[list[i]].attributes()) })
	case capPPCommands, capAuditCmds:
		body.u32(0)
	case capPCRs:
		var sels []pcrSelection
		for _, b := range t.banks {
			sels = append(sels, pcrSelection{hash: b.alg, mask: 1<<numPCRs - 1})
		}
		marshalPCRSelections(&body, sels)
	case capTPMProps:
		var list []tagged
		for _, p := range t.properties() {
			if p.tag >= property {
				list = append(list, p)
			}
		}
		emit(len(list), func(i int) {
			body.u32(list[i].tag)
			body.u32(list[i].value)
		})
	case capPCRProps:
		var list []struct{ tag, mask uint32 }
		for _, p := range pcrProperties() {
			if p.tag >= property {
				list = append(list, p)
			}
		}
		emit(len(list), func(i int) {
			body.u32(list[i].tag)
			body.u8(3)
			body.u8(uint8(list[i].mask))
			body.u8(uint8(list[i].mask >> 8))
			body.u8(uint8(list[i].mask >> 16))
		})
	case capECCCurves:
		var list []uint16
		for _, ci := range curves {
			if uint32(ci.id) >= property {
				list = append(list, ci.id)
			}
		}
		emit(len(list), func(i int) { body.u16(list[i]) })
	case capAuthPolicies:
		var list []uint32
		for _, h := range []uint32{rhOwner, rhLockout, rhEndorsement, rhPlatform} {
			if h >= property {
				list = append(list, h)
			}
		}
		emit(len(list), func(i int) {
			p, alg := t.entityPolicy(list[i])
			body.u32(list[i])
			body.u16(alg)
			if alg != algNull {
				body.raw(p)
			}
		})
	case capACT:
		body.u32(0)
	default:
		return rcParamN(rcValue, 1)
	}
	if more {
		c.out.u8(1)
	} else {
		c.out.u8(0)
	}
	c.out.u32(capability)
	c.out.raw(body.b)
	return rcSuccess
}

func init() {
	register(ccGetCapability, 0, 0, 0, cmdGetCapability)
}
