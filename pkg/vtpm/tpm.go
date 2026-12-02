package vtpm

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"
)

const (
	maxCommandSize  = 4096
	maxResponseSize = 4096
	maxSessions     = 3
	maxActive       = 64
	maxTransient    = 16
	maxPersistent   = 32
	maxNVIndices    = 64
	maxNVIndexSize  = 2048
	maxNVBuffer     = 1024
	maxBuffer       = 1024
	maxDigest       = 64
	seedSize        = 64
	proofSize       = 32
)

// Options configures a TPM.
type Options struct {
	// Store persists seeds, hierarchy authorizations, persistent objects
	// and NV indices. When nil, all state is lost with the process.
	Store Store
	// Rand supplies randomness; crypto/rand.Reader when nil.
	Rand io.Reader
}

// TPM is a software TPM 2.0 that executes marshalled commands.
type TPM struct {
	mu    sync.Mutex
	rand  io.Reader
	store Store

	st       *state
	started  bool
	locality uint8

	nullSeed, nullProof []byte
	phAuth, phPolicy    []byte
	phPolicyAlg         uint16
	clockSafe           bool

	banks      []*pcrBank
	pcrCounter uint32

	objects    map[uint32]*object
	persistent map[uint32]*object
	nv         map[uint32]*nvIndex
	sessions   map[uint32]*session

	ctxKey    []byte
	ctxSeq    uint64
	primaries []*cachedPrimary

	clockBase    uint64
	bootTime     time.Time
	restartCount uint32
	dirty        bool
	saveErr      error
}

// New loads the TPM state from opts.Store, creating fresh seeds on first
// use. The TPM still needs TPM2_Startup before it accepts commands.
func New(opts Options) (*TPM, error) {
	t := &TPM{
		rand:       opts.Rand,
		store:      opts.Store,
		objects:    map[uint32]*object{},
		persistent: map[uint32]*object{},
		nv:         map[uint32]*nvIndex{},
		sessions:   map[uint32]*session{},
		bootTime:   time.Now(),
	}
	if t.rand == nil {
		t.rand = rand.Reader
	}
	if t.store == nil {
		t.store = &MemoryStore{}
	}
	if err := t.loadState(); err != nil {
		return nil, err
	}
	t.ctxKey = t.random(32)
	return t, nil
}

func (t *TPM) random(n int) []byte { return readFull(t.rand, n) }

// SetLocality sets the locality used for subsequent commands.
func (t *TPM) SetLocality(l uint8) error {
	if l > 4 {
		return fmt.Errorf("invalid locality %d", l)
	}
	t.mu.Lock()
	t.locality = l
	t.mu.Unlock()
	return nil
}

// clockMs is the TPM Clock: milliseconds the TPM has been powered, carried
// across restarts through the persisted state.
func (t *TPM) clockMs() uint64 {
	return t.clockBase + uint64(time.Since(t.bootTime).Milliseconds())
}

func (t *TPM) timeMs() uint64 { return uint64(time.Since(t.bootTime).Milliseconds()) }

type handler func(*cmdCtx) uint32

const (
	fRHandle = 1 << iota
	fEncIn
	fEncOut
	fNV
	fNoSessions
	fAdmin
)

type command struct {
	cc      uint32
	handles int
	auth    int
	flags   int
	fn      handler
}

func (c *command) has(f int) bool { return c.flags&f != 0 }

// attributes returns the TPMA_CC value reported by GetCapability.
func (c *command) attributes() uint32 {
	a := c.cc&0xFFFF | uint32(c.handles)<<25
	if c.has(fNV) {
		a |= 1 << 22
	}
	if c.has(fRHandle) {
		a |= 1 << 28
	}
	return a
}

var (
	commands     = map[uint32]*command{}
	commandOrder []uint32
)

func register(cc uint32, handles, auth, flags int, fn handler) {
	commands[cc] = &command{cc: cc, handles: handles, auth: auth, flags: flags, fn: fn}
	commandOrder = append(commandOrder, cc)
	sort.Slice(commandOrder, func(i, j int) bool { return commandOrder[i] < commandOrder[j] })
}

const (
	authPW = iota
	authHMAC
	authPolicy
)

type sessUse struct {
	handle      uint32
	s           *session
	nonceCaller []byte
	attrs       uint8
	hmac        []byte
	isAuth      bool
	includeAuth bool
}

type cmdCtx struct {
	t        *TPM
	cmd      *command
	tag      uint16
	handles  []uint32
	names    [][]byte
	params   []byte
	p        *reader
	out      writer
	rHandle  uint32
	sess     []*sessUse
	authKind []int
	dec, enc int
	cpHashes map[uint16][]byte
}

// Execute runs one marshalled command and returns the marshalled response.
func (t *TPM) Execute(cmd []byte) (resp []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() {
		if r := recover(); r != nil {
			resp = errorResponse(rcFailure)
		}
	}()
	resp, rc := t.execute(cmd)
	if rc != rcSuccess {
		return errorResponse(rc)
	}
	return resp
}

func errorResponse(rc uint32) []byte {
	var w writer
	w.u16(stNoSessions)
	w.u32(10)
	w.u32(rc)
	return w.b
}

func (t *TPM) execute(cmd []byte) ([]byte, uint32) {
	if len(cmd) < 10 || len(cmd) > maxCommandSize {
		return nil, rcCommandSize
	}
	r := newReader(cmd)
	tag, size, cc := r.u16(), r.u32(), r.u32()
	if int(size) != len(cmd) {
		return nil, rcCommandSize
	}
	if tag != stNoSessions && tag != stSessions {
		return nil, rcBadTag
	}
	if !t.started && cc != ccStartup {
		return nil, rcInitialize
	}
	if t.started && cc == ccStartup {
		return nil, rcInitialize
	}
	cmdDef := commands[cc]
	if cmdDef == nil {
		return nil, rcCommandCode
	}
	c := &cmdCtx{t: t, cmd: cmdDef, tag: tag, dec: -1, enc: -1, cpHashes: map[uint16][]byte{}}
	for i := 0; i < cmdDef.handles; i++ {
		h := r.u32()
		if r.bad {
			return nil, rcInsufficient
		}
		if rc := t.checkHandle(h); rc != rcSuccess {
			return nil, rcHandleN(rc, i+1)
		}
		c.handles = append(c.handles, h)
		c.names = append(c.names, t.entityName(h))
	}
	if tag == stSessions {
		if cmdDef.has(fNoSessions) {
			return nil, rcAuthContext
		}
		authSize := r.u32()
		if r.bad || authSize < 9 || int(authSize) > len(r.b) {
			return nil, rcAuthSize
		}
		if rc := c.parseSessions(newReader(r.take(int(authSize)))); rc != rcSuccess {
			return nil, rc
		}
	} else if cmdDef.auth > 0 {
		return nil, rcAuthMissing
	}
	c.params = r.b
	if rc := c.authorizeAll(); rc != rcSuccess {
		if t.dirty {
			t.persist()
		}
		return nil, rc
	}
	params := c.params
	if c.dec >= 0 {
		var rc uint32
		if params, rc = c.decryptParam(); rc != rcSuccess {
			return nil, rc
		}
	}
	c.p = newReader(params)
	rc := cmdDef.fn(c)
	// Any command after TPM2_Shutdown means the shutdown state no longer
	// describes the TPM.
	if rc == rcSuccess && cc != ccShutdown && cc != ccGetCapability && t.st.Orderly != orderlyNone {
		t.st.Orderly = orderlyNone
		t.st.SavedPCRs = nil
		t.dirty = true
	}
	if rc == rcSuccess && t.dirty {
		rc = t.persist()
	}
	if rc != rcSuccess {
		if t.dirty {
			t.persist()
		}
		return nil, rc
	}
	return c.buildResponse(), rcSuccess
}

// checkHandle verifies that a handle in the handle area refers to something
// that exists. Commands check the type they need.
func (t *TPM) checkHandle(h uint32) uint32 {
	switch uint8(h >> 24) {
	case htPCR:
		if h >= numPCRs {
			return rcValue
		}
	case htNVIndex:
		if t.nv[h] == nil {
			return rcHandle
		}
	case htHMACSess, htPolicySess:
		s := t.sessions[h]
		if s == nil || s.saved {
			return rcReferenceH0
		}
	case htPermanent:
		switch h {
		case rhOwner, rhEndorsement, rhPlatform, rhLockout, rhNull:
		default:
			return rcValue
		}
	case htTransient:
		if t.objects[h] == nil {
			return rcReferenceH0
		}
	case htPersistent:
		if t.persistent[h] == nil {
			return rcHandle
		}
	default:
		return rcValue
	}
	return rcSuccess
}

func (c *cmdCtx) parseSessions(r *reader) uint32 {
	seen := map[uint32]bool{}
	for !r.empty() {
		n := len(c.sess) + 1
		if n > maxSessions {
			return rcAuthSize
		}
		su := &sessUse{handle: r.u32(), nonceCaller: r.tpm2b(), attrs: r.u8(), hmac: r.tpm2b()}
		if r.bad {
			return rcAuthSize
		}
		if len(su.nonceCaller) > maxDigest {
			return rcSessN(rcSize, n)
		}
		if len(su.hmac) > maxDigest {
			return rcSessN(rcSize, n)
		}
		if su.attrs&sessReserved != 0 {
			return rcSessN(rcReservedBits, n)
		}
		auditAttrs := su.attrs & (sessAudit | sessAuditEx | sessAuditRst)
		if auditAttrs != 0 && (su.handle == rsPW || su.attrs&sessAudit == 0) {
			return rcSessN(rcAttributes, n)
		}
		su.isAuth = n <= c.cmd.auth
		if su.handle == rsPW {
			if !su.isAuth || len(su.nonceCaller) != 0 || su.attrs&(sessDecrypt|sessEncrypt) != 0 {
				return rcSessN(rcAttributes, n)
			}
		} else {
			t := uint8(su.handle >> 24)
			if t != htHMACSess && t != htPolicySess {
				return rcSessN(rcHandle, n)
			}
			s := c.t.sessions[su.handle]
			if s == nil || s.saved {
				return rcReferenceS0 + uint32(n-1)
			}
			if seen[su.handle] {
				return rcSessN(rcHandle, n)
			}
			seen[su.handle] = true
			su.s = s
			if auditAttrs != 0 && s.typ != seHMAC {
				return rcSessN(rcAttributes, n)
			}
			// An audit session stays an audit session for every later use.
			if s.audit && su.attrs&sessAudit == 0 {
				return rcSessN(rcAttributes, n)
			}
			if !su.isAuth && su.attrs&(sessDecrypt|sessEncrypt|sessAudit) == 0 {
				return rcSessN(rcAttributes, n)
			}
		}
		if su.attrs&sessDecrypt != 0 {
			if c.dec >= 0 || !c.cmd.has(fEncIn) {
				return rcSessN(rcAttributes, n)
			}
			if su.s.sym.alg == algNull {
				return rcSessN(rcSymmetric, n)
			}
			c.dec = n - 1
		}
		if su.attrs&sessEncrypt != 0 {
			if c.enc >= 0 || !c.cmd.has(fEncOut) {
				return rcSessN(rcAttributes, n)
			}
			if su.s.sym.alg == algNull {
				return rcSessN(rcSymmetric, n)
			}
			c.enc = n - 1
		}
		c.sess = append(c.sess, su)
	}
	if len(c.sess) < c.cmd.auth {
		return rcAuthMissing
	}
	return rcSuccess
}

func (c *cmdCtx) cpHash(alg uint16) []byte {
	if h, ok := c.cpHashes[alg]; ok {
		return h
	}
	parts := [][]byte{u32be(c.cmd.cc)}
	parts = append(parts, c.names...)
	parts = append(parts, c.params)
	h := hashBytes(alg, parts...)
	c.cpHashes[alg] = h
	return h
}

func (c *cmdCtx) authorizeAll() uint32 {
	c.authKind = make([]int, c.cmd.auth)
	for i, su := range c.sess {
		var rc uint32
		if su.isAuth {
			rc = c.authorize(i, su)
		} else if !c.checkHMAC(i, su, nil) {
			rc = rcSessN(rcAuthFail, i+1)
		}
		if rc != rcSuccess {
			return rc
		}
	}
	return rcSuccess
}

func (c *cmdCtx) authorize(i int, su *sessUse) uint32 {
	t := c.t
	h := c.handles[i]
	n := i + 1
	admin := i == 0 && c.cmd.has(fAdmin)
	auth := t.entityAuth(h)
	if n := t.nv[h]; n != nil && uint8(h>>24) == htNVIndex {
		if !c.nvAuthAvailable(n, su.s != nil && su.s.typ != seHMAC) {
			return rcAuthUnavail
		}
	}
	if su.s == nil {
		if t.policyRequired(h, admin) {
			return rcAuthType
		}
		if !t.authValueAvailable(h, admin) {
			return rcAuthUnavail
		}
		if rc := t.daCheck(h); rc != rcSuccess {
			return rc
		}
		if !hmac.Equal(trimZeros(su.hmac), trimZeros(auth)) {
			return rcSessN(t.authFailure(h), n)
		}
		c.authKind[i] = authPW
		return rcSuccess
	}
	s := su.s
	if s.typ == seHMAC {
		if t.policyRequired(h, admin) {
			return rcAuthType
		}
		if !t.authValueAvailable(h, admin) {
			return rcAuthUnavail
		}
		su.includeAuth = !s.isBoundTo(c.names[i], auth)
		if su.includeAuth {
			if rc := t.daCheck(h); rc != rcSuccess {
				return rc
			}
		}
		if !c.checkHMAC(i, su, auth) {
			if su.includeAuth {
				return rcSessN(t.authFailure(h), n)
			}
			return rcSessN(rcAuthFail, n)
		}
		c.authKind[i] = authHMAC
		return rcSuccess
	}
	if s.typ == seTrial {
		return rcSessN(rcAttributes, n)
	}
	if !t.policyAvailable(h, admin) {
		return rcAuthUnavail
	}
	if rc := c.checkPolicy(i, su, admin); rc != rcSuccess {
		return rc
	}
	su.includeAuth = s.authValueNeeded || s.passwordNeeded
	if su.includeAuth {
		if rc := t.daCheck(h); rc != rcSuccess {
			return rc
		}
	}
	var ok bool
	if s.passwordNeeded {
		ok = hmac.Equal(trimZeros(su.hmac), trimZeros(auth))
	} else {
		ok = c.checkHMAC(i, su, auth)
	}
	if !ok {
		if su.includeAuth {
			return rcSessN(t.authFailure(h), n)
		}
		return rcSessN(rcAuthFail, n)
	}
	c.authKind[i] = authPolicy
	return rcSuccess
}

func (c *cmdCtx) checkPolicy(i int, su *sessUse, admin bool) uint32 {
	t := c.t
	s := su.s
	n := i + 1
	h := c.handles[i]
	if c.cmd.cc == ccPolicySecret && !s.authValueNeeded && !s.passwordNeeded {
		return rcSessN(rcMode, n)
	}
	if s.pcrSet && s.pcrCounter != t.pcrCounter {
		return rcPCRChanged
	}
	policy, alg := t.entityPolicy(h)
	if alg != s.authHash || !hmac.Equal(policy, s.digest) {
		return rcSessN(rcPolicyFail, n)
	}
	if !s.timeout.IsZero() && time.Now().After(s.timeout) {
		return rcSessN(rcExpired, n)
	}
	if s.ccSet && s.cc != c.cmd.cc {
		return rcSessN(rcPolicyCC, n)
	}
	if admin && !s.ccSet {
		return rcSessN(rcPolicyFail, n)
	}
	if s.cpHash != nil && !hmac.Equal(s.cpHash, c.cpHash(s.authHash)) {
		return rcSessN(rcPolicyFail, n)
	}
	if s.localitySet && s.localities&(1<<t.locality) == 0 {
		return rcLocality
	}
	if s.nvWrittenSet {
		nv := t.nv[h]
		if uint8(h>>24) != htNVIndex || nv == nil || nv.has(nvWritten) != s.nvWritten {
			return rcSessN(rcPolicyFail, n)
		}
	}
	return rcSuccess
}

// commandHMAC computes the authorization HMAC for session i. An empty key
// with an empty caller HMAC yields an empty result, as the reference TPM
// allows for unbound, unsalted sessions.
func (c *cmdCtx) commandHMAC(i int, su *sessUse, auth []byte) []byte {
	s := su.s
	key := clone(s.key)
	if su.includeAuth {
		key = append(key, trimZeros(auth)...)
	}
	if len(key) == 0 && len(su.hmac) == 0 {
		return []byte{}
	}
	parts := [][]byte{c.cpHash(s.authHash), su.nonceCaller, s.nonceTPM}
	if i == 0 && su.isAuth {
		if c.dec > 0 {
			parts = append(parts, c.sess[c.dec].s.nonceTPM)
		}
		if c.enc > 0 && c.enc != c.dec {
			parts = append(parts, c.sess[c.enc].s.nonceTPM)
		}
	}
	parts = append(parts, []byte{su.attrs})
	return hmacBytes(s.authHash, key, parts...)
}

func (c *cmdCtx) checkHMAC(i int, su *sessUse, auth []byte) bool {
	return hmac.Equal(c.commandHMAC(i, su, auth), su.hmac)
}

func (c *cmdCtx) sessionCryptKey(idx int) []byte {
	su := c.sess[idx]
	key := clone(su.s.key)
	if su.isAuth {
		key = append(key, trimZeros(c.t.entityAuth(c.handles[idx]))...)
	}
	return key
}

func (c *cmdCtx) decryptParam() ([]byte, uint32) {
	p := clone(c.params)
	if len(p) < 2 {
		return nil, rcParamN(rcInsufficient, 1)
	}
	n := int(binary.BigEndian.Uint16(p))
	if n > len(p)-2 {
		return nil, rcParamN(rcSize, 1)
	}
	su := c.sess[c.dec]
	copy(p[2:], paramCrypt(su.s, c.sessionCryptKey(c.dec), su.nonceCaller, su.s.nonceTPM, p[2:2+n], false))
	return p, rcSuccess
}

func (c *cmdCtx) buildResponse() []byte {
	t := c.t
	for _, su := range c.sess {
		if su.s != nil {
			su.s.nonceTPM = t.random(len(su.s.nonceTPM))
		}
	}
	params := c.out.b
	if c.enc >= 0 && len(params) >= 2 {
		su := c.sess[c.enc]
		n := int(binary.BigEndian.Uint16(params))
		if n <= len(params)-2 {
			copy(params[2:], paramCrypt(su.s, c.sessionCryptKey(c.enc), su.s.nonceTPM, su.nonceCaller, params[2:2+n], true))
		}
	}
	for _, su := range c.sess {
		if su.s == nil || su.attrs&sessAudit == 0 {
			continue
		}
		s := su.s
		if !s.audit || su.attrs&sessAuditRst != 0 {
			s.audit = true
			s.auditDigest = make([]byte, hashSize(s.authHash))
		}
		rp := hashBytes(s.authHash, u32be(rcSuccess), u32be(c.cmd.cc), params)
		s.auditDigest = hashBytes(s.authHash, s.auditDigest, c.cpHash(s.authHash), rp)
	}
	var w writer
	w.u16(c.tag)
	w.u32(0)
	w.u32(rcSuccess)
	if c.cmd.has(fRHandle) {
		w.u32(c.rHandle)
	}
	if c.tag == stSessions {
		w.u32(uint32(len(params)))
	}
	w.raw(params)
	if c.tag == stSessions {
		rpHashes := map[uint16][]byte{}
		for i, su := range c.sess {
			if su.s == nil {
				w.u16(0)
				w.u8(sessContinue)
				w.u16(0)
				continue
			}
			s := su.s
			w.tpm2b(s.nonceTPM)
			w.u8(su.attrs)
			if s.typ != seHMAC && s.passwordNeeded && su.isAuth {
				w.u16(0)
				continue
			}
			key := clone(s.key)
			if su.includeAuth {
				key = append(key, trimZeros(t.entityAuth(c.handles[i]))...)
			}
			if len(key) == 0 && len(su.hmac) == 0 {
				w.u16(0)
				continue
			}
			rp, ok := rpHashes[s.authHash]
			if !ok {
				rp = hashBytes(s.authHash, u32be(rcSuccess), u32be(c.cmd.cc), params)
				rpHashes[s.authHash] = rp
			}
			w.tpm2b(hmacBytes(s.authHash, key, rp, s.nonceTPM, su.nonceCaller, []byte{su.attrs}))
		}
	}
	binary.BigEndian.PutUint32(w.b[2:], uint32(len(w.b)))
	for _, su := range c.sess {
		if su.s == nil || t.sessions[su.handle] != su.s {
			continue
		}
		if su.attrs&sessContinue == 0 {
			delete(t.sessions, su.handle)
		} else if su.s.typ != seHMAC {
			su.s.resetPolicy()
		}
	}
	return w.b
}

// Entity helpers.

func (t *TPM) object(h uint32) *object {
	switch uint8(h >> 24) {
	case htTransient:
		return t.objects[h]
	case htPersistent:
		return t.persistent[h]
	}
	return nil
}

func (t *TPM) entityName(h uint32) []byte {
	if o := t.object(h); o != nil {
		return o.name
	}
	if uint8(h>>24) == htNVIndex {
		if n := t.nv[h]; n != nil {
			return n.name()
		}
	}
	return u32be(h)
}

func (t *TPM) entityAuth(h uint32) []byte {
	if o := t.object(h); o != nil {
		if o.sens == nil {
			return nil
		}
		return o.sens.authValue
	}
	switch h {
	case rhOwner:
		return t.st.OwnerAuth
	case rhEndorsement:
		return t.st.EndorsementAuth
	case rhLockout:
		return t.st.LockoutAuth
	case rhPlatform:
		return t.phAuth
	}
	if uint8(h>>24) == htNVIndex {
		if n := t.nv[h]; n != nil {
			return n.auth
		}
	}
	return nil
}

func (t *TPM) entityPolicy(h uint32) ([]byte, uint16) {
	if o := t.object(h); o != nil {
		return o.pub.authPolicy, o.pub.nameAlg
	}
	switch h {
	case rhOwner:
		return t.st.OwnerPolicy, t.st.OwnerPolicyAlg
	case rhEndorsement:
		return t.st.EndorsementPolicy, t.st.EndorsementPolicyAlg
	case rhLockout:
		return t.st.LockoutPolicy, t.st.LockoutPolicyAlg
	case rhPlatform:
		return t.phPolicy, t.phPolicyAlg
	}
	if uint8(h>>24) == htNVIndex {
		if n := t.nv[h]; n != nil {
			return n.pub.authPolicy, n.pub.nameAlg
		}
	}
	return nil, algNull
}

func (t *TPM) policyRequired(h uint32, admin bool) bool {
	if !admin {
		return false
	}
	if o := t.object(h); o != nil {
		return o.pub.has(objAdminWithPolicy)
	}
	return true
}

func (t *TPM) authValueAvailable(h uint32, admin bool) bool {
	if o := t.object(h); o != nil {
		if admin {
			return !o.pub.has(objAdminWithPolicy)
		}
		return o.pub.has(objUserWithAuth)
	}
	return true
}

func (t *TPM) policyAvailable(h uint32, admin bool) bool {
	if o := t.object(h); o != nil {
		return !admin || o.pub.has(objAdminWithPolicy)
	}
	switch uint8(h >> 24) {
	case htNVIndex:
		return true
	case htPermanent:
		p, _ := t.entityPolicy(h)
		return len(p) != 0
	}
	return false
}

// Dictionary-attack protection.

func (t *TPM) isDAProtected(h uint32) bool {
	if o := t.object(h); o != nil {
		return !o.pub.has(objNoDA)
	}
	if uint8(h>>24) == htNVIndex {
		if n := t.nv[h]; n != nil {
			return n.pub.attrs&nvNoDA == 0
		}
	}
	return false
}

func (t *TPM) daUpdate() {
	now := t.clockMs()
	st := t.st
	if st.RecoveryTime > 0 && st.FailedTries > 0 {
		step := uint64(st.RecoveryTime) * 1000
		if now > st.DALastFailure {
			if n := (now - st.DALastFailure) / step; n > 0 {
				if uint64(st.FailedTries) <= n {
					st.FailedTries = 0
				} else {
					st.FailedTries -= uint32(n)
				}
				st.DALastFailure += n * step
				t.dirty = true
			}
		}
	}
	if st.LockoutLocked && st.LockoutRecovery > 0 && now >= st.LockoutFailure+uint64(st.LockoutRecovery)*1000 {
		st.LockoutLocked = false
		t.dirty = true
	}
}

func (t *TPM) inLockout() bool {
	t.daUpdate()
	return t.st.MaxTries == 0 || t.st.FailedTries >= t.st.MaxTries
}

func (t *TPM) daCheck(h uint32) uint32 {
	if h == rhLockout {
		t.daUpdate()
		if t.st.LockoutLocked {
			return rcLockout
		}
		return rcSuccess
	}
	if t.isDAProtected(h) && t.inLockout() {
		return rcLockout
	}
	return rcSuccess
}

func (t *TPM) authFailure(h uint32) uint32 {
	if h == rhLockout {
		t.st.LockoutLocked = true
		t.st.LockoutFailure = t.clockMs()
		t.dirty = true
		return rcAuthFail
	}
	if !t.isDAProtected(h) {
		return rcBadAuth
	}
	if t.st.RecoveryTime != 0 {
		if t.st.FailedTries == 0 {
			t.st.DALastFailure = t.clockMs()
		}
		t.st.FailedTries++
		t.dirty = true
	}
	return rcAuthFail
}

// Hierarchy helpers.

func (t *TPM) hierarchySeed(h uint32) []byte {
	switch h {
	case rhOwner:
		return t.st.SPS
	case rhEndorsement:
		return t.st.EPS
	case rhPlatform:
		return t.st.PPS
	}
	return t.nullSeed
}

func (t *TPM) proof(h uint32) []byte {
	switch h {
	case rhOwner:
		return t.st.SHProof
	case rhEndorsement:
		return t.st.EHProof
	case rhPlatform:
		return t.st.PHProof
	}
	return t.nullProof
}

func isHierarchy(h uint32) bool {
	return h == rhOwner || h == rhEndorsement || h == rhPlatform || h == rhNull
}

// ticketDigest is the HMAC used in all tickets, keyed by hierarchy proof.
func (t *TPM) ticketDigest(hierarchy uint32, parts ...[]byte) []byte {
	return hmacBytes(algSHA256, t.proof(hierarchy), parts...)
}

func (t *TPM) clockInfo(w *writer) {
	w.u64(t.clockMs())
	w.u32(t.st.ResetCount)
	w.u32(t.restartCount)
	if t.clockSafe {
		w.u8(1)
	} else {
		w.u8(0)
	}
}
