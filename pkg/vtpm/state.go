package vtpm

import (
	"encoding/json"
	"fmt"
	"sort"
	"sync"
)

const stateVersion = 1

// state is the non-volatile part of the TPM. It is serialised as JSON and
// contains the hierarchy seeds, so stores must keep it confidential.
type state struct {
	Version int

	EPS, SPS, PPS             []byte
	SHProof, EHProof, PHProof []byte

	OwnerAuth, EndorsementAuth, LockoutAuth                []byte
	OwnerPolicy, EndorsementPolicy, LockoutPolicy          []byte
	OwnerPolicyAlg, EndorsementPolicyAlg, LockoutPolicyAlg uint16

	DisableClear bool
	ResetCount   uint32
	RestartCount uint32
	Clock        uint64
	MaxNVCounter uint64

	MaxTries        uint32
	RecoveryTime    uint32
	LockoutRecovery uint32
	FailedTries     uint32
	DALastFailure   uint64
	LockoutLocked   bool
	LockoutFailure  uint64

	Orderly   int
	SavedPCRs map[uint16][][]byte `json:",omitempty"`

	Objects []savedObject
	NV      []savedNV
}

type savedObject struct {
	Handle    uint32
	Hierarchy uint32
	Public    []byte
	Sensitive []byte
	QN        []byte
}

type savedNV struct {
	Public []byte
	Auth   []byte
	Data   []byte
}

// Store persists the TPM state.
type Store interface {
	// Load returns the saved state, or nil when there is none yet.
	Load() ([]byte, error)
	// Save replaces the saved state. It must not return before the data
	// is durable.
	Save([]byte) error
}

// MemoryStore keeps the state in memory.
type MemoryStore struct {
	mu   sync.Mutex
	data []byte
}

func (m *MemoryStore) Load() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return clone(m.data), nil
}

func (m *MemoryStore) Save(b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data = clone(b)
	return nil
}

func (t *TPM) newState() *state {
	return &state{
		Version:              stateVersion,
		EPS:                  t.random(seedSize),
		SPS:                  t.random(seedSize),
		PPS:                  t.random(seedSize),
		SHProof:              t.random(proofSize),
		EHProof:              t.random(proofSize),
		PHProof:              t.random(proofSize),
		OwnerPolicyAlg:       algNull,
		EndorsementPolicyAlg: algNull,
		LockoutPolicyAlg:     algNull,
		MaxTries:             32,
		RecoveryTime:         600,
		LockoutRecovery:      1000,
	}
}

func (t *TPM) loadState() error {
	data, err := t.store.Load()
	if err != nil {
		return fmt.Errorf("loading TPM state: %w", err)
	}
	if data == nil {
		t.st = t.newState()
		if rc := t.persist(); rc != rcSuccess {
			return fmt.Errorf("saving new TPM state: %w", t.saveErr)
		}
		return nil
	}
	st := &state{}
	if err := json.Unmarshal(data, st); err != nil {
		return fmt.Errorf("decoding TPM state: %w", err)
	}
	if st.Version != stateVersion {
		return fmt.Errorf("unsupported TPM state version %d", st.Version)
	}
	if len(st.EPS) != seedSize || len(st.SPS) != seedSize || len(st.PPS) != seedSize ||
		len(st.SHProof) != proofSize || len(st.EHProof) != proofSize || len(st.PHProof) != proofSize {
		return fmt.Errorf("TPM state has invalid seeds")
	}
	t.st = st
	t.clockBase = st.Clock
	t.restartCount = st.RestartCount
	for _, so := range st.Objects {
		pub, rc := readPublic(newReader(so.Public))
		if rc != rcSuccess {
			return fmt.Errorf("persistent object %#x: bad public area", so.Handle)
		}
		sr := newReader(so.Sensitive)
		sens := readSensitive(sr)
		if sens == nil || !sr.empty() {
			return fmt.Errorf("persistent object %#x: bad sensitive area", so.Handle)
		}
		o, rc := newObject(pub, sens, so.Hierarchy, nil)
		if rc != rcSuccess {
			return fmt.Errorf("persistent object %#x: rc %#x", so.Handle, rc)
		}
		o.qn = so.QN
		t.persistent[so.Handle] = o
	}
	for _, sn := range st.NV {
		pub, rc := readNVPublic2B(newReader(sn.Public))
		if rc != rcSuccess {
			return fmt.Errorf("NV index: bad public area")
		}
		t.nv[pub.index] = &nvIndex{pub: pub, auth: sn.Auth, data: sn.Data}
	}
	st.Objects, st.NV = nil, nil
	return nil
}

// persist writes the state through the store. It returns
// TPM_RC_NV_UNAVAILABLE when the store fails.
func (t *TPM) persist() uint32 {
	t.dirty = false
	st := t.st
	st.Clock = t.clockMs()
	st.RestartCount = t.restartCount
	st.Objects = st.Objects[:0]
	for h, o := range t.persistent {
		st.Objects = append(st.Objects, savedObject{
			Handle: h, Hierarchy: o.hierarchy, Public: o.pub.bytes(), Sensitive: o.sens.bytes(), QN: o.qn,
		})
	}
	sort.Slice(st.Objects, func(i, j int) bool { return st.Objects[i].Handle < st.Objects[j].Handle })
	st.NV = st.NV[:0]
	for _, n := range t.nv {
		var w writer
		w.sized(func(w *writer) { n.pub.marshal(w) })
		st.NV = append(st.NV, savedNV{Public: w.b, Auth: n.auth, Data: n.data})
	}
	sort.Slice(st.NV, func(i, j int) bool { return string(st.NV[i].Public[2:6]) < string(st.NV[j].Public[2:6]) })
	b, err := json.Marshal(st)
	st.Objects, st.NV = nil, nil
	if err == nil {
		err = t.store.Save(b)
	}
	t.saveErr = err
	if err != nil {
		t.dirty = true
		return rcNVUnavailable
	}
	return rcSuccess
}

// Flush writes the current state to the store.
func (t *TPM) Flush() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.persist() != rcSuccess {
		return t.saveErr
	}
	return nil
}
