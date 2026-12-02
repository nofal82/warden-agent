package executor

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/ipcserver"
	"github.com/nofal82/warden-agent/internal/executor/primitives"
	"github.com/nofal82/warden-agent/internal/executor/resultkey"
	"github.com/nofal82/warden-agent/internal/executor/rootfile"
	"github.com/nofal82/warden-agent/internal/executorstore"
)

// BinaryVersion is the running executor's compiled-in version (executor-ipc
// §4.7 field 5). Release stamping arrives with signed releases.
const BinaryVersion = "0.0.0-m2"

// errNotYet: a request this executor does not answer; no reply is written.
var errNotYet = errors.New("request not served")

// Service answers the requests ipcserver hands it (executor-ipc R9).
type Service struct {
	p        rootfile.Policy
	paths    Paths
	st       *State
	now      func() time.Time
	started  int64
	serverID string
	prims    primitives.Set

	mu     sync.Mutex // R20: installs and reloads, one at a time
	lock   *os.File   // the R34a lock while held
	snap   atomic.Pointer[trust]
	db     *store.Store // open while the lock is held (action-envelope §4.4.4)
	pruned int64        // last prune, Unix seconds
	stats  atomic.Pointer[storeStats]

	slot      atomic.Bool   // the execution slot (R26)
	resultSeq atomic.Uint64 // R36a, per boot, agent socket only
}

// NewService takes the R34a lock and loads the trust state; every failure
// fails closed and is reported in status, never stops the executor.
// prims is the primitive registry; an empty set refuses every playbook.
func NewService(p rootfile.Policy, paths Paths, st *State, now func() time.Time, prims primitives.Set) *Service {
	s := &Service{p: p, paths: paths, st: st, now: now, started: now().UnixMilli(), prims: prims}
	s.serverID = readServerID(p, paths.ServerID)
	s.Reload()
	return s
}

// Reload re-reads every trust file under the mutex (SIGHUP, action-envelope
// R10; the lock retry of R34a).
func (s *Service) Reload() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snap.Store(s.load())
	s.pruneIfDue() // due at start and after the store is reopened
	s.publishStore()
}

// storeStats is what STATUS reports of the store, published under the
// R20 mutex after every store change so STATUS never waits (R21, R35a).
type storeStats struct {
	ok              bool
	records, unread int
	counter         uint64
}

func (s *Service) publishStore() {
	v := &storeStats{}
	if s.db != nil {
		if w, err := s.db.Watermark(); err == nil {
			v = &storeStats{ok: true, records: s.db.Count(), unread: s.db.Unreadable(), counter: w.GetEnvelopeCounter()}
		}
	}
	s.stats.Store(v)
}

// LockPending is true while the R34a lock is held elsewhere or its file is
// missing (a re-run installer creates it), so the 5 s retry applies.
func (s *Service) LockPending() bool {
	st := s.snap.Load().state
	return st == wardenv1.TrustState_TRUST_STATE_RECOVERY_IN_PROGRESS || st == wardenv1.TrustState_TRUST_STATE_LOCK_FILE_MISSING
}

// Close releases the R34a lock.
func (s *Service) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil {
		s.db.Close()
		s.db = nil
	}
	if s.lock != nil {
		_ = s.lock.Close() // closing releases the flock; nothing was written through it
		s.lock = nil
	}
}

// ResultKeyAvailable is false while outcomes cannot be signed (R31).
func (s *Service) ResultKeyAvailable() bool { return s.st.Key != nil }

// AcquireExecute takes the single execution slot (R26).
func (s *Service) AcquireExecute() (func(), bool) {
	if !s.slot.CompareAndSwap(false, true) {
		return nil, false
	}
	return func() { s.slot.Store(false) }, true
}

// Early answers an INSTALL_MANIFEST whose length is out of range (R12).
func (s *Service) Early(peer ipcserver.Peer, t ipcserver.Type, why ipcserver.Early, length uint32) ([]byte, error) {
	if t == ipcserver.TypeExecute && why != ipcserver.EarlyDocInvalid {
		return s.earlyExecute(peer, why, length)
	}
	if t != ipcserver.TypeInstallManifest || why != ipcserver.EarlyDocInvalid {
		return nil, errNotYet
	}
	return s.trustReply(s.trustBody(peer, nil, length, s.now().UnixMilli(), outInvalid, nil))
}

// Dispatch builds the reply payload of one request (R9).
func (s *Service) Dispatch(ctx context.Context, r ipcserver.Request) ([]byte, error) {
	switch r.Type {
	case ipcserver.TypeExecute:
		return s.execute(ctx, r.Peer, r.Payload)
	case ipcserver.TypeStatus:
		return s.statusReply(s.status(r.Peer, r.Payload))
	case ipcserver.TypeInstallManifest:
		return s.trustReply(s.installManifest(r.Peer, r.Payload))
	}
	return nil, errNotYet
}

// header holds the fields every signed body shares (trim (3)): server_id,
// result_sequence and boot_id (§4.6.1 fields 2, 21, 22; §4.6.2 fields 2,
// 13, 14; §4.7 fields 2, 30, 31). result_sequence advances only for a body
// that will be signed on the agent socket (R36a).
type header struct {
	serverID string
	seq      uint64
	bootID   []byte
}

func (s *Service) header(peer ipcserver.Peer) header {
	h := header{serverID: s.serverID, bootID: s.st.BootID[:]}
	if peer == ipcserver.PeerAgent && s.st.Key != nil {
		h.seq = s.resultSeq.Add(1)
	}
	return h
}

var deterministic = proto.MarshalOptions{Deterministic: true}

// seal signs b under its kind's own domain (R30, §4.4), or carries it
// unsigned while the result key is unavailable (R31); wrap builds the
// reply message of that kind.
func seal[B proto.Message](s *Service, b B, sign func(*resultkey.Key, B) (*wardenv1.SignedDocument, error),
	wrap func(*wardenv1.SignedDocument, []byte) proto.Message) ([]byte, error) {
	var doc *wardenv1.SignedDocument
	var raw []byte
	var err error
	if s.st.Key != nil {
		doc, err = sign(s.st.Key, b)
	} else {
		raw, err = deterministic.Marshal(b)
	}
	if err != nil {
		return nil, err
	}
	return deterministic.Marshal(wrap(doc, raw))
}

func (s *Service) statusReply(b *wardenv1.ExecutorStatusBody) ([]byte, error) {
	return seal(s, b, (*resultkey.Key).SignStatus, func(d *wardenv1.SignedDocument, r []byte) proto.Message {
		return &wardenv1.StatusReply{Signed: d, UnsignedBody: r}
	})
}

func (s *Service) trustReply(b *wardenv1.TrustInstallResultBody) ([]byte, error) {
	return seal(s, b, (*resultkey.Key).SignTrustResult, func(d *wardenv1.SignedDocument, r []byte) proto.Message {
		return &wardenv1.TrustInstallReply{Signed: d, UnsignedBody: r}
	})
}
