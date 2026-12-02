package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/envelope"
	"github.com/nofal82/warden-agent/internal/executor/ipcserver"
	"github.com/nofal82/warden-agent/internal/executor/primitives"
	"github.com/nofal82/warden-agent/internal/executorstore"
	"github.com/nofal82/warden-agent/internal/trustdoc"
)

// maxRecords is R26's MAX_RECORDS, a variable only so a test can reach it.
var maxRecords = store.MaxRecords

const (
	rateWindow     = 3600  // seconds, R41
	freezeFailures = 3     // R42
	maxResultBytes = 32768 // typed-action-catalog MAX_RESULT_BYTES
	// noServerID stands in while the server-ID file is invalid, so checks
	// 1–10 still run in order; an envelope that passes them is then
	// rejected WRONG_HOST whatever it targets (check 11).
	noServerID = "00000000-0000-4000-8000-000000000000"
)

type code = wardenv1.EnvelopeRejectionCode

// verdict is what checks 1–28 decided for one envelope.
type verdict struct {
	code     code // UNSPECIFIED: accepted and recorded
	bodySHA  []byte
	actionID string
	stored   *wardenv1.ExecutorResultBody // fields 13–15 and 20 only
	v        *envelope.Verified
	prim     primitives.Primitive
	class    wardenv1.PrimitiveClass
	scope    primitives.Scope
}

func reject(c code) verdict { return verdict{code: c} }

// execute is EXECUTE (R18): the raw payload goes to the verifier unchanged.
// Checks 3–28 and the STARTED record run under the R20 mutex; the
// primitive runs outside it; the state update and the freeze under it.
func (s *Service) execute(ctx context.Context, peer ipcserver.Peer, raw []byte) ([]byte, error) {
	sum := sha256.Sum256(raw)
	b := &wardenv1.ExecutorResultBody{EnvelopeSha256: sum[:], ReceivedLength: uint32(len(raw)), ReceivedAt: s.now().UnixMilli()} // #nosec G115 -- len ≤ MAX_ENVELOPE_BYTES (R12)
	vd := s.admit(raw)
	b.BodySha256, b.ActionId = vd.bodySHA, vd.actionID
	if vd.code != 0 {
		b.Outcome, b.RejectionCode = wardenv1.ExecutorOutcome_EXECUTOR_OUTCOME_REJECTED, vd.code
		if st := vd.stored; st != nil {
			b.StoredState, b.StoredPrimitiveStatus, b.StoredPrimitiveErrorCode, b.StoredActionId =
				st.StoredState, st.StoredPrimitiveStatus, st.StoredPrimitiveErrorCode, st.StoredActionId
		}
		return s.executeReply(peer, b, nil)
	}
	b.Outcome, b.StartedAt = wardenv1.ExecutorOutcome_EXECUTOR_OUTCOME_EXECUTED, s.now().UnixMilli()
	r := s.run(ctx, vd)
	b.FinishedAt = s.now().UnixMilli()
	b.PrimitiveStatus, b.PrimitiveErrorCode, b.ExitStatus, b.OutputTruncated = r.GetStatus(), r.GetErrorCode(), r.ExitStatus, r.GetOutputTruncated()
	s.finish(vd, r)
	keep := r.GetStatus() == wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED || r.GetStatus() == wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_NO_CHANGE ||
		r.GetErrorCode() == wardenv1.PrimitiveErrorCode_PRIMITIVE_ERROR_CODE_PARTIAL
	if !keep || proto.Size(r) > maxResultBytes {
		r = nil // §4.5: absent for TIMED_OUT and every other FAILED
	}
	return s.executeReply(peer, b, r)
}

// earlyExecute answers an EXECUTE refused before its payload is read
// (OVERSIZED: nothing read, so no hash; MALFORMED: length 0).
func (s *Service) earlyExecute(peer ipcserver.Peer, why ipcserver.Early, length uint32) ([]byte, error) {
	b := &wardenv1.ExecutorResultBody{ReceivedLength: length, ReceivedAt: s.now().UnixMilli(),
		Outcome: wardenv1.ExecutorOutcome_EXECUTOR_OUTCOME_REJECTED, RejectionCode: wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_OVERSIZED}
	if why == ipcserver.EarlyMalformed {
		sum := sha256.Sum256(nil)
		b.EnvelopeSha256, b.RejectionCode = sum[:], wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_MALFORMED
	}
	return s.executeReply(peer, b, nil)
}

func (s *Service) executeReply(peer ipcserver.Peer, b *wardenv1.ExecutorResultBody, r *wardenv1.PrimitiveResult) ([]byte, error) {
	if s.st.Key == nil {
		return nil, errors.New("result key unavailable") // ipcserver refuses EXECUTE first (R31)
	}
	h := s.header(peer)
	b.FormatVersion, b.ServerId, b.ResultSequence, b.BootId, b.SignedAt = 1, h.serverID, h.seq, h.bootID, s.now().UnixMilli()
	doc, err := s.st.Key.SignResult(b)
	if err != nil {
		return nil, err
	}
	return deterministic.Marshal(&wardenv1.ExecuteReply{SignedResult: doc, PrimitiveResult: r})
}

// admit runs checks 1–28 and records the action (R20, R23).
func (s *Service) admit(raw []byte) verdict {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneIfDue() // may write pending freezes, so before the snapshot is read
	t := s.snap.Load()
	sid := s.serverID
	if sid == "" {
		sid = noServerID
	}
	ver, err := envelope.NewVerifier(envelope.Config{Keys: t.envKeys, ServerID: sid, Now: s.now})
	if err != nil {
		return reject(wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_UNKNOWN_KEY) // unreachable: sid is valid
	}
	v, err := ver.Verify(raw)
	if rej := (*envelope.Rejection)(nil); errors.As(err, &rej) {
		c := wardenv1.EnvelopeRejectionCode(wardenv1.EnvelopeRejectionCode_value["ENVELOPE_REJECTION_CODE_"+string(rej.Code)])
		return verdict{code: c, bodySHA: rej.BodySHA256, actionID: rej.ActionID}
	} else if err != nil {
		return reject(wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_MALFORMED) // unreachable: Verify returns *Rejection only
	}
	vd := verdict{v: v, bodySHA: v.BodySHA256[:], actionID: v.Body.GetActionId()}
	if s.serverID == "" {
		vd.code = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_WRONG_HOST
		return vd
	}
	limit, c := s.checkDocs(t, &vd)
	if c == 0 {
		c = s.checkStore(t, &vd, limit)
	}
	vd.code = c
	return vd
}

// checkDocs is checks 12–21 against the installed catalog and manifest; it
// returns the effective act-class limit (R40).
func (s *Service) checkDocs(t *trust, vd *verdict) (uint32, code) {
	body, now := vd.v.Body, s.now().Unix()
	if t.catalog == nil || t.manifest == nil || t.file.GetRecoveryState() == wardenv1.RecoveryState_RECOVERY_STATE_PENDING || !t.manifestKeyValid(now) {
		return 0, wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_MANIFEST_REQUIRED
	}
	if t.file.GetFloorState() == wardenv1.FloorState_FLOOR_STATE_FLOOR_RECORDED && body.GetCreatedAt() < t.file.GetRecoveryFloor() {
		return 0, wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_CREATED_BEFORE_RECOVERY
	}
	id := body.GetPlaybookId()
	i := slices.IndexFunc(t.catalog.Body.GetEntries(), func(e *wardenv1.CatalogEntry) bool { return e.GetPlaybookId() == id })
	if i < 0 {
		return 0, wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_UNKNOWN_PLAYBOOK
	}
	entry := t.catalog.Body.GetEntries()[i]
	j := slices.IndexFunc(t.manifest.Body.GetPlaybooks(), func(p *wardenv1.EnabledPlaybook) bool { return p.GetPlaybookId() == id })
	if j < 0 {
		return 0, wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_PLAYBOOK_NOT_ENABLED
	}
	enabled := t.manifest.Body.GetPlaybooks()[j]
	if entry.GetVersion() != body.GetPlaybookVersion() {
		return 0, wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_PLAYBOOK_VERSION_MISMATCH
	}
	if !bytes.Equal(entry.GetDigest(), body.GetPlaybookDigest()) {
		return 0, wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_PLAYBOOK_DIGEST_MISMATCH
	}
	k := slices.IndexFunc(entry.GetSteps(), func(st *wardenv1.CatalogStep) bool { return st.GetStepId() == body.GetStepId() })
	if k < 0 {
		return 0, wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_STEP_NOT_IN_PLAYBOOK
	}
	p := primitives.Of(body.GetParams())
	if !slices.Contains(entry.GetSteps()[k].GetAllowedPrimitives(), p) {
		return 0, wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_PRIMITIVE_NOT_IN_STEP
	}
	prim, ok := s.prims[p]
	if !ok || prim.Validate(body.GetParams()) != nil {
		return 0, wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_PARAMETERS_INVALID
	}
	level := body.GetPolicyDecision().GetAutonomyLevel()
	if level > entry.GetAutonomyCeiling() || level > enabled.GetAutonomyCeiling() {
		return 0, wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_POLICY_DECISION_INVALID
	}
	vd.prim, vd.class = prim, prim.Class()
	vd.scope = primitives.Scope{Categories: entry.GetUnitCategories(), AdminListed: t.manifest.Body.GetAdminListedUnits()}
	limit, _ := t.catalog.MaxActStepsPerHour(id)
	if enabled.MaxActStepsPerHour != nil {
		limit = min(limit, enabled.GetMaxActStepsPerHour())
	}
	return limit, 0
}

// manifestKeyValid: the installed manifest's signing key is still a
// manifest-role key of the installed keyset and valid now (check 12, at
// use time, not only when the manifest was installed).
func (t *trust) manifestKeyValid(now int64) bool {
	return slices.ContainsFunc(t.keyset.ManifestKeys(), func(k trustdoc.SigningKey) bool {
		return sha256.Sum256(k.PublicKey) == t.manifest.KeyID && k.NotBefore <= now && now <= k.NotAfter
	})
}

// checkStore is checks 22–28, then the STARTED record (R23), under the
// R24 lock (the R20 mutex).
func (s *Service) checkStore(t *trust, vd *verdict, limit uint32) code {
	db, body, now := s.db, vd.v.Body, s.now().Unix()
	if db == nil {
		return wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_STORE_UNAVAILABLE
	}
	w, err := db.Watermark()
	switch {
	case err != nil:
		return wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_STORE_UNAVAILABLE
	case now < w.GetCreatedAt()-envelope.MaxSkew:
		return wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_CLOCK_ROLLBACK
	case w.GetCreatedAt() > body.GetExpiresAt()+envelope.MaxSkew:
		return wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_EXPIRED // check 23a
	}
	a, l, err := db.Action(vd.actionID)
	if err != nil {
		return wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_STORE_UNAVAILABLE
	} else if l != store.Absent {
		vd.stored = replayed(db, vd.actionID, a)
		return wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_REPLAYED
	}
	k, l, err := db.Key(body.GetIdempotencyKey())
	if err != nil {
		return wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_STORE_UNAVAILABLE
	} else if l != store.Absent {
		if k != nil { // nil when unreadable: no stored state (§4.4.5)
			vd.stored = &wardenv1.ExecutorResultBody{StoredState: k.GetState(), StoredPrimitiveStatus: k.GetPrimitiveStatus(),
				StoredPrimitiveErrorCode: k.GetPrimitiveErrorCode(), StoredActionId: proto.String(k.GetActionId())}
		}
		return wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_IDEMPOTENCY_KEY_REUSED
	}
	id := body.GetPlaybookId()
	if frozen(t.file, id) || failedRun(t.file, db, id) {
		return wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_PLAYBOOK_FROZEN
	}
	if vd.class == wardenv1.PrimitiveClass_PRIMITIVE_CLASS_ACT {
		n := 0
		for _, e := range db.History(id) {
			if e.Class == vd.class && now-e.RecordedAt < rateWindow {
				n++
			}
		}
		if n >= int(limit) {
			return wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_RATE_LIMITED
		}
	}
	if db.Count() >= maxRecords {
		return wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_STORE_FULL
	}
	return s.record(db, vd, w)
}

// replayed is the REPLAYED stored state: the ActionRecord's state, and the
// KeyRecord's result codes only when that record agrees (§4.4.6).
func replayed(db *store.Store, actionID string, a *wardenv1.ActionRecord) *wardenv1.ExecutorResultBody {
	if a == nil {
		return nil // unreadable: no stored state
	}
	out := &wardenv1.ExecutorResultBody{StoredState: a.GetState()}
	if k, l, err := db.KeyByHash(a.GetIdempotencyKeySha256()); err == nil && l == store.Found && k.GetActionId() == actionID && k.GetState() == a.GetState() {
		out.StoredPrimitiveStatus, out.StoredPrimitiveErrorCode = k.GetPrimitiveStatus(), k.GetPrimitiveErrorCode()
	}
	return out
}

func (s *Service) record(db *store.Store, vd *verdict, w *wardenv1.Watermark) code {
	body := vd.v.Body
	ks := sha256.Sum256([]byte(body.GetIdempotencyKey()))
	started := wardenv1.StoredState_STORED_STATE_STARTED
	a := &wardenv1.ActionRecord{FormatVersion: 1, IdempotencyKeySha256: ks[:], BodySha256: vd.bodySHA, ExpiresAt: body.GetExpiresAt(),
		State: started, PlaybookId: body.GetPlaybookId(), PrimitiveClass: vd.class, RecordedAt: s.now().Unix()}
	k := &wardenv1.KeyRecord{FormatVersion: 1, ActionId: vd.actionID, BodySha256: vd.bodySHA, ExpiresAt: body.GetExpiresAt(), State: started}
	nw := &wardenv1.Watermark{FormatVersion: 1, WatermarkState: wardenv1.WatermarkState_WATERMARK_STATE_ADVANCED,
		CreatedAt: max(w.GetCreatedAt(), body.GetCreatedAt()), EnvelopeCounter: max(w.GetEnvelopeCounter(), body.GetEnvelopeCounter())}
	err := db.Record(vd.actionID, body.GetIdempotencyKey(), a, k, nw)
	defer s.publishStore()
	switch {
	case errors.Is(err, store.ErrKeyExists):
		return wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_IDEMPOTENCY_KEY_REUSED
	case errors.Is(err, store.ErrExists):
		return wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_REPLAYED
	case err != nil:
		slog.Error("recording the action failed; nothing runs", "err", err)
		return wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_STORE_UNAVAILABLE
	}
	return 0
}

// run is the primitive with its own timeout, outside the R20 mutex. A
// primitive that returns no result or an undeclared status has failed.
func (s *Service) run(ctx context.Context, vd verdict) *wardenv1.PrimitiveResult {
	ctx, cancel := context.WithTimeout(ctx, vd.prim.Timeout())
	defer cancel()
	r := vd.prim.Run(ctx, vd.v.Body.GetParams(), vd.scope)
	if store.ResultFits(storedState(r.GetStatus()), r.GetStatus(), r.GetErrorCode()) {
		return r
	}
	return &wardenv1.PrimitiveResult{Status: wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_FAILED}
}

func storedState(st wardenv1.PrimitiveStatus) wardenv1.StoredState {
	if st == wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED || st == wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_NO_CHANGE {
		return wardenv1.StoredState_STORED_STATE_SUCCEEDED
	}
	return wardenv1.StoredState_STORED_STATE_FAILED
}

// finish updates both records (§4.4.6) and applies R42. A failure leaves
// the records STARTED: outcome unknown, never re-run.
func (s *Service) finish(vd verdict, r *wardenv1.PrimitiveResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.publishStore()
	state, body := storedState(r.GetStatus()), vd.v.Body
	if s.db == nil {
		slog.Error("store closed while the primitive ran; records stay STARTED")
		return
	}
	if err := s.db.Finish(vd.actionID, body.GetIdempotencyKey(), state, r.GetStatus(), r.GetErrorCode()); err != nil {
		slog.Error("state update failed; records stay STARTED (outcome unknown)", "err", err)
		return
	}
	if vd.class == wardenv1.PrimitiveClass_PRIMITIVE_CLASS_ACT && state == wardenv1.StoredState_STORED_STATE_FAILED {
		s.writeFreezes()
	}
}

func frozen(f *wardenv1.TrustStateFile, id string) bool {
	return slices.ContainsFunc(f.GetFrozen(), func(p *wardenv1.FrozenPlaybook) bool { return p.GetPlaybookId() == id })
}

// failedRun is the R42 condition read from the store: the last three
// finished act-class records after the playbook's unfrozen_at all failed.
// Check 26 applies it too, so a freeze whose trust-state write failed (or
// was refused for size) still rejects after a reload: no freeze is lost
// (§4.4a OQ30). A record in the same second as unfrozen_at is not counted.
func failedRun(f *wardenv1.TrustStateFile, db *store.Store, id string) bool {
	var since int64
	if i := slices.IndexFunc(f.GetUnfrozen(), func(u *wardenv1.UnfrozenPlaybook) bool { return u.GetPlaybookId() == id }); i >= 0 {
		since = f.GetUnfrozen()[i].GetUnfrozenAt()
	}
	var last []wardenv1.StoredState
	for _, e := range db.History(id) {
		if e.Class == wardenv1.PrimitiveClass_PRIMITIVE_CLASS_ACT && e.State != wardenv1.StoredState_STORED_STATE_STARTED && e.RecordedAt > since {
			last = append(last, e.State)
		}
	}
	return len(last) >= freezeFailures && !slices.Contains(last[len(last)-freezeFailures:], wardenv1.StoredState_STORED_STATE_SUCCEEDED)
}

// writeFreezes records every pending R42 freeze (the store meets the
// condition, the trust state does not list it) in one atomic trust-state
// write, frozen_at from the executor clock. It is false when a freeze is
// pending and was not written: the trust state is unavailable, or the
// write failed or was refused for size (then fail closed, §4.4a).
func (s *Service) writeFreezes() bool {
	t := s.snap.Load()
	if t.file == nil {
		slog.Error("trust state unavailable; pending freezes not written, check 26 still applies them from the store")
		return false
	}
	next := proto.Clone(t.file).(*wardenv1.TrustStateFile)
	for _, id := range s.db.Playbooks() {
		if !frozen(t.file, id) && failedRun(t.file, s.db, id) {
			next.Frozen = append(next.Frozen, &wardenv1.FrozenPlaybook{PlaybookId: id, FrozenAt: s.now().Unix()})
			slog.Warn("playbook frozen after three act-class failures in a row", "playbook_id", id)
		}
	}
	if len(next.Frozen) == len(t.file.GetFrozen()) {
		return true
	}
	slices.SortFunc(next.Frozen, func(a, b *wardenv1.FrozenPlaybook) int { return strings.Compare(a.GetPlaybookId(), b.GetPlaybookId()) })
	if !s.writeTrust(t, next) {
		return false
	}
	s.snap.Store(s.load())
	return true
}

// pruneIfDue runs §4.4.7 at start and at most once per PRUNE_INTERVAL,
// before an envelope's checks start, and only after every pending freeze
// is in the trust state, so a prune never removes the records a freeze
// rests on (Go reviewer round 5). A failed prune closes the store (fail
// closed) until the next reload.
func (s *Service) pruneIfDue() {
	now := s.now().Unix()
	if s.db == nil || now-s.pruned < store.PruneInterval {
		return
	}
	s.pruned = now
	if !s.writeFreezes() {
		slog.Error("pending freeze not written; prune skipped")
		return
	}
	if err := s.db.Prune(now); err != nil {
		slog.Error("store prune failed; store unavailable until reload", "err", err)
		s.db.Close()
		s.db = nil
	}
	s.publishStore()
}
