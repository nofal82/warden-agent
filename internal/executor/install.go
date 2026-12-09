package executor

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/ipcserver"
	"github.com/nofal82/warden-agent/internal/trustdoc"
	"github.com/nofal82/warden-agent/internal/truststate"
)

// seqStepLimit is MAX_SEQUENCE_STEP (signing-and-updates R7a).
const seqStepLimit = 1 << 20

const (
	outInstalled = wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_INSTALLED
	outNoChange  = wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_NO_CHANGE
	outInvalid   = wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_MANIFEST_INVALID
	outRollback  = wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_MANIFEST_ROLLBACK
	outConflict  = wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_SEQUENCE_CONFLICT
)

// installManifest is INSTALL_MANIFEST (R19, action-envelope §4.6): checks
// D5, D6, D7 in that order under the R20 mutex, writes the trust state and
// then the manifest, and answers with the installed table after the change.
func (s *Service) installManifest(peer ipcserver.Peer, raw []byte) *wardenv1.TrustInstallResultBody {
	received := s.now().UnixMilli()
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.snap.Load()
	res, docSeq, next := s.decideManifest(t, raw)
	if res == outInstalled && !s.commit(t, next, raw) {
		res = outInvalid
	}
	if res == outConflict {
		sum := sha256.Sum256(raw)
		slog.Warn("SEQUENCE_CONFLICT: a different manifest with the installed sequence", "sha256", sum[:], "sequence", *docSeq)
	}
	return s.trustBody(peer, raw, uint32(len(raw)), received, res, docSeq) // #nosec G115 -- len ≤ 32,768 (R12)
}

// decideManifest returns the result, the document sequence when the body
// decoded, and for INSTALLED the trust state to record (nil when only the
// manifest file must be completed, R34b).
func (s *Service) decideManifest(t *trust, raw []byte) (wardenv1.TrustInstallResult, *uint64, *wardenv1.TrustStateFile) {
	if t.file == nil || t.catalog == nil || s.serverID == "" {
		return outInvalid, nil, nil // D5 while the trust state is unavailable
	}
	m, err := trustdoc.VerifyManifest(raw, trustdoc.ManifestConfig{Keyset: t.keyset, Catalog: t.catalog, ServerID: s.serverID, Now: s.now})
	if err != nil {
		var rej *trustdoc.Rejection
		if errors.As(err, &rej) {
			return outInvalid, rej.DocumentSequence, nil
		}
		return outInvalid, nil, nil
	}
	body, ts, rec := m.Body, t.file, t.file.GetManifest()
	seq := body.GetSequence()
	if rec.GetSequenceState() == wardenv1.SequenceState_SEQUENCE_STATE_RECORDED {
		switch {
		case seq < rec.GetSequence() || seq-rec.GetSequence() > seqStepLimit:
			return outRollback, &seq, nil
		case seq == rec.GetSequence() && rec.GetHashState() == wardenv1.HashState_HASH_STATE_UNKNOWN:
			return outRollback, &seq, nil // after a repair: not newer, no alert (D6)
		case seq == rec.GetSequence() && !hashIs(m.Hash, rec):
			return outConflict, &seq, nil
		case seq == rec.GetSequence() && t.manifest != nil:
			return outNoChange, &seq, nil
		case seq == rec.GetSequence():
			return outInstalled, &seq, nil // byte-identical: complete the install (R34b)
		}
	}
	next := proto.Clone(ts).(*wardenv1.TrustStateFile)
	if ts.GetRecoveryState() == wardenv1.RecoveryState_RECOVERY_STATE_PENDING {
		// R37: only the approved post-recovery manifest clears the flag.
		if !bytes.Equal(body.GetPostRecovery(), ts.GetRecoveryId()) || body.GetIssuedAt() <= ts.GetRecoveryTime()-trustdoc.MaxSkew {
			return outRollback, &seq, nil
		}
		next.RecoveryState = wardenv1.RecoveryState_RECOVERY_STATE_CLEARED
		next.FloorState = wardenv1.FloorState_FLOOR_STATE_FLOOR_RECORDED
		next.RecoveryFloor = max(ts.GetRecoveryTime(), body.GetIssuedAt())
	}
	next.Manifest = &wardenv1.TrustRecord{SequenceState: wardenv1.SequenceState_SEQUENCE_STATE_RECORDED, Sequence: seq,
		HashState: wardenv1.HashState_HASH_STATE_KNOWN, Hash: m.Hash[:]}
	s.unfreeze(next, body)
	return outInstalled, &seq, next
}

// unfreeze is R43 (b): a named frozen playbook is cleared when the
// manifest's issue time is later than its frozen_at.
func (s *Service) unfreeze(ts *wardenv1.TrustStateFile, body *wardenv1.ManifestBody) {
	now := s.now().Unix()
	var kept []*wardenv1.FrozenPlaybook
	unfrozen := map[string]int64{}
	for _, u := range ts.GetUnfrozen() {
		unfrozen[u.GetPlaybookId()] = u.GetUnfrozenAt()
	}
	for _, f := range ts.GetFrozen() {
		if slices.Contains(body.GetUnfreeze(), f.GetPlaybookId()) && body.GetIssuedAt() > f.GetFrozenAt() {
			unfrozen[f.GetPlaybookId()] = now
			continue
		}
		kept = append(kept, f)
	}
	ts.Frozen, ts.Unfrozen = kept, nil
	for _, id := range slices.Sorted(maps.Keys(unfrozen)) {
		ts.Unfrozen = append(ts.Unfrozen, &wardenv1.UnfrozenPlaybook{PlaybookId: id, UnfrozenAt: unfrozen[id]})
	}
}

// commit writes the trust state (when it changes) and then the manifest,
// each atomically, so a crash between them leaves a hash mismatch, which
// R34a treats as not installed. A failure fails closed until a reload.
func (s *Service) commit(t *trust, next *wardenv1.TrustStateFile, raw []byte) bool {
	if next != nil && !s.writeTrust(t, next) {
		return false
	}
	if err := s.p.WriteFile(s.paths.Manifest, raw, 0o600); err != nil {
		s.failClosed(t, err)
		return false
	}
	s.snap.Store(s.load())
	return true
}

// writeTrust writes the trust state atomically. A refused or failed write
// fails closed until a reload. A refusal for size (a 65th frozen or
// unfrozen entry, or over MAX_TRUST_STATE_BYTES; OQ30) is also a WARN that
// names the whole unfrozen list, so root can see what to repair.
func (s *Service) writeTrust(t *trust, next *wardenv1.TrustStateFile) bool {
	b, err := truststate.MarshalTrustState(next)
	if err == nil {
		err = s.p.WriteFile(s.paths.TrustState, b, 0o600)
	} else if len(next.GetFrozen()) > truststate.MaxListEntries || len(next.GetUnfrozen()) > truststate.MaxListEntries || proto.Size(next) > truststate.MaxTrustStateBytes {
		ids := make([]string, 0, len(next.GetUnfrozen()))
		for _, u := range next.GetUnfrozen() {
			ids = append(ids, u.GetPlaybookId())
		}
		slog.Warn("trust-state write refused for size; trust state needs repair by root",
			"frozen", len(next.GetFrozen()), "unfrozen_count", len(ids), "unfrozen", strings.Join(ids, ","))
	}
	if err != nil {
		s.failClosed(t, err)
		return false
	}
	return true
}

func (s *Service) failClosed(t *trust, err error) {
	slog.Error("trust-state write failed; failing closed until reload", "err", err)
	s.snap.Store(&trust{state: wardenv1.TrustState_TRUST_STATE_NEEDS_REPAIR, rootFP: t.rootFP, caHashes: t.caHashes, caOK: t.caOK})
}

// trustBody builds the §4.6.2 body; raw nil means the document was not read.
func (s *Service) trustBody(peer ipcserver.Peer, raw []byte, length uint32, received int64, res wardenv1.TrustInstallResult, docSeq *uint64) *wardenv1.TrustInstallResultBody {
	h := s.header(peer)
	b := &wardenv1.TrustInstallResultBody{FormatVersion: 1, ServerId: h.serverID, Kind: wardenv1.TrustKind_TRUST_KIND_MANIFEST,
		ReceivedLength: &length, Result: res, DocumentSequence: docSeq, Installed: s.snap.Load().installed(),
		ReceivedAt: received, SignedAt: s.now().UnixMilli(), ResultSequence: h.seq, BootId: h.bootID}
	if raw != nil {
		sum := sha256.Sum256(raw)
		b.DocumentSha256 = sum[:]
	}
	return b
}
