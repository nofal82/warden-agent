package executor

import (
	"slices"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/ipcserver"
)

type cond = wardenv1.HealthCondition

// status assembles the §4.7 body from the published snapshot without
// waiting on the R20 mutex (R21). challenge is the request payload: 32
// bytes or none (R35).
func (s *Service) status(peer ipcserver.Peer, challenge []byte) *wardenv1.ExecutorStatusBody {
	t, h := s.snap.Load(), s.header(peer)
	b := &wardenv1.ExecutorStatusBody{FormatVersion: 1, ServerId: h.serverID, Challenge: challenge,
		ExecutorTime: s.now().UnixMilli(), BinaryVersion: BinaryVersion, TrustState: t.state,
		Installed: t.installed(), ControlplaneCaSha256: t.caHashes, RootKeyFingerprint: t.rootFP,
		Busy: s.slot.Load(), StartedAt: s.started, ResultSequence: h.seq, BootId: h.bootID}
	// M2: feature_level (field 21) is absent, read as least capable (R23);
	// no database playbook exists, so fields 22–24 and 28 stay empty (R24).
	if s.st.Key != nil {
		b.ResultPublicKey = s.st.Key.Public()
	}
	if f := t.file; f != nil {
		if t.keyset != nil {
			b.KeysetSignedBytes = t.keysetRaw
		}
		if f.GetRecoveryState() == wardenv1.RecoveryState_RECOVERY_STATE_PENDING {
			b.RecoveryPending, b.RecoveryId, b.RecoveryTime = true, f.GetRecoveryId(), f.GetRecoveryTime()
		}
		if f.GetFloorState() == wardenv1.FloorState_FLOOR_STATE_FLOOR_RECORDED {
			b.RecoveryFloor = proto.Int64(f.GetRecoveryFloor())
		}
		b.Frozen = f.GetFrozen() // the snapshot is never modified, so sharing is safe
	}
	if v := s.stats.Load(); v != nil && v.ok {
		b.StoreRecords, b.StoreUnreadableRecords, b.HighestEnvelopeCounter = uint32(v.records), uint32(v.unread), v.counter // #nosec G115 -- file counts of two directories, far below 2^32
	}
	b.Conditions = s.conditions(t)
	b.Healthy = s.healthy(t)
	return b
}

// conditions are the §4.9 health conditions, sorted and distinct.
func (s *Service) conditions(t *trust) []cond {
	out := slices.Clone(s.st.Health) // RESULT_KEY_MISSING_OR_INVALID, AGENT_UID_INVALID
	add := func(ok bool, c cond) {
		if ok {
			out = append(out, c)
		}
	}
	add(t.state == wardenv1.TrustState_TRUST_STATE_RECOVERY_IN_PROGRESS, wardenv1.HealthCondition_HEALTH_CONDITION_RECOVERY_IN_PROGRESS)
	add(t.state == wardenv1.TrustState_TRUST_STATE_LOCK_FILE_MISSING, wardenv1.HealthCondition_HEALTH_CONDITION_LOCK_FILE_MISSING)
	add(t.state == wardenv1.TrustState_TRUST_STATE_NEEDS_REPAIR, wardenv1.HealthCondition_HEALTH_CONDITION_TRUST_STATE_NEEDS_REPAIR)
	add(s.serverID == "", wardenv1.HealthCondition_HEALTH_CONDITION_SERVER_IDENTITY_MISSING)
	if f := t.file; f != nil {
		manifestMismatch := f.GetManifest().GetHashState() == wardenv1.HashState_HASH_STATE_KNOWN && t.manifest == nil
		add(t.keyset == nil || t.catalog == nil || manifestMismatch, wardenv1.HealthCondition_HEALTH_CONDITION_DOCUMENT_HASH_MISMATCH)
		add(f.GetRecoveryState() == wardenv1.RecoveryState_RECOVERY_STATE_PENDING, wardenv1.HealthCondition_HEALTH_CONDITION_RECOVERY_PENDING)
	}
	v := s.stats.Load()
	ok := v != nil && v.ok
	add(!ok, wardenv1.HealthCondition_HEALTH_CONDITION_STORE_UNAVAILABLE)
	add(ok && v.records >= maxRecords, wardenv1.HealthCondition_HEALTH_CONDITION_STORE_FULL)
	add(ok && v.unread > 0, wardenv1.HealthCondition_HEALTH_CONDITION_STORE_UNREADABLE_RECORDS)
	add(!t.caOK, wardenv1.HealthCondition_HEALTH_CONDITION_CONTROLPLANE_CA_FILE_UNREADABLE)
	// No database-conditions file exists in M2, so no instance is ever
	// shown as clean (R24).
	add(true, wardenv1.HealthCondition_HEALTH_CONDITION_DB_CONDITIONS_FILE_UNREADABLE)
	slices.Sort(out)
	return slices.Compact(out)
}

func (s *Service) storeOK() bool { v := s.stats.Load(); return v != nil && v.ok }

// healthy is R25 exactly: the set that `confirm` reads.
func (s *Service) healthy(t *trust) bool {
	return t.state == wardenv1.TrustState_TRUST_STATE_AVAILABLE && s.serverID != "" &&
		t.keyset != nil && t.catalog != nil && s.storeOK() && s.st.Key != nil && t.caOK
}
