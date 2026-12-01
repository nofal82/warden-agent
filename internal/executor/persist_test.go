//go:build wardentest

package executor

// Store persistence across an executor restart, pruning at start and
// before an envelope, and the store fields of STATUS (issue #77;
// action-envelope §4.5 check 24, §4.4.5, §4.4.7; executor-ipc §4.7).

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/ipcserver"
	"github.com/nofal82/warden-agent/internal/executor/store"
)

// TestStoreSurvivesRestart: an envelope accepted by one executor process
// is REPLAYED by the next one over the same store; the primitive ran once.
func TestStoreSurvivesRestart(t *testing.T) {
	ef := newExecFix(t)
	s1 := ef.start(fakeNow-10, nil)
	raw := ef.seal(ef.srRestart())
	if o := ef.exec(s1, raw); o.body.GetOutcome() != outExecuted {
		t.Fatalf("first send rejected %v", o.body.GetRejectionCode())
	}
	s1.Close()
	s2 := ef.service() // a new process: the manifest is already installed on disk
	defer s2.Close()
	wantRejected(t, ef.exec(s2, raw), rcReplayed)
	if ef.runs() != 1 {
		t.Fatalf("primitive ran %d times across a restart, want 1", ef.runs())
	}
}

// prunableWatermark moves the watermark and the clock past the R25 time
// of every record created at fakeNow.
func (ef *execFix) prunableWatermark() {
	later := int64(fakeNow + 600 + store.MaxLifetime + store.MaxSkew + store.RetentionMargin + 10)
	b, err := store.Encode(&wardenv1.Watermark{FormatVersion: 1, WatermarkState: wardenv1.WatermarkState_WATERMARK_STATE_ADVANCED,
		CreatedAt: later, EnvelopeCounter: 99})
	if err != nil {
		ef.t.Fatal(err)
	}
	writeMode(ef.t, ef.wmPath(), b, 0o600)
	ef.set(later)
}

// TestPruneAtStartAndBeforeEnvelope: §4.4.7 runs when the store is opened
// and, at most hourly, before an envelope's checks.
func TestPruneAtStartAndBeforeEnvelope(t *testing.T) {
	t.Run("at start", func(t *testing.T) {
		ef := newExecFix(t)
		s1 := ef.start(fakeNow-10, nil)
		ef.accept(s1, ef.srRestart())
		s1.Close()
		ef.prunableWatermark()
		s2 := ef.service()
		defer s2.Close()
		if n := ef.names(ef.byAction()); len(n) != 0 {
			t.Fatalf("by-action after start-up prune: %v", n)
		}
	})
	t.Run("before an envelope, after PRUNE_INTERVAL", func(t *testing.T) {
		ef := newExecFix(t)
		s := ef.start(fakeNow-10, nil)
		defer s.Close()
		ef.accept(s, ef.srRestart())
		ef.prunableWatermark()
		ef.exec(s, []byte{0xff}) // any EXECUTE; it is rejected, the prune runs first
		if n := ef.names(ef.byAction()); len(n) != 0 || len(ef.names(ef.byKey())) != 0 {
			t.Fatalf("records left after the hourly prune: %v", n)
		}
	})
}

// TestStatusStoreFields: STATUS reports the record count, unreadable
// records and the highest envelope counter, and a stray entry is the
// STORE_UNREADABLE_RECORDS condition (§4.4.5), never a healthy store.
func TestStatusStoreFields(t *testing.T) {
	ef := newExecFix(t)
	s1 := ef.start(fakeNow-10, nil)
	b := ef.srRestart()
	ef.accept(s1, b)
	st := s1.status(ipcserver.PeerRoot, nil)
	if st.GetStoreRecords() != 1 || st.GetStoreUnreadableRecords() != 0 || st.GetHighestEnvelopeCounter() != b.GetEnvelopeCounter() {
		t.Fatalf("store fields %d %d %d", st.GetStoreRecords(), st.GetStoreUnreadableRecords(), st.GetHighestEnvelopeCounter())
	}
	if slices.Contains(st.GetConditions(), wardenv1.HealthCondition_HEALTH_CONDITION_STORE_UNAVAILABLE) {
		t.Fatal("STORE_UNAVAILABLE with a working store")
	}
	s1.Close()
	if err := os.WriteFile(filepath.Join(ef.byAction(), "stray"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := ef.service()
	defer s2.Close()
	st = s2.status(ipcserver.PeerRoot, nil)
	if st.GetStoreUnreadableRecords() != 1 || st.GetStoreRecords() != 2 ||
		!slices.Contains(st.GetConditions(), wardenv1.HealthCondition_HEALTH_CONDITION_STORE_UNREADABLE_RECORDS) {
		t.Fatalf("stray entry: records %d unreadable %d conditions %v", st.GetStoreRecords(), st.GetStoreUnreadableRecords(), st.GetConditions())
	}
}

// TestFreezeSurvivesFailedWriteAndReload (security review HIGH): the R42
// trust-state write fails, a reload re-reads the old file without the
// freeze, and the playbook is still PLAYBOOK_FROZEN for read and act,
// because check 26 also reads the failures from the store.
func TestFreezeSurvivesFailedWriteAndReload(t *testing.T) {
	ef := newExecFix(t)
	s := ef.start(fakeNow-10, nil)
	defer s.Close()
	ef.clean.set(psFailed, ecIO, false)
	ef.send(s, ef.dcClean())
	ef.send(s, ef.dcClean())
	// A directory at the temp name makes the next trust-state write fail.
	tmp := ef.paths.TrustState + ".tmp"
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	ef.send(s, ef.dcClean()) // third failure: the freeze write fails
	if got := frozenIDs(ef.readTrust()); len(got) != 0 {
		t.Fatalf("freeze written despite the failure: %v", got)
	}
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	s.Reload() // the old file, without the freeze, is AVAILABLE again
	runs := ef.runs()
	wantRejected(t, ef.send(s, ef.dcClean()), rcFrozen)
	wantRejected(t, ef.send(s, ef.dcCheck()), rcFrozen)
	if ef.runs() != runs {
		t.Fatal("a primitive ran for a playbook whose freeze was not written")
	}
}
