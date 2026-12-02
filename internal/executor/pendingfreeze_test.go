//go:build wardentest

package executor

// Pending freezes are written before any prune (issue #78; action-envelope
// §4.4.7 "Pending freezes first", §4.5 check 26, OQ40), and the R6a scope
// reaches the primitive (typed-action-catalog R6a). Written before the
// implementation. No key or secret appears here.

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executorstore"
)

// ageRecords moves every record's expires_at and recorded_at back far
// enough that R25 holds at fakeNow for both the clock and the watermark
// (created_at of the last accepted envelope), without leaving the window
// in which the fixture's keys are valid.
func (ef *execFix) ageRecords() {
	ef.t.Helper()
	const back = 100_000 // > MAX_LIFETIME + MAX_SKEW + RETENTION_MARGIN + 300
	for _, n := range ef.names(ef.byAction()) {
		p := filepath.Join(ef.byAction(), n)
		r, err := store.DecodeActionRecord(ef.file(p))
		if err != nil {
			ef.t.Fatal(err)
		}
		r.ExpiresAt -= back
		r.RecordedAt -= back
		ef.rewrite(p, r)
	}
	for _, n := range ef.names(ef.byKey()) {
		p := filepath.Join(ef.byKey(), n)
		r, err := store.DecodeKeyRecord(ef.file(p))
		if err != nil {
			ef.t.Fatal(err)
		}
		r.ExpiresAt -= back
		ef.rewrite(p, r)
	}
}

func (ef *execFix) rewrite(p string, m proto.Message) {
	ef.t.Helper()
	b, err := store.Encode(m)
	if err != nil {
		ef.t.Fatal(err)
	}
	writeMode(ef.t, p, b, 0o600)
}

// threeFailures sends three failing disk-cleanup act steps; the third
// (the R42 freeze) finds its trust-state write failing because a
// directory sits at the temp name. It returns that directory.
func (ef *execFix) threeFailures(s *Service, code wardenv1.PrimitiveErrorCode) string {
	ef.t.Helper()
	ef.clean.set(psFailed, code, false)
	ef.accept(s, ef.dcClean())
	ef.accept(s, ef.dcClean())
	tmp := ef.paths.TrustState + ".tmp"
	if err := os.Mkdir(tmp, 0o700); err != nil {
		ef.t.Fatal(err)
	}
	ef.accept(s, ef.dcClean())
	if slices.Contains(frozenIDs(ef.readTrust()), "disk-cleanup") {
		ef.t.Fatal("freeze written although its write was made to fail")
	}
	return tmp
}

func (ef *execFix) wantRecords(n int, when string) {
	ef.t.Helper()
	if got := len(ef.names(ef.byAction())); got != n {
		ef.t.Fatalf("%s: %d by-action records, want %d (a prune removed the records a freeze rests on?)", when, got, n)
	}
}

// (a) The pending freeze's write fails at start and at the hourly prune:
// neither prune runs, and the playbook stays frozen.
func TestPendingFreezeWriteFailsNoPrune(t *testing.T) {
	ef := newExecFix(t)
	s1 := ef.start(fakeNow-10, nil)
	tmp := ef.threeFailures(s1, ecIO)
	s1.Close()
	ef.ageRecords()

	s2 := ef.service() // start: pending freeze write fails, so no prune
	defer s2.Close()
	ef.wantRecords(3, "after start")
	runs := ef.runs()
	if o := ef.send(s2, ef.dcCheck()); o.body.GetOutcome() != outRejected {
		t.Fatal("envelope executed while the executor is fail-closed")
	}
	ef.set(fakeNow + store.PruneInterval + 1)
	ef.exec(s2, []byte{0xff}) // the hourly prune is due; the write fails again
	ef.wantRecords(3, "after the hourly prune")

	ef.set(fakeNow + 5) // back inside the keys' validity
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	s2.Reload()
	wantRejected(t, ef.send(s2, ef.dcCheck()), rcFrozen)
	if ef.runs() != runs {
		t.Fatal("a primitive ran for a frozen playbook")
	}
}

// (b) The pending freeze would be the 65th frozen entry: the write is
// refused, the prune does not run, and the playbook stays frozen.
func TestPendingFreezeListFullNoPrune(t *testing.T) {
	ef := newExecFix(t)
	ts := ef.installerState()
	for i := range 64 {
		ts.Frozen = append(ts.Frozen, &wardenv1.FrozenPlaybook{PlaybookId: fmt.Sprintf("pb-%02d", i), FrozenAt: fakeNow - 100})
	}
	ef.writeTrust(ts)
	s1 := ef.start(fakeNow-10, nil)
	ef.clean.set(psFailed, ecIO, false)
	for range 3 {
		ef.accept(s1, ef.dcClean())
	}
	if got := frozenIDs(ef.readTrust()); len(got) != 64 || slices.Contains(got, "disk-cleanup") {
		t.Fatalf("frozen list %v, want the 64 others only", got)
	}
	s1.Close()
	ef.ageRecords()

	s2 := ef.service()
	defer s2.Close()
	ef.wantRecords(3, "after start")
	s2.Reload()
	wantRejected(t, ef.send(s2, ef.dcCheck()), rcFrozen)
	ef.wantRecords(3, "after the envelope")
}

// (c) The pending freeze is written at start, then the records are
// pruned; check 26 now rejects from the trust state's frozen list. The
// failures carry no error code, as a refused target does (OQ40 interim):
// they count toward the freeze like any FAILED act step.
func TestPendingFreezeWrittenThenPruned(t *testing.T) {
	ef := newExecFix(t)
	s1 := ef.start(fakeNow-10, nil)
	tmp := ef.threeFailures(s1, 0)
	s1.Close()
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	ef.ageRecords()

	s2 := ef.service()
	defer s2.Close()
	if got := frozenIDs(ef.readTrust()); !slices.Contains(got, "disk-cleanup") {
		t.Fatalf("frozen list %v: pending freeze not written at start", got)
	}
	ef.wantRecords(0, "after start")
	wantRejected(t, ef.send(s2, ef.dcCheck()), rcFrozen)
	wantRejected(t, ef.send(s2, ef.dcClean()), rcFrozen)
}

// TestRunGetsScope: Run receives the catalog entry's unit_categories and
// the manifest's admin_listed_units (R6a), which it needs to refuse a
// target that does not qualify.
func TestRunGetsScope(t *testing.T) {
	ef := newExecFix(t)
	s := ef.start(fakeNow-10, func(b *wardenv1.ManifestBody) { b.AdminListedUnits = []string{"myapp.service"} })
	defer s.Close()
	ef.accept(s, ef.srRestart())
	sc := ef.restart.lastScope()
	if !slices.Equal(sc.Categories, []wardenv1.UnitCategory{wardenv1.UnitCategory_UNIT_CATEGORY_WEB}) ||
		!slices.Equal(sc.AdminListed, []string{"myapp.service"}) {
		t.Fatalf("Run scope %+v, want WEB and [myapp.service]", sc)
	}
}
