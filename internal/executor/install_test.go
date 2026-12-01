//go:build wardentest

package executor

// INSTALL_MANIFEST (issue #76; action-envelope §4.6 D5–D7, R34, R34a,
// R34b, R37, R43; executor-ipc R34, §4.6.2). Every refusal must leave the
// trust-state file and the manifest file byte-identical, with the same
// mtime, and create no temp file.

import (
	"bytes"
	"os"
	"testing"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/ipcserver"
)

func TestInstallFirstManifest(t *testing.T) {
	fx := newTrustFix(t)
	s := fx.service()
	// "None accepted": any sequence is accepted, even far from 1 (D6).
	raw := fx.manifest(1<<40, fakeNow-10, nil)
	r := fx.install(s, raw)
	if r.GetResult() != resInstalled {
		t.Fatalf("result %v, want INSTALLED", r.GetResult())
	}
	if r.DocumentSequence == nil || r.GetDocumentSequence() != 1<<40 {
		t.Fatalf("document_sequence %v", r.DocumentSequence)
	}
	if r.GetServerId() != serverA || r.GetResultSequence() != 1 {
		t.Fatalf("server_id %q result_sequence %d", r.GetServerId(), r.GetResultSequence())
	}
	wantInstalledTable(t, r.GetInstalled())
	m := row(r.GetInstalled(), wardenv1.TrustKind_TRUST_KIND_MANIFEST)
	if m.GetSequenceState() != seqRecorded || m.GetSequence() != 1<<40 || m.GetHashState() != hashKnown ||
		!bytes.Equal(m.GetHash(), fx.manifestHash(raw)) || !m.GetInstalledMatches() {
		t.Fatalf("installed manifest row %v", m)
	}

	// Files: trust-state re-parses with the new record, the rest unchanged;
	// the manifest file holds exactly the payload, mode 0600; no temp left.
	ts := fx.readTrust()
	want := fx.installerState()
	want.Manifest = known(1<<40, fx.manifestHash(raw))
	if !proto.Equal(ts, want) {
		t.Fatalf("trust-state after install:\n%v\nwant\n%v", ts, want)
	}
	got, err := os.ReadFile(fx.paths.Manifest)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("manifest file: err %v, equal %v", err, bytes.Equal(got, raw))
	}
	for p, mode := range map[string]os.FileMode{fx.paths.Manifest: 0o600, fx.paths.TrustState: 0o600} {
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode() != mode {
			t.Fatalf("%s: mode %v err %v, want regular %v", p, fi.Mode(), err, mode)
		}
	}
	if _, err := os.Lstat(fx.paths.TrustState + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("trust-state.tmp left behind")
	}

	// Byte-identical re-send: NO_CHANGE, nothing written.
	before := fx.snapshot()
	if r := fx.install(s, raw); r.GetResult() != resNoChange {
		t.Fatalf("re-send %v, want NO_CHANGE", r.GetResult())
	}
	fx.wantUnchanged(before)

	// A fresh service reads back what was written.
	s.Close()
	st := fx.status(fx.service())
	if st.GetTrustState() != tsAvailable || !row(st.GetInstalled(), wardenv1.TrustKind_TRUST_KIND_MANIFEST).GetInstalledMatches() {
		t.Fatalf("after restart: %v %v", st.GetTrustState(), st.GetInstalled())
	}
}

func TestInstallRefusals(t *testing.T) {
	type tc struct {
		name    string
		base    uint64 // 0: no base manifest
		deliver func(fx *trustFix) []byte
		want    wardenv1.TrustInstallResult
		docSeq  *uint64 // nil: document_sequence must be absent
	}
	u := func(v uint64) *uint64 { return &v }
	cases := []tc{
		{"lower sequence", 5, func(fx *trustFix) []byte { return fx.manifest(4, fakeNow-10, nil) }, resRollback, u(4)},
		{"highest + 2^20 + 1", 1, func(fx *trustFix) []byte { return fx.manifest(1+maxSequenceStep+1, fakeNow-10, nil) }, resRollback, u(1 + maxSequenceStep + 1)},
		{"same sequence, different bytes", 1, func(fx *trustFix) []byte { return fx.manifest(1, fakeNow-11, nil) }, resConflict, u(1)},
		{"wrong server", 0, func(fx *trustFix) []byte {
			return fx.manifest(1, fakeNow-10, func(b *wardenv1.ManifestBody) { b.ServerId = serverB })
		}, resInvalid, u(1)},
		{"playbook not in catalog", 0, func(fx *trustFix) []byte {
			return fx.manifest(1, fakeNow-10, func(b *wardenv1.ManifestBody) {
				b.Playbooks = append(b.Playbooks, &wardenv1.EnabledPlaybook{PlaybookId: "zz-not-in-catalog", AutonomyCeiling: wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L1})
			})
		}, resInvalid, u(1)},
		// A stolen envelope key cannot sign a manifest (D5).
		{"signed by an envelope-role key", 0, func(fx *trustFix) []byte {
			return sealManifestWith(fx.t, fx.env, manifestBody(1, fakeNow-10))
		}, resInvalid, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fx := newTrustFix(t)
			s := fx.service()
			if c.base != 0 {
				fx.mustInstall(s, fx.manifest(c.base, fakeNow-10, nil))
			}
			before := fx.snapshot()
			r := fx.install(s, c.deliver(fx))
			if r.GetResult() != c.want {
				t.Fatalf("result %v, want %v", r.GetResult(), c.want)
			}
			switch {
			case c.docSeq == nil && r.DocumentSequence != nil:
				t.Fatalf("document_sequence %d present without a verified signature", r.GetDocumentSequence())
			case c.docSeq != nil && (r.DocumentSequence == nil || *r.DocumentSequence != *c.docSeq):
				t.Fatalf("document_sequence %v, want %d", r.DocumentSequence, *c.docSeq)
			}
			wantInstalledTable(t, r.GetInstalled())
			fx.wantUnchanged(before)
		})
	}
}

// D6: highest + MAX_SEQUENCE_STEP is still accepted.
func TestInstallMaxStepAccepted(t *testing.T) {
	fx := newTrustFix(t)
	s := fx.service()
	fx.mustInstall(s, fx.manifest(1, fakeNow-10, nil))
	raw := fx.manifest(1+maxSequenceStep, fakeNow-5, nil)
	if r := fx.install(s, raw); r.GetResult() != resInstalled {
		t.Fatalf("highest + 2^20: %v, want INSTALLED", r.GetResult())
	}
	if got := fx.readTrust().GetManifest(); got.GetSequence() != 1+maxSequenceStep {
		t.Fatalf("recorded sequence %d", got.GetSequence())
	}
}

// executor-ipc R12, R34: a length out of range is answered before the
// payload is read, with the length and without a hash or sequence.
func TestInstallEarlyLength(t *testing.T) {
	for _, n := range []uint32{0, 32769} {
		fx := newTrustFix(t)
		s := fx.service()
		before := fx.snapshot()
		out, err := s.Early(ipcserver.PeerAgent, ipcserver.TypeInstallManifest, ipcserver.EarlyDocInvalid, n)
		if err != nil {
			t.Fatalf("Early(%d): %v", n, err)
		}
		r := fx.decodeTrust(fx.st, out)
		if r.GetResult() != resInvalid {
			t.Fatalf("length %d: %v, want MANIFEST_INVALID", n, r.GetResult())
		}
		if r.ReceivedLength == nil || r.GetReceivedLength() != n {
			t.Fatalf("length %d: received_length %v", n, r.ReceivedLength)
		}
		if len(r.GetDocumentSha256()) != 0 || r.DocumentSequence != nil {
			t.Fatalf("length %d: document_sha256 or document_sequence present for an unread payload", n)
		}
		fx.wantUnchanged(before)
	}
}

// pendingFix is a server after a recovery (R37): manifest 7 installed and
// recorded, recovery pending with recoveryID() at recTime.
func pendingFix(t *testing.T) (*trustFix, []byte) {
	fx := newTrustFix(t)
	raw7 := fx.manifest(7, recTime-3600, nil)
	writeMode(t, fx.paths.Manifest, raw7, 0o600)
	ts := fx.installerState()
	ts.Manifest = known(7, fx.manifestHash(raw7))
	ts.RecoveryState, ts.RecoveryId, ts.RecoveryTime = recPending, recoveryID(), recTime
	fx.writeTrust(ts)
	return fx, raw7
}

func withMarker(id []byte) func(*wardenv1.ManifestBody) {
	return func(b *wardenv1.ManifestBody) { b.PostRecovery = id }
}

func TestInstallRecoveryPending(t *testing.T) {
	for _, c := range []struct {
		name   string
		marker []byte
		issued int64
	}{
		{"no marker", nil, fakeNow - 10},
		{"issued_at = recovery_time - 60", recoveryID(), recTime - 60},
	} {
		t.Run(c.name, func(t *testing.T) {
			fx, _ := pendingFix(t)
			s := fx.service()
			before := fx.snapshot()
			if r := fx.install(s, fx.manifest(8, c.issued, withMarker(c.marker))); r.GetResult() != resRollback {
				t.Fatalf("result %v, want MANIFEST_ROLLBACK", r.GetResult())
			}
			fx.wantUnchanged(before)
			if st := fx.status(s); !st.GetRecoveryPending() || !bytes.Equal(st.GetRecoveryId(), recoveryID()) {
				t.Fatal("recovery flag cleared by a refused manifest")
			}
		})
	}
	t.Run("issued_at = recovery_time - 59 clears the flag", func(t *testing.T) {
		fx, _ := pendingFix(t)
		s := fx.service()
		issued := recTime - 59
		raw := fx.manifest(8, issued, withMarker(recoveryID()))
		if r := fx.install(s, raw); r.GetResult() != resInstalled {
			t.Fatalf("result %v, want INSTALLED", r.GetResult())
		}
		ts := fx.readTrust()
		if ts.GetRecoveryState() != recCleared || ts.GetFloorState() != floorRec ||
			ts.GetRecoveryFloor() != max(recTime, issued) ||
			!bytes.Equal(ts.GetRecoveryId(), recoveryID()) || ts.GetRecoveryTime() != recTime {
			t.Fatalf("recovery after clearing: %v", ts)
		}
		if !proto.Equal(ts.GetManifest(), known(8, fx.manifestHash(raw))) {
			t.Fatalf("manifest record %v", ts.GetManifest())
		}
		st := fx.status(s)
		if st.GetRecoveryPending() || st.RecoveryFloor == nil || st.GetRecoveryFloor() != recTime {
			t.Fatalf("status recovery_pending %v floor %v", st.GetRecoveryPending(), st.RecoveryFloor)
		}
	})
}

// R34a, D6: after a repair the root-supplied sequence is not newer, even
// with a matching marker; no SEQUENCE_CONFLICT because the hash is unknown.
func TestInstallAfterRepairSameSequence(t *testing.T) {
	fx := newTrustFix(t)
	ts := fx.installerState()
	ts.Manifest = repaired(9)
	ts.RecoveryState, ts.RecoveryId, ts.RecoveryTime = recPending, recoveryID(), recTime
	fx.writeTrust(ts)
	s := fx.service()
	before := fx.snapshot()
	r := fx.install(s, fx.manifest(9, fakeNow-10, withMarker(recoveryID())))
	if r.GetResult() != resRollback {
		t.Fatalf("result %v, want MANIFEST_ROLLBACK", r.GetResult())
	}
	fx.wantUnchanged(before)
}

// R43 (b): an unfreeze entry clears a freeze only when issued_at is later
// than frozen_at; equal does not clear.
func TestInstallUnfreeze(t *testing.T) {
	fx := newTrustFix(t)
	issued := fakeNow - 10
	ts := fx.installerState()
	ts.Frozen = []*wardenv1.FrozenPlaybook{
		{PlaybookId: "disk-cleanup", FrozenAt: issued - 1},
		{PlaybookId: "service-recover", FrozenAt: issued},
	}
	ts.Unfrozen = []*wardenv1.UnfrozenPlaybook{{PlaybookId: "disk-cleanup", UnfrozenAt: issued - 500}}
	fx.writeTrust(ts)
	s := fx.service()
	raw := fx.manifest(1, issued, func(b *wardenv1.ManifestBody) {
		b.Unfreeze = []string{"disk-cleanup", "not-frozen-pb", "service-recover"}
	})
	if r := fx.install(s, raw); r.GetResult() != resInstalled {
		t.Fatalf("result %v, want INSTALLED", r.GetResult())
	}
	got := fx.readTrust()
	wantFrozen := []*wardenv1.FrozenPlaybook{{PlaybookId: "service-recover", FrozenAt: issued}}
	wantUnfrozen := []*wardenv1.UnfrozenPlaybook{{PlaybookId: "disk-cleanup", UnfrozenAt: fakeNow}}
	if !proto.Equal(&wardenv1.TrustStateFile{Frozen: got.GetFrozen(), Unfrozen: got.GetUnfrozen()},
		&wardenv1.TrustStateFile{Frozen: wantFrozen, Unfrozen: wantUnfrozen}) {
		t.Fatalf("frozen %v unfrozen %v", got.GetFrozen(), got.GetUnfrozen())
	}
	st := fx.status(s)
	if len(st.GetFrozen()) != 1 || st.GetFrozen()[0].GetPlaybookId() != "service-recover" {
		t.Fatalf("status frozen %v", st.GetFrozen())
	}
}
