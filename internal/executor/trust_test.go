//go:build wardentest

package executor

// Trust-state file parser and fail-closed load (issue #76;
// action-envelope §4.4a, R34a; AC35).

import (
	"bytes"
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// installerTS is the installer's file (§4.4a "The installer's file").
func installerTS() *wardenv1.TrustStateFile {
	return &wardenv1.TrustStateFile{
		FormatVersion: 1,
		Keyset:        known(1, h32(0x11)),
		Catalog:       known(1, h32(0x22)),
		Manifest:      noneAccepted(),
		RecoveryState: recNone,
		FloorState:    floorNone,
	}
}

const recTime = fakeNow - 3600

func recoveryID() []byte { return bytes.Repeat([]byte{0x5e}, 24) }

// clearedTS is a recovered server: flag cleared, floor recorded, a frozen
// playbook that is also in unfrozen (frozen again after an unfreeze).
func clearedTS() *wardenv1.TrustStateFile {
	return &wardenv1.TrustStateFile{
		FormatVersion: 1,
		Keyset:        known(4, h32(0x11)),
		Catalog:       known(9, h32(0x22)),
		Manifest:      known(7, h32(0x33)),
		RecoveryState: recCleared,
		RecoveryId:    recoveryID(),
		RecoveryTime:  recTime,
		FloorState:    floorRec,
		RecoveryFloor: recTime + 30,
		Frozen: []*wardenv1.FrozenPlaybook{
			{PlaybookId: "disk-cleanup", FrozenAt: fakeNow - 50},
			{PlaybookId: "service-recover", FrozenAt: fakeNow - 40},
		},
		Unfrozen: []*wardenv1.UnfrozenPlaybook{
			{PlaybookId: "disk-cleanup", UnfrozenAt: fakeNow - 100},
		},
	}
}

func pendingTS() *wardenv1.TrustStateFile {
	ts := clearedTS()
	ts.RecoveryState, ts.FloorState, ts.RecoveryFloor = recPending, floorNone, 0
	return ts
}

func mutTS(base func() *wardenv1.TrustStateFile, f func(*wardenv1.TrustStateFile)) func(testing.TB) []byte {
	return func(tb testing.TB) []byte {
		ts := base()
		f(ts)
		return detMarshal(tb, ts)
	}
}

// padTo appends one unknown bytes field so the encoding is exactly n bytes.
func padTo(tb testing.TB, b []byte, n int) []byte {
	tb.Helper()
	for k := 0; k <= n; k++ {
		out := protowire.AppendBytes(protowire.AppendTag(bytes.Clone(b), 100, protowire.BytesType), make([]byte, k))
		if len(out) == n {
			return out
		}
		if len(out) > n {
			break
		}
	}
	tb.Fatalf("cannot pad to %d", n)
	return nil
}

func manyFrozen(n int) []*wardenv1.FrozenPlaybook {
	out := make([]*wardenv1.FrozenPlaybook, n)
	for i := range out {
		out[i] = &wardenv1.FrozenPlaybook{PlaybookId: fmt.Sprintf("pb-%03d", i), FrozenAt: fakeNow - 1}
	}
	return out
}

// trustStateRefusals are the §4.4a rules, one broken per row.
func trustStateRefusals() []struct {
	name  string
	bytes func(testing.TB) []byte
} {
	return []struct {
		name  string
		bytes func(testing.TB) []byte
	}{
		{"16385 bytes", func(tb testing.TB) []byte { return padTo(tb, detMarshal(tb, installerTS()), 16385) }},
		{"unknown field", func(tb testing.TB) []byte {
			return protowire.AppendVarint(protowire.AppendTag(detMarshal(tb, installerTS()), 99, protowire.VarintType), 1)
		}},
		{"format_version 2", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) { ts.FormatVersion = 2 })},
		{"keyset NONE_ACCEPTED", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) { ts.Keyset = noneAccepted() })},
		{"manifest NONE_ACCEPTED+KNOWN", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) {
			ts.Manifest = &wardenv1.TrustRecord{SequenceState: seqNone, HashState: hashKnown, Hash: h32(0x33)}
		})},
		{"manifest RECORDED+UNKNOWN without PENDING", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) { ts.Manifest = repaired(9) })},
		{"manifest NONE_ACCEPTED with CLEARED", mutTS(clearedTS, func(ts *wardenv1.TrustStateFile) { ts.Manifest = noneAccepted() })},
		{"FLOOR_RECORDED without CLEARED", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) {
			ts.FloorState, ts.RecoveryFloor = floorRec, recTime
		})},
		{"floor below recovery_time", mutTS(clearedTS, func(ts *wardenv1.TrustStateFile) { ts.RecoveryFloor = recTime - 1 })},
		{"recovery_id 23 bytes", mutTS(pendingTS, func(ts *wardenv1.TrustStateFile) { ts.RecoveryId = ts.RecoveryId[:23] })},
		{"recovery fields with NO_RECOVERY", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) {
			ts.RecoveryId, ts.RecoveryTime = recoveryID(), recTime
		})},
		{"unknown enum value", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) { ts.RecoveryState = wardenv1.RecoveryState(4) })},
		{"65 frozen entries", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) { ts.Frozen = manyFrozen(65) })},
		{"duplicate playbook_id in unfrozen", mutTS(clearedTS, func(ts *wardenv1.TrustStateFile) {
			ts.Unfrozen = append(ts.Unfrozen, &wardenv1.UnfrozenPlaybook{PlaybookId: "disk-cleanup", UnfrozenAt: fakeNow - 90})
		})},
	}
}

func TestParseTrustStateValid(t *testing.T) {
	for name, ts := range map[string]*wardenv1.TrustStateFile{
		"installer":                 installerTS(),
		"cleared with floor, lists": clearedTS(),
		"64 frozen":                 func() *wardenv1.TrustStateFile { s := installerTS(); s.Frozen = manyFrozen(64); return s }(),
	} {
		t.Run(name, func(t *testing.T) {
			in := detMarshal(t, ts)
			got, err := ParseTrustState(in)
			if err != nil {
				t.Fatalf("ParseTrustState: %v", err)
			}
			if !proto.Equal(got, ts) {
				t.Fatal("parsed state differs from the encoded one")
			}
			out, err := MarshalTrustState(got)
			if err != nil {
				t.Fatalf("MarshalTrustState: %v", err)
			}
			if !bytes.Equal(out, in) {
				t.Fatal("MarshalTrustState does not round-trip to the same bytes")
			}
		})
	}
}

func TestParseTrustStateRefusals(t *testing.T) {
	for _, tc := range trustStateRefusals() {
		t.Run(tc.name, func(t *testing.T) {
			ts, err := ParseTrustState(tc.bytes(t))
			if err == nil || ts != nil {
				t.Fatalf("accepted (ts=%v err=%v)", ts != nil, err)
			}
		})
	}
}

// A writer never writes a file the executor would refuse (§4.4a).
func TestMarshalTrustStateRefusesInvalid(t *testing.T) {
	for name, ts := range map[string]*wardenv1.TrustStateFile{
		"format_version 2": func() *wardenv1.TrustStateFile { s := installerTS(); s.FormatVersion = 2; return s }(),
	} {
		t.Run(name, func(t *testing.T) {
			if b, err := MarshalTrustState(ts); err == nil || b != nil {
				t.Fatalf("marshalled an invalid state (%d bytes, err %v)", len(b), err)
			}
		})
	}
}

// FuzzParseTrustState (AC35): never panics; anything accepted is at most
// MAX_TRUST_STATE_BYTES and re-marshals to exactly the input, so no second
// encoding of a state is accepted.
func FuzzParseTrustState(f *testing.F) {
	f.Add(detMarshal(f, installerTS()))
	f.Add(detMarshal(f, clearedTS()))
	f.Add(detMarshal(f, pendingTS()))
	for _, tc := range trustStateRefusals() {
		f.Add(tc.bytes(f))
	}
	f.Add([]byte{})
	f.Add([]byte{0x08, 0x81, 0x00}) // non-minimal varint for format_version 1
	f.Fuzz(func(t *testing.T, in []byte) {
		ts, err := ParseTrustState(in)
		if err != nil {
			if ts != nil {
				t.Fatal("state returned with an error")
			}
			return
		}
		if len(in) > 16384 || MaxTrustStateBytes != 16384 {
			t.Fatalf("accepted %d bytes", len(in))
		}
		out, err := MarshalTrustState(ts)
		if err != nil {
			t.Fatalf("accepted state does not marshal: %v", err)
		}
		if !bytes.Equal(out, in) {
			t.Fatal("accepted input is not the canonical encoding of its state")
		}
	})
}

// --- fail closed on load (R34a) ---

func TestLoadFailsClosed(t *testing.T) {
	cases := []struct {
		name  string
		setup func(fx *trustFix)
		state wardenv1.TrustState // UNSPECIFIED: not asserted
		cond  wardenv1.HealthCondition
	}{
		{"trust-state missing", func(fx *trustFix) { rm(fx.t, fx.paths.TrustState) }, tsRepair, hcNeedsRepair},
		{"trust-state mode 0644", func(fx *trustFix) { chmod(fx.t, fx.paths.TrustState, 0o644) }, tsRepair, hcNeedsRepair},
		{"trust-state symlink", func(fx *trustFix) {
			real := fx.paths.TrustState + ".real"
			if err := os.Rename(fx.paths.TrustState, real); err != nil {
				fx.t.Fatal(err)
			}
			if err := os.Symlink(real, fx.paths.TrustState); err != nil {
				fx.t.Fatal(err)
			}
		}, tsRepair, hcNeedsRepair},
		// §4.4a: link count 1 (a hard link is another name root did not write).
		{"trust-state hard link", func(fx *trustFix) {
			if err := os.Link(fx.paths.TrustState, fx.paths.TrustState+".bak"); err != nil {
				fx.t.Fatal(err)
			}
		}, tsRepair, hcNeedsRepair},
		{"lock file missing", func(fx *trustFix) { rm(fx.t, fx.paths.TrustLock) }, tsLockGone, hcLockMissing},
		{"keyset bytes changed", func(fx *trustFix) {
			writeMode(fx.t, fx.paths.Keyset, fx.sealKeyset(fx.keysetBody(2)), 0o600)
		}, tsAvailable, hcHashMismatch},
		{"server-id uppercase", func(fx *trustFix) {
			writeMode(fx.t, fx.paths.ServerID, bytes.ToUpper([]byte(serverA)), 0o600)
		}, 0, hcNoServerID},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newTrustFix(t)
			tc.setup(fx)
			before := fx.snapshot()
			s := fx.service()
			st := fx.status(s)
			if tc.state != 0 && st.GetTrustState() != tc.state {
				t.Fatalf("trust_state %v, want %v", st.GetTrustState(), tc.state)
			}
			if !hasCond(st.GetConditions(), tc.cond) {
				t.Fatalf("conditions %v lack %v", st.GetConditions(), tc.cond)
			}
			wantSortedDistinct(t, st.GetConditions())
			if st.GetHealthy() {
				t.Fatal("healthy with a failed load")
			}
			if st.GetTrustState() != tsAvailable && len(st.GetInstalled()) != 0 {
				t.Fatalf("installed present (%d rows) while trust state %v", len(st.GetInstalled()), st.GetTrustState())
			}
			switch tc.cond {
			case hcNoServerID:
				if st.GetServerId() != "" {
					t.Fatalf("server_id %q present with an invalid server-id file", st.GetServerId())
				}
			case hcHashMismatch:
				if r := row(st.GetInstalled(), wardenv1.TrustKind_TRUST_KIND_KEYSET); r == nil || r.GetInstalledMatches() {
					t.Fatal("changed keyset reported as matching its record")
				}
				if len(st.GetKeysetSignedBytes()) != 0 {
					t.Fatal("keyset_signed_bytes sent for a keyset that does not match its record")
				}
			}
			r := fx.install(s, fx.manifest(1, fakeNow-10, nil))
			if r.GetResult() != resInvalid {
				t.Fatalf("INSTALL_MANIFEST %v, want MANIFEST_INVALID", r.GetResult())
			}
			if tc.cond == hcNoServerID && r.GetServerId() != "" {
				t.Fatal("trust result carries a server_id from an invalid file")
			}
			if st.GetTrustState() != tsAvailable && len(r.GetInstalled()) != 0 {
				t.Fatal("trust result carries installed while trust state unavailable")
			}
			fx.wantUnchanged(before)
		})
	}
}

// R34a: a lock held elsewhere is RECOVERY_IN_PROGRESS (taking precedence
// over a broken file); once released, Reload takes it and re-reads.
func TestLoadLockHeldElsewhere(t *testing.T) {
	fx := newTrustFix(t)
	f, err := os.OpenFile(fx.paths.TrustLock, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	chmod(t, fx.paths.TrustState, 0o644) // also broken: the lock message wins
	before := fx.snapshot()
	s := fx.service()
	if !s.LockPending() {
		t.Fatal("LockPending false while the lock is held elsewhere")
	}
	st := fx.status(s)
	if st.GetTrustState() != tsRecovery || !hasCond(st.GetConditions(), hcRecovery) {
		t.Fatalf("trust_state %v conditions %v, want RECOVERY_IN_PROGRESS", st.GetTrustState(), st.GetConditions())
	}
	if len(st.GetInstalled()) != 0 || st.GetHealthy() {
		t.Fatal("installed or healthy while the lock is not held")
	}
	if r := fx.install(s, fx.manifest(1, fakeNow-10, nil)); r.GetResult() != resInvalid {
		t.Fatalf("INSTALL_MANIFEST %v without the lock", r.GetResult())
	}
	fx.wantUnchanged(before)

	chmod(t, fx.paths.TrustState, 0o600)
	if err := unix.Flock(int(f.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	s.Reload()
	if s.LockPending() {
		t.Fatal("LockPending after Reload took the free lock")
	}
	if st := fx.status(s); st.GetTrustState() != tsAvailable || len(st.GetInstalled()) != 3 {
		t.Fatalf("after Reload: trust_state %v, %d installed rows", st.GetTrustState(), len(st.GetInstalled()))
	}
	// The executor now holds the lock: a second taker is refused.
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
		t.Fatal("lock not held by the service after Reload")
	}
}

func rm(t *testing.T, p string) {
	t.Helper()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
}

func chmod(t *testing.T, p string, m os.FileMode) {
	t.Helper()
	if err := os.Chmod(p, m); err != nil {
		t.Fatal(err)
	}
}
