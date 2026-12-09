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

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

const recTime = fakeNow - 3600

func recoveryID() []byte { return bytes.Repeat([]byte{0x5e}, 24) }

func manyFrozen(n int) []*wardenv1.FrozenPlaybook {
	out := make([]*wardenv1.FrozenPlaybook, n)
	for i := range out {
		out[i] = &wardenv1.FrozenPlaybook{PlaybookId: fmt.Sprintf("pb-%03d", i), FrozenAt: fakeNow - 1}
	}
	return out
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
