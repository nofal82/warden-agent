//go:build wardentest && storeseams

package store

// Fault injection through the two in-package seams the brief for #77 names:
//
//	var renameNoReplace func(olddirfd int, old string, newdirfd int, new string) error
//	var syncFile func(*os.File) error
//
// They do not exist in the skeleton, so this file carries the extra
// `storeseams` constraint to keep the package compiling. The implementation
// PR declares both seams and deletes "&& storeseams" above, so these tests
// run under `make test` from then on (action-envelope §4.4.3: EINVAL and
// ENOSYS from RENAME_NOREPLACE are STORE_UNAVAILABLE with no plain-rename
// fallback; an fsync error removes the temp file and nothing else).

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"testing"
)

func TestRecordRenameAndSyncFaults(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EINVAL, syscall.ENOSYS, syscall.EIO, syscall.ENOSPC} {
		t.Run("renameNoReplace "+errno.Error(), func(t *testing.T) {
			old := renameNoReplace
			t.Cleanup(func() { renameNoReplace = old })
			calls := 0
			renameNoReplace = func(int, string, int, string) error { calls++; return errno }
			l := newLayout(t)
			s := l.open()
			a, k := recs(1, "disk-cleanup", fakeNow+300, fakeNow)
			if err := s.Record(aid(1), ikey(1), a, k, advancedWM(fakeNow, 1)); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("Record: %v, want ErrUnavailable", err)
			}
			if calls == 0 {
				t.Fatal("new records are not moved into place with renameNoReplace")
			}
			if _, err := os.Lstat(l.actPath(aid(1))); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("record appeared at its final name: a plain rename or link fallback was used")
			}
			if _, err := os.Lstat(l.keyPath(ikey(1))); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("by-key written after the by-action write failed")
			}
			noTmp(t, l.byAction, l.byKey, l.env)
			if string(readBytes(t, l.wm)) != "\x08\x01\x10\x01" {
				t.Fatal("watermark changed")
			}
		})
	}

	t.Run("renameNoReplace EEXIST is ErrExists", func(t *testing.T) {
		old := renameNoReplace
		t.Cleanup(func() { renameNoReplace = old })
		renameNoReplace = func(int, string, int, string) error { return syscall.EEXIST }
		l := newLayout(t)
		s := l.open()
		a, k := recs(1, "disk-cleanup", fakeNow+300, fakeNow)
		if err := s.Record(aid(1), ikey(1), a, k, advancedWM(fakeNow, 1)); !errors.Is(err, ErrExists) {
			t.Fatalf("Record: %v, want ErrExists", err)
		}
		noTmp(t, l.byAction, l.byKey, l.env)
	})

	// failOn makes the n-th syncFile call fail, so each fsync in the write
	// sequence (temp file, directory, for by-action, by-key and watermark)
	// is hit in turn.
	for n := 1; n <= 6; n++ {
		t.Run(fmt.Sprintf("syncFile error at call %d", n), func(t *testing.T) {
			old := syncFile
			t.Cleanup(func() { syncFile = old })
			calls := 0
			syncFile = func(f *os.File) error {
				calls++
				if calls == n {
					return syscall.EIO
				}
				return old(f)
			}
			l := newLayout(t)
			s := l.open()
			a, k := recs(1, "disk-cleanup", fakeNow+300, fakeNow)
			err := s.Record(aid(1), ikey(1), a, k, advancedWM(fakeNow, 1))
			if calls < n {
				t.Skipf("Record made only %d fsync calls", calls)
			}
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("Record with fsync failure %d: %v, want ErrUnavailable", n, err)
			}
			noTmp(t, l.byAction, l.byKey, l.env)
			if n == 1 {
				if _, err := os.Lstat(l.actPath(aid(1))); !errors.Is(err, fs.ErrNotExist) {
					t.Fatal("by-action reached its final name although its fsync failed")
				}
			}
		})
	}

	t.Run("Finish syncFile error leaves STARTED", func(t *testing.T) {
		l := newLayout(t)
		s := l.open()
		a, k := recs(1, "disk-cleanup", fakeNow+300, fakeNow)
		mustRecord(t, s, 1, a, k, advancedWM(fakeNow, 1))
		old := syncFile
		t.Cleanup(func() { syncFile = old })
		syncFile = func(*os.File) error { return syscall.EIO }
		if err := s.Finish(aid(1), ikey(1), stSucceeded, psSucceeded, 0); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Finish: %v, want ErrUnavailable", err)
		}
		syncFile = old
		if r, _, err := s.Action(aid(1)); err != nil || r.GetState() != stStarted {
			t.Fatalf("by-action %v %v, want STARTED", r, err)
		}
		noTmp(t, l.byAction, l.byKey)
	})
}
