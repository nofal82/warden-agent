package rootfile

// WriteFile and Lock (action-envelope §4.4a, R34a; issue #76).

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestWriteFileExactModeAndLeftoverTmp: the result has exactly the mode
// asked for under any umask, and a leftover temp entry (here a symlink
// to a file outside) is removed, never followed.
func TestWriteFileExactModeAndLeftoverTmp(t *testing.T) {
	p, top := testPolicy(t)
	outside := filepath.Join(t.TempDir(), "victim")
	mustWrite(t, outside, []byte("FAKE-UNCHANGED"), 0o600)
	path := filepath.Join(top, "trust-state")
	if err := os.Symlink(outside, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	old := syscall.Umask(0o277) // would create 0400; the result must still be 0600
	defer syscall.Umask(old)
	if err := p.WriteFile(path, []byte("new"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if b, err := p.ReadFile(path, 0o600, 1, 16); err != nil || string(b) != "new" {
		t.Fatalf("read back %q, %v", b, err)
	}
	if b, err := os.ReadFile(filepath.Clean(outside)); err != nil || !bytes.Equal(b, []byte("FAKE-UNCHANGED")) {
		t.Fatalf("symlinked temp entry was followed: %q, %v", b, err)
	}
	if _, err := os.Lstat(path + ".tmp"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("temp entry left behind: %v", err)
	}
}

// TestWriteFileFailureLeavesTarget: a temp entry that cannot be removed
// (a non-empty directory) refuses the write and leaves the file unchanged.
func TestWriteFileFailureLeavesTarget(t *testing.T) {
	p, top := testPolicy(t)
	path := filepath.Join(top, "trust-state")
	mustWrite(t, path, []byte("old"), 0o600)
	mustMkdir(t, path+".tmp", 0o700)
	mustWrite(t, filepath.Join(path+".tmp", "x"), []byte("x"), 0o600)
	if err := p.WriteFile(path, []byte("new"), 0o600); err == nil {
		t.Fatal("WriteFile succeeded over an unremovable temp entry")
	}
	if b, err := os.ReadFile(filepath.Clean(path)); err != nil || string(b) != "old" {
		t.Fatalf("target changed to %q, %v", b, err)
	}
}

// TestLockRefusals: only a root-owned 0600 regular file with one link is
// locked; a missing file is fs.ErrNotExist and a held lock ErrLockHeld.
func TestLockRefusals(t *testing.T) {
	cases := map[string]func(t *testing.T, path string){
		"mode 0644": func(t *testing.T, path string) { mustWrite(t, path, nil, 0o644) },
		"symlink": func(t *testing.T, path string) {
			target := filepath.Join(filepath.Dir(path), "real")
			mustWrite(t, target, nil, 0o600)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		},
		"hard link": func(t *testing.T, path string) {
			mustWrite(t, path, nil, 0o600)
			if err := os.Link(path, path+".2"); err != nil {
				t.Fatal(err)
			}
		},
		"directory": func(t *testing.T, path string) { mustMkdir(t, path, 0o700) },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			p, top := testPolicy(t)
			path := filepath.Join(top, "trust-state.lock")
			setup(t, path)
			if f, err := p.Lock(path); err == nil {
				_ = f.Close()
				t.Fatal("locked an unsafe lock file")
			}
		})
	}
	t.Run("missing and held", func(t *testing.T) {
		p, top := testPolicy(t)
		path := filepath.Join(top, "trust-state.lock")
		if _, err := p.Lock(path); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("missing lock: %v, want fs.ErrNotExist", err)
		}
		mustWrite(t, path, nil, 0o600)
		f, err := p.Lock(path)
		if err != nil {
			t.Fatalf("Lock: %v", err)
		}
		defer func() { _ = f.Close() }()
		if g, err := p.Lock(path); !errors.Is(err, ErrLockHeld) {
			if g != nil {
				_ = g.Close()
			}
			t.Fatalf("second Lock: %v, want ErrLockHeld", err)
		}
	})
}
