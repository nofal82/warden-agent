//go:build wardentest

package store

// Attack tests for the executor store's files and directories
// (action-envelope §4.4.2–§4.4.7, R22–R27; issue #77). Every test builds the
// installer's layout under a temporary top with rootfile.ForTest.

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/rootfile"
)

func ownUID() uint32 {
	u := os.Getuid()
	if u < 0 || u > math.MaxUint32 {
		panic("uid out of range")
	}
	return uint32(u)
}

// retention is MAX_LIFETIME + MAX_SKEW + RETENTION_MARGIN (R25), written
// out so a wrong constant cannot make the test agree.
const retention = 600 + 60 + 86400

type layout struct {
	t                         *testing.T
	top, env, byAction, byKey string
	wm                        string
	p                         rootfile.Policy
}

func mkdir(t *testing.T, p string, mode fs.FileMode) {
	t.Helper()
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, p string, b []byte, mode fs.FileMode) {
	t.Helper()
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

// newLayout is the installer's store: envelopes/, by-action/, by-key/ 0700
// and the INITIAL watermark 0600, under var/lib/warden-executor 0700.
func newLayout(t *testing.T) *layout {
	t.Helper()
	top := t.TempDir()
	if err := os.Chmod(top, 0o700); err != nil { // #nosec G302 -- a test directory, not a store file
		t.Fatal(err)
	}
	mkdir(t, filepath.Join(top, "var"), 0o755)
	mkdir(t, filepath.Join(top, "var", "lib"), 0o755)
	lib := filepath.Join(top, "var", "lib", "warden-executor")
	mkdir(t, lib, 0o700)
	l := &layout{t: t, top: top, env: filepath.Join(lib, "envelopes"), p: rootfile.ForTest(ownUID(), top)}
	l.byAction, l.byKey, l.wm = filepath.Join(l.env, "by-action"), filepath.Join(l.env, "by-key"), filepath.Join(l.env, "watermark")
	mkdir(t, l.env, 0o700)
	mkdir(t, l.byAction, 0o700)
	mkdir(t, l.byKey, 0o700)
	write(t, l.wm, []byte{0x08, 0x01, 0x10, 0x01}, 0o600)
	return l
}

func (l *layout) open() *Store {
	l.t.Helper()
	s, err := Open(l.p, l.env)
	if err != nil || s == nil {
		l.t.Fatalf("Open: %v", err)
	}
	l.t.Cleanup(s.Close)
	return s
}

func (l *layout) actPath(aid string) string { return filepath.Join(l.byAction, shaHex(aid)) }
func (l *layout) keyPath(k string) string   { return filepath.Join(l.byKey, shaHex(k)) }

func (l *layout) putAction(aid string, r *wardenv1.ActionRecord) {
	write(l.t, l.actPath(aid), det(l.t, r), 0o600)
}
func (l *layout) putKey(k string, r *wardenv1.KeyRecord) {
	write(l.t, l.keyPath(k), det(l.t, r), 0o600)
}

func readBytes(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func noTmp(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		for _, n := range entries(t, d) {
			if strings.HasSuffix(n, ".tmp") {
				t.Fatalf("temp file %s left in %s", n, d)
			}
		}
	}
}

func wantRecordFile(t *testing.T, p string) {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 || fi.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
		t.Fatalf("%s: mode %v, want regular 0600", p, fi.Mode())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		n := uint64(0)
		if ok {
			n = uint64(st.Nlink)
		}
		t.Fatalf("%s: link count %d, want 1", p, n)
	}
}

func notRoot(t *testing.T) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("permission-denied injection needs a non-root test user")
	}
}

// restoreMode puts a directory back so t.TempDir can clean up.
func restoreMode(t *testing.T, p string) {
	t.Cleanup(func() { _ = os.Chmod(p, 0o700) }) // #nosec G302 -- restores the test directory
}

func aid(n int) string  { return fmt.Sprintf("01920f3e-7c4a-7b2d-8e5f-%012x", n) }
func ikey(n int) string { return fmt.Sprintf("wf-%04d:step:1", n) }

// recs returns a matching ActionRecord / KeyRecord pair for action n.
func recs(n int, pb string, expires, recorded int64) (*wardenv1.ActionRecord, *wardenv1.KeyRecord) {
	a := validAction()
	a.IdempotencyKeySha256 = sha([]byte(ikey(n)))
	a.ExpiresAt, a.RecordedAt, a.PlaybookId = expires, recorded, pb
	k := validKey()
	k.ActionId, k.ExpiresAt, k.BodySha256 = aid(n), expires, a.BodySha256
	return a, k
}

func sha(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func mustRecord(t *testing.T, s *Store, n int, a *wardenv1.ActionRecord, k *wardenv1.KeyRecord, w *wardenv1.Watermark) {
	t.Helper()
	if err := s.Record(aid(n), ikey(n), a, k, w); err != nil {
		t.Fatalf("Record %d: %v", n, err)
	}
}

func TestOpen(t *testing.T) {
	t.Run("installer layout", func(t *testing.T) {
		l := newLayout(t)
		s := l.open()
		if s.Count() != 0 || s.Unreadable() != 0 {
			t.Fatalf("fresh store: count %d unreadable %d", s.Count(), s.Unreadable())
		}
		w, err := s.Watermark()
		if err != nil || !proto.Equal(w, initialWM()) {
			t.Fatalf("watermark %v err %v, want INITIAL", w, err)
		}
	})

	type dir int
	const (
		dEnv dir = iota
		dAct
		dKey
	)
	pick := func(l *layout, d dir) string { return [...]string{l.env, l.byAction, l.byKey}[d] }
	names := [...]string{"envelopes", "by-action", "by-key"}

	for _, d := range []dir{dEnv, dAct, dKey} {
		t.Run(names[d]+"/missing", func(t *testing.T) {
			l := newLayout(t)
			if err := os.RemoveAll(pick(l, d)); err != nil {
				t.Fatal(err)
			}
			wantOpenRefused(t, l)
			if _, err := os.Lstat(pick(l, d)); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("Open created a missing directory (§4.4.5: never created on the fly)")
			}
		})
		t.Run(names[d]+"/symlink", func(t *testing.T) {
			l := newLayout(t)
			p := pick(l, d)
			real := filepath.Join(l.top, "real-"+names[d])
			if err := os.Rename(p, real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, p); err != nil {
				t.Fatal(err)
			}
			wantOpenRefused(t, l)
		})
		t.Run(names[d]+"/regular file", func(t *testing.T) {
			l := newLayout(t)
			p := pick(l, d)
			if err := os.RemoveAll(p); err != nil {
				t.Fatal(err)
			}
			write(t, p, []byte("x"), 0o700)
			wantOpenRefused(t, l)
		})
		for _, mode := range []fs.FileMode{0o750, 0o701, 0o755, 0o777, 0o500, 0o600, fs.ModeSetgid | 0o700, fs.ModeSticky | 0o700} {
			t.Run(fmt.Sprintf("%s/mode %v", names[d], mode), func(t *testing.T) {
				l := newLayout(t)
				p := pick(l, d)
				if err := os.Chmod(p, mode); err != nil {
					t.Fatal(err)
				}
				restoreMode(t, p)
				fi, err := os.Lstat(p)
				if err != nil {
					t.Fatal(err)
				}
				if fi.Mode()&(fs.ModePerm|fs.ModeSetgid|fs.ModeSticky) != mode&(fs.ModePerm|fs.ModeSetgid|fs.ModeSticky) {
					t.Skipf("filesystem did not keep mode %v (got %v)", mode, fi.Mode())
				}
				wantOpenRefused(t, l)
			})
		}
	}

	t.Run("wrong owner", func(t *testing.T) {
		l := newLayout(t)
		l.p = rootfile.ForTest(ownUID()+1, l.top)
		wantOpenRefused(t, l)
	})
	t.Run("relative path", func(t *testing.T) {
		l := newLayout(t)
		if s, err := Open(l.p, "var/lib/warden-executor/envelopes"); err == nil || s != nil {
			t.Fatal("Open accepted a relative path")
		}
	})
	t.Run("path outside top", func(t *testing.T) {
		l := newLayout(t)
		other := newLayout(t)
		if s, err := Open(l.p, other.env); err == nil || s != nil {
			t.Fatal("Open accepted a store outside the policy top")
		}
	})

	t.Run("leftover temp files removed, other entries ignored", func(t *testing.T) {
		l := newLayout(t)
		tmpA := filepath.Join(l.byAction, shaHex(aid(1))+".tmp")
		tmpK := filepath.Join(l.byKey, shaHex(ikey(1))+".tmp")
		tmpW := filepath.Join(l.env, "watermark.tmp")
		for _, p := range []string{tmpA, tmpK, tmpW} {
			write(t, p, []byte("partial"), 0o600)
		}
		other := filepath.Join(l.env, "notes.txt")
		otherDir := filepath.Join(l.env, "old-store")
		write(t, other, []byte("operator note"), 0o644)
		mkdir(t, otherDir, 0o755)
		s := l.open()
		for _, p := range []string{tmpA, tmpK, tmpW} {
			if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("leftover %s not removed at Open", p)
			}
		}
		for _, p := range []string{other, otherDir} {
			if _, err := os.Lstat(p); err != nil {
				t.Fatalf("entry %s in envelopes/ was touched: %v", p, err)
			}
		}
		if s.Count() != 0 || s.Unreadable() != 0 {
			t.Fatalf("temp files counted: count %d unreadable %d", s.Count(), s.Unreadable())
		}
		if b := readBytes(t, l.wm); string(b) != "\x08\x01\x10\x01" {
			t.Fatal("watermark changed by Open")
		}
	})
}

func wantOpenRefused(t *testing.T, l *layout) {
	t.Helper()
	s, err := Open(l.p, l.env)
	if err == nil || s != nil {
		if s != nil {
			s.Close()
		}
		t.Fatal("Open accepted a wrong store")
	}
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Open error %v is not ErrUnavailable", err)
	}
}

func TestLookups(t *testing.T) {
	a, k := recs(1, "disk-cleanup", fakeNow+300, fakeNow)

	t.Run("absent", func(t *testing.T) {
		s := newLayout(t).open()
		if r, lk, err := s.Action(aid(1)); err != nil || lk != Absent || r != nil {
			t.Fatalf("Action: %v %v %v", r, lk, err)
		}
		if r, lk, err := s.Key(ikey(1)); err != nil || lk != Absent || r != nil {
			t.Fatalf("Key: %v %v %v", r, lk, err)
		}
	})
	t.Run("found", func(t *testing.T) {
		l := newLayout(t)
		l.putAction(aid(1), a)
		l.putKey(ikey(1), k)
		s := l.open()
		if r, lk, err := s.Action(aid(1)); err != nil || lk != Found || !proto.Equal(r, a) {
			t.Fatalf("Action: %v %v %v", r, lk, err)
		}
		if r, lk, err := s.Key(ikey(1)); err != nil || lk != Found || !proto.Equal(r, k) {
			t.Fatalf("Key: %v %v %v", r, lk, err)
		}
		// The name is the hash of the exact value: a near miss is absent.
		if _, lk, err := s.Action(strings.ToUpper(aid(1))); err != nil || lk != Absent {
			t.Fatalf("uppercase action id: %v %v", lk, err)
		}
	})

	type sideT struct {
		name string
		path func(*layout) string
		good func(*layout)
		look func(*Store) (proto.Message, Lookup, error)
	}
	sides := []sideT{
		{"by-action", func(l *layout) string { return l.actPath(aid(1)) }, func(l *layout) { l.putAction(aid(1), a) },
			func(s *Store) (proto.Message, Lookup, error) { r, lk, err := s.Action(aid(1)); return r, lk, err }},
		{"by-key", func(l *layout) string { return l.keyPath(ikey(1)) }, func(l *layout) { l.putKey(ikey(1), k) },
			func(s *Store) (proto.Message, Lookup, error) { r, lk, err := s.Key(ikey(1)); return r, lk, err }},
	}

	// Failures after a successful open are Unreadable (R27: treated as used).
	unreadable := []struct {
		name string
		make func(*layout, string)
	}{
		{"directory", func(l *layout, p string) { mkdir(l.t, p, 0o700) }},
		{"mode 0644", func(l *layout, p string) { write(l.t, p, readBytes(l.t, p), 0o644) }},
		{"mode 0400", func(l *layout, p string) { write(l.t, p, readBytes(l.t, p), 0o400) }},
		{"mode 0700", func(l *layout, p string) { write(l.t, p, readBytes(l.t, p), 0o700) }},
		{"hard link", func(l *layout, p string) {
			if err := os.Link(p, filepath.Join(l.top, "second-name")); err != nil {
				l.t.Fatal(err)
			}
		}},
		{"oversize", func(l *layout, p string) { write(l.t, p, padTo(l.t, readBytes(l.t, p), 513), 0o600) }},
		{"huge", func(l *layout, p string) { write(l.t, p, make([]byte, 1<<20), 0o600) }},
		{"corrupt", func(l *layout, p string) { write(l.t, p, []byte("not a record"), 0o600) }},
		{"empty", func(l *layout, p string) { write(l.t, p, nil, 0o600) }},
		{"truncated", func(l *layout, p string) { b := readBytes(l.t, p); write(l.t, p, b[:len(b)/2], 0o600) }},
		{"future format_version", func(l *layout, p string) { b := readBytes(l.t, p); b[1] = 2; write(l.t, p, b, 0o600) }},
	}
	for _, sd := range sides {
		for _, c := range unreadable {
			t.Run(sd.name+"/"+c.name, func(t *testing.T) {
				l := newLayout(t)
				p := sd.path(l)
				if c.name != "directory" {
					sd.good(l)
				}
				c.make(l, p)
				before, _ := os.Lstat(p)
				s := l.open()
				r, lk, err := sd.look(s)
				if err != nil || lk != Unreadable || (r != nil && !isNilMsg(r)) {
					t.Fatalf("lookup: %v %v %v, want Unreadable with no record", r, lk, err)
				}
				after, err := os.Lstat(p)
				if err != nil || before == nil || after.Mode() != before.Mode() || after.Size() != before.Size() {
					t.Fatal("an unreadable record was repaired, rewritten or removed")
				}
			})
		}
		// Failures of openat itself other than ENOENT are STORE_UNAVAILABLE.
		t.Run(sd.name+"/symlink is ELOOP", func(t *testing.T) {
			l := newLayout(t)
			target := filepath.Join(l.top, "target")
			write(t, target, det(t, a), 0o600)
			if err := os.Symlink(target, sd.path(l)); err != nil {
				t.Fatal(err)
			}
			s := l.open()
			_, lk, err := sd.look(s)
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("symlinked record: lookup %v err %v, want ErrUnavailable", lk, err)
			}
		})
		t.Run(sd.name+"/symlink to /etc/shadow", func(t *testing.T) {
			l := newLayout(t)
			if err := os.Symlink("/etc/shadow", sd.path(l)); err != nil {
				t.Fatal(err)
			}
			s := l.open()
			if _, lk, err := sd.look(s); !errors.Is(err, ErrUnavailable) || lk == Found {
				t.Fatalf("lookup %v err %v, want ErrUnavailable", lk, err)
			}
		})
		t.Run(sd.name+"/dangling symlink", func(t *testing.T) {
			l := newLayout(t)
			if err := os.Symlink(filepath.Join(l.top, "nothing"), sd.path(l)); err != nil {
				t.Fatal(err)
			}
			s := l.open()
			if _, lk, err := sd.look(s); !errors.Is(err, ErrUnavailable) || lk == Absent {
				t.Fatalf("dangling symlink read as %v err %v; must never be absent", lk, err)
			}
		})
		t.Run(sd.name+"/permission denied", func(t *testing.T) {
			notRoot(t)
			l := newLayout(t)
			sd.good(l)
			s := l.open()
			dir := filepath.Dir(sd.path(l))
			if err := os.Chmod(dir, 0o000); err != nil {
				t.Fatal(err)
			}
			restoreMode(t, dir)
			if _, lk, err := sd.look(s); !errors.Is(err, ErrUnavailable) || lk == Absent {
				t.Fatalf("EACCES read as %v err %v, want ErrUnavailable", lk, err)
			}
		})
		t.Run(sd.name+"/directory swapped after Open", func(t *testing.T) {
			// The lookup goes through the descriptor checked at Open, never
			// the path: a directory renamed away and replaced is not read.
			l := newLayout(t)
			sd.good(l)
			s := l.open()
			dir := filepath.Dir(sd.path(l))
			if err := os.Rename(dir, dir+"-moved"); err != nil {
				t.Fatal(err)
			}
			mkdir(t, dir, 0o700)
			_, lk, err := sd.look(s)
			if err != nil || lk != Found {
				t.Fatalf("lookup after swap: %v %v, want Found through the held descriptor", lk, err)
			}
		})
	}

	t.Run("watermark", func(t *testing.T) {
		cases := []struct {
			name string
			mk   func(*layout)
		}{
			{"missing", func(l *layout) { _ = os.Remove(l.wm) }},
			{"corrupt", func(l *layout) { write(l.t, l.wm, []byte{0x08, 0x01}, 0o600) }},
			{"empty", func(l *layout) { write(l.t, l.wm, nil, 0o600) }},
			{"mode 0644", func(l *layout) { _ = os.Chmod(l.wm, 0o644) }}, // #nosec G302 -- a wrong mode on purpose
			{"oversize", func(l *layout) { write(l.t, l.wm, padTo(l.t, det(l.t, initialWM()), 65), 0o600) }},
			{"hard link", func(l *layout) { _ = os.Link(l.wm, filepath.Join(l.top, "wm2")) }},
			{"directory", func(l *layout) { _ = os.Remove(l.wm); mkdir(l.t, l.wm, 0o700) }},
			{"symlink", func(l *layout) {
				target := filepath.Join(l.top, "wm-target")
				write(l.t, target, det(l.t, advancedWM(fakeNow, 9)), 0o600)
				_ = os.Remove(l.wm)
				if err := os.Symlink(target, l.wm); err != nil {
					l.t.Fatal(err)
				}
			}},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				l := newLayout(t)
				c.mk(l)
				s, err := Open(l.p, l.env)
				if err != nil {
					if !errors.Is(err, ErrUnavailable) {
						t.Fatalf("Open error %v is not ErrUnavailable", err)
					}
					return // refusing at Open is as good
				}
				defer s.Close()
				if w, err := s.Watermark(); !errors.Is(err, ErrUnavailable) || w != nil {
					t.Fatalf("Watermark: %v %v, want ErrUnavailable and no value", w, err)
				}
			})
		}
		t.Run("advanced", func(t *testing.T) {
			l := newLayout(t)
			write(t, l.wm, det(t, advancedWM(fakeNow, 9)), 0o600)
			s := l.open()
			if w, err := s.Watermark(); err != nil || !proto.Equal(w, advancedWM(fakeNow, 9)) {
				t.Fatalf("Watermark: %v %v", w, err)
			}
		})
	})
}

func isNilMsg(m proto.Message) bool {
	switch v := m.(type) {
	case *wardenv1.ActionRecord:
		return v == nil
	case *wardenv1.KeyRecord:
		return v == nil
	}
	return false
}

func TestStrayNames(t *testing.T) {
	l := newLayout(t)
	var stray []string
	for _, d := range []string{l.byAction, l.byKey} {
		for _, n := range []string{"zz", "abc.tmp", strings.ToUpper(shaHex("x")), shaHex("x")[:63], shaHex("x") + ".bak", ".hidden"} {
			p := filepath.Join(d, n)
			write(t, p, det(t, validAction()), 0o600)
			stray = append(stray, p)
		}
		sub := filepath.Join(d, "sub")
		mkdir(t, sub, 0o700)
		stray = append(stray, sub)
	}
	write(t, l.wm, det(t, advancedWM(math.MaxInt64, 1)), 0o600)
	s := l.open()
	if s.Count() != 7 {
		t.Fatalf("Count %d, want 7 (stray entries count, per directory, larger of the two)", s.Count())
	}
	if s.Unreadable() != 14 {
		t.Fatalf("Unreadable %d, want 14", s.Unreadable())
	}
	if err := s.Prune(math.MaxInt64); err != nil {
		t.Fatalf("Prune: %v", err)
	}
	for _, p := range stray {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("stray entry %s removed: %v", p, err)
		}
	}
	if len(s.History("disk-cleanup")) != 0 {
		t.Fatal("a stray entry appeared in History")
	}
}

func TestCount(t *testing.T) {
	l := newLayout(t)
	for i := 1; i <= 3; i++ {
		a, _ := recs(i, "disk-cleanup", fakeNow+300, fakeNow)
		l.putAction(aid(i), a)
	}
	for i := 1; i <= 5; i++ {
		_, k := recs(i, "disk-cleanup", fakeNow+300, fakeNow)
		l.putKey(ikey(i), k)
	}
	write(t, filepath.Join(l.byAction, shaHex(aid(9))+".tmp"), []byte("x"), 0o600)
	s := l.open()
	if s.Count() != 5 {
		t.Fatalf("Count %d, want 5 (larger of 3 and 5)", s.Count())
	}
	if s.Unreadable() != 0 {
		t.Fatalf("Unreadable %d, want 0", s.Unreadable())
	}
	a, k := recs(10, "disk-cleanup", fakeNow+300, fakeNow)
	mustRecord(t, s, 10, a, k, advancedWM(fakeNow, 10))
	if s.Count() != 6 {
		t.Fatalf("Count after Record %d, want 6 (kept current by every write)", s.Count())
	}
}

func TestRecord(t *testing.T) {
	t.Run("writes all three", func(t *testing.T) {
		l := newLayout(t)
		s := l.open()
		a, k := recs(1, "disk-cleanup", fakeNow+300, fakeNow)
		w := advancedWM(fakeNow-10, 42)
		mustRecord(t, s, 1, a, k, w)
		for p, m := range map[string]proto.Message{l.actPath(aid(1)): a, l.keyPath(ikey(1)): k, l.wm: w} {
			wantRecordFile(t, p)
			got := m.ProtoReflect().New().Interface()
			if err := proto.Unmarshal(readBytes(t, p), got); err != nil || !proto.Equal(got, m) {
				t.Fatalf("%s holds %v (err %v), want %v", p, got, err, m)
			}
		}
		noTmp(t, l.byAction, l.byKey, l.env)
		if r, lk, err := s.Action(aid(1)); err != nil || lk != Found || !proto.Equal(r, a) {
			t.Fatalf("Action after Record: %v %v %v", r, lk, err)
		}
		if r, lk, err := s.Key(ikey(1)); err != nil || lk != Found || !proto.Equal(r, k) {
			t.Fatalf("Key after Record: %v %v %v", r, lk, err)
		}
		if got, err := s.Watermark(); err != nil || !proto.Equal(got, w) {
			t.Fatalf("Watermark after Record: %v %v", got, err)
		}
	})

	t.Run("used by-action name is ErrExists", func(t *testing.T) {
		l := newLayout(t)
		s := l.open()
		old, _ := recs(1, "service-recover", fakeNow+100, fakeNow-50)
		l.putAction(aid(1), old) // written after Open: the race the rename catches
		before := readBytes(t, l.actPath(aid(1)))
		a, k := recs(1, "disk-cleanup", fakeNow+300, fakeNow)
		err := s.Record(aid(1), ikey(1), a, k, advancedWM(fakeNow, 1))
		if !errors.Is(err, ErrExists) {
			t.Fatalf("Record over a used name: %v, want ErrExists", err)
		}
		if string(readBytes(t, l.actPath(aid(1)))) != string(before) {
			t.Fatal("the existing by-action record was overwritten")
		}
		if _, err := os.Lstat(l.keyPath(ikey(1))); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("by-key written after the by-action name was found used")
		}
		if string(readBytes(t, l.wm)) != "\x08\x01\x10\x01" {
			t.Fatal("watermark written after ErrExists")
		}
		noTmp(t, l.byAction, l.byKey, l.env)
	})

	t.Run("used by-key name is ErrExists, by-action stays", func(t *testing.T) {
		l := newLayout(t)
		s := l.open()
		_, other := recs(7, "disk-cleanup", fakeNow+300, fakeNow)
		l.putKey(ikey(1), other)
		before := readBytes(t, l.keyPath(ikey(1)))
		a, k := recs(1, "disk-cleanup", fakeNow+300, fakeNow)
		if err := s.Record(aid(1), ikey(1), a, k, advancedWM(fakeNow, 1)); !errors.Is(err, ErrExists) {
			t.Fatalf("Record over a used key name: %v, want ErrExists", err)
		}
		if string(readBytes(t, l.keyPath(ikey(1)))) != string(before) {
			t.Fatal("the existing by-key record was overwritten")
		}
		if r, lk, err := s.Action(aid(1)); err != nil || lk != Found || r.GetState() != stStarted {
			t.Fatalf("by-action after by-key failure: %v %v %v, want STARTED (stays recorded)", r, lk, err)
		}
		noTmp(t, l.byAction, l.byKey, l.env)
	})

	t.Run("by-key write failure leaves by-action STARTED", func(t *testing.T) {
		notRoot(t)
		l := newLayout(t)
		s := l.open()
		if err := os.Chmod(l.byKey, 0o500); err != nil { // #nosec G302 -- test makes a directory unwritable or restores it
			t.Fatal(err)
		}
		restoreMode(t, l.byKey)
		a, k := recs(1, "disk-cleanup", fakeNow+300, fakeNow)
		if err := s.Record(aid(1), ikey(1), a, k, advancedWM(fakeNow, 1)); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Record: %v, want ErrUnavailable", err)
		}
		wantRecordFile(t, l.actPath(aid(1)))
		if r, lk, err := s.Action(aid(1)); err != nil || lk != Found || r.GetState() != stStarted {
			t.Fatalf("by-action: %v %v %v, want STARTED", r, lk, err)
		}
		if string(readBytes(t, l.wm)) != "\x08\x01\x10\x01" {
			t.Fatal("watermark written although by-key failed")
		}
		noTmp(t, l.byAction, l.byKey, l.env)
	})

	t.Run("watermark write failure keeps both records", func(t *testing.T) {
		notRoot(t)
		l := newLayout(t)
		s := l.open()
		if err := os.Chmod(l.env, 0o500); err != nil { // #nosec G302 -- test makes a directory unwritable or restores it
			t.Fatal(err)
		}
		restoreMode(t, l.env)
		a, k := recs(1, "disk-cleanup", fakeNow+300, fakeNow)
		if err := s.Record(aid(1), ikey(1), a, k, advancedWM(fakeNow, 1)); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Record: %v, want ErrUnavailable", err)
		}
		wantRecordFile(t, l.actPath(aid(1)))
		wantRecordFile(t, l.keyPath(ikey(1)))
		if string(readBytes(t, l.wm)) != "\x08\x01\x10\x01" {
			t.Fatal("watermark changed")
		}
		noTmp(t, l.byAction, l.byKey, l.env)
	})

	t.Run("invalid messages are never written", func(t *testing.T) {
		a, k := recs(1, "disk-cleanup", fakeNow+300, fakeNow)
		bad := []struct {
			name string
			a    *wardenv1.ActionRecord
			k    *wardenv1.KeyRecord
			w    *wardenv1.Watermark
		}{
			{"action state UNSPECIFIED", act(func(r *wardenv1.ActionRecord) { proto.Merge(r, a); r.State = 0 }).(*wardenv1.ActionRecord), k, advancedWM(fakeNow, 1)},
			{"key STARTED with status", a, key(func(r *wardenv1.KeyRecord) { proto.Merge(r, k); r.PrimitiveStatus = psSucceeded }).(*wardenv1.KeyRecord), advancedWM(fakeNow, 1)},
			{"watermark INITIAL from the executor", a, k, initialWM()},
			{"watermark counter 0", a, k, &wardenv1.Watermark{FormatVersion: 1, WatermarkState: wmAdvanced, CreatedAt: fakeNow}},
			{"nil action", nil, k, advancedWM(fakeNow, 1)},
			{"nil key", a, nil, advancedWM(fakeNow, 1)},
			{"nil watermark", a, k, nil},
		}
		for _, c := range bad {
			t.Run(c.name, func(t *testing.T) {
				l := newLayout(t)
				s := l.open()
				if err := s.Record(aid(1), ikey(1), c.a, c.k, c.w); err == nil {
					t.Fatal("Record accepted an invalid message")
				}
				if len(entries(t, l.byAction)) != 0 || len(entries(t, l.byKey)) != 0 {
					t.Fatalf("files written: %v %v", entries(t, l.byAction), entries(t, l.byKey))
				}
			})
		}
	})

	t.Run("hostile ids become hashes", func(t *testing.T) {
		l := newLayout(t)
		s := l.open()
		a, k := recs(1, "disk-cleanup", fakeNow+300, fakeNow)
		hostile := "../../../../etc/cron.d/x"
		a.IdempotencyKeySha256 = sha([]byte(hostile))
		if err := s.Record(aid(1), hostile, a, k, advancedWM(fakeNow, 1)); err != nil {
			t.Fatalf("Record: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(l.byKey, shaHex(hostile))); err != nil {
			t.Fatalf("by-key record not at the hash name: %v", err)
		}
		if len(entries(t, l.byKey)) != 1 {
			t.Fatalf("by-key holds %v", entries(t, l.byKey))
		}
	})
}

func TestFinish(t *testing.T) {
	setup := func(t *testing.T) (*layout, *Store, *wardenv1.ActionRecord, *wardenv1.KeyRecord) {
		l := newLayout(t)
		s := l.open()
		a, k := recs(1, "disk-cleanup", fakeNow+300, fakeNow)
		mustRecord(t, s, 1, a, k, advancedWM(fakeNow, 1))
		return l, s, a, k
	}

	t.Run("succeeded", func(t *testing.T) {
		l, s, a, k := setup(t)
		if err := s.Finish(aid(1), ikey(1), stSucceeded, psNoChange, 0); err != nil {
			t.Fatalf("Finish: %v", err)
		}
		wa := proto.Clone(a).(*wardenv1.ActionRecord)
		wa.State = stSucceeded
		wk := proto.Clone(k).(*wardenv1.KeyRecord)
		wk.State, wk.PrimitiveStatus = stSucceeded, psNoChange
		for p, m := range map[string]proto.Message{l.actPath(aid(1)): wa, l.keyPath(ikey(1)): wk} {
			wantRecordFile(t, p)
			got := m.ProtoReflect().New().Interface()
			if err := proto.Unmarshal(readBytes(t, p), got); err != nil || !proto.Equal(got, m) {
				t.Fatalf("%s: %v, want %v (only state and fields 6, 7 change)", p, got, m)
			}
		}
		noTmp(t, l.byAction, l.byKey)
	})
	t.Run("failed with code", func(t *testing.T) {
		_, s, _, _ := setup(t)
		if err := s.Finish(aid(1), ikey(1), stFailed, psFailed, ecIO); err != nil {
			t.Fatalf("Finish: %v", err)
		}
		r, _, err := s.Key(ikey(1))
		if err != nil || r.GetState() != stFailed || r.GetPrimitiveStatus() != psFailed || r.GetPrimitiveErrorCode() != ecIO {
			t.Fatalf("key record %v %v", r, err)
		}
	})
	t.Run("invalid combination refused", func(t *testing.T) {
		l, s, _, _ := setup(t)
		before := [2][]byte{readBytes(t, l.actPath(aid(1))), readBytes(t, l.keyPath(ikey(1)))}
		for _, c := range []struct {
			st wardenv1.StoredState
			ps wardenv1.PrimitiveStatus
			ec wardenv1.PrimitiveErrorCode
		}{
			{stSucceeded, psFailed, 0}, {stFailed, psSucceeded, 0}, {stStarted, 0, 0}, {0, 0, 0}, {stSucceeded, psSucceeded, ecIO}, {99, psFailed, 0},
		} {
			if err := s.Finish(aid(1), ikey(1), c.st, c.ps, c.ec); err == nil {
				t.Fatalf("Finish(%v, %v, %v) accepted", c.st, c.ps, c.ec)
			}
		}
		if string(readBytes(t, l.actPath(aid(1)))) != string(before[0]) || string(readBytes(t, l.keyPath(ikey(1)))) != string(before[1]) {
			t.Fatal("a refused Finish changed a record")
		}
	})
	t.Run("not STARTED", func(t *testing.T) {
		l, s, _, _ := setup(t)
		if err := s.Finish(aid(1), ikey(1), stSucceeded, psSucceeded, 0); err != nil {
			t.Fatal(err)
		}
		before := [2][]byte{readBytes(t, l.actPath(aid(1))), readBytes(t, l.keyPath(ikey(1)))}
		if err := s.Finish(aid(1), ikey(1), stFailed, psFailed, ecIO); err == nil {
			t.Fatal("Finish moved a SUCCEEDED record (never back, never sideways)")
		}
		if string(readBytes(t, l.actPath(aid(1)))) != string(before[0]) || string(readBytes(t, l.keyPath(ikey(1)))) != string(before[1]) {
			t.Fatal("records changed")
		}
	})
	t.Run("missing", func(t *testing.T) {
		l := newLayout(t)
		s := l.open()
		if err := s.Finish(aid(1), ikey(1), stSucceeded, psSucceeded, 0); err == nil {
			t.Fatal("Finish of an unrecorded action accepted")
		}
		if len(entries(t, l.byAction)) != 0 || len(entries(t, l.byKey)) != 0 {
			t.Fatal("Finish created a record")
		}
	})
	t.Run("unreadable by-action", func(t *testing.T) {
		l, s, _, _ := setup(t)
		write(t, l.actPath(aid(1)), []byte("garbage"), 0o600)
		kb := readBytes(t, l.keyPath(ikey(1)))
		if err := s.Finish(aid(1), ikey(1), stSucceeded, psSucceeded, 0); err == nil {
			t.Fatal("Finish over an unreadable record accepted")
		}
		if string(readBytes(t, l.actPath(aid(1)))) != "garbage" || string(readBytes(t, l.keyPath(ikey(1)))) != string(kb) {
			t.Fatal("unreadable record repaired or by-key written")
		}
	})
	t.Run("by-key names another action", func(t *testing.T) {
		l, s, _, k := setup(t)
		other := proto.Clone(k).(*wardenv1.KeyRecord)
		other.ActionId = aid(2)
		l.putKey(ikey(1), other)
		before := readBytes(t, l.keyPath(ikey(1)))
		if err := s.Finish(aid(1), ikey(1), stSucceeded, psSucceeded, 0); err == nil {
			t.Fatal("Finish accepted a by-key record of another action")
		}
		if string(readBytes(t, l.keyPath(ikey(1)))) != string(before) {
			t.Fatal("by-key record of another action rewritten")
		}
	})
	t.Run("by-key not STARTED", func(t *testing.T) {
		l, s, _, k := setup(t)
		done := proto.Clone(k).(*wardenv1.KeyRecord)
		done.State, done.PrimitiveStatus = stSucceeded, psSucceeded
		l.putKey(ikey(1), done)
		before := readBytes(t, l.keyPath(ikey(1)))
		_ = s.Finish(aid(1), ikey(1), stFailed, psFailed, ecIO)
		if string(readBytes(t, l.keyPath(ikey(1)))) != string(before) {
			t.Fatal("a finished by-key record was rewritten")
		}
	})
	t.Run("failure between the two rewrites", func(t *testing.T) {
		notRoot(t)
		l, s, _, _ := setup(t)
		if err := os.Chmod(l.byKey, 0o500); err != nil { // #nosec G302 -- test makes a directory unwritable or restores it
			t.Fatal(err)
		}
		restoreMode(t, l.byKey)
		if err := s.Finish(aid(1), ikey(1), stSucceeded, psSucceeded, 0); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Finish: %v, want ErrUnavailable", err)
		}
		if r, lk, err := s.Action(aid(1)); err != nil || lk != Found || r.GetState() != stSucceeded {
			t.Fatalf("by-action %v %v %v, want final SUCCEEDED", r, lk, err)
		}
		if r, lk, err := s.Key(ikey(1)); err != nil || lk != Found || r.GetState() != stStarted || r.GetPrimitiveStatus() != 0 {
			t.Fatalf("by-key %v %v %v, want STARTED (not an unreadable record)", r, lk, err)
		}
		if s.Unreadable() != 0 {
			t.Fatalf("Unreadable %d: a state disagreement is not an unreadable record", s.Unreadable())
		}
		noTmp(t, l.byAction, l.byKey)
	})
}

func TestPrune(t *testing.T) {
	const exp = fakeNow
	limit := exp + retention
	cases := []struct {
		name    string
		now, wm int64
		removed bool
	}{
		{"both later", limit + 1, limit + 1, true},
		{"far later", math.MaxInt64, math.MaxInt64, true},
		{"now equal", limit, limit + 1, false},
		{"watermark equal", limit + 1, limit, false},
		{"both equal", limit, limit, false},
		{"watermark behind", limit + 1_000_000, limit - 1000, false},
		{"clock behind", limit - 1, math.MaxInt64, false},
		{"negative now", -1, limit + 1, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newLayout(t)
			s := l.open()
			a, k := recs(1, "disk-cleanup", exp, exp-300)
			mustRecord(t, s, 1, a, k, advancedWM(c.wm, 1))
			if err := s.Prune(c.now); err != nil {
				t.Fatalf("Prune: %v", err)
			}
			_, la, errA := s.Action(aid(1))
			_, lk, errK := s.Key(ikey(1))
			if errA != nil || errK != nil {
				t.Fatalf("lookups: %v %v", errA, errK)
			}
			if c.removed {
				if la != Absent || lk != Absent || s.Count() != 0 || len(entries(t, l.byAction))+len(entries(t, l.byKey)) != 0 {
					t.Fatalf("record kept past R25: %v %v count %d", la, lk, s.Count())
				}
			} else if la != Found || lk != Found || s.Count() != 1 {
				t.Fatalf("record R25 still protects was pruned: %v %v count %d", la, lk, s.Count())
			}
			if _, err := os.Lstat(l.wm); err != nil {
				t.Fatal("watermark removed by Prune")
			}
		})
	}
	t.Run("unreadable and stray kept", func(t *testing.T) {
		l := newLayout(t)
		write(t, l.wm, det(t, advancedWM(math.MaxInt64, 3)), 0o600)
		a, k := recs(1, "disk-cleanup", 1, 1)
		l.putAction(aid(1), a)
		l.putKey(ikey(1), k)
		corrupt := l.actPath(aid(2))
		write(t, corrupt, []byte("garbage"), 0o600)
		mode := l.keyPath(ikey(3))
		_, k3 := recs(3, "disk-cleanup", 1, 1)
		write(t, mode, det(t, k3), 0o644)
		stray := filepath.Join(l.byAction, "zz")
		write(t, stray, nil, 0o600)
		s := l.open()
		if err := s.Prune(math.MaxInt64); err != nil {
			t.Fatalf("Prune: %v", err)
		}
		for _, p := range []string{corrupt, mode, stray, l.wm} {
			if _, err := os.Lstat(p); err != nil {
				t.Fatalf("%s removed: %v", p, err)
			}
		}
		for _, p := range []string{l.actPath(aid(1)), l.keyPath(ikey(1))} {
			if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("expired readable record %s kept", p)
			}
		}
	})
}

func TestHistory(t *testing.T) {
	l := newLayout(t)
	write(t, l.actPath(aid(99)), []byte("garbage"), 0o600)
	s := l.open()
	type in struct {
		n        int
		pb       string
		at       int64
		cls      wardenv1.PrimitiveClass
		finished wardenv1.StoredState
	}
	for _, r := range []in{
		{1, "disk-cleanup", fakeNow - 30, clsAct, stFailed},
		{2, "service-recover", fakeNow - 25, clsAct, stSucceeded},
		{3, "disk-cleanup", fakeNow - 20, clsRead, stSucceeded},
		{4, "disk-cleanup", fakeNow - 20, clsAct, 0},
		{5, "disk-cleanup", fakeNow - 10, clsAct, stSucceeded},
	} {
		a, k := recs(r.n, r.pb, fakeNow+300, r.at)
		a.PrimitiveClass = r.cls
		mustRecord(t, s, r.n, a, k, advancedWM(fakeNow, uint64(r.n))) // #nosec G115 -- small positive test index
		if r.finished != 0 {
			ps := psSucceeded
			if r.finished == stFailed {
				ps = psFailed
			}
			if err := s.Finish(aid(r.n), ikey(r.n), r.finished, ps, 0); err != nil {
				t.Fatalf("Finish %d: %v", r.n, err)
			}
		}
	}
	want := []Entry{
		{RecordedAt: fakeNow - 30, Class: clsAct, State: stFailed},
		{RecordedAt: fakeNow - 20, Class: clsRead, State: stSucceeded},
		{RecordedAt: fakeNow - 20, Class: clsAct, State: stStarted},
		{RecordedAt: fakeNow - 10, Class: clsAct, State: stSucceeded},
	}
	got := s.History("disk-cleanup")
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("History = %v, want %v (recorded_at, then write order; unreadable excluded)", got, want)
	}
	if h := s.History("no-such-playbook"); len(h) != 0 {
		t.Fatalf("History of an unknown playbook: %v", h)
	}
}
