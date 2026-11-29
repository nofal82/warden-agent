package rootfile

import (
	"bytes"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// testPolicy returns a Policy rooted at a fresh temporary directory owned by
// the test user. Production uses {0, "/"}; as non-root the same checks run
// against the test uid.
func testPolicy(t *testing.T) (Policy, string) {
	t.Helper()
	top := t.TempDir()
	mustChmod(t, top, 0o700)
	return Policy{uid: ownUID(), top: top}, top
}

func mustChmod(t *testing.T, path string, mode fs.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func mustMkdir(t *testing.T, path string, mode fs.FileMode) {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	mustChmod(t, path, mode)
}

func mustWrite(t *testing.T, path string, data []byte, mode fs.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	mustChmod(t, path, mode)
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink %s -> %s: %v", link, target, err)
	}
}

var seedLike = bytes.Repeat([]byte{7}, 32)

// standardTree builds top/d (0700) holding f (0400, 32 bytes).
func standardTree(t *testing.T) (Policy, string, string) {
	t.Helper()
	p, top := testPolicy(t)
	d := filepath.Join(top, "d")
	mustMkdir(t, d, 0o700)
	f := filepath.Join(d, "f")
	mustWrite(t, f, seedLike, 0o400)
	return p, top, f
}

func wantUnsafe(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected refusal, got nil error")
	}
	if !errors.Is(err, ErrUnsafe) {
		t.Fatalf("error %v does not wrap ErrUnsafe", err)
	}
}

func TestReadFileHappyPath(t *testing.T) {
	p, _, f := standardTree(t)
	got, err := p.ReadFile(f, 0o400, 32, 32)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, seedLike) {
		t.Fatalf("content mismatch")
	}
}

func TestReadFileDirectlyInTop(t *testing.T) {
	p, top := testPolicy(t)
	f := filepath.Join(top, "f")
	mustWrite(t, f, []byte("x"), 0o400)
	if _, err := p.ReadFile(f, 0o400, 1, 1); err != nil {
		t.Fatalf("ReadFile in Top (Top is 0700): %v", err)
	}
}

func TestReadFileIntermediateDir0755Allowed(t *testing.T) {
	p, top := testPolicy(t)
	a := filepath.Join(top, "a")
	mustMkdir(t, a, 0o755)
	d := filepath.Join(a, "d")
	mustMkdir(t, d, 0o700)
	f := filepath.Join(d, "f")
	mustWrite(t, f, []byte("abc"), 0o400)
	if _, err := p.ReadFile(f, 0o400, 1, 10); err != nil {
		t.Fatalf("0755 intermediate directory should be accepted: %v", err)
	}
}

func TestReadFileOtherModeAccepted(t *testing.T) {
	p, top := testPolicy(t)
	d := filepath.Join(top, "d")
	mustMkdir(t, d, 0o700)
	f := filepath.Join(d, "f")
	mustWrite(t, f, []byte("abc"), 0o600)
	if _, err := p.ReadFile(f, 0o600, 1, 10); err != nil {
		t.Fatalf("mode 0600 requested and present: %v", err)
	}
}

func TestReadFilePathShape(t *testing.T) {
	p, top, f := standardTree(t)
	sibling := t.TempDir()
	mustWrite(t, filepath.Join(sibling, "f"), seedLike, 0o400)
	// A directory whose name has Top as a string prefix must not count as
	// inside Top.
	prefixTwin := top + "-twin"
	mustMkdir(t, prefixTwin, 0o700)
	t.Cleanup(func() { _ = os.RemoveAll(prefixTwin) })
	mustWrite(t, filepath.Join(prefixTwin, "f"), seedLike, 0o400)

	rel, err := filepath.Rel(mustGetwd(t), f)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		path string
	}{
		{"empty", ""},
		{"relative", "d/f"},
		{"relative from cwd", rel},
		{"dot", "."},
		{"dotdot segment", top + "/d/../d/f"},
		{"dotdot escaping Top", top + "/../" + filepath.Base(sibling) + "/f"},
		{"dot segment", top + "/d/./f"},
		{"double slash", top + "//d/f"},
		{"trailing slash", f + "/"},
		{"trailing dot", f + "/."},
		{"url-encoded dotdot", top + "/d/..%2ff"},
		{"nul byte", f + "\x00"},
		{"nul byte mid", top + "/d\x00/f"},
		{"outside Top /etc/passwd", "/etc/passwd"},
		{"outside Top /etc/shadow", "/etc/shadow"},
		{"outside Top sibling", filepath.Join(sibling, "f")},
		{"outside Top prefix twin", filepath.Join(prefixTwin, "f")},
		{"Top parent", filepath.Dir(top)},
		{"root", "/"},
		{"Top itself", top},
		{"directory not file", filepath.Join(top, "d")},
		{"very long component", filepath.Join(top, "d", strings.Repeat("a", 5000))},
		{"very long path", top + strings.Repeat("/a", 3000)},
		{"unicode lookalike slash", top + "/d\u2215f"},
		{"newline", f + "\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := p.ReadFile(tc.path, 0o400, 32, 32)
			if err == nil {
				t.Fatalf("ReadFile(%q) accepted, returned %d bytes", tc.path, len(got))
			}
			if got != nil {
				t.Fatalf("ReadFile(%q) returned data with error", tc.path)
			}
		})
	}
	// The shape errors (not merely "file not found") must be refusals.
	for _, path := range []string{"", "d/f", top + "/d/../d/f", top + "//d/f", f + "/", "/etc/passwd", filepath.Join(sibling, "f"), filepath.Join(prefixTwin, "f")} {
		_, err := p.ReadFile(path, 0o400, 32, 32)
		wantUnsafe(t, err)
	}
}

func mustGetwd(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return wd
}

func TestReadFileSymlinks(t *testing.T) {
	t.Run("final component symlink to sibling file", func(t *testing.T) {
		p, top, f := standardTree(t)
		link := filepath.Join(top, "d", "link")
		mustSymlink(t, f, link)
		_, err := p.ReadFile(link, 0o400, 32, 32)
		wantUnsafe(t, err)
	})
	t.Run("final component relative symlink", func(t *testing.T) {
		p, top, _ := standardTree(t)
		link := filepath.Join(top, "d", "link")
		mustSymlink(t, "f", link)
		_, err := p.ReadFile(link, 0o400, 32, 32)
		wantUnsafe(t, err)
	})
	t.Run("symlink to /etc/shadow", func(t *testing.T) {
		p, top, _ := standardTree(t)
		link := filepath.Join(top, "d", "shadow")
		mustSymlink(t, "/etc/shadow", link)
		_, err := p.ReadFile(link, 0o400, 1, 1<<20)
		wantUnsafe(t, err)
	})
	t.Run("symlink to /etc/passwd", func(t *testing.T) {
		p, top, _ := standardTree(t)
		link := filepath.Join(top, "d", "passwd")
		mustSymlink(t, "/etc/passwd", link)
		_, err := p.ReadFile(link, 0o644, 1, 1<<20)
		wantUnsafe(t, err)
	})
	t.Run("directory component symlink", func(t *testing.T) {
		p, top, _ := standardTree(t)
		ld := filepath.Join(top, "ld")
		mustSymlink(t, filepath.Join(top, "d"), ld)
		_, err := p.ReadFile(filepath.Join(ld, "f"), 0o400, 32, 32)
		wantUnsafe(t, err)
	})
	t.Run("directory component symlink outside Top", func(t *testing.T) {
		p, top := testPolicy(t)
		outside := t.TempDir()
		mustChmod(t, outside, 0o700)
		mustWrite(t, filepath.Join(outside, "f"), seedLike, 0o400)
		ld := filepath.Join(top, "ld")
		mustSymlink(t, outside, ld)
		_, err := p.ReadFile(filepath.Join(ld, "f"), 0o400, 32, 32)
		wantUnsafe(t, err)
	})
	t.Run("dangling symlink", func(t *testing.T) {
		p, top, _ := standardTree(t)
		link := filepath.Join(top, "d", "dangling")
		mustSymlink(t, filepath.Join(top, "nope"), link)
		_, err := p.ReadFile(link, 0o400, 32, 32)
		wantUnsafe(t, err)
	})
	t.Run("Top itself is a symlink", func(t *testing.T) {
		_, top, f := standardTree(t)
		linkTop := filepath.Join(t.TempDir(), "top")
		mustSymlink(t, top, linkTop)
		p := Policy{uid: ownUID(), top: linkTop}
		_, err := p.ReadFile(filepath.Join(linkTop, "d", filepath.Base(f)), 0o400, 32, 32)
		wantUnsafe(t, err)
	})
}

func TestReadFileWrongOwner(t *testing.T) {
	_, _, f := standardTree(t)
	for _, uid := range []uint32{ownUID() + 1, 0, 65534, 4294967295} {
		if uid == ownUID() {
			continue
		}
		p := Policy{uid: uid, top: filepath.Dir(filepath.Dir(f))}
		_, err := p.ReadFile(f, 0o400, 32, 32)
		wantUnsafe(t, err)
	}
}

func TestReadFileWritableDirectories(t *testing.T) {
	cases := []struct {
		name    string
		topMode fs.FileMode
		aMode   fs.FileMode
		dMode   fs.FileMode
	}{
		{"Top group-writable", 0o770, 0o755, 0o700},
		{"Top other-writable", 0o707, 0o755, 0o700},
		{"Top world-writable sticky", 0o777 | fs.ModeSticky, 0o755, 0o700},
		{"intermediate group-writable", 0o700, 0o770, 0o700},
		{"intermediate other-writable", 0o700, 0o703, 0o700},
		{"intermediate 0777", 0o700, 0o777, 0o700},
		{"file dir group-writable", 0o700, 0o755, 0o720},
		{"file dir other-writable", 0o700, 0o755, 0o702},
		{"file dir 0750", 0o700, 0o755, 0o750},
		{"file dir 0755", 0o700, 0o755, 0o755},
		{"file dir 0500", 0o700, 0o755, 0o500},
		{"file dir 0711", 0o700, 0o755, 0o711},
		{"file dir setgid", 0o700, 0o755, 0o700 | fs.ModeSetgid},
		{"file dir sticky", 0o700, 0o755, 0o700 | fs.ModeSticky},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, top := testPolicy(t)
			a := filepath.Join(top, "a")
			mustMkdir(t, a, 0o700)
			d := filepath.Join(a, "d")
			mustMkdir(t, d, 0o700)
			f := filepath.Join(d, "f")
			mustWrite(t, f, seedLike, 0o400)
			mustChmod(t, d, tc.dMode)
			mustChmod(t, a, tc.aMode)
			mustChmod(t, top, tc.topMode)
			t.Cleanup(func() { restoreDirs(top, a, d) })
			_, err := p.ReadFile(f, 0o400, 32, 32)
			wantUnsafe(t, err)
		})
	}
}

func TestReadFileModes(t *testing.T) {
	cases := []struct {
		name string
		mode fs.FileMode
	}{
		{"0600", 0o600},
		{"0440", 0o440},
		{"0404", 0o404},
		{"0444", 0o444},
		{"0644", 0o644},
		{"0000", 0o000},
		{"0200", 0o200},
		{"0500", 0o500},
		{"0420 group-writable", 0o420},
		{"0402 other-writable", 0o402},
		{"setuid 04400", 0o400 | fs.ModeSetuid},
		{"setgid 02400", 0o400 | fs.ModeSetgid},
		{"sticky 01400", 0o400 | fs.ModeSticky},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, _, f := standardTree(t)
			mustChmod(t, f, tc.mode)
			t.Cleanup(func() { _ = os.Chmod(f, 0o600) })
			_, err := p.ReadFile(f, 0o400, 32, 32)
			wantUnsafe(t, err)
		})
	}
}

func TestReadFileNotRegular(t *testing.T) {
	t.Run("directory", func(t *testing.T) {
		p, top := testPolicy(t)
		d := filepath.Join(top, "d")
		mustMkdir(t, d, 0o700)
		sub := filepath.Join(d, "f")
		mustMkdir(t, sub, 0o400)
		t.Cleanup(func() { restoreDirs(sub) })
		_, err := p.ReadFile(sub, 0o400, 0, 4096)
		wantUnsafe(t, err)
	})
	t.Run("fifo must not block", func(t *testing.T) {
		p, top := testPolicy(t)
		d := filepath.Join(top, "d")
		mustMkdir(t, d, 0o700)
		fifo := filepath.Join(d, "f")
		if err := unix.Mkfifo(fifo, 0o400); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		mustChmod(t, fifo, 0o400)
		done := make(chan error, 1)
		go func() {
			_, err := p.ReadFile(fifo, 0o400, 0, 32)
			done <- err
		}()
		select {
		case err := <-done:
			wantUnsafe(t, err)
		case <-time.After(5 * time.Second):
			// Unblock the stuck open so the goroutine can finish.
			if w, err := unix.Open(fifo, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); err == nil {
				_ = unix.Close(w)
			}
			t.Fatal("ReadFile blocked on a FIFO (open without O_NONBLOCK before fstat)")
		}
	})
	t.Run("unix socket", func(t *testing.T) {
		p, top := testPolicy(t)
		d := filepath.Join(top, "d")
		mustMkdir(t, d, 0o700)
		sock := filepath.Join(d, "f")
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = unix.Close(fd) }()
		if err := unix.Bind(fd, &unix.SockaddrUnix{Name: sock}); err != nil {
			t.Skipf("bind unix socket (path may be too long): %v", err)
		}
		mustChmod(t, sock, 0o400)
		_, err = p.ReadFile(sock, 0o400, 0, 32)
		wantUnsafe(t, err)
	})
	t.Run("device", func(t *testing.T) {
		if os.Getuid() != 0 {
			t.Skip("creating a device node needs root; covered by the fstat regular-file check")
		}
		p, top := testPolicy(t)
		d := filepath.Join(top, "d")
		mustMkdir(t, d, 0o700)
		dev := filepath.Join(d, "f")
		const devNull = 1<<8 | 3 // major 1, minor 3 (old encoding, fits in int)
		if err := unix.Mknod(dev, unix.S_IFCHR|0o400, devNull); err != nil {
			t.Fatalf("mknod: %v", err)
		}
		_, err := p.ReadFile(dev, 0o400, 0, 32)
		wantUnsafe(t, err)
	})
}

func TestReadFileSizes(t *testing.T) {
	cases := []struct {
		name     string
		size     int
		min, max int64
		ok       bool
	}{
		{"exact 32", 32, 32, 32, true},
		{"at max", 256, 1, 256, true},
		{"at min", 1, 1, 256, true},
		{"empty with min 0", 0, 0, 10, true},
		{"empty with min 1", 0, 1, 256, false},
		{"31 for exact 32", 31, 32, 32, false},
		{"33 for exact 32", 33, 32, 32, false},
		{"0 for exact 32", 0, 32, 32, false},
		{"64 for exact 32", 64, 32, 32, false},
		{"max+1", 257, 1, 256, false},
		{"far over max", 1 << 20, 1, 256, false},
		{"min greater than max", 10, 20, 10, false},
		{"negative min", 10, -1, 20, false},
		{"negative max", 10, 0, -1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, top := testPolicy(t)
			d := filepath.Join(top, "d")
			mustMkdir(t, d, 0o700)
			f := filepath.Join(d, "f")
			mustWrite(t, f, bytes.Repeat([]byte{'x'}, tc.size), 0o400)
			got, err := p.ReadFile(f, 0o400, tc.min, tc.max)
			if tc.ok {
				if err != nil {
					t.Fatalf("ReadFile: %v", err)
				}
				if len(got) != tc.size {
					t.Fatalf("got %d bytes, want %d", len(got), tc.size)
				}
				return
			}
			if err == nil {
				t.Fatalf("size %d with bounds [%d,%d] accepted", tc.size, tc.min, tc.max)
			}
			if got != nil {
				t.Fatal("data returned with error")
			}
		})
	}
}

func TestReadFileMissing(t *testing.T) {
	p, top := testPolicy(t)
	d := filepath.Join(top, "d")
	mustMkdir(t, d, 0o700)
	for _, path := range []string{filepath.Join(d, "nope"), filepath.Join(top, "nodir", "f")} {
		if _, err := p.ReadFile(path, 0o400, 0, 32); err == nil {
			t.Fatalf("missing %s accepted", path)
		}
	}
}

func TestReadFileBadPolicy(t *testing.T) {
	_, top, f := standardTree(t)
	cases := []Policy{
		{uid: ownUID(), top: ""},
		{uid: ownUID(), top: "relative"},
		{uid: ownUID(), top: top + "/"},
		{uid: ownUID(), top: top + "/../" + filepath.Base(top)},
	}
	for _, p := range cases {
		if _, err := p.ReadFile(f, 0o400, 32, 32); err == nil {
			t.Fatalf("policy with Top %q accepted", p.top)
		}
	}
}

// TestReadFileSymlinkSwapRace swaps the target between a valid file and a
// symlink to a file outside Top. The outside content must never be returned,
// whatever the interleaving (check-then-use gap).
func TestReadFileSymlinkSwapRace(t *testing.T) {
	p, top := testPolicy(t)
	d := filepath.Join(top, "d")
	mustMkdir(t, d, 0o700)
	f := filepath.Join(d, "f")
	inside := bytes.Repeat([]byte{'i'}, 32)
	mustWrite(t, f, inside, 0o400)

	outsideDir := t.TempDir()
	mustChmod(t, outsideDir, 0o700)
	outside := filepath.Join(outsideDir, "o")
	mustWrite(t, outside, bytes.Repeat([]byte{'o'}, 32), 0o400)

	regular := filepath.Join(d, "regular")
	link := filepath.Join(d, "link")

	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			_ = os.Remove(link)
			_ = os.Symlink(outside, link)
			_ = os.Rename(link, f)
			_ = os.Remove(regular)
			_ = os.WriteFile(regular, inside, 0o400)
			_ = os.Chmod(regular, 0o400)
			_ = os.Rename(regular, f)
		}
	}()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		got, err := p.ReadFile(f, 0o400, 32, 32)
		if err == nil && !bytes.Equal(got, inside) {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("read content from outside Top through a swapped symlink: %q", got)
		}
	}
	stop.Store(true)
	wg.Wait()
}

func TestOpenDir(t *testing.T) {
	t.Run("happy 0700", func(t *testing.T) {
		p, top := testPolicy(t)
		d := filepath.Join(top, "d")
		mustMkdir(t, d, 0o700)
		dir, err := p.OpenDir(d)
		if err != nil {
			t.Fatalf("OpenDir: %v", err)
		}
		defer func() { _ = dir.Close() }()
		st, err := dir.Stat()
		if err != nil || !st.IsDir() {
			t.Fatalf("returned fd is not a directory: %v", err)
		}
	})
	t.Run("final dir 0750 accepted (no 0700 rule)", func(t *testing.T) {
		p, top := testPolicy(t)
		d := filepath.Join(top, "d")
		mustMkdir(t, d, 0o750)
		dir, err := p.OpenDir(d)
		if err != nil {
			t.Fatalf("OpenDir: %v", err)
		}
		_ = dir.Close()
	})
	t.Run("Top itself", func(t *testing.T) {
		p, top := testPolicy(t)
		dir, err := p.OpenDir(top)
		if err != nil {
			t.Fatalf("OpenDir(Top): %v", err)
		}
		_ = dir.Close()
	})

	refuse := []struct {
		name  string
		build func(t *testing.T, top string) string
	}{
		{"symlink final dir", func(t *testing.T, top string) string {
			d := filepath.Join(top, "d")
			mustMkdir(t, d, 0o700)
			l := filepath.Join(top, "l")
			mustSymlink(t, d, l)
			return l
		}},
		{"symlink final dir outside Top", func(t *testing.T, top string) string {
			l := filepath.Join(top, "l")
			mustSymlink(t, "/etc", l)
			return l
		}},
		{"symlink parent component", func(t *testing.T, top string) string {
			a := filepath.Join(top, "a")
			mustMkdir(t, a, 0o700)
			mustMkdir(t, filepath.Join(a, "d"), 0o700)
			mustSymlink(t, a, filepath.Join(top, "la"))
			return filepath.Join(top, "la", "d")
		}},
		{"final dir group-writable", func(t *testing.T, top string) string {
			d := filepath.Join(top, "d")
			mustMkdir(t, d, 0o770)
			return d
		}},
		{"final dir other-writable", func(t *testing.T, top string) string {
			d := filepath.Join(top, "d")
			mustMkdir(t, d, 0o757)
			return d
		}},
		{"parent group-writable", func(t *testing.T, top string) string {
			a := filepath.Join(top, "a")
			mustMkdir(t, a, 0o700)
			mustMkdir(t, filepath.Join(a, "d"), 0o700)
			mustChmod(t, a, 0o775)
			return filepath.Join(a, "d")
		}},
		{"regular file", func(t *testing.T, top string) string {
			f := filepath.Join(top, "f")
			mustWrite(t, f, []byte("x"), 0o400)
			return f
		}},
		{"missing", func(t *testing.T, top string) string { return filepath.Join(top, "nope") }},
		{"relative", func(t *testing.T, top string) string { return "d" }},
		{"dotdot", func(t *testing.T, top string) string {
			mustMkdir(t, filepath.Join(top, "d"), 0o700)
			return top + "/d/../d"
		}},
		{"trailing slash", func(t *testing.T, top string) string {
			mustMkdir(t, filepath.Join(top, "d"), 0o700)
			return top + "/d/"
		}},
		{"outside Top", func(t *testing.T, top string) string { return "/tmp" }},
		{"parent of Top", func(t *testing.T, top string) string { return filepath.Dir(top) }},
	}
	for _, tc := range refuse {
		t.Run(tc.name, func(t *testing.T) {
			p, top := testPolicy(t)
			path := tc.build(t, top)
			t.Cleanup(func() {
				_ = filepath.Walk(top, func(p string, info fs.FileInfo, err error) error {
					if err == nil && info.IsDir() {
						restoreDirs(p)
					}
					return nil
				})
			})
			dir, err := p.OpenDir(path)
			if err == nil {
				_ = dir.Close()
				t.Fatalf("OpenDir(%q) accepted", path)
			}
			if dir != nil {
				t.Fatal("non-nil *os.File with error")
			}
		})
	}
	t.Run("wrong uid", func(t *testing.T) {
		_, top := testPolicy(t)
		d := filepath.Join(top, "d")
		mustMkdir(t, d, 0o700)
		p := Policy{uid: ownUID() + 1, top: top}
		_, err := p.OpenDir(d)
		wantUnsafe(t, err)
	})
	t.Run("symlink final dir wraps ErrUnsafe", func(t *testing.T) {
		p, top := testPolicy(t)
		d := filepath.Join(top, "d")
		mustMkdir(t, d, 0o700)
		l := filepath.Join(top, "l")
		mustSymlink(t, d, l)
		_, err := p.OpenDir(l)
		wantUnsafe(t, err)
	})
}

// ownUID is the test process uid as uint32, bounds-checked.
func ownUID() uint32 {
	u := os.Getuid()
	if u < 0 || u > math.MaxUint32 {
		panic("uid out of range")
	}
	return uint32(u)
}

// restoreDirs gives test directories back owner rwx so t.TempDir cleanup can
// remove them after a test narrowed or widened their modes.
func restoreDirs(paths ...string) {
	for _, p := range paths {
		_ = os.Chmod(p, dirRestoreMode)
	}
}

var dirRestoreMode fs.FileMode = 0o700
