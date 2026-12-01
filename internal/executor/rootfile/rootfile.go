package rootfile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// ErrUnsafe wraps every refusal of a path, directory or file.
var ErrUnsafe = errors.New("unsafe root file")

// Policy names who must own every directory and file, and where the walk
// starts. Its fields are unexported: the shipped binary can only build the
// production policy. Tests build others with ForTest, which exists only
// under the wardentest build tag (testpolicy.go).
type Policy struct {
	uid uint32
	top string
}

// Production is root ownership checked from "/" down (action-envelope R10).
func Production() Policy { return Policy{uid: 0, top: "/"} }

// UID is the owner every checked directory and file must have.
func (p Policy) UID() uint32 { return p.uid }

// Top is the directory the walk starts from.
func (p Policy) Top() string { return p.top }

func unsafef(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrUnsafe}, args...)...)
}

// ReadFile reads a file with one link whose permission bits are exactly
// mode and whose size lies in [minSize, maxSize]. Its directory must have
// mode 0700. A missing file is fs.ErrNotExist.
func (p Policy) ReadFile(path string, mode fs.FileMode, minSize, maxSize int64) ([]byte, error) {
	return p.readFile(path, mode, minSize, maxSize, true)
}

// ReadPublicFile is ReadFile for a root file in a directory that others may
// read (/etc/warden-agent/, agent-packaging §4.3): the walk still refuses a
// group- or other-writable directory.
func (p Policy) ReadPublicFile(path string, mode fs.FileMode, minSize, maxSize int64) ([]byte, error) {
	return p.readFile(path, mode, minSize, maxSize, false)
}

func (p Policy) readFile(path string, mode fs.FileMode, minSize, maxSize int64, dir0700 bool) ([]byte, error) {
	if minSize < 0 || maxSize < minSize {
		return nil, unsafef("size bounds [%d, %d] are invalid", minSize, maxSize)
	}
	// filepath.Dir cleans its result, so the whole path is checked first.
	if rel, err := p.relative(path); err != nil {
		return nil, err
	} else if rel == "." {
		return nil, unsafef("path %q is the top directory itself", path)
	}
	dir, err := p.walk(filepath.Dir(path), dir0700)
	if err != nil {
		return nil, err
	}
	defer closeQuietly(dir)
	// Refuse a FIFO or device before opening it, so the open itself has no
	// side effect; the descriptor is checked again after the open. Between
	// this stat and the open only root can swap the entry, because its
	// directory was checked to be root-owned and 0700; a device swapped in
	// by root could still be opened once (accepted, security review #74).
	var pre unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), filepath.Base(path), &pre, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
		return nil, fmt.Errorf("%s: %w", path, fs.ErrNotExist)
	} else if err != nil {
		return nil, unsafef("stat %s: %v", path, err)
	}
	if pre.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, unsafef("%s is not a regular file", path)
	}
	fd, err := unix.Openat(int(dir.Fd()), filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, unsafef("open %s: %v", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer closeQuietly(f)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, unsafef("fstat %s: %v", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, unsafef("%s is not a regular file", path)
	}
	if st.Uid != p.uid || st.Nlink != 1 {
		return nil, unsafef("%s owned by uid %d with %d links", path, st.Uid, st.Nlink)
	}
	if fs.FileMode(st.Mode&0o7777) != mode {
		return nil, unsafef("%s has mode %#o, want %#o", path, st.Mode&0o7777, mode)
	}
	if st.Size < minSize || st.Size > maxSize {
		return nil, unsafef("%s has size %d, want %d to %d", path, st.Size, minSize, maxSize)
	}
	// Read one byte more than allowed so a file that grew after fstat is seen.
	b, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(b)) != st.Size {
		return nil, unsafef("%s changed size while read", path)
	}
	return b, nil
}

// OpenDir returns the directory at path, checked like every directory of
// the walk, for callers that set its owner and mode themselves (R12).
func (p Policy) OpenDir(path string) (*os.File, error) {
	return p.walk(path, false)
}

// walk opens path one component at a time from p.top. When final0700 is
// set, the last directory must have mode exactly 0700 (a Warden directory).
func (p Policy) walk(path string, final0700 bool) (*os.File, error) {
	rel, err := p.relative(path)
	if err != nil {
		return nil, err
	}
	cur, err := openDir(unix.AT_FDCWD, p.top)
	if err != nil {
		return nil, err
	}
	parts := []string{}
	if rel != "." {
		parts = strings.Split(rel, "/")
	}
	for i := 0; ; i++ {
		last := i == len(parts)
		if err := p.checkDir(cur, last && final0700); err != nil {
			closeQuietly(cur)
			return nil, err
		}
		if last {
			return cur, nil
		}
		next, err := openDir(int(cur.Fd()), parts[i])
		closeQuietly(cur)
		if err != nil {
			return nil, err
		}
		cur = next
	}
}

func (p Policy) relative(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !filepath.IsAbs(p.top) || filepath.Clean(p.top) != p.top {
		return "", unsafef("path %q or top %q is not absolute and clean", path, p.top)
	}
	rel, err := filepath.Rel(p.top, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", unsafef("path %q is outside %q", path, p.top)
	}
	return rel, nil
}

func (p Policy) checkDir(d *os.File, exact0700 bool) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(d.Fd()), &st); err != nil {
		return unsafef("fstat %s: %v", d.Name(), err)
	}
	if st.Uid != p.uid {
		return unsafef("directory %s owned by uid %d", d.Name(), st.Uid)
	}
	if st.Mode&0o022 != 0 {
		return unsafef("directory %s is group- or other-writable", d.Name())
	}
	if exact0700 && st.Mode&0o7777 != 0o700 {
		return unsafef("directory %s has mode %#o, want 0700", d.Name(), st.Mode&0o7777)
	}
	return nil
}

func openDir(at int, name string) (*os.File, error) {
	fd, err := unix.Openat(at, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, unsafef("open directory %s: %v", name, err)
	}
	return os.NewFile(uintptr(fd), name), nil
}

// closeQuietly closes a read-only descriptor; a close error on it loses no
// data, so it is not reported.
func closeQuietly(f *os.File) { _ = f.Close() }
