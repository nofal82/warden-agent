package rootfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// ErrLockHeld: another process (the recovery tool) holds the R34a lock.
var ErrLockHeld = errors.New("lock held by another process")

// WriteFile replaces path atomically (action-envelope §4.4a): b goes to
// path.tmp, created with O_CREAT|O_EXCL|O_NOFOLLOW and mode, which is
// fsynced and renamed over path, then the directory is fsynced. The caller
// holds the R34a lock, so a leftover temp file is its own and is removed
// first. On failure the temp file is removed and path is unchanged.
func (p Policy) WriteFile(path string, b []byte, mode fs.FileMode) error {
	dir, err := p.walk(filepath.Dir(path), true)
	if err != nil {
		return err
	}
	defer closeQuietly(dir)
	dfd, name := int(dir.Fd()), filepath.Base(path)
	tmp := name + ".tmp"
	if err := unix.Unlinkat(dfd, tmp, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove leftover %s: %w", tmp, err)
	}
	fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(mode))
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	f := os.NewFile(uintptr(fd), tmp)
	// The exact mode, whatever the process umask (the unit sets 0077).
	if err = unix.Fchmod(fd, uint32(mode)); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = unix.Renameat(dfd, tmp, dfd, name)
	}
	if err == nil {
		if err = dir.Sync(); err != nil {
			return fmt.Errorf("sync directory of %s: %w", path, err)
		}
		return nil
	}
	_ = unix.Unlinkat(dfd, tmp, 0) // best effort; the next writer removes it too
	return fmt.Errorf("replace %s: %w", path, err)
}

// Lock opens the R34a lock file (root, mode 0600, in a 0700 directory) and
// takes an exclusive flock without waiting. The lock lasts while the
// returned file is open. A missing file is fs.ErrNotExist; a lock held
// elsewhere is ErrLockHeld.
func (p Policy) Lock(path string) (*os.File, error) {
	dir, err := p.walk(filepath.Dir(path), true)
	if err != nil {
		return nil, err
	}
	defer closeQuietly(dir)
	fd, err := unix.Openat(int(dir.Fd()), filepath.Base(path), unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, fmt.Errorf("%s: %w", path, fs.ErrNotExist)
	} else if err != nil {
		return nil, unsafef("open %s: %v", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != p.uid || st.Mode&0o7777 != 0o600 || st.Nlink != 1 {
		closeQuietly(f)
		return nil, unsafef("%s is not a root-owned 0600 regular file with one link", path)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		closeQuietly(f)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrLockHeld
		}
		return nil, fmt.Errorf("flock %s: %w", path, err)
	}
	return f, nil
}
