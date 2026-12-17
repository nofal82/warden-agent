package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/nofal82/warden-agent/internal/trustdoc"
)

// errUnsafe: an input or a directory fails an owner, mode, type, link or
// size check (§4.6, R21a).
var errUnsafe = errors.New("warden-admin: unsafe file or directory")

// env is everything install depends on outside its arguments. Production
// uses root "/" and uid 0; tests use a temporary directory and their own
// uid, which is why the owner is a parameter.
type env struct {
	root         string // filesystem root; every absolute path is under it
	rootUID      int    // required owner of inputs and system directories
	now          func() time.Time
	arch         string // runtime.GOARCH: amd64 or arm64
	outboxFS     func(parentFD, fd int) (outboxFS, error)
	homeWritable homeWritableFunc
	rootGID      int       // group of every root-owned file written (0 in production)
	rand         io.Reader // crypto/rand.Reader: the result seed (R24)
	// afterWrite is a test seam, nil in production: called after each
	// phase B entry (file or directory) is durable, with its path relative
	// to root; an error stops phase B there.
	afterWrite func(rel string) error
	// setxattr is unix.Fsetxattr in production (nil); tests inject
	// failures to prove the R1 ACL rollback.
	setxattr func(fd int, attr string, data []byte, flags int) error
}

// maxEnrollBundleBytes is agent-identity §4.3's 64 KiB.
const maxEnrollBundleBytes = 64 << 10

const (
	dirFlags  = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	readFlags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NOCTTY | unix.O_NONBLOCK
	// Directories on an input's path: owned by root, not group- or
	// other-writable, so nobody else can swap an entry (R21a).
	noGroupOtherWrite = 0o022
	// No setuid, setgid or sticky bit on an input file.
	specialBits    = 0o7000
	maxBinaryBytes = 64 << 20 // signing-and-updates §4.7
	// No spec cap (#108): 4 KiB bounds the read; the exact content check
	// is R21 step 1 (canonical PEM).
	maxRootKeyBytes = 4096
)

// openPath opens the directory abs below e.root one component at a time,
// never following a symlink, each owned by e.rootUID and not group- or
// other-writable.
func openPath(e env, abs string) (int, error) {
	fd, err := openDir(unix.AT_FDCWD, e.root, "/", e.rootUID, noGroupOtherWrite)
	if err != nil {
		return -1, err
	}
	rel := strings.TrimPrefix(abs, "/")
	if rel == "" {
		return fd, nil
	}
	display := ""
	for _, part := range strings.Split(rel, "/") {
		display += "/" + part
		next, err := openDir(fd, part, display, e.rootUID, noGroupOtherWrite)
		closeFD(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

// readFileAt reads name in dfd once (R21a): O_NOFOLLOW, a regular file
// with one link, owned by owner, none of the forbidden mode bits, at most
// limit bytes. The type is checked before the open too, so a device node
// or FIFO an attacker cannot place anyway is never opened; the checks
// after the open are on the descriptor that is read.
func readFileAt(dfd int, name, display string, owner int, forbidden uint32, limit int64, modes ...uint32) ([]byte, error) {
	data, _, err := readFileStat(dfd, name, display, owner, forbidden, limit, modes...)
	return data, err
}

// readFileStat is readFileAt that also returns the descriptor's stat.
func readFileStat(dfd int, name, display string, owner int, forbidden uint32, limit int64, modes ...uint32) ([]byte, unix.Stat_t, error) {
	var pre, st unix.Stat_t
	if err := unix.Fstatat(dfd, name, &pre, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, st, openErr(display, err)
	}
	if pre.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, st, fmt.Errorf("%w: %s is not a regular file", errUnsafe, display)
	}
	if err := exactMode(pre, display, modes); err != nil {
		return nil, st, err
	}
	fd, err := unix.Openat(dfd, name, readFlags, 0)
	if err != nil {
		return nil, st, openErr(display, err)
	}
	f := os.NewFile(uintptr(fd), display)
	defer func() { _ = f.Close() }()
	if err := checkFD(fd, display, unix.S_IFREG, owner, forbidden); err != nil {
		return nil, st, err
	}
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, st, fmt.Errorf("warden-admin: stat %s: %w", display, err)
	}
	if err := exactMode(st, display, modes); err != nil {
		return nil, st, err
	}
	if st.Size > limit {
		return nil, st, fmt.Errorf("%w: %s is over %d bytes", errUnsafe, display, limit)
	}
	// LimitReader stays as the backstop for a file that grows after fstat.
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		clear(data)
		return nil, st, fmt.Errorf("warden-admin: read %s: %w", display, err)
	}
	if int64(len(data)) > limit {
		clear(data)
		return nil, st, fmt.Errorf("%w: %s is over %d bytes", errUnsafe, display, limit)
	}
	return data, st, nil
}

// readEnrollmentBundle reads the --enrollment-bundle file once (§4.6,
// R21a): no symlink in the path, regular, one link, owned by e.rootUID,
// mode 0600 or 0400, at most 64 KiB. It keeps the directory descriptor
// and the file's identity for the removal of R27.
func readEnrollmentBundle(e env, abs string, s *installState) ([]byte, error) {
	var err error
	if s.fd.bundleDir, err = openPath(e, path.Dir(abs)); err != nil {
		return nil, err
	}
	s.bundleName = path.Base(abs)
	// Exactly 0600 or 0400 (§4.6).
	data, st, err := readFileStat(s.fd.bundleDir, s.bundleName, abs, e.rootUID, specialBits|0o177, maxEnrollBundleBytes, 0o600, 0o400)
	s.bundleStat = st
	return data, err
}

// exactMode: with modes given, the permission bits must be one of them,
// checked before the open (a clear refusal) and on the open descriptor.
func exactMode(st unix.Stat_t, display string, modes []uint32) error {
	if len(modes) == 0 {
		return nil
	}
	m := st.Mode & 0o7777
	for _, want := range modes {
		if m == want {
			return nil
		}
	}
	return fmt.Errorf("%w: %s has mode %04o, want one of %04o", errUnsafe, display, m, modes)
}

// checkTrust is §5.1 phase A step 3: the install bundle, read once
// (R21a), then R21 steps 1–6. controlPlaneCA is the DER of the
// enrollment bundle's controlplane_ca. It writes nothing; phase B writes
// the returned bytes.
func checkTrust(e env, a installArgs, controlPlaneCA []byte) (bundleFiles, *verifiedTrust, error) {
	f, err := readInstallBundle(e, a.InstallBundle)
	if err != nil {
		return bundleFiles{}, nil, err
	}
	t, err := verifyTrust(f, a, controlPlaneCA, e.arch, e.now())
	return f, t, err
}

// readInstallBundle reads every install-bundle file once (§4.6, R21a).
// The directory is owned by e.rootUID, not group- or other-writable, not
// a symlink; an entry that is not an install-bundle name refuses.
func readInstallBundle(e env, abs string) (bundleFiles, error) {
	dfd, err := openPath(e, abs)
	if err != nil {
		return bundleFiles{}, err
	}
	defer closeFD(dfd)
	names, err := listDir(dfd, abs)
	if err != nil {
		return bundleFiles{}, err
	}
	f := bundleFiles{Binaries: map[string][]byte{}}
	limits := map[string]struct {
		dst   *[]byte
		limit int64
	}{
		fileRootKey: {&f.RootKey, maxRootKeyBytes},
		fileKeyset:  {&f.Keyset, trustdoc.MaxKeysetBytes},
		fileCatalog: {&f.Catalog, trustdoc.MaxCatalogBytes},
		fileRelease: {&f.Release, trustdoc.MaxReleaseBytes},
	}
	for _, n := range names {
		display := abs + "/" + n
		if l, ok := limits[n]; ok {
			if *l.dst, err = readFileAt(dfd, n, display, e.rootUID, specialBits|noGroupOtherWrite, l.limit); err != nil {
				return bundleFiles{}, err
			}
			continue
		}
		if !isBinaryName(n, e.arch) {
			// %q: the name comes from the unverified bundle and could carry
			// terminal control sequences.
			return bundleFiles{}, fmt.Errorf("%w: %q is not an install-bundle file", errUnsafe, display)
		}
		if f.Binaries[n], err = readFileAt(dfd, n, display, e.rootUID, specialBits|noGroupOtherWrite, maxBinaryBytes); err != nil {
			return bundleFiles{}, err
		}
	}
	return f, nil
}

// isBinaryName: only this architecture's §4.1 names; another arch's
// binary is an unknown entry (fail closed).
func isBinaryName(n, arch string) bool {
	for _, b := range binaryNames(arch) {
		if n == b {
			return true
		}
	}
	return false
}

// listDir lists dfd's entries without reopening it by path.
func listDir(dfd int, display string) ([]string, error) {
	dup, err := unix.Dup(dfd)
	if err != nil {
		return nil, fmt.Errorf("warden-admin: dup: %w", err)
	}
	d := os.NewFile(uintptr(dup), display)
	defer func() { _ = d.Close() }()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return nil, fmt.Errorf("warden-admin: list %s: %w", display, err)
	}
	return names, nil
}

func openDir(dfd int, name, display string, owner int, forbidden uint32) (int, error) {
	fd, err := unix.Openat(dfd, name, dirFlags, 0)
	if err != nil {
		return -1, openErr(display, err)
	}
	if err := checkFD(fd, display, unix.S_IFDIR, owner, forbidden); err != nil {
		closeFD(fd)
		return -1, err
	}
	return fd, nil
}

func checkFD(fd int, display string, kind uint32, owner int, forbidden uint32) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("warden-admin: stat %s: %w", display, err)
	}
	switch {
	case st.Mode&unix.S_IFMT != kind:
		return fmt.Errorf("%w: %s has the wrong file type", errUnsafe, display)
	case int64(st.Uid) != int64(owner):
		return fmt.Errorf("%w: %s is owned by uid %d, want %d", errUnsafe, display, st.Uid, owner)
	case st.Mode&forbidden != 0:
		return fmt.Errorf("%w: %s has mode %04o", errUnsafe, display, st.Mode&0o7777)
	case kind == unix.S_IFREG && st.Nlink != 1:
		return fmt.Errorf("%w: %s has %d hard links", errUnsafe, display, st.Nlink)
	}
	return nil
}

// openErr reports a symlink (ELOOP, or ENOTDIR for a symlink opened as a
// directory) as errUnsafe and keeps "does not exist" testable.
func openErr(display string, err error) error {
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return fmt.Errorf("%w: %s is a symlink or not a directory", errUnsafe, display)
	}
	return &os.PathError{Op: "open", Path: display, Err: err}
}

func closeFD(fd int) {
	if fd >= 0 {
		_ = unix.Close(fd)
	}
}
