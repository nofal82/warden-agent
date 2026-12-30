package main

import (
	"errors"
	"fmt"
	"io"
	"path"

	"golang.org/x/sys/unix"

	"github.com/nofal82/warden-agent/internal/identity"
)

var (
	// errPrevious: a marker of a previous installation exists (R19), or
	// a phase B target appeared after phase A checked it.
	errPrevious = errors.New("warden-admin: a previous installation exists")
	// errOutbox: the outbox filesystem or /var/lib/warden-agent fails
	// R29 or R30.
	errOutbox = errors.New("warden-admin: outbox check failed")
	// errWrite: a phase B write failed; the server holds inert Warden
	// files and no unit (R33), removed by the partial cleanup of §5.4a.
	errWrite = errors.New("warden-admin: install stopped part-way")
	// errNoManifest: the enrollment bundle carries no manifest (R22). It
	// does not wrap identity.ErrEnrollBundle: the bundle is well formed,
	// and the installer refuses what it lacks.
	errNoManifest = errors.New("warden-admin: R22: the enrollment bundle carries no manifest")
)

// outboxFS is what R29 checks about the outbox mount point.
type outboxFS struct {
	totalBytes uint64 // statfs size of the filesystem
	separate   bool   // a different device from its parent directory
}

const (
	maxAccountsBytes = 4 << 20
	outboxBudget     = 96 << 20 // OUTBOX_STORAGE_BUDGET (R28)
)

// dirs are the directory descriptors phase A checked; phase B writes
// only through them, so a path swapped after the check (the agent can
// write /var/lib/warden-agent) is never followed (R23; agent-identity
// R34b).
type dirs struct {
	bundleDir, etc, systemd, usrLocal, sbin, varLib, agent, outbox int
	logDir, logFile                                                int // R1: /var/log/nginx and its error.log (-1 when absent)
}

func (d *dirs) close() {
	for _, fd := range []int{d.bundleDir, d.etc, d.systemd, d.usrLocal, d.sbin, d.varLib, d.agent, d.outbox, d.logDir, d.logFile} {
		closeFD(fd)
	}
}

// installState is what phase A checked and phase B writes: exactly the
// bytes read once (R21a) and the descriptors that were checked.
type installState struct {
	b          *identity.EnrollBundle
	files      bundleFiles
	trust      *verifiedTrust
	acct       accounts
	fd         dirs
	bundleName string
	bundleStat unix.Stat_t // the enrollment bundle as read, for R27
	binding    []byte      // executor-binding, once the seed exists
}

func newInstallState() *installState {
	return &installState{fd: dirs{-1, -1, -1, -1, -1, -1, -1, -1, -1, -1}}
}

// rootSteps are §5.2 step 1, printed after a successful install (R27).
const rootSteps = `Root steps now (agent-packaging §5.2 step 1, in this order):
  systemctl daemon-reload
  systemctl enable --now warden-executor.service
  systemctl enable --now warden-agent.service
The enrollment bundle file was removed; remove every other copy of it.
`

// install runs §5.1: phase A (checks, no write), then phase B (the
// writes), then R27. A refusal or a stop leaves the enrollment bundle in
// place and says so.
func install(e env, args []string, stdout, stderr io.Writer) error {
	s := newInstallState()
	defer s.fd.close()
	defer func() {
		if s.b != nil {
			s.b.Wipe()
		}
	}()
	err := phaseA(e, args, s)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "warden-admin install: %v\n", err)
		if !errors.Is(err, errArgs) {
			_, _ = fmt.Fprintln(stderr, "Nothing was written. The enrollment bundle is still in place and holds a live token (R27).")
		}
		return err
	}
	fp, err := phaseB(e, s)
	if err == nil {
		if err = removeBundle(s); err != nil {
			_, _ = fmt.Fprintf(stderr, "warden-admin install: every file and unit was written, but: %v\nThe enrollment bundle file is still in place and holds a live token: remove it and every copy (R27).\n", err)
			return err
		}
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "warden-admin install: %v\n", err)
		_, _ = fmt.Fprintln(stderr, "No unit was written unless all files were. The enrollment bundle is still in place and holds a live token (R27); remove what phase B wrote, including the R1 ACL entries on /var/log/nginx, with the partial cleanup of agent-packaging §5.4a, then install again with a new bundle.")
		return err
	}
	_, _ = fmt.Fprintf(stdout, "warden-admin install: installed.\nResult key fingerprint: %s\n%s", fp, rootSteps)
	return nil
}

func phaseA(e env, args []string, s *installState) error {
	// Step 1: uid 0 was checked by runMain; arguments (§4.6).
	a, err := parseInstallArgs(args)
	if err != nil {
		return err
	}
	// Step 2: the enrollment bundle, read once (R21a).
	raw, err := readEnrollmentBundle(e, a.EnrollmentBundle, s)
	if err != nil {
		return err
	}
	s.b, err = identity.DecodeEnrollBundle(raw, e.now())
	clear(raw)
	if err != nil {
		return err
	}
	// R22: without the first signed manifest every envelope would stay
	// refused, so the bundle is refused before any write (Go reviewer
	// round 7, item 37).
	if s.b.Manifest == nil {
		return errNoManifest
	}
	// Step 3: trust verification, R21 steps 1–6.
	if s.files, s.trust, err = checkTrust(e, a, s.b.ControlPlaneCADER); err != nil {
		return err
	}
	// Step 4: accounts (R1–R3).
	af, err := readAccountFiles(e)
	if err != nil {
		return err
	}
	if s.acct, err = checkAccounts(af, e.homeWritable); err != nil {
		return err
	}
	// Step 5: the outbox and /var/lib/warden-agent (R29, R30).
	if err := checkAgentState(e, s); err != nil {
		return err
	}
	// Step 6: no previous installation (R19), through the same
	// descriptors phase B writes through.
	if err := checkNoPreviousInstall(s); err != nil {
		return err
	}
	// R1: the log directory the agent is granted read on.
	return checkLogACL(e, s)
}

// readAccountFiles reads the three R3 files from e.root/etc.
func readAccountFiles(e env) (accountFiles, error) {
	dfd, err := openPath(e, "/etc")
	if err != nil {
		return accountFiles{}, err
	}
	defer closeFD(dfd)
	var f accountFiles
	for _, p := range []struct {
		name string
		dst  *[]byte
	}{{"passwd", &f.Passwd}, {"group", &f.Group}, {"shadow", &f.Shadow}} {
		if *p.dst, err = readFileAt(dfd, p.name, "/etc/"+p.name, e.rootUID, specialBits|noGroupOtherWrite, maxAccountsBytes); err != nil {
			return accountFiles{}, err
		}
	}
	return f, nil
}

// checkNoPreviousInstall is R19: any marker present (of any type, a
// symlink included) refuses. Phase B creates each with mkdirat or a
// no-replace rename, so one that appears later refuses too.
func checkNoPreviousInstall(s *installState) error {
	markers := []struct {
		fd      int
		dir     string
		entries []string
	}{
		{s.fd.etc, "etc", []string{"warden-executor", "warden-agent"}},
		{s.fd.varLib, "var/lib", []string{"warden-executor"}},
		{s.fd.agent, "var/lib/warden-agent", []string{"identity"}},
		{s.fd.outbox, "var/lib/warden-agent/outbox", []string{"queue"}},
		{s.fd.usrLocal, "usr/local", []string{"libexec/warden/warden-agent", "libexec/warden/warden-executor"}},
		{s.fd.sbin, "usr/local/sbin", []string{"warden-admin"}},
		{s.fd.systemd, "etc/systemd/system", []string{unitNameAgent, unitNameExecutor, unitNameMount}},
	}
	for _, m := range markers {
		for _, name := range m.entries {
			var st unix.Stat_t
			err := unix.Fstatat(m.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
			switch {
			case err == nil:
				return fmt.Errorf("%w: /%s/%s exists (R19; M2 supports fresh installs only)", errPrevious, m.dir, name)
			case !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTDIR):
				return fmt.Errorf("%w: /%s/%s cannot be checked: %w", errPrevious, m.dir, name, err)
			}
		}
	}
	return nil
}

// checkAgentState is R29 and R30: /var/lib/warden-agent owned by the
// agent, mode 0700; the outbox mount point owned by root, a separate
// filesystem of 1 byte to 96 MiB, with no queue entry. It also opens the
// other directories phase B writes into, and keeps every descriptor in s;
// s.acct must be set.
func checkAgentState(e env, s *installState) error {
	var err error
	for _, p := range []struct {
		dst *int
		abs string
	}{{&s.fd.etc, "/etc"}, {&s.fd.varLib, "/var/lib"}, {&s.fd.systemd, "/etc/systemd/system"}, {&s.fd.usrLocal, "/usr/local"}, {&s.fd.sbin, "/usr/local/sbin"}} {
		if *p.dst, err = openPath(e, p.abs); err != nil {
			return err
		}
	}
	if s.fd.agent, err = openDir(s.fd.varLib, "warden-agent", "/var/lib/warden-agent", int(s.acct.AgentUID), 0); err != nil {
		return fmt.Errorf("%w: %w (R30)", errOutbox, err)
	}
	if err := checkMode(s.fd.agent, "/var/lib/warden-agent", 0o700); err != nil {
		return err
	}
	if s.fd.outbox, err = openDir(s.fd.agent, "outbox", "/var/lib/warden-agent/outbox", e.rootUID, noGroupOtherWrite); err != nil {
		return fmt.Errorf("%w: %w (R29)", errOutbox, err)
	}
	fs, err := e.outboxFS(s.fd.agent, s.fd.outbox)
	switch {
	case err != nil:
		return fmt.Errorf("%w: outbox filesystem: %w", errOutbox, err)
	case !fs.separate:
		return fmt.Errorf("%w: the outbox is not a separate filesystem; mount the outbox image first (R29)", errOutbox)
	case fs.totalBytes == 0 || fs.totalBytes > outboxBudget:
		return fmt.Errorf("%w: the outbox filesystem is %d bytes, want 1 to %d (R29)", errOutbox, fs.totalBytes, outboxBudget)
	}
	var st unix.Stat_t
	switch err := unix.Fstatat(s.fd.outbox, "queue", &st, unix.AT_SYMLINK_NOFOLLOW); {
	case err == nil:
		return fmt.Errorf("%w: the outbox already holds a queue entry (R29)", errOutbox)
	case !errors.Is(err, unix.ENOENT):
		return fmt.Errorf("%w: the outbox queue entry cannot be checked: %w (R29)", errOutbox, err)
	}
	return nil
}

func checkMode(fd int, display string, want uint32) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("warden-admin: stat %s: %w", display, err)
	}
	if st.Mode&0o7777 != want {
		return fmt.Errorf("%w: %s has mode %04o, want %04o (R30)", errOutbox, display, st.Mode&0o7777, want)
	}
	return nil
}

// statOutboxFS is the production outboxFS: fstat of both directories for
// the device, fstatfs of the mount point for the size.
func statOutboxFS(parentFD, fd int) (outboxFS, error) {
	var p, m unix.Stat_t
	if err := unix.Fstat(parentFD, &p); err != nil {
		return outboxFS{}, err
	}
	if err := unix.Fstat(fd, &m); err != nil {
		return outboxFS{}, err
	}
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		return outboxFS{}, err
	}
	total := st.Blocks * uint64(st.Bsize) // #nosec G115 -- Bsize is a positive block size
	return outboxFS{totalBytes: total, separate: p.Dev != m.Dev}, nil
}

// homeWritable is the production homeWritableFunc (R1). It fails
// closed where the agent could make or change its home:
//   - an existing home (a symlink followed, as the agent would) decides
//     by the write bit that applies to uid and gids, and any POSIX ACL
//     counts as writable;
//   - a dangling symlink counts as writable (its target could be made);
//   - a home that does not exist is judged by its nearest existing
//     ancestor, where the agent could create it.
func homeWritable(home string, uid uint32, gids []uint32) (bool, error) {
	for p := path.Clean(home); ; p = path.Dir(p) {
		var st unix.Stat_t
		err := unix.Stat(p, &st)
		if err == nil {
			acl, err := hasACL(p)
			if err != nil || acl {
				return true, err
			}
			return writableBy(st, uid, gids), nil
		}
		if !errors.Is(err, unix.ENOENT) {
			return false, err
		}
		if unix.Lstat(p, &st) == nil {
			return true, nil
		}
		if p == "/" {
			return false, nil
		}
	}
}

func writableBy(st unix.Stat_t, uid uint32, gids []uint32) bool {
	switch {
	case st.Uid == uid:
		return st.Mode&0o200 != 0
	case contains(gids, st.Gid):
		return st.Mode&0o020 != 0
	}
	return st.Mode&0o002 != 0
}

// hasACL: an access ACL beyond the mode bits is present. A filesystem
// without xattr support has none.
func hasACL(p string) (bool, error) {
	_, err := unix.Getxattr(p, "system.posix_acl_access", nil)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP):
		return false, nil
	}
	return false, fmt.Errorf("read ACL of the home: %w", err)
}

func contains(s []uint32, v uint32) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
