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
	// errPrevious: a marker of a previous installation exists (R19).
	errPrevious = errors.New("warden-admin: a previous installation exists")
	// errOutbox: the outbox filesystem or /var/lib/warden-agent fails
	// R29 or R30.
	errOutbox = errors.New("warden-admin: outbox check failed")
	// errPhaseB: every phase A check passed, but this build has no phase
	// B (#108 part 1b), so it writes nothing.
	errPhaseB = errors.New("warden-admin: all checks passed; this build does not write (phase B is not built yet)")
	// errWrite: a phase B write failed; the server holds inert Warden
	// files and no unit (R33), cleaned up by §5.4a.
	errWrite = errors.New("warden-admin: install stopped part-way")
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

// install runs §5.1 phase A in order and returns the first refusal, or
// errPhaseB when every check passed. It never writes.
func install(e env, args []string, stdout, out io.Writer) error {
	_ = stdout
	err := phaseA(e, args)
	if err == nil {
		err = errPhaseB
	}
	_, _ = fmt.Fprintf(out, "warden-admin install: %v\n", err)
	if !errors.Is(err, errArgs) {
		_, _ = fmt.Fprintln(out, "Nothing was written. The enrollment bundle is still in place and holds a live token (R27).")
	}
	return err
}

func phaseA(e env, args []string) error {
	// Step 1: uid 0 was checked by runMain; arguments (§4.6).
	a, err := parseInstallArgs(args)
	if err != nil {
		return err
	}
	// Step 2: the enrollment bundle, read once (R21a).
	raw, err := readEnrollmentBundle(e, a.EnrollmentBundle)
	if err != nil {
		return err
	}
	b, err := identity.DecodeEnrollBundle(raw, e.now())
	clear(raw)
	if err != nil {
		return err
	}
	defer b.Wipe()
	// Step 3: trust verification, R21 steps 1–6.
	if _, err := checkTrust(e, a, b.ControlPlaneCADER); err != nil {
		return err
	}
	// Step 4: accounts (R1–R3).
	af, err := readAccountFiles(e)
	if err != nil {
		return err
	}
	acct, err := checkAccounts(af, e.homeWritable)
	if err != nil {
		return err
	}
	// Step 5: the outbox and /var/lib/warden-agent (R29, R30).
	if err := checkAgentState(e, acct); err != nil {
		return err
	}
	// Step 6: no previous installation (R19).
	return checkNoPreviousInstall(e)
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

// previousMarkers are R19's markers of a previous installation, relative
// to the root. The R30 prerequisites are not markers.
var previousMarkers = []string{
	"etc/warden-executor", "var/lib/warden-executor", "etc/warden-agent",
	"var/lib/warden-agent/identity", "var/lib/warden-agent/outbox/queue",
	"usr/local/libexec/warden/warden-agent", "usr/local/libexec/warden/warden-executor",
	"usr/local/sbin/warden-admin",
	"etc/systemd/system/warden-agent.service", "etc/systemd/system/warden-executor.service",
	`etc/systemd/system/var-lib-warden\x2dagent-outbox.mount`,
}

// checkNoPreviousInstall is R19: any marker present (of any type, a
// symlink included) refuses.
func checkNoPreviousInstall(e env) error {
	for _, m := range previousMarkers {
		var st unix.Stat_t
		err := unix.Fstatat(unix.AT_FDCWD, path.Join(e.root, m), &st, unix.AT_SYMLINK_NOFOLLOW)
		switch {
		case err == nil:
			return fmt.Errorf("%w: /%s exists (R19; M2 supports fresh installs only)", errPrevious, m)
		case !errors.Is(err, unix.ENOENT):
			return fmt.Errorf("%w: /%s cannot be checked: %w", errPrevious, m, err)
		}
	}
	return nil
}

// checkAgentState is R29 and R30: /var/lib/warden-agent owned by the
// agent, mode 0700; the outbox mount point owned by root, a separate
// filesystem of 1 byte to 96 MiB, with no queue entry.
func checkAgentState(e env, a accounts) error {
	libFD, err := openPath(e, "/var/lib")
	if err != nil {
		return err
	}
	defer closeFD(libFD)
	agentFD, err := openDir(libFD, "warden-agent", "/var/lib/warden-agent", int(a.AgentUID), 0)
	if err != nil {
		return fmt.Errorf("%w: %w (R30)", errOutbox, err)
	}
	defer closeFD(agentFD)
	if err := checkMode(agentFD, "/var/lib/warden-agent", 0o700); err != nil {
		return err
	}
	obFD, err := openDir(agentFD, "outbox", "/var/lib/warden-agent/outbox", e.rootUID, noGroupOtherWrite)
	if err != nil {
		return fmt.Errorf("%w: %w (R29)", errOutbox, err)
	}
	defer closeFD(obFD)
	fs, err := e.outboxFS(agentFD, obFD)
	switch {
	case err != nil:
		return fmt.Errorf("%w: outbox filesystem: %w", errOutbox, err)
	case !fs.separate:
		return fmt.Errorf("%w: the outbox is not a separate filesystem; mount the outbox image first (R29)", errOutbox)
	case fs.totalBytes == 0 || fs.totalBytes > outboxBudget:
		return fmt.Errorf("%w: the outbox filesystem is %d bytes, want 1 to %d (R29)", errOutbox, fs.totalBytes, outboxBudget)
	}
	var st unix.Stat_t
	switch err := unix.Fstatat(obFD, "queue", &st, unix.AT_SYMLINK_NOFOLLOW); {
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
