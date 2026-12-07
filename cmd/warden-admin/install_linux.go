package main

import (
	"errors"
	"io"
	"time"
)

var (
	// errUnsafe: an input or a directory fails an owner, mode, type, link
	// or size check (§4.6, R21a).
	errUnsafe = errors.New("warden-admin: unsafe file or directory")
	// errPrevious: a marker of a previous installation exists (R19).
	errPrevious = errors.New("warden-admin: a previous installation exists")
	// errOutbox: the outbox filesystem or /var/lib/warden-agent fails
	// R29 or R30.
	errOutbox = errors.New("warden-admin: outbox check failed")
	// errPhaseB: every phase A check passed, but this build has no phase
	// B (#108 part 1b), so it writes nothing.
	errPhaseB = errors.New("warden-admin: all checks passed; this build does not write (phase B is not built yet)")
)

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
}

// outboxFS is what R29 checks about the outbox mount point.
type outboxFS struct {
	totalBytes uint64 // statfs size of the filesystem
	separate   bool   // a different device from its parent directory
}

// install runs §5.1 phase A in order and returns the first refusal, or
// errPhaseB when every check passed. It never writes.
func install(e env, args []string, out io.Writer) error {
	_, _, _ = e, args, out
	return errArgs
}

// readEnrollmentBundle reads the --enrollment-bundle file once (§4.6,
// R21a): absolute, no symlink in the path, regular, one link, owned by
// e.rootUID, mode 0600 or 0400, at most 64 KiB.
func readEnrollmentBundle(e env, abs string) ([]byte, error) {
	_, _ = e, abs
	return nil, errUnsafe
}

// readInstallBundle reads every install-bundle file once (§4.6, R21a):
// the directory is absolute, owned by e.rootUID, not group- or
// other-writable, not a symlink; each file is regular, one link, under
// its size cap. An entry whose name is not an install-bundle name refuses.
func readInstallBundle(e env, abs string) (bundleFiles, error) {
	_, _ = e, abs
	return bundleFiles{}, errUnsafe
}

// checkNoPreviousInstall is R19: any marker path present refuses.
func checkNoPreviousInstall(e env) error {
	_ = e
	return errPrevious
}

// checkAgentState is R29 and R30: /var/lib/warden-agent owned by the
// agent, mode 0700; the outbox a separate filesystem of at most 96 MiB
// with no queue entry.
func checkAgentState(e env, a accounts) error {
	_, _ = e, a
	return errOutbox
}

func statOutboxFS(parentFD, fd int) (outboxFS, error) {
	_, _ = parentFD, fd
	return outboxFS{}, errOutbox
}

func homeWritable(home string, uid uint32, gids []uint32) (bool, error) {
	_, _, _ = home, uid, gids
	return true, nil
}
