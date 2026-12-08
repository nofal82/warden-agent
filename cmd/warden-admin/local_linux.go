package main

import (
	"errors"
	"io"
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
)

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

// checkNoPreviousInstall is R19: any marker path present refuses.
func checkNoPreviousInstall(e env) error {
	_ = e
	return errPrevious
}

// checkAgentState is R29 and R30.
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
