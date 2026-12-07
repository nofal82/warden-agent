package main

import (
	"crypto/sha256"
	"errors"
)

// errArgs: an argument of §4.6 is missing, duplicated, unknown or
// malformed. The message names the argument, never a value.
var errArgs = errors.New("warden-admin: invalid arguments")

// installArgs are the §4.6 arguments of install. The fingerprint and the
// three minimums enter only here (R20; agent-identity R10a).
type installArgs struct {
	EnrollmentBundle   string // absolute path
	InstallBundle      string // absolute path
	RootKeyFingerprint [sha256.Size]byte
	MinKeyset          uint64
	MinCatalog         uint64
	MinRelease         uint64
}

// parseInstallArgs parses the arguments after "install" (§4.6): each
// exactly once, "--name value" or "--name=value", nothing else.
func parseInstallArgs(args []string) (installArgs, error) {
	_ = args
	return installArgs{}, errArgs
}
