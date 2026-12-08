package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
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

var (
	fingerprintRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	sequenceRE    = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
)

// argNames are the §4.6 arguments; each is required exactly once.
var argNames = []string{
	"--enrollment-bundle", "--install-bundle", "--root-key-fingerprint",
	"--min-keyset-sequence", "--min-catalog-sequence", "--min-release-sequence",
}

// parseInstallArgs parses the arguments after "install" (§4.6): each
// exactly once, as "--name value" or "--name=value", nothing else.
func parseInstallArgs(args []string) (installArgs, error) {
	vals := map[string]string{}
	for rest := args; len(rest) > 0; {
		name, val, inline := strings.Cut(rest[0], "=")
		if !known(name) {
			return installArgs{}, fmt.Errorf("%w: unknown argument (argument %d)", errArgs, len(args)-len(rest)+1)
		}
		rest = rest[1:]
		if !inline {
			if len(rest) == 0 {
				return installArgs{}, fmt.Errorf("%w: %s has no value", errArgs, name)
			}
			val, rest = rest[0], rest[1:]
		}
		if _, dup := vals[name]; dup {
			return installArgs{}, fmt.Errorf("%w: %s given twice", errArgs, name)
		}
		vals[name] = val
	}
	for _, n := range argNames {
		if _, ok := vals[n]; !ok {
			return installArgs{}, fmt.Errorf("%w: %s missing", errArgs, n)
		}
	}
	return fromValues(vals)
}

func known(name string) bool {
	for _, n := range argNames {
		if n == name {
			return true
		}
	}
	return false
}

func fromValues(v map[string]string) (installArgs, error) {
	var a installArgs
	for _, p := range []struct {
		name string
		dst  *string
	}{{"--enrollment-bundle", &a.EnrollmentBundle}, {"--install-bundle", &a.InstallBundle}} {
		s := v[p.name]
		if !path.IsAbs(s) || path.Clean(s) != s || s == "/" {
			return installArgs{}, fmt.Errorf("%w: %s must be a clean absolute path", errArgs, p.name)
		}
		*p.dst = s
	}
	fp := v["--root-key-fingerprint"]
	if !fingerprintRE.MatchString(fp) {
		return installArgs{}, fmt.Errorf("%w: --root-key-fingerprint must be 64 lowercase hex characters", errArgs)
	}
	if _, err := hex.Decode(a.RootKeyFingerprint[:], []byte(fp)); err != nil {
		return installArgs{}, fmt.Errorf("%w: --root-key-fingerprint", errArgs)
	}
	for _, p := range []struct {
		name string
		dst  *uint64
	}{{"--min-keyset-sequence", &a.MinKeyset}, {"--min-catalog-sequence", &a.MinCatalog}, {"--min-release-sequence", &a.MinRelease}} {
		s := v[p.name]
		n, err := strconv.ParseInt(s, 10, 64) // ≤ 2^63 − 1
		if !sequenceRE.MatchString(s) || err != nil {
			return installArgs{}, fmt.Errorf("%w: %s must be 1 to 2^63-1 without a leading zero", errArgs, p.name)
		}
		*p.dst = uint64(n) // #nosec G115 -- n >= 1 by sequenceRE
	}
	return a, nil
}
